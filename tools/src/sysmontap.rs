// Jackson Coxson
//! Sysmontap tool - System monitoring tap for process and system stats

use idevice::{
    IdeviceService, RsdService,
    core_device_proxy::CoreDeviceProxy,
    dvt::device_info::DeviceInfoClient,
    dvt::remote_server::RemoteServerClient,
    dvt::sysmontap::{SysmontapClient, SysmontapConfig},
    provider::IdeviceProvider,
    rsd::RsdHandshake,
};
use jkcli::{CollectedArguments, JkArgument, JkCommand, JkFlag};
use plist::Value;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn register() -> JkCommand {
    JkCommand::new()
        .help("Monitor system and process stats via sysmontap")
        .with_argument(
            JkArgument::new()
                .with_help("Sampling interval in milliseconds (default: 500)")
                .required(false),
        )
        .with_flag(
            JkFlag::new("process-name")
                .with_argument(JkArgument::new().required(true))
                .with_help("Only emit samples for the process with this exact name"),
        )
        .with_flag(JkFlag::new("json").with_help("Emit one JSON line per process per sample (NDJSON)"))
}

pub async fn main(args: &CollectedArguments, provider: Box<dyn IdeviceProvider>) {
    let mut args = args.clone();
    let interval_ms: u32 = args
        .next_argument::<String>()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let process_filter: Option<String> = args.get_flag::<String>("process-name");
    let json_mode: bool = args.has_flag("json");

    eprintln!("Connecting to DVT service...");

    let mut remote_client = match connect(&*provider).await {
        Some(c) => c,
        None => return,
    };

    // Get attribute lists from DeviceInfo first
    eprintln!("Fetching attribute lists...");
    let (proc_attrs, sys_attrs) = {
        let mut device_info = match DeviceInfoClient::new(&mut remote_client).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Failed to create DeviceInfoClient: {e}");
                return;
            }
        };
        let proc_attrs = match device_info.sysmon_process_attributes().await {
            Ok(a) => a,
            Err(e) => {
                eprintln!("Failed to get process attributes: {e}");
                return;
            }
        };
        let sys_attrs = match device_info.sysmon_system_attributes().await {
            Ok(a) => a,
            Err(e) => {
                eprintln!("Failed to get system attributes: {e}");
                return;
            }
        };
        (proc_attrs, sys_attrs)
    };

    eprintln!(
        "Got {} process attrs and {} system attrs",
        proc_attrs.len(),
        sys_attrs.len()
    );

    // Resolve indices of the per-process columns we care about. These are
    // stable for the duration of the recording because the SysmontapConfig
    // we send dictates the column order in each row.
    let idx_name = proc_attrs.iter().position(|a| a == "name");
    let idx_pid = proc_attrs.iter().position(|a| a == "pid");
    let idx_footprint = proc_attrs.iter().position(|a| a == "physFootprint");
    if json_mode && (idx_name.is_none() || idx_footprint.is_none()) {
        eprintln!(
            "Required attributes missing from proc_attrs (name={:?}, physFootprint={:?})",
            idx_name, idx_footprint
        );
        return;
    }

    let config = SysmontapConfig {
        interval_ms,
        process_attributes: proc_attrs.clone(),
        system_attributes: sys_attrs.clone(),
    };

    let mut sysmontap = match SysmontapClient::new(&mut remote_client).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to create SysmontapClient: {e}");
            return;
        }
    };

    if let Err(e) = sysmontap.set_config(&config).await {
        eprintln!("Failed to set config: {e}");
        return;
    }

    if let Err(e) = sysmontap.start().await {
        eprintln!("Failed to start: {e}");
        return;
    }

    if json_mode {
        eprintln!(
            "Sampling every {interval_ms}ms (NDJSON; filter={}). Press Ctrl+C to stop.",
            process_filter.as_deref().unwrap_or("(all)")
        );
    } else {
        eprintln!("Sampling every {interval_ms}ms... Press Ctrl+C to stop.\n");
        if !sys_attrs.is_empty() {
            print!("System: ");
            println!("{}", sys_attrs.join(", "));
        }
    }

    loop {
        match sysmontap.next_sample().await {
            Ok(sample) => {
                if json_mode {
                    emit_ndjson_processes(
                        &sample,
                        process_filter.as_deref(),
                        idx_name.unwrap(),
                        idx_pid,
                        idx_footprint.unwrap(),
                    );
                } else {
                    if let Some(sys) = sample.system {
                        print!("  sys=[");
                        let strs: Vec<String> = sys.iter().map(|v| format!("{v:?}")).collect();
                        print!("{}", strs.join(", "));
                        println!("]");
                    }
                    if let Some(cpu) = sample.system_cpu_usage
                        && let Some(idle) = cpu.get("CPU_TotalLoad")
                    {
                        println!("  cpu_load={idle:?}");
                    }
                    if let Some(procs) = sample.processes {
                        println!("  {} processes", procs.len());
                        for (pid, info) in procs.iter() {
                            if let Some(filter) = process_filter.as_deref() {
                                if let Value::Array(arr) = info {
                                    if !arr.get(idx_name.unwrap()).and_then(value_as_str).is_some_and(|n| n == filter) {
                                        continue;
                                    }
                                }
                            }
                            println!("    pid={pid}: {info:?}");
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("Error reading sample: {e}");
                break;
            }
        }
    }

    if let Err(e) = sysmontap.stop().await {
        eprintln!("Failed to stop: {e}");
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn value_as_str(v: &Value) -> Option<&str> {
    if let Value::String(s) = v { Some(s) } else { None }
}

fn value_as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Integer(i) => i.as_unsigned(),
        Value::Real(r) => Some(*r as u64),
        _ => None,
    }
}

fn emit_ndjson_processes(
    sample: &idevice::dvt::sysmontap::SysmontapSample,
    filter: Option<&str>,
    idx_name: usize,
    idx_pid: Option<usize>,
    idx_footprint: usize,
) {
    let Some(procs) = &sample.processes else { return };
    let ts = now_ms();
    for (pid_key, info) in procs.iter() {
        let Value::Array(arr) = info else { continue };
        let name = arr.get(idx_name).and_then(value_as_str).unwrap_or("");
        if let Some(f) = filter {
            if name != f {
                continue;
            }
        }
        let footprint_bytes = arr.get(idx_footprint).and_then(value_as_u64);
        let Some(fp) = footprint_bytes else { continue };
        let memory_kb = fp / 1024;
        // Prefer the explicit pid column; fall back to the dictionary key.
        let pid = idx_pid
            .and_then(|i| arr.get(i))
            .and_then(value_as_u64)
            .or_else(|| pid_key.parse::<u64>().ok());
        let pid_field = match pid {
            Some(p) => p.to_string(),
            None => "null".into(),
        };
        // NDJSON shape matches the framework's memory-aggregator schema.
        println!(
            "{{\"ts\":{ts},\"pid\":{pid_field},\"memoryKb\":{memory_kb},\"peakKb\":null,\"limitKb\":null,\"metric\":\"physFootprint\",\"platform\":\"ios\",\"name\":\"{name}\"}}"
        );
    }
}

async fn connect(
    provider: &dyn IdeviceProvider,
) -> Option<RemoteServerClient<Box<dyn idevice::ReadWrite>>> {
    match CoreDeviceProxy::connect(provider).await {
        Ok(proxy) => {
            let rsd_port = proxy.tunnel_info().server_rsd_port;
            let adapter = proxy.create_software_tunnel().expect("no software tunnel");
            let mut adapter = adapter.to_async_handle();
            let stream = adapter.connect(rsd_port).await.expect("no RSD connect");
            let mut handshake = RsdHandshake::new(stream).await.unwrap();
            match RemoteServerClient::connect_rsd(&mut adapter, &mut handshake).await {
                Ok(c) => Some(c),
                Err(e) => {
                    eprintln!("Failed to connect via RSD: {e}");
                    None
                }
            }
        }
        Err(e) => {
            eprintln!("Failed to connect to CoreDeviceProxy: {e}");
            None
        }
    }
}
