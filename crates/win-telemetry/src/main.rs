#![cfg(windows)]

use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use mimalloc::MiMalloc;
use win_safe::collect_self_metrics;
use win_telemetry::{
    capture_snapshot, capture_snapshot_with_scratch, ctrl_stop_requested, install_ctrl_handler,
    is_ifeo_bare_taskmgr, is_interactive_console, kill_process, query_process_handles,
    resume_process, run_stall_trace, run_telemetry_bench, run_tui, sanitize_ifeo_args,
    set_process_priority, suspend_process, EtwTelemetrySession, OwnedPdhQuery, ProcessPriority,
    ProcessQueryScratch, SortColumn, TelemetryResult, TuiConfig, ETW_SESSION_NAME,
};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-telemetry",
    version,
    about = "Télémétrie native Windows 10 (NtQuerySystemInformation + PDH RAII + ETW + TUI Task Manager + support IFEO taskmgr.exe)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Interactive real-time Task Manager & NT telemetry dashboard.
    Top {
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        #[arg(long, default_value = "cpu")]
        sort: SortColumn,
        #[arg(long, default_value = "")]
        filter: String,
        #[arg(long)]
        once: bool,
        #[arg(long)]
        force: bool,
        #[arg(long, default_value_t = 64)]
        limit: usize,
    },
    /// Inspect open kernel handles via SystemExtendedHandleInformation (class 64).
    Handles {
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Terminate a process (guarded against PID <= 4 and self unless --force).
    Kill {
        #[arg(long)]
        pid: u32,
        #[arg(long, default_value_t = 1)]
        exit_code: u32,
        #[arg(long)]
        force: bool,
    },
    /// Suspend a process via NtSuspendProcess (guarded unless --force).
    Suspend {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        force: bool,
    },
    /// Resume a process via NtResumeProcess (guarded unless --force).
    Resume {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        force: bool,
    },
    /// Set process priority class via SetPriorityClass (guarded unless --force).
    Priority {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        level: ProcessPriority,
        #[arg(long)]
        force: bool,
    },
    Snapshot {
        #[arg(long, default_value_t = 20)]
        top: usize,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        pdh: bool,
    },
    Watch {
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        #[arg(long)]
        etw: bool,
        #[arg(long)]
        duration_secs: Option<u64>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        quiet: bool,
    },
    Bench {
        #[arg(long, default_value_t = 10)]
        seconds: u64,
        #[arg(long, default_value_t = 2.0)]
        hz: f64,
        #[arg(long)]
        json: bool,
    },
    /// Rolling NT Kernel Logger ETW stall attribution (DPC/ISR, HardFault, CSwitch, DiskIO).
    Trace {
        #[arg(long, default_value_t = 3)]
        duration_secs: u64,
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let ifeo_bare_taskmgr = is_ifeo_bare_taskmgr(&raw_args);
    let clean_args = sanitize_ifeo_args(raw_args);
    let cli = Cli::parse_from(clean_args);

    let _ = install_ctrl_handler();

    let res = if ifeo_bare_taskmgr {
        if is_interactive_console() {
            run_tui(TuiConfig::default())
        } else {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
            let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("win-telemetry.exe"));
            std::process::Command::new(exe)
                .arg("top")
                .creation_flags(CREATE_NEW_CONSOLE)
                .spawn()
                .map(|_| ())
                .map_err(Into::into)
        }
    } else {
        match cli.command {
            None => {
                if is_interactive_console() {
                    run_tui(TuiConfig::default())
                } else {
                    cmd_snapshot(20, false, false)
                }
            }
            Some(Commands::Top {
                interval_ms,
                sort,
                filter,
                once,
                force,
                limit,
            }) => run_tui(TuiConfig {
                interval_ms,
                sort_by: sort,
                descending: true,
                filter,
                once,
                force,
                limit,
            }),
            Some(Commands::Handles { pid, limit, json }) => cmd_handles(pid, limit, json),
            Some(Commands::Kill {
                pid,
                exit_code,
                force,
            }) => kill_process(pid, exit_code, force),
            Some(Commands::Suspend { pid, force }) => suspend_process(pid, force),
            Some(Commands::Resume { pid, force }) => resume_process(pid, force),
            Some(Commands::Priority { pid, level, force }) => {
                set_process_priority(pid, level, force)
            }
            Some(Commands::Snapshot { top, json, pdh }) => cmd_snapshot(top, json, pdh),
            Some(Commands::Watch {
                interval_ms,
                etw,
                duration_secs,
                json,
                quiet,
            }) => cmd_watch(interval_ms, etw, duration_secs, json, quiet),
            Some(Commands::Bench { seconds, hz, json }) => cmd_bench(seconds, hz, json),
            Some(Commands::Trace {
                duration_secs,
                json,
            }) => cmd_trace(duration_secs, json),
        }
    };

    if let Err(err) = res {
        eprintln!("win-telemetry error: {err}");
        std::process::exit(1);
    }
}

fn cmd_handles(pid: Option<u32>, limit: usize, json: bool) -> TelemetryResult<()> {
    let report = query_process_handles(pid, limit)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "total_system_handles={} | matching={} | truncated={} | retries={}",
            report.total_system_handles,
            report.matching_handles,
            report.truncated,
            report.resize_retries
        );
        if !report.top_consumers.is_empty() {
            println!("{:<8} {:<30} {:>10}", "PID", "IMAGE", "HANDLES");
            for c in &report.top_consumers {
                println!(
                    "{:<8} {:<30} {:>10}",
                    c.pid,
                    c.name.chars().take(30).collect::<String>(),
                    c.handle_count
                );
            }
        }
        if pid.is_some() && !report.handles.is_empty() {
            println!(
                "{:<12} {:<8} {:<12} {:<18}",
                "HANDLE", "TYPE", "ACCESS", "OBJECT"
            );
            for h in &report.handles {
                println!(
                    "0x{:<10X} {:<8} 0x{:<10X} 0x{:016X}",
                    h.handle_value, h.object_type_index, h.granted_access, h.object_ptr
                );
            }
        }
    }
    Ok(())
}

fn cmd_snapshot(top: usize, json: bool, enable_pdh: bool) -> TelemetryResult<()> {
    let snap = if enable_pdh {
        let mut pdh = OwnedPdhQuery::open().ok();
        if pdh.is_some() {
            std::thread::sleep(Duration::from_millis(50));
        }
        capture_snapshot(pdh.as_mut(), top)?
    } else {
        capture_snapshot(None, top)?
    };
    let self_metrics = collect_self_metrics()?;

    if json {
        let payload = serde_json::json!({
            "snapshot": snap,
            "self_metrics": self_metrics,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        let cpu = snap.pdh.map_or(0.0, |p| p.cpu_total_pct);
        let disk_q = snap.pdh.map_or(0.0, |p| p.disk_queue_length);
        println!(
            "procs={} | threads={} | handles={} | total_private_ws={:.1} MiB | cpu={:.1}% | disk_q={:.2} | query={} us",
            snap.process_count,
            snap.total_threads,
            snap.total_handles,
            snap.total_private_working_set_bytes as f64 / (1024.0 * 1024.0),
            cpu,
            disk_q,
            snap.query_elapsed_us,
        );
        println!(
            "{:<8} {:<30} {:>8} {:>8} {:>12}",
            "PID", "IMAGE", "THREADS", "HANDLES", "PRIV_WS_MB"
        );
        for p in &snap.top_processes {
            println!(
                "{:<8} {:<30} {:>8} {:>8} {:>12.2}",
                p.pid,
                p.name.chars().take(30).collect::<String>(),
                p.threads,
                p.handles,
                p.private_working_set_bytes as f64 / (1024.0 * 1024.0),
            );
        }
    }
    Ok(())
}

fn cmd_watch(
    interval_ms: u64,
    enable_etw: bool,
    duration_secs: Option<u64>,
    json: bool,
    quiet: bool,
) -> TelemetryResult<()> {
    let mut pdh = OwnedPdhQuery::open().ok();
    let mut scratch = ProcessQueryScratch::default();
    // Préchauffe PDH & buffer une fois avant d'entrer dans la boucle stable.
    let _ = capture_snapshot_with_scratch(pdh.as_mut(), 0, &mut scratch);
    let etw_guard = if enable_etw {
        match EtwTelemetrySession::start(ETW_SESSION_NAME) {
            Ok(session) => {
                if !json && !quiet {
                    eprintln!(
                        "[win-telemetry] ETW session '{}' active (kernel-process provider={})",
                        session.session_name(),
                        session.provider_enabled()
                    );
                }
                Some(session)
            }
            Err(err) => {
                eprintln!("[win-telemetry] ETW unavailable ({err}), continuing with NtQuery+PDH");
                None
            }
        }
    } else {
        None
    };

    let deadline = duration_secs.map(|s| Instant::now() + Duration::from_secs(s));
    let period = Duration::from_millis(interval_ms.max(25));

    while !ctrl_stop_requested() {
        if let Some(end) = deadline {
            if Instant::now() >= end {
                break;
            }
        }
        let top_n = if quiet { 0 } else { 10 };
        let snap = capture_snapshot_with_scratch(pdh.as_mut(), top_n, &mut scratch)?;
        let self_m = collect_self_metrics()?;

        if quiet {
            // Soak / daemon mode: avoid allocating stdout strings on every tick.
        } else if json {
            let line = serde_json::json!({
                "timestamp_unix_ms": snap.timestamp_unix_ms,
                "query_elapsed_us": snap.query_elapsed_us,
                "process_count": snap.process_count,
                "total_handles": snap.total_handles,
                "total_io_bytes_per_sec": snap.total_io_bytes_per_sec,
                "pdh": snap.pdh,
                "etw_active": etw_guard.is_some(),
                "self_private_ws_mb": self_m.private_working_set_bytes as f64 / (1024.0 * 1024.0),
                "self_handles": self_m.handle_count,
            });
            println!("{}", serde_json::to_string(&line)?);
        } else {
            let cpu = snap.pdh.map_or(0.0, |p| p.cpu_total_pct);
            let irq = snap.pdh.map_or(0.0, |p| p.interrupts_per_sec);
            println!(
                "procs={} handles={} cpu={:.1}% irq/s={:.0} query={}us self_ws={:.2}MiB self_h={}",
                snap.process_count,
                snap.total_handles,
                cpu,
                irq,
                snap.query_elapsed_us,
                self_m.private_working_set_bytes as f64 / (1024.0 * 1024.0),
                self_m.handle_count,
            );
        }

        let sleep_until = Instant::now() + period;
        while Instant::now() < sleep_until && !ctrl_stop_requested() {
            if let Some(end) = deadline {
                if Instant::now() >= end {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(25).min(period));
        }
    }

    drop(etw_guard);
    Ok(())
}

fn cmd_bench(seconds: u64, hz: f64, json: bool) -> TelemetryResult<()> {
    let report = run_telemetry_bench(seconds, hz, None)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "samples={} | p50={:.3} ms | p95={:.3} ms | p99={:.3} ms | private_ram={:.2} MiB | cpu={:.1}% | handles={}",
            report.samples,
            report.p50_ms,
            report.p95_ms,
            report.p99_ms,
            report.private_ram_mb,
            report.cpu_pct,
            report.self_metrics.handle_count,
        );
    }
    Ok(())
}

fn cmd_trace(duration_secs: u64, json: bool) -> TelemetryResult<()> {
    let report = run_stall_trace(duration_secs)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if !report.captured {
        println!(
            "captured=false | verdict={} | note={}",
            report.verdict,
            report.note.as_deref().unwrap_or("unavailable"),
        );
    } else {
        println!(
            "events={} | dpc={} (max={:.1}us) | isr={} (max={:.1}us) | hard_faults={} | cswitch={} | disk_io={} ({:.1} KiB, max={:.1}us)",
            report.total_events,
            report.dpc_count,
            report.dpc_max_us,
            report.isr_count,
            report.isr_max_us,
            report.hard_fault_count,
            report.context_switch_count,
            report.disk_io_count,
            report.disk_io_bytes as f64 / 1024.0,
            report.disk_io_max_us,
        );
        println!("verdict: {}", report.verdict);
        if !report.top_culprits.is_empty() {
            println!(
                "{:<10} {:<20} {:>8} {:>12} {:>12}",
                "CATEGORY", "CULPRIT", "COUNT", "MAX_US", "TOTAL_US"
            );
            for c in &report.top_culprits {
                println!(
                    "{:<10} {:<20} {:>8} {:>12.1} {:>12.1}",
                    c.category, c.identifier, c.count, c.max_us, c.total_us
                );
            }
        }
    }
    Ok(())
}
