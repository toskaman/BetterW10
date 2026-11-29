#![cfg(windows)]

use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use mimalloc::MiMalloc;
use win_safe::collect_self_metrics;
use win_telemetry::{
    capture_snapshot, capture_snapshot_with_scratch, ctrl_stop_requested, install_ctrl_handler,
    run_telemetry_bench, sanitize_ifeo_args, EtwTelemetrySession, OwnedPdhQuery,
    ProcessQueryScratch, TelemetryResult, ETW_SESSION_NAME,
};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-telemetry",
    version,
    about = "Télémétrie native Windows 10 (NtQuerySystemInformation + PDH RAII + ETW + support IFEO taskmgr.exe)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Snapshot {
        #[arg(long, default_value_t = 20)]
        top: usize,
        #[arg(long)]
        json: bool,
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
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let clean_args = sanitize_ifeo_args(raw_args);
    let cli = Cli::parse_from(clean_args);

    let _ = install_ctrl_handler();

    let res = match cli.command.unwrap_or(Commands::Snapshot {
        top: 20,
        json: false,
    }) {
        Commands::Snapshot { top, json } => cmd_snapshot(top, json),
        Commands::Watch {
            interval_ms,
            etw,
            duration_secs,
            json,
            quiet,
        } => cmd_watch(interval_ms, etw, duration_secs, json, quiet),
        Commands::Bench { seconds, hz, json } => cmd_bench(seconds, hz, json),
    };

    if let Err(err) = res {
        eprintln!("win-telemetry error: {err}");
        std::process::exit(1);
    }
}

fn cmd_snapshot(top: usize, json: bool) -> TelemetryResult<()> {
    let mut pdh = OwnedPdhQuery::open().ok();
    if pdh.is_some() {
        std::thread::sleep(Duration::from_millis(50));
    }
    let snap = capture_snapshot(pdh.as_mut(), top)?;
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
