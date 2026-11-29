#![cfg(windows)]

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use win_mem::{
    query_memory_pressure, MemError, StandbyPurgeController, StandbyPurgePolicy,
    SystemMemoryListCommand,
};

#[derive(Debug, Parser)]
#[command(
    name = "win-mem",
    version,
    about = "Pressure-gated Windows 10 Standby List & memory monitor"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Display live system physical & commit memory pressure
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Conditionally purge Windows Standby List when below free RAM threshold
    Purge {
        #[arg(long)]
        low_priority_only: bool,
        #[arg(long, default_value_t = 80)]
        threshold_pct: u32,
        #[arg(long, default_value_t = 1024)]
        threshold_mb: u64,
        #[arg(long)]
        force: bool,
        /// Evaluate policy without calling NtSetSystemInformation
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Watch memory pressure periodically and purge only above threshold + cooldown
    Watch {
        #[arg(long, default_value_t = 2000)]
        interval_ms: u64,
        #[arg(long, default_value_t = 80)]
        threshold_pct: u32,
        #[arg(long, default_value_t = 1024)]
        threshold_mb: u64,
        #[arg(long, default_value_t = 60)]
        cooldown_secs: u64,
        #[arg(long)]
        low_priority_only: bool,
        #[arg(long)]
        max_ticks: Option<u64>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

fn format_mb(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Status { json } => match query_memory_pressure() {
            Ok(snap) => {
                if json {
                    println!("{}", serde_json::to_string_pretty(&snap).unwrap_or_default());
                } else {
                    println!(
                        "load={}% avail={:.0}MB / {:.0}MB pagefile_avail={:.0}MB / {:.0}MB",
                        snap.memory_load_pct,
                        format_mb(snap.avail_phys_bytes),
                        format_mb(snap.total_phys_bytes),
                        format_mb(snap.avail_pagefile_bytes),
                        format_mb(snap.total_pagefile_bytes),
                    );
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("win-mem status error: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Purge {
            low_priority_only,
            threshold_pct,
            threshold_mb,
            force,
            dry_run,
            json,
        } => {
            let cmd = if low_priority_only {
                SystemMemoryListCommand::PurgeLowPriorityStandbyList
            } else {
                SystemMemoryListCommand::PurgeStandbyList
            };
            let policy = StandbyPurgePolicy {
                trigger_memory_load_pct: threshold_pct,
                trigger_avail_phys_bytes: threshold_mb.saturating_mul(1024 * 1024),
                min_cooldown: Duration::from_secs(0),
                command: cmd,
                dry_run,
            };
            let mut ctrl = StandbyPurgeController::new(policy);
            match ctrl.poll_and_purge_if_needed(force) {
                Ok(out) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                    } else {
                        println!(
                            "purged={} dry_run={} under_pressure={} load={}% avail={:.0}MB->{:.0}MB",
                            out.purged,
                            out.dry_run,
                            out.under_pressure,
                            out.before.memory_load_pct,
                            format_mb(out.before.avail_phys_bytes),
                            format_mb(out.after.avail_phys_bytes),
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(MemError::PrivilegeNotHeld) => {
                    eprintln!("win-mem purge requires Administrator + SeProfileSingleProcessPrivilege (use --dry-run to simulate)");
                    ExitCode::from(5)
                }
                Err(err) => {
                    eprintln!("win-mem purge error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Watch {
            interval_ms,
            threshold_pct,
            threshold_mb,
            cooldown_secs,
            low_priority_only,
            max_ticks,
            dry_run,
            json,
        } => {
            let cmd = if low_priority_only {
                SystemMemoryListCommand::PurgeLowPriorityStandbyList
            } else {
                SystemMemoryListCommand::PurgeStandbyList
            };
            let policy = StandbyPurgePolicy {
                trigger_memory_load_pct: threshold_pct,
                trigger_avail_phys_bytes: threshold_mb.saturating_mul(1024 * 1024),
                min_cooldown: Duration::from_secs(cooldown_secs),
                command: cmd,
                dry_run,
            };
            let mut ctrl = StandbyPurgeController::new(policy);
            let mut ticks = 0u64;
            loop {
                match ctrl.poll_and_purge_if_needed(false) {
                    Ok(out) => {
                        if json {
                            println!("{}", serde_json::to_string(&out).unwrap_or_default());
                        } else if out.purged || out.dry_run && out.under_pressure {
                            println!(
                                "[tick {ticks}] purged={} dry_run={} load={}% avail={:.0}MB",
                                out.purged,
                                out.dry_run,
                                out.before.memory_load_pct,
                                format_mb(out.after.avail_phys_bytes),
                            );
                        }
                    }
                    Err(err) => {
                        eprintln!("win-mem watch tick {ticks} error: {err}");
                        if matches!(err, MemError::PrivilegeNotHeld) {
                            return ExitCode::from(5);
                        }
                    }
                }
                ticks += 1;
                if max_ticks.is_some_and(|m| ticks >= m) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(interval_ms.max(50)));
            }
            ExitCode::SUCCESS
        }
    }
}
