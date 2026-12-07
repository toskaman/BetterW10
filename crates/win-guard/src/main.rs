#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use serde::Serialize;
use win_guard::{
    collect_status, install_ctrl_handler, query_user_activity, run_bench, run_daemon,
    snapshot_processes, stop_requested, DaemonConfig, GuardController, GuardPolicy, GuardResult,
    TameOutcome, TamePriority,
};
use win_safe::{to_wide_null, OwnedHandle};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
use windows::Win32::System::Threading::{CreateMutexW, ReleaseMutex};

const DAEMON_MUTEX_NAME: &str = r"Local\WinTurboGuard";
const DAEMON_MUTEX_RETRY_ATTEMPTS: usize = 3;
const DAEMON_MUTEX_RETRY_DELAY: Duration = Duration::from_millis(250);

struct DaemonInstanceGuard {
    handle: OwnedHandle,
}

impl Drop for DaemonInstanceGuard {
    fn drop(&mut self) {
        // SAFETY: `self.handle` is a valid mutex handle owned by this process via `CreateMutexW`.
        let _ = unsafe { ReleaseMutex(self.handle.raw()) };
    }
}

fn acquire_daemon_instance_mutex() -> GuardResult<Option<DaemonInstanceGuard>> {
    let wide_name = to_wide_null(DAEMON_MUTEX_NAME);
    for attempt in 0..DAEMON_MUTEX_RETRY_ATTEMPTS {
        // SAFETY: `wide_name` is NUL-terminated UTF-16 and `None` uses default security attributes.
        let raw_handle = unsafe { CreateMutexW(None, true, PCWSTR(wide_name.as_ptr())) }?;
        // SAFETY: `GetLastError` is always safe to call immediately after `CreateMutexW`.
        let last_err = unsafe { GetLastError() };
        // SAFETY: `raw_handle` was returned as `Ok` by `CreateMutexW` and is owned by this scope.
        let owned =
            unsafe { OwnedHandle::from_raw(raw_handle, "CreateMutexW(Local\\WinTurboGuard)") }?;
        if last_err != ERROR_ALREADY_EXISTS {
            return Ok(Some(DaemonInstanceGuard { handle: owned }));
        }
        drop(owned);
        if attempt + 1 < DAEMON_MUTEX_RETRY_ATTEMPTS {
            thread::sleep(DAEMON_MUTEX_RETRY_DELAY);
        }
    }
    Ok(None)
}

#[global_allocator]
static GLOBAL: win_safe::MiMalloc = win_safe::MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-guard",
    version,
    about = "Real-time ETW + ToolHelp Windows 10 maintenance process tamer (100% reversible)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show user idle time, notification/fullscreen state, and detected maintenance processes
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Tame one or more target PIDs or executable names (restores cleanly on exit / Ctrl+C)
    Tame {
        /// Target PIDs (e.g. 1234) or executable names (e.g. TiWorker.exe)
        #[arg(required = true)]
        targets: Vec<String>,

        /// Hard CPU cap percentage via JobObject (1-100; omit or 0 to disable)
        #[arg(long, default_value_t = 15)]
        cpu_cap_pct: u8,

        /// Use IDLE_PRIORITY_CLASS instead of BELOW_NORMAL_PRIORITY_CLASS
        #[arg(long)]
        idle_priority: bool,

        /// Keep taming active for N seconds before restoring (if omitted, holds until Ctrl+C)
        #[arg(long)]
        duration_secs: Option<u64>,

        /// Show matching PIDs without modifying any process
        #[arg(long)]
        dry_run: bool,

        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Run continuous real-time ETW (or ToolHelp fallback) maintenance guard daemon
    Daemon {
        /// Restore all tamed processes once the user has been idle for this many seconds
        #[arg(long, default_value_t = 180)]
        idle_restore_secs: u64,

        /// Hard CPU cap percentage via JobObject (1-100; 0 disables CPU cap)
        #[arg(long, default_value_t = 20)]
        cpu_cap_pct: u8,

        /// Use IDLE_PRIORITY_CLASS instead of BELOW_NORMAL_PRIORITY_CLASS
        #[arg(long)]
        idle_priority: bool,

        /// Optional run duration in seconds (omitted = run until Ctrl+C)
        #[arg(long)]
        duration_secs: Option<u64>,

        /// Output machine-readable JSON summary on exit
        #[arg(long)]
        json: bool,
    },

    /// Benchmark live priority, EcoQoS, I/O, Page, JobObject cap, and Drop restoration
    Bench {
        /// Total benchmark window in milliseconds
        #[arg(long, default_value_t = 500)]
        duration_ms: u64,

        /// Hard CPU cap percentage to test
        #[arg(long, default_value_t = 20)]
        cpu_cap_pct: u8,

        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct TameCliReport {
    dry_run: bool,
    resolved_pids: Vec<u32>,
    outcomes: Vec<TameOutcome>,
    restored_count: usize,
}

#[derive(Debug, Serialize)]
struct AlreadyRunningReport {
    status: &'static str,
    mutex: &'static str,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("win-guard error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> GuardResult<()> {
    match cli.command {
        Commands::Status { json } => cmd_status(json),
        Commands::Tame {
            targets,
            cpu_cap_pct,
            idle_priority,
            duration_secs,
            dry_run,
            json,
        } => cmd_tame(
            &targets,
            cpu_cap_pct,
            idle_priority,
            duration_secs,
            dry_run,
            json,
        ),
        Commands::Daemon {
            idle_restore_secs,
            cpu_cap_pct,
            idle_priority,
            duration_secs,
            json,
        } => {
            let Some(_instance_guard) = acquire_daemon_instance_mutex()? else {
                if json {
                    let payload = AlreadyRunningReport {
                        status: "already_running",
                        mutex: DAEMON_MUTEX_NAME,
                    };
                    println!(
                        "{}",
                        serde_json::to_string(&payload).map_err(std::io::Error::other)?
                    );
                } else {
                    eprintln!(
                        "win-guard daemon is already running ({DAEMON_MUTEX_NAME}); exiting cleanly."
                    );
                }
                return Ok(());
            };
            cmd_daemon(
                idle_restore_secs,
                cpu_cap_pct,
                idle_priority,
                duration_secs,
                json,
            )
        }
        Commands::Bench {
            duration_ms,
            cpu_cap_pct,
            json,
        } => cmd_bench(duration_ms, cpu_cap_pct, json),
    }
}

fn cmd_status(json: bool) -> GuardResult<()> {
    let report = collect_status()?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(std::io::Error::other)?
        );
        return Ok(());
    }

    println!("win-guard status");
    println!("  Idle time         : {} ms", report.user_activity.idle_ms);
    println!(
        "  Notification state: {:?} (fullscreen/busy: {})",
        report.user_activity.notification_state, report.user_activity.is_fullscreen_or_busy
    );
    println!("  Total processes   : {}", report.total_running_processes);
    if report.detected_maintenance.is_empty() {
        println!("  Maintenance hogs  : none currently running");
    } else {
        println!(
            "  Maintenance hogs  : {} detected",
            report.detected_maintenance.len()
        );
        for proc_info in &report.detected_maintenance {
            println!(
                "    - pid={:<6} exe={:<24} ppl={:?} prio={} io={} page={} eligible={}",
                proc_info.pid,
                proc_info.exe_name,
                proc_info.is_ppl,
                proc_info.priority_class.as_deref().unwrap_or("n/a"),
                proc_info.io_priority.as_deref().unwrap_or("n/a"),
                proc_info.page_priority.as_deref().unwrap_or("n/a"),
                proc_info.eligible_for_tame
            );
        }
    }
    Ok(())
}

fn resolve_target_pids(targets: &[String]) -> GuardResult<Vec<u32>> {
    let mut pids = Vec::new();
    let mut exe_filters = Vec::new();

    for target in targets {
        if let Ok(pid) = target.parse::<u32>() {
            pids.push(pid);
        } else {
            exe_filters.push(target.to_ascii_lowercase());
        }
    }

    if !exe_filters.is_empty() {
        for entry in snapshot_processes()? {
            let lower = entry.exe_name.to_ascii_lowercase();
            if exe_filters.contains(&lower) {
                pids.push(entry.pid);
            }
        }
    }

    pids.sort_unstable();
    pids.dedup();
    Ok(pids)
}

fn cmd_tame(
    targets: &[String],
    cpu_cap_pct: u8,
    idle_priority: bool,
    duration_secs: Option<u64>,
    dry_run: bool,
    json: bool,
) -> GuardResult<()> {
    let resolved_pids = resolve_target_pids(targets)?;
    let cap = (cpu_cap_pct > 0).then_some(cpu_cap_pct.min(100));
    let priority = if idle_priority {
        TamePriority::Idle
    } else {
        TamePriority::BelowNormal
    };

    if dry_run {
        let report = TameCliReport {
            dry_run: true,
            resolved_pids,
            outcomes: Vec::new(),
            restored_count: 0,
        };
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&report)
                    .map_err(std::io::Error::other)?
            );
        } else {
            println!(
                "[dry-run] resolved {} target PID(s): {:?}",
                report.resolved_pids.len(),
                report.resolved_pids
            );
        }
        return Ok(());
    }

    install_ctrl_handler()?;
    let policy = GuardPolicy::new(std::iter::empty::<&str>(), priority, cap);
    let mut controller = GuardController::new(policy);

    let mut outcomes = Vec::with_capacity(resolved_pids.len());
    for &pid in &resolved_pids {
        outcomes.push(controller.tame_pid(pid, true)?);
    }

    if controller.tracked_count() > 0 {
        let started = Instant::now();
        let deadline = duration_secs.map(|s| started + Duration::from_secs(s));
        if !json {
            match duration_secs {
                Some(s) => eprintln!(
                    "Tamed {} process(es); holding for {s}s (Ctrl+C to restore early)...",
                    controller.tracked_count()
                ),
                None => eprintln!(
                    "Tamed {} process(es); press Ctrl+C to restore...",
                    controller.tracked_count()
                ),
            }
        }
        while !stop_requested() {
            if let Some(end) = deadline {
                if Instant::now() >= end {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    let restored_count = controller.restore_all();
    let report = TameCliReport {
        dry_run: false,
        resolved_pids,
        outcomes,
        restored_count,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(std::io::Error::other)?
        );
    } else {
        for outcome in &report.outcomes {
            match outcome {
                TameOutcome::Tamed(rec) => println!(
                    "  [TAMED]   pid={:<6} exe={:<24} prio={} eco={} io={} page={} cpu_cap={:?}",
                    rec.pid,
                    rec.exe_name,
                    rec.priority_applied,
                    rec.eco_qos_applied,
                    rec.io_priority_applied,
                    rec.page_priority_applied,
                    rec.cpu_cap_pct
                ),
                TameOutcome::Skipped {
                    pid,
                    exe_name,
                    reason,
                } => println!(
                    "  [SKIPPED] pid={:<6} exe={:<24} reason={reason:?}",
                    pid,
                    exe_name.as_deref().unwrap_or("n/a")
                ),
            }
        }
        println!("Restored {} tracked process(es).", report.restored_count);
    }

    Ok(())
}

fn cmd_daemon(
    idle_restore_secs: u64,
    cpu_cap_pct: u8,
    idle_priority: bool,
    duration_secs: Option<u64>,
    json: bool,
) -> GuardResult<()> {
    let config = DaemonConfig {
        idle_restore_secs,
        cpu_cap_pct: (cpu_cap_pct > 0).then_some(cpu_cap_pct.min(100)),
        priority: if idle_priority {
            TamePriority::Idle
        } else {
            TamePriority::BelowNormal
        },
        duration_secs,
        poll_interval_ms: 500,
    };

    if !json {
        let activity = query_user_activity()?;
        eprintln!(
            "win-guard daemon starting (idle_restore={}s, cpu_cap={:?}%, current_idle={}ms, state={:?}; Ctrl+C to restore & exit)...",
            config.idle_restore_secs,
            config.cpu_cap_pct,
            activity.idle_ms,
            activity.notification_state
        );
    }

    let summary = run_daemon(&config)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary)
                .map_err(std::io::Error::other)?
        );
    } else {
        println!(
            "win-guard daemon stopped cleanly: backend={:?}, elapsed={}ms, tamed_events={}, idle_restores={}, final_restored={}",
            summary.backend,
            summary.elapsed_ms,
            summary.total_tamed_events,
            summary.idle_restores,
            summary.final_restored_pids
        );
    }
    Ok(())
}

fn cmd_bench(duration_ms: u64, cpu_cap_pct: u8, json: bool) -> GuardResult<()> {
    let report = run_bench(duration_ms, cpu_cap_pct)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(std::io::Error::other)?
        );
    } else {
        println!("win-guard bench ({} ms, cap {}%)", report.duration_ms, report.cpu_cap_pct);
        println!("  Tame apply latency : {} us", report.tame_apply_us);
        println!("  Restore latency    : {} us", report.restore_us);
        println!(
            "  Verified controls  : priority={}, io={}, page={}, job_cpu_cap={}",
            report.priority_verified,
            report.io_priority_verified,
            report.page_priority_verified,
            report.cpu_cap_applied
        );
        println!(
            "  Child CPU time     : normal={} us vs tamed={} us",
            report.normal_cpu_time_us, report.tamed_cpu_time_us
        );
        println!("  Full restore match : {}", report.full_restore_verified);
    }
    Ok(())
}
