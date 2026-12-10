#![cfg(windows)]

use clap::{Parser, Subcommand, ValueEnum};
use mimalloc::MiMalloc;
use win_scheduler::{
    boost_or_restore_pid, collect_status, restore_throttled_processes, run_foreground_daemon,
    run_timer_jitter_bench, DaemonConfig, PriorityLevel, SafelistPolicy, SchedulerResult,
    TIMER_RES_HALF_MS_100NS,
};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-scheduler",
    version,
    about = "User-space Windows 10 foreground responsiveness, NT timer resolution & EcoQoS controller"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPriority {
    High,
    AboveNormal,
    Normal,
    BelowNormal,
}

impl From<CliPriority> for PriorityLevel {
    fn from(value: CliPriority) -> Self {
        match value {
            CliPriority::High => PriorityLevel::High,
            CliPriority::AboveNormal => PriorityLevel::AboveNormal,
            CliPriority::Normal => PriorityLevel::Normal,
            CliPriority::BelowNormal => PriorityLevel::BelowNormal,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show current NT timer resolution caps/actual and foreground window/PID state
    Status {
        #[arg(long)]
        json: bool,
    },

    /// Measure 1ms timer wakeup jitter at current vs 0.5ms TimerResolutionGuard (non-persistent)
    Bench {
        #[arg(long, default_value_t = 500)]
        duration_ms: u64,

        #[arg(long)]
        json: bool,
    },

    /// Boost (unthrottle + priority) or restore a specific PID (enforces critical OS blocklist)
    Boost {
        /// Target process ID
        pid: u32,

        #[arg(long, value_enum, default_value_t = CliPriority::High)]
        priority: CliPriority,

        /// Restore SystemDefault power throttling and NORMAL_PRIORITY_CLASS
        #[arg(long)]
        restore: bool,

        /// Optional comma-separated protected exe names explicitly approved by user
        #[arg(long, value_delimiter = ',')]
        allow_exes: Vec<String>,

        #[arg(long)]
        json: bool,
    },

    /// Run foreground-tracking SetWinEventHook daemon (Ctrl+C or --duration-secs restores all)
    Daemon {
        /// Desired NT timer resolution in 100-ns units (5000 = 0.5 ms)
        #[arg(long, default_value_t = TIMER_RES_HALF_MS_100NS)]
        timer_100ns: u32,

        /// Desired NT timer resolution in microseconds (overrides --timer-100ns when provided)
        #[arg(long)]
        timer_us: Option<u32>,

        /// Comma-separated executable names to boost when in foreground (empty = all safe apps)
        #[arg(long, value_delimiter = ',')]
        boost_exes: Vec<String>,

        /// Apply EcoQoS + BELOW_NORMAL priority throttling to eligible non-exempt background processes
        #[arg(long)]
        throttle_bg: bool,

        /// Opt-in: also demote I/O and Memory/Page priorities to VeryLow when throttling background processes
        #[arg(long)]
        aggressive_io_mem: bool,

        #[arg(long, value_enum, default_value_t = CliPriority::High)]
        priority: CliPriority,

        /// Comma-separated protected exe names explicitly approved by user
        #[arg(long, value_delimiter = ',')]
        allow_exes: Vec<String>,

        /// Optional finite run duration in seconds (for safe testing)
        #[arg(long)]
        duration_secs: Option<u64>,

        #[arg(long)]
        json: bool,
    },

    /// Restore Normal CPU/I/O/Memory priorities and SystemDefault EcoQoS on user processes stuck in BelowNormal/Idle
    RestoreProcs {
        /// Comma-separated protected exe names explicitly approved by user
        #[arg(long, value_delimiter = ',')]
        allow_exes: Vec<String>,

        /// Report affected processes without modifying them
        #[arg(long)]
        dry_run: bool,

        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let res = run(cli);
    if let Err(err) = res {
        eprintln!("win-scheduler error: {err}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> SchedulerResult<()> {
    match cli.command {
        Commands::Status { json } => {
            let status = collect_status()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status)
                        .map_err(|e| win_scheduler::SchedulerError::InvalidArgument(e.to_string()))?
                );
            } else {
                println!(
                    "NT Timer: current={} ({:.3} ms) | min={} ({:.3} ms) | max={} ({:.3} ms)",
                    status.timer.current_100ns,
                    status.timer.current_ms(),
                    status.timer.minimum_100ns,
                    status.timer.minimum_ms(),
                    status.timer.maximum_100ns,
                    status.timer.maximum_ms(),
                );
                if let Some(fg) = status.foreground {
                    println!(
                        "Foreground: hwnd=0x{:X} pid={} tid={} exe={} prio={} title={:?}",
                        fg.hwnd,
                        fg.pid,
                        fg.thread_id,
                        fg.process_name.as_deref().unwrap_or("<unknown>"),
                        fg.priority_label.as_deref().unwrap_or("<unknown>"),
                        fg.window_title,
                    );
                } else {
                    println!("Foreground: <none>");
                }
            }
        }
        Commands::Bench { duration_ms, json } => {
            let report = run_timer_jitter_bench(duration_ms)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| win_scheduler::SchedulerError::InvalidArgument(e.to_string()))?
                );
            } else {
                println!(
                    "Baseline (timer={} / {:.3} ms, n={}): p50={:.3} ms p95={:.3} ms p99={:.3} ms max={:.3} ms jitter_p95={:.3} ms",
                    report.baseline.timer_current_100ns,
                    f64::from(report.baseline.timer_current_100ns) / 10_000.0,
                    report.baseline.samples,
                    report.baseline.p50_ms,
                    report.baseline.p95_ms,
                    report.baseline.p99_ms,
                    report.baseline.max_ms,
                    report.baseline.jitter_p95_ms,
                );
                println!(
                    "High-Res (timer={} / {:.3} ms, n={}): p50={:.3} ms p95={:.3} ms p99={:.3} ms max={:.3} ms jitter_p95={:.3} ms",
                    report.high_res.timer_current_100ns,
                    f64::from(report.high_res.timer_current_100ns) / 10_000.0,
                    report.high_res.samples,
                    report.high_res.p50_ms,
                    report.high_res.p95_ms,
                    report.high_res.p99_ms,
                    report.high_res.max_ms,
                    report.high_res.jitter_p95_ms,
                );
                println!(
                    "Timer Restore: before={} -> during={} -> after={} (clean={})",
                    report.timer_before.current_100ns,
                    report.timer_during.current_100ns,
                    report.timer_after.current_100ns,
                    report.restored_cleanly,
                );
            }
        }
        Commands::Boost {
            pid,
            priority,
            restore,
            allow_exes,
            json,
        } => {
            let policy = SafelistPolicy::new(&allow_exes);
            let report = boost_or_restore_pid(pid, priority.into(), restore, &policy)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| win_scheduler::SchedulerError::InvalidArgument(e.to_string()))?
                );
            } else {
                println!(
                    "pid={} exe={} prev_prio={} applied_prio={} throttle={:?}",
                    report.pid,
                    report.exe_name.as_deref().unwrap_or("<unknown>"),
                    report.previous_priority.as_deref().unwrap_or("<unknown>"),
                    report.applied_priority,
                    report.throttle_mode,
                );
            }
        }
        Commands::Daemon {
            timer_100ns,
            timer_us,
            boost_exes,
            throttle_bg,
            aggressive_io_mem,
            priority,
            allow_exes,
            duration_secs,
            json,
        } => {
            let effective_100ns = timer_us.map_or(timer_100ns, |us| us.saturating_mul(10));
            let config = DaemonConfig {
                timer_100ns: effective_100ns,
                boost_exes,
                throttle_bg,
                aggressive_io_mem,
                foreground_priority: priority.into(),
                allow_exes,
                duration_secs,
            };
            let stats = run_foreground_daemon(&config)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&stats)
                        .map_err(|e| win_scheduler::SchedulerError::InvalidArgument(e.to_string()))?
                );
            } else {
                println!(
                    "Daemon exited cleanly: elapsed={} ms | events={} | boosts={} | bg_throttles={} | restored={}",
                    stats.elapsed_ms,
                    stats.events_processed,
                    stats.boosts_applied,
                    stats.bg_throttles_applied,
                    stats.restored_processes,
                );
            }
        }
        Commands::RestoreProcs {
            allow_exes,
            dry_run,
            json,
        } => {
            let policy = SafelistPolicy::new(&allow_exes);
            let report = restore_throttled_processes(&policy, dry_run)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| win_scheduler::SchedulerError::InvalidArgument(e.to_string()))?
                );
            } else {
                println!(
                    "Restore-procs ({}): scanned={} | restored={} | already_normal={} | skipped_os={} | skipped_ppl_or_denied={}",
                    if report.dry_run { "dry-run" } else { "applied" },
                    report.scanned_processes,
                    report.restored_count,
                    report.skipped_already_normal,
                    report.skipped_protected_or_os,
                    report.skipped_inaccessible_or_ppl,
                );
                for item in &report.restored {
                    println!(
                        "  pid={} exe={} prev_prio={} cpu={} ecoqos={} io={} mem={}",
                        item.pid,
                        item.exe_name,
                        item.previous_priority,
                        item.cpu_restored,
                        item.power_throttling_restored,
                        item.io_restored,
                        item.memory_restored,
                    );
                }
            }
        }
    }
    Ok(())
}
