#![cfg(windows)]

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use windows::Win32::Foundation::BOOL;
use windows::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
};
use win_mem::{
    query_memory_pressure, query_system_performance, IdleTrimPolicy, IdleTrimmer, MemError,
    PagefileGuard, StandbyPurgeController, StandbyPurgePolicy, SystemMemoryListCommand,
    WorkingSetGuard, DEFAULT_IDLE_TRIM_CYCLE_COOLDOWN,
};

static PROTECT_STOP_FLAG: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn protect_ctrl_handler(ctrl_type: u32) -> BOOL {
    if matches!(
        ctrl_type,
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT
    ) {
        PROTECT_STOP_FLAG.store(true, Ordering::SeqCst);
        return BOOL(1);
    }
    BOOL(0)
}

#[derive(Debug, Parser)]
#[command(
    name = "win-mem",
    version,
    about = "Pressure-gated Windows 10 Standby List, hard-fault & working-set guard"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Display live system physical, commit & hard-fault paging telemetry
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Conditionally purge Windows Standby List (surgical low-priority by default; --full-standby for class 4)
    Purge {
        /// Purge all standby priorities (SystemMemoryListCommand::PurgeStandbyList = 4)
        #[arg(long)]
        full_standby: bool,
        /// Legacy alias (default behavior is now low-priority surgical purge)
        #[arg(long, conflicts_with = "full_standby")]
        low_priority_only: bool,
        #[arg(long, default_value_t = 80)]
        threshold_pct: u32,
        #[arg(long, default_value_t = 1024)]
        threshold_mb: u64,
        /// Require at least <delta> PageReadCount hard-fault pages over a brief sample window
        #[arg(long)]
        min_hard_faults: Option<u32>,
        #[arg(long)]
        force: bool,
        /// Evaluate policy without calling NtSetSystemInformation
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Watch memory pressure periodically and purge only above threshold + cooldown (+ optional hard-fault gate)
    Watch {
        #[arg(long, default_value_t = 2000)]
        interval_ms: u64,
        #[arg(long, default_value_t = 80)]
        threshold_pct: u32,
        #[arg(long, default_value_t = 1024)]
        threshold_mb: u64,
        #[arg(long, default_value_t = 60)]
        cooldown_secs: u64,
        /// Purge all standby priorities (SystemMemoryListCommand::PurgeStandbyList = 4)
        #[arg(long)]
        full_standby: bool,
        /// Legacy alias (default behavior is now low-priority surgical purge)
        #[arg(long, conflicts_with = "full_standby")]
        low_priority_only: bool,
        /// Require at least <delta> PageReadCount hard-fault pages between ticks before purging
        #[arg(long)]
        min_hard_faults: Option<u32>,
        /// Also trim idle background non-PPL working sets when hard-fault paging is low
        #[arg(long)]
        trim_idle_ws: bool,
        /// Minimum working set (MiB) required before trimming a background process
        #[arg(long, default_value_t = 32)]
        trim_min_ws_mb: u64,
        /// Skip idle working-set trimming when tick PageReadCount delta exceeds this threshold
        #[arg(long, default_value_t = 200)]
        trim_max_hard_faults: u32,
        /// Maximum working-set MiB reclaimed per idle-trim cycle (0 disables the cap)
        #[arg(long, default_value_t = 512)]
        trim_max_mb: u64,
        /// Minimum cooldown in seconds between effective idle-trim cycles (>= 30s)
        #[arg(long, default_value_t = 30)]
        trim_cooldown_secs: u64,
        #[arg(long)]
        max_ticks: Option<u64>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Trim working sets of idle background non-PPL processes above a MiB threshold (hard-fault gated)
    TrimIdle {
        #[arg(long, default_value_t = 32)]
        min_ws_mb: u64,
        /// Skip trimming when system PageReadCount delta exceeds this threshold during sampling
        #[arg(long, default_value_t = 200)]
        max_hard_faults: u32,
        /// Maximum working-set MiB reclaimed in this invocation (0 disables the cap)
        #[arg(long, default_value_t = 512)]
        max_reclaim_mb: u64,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Audit, clamp, or restore Windows pagefile sizing via EnumPageFilesW and PagingFiles registry
    Pagefile {
        #[command(subcommand)]
        action: PagefileCommand,
    },
    /// Apply a capped hard minimum working-set guard to a non-PPL PID, auto-releasing on Ctrl+C or timeout
    Protect {
        pid: u32,
        #[arg(long, default_value_t = 2)]
        duration_secs: u64,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PagefileCommand {
    /// Inspect live pagefiles (EnumPageFilesW) and PagingFiles registry entries
    Audit {
        #[arg(long)]
        json: bool,
    },
    /// Clamp C:\pagefile.sys to <min-mb>..<max-mb> (dry-run by default unless --apply is passed)
    Apply {
        #[arg(long, default_value_t = 1024)]
        min_mb: u32,
        #[arg(long, default_value_t = 2048)]
        max_mb: u32,
        #[arg(long, default_value = "win-mem-pagefile-backup.json")]
        backup: PathBuf,
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Restore original PagingFiles registry value from JSON backup manifest
    Restore {
        #[arg(long, default_value = "win-mem-pagefile-backup.json")]
        backup: PathBuf,
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

fn format_mb(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn resolve_purge_command(full_standby: bool, _low_priority_only: bool) -> SystemMemoryListCommand {
    if full_standby {
        SystemMemoryListCommand::PurgeStandbyList
    } else {
        SystemMemoryListCommand::PurgeLowPriorityStandbyList
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Status { json } => match (query_memory_pressure(), query_system_performance()) {
            (Ok(snap), Ok(perf)) => {
                if json {
                    let payload = serde_json::json!({
                        "memory": snap,
                        "performance": perf,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload).unwrap_or_default()
                    );
                } else {
                    println!(
                        "load={}% avail={:.0}MB / {:.0}MB pagefile_avail={:.0}MB / {:.0}MB page_reads={} page_read_ios={}",
                        snap.memory_load_pct,
                        format_mb(snap.avail_phys_bytes),
                        format_mb(snap.total_phys_bytes),
                        format_mb(snap.avail_pagefile_bytes),
                        format_mb(snap.total_pagefile_bytes),
                        perf.page_read_count,
                        perf.page_read_io_count,
                    );
                }
                ExitCode::SUCCESS
            }
            (Err(err), _) | (_, Err(err)) => {
                eprintln!("win-mem status error: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Purge {
            full_standby,
            low_priority_only,
            threshold_pct,
            threshold_mb,
            min_hard_faults,
            force,
            dry_run,
            json,
        } => {
            let cmd = resolve_purge_command(full_standby, low_priority_only);
            let policy = StandbyPurgePolicy {
                trigger_memory_load_pct: threshold_pct,
                trigger_avail_phys_bytes: threshold_mb.saturating_mul(1024 * 1024),
                min_cooldown: Duration::from_secs(0),
                command: cmd,
                dry_run,
            };
            let mut ctrl = StandbyPurgeController::new(policy).with_min_hard_faults(min_hard_faults);
            if min_hard_faults.is_some() && !force {
                if let Ok(base) = query_system_performance() {
                    ctrl.seed_performance_baseline(base);
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
            match ctrl.poll_and_purge_if_needed(force) {
                Ok(out) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                    } else {
                        println!(
                            "purged={} dry_run={} under_pressure={} fault_gated={} load={}% avail={:.0}MB->{:.0}MB",
                            out.purged,
                            out.dry_run,
                            out.under_pressure,
                            out.hard_fault_gated,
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
            full_standby,
            low_priority_only,
            min_hard_faults,
            trim_idle_ws,
            trim_min_ws_mb,
            trim_max_hard_faults,
            trim_max_mb,
            trim_cooldown_secs,
            max_ticks,
            dry_run,
            json,
        } => {
            let cmd = resolve_purge_command(full_standby, low_priority_only);
            let policy = StandbyPurgePolicy {
                trigger_memory_load_pct: threshold_pct,
                trigger_avail_phys_bytes: threshold_mb.saturating_mul(1024 * 1024),
                min_cooldown: Duration::from_secs(cooldown_secs),
                command: cmd,
                dry_run,
            };
            let mut ctrl = StandbyPurgeController::new(policy).with_min_hard_faults(min_hard_faults);
            let trim_cycle_cooldown =
                Duration::from_secs(trim_cooldown_secs).max(DEFAULT_IDLE_TRIM_CYCLE_COOLDOWN);
            let mut idle_trimmer = trim_idle_ws.then(|| {
                IdleTrimmer::new(IdleTrimPolicy {
                    min_ws_bytes: trim_min_ws_mb.saturating_mul(1024 * 1024),
                    max_hard_fault_delta: trim_max_hard_faults,
                    dry_run,
                })
                .with_max_bytes_per_call(trim_max_mb.saturating_mul(1024 * 1024))
                .with_cycle_cooldown(trim_cycle_cooldown)
            });
            if min_hard_faults.is_some() || idle_trimmer.is_some() {
                if let Ok(base) = query_system_performance() {
                    if min_hard_faults.is_some() {
                        ctrl.seed_performance_baseline(base);
                    }
                    if let Some(trimmer) = idle_trimmer.as_mut() {
                        trimmer.seed_performance_baseline(base);
                    }
                }
            }
            if let Some(trimmer) = idle_trimmer.as_mut() {
                trimmer.seed_cpu_baseline();
            }
            let idle_trim_interval = trim_cycle_cooldown;
            let mut last_idle_trim = Some(Instant::now());
            let mut prev_trim_fault_gated = false;
            let mut ticks = 0u64;
            loop {
                match ctrl.poll_and_purge_if_needed(false) {
                    Ok(out) => {
                        let trim_out = idle_trimmer.as_mut().and_then(|t| {
                            if last_idle_trim
                                .is_none_or(|prev| prev.elapsed() >= idle_trim_interval)
                            {
                                let res = t.trim_if_safe().ok();
                                last_idle_trim = Some(Instant::now());
                                res
                            } else {
                                None
                            }
                        });
                        if json {
                            if let Some(trim) = trim_out {
                                let payload = serde_json::json!({
                                    "standby": out,
                                    "idle_trim": trim,
                                });
                                println!("{}", serde_json::to_string(&payload).unwrap_or_default());
                            } else {
                                println!("{}", serde_json::to_string(&out).unwrap_or_default());
                            }
                        } else {
                            if out.purged || (out.dry_run && out.under_pressure) {
                                println!(
                                    "[tick {ticks}] purged={} dry_run={} fault_gated={} load={}% avail={:.0}MB",
                                    out.purged,
                                    out.dry_run,
                                    out.hard_fault_gated,
                                    out.before.memory_load_pct,
                                    format_mb(out.after.avail_phys_bytes),
                                );
                            }
                            if let Some(trim) = trim_out {
                                let fault_gate_entered =
                                    trim.hard_fault_gated && !prev_trim_fault_gated;
                                prev_trim_fault_gated = trim.hard_fault_gated;
                                if trim.trimmed_count > 0 || fault_gate_entered {
                                    println!(
                                        "[tick {ticks}] idle_trim dry_run={} fault_gated={} trimmed={} reclaimed={:.1}MB",
                                        trim.dry_run,
                                        trim.hard_fault_gated,
                                        trim.trimmed_count,
                                        format_mb(trim.bytes_reclaimed),
                                    );
                                }
                            }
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
        Command::TrimIdle {
            min_ws_mb,
            max_hard_faults,
            max_reclaim_mb,
            dry_run,
            json,
        } => {
            let mut trimmer = IdleTrimmer::new(IdleTrimPolicy {
                min_ws_bytes: min_ws_mb.saturating_mul(1024 * 1024),
                max_hard_fault_delta: max_hard_faults,
                dry_run,
            })
            .with_max_bytes_per_call(max_reclaim_mb.saturating_mul(1024 * 1024))
            .with_max_idle_cpu_delta(Duration::from_millis(15));
            trimmer.seed_cpu_baseline();
            if let Ok(base) = query_system_performance() {
                trimmer.seed_performance_baseline(base);
            }
            std::thread::sleep(Duration::from_millis(1000));
            match trimmer.trim_if_safe() {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "dry_run={} fault_gated={} scanned={} trimmed={} candidates={} reclaimed={:.1}MB skipped_protected={} skipped_small={} failed={}",
                            report.dry_run,
                            report.hard_fault_gated,
                            report.scanned_pids,
                            report.trimmed_count,
                            report.candidates.len(),
                            format_mb(report.bytes_reclaimed),
                            report.skipped_protected,
                            report.skipped_below_threshold,
                            report.failed_count,
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("win-mem trim-idle error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Pagefile { action } => match action {
            PagefileCommand::Audit { json } => match PagefileGuard::audit() {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                    } else {
                        println!("PagingFiles (registry): {:?}", report.paging_files_reg);
                        println!(
                            "ExistingPageFiles (registry): {:?}",
                            report.existing_page_files_reg
                        );
                        for pf in &report.live_pagefiles {
                            println!(
                                "  live {} | total={:.0}MB in_use={:.0}MB peak={:.0}MB",
                                pf.path,
                                format_mb(pf.total_bytes),
                                format_mb(pf.in_use_bytes),
                                format_mb(pf.peak_bytes),
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("win-mem pagefile audit error: {err}");
                    ExitCode::FAILURE
                }
            },
            PagefileCommand::Apply {
                min_mb,
                max_mb,
                backup,
                apply,
                dry_run: _,
                json,
            } => match PagefileGuard::apply(min_mb, max_mb, &backup, apply) {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                    } else {
                        let mode = if report.dry_run { "DRY-RUN" } else { "APPLIED" };
                        println!(
                            "[{mode}] PagingFiles {:?} -> {:?} | backup={} | reboot_required={}",
                            report.previous_paging_files,
                            report.target_paging_files,
                            report.backup_path,
                            report.reboot_required,
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("win-mem pagefile apply error: {err}");
                    ExitCode::FAILURE
                }
            },
            PagefileCommand::Restore {
                backup,
                apply,
                dry_run: _,
                json,
            } => match PagefileGuard::restore(&backup, apply) {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                    } else {
                        let mode = if report.dry_run { "DRY-RUN" } else { "RESTORED" };
                        println!(
                            "[{mode}] PagingFiles -> {:?} | backup={} | reboot_required={}",
                            report.restored_paging_files,
                            report.backup_path,
                            report.reboot_required,
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("win-mem pagefile restore error: {err}");
                    ExitCode::FAILURE
                }
            },
        },
        Command::Protect {
            pid,
            duration_secs,
            dry_run,
            json,
        } => {
            PROTECT_STOP_FLAG.store(false, Ordering::SeqCst);
            // SAFETY: `protect_ctrl_handler` matches `PHANDLER_ROUTINE` ABI and only updates an `AtomicBool`.
            let _ = unsafe { SetConsoleCtrlHandler(Some(protect_ctrl_handler), true) };

            let mut guard = match WorkingSetGuard::acquire(pid, dry_run) {
                Ok(g) => g,
                Err(MemError::PrivilegeNotHeld) => {
                    eprintln!("win-mem protect requires quota privileges for PID {pid} (use --dry-run to inspect)");
                    return ExitCode::from(5);
                }
                Err(err) => {
                    eprintln!("win-mem protect error: {err}");
                    return ExitCode::FAILURE;
                }
            };

            let snap = *guard.snapshot();
            if !dry_run && duration_secs > 0 {
                let deadline = Instant::now() + Duration::from_secs(duration_secs);
                while Instant::now() < deadline && !PROTECT_STOP_FLAG.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            let interrupted = PROTECT_STOP_FLAG.load(Ordering::SeqCst);
            let release_err = guard.release().err();

            if json {
                let payload = serde_json::json!({
                    "guard": snap,
                    "duration_secs": duration_secs,
                    "interrupted": interrupted,
                    "released": release_err.is_none(),
                    "release_error": release_err.as_ref().map(|e| e.to_string()),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!(
                    "pid={} dry_run={} current_ws={:.1}MB capped_min={:.1}MB duration={}s interrupted={} released={}",
                    snap.pid,
                    snap.dry_run,
                    format_mb(snap.current_ws_bytes),
                    format_mb(snap.capped_min_ws_bytes as u64),
                    duration_secs,
                    interrupted,
                    release_err.is_none(),
                );
            }

            if let Some(err) = release_err {
                eprintln!("win-mem protect release error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}
