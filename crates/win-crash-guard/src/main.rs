#![cfg(windows)]

#[global_allocator]
static GLOBAL: win_safe::MiMalloc = win_safe::MiMalloc;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use win_crash_guard::{
    apply_wer_local_dumps, reap_etw_sessions, restore_wer_local_dumps, run_audit, CrashGuardResult,
};

#[derive(Debug, Parser)]
#[command(
    name = "win-crash-guard",
    version,
    about = "Windows 10 WER LocalDumps guard, crash-loop EventLog auditor, and orphan ETW session reaper"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Audit recent crash events, WER LocalDumps config, and active ETW sessions
    Audit {
        #[arg(long, default_value_t = 24)]
        hours: u32,
        #[arg(long)]
        json: bool,
    },
    /// Cap WER LocalDumps (DumpCount <= 2, DumpType = 1 mini-dump) with JSON backup
    WerApply {
        #[arg(long, default_value_t = 2)]
        dump_count: u32,
        #[arg(long, default_value_t = 1)]
        dump_type: u32,
        #[arg(long, default_value = "backup-wer.json")]
        backup: PathBuf,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Restore WER LocalDumps configuration from JSON backup
    WerRestore {
        #[arg(long, default_value = "backup-wer.json")]
        backup: PathBuf,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Safely stop stale non-system ETW sessions matching prefix
    ReapEtw {
        #[arg(long, default_value = "BetterW10-")]
        prefix: String,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

fn run(cli: Cli) -> CrashGuardResult<()> {
    match cli.cmd {
        Command::Audit { hours, json } => {
            let rep = run_audit(hours)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "hours={} scanned_events={} crash_culprits={} etw_sessions={} wer_key_exists={} dump_count={:?}",
                    rep.hours_window,
                    rep.crash_events_scanned,
                    rep.crash_culprits.len(),
                    rep.active_etw_sessions.len(),
                    rep.wer_local_dumps.key_exists,
                    rep.wer_local_dumps.dump_count
                );
                for c in rep.crash_culprits.iter().take(10) {
                    println!("  [{}] id={} count={} exe={}", c.source, c.event_id, c.count, c.executable);
                }
            }
        }
        Command::WerApply {
            dump_count,
            dump_type,
            backup,
            apply,
            dry_run,
            json,
        } => {
            let rep = apply_wer_local_dumps(dump_count, dump_type, &backup, dry_run || !apply)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "dry_run={} dump_count={} dump_type={} backup={:?}",
                    rep.dry_run, rep.applied_dump_count, rep.applied_dump_type, rep.backup_path
                );
            }
        }
        Command::WerRestore {
            backup,
            apply,
            dry_run,
            json,
        } => {
            let rep = restore_wer_local_dumps(&backup, dry_run || !apply)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("dry_run={} restored_from={:?}", rep.dry_run, rep.backup_path);
            }
        }
        Command::ReapEtw {
            prefix,
            apply,
            dry_run,
            json,
        } => {
            let rep = reap_etw_sessions(&prefix, dry_run || !apply)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "dry_run={} prefix={} matched={} stopped={} skipped_protected={}",
                    rep.dry_run,
                    rep.prefix,
                    rep.matched_sessions.len(),
                    rep.stopped_sessions.len(),
                    rep.skipped_protected.len()
                );
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("win-crash-guard error: {err}");
            ExitCode::FAILURE
        }
    }
}
