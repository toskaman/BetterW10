#![cfg(windows)]

#[global_allocator]
static GLOBAL: win_safe::MiMalloc = win_safe::MiMalloc;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use win_svc_opt::{
    apply_service_optimizations, audit_services, restore_service_optimizations, SvcOptResult,
};

#[derive(Debug, Parser)]
#[command(
    name = "win-svc-opt",
    version,
    about = "Reversible Windows 10 non-critical telemetry & bloat service optimizer"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Audit curated non-critical Windows 10 services (read-only)
    Audit {
        #[arg(long)]
        include_sysmain: bool,
        #[arg(long)]
        include_search: bool,
        #[arg(long)]
        json: bool,
    },
    /// Backup and apply reversible service start-type optimizations (dry-run unless --apply)
    Apply {
        #[arg(long, default_value = "backup-svc-opt.json")]
        backup: PathBuf,
        #[arg(long)]
        include_sysmain: bool,
        #[arg(long)]
        include_search: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Restore original service start types from a backup manifest (dry-run unless --apply)
    Restore {
        #[arg(long, default_value = "backup-svc-opt.json")]
        backup: PathBuf,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

fn run(cli: Cli) -> SvcOptResult<()> {
    match cli.cmd {
        Command::Audit {
            include_sysmain,
            include_search,
            json,
        } => {
            let report = audit_services(include_sysmain, include_search)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "scanned={} present={} actionable={}",
                    report.scanned, report.present, report.actionable
                );
                for item in &report.items {
                    if !item.exists {
                        continue;
                    }
                    let flag = if item.needs_change { "ACTIONABLE" } else { "OK" };
                    println!(
                        "  [{}] {:<18} start={} running={} -> target={} ({})",
                        flag,
                        item.name,
                        item.current_start_label,
                        item.running,
                        item.target_start_label,
                        item.category
                    );
                }
            }
        }
        Command::Apply {
            backup,
            include_sysmain,
            include_search,
            apply,
            dry_run,
            json,
        } => {
            let effective_dry_run = dry_run || !apply;
            let report = apply_service_optimizations(
                effective_dry_run,
                &backup,
                include_sysmain,
                include_search,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "dry_run={} changed={} skipped={} backup={:?}",
                    report.dry_run, report.changed, report.skipped, report.backup_path
                );
            }
        }
        Command::Restore {
            backup,
            apply,
            dry_run,
            json,
        } => {
            let effective_dry_run = dry_run || !apply;
            let report = restore_service_optimizations(effective_dry_run, &backup)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "dry_run={} restored={} backup={:?}",
                    report.dry_run, report.changed, report.backup_path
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
            eprintln!("win-svc-opt error: {err}");
            ExitCode::FAILURE
        }
    }
}
