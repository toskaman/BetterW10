use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use win_task_opt::{apply_tasks, audit_tasks, restore_tasks};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const DEFAULT_BACKUP_FILE: &str = "win-task-opt-backup.json";

#[derive(Debug, Parser)]
#[command(
    name = "win-task-opt",
    version,
    about = "Reversible Windows 10 scheduled task telemetry, updater & NGEN optimizer"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect curated non-critical scheduled tasks without modifying anything.
    Audit {
        /// Include `.NET Framework NGEN*` tasks in the catalog scan.
        #[arg(long)]
        include_ngen: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Disable matched enabled scheduled tasks (dry-run by default unless --apply is passed).
    Apply {
        /// Actually disable tasks (default is dry-run preview).
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        /// Explicitly preview changes without modifying Task Scheduler.
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Path to the JSON backup manifest used for reversible restore.
        #[arg(long, default_value = DEFAULT_BACKUP_FILE)]
        backup: PathBuf,
        /// Include `.NET Framework NGEN*` tasks.
        #[arg(long)]
        include_ngen: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Restore tasks that were enabled before `apply` using the JSON backup manifest.
    Restore {
        /// Actually re-enable previously enabled tasks (default is dry-run preview).
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        /// Explicitly preview restore without modifying Task Scheduler.
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Path to the JSON backup manifest created by `apply`.
        #[arg(long, default_value = DEFAULT_BACKUP_FILE)]
        backup: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Command::Audit { include_ngen, json } => run_audit(include_ngen, json),
        Command::Apply {
            apply,
            dry_run: _,
            backup,
            include_ngen,
            json,
        } => run_apply(apply, &backup, include_ngen, json),
        Command::Restore {
            apply,
            dry_run: _,
            backup,
            json,
        } => run_restore(apply, &backup, json),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("win-task-opt error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_audit(include_ngen: bool, json: bool) -> Result<(), win_task_opt::TaskOptError> {
    let report = audit_tasks(include_ngen)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!(
        "Scanned {} scheduled tasks | matched: {} (enabled: {}, already disabled: {})",
        report.scanned_tasks,
        report.matched_tasks,
        report.enabled_candidates,
        report.already_disabled
    );
    for task in &report.tasks {
        let flag = if task.enabled { "ENABLED" } else { "DISABLED" };
        println!(
            "  [{flag:<8}] [{:<11}] {} ({})",
            task.category, task.path, task.state
        );
    }
    Ok(())
}

fn run_apply(
    apply: bool,
    backup: &std::path::Path,
    include_ngen: bool,
    json: bool,
) -> Result<(), win_task_opt::TaskOptError> {
    let report = apply_tasks(apply, backup, include_ngen)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let mode = if report.dry_run { "DRY-RUN" } else { "APPLIED" };
    println!(
        "[{mode}] disable: {} | skipped (already disabled): {} | failed: {} | backup: {}",
        report.disabled_count,
        report.skipped_already_disabled,
        report.failed_count,
        report.backup_path
    );
    for act in &report.actions {
        match &act.detail {
            Some(d) => println!("  [{}] {} -> {} ({d})", act.status, act.path, act.action),
            None => println!("  [{}] {} -> {}", act.status, act.path, act.action),
        }
    }
    Ok(())
}

fn run_restore(
    apply: bool,
    backup: &std::path::Path,
    json: bool,
) -> Result<(), win_task_opt::TaskOptError> {
    let report = restore_tasks(apply, backup)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let mode = if report.dry_run { "DRY-RUN" } else { "RESTORED" };
    println!(
        "[{mode}] re-enabled: {} | skipped (originally disabled): {} | already enabled: {} | protected: {} | failed: {}",
        report.reenabled_count,
        report.skipped_originally_disabled,
        report.skipped_already_enabled,
        report.skipped_protected,
        report.failed_count
    );
    for act in &report.actions {
        match &act.detail {
            Some(d) => println!("  [{}] {} -> {} ({d})", act.status, act.path, act.action),
            None => println!("  [{}] {} -> {}", act.status, act.path, act.action),
        }
    }
    Ok(())
}
