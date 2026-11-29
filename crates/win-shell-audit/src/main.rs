#![cfg(windows)]

//! CLI entry point for `win-shell-audit`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use mimalloc::MiMalloc;
use win_shell_audit::{
    audit_defender_exclusions, disable_shell_extension, disable_startup_entry,
    restore_from_backup, scan_context_menu_handlers, scan_startup, DefenderAuditReport,
    DisableOutcome, HandlerClassification, RegistryHive, RestoreOutcome, ShellScanReport,
    StartupReport, StartupState, DEFAULT_BACKUP_FILE,
};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-shell-audit",
    version,
    about = "Read-only-by-default & 100% reversible Windows 10 shell, startup, and Defender exclusion auditor"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan Explorer ContextMenuHandlers and Shell Extensions\Blocked
    Scan {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Scan Run/RunOnce, StartupApproved, third-party auto-start services, and scheduled tasks
    Startup {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Audit Windows Defender exclusions (read-only) and suggest dev-folder commands
    Defender {
        /// Developer folders (repos, target/, .cargo/) to check against Defender exclusions
        #[arg(long, num_args = 1..)]
        dev_paths: Vec<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Disable a shell extension CLSID via Shell Extensions\Blocked (dry-run unless --apply)
    Disable(DisableArgs),
    /// Disable a Run startup entry via Explorer\StartupApproved\Run (dry-run unless --apply)
    DisableStartup(DisableStartupArgs),
    /// Restore registry entries exactly from a backup manifest (dry-run unless --apply)
    Restore(RestoreArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum HiveArg {
    Hkcu,
    Hklm,
}

impl From<HiveArg> for RegistryHive {
    fn from(value: HiveArg) -> Self {
        match value {
            HiveArg::Hkcu => Self::Hkcu,
            HiveArg::Hklm => Self::Hklm,
        }
    }
}

#[derive(Debug, Args)]
struct DisableArgs {
    /// Target CLSID (e.g. {B41DB860-64E4-11D2-9906-E49FADC173CA})
    clsid: String,

    /// Target registry hive (HKCU works without elevation; HKLM affects all users)
    #[arg(long, value_enum, default_value_t = HiveArg::Hkcu)]
    hive: HiveArg,

    /// Optional label stored in Shell Extensions\Blocked
    #[arg(long)]
    reason: Option<String>,

    /// Path to the reversible JSON backup manifest
    #[arg(long, default_value = DEFAULT_BACKUP_FILE)]
    backup: PathBuf,

    /// Preview planned registry writes without modifying the system (default)
    #[arg(long, conflicts_with = "apply")]
    dry_run: bool,

    /// Apply changes after writing the backup manifest
    #[arg(long, conflicts_with = "dry_run")]
    apply: bool,

    /// Emit machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DisableStartupArgs {
    /// Value name under Software\Microsoft\Windows\CurrentVersion\Run
    name: String,

    /// Target registry hive
    #[arg(long, value_enum, default_value_t = HiveArg::Hkcu)]
    hive: HiveArg,

    /// Path to the reversible JSON backup manifest
    #[arg(long, default_value = DEFAULT_BACKUP_FILE)]
    backup: PathBuf,

    /// Preview planned registry writes without modifying the system (default)
    #[arg(long, conflicts_with = "apply")]
    dry_run: bool,

    /// Apply changes after writing the backup manifest
    #[arg(long, conflicts_with = "dry_run")]
    apply: bool,

    /// Emit machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RestoreArgs {
    /// Backup manifest JSON file created before applying changes
    backup_file: PathBuf,

    /// Preview planned registry restoration without modifying the system (default)
    #[arg(long, conflicts_with = "apply")]
    dry_run: bool,

    /// Apply exact restoration from the backup manifest
    #[arg(long, conflicts_with = "dry_run")]
    apply: bool,

    /// Emit machine-readable JSON
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Scan { json } => {
            let report = scan_context_menu_handlers()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_shell_report(&report);
            }
        }
        Commands::Startup { json } => {
            let report = scan_startup()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_startup_report(&report);
            }
        }
        Commands::Defender { dev_paths, json } => {
            let report = audit_defender_exclusions(&dev_paths);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_defender_report(&report);
            }
        }
        Commands::Disable(args) => {
            let apply = args.apply && !args.dry_run;
            let outcome = disable_shell_extension(
                &args.clsid,
                args.hive.into(),
                args.reason.as_deref(),
                &args.backup,
                apply,
            )?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                print_disable_outcome(&outcome);
            }
        }
        Commands::DisableStartup(args) => {
            let apply = args.apply && !args.dry_run;
            let outcome =
                disable_startup_entry(&args.name, args.hive.into(), &args.backup, apply)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                print_disable_outcome(&outcome);
            }
        }
        Commands::Restore(args) => {
            let apply = args.apply && !args.dry_run;
            let outcome = restore_from_backup(&args.backup_file, apply)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                print_restore_outcome(&outcome);
            }
        }
    }
    Ok(())
}

fn print_shell_report(report: &ShellScanReport) {
    println!(
        "Shell ContextMenuHandlers: {} total | {} blocked | {} inbox | {} bloat/slow | {} third-party",
        report.summary.total_handlers,
        report.summary.blocked_handlers,
        report.summary.microsoft_inbox,
        report.summary.known_slow_or_bloat,
        report.summary.third_party_unknown
    );
    for h in &report.handlers {
        let cls = match h.classification {
            HandlerClassification::MicrosoftInbox => "INBOX",
            HandlerClassification::KnownSlowOrBloat => "BLOAT",
            HandlerClassification::ThirdPartyUnknown => "3RD  ",
        };
        let blocked = if h.blocked_in_hkcu || h.blocked_in_hklm {
            " [BLOCKED]"
        } else {
            ""
        };
        println!(
            "  [{cls}]{blocked} {} | {} | {} | {}",
            h.scope,
            h.handler_name,
            h.clsid.as_deref().unwrap_or("<no-clsid>"),
            h.expanded_dll_path
                .as_deref()
                .or(h.clsid_name.as_deref())
                .unwrap_or("<unresolved>")
        );
    }
}

fn print_startup_report(report: &StartupReport) {
    println!(
        "Startup Run*: {} total ({} enabled, {} disabled, {} bloat/slow) | {} 3rd-party auto services | {} 3rd-party tasks",
        report.summary.total_run_entries,
        report.summary.enabled_run_entries,
        report.summary.disabled_run_entries,
        report.summary.known_slow_or_bloat,
        report.summary.third_party_auto_services,
        report.summary.third_party_scheduled_tasks
    );
    for e in &report.entries {
        let st = match e.state {
            StartupState::EnabledDefault => "ENABLED(default)",
            StartupState::Enabled => "ENABLED",
            StartupState::Disabled => "DISABLED",
            StartupState::Unknown(_) => "UNKNOWN",
        };
        println!(
            "  [{st}] {}\\{} -> {} = {}",
            e.hive, e.source_key, e.name, e.command
        );
    }
}

fn print_defender_report(report: &DefenderAuditReport) {
    println!("Defender Exclusion Sources (read-only):");
    for src in &report.sources {
        println!(
            "  - {}: {} ({} paths)",
            src.source,
            src.status,
            src.paths.len()
        );
    }
    println!(
        "Active exclusions ({}), covered dev paths ({}), missing dev paths ({}):",
        report.active_exclusions.len(),
        report.already_covered_paths.len(),
        report.missing_dev_paths.len()
    );
    for p in &report.missing_dev_paths {
        println!("  [MISSING] {p}");
    }
    if let Some(cmd) = &report.powershell_add_command {
        println!("\nSuggested PowerShell command (run in elevated terminal):\n  {cmd}");
    }
    if let Some(elev) = &report.elevated_powershell_command {
        println!("\nExplicit UAC prompt command:\n  {elev}");
    }
}

fn print_disable_outcome(outcome: &DisableOutcome) {
    let mode = if outcome.applied { "APPLIED" } else { "DRY-RUN" };
    println!(
        "[{mode}] {}\\{} :: {} (already_in_target_state={})",
        outcome.entry.hive,
        outcome.entry.key_path,
        outcome.entry.value_name,
        outcome.already_in_target_state
    );
    if outcome.applied {
        println!("  Backup written: {}", outcome.backup_file.display());
    } else {
        println!(
            "  Re-run with --apply to write backup '{}' and update registry.",
            outcome.backup_file.display()
        );
    }
}

fn print_restore_outcome(outcome: &RestoreOutcome) {
    let mode = if outcome.applied { "APPLIED" } else { "DRY-RUN" };
    println!(
        "[{mode}] Restore from {} ({} operations):",
        outcome.backup_file.display(),
        outcome.actions.len()
    );
    for a in &outcome.actions {
        println!("  - {}\\{} :: {}", a.hive, a.key_path, a.action);
    }
    if !outcome.applied {
        println!("  Re-run with --apply to execute restoration.");
    }
}
