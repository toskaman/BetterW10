#![cfg(windows)]

#[global_allocator]
static GLOBAL: win_safe::MiMalloc = win_safe::MiMalloc;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use win_explorer_fix::{
    apply_explorer_fix_in_scope, audit_explorer, default_backup_path, restore_from_manifest,
    scan_shares_with_timeouts, ApplyOptions, ExplorerBackupManifest, ProbePhase, RegistryScope,
    DEFAULT_DNS_TIMEOUT_MS, DEFAULT_TCP_TIMEOUT_MS,
};

#[derive(Debug, Parser)]
#[command(
    name = "win-explorer-fix",
    version,
    about = "Reversible Explorer FolderType/BagMRU/DWM-animation & dead-UNC ComDlg32 hang fixer"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Audit current HKCU Explorer FolderType, BagMRU Size, DWM & SPI animation state
    Audit {
        #[arg(long)]
        json: bool,
    },
    /// Scan Quick Access AutomaticDestinations, ComDlg32 MRU & WNet drives for unreachable UNC shares
    ScanShares {
        #[arg(long, default_value_t = DEFAULT_TCP_TIMEOUT_MS)]
        timeout_ms: u64,
        #[arg(long, default_value_t = DEFAULT_DNS_TIMEOUT_MS)]
        dns_timeout_ms: u64,
        #[arg(long)]
        json: bool,
    },
    /// Apply reversible HKCU FolderType=NotSpecified + BagMRU=20000 (dry-run unless --apply)
    Apply {
        #[arg(long)]
        snappy_ui: bool,
        #[arg(long)]
        backup: Option<PathBuf>,
        #[arg(long)]
        restart_explorer: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Restore exact pre-change HKCU & SPI animation state from a backup manifest
    Restore {
        backup: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Audit { json } => match audit_explorer() {
            Ok(rep) => {
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                } else {
                    println!(
                        "FolderType={:?} (ok={}) BagMRU={:?} (ok={}) MinAnimate={:?} Transparency={:?}",
                        rep.folder_type,
                        rep.folder_type_optimized,
                        rep.bagmru_size,
                        rep.bagmru_optimized,
                        rep.min_animate,
                        rep.enable_transparency,
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("win-explorer-fix audit error: {e}");
                ExitCode::FAILURE
            }
        },
        Command::ScanShares {
            timeout_ms,
            dns_timeout_ms,
            json,
        } => {
            let rep = scan_shares_with_timeouts(dns_timeout_ms, timeout_ms);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "files={} keys={} mapped_drives={} unc_shares={} dead_shares={} dns_timeout_ms={} tcp_timeout_ms={}",
                    rep.files_scanned,
                    rep.registry_keys_scanned,
                    rep.mapped_drives.len(),
                    rep.discovered_shares.len(),
                    rep.dead_share_count,
                    rep.dns_timeout_ms,
                    rep.probe_timeout_ms
                );
                for s in &rep.discovered_shares {
                    let status = match s.probe_phase {
                        ProbePhase::Ok => "OK",
                        ProbePhase::Dns => "DNS_FAIL",
                        ProbePhase::Tcp => "TCP_DEAD",
                    };
                    let err_suffix = s
                        .probe_error
                        .as_deref()
                        .map(|e| format!(" | err={e}"))
                        .unwrap_or_default();
                    println!(
                        "  {} [{} phase={}] {:.1}ms (dns={:.1}ms tcp={:.1}ms) ({}){}",
                        s.unc,
                        status,
                        s.probe_phase.as_str(),
                        s.probe_latency_ms,
                        s.dns_latency_ms,
                        s.tcp_latency_ms,
                        s.sources.first().map(String::as_str).unwrap_or(""),
                        err_suffix
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Command::Apply {
            snappy_ui,
            backup,
            restart_explorer,
            apply,
            dry_run,
            json,
        } => {
            let is_dry = dry_run || !apply;
            let opts = ApplyOptions {
                snappy_ui,
                dry_run: is_dry,
                restart_explorer: !is_dry && restart_explorer,
                apply_live_spi: snappy_ui && !is_dry,
                backup_path: Some(backup.unwrap_or_else(default_backup_path)),
            };
            match apply_explorer_fix_in_scope(&RegistryScope::hkcu(), &opts) {
                Ok(rep) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    } else {
                        println!(
                            "dry_run={} entries={} backup={:?}",
                            rep.dry_run,
                            rep.manifest.entries.len(),
                            rep.backup_written
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("win-explorer-fix apply error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Restore {
            backup,
            dry_run,
            json,
        } => {
            let manifest = match ExplorerBackupManifest::load_from_path(&backup) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("win-explorer-fix load backup error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match restore_from_manifest(&manifest, dry_run, manifest.previous_spi.is_some()) {
                Ok(rep) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    } else {
                        println!(
                            "dry_run={} restored={} deleted={} live_spi={}",
                            rep.dry_run,
                            rep.restored_values,
                            rep.deleted_values,
                            rep.live_spi_restored
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("win-explorer-fix restore error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
