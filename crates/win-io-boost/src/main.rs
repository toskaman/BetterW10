//! CLI entry point for `win-io-boost`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use win_io_boost::{
    apply_ntfs_tuning, inspect_or_create_dev_vhdx, probe_projected_fs, restore_ntfs_tuning,
    run_full_io_audit, IoBoostError, NtfsTuningTargets,
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-io-boost",
    about = "NTFS geometry auditor, filesystem policy tuner, ProjFS prober, and dev VHDX tool"
)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Audit NTFS volume geometry, HKLM filesystem policies, and ProjFS runtime.
    Audit {
        /// Drive letter to inspect (default: C).
        #[arg(long, default_value_t = 'C')]
        drive: char,
    },
    /// Preview or apply recommended NTFS registry optimizations (dry-run by default).
    Apply {
        /// Path to write the original DWORD backup manifest before mutating HKLM.
        #[arg(long, default_value = "backup-io.json")]
        backup: PathBuf,
        /// Commit changes to HKLM (requires Administrator privileges).
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        /// Preview planned changes without modifying the registry (default).
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
    },
    /// Restore NTFS registry values from a previously saved JSON backup manifest.
    Restore {
        /// Path to the backup JSON manifest.
        backup_path: PathBuf,
        /// Preview restore actions without modifying the registry.
        #[arg(long)]
        dry_run: bool,
    },
    /// Dynamically check whether ProjectedFSLib.dll and PrjStartVirtualizing are available.
    ProjfsCheck,
    /// Validate or create a dynamic developer VHDX image optimized for 64K NTFS build trees.
    DevVhdx {
        /// Output `.vhdx` file path.
        #[arg(long)]
        path: PathBuf,
        /// Maximum virtual disk size in GiB.
        #[arg(long, default_value_t = 32)]
        size_gb: u64,
        /// Actually invoke CreateVirtualDisk to create the `.vhdx` file.
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        /// Preview parameters without creating any file (default).
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
    },
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), IoBoostError> {
    let encoded = serde_json::to_string_pretty(value)?;
    println!("{encoded}");
    Ok(())
}

fn run(cli: Cli) -> Result<(), IoBoostError> {
    match cli.command {
        Command::Audit { drive } => {
            let report = run_full_io_audit(drive)?;
            if cli.json {
                print_json(&report)?;
            } else {
                println!(
                    "NTFS Volume ({}) [{}]",
                    report.ntfs_volume.drive_letter, report.ntfs_volume.volume_path
                );
                if let Some(m) = &report.ntfs_volume.metrics {
                    println!(
                        "  Serial: {} | Sector: {} B | Cluster: {} B",
                        m.volume_serial_hex, m.bytes_per_sector, m.bytes_per_cluster
                    );
                    println!(
                        "  Capacity: {} MiB total / {} MiB free ({}.{:02}% used)",
                        m.total_bytes / (1024 * 1024),
                        m.free_bytes / (1024 * 1024),
                        m.used_basis_points / 100,
                        m.used_basis_points % 100
                    );
                    println!(
                        "  MFT: start LCN {} | valid {} KiB | zone LCN {}..{} ({} MiB)",
                        m.mft_start_lcn,
                        m.mft_valid_data_bytes / 1024,
                        m.mft_zone_start_lcn,
                        m.mft_zone_end_lcn,
                        m.mft_zone_bytes / (1024 * 1024)
                    );
                } else if let Some(note) = &report.ntfs_volume.note {
                    println!("  Note: {note}");
                }

                println!("Registry ({})", report.registry.registry_path);
                println!(
                    "  NtfsDisable8dot3NameCreation: {:?}",
                    report.registry.ntfs_disable_8dot3_name_creation
                );
                println!(
                    "  NtfsDisableLastAccessUpdate:  {:?}",
                    report.registry.ntfs_disable_last_access_update
                );
                println!(
                    "  NtfsMftZoneReservation:       {:?}",
                    report.registry.ntfs_mft_zone_reservation
                );
                for note in &report.registry.notes {
                    println!("  - {note}");
                }

                println!(
                    "ProjFS ({}): available={} | {}",
                    report.projected_fs.dll_name,
                    report.projected_fs.available,
                    report.projected_fs.note
                );
            }
        }
        Command::Apply {
            backup,
            apply,
            dry_run,
        } => {
            let effective_dry_run = dry_run || !apply;
            let targets = NtfsTuningTargets::default();
            let result = apply_ntfs_tuning(&targets, &backup, effective_dry_run)?;
            if cli.json {
                print_json(&result)?;
            } else {
                println!(
                    "NTFS Tuning [dry_run={}, applied={}]",
                    result.dry_run, result.applied
                );
                for entry in &result.manifest.entries {
                    println!(
                        "  {}: {:?} -> {}",
                        entry.value_name, entry.previous_value, entry.target_value
                    );
                }
                println!("  Backup: {}", result.backup_path.display());
                println!("  {}", result.note);
            }
        }
        Command::Restore {
            backup_path,
            dry_run,
        } => {
            let result = restore_ntfs_tuning(&backup_path, dry_run)?;
            if cli.json {
                print_json(&result)?;
            } else {
                println!(
                    "NTFS Restore [dry_run={}, restored={}, entries={}]",
                    result.dry_run, result.restored, result.entries_processed
                );
                println!("  {}", result.note);
            }
        }
        Command::ProjfsCheck => {
            let probe = probe_projected_fs();
            if cli.json {
                print_json(&probe)?;
            } else {
                println!(
                    "ProjFS: dll_loaded={} | symbol={} | available={}",
                    probe.dll_loaded, probe.entry_point_found, probe.available
                );
                println!("  {}", probe.note);
            }
        }
        Command::DevVhdx {
            path,
            size_gb,
            apply,
            dry_run,
        } => {
            let should_apply = apply && !dry_run;
            let report = inspect_or_create_dev_vhdx(&path, size_gb, should_apply)?;
            if cli.json {
                print_json(&report)?;
            } else {
                println!(
                    "Dev VHDX: {} ({} GiB, created={}, access_denied={})",
                    report.path.display(),
                    report.size_gb,
                    report.created,
                    report.access_denied
                );
                println!(
                    "  Sectors: {}B logical / {}B physical | Recommended NTFS cluster: {} B (64K)",
                    report.logical_sector_bytes,
                    report.physical_sector_bytes,
                    report.recommended_ntfs_cluster_bytes
                );
                println!("  {}", report.note);
                println!("  Format hint: {}", report.recommended_format_hint);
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
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
