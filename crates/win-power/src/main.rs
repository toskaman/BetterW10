//! CLI entrypoint for `win-power`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use win_power::{
    DEFAULT_BACKUP_PATH, PowerTuningTargets, apply_cloned_power_scheme, audit_active_power_scheme,
    audit_pci_interrupts, restore_power_scheme, run_dpc_isr_monitor,
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-power",
    version,
    about = "Non-destructive Windows power tuning, PCIe MSI-X IRQ auditor, and DPC/ISR ETW monitor"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Audit active power scheme settings, workstation availability (sleep/disk idle), and C-state guardrail (read-only).
    Audit {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Clone active power scheme into "WinTurbo Low-Latency" with AC low-latency tuning and AC/DC workstation availability (never sleep, 2h HDD spin-down).
    Apply {
        /// Destination path for backup manifest JSON.
        #[arg(long, default_value = DEFAULT_BACKUP_PATH)]
        backup: PathBuf,
        /// Target PERFEPP value (0 = max performance, 10 = cool boost).
        #[arg(long, default_value_t = 0)]
        perf_epp: u32,
        /// Commit changes to the OS (default is dry-run unless --apply is passed).
        #[arg(long, default_value_t = false, conflicts_with = "dry_run")]
        apply: bool,
        /// Preview planned changes without modifying OS power schemes (default).
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Reactivate the original power scheme and delete the cloned scheme from a manifest.
    Restore {
        /// Path to `power-backup.json`.
        backup_path: PathBuf,
        /// Preview restore actions without mutating OS power schemes.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Scan PCIe devices for MSI-X support and interrupt affinity policies (read-only).
    PciIrq {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Capture live DPC/ISR execution latencies via NT Kernel Logger ETW.
    DpcMonitor {
        /// Capture duration in seconds (1..=60).
        #[arg(long, default_value_t = 3)]
        duration_secs: u64,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

fn run(cli: Cli) -> Result<(), win_power::PowerError> {
    match cli.command {
        Commands::Audit { json } => {
            let report = audit_active_power_scheme(PowerTuningTargets::default())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Active scheme: {} ({})",
                    report.active_scheme_name, report.active_scheme_guid
                );
                println!(
                    "C-States preserved (IDLEDISABLE=0): {}",
                    report.c_states_preserved
                );
                println!(
                    "Sleep/hibernate/wake timers disabled (AC & DC): {}",
                    report.sleep_disabled
                );
                for s in &report.settings {
                    if let Some(target_dc) = s.target_dc_value {
                        println!(
                            "  - {}: AC={:?} (target={:?}), DC={:?} (target={target_dc})",
                            s.name, s.current_ac_value, s.target_ac_value, s.current_dc_value
                        );
                    } else {
                        println!(
                            "  - {}: current={:?}, target={:?}{}",
                            s.name,
                            s.current_ac_value,
                            s.target_ac_value,
                            if s.read_only_guardrail {
                                " [guardrail: untouched]"
                            } else {
                                ""
                            }
                        );
                    }
                }
            }
        }
        Commands::Apply {
            backup,
            perf_epp,
            apply,
            dry_run,
            json,
        } => {
            let effective_dry_run = !apply || dry_run;
            let targets = PowerTuningTargets {
                perf_epp: perf_epp.min(100),
                ..PowerTuningTargets::default()
            };
            let manifest = apply_cloned_power_scheme(targets, &backup, effective_dry_run)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "Mode: {}",
                    if manifest.applied {
                        "APPLIED"
                    } else {
                        "DRY-RUN (pass --apply to commit)"
                    }
                );
                println!(
                    "Original scheme: {} ({})",
                    manifest.original_scheme_name, manifest.original_scheme_guid
                );
                if let Some(cloned) = &manifest.cloned_scheme_guid {
                    println!(
                        "Cloned scheme:   {} ({})",
                        manifest.cloned_scheme_name, cloned
                    );
                    println!("Backup manifest: {}", backup.display());
                }
                for c in &manifest.planned_changes {
                    if let Some(target_dc) = c.target_dc_value {
                        println!(
                            "  - {}: AC {:?} -> {}, DC {:?} -> {} [{}]",
                            c.name,
                            c.original_ac_value,
                            c.target_ac_value,
                            c.original_dc_value,
                            target_dc,
                            c.status
                        );
                    } else {
                        println!(
                            "  - {}: {:?} -> {} [{}]",
                            c.name, c.original_ac_value, c.target_ac_value, c.status
                        );
                    }
                }
            }
        }
        Commands::Restore {
            backup_path,
            dry_run,
            json,
        } => {
            let report = restore_power_scheme(&backup_path, dry_run)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", report.message);
                println!("Restored GUID: {}", report.restored_scheme_guid);
                if let Some(deleted) = &report.deleted_cloned_guid {
                    println!("Deleted clone: {deleted}");
                }
            }
        }
        Commands::PciIrq { json } => {
            let report = audit_pci_interrupts()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Scanned {} PCIe instances; {} latency-sensitive device(s) flagged for shared line-based IRQ risk:",
                    report.total_devices_scanned, report.flagged_count
                );
                for dev in report.devices.iter().filter(|d| d.shared_line_irq_risk) {
                    println!(
                        "  [WARN] [{}] {} (service={:?}, MSISupported={:?}, policy={:?}, mask={:?})",
                        dev.device_class,
                        dev.device_name,
                        dev.service,
                        dev.msi_supported,
                        dev.affinity_policy,
                        dev.affinity_mask_hex
                    );
                }
            }
        }
        Commands::DpcMonitor {
            duration_secs,
            json,
        } => {
            let report = run_dpc_isr_monitor(duration_secs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if !report.captured {
                println!(
                    "DPC/ISR monitor skipped: {}",
                    report.note.as_deref().unwrap_or("unavailable")
                );
            } else {
                println!(
                    "Captured {}s: DPC={} (max {:.2} us), ISR={} (max {:.2} us)",
                    report.duration_secs,
                    report.dpc_count,
                    report.max_dpc_us,
                    report.isr_count,
                    report.max_isr_us
                );
                for row in &report.top_routines {
                    println!(
                        "  {} {} count={} max={:.2}us total={:.2}us",
                        row.kind, row.routine_addr, row.count, row.max_us, row.total_us
                    );
                }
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
