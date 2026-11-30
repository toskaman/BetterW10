//! CLI entrypoint for `win-net`.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use win_net::{
    DEFAULT_NET_BACKUP_PATH, apply_network_tuning, audit_network_registry, bench_loopback_connect,
    collect_live_net_stats, restore_network_tuning, run_dynamic_wfp_block,
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-net",
    version,
    about = "Dynamic kernel WFP engine, reversible MMCSS/TCP tuning, IpHelper stats, and loopback benchmarks"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Audit MMCSS NetworkThrottlingIndex, SystemResponsiveness, and per-interface TCP settings.
    Audit {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show live interface counters (GetIfTable2) and IPv4 TCP connection states (GetTcpTable2).
    Stats {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Backup and apply reversible MMCSS + per-interface TCPNoDelay/TcpAckFrequency tuning.
    Apply {
        /// Also set MMCSS NetworkThrottlingIndex = 0xFFFFFFFF (disable 10 pkt/ms throttling).
        #[arg(long, default_value_t = false)]
        throttle_off: bool,
        /// Destination path for `backup-net.json`.
        #[arg(long, default_value = DEFAULT_NET_BACKUP_PATH)]
        backup: PathBuf,
        /// Commit registry changes (default is dry-run unless --apply is passed).
        #[arg(long, default_value_t = false, conflicts_with = "dry_run")]
        apply: bool,
        /// Preview changes without modifying the registry (default).
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Restore MMCSS and per-interface TCP settings from a backup manifest.
    Restore {
        /// Path to `backup-net.json`.
        backup_path: PathBuf,
        /// Preview restore actions without modifying the registry.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Temporarily block outbound IPv4 traffic to an IP/port via a crash-safe dynamic WFP session.
    WfpBlock {
        /// Remote IPv4 address to block.
        #[arg(long)]
        ip: Ipv4Addr,
        /// Optional remote TCP/UDP port to narrow the block rule.
        #[arg(long)]
        port: Option<u16>,
        /// Duration in seconds to hold the dynamic rule before auto-removal.
        #[arg(long, default_value_t = 5)]
        duration_secs: u64,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Benchmark loopback TCP connect latency and probe SIO_LOOPBACK_FAST_PATH.
    BenchLoopback {
        /// Number of sequential loopback connect iterations.
        #[arg(long, default_value_t = 500)]
        iters: usize,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

fn run(cli: Cli) -> Result<(), win_net::NetError> {
    match cli.command {
        Commands::Audit { json } => {
            let report = audit_network_registry()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "MMCSS NetworkThrottlingIndex: {:?}",
                    report.network_throttling_index
                );
                println!(
                    "MMCSS SystemResponsiveness:   {:?}",
                    report.system_responsiveness
                );
                println!("Configured IPv4 interfaces ({}):", report.interfaces.len());
                for iface in &report.interfaces {
                    println!(
                        "  - {} ({}): TCPNoDelay={:?}, TcpAckFrequency={:?}",
                        iface.interface_guid,
                        iface.ip_address,
                        iface.tcp_no_delay,
                        iface.tcp_ack_frequency
                    );
                }
            }
        }
        Commands::Stats { json } => {
            let report = collect_live_net_stats()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Interfaces: {} total ({} active with traffic)",
                    report.total_interface_count,
                    report.up_interfaces.len()
                );
                for iface in &report.up_interfaces {
                    println!(
                        "  [{}] {} ({} Mbps TX / {} Mbps RX): in={}B out={}B err_disc={}/{}",
                        iface.index,
                        iface.alias,
                        iface.tx_link_mbps,
                        iface.rx_link_mbps,
                        iface.in_octets,
                        iface.out_octets,
                        iface.in_errors_and_discards,
                        iface.out_errors_and_discards
                    );
                }
                println!("IPv4 TCP connections: {}", report.total_tcp_connections);
                for (state, count) in &report.tcp_states {
                    println!("  {state}: {count}");
                }
            }
        }
        Commands::Apply {
            throttle_off,
            backup,
            apply,
            dry_run,
            json,
        } => {
            let effective_dry_run = !apply || dry_run;
            let manifest = apply_network_tuning(throttle_off, &backup, effective_dry_run)?;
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
                    "SystemResponsiveness: {:?} -> 10",
                    manifest.original_system_responsiveness
                );
                if manifest.throttle_off_requested {
                    println!(
                        "NetworkThrottlingIndex: {:?} -> 0xFFFFFFFF",
                        manifest.original_network_throttling_index
                    );
                }
                println!(
                    "Interfaces targeted for TCPNoDelay=1 & TcpAckFrequency=1: {}",
                    manifest.original_interfaces.len()
                );
                if manifest.applied {
                    println!("Backup manifest written to: {}", backup.display());
                }
            }
        }
        Commands::Restore {
            backup_path,
            dry_run,
            json,
        } => {
            let report = restore_network_tuning(&backup_path, dry_run)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", report.message);
            }
        }
        Commands::WfpBlock {
            ip,
            port,
            duration_secs,
            json,
        } => {
            let report = run_dynamic_wfp_block(ip, port, duration_secs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.applied {
                println!(
                    "WFP dynamic block applied (filter_id={:?}) for {}s on {}{} — {}",
                    report.filter_id,
                    report.duration_secs,
                    report.ip,
                    report.port.map_or(String::new(), |p| format!(":{p}")),
                    report.note.as_deref().unwrap_or("cleaned up")
                );
            } else {
                println!(
                    "WFP dynamic block skipped: {}",
                    report.note.as_deref().unwrap_or("unavailable")
                );
            }
        }
        Commands::BenchLoopback { iters, json } => {
            let report = bench_loopback_connect(iters)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Loopback TCP connect ({} iters): min={:.2}us p50={:.2}us p95={:.2}us p99={:.2}us max={:.2}us mean={:.2}us",
                    report.iterations,
                    report.min_us,
                    report.p50_us,
                    report.p95_us,
                    report.p99_us,
                    report.max_us,
                    report.mean_us
                );
                println!(
                    "SIO_LOOPBACK_FAST_PATH: supported={} ({})",
                    report.fast_path_probe.supported, report.fast_path_probe.note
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
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
