#![cfg(windows)]

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use fast_copy::{
    bench_hash_path, cleanup_temp_files, copy_path_with_options, CopyConfig, CopyOptions,
    CopyResult,
};
use mimalloc::MiMalloc;
use win_safe::collect_self_metrics;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "fast-copy",
    version,
    about = "Moteur de copie/sync Windows 10 IOCP + pré-allocation NTFS + écriture atomique + BLAKE3"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Copy {
        src: PathBuf,
        dst: PathBuf,
        #[arg(long)]
        verify_blake3: bool,
        #[arg(long)]
        sync: bool,
        #[arg(long)]
        verify_sync_hash: bool,
        #[arg(long)]
        ioring: bool,
        #[arg(long)]
        sparse: bool,
        #[arg(long)]
        clone_refs: bool,
        #[arg(long)]
        workers: Option<usize>,
        #[arg(long)]
        queue_depth: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    BenchHash {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Cleanup {
        dst: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Copy {
            src,
            dst,
            verify_blake3,
            sync,
            verify_sync_hash,
            ioring,
            sparse,
            clone_refs,
            workers,
            queue_depth,
            json,
        } => cmd_copy(
            &src,
            &dst,
            verify_blake3,
            sync,
            verify_sync_hash,
            ioring,
            sparse,
            clone_refs,
            workers,
            queue_depth,
            json,
        ),
        Commands::BenchHash { path, json } => cmd_bench_hash(&path, json),
        Commands::Cleanup { dst, json } => cmd_cleanup(&dst, json),
    };

    if let Err(err) = res {
        eprintln!("fast-copy error: {err}");
        std::process::exit(1);
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_copy(
    src: &std::path::Path,
    dst: &std::path::Path,
    verify_blake3: bool,
    sync: bool,
    verify_sync_hash: bool,
    use_ioring: bool,
    sparse: bool,
    clone_refs: bool,
    workers: Option<usize>,
    queue_depth: Option<usize>,
    json: bool,
) -> CopyResult<()> {
    let opts = CopyOptions {
        base: CopyConfig {
            verify_blake3,
            workers,
            queue_depth,
            sync,
            verify_sync_hash,
            mtime_tolerance_100ns: 0,
            use_ioring,
        },
        sparse,
        clone_refs,
    };
    let report = copy_path_with_options(src, dst, &opts)?;
    let self_metrics = collect_self_metrics()?;

    if json {
        let payload = serde_json::json!({
            "report": report,
            "self_metrics": self_metrics,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).expect("serialize copy report")
        );
    } else {
        println!(
            "engine={} | storage={:?} | same_disk={} | workers={} | qd={} | files={} | skipped={} | bytes={} | sparse_files={} | sparse_holes_skipped={} | refs_cloned={} | {:.2} ms | {:.1} MiB/s | {:.0} files/s | verified={}",
            report.engine,
            report.storage_profile.kind,
            report.same_physical_disk,
            report.workers_used,
            report.queue_depth_used,
            report.files_copied,
            report.files_skipped,
            report.bytes_copied,
            report.sparse_files_copied,
            report.sparse_holes_skipped_bytes,
            report.refs_cloned_files,
            report.elapsed_ms,
            report.throughput_mib_s,
            report.files_per_sec,
            report.verified_blake3,
        );
    }
    Ok(())
}

fn cmd_bench_hash(path: &std::path::Path, json: bool) -> CopyResult<()> {
    let report = bench_hash_path(path)?;
    let self_metrics = collect_self_metrics()?;

    if json {
        let payload = serde_json::json!({
            "report": report,
            "self_metrics": self_metrics,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).expect("serialize hash report")
        );
    } else {
        println!(
            "files={} | bytes={} | {:.2} ms | {:.1} MiB/s | blake3={}",
            report.files_hashed,
            report.bytes_hashed,
            report.elapsed_ms,
            report.throughput_mib_s,
            report.combined_blake3,
        );
    }
    Ok(())
}

fn cmd_cleanup(dst: &std::path::Path, json: bool) -> CopyResult<()> {
    let report = cleanup_temp_files(dst)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize cleanup report")
        );
    } else {
        println!(
            "cleaned {} tmp file(s), reclaimed {} bytes in {}",
            report.removed_files, report.reclaimed_bytes, report.root
        );
    }
    Ok(())
}
