#![cfg(windows)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use win_compress::{
    bench_path, compress_ntfs, decompress_ntfs, pack, query_ntfs_status, unpack,
    NtfsCompressOptions, PackOptions, WofAlgo,
};
use win_safe::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-compress",
    version,
    about = "Multi-threaded Windows WOF/CompactOS folder compressor and parallel zstd/lz4/zip archiver"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compress (or decompress) a file or directory using native Windows WOF/CompactOS.
    CompressNtfs {
        /// Target file or directory path.
        path: PathBuf,
        /// WOF compression algorithm.
        #[arg(long, value_enum, default_value_t = WofAlgo::Xpress4k)]
        algo: WofAlgo,
        /// Worker thread count (defaults to all logical CPUs).
        #[arg(long)]
        threads: Option<usize>,
        /// Minimum file size in bytes eligible for compression.
        #[arg(long, default_value_t = 4096)]
        min_size: u64,
        /// Decompress WOF-backed files instead of compressing.
        #[arg(long)]
        decompress: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Decompress WOF-backed files under a file or directory.
    DecompressNtfs {
        /// Target file or directory path.
        path: PathBuf,
        /// Worker thread count (defaults to all logical CPUs).
        #[arg(long)]
        threads: Option<usize>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Query logical vs physical on-disk compression status across a folder.
    Status {
        /// Target file or directory path.
        path: PathBuf,
        /// Worker thread count (defaults to all logical CPUs).
        #[arg(long)]
        threads: Option<usize>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Pack a file or directory into a .zst, .lz4, or .zip archive in parallel.
    Pack {
        /// Source file or directory.
        src: PathBuf,
        /// Destination archive (.zst, .tar.zst, .lz4, .tar.lz4, or .zip).
        dst: PathBuf,
        /// Compression level (zstd: -7..22 [default 3], zip: 0..9 [default 6]).
        #[arg(long)]
        level: Option<i32>,
        /// Worker thread count (defaults to all logical CPUs).
        #[arg(long)]
        threads: Option<usize>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Unpack a .zst, .lz4, or .zip archive into dst_dir with Zip-Slip sanitization.
    Unpack {
        /// Source archive path.
        archive: PathBuf,
        /// Destination extraction directory.
        dst_dir: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Benchmark parallel lz4, zstd, and deflate throughput and ratio on a path.
    Bench {
        /// Target file or directory to sample (up to 64 MiB).
        path: PathBuf,
        /// Worker thread count (defaults to all logical CPUs).
        #[arg(long)]
        threads: Option<usize>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

fn run() -> win_compress::CompressResult<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::CompressNtfs {
            path,
            algo,
            threads,
            min_size,
            decompress,
            json,
        } => {
            let report = if decompress {
                decompress_ntfs(&path, threads)?
            } else {
                compress_ntfs(
                    &path,
                    NtfsCompressOptions {
                        algo,
                        threads,
                        min_size,
                    },
                )?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                println!(
                    "WOF {}: {} | scanned={} compressed={} decompressed={} skipped(min={},already={},incompressible={}) failed={} | {} -> {} (saved {}, {:.2}x) in {} ms",
                    if decompress { "decompress" } else { algo.as_str() },
                    report.path,
                    report.files_scanned,
                    report.files_compressed,
                    report.files_decompressed,
                    report.files_skipped_min_size,
                    report.files_skipped_already,
                    report.files_skipped_not_beneficial,
                    report.files_failed,
                    format_bytes(report.logical_bytes),
                    format_bytes(report.disk_bytes),
                    format_bytes(report.saved_bytes),
                    report.ratio,
                    report.elapsed_ms,
                );
                for err in &report.errors {
                    eprintln!("  error: {err}");
                }
            }
        }
        Command::DecompressNtfs {
            path,
            threads,
            json,
        } => {
            let report = decompress_ntfs(&path, threads)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                println!(
                    "WOF decompress: {} | scanned={} decompressed={} already={} failed={} | {} -> {} in {} ms",
                    report.path,
                    report.files_scanned,
                    report.files_decompressed,
                    report.files_skipped_already,
                    report.files_failed,
                    format_bytes(report.logical_bytes),
                    format_bytes(report.disk_bytes),
                    report.elapsed_ms,
                );
            }
        }
        Command::Status {
            path,
            threads,
            json,
        } => {
            let report = query_ntfs_status(&path, threads)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                println!(
                    "Status {}: files={} wof_compressed={} | logical={} disk={} saved={} ({:.1}%, {:.2}x)",
                    report.path,
                    report.files,
                    report.wof_compressed_files,
                    format_bytes(report.logical_bytes),
                    format_bytes(report.disk_bytes),
                    format_bytes(report.saved_bytes),
                    report.space_savings_pct,
                    report.ratio,
                );
                for (algo, count) in &report.algo_breakdown {
                    println!("  {algo}: {count} file(s)");
                }
            }
        }
        Command::Pack {
            src,
            dst,
            level,
            threads,
            json,
        } => {
            let report = pack(&src, &dst, PackOptions { level, threads })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                println!(
                    "Packed {:?} -> {} | files={} dirs={} | {} -> {} ({:.2}x) in {} ms",
                    report.format,
                    report.dst,
                    report.files_packed,
                    report.dirs_packed,
                    format_bytes(report.raw_bytes),
                    format_bytes(report.archive_bytes),
                    report.ratio,
                    report.elapsed_ms,
                );
            }
        }
        Command::Unpack {
            archive,
            dst_dir,
            json,
        } => {
            let report = unpack(&archive, &dst_dir)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                println!(
                    "Unpacked {:?} -> {} | files={} dirs={} bytes={} in {} ms",
                    report.format,
                    report.dst_dir,
                    report.files_extracted,
                    report.dirs_created,
                    format_bytes(report.extracted_bytes),
                    report.elapsed_ms,
                );
            }
        }
        Command::Bench {
            path,
            threads,
            json,
        } => {
            let report = bench_path(&path, threads)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                println!(
                    "Benchmark {} ({}, {} threads):",
                    report.path,
                    format_bytes(report.sample_bytes),
                    report.threads
                );
                println!(
                    "{:<10} {:>5} {:>12} {:>7} {:>12} {:>12}",
                    "Codec", "Level", "Size", "Ratio", "Comp MiB/s", "Decomp MiB/s"
                );
                for row in &report.results {
                    println!(
                        "{:<10} {:>5} {:>12} {:>6.2}x {:>12.1} {:>12.1}",
                        row.codec,
                        row.level,
                        format_bytes(row.compressed_bytes),
                        row.ratio,
                        row.compress_mib_s,
                        row.decompress_mib_s,
                    );
                }
            }
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
