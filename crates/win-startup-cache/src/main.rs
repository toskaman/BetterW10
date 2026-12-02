#![cfg(windows)]

#[global_allocator]
static GLOBAL: win_safe::MiMalloc = win_safe::MiMalloc;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use rustc_hash::FxHashSet;
use win_startup_cache::{
    learn_active_session_modules, load_profile, profile_directory_or_pe, run_bench, save_profile,
    warm_profile, ProfileBuildSummary,
};

#[derive(Debug, Parser)]
#[command(
    name = "win-startup-cache",
    version,
    about = "Deterministic cold-start pre-warmer & profiler eliminating Windows 10 4 KiB page-fault waterfalls"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Profile an application directory, PE binary, and optional running PID into a .wtprof file
    Profile {
        /// Target application directory or PE binary (.exe / .dll)
        target: PathBuf,
        /// Optional running process ID to capture live loaded modules via EnumProcessModules
        #[arg(long)]
        pid: Option<u32>,
        /// Output .wtprof profile file path (defaults to <target_stem>.wtprof)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Maximum profile size budget in MiB (0 = unlimited)
        #[arg(long, default_value_t = 512)]
        max_mb: u64,
        /// Output structured JSON summary
        #[arg(long)]
        json: bool,
    },
    /// Warm all files and ranges from a .wtprof profile into the Windows OS Standby List
    Warm {
        /// Path to the .wtprof startup profile
        profile: PathBuf,
        /// Optional rayon worker thread count (defaults to CPU count)
        #[arg(long)]
        threads: Option<usize>,
        /// Output structured JSON report
        #[arg(long)]
        json: bool,
    },
    /// Benchmark uncached 4 KiB sequential page faults vs PrefetchVirtualMemory pre-warming
    Bench {
        /// Writable directory where temporary uncached benchmark payloads are tested
        target_dir: PathBuf,
        /// Payload size in MiB per benchmark pass
        #[arg(long, default_value_t = 16)]
        size_mb: u64,
        /// Output structured JSON report
        #[arg(long)]
        json: bool,
    },
    /// Sample active session processes/DLLs via EnumProcessModules into a .wtprof startup cache
    Learn {
        /// Sampling duration in seconds (0 = single snapshot)
        #[arg(long, default_value_t = 3)]
        seconds: u64,
        /// Output .wtprof path
        #[arg(long, default_value = "session.wtprof")]
        out: PathBuf,
        /// Maximum profile size budget in MiB (0 = unlimited)
        #[arg(long, default_value_t = 128)]
        max_mb: u64,
        /// Output structured JSON summary
        #[arg(long)]
        json: bool,
    },
}

fn default_out_path(target: &Path, app_name: &str) -> PathBuf {
    let stem = target
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(app_name);
    PathBuf::from(format!("{stem}.wtprof"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Profile {
            target,
            pid,
            out,
            max_mb,
            json,
        } => {
            let t0 = Instant::now();
            let max_bytes = max_mb.saturating_mul(1024 * 1024);
            match profile_directory_or_pe(&target, pid, max_bytes) {
                Ok(prof) => {
                    let out_path = out.unwrap_or_else(|| default_out_path(&target, &prof.app_name));
                    if let Err(err) = save_profile(&prof, &out_path) {
                        eprintln!("error saving profile: {err}");
                        return ExitCode::FAILURE;
                    }
                    let unique_files = prof
                        .entries
                        .iter()
                        .map(|e| e.path.as_str())
                        .collect::<FxHashSet<_>>()
                        .len();
                    let summary = ProfileBuildSummary {
                        app_name: prof.app_name,
                        profile_path: out_path.display().to_string(),
                        entry_count: prof.entries.len(),
                        unique_files,
                        total_bytes: prof.total_bytes,
                        created_utc: prof.created_utc,
                        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    };
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&summary).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "Profiled '{}' -> {} ({} files, {} entries, {:.2} MiB) in {:.2} ms",
                            summary.app_name,
                            summary.profile_path,
                            summary.unique_files,
                            summary.entry_count,
                            summary.total_bytes as f64 / (1024.0 * 1024.0),
                            summary.elapsed_ms,
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error profiling target: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Warm {
            profile,
            threads,
            json,
        } => match load_profile(&profile).and_then(|prof| warm_profile(&prof, threads, true)) {
            Ok(report) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                } else {
                    println!(
                        "Warmed '{}' ({} files, {} missing, {} batches, {:.2} MiB prefetched, io_low={}) in {:.2} ms",
                        report.app_name,
                        report.files_warmed,
                        report.files_missing,
                        report.batches_dispatched,
                        report.bytes_prefetched as f64 / (1024.0 * 1024.0),
                        report.io_priority_lowered,
                        report.elapsed_ms,
                    );
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error warming profile: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Bench {
            target_dir,
            size_mb,
            json,
        } => match run_bench(&target_dir, size_mb, None) {
            Ok(report) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                } else {
                    println!(
                        "Bench {} MiB ({} pages, no_buffering={}): cold={:.2} ms ({:.1} MiB/s) | prefetch={:.2} ms + warm_touch={:.2} ms ({:.1} MiB/s) | touch_speedup={:.2}x",
                        report.size_mb,
                        report.pages_touched,
                        report.used_no_buffering,
                        report.cold_touch_ms,
                        report.cold_mb_s,
                        report.prefetch_ms,
                        report.warm_touch_ms,
                        report.warm_touch_mb_s,
                        report.speedup_ratio,
                    );
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error running benchmark: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Learn {
            seconds,
            out,
            max_mb,
            json,
        } => {
            let t0 = Instant::now();
            let max_bytes = max_mb.saturating_mul(1024 * 1024);
            match learn_active_session_modules(Duration::from_secs(seconds.min(120)), max_bytes) {
                Ok(prof) => {
                    if let Err(err) = save_profile(&prof, &out) {
                        eprintln!("error saving learned profile: {err}");
                        return ExitCode::FAILURE;
                    }
                    let unique_files = prof
                        .entries
                        .iter()
                        .map(|e| e.path.as_str())
                        .collect::<FxHashSet<_>>()
                        .len();
                    let summary = ProfileBuildSummary {
                        app_name: prof.app_name,
                        profile_path: out.display().to_string(),
                        entry_count: prof.entries.len(),
                        unique_files,
                        total_bytes: prof.total_bytes,
                        created_utc: prof.created_utc,
                        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    };
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&summary).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "Learned '{}' -> {} ({} files, {} entries, {:.2} MiB) in {:.2} ms",
                            summary.app_name,
                            summary.profile_path,
                            summary.unique_files,
                            summary.entry_count,
                            summary.total_bytes as f64 / (1024.0 * 1024.0),
                            summary.elapsed_ms,
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error learning session profile: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
