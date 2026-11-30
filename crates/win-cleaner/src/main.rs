#![cfg(windows)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use clap::{Parser, Subcommand};
use mimalloc::MiMalloc;
use serde::Serialize;
use win_cleaner::{
    dedup_hardlink, fast_remove_dir_all, fast_remove_paths, find_duplicates,
    query_volume_trim_support, restore_manifest, run_retrim_for_paths, run_volume_retrim,
    trim_file_extents, CleanerResult, DedupOptions, DupOptions, RemoveOptions, VolumeRetrimReport,
};
use win_safe::collect_self_metrics;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-cleaner",
    version,
    about = "Parallel Win32 recursive deleter, BLAKE3 duplicate scanner & reversible NTFS hardlink deduplicator"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Parallel Win32 delete (never recurses into reparse points/junctions/symlinks).
    Rm {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(long, short = 'f')]
        force: bool,
        #[arg(long, short = 'n')]
        dry_run: bool,
        /// Issue safe post-delete volume retrim hint when hardware TRIM is supported.
        #[arg(long)]
        trim: bool,
        #[arg(long)]
        json: bool,
    },
    /// Parallel multi-stage BLAKE3 duplicate file scanner.
    Dupes {
        path: PathBuf,
        #[arg(long, default_value_t = 1)]
        min_size: u64,
        #[arg(long)]
        include_empty: bool,
        #[arg(long)]
        json: bool,
    },
    /// Reversible same-volume NTFS hardlink deduplicator (dry-run unless --apply).
    Dedup {
        path: PathBuf,
        #[arg(long)]
        apply: bool,
        #[arg(long, default_value_t = 1)]
        min_size: u64,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Restore hardlinked files back to independent copies using a manifest JSON.
    Restore {
        manifest: PathBuf,
        #[arg(long, short = 'n')]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Issue FSCTL_FILE_LEVEL_TRIM (for a file) or safe volume retrim (for a directory/drive).
    Trim {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Benchmark parallel Win32 delete vs std::fs::remove_dir_all on synthetic temp files.
    BenchRm {
        temp_dir: PathBuf,
        #[arg(long, default_value_t = 1000)]
        files: usize,
        /// Issue safe post-delete volume retrim hint after parallel delete when supported.
        #[arg(long)]
        trim: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct BenchRmReport {
    temp_dir: PathBuf,
    files_per_run: usize,
    sequential_ms: f64,
    parallel_ms: f64,
    speedup: f64,
    parallel_files_per_sec: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    retrim: Option<VolumeRetrimReport>,
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Rm {
            paths,
            force,
            dry_run,
            trim,
            json,
        } => cmd_rm(&paths, force, dry_run, trim, json),
        Commands::Dupes {
            path,
            min_size,
            include_empty,
            json,
        } => cmd_dupes(&path, min_size, include_empty, json),
        Commands::Dedup {
            path,
            apply,
            min_size,
            manifest,
            json,
        } => cmd_dedup(&path, apply, min_size, manifest, json),
        Commands::Restore {
            manifest,
            dry_run,
            json,
        } => cmd_restore(&manifest, dry_run, json),
        Commands::Trim { path, json } => cmd_trim(&path, json),
        Commands::BenchRm {
            temp_dir,
            files,
            trim,
            json,
        } => cmd_bench_rm(&temp_dir, files, trim, json),
    };

    if let Err(err) = res {
        eprintln!("win-cleaner error: {err}");
        std::process::exit(1);
    }
}

fn cmd_rm(
    paths: &[PathBuf],
    force: bool,
    dry_run: bool,
    trim: bool,
    json: bool,
) -> CleanerResult<()> {
    let report = fast_remove_paths(
        paths,
        &RemoveOptions {
            force,
            dry_run,
            unlink_reparse_points: true,
        },
    )?;

    let trim_reports: Option<Vec<VolumeRetrimReport>> = if trim {
        if dry_run {
            let mut simulated = Vec::with_capacity(paths.len());
            for p in paths {
                let supported = query_volume_trim_support(p)?;
                simulated.push(VolumeRetrimReport {
                    target_path: p.clone(),
                    volume_mount: String::new(),
                    trim_supported: supported,
                    retrim_executed: false,
                    method: "dry-run".to_string(),
                    note: "dry-run: post-delete retrim skipped".to_string(),
                });
            }
            Some(simulated)
        } else {
            Some(run_retrim_for_paths(paths)?)
        }
    } else {
        None
    };

    if json {
        let self_metrics = collect_self_metrics()?;
        let payload = if let Some(ref trims) = trim_reports {
            serde_json::json!({
                "report": report,
                "trim_reports": trims,
                "self_metrics": self_metrics,
            })
        } else {
            serde_json::json!({
                "report": report,
                "self_metrics": self_metrics,
            })
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).expect("serialize rm report")
        );
    } else {
        println!(
            "dry_run={} | force={} | files={} | dirs={} | reparse_unlinked={} | bytes={} | {:.2} ms",
            report.dry_run,
            report.force,
            report.files_deleted,
            report.dirs_deleted,
            report.reparse_points_unlinked,
            report.bytes_removed,
            report.elapsed_ms,
        );
        if let Some(ref trims) = trim_reports {
            for t in trims {
                println!(
                    "  trim mount={} supported={} executed={} ({})",
                    if t.volume_mount.is_empty() {
                        t.target_path.display().to_string()
                    } else {
                        t.volume_mount.clone()
                    },
                    t.trim_supported,
                    t.retrim_executed,
                    t.note,
                );
            }
        }
    }
    Ok(())
}

fn cmd_trim(path: &Path, json: bool) -> CleanerResult<()> {
    if path.is_file() {
        let rep = trim_file_extents(path)?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&rep).expect("serialize file trim report")
            );
        } else {
            println!(
                "path={} | trim_supported={} | executed={} | bytes={} | aligned={} | ranges={}/{} | {}",
                rep.path.display(),
                rep.trim_supported,
                rep.executed,
                rep.file_bytes,
                rep.aligned_trim_bytes,
                rep.ranges_processed,
                rep.ranges_submitted,
                rep.note,
            );
        }
    } else {
        let rep = run_volume_retrim(path)?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&rep).expect("serialize volume retrim report")
            );
        } else {
            println!(
                "path={} | mount={} | trim_supported={} | executed={} | method={} | {}",
                rep.target_path.display(),
                rep.volume_mount,
                rep.trim_supported,
                rep.retrim_executed,
                rep.method,
                rep.note,
            );
        }
    }
    Ok(())
}

fn cmd_dupes(path: &Path, min_size: u64, include_empty: bool, json: bool) -> CleanerResult<()> {
    let report = find_duplicates(
        path,
        &DupOptions {
            min_size,
            include_empty,
            follow_reparse_points: false,
        },
    )?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize dupes report")
        );
    } else {
        println!(
            "scanned={} files ({} bytes) | groups={} | reclaimable={} bytes | {:.2} ms",
            report.files_scanned,
            report.total_bytes_scanned,
            report.duplicate_groups.len(),
            report.total_reclaimable_bytes,
            report.elapsed_ms,
        );
        for g in &report.duplicate_groups {
            println!(
                "  [{} bytes | {} copies | reclaim {} | blake3:{}]",
                g.size_bytes,
                g.files.len(),
                g.reclaimable_bytes,
                &g.blake3[..16]
            );
            for f in &g.files {
                println!("    - {} (links={})", f.path.display(), f.link_count);
            }
        }
    }
    Ok(())
}

fn cmd_dedup(
    path: &Path,
    apply: bool,
    min_size: u64,
    manifest: Option<PathBuf>,
    json: bool,
) -> CleanerResult<()> {
    let manifest_path = if apply {
        Some(manifest.unwrap_or_else(|| PathBuf::from("win-cleaner-manifest.json")))
    } else {
        manifest
    };

    let report = dedup_hardlink(
        path,
        &DedupOptions {
            apply,
            min_size,
            manifest_path,
        },
    )?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize dedup report")
        );
    } else {
        println!(
            "applied={} | groups={} | linked={} | reclaimed={} bytes | cross_vol_skipped={} | {:.2} ms{}",
            report.applied,
            report.groups_processed,
            report.files_linked,
            report.bytes_reclaimed,
            report.skipped_cross_volume,
            report.elapsed_ms,
            report
                .manifest_path
                .as_ref()
                .map(|p| format!(" | manifest={}", p.display()))
                .unwrap_or_default(),
        );
    }
    Ok(())
}

fn cmd_restore(manifest: &Path, dry_run: bool, json: bool) -> CleanerResult<()> {
    let report = restore_manifest(manifest, dry_run)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize restore report")
        );
    } else {
        println!(
            "dry_run={} | restored={} | bytes={} | skipped={} | {:.2} ms",
            report.dry_run,
            report.files_restored,
            report.bytes_restored,
            report.skipped_entries,
            report.elapsed_ms,
        );
    }
    Ok(())
}

fn cmd_bench_rm(temp_dir: &Path, files: usize, trim: bool, json: bool) -> CleanerResult<()> {
    let seq_dir = temp_dir.join("bench_seq");
    let par_dir = temp_dir.join("bench_par");
    let cleanup_opts = RemoveOptions {
        force: true,
        dry_run: false,
        unlink_reparse_points: true,
    };
    let _ = fast_remove_dir_all(&seq_dir, &cleanup_opts);
    let _ = fast_remove_dir_all(&par_dir, &cleanup_opts);

    populate_bench_tree(&seq_dir, files)?;
    populate_bench_tree(&par_dir, files)?;

    let t_seq = Instant::now();
    fs::remove_dir_all(&seq_dir)?;
    let sequential_ms = t_seq.elapsed().as_secs_f64() * 1000.0;

    let t_par = Instant::now();
    let _ = fast_remove_dir_all(&par_dir, &cleanup_opts)?;
    let parallel_ms = t_par.elapsed().as_secs_f64() * 1000.0;

    let retrim = if trim {
        Some(run_volume_retrim(temp_dir)?)
    } else {
        None
    };

    let speedup = if parallel_ms > 0.0 {
        sequential_ms / parallel_ms
    } else {
        0.0
    };
    let parallel_files_per_sec = if parallel_ms > 0.0 {
        (files as f64) / (parallel_ms / 1000.0)
    } else {
        0.0
    };

    let report = BenchRmReport {
        temp_dir: temp_dir.to_path_buf(),
        files_per_run: files,
        sequential_ms,
        parallel_ms,
        speedup,
        parallel_files_per_sec,
        retrim,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize bench report")
        );
    } else {
        println!(
            "files={} | seq={:.2} ms | par={:.2} ms | speedup={:.2}x | par_rate={:.0} files/s",
            report.files_per_run,
            report.sequential_ms,
            report.parallel_ms,
            report.speedup,
            report.parallel_files_per_sec,
        );
        if let Some(ref t) = report.retrim {
            println!(
                "  trim mount={} supported={} executed={} ({})",
                t.volume_mount, t.trim_supported, t.retrim_executed, t.note
            );
        }
    }
    Ok(())
}

fn populate_bench_tree(root: &Path, files: usize) -> std::io::Result<()> {
    let subdirs = 20usize.min(files.max(1));
    fs::create_dir_all(root)?;
    for s in 0..subdirs {
        fs::create_dir_all(root.join(format!("d_{s:02}")))?;
    }
    for i in 0..files {
        let p = root.join(format!("d_{:02}", i % subdirs)).join(format!("f_{i:06}.tmp"));
        let mut f = File::create(p)?;
        f.write_all(b"win-cleaner-bench-payload")?;
    }
    Ok(())
}
