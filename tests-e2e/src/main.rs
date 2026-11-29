use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};

use tests_e2e::corpus::{self, HostileCorpusConfig};
use tests_e2e::oracle_copy;
use tests_e2e::oracle_index;
use tests_e2e::soak::{self, SoakConfig};

#[derive(Parser)]
#[command(name = "tests-e2e", about = "WinTurbo E2E Differential Oracle & Soak Runner")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a hostile NTFS test corpus (without deleting on exit).
    GenerateCorpus {
        #[arg(long)]
        root: PathBuf,
        #[arg(long, default_value_t = 50_000)]
        count: usize,
    },
    /// Run ntfs-index differential oracle before and after 1,000 rapid mutations.
    VerifyIndex {
        #[arg(long)]
        root: PathBuf,
        #[arg(long, default_value_t = 1_000)]
        rapid_ops: usize,
    },
    /// Verify fast-copy tree parity (BLAKE3, size, timestamps, attributes).
    VerifyCopy {
        #[arg(long)]
        src: PathBuf,
        #[arg(long)]
        dst: PathBuf,
    },
    /// Run soak leak monitor against current process or target PID.
    Soak {
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 12)]
        samples: usize,
        #[arg(long, default_value_t = 250)]
        interval_ms: u64,
    },
    /// Run full E2E pipeline: hostile corpus + index oracle + copy oracle + soak check.
    RunAll {
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        count: Option<usize>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::GenerateCorpus { root, count } => {
            let mut cfg = HostileCorpusConfig::from_env_or_root(root);
            cfg.file_count = count;
            let (mut guard, report) = corpus::generate_hostile_corpus(&cfg)?;
            guard.cleanup_on_drop = false;
            guard.release_locks();
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::VerifyIndex { root, rapid_ops } => {
            let bin = oracle_index::resolve_binary("ntfs-index.exe", "WIN_TURBO_NTFS_INDEX_BIN")
                .ok_or_else(|| anyhow::anyhow!("ntfs-index.exe not found"))?;
            let result = oracle_index::verify_ntfs_index_differential(&bin, &root, rapid_ops)?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Commands::VerifyCopy { src, dst } => {
            let report = oracle_copy::verify_copy_parity(&src, &dst)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.is_clean() {
                anyhow::bail!("fast-copy differential parity failed");
            }
        }
        Commands::Soak {
            pid,
            samples,
            interval_ms,
        } => {
            let cfg = SoakConfig {
                sample_count: samples,
                interval: Duration::from_millis(interval_ms),
                ..Default::default()
            };
            let report = soak::run_soak_monitor(pid, &cfg)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                anyhow::bail!("soak leak check failed: {:?}", report.violations);
            }
        }
        Commands::RunAll { root, count } => {
            let (resolved_root, _tmp_hold) = match root {
                Some(r) => (r, None),
                None => corpus::resolve_test_root("run_all")?,
            };
            let src_dir = resolved_root.join("src_corpus");
            let dst_dir = resolved_root.join("dst_copy");
            let mut cfg = HostileCorpusConfig::from_env_or_root(src_dir.clone());
            if let Some(c) = count {
                cfg.file_count = c;
            }
            let (mut guard, corpus_report) = corpus::generate_hostile_corpus(&cfg)?;
            println!("Corpus: {}", serde_json::to_string(&corpus_report)?);

            if let Some(idx_bin) =
                oracle_index::resolve_binary("ntfs-index.exe", "WIN_TURBO_NTFS_INDEX_BIN")
            {
                let idx_res =
                    oracle_index::verify_ntfs_index_differential(&idx_bin, &src_dir, 1_000)?;
                println!("Index Oracle: {}", serde_json::to_string(&idx_res)?);
            } else {
                eprintln!("[SKIP] ntfs-index.exe not found; skipping index differential oracle");
            }

            // Release exclusive locks before fast-copy tree parity run
            guard.release_locks();
            if let Some(copy_bin) =
                oracle_index::resolve_binary("fast-copy.exe", "WIN_TURBO_FAST_COPY_BIN")
            {
                oracle_copy::invoke_fast_copy(&copy_bin, &src_dir, &dst_dir)?;
                let parity = oracle_copy::verify_copy_parity(&src_dir, &dst_dir)?;
                println!("Copy Parity: {}", serde_json::to_string(&parity)?);
                if !parity.is_clean() {
                    anyhow::bail!("fast-copy parity failed");
                }
            } else {
                eprintln!("[SKIP] fast-copy.exe not found; skipping copy differential oracle");
            }

            let soak_report = soak::run_soak_monitor(None, &SoakConfig::default())?;
            println!("Soak: {}", serde_json::to_string(&soak_report)?);
            if !soak_report.passed {
                anyhow::bail!("soak leak detected: {:?}", soak_report.violations);
            }
            guard.cleanup()?;
        }
    }
    Ok(())
}
