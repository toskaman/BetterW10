#![cfg(windows)]

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use fast_parse::{parse_evtx_path, search_path, EvtxFilter, ParseResult};
use mimalloc::MiMalloc;
use win_safe::{collect_self_metrics, has_avx2};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "fast-parse",
    version,
    about = "Parseur SIMD (AVX2 + memchr + memmap2 + rayon) pour logs massifs, binaires et journaux .evtx"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Search {
        path: PathBuf,
        pattern: String,
        #[arg(long)]
        count_only: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    Evtx {
        path: PathBuf,
        #[arg(long)]
        event_id: Option<u64>,
        #[arg(long)]
        level: Option<u64>,
        #[arg(long)]
        pattern: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Search {
            path,
            pattern,
            count_only,
            limit,
            json,
        } => cmd_search(&path, &pattern, count_only, limit, json),
        Commands::Evtx {
            path,
            event_id,
            level,
            pattern,
            limit,
            json,
        } => cmd_evtx(&path, event_id, level, pattern, limit, json),
    };

    if let Err(err) = res {
        eprintln!("fast-parse error: {err}");
        std::process::exit(1);
    }
}

fn cmd_search(
    path: &std::path::Path,
    pattern: &str,
    count_only: bool,
    limit: usize,
    json: bool,
) -> ParseResult<()> {
    let report = search_path(path, pattern, count_only, limit)?;
    let self_metrics = collect_self_metrics()?;

    if json {
        let payload = serde_json::json!({
            "report": report,
            "avx2_detected": has_avx2(),
            "self_metrics": self_metrics,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).expect("serialize search report")
        );
    } else {
        println!(
            "engine={:?} | files={} (mmap={} snapshot={}) | bytes={} | matches={} | {:.2} ms | {:.2} GiB/s",
            report.engine,
            report.files_scanned,
            report.mmap_files,
            report.snapshot_files,
            report.bytes_scanned,
            report.total_matches,
            report.elapsed_ms,
            report.throughput_gib_s,
        );
        for hit in &report.hits {
            println!("{}:{}: {}", hit.file, hit.offset, hit.line_preview);
        }
    }
    Ok(())
}

fn cmd_evtx(
    path: &std::path::Path,
    event_id: Option<u64>,
    level: Option<u64>,
    pattern: Option<String>,
    limit: usize,
    json: bool,
) -> ParseResult<()> {
    let filter = EvtxFilter {
        event_id,
        level,
        pattern,
        limit,
    };
    let report = parse_evtx_path(path, &filter)?;
    let self_metrics = collect_self_metrics()?;

    if json {
        let payload = serde_json::json!({
            "report": report,
            "self_metrics": self_metrics,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).expect("serialize evtx report")
        );
    } else {
        println!(
            "files={} | bytes={} | scanned={} | matched={} | corrupted={} | {:.2} ms | {:.1} MiB/s",
            report.files_parsed,
            report.bytes_processed,
            report.records_scanned,
            report.records_matched,
            report.records_corrupted,
            report.elapsed_ms,
            report.throughput_mib_s,
        );
        for rec in &report.matches {
            println!(
                "[{}] id={:?} lvl={:?} provider={:?} {}",
                rec.timestamp, rec.event_id, rec.level, rec.provider, rec.snippet
            );
        }
    }
    Ok(())
}
