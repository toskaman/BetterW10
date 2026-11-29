#![cfg(windows)]

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use fast_parse::{
    parse_evtx_path, search_path_with_options, EvtxFilter, SearchOptions, SearchQuery,
};
use win_safe::{collect_self_metrics, has_avx2};

#[derive(Debug, Parser)]
#[command(name = "fast-parse", version, about = "SIMD/mmap high-speed log & EVTX parser")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Search a file or directory using literal, multi-pattern, or regex matching
    Search {
        /// Target file or directory
        path: PathBuf,

        /// Optional positional literal pattern (backwards-compatible)
        #[arg(value_name = "PATTERN", conflicts_with_all = ["pattern_flag", "patterns", "regex"])]
        pattern_pos: Option<String>,

        /// Single literal pattern flag
        #[arg(short = 'p', long = "pattern", conflicts_with_all = ["pattern_pos", "patterns", "regex"])]
        pattern_flag: Option<String>,

        /// Comma-separated multi-pattern list (Aho-Corasick SIMD engine)
        #[arg(long, value_delimiter = ',', conflicts_with_all = ["pattern_pos", "pattern_flag", "regex"])]
        patterns: Option<Vec<String>>,

        /// Byte regex expression
        #[arg(short = 'e', long, conflicts_with_all = ["pattern_pos", "pattern_flag", "patterns"])]
        regex: Option<String>,

        /// Count matches only without materializing hit previews (zero-alloc streaming for literals)
        #[arg(long)]
        count_only: bool,

        /// Compute and display 1-based line numbers via SIMD memchr
        #[arg(short = 'n', long)]
        lines: bool,

        /// Include N lines of before/after context around each match
        #[arg(short = 'C', long, default_value_t = 0)]
        context: usize,

        /// Maximum number of hits to print (alias: --limit)
        #[arg(long = "max-hits", visible_alias = "limit", default_value_t = 100)]
        max_hits: usize,

        /// Emit structured JSON report
        #[arg(long)]
        json: bool,
    },

    /// Parse and filter Windows Event Log (.evtx) files
    Evtx {
        /// Target .evtx file or directory
        path: PathBuf,

        #[arg(long)]
        event_id: Option<u64>,

        #[arg(long)]
        level: Option<u64>,

        #[arg(short = 'p', long)]
        pattern: Option<String>,

        #[arg(long, default_value_t = 100)]
        limit: usize,

        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.cmd {
        Command::Search {
            path,
            pattern_pos,
            pattern_flag,
            patterns,
            regex,
            count_only,
            lines,
            context,
            max_hits,
            json,
        } => {
            let query = if let Some(p) = pattern_flag.or(pattern_pos) {
                SearchQuery::Literal(p)
            } else if let Some(ps) = patterns {
                SearchQuery::Multi(ps)
            } else if let Some(rx) = regex {
                SearchQuery::Regex(rx)
            } else {
                eprintln!("error: specify a pattern, -p/--pattern, --patterns, or -e/--regex");
                return ExitCode::from(2);
            };

            let opts = SearchOptions {
                count_only,
                max_hits,
                show_lines: lines,
                context_lines: context,
            };

            match search_path_with_options(&path, &query, &opts) {
                Ok(report) => {
                    if json {
                        let self_metrics = collect_self_metrics().ok();
                        let payload = serde_json::json!({
                            "report": report,
                            "avx2_detected": has_avx2(),
                            "self_metrics": self_metrics,
                        });
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&payload).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "engine={:?} files={} bytes={} matches={} elapsed={:.2}ms throughput={:.2} GiB/s",
                            report.engine,
                            report.files_scanned,
                            report.bytes_scanned,
                            report.total_matches,
                            report.elapsed_ms,
                            report.throughput_gib_s,
                        );
                        for hit in &report.hits {
                            for before in &hit.context_before {
                                println!("  - {before}");
                            }
                            match hit.line_number {
                                Some(ln) => println!("{}:{}: {}", hit.file, ln, hit.line_preview),
                                None => {
                                    println!("{}@{}: {}", hit.file, hit.offset, hit.line_preview)
                                }
                            }
                            for after in &hit.context_after {
                                println!("  + {after}");
                            }
                            if !hit.context_before.is_empty() || !hit.context_after.is_empty() {
                                println!("--");
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("fast-parse search error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Evtx {
            path,
            event_id,
            level,
            pattern,
            limit,
            json,
        } => {
            let filter = EvtxFilter {
                event_id,
                level,
                pattern,
                limit,
            };
            match parse_evtx_path(&path, &filter) {
                Ok(report) => {
                    if json {
                        let self_metrics = collect_self_metrics().ok();
                        let payload = serde_json::json!({
                            "report": report,
                            "self_metrics": self_metrics,
                        });
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&payload).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "files={} scanned={} matched={} corrupted={} elapsed={:.2}ms ({:.1} MiB/s)",
                            report.files_parsed,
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
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("fast-parse evtx error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
