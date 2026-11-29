#![cfg(windows)]

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use win_dns::{
    inspect_active_sockets, resolve_domain, run_self_benchmark, serve_udp_proxy, DnsCache,
    DnsCacheConfig, ProxyConfig,
};

#[derive(Debug, Parser)]
#[command(name = "win-dns", version, about = "Caching racing UDP DNS proxy & Win32 socket inspector")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a local caching/racing UDP DNS forwarding proxy
    Serve {
        /// Local UDP bind address
        #[arg(long, default_value = "127.0.0.1:5353")]
        bind: SocketAddr,

        /// Comma-separated upstream DNS resolvers
        #[arg(long, value_delimiter = ',', default_values_t = vec![
            "1.1.1.1:53".parse::<SocketAddr>().unwrap(),
            "8.8.8.8:53".parse::<SocketAddr>().unwrap(),
        ])]
        upstreams: Vec<SocketAddr>,

        /// Race all upstreams concurrently and return the fastest valid response
        #[arg(long)]
        race: bool,

        /// Minimum cache TTL in seconds
        #[arg(long, default_value_t = 30)]
        min_ttl: u64,

        /// Maximum cache TTL in seconds
        #[arg(long, default_value_t = 86_400)]
        max_ttl: u64,

        /// Optional request count cap before clean exit
        #[arg(long)]
        max_requests: Option<u64>,

        /// Run self-contained local mock-upstream cache-hit vs miss benchmark and exit
        #[arg(long)]
        bench: bool,

        /// Benchmark iterations when `--bench` is set
        #[arg(long, default_value_t = 500)]
        bench_iters: usize,

        /// Simulated upstream latency in ms when `--bench` is set
        #[arg(long, default_value_t = 12)]
        bench_delay_ms: u64,

        #[arg(long)]
        json: bool,
    },

    /// Resolve a domain via UDP DNS
    Resolve {
        /// Domain name to query
        domain: String,

        /// DNS server address
        #[arg(long, default_value = "1.1.1.1:53")]
        server: SocketAddr,

        /// DNS record type (1=A, 28=AAAA, 5=CNAME, 16=TXT)
        #[arg(long, default_value_t = 1)]
        qtype: u16,

        #[arg(long)]
        json: bool,
    },

    /// Inspect live TCP/UDP socket tables and owning processes via IpHelper
    Sockets {
        /// Number of top processes by socket count to summarize
        #[arg(long, default_value_t = 15)]
        top: usize,

        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.cmd {
        Command::Serve {
            bind,
            upstreams,
            race,
            min_ttl,
            max_ttl,
            max_requests,
            bench,
            bench_iters,
            bench_delay_ms,
            json,
        } => {
            if bench {
                match run_self_benchmark(bench_iters, bench_delay_ms) {
                    Ok(report) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&report).unwrap_or_default()
                            );
                        } else {
                            println!(
                                "bench: miss_p50={:.1}us hit_p50={:.1}us hit_p95={:.1}us speedup={:.1}x (hits={} misses={})",
                                report.miss_p50_us,
                                report.hit_p50_us,
                                report.hit_p95_us,
                                report.speedup_factor,
                                report.cache_stats.hits,
                                report.cache_stats.misses,
                            );
                        }
                        return ExitCode::SUCCESS;
                    }
                    Err(err) => {
                        eprintln!("win-dns bench error: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            }

            let cache_cfg = DnsCacheConfig {
                min_ttl: Duration::from_secs(min_ttl),
                max_ttl: Duration::from_secs(max_ttl.max(min_ttl)),
                ..Default::default()
            };
            let cache = Arc::new(DnsCache::new(cache_cfg));
            let shutdown = Arc::new(AtomicBool::new(false));
            let cfg = ProxyConfig {
                bind_addr: bind,
                upstreams,
                race,
                upstream_timeout: Duration::from_secs(2),
                cache_cfg,
                max_requests,
            };

            eprintln!("win-dns listening on {bind} (race={race})");
            match serve_udp_proxy(cfg, Arc::clone(&cache), shutdown) {
                Ok(handled) => {
                    let stats = cache.stats();
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&stats).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "served={handled} hits={} stale_hits={} misses={} prefetches={} entries={}",
                            stats.hits,
                            stats.stale_hits,
                            stats.misses,
                            stats.prefetches,
                            stats.entries,
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("win-dns serve error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Resolve {
            domain,
            server,
            qtype,
            json,
        } => match resolve_domain(&domain, qtype, server, Duration::from_secs(3)) {
            Ok(res) => {
                if json {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                } else {
                    println!(
                        "{} via {} rcode={} elapsed={:.2}ms",
                        res.domain, res.server, res.rcode, res.elapsed_ms
                    );
                    for ans in &res.answers {
                        println!("  {} type={} ttl={}s -> {}", ans.name, ans.rtype, ans.ttl, ans.data);
                    }
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("win-dns resolve error: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Sockets { top, json } => match inspect_active_sockets(top) {
            Ok(report) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                } else {
                    println!(
                        "Active sockets: TCP={} UDP={} total={}",
                        report.total_tcp,
                        report.total_udp,
                        report.total_tcp + report.total_udp
                    );
                    println!("Top processes:");
                    for p in &report.top_processes {
                        println!(
                            "  {:>6}  {:<28} tcp={:<4} udp={:<4} total={}",
                            p.pid, p.process_name, p.tcp_count, p.udp_count, p.total
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("win-dns sockets error: {err}");
                ExitCode::FAILURE
            }
        },
    }
}
