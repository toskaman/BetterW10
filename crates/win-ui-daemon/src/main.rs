#![cfg(windows)]

use clap::Parser;
use mimalloc::MiMalloc;
use win_ui_daemon::{
    install_daemon_ctrl_handler, run_headless_soak, run_interactive_daemon, run_ui_bench_cycles,
    UiResult, DEFAULT_INDEX_PIPE,
};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-ui-daemon",
    version,
    about = "Daemon UI natif Win32 + Direct2D/DirectWrite (lanceur, historique presse-papiers, suivi focus)"
)]
struct Cli {
    #[arg(long)]
    bench_cycles: Option<usize>,

    #[arg(long)]
    headless_soak: bool,

    #[arg(long)]
    duration_secs: Option<u64>,

    #[arg(long, default_value_t = 250)]
    tick_ms: u64,

    #[arg(long, default_value = DEFAULT_INDEX_PIPE)]
    pipe: String,

    #[arg(long)]
    json: bool,
}

fn main() {
    let cli = Cli::parse();
    let _ = install_daemon_ctrl_handler();

    let res: UiResult<()> = if let Some(cycles) = cli.bench_cycles {
        cmd_bench(cycles, &cli.pipe, cli.json)
    } else if cli.headless_soak {
        run_headless_soak(cli.duration_secs, cli.tick_ms)
    } else {
        run_interactive_daemon(&cli.pipe)
    };

    if let Err(err) = res {
        eprintln!("win-ui-daemon error: {err}");
        std::process::exit(1);
    }
}

fn cmd_bench(cycles: usize, pipe: &str, json: bool) -> UiResult<()> {
    let report = run_ui_bench_cycles(cycles.max(1), Some(pipe))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "cycles={} | cold_start={:.2} ms | p50={:.3} ms | p95={:.3} ms | p99={:.3} ms | private_ram={:.2} MiB | gdi={} (d={}) | user={} (d={}) | handles={} (d={})",
            report.cycles,
            report.cold_start_ms,
            report.p50_ms,
            report.p95_ms,
            report.p99_ms,
            report.private_ram_mb,
            report.gdi_objects,
            report.gdi_delta,
            report.user_objects,
            report.user_delta,
            report.handle_count,
            report.handle_delta,
        );
    }
    Ok(())
}
