#![cfg(windows)]

#[global_allocator]
static GLOBAL: win_safe::MiMalloc = win_safe::MiMalloc;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use win_cache_mgr::{audit_caches, rebuild_caches};

#[derive(Debug, Parser)]
#[command(
    name = "win-cache-mgr",
    version,
    about = "Safe Windows 10 IconCache, ThumbCache & FontCache auditor and rebuilder"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Audit Explorer icon/thumb caches and system font cache sizes
    Audit {
        #[arg(long)]
        json: bool,
    },
    /// Purge selected cache files (scheduling locked files on reboot) and notify shell
    Rebuild {
        #[arg(long)]
        icons: bool,
        #[arg(long)]
        thumbs: bool,
        #[arg(long)]
        fonts: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Audit { json } => {
            let rep = audit_caches();
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "icons={} ({:.2} MB) | thumbs={} ({:.2} MB) | fonts={} ({:.2} MB) | total={:.2} MB",
                    rep.icon_cache_count,
                    rep.icon_cache_bytes as f64 / (1024.0 * 1024.0),
                    rep.thumb_cache_count,
                    rep.thumb_cache_bytes as f64 / (1024.0 * 1024.0),
                    rep.font_cache_count,
                    rep.font_cache_bytes as f64 / (1024.0 * 1024.0),
                    rep.total_bytes as f64 / (1024.0 * 1024.0),
                );
            }
            ExitCode::SUCCESS
        }
        Command::Rebuild {
            icons,
            thumbs,
            fonts,
            apply,
            dry_run,
            json,
        } => {
            let (inc_i, inc_t, inc_f) = if !icons && !thumbs && !fonts {
                (true, true, false)
            } else {
                (icons, thumbs, fonts)
            };
            let rep = rebuild_caches(inc_i, inc_t, inc_f, dry_run || !apply);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "dry_run={} deleted={} scheduled_reboot={} reclaimed={:.2} MB shell_notified={}",
                    rep.dry_run,
                    rep.deleted_count,
                    rep.scheduled_reboot_count,
                    rep.reclaimed_bytes as f64 / (1024.0 * 1024.0),
                    rep.shell_notified,
                );
            }
            ExitCode::SUCCESS
        }
    }
}
