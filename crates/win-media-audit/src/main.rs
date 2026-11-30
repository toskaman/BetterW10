//! CLI entry point for `win-media-audit`.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use win_media_audit::{
    audit_audio_endpoints, audit_input_hooks_and_clipboard, inspect_clipboard_owner,
    run_full_media_audit, AudioAuditReport, ClipboardOwnerInfo, InputHooksAndClipboardAudit,
    MediaAuditError,
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "win-media-audit",
    about = "WASAPI shared-mode latency/APO auditor, low-level input hook prober, and clipboard owner inspector"
)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run full media audit (audio endpoints, input hooks, and clipboard lock owner).
    Audit,
    /// Audit active WASAPI render endpoints, IAudioClient3 periods, and SysFx state.
    AudioAudit,
    /// Audit HKCU LowLevelHooksTimeout, local WH_MOUSE_LL pump timing, and clipboard state.
    HooksAudit,
    /// Report which window and process currently hold the clipboard open.
    ClipboardOwner,
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), MediaAuditError> {
    let encoded = serde_json::to_string_pretty(value)?;
    println!("{encoded}");
    Ok(())
}

fn print_audio_report(report: &AudioAuditReport) {
    println!(
        "WASAPI Render Endpoints: {} active",
        report.active_render_count
    );
    if let Some(note) = &report.note {
        println!("  Note: {note}");
    }
    for ep in &report.endpoints {
        println!("  - {} ({})", ep.friendly_name, ep.endpoint_guid);
        println!(
            "    Disable_SysFx: property={:?} | registry={:?}",
            ep.property_disable_sysfx, ep.registry_disable_sysfx
        );
        if let Some(p) = &ep.engine_periods {
            println!(
                "    Mix: {} Hz, {} ch, {}-bit | Periods (ms): min={:.2}, default={:.2}, fundamental={:.2}, max={:.2}",
                p.sample_rate_hz,
                p.channels,
                p.bits_per_sample,
                p.min_period_ms,
                p.default_period_ms,
                p.fundamental_period_ms,
                p.max_period_ms
            );
        } else if let Some(note) = &ep.note {
            println!("    Engine: {note}");
        }
    }
}

fn print_clipboard_info(info: &ClipboardOwnerInfo) {
    println!("Clipboard Owner: locked={}", info.locked);
    if let Some(pid) = info.pid {
        println!(
            "  PID: {pid} | TID: {:?} | Image: {}",
            info.tid,
            info.process_image.as_deref().unwrap_or("<unavailable>")
        );
    }
    println!("  {}", info.note);
}

fn print_hooks_report(report: &InputHooksAndClipboardAudit) {
    println!(
        "Low-Level Input Hooks ({}): configured={:?} ms | effective={} ms",
        report.hooks_timeout_reg_path,
        report.low_level_hooks_timeout_ms,
        report.effective_timeout_ms
    );
    println!(
        "  WH_MOUSE_LL Probe: installed={} | baseline={} us | with_hook={} us ({} iterations)",
        report.hook_probe.hook_installed,
        report.hook_probe.baseline_avg_us,
        report.hook_probe.with_hook_avg_us,
        report.hook_probe.iterations
    );
    println!("  {}", report.hook_probe.note);
    print_clipboard_info(&report.clipboard_owner);
}

fn run(cli: Cli) -> Result<(), MediaAuditError> {
    match cli.command {
        Command::Audit => {
            let report = run_full_media_audit()?;
            if cli.json {
                print_json(&report)?;
            } else {
                print_audio_report(&report.audio);
                print_hooks_report(&report.input_and_clipboard);
            }
        }
        Command::AudioAudit => {
            let report = audit_audio_endpoints()?;
            if cli.json {
                print_json(&report)?;
            } else {
                print_audio_report(&report);
            }
        }
        Command::HooksAudit => {
            let report = audit_input_hooks_and_clipboard();
            if cli.json {
                print_json(&report)?;
            } else {
                print_hooks_report(&report);
            }
        }
        Command::ClipboardOwner => {
            let info = inspect_clipboard_owner();
            if cli.json {
                print_json(&info)?;
            } else {
                print_clipboard_info(&info);
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
