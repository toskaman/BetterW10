#![cfg(windows)]

use std::ffi::OsString;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use clap::{Parser, Subcommand};
use mimalloc::MiMalloc;
use ntfs_index::{
    build_initial_index, parse_volume_letter, run_named_pipe_server, run_usn_watch_loop,
    send_pipe_request, wake_named_pipe_server, IndexResult, PipeRequest, PipeResponse,
    DEFAULT_PIPE_NAME,
};
use win_safe::{collect_self_metrics, detect_runtime_capabilities};
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

const SERVICE_NAME: &str = "WinTurboIndex";

#[derive(Debug, Parser)]
#[command(
    name = "ntfs-index",
    version,
    about = "Indexeur MFT + USN Journal temps réel avec serveur Named Pipe et mode Service Windows"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan complet de la MFT (lecture seule) avec stats, recherche ou export pour oracle différentiel.
    Scan {
        /// Lettre du volume NTFS (ex: C, D).
        #[arg(short, long, default_value = "C")]
        volume: String,

        /// Filtre optionnel par sous-chaîne.
        #[arg(short, long)]
        pattern: Option<String>,

        /// Nombre maximal de résultats affichés.
        #[arg(short, long, default_value_t = 50)]
        limit: usize,

        /// Exporte tous les chemins triés dans un fichier (un chemin par ligne) pour validation VHDX.
        #[arg(long)]
        dump: Option<PathBuf>,

        /// Sortie JSON structurée pour le harnais de benchmark.
        #[arg(long)]
        json: bool,
    },

    /// Scan initial + boucle temps réel USN Journal + serveur Named Pipe en mode console.
    Watch {
        /// Lettre du volume NTFS (ex: C, D).
        #[arg(short, long, default_value = "C")]
        volume: String,

        /// Nom du Named Pipe local.
        #[arg(long, default_value = DEFAULT_PIPE_NAME)]
        pipe: String,

        /// Période d'attente en ms lorsqu'aucun delta USN n'est présent.
        #[arg(long, default_value_t = 50)]
        poll_ms: u64,
    },

    /// Interroge un daemon `watch` ou `service` actif via Named Pipe.
    Query {
        /// Nom du Named Pipe local.
        #[arg(long, default_value = DEFAULT_PIPE_NAME)]
        pipe: String,

        /// Motif de recherche (insensible à la casse).
        #[arg(short, long, default_value = "")]
        pattern: String,

        /// Nombre maximal de résultats.
        #[arg(short, long, default_value_t = 50)]
        limit: usize,

        /// Demande uniquement les statistiques de l'index.
        #[arg(long)]
        stats: bool,

        /// Demande l'export complet des chemins résolus.
        #[arg(long)]
        dump: bool,

        /// Sortie JSON brute.
        #[arg(long)]
        json: bool,
    },

    /// Point d'entrée exécuté par le Windows Service Control Manager (SCM).
    Service {
        /// Lettre du volume NTFS (ex: C, D).
        #[arg(short, long, default_value = "C")]
        volume: String,

        /// Nom du Named Pipe local.
        #[arg(long, default_value = DEFAULT_PIPE_NAME)]
        pipe: String,

        /// Période d'attente USN en ms.
        #[arg(long, default_value_t = 50)]
        poll_ms: u64,
    },
}

#[derive(Debug, Clone)]
struct ServiceConfig {
    volume: char,
    pipe: String,
    poll_ms: u64,
}

static SERVICE_CONFIG: OnceLock<ServiceConfig> = OnceLock::new();

define_windows_service!(ffi_service_main, windows_service_main);

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Scan {
            volume,
            pattern,
            limit,
            dump,
            json,
        } => cmd_scan(&volume, pattern.as_deref(), limit, dump.as_deref(), json),
        Commands::Watch {
            volume,
            pipe,
            poll_ms,
        } => cmd_watch(&volume, &pipe, poll_ms),
        Commands::Query {
            pipe,
            pattern,
            limit,
            stats,
            dump,
            json,
        } => cmd_query(&pipe, &pattern, limit, stats, dump, json),
        Commands::Service {
            volume,
            pipe,
            poll_ms,
        } => cmd_service(&volume, &pipe, poll_ms),
    };

    if let Err(err) = result {
        eprintln!("ntfs-index error: {err}");
        std::process::exit(1);
    }
}

fn cmd_scan(
    volume: &str,
    pattern: Option<&str>,
    limit: usize,
    dump: Option<&std::path::Path>,
    json: bool,
) -> IndexResult<()> {
    let letter = parse_volume_letter(volume)?;
    let (_vol_handle, index) = build_initial_index(letter)?;
    let stats = index.stats();
    let self_metrics = collect_self_metrics()?;
    let caps = detect_runtime_capabilities();

    if let Some(dump_path) = dump {
        let paths = index.export_all_paths(None);
        let file = File::create(dump_path)?;
        let mut writer = BufWriter::new(file);
        for p in &paths {
            writeln!(writer, "{p}")?;
        }
        writer.flush()?;
    }

    let hits = pattern.map(|pat| index.query(pat, limit));

    if json {
        let out = serde_json::json!({
            "stats": stats,
            "self_metrics": self_metrics,
            "capabilities": caps,
            "hits": hits,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Volume {} | entries={} | scan={:.2} ms | pool={:.2} MiB | private_ws={:.2} MiB | handles={}",
            stats.volume,
            stats.entry_count,
            stats.initial_scan_ms,
            stats.name_pool_bytes as f64 / (1024.0 * 1024.0),
            self_metrics.private_working_set_bytes as f64 / (1024.0 * 1024.0),
            self_metrics.handle_count,
        );
        if let Some(list) = hits {
            for h in list {
                println!("{}", h.path);
            }
        }
    }

    Ok(())
}

fn cmd_watch(volume: &str, pipe: &str, poll_ms: u64) -> IndexResult<()> {
    let letter = parse_volume_letter(volume)?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    run_daemon(letter, pipe.to_string(), poll_ms, stop_flag)
}

fn run_daemon(
    volume_letter: char,
    pipe_name: String,
    poll_ms: u64,
    stop_flag: Arc<AtomicBool>,
) -> IndexResult<()> {
    let (vol_handle, index) = build_initial_index(volume_letter)?;
    let stats = index.stats();
    eprintln!(
        "[ntfs-index] Ready on {} ({} entries in {:.2} ms), listening on {}",
        stats.volume, stats.entry_count, stats.initial_scan_ms, pipe_name
    );

    let shared_index = Arc::new(RwLock::new(index));

    let watch_index = Arc::clone(&shared_index);
    let watch_stop = Arc::clone(&stop_flag);
    let watch_thread = std::thread::Builder::new()
        .name("usn-watcher".to_string())
        .spawn(move || {
            if let Err(err) = run_usn_watch_loop(
                vol_handle,
                watch_index,
                watch_stop,
                Duration::from_millis(poll_ms.max(5)),
            ) {
                eprintln!("[ntfs-index] USN watcher stopped with error: {err}");
            }
        })?;

    let server_res = run_named_pipe_server(&pipe_name, shared_index, Arc::clone(&stop_flag));
    stop_flag.store(true, Ordering::Release);
    let _ = watch_thread.join();
    server_res
}

fn cmd_query(
    pipe: &str,
    pattern: &str,
    limit: usize,
    stats: bool,
    dump: bool,
    json: bool,
) -> IndexResult<()> {
    let req = if stats {
        PipeRequest::Stats
    } else if dump {
        PipeRequest::DumpPaths { limit: None }
    } else {
        PipeRequest::Query {
            pattern: pattern.to_string(),
            limit,
        }
    };

    let resp = send_pipe_request(pipe, &req)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }

    match resp {
        PipeResponse::Hits { hits, elapsed_us } => {
            for h in &hits {
                println!("{}", h.path);
            }
            eprintln!("({} hits in {} us)", hits.len(), elapsed_us);
        }
        PipeResponse::Stats { stats } => {
            println!("{}", serde_json::to_string_pretty(&stats)?);
        }
        PipeResponse::Paths { paths } => {
            for p in paths {
                println!("{p}");
            }
        }
        PipeResponse::Pong => println!("pong"),
        PipeResponse::Error { message } => {
            return Err(ntfs_index::IndexError::Protocol(message));
        }
    }
    Ok(())
}

fn cmd_service(volume: &str, pipe: &str, poll_ms: u64) -> IndexResult<()> {
    let letter = parse_volume_letter(volume)?;
    let _ = SERVICE_CONFIG.set(ServiceConfig {
        volume: letter,
        pipe: pipe.to_string(),
        poll_ms,
    });

    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| {
        ntfs_index::IndexError::Protocol(format!("service_dispatcher::start failed: {e}"))
    })
}

fn windows_service_main(_arguments: Vec<OsString>) {
    let cfg = SERVICE_CONFIG.get().cloned().unwrap_or(ServiceConfig {
        volume: 'C',
        pipe: DEFAULT_PIPE_NAME.to_string(),
        poll_ms: 50,
    });

    let stop_flag = Arc::new(AtomicBool::new(false));
    let handler_stop = Arc::clone(&stop_flag);
    let handler_pipe = cfg.pipe.clone();

    let status_handle = match service_control_handler::register(SERVICE_NAME, move |control| {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                handler_stop.store(true, Ordering::Release);
                wake_named_pipe_server(&handler_pipe);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    }) {
        Ok(h) => h,
        Err(_) => return,
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    });

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    let exit_code = match run_daemon(cfg.volume, cfg.pipe, cfg.poll_ms, stop_flag) {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(_) => ServiceExitCode::ServiceSpecific(1),
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}
