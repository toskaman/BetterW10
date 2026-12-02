#![cfg(windows)]

use std::ffi::OsString;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use clap::{Parser, Subcommand};
use mimalloc::MiMalloc;
use ntfs_index::{
    load_or_build_index, parse_volume_letter, parse_volume_list, run_usn_watch_loop,
    send_pipe_request, wake_named_pipe_server, IndexResult, MultiVolumeIndex, PipeRequest,
    PipeResponse, PipeServer, DEFAULT_PIPE_NAME,
};
use win_safe::{
    collect_self_metrics, detect_runtime_capabilities, trim_current_process_working_set,
};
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

        /// Liste de volumes NTFS séparés par virgules (ex: C,D). Remplace `--volume` si fourni.
        #[arg(long, value_delimiter = ',')]
        volumes: Vec<String>,

        /// Dossier optionnel de persistance des snapshots binaires (`ntfs-index-<VOL>.snap`).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,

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

        /// Liste de volumes NTFS séparés par virgules (ex: C,D). Remplace `--volume` si fourni.
        #[arg(long, value_delimiter = ',')]
        volumes: Vec<String>,

        /// Dossier optionnel de persistance des snapshots binaires (`ntfs-index-<VOL>.snap`).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,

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

        /// Liste de volumes NTFS séparés par virgules (ex: C,D). Remplace `--volume` si fourni.
        #[arg(long, value_delimiter = ',')]
        volumes: Vec<String>,

        /// Dossier optionnel de persistance des snapshots binaires (`ntfs-index-<VOL>.snap`).
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,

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
    volumes: Vec<char>,
    snapshot_dir: Option<PathBuf>,
    pipe: String,
    poll_ms: u64,
}

static SERVICE_CONFIG: OnceLock<ServiceConfig> = OnceLock::new();

define_windows_service!(ffi_service_main, windows_service_main);

fn resolve_volumes(volume: &str, volumes: &[String]) -> IndexResult<Vec<char>> {
    if volumes.is_empty() {
        Ok(vec![parse_volume_letter(volume)?])
    } else {
        parse_volume_list(&volumes.join(","))
    }
}

fn snapshot_path_for(dir: Option<&Path>, letter: char) -> Option<PathBuf> {
    dir.map(|d| d.join(format!("ntfs-index-{}.snap", letter.to_ascii_uppercase())))
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Scan {
            volume,
            volumes,
            snapshot_dir,
            pattern,
            limit,
            dump,
            json,
        } => cmd_scan(
            &volume,
            &volumes,
            snapshot_dir.as_deref(),
            pattern.as_deref(),
            limit,
            dump.as_deref(),
            json,
        ),
        Commands::Watch {
            volume,
            volumes,
            snapshot_dir,
            pipe,
            poll_ms,
        } => cmd_watch(&volume, &volumes, snapshot_dir, &pipe, poll_ms),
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
            volumes,
            snapshot_dir,
            pipe,
            poll_ms,
        } => cmd_service(&volume, &volumes, snapshot_dir, &pipe, poll_ms),
    };

    if let Err(err) = result {
        eprintln!("ntfs-index error: {err}");
        std::process::exit(1);
    }
}

fn cmd_scan(
    volume: &str,
    volumes: &[String],
    snapshot_dir: Option<&Path>,
    pattern: Option<&str>,
    limit: usize,
    dump: Option<&Path>,
    json: bool,
) -> IndexResult<()> {
    let letters = resolve_volumes(volume, volumes)?;
    let mut multi = MultiVolumeIndex::new();
    let mut _handles = Vec::with_capacity(letters.len());

    for &letter in &letters {
        let snap = snapshot_path_for(snapshot_dir, letter);
        let (handle, index) = load_or_build_index(letter, snap.as_deref())?;
        if let Some(ref p) = snap {
            let _ = index.save_snapshot(p);
        }
        _handles.push(handle);
        multi.add_volume(index);
    }

    let stats = multi.stats()?;
    let self_metrics = collect_self_metrics()?;
    let caps = detect_runtime_capabilities();

    if let Some(dump_path) = dump {
        let paths = multi.export_all_paths(None)?;
        let file = File::create(dump_path)?;
        let mut writer = BufWriter::new(file);
        for p in &paths {
            writeln!(writer, "{p}")?;
        }
        writer.flush()?;
    }

    let hits = match pattern {
        Some(pat) => Some(multi.query(pat, limit)?),
        None => None,
    };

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

fn cmd_watch(
    volume: &str,
    volumes: &[String],
    snapshot_dir: Option<PathBuf>,
    pipe: &str,
    poll_ms: u64,
) -> IndexResult<()> {
    let letters = resolve_volumes(volume, volumes)?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    run_daemon(letters, snapshot_dir, pipe.to_string(), poll_ms, stop_flag)
}

fn run_daemon(
    volume_letters: Vec<char>,
    snapshot_dir: Option<PathBuf>,
    pipe_name: String,
    poll_ms: u64,
    stop_flag: Arc<AtomicBool>,
) -> IndexResult<()> {
    let mut multi = MultiVolumeIndex::new();
    let mut watch_threads = Vec::with_capacity(volume_letters.len());
    let poll_interval = Duration::from_millis(poll_ms.max(5));

    for &letter in &volume_letters {
        let snap = snapshot_path_for(snapshot_dir.as_deref(), letter);
        let (vol_handle, index) = load_or_build_index(letter, snap.as_deref())?;
        let stats = index.stats();
        eprintln!(
            "[ntfs-index] Ready on {} ({} entries in {:.2} ms)",
            stats.volume, stats.entry_count, stats.initial_scan_ms
        );

        let shared_vol = Arc::new(RwLock::new(index));
        multi.add_shared_volume(Arc::clone(&shared_vol));

        let watch_stop = Arc::clone(&stop_flag);
        let handle = std::thread::Builder::new()
            .name(format!("usn-watcher-{letter}"))
            .spawn(move || {
                if let Err(err) = run_usn_watch_loop(vol_handle, shared_vol, watch_stop, poll_interval) {
                    eprintln!("[ntfs-index] USN watcher ({letter}:) stopped with error: {err}");
                }
            })?;
        watch_threads.push(handle);
    }

    let multi = Arc::new(multi);
    let _ = trim_current_process_working_set();
    eprintln!("[ntfs-index] Listening on {pipe_name}");
    let server_res = PipeServer::new(&pipe_name).serve(Arc::clone(&multi), Arc::clone(&stop_flag));

    stop_flag.store(true, Ordering::Release);
    for th in watch_threads {
        let _ = th.join();
    }

    if let Some(ref dir) = snapshot_dir {
        for &letter in &volume_letters {
            if let Some(shared) = multi.get_shared_volume(letter) {
                if let Ok(guard) = shared.read() {
                    if let Some(path) = snapshot_path_for(Some(dir.as_path()), letter) {
                        if let Err(err) = guard.save_snapshot(&path) {
                            eprintln!(
                                "[ntfs-index] warning: failed to save snapshot {}: {err}",
                                path.display()
                            );
                        }
                    }
                }
            }
        }
    }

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

fn cmd_service(
    volume: &str,
    volumes: &[String],
    snapshot_dir: Option<PathBuf>,
    pipe: &str,
    poll_ms: u64,
) -> IndexResult<()> {
    let letters = resolve_volumes(volume, volumes)?;
    let _ = SERVICE_CONFIG.set(ServiceConfig {
        volumes: letters,
        snapshot_dir,
        pipe: pipe.to_string(),
        poll_ms,
    });

    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| {
        ntfs_index::IndexError::Protocol(format!("service_dispatcher::start failed: {e}"))
    })
}

fn windows_service_main(_arguments: Vec<OsString>) {
    let cfg = SERVICE_CONFIG.get().cloned().unwrap_or(ServiceConfig {
        volumes: vec!['C'],
        snapshot_dir: None,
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

    let exit_code = match run_daemon(
        cfg.volumes,
        cfg.snapshot_dir,
        cfg.pipe,
        cfg.poll_ms,
        stop_flag,
    ) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_multi_volumes_flag() {
        let cli = Cli::try_parse_from([
            "ntfs-index",
            "watch",
            "--volumes",
            "C,D",
            "--snapshot-dir",
            r"C:\Temp\snaps",
        ])
        .expect("CLI parse must succeed");

        match cli.command {
            Commands::Watch {
                volume,
                volumes,
                snapshot_dir,
                ..
            } => {
                let resolved = resolve_volumes(&volume, &volumes).expect("resolve_volumes");
                assert_eq!(resolved, vec!['C', 'D']);
                assert_eq!(snapshot_dir, Some(PathBuf::from(r"C:\Temp\snaps")));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
