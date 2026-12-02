#![cfg(windows)]

use std::fs;
use std::mem::size_of;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{to_wide_null, OwnedScHandle, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST};
use windows::Win32::System::Services::{
    ChangeServiceConfigW, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
    QueryServiceStatusEx, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_AUTO_START, SERVICE_BOOT_START, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
    SERVICE_DISABLED, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOPPED, SERVICE_SYSTEM_START, SERVICE_CHANGE_CONFIG,
};

#[derive(Debug, Error)]
pub enum SvcOptError {
    #[error(transparent)]
    Win(#[from] WinError),
    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Refusing to mutate protected critical OS service '{0}'")]
    ProtectedService(String),
}

pub type SvcOptResult<T> = Result<T, SvcOptError>;

/// Services critiques protégés que `win-svc-opt` refuse strictement de modifier.
pub const PROTECTED_SERVICES: &[&str] = &[
    "RpcSs",
    "DcomLaunch",
    "EventLog",
    "BFE",
    "mpssvc",
    "WinDefend",
    "Dhcp",
    "Dnscache",
    "LanmanWorkstation",
    "LanmanServer",
    "Schedule",
    "PlugPlay",
    "Power",
    "ProfSvc",
    "SamSs",
    "VaultSvc",
    "Winmgmt",
    "WinTurboIndex",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetStartKind {
    Disabled,
    Demand,
}

impl TargetStartKind {
    fn to_win32(self) -> SERVICE_START_TYPE {
        match self {
            Self::Disabled => SERVICE_DISABLED,
            Self::Demand => SERVICE_DEMAND_START,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ServiceProfileEntry {
    pub name: &'static str,
    pub category: &'static str,
    pub reason: &'static str,
    pub target_start: TargetStartKind,
    pub optional_flag: bool,
}

/// Catalogue curé de services Windows 10 non critiques (télémétrie, diagnostic, bloat Xbox/Fax/Maps).
pub const CURATED_SERVICES: &[ServiceProfileEntry] = &[
    ServiceProfileEntry {
        name: "DiagTrack",
        category: "telemetry",
        reason: "Connected User Experiences and Telemetry background uploader",
        target_start: TargetStartKind::Disabled,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "dmwappushservice",
        category: "telemetry",
        reason: "WAP Push Message Routing Service for telemetry",
        target_start: TargetStartKind::Disabled,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "MapsBroker",
        category: "bloat",
        reason: "Downloaded Maps Manager background updater",
        target_start: TargetStartKind::Disabled,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "RetailDemo",
        category: "bloat",
        reason: "Retail Demo mode service",
        target_start: TargetStartKind::Disabled,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "Fax",
        category: "legacy",
        reason: "Legacy Fax service",
        target_start: TargetStartKind::Disabled,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "RemoteRegistry",
        category: "security_idle",
        reason: "Remote Registry access service",
        target_start: TargetStartKind::Disabled,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "WMPNetworkSvc",
        category: "media_bloat",
        reason: "Windows Media Player Network Sharing Service",
        target_start: TargetStartKind::Disabled,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "XblAuthManager",
        category: "xbox",
        reason: "Xbox Live Auth Manager",
        target_start: TargetStartKind::Demand,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "XblGameSave",
        category: "xbox",
        reason: "Xbox Live Game Save sync",
        target_start: TargetStartKind::Demand,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "XboxNetApiSvc",
        category: "xbox",
        reason: "Xbox Live Networking Service",
        target_start: TargetStartKind::Demand,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "XboxGipSvc",
        category: "xbox",
        reason: "Xbox Accessory Management Service",
        target_start: TargetStartKind::Demand,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "lfsvc",
        category: "privacy",
        reason: "Geolocation background service",
        target_start: TargetStartKind::Demand,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "WerSvc",
        category: "telemetry",
        reason: "Windows Error Reporting crash upload service",
        target_start: TargetStartKind::Demand,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "wisvc",
        category: "telemetry",
        reason: "Windows Insider Service",
        target_start: TargetStartKind::Disabled,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "WalletService",
        category: "bloat",
        reason: "Microsoft Wallet background service",
        target_start: TargetStartKind::Disabled,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "PcaSvc",
        category: "compat",
        reason: "Program Compatibility Assistant background monitor",
        target_start: TargetStartKind::Demand,
        optional_flag: false,
    },
    ServiceProfileEntry {
        name: "SysMain",
        category: "perf_replaced",
        reason: "Superfetch replaced by WinTurbo win-mem + win-startup-cache",
        target_start: TargetStartKind::Disabled,
        optional_flag: true,
    },
    ServiceProfileEntry {
        name: "WSearch",
        category: "perf_replaced",
        reason: "Windows Search indexer replaced by WinTurboIndex (ntfs-index)",
        target_start: TargetStartKind::Disabled,
        optional_flag: true,
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceAuditItem {
    pub name: String,
    pub category: String,
    pub reason: String,
    pub exists: bool,
    pub current_start_type: Option<u32>,
    pub current_start_label: String,
    pub running: bool,
    pub target_start_type: u32,
    pub target_start_label: String,
    pub needs_change: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceAuditReport {
    pub scanned: usize,
    pub present: usize,
    pub actionable: usize,
    pub items: Vec<ServiceAuditItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceBackupEntry {
    pub name: String,
    pub original_start_type: u32,
    pub was_running: bool,
    pub applied_start_type: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceBackupManifest {
    pub schema_version: u32,
    pub entries: Vec<ServiceBackupEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceApplyReport {
    pub dry_run: bool,
    pub changed: usize,
    pub skipped: usize,
    pub backup_path: Option<String>,
    pub entries: Vec<ServiceBackupEntry>,
}

pub fn start_type_label(raw: u32) -> &'static str {
    if raw == SERVICE_BOOT_START.0 {
        "boot"
    } else if raw == SERVICE_SYSTEM_START.0 {
        "system"
    } else if raw == SERVICE_AUTO_START.0 {
        "auto"
    } else if raw == SERVICE_DEMAND_START.0 {
        "demand"
    } else if raw == SERVICE_DISABLED.0 {
        "disabled"
    } else {
        "unknown"
    }
}

pub fn is_protected_service(name: &str) -> bool {
    PROTECTED_SERVICES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(name))
}

fn open_scm(desired_access: u32) -> SvcOptResult<OwnedScHandle> {
    // SAFETY: `OpenSCManagerW(None, None, desired_access)` ouvre le gestionnaire SCM local.
    let raw = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), desired_access) }
        .map_err(|e| WinError::from_windows("OpenSCManagerW", e))?;
    // SAFETY: `raw` vient d'être retourné valide par `OpenSCManagerW` et sera libéré par `OwnedScHandle`.
    Ok(unsafe { OwnedScHandle::from_raw(raw, "OpenSCManagerW")? })
}

struct LiveServiceState {
    start_type: u32,
    running: bool,
}

fn query_live_service(scm: &OwnedScHandle, name: &str) -> SvcOptResult<Option<LiveServiceState>> {
    let wide = to_wide_null(name);
    // SAFETY: `scm.raw()` est un `SC_HANDLE` valide et `wide` est NUL-terminé.
    let svc_res = unsafe {
        OpenServiceW(
            scm.raw(),
            PCWSTR(wide.as_ptr()),
            SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
        )
    };
    let raw_svc = match svc_res {
        Ok(h) => h,
        Err(err) => {
            if err.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() {
                return Ok(None);
            }
            return Err(WinError::from_windows("OpenServiceW", err).into());
        }
    };
    // SAFETY: `raw_svc` est un `SC_HANDLE` valide ouvert avec droits de lecture.
    let svc = unsafe { OwnedScHandle::from_raw(raw_svc, "OpenServiceW")? };

    let mut needed: u32 = 0;
    // SAFETY: Premier appel de sondage de taille (`cbBufSize = 0`) standard Win32.
    let _ = unsafe { QueryServiceConfigW(svc.raw(), None, 0, &mut needed) };
    let buf_bytes = (needed as usize).max(size_of::<QUERY_SERVICE_CONFIGW>());
    let mut words = vec![0u64; buf_bytes.div_ceil(8)];
    // SAFETY: `words` fournit `buf_bytes` octets alignés sur 8 octets pour `QUERY_SERVICE_CONFIGW`.
    unsafe {
        QueryServiceConfigW(
            svc.raw(),
            Some(words.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
            (words.len() * 8) as u32,
            &mut needed,
        )
    }
    .map_err(|e| {
        if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() {
            WinError::from_windows("QueryServiceConfigW(buffer)", e)
        } else {
            WinError::from_windows("QueryServiceConfigW", e)
        }
    })?;

    // SAFETY: Le buffer `words` est désormais initialisé avec `QUERY_SERVICE_CONFIGW` en tête.
    let cfg = unsafe { &*words.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    let start_type = cfg.dwStartType.0;

    let mut status_proc = SERVICE_STATUS_PROCESS::default();
    let mut status_bytes: u32 = 0;
    // SAFETY: `status_proc` est un POD de taille exacte `size_of::<SERVICE_STATUS_PROCESS>()`.
    unsafe {
        QueryServiceStatusEx(
            svc.raw(),
            SC_STATUS_PROCESS_INFO,
            Some(std::slice::from_raw_parts_mut(
                (&mut status_proc as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                size_of::<SERVICE_STATUS_PROCESS>(),
            )),
            &mut status_bytes,
        )
    }
    .map_err(|e| WinError::from_windows("QueryServiceStatusEx", e))?;

    Ok(Some(LiveServiceState {
        start_type,
        running: status_proc.dwCurrentState == SERVICE_RUNNING,
    }))
}

pub fn audit_services(include_sysmain: bool, include_search: bool) -> SvcOptResult<ServiceAuditReport> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let mut items = Vec::with_capacity(CURATED_SERVICES.len());
    let mut present = 0usize;
    let mut actionable = 0usize;

    for entry in CURATED_SERVICES {
        if entry.optional_flag {
            if entry.name.eq_ignore_ascii_case("SysMain") && !include_sysmain {
                continue;
            }
            if entry.name.eq_ignore_ascii_case("WSearch") && !include_search {
                continue;
            }
        }
        let target_raw = entry.target_start.to_win32().0;
        let live = query_live_service(&scm, entry.name)?;
        match live {
            Some(state) => {
                present += 1;
                let already_stricter_disabled =
                    state.start_type == SERVICE_DISABLED.0 && entry.target_start == TargetStartKind::Demand;
                let needs_change = !already_stricter_disabled
                    && (state.start_type != target_raw
                        || (entry.target_start == TargetStartKind::Disabled && state.running));
                if needs_change {
                    actionable += 1;
                }
                items.push(ServiceAuditItem {
                    name: entry.name.to_string(),
                    category: entry.category.to_string(),
                    reason: entry.reason.to_string(),
                    exists: true,
                    current_start_type: Some(state.start_type),
                    current_start_label: start_type_label(state.start_type).to_string(),
                    running: state.running,
                    target_start_type: target_raw,
                    target_start_label: start_type_label(target_raw).to_string(),
                    needs_change,
                });
            }
            None => {
                items.push(ServiceAuditItem {
                    name: entry.name.to_string(),
                    category: entry.category.to_string(),
                    reason: entry.reason.to_string(),
                    exists: false,
                    current_start_type: None,
                    current_start_label: "missing".to_string(),
                    running: false,
                    target_start_type: target_raw,
                    target_start_label: start_type_label(target_raw).to_string(),
                    needs_change: false,
                });
            }
        }
    }

    Ok(ServiceAuditReport {
        scanned: items.len(),
        present,
        actionable,
        items,
    })
}

fn mutate_service(
    scm: &OwnedScHandle,
    name: &str,
    target_start: u32,
    stop_if_running: bool,
) -> SvcOptResult<()> {
    if is_protected_service(name) {
        return Err(SvcOptError::ProtectedService(name.to_string()));
    }
    let wide = to_wide_null(name);
    // SAFETY: `scm.raw()` est un `SC_HANDLE` valide; demande config/stop pour mise à jour réversible.
    let raw_svc = unsafe {
        OpenServiceW(
            scm.raw(),
            PCWSTR(wide.as_ptr()),
            SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | SERVICE_STOP,
        )
    }
    .map_err(|e| WinError::from_windows("OpenServiceW(mutate)", e))?;
    // SAFETY: `raw_svc` est valide et géré par `OwnedScHandle`.
    let svc = unsafe { OwnedScHandle::from_raw(raw_svc, "OpenServiceW(mutate)")? };

    if stop_if_running {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: `svc.raw()` est valide et `status` reçoit le statut de contrôle Win32.
        let _ = unsafe { ControlService(svc.raw(), SERVICE_CONTROL_STOP, &mut status) };
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            let mut st_proc = SERVICE_STATUS_PROCESS::default();
            let mut bytes = 0u32;
            // SAFETY: `st_proc` est un POD de taille `size_of::<SERVICE_STATUS_PROCESS>()`.
            let ok = unsafe {
                QueryServiceStatusEx(
                    svc.raw(),
                    SC_STATUS_PROCESS_INFO,
                    Some(std::slice::from_raw_parts_mut(
                        (&mut st_proc as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                        size_of::<SERVICE_STATUS_PROCESS>(),
                    )),
                    &mut bytes,
                )
            }
            .is_ok();
            if !ok || st_proc.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    // SAFETY: `ChangeServiceConfigW` ne modifie que `dwStartType` (`SERVICE_NO_CHANGE` pour le reste).
    unsafe {
        ChangeServiceConfigW(
            svc.raw(),
            windows::Win32::System::Services::ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(target_start),
            windows::Win32::System::Services::SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| WinError::from_windows("ChangeServiceConfigW", e))?;

    Ok(())
}

pub fn apply_service_optimizations(
    dry_run: bool,
    backup_path: &Path,
    include_sysmain: bool,
    include_search: bool,
) -> SvcOptResult<ServiceApplyReport> {
    let audit = audit_services(include_sysmain, include_search)?;
    let mut entries = Vec::new();
    let mut skipped = 0usize;

    for item in &audit.items {
        if !item.exists {
            continue;
        }
        if !item.needs_change {
            skipped += 1;
            continue;
        }
        let orig = item.current_start_type.unwrap_or(SERVICE_DEMAND_START.0);
        entries.push(ServiceBackupEntry {
            name: item.name.clone(),
            original_start_type: orig,
            was_running: item.running,
            applied_start_type: item.target_start_type,
        });
    }

    if !dry_run && !entries.is_empty() {
        if !backup_path.exists() {
            if let Some(parent) = backup_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|source| SvcOptError::Io {
                        path: parent.display().to_string(),
                        source,
                    })?;
                }
            }
            let manifest = ServiceBackupManifest {
                schema_version: 1,
                entries: entries.clone(),
            };
            let json = serde_json::to_string_pretty(&manifest)?;
            fs::write(backup_path, json).map_err(|source| SvcOptError::Io {
                path: backup_path.display().to_string(),
                source,
            })?;
        }

        let scm = open_scm(SC_MANAGER_CONNECT)?;
        for entry in &entries {
            let stop_now = entry.applied_start_type == SERVICE_DISABLED.0 && entry.was_running;
            mutate_service(&scm, &entry.name, entry.applied_start_type, stop_now)?;
        }
    }

    Ok(ServiceApplyReport {
        dry_run,
        changed: entries.len(),
        skipped,
        backup_path: if !dry_run && !entries.is_empty() {
            Some(backup_path.display().to_string())
        } else {
            None
        },
        entries,
    })
}

pub fn restore_service_optimizations(
    dry_run: bool,
    backup_path: &Path,
) -> SvcOptResult<ServiceApplyReport> {
    let raw = fs::read_to_string(backup_path).map_err(|source| SvcOptError::Io {
        path: backup_path.display().to_string(),
        source,
    })?;
    let manifest: ServiceBackupManifest = serde_json::from_str(&raw)?;
    if !dry_run {
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        for entry in &manifest.entries {
            mutate_service(&scm, &entry.name, entry.original_start_type, false)?;
        }
    }
    Ok(ServiceApplyReport {
        dry_run,
        changed: manifest.entries.len(),
        skipped: 0,
        backup_path: Some(backup_path.display().to_string()),
        entries: manifest.entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_catalog_excludes_all_protected_os_services() {
        for item in CURATED_SERVICES {
            assert!(
                !is_protected_service(item.name),
                "curated service {} must not overlap protected OS list",
                item.name
            );
        }
        assert!(is_protected_service("rpcss"));
        assert!(is_protected_service("WinDefend"));
    }

    #[test]
    fn backup_manifest_json_roundtrips() {
        let m = ServiceBackupManifest {
            schema_version: 1,
            entries: vec![ServiceBackupEntry {
                name: "DiagTrack".to_string(),
                original_start_type: SERVICE_AUTO_START.0,
                was_running: true,
                applied_start_type: SERVICE_DISABLED.0,
            }],
        };
        let s = serde_json::to_string(&m).expect("serialize");
        let parsed: ServiceBackupManifest = serde_json::from_str(&s).expect("deserialize");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].name, "DiagTrack");
    }

    #[test]
    fn readonly_audit_succeeds_on_local_windows() {
        let report = audit_services(false, false).expect("audit_services");
        assert!(report.scanned >= 15);
    }

    #[test]
    fn mutate_refuses_protected_service_before_scm_write() {
        let scm = open_scm(SC_MANAGER_CONNECT).expect("open_scm");
        let err = mutate_service(&scm, "WinDefend", SERVICE_DISABLED.0, false)
            .expect_err("must reject protected service");
        assert!(matches!(err, SvcOptError::ProtectedService(_)));
    }
}
