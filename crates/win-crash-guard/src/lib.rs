#![cfg(windows)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{to_wide_null, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, HANDLE};
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, QueryAllTracesW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_PROPERTIES, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::EventLog::{
    CloseEventLog, OpenEventLogW, ReadEventLogW, EVENTLOGRECORD, READ_EVENT_LOG_READ_FLAGS,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
    REG_SZ, REG_VALUE_TYPE,
};

const WER_LOCALDUMPS_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps";
const MAX_ETW_SESSIONS: usize = 64;
const ETW_NAME_CAPACITY: usize = 256;

/// System ETW sessions that must NEVER be stopped by `reap-etw`.
pub const PROTECTED_ETW_PREFIXES: &[&str] = &[
    "NT Kernel Logger",
    "Circular Kernel Context Logger",
    "EventLog-",
    "Defender",
    "Diagtrack",
    "ReadyBoot",
    "WdiContextLog",
    "ScreenOnPowerStudyTraceSession",
    "WiFiSession",
    "LwtNetLog",
    "NtfsLog",
];

#[derive(Debug, Error)]
pub enum CrashGuardError {
    #[error(transparent)]
    Win(#[from] WinError),
    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Refusing to stop protected ETW session '{0}'")]
    ProtectedEtwSession(String),
}

pub type CrashGuardResult<T> = Result<T, CrashGuardError>;

struct RegKeyGuard(HKEY);
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is a valid opened registry key handle.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

struct EventLogGuard(HANDLE);
impl Drop for EventLogGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was opened via `OpenEventLogW`.
            let _ = unsafe { CloseEventLog(self.0) };
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WerLocalDumpsState {
    pub key_exists: bool,
    pub dump_count: Option<u32>,
    pub dump_type: Option<u32>,
    pub dump_folder: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WerBackupManifest {
    pub schema_version: u32,
    pub original: WerLocalDumpsState,
    pub applied_dump_count: u32,
    pub applied_dump_type: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WerApplyReport {
    pub dry_run: bool,
    pub applied_dump_count: u32,
    pub applied_dump_type: u32,
    pub backup_path: Option<String>,
    pub previous: WerLocalDumpsState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashCulprit {
    pub source: String,
    pub event_id: u32,
    pub executable: String,
    pub count: u32,
    pub last_time_generated: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwSessionInfo {
    pub name: String,
    pub protected: bool,
    pub buffer_size_kb: u32,
    pub buffers_written: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashAuditReport {
    pub hours_window: u32,
    pub crash_events_scanned: usize,
    pub crash_culprits: Vec<CrashCulprit>,
    pub wer_local_dumps: WerLocalDumpsState,
    pub active_etw_sessions: Vec<EtwSessionInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReapEtwReport {
    pub dry_run: bool,
    pub prefix: String,
    pub matched_sessions: Vec<String>,
    pub stopped_sessions: Vec<String>,
    pub skipped_protected: Vec<String>,
}

pub fn is_protected_etw_session(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    PROTECTED_ETW_PREFIXES
        .iter()
        .any(|p| lower.starts_with(&p.to_ascii_lowercase()))
}

fn read_reg_dword(hkey: HKEY, name: &str) -> Option<u32> {
    let wide = to_wide_null(name);
    let mut ty = REG_VALUE_TYPE(0);
    let mut val: u32 = 0;
    let mut cb = size_of::<u32>() as u32;
    // SAFETY: `hkey` is open; `val` holds 4 bytes for `REG_DWORD`.
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut ty),
            Some((&mut val as *mut u32).cast::<u8>()),
            Some(&mut cb),
        )
    };
    if res.is_ok() && ty == REG_DWORD && cb == 4 {
        Some(val)
    } else {
        None
    }
}

fn read_reg_string(hkey: HKEY, name: &str) -> Option<String> {
    let wide = to_wide_null(name);
    let mut ty = REG_VALUE_TYPE(0);
    let mut cb: u32 = 0;
    // SAFETY: First call queries byte length of the string value.
    let res = unsafe { RegQueryValueExW(hkey, PCWSTR(wide.as_ptr()), None, Some(&mut ty), None, Some(&mut cb)) };
    if res.is_err() || cb == 0 || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
        return None;
    }
    let mut buf = vec![0u16; (cb as usize).div_ceil(2)];
    // SAFETY: `buf` is large enough for `cb` bytes.
    let res2 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&mut cb),
        )
    };
    if res2.is_err() {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

pub fn query_wer_local_dumps() -> CrashGuardResult<WerLocalDumpsState> {
    let subkey = to_wide_null(WER_LOCALDUMPS_SUBKEY);
    let mut hkey = HKEY::default();
    // SAFETY: Opening HKLM WER LocalDumps key read-only.
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(subkey.as_ptr()), 0, KEY_READ, &mut hkey) };
    if status.is_err() {
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(WerLocalDumpsState {
                key_exists: false,
                dump_count: None,
                dump_type: None,
                dump_folder: None,
            });
        }
        return Err(WinError::from_win32_code("RegOpenKeyExW(LocalDumps)", status).into());
    }
    let _guard = RegKeyGuard(hkey);
    Ok(WerLocalDumpsState {
        key_exists: true,
        dump_count: read_reg_dword(hkey, "DumpCount"),
        dump_type: read_reg_dword(hkey, "DumpType"),
        dump_folder: read_reg_string(hkey, "DumpFolder"),
    })
}

fn write_reg_dword(hkey: HKEY, name: &str, value: u32) -> CrashGuardResult<()> {
    let wide = to_wide_null(name);
    let bytes = value.to_ne_bytes();
    // SAFETY: `hkey` is open with `KEY_WRITE` and `bytes` is 4 bytes for `REG_DWORD`.
    let status = unsafe { RegSetValueExW(hkey, PCWSTR(wide.as_ptr()), 0, REG_DWORD, Some(&bytes)) };
    if status.is_err() {
        return Err(WinError::from_win32_code("RegSetValueExW(DWORD)", status).into());
    }
    Ok(())
}

fn delete_reg_value_ignore_missing(hkey: HKEY, name: &str) -> CrashGuardResult<()> {
    let wide = to_wide_null(name);
    // SAFETY: `hkey` is open with `KEY_WRITE`.
    let status = unsafe { RegDeleteValueW(hkey, PCWSTR(wide.as_ptr())) };
    if status.is_err() && status != ERROR_FILE_NOT_FOUND {
        return Err(WinError::from_win32_code("RegDeleteValueW", status).into());
    }
    Ok(())
}

pub fn apply_wer_local_dumps(
    dump_count: u32,
    dump_type: u32,
    backup_path: &Path,
    dry_run: bool,
) -> CrashGuardResult<WerApplyReport> {
    let count = dump_count.clamp(1, 10);
    let dtype = dump_type.clamp(0, 2);
    let previous = query_wer_local_dumps()?;

    if !dry_run {
        if !backup_path.exists() {
            if let Some(parent) = backup_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|source| CrashGuardError::Io {
                        path: parent.display().to_string(),
                        source,
                    })?;
                }
            }
            let manifest = WerBackupManifest {
                schema_version: 1,
                original: previous.clone(),
                applied_dump_count: count,
                applied_dump_type: dtype,
            };
            let json = serde_json::to_string_pretty(&manifest)?;
            fs::write(backup_path, json).map_err(|source| CrashGuardError::Io {
                path: backup_path.display().to_string(),
                source,
            })?;
        }

        let subkey = to_wide_null(WER_LOCALDUMPS_SUBKEY);
        let mut hkey = HKEY::default();
        // SAFETY: Create or open HKLM WER LocalDumps key with `KEY_WRITE`.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            )
        };
        if status.is_err() {
            return Err(WinError::from_win32_code("RegCreateKeyExW(LocalDumps)", status).into());
        }
        let _guard = RegKeyGuard(hkey);
        write_reg_dword(hkey, "DumpCount", count)?;
        write_reg_dword(hkey, "DumpType", dtype)?;
    }

    Ok(WerApplyReport {
        dry_run,
        applied_dump_count: count,
        applied_dump_type: dtype,
        backup_path: if dry_run {
            None
        } else {
            Some(backup_path.display().to_string())
        },
        previous,
    })
}

pub fn restore_wer_local_dumps(backup_path: &Path, dry_run: bool) -> CrashGuardResult<WerApplyReport> {
    let raw = fs::read_to_string(backup_path).map_err(|source| CrashGuardError::Io {
        path: backup_path.display().to_string(),
        source,
    })?;
    let manifest: WerBackupManifest = serde_json::from_str(&raw)?;
    let current = query_wer_local_dumps()?;

    if !dry_run {
        let subkey = to_wide_null(WER_LOCALDUMPS_SUBKEY);
        let mut hkey = HKEY::default();
        // SAFETY: Open HKLM WER LocalDumps key for restore.
        let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(subkey.as_ptr()), 0, KEY_WRITE, &mut hkey) };
        if status.is_ok() {
            let _guard = RegKeyGuard(hkey);
            match manifest.original.dump_count {
                Some(v) => write_reg_dword(hkey, "DumpCount", v)?,
                None => delete_reg_value_ignore_missing(hkey, "DumpCount")?,
            }
            match manifest.original.dump_type {
                Some(v) => write_reg_dword(hkey, "DumpType", v)?,
                None => delete_reg_value_ignore_missing(hkey, "DumpType")?,
            }
        }
    }

    Ok(WerApplyReport {
        dry_run,
        applied_dump_count: manifest.original.dump_count.unwrap_or(0),
        applied_dump_type: manifest.original.dump_type.unwrap_or(0),
        backup_path: Some(backup_path.display().to_string()),
        previous: current,
    })
}

fn build_etw_props_buf(name_wide: Option<&[u16]>) -> Vec<u64> {
    let props_sz = size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = ETW_NAME_CAPACITY * 2;
    let total = props_sz + name_bytes * 2;
    let mut words = vec![0u64; total.div_ceil(8)];
    // SAFETY: `words` is 8-byte aligned and large enough for `EVENT_TRACE_PROPERTIES` + session/log names.
    unsafe {
        let props = &mut *words.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        props.Wnode.BufferSize = (words.len() * 8) as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.LoggerNameOffset = props_sz as u32;
        props.LogFileNameOffset = (props_sz + name_bytes) as u32;
        if let Some(w) = name_wide {
            let max_units = ETW_NAME_CAPACITY.min(w.len());
            let dst = words.as_mut_ptr().cast::<u8>().add(props_sz).cast::<u16>();
            std::ptr::copy_nonoverlapping(w.as_ptr(), dst, max_units);
        }
    }
    words
}

pub fn list_active_etw_sessions() -> CrashGuardResult<Vec<EtwSessionInfo>> {
    let mut buffers: Vec<Vec<u64>> = (0..MAX_ETW_SESSIONS).map(|_| build_etw_props_buf(None)).collect();
    let mut ptrs: Vec<*mut EVENT_TRACE_PROPERTIES> = buffers
        .iter_mut()
        .map(|b| b.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>())
        .collect();
    let mut session_count: u32 = 0;

    // SAFETY: `ptrs` holds `MAX_ETW_SESSIONS` initialized `EVENT_TRACE_PROPERTIES` pointers.
    let status = unsafe { QueryAllTracesW(&mut ptrs, &mut session_count) };
    if status.is_err() && session_count == 0 {
        return Err(WinError::from_win32_code("QueryAllTracesW", status).into());
    }

    let count = (session_count as usize).min(MAX_ETW_SESSIONS);
    let mut out = Vec::with_capacity(count);
    for buf in buffers.iter().take(count) {
        // SAFETY: `QueryAllTracesW` populated `EVENT_TRACE_PROPERTIES` and logger name string.
        unsafe {
            let props = &*buf.as_ptr().cast::<EVENT_TRACE_PROPERTIES>();
            let name = if props.LoggerNameOffset > 0
                && (props.LoggerNameOffset as usize) < buf.len() * 8
            {
                let start = buf.as_ptr().cast::<u8>().add(props.LoggerNameOffset as usize).cast::<u16>();
                let max_u16 = (buf.len() * 8 - props.LoggerNameOffset as usize) / 2;
                let slice = std::slice::from_raw_parts(start, max_u16);
                let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                String::from_utf16_lossy(&slice[..len])
            } else {
                String::new()
            };
            if !name.is_empty() {
                out.push(EtwSessionInfo {
                    protected: is_protected_etw_session(&name),
                    name,
                    buffer_size_kb: props.BufferSize,
                    buffers_written: props.BuffersWritten,
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn reap_etw_sessions(prefix: &str, dry_run: bool) -> CrashGuardResult<ReapEtwReport> {
    let active = list_active_etw_sessions()?;
    let lower_prefix = prefix.to_ascii_lowercase();
    let mut matched = Vec::new();
    let mut stopped = Vec::new();
    let mut skipped = Vec::new();

    for s in active {
        if !lower_prefix.is_empty() && !s.name.to_ascii_lowercase().starts_with(&lower_prefix) {
            continue;
        }
        if s.protected {
            skipped.push(s.name);
            continue;
        }
        matched.push(s.name.clone());
        if !dry_run {
            let wide = to_wide_null(&s.name);
            let mut props_buf = build_etw_props_buf(Some(&wide));
            // SAFETY: Stops only non-protected user-matched ETW sessions.
            let status = unsafe {
                ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    PCWSTR(wide.as_ptr()),
                    props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                    EVENT_TRACE_CONTROL_STOP,
                )
            };
            if status.is_ok() {
                stopped.push(s.name);
            }
        }
    }

    Ok(ReapEtwReport {
        dry_run,
        prefix: prefix.to_string(),
        matched_sessions: matched,
        stopped_sessions: stopped,
        skipped_protected: skipped,
    })
}

fn parse_utf16_z(bytes: &[u8]) -> (String, usize) {
    let mut units = Vec::new();
    let mut idx = 0usize;
    while idx + 1 < bytes.len() {
        let u = u16::from_le_bytes([bytes[idx], bytes[idx + 1]]);
        idx += 2;
        if u == 0 {
            break;
        }
        units.push(u);
    }
    (String::from_utf16_lossy(&units), idx)
}

pub fn audit_crash_events(hours: u32) -> CrashGuardResult<(usize, Vec<CrashCulprit>)> {
    let log_name = to_wide_null("Application");
    // SAFETY: Opening local `Application` EventLog read-only.
    let handle = unsafe { OpenEventLogW(PCWSTR::null(), PCWSTR(log_name.as_ptr())) }
        .map_err(|e| WinError::from_windows("OpenEventLogW(Application)", e))?;
    let _guard = EventLogGuard(handle);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as u32;
    let cutoff = now_secs.saturating_sub(hours.saturating_mul(3600));

    let mut buf = vec![0u8; 64 * 1024];
    let mut counts: HashMap<(String, u32, String), (u32, u32)> = HashMap::new();
    let mut scanned = 0usize;
    let max_records = 4000usize;

    'outer: while scanned < max_records {
        let mut bytes_read: u32 = 0;
        let mut min_bytes: u32 = 0;
        // SAFETY: `buf` is valid for `buf.len()` bytes.
        let res = unsafe {
            ReadEventLogW(
                handle,
                READ_EVENT_LOG_READ_FLAGS(0x0004 | 0x0001), // EVENTLOG_BACKWARDS_READ | EVENTLOG_SEQUENTIAL_READ
                0,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut bytes_read,
                &mut min_bytes,
            )
        };
        if res.is_err() || bytes_read == 0 {
            break;
        }

        let mut offset = 0usize;
        let limit = (bytes_read as usize).min(buf.len());
        while offset + size_of::<EVENTLOGRECORD>() <= limit {
            // SAFETY: `offset + size_of::<EVENTLOGRECORD>() <= limit`, aligned read via `read_unaligned`.
            let rec: EVENTLOGRECORD = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<EVENTLOGRECORD>())
            };
            let rec_len = rec.Length as usize;
            if rec_len < size_of::<EVENTLOGRECORD>() || offset + rec_len > limit {
                break;
            }
            scanned += 1;
            if rec.TimeGenerated < cutoff {
                break 'outer;
            }

            let event_id = rec.EventID & 0xFFFF;
            if event_id == 1000 || event_id == 1001 {
                let rec_slice = &buf[offset..offset + rec_len];
                let after_hdr = size_of::<EVENTLOGRECORD>();
                let (source_name, _) = if after_hdr < rec_slice.len() {
                    parse_utf16_z(&rec_slice[after_hdr..])
                } else {
                    (String::new(), 0)
                };

                let is_app_crash = source_name.eq_ignore_ascii_case("Application Error")
                    || source_name.eq_ignore_ascii_case("Windows Error Reporting");
                if is_app_crash {
                    let str_off = rec.StringOffset as usize;
                    let exe = if str_off < rec_slice.len() && rec.NumStrings > 0 {
                        let (first, used) = parse_utf16_z(&rec_slice[str_off..]);
                        if source_name.eq_ignore_ascii_case("Windows Error Reporting")
                            && rec.NumStrings >= 6
                        {
                            // String 5/6 often holds AppName, keep first readable token or AppName.
                            let mut pos = str_off + used;
                            let mut app_guess = first;
                            for idx in 1..rec.NumStrings.min(7) {
                                if pos >= rec_slice.len() {
                                    break;
                                }
                                let (s, u) = parse_utf16_z(&rec_slice[pos..]);
                                pos += u;
                                if idx == 5 && !s.is_empty() {
                                    app_guess = s;
                                }
                            }
                            app_guess
                        } else {
                            first
                        }
                    } else {
                        "unknown".to_string()
                    };
                    let key = (source_name, event_id, exe);
                    let entry = counts.entry(key).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(1);
                    entry.1 = entry.1.max(rec.TimeGenerated);
                }
            }
            offset += rec_len;
        }
    }

    let mut culprits: Vec<CrashCulprit> = counts
        .into_iter()
        .map(|((source, event_id, executable), (count, last_time_generated))| CrashCulprit {
            source,
            event_id,
            executable,
            count,
            last_time_generated,
        })
        .collect();
    culprits.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.executable.cmp(&b.executable)));
    Ok((scanned, culprits))
}

pub fn run_audit(hours: u32) -> CrashGuardResult<CrashAuditReport> {
    let (crash_events_scanned, crash_culprits) = audit_crash_events(hours)?;
    let wer_local_dumps = query_wer_local_dumps()?;
    let active_etw_sessions = list_active_etw_sessions().unwrap_or_default();
    Ok(CrashAuditReport {
        hours_window: hours,
        crash_events_scanned,
        crash_culprits,
        wer_local_dumps,
        active_etw_sessions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_etw_sessions_are_never_reaped() {
        assert!(is_protected_etw_session("NT Kernel Logger"));
        assert!(is_protected_etw_session("EventLog-System"));
        assert!(is_protected_etw_session("DefenderApiLogger"));
        assert!(!is_protected_etw_session("BetterW10-WinGuard-1234"));
    }

    #[test]
    fn wer_backup_manifest_json_roundtrip() {
        let m = WerBackupManifest {
            schema_version: 1,
            original: WerLocalDumpsState {
                key_exists: false,
                dump_count: None,
                dump_type: None,
                dump_folder: None,
            },
            applied_dump_count: 2,
            applied_dump_type: 1,
        };
        let json = serde_json::to_string(&m).expect("serialize");
        let parsed: WerBackupManifest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.applied_dump_count, 2);
        assert!(!parsed.original.key_exists);
    }

    #[test]
    fn readonly_audit_succeeds_without_errors() {
        let rep = run_audit(24).expect("run_audit");
        assert_eq!(rep.hours_window, 24);
        assert!(!is_protected_etw_session("BetterW10-Test"));
    }
}
