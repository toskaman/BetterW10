#![cfg(windows)]

//! Safe, read-only-by-default and 100% reversible Windows 10 Explorer shell extension,
//! startup entry, scheduled task/service, and Defender dev-exclusion auditor & manager.

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{to_wide_null, WinError};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY, KEY_WRITE, REG_BINARY, REG_CREATED_NEW_KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
};

/// Default backup manifest filename created before mutating registry state.
pub const DEFAULT_BACKUP_FILE: &str = "shell-backup.json";

/// Explorer context menu handler registry scopes under `HKCR`.
pub const CONTEXT_MENU_SCOPES: &[&str] = &[
    r"*\shellex\ContextMenuHandlers",
    r"Directory\shellex\ContextMenuHandlers",
    r"Directory\Background\shellex\ContextMenuHandlers",
    r"Folder\shellex\ContextMenuHandlers",
    r"Drive\shellex\ContextMenuHandlers",
];

/// Relative path for Windows' built-in shell extension blocklist.
pub const SHELL_EXTENSIONS_BLOCKED_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_WOW64_SUBKEY: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE_WOW64_SUBKEY: &str =
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";
const STARTUP_APPROVED_RUN_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const STARTUP_APPROVED_RUN32_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";
const DEFENDER_EXCLUSIONS_PATHS_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths";
const SERVICES_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services";
const TASK_CACHE_TREE_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";

/// Typed error set for `win-shell-audit`.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("Win32 error: {0}")]
    Win(#[from] WinError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("access denied opening or modifying {hive}\\{path}")]
    AccessDenied { hive: RegistryHive, path: String },

    #[error("invalid CLSID '{0}': expected {{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}}")]
    InvalidClsid(String),

    #[error("invalid registry hive '{0}': expected hkcu, hklm, or hkcr")]
    InvalidHive(String),

    #[error("invalid backup manifest: {0}")]
    InvalidBackup(String),

    #[error("startup entry '{0}' not found in {1}")]
    StartupEntryNotFound(String, String),
}

/// Result alias for `win-shell-audit`.
pub type AuditResult<T> = Result<T, AuditError>;

/// Predefined Windows registry root hives supported by this auditor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RegistryHive {
    Hkcr,
    Hkcu,
    Hklm,
}

impl RegistryHive {
    /// Returns the predefined Win32 `HKEY` constant (must never be closed).
    #[inline]
    pub const fn as_hkey(self) -> HKEY {
        match self {
            Self::Hkcr => HKEY_CLASSES_ROOT,
            Self::Hkcu => HKEY_CURRENT_USER,
            Self::Hklm => HKEY_LOCAL_MACHINE,
        }
    }

    /// Returns the short canonical hive label (`HKCR`, `HKCU`, `HKLM`).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hkcr => "HKCR",
            Self::Hkcu => "HKCU",
            Self::Hklm => "HKLM",
        }
    }
}

impl fmt::Display for RegistryHive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RegistryHive {
    type Err = AuditError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "HKCU" | "HKEY_CURRENT_USER" => Ok(Self::Hkcu),
            "HKLM" | "HKEY_LOCAL_MACHINE" => Ok(Self::Hklm),
            "HKCR" | "HKEY_CLASSES_ROOT" => Ok(Self::Hkcr),
            _ => Err(AuditError::InvalidHive(s.to_string())),
        }
    }
}

/// Raw Win32 registry value representation read from `RegEnumValueW` / `RegQueryValueExW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRegValue {
    pub name: String,
    pub value_type: u32,
    pub data: Vec<u8>,
}

impl RawRegValue {
    /// Decodes UTF-16 string data when `value_type` is `REG_SZ` or `REG_EXPAND_SZ`.
    pub fn as_string(&self) -> Option<String> {
        if self.value_type != REG_SZ.0 && self.value_type != REG_EXPAND_SZ.0 {
            return None;
        }
        Some(decode_utf16_bytes(&self.data))
    }

    /// Decodes a little-endian `u32` when `value_type` is `REG_DWORD`.
    pub fn as_dword(&self) -> Option<u32> {
        if self.value_type != REG_DWORD.0 || self.data.len() < 4 {
            return None;
        }
        let bytes: [u8; 4] = self.data[..4].try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }
}

/// RAII wrapper around an opened or created Win32 `HKEY` closed automatically via `RegCloseKey`.
///
/// Predefined root handles (`HKEY_CURRENT_USER`, `HKEY_LOCAL_MACHINE`, `HKEY_CLASSES_ROOT`) are
/// represented via [`RegistryHive`] and never wrapped in `OwnedHkey`.
#[derive(Debug)]
pub struct OwnedHkey(HKEY);

// SAFETY: An `HKEY` handle is safe to transfer across threads when not mutated concurrently without sync.
unsafe impl Send for OwnedHkey {}

impl OwnedHkey {
    /// Opens an existing subkey under `hive`. Returns `Ok(None)` if the key does not exist.
    pub fn open(hive: RegistryHive, subkey: &str, sam: REG_SAM_FLAGS) -> AuditResult<Option<Self>> {
        Self::open_relative(hive.as_hkey(), hive, subkey, sam)
    }

    /// Opens an existing child subkey relative to `self`. Returns `Ok(None)` if not found.
    pub fn open_subkey(&self, subkey: &str, sam: REG_SAM_FLAGS) -> AuditResult<Option<Self>> {
        Self::open_relative(self.0, RegistryHive::Hkcr, subkey, sam)
    }

    fn open_relative(
        parent: HKEY,
        hive_for_err: RegistryHive,
        subkey: &str,
        sam: REG_SAM_FLAGS,
    ) -> AuditResult<Option<Self>> {
        let wide = to_wide_null(subkey);
        let mut out = HKEY::default();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `out` is a valid out-pointer for `RegOpenKeyExW`.
        let status = unsafe { RegOpenKeyExW(parent, PCWSTR(wide.as_ptr()), 0, sam, &mut out) };
        match status {
            ERROR_SUCCESS => Ok(Some(Self(out))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            ERROR_ACCESS_DENIED => Err(AuditError::AccessDenied {
                hive: hive_for_err,
                path: subkey.to_string(),
            }),
            other => Err(WinError::from_win32_code("RegOpenKeyExW", other).into()),
        }
    }

    /// Creates or opens a non-volatile subkey under `hive`.
    /// Returns `(OwnedHkey, created_new)` where `created_new` is `true` if newly created.
    pub fn create(
        hive: RegistryHive,
        subkey: &str,
        sam: REG_SAM_FLAGS,
    ) -> AuditResult<(Self, bool)> {
        let wide = to_wide_null(subkey);
        let mut out = HKEY::default();
        let mut disposition = Default::default();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `out` / `disposition` are valid mutable pointers.
        let status = unsafe {
            RegCreateKeyExW(
                hive.as_hkey(),
                PCWSTR(wide.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                sam,
                None,
                &mut out,
                Some(&mut disposition),
            )
        };
        match status {
            ERROR_SUCCESS => Ok((Self(out), disposition == REG_CREATED_NEW_KEY)),
            ERROR_ACCESS_DENIED => Err(AuditError::AccessDenied {
                hive,
                path: subkey.to_string(),
            }),
            other => Err(WinError::from_win32_code("RegCreateKeyExW", other).into()),
        }
    }

    /// Returns the raw Win32 `HKEY` without transferring ownership.
    #[inline]
    pub fn raw(&self) -> HKEY {
        self.0
    }

    /// Enumerates all immediate subkey names using `RegEnumKeyExW`.
    pub fn enum_subkeys(&self) -> AuditResult<Vec<String>> {
        let mut names = Vec::new();
        let mut index: u32 = 0;
        let mut buf = vec![0u16; 260];

        loop {
            let mut len = buf.len() as u32;
            // SAFETY: `self.0` is an open `HKEY`, `buf` holds at least `len` `u16` elements, and `PWSTR::null()` skips class output.
            let status = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                    None,
                    PWSTR::null(),
                    None,
                    None,
                )
            };
            match status {
                ERROR_SUCCESS => {
                    let s = String::from_utf16_lossy(&buf[..len as usize]);
                    names.push(s);
                    index += 1;
                }
                ERROR_MORE_DATA => {
                    buf.resize(buf.len() * 2, 0);
                }
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(WinError::from_win32_code("RegEnumKeyExW", other).into()),
            }
        }
        Ok(names)
    }

    /// Enumerates all values under this key using `RegEnumValueW`.
    pub fn enum_values(&self) -> AuditResult<Vec<RawRegValue>> {
        let mut values = Vec::new();
        let mut index: u32 = 0;
        let mut name_buf = vec![0u16; 512];
        let mut data_buf = vec![0u8; 2048];

        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut reg_type: u32 = 0;

            // SAFETY: `self.0` is an open `HKEY`; `name_buf` and `data_buf` are valid buffers sized by `name_len` and `data_len`.
            let status = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut reg_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };

            match status {
                ERROR_SUCCESS => {
                    let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    values.push(RawRegValue {
                        name,
                        value_type: reg_type,
                        data: data_buf[..data_len as usize].to_vec(),
                    });
                    index += 1;
                }
                ERROR_MORE_DATA => {
                    if name_len as usize + 1 >= name_buf.len() {
                        name_buf.resize(name_buf.len() * 2, 0);
                    }
                    if data_len as usize > data_buf.len() {
                        data_buf.resize(data_len as usize, 0);
                    } else {
                        data_buf.resize(data_buf.len() * 2, 0);
                    }
                }
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(WinError::from_win32_code("RegEnumValueW", other).into()),
            }
        }
        Ok(values)
    }

    /// Queries a single value by name (`None` or `Some("")` for the `(Default)` value).
    pub fn query_value(&self, name: Option<&str>) -> AuditResult<Option<RawRegValue>> {
        let wide_name = name.map(to_wide_null);
        let name_pcwstr = wide_name
            .as_ref()
            .map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
        let mut data_buf = vec![0u8; 512];

        loop {
            let mut data_len = data_buf.len() as u32;
            let mut reg_type = REG_VALUE_TYPE(0);
            // SAFETY: `self.0` is open, `name_pcwstr` is either null or NUL-terminated UTF-16, and `data_buf` fits `data_len` bytes.
            let status = unsafe {
                RegQueryValueExW(
                    self.0,
                    name_pcwstr,
                    None,
                    Some(&mut reg_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            match status {
                ERROR_SUCCESS => {
                    return Ok(Some(RawRegValue {
                        name: name.unwrap_or("").to_string(),
                        value_type: reg_type.0,
                        data: data_buf[..data_len as usize].to_vec(),
                    }));
                }
                ERROR_FILE_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA => {
                    let needed = (data_len as usize).max(data_buf.len() * 2);
                    data_buf.resize(needed, 0);
                }
                other => return Err(WinError::from_win32_code("RegQueryValueExW", other).into()),
            }
        }
    }

    /// Queries a string value (`REG_SZ` or `REG_EXPAND_SZ`).
    pub fn query_string(&self, name: Option<&str>) -> AuditResult<Option<String>> {
        Ok(self.query_value(name)?.and_then(|v| v.as_string()))
    }

    /// Queries a `REG_DWORD` value.
    pub fn query_dword(&self, name: Option<&str>) -> AuditResult<Option<u32>> {
        Ok(self.query_value(name)?.and_then(|v| v.as_dword()))
    }

    /// Writes raw registry value bytes and type via `RegSetValueExW`.
    pub fn set_value(&self, name: &str, value_type: u32, data: &[u8]) -> AuditResult<()> {
        let wide_name = to_wide_null(name);
        // SAFETY: `self.0` is open with write access and `wide_name` is NUL-terminated UTF-16.
        let status = unsafe {
            RegSetValueExW(
                self.0,
                PCWSTR(wide_name.as_ptr()),
                0,
                REG_VALUE_TYPE(value_type),
                Some(data),
            )
        };
        check_write_status("RegSetValueExW", status, name)
    }

    /// Writes a `REG_SZ` string value (UTF-16LE NUL-terminated).
    pub fn set_string(&self, name: &str, value: &str) -> AuditResult<()> {
        let bytes = encode_utf16_bytes(value);
        self.set_value(name, REG_SZ.0, &bytes)
    }

    /// Deletes a named value from this key. Returns `Ok(false)` if it did not exist.
    pub fn delete_value(&self, name: &str) -> AuditResult<bool> {
        let wide_name = to_wide_null(name);
        // SAFETY: `self.0` is open with `KEY_SET_VALUE` and `wide_name` is NUL-terminated UTF-16.
        let status = unsafe { RegDeleteValueW(self.0, PCWSTR(wide_name.as_ptr())) };
        match status {
            ERROR_SUCCESS => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            other => check_write_status("RegDeleteValueW", other, name).map(|()| false),
        }
    }

    /// Recursively deletes a subkey tree relative to this key (primarily for isolated HKCU test cleanup).
    pub fn delete_tree(&self, subkey: &str) -> AuditResult<()> {
        let wide = to_wide_null(subkey);
        // SAFETY: `self.0` is an open `HKEY` and `wide` is NUL-terminated UTF-16.
        let status = unsafe { RegDeleteTreeW(self.0, PCWSTR(wide.as_ptr())) };
        match status {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
            other => Err(WinError::from_win32_code("RegDeleteTreeW", other).into()),
        }
    }
}

impl Drop for OwnedHkey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned non-predefined `HKEY` opened or created by this wrapper.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

fn check_write_status(
    context: &'static str,
    status: WIN32_ERROR,
    target: &str,
) -> AuditResult<()> {
    match status {
        ERROR_SUCCESS => Ok(()),
        ERROR_ACCESS_DENIED => Err(AuditError::AccessDenied {
            hive: RegistryHive::Hklm,
            path: target.to_string(),
        }),
        other => Err(WinError::from_win32_code(context, other).into()),
    }
}

/// Classification of a shell extension handler, startup item, or service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandlerClassification {
    MicrosoftInbox,
    KnownSlowOrBloat,
    ThirdPartyUnknown,
}

/// Estimated Explorer / boot performance impact level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactLevel {
    Low,
    Medium,
    High,
}

/// Entry stored under `Shell Extensions\Blocked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedExtensionEntry {
    pub hive: RegistryHive,
    pub clsid: String,
    pub label: String,
}

/// Audited Explorer `ContextMenuHandlers` entry with resolved CLSID + DLL metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuHandler {
    pub scope: String,
    pub handler_name: String,
    pub clsid: Option<String>,
    pub clsid_name: Option<String>,
    pub dll_path: Option<String>,
    pub expanded_dll_path: Option<String>,
    pub dll_exists_on_disk: Option<bool>,
    pub threading_model: Option<String>,
    pub blocked_in_hkcu: bool,
    pub blocked_in_hklm: bool,
    pub classification: HandlerClassification,
    pub impact: ImpactLevel,
    pub reason: String,
}

/// Aggregate counts for a shell extension scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellScanSummary {
    pub total_handlers: usize,
    pub blocked_handlers: usize,
    pub microsoft_inbox: usize,
    pub known_slow_or_bloat: usize,
    pub third_party_unknown: usize,
}

/// Full read-only Explorer context menu and blocklist scan report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellScanReport {
    pub scanned_scopes: Vec<String>,
    pub blocked_hkcu: Vec<BlockedExtensionEntry>,
    pub blocked_hklm: Vec<BlockedExtensionEntry>,
    pub handlers: Vec<ContextMenuHandler>,
    pub summary: ShellScanSummary,
}

/// State derived from Windows `Explorer\StartupApproved\*` 12-byte binary flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupState {
    EnabledDefault,
    Enabled,
    Disabled,
    Unknown(u8),
}

/// Audited `Run` / `RunOnce` startup entry correlated with `StartupApproved`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    pub hive: RegistryHive,
    pub source_key: String,
    pub approved_key: String,
    pub name: String,
    pub command: String,
    pub executable_path: Option<String>,
    pub state: StartupState,
    pub approved_raw_hex: Option<String>,
    pub approved_filetime: Option<u64>,
    pub classification: HandlerClassification,
    pub impact: ImpactLevel,
    pub reason: String,
}

/// Read-only audit summary for auto-start Win32 services (`Start == 2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoStartService {
    pub service_name: String,
    pub display_name: Option<String>,
    pub image_path: Option<String>,
    pub classification: HandlerClassification,
    pub reason: String,
}

/// Read-only audit summary for non-Microsoft scheduled tasks under `TaskCache\Tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskEntry {
    pub task_path: String,
    pub id: Option<String>,
}

/// Summary statistics for `StartupReport`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupSummary {
    pub total_run_entries: usize,
    pub enabled_run_entries: usize,
    pub disabled_run_entries: usize,
    pub known_slow_or_bloat: usize,
    pub third_party_auto_services: usize,
    pub third_party_scheduled_tasks: usize,
}

/// Combined read-only startup (`Run*`, auto-start services, scheduled tasks) report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupReport {
    pub entries: Vec<StartupEntry>,
    pub third_party_auto_services: Vec<AutoStartService>,
    pub third_party_scheduled_tasks: Vec<ScheduledTaskEntry>,
    pub summary: StartupSummary,
}

/// Resolved metadata for a CLSID under `HKCR\CLSID\{...}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClsidInfo {
    pub clsid: String,
    pub name: Option<String>,
    pub dll_path: Option<String>,
    pub expanded_dll_path: Option<String>,
    pub threading_model: Option<String>,
}

/// Kind of reversible registry mutation tracked in [`BackupManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupOperationKind {
    ShellExtensionBlock,
    StartupApprovedToggle,
}

/// Exact serialized registry value payload for lossless restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedRegValue {
    pub value_type: u32,
    pub data_hex: String,
    pub display_text: Option<String>,
}

impl SerializedRegValue {
    /// Encodes a `REG_SZ` string into a [`SerializedRegValue`].
    pub fn from_reg_sz(text: &str) -> Self {
        let bytes = encode_utf16_bytes(text);
        Self {
            value_type: REG_SZ.0,
            data_hex: encode_hex(&bytes),
            display_text: Some(text.to_string()),
        }
    }

    /// Encodes raw bytes and Win32 value type into a [`SerializedRegValue`].
    pub fn from_raw(raw: &RawRegValue) -> Self {
        Self {
            value_type: raw.value_type,
            data_hex: encode_hex(&raw.data),
            display_text: raw.as_string(),
        }
    }

    /// Encodes raw bytes with an explicit Win32 value type.
    pub fn from_bytes(value_type: u32, bytes: &[u8], display_text: Option<String>) -> Self {
        Self {
            value_type,
            data_hex: encode_hex(bytes),
            display_text,
        }
    }

    /// Decodes `data_hex` back into raw bytes for `RegSetValueExW`.
    pub fn decode_bytes(&self) -> AuditResult<Vec<u8>> {
        decode_hex(&self.data_hex)
    }
}

/// Single reversible registry operation inside [`BackupManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryBackupEntry {
    pub kind: BackupOperationKind,
    pub hive: RegistryHive,
    pub key_path: String,
    pub value_name: String,
    pub key_existed_before: bool,
    pub previous_value: Option<SerializedRegValue>,
    pub applied_value: SerializedRegValue,
    pub metadata: Option<String>,
}

/// Reversible backup manifest written before applying changes (`shell-backup.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub version: u32,
    pub created_utc_epoch_secs: u64,
    pub operations: Vec<RegistryBackupEntry>,
}

/// Dry-run or applied outcome for `disable` / `disable-startup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisableOutcome {
    pub applied: bool,
    pub dry_run: bool,
    pub backup_file: PathBuf,
    pub already_in_target_state: bool,
    pub clsid_info: Option<ClsidInfo>,
    pub entry: RegistryBackupEntry,
}

/// Single action planned or executed during `restore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreAction {
    pub hive: RegistryHive,
    pub key_path: String,
    pub value_name: String,
    pub action: String,
}

/// Dry-run or applied outcome for `restore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreOutcome {
    pub applied: bool,
    pub dry_run: bool,
    pub backup_file: PathBuf,
    pub actions: Vec<RestoreAction>,
}

/// Result of querying a single Defender exclusion source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderSourceStatus {
    pub source: String,
    pub status: String,
    pub paths: Vec<String>,
}

/// Read-only Defender exclusion audit & dev-folder recommendation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderAuditReport {
    pub sources: Vec<DefenderSourceStatus>,
    pub active_exclusions: Vec<String>,
    pub recommended_dev_paths: Vec<String>,
    pub already_covered_paths: Vec<String>,
    pub missing_dev_paths: Vec<String>,
    pub powershell_add_command: Option<String>,
    pub elevated_powershell_command: Option<String>,
}

// ============================================================================
// Pure parsing, normalization, and classification helpers
// ============================================================================

/// Validates and normalizes a GUID/CLSID string into `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
pub fn normalize_clsid(input: &str) -> AuditResult<String> {
    let trimmed = input.trim();
    let core = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);

    let parts: Vec<&str> = core.split('-').collect();
    let expected_lens = [8usize, 4, 4, 4, 12];
    if parts.len() != 5
        || parts
            .iter()
            .zip(expected_lens)
            .any(|(p, len)| p.len() != len || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(AuditError::InvalidClsid(input.to_string()));
    }
    Ok(format!("{{{}}}", core.to_ascii_uppercase()))
}

/// Extracts a normalized `{CLSID}` from either a subkey default value or subkey name.
pub fn extract_clsid_candidate(default_val: Option<&str>, subkey_name: &str) -> Option<String> {
    if let Some(v) = default_val {
        if let Ok(clsid) = normalize_clsid(v) {
            return Some(clsid);
        }
    }
    normalize_clsid(subkey_name).ok()
}

/// Expands `%ENV_VAR%` segments in a Windows path or command string.
pub fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() {
                if let Some(val) = lookup_env_case_insensitive(var_name) {
                    out.push_str(&val);
                    rest = &after_start[end + 1..];
                    continue;
                }
            }
            out.push('%');
            out.push_str(var_name);
            out.push('%');
            rest = &after_start[end + 1..];
        } else {
            out.push('%');
            rest = after_start;
            break;
        }
    }
    out.push_str(rest);
    out
}

fn lookup_env_case_insensitive(name: &str) -> Option<String> {
    if let Ok(val) = std::env::var(name) {
        return Some(val);
    }
    std::env::vars_os().find_map(|(k, v)| {
        if k.to_string_lossy().eq_ignore_ascii_case(name) {
            Some(v.to_string_lossy().into_owned())
        } else {
            None
        }
    })
}

/// Extracts the executable path from a `Run` / `ImagePath` command line.
pub fn extract_executable_path(command: &str) -> Option<String> {
    let expanded = expand_env_vars(command.trim());
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = after_quote.find('"') {
            return Some(after_quote[..end_quote].to_string());
        }
    }
    // Unquoted path: prefer up to `.exe` / `.dll` / `.cmd` / `.bat` if spaces exist.
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".dll", ".cmd", ".bat", ".msi"] {
        if let Some(pos) = lower.find(ext) {
            let end = pos + ext.len();
            if trimmed.len() == end || trimmed.as_bytes()[end].is_ascii_whitespace() {
                return Some(trimmed[..end].to_string());
            }
        }
    }
    trimmed.split_whitespace().next().map(ToString::to_string)
}

/// Parses Windows `StartupApproved` `REG_BINARY` bytes (`[state, 0, 0, 0, FILETIME_LE_8]`).
pub fn parse_startup_approved(bytes: &[u8]) -> (StartupState, Option<u64>) {
    if bytes.is_empty() {
        return (StartupState::EnabledDefault, None);
    }
    let state_byte = bytes[0];
    let state = match state_byte {
        0x02 | 0x06 => StartupState::Enabled,
        0x03 | 0x07 => StartupState::Disabled,
        b if (b & 0x01) == 1 => StartupState::Disabled,
        b if (b & 0x02) == 0x02 => StartupState::Enabled,
        other => StartupState::Unknown(other),
    };
    let filetime = if bytes.len() >= 12 {
        let arr: [u8; 8] = bytes[4..12].try_into().unwrap_or([0; 8]);
        let ft = u64::from_le_bytes(arr);
        (ft != 0).then_some(ft)
    } else {
        None
    };
    (state, filetime)
}

/// Builds a canonical 12-byte `StartupApproved` `REG_BINARY` payload (`0x02` enabled, `0x03` disabled).
pub fn build_startup_approved_bytes(enabled: bool, filetime: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = if enabled { 0x02 } else { 0x03 };
    out[4..12].copy_from_slice(&filetime.to_le_bytes());
    out
}

/// Converts current Unix epoch time to a Windows `FILETIME` (100ns ticks since 1601-01-01).
fn current_windows_filetime() -> u64 {
    const UNIX_TO_WIN_EPOCH_100NS: u64 = 116_444_736_000_000_000;
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    UNIX_TO_WIN_EPOCH_100NS.saturating_add(secs.saturating_mul(10_000_000))
}

/// Classifies a shell handler, startup item, or service as Microsoft inbox,
/// known slow/bloat, or third-party unknown.
pub fn classify_component(
    name: &str,
    path_or_cmd: Option<&str>,
) -> (HandlerClassification, ImpactLevel, String) {
    let expanded_path = path_or_cmd.map(expand_env_vars).unwrap_or_default();
    let haystack = format!("{} {}", name, expanded_path).to_ascii_lowercase();

    // Known heavy or notorious Explorer / startup bloat patterns.
    const KNOWN_BLOAT: &[(&str, ImpactLevel, &str)] = &[
        ("onedrive", ImpactLevel::High, "OneDrive sync/shell overlay & startup"),
        ("filesyncshell", ImpactLevel::High, "OneDrive FileSyncShell extension"),
        ("dropbox", ImpactLevel::High, "Dropbox shell/sync extension"),
        ("googledrive", ImpactLevel::High, "Google Drive shell extension"),
        ("nextcloud", ImpactLevel::High, "Nextcloud sync shell extension"),
        ("owncloud", ImpactLevel::High, "ownCloud sync shell extension"),
        ("megasync", ImpactLevel::High, "MEGA sync shell extension"),
        ("adobe", ImpactLevel::High, "Adobe Creative Cloud / Acrobat shell integration"),
        ("acrobat", ImpactLevel::High, "Adobe Acrobat context menu / updater"),
        ("nvshext", ImpactLevel::Medium, "NVIDIA GPU desktop context menu handler"),
        ("igfxdtcm", ImpactLevel::Medium, "Intel Graphics desktop context menu handler"),
        ("atiamd", ImpactLevel::Medium, "AMD Radeon shell context menu handler"),
        ("amd", ImpactLevel::Medium, "AMD software/driver shell extension"),
        ("winrar", ImpactLevel::Medium, "WinRAR archive shell extension"),
        ("7-zip", ImpactLevel::Low, "7-Zip archive context menu handler"),
        ("7z", ImpactLevel::Low, "7-Zip archive context menu handler"),
        ("tortoisegit", ImpactLevel::High, "TortoiseGit icon/context menu handler"),
        ("tortoisesvn", ImpactLevel::High, "TortoiseSVN icon/context menu handler"),
        ("tortoisehg", ImpactLevel::High, "TortoiseHg icon/context menu handler"),
        ("ccleaner", ImpactLevel::High, "CCleaner background/context menu bloat"),
        ("mcafee", ImpactLevel::High, "McAfee AV shell/startup integration"),
        ("norton", ImpactLevel::High, "Norton AV shell/startup integration"),
        ("avast", ImpactLevel::High, "Avast AV shell/startup integration"),
        ("avg", ImpactLevel::High, "AVG AV shell/startup integration"),
        ("kaspersky", ImpactLevel::High, "Kaspersky AV shell/startup integration"),
        ("bitdefender", ImpactLevel::Medium, "Bitdefender shell integration"),
        ("edgeupdate", ImpactLevel::Medium, "Microsoft Edge background updater"),
        ("steam", ImpactLevel::Medium, "Steam client auto-launch"),
        ("epicgames", ImpactLevel::Medium, "Epic Games launcher auto-launch"),
        ("discord", ImpactLevel::Medium, "Discord client auto-launch"),
        ("spotify", ImpactLevel::Medium, "Spotify client auto-launch"),
        ("teams", ImpactLevel::High, "Microsoft Teams heavy startup client"),
        ("poweriso", ImpactLevel::Medium, "PowerISO shell context menu"),
        ("daemon tools", ImpactLevel::Medium, "Daemon Tools shell integration"),
    ];

    for (needle, impact, reason) in KNOWN_BLOAT {
        if haystack.contains(needle) {
            return (
                HandlerClassification::KnownSlowOrBloat,
                *impact,
                (*reason).to_string(),
            );
        }
    }

    // Microsoft inbox system binaries and standard OS shell paths.
    let is_inbox_path = [
        r"\windows\system32\",
        r"\windows\syswow64\",
        r"\windows\winsxs\",
        r"\windows\explorer.exe",
        r"\program files\windows defender\",
        r"\program files\windowsapps\microsoft.",
        "shell32.dll",
        "shlwapi.dll",
        "explorerframe.dll",
        "twinui.dll",
        "propsys.dll",
        "zipfldr.dll",
        "cabview.dll",
        "browselc.dll",
        "appresolver.dll",
        "syncengine.dll",
        "workfoldersshell.dll",
        "stobject.dll",
        "secureshell",
        "defender",
        "securityhealthsystray.exe",
    ]
    .iter()
    .any(|p| haystack.contains(p));

    if is_inbox_path {
        return (
            HandlerClassification::MicrosoftInbox,
            ImpactLevel::Low,
            "Windows inbox system component".to_string(),
        );
    }

    (
        HandlerClassification::ThirdPartyUnknown,
        ImpactLevel::Low,
        "Third-party or custom component".to_string(),
    )
}

// ============================================================================
// Registry auditing: ContextMenuHandlers & CLSID resolution
// ============================================================================

/// Reads all entries in `SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked`
/// for a given hive (`HKCU` or `HKLM`).
pub fn read_blocked_extensions(hive: RegistryHive) -> AuditResult<Vec<BlockedExtensionEntry>> {
    let key = match OwnedHkey::open(
        hive,
        SHELL_EXTENSIONS_BLOCKED_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        Ok(Some(k)) => k,
        Ok(None) | Err(AuditError::AccessDenied { .. }) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };

    let mut out = Vec::new();
    for val in key.enum_values()? {
        if let Ok(clsid) = normalize_clsid(&val.name) {
            out.push(BlockedExtensionEntry {
                hive,
                clsid,
                label: val.as_string().unwrap_or_default(),
            });
        }
    }
    Ok(out)
}

/// Resolves a CLSID's display name and `InprocServer32` DLL path from `HKCR\CLSID\{...}`
/// (checking 64-bit view first, then 32-bit WOW64 view).
pub fn resolve_clsid(clsid: &str) -> AuditResult<Option<ClsidInfo>> {
    let normalized = normalize_clsid(clsid)?;
    let subkey = format!(r"CLSID\{normalized}");

    for wow_flag in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        let Some(key) = OwnedHkey::open(RegistryHive::Hkcr, &subkey, KEY_READ | wow_flag)? else {
            continue;
        };
        let name = key.query_string(None)?.filter(|s| !s.is_empty());
        let mut dll_path = None;
        let mut threading_model = None;

        if let Some(inproc) = key.open_subkey("InprocServer32", KEY_READ | wow_flag)? {
            dll_path = inproc.query_string(None)?.filter(|s| !s.is_empty());
            threading_model = inproc
                .query_string(Some("ThreadingModel"))?
                .filter(|s| !s.is_empty());
        } else if let Some(local) = key.open_subkey("LocalServer32", KEY_READ | wow_flag)? {
            dll_path = local.query_string(None)?.filter(|s| !s.is_empty());
        }

        let expanded_dll_path = dll_path.as_deref().map(expand_env_vars);
        return Ok(Some(ClsidInfo {
            clsid: normalized,
            name,
            dll_path,
            expanded_dll_path,
            threading_model,
        }));
    }

    Ok(None)
}

/// Audits all Explorer `ContextMenuHandlers` across [`CONTEXT_MENU_SCOPES`] (read-only).
pub fn scan_context_menu_handlers() -> AuditResult<ShellScanReport> {
    let blocked_hkcu = read_blocked_extensions(RegistryHive::Hkcu)?;
    let blocked_hklm = read_blocked_extensions(RegistryHive::Hklm)?;

    let hkcu_set: BTreeSet<String> = blocked_hkcu.iter().map(|b| b.clsid.clone()).collect();
    let hklm_set: BTreeSet<String> = blocked_hklm.iter().map(|b| b.clsid.clone()).collect();

    let mut handlers = Vec::new();
    let mut clsid_cache: HashMap<String, Option<ClsidInfo>> = HashMap::new();

    for &scope_path in CONTEXT_MENU_SCOPES {
        let scope_label = scope_path
            .strip_suffix(r"\shellex\ContextMenuHandlers")
            .unwrap_or(scope_path)
            .to_string();

        let Some(scope_key) = OwnedHkey::open(RegistryHive::Hkcr, scope_path, KEY_READ)? else {
            continue;
        };

        for handler_name in scope_key.enum_subkeys()? {
            let Ok(Some(handler_key)) = scope_key.open_subkey(&handler_name, KEY_READ) else {
                continue;
            };
            let default_val = handler_key.query_string(None).ok().flatten();
            let clsid = extract_clsid_candidate(default_val.as_deref(), &handler_name);

            let info = if let Some(ref cid) = clsid {
                if let Some(cached) = clsid_cache.get(cid) {
                    cached.clone()
                } else {
                    let resolved = resolve_clsid(cid).ok().flatten();
                    clsid_cache.insert(cid.clone(), resolved.clone());
                    resolved
                }
            } else {
                None
            };

            let clsid_name = info.as_ref().and_then(|i| i.name.clone());
            let dll_path = info.as_ref().and_then(|i| i.dll_path.clone());
            let expanded_dll_path = info.as_ref().and_then(|i| i.expanded_dll_path.clone());
            let threading_model = info.as_ref().and_then(|i| i.threading_model.clone());
            let dll_exists_on_disk = expanded_dll_path
                .as_deref()
                .and_then(extract_executable_path)
                .map(|p| Path::new(&p).exists());

            let blocked_in_hkcu = clsid.as_ref().is_some_and(|c| hkcu_set.contains(c));
            let blocked_in_hklm = clsid.as_ref().is_some_and(|c| hklm_set.contains(c));

            let combined_name = format!(
                "{} {}",
                handler_name,
                clsid_name.as_deref().unwrap_or("")
            );
            let (classification, impact, reason) =
                classify_component(&combined_name, expanded_dll_path.as_deref());

            handlers.push(ContextMenuHandler {
                scope: scope_label.clone(),
                handler_name,
                clsid,
                clsid_name,
                dll_path,
                expanded_dll_path,
                dll_exists_on_disk,
                threading_model,
                blocked_in_hkcu,
                blocked_in_hklm,
                classification,
                impact,
                reason,
            });
        }
    }

    let mut summary = ShellScanSummary {
        total_handlers: handlers.len(),
        ..Default::default()
    };
    for h in &handlers {
        if h.blocked_in_hkcu || h.blocked_in_hklm {
            summary.blocked_handlers += 1;
        }
        match h.classification {
            HandlerClassification::MicrosoftInbox => summary.microsoft_inbox += 1,
            HandlerClassification::KnownSlowOrBloat => summary.known_slow_or_bloat += 1,
            HandlerClassification::ThirdPartyUnknown => summary.third_party_unknown += 1,
        }
    }

    Ok(ShellScanReport {
        scanned_scopes: CONTEXT_MENU_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        blocked_hkcu,
        blocked_hklm,
        handlers,
        summary,
    })
}

// ============================================================================
// Startup (`Run` / `RunOnce` / `StartupApproved`), Services & Scheduled Tasks
// ============================================================================

/// Scans `Run` / `RunOnce` entries in `HKCU` and `HKLM` (64-bit & WOW6432Node),
/// correlated with `Explorer\StartupApproved\Run*`, plus read-only auto-start services
/// and third-party scheduled tasks.
pub fn scan_startup() -> AuditResult<StartupReport> {
    let run_targets: &[(RegistryHive, &str, &str, REG_SAM_FLAGS)] = &[
        (
            RegistryHive::Hkcu,
            RUN_SUBKEY,
            STARTUP_APPROVED_RUN_SUBKEY,
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            RegistryHive::Hkcu,
            RUN_ONCE_SUBKEY,
            STARTUP_APPROVED_RUN_SUBKEY,
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            RegistryHive::Hklm,
            RUN_SUBKEY,
            STARTUP_APPROVED_RUN_SUBKEY,
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            RegistryHive::Hklm,
            RUN_ONCE_SUBKEY,
            STARTUP_APPROVED_RUN_SUBKEY,
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            RegistryHive::Hklm,
            RUN_WOW64_SUBKEY,
            STARTUP_APPROVED_RUN32_SUBKEY,
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            RegistryHive::Hklm,
            RUN_ONCE_WOW64_SUBKEY,
            STARTUP_APPROVED_RUN32_SUBKEY,
            KEY_READ | KEY_WOW64_64KEY,
        ),
    ];

    let mut entries = Vec::new();
    for &(hive, run_path, approved_path, sam) in run_targets {
        let Some(run_key) = open_readable_ignore_denied(hive, run_path, sam)? else {
            continue;
        };
        let approved_map = read_startup_approved_map(hive, approved_path, sam)?;

        for val in run_key.enum_values()? {
            if val.name.is_empty() {
                continue;
            }
            let command = val.as_string().unwrap_or_default();
            let executable_path = extract_executable_path(&command);

            let (state, approved_raw_hex, approved_filetime) =
                if let Some(raw_bytes) = approved_map.get(&val.name) {
                    let (st, ft) = parse_startup_approved(raw_bytes);
                    (st, Some(encode_hex(raw_bytes)), ft)
                } else {
                    (StartupState::EnabledDefault, None, None)
                };

            let (classification, impact, reason) =
                classify_component(&val.name, executable_path.as_deref().or(Some(&command)));

            entries.push(StartupEntry {
                hive,
                source_key: run_path.to_string(),
                approved_key: approved_path.to_string(),
                name: val.name,
                command,
                executable_path,
                state,
                approved_raw_hex,
                approved_filetime,
                classification,
                impact,
                reason,
            });
        }
    }

    let third_party_auto_services = scan_third_party_auto_services()?;
    let third_party_scheduled_tasks = scan_third_party_scheduled_tasks()?;

    let mut summary = StartupSummary {
        total_run_entries: entries.len(),
        third_party_auto_services: third_party_auto_services.len(),
        third_party_scheduled_tasks: third_party_scheduled_tasks.len(),
        ..Default::default()
    };

    for e in &entries {
        match e.state {
            StartupState::EnabledDefault | StartupState::Enabled => summary.enabled_run_entries += 1,
            StartupState::Disabled => summary.disabled_run_entries += 1,
            StartupState::Unknown(_) => {}
        }
        if e.classification == HandlerClassification::KnownSlowOrBloat {
            summary.known_slow_or_bloat += 1;
        }
    }

    Ok(StartupReport {
        entries,
        third_party_auto_services,
        third_party_scheduled_tasks,
        summary,
    })
}

fn open_readable_ignore_denied(
    hive: RegistryHive,
    subkey: &str,
    sam: REG_SAM_FLAGS,
) -> AuditResult<Option<OwnedHkey>> {
    match OwnedHkey::open(hive, subkey, sam) {
        Ok(k) => Ok(k),
        Err(AuditError::AccessDenied { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

fn read_startup_approved_map(
    hive: RegistryHive,
    subkey: &str,
    sam: REG_SAM_FLAGS,
) -> AuditResult<HashMap<String, Vec<u8>>> {
    let mut map = HashMap::new();
    let Some(key) = open_readable_ignore_denied(hive, subkey, sam)? else {
        return Ok(map);
    };
    for val in key.enum_values()? {
        if val.value_type == REG_BINARY.0 {
            map.insert(val.name, val.data);
        }
    }
    Ok(map)
}

fn scan_third_party_auto_services() -> AuditResult<Vec<AutoStartService>> {
    let Some(services_key) =
        open_readable_ignore_denied(RegistryHive::Hklm, SERVICES_SUBKEY, KEY_READ | KEY_WOW64_64KEY)?
    else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for svc_name in services_key.enum_subkeys()? {
        let Ok(Some(svc_key)) = services_key.open_subkey(&svc_name, KEY_READ | KEY_WOW64_64KEY)
        else {
            continue;
        };
        let start = svc_key.query_dword(Some("Start")).ok().flatten();
        let svc_type = svc_key.query_dword(Some("Type")).ok().flatten();
        // Start == 2 (SERVICE_AUTO_START) and Type has Win32 service bit (0x10 or 0x20).
        if start != Some(2) || svc_type.is_none_or(|t| (t & 0x30) == 0) {
            continue;
        }
        let image_path = svc_key.query_string(Some("ImagePath")).ok().flatten();
        let display_name = svc_key.query_string(Some("DisplayName")).ok().flatten();
        let (classification, _, reason) = classify_component(
            display_name.as_deref().unwrap_or(&svc_name),
            image_path.as_deref(),
        );
        if classification != HandlerClassification::MicrosoftInbox {
            out.push(AutoStartService {
                service_name: svc_name,
                display_name,
                image_path: image_path.map(|p| expand_env_vars(&p)),
                classification,
                reason,
            });
        }
    }
    Ok(out)
}

fn scan_third_party_scheduled_tasks() -> AuditResult<Vec<ScheduledTaskEntry>> {
    let Some(tree_key) = open_readable_ignore_denied(
        RegistryHive::Hklm,
        TASK_CACHE_TREE_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
    )?
    else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    collect_task_tree(&tree_key, "", &mut out, 0);
    Ok(out)
}

fn collect_task_tree(
    key: &OwnedHkey,
    prefix: &str,
    out: &mut Vec<ScheduledTaskEntry>,
    depth: usize,
) {
    if depth > 6 {
        return;
    }
    let Ok(subkeys) = key.enum_subkeys() else {
        return;
    };
    for sub in subkeys {
        let full_path = if prefix.is_empty() {
            format!(r"\{sub}")
        } else {
            format!(r"{prefix}\{sub}")
        };
        // Skip built-in `\Microsoft\Windows\*` task subtree noise.
        if full_path.eq_ignore_ascii_case(r"\Microsoft\Windows") {
            continue;
        }
        let Ok(Some(child)) = key.open_subkey(&sub, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        if let Ok(Some(id)) = child.query_string(Some("Id")) {
            out.push(ScheduledTaskEntry {
                task_path: full_path.clone(),
                id: Some(id),
            });
        }
        collect_task_tree(&child, &full_path, out, depth + 1);
    }
}

// ============================================================================
// Reversible disable (`Shell Extensions\Blocked` & `StartupApproved`) + restore
// ============================================================================

/// Plans and optionally executes disabling a shell extension CLSID via Windows'
/// built-in `Shell Extensions\Blocked` key.
///
/// Safety guarantees:
/// - Read-only unless `apply == true`.
/// - Writes the backup manifest to `backup_path` **before** mutating the registry.
pub fn disable_shell_extension(
    clsid: &str,
    hive: RegistryHive,
    reason: Option<&str>,
    backup_path: &Path,
    apply: bool,
) -> AuditResult<DisableOutcome> {
    let normalized = normalize_clsid(clsid)?;
    let info = resolve_clsid(&normalized).ok().flatten();

    let (key_existed_before, previous_value) = match OwnedHkey::open(
        hive,
        SHELL_EXTENSIONS_BLOCKED_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        Ok(Some(k)) => (
            true,
            k.query_value(Some(&normalized))?
                .map(|raw| SerializedRegValue::from_raw(&raw)),
        ),
        Ok(None) => (false, None),
        Err(e) => return Err(e),
    };

    let label = reason
        .map(ToString::to_string)
        .or_else(|| info.as_ref().and_then(|i| i.name.clone()))
        .unwrap_or_else(|| "Disabled by win-shell-audit".to_string());

    let applied_value = SerializedRegValue::from_reg_sz(&label);
    let already_blocked = previous_value.is_some();

    let metadata = info.as_ref().map(|i| {
        format!(
            "name={} dll={}",
            i.name.as_deref().unwrap_or("<unknown>"),
            i.expanded_dll_path.as_deref().unwrap_or("<unknown>")
        )
    });

    let entry = RegistryBackupEntry {
        kind: BackupOperationKind::ShellExtensionBlock,
        hive,
        key_path: SHELL_EXTENSIONS_BLOCKED_SUBKEY.to_string(),
        value_name: normalized.clone(),
        key_existed_before,
        previous_value,
        applied_value: applied_value.clone(),
        metadata,
    };

    if apply {
        let manifest = BackupManifest {
            version: 1,
            created_utc_epoch_secs: unix_epoch_secs(),
            operations: vec![entry.clone()],
        };
        write_backup_manifest(backup_path, &manifest)?;

        let (key, _) = OwnedHkey::create(
            hive,
            SHELL_EXTENSIONS_BLOCKED_SUBKEY,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
        )?;
        key.set_string(&normalized, &label)?;
    }

    Ok(DisableOutcome {
        applied: apply,
        dry_run: !apply,
        backup_file: backup_path.to_path_buf(),
        already_in_target_state: already_blocked,
        clsid_info: info,
        entry,
    })
}

/// Plans and optionally executes disabling a `Run` startup entry via `StartupApproved`.
///
/// Safety guarantees:
/// - Read-only unless `apply == true`.
/// - Preserves the exact prior 12-byte `REG_BINARY` value (or absence thereof) in `backup_path`.
pub fn disable_startup_entry(
    name: &str,
    hive: RegistryHive,
    backup_path: &Path,
    apply: bool,
) -> AuditResult<DisableOutcome> {
    let run_key = OwnedHkey::open(hive, RUN_SUBKEY, KEY_READ | KEY_WOW64_64KEY)?
        .ok_or_else(|| AuditError::StartupEntryNotFound(name.to_string(), format!("{hive}\\{RUN_SUBKEY}")))?;
    if run_key.query_value(Some(name))?.is_none() {
        return Err(AuditError::StartupEntryNotFound(
            name.to_string(),
            format!("{hive}\\{RUN_SUBKEY}"),
        ));
    }

    let (key_existed_before, previous_value) = match OwnedHkey::open(
        hive,
        STARTUP_APPROVED_RUN_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        Ok(Some(k)) => (
            true,
            k.query_value(Some(name))?
                .map(|raw| SerializedRegValue::from_raw(&raw)),
        ),
        Ok(None) => (false, None),
        Err(e) => return Err(e),
    };

    let already_disabled = previous_value.as_ref().is_some_and(|pv| {
        pv.decode_bytes()
            .is_ok_and(|b| matches!(parse_startup_approved(&b).0, StartupState::Disabled))
    });

    let disabled_bytes = build_startup_approved_bytes(false, current_windows_filetime());
    let applied_value = SerializedRegValue::from_bytes(REG_BINARY.0, &disabled_bytes, None);

    let entry = RegistryBackupEntry {
        kind: BackupOperationKind::StartupApprovedToggle,
        hive,
        key_path: STARTUP_APPROVED_RUN_SUBKEY.to_string(),
        value_name: name.to_string(),
        key_existed_before,
        previous_value,
        applied_value,
        metadata: Some(format!("source={hive}\\{RUN_SUBKEY}")),
    };

    if apply {
        let manifest = BackupManifest {
            version: 1,
            created_utc_epoch_secs: unix_epoch_secs(),
            operations: vec![entry.clone()],
        };
        write_backup_manifest(backup_path, &manifest)?;

        let (key, _) = OwnedHkey::create(
            hive,
            STARTUP_APPROVED_RUN_SUBKEY,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
        )?;
        key.set_value(name, REG_BINARY.0, &disabled_bytes)?;
    }

    Ok(DisableOutcome {
        applied: apply,
        dry_run: !apply,
        backup_file: backup_path.to_path_buf(),
        already_in_target_state: already_disabled,
        clsid_info: None,
        entry,
    })
}

/// Restores exact original registry state from a [`BackupManifest`] JSON file.
///
/// Safety guarantees:
/// - Read-only unless `apply == true`.
/// - Replays operations in reverse order: deletes newly added values or writes back exact original bytes & types.
pub fn restore_from_backup(backup_path: &Path, apply: bool) -> AuditResult<RestoreOutcome> {
    let manifest = read_backup_manifest(backup_path)?;
    let mut actions = Vec::with_capacity(manifest.operations.len());

    for op in manifest.operations.iter().rev() {
        let action_desc = match &op.previous_value {
            None => format!("delete value '{}'", op.value_name),
            Some(prev) => format!(
                "restore value '{}' (type={}, {} hex chars)",
                op.value_name,
                prev.value_type,
                prev.data_hex.len()
            ),
        };

        if apply {
            apply_restore_entry(op)?;
        }

        actions.push(RestoreAction {
            hive: op.hive,
            key_path: op.key_path.clone(),
            value_name: op.value_name.clone(),
            action: action_desc,
        });
    }

    Ok(RestoreOutcome {
        applied: apply,
        dry_run: !apply,
        backup_file: backup_path.to_path_buf(),
        actions,
    })
}

fn apply_restore_entry(op: &RegistryBackupEntry) -> AuditResult<()> {
    match &op.previous_value {
        None => {
            if let Some(key) =
                OwnedHkey::open(op.hive, &op.key_path, KEY_WRITE | KEY_WOW64_64KEY)?
            {
                let _ = key.delete_value(&op.value_name)?;
            }
        }
        Some(prev) => {
            let bytes = prev.decode_bytes()?;
            let (key, _) =
                OwnedHkey::create(op.hive, &op.key_path, KEY_SET_VALUE | KEY_WOW64_64KEY)?;
            key.set_value(&op.value_name, prev.value_type, &bytes)?;
        }
    }
    Ok(())
}

/// Writes a [`BackupManifest`] JSON file cleanly.
pub fn write_backup_manifest(path: &Path, manifest: &BackupManifest) -> AuditResult<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(manifest)?;
    fs::write(path, json)?;
    Ok(())
}

/// Reads and validates a [`BackupManifest`] JSON file.
pub fn read_backup_manifest(path: &Path) -> AuditResult<BackupManifest> {
    let raw = fs::read_to_string(path)?;
    let manifest: BackupManifest = serde_json::from_str(&raw)?;
    if manifest.version != 1 {
        return Err(AuditError::InvalidBackup(format!(
            "unsupported manifest version {}",
            manifest.version
        )));
    }
    Ok(manifest)
}

// ============================================================================
// Defender Exclusions Read-Only Audit & Safe Dev-Folder Command Generator
// ============================================================================

/// Audits Windows Defender path exclusions (read-only) and generates an explicit,
/// non-executing PowerShell command for missing developer folder exclusions.
pub fn audit_defender_exclusions(dev_paths: &[PathBuf]) -> DefenderAuditReport {
    let mut sources = Vec::new();
    let mut exclusion_set = BTreeSet::new();
    let mut normalized_lookup = BTreeSet::new();

    // Source 1: Registry HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths
    match OwnedHkey::open(
        RegistryHive::Hklm,
        DEFENDER_EXCLUSIONS_PATHS_SUBKEY,
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        Ok(Some(key)) => match key.enum_values() {
            Ok(vals) => {
                let mut reg_paths = Vec::new();
                for v in vals {
                    if !v.name.is_empty() {
                        reg_paths.push(v.name.clone());
                        if normalized_lookup.insert(normalize_win_path(&v.name)) {
                            exclusion_set.insert(v.name);
                        }
                    }
                }
                sources.push(DefenderSourceStatus {
                    source: format!("HKLM\\{DEFENDER_EXCLUSIONS_PATHS_SUBKEY}"),
                    status: "ok".to_string(),
                    paths: reg_paths,
                });
            }
            Err(e) => sources.push(DefenderSourceStatus {
                source: format!("HKLM\\{DEFENDER_EXCLUSIONS_PATHS_SUBKEY}"),
                status: format!("error: {e}"),
                paths: Vec::new(),
            }),
        },
        Ok(None) => sources.push(DefenderSourceStatus {
            source: format!("HKLM\\{DEFENDER_EXCLUSIONS_PATHS_SUBKEY}"),
            status: "not_present".to_string(),
            paths: Vec::new(),
        }),
        Err(AuditError::AccessDenied { .. }) => sources.push(DefenderSourceStatus {
            source: format!("HKLM\\{DEFENDER_EXCLUSIONS_PATHS_SUBKEY}"),
            status: "access_denied (requires elevation)".to_string(),
            paths: Vec::new(),
        }),
        Err(e) => sources.push(DefenderSourceStatus {
            source: format!("HKLM\\{DEFENDER_EXCLUSIONS_PATHS_SUBKEY}"),
            status: format!("error: {e}"),
            paths: Vec::new(),
        }),
    }

    // Source 2: Read-only PowerShell `(Get-MpPreference).ExclusionPath`
    match query_mp_preference_exclusions() {
        Ok(ps_paths) => {
            for p in &ps_paths {
                if normalized_lookup.insert(normalize_win_path(p)) {
                    exclusion_set.insert(p.clone());
                }
            }
            sources.push(DefenderSourceStatus {
                source: "PowerShell Get-MpPreference".to_string(),
                status: "ok".to_string(),
                paths: ps_paths,
            });
        }
        Err(msg) => sources.push(DefenderSourceStatus {
            source: "PowerShell Get-MpPreference".to_string(),
            status: msg,
            paths: Vec::new(),
        }),
    }

    let active_exclusions: Vec<String> = exclusion_set.into_iter().collect();
    let recommended_dev_paths = collect_recommended_dev_paths(dev_paths);

    let (already_covered_paths, missing_dev_paths) =
        partition_covered_paths(&recommended_dev_paths, &active_exclusions);

    let (powershell_add_command, elevated_powershell_command) =
        build_defender_add_commands(&missing_dev_paths);

    DefenderAuditReport {
        sources,
        active_exclusions,
        recommended_dev_paths,
        already_covered_paths,
        missing_dev_paths,
        powershell_add_command,
        elevated_powershell_command,
    }
}

fn query_mp_preference_exclusions() -> Result<Vec<String>, String> {
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "(Get-MpPreference).ExclusionPath | ForEach-Object { $_ }",
        ])
        .output()
        .map_err(|e| format!("spawn_failed: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("exit_code_{}", output.status.code().unwrap_or(-1))
        } else {
            stderr
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect())
}

/// Collects candidate dev-folder paths (`target/`, `.cargo/`, repo roots) from explicit args or CWD/HOME.
pub fn collect_recommended_dev_paths(dev_paths: &[PathBuf]) -> Vec<String> {
    let mut set = BTreeSet::new();
    if dev_paths.is_empty() {
        if let Ok(cwd) = std::env::current_dir() {
            let target_dir = cwd.join("target");
            set.insert(display_abs_path(&cwd));
            set.insert(display_abs_path(&target_dir));
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let home = PathBuf::from(profile);
            for sub in [".cargo", ".rustup"] {
                let candidate = home.join(sub);
                if candidate.exists() {
                    set.insert(display_abs_path(&candidate));
                }
            }
        }
    } else {
        for p in dev_paths {
            let abs = absolutize_path(p);
            set.insert(display_abs_path(&abs));
            // If user passed a Rust repo root containing Cargo.toml, also include `<repo>\target`.
            if abs.join("Cargo.toml").is_file() {
                set.insert(display_abs_path(&abs.join("target")));
            }
        }
    }
    set.into_iter().collect()
}

fn absolutize_path(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_default()
            .join(p)
    }
}

fn display_abs_path(p: &Path) -> String {
    let abs = absolutize_path(p);
    abs.to_string_lossy().replace('/', "\\")
}

/// Normalizes a Windows path for case-insensitive prefix/equality matching.
pub fn normalize_win_path(p: &str) -> String {
    let expanded = expand_env_vars(p.trim());
    let replaced = expanded.replace('/', "\\");
    replaced.trim_end_matches('\\').to_ascii_lowercase()
}

/// Partitions `candidates` into `(already_covered, missing)` relative to `active_exclusions`.
pub fn partition_covered_paths(
    candidates: &[String],
    active_exclusions: &[String],
) -> (Vec<String>, Vec<String>) {
    let norm_exclusions: Vec<String> = active_exclusions
        .iter()
        .map(|e| normalize_win_path(e))
        .filter(|e| !e.is_empty())
        .collect();

    let mut covered = Vec::new();
    let mut missing = Vec::new();

    for cand in candidates {
        let norm_cand = normalize_win_path(cand);
        let is_covered = norm_exclusions.iter().any(|excl| {
            norm_cand == *excl
                || norm_cand
                    .strip_prefix(excl)
                    .is_some_and(|rest| rest.starts_with('\\'))
        });
        if is_covered {
            covered.push(cand.clone());
        } else {
            missing.push(cand.clone());
        }
    }
    (covered, missing)
}

/// Generates non-executing PowerShell commands to add missing Defender folder exclusions.
pub fn build_defender_add_commands(missing_paths: &[String]) -> (Option<String>, Option<String>) {
    if missing_paths.is_empty() {
        return (None, None);
    }
    let quoted_list: Vec<String> = missing_paths
        .iter()
        .map(|p| format!("'{}'", p.replace('\'', "''")))
        .collect();
    let joined = quoted_list.join(", ");
    let direct = format!("Add-MpPreference -ExclusionPath {joined}");
    let elevated = format!(
        "Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile', '-Command', \"{}\")",
        direct.replace('"', "`\"")
    );
    (Some(direct), Some(elevated))
}

// ============================================================================
// Encoding helpers
// ============================================================================

fn encode_utf16_bytes(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((s.len() + 1) * 2);
    for unit in OsStr::new(s).encode_wide().chain(std::iter::once(0)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn decode_utf16_bytes(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(hex: &str) -> AuditResult<Vec<u8>> {
    let clean = hex.trim();
    if clean.len() % 2 != 0 {
        return Err(AuditError::InvalidBackup(
            "odd-length hex string in backup manifest".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| AuditError::InvalidBackup("invalid UTF-8 in hex data".to_string()))?;
        let byte = u8::from_str_radix(s, 16)
            .map_err(|_| AuditError::InvalidBackup(format!("invalid hex byte '{s}'")))?;
        out.push(byte);
    }
    Ok(out)
}

fn unix_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ============================================================================
// Unit tests (100% isolated from real OS keys; temp HKCU key cleaned via Drop)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempHkcuSubkey {
        subkey: String,
    }

    impl TempHkcuSubkey {
        fn new(label: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let subkey = format!(
                r"Software\BetterW10Test\win-shell-audit-{}-{}-{}",
                label,
                std::process::id(),
                seq
            );
            Self { subkey }
        }
    }

    impl Drop for TempHkcuSubkey {
        fn drop(&mut self) {
            if let Ok(Some(parent)) = OwnedHkey::open(
                RegistryHive::Hkcu,
                r"Software\BetterW10Test",
                KEY_WRITE | KEY_WOW64_64KEY,
            ) {
                let leaf = self
                    .subkey
                    .rsplit('\\')
                    .next()
                    .unwrap_or(&self.subkey);
                let _ = parent.delete_tree(leaf);
            }
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "win_shell_audit_{name}_{}_{}",
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn clsid_normalization_accepts_braced_and_unbraced_hex() {
        assert_eq!(
            normalize_clsid("b41db860-64e4-11d2-9906-e49fadc173ca").unwrap(),
            "{B41DB860-64E4-11D2-9906-E49FADC173CA}"
        );
        assert_eq!(
            normalize_clsid("  {b41db860-64e4-11d2-9906-e49fadc173ca}  ").unwrap(),
            "{B41DB860-64E4-11D2-9906-E49FADC173CA}"
        );
        assert!(normalize_clsid("not-a-guid").is_err());
        assert!(normalize_clsid("{ZZZZZZZZ-64E4-11D2-9906-E49FADC173CA}").is_err());
    }

    #[test]
    fn startup_approved_binary_roundtrip_and_decoding() {
        let enabled_bytes = build_startup_approved_bytes(true, 0);
        assert_eq!(
            parse_startup_approved(&enabled_bytes),
            (StartupState::Enabled, None)
        );

        let ts: u64 = 133_500_000_000_000_000;
        let disabled_bytes = build_startup_approved_bytes(false, ts);
        assert_eq!(
            parse_startup_approved(&disabled_bytes),
            (StartupState::Disabled, Some(ts))
        );

        // Windows also uses 0x06 (enabled) and 0x07 (disabled) in some builds.
        let mut alt_enabled = [0u8; 12];
        alt_enabled[0] = 0x06;
        assert_eq!(
            parse_startup_approved(&alt_enabled),
            (StartupState::Enabled, None)
        );

        let mut alt_disabled = [0u8; 12];
        alt_disabled[0] = 0x07;
        assert_eq!(
            parse_startup_approved(&alt_disabled),
            (StartupState::Disabled, None)
        );
    }

    #[test]
    fn classification_distinguishes_inbox_vs_known_bloat_vs_unknown() {
        let (cls1, imp1, _) = classify_component(
            "OpenWith",
            Some(r"%SystemRoot%\System32\shell32.dll"),
        );
        assert_eq!(cls1, HandlerClassification::MicrosoftInbox);
        assert_eq!(imp1, ImpactLevel::Low);

        let (cls2, imp2, _) = classify_component(
            "FileSyncEx",
            Some(r"C:\Users\Test\AppData\Local\Microsoft\OneDrive\24.0\FileSyncShell64.dll"),
        );
        assert_eq!(cls2, HandlerClassification::KnownSlowOrBloat);
        assert_eq!(imp2, ImpactLevel::High);

        let (cls3, _, _) = classify_component(
            "CustomTool",
            Some(r"C:\Tools\CustomShellExt.dll"),
        );
        assert_eq!(cls3, HandlerClassification::ThirdPartyUnknown);
    }

    #[test]
    fn defender_path_coverage_and_command_generation() {
        let active = vec![r"Z:\Hackatons".to_string(), r"C:\Users\Dev\.cargo".to_string()];
        let candidates = vec![
            r"z:\hackatons\BetterW10\target".to_string(),
            r"C:\Users\Dev\.cargo".to_string(),
            r"D:\Projects\my'app\target".to_string(),
        ];
        let (covered, missing) = partition_covered_paths(&candidates, &active);
        assert_eq!(covered.len(), 2);
        assert_eq!(missing, vec![r"D:\Projects\my'app\target".to_string()]);

        let (direct, elevated) = build_defender_add_commands(&missing);
        let direct = direct.expect("direct ps command");
        assert!(direct.contains("Add-MpPreference -ExclusionPath 'D:\\Projects\\my''app\\target'"));
        assert!(elevated.expect("elevated ps command").contains("-Verb RunAs"));
    }

    #[test]
    fn hkcu_isolated_raii_roundtrip_and_reversible_restore() {
        let guard = TempHkcuSubkey::new("roundtrip");
        let (key, created) =
            OwnedHkey::create(RegistryHive::Hkcu, &guard.subkey, KEY_READ | KEY_WRITE)
                .expect("create isolated HKCU test key");
        assert!(created);

        // 1. Subkey enumeration
        let child_path = format!(r"{}\ChildExt", guard.subkey);
        let (child, _) =
            OwnedHkey::create(RegistryHive::Hkcu, &child_path, KEY_READ | KEY_WRITE)
                .expect("create child key");
        child
            .set_string("", "{B41DB860-64E4-11D2-9906-E49FADC173CA}")
            .expect("set default CLSID");
        drop(child);

        let subkeys = key.enum_subkeys().expect("enum subkeys");
        assert_eq!(subkeys, vec!["ChildExt".to_string()]);

        // 2. Reversible value backup/mutate/restore simulation on isolated HKCU key
        let existing_clsid = "{11111111-2222-3333-4444-555555555555}";
        let fresh_clsid = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}";
        key.set_string(existing_clsid, "OriginalLabel")
            .expect("seed existing value");

        let prev_existing = key
            .query_value(Some(existing_clsid))
            .expect("query existing")
            .map(|r| SerializedRegValue::from_raw(&r));
        let prev_fresh = key
            .query_value(Some(fresh_clsid))
            .expect("query absent")
            .map(|r| SerializedRegValue::from_raw(&r));
        assert!(prev_fresh.is_none());

        let manifest = BackupManifest {
            version: 1,
            created_utc_epoch_secs: unix_epoch_secs(),
            operations: vec![
                RegistryBackupEntry {
                    kind: BackupOperationKind::ShellExtensionBlock,
                    hive: RegistryHive::Hkcu,
                    key_path: guard.subkey.clone(),
                    value_name: existing_clsid.to_string(),
                    key_existed_before: true,
                    previous_value: prev_existing,
                    applied_value: SerializedRegValue::from_reg_sz("OverwrittenLabel"),
                    metadata: None,
                },
                RegistryBackupEntry {
                    kind: BackupOperationKind::ShellExtensionBlock,
                    hive: RegistryHive::Hkcu,
                    key_path: guard.subkey.clone(),
                    value_name: fresh_clsid.to_string(),
                    key_existed_before: true,
                    previous_value: None,
                    applied_value: SerializedRegValue::from_reg_sz("NewlyBlocked"),
                    metadata: None,
                },
            ],
        };

        let dir = temp_dir("manifest");
        let manifest_path = dir.join("shell-backup.json");
        write_backup_manifest(&manifest_path, &manifest).expect("write manifest");

        // Mutate isolated test key
        key.set_string(existing_clsid, "OverwrittenLabel")
            .expect("overwrite");
        key.set_string(fresh_clsid, "NewlyBlocked")
            .expect("insert fresh");

        // Dry-run restore must NOT mutate
        let dry = restore_from_backup(&manifest_path, false).expect("dry-run restore");
        assert!(dry.dry_run);
        assert!(!dry.applied);
        assert_eq!(
            key.query_string(Some(existing_clsid)).unwrap().as_deref(),
            Some("OverwrittenLabel")
        );

        // Apply restore must put exact original state back (restore label + delete fresh)
        let applied = restore_from_backup(&manifest_path, true).expect("apply restore");
        assert!(applied.applied);
        assert_eq!(
            key.query_string(Some(existing_clsid)).unwrap().as_deref(),
            Some("OriginalLabel")
        );
        assert!(key.query_value(Some(fresh_clsid)).unwrap().is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_only_host_scan_smoke_tests() {
        let shell_report = scan_context_menu_handlers().expect("read-only shell scan must succeed");
        assert_eq!(shell_report.scanned_scopes.len(), CONTEXT_MENU_SCOPES.len());
        assert_eq!(
            shell_report.summary.total_handlers,
            shell_report.handlers.len()
        );

        let startup_report = scan_startup().expect("read-only startup scan must succeed");
        assert_eq!(
            startup_report.summary.total_run_entries,
            startup_report.entries.len()
        );

        let defender_report = audit_defender_exclusions(&[]);
        assert!(!defender_report.sources.is_empty());
    }
}
