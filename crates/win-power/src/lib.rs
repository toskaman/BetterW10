//! Non-destructive Windows power-plan tuning, PCIe MSI-X / interrupt affinity auditing,
//! and lightweight ETW DPC/ISR latency monitoring.

use std::ffi::c_void;
use std::fs;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::core::{GUID, PCWSTR, PWSTR, w};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS,
    ERROR_SUCCESS, HLOCAL, LocalFree, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_FLAG_DPC, EVENT_TRACE_FLAG_INTERRUPT, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, KERNEL_LOGGER_NAMEW, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW,
    SystemTraceControlGuid, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Performance::QueryPerformanceFrequency;
use windows::Win32::System::Power::{
    PowerDeleteScheme, PowerDuplicateScheme, PowerGetActiveScheme, PowerReadACValueIndex,
    PowerReadDCValueIndex, PowerReadFriendlyName, PowerReadSettingAttributes, PowerReadValueMax,
    PowerSetActiveScheme, PowerWriteACValueIndex, PowerWriteDCValueIndex, PowerWriteFriendlyName,
    PowerWriteSettingAttributes,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};

/// Friendly name assigned to the cloned low-latency workstation power scheme.
pub const CLONED_SCHEME_NAME: &str = "WinTurbo Low-Latency";

/// Default manifest file name for power scheme backup/restore.
pub const DEFAULT_BACKUP_PATH: &str = "power-backup.json";

/// Default hard disk idle spin-down timeout in seconds (`7200` = 2 hours).
pub const DEFAULT_DISK_IDLE_SECS: u32 = 7200;

/// `GUID_PROCESSOR_SETTINGS_SUBGROUP` (`54533251-82be-4824-96c1-47b60b740d00`).
pub const SUB_PROCESSOR: GUID = GUID::from_u128(0x5453_3251_82be_4824_96c1_47b6_0b74_0d00);

/// Processor Core Parking Minimum Cores (`0cc5b647-c1df-4637-891a-dec35c318583`).
pub const SETTING_CPMINCORES: GUID = GUID::from_u128(0x0cc5_b647_c1df_4637_891a_dec3_5c31_8583);

/// Processor Energy Performance Preference Policy (`36687f9e-e3a5-4dbf-b1dc-15eb381c6863`).
pub const SETTING_PERFEPP: GUID = GUID::from_u128(0x3668_7f9e_e3a5_4dbf_b1dc_15eb_381c_6863);

/// Processor Idle Disable (`5d76a2ca-e8c0-402f-a133-2158492d58ad`).
/// Audited read-only; NEVER modified so C-states and single-core Turbo Boost stay intact.
pub const SETTING_IDLEDISABLE: GUID = GUID::from_u128(0x5d76_a2ca_e8c0_402f_a133_2158_492d_58ad);

/// `GUID_DISK_SUBGROUP` (`0012ee47-9041-4b5d-9b77-535fba8b1442`).
pub const SUB_DISK: GUID = GUID::from_u128(0x0012_ee47_9041_4b5d_9b77_535f_ba8b_1442);

/// AHCI Link Power Management - HIPM/DIPM (`0b2d69d7-a2a1-449c-9680-f91c70521c60`).
pub const SETTING_AHCI_LPM: GUID = GUID::from_u128(0x0b2d_69d7_a2a1_449c_9680_f91c_7052_1c60);

/// Primary NVMe Idle Timeout (`d639518a-e56d-4345-8af2-b9f32fb26109`).
pub const SETTING_NVME_IDLE_TIMEOUT: GUID =
    GUID::from_u128(0xd639_518a_e56d_4345_8af2_b9f3_2fb2_6109);

/// Hard Disk Idle Timeout / `DISKIDLE` (`6738e2c4-e8a5-4a42-b16a-e040e769756e`).
pub const SETTING_DISKIDLE: GUID = GUID::from_u128(0x6738_e2c4_e8a5_4a42_b16a_e040_e769_756e);

/// USB settings subgroup (`2a737441-1930-4402-8d77-b2bebba308a3`).
pub const SUB_USB: GUID = GUID::from_u128(0x2a73_7441_1930_4402_8d77_b2be_bba3_08a3);

/// USB Selective Suspend Setting (`48e6b7a6-50f5-4782-a5d4-53bb8f07e226`).
pub const SETTING_USB_SELECTIVE_SUSPEND: GUID =
    GUID::from_u128(0x48e6_b7a6_50f5_4782_a5d4_53bb_8f07_e226);

/// `GUID_SLEEP_SUBGROUP` (`238c9fa8-0aad-41ed-83f4-97be242c8f20`).
pub const SUB_SLEEP: GUID = GUID::from_u128(0x238c_9fa8_0aad_41ed_83f4_97be_242c_8f20);

/// Sleep After / `STANDBYIDLE` (`29f6c1db-86da-48c5-9fdb-f2b67b1f44da`).
pub const SETTING_STANDBYIDLE: GUID = GUID::from_u128(0x29f6_c1db_86da_48c5_9fdb_f2b6_7b1f_44da);

/// System Unattended Sleep Timeout / `UNATTENDSLEEP` (`7bc4a2f9-d8fc-4469-b07b-33eb785aaca0`).
pub const SETTING_UNATTENDSLEEP: GUID =
    GUID::from_u128(0x7bc4_a2f9_d8fc_4469_b07b_33eb_785a_aca0);

/// Hibernate After / `HIBERNATEIDLE` (`9d7815a6-7ee4-497e-8888-515a05f02364`).
pub const SETTING_HIBERNATEIDLE: GUID =
    GUID::from_u128(0x9d78_15a6_7ee4_497e_8888_515a_05f0_2364);

/// Allow Hybrid Sleep / `HYBRIDSLEEP` (`94ac6d29-73ce-41a6-809f-6363ba21b47e`).
pub const SETTING_HYBRIDSLEEP: GUID = GUID::from_u128(0x94ac_6d29_73ce_41a6_809f_6363_ba21_b47e);

/// Allow Wake Timers / `RTCWAKE` (`bd3b718a-0680-4d9d-8ab2-e1d2b4ac806d`).
pub const SETTING_RTCWAKE: GUID = GUID::from_u128(0xbd3b_718a_0680_4d9d_8ab2_e1d2_b4ac_806d);

/// ETW `PerfInfo` provider GUID (`ce1dbfb4-137e-4da6-87b0-3f59aa102cbc`).
const PERFINFO_GUID: GUID = GUID::from_u128(0xce1d_bfb4_137e_4da6_87b0_3f59_aa10_2cbc);

/// `PerfInfo` opcodes for ISR and DPC execution records.
const OPCODE_THREAD_DPC: u8 = 66;
const OPCODE_ISR: u8 = 67;
const OPCODE_DPC: u8 = 68;
const OPCODE_TIMER_DPC: u8 = 69;

/// Crate error type.
#[derive(Debug, Error)]
pub enum PowerError {
    /// Win32 API failure with raw error code.
    #[error("{operation} failed with Win32 error {code}")]
    Win32 {
        /// API or step name.
        operation: &'static str,
        /// Win32 error code.
        code: u32,
    },
    /// Invalid GUID representation.
    #[error("invalid GUID string: {0}")]
    InvalidGuid(String),
    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

const fn default_disk_idle_secs() -> u32 {
    DEFAULT_DISK_IDLE_SECS
}

/// Target tuning values applied exclusively to the cloned power scheme
/// (AC-only for CPU/AHCI/NVMe/USB; AC & DC for workstation sleep and disk spin-down).
/// `SUB_VIDEO / VIDEOIDLE` is intentionally never modified so display turn-off stays enabled.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct PowerTuningTargets {
    /// `SUB_PROCESSOR / CPMINCORES` (default `100` percent).
    pub cp_min_cores: u32,
    /// `SUB_PROCESSOR / PERFEPP` (default `0`, or `10` for cooler boost).
    pub perf_epp: u32,
    /// `SUB_DISK / AHCI_LPM` (`0` = Active, eliminates Event 129 SSD micro-freezes).
    pub ahci_lpm: u32,
    /// `SUB_DISK / NVME_IDLE_TIMEOUT` in milliseconds (default `3000`).
    pub nvme_idle_timeout_ms: u32,
    /// `SUB_USB / USB_SELECTIVE_SUSPEND` (`0` = Disabled on AC).
    pub usb_selective_suspend: u32,
    /// `SUB_DISK / DISKIDLE` in seconds on AC and DC (default `7200` = 2 hours for HDD spin-down).
    #[serde(default = "default_disk_idle_secs")]
    pub disk_idle_secs: u32,
    /// `SUB_SLEEP / STANDBYIDLE` in seconds on AC and DC (`0` = Never sleep).
    #[serde(default)]
    pub standby_idle_secs: u32,
    /// `SUB_SLEEP / UNATTENDSLEEP` in seconds on AC and DC (`0` = Never unattended sleep).
    #[serde(default)]
    pub unattended_sleep_secs: u32,
    /// `SUB_SLEEP / HIBERNATEIDLE` in seconds on AC and DC (`0` = Never hibernate).
    #[serde(default)]
    pub hibernate_idle_secs: u32,
    /// `SUB_SLEEP / HYBRIDSLEEP` on AC and DC (`0` = Disabled).
    #[serde(default)]
    pub hybrid_sleep: u32,
    /// `SUB_SLEEP / RTCWAKE` on AC and DC (`0` = Disabled).
    #[serde(default)]
    pub rtc_wake: u32,
}

impl Default for PowerTuningTargets {
    fn default() -> Self {
        Self {
            cp_min_cores: 100,
            perf_epp: 0,
            ahci_lpm: 0,
            nvme_idle_timeout_ms: 3000,
            usb_selective_suspend: 0,
            disk_idle_secs: DEFAULT_DISK_IDLE_SECS,
            standby_idle_secs: 0,
            unattended_sleep_secs: 0,
            hibernate_idle_secs: 0,
            hybrid_sleep: 0,
            rtc_wake: 0,
        }
    }
}

/// Snapshot of a single audited power setting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerSettingAudit {
    /// Human-readable setting label.
    pub name: String,
    /// Subgroup GUID string.
    pub subgroup_guid: String,
    /// Setting GUID string.
    pub setting_guid: String,
    /// Current AC value (`None` if unsupported on this platform/scheme).
    pub current_ac_value: Option<u32>,
    /// Target AC value in cloned scheme (`None` for read-only guardrails like `IDLEDISABLE`).
    pub target_ac_value: Option<u32>,
    /// Current DC value (`None` for AC-only settings or if unsupported on this platform/scheme).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_dc_value: Option<u32>,
    /// Target DC value in cloned scheme (`None` for AC-only settings or read-only guardrails).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_dc_value: Option<u32>,
    /// Whether the setting is intentionally left untouched.
    pub read_only_guardrail: bool,
}

/// Read-only audit of the currently active Windows power scheme.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerAuditReport {
    /// Active scheme GUID.
    pub active_scheme_guid: String,
    /// Friendly display name of the active scheme.
    pub active_scheme_name: String,
    /// True if `IDLEDISABLE` is 0 or unset (C-states enabled for Turbo Boost).
    pub c_states_preserved: bool,
    /// True if all sleep, unattended-sleep, hibernate, hybrid-sleep, and wake-timer settings are disabled (`0`) on both AC and DC.
    #[serde(default)]
    pub sleep_disabled: bool,
    /// Audited power settings (C-state guardrail, AC low-latency settings, and AC/DC sleep & disk idle).
    pub settings: Vec<PowerSettingAudit>,
}

/// Backup manifest persisted on disk so `restore` cleanly reverses the cloned scheme.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowerBackupManifest {
    /// Schema version.
    pub schema_version: u32,
    /// Unix timestamp in seconds when created.
    pub created_unix_secs: u64,
    /// Original active power scheme GUID prior to apply.
    pub original_scheme_guid: String,
    /// Friendly name of the original power scheme.
    pub original_scheme_name: String,
    /// Newly duplicated scheme GUID (`None` in dry-run preview).
    pub cloned_scheme_guid: Option<String>,
    /// Friendly name assigned to the cloned scheme.
    pub cloned_scheme_name: String,
    /// Whether changes were actually applied (`false` for dry-run).
    pub applied: bool,
    /// Individual setting writes planned or executed.
    pub planned_changes: Vec<PlannedPowerChange>,
}

/// One power setting write (AC-only or AC/DC) recorded in the backup manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlannedPowerChange {
    /// Setting display name.
    pub name: String,
    /// Subgroup GUID string.
    pub subgroup_guid: String,
    /// Setting GUID string.
    pub setting_guid: String,
    /// Original AC value before cloning.
    pub original_ac_value: Option<u32>,
    /// Target AC value written to cloned scheme.
    pub target_ac_value: u32,
    /// Original DC value before cloning (`Some` when setting is tuned on both AC and DC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_dc_value: Option<u32>,
    /// Target DC value written to cloned scheme (`Some` when setting is tuned on both AC and DC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_dc_value: Option<u32>,
    /// Result status (`"dry-run"`, `"applied"`, or `"skipped: ..."`).
    pub status: String,
}

/// Outcome of `restore_power_scheme`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerRestoreReport {
    /// True if executed in dry-run preview mode.
    pub dry_run: bool,
    /// Original scheme GUID reactivated.
    pub restored_scheme_guid: String,
    /// Cloned scheme GUID deleted (if present in manifest).
    pub deleted_cloned_guid: Option<String>,
    /// Human-readable summary message.
    pub message: String,
}

/// PCIe device MSI-X and interrupt affinity audit entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PciIrqDeviceAudit {
    /// Registry instance path beneath `HKLM\SYSTEM\CurrentControlSet\Enum\PCI`.
    pub instance_path: String,
    /// Friendly name or device description.
    pub device_name: String,
    /// Device setup class (e.g., `Display`, `Net`, `SCSIAdapter`).
    pub device_class: String,
    /// Kernel driver service name (e.g., `nvlddmkm`, `stornvme`, `e2fnexpress`).
    pub service: Option<String>,
    /// `MessageSignaledInterruptProperties\MSISupported` (`Some(1)` = MSI/MSI-X enabled).
    pub msi_supported: Option<u32>,
    /// `MessageSignaledInterruptProperties\MessageNumberLimit`.
    pub message_number_limit: Option<u32>,
    /// `Affinity Policy\DevicePolicy`.
    pub affinity_policy: Option<u32>,
    /// `Affinity Policy\DevicePriority`.
    pub device_priority: Option<u32>,
    /// `Affinity Policy\AssignmentSetOverride` hex bitmask if configured.
    pub affinity_mask_hex: Option<String>,
    /// True if this is a latency-sensitive device (GPU/NIC/NVMe/AHCI/Audio/USB)
    /// without explicit `MSISupported = 1`.
    pub shared_line_irq_risk: bool,
}

/// Aggregate PCIe IRQ audit report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PciIrqAuditReport {
    /// Total PCIe device instances inspected.
    pub total_devices_scanned: usize,
    /// Number of latency-sensitive devices flagged for shared line-based IRQ risk.
    pub flagged_count: usize,
    /// Flagged high-impact devices first, followed by remaining devices.
    pub devices: Vec<PciIrqDeviceAudit>,
}

/// Per-routine DPC/ISR summary row from the ETW monitor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutineLatencyStat {
    /// Kernel routine address formatted as hex (`0x...`).
    pub routine_addr: String,
    /// Event category (`"DPC"` or `"ISR"`).
    pub kind: String,
    /// Total invocations observed.
    pub count: u64,
    /// Worst single execution time in microseconds.
    pub max_us: f64,
    /// Total accumulated execution time in microseconds.
    pub total_us: f64,
}

/// Lightweight DPC/ISR ETW capture report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpcMonitorReport {
    /// Requested capture duration in seconds.
    pub duration_secs: u64,
    /// True if the ETW `NT Kernel Logger` session ran successfully.
    pub captured: bool,
    /// Graceful diagnostic note when running non-elevated or when another logger is active.
    pub note: Option<String>,
    /// Total DPC events recorded.
    pub dpc_count: u64,
    /// Total ISR events recorded.
    pub isr_count: u64,
    /// Maximum single DPC execution time in microseconds.
    pub max_dpc_us: f64,
    /// Maximum single ISR execution time in microseconds.
    pub max_isr_us: f64,
    /// Top routines sorted by worst-case latency descending.
    pub top_routines: Vec<RoutineLatencyStat>,
}

/// RAII wrapper for `LocalAlloc`-allocated buffers returned by `PowrProf` APIs.
struct OwnedLocalGuid(*mut GUID);

impl OwnedLocalGuid {
    fn as_guid(&self) -> Option<GUID> {
        if self.0.is_null() {
            None
        } else {
            // SAFETY: `self.0` was allocated by `PowrProf` (`PowerGetActiveScheme` /
            // `PowerDuplicateScheme`) and remains valid until `LocalFree` in `Drop`.
            Some(unsafe { *self.0 })
        }
    }
}

impl Drop for OwnedLocalGuid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `LocalAlloc` inside `PowrProf` and is
            // freed exactly once here.
            let _ = unsafe { LocalFree(HLOCAL(self.0.cast())) };
            self.0 = ptr::null_mut();
        }
    }
}

/// RAII wrapper for an open Win32 registry `HKEY`.
struct OwnedRegKey(HKEY);

impl OwnedRegKey {
    fn open_read(root: HKEY, subkey: &str) -> Result<Self, WIN32_ERROR> {
        let wide = encode_utf16_z(subkey);
        let mut hkey = HKEY::default();
        // SAFETY: `wide` is a valid null-terminated UTF-16 string and `hkey` is a valid
        // writable out-pointer.
        let status = unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut hkey) };
        if status == ERROR_SUCCESS {
            Ok(Self(hkey))
        } else {
            Err(status)
        }
    }

    fn raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned registry handle opened via `RegOpenKeyExW`.
            let _ = unsafe { RegCloseKey(self.0) };
            self.0 = HKEY::default();
        }
    }
}

/// Formats a Win32 `GUID` in standard lowercase hyphenated notation.
#[must_use]
pub fn format_guid(guid: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    )
}

/// Parses a standard GUID string (with or without surrounding `{}`).
///
/// # Errors
/// Returns [`PowerError::InvalidGuid`] if the string is not a valid 128-bit UUID.
pub fn parse_guid(input: &str) -> Result<GUID, PowerError> {
    let trimmed = input.trim().trim_start_matches('{').trim_end_matches('}');
    let hex_only: String = trimmed.chars().filter(|&c| c != '-').collect();
    if hex_only.len() != 32 {
        return Err(PowerError::InvalidGuid(input.to_string()));
    }
    let raw = u128::from_str_radix(&hex_only, 16)
        .map_err(|_| PowerError::InvalidGuid(input.to_string()))?;
    Ok(GUID::from_u128(raw))
}

fn encode_utf16_z(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn check_win32(operation: &'static str, code: WIN32_ERROR) -> Result<(), PowerError> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(PowerError::Win32 {
            operation,
            code: code.0,
        })
    }
}

/// Retrieves the currently active Windows power scheme GUID.
///
/// # Errors
/// Returns [`PowerError::Win32`] if `PowerGetActiveScheme` fails.
pub fn get_active_scheme_guid() -> Result<GUID, PowerError> {
    let mut raw_ptr: *mut GUID = ptr::null_mut();
    // SAFETY: `raw_ptr` is a valid out-pointer; `PowrProf` allocates a `GUID` via `LocalAlloc`
    // which we immediately wrap in `OwnedLocalGuid`.
    let status = unsafe { PowerGetActiveScheme(HKEY::default(), &mut raw_ptr) };
    let owned = OwnedLocalGuid(raw_ptr);
    check_win32("PowerGetActiveScheme", status)?;
    owned.as_guid().ok_or(PowerError::Win32 {
        operation: "PowerGetActiveScheme(null)",
        code: ERROR_FILE_NOT_FOUND.0,
    })
}

/// Reads the friendly name of a power scheme.
///
/// # Errors
/// Returns [`PowerError::Win32`] if the scheme cannot be queried.
pub fn read_scheme_friendly_name(scheme_guid: &GUID) -> Result<String, PowerError> {
    let mut size: u32 = 0;
    // SAFETY: Passing `None` buffer queries required byte length into `size`.
    let status = unsafe {
        PowerReadFriendlyName(
            HKEY::default(),
            Some(scheme_guid),
            None,
            None,
            None,
            &mut size,
        )
    };
    if status != ERROR_SUCCESS || size == 0 {
        return Ok(String::from("<unnamed>"));
    }

    let mut bytes = vec![0u8; size as usize];
    // SAFETY: `bytes` has length `size`, matching the queried buffer size.
    let status = unsafe {
        PowerReadFriendlyName(
            HKEY::default(),
            Some(scheme_guid),
            None,
            None,
            Some(bytes.as_mut_ptr()),
            &mut size,
        )
    };
    check_win32("PowerReadFriendlyName", status)?;

    let u16_len = (size as usize) / 2;
    let mut wide = Vec::with_capacity(u16_len);
    for chunk in bytes[..(u16_len * 2)].chunks_exact(2) {
        wide.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let nul_pos = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    Ok(String::from_utf16_lossy(&wide[..nul_pos]))
}

/// Reads an AC power setting index, returning `Ok(None)` if the setting is not present
/// on this hardware/scheme.
///
/// # Errors
/// Returns [`PowerError::Win32`] for unexpected Win32 errors.
pub fn read_ac_value_index(
    scheme_guid: &GUID,
    subgroup_guid: &GUID,
    setting_guid: &GUID,
) -> Result<Option<u32>, PowerError> {
    let mut value: u32 = 0;
    // SAFETY: All GUID pointers refer to valid local/static `GUID` values and `value` is
    // a valid writable `u32`.
    let status = unsafe {
        PowerReadACValueIndex(
            HKEY::default(),
            Some(scheme_guid),
            Some(subgroup_guid),
            Some(setting_guid),
            &mut value,
        )
    };
    if status == ERROR_SUCCESS {
        Ok(Some(value))
    } else if status == ERROR_FILE_NOT_FOUND {
        Ok(None)
    } else {
        Err(PowerError::Win32 {
            operation: "PowerReadACValueIndex",
            code: status.0,
        })
    }
}

/// Reads a DC power setting index, returning `Ok(None)` if the setting is not present
/// on this hardware/scheme.
///
/// # Errors
/// Returns [`PowerError::Win32`] for unexpected Win32 errors.
pub fn read_dc_value_index(
    scheme_guid: &GUID,
    subgroup_guid: &GUID,
    setting_guid: &GUID,
) -> Result<Option<u32>, PowerError> {
    let mut value: u32 = 0;
    // SAFETY: All GUID pointers refer to valid local/static `GUID` values and `value` is
    // a valid writable `u32`.
    let status = WIN32_ERROR(unsafe {
        PowerReadDCValueIndex(
            HKEY::default(),
            Some(scheme_guid),
            Some(subgroup_guid),
            Some(setting_guid),
            &mut value,
        )
    });
    if status == ERROR_SUCCESS {
        Ok(Some(value))
    } else if status == ERROR_FILE_NOT_FOUND {
        Ok(None)
    } else {
        Err(PowerError::Win32 {
            operation: "PowerReadDCValueIndex",
            code: status.0,
        })
    }
}

const POWER_SETTING_ATTRIB_HIDE: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PowerScope {
    AcOnly,
    AcAndDc,
}

#[derive(Debug, Clone, Copy)]
struct TunableSettingSpec {
    name: &'static str,
    subgroup: GUID,
    setting: GUID,
    target: u32,
    scope: PowerScope,
}

fn tunable_setting_specs(targets: PowerTuningTargets) -> [TunableSettingSpec; 11] {
    [
        TunableSettingSpec {
            name: "Processor Core Parking Min Cores (CPMINCORES)",
            subgroup: SUB_PROCESSOR,
            setting: SETTING_CPMINCORES,
            target: targets.cp_min_cores,
            scope: PowerScope::AcOnly,
        },
        TunableSettingSpec {
            name: "Processor Energy Performance Preference (PERFEPP)",
            subgroup: SUB_PROCESSOR,
            setting: SETTING_PERFEPP,
            target: targets.perf_epp,
            scope: PowerScope::AcOnly,
        },
        TunableSettingSpec {
            name: "AHCI Link Power Management (HIPM/DIPM)",
            subgroup: SUB_DISK,
            setting: SETTING_AHCI_LPM,
            target: targets.ahci_lpm,
            scope: PowerScope::AcOnly,
        },
        TunableSettingSpec {
            name: "Primary NVMe Idle Timeout (ms)",
            subgroup: SUB_DISK,
            setting: SETTING_NVME_IDLE_TIMEOUT,
            target: targets.nvme_idle_timeout_ms,
            scope: PowerScope::AcOnly,
        },
        TunableSettingSpec {
            name: "Hard Disk Idle Timeout (DISKIDLE, s)",
            subgroup: SUB_DISK,
            setting: SETTING_DISKIDLE,
            target: targets.disk_idle_secs,
            scope: PowerScope::AcAndDc,
        },
        TunableSettingSpec {
            name: "USB Selective Suspend (AC)",
            subgroup: SUB_USB,
            setting: SETTING_USB_SELECTIVE_SUSPEND,
            target: targets.usb_selective_suspend,
            scope: PowerScope::AcOnly,
        },
        TunableSettingSpec {
            name: "Sleep After (STANDBYIDLE, s)",
            subgroup: SUB_SLEEP,
            setting: SETTING_STANDBYIDLE,
            target: targets.standby_idle_secs,
            scope: PowerScope::AcAndDc,
        },
        TunableSettingSpec {
            name: "System Unattended Sleep Timeout (UNATTENDSLEEP, s)",
            subgroup: SUB_SLEEP,
            setting: SETTING_UNATTENDSLEEP,
            target: targets.unattended_sleep_secs,
            scope: PowerScope::AcAndDc,
        },
        TunableSettingSpec {
            name: "Hibernate After (HIBERNATEIDLE, s)",
            subgroup: SUB_SLEEP,
            setting: SETTING_HIBERNATEIDLE,
            target: targets.hibernate_idle_secs,
            scope: PowerScope::AcAndDc,
        },
        TunableSettingSpec {
            name: "Allow Hybrid Sleep (HYBRIDSLEEP)",
            subgroup: SUB_SLEEP,
            setting: SETTING_HYBRIDSLEEP,
            target: targets.hybrid_sleep,
            scope: PowerScope::AcAndDc,
        },
        TunableSettingSpec {
            name: "Allow Wake Timers (RTCWAKE)",
            subgroup: SUB_SLEEP,
            setting: SETTING_RTCWAKE,
            target: targets.rtc_wake,
            scope: PowerScope::AcAndDc,
        },
    ]
}

fn clear_setting_hide_attribute(sub: &GUID, setting: &GUID) {
    // SAFETY: `sub` and `setting` are valid references.
    let attrs = unsafe { PowerReadSettingAttributes(Some(sub), Some(setting)) };
    if (attrs & POWER_SETTING_ATTRIB_HIDE) != 0 {
        // SAFETY: Clearing ATTRIB_HIDE (bit 0) only makes the setting visible/writable.
        let _ = unsafe {
            PowerWriteSettingAttributes(
                Some(sub),
                Some(setting),
                attrs & !POWER_SETTING_ATTRIB_HIDE,
            )
        };
    }
}

fn write_ac_with_unhide_fallback(
    scheme_guid: &GUID,
    sub: &GUID,
    setting: &GUID,
    target: u32,
) -> Result<WIN32_ERROR, PowerError> {
    // SAFETY: All GUID pointers are valid stack/static references.
    let mut write_status = unsafe {
        PowerWriteACValueIndex(
            HKEY::default(),
            scheme_guid,
            Some(sub),
            Some(setting),
            target,
        )
    };
    if write_status == ERROR_SUCCESS
        && read_ac_value_index(scheme_guid, sub, setting)? != Some(target)
    {
        clear_setting_hide_attribute(sub, setting);
        // SAFETY: Retry write after clearing ATTRIB_HIDE.
        write_status = unsafe {
            PowerWriteACValueIndex(
                HKEY::default(),
                scheme_guid,
                Some(sub),
                Some(setting),
                target,
            )
        };
    }
    Ok(write_status)
}

fn write_dc_with_unhide_fallback(
    scheme_guid: &GUID,
    sub: &GUID,
    setting: &GUID,
    target: u32,
) -> Result<WIN32_ERROR, PowerError> {
    // SAFETY: All GUID pointers are valid stack/static references.
    let mut write_status = WIN32_ERROR(unsafe {
        PowerWriteDCValueIndex(
            HKEY::default(),
            scheme_guid,
            Some(sub),
            Some(setting),
            target,
        )
    });
    if write_status == ERROR_SUCCESS
        && read_dc_value_index(scheme_guid, sub, setting)? != Some(target)
    {
        clear_setting_hide_attribute(sub, setting);
        // SAFETY: Retry write after clearing ATTRIB_HIDE.
        write_status = WIN32_ERROR(unsafe {
            PowerWriteDCValueIndex(
                HKEY::default(),
                scheme_guid,
                Some(sub),
                Some(setting),
                target,
            )
        });
    }
    Ok(write_status)
}

fn verify_entry_status(
    scheme_guid: &GUID,
    spec: &TunableSettingSpec,
    entry: &PlannedPowerChange,
) -> Result<String, PowerError> {
    let actual_ac = read_ac_value_index(scheme_guid, &spec.subgroup, &spec.setting)?;
    match spec.scope {
        PowerScope::AcOnly => {
            if actual_ac == Some(entry.target_ac_value) {
                Ok("applied".to_string())
            } else {
                Ok(format!(
                    "mismatch (readback={actual_ac:?}, target={})",
                    entry.target_ac_value
                ))
            }
        }
        PowerScope::AcAndDc => {
            let target_dc = entry.target_dc_value.unwrap_or(entry.target_ac_value);
            let actual_dc = read_dc_value_index(scheme_guid, &spec.subgroup, &spec.setting)?;
            if actual_ac == Some(entry.target_ac_value) && actual_dc == Some(target_dc) {
                Ok("applied".to_string())
            } else {
                Ok(format!(
                    "mismatch (ac_readback={actual_ac:?}, dc_readback={actual_dc:?}, target={})",
                    entry.target_ac_value
                ))
            }
        }
    }
}

/// Performs a read-only audit of the currently active power scheme without mutating OS state.
///
/// # Errors
/// Returns [`PowerError`] if the active scheme cannot be queried.
pub fn audit_active_power_scheme(targets: PowerTuningTargets) -> Result<PowerAuditReport, PowerError> {
    let active_guid = get_active_scheme_guid()?;
    let active_name = read_scheme_friendly_name(&active_guid)?;

    let idle_disable = read_ac_value_index(&active_guid, &SUB_PROCESSOR, &SETTING_IDLEDISABLE)?;
    let c_states_preserved = idle_disable.unwrap_or(0) == 0;

    let tunable_specs = tunable_setting_specs(targets);
    let mut settings = Vec::with_capacity(tunable_specs.len() + 1);
    settings.push(PowerSettingAudit {
        name: "Processor Idle Disable (C-States Guardrail)".to_string(),
        subgroup_guid: format_guid(&SUB_PROCESSOR),
        setting_guid: format_guid(&SETTING_IDLEDISABLE),
        current_ac_value: idle_disable,
        target_ac_value: None,
        current_dc_value: None,
        target_dc_value: None,
        read_only_guardrail: true,
    });

    let mut sleep_disabled = true;
    for spec in tunable_specs {
        let current_ac = read_ac_value_index(&active_guid, &spec.subgroup, &spec.setting)?;
        let (current_dc, target_dc) = match spec.scope {
            PowerScope::AcOnly => (None, None),
            PowerScope::AcAndDc => (
                read_dc_value_index(&active_guid, &spec.subgroup, &spec.setting)?,
                Some(spec.target),
            ),
        };
        if spec.subgroup == SUB_SLEEP
            && (current_ac.unwrap_or(0) != 0 || current_dc.unwrap_or(0) != 0)
        {
            sleep_disabled = false;
        }
        settings.push(PowerSettingAudit {
            name: spec.name.to_string(),
            subgroup_guid: format_guid(&spec.subgroup),
            setting_guid: format_guid(&spec.setting),
            current_ac_value: current_ac,
            target_ac_value: Some(spec.target),
            current_dc_value: current_dc,
            target_dc_value: target_dc,
            read_only_guardrail: false,
        });
    }

    Ok(PowerAuditReport {
        active_scheme_guid: format_guid(&active_guid),
        active_scheme_name: active_name,
        c_states_preserved,
        sleep_disabled,
        settings,
    })
}

/// Duplicates the active power scheme into `"WinTurbo Low-Latency"`, applies AC
/// low-latency settings plus AC/DC workstation availability settings (never sleep,
/// 2h HDD spin-down; leaving `IDLEDISABLE` and `SUB_VIDEO / VIDEOIDLE` untouched),
/// writes the JSON manifest, and activates the cloned scheme.
///
/// When `dry_run` is `true`, no OS power scheme is created or modified; only the preview
/// manifest is returned (and optionally written if `write_dry_run_manifest` is needed).
///
/// # Errors
/// Returns [`PowerError`] on Win32 or filesystem I/O failure.
pub fn apply_cloned_power_scheme(
    targets: PowerTuningTargets,
    backup_path: &Path,
    dry_run: bool,
) -> Result<PowerBackupManifest, PowerError> {
    let original_guid = get_active_scheme_guid()?;
    let original_name = read_scheme_friendly_name(&original_guid)?;
    let tunable_specs = tunable_setting_specs(targets);

    if dry_run {
        let mut planned = Vec::with_capacity(tunable_specs.len());
        for spec in tunable_specs {
            let current_ac = read_ac_value_index(&original_guid, &spec.subgroup, &spec.setting)?;
            let (original_dc, target_dc) = match spec.scope {
                PowerScope::AcOnly => (None, None),
                PowerScope::AcAndDc => (
                    read_dc_value_index(&original_guid, &spec.subgroup, &spec.setting)?,
                    Some(spec.target),
                ),
            };
            planned.push(PlannedPowerChange {
                name: spec.name.to_string(),
                subgroup_guid: format_guid(&spec.subgroup),
                setting_guid: format_guid(&spec.setting),
                original_ac_value: current_ac,
                target_ac_value: spec.target,
                original_dc_value: original_dc,
                target_dc_value: target_dc,
                status: "dry-run".to_string(),
            });
        }
        return Ok(PowerBackupManifest {
            schema_version: 1,
            created_unix_secs: unix_timestamp_secs(),
            original_scheme_guid: format_guid(&original_guid),
            original_scheme_name: original_name,
            cloned_scheme_guid: None,
            cloned_scheme_name: CLONED_SCHEME_NAME.to_string(),
            applied: false,
            planned_changes: planned,
        });
    }

    // 1. Clone active scheme without modifying the original.
    let mut dest_ptr: *mut GUID = ptr::null_mut();
    // SAFETY: `original_guid` is a valid `GUID` and `dest_ptr` is a writable out-pointer.
    // `PowrProf` allocates the new GUID via `LocalAlloc`, wrapped in `OwnedLocalGuid`.
    let dup_status = unsafe { PowerDuplicateScheme(HKEY::default(), &original_guid, &mut dest_ptr) };
    let owned_dest = OwnedLocalGuid(dest_ptr);
    check_win32("PowerDuplicateScheme", dup_status)?;
    let cloned_guid = owned_dest.as_guid().ok_or(PowerError::Win32 {
        operation: "PowerDuplicateScheme(null)",
        code: ERROR_FILE_NOT_FOUND.0,
    })?;

    // 2. Rename cloned scheme to "WinTurbo Low-Latency".
    let wide_name = encode_utf16_z(CLONED_SCHEME_NAME);
    let mut name_bytes = Vec::with_capacity(wide_name.len() * 2);
    for unit in wide_name {
        name_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    // SAFETY: `cloned_guid` is valid and `name_bytes` contains a null-terminated UTF-16LE string.
    let name_status = unsafe {
        PowerWriteFriendlyName(HKEY::default(), &cloned_guid, None, None, &name_bytes)
    };
    if let Err(err) = check_win32("PowerWriteFriendlyName", name_status) {
        // Best-effort cleanup of half-created clone.
        // SAFETY: `cloned_guid` was just created and is not active.
        let _ = unsafe { PowerDeleteScheme(HKEY::default(), &cloned_guid) };
        return Err(err);
    }

    // 3. Write restore manifest BEFORE mutating/activating so recovery info is always safe on disk.
    let mut manifest = PowerBackupManifest {
        schema_version: 1,
        created_unix_secs: unix_timestamp_secs(),
        original_scheme_guid: format_guid(&original_guid),
        original_scheme_name: original_name,
        cloned_scheme_guid: Some(format_guid(&cloned_guid)),
        cloned_scheme_name: CLONED_SCHEME_NAME.to_string(),
        applied: false,
        planned_changes: Vec::with_capacity(tunable_specs.len()),
    };
    fs::write(backup_path, serde_json::to_string_pretty(&manifest)?)?;

    // 4. Apply AC low-latency and AC/DC workstation availability values to the cloned scheme
    // (never touching IDLEDISABLE or SUB_VIDEO / VIDEOIDLE).
    let mut applied_changes = Vec::with_capacity(tunable_specs.len());
    for spec in tunable_specs {
        let orig_ac = read_ac_value_index(&original_guid, &spec.subgroup, &spec.setting)?;
        let orig_dc = match spec.scope {
            PowerScope::AcOnly => None,
            PowerScope::AcAndDc => {
                read_dc_value_index(&original_guid, &spec.subgroup, &spec.setting)?
            }
        };

        // Clamp against OS-defined ValueMax if the setting exposes an upper range bound.
        let mut effective_target = spec.target;
        let mut value_max: u32 = 0;
        // SAFETY: `spec.subgroup`, `spec.setting`, and `value_max` are valid stack references.
        let max_status = unsafe {
            PowerReadValueMax(
                HKEY::default(),
                Some(&spec.subgroup),
                Some(&spec.setting),
                &mut value_max,
            )
        };
        if max_status == ERROR_SUCCESS && value_max > 0 && effective_target > value_max {
            effective_target = value_max;
        }

        let ac_status = write_ac_with_unhide_fallback(
            &cloned_guid,
            &spec.subgroup,
            &spec.setting,
            effective_target,
        )?;
        let (dc_status, target_dc) = match spec.scope {
            PowerScope::AcOnly => (ERROR_SUCCESS, None),
            PowerScope::AcAndDc => (
                write_dc_with_unhide_fallback(
                    &cloned_guid,
                    &spec.subgroup,
                    &spec.setting,
                    effective_target,
                )?,
                Some(effective_target),
            ),
        };

        let status_label = if ac_status == ERROR_SUCCESS && dc_status == ERROR_SUCCESS {
            "pending-verify".to_string()
        } else if spec.scope == PowerScope::AcOnly {
            format!("skipped (Win32 error {})", ac_status.0)
        } else if ac_status != ERROR_SUCCESS && dc_status != ERROR_SUCCESS {
            format!(
                "skipped (AC Win32 error {}, DC Win32 error {})",
                ac_status.0, dc_status.0
            )
        } else if ac_status != ERROR_SUCCESS {
            format!("skipped (AC Win32 error {})", ac_status.0)
        } else {
            format!("skipped (DC Win32 error {})", dc_status.0)
        };

        applied_changes.push(PlannedPowerChange {
            name: spec.name.to_string(),
            subgroup_guid: format_guid(&spec.subgroup),
            setting_guid: format_guid(&spec.setting),
            original_ac_value: orig_ac,
            target_ac_value: effective_target,
            original_dc_value: orig_dc,
            target_dc_value: target_dc,
            status: status_label,
        });
    }

    // 5. Activate the cloned scheme so AC/DC value writes are committed by umpo.
    // SAFETY: `cloned_guid` is a valid, freshly configured power scheme GUID.
    let act_status = unsafe { PowerSetActiveScheme(HKEY::default(), Some(&cloned_guid)) };
    check_win32("PowerSetActiveScheme", act_status)?;

    // 6. Post-activation read-back verification (with fallback unhide+rewrite if umpo reverted a hidden setting).
    let mut needs_reactivate = false;
    for (entry, spec) in applied_changes.iter_mut().zip(tunable_specs.iter()) {
        if entry.status != "pending-verify" {
            continue;
        }
        let actual_ac = read_ac_value_index(&cloned_guid, &spec.subgroup, &spec.setting)?;
        if actual_ac != Some(entry.target_ac_value) {
            clear_setting_hide_attribute(&spec.subgroup, &spec.setting);
            // SAFETY: Re-apply AC value against the active cloned scheme.
            let retry_status = unsafe {
                PowerWriteACValueIndex(
                    HKEY::default(),
                    &cloned_guid,
                    Some(&spec.subgroup),
                    Some(&spec.setting),
                    entry.target_ac_value,
                )
            };
            if retry_status == ERROR_SUCCESS {
                needs_reactivate = true;
            }
        }
        if spec.scope == PowerScope::AcAndDc {
            let target_dc = entry.target_dc_value.unwrap_or(entry.target_ac_value);
            let actual_dc = read_dc_value_index(&cloned_guid, &spec.subgroup, &spec.setting)?;
            if actual_dc != Some(target_dc) {
                clear_setting_hide_attribute(&spec.subgroup, &spec.setting);
                // SAFETY: Re-apply DC value against the active cloned scheme.
                let retry_status = WIN32_ERROR(unsafe {
                    PowerWriteDCValueIndex(
                        HKEY::default(),
                        &cloned_guid,
                        Some(&spec.subgroup),
                        Some(&spec.setting),
                        target_dc,
                    )
                });
                if retry_status == ERROR_SUCCESS {
                    needs_reactivate = true;
                }
            }
        }
        entry.status = verify_entry_status(&cloned_guid, spec, entry)?;
    }

    if needs_reactivate {
        // SAFETY: Re-commit active scheme after any post-activation fallback write.
        let react_status = unsafe { PowerSetActiveScheme(HKEY::default(), Some(&cloned_guid)) };
        check_win32("PowerSetActiveScheme", react_status)?;
        for (entry, spec) in applied_changes.iter_mut().zip(tunable_specs.iter()) {
            if entry.status == "applied" || entry.status.starts_with("mismatch") {
                entry.status = verify_entry_status(&cloned_guid, spec, entry)?;
            }
        }
    }

    manifest.applied = true;
    manifest.planned_changes = applied_changes;
    fs::write(backup_path, serde_json::to_string_pretty(&manifest)?)?;

    Ok(manifest)
}

/// Restores the original power scheme recorded in `backup_path` and deletes the cloned scheme.
///
/// # Errors
/// Returns [`PowerError`] if reading the manifest or calling `PowrProf` fails.
pub fn restore_power_scheme(
    backup_path: &Path,
    dry_run: bool,
) -> Result<PowerRestoreReport, PowerError> {
    let raw = fs::read_to_string(backup_path)?;
    let manifest: PowerBackupManifest = serde_json::from_str(&raw)?;
    let original_guid = parse_guid(&manifest.original_scheme_guid)?;
    let cloned_guid = manifest
        .cloned_scheme_guid
        .as_deref()
        .map(parse_guid)
        .transpose()?;

    if dry_run {
        return Ok(PowerRestoreReport {
            dry_run: true,
            restored_scheme_guid: manifest.original_scheme_guid,
            deleted_cloned_guid: manifest.cloned_scheme_guid,
            message: "Dry-run: would reactivate original power scheme and delete cloned scheme."
                .to_string(),
        });
    }

    // Reactivate original scheme first (Windows refuses to delete an active scheme).
    // SAFETY: `original_guid` is a valid `GUID` parsed from the backup manifest.
    let set_status = unsafe { PowerSetActiveScheme(HKEY::default(), Some(&original_guid)) };
    check_win32("PowerSetActiveScheme", set_status)?;

    let mut deleted = None;
    if let Some(clone) = cloned_guid {
        if clone != original_guid {
            // SAFETY: `clone` is no longer the active scheme and is safe to delete.
            let del_status = unsafe { PowerDeleteScheme(HKEY::default(), &clone) };
            if del_status != ERROR_SUCCESS && del_status != ERROR_FILE_NOT_FOUND {
                check_win32("PowerDeleteScheme", del_status)?;
            }
            deleted = Some(format_guid(&clone));
        }
    }

    Ok(PowerRestoreReport {
        dry_run: false,
        restored_scheme_guid: format_guid(&original_guid),
        deleted_cloned_guid: deleted,
        message: "Original power scheme reactivated and cloned scheme removed.".to_string(),
    })
}

fn enum_subkeys(key: HKEY) -> Vec<String> {
    let mut subkeys = Vec::new();
    let mut index: u32 = 0;
    let mut name_buf = vec![0u16; 256];

    loop {
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(256);
        // SAFETY: `name_buf` is valid for `name_len` UTF-16 code units; optional output
        // parameters are null/`None`.
        let status = unsafe {
            RegEnumKeyExW(
                key,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_SUCCESS {
            subkeys.push(String::from_utf16_lossy(&name_buf[..(name_len as usize)]));
        }
        index = index.saturating_add(1);
    }

    subkeys
}

fn read_reg_string(key: HKEY, value_name: &str) -> Option<String> {
    let wide_name = encode_utf16_z(value_name);
    let mut value_type = REG_VALUE_TYPE(0);
    let mut byte_len: u32 = 0;

    // SAFETY: Querying value size with `None` data pointer.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut value_type),
            None,
            Some(&mut byte_len),
        )
    };
    if status != ERROR_SUCCESS || byte_len == 0 {
        return None;
    }
    if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
        return None;
    }

    let mut bytes = vec![0u8; byte_len as usize];
    // SAFETY: `bytes` has length `byte_len` as queried above.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut value_type),
            Some(bytes.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }

    let units = (byte_len as usize) / 2;
    let mut wide = Vec::with_capacity(units);
    for chunk in bytes[..(units * 2)].chunks_exact(2) {
        wide.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let nul_pos = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    let raw = String::from_utf16_lossy(&wide[..nul_pos]);
    // Strip Windows INF resource prefix (`@oem12.inf,%desc%;Real Device Name`) if present.
    let cleaned = raw
        .rsplit_once(';')
        .map_or(raw.as_str(), |(_, tail)| tail)
        .trim()
        .to_string();
    Some(cleaned)
}

fn read_reg_dword(key: HKEY, value_name: &str) -> Option<u32> {
    let wide_name = encode_utf16_z(value_name);
    let mut value_type = REG_VALUE_TYPE(0);
    let mut data = [0u8; 4];
    let mut byte_len: u32 = 4;

    // SAFETY: `data` is a 4-byte buffer matching `REG_DWORD` and `byte_len`.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut value_type),
            Some(data.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if status == ERROR_SUCCESS && value_type == REG_DWORD && byte_len == 4 {
        Some(u32::from_le_bytes(data))
    } else {
        None
    }
}

fn read_reg_binary_hex(key: HKEY, value_name: &str) -> Option<String> {
    let wide_name = encode_utf16_z(value_name);
    let mut value_type = REG_VALUE_TYPE(0);
    let mut byte_len: u32 = 0;

    // SAFETY: Querying value size with `None` data pointer.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut value_type),
            None,
            Some(&mut byte_len),
        )
    };
    if status != ERROR_SUCCESS || byte_len == 0 || value_type != REG_BINARY {
        return None;
    }

    let mut bytes = vec![0u8; byte_len as usize];
    // SAFETY: `bytes` has length `byte_len` as queried above.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut value_type),
            Some(bytes.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }

    let mut mask: u64 = 0;
    for (idx, &b) in bytes.iter().take(8).enumerate() {
        mask |= u64::from(b) << (idx * 8);
    }
    Some(format!("0x{mask:x}"))
}

fn is_latency_sensitive_pci_device(device_class: &str, service: Option<&str>, name: &str) -> bool {
    let class_lower = device_class.to_ascii_lowercase();
    if matches!(
        class_lower.as_str(),
        "display" | "net" | "scsiadapter" | "hdc" | "media" | "usb"
    ) {
        return true;
    }
    if let Some(svc) = service {
        let s = svc.to_ascii_lowercase();
        if s.contains("nvme") || s.contains("ahci") || s.contains("xhci") || s.contains("nvlddmkm")
        {
            return true;
        }
    }
    let name_lower = name.to_ascii_lowercase();
    name_lower.contains("nvme") || name_lower.contains("ethernet") || name_lower.contains("wi-fi")
}

/// Scans `HKLM\SYSTEM\CurrentControlSet\Enum\PCI` read-only for MSI-X and interrupt affinity
/// configuration, flagging latency-sensitive GPU/NIC/NVMe devices lacking `MSISupported = 1`.
///
/// # Errors
/// Returns [`PowerError::Win32`] if the PCI enum registry root cannot be opened.
pub fn audit_pci_interrupts() -> Result<PciIrqAuditReport, PowerError> {
    let pci_root = match OwnedRegKey::open_read(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Enum\PCI",
    ) {
        Ok(key) => key,
        Err(code) if code == ERROR_FILE_NOT_FOUND => {
            return Ok(PciIrqAuditReport {
                total_devices_scanned: 0,
                flagged_count: 0,
                devices: Vec::new(),
            });
        }
        Err(code) => {
            return Err(PowerError::Win32 {
                operation: "RegOpenKeyExW(Enum\\PCI)",
                code: code.0,
            });
        }
    };

    let mut devices = Vec::new();
    for hw_id in enum_subkeys(pci_root.raw()) {
        let Ok(hw_key) = OwnedRegKey::open_read(pci_root.raw(), &hw_id) else {
            continue;
        };
        for instance in enum_subkeys(hw_key.raw()) {
            let Ok(inst_key) = OwnedRegKey::open_read(hw_key.raw(), &instance) else {
                continue;
            };

            let device_name = read_reg_string(inst_key.raw(), "FriendlyName")
                .or_else(|| read_reg_string(inst_key.raw(), "DeviceDesc"))
                .unwrap_or_else(|| hw_id.clone());
            let device_class =
                read_reg_string(inst_key.raw(), "Class").unwrap_or_else(|| "Unknown".to_string());
            let service = read_reg_string(inst_key.raw(), "Service");

            let (msi_supported, message_number_limit) = OwnedRegKey::open_read(
                inst_key.raw(),
                r"Device Parameters\Interrupt Management\MessageSignaledInterruptProperties",
            )
            .map_or((None, None), |k| {
                (
                    read_reg_dword(k.raw(), "MSISupported"),
                    read_reg_dword(k.raw(), "MessageNumberLimit"),
                )
            });

            let (affinity_policy, device_priority, affinity_mask_hex) = OwnedRegKey::open_read(
                inst_key.raw(),
                r"Device Parameters\Interrupt Management\Affinity Policy",
            )
            .map_or((None, None, None), |k| {
                (
                    read_reg_dword(k.raw(), "DevicePolicy"),
                    read_reg_dword(k.raw(), "DevicePriority"),
                    read_reg_binary_hex(k.raw(), "AssignmentSetOverride"),
                )
            });

            let sensitive =
                is_latency_sensitive_pci_device(&device_class, service.as_deref(), &device_name);
            let shared_line_irq_risk = sensitive && msi_supported != Some(1);

            devices.push(PciIrqDeviceAudit {
                instance_path: format!(r"PCI\{hw_id}\{instance}"),
                device_name,
                device_class,
                service,
                msi_supported,
                message_number_limit,
                affinity_policy,
                device_priority,
                affinity_mask_hex,
                shared_line_irq_risk,
            });
        }
    }

    // Sort flagged devices first, then alphabetically by class and name.
    devices.sort_by(|a, b| {
        b.shared_line_irq_risk
            .cmp(&a.shared_line_irq_risk)
            .then_with(|| a.device_class.cmp(&b.device_class))
            .then_with(|| a.device_name.cmp(&b.device_name))
    });

    let flagged_count = devices.iter().filter(|d| d.shared_line_irq_risk).count();
    Ok(PciIrqAuditReport {
        total_devices_scanned: devices.len(),
        flagged_count,
        devices,
    })
}

/// 8-byte aligned buffer holding `EVENT_TRACE_PROPERTIES` plus trailing logger name space.
#[repr(C, align(8))]
struct TracePropertiesBuffer {
    props: EVENT_TRACE_PROPERTIES,
    logger_name: [u16; 256],
}

impl TracePropertiesBuffer {
    fn new_kernel_dpc_isr() -> Self {
        // SAFETY: All-zero initialization is valid for `EVENT_TRACE_PROPERTIES` and `[u16; 256]`.
        let mut buf: Self = unsafe { zeroed() };
        buf.props.Wnode.BufferSize = u32::try_from(size_of::<Self>()).unwrap_or(0);
        buf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        buf.props.Wnode.ClientContext = 1; // QPC high-resolution timestamps
        buf.props.Wnode.Guid = SystemTraceControlGuid;
        buf.props.EnableFlags = EVENT_TRACE_FLAG_DPC | EVENT_TRACE_FLAG_INTERRUPT;
        buf.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        buf.props.BufferSize = 64;
        buf.props.MinimumBuffers = 4;
        buf.props.MaximumBuffers = 16;
        buf.props.FlushTimer = 1;
        buf.props.LoggerNameOffset =
            u32::try_from(size_of::<EVENT_TRACE_PROPERTIES>()).unwrap_or(0);
        buf
    }

    fn as_mut_ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        ptr::addr_of_mut!(self.props)
    }
}

/// RAII guard for an active ETW `NT Kernel Logger` control session.
struct OwnedTraceSession {
    handle: CONTROLTRACE_HANDLE,
    active: bool,
}

impl OwnedTraceSession {
    fn stop_now(&mut self) {
        if self.active {
            let mut stop_props = TracePropertiesBuffer::new_kernel_dpc_isr();
            // SAFETY: `self.handle` is an active ETW control handle and `stop_props` has a
            // valid `Wnode.BufferSize` and trailing space for `KERNEL_LOGGER_NAMEW`.
            let _ = unsafe {
                ControlTraceW(
                    self.handle,
                    KERNEL_LOGGER_NAMEW,
                    stop_props.as_mut_ptr(),
                    EVENT_TRACE_CONTROL_STOP,
                )
            };
            self.active = false;
        }
    }
}

impl Drop for OwnedTraceSession {
    fn drop(&mut self) {
        self.stop_now();
    }
}

/// RAII wrapper for a real-time ETW consumer `PROCESSTRACE_HANDLE`.
pub struct OwnedTraceHandle {
    handle: PROCESSTRACE_HANDLE,
}

impl OwnedTraceHandle {
    /// Wraps an opened `PROCESSTRACE_HANDLE`, returning `None` if invalid (`u64::MAX`).
    #[must_use]
    pub fn new(handle: PROCESSTRACE_HANDLE) -> Option<Self> {
        if handle.Value == u64::MAX {
            None
        } else {
            Some(Self { handle })
        }
    }

    /// Returns the underlying raw `PROCESSTRACE_HANDLE`.
    #[must_use]
    pub fn raw(&self) -> PROCESSTRACE_HANDLE {
        self.handle
    }
}

impl Drop for OwnedTraceHandle {
    fn drop(&mut self) {
        if self.handle.Value != u64::MAX {
            // SAFETY: `self.handle` is a valid ETW consumer handle returned by `OpenTraceW`.
            let _ = unsafe { CloseTrace(self.handle) };
            self.handle.Value = u64::MAX;
        }
    }
}

#[derive(Default)]
struct RoutineAccumulator {
    count: u64,
    max_us: f64,
    total_us: f64,
}

struct EtwCollectorState {
    qpc_freq: f64,
    dpc_count: u64,
    isr_count: u64,
    max_dpc_us: f64,
    max_isr_us: f64,
    routines: FxHashMap<(u64, bool), RoutineAccumulator>,
}

impl EtwCollectorState {
    fn new(qpc_freq: i64) -> Self {
        Self {
            qpc_freq: (qpc_freq.max(1)) as f64,
            dpc_count: 0,
            isr_count: 0,
            max_dpc_us: 0.0,
            max_isr_us: 0.0,
            routines: FxHashMap::default(),
        }
    }
}

unsafe extern "system" fn etw_event_callback(event_record: *mut EVENT_RECORD) {
    if event_record.is_null() {
        return;
    }

    // SAFETY: `ProcessTrace` guarantees `event_record` points to a valid `EVENT_RECORD`
    // for the duration of this callback.
    let record = unsafe { &*event_record };
    if record.EventHeader.ProviderId != PERFINFO_GUID {
        return;
    }

    let opcode = record.EventHeader.EventDescriptor.Opcode;
    let is_isr = match opcode {
        OPCODE_ISR => true,
        OPCODE_THREAD_DPC | OPCODE_DPC | OPCODE_TIMER_DPC => false,
        _ => return,
    };

    if record.UserData.is_null() || usize::from(record.UserDataLength) < 16 {
        return;
    }

    // SAFETY: `UserData` is non-null and has at least 16 bytes (`InitialTime: i64` + `Routine: u64`).
    let payload = unsafe {
        std::slice::from_raw_parts(record.UserData.cast::<u8>(), usize::from(record.UserDataLength))
    };
    let initial_time = i64::from_le_bytes([
        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
        payload[7],
    ]);
    let routine_addr = u64::from_le_bytes([
        payload[8], payload[9], payload[10], payload[11], payload[12], payload[13], payload[14],
        payload[15],
    ]);

    let end_time = record.EventHeader.TimeStamp;
    let delta_ticks = end_time.saturating_sub(initial_time).max(0);

    if record.UserContext.is_null() {
        return;
    }
    // SAFETY: `UserContext` was set to `&Mutex<EtwCollectorState>` which outlives `ProcessTrace`.
    let state_mutex = unsafe { &*(record.UserContext.cast::<Mutex<EtwCollectorState>>()) };
    if let Ok(mut state) = state_mutex.lock() {
        let elapsed_us = (delta_ticks as f64 * 1_000_000.0) / state.qpc_freq;
        if is_isr {
            state.isr_count = state.isr_count.saturating_add(1);
            if elapsed_us > state.max_isr_us {
                state.max_isr_us = elapsed_us;
            }
        } else {
            state.dpc_count = state.dpc_count.saturating_add(1);
            if elapsed_us > state.max_dpc_us {
                state.max_dpc_us = elapsed_us;
            }
        }

        let entry = state.routines.entry((routine_addr, is_isr)).or_default();
        entry.count = entry.count.saturating_add(1);
        entry.total_us += elapsed_us;
        if elapsed_us > entry.max_us {
            entry.max_us = elapsed_us;
        }
    }
}

/// Captures live DPC and ISR execution durations via the `NT Kernel Logger` ETW session.
///
/// Gracefully reports a non-fatal diagnostic message if called without Administrator
/// privileges (`ERROR_ACCESS_DENIED`) or if another kernel logger session already exists.
///
/// # Errors
/// Returns [`PowerError::Win32`] only on unexpected ETW initialization failures.
pub fn run_dpc_isr_monitor(duration_secs: u64) -> Result<DpcMonitorReport, PowerError> {
    let duration_secs = duration_secs.clamp(1, 60);

    let mut qpc_freq: i64 = 10_000_000;
    // SAFETY: `qpc_freq` is a valid writable `i64`.
    let _ = unsafe { QueryPerformanceFrequency(&mut qpc_freq) };

    let mut props = TracePropertiesBuffer::new_kernel_dpc_isr();
    let mut session_handle = CONTROLTRACE_HANDLE::default();

    // SAFETY: `session_handle` and `props` are valid buffers; `KERNEL_LOGGER_NAMEW` is a
    // static null-terminated wide string.
    let start_status =
        unsafe { StartTraceW(&mut session_handle, KERNEL_LOGGER_NAMEW, props.as_mut_ptr()) };

    if start_status == ERROR_ACCESS_DENIED {
        return Ok(DpcMonitorReport {
            duration_secs,
            captured: false,
            note: Some(
                "Administrator privileges required to start the NT Kernel Logger ETW session (ERROR_ACCESS_DENIED)."
                    .to_string(),
            ),
            dpc_count: 0,
            isr_count: 0,
            max_dpc_us: 0.0,
            max_isr_us: 0.0,
            top_routines: Vec::new(),
        });
    }

    if start_status == ERROR_ALREADY_EXISTS {
        return Ok(DpcMonitorReport {
            duration_secs,
            captured: false,
            note: Some(
                "An NT Kernel Logger ETW session is already running (ERROR_ALREADY_EXISTS); refusing to hijack an external session."
                    .to_string(),
            ),
            dpc_count: 0,
            isr_count: 0,
            max_dpc_us: 0.0,
            max_isr_us: 0.0,
            top_routines: Vec::new(),
        });
    }

    check_win32("StartTraceW(NT Kernel Logger)", start_status)?;

    let mut session = OwnedTraceSession {
        handle: session_handle,
        active: true,
    };

    let collector = Box::new(Mutex::new(EtwCollectorState::new(qpc_freq)));
    let collector_ptr = ptr::from_ref(collector.as_ref()).cast::<c_void>().cast_mut();

    let mut logger_name_buf = encode_utf16_z("NT Kernel Logger");
    // SAFETY: Zero-initializing `EVENT_TRACE_LOGFILEW` is valid before setting fields.
    let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
    logfile.LoggerName = PWSTR(logger_name_buf.as_mut_ptr());
    logfile.Anonymous1 = EVENT_TRACE_LOGFILEW_0 {
        ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
    };
    logfile.Anonymous2 = EVENT_TRACE_LOGFILEW_1 {
        EventRecordCallback: Some(etw_event_callback),
    };
    logfile.Context = collector_ptr;

    // SAFETY: `logfile` references `logger_name_buf` and `collector`, both alive until
    // `ProcessTrace` finishes and `consumer` is dropped.
    let raw_consumer = unsafe { OpenTraceW(&mut logfile) };
    let consumer = OwnedTraceHandle::new(raw_consumer).ok_or(PowerError::Win32 {
        operation: "OpenTraceW",
        code: ERROR_ACCESS_DENIED.0,
    })?;

    let consumer_raw_val = consumer.raw().Value;
    let worker = thread::spawn(move || {
        let handles = [PROCESSTRACE_HANDLE {
            Value: consumer_raw_val,
        }];
        // SAFETY: `handles[0]` is owned by `consumer` on the parent stack, and the parent
        // joins this thread before dropping `consumer` or `collector`.
        let _ = unsafe { ProcessTrace(&handles, None, None) };
    });

    thread::sleep(Duration::from_secs(duration_secs));
    // Stop the kernel logger session so `ProcessTrace` flushes final buffers and returns.
    session.stop_now();
    let _ = worker.join();
    drop(consumer);

    let guard = collector.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut top_routines: Vec<RoutineLatencyStat> = guard
        .routines
        .iter()
        .map(|(&(addr, is_isr), stat)| RoutineLatencyStat {
            routine_addr: format!("0x{addr:016x}"),
            kind: if is_isr { "ISR" } else { "DPC" }.to_string(),
            count: stat.count,
            max_us: (stat.max_us * 100.0).round() / 100.0,
            total_us: (stat.total_us * 100.0).round() / 100.0,
        })
        .collect();

    top_routines.sort_by(|a, b| {
        b.max_us
            .partial_cmp(&a.max_us)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    top_routines.truncate(15);

    Ok(DpcMonitorReport {
        duration_secs,
        captured: true,
        note: None,
        dpc_count: guard.dpc_count,
        isr_count: guard.isr_count,
        max_dpc_us: (guard.max_dpc_us * 100.0).round() / 100.0,
        max_isr_us: (guard.max_isr_us * 100.0).round() / 100.0,
        top_routines,
    })
}

/// Returns the static Windows `NT Kernel Logger` wide name helper for diagnostics.
#[must_use]
pub fn kernel_logger_label() -> PCWSTR {
    w!("NT Kernel Logger")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_round_trip() {
        let formatted = format_guid(&SETTING_CPMINCORES);
        assert_eq!(formatted, "0cc5b647-c1df-4637-891a-dec35c318583");
        let parsed = parse_guid(&formatted).expect("parse formatted GUID");
        assert_eq!(parsed, SETTING_CPMINCORES);
        let braced = parse_guid(&format!("{{{formatted}}}")).expect("parse braced GUID");
        assert_eq!(braced, SETTING_CPMINCORES);
    }

    #[test]
    fn workstation_availability_guid_constants_match_windows_specs() {
        assert_eq!(
            format_guid(&SUB_SLEEP),
            "238c9fa8-0aad-41ed-83f4-97be242c8f20"
        );
        assert_eq!(
            format_guid(&SETTING_STANDBYIDLE),
            "29f6c1db-86da-48c5-9fdb-f2b67b1f44da"
        );
        assert_eq!(
            format_guid(&SETTING_UNATTENDSLEEP),
            "7bc4a2f9-d8fc-4469-b07b-33eb785aaca0"
        );
        assert_eq!(
            format_guid(&SETTING_HIBERNATEIDLE),
            "9d7815a6-7ee4-497e-8888-515a05f02364"
        );
        assert_eq!(
            format_guid(&SETTING_HYBRIDSLEEP),
            "94ac6d29-73ce-41a6-809f-6363ba21b47e"
        );
        assert_eq!(
            format_guid(&SETTING_RTCWAKE),
            "bd3b718a-0680-4d9d-8ab2-e1d2b4ac806d"
        );
        assert_eq!(
            format_guid(&SUB_DISK),
            "0012ee47-9041-4b5d-9b77-535fba8b1442"
        );
        assert_eq!(
            format_guid(&SETTING_DISKIDLE),
            "6738e2c4-e8a5-4a42-b16a-e040e769756e"
        );
    }

    #[test]
    fn default_targets_enforce_workstation_availability_and_preserve_video_and_cstates() {
        let targets = PowerTuningTargets::default();
        assert_eq!(targets.cp_min_cores, 100);
        assert_eq!(targets.perf_epp, 0);
        assert_eq!(targets.ahci_lpm, 0);
        assert_eq!(targets.nvme_idle_timeout_ms, 3000);
        assert_eq!(targets.usb_selective_suspend, 0);
        assert_eq!(targets.disk_idle_secs, 7200);
        assert_eq!(targets.standby_idle_secs, 0);
        assert_eq!(targets.unattended_sleep_secs, 0);
        assert_eq!(targets.hibernate_idle_secs, 0);
        assert_eq!(targets.hybrid_sleep, 0);
        assert_eq!(targets.rtc_wake, 0);

        let specs = tunable_setting_specs(targets);
        assert_eq!(specs.len(), 11);

        let sub_video = GUID::from_u128(0x7516_b95f_f776_4464_8c53_0616_7f40_cc99);
        let setting_videoidle = GUID::from_u128(0x3c0b_c021_c8a8_4e07_a973_6b14_cbcb_2b7e);
        for spec in &specs {
            assert_ne!(
                spec.setting, SETTING_IDLEDISABLE,
                "IDLEDISABLE must never be mutated"
            );
            assert_ne!(
                spec.subgroup, sub_video,
                "SUB_VIDEO must remain untouched so display turn-off stays enabled"
            );
            assert_ne!(
                spec.setting, setting_videoidle,
                "VIDEOIDLE must remain untouched so display turn-off stays enabled"
            );
        }

        let sleep_specs: Vec<_> = specs.iter().filter(|s| s.subgroup == SUB_SLEEP).collect();
        assert_eq!(sleep_specs.len(), 5);
        for spec in sleep_specs {
            assert_eq!(spec.target, 0);
            assert_eq!(spec.scope, PowerScope::AcAndDc);
        }

        let disk_idle = specs
            .iter()
            .find(|s| s.subgroup == SUB_DISK && s.setting == SETTING_DISKIDLE)
            .expect("DISKIDLE spec must be present");
        assert_eq!(disk_idle.target, 7200);
        assert_eq!(disk_idle.scope, PowerScope::AcAndDc);
    }

    #[test]
    fn legacy_json_deserialization_remains_backward_compatible() {
        let legacy_targets = r#"{
            "cp_min_cores": 100,
            "perf_epp": 10,
            "ahci_lpm": 0,
            "nvme_idle_timeout_ms": 3000,
            "usb_selective_suspend": 0
        }"#;
        let parsed_targets: PowerTuningTargets =
            serde_json::from_str(legacy_targets).expect("deserialize legacy PowerTuningTargets");
        assert_eq!(parsed_targets.perf_epp, 10);
        assert_eq!(parsed_targets.disk_idle_secs, 7200);
        assert_eq!(parsed_targets.standby_idle_secs, 0);
        assert_eq!(parsed_targets.unattended_sleep_secs, 0);
        assert_eq!(parsed_targets.hibernate_idle_secs, 0);
        assert_eq!(parsed_targets.hybrid_sleep, 0);
        assert_eq!(parsed_targets.rtc_wake, 0);

        let legacy_manifest = r#"{
            "schema_version": 1,
            "created_unix_secs": 1700000000,
            "original_scheme_guid": "381b4222-f694-41f0-9685-ff5bb260df2e",
            "original_scheme_name": "Balanced",
            "cloned_scheme_guid": null,
            "cloned_scheme_name": "WinTurbo Low-Latency",
            "applied": false,
            "planned_changes": [
                {
                    "name": "Processor Core Parking Min Cores (CPMINCORES)",
                    "subgroup_guid": "54533251-82be-4824-96c1-47b60b740d00",
                    "setting_guid": "0cc5b647-c1df-4637-891a-dec35c318583",
                    "original_ac_value": 50,
                    "target_ac_value": 100,
                    "status": "dry-run"
                }
            ]
        }"#;
        let parsed_manifest: PowerBackupManifest =
            serde_json::from_str(legacy_manifest).expect("deserialize legacy PowerBackupManifest");
        assert_eq!(parsed_manifest.planned_changes.len(), 1);
        assert_eq!(parsed_manifest.planned_changes[0].original_dc_value, None);
        assert_eq!(parsed_manifest.planned_changes[0].target_dc_value, None);

        let legacy_audit = r#"{
            "active_scheme_guid": "381b4222-f694-41f0-9685-ff5bb260df2e",
            "active_scheme_name": "Balanced",
            "c_states_preserved": true,
            "settings": [
                {
                    "name": "Processor Idle Disable (C-States Guardrail)",
                    "subgroup_guid": "54533251-82be-4824-96c1-47b60b740d00",
                    "setting_guid": "5d76a2ca-e8c0-402f-a133-2158492d58ad",
                    "current_ac_value": 0,
                    "target_ac_value": null,
                    "read_only_guardrail": true
                }
            ]
        }"#;
        let parsed_audit: PowerAuditReport =
            serde_json::from_str(legacy_audit).expect("deserialize legacy PowerAuditReport");
        assert!(parsed_audit.c_states_preserved);
        assert!(!parsed_audit.sleep_disabled);
        assert_eq!(parsed_audit.settings[0].current_dc_value, None);
        assert_eq!(parsed_audit.settings[0].target_dc_value, None);
    }

    #[test]
    fn live_power_audit_read_only_smoke() {
        let report = audit_active_power_scheme(PowerTuningTargets::default())
            .expect("reading active Windows power scheme should succeed");
        assert!(!report.active_scheme_guid.is_empty());
        assert_eq!(report.settings.len(), 12);
        assert!(
            report.settings[0].read_only_guardrail,
            "IDLEDISABLE must always remain a read-only guardrail"
        );
        let disk_idle = report
            .settings
            .iter()
            .find(|s| s.setting_guid == format_guid(&SETTING_DISKIDLE))
            .expect("DISKIDLE must be present in audit report");
        assert_eq!(disk_idle.target_ac_value, Some(7200));
        assert_eq!(disk_idle.target_dc_value, Some(7200));

        let sleep_count = report
            .settings
            .iter()
            .filter(|s| s.subgroup_guid == format_guid(&SUB_SLEEP))
            .inspect(|s| {
                assert_eq!(s.target_ac_value, Some(0));
                assert_eq!(s.target_dc_value, Some(0));
            })
            .count();
        assert_eq!(sleep_count, 5);
    }

    #[test]
    fn dry_run_manifest_serialization_does_not_mutate_os() {
        let before_guid = get_active_scheme_guid().expect("read active scheme before");
        let manifest = apply_cloned_power_scheme(
            PowerTuningTargets::default(),
            Path::new("unused-dry-run.json"),
            true,
        )
        .expect("dry-run apply should succeed");

        assert!(!manifest.applied);
        assert!(manifest.cloned_scheme_guid.is_none());
        assert_eq!(manifest.cloned_scheme_name, CLONED_SCHEME_NAME);
        assert_eq!(manifest.planned_changes.len(), 11);

        let ac_dc_count = manifest
            .planned_changes
            .iter()
            .filter(|c| c.target_dc_value.is_some())
            .count();
        assert_eq!(ac_dc_count, 6, "5 SUB_SLEEP + 1 DISKIDLE settings target AC & DC");

        let disk_idle = manifest
            .planned_changes
            .iter()
            .find(|c| c.setting_guid == format_guid(&SETTING_DISKIDLE))
            .expect("DISKIDLE must be planned");
        assert_eq!(disk_idle.target_ac_value, 7200);
        assert_eq!(disk_idle.target_dc_value, Some(7200));

        let serialized = serde_json::to_string_pretty(&manifest).expect("serialize manifest");
        let restored: PowerBackupManifest =
            serde_json::from_str(&serialized).expect("deserialize manifest");
        assert_eq!(manifest, restored);

        let after_guid = get_active_scheme_guid().expect("read active scheme after");
        assert_eq!(before_guid, after_guid, "dry-run must not mutate active scheme");
    }

    #[test]
    fn pci_irq_audit_read_only_smoke() {
        let report = audit_pci_interrupts().expect("PCI registry audit should succeed");
        assert_eq!(report.devices.len(), report.total_devices_scanned);
    }
}
