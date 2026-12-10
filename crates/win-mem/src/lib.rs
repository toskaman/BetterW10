#![cfg(windows)]

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{is_process_protected_ppl, to_wide_null, OwnedHandle, WinError};
use windows::core::{PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    GetLastError, BOOL, ERROR_FILE_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS, FILETIME,
    HANDLE, LUID,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    GetProcessWorkingSetSizeEx, SetProcessWorkingSetSizeEx, QUOTA_LIMITS_HARDWS_MAX_DISABLE,
    QUOTA_LIMITS_HARDWS_MIN_DISABLE, QUOTA_LIMITS_HARDWS_MIN_ENABLE,
    SETPROCESSWORKINGSETSIZEEX_FLAGS,
};
use windows::Win32::System::ProcessStatus::{
    EnumPageFilesW, EnumProcesses, GetProcessMemoryInfo, K32EmptyWorkingSet,
    ENUM_PAGE_FILE_INFORMATION, PROCESS_MEMORY_COUNTERS,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, KEY_SET_VALUE, REG_MULTI_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::SystemInformation::{
    GetSystemInfo, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_QUOTA,
};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

/// `SYSTEM_INFORMATION_CLASS::SystemPerformanceInformation`
pub const SYSTEM_PERFORMANCE_INFORMATION: u32 = 2;
/// `SYSTEM_INFORMATION_CLASS::SystemMemoryListInformation`
pub const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
/// `STATUS_PRIVILEGE_NOT_HELD`
const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xC000_0061;
/// `STATUS_INFO_LENGTH_MISMATCH`
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

/// `SYSTEM_MEMORY_LIST_COMMAND` values accepted by `SystemMemoryListInformation` (class 80).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemMemoryListCommand {
    EmptyWorkingSets = 2,
    FlushModifiedList = 3,
    PurgeStandbyList = 4,
    PurgeLowPriorityStandbyList = 5,
}

#[derive(Debug, Error)]
pub enum MemError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("Win32 API error: {0}")]
    Windows(#[from] windows::core::Error),

    #[error("Privilege not held (run elevated with SeProfileSingleProcessPrivilege / SeIncreaseQuotaPrivilege)")]
    PrivilegeNotHeld,

    #[error("NtSetSystemInformation / NtQuerySystemInformation failed with NTSTATUS 0x{status:08X}")]
    NtStatus { status: u32 },

    #[error("Failed to resolve '{symbol}' from ntdll.dll")]
    SymbolMissing { symbol: &'static str },

    #[error("Refusing WorkingSetGuard on protected process (PP/PPL) PID {pid}")]
    ProtectedProcess { pid: u32 },

    #[error(
        "Refusing WorkingSetGuard: available physical RAM ({avail_phys_bytes} B) is below 25% of total ({total_phys_bytes} B)"
    )]
    InsufficientAvailableMemory {
        avail_phys_bytes: u64,
        total_phys_bytes: u64,
    },

    #[error("Invalid working-set guard target: {reason}")]
    InvalidWorkingSetTarget { reason: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Invalid pagefile policy: {reason}")]
    InvalidPagefilePolicy { reason: String },

    #[error("Unsupported backup manifest schema version {found} (expected {expected})")]
    UnsupportedBackupSchema { found: u32, expected: u32 },
}

pub type MemResult<T> = Result<T, MemError>;

type NtSetSystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
) -> i32;

type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

fn nt_set_system_information_fn() -> MemResult<NtSetSystemInformationFn> {
    static FN: OnceLock<Result<NtSetSystemInformationFn, &'static str>> = OnceLock::new();
    let res = FN.get_or_init(|| {
        let dll = to_wide_null("ntdll.dll");
        // SAFETY: `ntdll.dll` is permanently mapped in every Win32 process; `dll` is NUL-terminated.
        let hmod = unsafe { GetModuleHandleW(PCWSTR(dll.as_ptr())) }
            .map_err(|_| "ntdll.dll")?;

        // SAFETY: `hmod` is valid; symbol name is a NUL-terminated C-string literal.
        let raw = unsafe {
            GetProcAddress(
                hmod,
                PCSTR(c"NtSetSystemInformation".as_ptr().cast::<u8>()),
            )
        }
        .ok_or("NtSetSystemInformation")?;

        // SAFETY: Signature matches Windows NT `NtSetSystemInformation(ULONG, PVOID, ULONG) -> NTSTATUS`.
        let func = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, NtSetSystemInformationFn>(
                raw,
            )
        };
        Ok(func)
    });

    res.as_ref()
        .copied()
        .map_err(|&symbol| MemError::SymbolMissing { symbol })
}

fn nt_query_system_information_fn() -> MemResult<NtQuerySystemInformationFn> {
    static FN: OnceLock<Result<NtQuerySystemInformationFn, &'static str>> = OnceLock::new();
    let res = FN.get_or_init(|| {
        let dll = to_wide_null("ntdll.dll");
        // SAFETY: `ntdll.dll` is permanently mapped in every Win32 process; `dll` is NUL-terminated.
        let hmod = unsafe { GetModuleHandleW(PCWSTR(dll.as_ptr())) }
            .map_err(|_| "ntdll.dll")?;

        // SAFETY: `hmod` is valid; symbol name is a NUL-terminated C-string literal.
        let raw = unsafe {
            GetProcAddress(
                hmod,
                PCSTR(c"NtQuerySystemInformation".as_ptr().cast::<u8>()),
            )
        }
        .ok_or("NtQuerySystemInformation")?;

        // SAFETY: Signature matches Windows NT `NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG) -> NTSTATUS`.
        let func = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQuerySystemInformationFn>(
                raw,
            )
        };
        Ok(func)
    });

    res.as_ref()
        .copied()
        .map_err(|&symbol| MemError::SymbolMissing { symbol })
}

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

fn nt_query_information_process_fn() -> MemResult<NtQueryInformationProcessFn> {
    static FN: OnceLock<Result<NtQueryInformationProcessFn, &'static str>> = OnceLock::new();
    let res = FN.get_or_init(|| {
        let dll = to_wide_null("ntdll.dll");
        // SAFETY: `ntdll.dll` is permanently mapped in every Win32 process; `dll` is NUL-terminated.
        let hmod = unsafe { GetModuleHandleW(PCWSTR(dll.as_ptr())) }.map_err(|_| "ntdll.dll")?;

        // SAFETY: `hmod` is valid; symbol name is a NUL-terminated C-string literal.
        let raw = unsafe {
            GetProcAddress(
                hmod,
                PCSTR(c"NtQueryInformationProcess".as_ptr().cast::<u8>()),
            )
        }
        .ok_or("NtQueryInformationProcess")?;

        // SAFETY: Signature matches Windows NT `NtQueryInformationProcess(HANDLE, ULONG, PVOID, ULONG, PULONG) -> NTSTATUS`.
        let func = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQueryInformationProcessFn>(
                raw,
            )
        };
        Ok(func)
    });

    res.as_ref()
        .copied()
        .map_err(|&symbol| MemError::SymbolMissing { symbol })
}

/// Windows NT `PROCESS_BASIC_INFORMATION` (class 0) layout across 32-bit and 64-bit ABIs.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct ProcessBasicInformation {
    _exit_status: usize,
    _peb_base_address: usize,
    _affinity_mask: usize,
    _base_priority: usize,
    _unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

const _: () = assert!(size_of::<ProcessBasicInformation>() == 6 * size_of::<usize>());

fn query_parent_pid(handle: HANDLE) -> Option<u32> {
    let func = nt_query_information_process_fn().ok()?;
    let mut pbi = ProcessBasicInformation::default();
    let mut ret_len = 0u32;
    // SAFETY: `handle` holds `PROCESS_QUERY_LIMITED_INFORMATION`; `pbi` matches `PROCESS_BASIC_INFORMATION` (class 0).
    let status = unsafe {
        func(
            handle,
            0,
            (&mut pbi as *mut ProcessBasicInformation).cast::<c_void>(),
            size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        )
    };
    if status < 0 {
        return None;
    }
    u32::try_from(pbi.inherited_from_unique_process_id).ok()
}

fn enable_privilege(privilege_name: &str) -> MemResult<()> {
    let mut raw_token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle; `raw_token` receives the token handle.
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw_token,
        )
    }?;
    // SAFETY: `raw_token` was returned by `OpenProcessToken`.
    let token = unsafe { OwnedHandle::from_raw(raw_token, "OpenProcessToken") }?;

    let priv_name = to_wide_null(privilege_name);
    let mut luid = LUID::default();
    // SAFETY: `priv_name` is NUL-terminated; `luid` is a valid writable out-pointer.
    unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(priv_name.as_ptr()), &mut luid) }?;

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };

    // SAFETY: `token` holds `TOKEN_ADJUST_PRIVILEGES`; `tp` is initialized with 1 privilege entry.
    unsafe { AdjustTokenPrivileges(token.raw(), false, Some(&tp), 0, None, None) }?;

    // SAFETY: `GetLastError` verifies `AdjustTokenPrivileges` did not return `ERROR_NOT_ALL_ASSIGNED`.
    if unsafe { GetLastError() } != ERROR_SUCCESS {
        return Err(MemError::PrivilegeNotHeld);
    }
    Ok(())
}

/// Enables `SeProfileSingleProcessPrivilege` in the current process token (required for class 80).
pub fn enable_profile_single_process_privilege() -> MemResult<()> {
    enable_privilege("SeProfileSingleProcessPrivilege")
}

/// Enables `SeIncreaseQuotaPrivilege` in the current process token (used for cross-process working-set quotas).
pub fn enable_increase_quota_privilege() -> MemResult<()> {
    enable_privilege("SeIncreaseQuotaPrivilege")
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct MemoryPressureSnapshot {
    pub memory_load_pct: u32,
    pub total_phys_bytes: u64,
    pub avail_phys_bytes: u64,
    pub total_pagefile_bytes: u64,
    pub avail_pagefile_bytes: u64,
}

/// Queries live system memory pressure via `GlobalMemoryStatusEx`.
pub fn query_memory_pressure() -> MemResult<MemoryPressureSnapshot> {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `status.dwLength` is initialized to `size_of::<MEMORYSTATUSEX>()`.
    unsafe { GlobalMemoryStatusEx(&mut status) }?;

    Ok(MemoryPressureSnapshot {
        memory_load_pct: status.dwMemoryLoad,
        total_phys_bytes: status.ullTotalPhys,
        avail_phys_bytes: status.ullAvailPhys,
        total_pagefile_bytes: status.ullTotalPageFile,
        avail_pagefile_bytes: status.ullAvailPageFile,
    })
}

/// Leading ABI fields of Windows NT `SYSTEM_PERFORMANCE_INFORMATION` (class 2).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SystemPerformanceInfoPrefix {
    idle_process_time: i64,
    io_read_transfer_count: i64,
    io_write_transfer_count: i64,
    io_other_transfer_count: i64,
    io_read_operation_count: u32,
    io_write_operation_count: u32,
    io_other_operation_count: u32,
    available_pages: u32,
    committed_pages: u32,
    commit_limit: u32,
    peak_commitment: u32,
    page_fault_count: u32,
    copy_on_write_count: u32,
    transition_count: u32,
    cache_transition_count: u32,
    demand_zero_count: u32,
    page_read_count: u32,
    page_read_io_count: u32,
    cache_read_count: u32,
    cache_io_count: u32,
}

const _: () = assert!(size_of::<SystemPerformanceInfoPrefix>() == 96);

/// Live paging & hard-fault counters from `NtQuerySystemInformation(SystemPerformanceInformation = 2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemPerformanceSnapshot {
    pub available_pages: u32,
    pub committed_pages: u32,
    pub commit_limit: u32,
    pub page_fault_count: u32,
    pub page_read_count: u32,
    pub page_read_io_count: u32,
}

/// Delta of paging / hard-fault counters between two `SystemPerformanceSnapshot` samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardFaultDelta {
    pub page_read_delta: u32,
    pub page_read_io_delta: u32,
    pub page_fault_delta: u32,
}

impl SystemPerformanceSnapshot {
    /// Computes wrap-safe counter deltas since an earlier `previous` snapshot.
    #[inline]
    pub fn hard_fault_delta_since(&self, previous: &Self) -> HardFaultDelta {
        HardFaultDelta {
            page_read_delta: self.page_read_count.wrapping_sub(previous.page_read_count),
            page_read_io_delta: self
                .page_read_io_count
                .wrapping_sub(previous.page_read_io_count),
            page_fault_delta: self.page_fault_count.wrapping_sub(previous.page_fault_count),
        }
    }
}

/// Queries system-wide paging & hard-fault counters via `NtQuerySystemInformation(class = 2)`.
pub fn query_system_performance() -> MemResult<SystemPerformanceSnapshot> {
    let func = nt_query_system_information_fn()?;
    // 512 bytes covers all Windows 10/11 SYSTEM_PERFORMANCE_INFORMATION layouts (~344-376 B).
    let mut buf = vec![0u64; 64];

    for attempt in 0..2 {
        let mut ret_len: u32 = 0;
        let byte_len = (buf.len() * size_of::<u64>()) as u32;
        // SAFETY: `buf` is 8-byte aligned and writable for `byte_len` bytes; `ret_len` is valid.
        let status = unsafe {
            func(
                SYSTEM_PERFORMANCE_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                byte_len,
                &mut ret_len,
            )
        };

        if status >= 0 {
            let needed = size_of::<SystemPerformanceInfoPrefix>();
            if (buf.len() * size_of::<u64>()) < needed
                || (ret_len > 0 && (ret_len as usize) < needed)
            {
                return Err(MemError::InvalidWorkingSetTarget {
                    reason: format!(
                        "NtQuerySystemInformation(2) returned short buffer ({ret_len} bytes)"
                    ),
                });
            }
            // SAFETY: `buf` is 8-byte aligned, initialized by the kernel, and >= `size_of::<SystemPerformanceInfoPrefix>()`.
            let prefix = unsafe { &*(buf.as_ptr().cast::<SystemPerformanceInfoPrefix>()) };
            return Ok(SystemPerformanceSnapshot {
                available_pages: prefix.available_pages,
                committed_pages: prefix.committed_pages,
                commit_limit: prefix.commit_limit,
                page_fault_count: prefix.page_fault_count,
                page_read_count: prefix.page_read_count,
                page_read_io_count: prefix.page_read_io_count,
            });
        }

        if status == STATUS_INFO_LENGTH_MISMATCH && attempt == 0 && ret_len as usize > buf.len() * 8
        {
            let new_u64_len = (ret_len as usize).div_ceil(size_of::<u64>());
            buf.resize(new_u64_len, 0);
            continue;
        }

        return Err(MemError::NtStatus {
            status: status as u32,
        });
    }

    Err(MemError::NtStatus {
        status: STATUS_INFO_LENGTH_MISMATCH as u32,
    })
}

/// Executes a `SystemMemoryListInformation` (class 80) command directly.
pub fn issue_memory_list_command(cmd: SystemMemoryListCommand) -> MemResult<()> {
    let func = nt_set_system_information_fn()?;
    let mut raw_cmd: i32 = cmd as i32;

    // SAFETY: `raw_cmd` is a valid 4-byte `SYSTEM_MEMORY_LIST_COMMAND` enum value matching class 80.
    let status = unsafe {
        func(
            SYSTEM_MEMORY_LIST_INFORMATION,
            (&mut raw_cmd as *mut i32).cast::<c_void>(),
            size_of::<i32>() as u32,
        )
    };

    if status < 0 {
        let code = status as u32;
        if code == STATUS_PRIVILEGE_NOT_HELD {
            return Err(MemError::PrivilegeNotHeld);
        }
        return Err(MemError::NtStatus { status: code });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct StandbyPurgePolicy {
    /// Trigger purge when `dwMemoryLoad >= trigger_memory_load_pct` (e.g., 80).
    pub trigger_memory_load_pct: u32,
    /// Or trigger purge when `ullAvailPhys <= trigger_avail_phys_bytes` (e.g., 2 GiB).
    pub trigger_avail_phys_bytes: u64,
    /// Minimum delay between consecutive purges to avoid thrashing disk cache.
    pub min_cooldown: Duration,
    /// Command to issue (`PurgeLowPriorityStandbyList = 5` by default, or `PurgeStandbyList = 4`).
    pub command: SystemMemoryListCommand,
    /// When true, evaluates pressure & cooldown without mutating OS standby lists.
    pub dry_run: bool,
}

impl Default for StandbyPurgePolicy {
    fn default() -> Self {
        Self {
            trigger_memory_load_pct: 80,
            trigger_avail_phys_bytes: 2 * 1024 * 1024 * 1024,
            min_cooldown: Duration::from_secs(60),
            command: SystemMemoryListCommand::PurgeLowPriorityStandbyList,
            dry_run: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct PurgeOutcome {
    pub purged: bool,
    pub dry_run: bool,
    pub under_pressure: bool,
    pub in_cooldown: bool,
    pub command: Option<SystemMemoryListCommand>,
    pub before: MemoryPressureSnapshot,
    pub after: MemoryPressureSnapshot,
    pub hard_fault_delta: Option<HardFaultDelta>,
    pub hard_fault_gated: bool,
}

/// Pressure-gated (and optionally hard-fault-gated) standby list controller for user-space memory daemons.
///
/// Note: Windows `ullAvailPhys` counts both Free and Standby pages, so purging Standby
/// converts Standby pages directly to Free pages (preventing allocation stalls) even when
/// `ullAvailPhys` changes only slightly.
#[derive(Debug)]
pub struct StandbyPurgeController {
    policy: StandbyPurgePolicy,
    privilege_ready: bool,
    last_purge: Option<Instant>,
    min_hard_faults: Option<u32>,
    last_perf: Option<SystemPerformanceSnapshot>,
}

impl StandbyPurgeController {
    pub fn new(policy: StandbyPurgePolicy) -> Self {
        Self {
            policy,
            privilege_ready: false,
            last_purge: None,
            min_hard_faults: None,
            last_perf: None,
        }
    }

    /// Configures an optional minimum `PageReadCount` delta required before purging.
    pub fn with_min_hard_faults(mut self, min_delta: Option<u32>) -> Self {
        self.min_hard_faults = min_delta;
        self
    }

    /// Updates the minimum `PageReadCount` delta gate at runtime.
    pub fn set_min_hard_faults(&mut self, min_delta: Option<u32>) {
        self.min_hard_faults = min_delta;
    }

    /// Returns the configured minimum `PageReadCount` delta gate, if any.
    #[inline]
    pub fn min_hard_faults(&self) -> Option<u32> {
        self.min_hard_faults
    }

    /// Seeds the previous `SystemPerformanceInformation` sample for immediate delta computation.
    pub fn seed_performance_baseline(&mut self, baseline: SystemPerformanceSnapshot) {
        self.last_perf = Some(baseline);
    }

    /// Returns `true` when `min_hard_faults` is configured and `page_read_delta < min`.
    #[inline]
    pub fn is_hard_fault_gated(&self, delta: Option<HardFaultDelta>) -> bool {
        match self.min_hard_faults {
            Some(min) if min > 0 => delta.is_none_or(|d| d.page_read_delta < min),
            _ => false,
        }
    }

    pub fn evaluate_decision(&self, snap: &MemoryPressureSnapshot) -> (bool, bool) {
        let under_pressure = snap.memory_load_pct >= self.policy.trigger_memory_load_pct
            || snap.avail_phys_bytes <= self.policy.trigger_avail_phys_bytes;
        let in_cooldown = self
            .last_purge
            .is_some_and(|t| t.elapsed() < self.policy.min_cooldown);
        (under_pressure, in_cooldown)
    }

    /// Evaluates `GlobalMemoryStatusEx` (and optional `SystemPerformanceInformation` hard-fault delta)
    /// against policy thresholds and purges only when pressure + fault spike + cooldown allow.
    pub fn poll_and_purge_if_needed(&mut self, force: bool) -> MemResult<PurgeOutcome> {
        let before = query_memory_pressure()?;

        let perf_res = query_system_performance();
        let hard_fault_delta = match perf_res {
            Ok(curr_perf) => {
                let delta = self
                    .last_perf
                    .map(|prev| curr_perf.hard_fault_delta_since(&prev));
                self.last_perf = Some(curr_perf);
                delta
            }
            Err(err) => {
                if self.min_hard_faults.is_some() {
                    return Err(err);
                }
                None
            }
        };

        let (under_pressure, in_cooldown) = self.evaluate_decision(&before);
        let hard_fault_gated = self.is_hard_fault_gated(hard_fault_delta);

        if !force && (!under_pressure || in_cooldown || hard_fault_gated) {
            return Ok(PurgeOutcome {
                purged: false,
                dry_run: self.policy.dry_run,
                under_pressure,
                in_cooldown,
                command: None,
                before,
                after: before,
                hard_fault_delta,
                hard_fault_gated,
            });
        }

        if self.policy.dry_run {
            self.last_purge = Some(Instant::now());
            return Ok(PurgeOutcome {
                purged: false,
                dry_run: true,
                under_pressure,
                in_cooldown,
                command: Some(self.policy.command),
                before,
                after: before,
                hard_fault_delta,
                hard_fault_gated,
            });
        }

        if !self.privilege_ready {
            enable_profile_single_process_privilege()?;
            self.privilege_ready = true;
        }

        issue_memory_list_command(self.policy.command)?;
        self.last_purge = Some(Instant::now());
        let after = query_memory_pressure()?;

        Ok(PurgeOutcome {
            purged: true,
            dry_run: false,
            under_pressure,
            in_cooldown,
            command: Some(self.policy.command),
            before,
            after,
            hard_fault_delta,
            hard_fault_gated,
        })
    }
}

/// Computes the strictly capped minimum working-set bytes for `WorkingSetGuard`:
/// `<= min(current_ws * 1.15, total_phys_ram * 0.25)` aligned down to `page_size`,
/// and refuses when `avail_phys < total_phys * 0.25`.
pub fn compute_capped_min_working_set(
    current_ws_bytes: u64,
    total_phys_bytes: u64,
    avail_phys_bytes: u64,
    page_size: usize,
) -> MemResult<usize> {
    if total_phys_bytes == 0 {
        return Err(MemError::InvalidWorkingSetTarget {
            reason: "total physical RAM reported as 0".to_string(),
        });
    }
    if (avail_phys_bytes as u128).saturating_mul(4) < (total_phys_bytes as u128) {
        return Err(MemError::InsufficientAvailableMemory {
            avail_phys_bytes,
            total_phys_bytes,
        });
    }
    if current_ws_bytes == 0 {
        return Err(MemError::InvalidWorkingSetTarget {
            reason: "target current working set is 0".to_string(),
        });
    }

    let ws_115 = (current_ws_bytes as u128).saturating_mul(115) / 100;
    let phys_25 = (total_phys_bytes as u128) * 25 / 100;
    let capped = ws_115.min(phys_25).min(usize::MAX as u128) as usize;
    let aligned = if page_size > 1 {
        capped - (capped % page_size)
    } else {
        capped
    };

    if aligned == 0 {
        return Err(MemError::InvalidWorkingSetTarget {
            reason: "page-aligned capped working-set floor is 0".to_string(),
        });
    }
    Ok(aligned)
}

fn system_page_size() -> usize {
    // SAFETY: `SYSTEM_INFO` is a plain C struct safe to zero-initialize.
    let mut info: SYSTEM_INFO = unsafe { zeroed() };
    // SAFETY: `info` is a valid writable `SYSTEM_INFO` pointer.
    unsafe { GetSystemInfo(&mut info) };
    usize::try_from(info.dwPageSize).unwrap_or(4096).max(4096)
}

/// Snapshot of parameters applied (or simulated in dry-run) by `WorkingSetGuard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkingSetGuardSnapshot {
    pub pid: u32,
    pub dry_run: bool,
    pub active: bool,
    pub current_ws_bytes: u64,
    pub total_phys_bytes: u64,
    pub avail_phys_bytes: u64,
    pub orig_min_ws_bytes: usize,
    pub orig_max_ws_bytes: usize,
    pub orig_flags: u32,
    pub capped_min_ws_bytes: usize,
    pub capped_max_ws_bytes: usize,
    pub applied_flags: u32,
}

/// RAII guard pinning a strictly capped hard minimum working set on a non-PPL process
/// (`QUOTA_LIMITS_HARDWS_MIN_ENABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE`), automatically
/// releasing and restoring original working-set bounds on `Drop` or explicit `release()`.
#[derive(Debug)]
pub struct WorkingSetGuard {
    handle: Option<OwnedHandle>,
    snapshot: WorkingSetGuardSnapshot,
}

impl WorkingSetGuard {
    /// Inspects safety invariants (RAM >= 25% free, target not PPL), computes the capped
    /// working-set floor, and applies `SetProcessWorkingSetSizeEx` unless `dry_run` is true.
    pub fn acquire(pid: u32, dry_run: bool) -> MemResult<Self> {
        if pid == 0 {
            return Err(MemError::InvalidWorkingSetTarget {
                reason: "PID 0 (System Idle Process) cannot be guarded".to_string(),
            });
        }

        let mem = query_memory_pressure()?;
        if (mem.avail_phys_bytes as u128).saturating_mul(4) < (mem.total_phys_bytes as u128) {
            return Err(MemError::InsufficientAvailableMemory {
                avail_phys_bytes: mem.avail_phys_bytes,
                total_phys_bytes: mem.total_phys_bytes,
            });
        }

        // Check PPL protection first using limited query access (succeeds even on PPL targets
        // where PROCESS_SET_QUOTA would fail with ACCESS_DENIED).
        // SAFETY: Standard Win32 `OpenProcess` on `pid` for `PROCESS_QUERY_LIMITED_INFORMATION`.
        let raw_query = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }?;
        // SAFETY: `raw_query` was just returned by `OpenProcess`.
        let query_handle = unsafe { OwnedHandle::from_raw(raw_query, "OpenProcess(query_ppl)") }?;

        if is_process_protected_ppl(query_handle.raw())? {
            return Err(MemError::ProtectedProcess { pid });
        }
        drop(query_handle);

        // Best-effort SeIncreaseQuotaPrivilege for cross-process / elevated quota adjustment.
        let _ = enable_increase_quota_privilege();

        let access = PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION;
        // SAFETY: `pid` is non-zero and verified non-PPL.
        let raw_proc = unsafe { OpenProcess(access, false, pid) }.or_else(|_| {
            // SAFETY: Fallback with limited query + set quota when full query is restricted.
            unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        })?;
        // SAFETY: `raw_proc` was returned by `OpenProcess`.
        let proc_handle = unsafe { OwnedHandle::from_raw(raw_proc, "OpenProcess(working_set)") }?;

        // SAFETY: `PROCESS_MEMORY_COUNTERS` is a plain C struct safe to zero-initialize.
        let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { zeroed() };
        pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        // SAFETY: `proc_handle` is valid and `pmc.cb` matches its exact byte size.
        unsafe { GetProcessMemoryInfo(proc_handle.raw(), &mut pmc, pmc.cb) }?;
        let current_ws_bytes = pmc.WorkingSetSize as u64;

        let mut orig_min: usize = 0;
        let mut orig_max: usize = 0;
        let mut orig_flags: u32 = 0;
        // SAFETY: `proc_handle` holds query rights and all three out-pointers are valid.
        unsafe {
            GetProcessWorkingSetSizeEx(
                proc_handle.raw(),
                &mut orig_min,
                &mut orig_max,
                &mut orig_flags,
            )
            .ok()
        }?;

        let page_size = system_page_size();
        let capped_min = compute_capped_min_working_set(
            current_ws_bytes,
            mem.total_phys_bytes,
            mem.avail_phys_bytes,
            page_size,
        )?;
        // Ensure min < max as required by SetProcessWorkingSetSizeEx while keeping max soft.
        let capped_max = orig_max.max(capped_min.saturating_add(page_size.saturating_mul(16)));
        let applied_flags =
            QUOTA_LIMITS_HARDWS_MIN_ENABLE.0 | QUOTA_LIMITS_HARDWS_MAX_DISABLE.0;

        if !dry_run {
            // SAFETY: `proc_handle` holds `PROCESS_SET_QUOTA`; bounds satisfy `0 < min <= max`.
            let res = unsafe {
                SetProcessWorkingSetSizeEx(
                    proc_handle.raw(),
                    capped_min,
                    capped_max,
                    SETPROCESSWORKINGSETSIZEEX_FLAGS(applied_flags),
                )
            };
            if let Err(err) = res {
                if err.code() == ERROR_PRIVILEGE_NOT_HELD.to_hresult() {
                    return Err(MemError::PrivilegeNotHeld);
                }
                return Err(MemError::Windows(err));
            }
        }

        let snapshot = WorkingSetGuardSnapshot {
            pid,
            dry_run,
            active: !dry_run,
            current_ws_bytes,
            total_phys_bytes: mem.total_phys_bytes,
            avail_phys_bytes: mem.avail_phys_bytes,
            orig_min_ws_bytes: orig_min,
            orig_max_ws_bytes: orig_max,
            orig_flags,
            capped_min_ws_bytes: capped_min,
            capped_max_ws_bytes: capped_max,
            applied_flags,
        };

        Ok(Self {
            handle: if dry_run { None } else { Some(proc_handle) },
            snapshot,
        })
    }

    #[inline]
    pub fn snapshot(&self) -> &WorkingSetGuardSnapshot {
        &self.snapshot
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.snapshot.active
    }

    /// Explicitly releases the hard working-set floor and restores original bounds.
    /// Idempotent; also called automatically on `Drop`.
    pub fn release(&mut self) -> MemResult<()> {
        if !self.snapshot.active || self.snapshot.dry_run {
            return Ok(());
        }
        self.snapshot.active = false;

        let Some(ref proc_handle) = self.handle else {
            return Ok(());
        };

        let restore_flags = if self.snapshot.orig_flags == 0 {
            QUOTA_LIMITS_HARDWS_MIN_DISABLE.0 | QUOTA_LIMITS_HARDWS_MAX_DISABLE.0
        } else {
            (self.snapshot.orig_flags & !QUOTA_LIMITS_HARDWS_MIN_ENABLE.0)
                | QUOTA_LIMITS_HARDWS_MIN_DISABLE.0
        };

        // SAFETY: `proc_handle` holds `PROCESS_SET_QUOTA` and original bounds are restored with hard-min disabled.
        unsafe {
            SetProcessWorkingSetSizeEx(
                proc_handle.raw(),
                self.snapshot.orig_min_ws_bytes,
                self.snapshot.orig_max_ws_bytes,
                SETPROCESSWORKINGSETSIZEEX_FLAGS(restore_flags),
            )
        }?;
        Ok(())
    }
}

impl Drop for WorkingSetGuard {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Process image names that `IdleTrimmer` must NEVER trim.
pub const IDLE_TRIM_BLOCKLIST: &[&str] = &[
    // Core Windows & WinTurbo components
    "msmpeng.exe",
    "dwm.exe",
    "explorer.exe",
    "csrss.exe",
    "lsass.exe",
    "wininit.exe",
    "services.exe",
    "audiodg.exe",
    "winturboindex",
    "winturboindex.exe",
    "ntfs-index.exe",
    "win-ui-daemon.exe",
    "win-guard.exe",
    "win-scheduler.exe",
    "win-bg.exe",
    "win-mem.exe",
    "win-cleaner.exe",
    "win-telemetry.exe",
    // Browsers & WebViews
    "thorium.exe",
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "brave.exe",
    // IDEs, AI agents, shells & developer runtimes
    "antigravity.exe",
    "freebuff.exe",
    "capy.exe",
    "claude.exe",
    "codex.exe",
    "codex-windows-sandbox-service.exe",
    "cursor.exe",
    "code.exe",
    "node.exe",
    "python.exe",
    "pythonw.exe",
    "pwsh.exe",
    "powershell.exe",
    "cmd.exe",
    "conhost.exe",
    "windowsterminal.exe",
    "cargo.exe",
    "rustc.exe",
    "rust-analyzer.exe",
    "ollama.exe",
    "ollama app.exe",
    // Networking, VPN, VM & remote desktop
    "tailscaled.exe",
    "tailscale-ipn.exe",
    "parsecd.exe",
    "docker.exe",
    "com.docker.service",
    "com.docker.backend.exe",
    "wsl.exe",
    "wslhost.exe",
];

/// Safe lowercase image-name prefixes that `IdleTrimmer` must NEVER trim.
pub const IDLE_TRIM_BLOCKLIST_PREFIXES: &[&str] = &[
    "win-",
    "codex",
    "claude",
    "vmmem",
    "wsl",
    "docker",
    "tailscale",
];

/// Returns `true` when `exe_name` matches a protected image name or safe prefix.
pub fn is_idle_trim_blocklisted_name(exe_name: &str) -> bool {
    let trimmed = exe_name.trim();
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    if base.is_empty() {
        return false;
    }
    let lower = base.to_ascii_lowercase();
    IDLE_TRIM_BLOCKLIST.iter().any(|&b| b == lower)
        || IDLE_TRIM_BLOCKLIST_PREFIXES
            .iter()
            .any(|&prefix| lower.starts_with(prefix))
}

/// Returns `true` when `pid` or `exe_name` must be skipped by `IdleTrimmer`.
pub fn is_idle_trim_skipped(
    pid: u32,
    self_pid: u32,
    foreground_pid: Option<u32>,
    exe_name: &str,
) -> bool {
    if pid <= 4 || pid == self_pid || foreground_pid == Some(pid) {
        return true;
    }
    let trimmed = exe_name.trim();
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    if base.is_empty() {
        return true;
    }
    is_idle_trim_blocklisted_name(base)
}

#[derive(Debug, Clone, Copy)]
pub struct IdleTrimPolicy {
    /// Only consider background non-PPL processes whose working set exceeds this threshold.
    pub min_ws_bytes: u64,
    /// Skip trimming when system `PageReadCount` delta exceeds this threshold (anti-thrash gate).
    pub max_hard_fault_delta: u32,
    /// When true, evaluates candidates without calling `K32EmptyWorkingSet`.
    pub dry_run: bool,
}

impl Default for IdleTrimPolicy {
    fn default() -> Self {
        Self {
            min_ws_bytes: 32 * 1024 * 1024,
            max_hard_fault_delta: 200,
            dry_run: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdleTrimCandidate {
    pub pid: u32,
    pub name: String,
    pub ws_before_bytes: u64,
    pub ws_after_bytes: u64,
    pub trimmed: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdleTrimReport {
    pub dry_run: bool,
    pub hard_fault_gated: bool,
    pub hard_fault_delta: Option<HardFaultDelta>,
    pub foreground_pid: Option<u32>,
    pub scanned_pids: usize,
    pub trimmed_count: usize,
    pub skipped_protected: usize,
    pub skipped_below_threshold: usize,
    pub failed_count: usize,
    pub bytes_reclaimed: u64,
    pub candidates: Vec<IdleTrimCandidate>,
}

fn foreground_process_id() -> Option<u32> {
    // SAFETY: `GetForegroundWindow` is safe to call from any thread; null HWND means no foreground window.
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.0.is_null() {
        return None;
    }
    let mut pid = 0u32;
    // SAFETY: `hwnd` is non-null and `pid` is a valid writable out-pointer.
    let tid = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if tid == 0 || pid == 0 {
        None
    } else {
        Some(pid)
    }
}

fn enumerate_pids() -> MemResult<Vec<u32>> {
    let mut buf = vec![0u32; 2048];
    for _ in 0..4 {
        let mut bytes_needed = 0u32;
        let cap_bytes = (buf.len() * size_of::<u32>()) as u32;
        // SAFETY: `buf` is writable for `cap_bytes` bytes and `bytes_needed` is valid.
        unsafe { EnumProcesses(buf.as_mut_ptr(), cap_bytes, &mut bytes_needed) }?;
        let count = (bytes_needed as usize) / size_of::<u32>();
        if count < buf.len() {
            buf.truncate(count);
            return Ok(buf);
        }
        buf.resize(buf.len().saturating_mul(2), 0);
    }
    Ok(buf)
}

fn query_process_basename(handle: HANDLE) -> Option<String> {
    let mut wide = [0u16; 512];
    let mut len = wide.len() as u32;
    // SAFETY: `handle` has query rights and `wide` has capacity `len`.
    unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(wide.as_mut_ptr()),
            &mut len,
        )
    }
    .ok()?;
    let full = String::from_utf16_lossy(&wide[..len as usize]);
    let base = full.rsplit('\\').next().unwrap_or(&full);
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn query_pid_basename(pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    // SAFETY: Limited read-only open for foreground image basename inspection.
    let raw_q = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    // SAFETY: `raw_q` was returned by `OpenProcess`.
    let qh = unsafe { OwnedHandle::from_raw(raw_q, "OpenProcess(fg_basename)") }.ok()?;
    query_process_basename(qh.raw())
}

fn is_descendant_of_pid(pid: u32, ancestor_pid: u32, parent_pids: &HashMap<u32, u32>) -> bool {
    if pid == ancestor_pid {
        return true;
    }
    let max_hops = parent_pids.len().min(256);
    let mut cur = pid;
    for _ in 0..max_hops {
        let Some(&parent) = parent_pids.get(&cur) else {
            return false;
        };
        if parent == 0 || parent == cur {
            return false;
        }
        if parent == ancestor_pid {
            return true;
        }
        cur = parent;
    }
    false
}

/// Collects the foreground process family: `foreground_pid`, all peers sharing its executable
/// basename (case-insensitive), and all direct or transitive descendants via `parent_pids`.
fn collect_foreground_family_pids(
    foreground_pid: Option<u32>,
    foreground_exe_name: Option<&str>,
    parent_pids: &HashMap<u32, u32>,
    exe_names: &HashMap<u32, String>,
) -> HashSet<u32> {
    let mut protected = HashSet::new();
    let Some(fg_pid) = foreground_pid else {
        return protected;
    };
    protected.insert(fg_pid);

    let fg_name_lower = foreground_exe_name
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if let Some(ref fg_name) = fg_name_lower {
        for (&pid, name) in exe_names {
            if name.trim().eq_ignore_ascii_case(fg_name) {
                protected.insert(pid);
            }
        }
    }

    let max_hops = parent_pids.len().min(256);
    let mut to_add = Vec::new();
    for &pid in parent_pids.keys() {
        if protected.contains(&pid) {
            continue;
        }
        let mut cur = pid;
        for _ in 0..max_hops {
            let Some(&parent) = parent_pids.get(&cur) else {
                break;
            };
            if parent == 0 || parent == cur {
                break;
            }
            if parent == fg_pid || protected.contains(&parent) {
                to_add.push(pid);
                break;
            }
            cur = parent;
        }
    }
    protected.extend(to_add);

    protected
}

#[inline]
fn exceeds_trim_byte_budget(
    max_bytes_per_call: u64,
    trimmed_count: usize,
    bytes_reclaimed: u64,
    candidate_ws_bytes: u64,
) -> bool {
    if max_bytes_per_call == 0 || trimmed_count == 0 {
        return false;
    }
    bytes_reclaimed >= max_bytes_per_call
        || bytes_reclaimed.saturating_add(candidate_ws_bytes) > max_bytes_per_call
}

/// Default physical RAM load percentage threshold (`>= 70%`) that enables `IdleTrimmer`.
pub const DEFAULT_IDLE_TRIM_MEMORY_LOAD_PCT: u32 = 70;
/// Default available physical RAM threshold (`< 4 GiB`) that enables `IdleTrimmer`.
pub const DEFAULT_IDLE_TRIM_AVAIL_PHYS_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default per-PID cooldown duration before re-trimming the same PID (`600s`).
pub const DEFAULT_IDLE_TRIM_PID_COOLDOWN: Duration = Duration::from_secs(600);
/// Default maximum number of PIDs trimmed per `IdleTrimmer::trim_if_safe` invocation.
pub const DEFAULT_IDLE_TRIM_MAX_PIDS_PER_CALL: usize = 3;
/// Default maximum working-set bytes reclaimed per `IdleTrimmer::trim_if_safe` invocation (`512 MiB`).
pub const DEFAULT_IDLE_TRIM_MAX_BYTES_PER_CALL: u64 = 512 * 1024 * 1024;
/// Default minimum global cooldown between effective trim cycles when `bytes_reclaimed > 0` (`30s`).
pub const DEFAULT_IDLE_TRIM_CYCLE_COOLDOWN: Duration = Duration::from_secs(30);
/// Default maximum CPU time delta between two snapshots for a PID to be considered idle (`100ms`).
pub const DEFAULT_IDLE_TRIM_MAX_CPU_DELTA: Duration = Duration::from_millis(100);
/// Default minimum age of a prior CPU sample before a PID can be evaluated as idle (`1s`).
pub const DEFAULT_IDLE_TRIM_MIN_CPU_SAMPLE_AGE: Duration = Duration::from_secs(1);
/// Maximum age of a prior CPU sample before requiring a fresh baseline snapshot.
const MAX_IDLE_CPU_SAMPLE_AGE: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy)]
struct ProcessCpuSample {
    creation_100ns: u64,
    cpu_100ns: u64,
    sampled_at: Instant,
}

#[inline]
fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

#[inline]
fn duration_to_100ns(d: Duration) -> u64 {
    (d.as_nanos() / 100).min(u64::MAX as u128) as u64
}

fn query_process_cpu_sample(handle: HANDLE) -> Option<(u64, u64)> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` holds `PROCESS_QUERY_LIMITED_INFORMATION` and all out-pointers are valid.
    unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }.ok()?;
    let creation_100ns = filetime_to_u64(creation);
    let cpu_100ns = filetime_to_u64(kernel).saturating_add(filetime_to_u64(user));
    Some((creation_100ns, cpu_100ns))
}

fn is_cpu_sample_idle(
    prev: Option<ProcessCpuSample>,
    creation_100ns: u64,
    cpu_100ns: u64,
    now: Instant,
    max_delta_100ns: u64,
    min_sample_age: Duration,
    max_sample_age: Duration,
) -> bool {
    let Some(prev) = prev else {
        return false;
    };
    if prev.creation_100ns != creation_100ns {
        return false;
    }
    let sample_age = now.saturating_duration_since(prev.sampled_at);
    if sample_age < min_sample_age || sample_age > max_sample_age {
        return false;
    }
    cpu_100ns.saturating_sub(prev.cpu_100ns) <= max_delta_100ns
}

/// Pressure-gated, hard-fault-gated, idle-CPU-verified background working-set trimmer using `K32EmptyWorkingSet`.
#[derive(Debug)]
pub struct IdleTrimmer {
    policy: IdleTrimPolicy,
    last_perf: Option<SystemPerformanceSnapshot>,
    pressure_gate_enabled: bool,
    trigger_memory_load_pct: u32,
    trigger_avail_phys_bytes: u64,
    pid_cooldown: Duration,
    max_pids_per_call: usize,
    max_bytes_per_call: u64,
    min_cycle_cooldown: Duration,
    max_idle_cpu_delta_100ns: u64,
    min_cpu_sample_age: Duration,
    require_idle_cpu: bool,
    last_cpu_samples: HashMap<u32, ProcessCpuSample>,
    last_trimmed_at: HashMap<u32, (u64, Instant)>,
    last_effective_trim_at: Option<Instant>,
}

impl IdleTrimmer {
    pub fn new(policy: IdleTrimPolicy) -> Self {
        Self {
            policy,
            last_perf: None,
            pressure_gate_enabled: true,
            trigger_memory_load_pct: DEFAULT_IDLE_TRIM_MEMORY_LOAD_PCT,
            trigger_avail_phys_bytes: DEFAULT_IDLE_TRIM_AVAIL_PHYS_BYTES,
            pid_cooldown: DEFAULT_IDLE_TRIM_PID_COOLDOWN,
            max_pids_per_call: DEFAULT_IDLE_TRIM_MAX_PIDS_PER_CALL,
            max_bytes_per_call: DEFAULT_IDLE_TRIM_MAX_BYTES_PER_CALL,
            min_cycle_cooldown: DEFAULT_IDLE_TRIM_CYCLE_COOLDOWN,
            max_idle_cpu_delta_100ns: duration_to_100ns(DEFAULT_IDLE_TRIM_MAX_CPU_DELTA),
            min_cpu_sample_age: DEFAULT_IDLE_TRIM_MIN_CPU_SAMPLE_AGE,
            require_idle_cpu: true,
            last_cpu_samples: HashMap::new(),
            last_trimmed_at: HashMap::new(),
            last_effective_trim_at: None,
        }
    }

    /// Enables or disables memory-pressure gating (`GlobalMemoryStatusEx`).
    pub fn with_pressure_gate(mut self, enabled: bool) -> Self {
        self.pressure_gate_enabled = enabled;
        self
    }

    /// Configures memory-pressure thresholds (`memory_load_pct >= load_pct || avail_phys < avail_phys_bytes`).
    pub fn with_pressure_thresholds(
        mut self,
        memory_load_pct: u32,
        avail_phys_bytes: u64,
    ) -> Self {
        self.pressure_gate_enabled = true;
        self.trigger_memory_load_pct = memory_load_pct;
        self.trigger_avail_phys_bytes = avail_phys_bytes;
        self
    }

    /// Configures the per-PID cooldown duration before re-trimming the same PID.
    pub fn with_pid_cooldown(mut self, cooldown: Duration) -> Self {
        self.pid_cooldown = cooldown;
        self
    }

    /// Configures the maximum number of PIDs trimmed per `trim_if_safe` invocation.
    pub fn with_max_pids_per_call(mut self, max_pids: usize) -> Self {
        self.max_pids_per_call = max_pids;
        self
    }

    /// Configures the maximum reclaimed working-set byte budget per `trim_if_safe` call (`0` disables the cap).
    pub fn with_max_bytes_per_call(mut self, max_bytes: u64) -> Self {
        self.max_bytes_per_call = max_bytes;
        self
    }

    /// Configures the minimum global cooldown between effective trim cycles (`bytes_reclaimed > 0`).
    pub fn with_cycle_cooldown(mut self, cooldown: Duration) -> Self {
        self.min_cycle_cooldown = cooldown;
        self
    }

    /// Configures the maximum CPU delta between snapshots for a PID to be considered idle.
    pub fn with_max_idle_cpu_delta(mut self, max_delta: Duration) -> Self {
        self.max_idle_cpu_delta_100ns = duration_to_100ns(max_delta);
        self
    }

    /// Configures the minimum elapsed age between CPU snapshots before evaluating a PID as idle.
    pub fn with_min_cpu_sample_age(mut self, min_age: Duration) -> Self {
        self.min_cpu_sample_age = min_age;
        self
    }

    /// Enables or disables the two-snapshot CPU inactivity requirement.
    pub fn with_require_idle_cpu(mut self, require: bool) -> Self {
        self.require_idle_cpu = require;
        self
    }

    pub fn seed_performance_baseline(&mut self, baseline: SystemPerformanceSnapshot) {
        self.last_perf = Some(baseline);
    }

    /// Captures an initial `GetProcessTimes` snapshot for running PIDs so the next
    /// `trim_if_safe()` call can immediately evaluate CPU inactivity deltas.
    pub fn seed_cpu_baseline(&mut self) {
        let Ok(pids) = enumerate_pids() else {
            return;
        };
        let self_pid = std::process::id();
        let now = Instant::now();
        for &pid in &pids {
            if pid <= 4 || pid == self_pid {
                continue;
            }
            // SAFETY: Limited read-only open for `GetProcessTimes`.
            let Ok(raw_q) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
            else {
                continue;
            };
            // SAFETY: `raw_q` was returned by `OpenProcess`.
            let Ok(qh) = (unsafe { OwnedHandle::from_raw(raw_q, "OpenProcess(idle_cpu_seed)") })
            else {
                continue;
            };
            if let Some((creation_100ns, cpu_100ns)) = query_process_cpu_sample(qh.raw()) {
                self.last_cpu_samples.insert(
                    pid,
                    ProcessCpuSample {
                        creation_100ns,
                        cpu_100ns,
                        sampled_at: now,
                    },
                );
            }
        }
    }

    /// Returns `true` when physical memory is under pressure according to configured thresholds.
    #[inline]
    pub fn is_under_memory_pressure(&self, snap: &MemoryPressureSnapshot) -> bool {
        snap.memory_load_pct >= self.trigger_memory_load_pct
            || snap.avail_phys_bytes < self.trigger_avail_phys_bytes
    }

    /// Returns `true` when paging activity is already high and trimming should be skipped.
    #[inline]
    pub fn is_high_hard_fault_activity(&self, delta: Option<HardFaultDelta>) -> bool {
        delta.is_some_and(|d| d.page_read_delta > self.policy.max_hard_fault_delta)
    }

    /// Returns `true` when the global anti-burst cooldown after an effective trim is still active.
    #[inline]
    pub fn is_in_cycle_cooldown(&self) -> bool {
        self.is_in_cycle_cooldown_at(Instant::now())
    }

    #[inline]
    fn is_in_cycle_cooldown_at(&self, now: Instant) -> bool {
        !self.min_cycle_cooldown.is_zero()
            && self
                .last_effective_trim_at
                .is_some_and(|prev| now.saturating_duration_since(prev) < self.min_cycle_cooldown)
    }

    /// Evaluates memory pressure, system hard-fault delta, global anti-burst cooldown,
    /// foreground process family protection, per-PID CPU inactivity, per-PID cooldown,
    /// and per-call PID/byte budgets before trimming eligible background non-PPL working sets.
    pub fn trim_if_safe(&mut self) -> MemResult<IdleTrimReport> {
        let curr_perf = query_system_performance()?;
        let hard_fault_delta = self
            .last_perf
            .map(|prev| curr_perf.hard_fault_delta_since(&prev));
        self.last_perf = Some(curr_perf);

        let foreground_pid = foreground_process_id();
        if self.pressure_gate_enabled {
            let pressure = query_memory_pressure()?;
            if !self.is_under_memory_pressure(&pressure) {
                return Ok(IdleTrimReport {
                    dry_run: self.policy.dry_run,
                    hard_fault_gated: false,
                    hard_fault_delta,
                    foreground_pid,
                    scanned_pids: 0,
                    trimmed_count: 0,
                    skipped_protected: 0,
                    skipped_below_threshold: 0,
                    failed_count: 0,
                    bytes_reclaimed: 0,
                    candidates: Vec::new(),
                });
            }
        }

        if self.is_high_hard_fault_activity(hard_fault_delta) {
            return Ok(IdleTrimReport {
                dry_run: self.policy.dry_run,
                hard_fault_gated: true,
                hard_fault_delta,
                foreground_pid,
                scanned_pids: 0,
                trimmed_count: 0,
                skipped_protected: 0,
                skipped_below_threshold: 0,
                failed_count: 0,
                bytes_reclaimed: 0,
                candidates: Vec::new(),
            });
        }

        let now = Instant::now();
        if !self.policy.dry_run && self.is_in_cycle_cooldown_at(now) {
            return Ok(IdleTrimReport {
                dry_run: self.policy.dry_run,
                hard_fault_gated: false,
                hard_fault_delta,
                foreground_pid,
                scanned_pids: 0,
                trimmed_count: 0,
                skipped_protected: 0,
                skipped_below_threshold: 0,
                failed_count: 0,
                bytes_reclaimed: 0,
                candidates: Vec::new(),
            });
        }

        let pids = enumerate_pids()?;
        let self_pid = std::process::id();
        let foreground_exe_name = foreground_pid.and_then(query_pid_basename);
        let mut parent_pids: HashMap<u32, u32> = HashMap::with_capacity(pids.len());
        let mut exe_names: HashMap<u32, String> = HashMap::with_capacity(pids.len());
        let mut inspected: Vec<(u32, String, u64, u64, u64)> = Vec::new();
        let mut trimmed_count = 0usize;
        let mut skipped_protected = 0usize;
        let mut skipped_below_threshold = 0usize;
        let mut failed_count = 0usize;
        let mut bytes_reclaimed = 0u64;
        let mut candidates = Vec::new();
        let mut eligible: Vec<(u32, String, u64, u64)> = Vec::new();

        for &pid in &pids {
            if pid <= 4 || pid == self_pid || foreground_pid == Some(pid) {
                skipped_protected += 1;
                continue;
            }

            // SAFETY: Limited query open for PPL + parent PID + image name + memory + CPU time inspection.
            let Ok(raw_q) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
            else {
                skipped_protected += 1;
                continue;
            };
            // SAFETY: `raw_q` was returned by `OpenProcess`.
            let Ok(qh) = (unsafe { OwnedHandle::from_raw(raw_q, "OpenProcess(idle_trim_query)") })
            else {
                skipped_protected += 1;
                continue;
            };

            // Record parent link and basename before early skips so intermediate processes in
            // the foreground tree (e.g. small launchers or runtimes) preserve descendant chains.
            if let Some(ppid) = query_parent_pid(qh.raw()) {
                parent_pids.insert(pid, ppid);
            }
            let name = query_process_basename(qh.raw());
            if let Some(ref basename) = name {
                exe_names.insert(pid, basename.clone());
            }

            if is_process_protected_ppl(qh.raw()).unwrap_or(true) {
                skipped_protected += 1;
                continue;
            }

            let Some(name) = name else {
                skipped_protected += 1;
                continue;
            };

            if is_idle_trim_skipped(pid, self_pid, foreground_pid, &name) {
                skipped_protected += 1;
                continue;
            }

            // SAFETY: `PROCESS_MEMORY_COUNTERS` is a plain C struct safe to zero-initialize.
            let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { zeroed() };
            pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            // SAFETY: `qh` holds `PROCESS_QUERY_LIMITED_INFORMATION` and `pmc.cb` is exact.
            if unsafe { GetProcessMemoryInfo(qh.raw(), &mut pmc, pmc.cb) }.is_err() {
                skipped_protected += 1;
                continue;
            }
            let ws_before = pmc.WorkingSetSize as u64;
            if ws_before <= self.policy.min_ws_bytes {
                skipped_below_threshold += 1;
                continue;
            }

            let Some((creation_100ns, cpu_100ns)) = query_process_cpu_sample(qh.raw()) else {
                skipped_protected += 1;
                continue;
            };
            drop(qh);

            inspected.push((pid, name, ws_before, creation_100ns, cpu_100ns));
        }

        let foreground_family = collect_foreground_family_pids(
            foreground_pid,
            foreground_exe_name.as_deref(),
            &parent_pids,
            &exe_names,
        );

        for (pid, name, ws_before, creation_100ns, cpu_100ns) in inspected {
            if foreground_family.contains(&pid) {
                skipped_protected += 1;
                continue;
            }

            let prev_sample = self.last_cpu_samples.get(&pid).copied();
            let should_refresh_sample = prev_sample.is_none_or(|prev| {
                prev.creation_100ns != creation_100ns
                    || now.saturating_duration_since(prev.sampled_at) >= self.min_cpu_sample_age
            });
            if should_refresh_sample {
                self.last_cpu_samples.insert(
                    pid,
                    ProcessCpuSample {
                        creation_100ns,
                        cpu_100ns,
                        sampled_at: now,
                    },
                );
            }

            if let Some(&(prev_creation, last_ts)) = self.last_trimmed_at.get(&pid) {
                if prev_creation == creation_100ns
                    && now.saturating_duration_since(last_ts) < self.pid_cooldown
                {
                    continue;
                }
            }

            if self.require_idle_cpu
                && !is_cpu_sample_idle(
                    prev_sample,
                    creation_100ns,
                    cpu_100ns,
                    now,
                    self.max_idle_cpu_delta_100ns,
                    self.min_cpu_sample_age,
                    MAX_IDLE_CPU_SAMPLE_AGE,
                )
            {
                continue;
            }

            eligible.push((pid, name, ws_before, creation_100ns));
        }

        let alive_pids: HashSet<u32> = pids.iter().copied().collect();
        self.last_cpu_samples.retain(|pid, _| alive_pids.contains(pid));
        self.last_trimmed_at.retain(|pid, &mut (_, ts)| {
            alive_pids.contains(pid) && now.saturating_duration_since(ts) < self.pid_cooldown
        });

        eligible.sort_unstable_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        eligible.truncate(self.max_pids_per_call);

        for (pid, name, ws_before, creation_100ns) in eligible {
            if self.policy.dry_run {
                candidates.push(IdleTrimCandidate {
                    pid,
                    name,
                    ws_before_bytes: ws_before,
                    ws_after_bytes: ws_before,
                    trimmed: false,
                    detail: Some("dry_run".to_string()),
                });
                continue;
            }

            if self.max_bytes_per_call > 0
                && trimmed_count > 0
                && bytes_reclaimed >= self.max_bytes_per_call
            {
                break;
            }
            if exceeds_trim_byte_budget(
                self.max_bytes_per_call,
                trimmed_count,
                bytes_reclaimed,
                ws_before,
            ) {
                continue;
            }

            // SAFETY: Non-PPL, non-blocklisted idle background process; requires `PROCESS_SET_QUOTA` + limited query.
            let raw_trim = unsafe {
                OpenProcess(
                    PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION,
                    false,
                    pid,
                )
            };
            let Ok(raw_trim) = raw_trim else {
                failed_count += 1;
                candidates.push(IdleTrimCandidate {
                    pid,
                    name,
                    ws_before_bytes: ws_before,
                    ws_after_bytes: ws_before,
                    trimmed: false,
                    detail: Some("open_process_denied".to_string()),
                });
                continue;
            };
            // SAFETY: `raw_trim` was returned by `OpenProcess`.
            let Ok(th) = (unsafe { OwnedHandle::from_raw(raw_trim, "OpenProcess(idle_trim)") })
            else {
                failed_count += 1;
                continue;
            };

            // Re-verify process creation time (anti-PID-reuse TOCTOU) and foreground family right before trimming.
            let Some((rechecked_creation_100ns, _)) = query_process_cpu_sample(th.raw()) else {
                skipped_protected += 1;
                candidates.push(IdleTrimCandidate {
                    pid,
                    name,
                    ws_before_bytes: ws_before,
                    ws_after_bytes: ws_before,
                    trimmed: false,
                    detail: Some("pid_identity_check_failed".to_string()),
                });
                continue;
            };
            if rechecked_creation_100ns != creation_100ns {
                skipped_protected += 1;
                candidates.push(IdleTrimCandidate {
                    pid,
                    name,
                    ws_before_bytes: ws_before,
                    ws_after_bytes: ws_before,
                    trimmed: false,
                    detail: Some("pid_reused".to_string()),
                });
                continue;
            }
            let current_fg = foreground_process_id();
            let became_fg = current_fg == Some(pid)
                || (current_fg != foreground_pid
                    && current_fg.is_some_and(|new_fg| {
                        query_pid_basename(new_fg)
                            .is_some_and(|fg_name| fg_name.eq_ignore_ascii_case(&name))
                            || is_descendant_of_pid(pid, new_fg, &parent_pids)
                    }));
            if became_fg {
                skipped_protected += 1;
                candidates.push(IdleTrimCandidate {
                    pid,
                    name,
                    ws_before_bytes: ws_before,
                    ws_after_bytes: ws_before,
                    trimmed: false,
                    detail: Some("became_foreground".to_string()),
                });
                continue;
            }

            // SAFETY: `th` holds `PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION`.
            if unsafe { K32EmptyWorkingSet(th.raw()) }.as_bool() {
                // SAFETY: `PROCESS_MEMORY_COUNTERS` is plain C data.
                let mut after_pmc: PROCESS_MEMORY_COUNTERS = unsafe { zeroed() };
                after_pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                // SAFETY: `th` holds query access and `after_pmc.cb` is exact.
                let ws_after =
                    if unsafe { GetProcessMemoryInfo(th.raw(), &mut after_pmc, after_pmc.cb) }
                        .is_ok()
                    {
                        after_pmc.WorkingSetSize as u64
                    } else {
                        ws_before
                    };
                self.last_trimmed_at.insert(pid, (creation_100ns, now));
                trimmed_count += 1;
                bytes_reclaimed =
                    bytes_reclaimed.saturating_add(ws_before.saturating_sub(ws_after));
                candidates.push(IdleTrimCandidate {
                    pid,
                    name,
                    ws_before_bytes: ws_before,
                    ws_after_bytes: ws_after,
                    trimmed: true,
                    detail: None,
                });
            } else {
                let err = std::io::Error::last_os_error();
                failed_count += 1;
                candidates.push(IdleTrimCandidate {
                    pid,
                    name,
                    ws_before_bytes: ws_before,
                    ws_after_bytes: ws_before,
                    trimmed: false,
                    detail: Some(err.to_string()),
                });
            }
        }

        if !self.policy.dry_run && bytes_reclaimed > 0 {
            self.last_effective_trim_at = Some(Instant::now());
        }

        Ok(IdleTrimReport {
            dry_run: self.policy.dry_run,
            hard_fault_gated: false,
            hard_fault_delta,
            foreground_pid,
            scanned_pids: pids.len(),
            trimmed_count,
            skipped_protected,
            skipped_below_threshold,
            failed_count,
            bytes_reclaimed,
            candidates,
        })
    }
}

pub const MEMORY_MANAGEMENT_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
pub const PAGEFILE_BACKUP_SCHEMA_VERSION: u32 = 1;
pub const MIN_SAFE_PAGEFILE_MB: u32 = 1024;
pub const DEFAULT_PAGEFILE_PATH: &str = r"C:\pagefile.sys";

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was opened by `RegOpenKeyExW` and is closed once on drop.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

/// Encodes a slice of strings into a Windows `REG_MULTI_SZ` UTF-16LE byte buffer.
pub fn encode_reg_multi_sz(entries: &[String]) -> Vec<u8> {
    let mut units: Vec<u16> = Vec::new();
    for entry in entries {
        if entry.is_empty() {
            continue;
        }
        units.extend(entry.encode_utf16());
        units.push(0);
    }
    units.push(0);
    if units.len() == 1 {
        // Empty REG_MULTI_SZ is represented by a single UTF-16 NUL terminator.
    }
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes
}

/// Decodes a Windows `REG_MULTI_SZ` UTF-16LE byte buffer into a list of non-empty strings.
pub fn decode_reg_multi_sz(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut out = Vec::new();
    for part in units.split(|&u| u == 0) {
        if part.is_empty() {
            continue;
        }
        out.push(String::from_utf16_lossy(part));
    }
    out
}

/// Validates and formats a `PagingFiles` entry (`C:\pagefile.sys <min_mb> <max_mb>`).
pub fn format_paging_files_entry(
    pagefile_path: &str,
    min_mb: u32,
    max_mb: u32,
) -> MemResult<String> {
    if min_mb < MIN_SAFE_PAGEFILE_MB {
        return Err(MemError::InvalidPagefilePolicy {
            reason: format!(
                "min_mb ({min_mb}) must be >= {MIN_SAFE_PAGEFILE_MB} MiB for commit/crash safety"
            ),
        });
    }
    if max_mb < min_mb {
        return Err(MemError::InvalidPagefilePolicy {
            reason: format!("max_mb ({max_mb}) must be >= min_mb ({min_mb})"),
        });
    }
    let trimmed = pagefile_path.trim();
    if trimmed.is_empty() {
        return Err(MemError::InvalidPagefilePolicy {
            reason: "pagefile path cannot be empty".to_string(),
        });
    }
    Ok(format!("{trimmed} {min_mb} {max_mb}"))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LivePagefileInfo {
    pub path: String,
    pub total_bytes: u64,
    pub in_use_bytes: u64,
    pub peak_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PagefileAuditReport {
    pub live_pagefiles: Vec<LivePagefileInfo>,
    pub paging_files_reg: Vec<String>,
    pub existing_page_files_reg: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PagefileBackupManifest {
    pub schema_version: u32,
    pub paging_files: Vec<String>,
    pub existing_page_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PagefileApplyReport {
    pub dry_run: bool,
    pub backup_path: String,
    pub previous_paging_files: Vec<String>,
    pub target_paging_files: Vec<String>,
    pub reboot_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PagefileRestoreReport {
    pub dry_run: bool,
    pub backup_path: String,
    pub restored_paging_files: Vec<String>,
    pub reboot_required: bool,
}

struct PagefileEnumCtx {
    page_size: u64,
    files: Vec<LivePagefileInfo>,
}

unsafe extern "system" fn enum_pagefiles_cb(
    pcontext: *mut c_void,
    ppagefileinfo: *mut ENUM_PAGE_FILE_INFORMATION,
    lpfilename: PCWSTR,
) -> BOOL {
    if pcontext.is_null() || ppagefileinfo.is_null() {
        return BOOL(1);
    }
    // SAFETY: `pcontext` points to a live `PagefileEnumCtx` on the caller's stack.
    let ctx = unsafe { &mut *(pcontext.cast::<PagefileEnumCtx>()) };
    // SAFETY: `ppagefileinfo` is valid for the duration of this callback.
    let info = unsafe { &*ppagefileinfo };
    let path = if lpfilename.is_null() {
        String::new()
    } else {
        // SAFETY: `lpfilename` is a valid NUL-terminated UTF-16 string from `EnumPageFilesW`.
        unsafe { lpfilename.to_string().unwrap_or_default() }
    };
    let page_size = ctx.page_size;
    ctx.files.push(LivePagefileInfo {
        path,
        total_bytes: (info.TotalSize as u64).saturating_mul(page_size),
        in_use_bytes: (info.TotalInUse as u64).saturating_mul(page_size),
        peak_bytes: (info.PeakUsage as u64).saturating_mul(page_size),
    });
    BOOL(1)
}

fn read_reg_multi_sz(hkey: HKEY, value_name: &str) -> MemResult<Vec<String>> {
    let wide_name = to_wide_null(value_name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len = 0u32;
    // SAFETY: `hkey` is open with `KEY_QUERY_VALUE`; querying required byte length.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(Vec::new());
    }
    status.ok()?;
    if byte_len == 0 {
        return Ok(Vec::new());
    }

    let mut buf = vec![0u8; byte_len as usize];
    // SAFETY: `buf` has length `byte_len` and receives the registry value bytes.
    unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        )
    }
    .ok()?;

    Ok(decode_reg_multi_sz(&buf[..(byte_len as usize).min(buf.len())]))
}

fn write_reg_multi_sz(hkey: HKEY, value_name: &str, entries: &[String]) -> MemResult<()> {
    let wide_name = to_wide_null(value_name);
    let bytes = encode_reg_multi_sz(entries);
    // SAFETY: `hkey` is open with `KEY_SET_VALUE` and `bytes` is a valid `REG_MULTI_SZ` buffer.
    unsafe { RegSetValueExW(hkey, PCWSTR(wide_name.as_ptr()), 0, REG_MULTI_SZ, Some(&bytes)) }
        .ok()?;
    Ok(())
}

pub fn save_pagefile_backup(path: &Path, manifest: &PagefileBackupManifest) -> MemResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(manifest)?;
    std::fs::write(path, json)?;
    Ok(())
}

pub fn load_pagefile_backup(path: &Path) -> MemResult<PagefileBackupManifest> {
    let raw = std::fs::read_to_string(path)?;
    let manifest: PagefileBackupManifest = serde_json::from_str(&raw)?;
    if manifest.schema_version != PAGEFILE_BACKUP_SCHEMA_VERSION {
        return Err(MemError::UnsupportedBackupSchema {
            found: manifest.schema_version,
            expected: PAGEFILE_BACKUP_SCHEMA_VERSION,
        });
    }
    Ok(manifest)
}

/// Reversible pagefile auditor and clamp manager (`EnumPageFilesW` + `PagingFiles` `REG_MULTI_SZ`).
pub struct PagefileGuard;

impl PagefileGuard {
    /// Audits live pagefiles via `EnumPageFilesW` and reads `PagingFiles` / `ExistingPageFiles`.
    pub fn audit() -> MemResult<PagefileAuditReport> {
        let mut ctx = PagefileEnumCtx {
            page_size: system_page_size() as u64,
            files: Vec::new(),
        };
        // SAFETY: `enum_pagefiles_cb` matches `PENUM_PAGE_FILE_CALLBACKW` and `ctx` lives for the call.
        unsafe {
            EnumPageFilesW(
                Some(enum_pagefiles_cb),
                (&mut ctx as *mut PagefileEnumCtx).cast::<c_void>(),
            )
        }?;

        let subkey = to_wide_null(MEMORY_MANAGEMENT_SUBKEY);
        let mut raw_key = HKEY::default();
        // SAFETY: Opening `HKLM\...\Memory Management` read-only.
        unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                0,
                KEY_QUERY_VALUE,
                &mut raw_key,
            )
        }
        .ok()?;
        let key = OwnedRegKey(raw_key);

        let paging_files_reg = read_reg_multi_sz(key.0, "PagingFiles")?;
        let existing_page_files_reg = read_reg_multi_sz(key.0, "ExistingPageFiles")?;

        Ok(PagefileAuditReport {
            live_pagefiles: ctx.files,
            paging_files_reg,
            existing_page_files_reg,
        })
    }

    /// Backs up original `PagingFiles` + `ExistingPageFiles` and applies `C:\pagefile.sys <min_mb> <max_mb>`.
    pub fn apply(
        min_mb: u32,
        max_mb: u32,
        backup_path: &Path,
        apply: bool,
    ) -> MemResult<PagefileApplyReport> {
        let entry = format_paging_files_entry(DEFAULT_PAGEFILE_PATH, min_mb, max_mb)?;
        let target_paging_files = vec![entry];
        let audit = Self::audit()?;

        if apply {
            if !backup_path.exists() {
                let manifest = PagefileBackupManifest {
                    schema_version: PAGEFILE_BACKUP_SCHEMA_VERSION,
                    paging_files: audit.paging_files_reg.clone(),
                    existing_page_files: audit.existing_page_files_reg.clone(),
                };
                save_pagefile_backup(backup_path, &manifest)?;
            }

            let subkey = to_wide_null(MEMORY_MANAGEMENT_SUBKEY);
            let mut raw_key = HKEY::default();
            // SAFETY: Opening `HKLM\...\Memory Management` with write access to update `PagingFiles`.
            unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    PCWSTR(subkey.as_ptr()),
                    0,
                    KEY_SET_VALUE,
                    &mut raw_key,
                )
            }
            .ok()?;
            let key = OwnedRegKey(raw_key);
            write_reg_multi_sz(key.0, "PagingFiles", &target_paging_files)?;
        }

        Ok(PagefileApplyReport {
            dry_run: !apply,
            backup_path: backup_path.display().to_string(),
            previous_paging_files: audit.paging_files_reg,
            target_paging_files,
            reboot_required: apply,
        })
    }

    /// Restores `PagingFiles` from a JSON backup manifest created by `apply`.
    pub fn restore(backup_path: &Path, apply: bool) -> MemResult<PagefileRestoreReport> {
        let manifest = load_pagefile_backup(backup_path)?;

        if apply {
            let subkey = to_wide_null(MEMORY_MANAGEMENT_SUBKEY);
            let mut raw_key = HKEY::default();
            // SAFETY: Opening `HKLM\...\Memory Management` with write access to restore `PagingFiles`.
            unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    PCWSTR(subkey.as_ptr()),
                    0,
                    KEY_SET_VALUE,
                    &mut raw_key,
                )
            }
            .ok()?;
            let key = OwnedRegKey(raw_key);
            write_reg_multi_sz(key.0, "PagingFiles", &manifest.paging_files)?;
        }

        Ok(PagefileRestoreReport {
            dry_run: !apply,
            backup_path: backup_path.display().to_string(),
            restored_paging_files: manifest.paging_files,
            reboot_required: apply,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_list_command_abi_discriminants_match_nt() {
        assert_eq!(size_of::<SystemMemoryListCommand>(), size_of::<i32>());
        assert_eq!(SystemMemoryListCommand::EmptyWorkingSets as i32, 2);
        assert_eq!(SystemMemoryListCommand::FlushModifiedList as i32, 3);
        assert_eq!(SystemMemoryListCommand::PurgeStandbyList as i32, 4);
        assert_eq!(SystemMemoryListCommand::PurgeLowPriorityStandbyList as i32, 5);
    }

    #[test]
    fn standby_purge_policy_defaults_to_surgical_low_priority() {
        let def = StandbyPurgePolicy::default();
        assert_eq!(
            def.command,
            SystemMemoryListCommand::PurgeLowPriorityStandbyList
        );
        assert!(def.dry_run);
    }

    #[test]
    fn live_memory_pressure_snapshot_is_sane() {
        let snap = query_memory_pressure().expect("GlobalMemoryStatusEx");
        assert!(snap.total_phys_bytes > 0);
        assert!(snap.avail_phys_bytes <= snap.total_phys_bytes);
        assert!(snap.memory_load_pct <= 100);
    }

    #[test]
    fn system_performance_information_readback_and_delta() {
        let p1 = query_system_performance().expect("NtQuerySystemInformation(2) first");
        assert!(p1.commit_limit > 0);
        assert!(p1.committed_pages > 0);

        let p2 = query_system_performance().expect("NtQuerySystemInformation(2) second");
        let delta = p2.hard_fault_delta_since(&p1);
        assert!(delta.page_fault_delta < 10_000_000);
        assert!(delta.page_read_delta < 10_000_000);

        // Wrap-around check on u32 counters
        let prev = SystemPerformanceSnapshot {
            available_pages: 100,
            committed_pages: 100,
            commit_limit: 200,
            page_fault_count: u32::MAX - 5,
            page_read_count: u32::MAX - 2,
            page_read_io_count: u32::MAX - 1,
        };
        let curr = SystemPerformanceSnapshot {
            available_pages: 100,
            committed_pages: 100,
            commit_limit: 200,
            page_fault_count: 4,
            page_read_count: 7,
            page_read_io_count: 3,
        };
        let wrapped = curr.hard_fault_delta_since(&prev);
        assert_eq!(wrapped.page_fault_delta, 10);
        assert_eq!(wrapped.page_read_delta, 10);
        assert_eq!(wrapped.page_read_io_delta, 5);
    }

    #[test]
    fn standby_controller_respects_pressure_and_cooldown_in_dry_run() {
        let policy = StandbyPurgePolicy {
            trigger_memory_load_pct: 1, // guaranteed under pressure on any live system
            trigger_avail_phys_bytes: u64::MAX,
            min_cooldown: Duration::from_secs(300),
            command: SystemMemoryListCommand::PurgeLowPriorityStandbyList,
            dry_run: true,
        };
        let mut ctrl = StandbyPurgeController::new(policy);

        let first = ctrl.poll_and_purge_if_needed(false).expect("first dry-run");
        assert!(!first.purged);
        assert!(first.dry_run);
        assert!(first.under_pressure);
        assert!(!first.in_cooldown);
        assert!(!first.hard_fault_gated);
        assert_eq!(
            first.command,
            Some(SystemMemoryListCommand::PurgeLowPriorityStandbyList)
        );

        let second = ctrl.poll_and_purge_if_needed(false).expect("second cooldown");
        assert!(!second.purged);
        assert!(second.in_cooldown);
        assert_eq!(second.command, None);
    }

    #[test]
    fn standby_controller_gates_on_hard_fault_threshold() {
        let policy = StandbyPurgePolicy {
            trigger_memory_load_pct: 1,
            trigger_avail_phys_bytes: u64::MAX,
            min_cooldown: Duration::from_secs(0),
            command: SystemMemoryListCommand::PurgeLowPriorityStandbyList,
            dry_run: true,
        };
        // Impossibly high hard-fault delta in a microsecond -> must gate!
        let mut ctrl = StandbyPurgeController::new(policy).with_min_hard_faults(Some(500_000));
        let baseline = query_system_performance().expect("baseline perf");
        ctrl.seed_performance_baseline(baseline);

        let gated = ctrl.poll_and_purge_if_needed(false).expect("gated poll");
        assert!(!gated.purged);
        assert!(gated.hard_fault_gated);
        assert_eq!(gated.command, None);
        assert!(gated.hard_fault_delta.is_some());

        // With threshold = 0, hard-fault gate passes.
        ctrl.set_min_hard_faults(Some(0));
        let passed = ctrl.poll_and_purge_if_needed(false).expect("un-gated poll");
        assert!(!passed.hard_fault_gated);
        assert_eq!(
            passed.command,
            Some(SystemMemoryListCommand::PurgeLowPriorityStandbyList)
        );
    }

    #[test]
    fn capped_working_set_calculation_and_safety_limits() {
        let gib = 1024_u64 * 1024 * 1024;
        let total = 16 * gib;

        // 1. Refused when avail_phys < 25% of total_phys
        let err = compute_capped_min_working_set(100 * 1024 * 1024, total, 4 * gib - 1, 4096)
            .expect_err("must refuse below 25% free RAM");
        assert!(matches!(err, MemError::InsufficientAvailableMemory { .. }));

        // 2. Normal case: capped at current_ws * 1.15 when < 25% of total RAM
        let ws = 100 * 1024 * 1024; // 100 MiB -> 115 MiB < 4 GiB
        let cap1 = compute_capped_min_working_set(ws, total, 8 * gib, 4096).expect("valid cap");
        assert!(cap1 <= ((ws as u128 * 115) / 100) as usize);
        assert_eq!(cap1 % 4096, 0);
        assert!(cap1 >= (ws as usize));

        // 3. Large WS case: strictly capped at 25% of total RAM
        let huge_ws = 10 * gib; // 11.5 GiB > 4 GiB cap
        let cap2 =
            compute_capped_min_working_set(huge_ws, total, 8 * gib, 4096).expect("phys cap");
        assert!(cap2 <= (total / 4) as usize);
        assert_eq!(cap2, (4 * gib) as usize);
    }

    #[test]
    fn working_set_guard_self_apply_and_drop_restores_bounds() {
        let mem = query_memory_pressure().expect("mem");
        if (mem.avail_phys_bytes as u128) * 4 < (mem.total_phys_bytes as u128) {
            // Host genuinely below 25% free RAM: verify safety refusal.
            let err = WorkingSetGuard::acquire(std::process::id(), false)
                .expect_err("must refuse under low RAM");
            assert!(matches!(err, MemError::InsufficientAvailableMemory { .. }));
            return;
        }

        let self_pid = std::process::id();

        // Dry-run always succeeds on self without mutating OS flags
        let dry = WorkingSetGuard::acquire(self_pid, true).expect("dry-run self guard");
        assert!(!dry.is_active());
        assert!(dry.snapshot().dry_run);
        assert!(dry.snapshot().capped_min_ws_bytes > 0);
        drop(dry);

        // Live self guard -> verify GetProcessWorkingSetSizeEx reflects HARDWS_MIN_ENABLE, then Drop restores.
        let mut orig_min = 0usize;
        let mut orig_max = 0usize;
        let mut orig_flags = 0u32;
        // SAFETY: `GetCurrentProcess()` is valid and pointers are writable.
        unsafe {
            GetProcessWorkingSetSizeEx(
                GetCurrentProcess(),
                &mut orig_min,
                &mut orig_max,
                &mut orig_flags,
            )
            .ok()
        }
        .expect("query before WS");

        let mut guard = match WorkingSetGuard::acquire(self_pid, false) {
            Ok(g) => g,
            Err(MemError::PrivilegeNotHeld) => {
                // If running in a restricted token without quota privilege, still verify dry-run worked.
                return;
            }
            Err(e) => panic!("unexpected self WorkingSetGuard error: {e}"),
        };
        assert!(guard.is_active());

        let mut active_min = 0usize;
        let mut active_max = 0usize;
        let mut active_flags = 0u32;
        // SAFETY: `GetCurrentProcess()` is valid and pointers are writable.
        unsafe {
            GetProcessWorkingSetSizeEx(
                GetCurrentProcess(),
                &mut active_min,
                &mut active_max,
                &mut active_flags,
            )
            .ok()
        }
        .expect("query active WS");
        assert_ne!(active_flags & QUOTA_LIMITS_HARDWS_MIN_ENABLE.0, 0);
        assert_eq!(active_min, guard.snapshot().capped_min_ws_bytes);

        guard.release().expect("explicit release");
        assert!(!guard.is_active());
        drop(guard);

        let mut after_min = 0usize;
        let mut after_max = 0usize;
        let mut after_flags = 0u32;
        // SAFETY: `GetCurrentProcess()` is valid and pointers are writable.
        unsafe {
            GetProcessWorkingSetSizeEx(
                GetCurrentProcess(),
                &mut after_min,
                &mut after_max,
                &mut after_flags,
            )
            .ok()
        }
        .expect("query after WS");
        assert_eq!(after_flags & QUOTA_LIMITS_HARDWS_MIN_ENABLE.0, 0);
        assert_eq!(after_min, orig_min);
        assert_eq!(after_max, orig_max);
    }

    #[test]
    fn working_set_guard_child_process_drop_restores_bounds() {
        let mem = query_memory_pressure().expect("mem");
        if (mem.avail_phys_bytes as u128) * 4 < (mem.total_phys_bytes as u128) {
            return;
        }

        let child = std::process::Command::new("cmd")
            .args(["/C", "ping -n 8 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn idle child");
        struct KillChildOnDrop(std::process::Child);
        impl Drop for KillChildOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let child_pid = child.id();
        let _child_cleanup = KillChildOnDrop(child);

        // Give child a moment to initialize its initial working set.
        std::thread::sleep(Duration::from_millis(120));

        // Dry-run works unconditionally on child PID
        let dry = WorkingSetGuard::acquire(child_pid, true).expect("dry-run child guard");
        assert!(!dry.is_active());
        assert!(dry.snapshot().capped_min_ws_bytes > 0);
        let orig_min = dry.snapshot().orig_min_ws_bytes;
        let orig_max = dry.snapshot().orig_max_ws_bytes;
        drop(dry);

        // Live child guard -> drop automatically releases
        match WorkingSetGuard::acquire(child_pid, false) {
            Ok(guard) => {
                assert!(guard.is_active());
                let capped_min = guard.snapshot().capped_min_ws_bytes;

                // Open query handle to inspect child bounds while guarded
                // SAFETY: `child_pid` is our live child process.
                let raw_q = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, child_pid) }
                    .expect("open child for query");
                // SAFETY: `raw_q` was returned by `OpenProcess`.
                let qh = unsafe { OwnedHandle::from_raw(raw_q, "OpenProcess(child_query)") }
                    .expect("wrap child handle");

                let mut active_min = 0usize;
                let mut active_max = 0usize;
                let mut active_flags = 0u32;
                // SAFETY: `qh` is valid and pointers are writable.
                unsafe {
                    GetProcessWorkingSetSizeEx(
                        qh.raw(),
                        &mut active_min,
                        &mut active_max,
                        &mut active_flags,
                    )
                    .ok()
                }
                .expect("query active child WS");
                assert_ne!(active_flags & QUOTA_LIMITS_HARDWS_MIN_ENABLE.0, 0);
                assert_eq!(active_min, capped_min);

                // Drop guard -> must automatically restore child bounds!
                drop(guard);

                let mut after_min = 0usize;
                let mut after_max = 0usize;
                let mut after_flags = 0u32;
                // SAFETY: `qh` is valid and pointers are writable.
                unsafe {
                    GetProcessWorkingSetSizeEx(
                        qh.raw(),
                        &mut after_min,
                        &mut after_max,
                        &mut after_flags,
                    )
                    .ok()
                }
                .expect("query after child WS");
                assert_eq!(after_flags & QUOTA_LIMITS_HARDWS_MIN_ENABLE.0, 0);
                assert_eq!(after_min, orig_min);
                assert_eq!(after_max, orig_max);
            }
            Err(MemError::PrivilegeNotHeld) => {
                // Restricted token without SeIncreaseQuotaPrivilege: dry-run path verified above.
            }
            Err(e) => panic!("unexpected child WorkingSetGuard error: {e}"),
        }
    }

    #[test]
    fn idle_trimmer_blocklist_and_foreground_skip() {
        let self_pid = 4242;
        let fg_pid = Some(9001);

        // System PIDs, self PID, and foreground PID must always be skipped.
        assert!(is_idle_trim_skipped(0, self_pid, fg_pid, "notepad.exe"));
        assert!(is_idle_trim_skipped(4, self_pid, fg_pid, "System"));
        assert!(is_idle_trim_skipped(self_pid, self_pid, fg_pid, "win-mem.exe"));
        assert!(is_idle_trim_skipped(9001, self_pid, fg_pid, "notepad.exe"));

        // Protected / critical processes must always be skipped (case-insensitive).
        for critical in [
            "MsMpEng.exe",
            "dwm.exe",
            "explorer.exe",
            "CSRSS.EXE",
            "lsass.exe",
            "wininit.exe",
            "services.exe",
            "audiodg.exe",
            "WinTurboIndex",
            "WinTurboIndex.exe",
            "ntfs-index.exe",
            "win-ui-daemon.exe",
            "win-guard.exe",
            "win-scheduler.exe",
        ] {
            assert!(
                is_idle_trim_skipped(1234, self_pid, fg_pid, critical),
                "expected `{critical}` to be skipped"
            );
        }

        // Ordinary background process is eligible.
        assert!(!is_idle_trim_skipped(1234, self_pid, fg_pid, "notepad.exe"));

        // Hard-fault gate skips trimming when page_read_delta > max_hard_fault_delta.
        let trimmer = IdleTrimmer::new(IdleTrimPolicy {
            min_ws_bytes: 32 * 1024 * 1024,
            max_hard_fault_delta: 200,
            dry_run: true,
        });
        assert!(trimmer.is_high_hard_fault_activity(Some(HardFaultDelta {
            page_read_delta: 201,
            page_read_io_delta: 50,
            page_fault_delta: 500,
        })));
        assert!(!trimmer.is_high_hard_fault_activity(Some(HardFaultDelta {
            page_read_delta: 200,
            page_read_io_delta: 50,
            page_fault_delta: 500,
        })));
    }

    #[test]
    fn idle_trimmer_dry_run_smoke() {
        let mut trimmer = IdleTrimmer::new(IdleTrimPolicy {
            min_ws_bytes: 32 * 1024 * 1024,
            max_hard_fault_delta: u32::MAX,
            dry_run: true,
        })
        .with_pressure_gate(false);
        let report = trimmer.trim_if_safe().expect("dry-run idle trim");
        assert!(report.dry_run);
        assert_eq!(report.trimmed_count, 0);
        assert!(report.scanned_pids > 0);
    }

    #[test]
    fn idle_trimmer_pressure_gate_and_cpu_idle_rules() {
        let mut trimmer = IdleTrimmer::new(IdleTrimPolicy {
            min_ws_bytes: 32 * 1024 * 1024,
            max_hard_fault_delta: u32::MAX,
            dry_run: true,
        });

        let mut snap = query_memory_pressure().expect("query_memory_pressure");
        snap.memory_load_pct = 69;
        snap.avail_phys_bytes = 8 * 1024 * 1024 * 1024;
        assert!(!trimmer.is_under_memory_pressure(&snap));

        snap.memory_load_pct = 70;
        assert!(trimmer.is_under_memory_pressure(&snap));

        snap.memory_load_pct = 40;
        snap.avail_phys_bytes = 4 * 1024 * 1024 * 1024;
        assert!(!trimmer.is_under_memory_pressure(&snap));

        snap.avail_phys_bytes = 4 * 1024 * 1024 * 1024 - 1;
        assert!(trimmer.is_under_memory_pressure(&snap));

        // Impossible thresholds must short-circuit without scanning PIDs or reporting fault_gated.
        trimmer = trimmer.with_pressure_thresholds(101, 0);
        let gated_report = trimmer.trim_if_safe().expect("pressure-gated trim");
        assert_eq!(gated_report.scanned_pids, 0);
        assert_eq!(gated_report.trimmed_count, 0);
        assert!(!gated_report.hard_fault_gated);

        // Two-snapshot CPU inactivity helper checks.
        let sampled_at = Instant::now();
        let too_soon = sampled_at + Duration::from_millis(500);
        let mature_now = sampled_at + DEFAULT_IDLE_TRIM_MIN_CPU_SAMPLE_AGE;
        let stale_now = sampled_at + MAX_IDLE_CPU_SAMPLE_AGE + Duration::from_secs(1);
        let max_delta_100ns = duration_to_100ns(Duration::from_millis(100));
        assert!(!is_cpu_sample_idle(
            None,
            42,
            1_000,
            mature_now,
            max_delta_100ns,
            DEFAULT_IDLE_TRIM_MIN_CPU_SAMPLE_AGE,
            MAX_IDLE_CPU_SAMPLE_AGE
        ));
        let prev = ProcessCpuSample {
            creation_100ns: 42,
            cpu_100ns: 1_000_000,
            sampled_at,
        };
        assert!(!is_cpu_sample_idle(
            Some(prev),
            42,
            1_000_000,
            too_soon,
            max_delta_100ns,
            DEFAULT_IDLE_TRIM_MIN_CPU_SAMPLE_AGE,
            MAX_IDLE_CPU_SAMPLE_AGE
        ));
        assert!(!is_cpu_sample_idle(
            Some(prev),
            42,
            1_000_000,
            stale_now,
            max_delta_100ns,
            DEFAULT_IDLE_TRIM_MIN_CPU_SAMPLE_AGE,
            MAX_IDLE_CPU_SAMPLE_AGE
        ));
        assert!(is_cpu_sample_idle(
            Some(prev),
            42,
            1_500_000,
            mature_now,
            max_delta_100ns,
            DEFAULT_IDLE_TRIM_MIN_CPU_SAMPLE_AGE,
            MAX_IDLE_CPU_SAMPLE_AGE
        ));
        assert!(!is_cpu_sample_idle(
            Some(prev),
            42,
            2_500_000,
            mature_now,
            max_delta_100ns,
            DEFAULT_IDLE_TRIM_MIN_CPU_SAMPLE_AGE,
            MAX_IDLE_CPU_SAMPLE_AGE
        ));
        assert!(!is_cpu_sample_idle(
            Some(prev),
            99,
            1_000_000,
            mature_now,
            max_delta_100ns,
            DEFAULT_IDLE_TRIM_MIN_CPU_SAMPLE_AGE,
            MAX_IDLE_CPU_SAMPLE_AGE
        ));
    }

    #[test]
    fn idle_trimmer_dry_run_selects_and_sorts_candidates_after_baseline() {
        // Calling trim_if_safe before min_cpu_sample_age elapses must not select any candidates.
        let mut too_early = IdleTrimmer::new(IdleTrimPolicy {
            min_ws_bytes: 1024 * 1024,
            max_hard_fault_delta: u32::MAX,
            dry_run: true,
        })
        .with_pressure_gate(false)
        .with_min_cpu_sample_age(Duration::from_secs(60));
        too_early.seed_cpu_baseline();
        let early_report = too_early
            .trim_if_safe()
            .expect("too-early dry-run idle trim");
        assert!(early_report.candidates.is_empty());

        let min_sample_age = Duration::from_millis(50);
        let max_pids = 5;
        let mut trimmer = IdleTrimmer::new(IdleTrimPolicy {
            min_ws_bytes: 1024 * 1024,
            max_hard_fault_delta: u32::MAX,
            dry_run: true,
        })
        .with_pressure_gate(false)
        .with_min_cpu_sample_age(min_sample_age)
        .with_max_pids_per_call(max_pids)
        .with_max_idle_cpu_delta(Duration::from_millis(100));

        trimmer.seed_cpu_baseline();
        assert!(
            !trimmer.last_cpu_samples.is_empty(),
            "seed_cpu_baseline should record at least one PID sample"
        );
        std::thread::sleep(min_sample_age + Duration::from_millis(25));

        let report = trimmer
            .trim_if_safe()
            .expect("dry-run idle trim after baseline");
        assert!(report.dry_run);
        assert_eq!(report.trimmed_count, 0);
        assert!(report.scanned_pids > 0);
        assert!(report.candidates.len() <= max_pids);

        let self_pid = std::process::id();
        for candidate in &report.candidates {
            assert!(!candidate.trimmed);
            assert_eq!(candidate.detail.as_deref(), Some("dry_run"));
            assert_eq!(candidate.ws_before_bytes, candidate.ws_after_bytes);
            assert!(candidate.ws_before_bytes > 1024 * 1024);
            assert_ne!(candidate.pid, self_pid);
            assert_ne!(Some(candidate.pid), report.foreground_pid);
        }
        for pair in report.candidates.windows(2) {
            let a = &pair[0];
            let b = &pair[1];
            assert!(
                a.ws_before_bytes > b.ws_before_bytes
                    || (a.ws_before_bytes == b.ws_before_bytes && a.pid <= b.pid),
                "candidates must be sorted by ws_before_bytes desc, then pid asc: {a:?} before {b:?}"
            );
        }
    }

    #[test]
    fn idle_trimmer_blocklists_browsers_ides_ai_runtimes_and_vpn() {
        let self_pid = 4242;
        let fg_pid = Some(9001);

        let protected_names = [
            // Browsers
            "thorium.exe",
            "Chrome.EXE",
            "msedge.exe",
            "msedgewebview2.exe",
            "firefox.exe",
            "brave.exe",
            // IDEs, AI agents & developer runtimes
            "antigravity.exe",
            "freebuff.exe",
            "capy.exe",
            "claude.exe",
            "codex.exe",
            "codex-windows-sandbox-service.exe",
            "cursor.exe",
            "Code.exe",
            "node.exe",
            "python.exe",
            "pythonw.exe",
            "pwsh.exe",
            "powershell.exe",
            "cmd.exe",
            "conhost.exe",
            "WindowsTerminal.exe",
            "cargo.exe",
            "rustc.exe",
            "rust-analyzer.exe",
            "ollama.exe",
            "Ollama App.exe",
            // VPN, VM, remote & WinTurbo
            "tailscaled.exe",
            "tailscale-ipn.exe",
            "parsecd.exe",
            "docker.exe",
            "com.docker.service",
            "com.docker.backend.exe",
            "wsl.exe",
            "wslhost.exe",
            "win-bg.exe",
            "win-mem.exe",
            "win-cleaner.exe",
            "win-telemetry.exe",
            // Prefix matches
            "win-custom-daemon.exe",
            "codex-helper.exe",
            "claude-desktop.exe",
            "Vmmem",
            "VmmemWSL",
            "wslrelay.exe",
            "docker-compose.exe",
            "tailscale.exe",
        ];

        for name in protected_names {
            assert!(
                is_idle_trim_blocklisted_name(name),
                "expected `{name}` to match blocklist helper"
            );
            assert!(
                is_idle_trim_skipped(1234, self_pid, fg_pid, name),
                "expected `{name}` to be skipped by idle trimmer"
            );
        }

        // Full path handling in blocklist helper and skip check
        assert!(is_idle_trim_blocklisted_name(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        ));
        assert!(is_idle_trim_skipped(
            1234,
            self_pid,
            fg_pid,
            r"C:\Users\dev\.cargo\bin\rust-analyzer.exe"
        ));

        // Ordinary non-blocklisted processes remain eligible
        for ordinary in ["notepad.exe", "calc.exe", "winword.exe", "mspaint.exe"] {
            assert!(
                !is_idle_trim_blocklisted_name(ordinary),
                "expected `{ordinary}` not to be blocklisted"
            );
            assert!(
                !is_idle_trim_skipped(1234, self_pid, fg_pid, ordinary),
                "expected `{ordinary}` to remain eligible"
            );
        }
    }

    #[test]
    fn idle_trimmer_protects_foreground_process_tree_and_same_exe_family() {
        let mut parent_pids = HashMap::new();
        let mut exe_names = HashMap::new();

        // Foreground app root (100) + same-exe launcher (90) + sibling (101)
        // + child worker (200) + grandchild MCP server (300) + launcher child (250)
        parent_pids.insert(100, 90);
        parent_pids.insert(101, 90);
        parent_pids.insert(200, 100);
        parent_pids.insert(300, 200);
        parent_pids.insert(250, 90);
        // Unrelated background app (400) and cyclic PID-reuse pair (500 <-> 501)
        parent_pids.insert(400, 10);
        parent_pids.insert(500, 501);
        parent_pids.insert(501, 500);

        exe_names.insert(90, "MyApp.exe".to_string());
        exe_names.insert(100, "myapp.exe".to_string());
        exe_names.insert(101, "MYAPP.EXE".to_string());
        exe_names.insert(200, "worker.exe".to_string());
        exe_names.insert(300, "mcp-bridge.exe".to_string());
        exe_names.insert(250, "helper-tool.exe".to_string());
        exe_names.insert(400, "unrelated.exe".to_string());

        let family = collect_foreground_family_pids(
            Some(100),
            Some("myapp.exe"),
            &parent_pids,
            &exe_names,
        );

        for protected_pid in [90, 100, 101, 200, 250, 300] {
            assert!(
                family.contains(&protected_pid),
                "expected PID {protected_pid} to be protected in foreground family"
            );
        }
        assert!(!family.contains(&400));
        assert!(!family.contains(&500));
        assert!(!family.contains(&501));

        assert!(is_descendant_of_pid(300, 100, &parent_pids));
        assert!(!is_descendant_of_pid(400, 100, &parent_pids));
        assert!(!is_descendant_of_pid(500, 100, &parent_pids));
    }

    #[test]
    fn idle_trimmer_anti_burst_byte_budget_and_cycle_cooldown() {
        let mib = 1024 * 1024;
        assert_eq!(DEFAULT_IDLE_TRIM_MAX_BYTES_PER_CALL, 512 * mib);
        assert_eq!(DEFAULT_IDLE_TRIM_CYCLE_COOLDOWN, Duration::from_secs(30));

        // 1st process is allowed even if larger than the per-call byte budget.
        assert!(!exceeds_trim_byte_budget(512 * mib, 0, 0, 700 * mib));
        // Subsequent processes stop once budget is reached or would be exceeded.
        assert!(exceeds_trim_byte_budget(512 * mib, 1, 512 * mib, 64 * mib));
        assert!(exceeds_trim_byte_budget(512 * mib, 1, 300 * mib, 250 * mib));
        assert!(!exceeds_trim_byte_budget(512 * mib, 1, 300 * mib, 200 * mib));
        // 0 disables the byte cap.
        assert!(!exceeds_trim_byte_budget(0, 2, 2048 * mib, 1024 * mib));

        let now = Instant::now();
        let mut trimmer = IdleTrimmer::new(IdleTrimPolicy {
            min_ws_bytes: 32 * mib,
            max_hard_fault_delta: u32::MAX,
            dry_run: false,
        })
        .with_pressure_gate(false)
        .with_max_bytes_per_call(256 * mib)
        .with_cycle_cooldown(Duration::from_secs(45));

        assert!(!trimmer.is_in_cycle_cooldown_at(now));
        trimmer.last_effective_trim_at = Some(now);
        assert!(trimmer.is_in_cycle_cooldown_at(now + Duration::from_secs(15)));
        assert!(!trimmer.is_in_cycle_cooldown_at(now + Duration::from_secs(45)));

        // Active global cycle cooldown must short-circuit live trim_if_safe without scanning PIDs.
        let report = trimmer
            .trim_if_safe()
            .expect("cooldown-gated live trim_if_safe");
        assert!(!report.dry_run);
        assert!(!report.hard_fault_gated);
        assert_eq!(report.scanned_pids, 0);
        assert_eq!(report.trimmed_count, 0);
        assert_eq!(report.bytes_reclaimed, 0);
    }

    #[test]
    fn pagefile_guard_formatting_multisz_and_manifest_roundtrip() {
        // Formatting & safety floor enforcement
        assert!(format_paging_files_entry(DEFAULT_PAGEFILE_PATH, 512, 2048).is_err());
        assert!(format_paging_files_entry(DEFAULT_PAGEFILE_PATH, 2048, 1024).is_err());
        let formatted =
            format_paging_files_entry(DEFAULT_PAGEFILE_PATH, 1024, 2048).expect("valid clamp");
        assert_eq!(formatted, r"C:\pagefile.sys 1024 2048");

        // REG_MULTI_SZ roundtrip
        let entries = vec![
            r"C:\pagefile.sys 1024 2048".to_string(),
            r"D:\pagefile.sys 1024 1024".to_string(),
        ];
        let encoded = encode_reg_multi_sz(&entries);
        assert_eq!(decode_reg_multi_sz(&encoded), entries);
        assert!(decode_reg_multi_sz(&encode_reg_multi_sz(&[])).is_empty());

        // JSON backup manifest roundtrip
        let tmp = std::env::temp_dir().join(format!(
            "win_mem_pagefile_backup_{}.json",
            std::process::id()
        ));
        let manifest = PagefileBackupManifest {
            schema_version: PAGEFILE_BACKUP_SCHEMA_VERSION,
            paging_files: vec![r"?:\pagefile.sys".to_string()],
            existing_page_files: vec![r"\??\C:\pagefile.sys".to_string()],
        };
        save_pagefile_backup(&tmp, &manifest).expect("save pagefile backup");
        let loaded = load_pagefile_backup(&tmp).expect("load pagefile backup");
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(loaded, manifest);

        // Live read-only audit smoke test
        let audit = PagefileGuard::audit().expect("EnumPageFilesW + PagingFiles audit");
        assert!(
            !audit.paging_files_reg.is_empty() || !audit.live_pagefiles.is_empty(),
            "expected at least one configured or live pagefile"
        );
    }
}
