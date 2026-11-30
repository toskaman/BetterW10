#![cfg(windows)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{is_process_protected_ppl, to_wide_null, OwnedHandle, WinError};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    GetLastError, ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS, HANDLE, LUID,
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
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::SystemInformation::{
    GetSystemInfo, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
};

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
}
