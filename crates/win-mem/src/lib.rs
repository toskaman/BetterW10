#![cfg(windows)]

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{to_wide_null, OwnedHandle, WinError};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{GetLastError, ERROR_SUCCESS, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// `SYSTEM_INFORMATION_CLASS::SystemMemoryListInformation`
pub const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
/// `STATUS_PRIVILEGE_NOT_HELD`
const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xC000_0061;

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

    #[error("SeProfileSingleProcessPrivilege not held (run elevated with SeProfileSingleProcessPrivilege)")]
    PrivilegeNotHeld,

    #[error("NtSetSystemInformation failed with NTSTATUS 0x{status:08X}")]
    NtStatus { status: u32 },

    #[error("Failed to resolve '{symbol}' from ntdll.dll")]
    SymbolMissing { symbol: &'static str },
}

pub type MemResult<T> = Result<T, MemError>;

type NtSetSystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
) -> i32;

fn nt_set_system_information_fn() -> MemResult<NtSetSystemInformationFn> {
    static FN: OnceLock<Result<NtSetSystemInformationFn, &'static str>> = OnceLock::new();
    let res = FN.get_or_init(|| {
        let dll = to_wide_null("ntdll.dll");
        // SAFETY: `ntdll.dll` is permanently mapped in every Win32 process; `dll` is NUL-terminated.
        let hmod = unsafe { GetModuleHandleW(PCWSTR(dll.as_ptr())) }
            .map_err(|_| "ntdll.dll")?;

        // SAFETY: `hmod` is valid; symbol name is NUL-terminated ASCII.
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

/// Enables `SeProfileSingleProcessPrivilege` in the current process token (required for class 80).
pub fn enable_profile_single_process_privilege() -> MemResult<()> {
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

    let priv_name = to_wide_null("SeProfileSingleProcessPrivilege");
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
    /// Command to issue (`PurgeStandbyList = 4` or `PurgeLowPriorityStandbyList = 5`).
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
            command: SystemMemoryListCommand::PurgeStandbyList,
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
}

/// Pressure-gated standby list controller for user-space memory daemons.
///
/// Note: Windows `ullAvailPhys` counts both Free and Standby pages, so purging Standby
/// converts Standby pages directly to Free pages (preventing allocation stalls) even when
/// `ullAvailPhys` changes only slightly.
#[derive(Debug)]
pub struct StandbyPurgeController {
    policy: StandbyPurgePolicy,
    privilege_ready: bool,
    last_purge: Option<Instant>,
}

impl StandbyPurgeController {
    pub fn new(policy: StandbyPurgePolicy) -> Self {
        Self {
            policy,
            privilege_ready: false,
            last_purge: None,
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

    /// Evaluates `GlobalMemoryStatusEx` against policy thresholds and purges only when
    /// memory pressure exceeds threshold and cooldown has elapsed.
    pub fn poll_and_purge_if_needed(&mut self, force: bool) -> MemResult<PurgeOutcome> {
        let before = query_memory_pressure()?;
        let (under_pressure, in_cooldown) = self.evaluate_decision(&before);

        if (!force && !under_pressure) || (!force && in_cooldown) {
            return Ok(PurgeOutcome {
                purged: false,
                dry_run: self.policy.dry_run,
                under_pressure,
                in_cooldown,
                command: None,
                before,
                after: before,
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
    fn live_memory_pressure_snapshot_is_sane() {
        let snap = query_memory_pressure().expect("GlobalMemoryStatusEx");
        assert!(snap.total_phys_bytes > 0);
        assert!(snap.avail_phys_bytes <= snap.total_phys_bytes);
        assert!(snap.memory_load_pct <= 100);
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
        assert_eq!(
            first.command,
            Some(SystemMemoryListCommand::PurgeLowPriorityStandbyList)
        );

        let second = ctrl.poll_and_purge_if_needed(false).expect("second cooldown");
        assert!(!second.purged);
        assert!(second.in_cooldown);
        assert_eq!(second.command, None);
    }
}
