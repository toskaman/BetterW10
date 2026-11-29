use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use win_safe::{to_wide_null, OwnedHandle, WinError};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::{
    OpenProcess, SetPriorityClass, TerminateProcess,
    ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS,
    IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, PROCESS_CREATION_FLAGS,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SUSPEND_RESUME,
    PROCESS_TERMINATE, REALTIME_PRIORITY_CLASS,
};
use windows::Win32::System::WindowsProgramming::QueryProcessCycleTime;

use crate::{TelemetryError, TelemetryResult};

/// Maximum PID considered critical kernel/system infrastructure (`System Idle Process` = 0, `System` = 4).
pub const CRITICAL_SYSTEM_MAX_PID: u32 = 4;

type NtProcessControlFn = unsafe extern "system" fn(HANDLE) -> i32;

/// Windows process scheduling priority classes mapped to Win32 `SetPriorityClass` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessPriority {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
    Realtime,
}

impl ProcessPriority {
    pub fn to_win32_flags(self) -> PROCESS_CREATION_FLAGS {
        match self {
            Self::Idle => IDLE_PRIORITY_CLASS,
            Self::BelowNormal => BELOW_NORMAL_PRIORITY_CLASS,
            Self::Normal => NORMAL_PRIORITY_CLASS,
            Self::AboveNormal => ABOVE_NORMAL_PRIORITY_CLASS,
            Self::High => HIGH_PRIORITY_CLASS,
            Self::Realtime => REALTIME_PRIORITY_CLASS,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::BelowNormal => "BelowNormal",
            Self::Normal => "Normal",
            Self::AboveNormal => "AboveNormal",
            Self::High => "High",
            Self::Realtime => "Realtime",
        }
    }

    /// Steps up one non-realtime priority tier (capping at `High` for interactive safety).
    pub fn step_up(self) -> Self {
        match self {
            Self::Idle => Self::BelowNormal,
            Self::BelowNormal => Self::Normal,
            Self::Normal => Self::AboveNormal,
            Self::AboveNormal | Self::High => Self::High,
            Self::Realtime => Self::Realtime,
        }
    }

    /// Steps down one priority tier.
    pub fn step_down(self) -> Self {
        match self {
            Self::Idle | Self::BelowNormal => Self::Idle,
            Self::Normal => Self::BelowNormal,
            Self::AboveNormal => Self::Normal,
            Self::High => Self::AboveNormal,
            Self::Realtime => Self::High,
        }
    }
}

impl fmt::Display for ProcessPriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for ProcessPriority {
    type Err = TelemetryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "idle" | "low" => Ok(Self::Idle),
            "below_normal" | "belownormal" | "below-normal" => Ok(Self::BelowNormal),
            "normal" => Ok(Self::Normal),
            "above_normal" | "abovenormal" | "above-normal" => Ok(Self::AboveNormal),
            "high" => Ok(Self::High),
            "realtime" | "real-time" => Ok(Self::Realtime),
            other => Err(TelemetryError::InvalidInput(format!(
                "unknown priority class '{other}' (expected idle|belownormal|normal|abovenormal|high|realtime)"
            ))),
        }
    }
}

/// Guards destructive/intrusive process actions against targeting critical PIDs (`<= 4`) or self
/// unless `force` is explicitly enabled.
pub fn validate_target_pid(pid: u32, self_pid: u32, force: bool) -> TelemetryResult<()> {
    if !force && pid <= CRITICAL_SYSTEM_MAX_PID {
        return Err(TelemetryError::ProtectedProcess {
            pid,
            reason: "critical kernel/system PID <= 4 (use --force to override)",
        });
    }
    if !force && pid == self_pid {
        return Err(TelemetryError::ProtectedProcess {
            pid,
            reason: "refusing to target self process (use --force to override)",
        });
    }
    Ok(())
}

fn load_nt_process_control(symbol_nul: &'static [u8], symbol_name: &'static str) -> TelemetryResult<NtProcessControlFn> {
    let wide = to_wide_null("ntdll.dll");
    // SAFETY: `ntdll.dll` is always mapped in Windows processes and `wide` is NUL-terminated.
    let module = unsafe { GetModuleHandleW(PCWSTR(wide.as_ptr())) }
        .map_err(|e| WinError::from_windows("GetModuleHandleW(ntdll.dll)", e))?;

    // SAFETY: `module` is valid and `symbol_nul` is NUL-terminated ASCII.
    let proc_ptr = unsafe { GetProcAddress(module, PCSTR(symbol_nul.as_ptr())) }
        .ok_or(TelemetryError::MissingSymbol(symbol_name))?;

    // SAFETY: `NtSuspendProcess` and `NtResumeProcess` share signature `extern "system" fn(HANDLE) -> NTSTATUS`.
    let func = unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, NtProcessControlFn>(proc_ptr)
    };
    Ok(func)
}

fn open_process_raii(
    pid: u32,
    access: windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS,
    context: &'static str,
) -> TelemetryResult<OwnedHandle> {
    // SAFETY: `OpenProcess` returns an owned kernel handle or Win32 error; `OwnedHandle::from_raw` validates it.
    let raw = unsafe { OpenProcess(access, false, pid) }
        .map_err(|e| WinError::from_windows(context, e))?;
    // SAFETY: `raw` was just returned by `OpenProcess` with exclusive ownership.
    let owned = unsafe { OwnedHandle::from_raw(raw, context)? };
    Ok(owned)
}

/// Terminates target `pid` via `TerminateProcess`, guarded by `validate_target_pid`.
pub fn kill_process(pid: u32, exit_code: u32, force: bool) -> TelemetryResult<()> {
    validate_target_pid(pid, std::process::id(), force)?;
    let proc_handle = open_process_raii(pid, PROCESS_TERMINATE, "OpenProcess(PROCESS_TERMINATE)")?;
    // SAFETY: `proc_handle.raw()` is a valid handle opened with `PROCESS_TERMINATE`.
    unsafe { TerminateProcess(proc_handle.raw(), exit_code) }
        .map_err(|e| WinError::from_windows("TerminateProcess", e))?;
    Ok(())
}

/// Suspends all threads of target `pid` via `NtSuspendProcess`, guarded by `validate_target_pid`.
pub fn suspend_process(pid: u32, force: bool) -> TelemetryResult<()> {
    validate_target_pid(pid, std::process::id(), force)?;
    let nt_suspend = load_nt_process_control(b"NtSuspendProcess\0", "NtSuspendProcess")?;
    let proc_handle = open_process_raii(
        pid,
        PROCESS_SUSPEND_RESUME,
        "OpenProcess(PROCESS_SUSPEND_RESUME)",
    )?;
    // SAFETY: `proc_handle.raw()` is a valid handle opened with `PROCESS_SUSPEND_RESUME`.
    let status = unsafe { nt_suspend(proc_handle.raw()) };
    if status < 0 {
        return Err(TelemetryError::NtStatus {
            status: status as u32,
        });
    }
    Ok(())
}

/// Resumes all threads of target `pid` via `NtResumeProcess`, guarded by `validate_target_pid`.
pub fn resume_process(pid: u32, force: bool) -> TelemetryResult<()> {
    validate_target_pid(pid, std::process::id(), force)?;
    let nt_resume = load_nt_process_control(b"NtResumeProcess\0", "NtResumeProcess")?;
    let proc_handle = open_process_raii(
        pid,
        PROCESS_SUSPEND_RESUME,
        "OpenProcess(PROCESS_SUSPEND_RESUME)",
    )?;
    // SAFETY: `proc_handle.raw()` is a valid handle opened with `PROCESS_SUSPEND_RESUME`.
    let status = unsafe { nt_resume(proc_handle.raw()) };
    if status < 0 {
        return Err(TelemetryError::NtStatus {
            status: status as u32,
        });
    }
    Ok(())
}

/// Sets the scheduling priority class of target `pid` via `SetPriorityClass`, guarded by `validate_target_pid`.
pub fn set_process_priority(
    pid: u32,
    priority: ProcessPriority,
    force: bool,
) -> TelemetryResult<()> {
    validate_target_pid(pid, std::process::id(), force)?;
    let proc_handle = open_process_raii(
        pid,
        PROCESS_SET_INFORMATION,
        "OpenProcess(PROCESS_SET_INFORMATION)",
    )?;
    // SAFETY: `proc_handle.raw()` is a valid handle opened with `PROCESS_SET_INFORMATION`.
    unsafe { SetPriorityClass(proc_handle.raw(), priority.to_win32_flags()) }
        .map_err(|e| WinError::from_windows("SetPriorityClass", e))?;
    Ok(())
}

/// Queries the cumulative CPU cycle counter for `pid` via `QueryProcessCycleTime`.
pub fn query_process_cycle_time(pid: u32) -> TelemetryResult<u64> {
    let proc_handle = open_process_raii(
        pid,
        PROCESS_QUERY_LIMITED_INFORMATION,
        "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)",
    )?;
    let mut cycles: u64 = 0;
    // SAFETY: `proc_handle.raw()` is valid and `cycles` is a valid aligned `u64` output pointer.
    unsafe { QueryProcessCycleTime(proc_handle.raw(), &mut cycles) }
        .map_err(|e| WinError::from_windows("QueryProcessCycleTime", e))?;
    Ok(cycles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_critical_pids_and_self_unless_forced() {
        let self_pid = 4242;
        assert!(matches!(
            validate_target_pid(0, self_pid, false),
            Err(TelemetryError::ProtectedProcess { pid: 0, .. })
        ));
        assert!(matches!(
            validate_target_pid(4, self_pid, false),
            Err(TelemetryError::ProtectedProcess { pid: 4, .. })
        ));
        assert!(matches!(
            validate_target_pid(self_pid, self_pid, false),
            Err(TelemetryError::ProtectedProcess { pid: 4242, .. })
        ));

        assert!(validate_target_pid(1234, self_pid, false).is_ok());
        assert!(validate_target_pid(4, self_pid, true).is_ok());
        assert!(validate_target_pid(self_pid, self_pid, true).is_ok());
    }

    #[test]
    fn kill_and_suspend_refuse_self_and_system_without_force() {
        let my_pid = std::process::id();
        assert!(matches!(
            kill_process(my_pid, 1, false),
            Err(TelemetryError::ProtectedProcess { .. })
        ));
        assert!(matches!(
            suspend_process(4, false),
            Err(TelemetryError::ProtectedProcess { .. })
        ));
        assert!(matches!(
            resume_process(0, false),
            Err(TelemetryError::ProtectedProcess { .. })
        ));
        assert!(matches!(
            set_process_priority(my_pid, ProcessPriority::Normal, false),
            Err(TelemetryError::ProtectedProcess { .. })
        ));
    }

    #[test]
    fn queries_self_cycle_time_and_parses_priorities() {
        let cycles = query_process_cycle_time(std::process::id())
            .expect("QueryProcessCycleTime on self must succeed");
        assert!(cycles > 0);

        assert_eq!("high".parse::<ProcessPriority>().unwrap(), ProcessPriority::High);
        assert_eq!(
            "below_normal".parse::<ProcessPriority>().unwrap(),
            ProcessPriority::BelowNormal
        );
        assert!("bogus".parse::<ProcessPriority>().is_err());
    }
}
