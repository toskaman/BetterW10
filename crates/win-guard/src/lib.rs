#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Real-time ETW (`Microsoft-Windows-Kernel-Process`) + ToolHelp fallback
//! Windows 10 background maintenance process tamer.
//!
//! Safety guarantees:
//! - 100% user-space and fully reversible on user idle, `Ctrl+C`, or `Drop`.
//! - Hard-blocks PID 0, PID 4, self, `MsMpEng.exe`, and critical OS binaries.
//! - Always verifies `!win_safe::is_process_protected_ppl(handle)` before modifying any process.
//! - Tracks original PriorityClass, PowerThrottling, `IoPriorityHint`, `MemoryPriority`,
//!   and JobObject CPU hard cap per PID and restores every modified control cleanly.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{
    get_process_io_priority, get_process_page_priority, is_process_protected_ppl,
    set_process_io_priority, set_process_page_priority, to_wide_null, IoPriorityHint,
    MemoryPriority, OwnedHandle, WinError,
};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    BOOL, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, FILETIME, HANDLE,
    STILL_ACTIVE, WIN32_ERROR,
};
use windows::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT,
    CTRL_SHUTDOWN_EVENT,
};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectCpuRateControlInformation,
    SetInformationJobObject, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0, JOB_OBJECT_CPU_RATE_CONTROL,
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
};
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetPriorityClass, GetProcessTimes, OpenProcess, ProcessPowerThrottling,
    QueryFullProcessImageNameW, SetPriorityClass, SetProcessInformation,
    ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS,
    IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, PROCESS_CREATION_FLAGS, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA,
    PROCESS_TERMINATE, REALTIME_PRIORITY_CLASS,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows::Win32::UI::Shell::{
    SHQueryUserNotificationState, QUERY_USER_NOTIFICATION_STATE, QUNS_ACCEPTS_NOTIFICATIONS,
    QUNS_APP, QUNS_BUSY, QUNS_NOT_PRESENT, QUNS_PRESENTATION_MODE, QUNS_QUIET_TIME,
    QUNS_RUNNING_D3D_FULL_SCREEN,
};

/// Default Windows 10 background maintenance hogs targeted during active/fullscreen user sessions.
pub const DEFAULT_THROTTLED_EXES: &[&str] = &[
    "CompatTelRunner.exe",
    "TiWorker.exe",
    "TrustedInstaller.exe",
    "MoUsoCoreWorker.exe",
    "UsoClient.exe",
    "SearchProtocolHost.exe",
    "SearchFilterHost.exe",
    "WmiPrvSE.exe",
    "mscorsvw.exe",
    "DeviceCensus.exe",
    "MusNotification.exe",
    "OneDriveSetup.exe",
];

/// Hard-blocked OS & security executables that `win-guard` must NEVER touch under any flag.
pub const NEVER_TOUCH_EXES: &[&str] = &[
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "csrss.exe",
    "lsass.exe",
    "wininit.exe",
    "smss.exe",
    "services.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "winlogon.exe",
    "audiodg.exe",
    "system",
    "registry",
    "memcompression",
];

/// `Microsoft-Windows-Kernel-Process` ETW provider GUID `{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}`.
pub const KERNEL_PROCESS_PROVIDER_GUID: GUID = GUID::from_values(
    0x22fb_2cd6,
    0x0e7b,
    0x422b,
    [0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16],
);

/// `WINEVENT_KEYWORD_PROCESS` keyword mask for process start/stop events.
const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;
const KERNEL_PROCESS_EVENT_START: u16 = 1;
const KERNEL_PROCESS_EVENT_STOP: u16 = 2;

/// Win32 ABI constants for `PROCESS_POWER_THROTTLING_STATE`.
const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;

/// Global shutdown flag toggled by `SetConsoleCtrlHandler`.
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Error)]
pub enum GuardError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("Win32 API error: {0}")]
    Windows(#[from] windows::core::Error),

    #[error("Win32 error code {code} in {context}")]
    Win32Code { context: &'static str, code: u32 },

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type GuardResult<T> = Result<T, GuardError>;

/// ABI-compatible representation of Win32 `PROCESS_POWER_THROTTLING_STATE`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct ProcessPowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TamePriority {
    BelowNormal,
    Idle,
}

impl TamePriority {
    #[inline]
    pub const fn to_win32(self) -> PROCESS_CREATION_FLAGS {
        match self {
            Self::BelowNormal => BELOW_NORMAL_PRIORITY_CLASS,
            Self::Idle => IDLE_PRIORITY_CLASS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserNotificationState {
    NotPresent,
    Busy,
    RunningD3dFullScreen,
    PresentationMode,
    AcceptsNotifications,
    QuietTime,
    App,
    Unknown(i32),
}

impl From<QUERY_USER_NOTIFICATION_STATE> for UserNotificationState {
    fn from(value: QUERY_USER_NOTIFICATION_STATE) -> Self {
        match value {
            QUNS_NOT_PRESENT => Self::NotPresent,
            QUNS_BUSY => Self::Busy,
            QUNS_RUNNING_D3D_FULL_SCREEN => Self::RunningD3dFullScreen,
            QUNS_PRESENTATION_MODE => Self::PresentationMode,
            QUNS_ACCEPTS_NOTIFICATIONS => Self::AcceptsNotifications,
            QUNS_QUIET_TIME => Self::QuietTime,
            QUNS_APP => Self::App,
            other => Self::Unknown(other.0),
        }
    }
}

impl UserNotificationState {
    /// Returns `true` when the user is in a busy, fullscreen Direct3D, or presentation session.
    #[inline]
    pub const fn is_fullscreen_or_busy(self) -> bool {
        matches!(
            self,
            Self::Busy | Self::RunningD3dFullScreen | Self::PresentationMode
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserActivitySnapshot {
    pub idle_ms: u64,
    pub notification_state: UserNotificationState,
    pub is_fullscreen_or_busy: bool,
}

impl UserActivitySnapshot {
    /// Returns `true` if background maintenance hogs should be tamed right now.
    ///
    /// Fullscreen / busy / presentation states always trigger taming; otherwise taming stays
    /// active while `idle_ms < idle_restore_secs * 1000`.
    #[inline]
    pub const fn should_tame(&self, idle_restore_secs: u64) -> bool {
        if self.is_fullscreen_or_busy {
            return true;
        }
        self.idle_ms < idle_restore_secs.saturating_mul(1_000)
    }
}

/// Queries keyboard/mouse idle time via `GetLastInputInfo` and shell focus via
/// `SHQueryUserNotificationState`.
pub fn query_user_activity() -> GuardResult<UserActivitySnapshot> {
    let mut lii = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: `lii` is stack-allocated with `cbSize` initialized to `size_of::<LASTINPUTINFO>()`.
    let ok = unsafe { GetLastInputInfo(&mut lii) };
    let idle_ms = if ok.as_bool() {
        // SAFETY: `GetTickCount` takes no parameters and returns the 32-bit system tick counter
        // matching the timebase stored in `LASTINPUTINFO.dwTime`.
        let now_tick = unsafe { GetTickCount() };
        u64::from(now_tick.wrapping_sub(lii.dwTime))
    } else {
        0
    };

    // SAFETY: `SHQueryUserNotificationState` writes into an internal output pointer and
    // returns an HRESULT-wrapped `QUERY_USER_NOTIFICATION_STATE`.
    let quns = unsafe { SHQueryUserNotificationState() }
        .map(UserNotificationState::from)
        .unwrap_or(UserNotificationState::AcceptsNotifications);

    Ok(UserActivitySnapshot {
        idle_ms,
        notification_state: quns,
        is_fullscreen_or_busy: quns.is_fullscreen_or_busy(),
    })
}

/// Converts a Win32 priority class value into a human-readable label.
pub const fn priority_class_name(raw: u32) -> &'static str {
    if raw == IDLE_PRIORITY_CLASS.0 {
        "idle"
    } else if raw == BELOW_NORMAL_PRIORITY_CLASS.0 {
        "below_normal"
    } else if raw == NORMAL_PRIORITY_CLASS.0 {
        "normal"
    } else if raw == ABOVE_NORMAL_PRIORITY_CLASS.0 {
        "above_normal"
    } else if raw == HIGH_PRIORITY_CLASS.0 {
        "high"
    } else if raw == REALTIME_PRIORITY_CLASS.0 {
        "realtime"
    } else {
        "unknown"
    }
}

/// Applies or clears `PROCESS_POWER_THROTTLING_EXECUTION_SPEED` (EcoQoS) on a process handle.
fn set_eco_qos(handle: HANDLE, enable: bool) -> GuardResult<()> {
    let state = if enable {
        ProcessPowerThrottlingState {
            version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            state_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        }
    } else {
        // ControlMask = 0, StateMask = 0 returns power throttling decisions back to the OS.
        ProcessPowerThrottlingState {
            version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            control_mask: 0,
            state_mask: 0,
        }
    };

    // SAFETY: `handle` has `PROCESS_SET_INFORMATION` and `state` matches the Win32 ABI layout
    // of `PROCESS_POWER_THROTTLING_STATE` with exact byte size.
    unsafe {
        SetProcessInformation(
            handle,
            ProcessPowerThrottling,
            ptr::from_ref(&state).cast::<c_void>(),
            size_of::<ProcessPowerThrottlingState>() as u32,
        )?;
    }
    Ok(())
}

/// RAII Job Object applying a hard CPU percentage cap (`JobObjectCpuRateControlInformation`).
///
/// On `Drop`, the CPU rate cap is explicitly cleared (`ControlFlags = 0`) BEFORE the job handle
/// closes so any assigned process immediately returns to uncapped execution (and is never killed,
/// since `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` is never set).
#[derive(Debug)]
pub struct CpuCapJob {
    handle: OwnedHandle,
    cap_pct: u8,
    released: bool,
}

#[inline]
fn wrap_owned_handle(raw: HANDLE, context: &'static str) -> win_safe::WinResult<OwnedHandle> {
    // SAFETY: Caller verified Win32 API succeeded and returned an exclusively owned handle.
    unsafe { OwnedHandle::from_raw(raw, context) }
}

impl CpuCapJob {
    /// Creates an anonymous Job Object enforcing a hard CPU cap in `1..=100` percent.
    pub fn new(cap_pct: u8) -> GuardResult<Self> {
        if cap_pct == 0 || cap_pct > 100 {
            return Err(GuardError::InvalidArgument(format!(
                "cpu_cap_pct must be between 1 and 100, got {cap_pct}"
            )));
        }

        // SAFETY: Passing `None` security attributes and null name creates an anonymous Job Object.
        let raw = unsafe { CreateJobObjectW(None, PCWSTR::null()) }?;
        let handle = wrap_owned_handle(raw, "CreateJobObjectW")?;

        let info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
            ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
                // `CpuRate` is specified in hundredths of a percent (1..=10_000).
                CpuRate: u32::from(cap_pct) * 100,
            },
        };

        // SAFETY: `handle` is a valid Job Object handle and `info` has exact ABI size.
        unsafe {
            SetInformationJobObject(
                handle.raw(),
                JobObjectCpuRateControlInformation,
                ptr::from_ref(&info).cast::<c_void>(),
                size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            )?;
        }

        Ok(Self {
            handle,
            cap_pct,
            released: false,
        })
    }

    #[inline]
    pub const fn cap_pct(&self) -> u8 {
        self.cap_pct
    }

    /// Assigns `process_handle` to this CPU-capped Job Object.
    ///
    /// Returns `Ok(true)` if assigned, or `Ok(false)` if assignment was refused with
    /// `ERROR_ACCESS_DENIED` (for example, an incompatible pre-Win8 job or missing quota rights).
    pub fn assign_process(&self, process_handle: HANDLE) -> GuardResult<bool> {
        // SAFETY: Both `self.handle` and `process_handle` are valid kernel handles.
        match unsafe { AssignProcessToJobObject(self.handle.raw(), process_handle) } {
            Ok(()) => Ok(true),
            Err(err) if err.code() == ERROR_ACCESS_DENIED.to_hresult() => Ok(false),
            Err(err) => Err(GuardError::Windows(err)),
        }
    }

    /// Disables the CPU rate limit on this Job Object immediately so assigned processes uncap.
    pub fn release_cap(&mut self) {
        if self.released {
            return;
        }
        let info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
            ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL(0),
            Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: 0 },
        };
        // SAFETY: Clearing `ControlFlags` to 0 disables CPU rate control on a valid job handle.
        let _ = unsafe {
            SetInformationJobObject(
                self.handle.raw(),
                JobObjectCpuRateControlInformation,
                ptr::from_ref(&info).cast::<c_void>(),
                size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            )
        };
        self.released = true;
    }
}

impl Drop for CpuCapJob {
    fn drop(&mut self) {
        self.release_cap();
    }
}

/// Snapshot entry from `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`.
#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub exe_name: String,
}

/// Enumerates all currently running processes via ToolHelp32.
pub fn snapshot_processes() -> GuardResult<Vec<ProcessEntry>> {
    // SAFETY: `CreateToolhelp32Snapshot` with `TH32CS_SNAPPROCESS` takes a process list snapshot.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?;
    let snap = wrap_owned_handle(raw, "CreateToolhelp32Snapshot")?;

    // SAFETY: `PROCESSENTRY32W` is a POD C struct; zero-initialization is valid before setting `dwSize`.
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut out = Vec::with_capacity(256);
    // SAFETY: `snap` is a valid ToolHelp handle and `entry.dwSize` is initialized.
    if unsafe { Process32FirstW(snap.raw(), &mut entry) }.is_ok() {
        loop {
            let nul_pos = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe_name = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
            out.push(ProcessEntry {
                pid: entry.th32ProcessID,
                exe_name,
            });

            // SAFETY: `snap` and `entry` remain valid for subsequent `Process32NextW` calls.
            if unsafe { Process32NextW(snap.raw(), &mut entry) }.is_err() {
                break;
            }
        }
    }

    Ok(out)
}

/// Queries the executable basename of `pid` using `QueryFullProcessImageNameW`.
pub fn query_process_basename(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only and safe.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let handle = wrap_owned_handle(raw, "OpenProcess(query_name)").ok()?;
    query_handle_basename(handle.raw())
}

fn query_handle_basename(handle: HANDLE) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is writable for `len` UTF-16 code units and `handle` has query access.
    unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
    }
    .ok()?;
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    Path::new(&full)
        .file_name()
        .map(|os| os.to_string_lossy().into_owned())
}

/// Policy controlling which processes `GuardController` is permitted to tame.
#[derive(Debug, Clone)]
pub struct GuardPolicy {
    target_exes: FxHashSet<String>,
    never_touch_exes: FxHashSet<String>,
    self_pid: u32,
    pub priority: TamePriority,
    pub cpu_cap_pct: Option<u8>,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        Self::new(
            DEFAULT_THROTTLED_EXES.iter().copied(),
            TamePriority::BelowNormal,
            Some(20),
        )
    }
}

impl GuardPolicy {
    pub fn new<'a>(
        targets: impl IntoIterator<Item = &'a str>,
        priority: TamePriority,
        cpu_cap_pct: Option<u8>,
    ) -> Self {
        let target_exes = targets
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let never_touch_exes = NEVER_TOUCH_EXES
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        Self {
            target_exes,
            never_touch_exes,
            self_pid: std::process::id(),
            priority,
            cpu_cap_pct,
        }
    }

    #[inline]
    pub fn is_system_or_self_pid(&self, pid: u32) -> bool {
        pid == 0 || pid == 4 || pid == self.self_pid
    }

    #[inline]
    pub fn is_hard_blocked_exe(&self, exe_name: &str) -> bool {
        self.never_touch_exes
            .contains(&exe_name.to_ascii_lowercase())
    }

    #[inline]
    pub fn is_target_exe(&self, exe_name: &str) -> bool {
        let lower = exe_name.to_ascii_lowercase();
        !self.never_touch_exes.contains(&lower) && self.target_exes.contains(&lower)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    SystemOrSelfPid,
    HardBlockedExe,
    NotInTargetList,
    ProtectedPpl,
    AccessDenied,
    AlreadyTracked,
    ProcessExited,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TameRecord {
    pub pid: u32,
    pub exe_name: String,
    pub priority_applied: bool,
    pub eco_qos_applied: bool,
    pub io_priority_applied: bool,
    pub page_priority_applied: bool,
    pub cpu_cap_applied: bool,
    pub cpu_cap_pct: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TameOutcome {
    Tamed(TameRecord),
    Skipped {
        pid: u32,
        exe_name: Option<String>,
        reason: SkipReason,
    },
}

#[derive(Debug)]
struct TrackedProcess {
    handle: OwnedHandle,
    exe_name: String,
    original_priority: Option<PROCESS_CREATION_FLAGS>,
    original_io_priority: Option<IoPriorityHint>,
    original_page_priority: Option<MemoryPriority>,
    priority_modified: bool,
    eco_qos_modified: bool,
    io_modified: bool,
    page_modified: bool,
    cpu_cap_job: Option<CpuCapJob>,
}

impl TrackedProcess {
    fn restore(&mut self) {
        // Release JobObject CPU hard cap first so the process immediately uncaps.
        if let Some(job) = self.cpu_cap_job.as_mut() {
            job.release_cap();
        }
        self.cpu_cap_job = None;

        if self.eco_qos_modified {
            let _ = set_eco_qos(self.handle.raw(), false);
            self.eco_qos_modified = false;
        }
        if self.io_modified {
            if let Some(orig_io) = self.original_io_priority {
                let _ = set_process_io_priority(self.handle.raw(), orig_io);
            }
            self.io_modified = false;
        }
        if self.page_modified {
            if let Some(orig_page) = self.original_page_priority {
                let _ = set_process_page_priority(self.handle.raw(), orig_page);
            }
            self.page_modified = false;
        }
        if self.priority_modified {
            if let Some(orig_prio) = self.original_priority {
                // SAFETY: `self.handle` was opened with `PROCESS_SET_INFORMATION`.
                let _ = unsafe { SetPriorityClass(self.handle.raw(), orig_prio) };
            }
            self.priority_modified = false;
        }
    }

    fn is_alive(&self) -> bool {
        let mut exit_code: u32 = 0;
        // SAFETY: `self.handle` has `PROCESS_QUERY_LIMITED_INFORMATION`.
        unsafe { GetExitCodeProcess(self.handle.raw(), &mut exit_code) }
            .is_ok_and(|()| exit_code == STILL_ACTIVE.0 as u32)
    }
}

/// Tracks every tamed process and guarantees full priority, EcoQoS, I/O, Memory, and JobObject
/// restoration on `restore_all()` or `Drop`.
#[derive(Debug)]
pub struct GuardController {
    policy: GuardPolicy,
    tracked: FxHashMap<u32, TrackedProcess>,
}

impl Default for GuardController {
    fn default() -> Self {
        Self::new(GuardPolicy::default())
    }
}

impl GuardController {
    pub fn new(policy: GuardPolicy) -> Self {
        Self {
            policy,
            tracked: FxHashMap::default(),
        }
    }

    #[inline]
    pub fn policy(&self) -> &GuardPolicy {
        &self.policy
    }

    #[inline]
    pub fn tracked_count(&self) -> usize {
        self.tracked.len()
    }

    #[inline]
    pub fn is_tracked(&self, pid: u32) -> bool {
        self.tracked.contains_key(&pid)
    }

    /// Tames a specific PID.
    ///
    /// When `allow_non_default_target` is `false`, the process executable name must be in
    /// `policy.target_exes`. System PIDs, self, `NEVER_TOUCH_EXES` (including `MsMpEng.exe`),
    /// and any PPL-protected process are ALWAYS refused regardless of `allow_non_default_target`.
    pub fn tame_pid(
        &mut self,
        pid: u32,
        allow_non_default_target: bool,
    ) -> GuardResult<TameOutcome> {
        if self.policy.is_system_or_self_pid(pid) {
            return Ok(TameOutcome::Skipped {
                pid,
                exe_name: None,
                reason: SkipReason::SystemOrSelfPid,
            });
        }

        if self.tracked.contains_key(&pid) {
            let exe_name = self.tracked.get(&pid).map(|t| t.exe_name.clone());
            return Ok(TameOutcome::Skipped {
                pid,
                exe_name,
                reason: SkipReason::AlreadyTracked,
            });
        }

        // Open with quota + terminate when CPU cap is requested so `AssignProcessToJobObject`
        // succeeds; fall back to standard priority/info rights if quota access is denied.
        let want_job_cap = self.policy.cpu_cap_pct.is_some();
        let (handle, has_job_rights) = match open_process_for_tame(pid, want_job_cap) {
            Some(pair) => pair,
            None => {
                return Ok(TameOutcome::Skipped {
                    pid,
                    exe_name: query_process_basename(pid),
                    reason: SkipReason::AccessDenied,
                });
            }
        };

        let exe_name = match query_handle_basename(handle.raw()) {
            Some(name) => name,
            None => {
                return Ok(TameOutcome::Skipped {
                    pid,
                    exe_name: None,
                    reason: SkipReason::ProcessExited,
                });
            }
        };

        if self.policy.is_hard_blocked_exe(&exe_name) {
            return Ok(TameOutcome::Skipped {
                pid,
                exe_name: Some(exe_name),
                reason: SkipReason::HardBlockedExe,
            });
        }

        if !allow_non_default_target && !self.policy.is_target_exe(&exe_name) {
            return Ok(TameOutcome::Skipped {
                pid,
                exe_name: Some(exe_name),
                reason: SkipReason::NotInTargetList,
            });
        }

        // Mandatory PPL check: fail closed if protected or unverifiable.
        match is_process_protected_ppl(handle.raw()) {
            Ok(true) => {
                return Ok(TameOutcome::Skipped {
                    pid,
                    exe_name: Some(exe_name),
                    reason: SkipReason::ProtectedPpl,
                });
            }
            Err(_) => {
                return Ok(TameOutcome::Skipped {
                    pid,
                    exe_name: Some(exe_name),
                    reason: SkipReason::AccessDenied,
                });
            }
            Ok(false) => {}
        }

        // Capture original states before modifying anything.
        // SAFETY: `handle` has `PROCESS_QUERY_LIMITED_INFORMATION`.
        let orig_prio_raw = unsafe { GetPriorityClass(handle.raw()) };
        let original_priority = (orig_prio_raw != 0).then_some(PROCESS_CREATION_FLAGS(orig_prio_raw));
        let original_io_priority = get_process_io_priority(handle.raw()).ok();
        let original_page_priority = get_process_page_priority(handle.raw()).ok();

        // 1. CPU Priority Class
        let target_prio = self.policy.priority.to_win32();
        let priority_modified = if original_priority != Some(target_prio) {
            // SAFETY: `handle` has `PROCESS_SET_INFORMATION`.
            unsafe { SetPriorityClass(handle.raw(), target_prio) }.is_ok()
        } else {
            false
        };

        // 2. EcoQoS Power Throttling
        let eco_qos_modified = set_eco_qos(handle.raw(), true).is_ok();

        // 3. I/O Priority -> VeryLow
        let io_modified = if original_io_priority != Some(IoPriorityHint::VeryLow) {
            set_process_io_priority(handle.raw(), IoPriorityHint::VeryLow).is_ok()
        } else {
            false
        };

        // 4. Memory/Page Priority -> VeryLow
        let page_modified = if original_page_priority != Some(MemoryPriority::VeryLow) {
            set_process_page_priority(handle.raw(), MemoryPriority::VeryLow).is_ok()
        } else {
            false
        };

        // 5. Optional JobObject CPU hard cap
        let mut cpu_cap_job = None;
        let mut cpu_cap_applied = false;
        if let Some(cap_pct) = self.policy.cpu_cap_pct {
            if has_job_rights {
                if let Ok(job) = CpuCapJob::new(cap_pct) {
                    if job.assign_process(handle.raw()).unwrap_or(false) {
                        cpu_cap_applied = true;
                        cpu_cap_job = Some(job);
                    }
                }
            }
        }

        let record = TameRecord {
            pid,
            exe_name: exe_name.clone(),
            priority_applied: priority_modified,
            eco_qos_applied: eco_qos_modified,
            io_priority_applied: io_modified,
            page_priority_applied: page_modified,
            cpu_cap_applied,
            cpu_cap_pct: cpu_cap_applied.then_some(self.policy.cpu_cap_pct).flatten(),
        };

        self.tracked.insert(
            pid,
            TrackedProcess {
                handle,
                exe_name,
                original_priority,
                original_io_priority,
                original_page_priority,
                priority_modified,
                eco_qos_modified,
                io_modified,
                page_modified,
                cpu_cap_job,
            },
        );

        Ok(TameOutcome::Tamed(record))
    }

    /// Scans all running processes via ToolHelp and tames every process matching `self.policy`.
    pub fn tame_matching_processes(&mut self) -> GuardResult<Vec<TameRecord>> {
        let entries = snapshot_processes()?;
        let mut tamed = Vec::new();
        for proc_entry in entries {
            if self.policy.is_system_or_self_pid(proc_entry.pid)
                || !self.policy.is_target_exe(&proc_entry.exe_name)
                || self.tracked.contains_key(&proc_entry.pid)
            {
                continue;
            }
            if let Ok(TameOutcome::Tamed(record)) = self.tame_pid(proc_entry.pid, false) {
                tamed.push(record);
            }
        }
        Ok(tamed)
    }

    /// Restores a single tracked PID back to its original priorities and removes it from tracking.
    pub fn restore_pid(&mut self, pid: u32) -> bool {
        if let Some(mut entry) = self.tracked.remove(&pid) {
            entry.restore();
            true
        } else {
            false
        }
    }

    /// Restores ALL tracked processes cleanly and clears the internal map.
    pub fn restore_all(&mut self) -> usize {
        let count = self.tracked.len();
        for (_, mut entry) in self.tracked.drain() {
            entry.restore();
        }
        count
    }

    /// Drops handles for any tracked processes that have already terminated.
    pub fn prune_exited(&mut self) -> usize {
        let before = self.tracked.len();
        self.tracked.retain(|_, entry| entry.is_alive());
        before.saturating_sub(self.tracked.len())
    }
}

impl Drop for GuardController {
    fn drop(&mut self) {
        self.restore_all();
    }
}

fn open_process_for_tame(pid: u32, want_job_rights: bool) -> Option<(OwnedHandle, bool)> {
    if want_job_rights {
        let full_rights = PROCESS_SET_INFORMATION
            | PROCESS_QUERY_LIMITED_INFORMATION
            | PROCESS_SET_QUOTA
            | PROCESS_TERMINATE;
        // SAFETY: `OpenProcess` with explicit access mask returns a kernel handle or error.
        if let Ok(raw) = unsafe { OpenProcess(full_rights, false, pid) } {
            if let Ok(handle) = wrap_owned_handle(raw, "OpenProcess(tame+job)") {
                return Some((handle, true));
            }
        }
    }

    let base_rights = PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;
    // SAFETY: `OpenProcess` with explicit access mask returns a kernel handle or error.
    let raw = unsafe { OpenProcess(base_rights, false, pid) }.ok()?;
    let handle = wrap_owned_handle(raw, "OpenProcess(tame)").ok()?;
    Some((handle, false))
}

/// Process creation/termination event emitted by [`ProcessLifecycleWatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessEvent {
    Started(u32),
    Stopped(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatcherBackend {
    EtwKernelProcess,
    ToolHelpPolling,
}

/// Real-time process watcher backed by ETW `Microsoft-Windows-Kernel-Process` when elevated,
/// falling back seamlessly to ToolHelp delta polling on `ERROR_ACCESS_DENIED`.
pub struct ProcessLifecycleWatcher {
    backend: WatcherBackend,
    rx: mpsc::Receiver<ProcessEvent>,
    stop_flag: Arc<AtomicBool>,
    etw_session: Option<EtwSessionStopper>,
    worker: Option<JoinHandle<()>>,
}

struct EtwSessionStopper {
    session_handle: CONTROLTRACE_HANDLE,
    session_name_wide: Vec<u16>,
    session_guid: GUID,
}

struct EtwCallbackContext {
    tx: mpsc::Sender<ProcessEvent>,
}

/// Builds a properly 8-byte-aligned `EVENT_TRACE_PROPERTIES` buffer with trailing session name.
fn build_etw_properties_buffer(session_name_wide: &[u16], session_guid: GUID) -> Vec<u64> {
    let props_size = size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = std::mem::size_of_val(session_name_wide);
    let total_bytes = props_size + name_bytes + 64;
    let num_u64 = total_bytes.div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; num_u64];

    let byte_len = (buf.len() * size_of::<u64>()) as u32;
    let props_ptr = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // SAFETY: `buf` is 8-byte aligned and sized strictly larger than `EVENT_TRACE_PROPERTIES`
    // plus `session_name_wide`.
    unsafe {
        let props = &mut *props_ptr;
        props.Wnode.BufferSize = byte_len;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 1; // QPC timestamps
        props.Wnode.Guid = session_guid;
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.BufferSize = 64;
        props.MinimumBuffers = 2;
        props.MaximumBuffers = 16;
        props.FlushTimer = 1;
        props.LoggerNameOffset = props_size as u32;

        let name_dst = buf.as_mut_ptr().cast::<u8>().add(props_size).cast::<u16>();
        ptr::copy_nonoverlapping(
            session_name_wide.as_ptr(),
            name_dst,
            session_name_wide.len(),
        );
    }

    buf
}

/// ETW event record callback invoked sequentially on the `ProcessTrace` worker thread.
unsafe extern "system" fn etw_event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: ETW passes a valid non-null `EVENT_RECORD` pointer for the duration of the callback.
    let rec = unsafe { &*record };
    if rec.EventHeader.ProviderId != KERNEL_PROCESS_PROVIDER_GUID {
        return;
    }
    let event_id = rec.EventHeader.EventDescriptor.Id;
    if event_id != KERNEL_PROCESS_EVENT_START && event_id != KERNEL_PROCESS_EVENT_STOP {
        return;
    }
    if rec.UserContext.is_null() {
        return;
    }

    // For `Microsoft-Windows-Kernel-Process` ProcessStart (1) and ProcessStop (2), the first
    // 4 bytes of `UserData` contain the target `ProcessID: u32`.
    let pid = if !rec.UserData.is_null() && rec.UserDataLength >= 4 {
        // SAFETY: `UserData` is non-null and has at least 4 readable bytes.
        let bytes = unsafe { std::slice::from_raw_parts(rec.UserData.cast::<u8>(), 4) };
        u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        rec.EventHeader.ProcessId
    };

    if pid == 0 {
        return;
    }

    // SAFETY: `UserContext` points to a live `EtwCallbackContext` owned by the `ProcessTrace`
    // worker thread until `ProcessTrace` returns.
    let ctx = unsafe { &*rec.UserContext.cast::<EtwCallbackContext>() };
    let ev = if event_id == KERNEL_PROCESS_EVENT_START {
        ProcessEvent::Started(pid)
    } else {
        ProcessEvent::Stopped(pid)
    };
    let _ = ctx.tx.send(ev);
}

impl ProcessLifecycleWatcher {
    /// Starts the real-time ETW watcher when privileged, or falls back to ToolHelp delta polling.
    pub fn start(fallback_poll_interval: Duration) -> GuardResult<Self> {
        let (tx, rx) = mpsc::channel();
        let stop_flag = Arc::new(AtomicBool::new(false));

        if let Some((stopper, worker)) = try_start_etw_watcher(tx.clone()) {
            return Ok(Self {
                backend: WatcherBackend::EtwKernelProcess,
                rx,
                stop_flag,
                etw_session: Some(stopper),
                worker: Some(worker),
            });
        }

        // Graceful non-elevated fallback: ToolHelp delta scanner.
        let worker_stop = Arc::clone(&stop_flag);
        let interval = fallback_poll_interval.max(Duration::from_millis(100));
        let worker = thread::Builder::new()
            .name("win-guard-toolhelp-poll".to_string())
            .spawn(move || {
                let mut known_pids: FxHashSet<u32> = snapshot_processes()
                    .map(|list| list.into_iter().map(|p| p.pid).collect())
                    .unwrap_or_default();

                while !worker_stop.load(Ordering::Relaxed) {
                    thread::sleep(interval);
                    if worker_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(entries) = snapshot_processes() else {
                        continue;
                    };
                    let current: FxHashSet<u32> = entries.into_iter().map(|p| p.pid).collect();

                    for &pid in current.difference(&known_pids) {
                        if tx.send(ProcessEvent::Started(pid)).is_err() {
                            return;
                        }
                    }
                    for &pid in known_pids.difference(&current) {
                        if tx.send(ProcessEvent::Stopped(pid)).is_err() {
                            return;
                        }
                    }
                    known_pids = current;
                }
            })?;

        Ok(Self {
            backend: WatcherBackend::ToolHelpPolling,
            rx,
            stop_flag,
            etw_session: None,
            worker: Some(worker),
        })
    }

    #[inline]
    pub const fn backend(&self) -> WatcherBackend {
        self.backend
    }

    #[inline]
    pub fn receiver(&self) -> &mpsc::Receiver<ProcessEvent> {
        &self.rx
    }
}

impl Drop for ProcessLifecycleWatcher {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);

        if let Some(stopper) = self.etw_session.take() {
            let mut props_buf =
                build_etw_properties_buffer(&stopper.session_name_wide, stopper.session_guid);
            // SAFETY: Stopping the active ETW session causes `ProcessTrace` on the worker thread
            // to unwind and exit cleanly.
            let _ = unsafe {
                ControlTraceW(
                    stopper.session_handle,
                    PCWSTR::null(),
                    props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                    EVENT_TRACE_CONTROL_STOP,
                )
            };
        }

        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn try_start_etw_watcher(
    tx: mpsc::Sender<ProcessEvent>,
) -> Option<(EtwSessionStopper, JoinHandle<()>)> {
    let pid = std::process::id();
    let session_name = format!("BetterW10-WinGuard-{pid}");
    let session_name_wide = to_wide_null(&session_name);
    let session_guid = GUID::from_values(
        0x7b4c_9f12 ^ pid,
        0x4a1d,
        0x4d8e,
        [0x91, 0x3b, 0x5c, 0x22, 0xe8, 0x10, 0x44, 0xa9],
    );

    let mut props_buf = build_etw_properties_buffer(&session_name_wide, session_guid);
    let mut session_handle = CONTROLTRACE_HANDLE::default();

    // SAFETY: `props_buf` is aligned and initialized for `StartTraceW`.
    let mut status = unsafe {
        StartTraceW(
            &mut session_handle,
            PCWSTR(session_name_wide.as_ptr()),
            props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
        )
    };

    if status == ERROR_ALREADY_EXISTS {
        let mut stop_buf = build_etw_properties_buffer(&session_name_wide, session_guid);
        // SAFETY: Stop any stale session with the same name before starting fresh.
        let _ = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                PCWSTR(session_name_wide.as_ptr()),
                stop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        props_buf = build_etw_properties_buffer(&session_name_wide, session_guid);
        // SAFETY: Retry `StartTraceW` with fresh aligned properties buffer.
        status = unsafe {
            StartTraceW(
                &mut session_handle,
                PCWSTR(session_name_wide.as_ptr()),
                props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            )
        };
    }

    if status != ERROR_SUCCESS {
        // Non-elevated runs return `ERROR_ACCESS_DENIED` here and fall back cleanly.
        return None;
    }

    // SAFETY: `session_handle` was opened by `StartTraceW`; enable kernel process provider.
    let enable_status: WIN32_ERROR = unsafe {
        EnableTraceEx2(
            session_handle,
            &KERNEL_PROCESS_PROVIDER_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            WINEVENT_KEYWORD_PROCESS,
            0,
            0,
            None,
        )
    };
    if enable_status != ERROR_SUCCESS {
        let mut stop_buf = build_etw_properties_buffer(&session_name_wide, session_guid);
        // SAFETY: Clean up the started session on provider enable failure.
        let _ = unsafe {
            ControlTraceW(
                session_handle,
                PCWSTR::null(),
                stop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        return None;
    }

    let ctx_ptr = Box::into_raw(Box::new(EtwCallbackContext { tx }));
    let mut logger_name_buf = session_name_wide.clone();

    // SAFETY: `EVENT_TRACE_LOGFILEW` is a C struct where zero-initialization is valid.
    let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
    logfile.LoggerName = PWSTR(logger_name_buf.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);
    logfile.Context = ctx_ptr.cast::<c_void>();

    // SAFETY: `logfile` references valid `logger_name_buf` and `ctx_ptr` during `OpenTraceW`.
    let consumer_handle: PROCESSTRACE_HANDLE = unsafe { OpenTraceW(&mut logfile) };
    if consumer_handle.Value == u64::MAX {
        // SAFETY: `OpenTraceW` failed, so reclaim `ctx_ptr` immediately.
        let _ = unsafe { Box::from_raw(ctx_ptr) };
        let mut stop_buf = build_etw_properties_buffer(&session_name_wide, session_guid);
        // SAFETY: Stop the session since no consumer attached.
        let _ = unsafe {
            ControlTraceW(
                session_handle,
                PCWSTR::null(),
                stop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        return None;
    }

    let ctx_addr = ctx_ptr as usize;
    let worker = thread::Builder::new()
        .name("win-guard-etw-consumer".to_string())
        .spawn(move || {
            let handles = [consumer_handle];
            // SAFETY: `consumer_handle` is a valid ETW trace handle; blocks until session stops.
            let _ = unsafe { ProcessTrace(&handles, None, None) };
            // SAFETY: `ProcessTrace` has exited; close the consumer handle before freeing context.
            let _ = unsafe { CloseTrace(consumer_handle) };
            // SAFETY: No more callbacks can fire after `ProcessTrace` returns and handle closes.
            let _ = unsafe { Box::from_raw(ctx_addr as *mut EtwCallbackContext) };
        })
        .ok()?;

    let stopper = EtwSessionStopper {
        session_handle,
        session_name_wide,
        session_guid,
    };
    Some((stopper, worker))
}

/// Detected maintenance process entry reported by `status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedMaintenanceProcess {
    pub pid: u32,
    pub exe_name: String,
    pub is_ppl: Option<bool>,
    pub priority_class: Option<String>,
    pub io_priority: Option<String>,
    pub page_priority: Option<String>,
    pub eligible_for_tame: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardStatusReport {
    pub user_activity: UserActivitySnapshot,
    pub detected_maintenance: Vec<DetectedMaintenanceProcess>,
    pub total_running_processes: usize,
}

/// Collects live user activity + detected maintenance hog processes and their PPL status.
pub fn collect_status() -> GuardResult<GuardStatusReport> {
    let user_activity = query_user_activity()?;
    let entries = snapshot_processes()?;
    let total_running_processes = entries.len();
    let policy = GuardPolicy::default();

    let mut detected_maintenance = Vec::new();
    for entry in entries {
        if !policy.is_target_exe(&entry.exe_name) {
            continue;
        }
        // SAFETY: Read-only query handle.
        let handle_opt = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, entry.pid) }
            .ok()
            .and_then(|raw| wrap_owned_handle(raw, "OpenProcess(status)").ok());

        let (is_ppl, priority_class, io_priority, page_priority) = match handle_opt {
            Some(handle) => {
                let ppl = is_process_protected_ppl(handle.raw()).ok();
                // SAFETY: `handle` has `PROCESS_QUERY_LIMITED_INFORMATION`.
                let prio_raw = unsafe { GetPriorityClass(handle.raw()) };
                let prio = (prio_raw != 0).then(|| priority_class_name(prio_raw).to_string());
                let io = get_process_io_priority(handle.raw())
                    .ok()
                    .map(|v| format!("{v:?}"));
                let page = get_process_page_priority(handle.raw())
                    .ok()
                    .map(|v| format!("{v:?}"));
                (ppl, prio, io, page)
            }
            None => (None, None, None, None),
        };

        let eligible_for_tame = matches!(is_ppl, Some(false));
        detected_maintenance.push(DetectedMaintenanceProcess {
            pid: entry.pid,
            exe_name: entry.exe_name,
            is_ppl,
            priority_class,
            io_priority,
            page_priority,
            eligible_for_tame,
        });
    }

    Ok(GuardStatusReport {
        user_activity,
        detected_maintenance,
        total_running_processes,
    })
}

/// Installs the Win32 console control handler so Ctrl+C / Close triggers clean restoration.
pub fn install_ctrl_handler() -> GuardResult<()> {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    // SAFETY: `console_ctrl_handler` matches the Win32 `PHANDLER_ROUTINE` ABI.
    unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) }?;
    Ok(())
}

/// Returns `true` if a shutdown signal has been received.
#[inline]
pub fn stop_requested() -> bool {
    STOP_REQUESTED.load(Ordering::SeqCst)
}

/// Requests shutdown programmatically (useful for tests or embedded integrations).
#[inline]
pub fn request_stop() {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT
        | CTRL_SHUTDOWN_EVENT => {
            STOP_REQUESTED.store(true, Ordering::SeqCst);
            BOOL(1)
        }
        _ => BOOL(0),
    }
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub idle_restore_secs: u64,
    pub cpu_cap_pct: Option<u8>,
    pub priority: TamePriority,
    pub duration_secs: Option<u64>,
    pub poll_interval_ms: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            idle_restore_secs: 180,
            cpu_cap_pct: Some(20),
            priority: TamePriority::BelowNormal,
            duration_secs: None,
            poll_interval_ms: 500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonSummary {
    pub backend: WatcherBackend,
    pub elapsed_ms: u64,
    pub total_tamed_events: u64,
    pub idle_restores: u64,
    pub final_restored_pids: usize,
}

/// Runs the real-time maintenance taming daemon until Ctrl+C or `duration_secs` elapses.
pub fn run_daemon(config: &DaemonConfig) -> GuardResult<DaemonSummary> {
    install_ctrl_handler()?;

    let policy = GuardPolicy::new(
        DEFAULT_THROTTLED_EXES.iter().copied(),
        config.priority,
        config.cpu_cap_pct,
    );
    let mut controller = GuardController::new(policy);
    let watcher = ProcessLifecycleWatcher::start(Duration::from_millis(config.poll_interval_ms))?;
    let backend = watcher.backend();

    let started = Instant::now();
    let deadline = config.duration_secs.map(|s| started + Duration::from_secs(s));
    let mut total_tamed_events: u64 = 0;
    let mut idle_restores: u64 = 0;
    let mut taming_active = false;

    let initial_activity = query_user_activity()?;
    if initial_activity.should_tame(config.idle_restore_secs) {
        taming_active = true;
        let records = controller.tame_matching_processes()?;
        total_tamed_events += records.len() as u64;
    }

    let rescan_interval = if matches!(backend, WatcherBackend::EtwKernelProcess) {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(10)
    };
    let mut last_activity_check = Instant::now();
    let mut last_rescan = Instant::now();
    let mut last_prune = Instant::now();

    while !stop_requested() {
        if let Some(end) = deadline {
            if Instant::now() >= end {
                break;
            }
        }

        let recv_wait = match deadline {
            Some(end) => end
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(500)),
            None => Duration::from_millis(500),
        };

        // Wait up to 500ms for a real-time process event from ETW or ToolHelp watcher.
        match watcher.receiver().recv_timeout(recv_wait) {
            Ok(ProcessEvent::Started(pid)) => {
                if taming_active {
                    if let Ok(TameOutcome::Tamed(_)) = controller.tame_pid(pid, false) {
                        total_tamed_events += 1;
                    }
                }
            }
            Ok(ProcessEvent::Stopped(pid)) => {
                let _ = controller.restore_pid(pid);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        // Periodically evaluate user activity & fullscreen focus state.
        if last_activity_check.elapsed() >= Duration::from_secs(2) {
            last_activity_check = Instant::now();
            if let Ok(activity) = query_user_activity() {
                let want_tame = activity.should_tame(config.idle_restore_secs);
                if want_tame && !taming_active {
                    taming_active = true;
                    if let Ok(records) = controller.tame_matching_processes() {
                        total_tamed_events += records.len() as u64;
                    }
                } else if !want_tame && taming_active {
                    taming_active = false;
                    let restored = controller.restore_all();
                    if restored > 0 {
                        idle_restores += 1;
                    }
                }
            }
        }

        if last_rescan.elapsed() >= rescan_interval {
            last_rescan = Instant::now();
            if taming_active {
                if let Ok(records) = controller.tame_matching_processes() {
                    total_tamed_events += records.len() as u64;
                }
            }
        }

        if last_prune.elapsed() >= Duration::from_secs(10) {
            last_prune = Instant::now();
            if controller.tracked_count() > 0 {
                let _ = controller.prune_exited();
            }
        }
    }

    let final_restored_pids = controller.restore_all();
    Ok(DaemonSummary {
        backend,
        elapsed_ms: started.elapsed().as_millis() as u64,
        total_tamed_events,
        idle_restores,
        final_restored_pids,
    })
}

/// Result of `bench` comparing normal vs tamed priority/EcoQoS/IO/Page/JobCap application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub duration_ms: u64,
    pub cpu_cap_pct: u8,
    pub tame_apply_us: u64,
    pub restore_us: u64,
    pub priority_verified: bool,
    pub io_priority_verified: bool,
    pub page_priority_verified: bool,
    pub cpu_cap_applied: bool,
    pub full_restore_verified: bool,
    pub normal_cpu_time_us: u64,
    pub tamed_cpu_time_us: u64,
}

struct ChildCleanupGuard(std::process::Child);

impl Drop for ChildCleanupGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn filetime_to_us(ft: FILETIME) -> u64 {
    let ticks_100ns = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    ticks_100ns / 10
}

fn query_process_cpu_us(handle: HANDLE) -> u64 {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` has `PROCESS_QUERY_LIMITED_INFORMATION` and output pointers are valid.
    if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }.is_ok()
    {
        filetime_to_us(kernel).saturating_add(filetime_to_us(user))
    } else {
        0
    }
}

/// Runs a safe, self-contained benchmark on a harmless child process verifying priority,
/// EcoQoS, I/O priority, Page priority, JobObject CPU cap, and clean restoration.
pub fn run_bench(duration_ms: u64, cpu_cap_pct: u8) -> GuardResult<BenchReport> {
    let duration_ms = duration_ms.clamp(100, 10_000);
    let cpu_cap_pct = cpu_cap_pct.clamp(5, 100);

    // Spawn a harmless CPU-light child (`cmd.exe` busy-loop) that `ChildCleanupGuard` always kills.
    let child = std::process::Command::new("cmd.exe")
        .args(["/C", "for /L %i in (1,1,5000000) do @set /a x=1+1 >nul"])
        .creation_flags(NORMAL_PRIORITY_CLASS.0)
        .spawn()?;
    let child_guard = ChildCleanupGuard(child);
    let pid = child_guard.0.id();

    // Normalize inherited I/O and page priorities in case the parent runner is throttled.
    if let Some((h, _)) = open_process_for_tame(pid, false) {
        let _ = set_process_io_priority(h.raw(), IoPriorityHint::Normal);
        let _ = set_process_page_priority(h.raw(), MemoryPriority::Normal);
    }

    // Give the child a brief moment to initialize before sampling.
    thread::sleep(Duration::from_millis(50));

    // SAFETY: Read-only handle to observe before/during/after states independently.
    let raw_obs = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }?;
    let obs = wrap_owned_handle(raw_obs, "OpenProcess(bench_obs)")?;

    // SAFETY: `obs` has `PROCESS_QUERY_LIMITED_INFORMATION`.
    let orig_prio = unsafe { GetPriorityClass(obs.raw()) };
    let orig_io = get_process_io_priority(obs.raw()).ok();
    let orig_page = get_process_page_priority(obs.raw()).ok();

    // Phase 1: measure baseline CPU time consumed while untamed.
    let half = Duration::from_millis(duration_ms / 2);
    let cpu_start_normal = query_process_cpu_us(obs.raw());
    thread::sleep(half);
    let normal_cpu_time_us = query_process_cpu_us(obs.raw()).saturating_sub(cpu_start_normal);

    // Phase 2: apply full `GuardController` tame (Priority + EcoQoS + IO + Page + Job CPU cap).
    let policy = GuardPolicy::new(
        std::iter::empty::<&str>(),
        TamePriority::BelowNormal,
        Some(cpu_cap_pct),
    );
    let mut controller = GuardController::new(policy);

    let apply_t0 = Instant::now();
    let outcome = controller.tame_pid(pid, true)?;
    let tame_apply_us = apply_t0.elapsed().as_micros() as u64;

    let cpu_cap_applied = matches!(
        outcome,
        TameOutcome::Tamed(TameRecord {
            cpu_cap_applied: true,
            ..
        })
    );

    // SAFETY: `obs` has `PROCESS_QUERY_LIMITED_INFORMATION`.
    let tamed_prio = unsafe { GetPriorityClass(obs.raw()) };
    let tamed_io = get_process_io_priority(obs.raw()).ok();
    let tamed_page = get_process_page_priority(obs.raw()).ok();

    let priority_verified = tamed_prio == BELOW_NORMAL_PRIORITY_CLASS.0;
    let io_priority_verified = tamed_io == Some(IoPriorityHint::VeryLow);
    let page_priority_verified = tamed_page == Some(MemoryPriority::VeryLow);

    let cpu_start_tamed = query_process_cpu_us(obs.raw());
    thread::sleep(half);
    let tamed_cpu_time_us = query_process_cpu_us(obs.raw()).saturating_sub(cpu_start_tamed);

    // Phase 3: restore and verify every setting returned to its original state.
    let restore_t0 = Instant::now();
    let _ = controller.restore_all();
    let restore_us = restore_t0.elapsed().as_micros() as u64;

    // SAFETY: `obs` has `PROCESS_QUERY_LIMITED_INFORMATION`.
    let restored_prio = unsafe { GetPriorityClass(obs.raw()) };
    let restored_io = get_process_io_priority(obs.raw()).ok();
    let restored_page = get_process_page_priority(obs.raw()).ok();

    let full_restore_verified =
        restored_prio == orig_prio && restored_io == orig_io && restored_page == orig_page;

    Ok(BenchReport {
        duration_ms,
        cpu_cap_pct,
        tame_apply_us,
        restore_us,
        priority_verified,
        io_priority_verified,
        page_priority_verified,
        cpu_cap_applied,
        full_restore_verified,
        normal_cpu_time_us,
        tamed_cpu_time_us,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn spawn_harmless_sleep_child() -> ChildCleanupGuard {
        let child = Command::new("cmd.exe")
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .creation_flags(NORMAL_PRIORITY_CLASS.0)
            .spawn()
            .expect("spawn harmless cmd ping child");
        if let Some((h, _)) = open_process_for_tame(child.id(), false) {
            let _ = set_process_io_priority(h.raw(), IoPriorityHint::Normal);
            let _ = set_process_page_priority(h.raw(), MemoryPriority::Normal);
        }
        thread::sleep(Duration::from_millis(80));
        ChildCleanupGuard(child)
    }

    #[test]
    fn policy_hard_blocks_defender_os_and_self() {
        let policy = GuardPolicy::default();
        assert!(policy.is_system_or_self_pid(0));
        assert!(policy.is_system_or_self_pid(4));
        assert!(policy.is_system_or_self_pid(std::process::id()));

        assert!(policy.is_hard_blocked_exe("MsMpEng.exe"));
        assert!(policy.is_hard_blocked_exe("msmpeng.exe"));
        assert!(policy.is_hard_blocked_exe("csrss.exe"));
        assert!(policy.is_hard_blocked_exe("lsass.exe"));
        assert!(policy.is_hard_blocked_exe("dwm.exe"));
        assert!(!policy.is_target_exe("MsMpEng.exe"));

        for exe in DEFAULT_THROTTLED_EXES {
            assert!(policy.is_target_exe(exe), "expected {exe} to be targeted");
        }
    }

    #[test]
    fn ppl_detection_and_skip_logic() {
        // Current process is never PPL-protected.
        // SAFETY: `OpenProcess` on self with limited query rights is safe.
        let raw_self = unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, std::process::id())
        }
        .expect("open self");
        let self_handle = wrap_owned_handle(raw_self, "self").expect("checked handle");
        let self_ppl = is_process_protected_ppl(self_handle.raw()).expect("query self PPL");
        assert!(!self_ppl, "test runner process must not be PPL");

        // `GuardController` must always skip self and PID 4 even with `allow_non_default_target`.
        let mut ctrl = GuardController::default();
        let self_outcome = ctrl
            .tame_pid(std::process::id(), true)
            .expect("tame self outcome");
        assert!(matches!(
            self_outcome,
            TameOutcome::Skipped {
                reason: SkipReason::SystemOrSelfPid,
                ..
            }
        ));

        let sys_outcome = ctrl.tame_pid(4, true).expect("tame pid 4 outcome");
        assert!(matches!(
            sys_outcome,
            TameOutcome::Skipped {
                reason: SkipReason::SystemOrSelfPid,
                ..
            }
        ));

        // If `MsMpEng.exe` or `csrss.exe` is running, verify `GuardController` refuses to touch it.
        let entries = snapshot_processes().expect("snapshot");
        for proc_entry in entries {
            let lower = proc_entry.exe_name.to_ascii_lowercase();
            if lower == "msmpeng.exe" || lower == "csrss.exe" || lower == "lsass.exe" {
                let outcome = ctrl
                    .tame_pid(proc_entry.pid, true)
                    .expect("tame protected outcome");
                assert!(
                    matches!(
                        outcome,
                        TameOutcome::Skipped {
                            reason: SkipReason::HardBlockedExe
                                | SkipReason::ProtectedPpl
                                | SkipReason::AccessDenied,
                            ..
                        }
                    ),
                    "protected process {} must be skipped, got {outcome:?}",
                    proc_entry.exe_name
                );
                assert!(!ctrl.is_tracked(proc_entry.pid));
            }
        }
    }

    #[test]
    fn job_object_cpu_cap_creation_assign_and_clean_release() {
        assert!(CpuCapJob::new(0).is_err());
        assert!(CpuCapJob::new(101).is_err());

        let child = spawn_harmless_sleep_child();
        let pid = child.0.id();

        let (proc_handle, has_job_rights) =
            open_process_for_tame(pid, true).expect("open harmless child");
        assert!(has_job_rights, "child process should allow quota rights");

        let mut job = CpuCapJob::new(15).expect("create 15% CPU cap job");
        assert_eq!(job.cap_pct(), 15);
        let assigned = job
            .assign_process(proc_handle.raw())
            .expect("assign child to job");
        assert!(assigned, "child process should assign to nested/new job");

        // Release CPU cap explicitly and drop job — child must remain alive.
        job.release_cap();
        drop(job);

        let mut exit_code: u32 = 0;
        // SAFETY: `proc_handle` has `PROCESS_QUERY_LIMITED_INFORMATION`.
        unsafe { GetExitCodeProcess(proc_handle.raw(), &mut exit_code) }.expect("query exit code");
        assert_eq!(
            exit_code, STILL_ACTIVE.0 as u32,
            "releasing and dropping CpuCapJob must not kill the child process"
        );
    }

    #[test]
    fn guard_controller_tames_and_restores_on_drop() {
        let child = spawn_harmless_sleep_child();
        let pid = child.0.id();

        // SAFETY: Read-only observer handle on the child process.
        let raw_obs = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .expect("open observer");
        let obs = wrap_owned_handle(raw_obs, "observer").expect("checked handle");

        // SAFETY: `obs` has `PROCESS_QUERY_LIMITED_INFORMATION`.
        let orig_prio = unsafe { GetPriorityClass(obs.raw()) };
        let orig_io = get_process_io_priority(obs.raw()).expect("get orig io prio");
        let orig_page = get_process_page_priority(obs.raw()).expect("get orig page prio");

        {
            let policy = GuardPolicy::new(
                std::iter::empty::<&str>(),
                TamePriority::BelowNormal,
                Some(20),
            );
            let mut ctrl = GuardController::new(policy);

            let outcome = ctrl.tame_pid(pid, true).expect("tame child");
            match outcome {
                TameOutcome::Tamed(rec) => {
                    assert_eq!(rec.pid, pid);
                    assert!(rec.priority_applied);
                    assert!(rec.io_priority_applied);
                    assert!(rec.page_priority_applied);
                    assert!(rec.cpu_cap_applied);
                }
                other => panic!("expected TameOutcome::Tamed, got {other:?}"),
            }
            assert_eq!(ctrl.tracked_count(), 1);

            // SAFETY: `obs` has `PROCESS_QUERY_LIMITED_INFORMATION`.
            let tamed_prio = unsafe { GetPriorityClass(obs.raw()) };
            assert_eq!(tamed_prio, BELOW_NORMAL_PRIORITY_CLASS.0);
            assert_eq!(
                get_process_io_priority(obs.raw()).expect("tamed io"),
                IoPriorityHint::VeryLow
            );
            assert_eq!(
                get_process_page_priority(obs.raw()).expect("tamed page"),
                MemoryPriority::VeryLow
            );
        } // `GuardController::drop` restores everything here.

        // SAFETY: `obs` has `PROCESS_QUERY_LIMITED_INFORMATION`.
        let restored_prio = unsafe { GetPriorityClass(obs.raw()) };
        assert_eq!(
            restored_prio, orig_prio,
            "priority class must restore on Drop"
        );
        assert_eq!(
            get_process_io_priority(obs.raw()).expect("restored io"),
            orig_io,
            "I/O priority must restore on Drop"
        );
        assert_eq!(
            get_process_page_priority(obs.raw()).expect("restored page"),
            orig_page,
            "page priority must restore on Drop"
        );
    }

    #[test]
    fn status_live_snapshot_sanity() {
        let report = collect_status().expect("collect_status");
        assert!(
            report.total_running_processes > 5,
            "expected live Windows process snapshot to contain running processes"
        );
        // Ensure serialization to JSON succeeds cleanly.
        let json = serde_json::to_string(&report).expect("serialize status report");
        assert!(json.contains("user_activity"));
        assert!(json.contains("detected_maintenance"));
    }
}
