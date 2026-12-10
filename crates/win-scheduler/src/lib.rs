#![cfg(windows)]

//! Safe, 100% reversible user-space Windows 10 Foreground/Game Responsiveness
//! & EcoQoS Power-Throttling engine.
//!
//! Provides:
//! - Dynamic `ntdll.dll` `NtSetTimerResolution` / `NtQueryTimerResolution` bindings
//!   with a process-wide ref-counted RAII [`TimerResolutionGuard`].
//! - Safe `SetProcessInformation(ProcessPowerThrottling)` (`PROCESS_POWER_THROTTLING_STATE`)
//!   and `SetPriorityClass` wrappers with [`ProcessThrottleGuard`] and [`EcoQosController`]
//!   that track and restore every modified PID on `Drop`/exit.
//! - Critical OS process safelist/blocklist (excluding PID 0, PID 4, self, and core OS binaries).
//! - `SetWinEventHook(EVENT_SYSTEM_FOREGROUND)` message-loop daemon with clean
//!   `SetConsoleCtrlHandler` shutdown.
//! - Timer wakeup jitter micro-benchmark (`bench`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{
    get_process_io_priority, get_process_page_priority, is_process_protected_ppl,
    set_process_io_priority, set_process_page_priority, to_wide_null, IoPriorityHint,
    MemoryPriority, OwnedHandle, WinError,
};
use windows::core::{PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{BOOL, HANDLE, HMODULE, HWND, LPARAM, WPARAM};
use windows::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT,
    CTRL_SHUTDOWN_EVENT,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::{
    GetCurrentThreadId, GetPriorityClass, OpenProcess, ProcessPowerThrottling,
    QueryFullProcessImageNameW, SetPriorityClass, SetProcessInformation,
    ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS,
    NORMAL_PRIORITY_CLASS, PROCESS_CREATION_FLAGS, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
};
use windows::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId,
    MsgWaitForMultipleObjectsEx, PeekMessageW, PostThreadMessageW, TranslateMessage,
    EVENT_SYSTEM_FOREGROUND, MSG, MWMO_INPUTAVAILABLE, PM_REMOVE, QS_ALLINPUT,
    WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS, WM_NULL, WM_QUIT,
};

/// 0.5 ms in 100-nanosecond NT timer resolution units.
pub const TIMER_RES_HALF_MS_100NS: u32 = 5_000;

/// Win32 ABI constants for `PROCESS_POWER_THROTTLING_STATE`.
pub const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
pub const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
pub const PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: u32 = 0x4;

/// Critical OS executables that must never be modified unless explicitly approved by the user.
pub const CRITICAL_OS_EXECUTABLES: &[&str] = &[
    "csrss.exe",
    "lsass.exe",
    "wininit.exe",
    "smss.exe",
    "services.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
];

/// Raw Win32 `IDLE_PRIORITY_CLASS` value (`0x0000_0040`).
const IDLE_PRIORITY_CLASS_RAW: u32 = 0x0000_0040;

/// Executables exempt from automatic background throttling (`--throttle-bg`) so interactive
/// browsers, IDEs, AI agents, developer runtimes, VPN/network daemons, VMs/containers, and
/// WinTurbo companion binaries are never starved or paged out.
pub const BACKGROUND_THROTTLE_EXEMPT_EXES: &[&str] = &[
    // WinTurbo suite
    "win-bg.exe",
    "win-guard.exe",
    "win-mem.exe",
    "win-ui-daemon.exe",
    "ntfs-index.exe",
    "win-scheduler.exe",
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
    "openconsole.exe",
    "windowsterminal.exe",
    "cargo.exe",
    "rustc.exe",
    "rust-analyzer.exe",
    "ollama.exe",
    "ollama app.exe",
    "lm studio.exe",
    // Networking, VPN, containers & virtualization
    "tailscaled.exe",
    "tailscale-ipn.exe",
    "docker.exe",
    "com.docker.service",
    "com.docker.backend.exe",
    "wsl.exe",
    "wslhost.exe",
    "vmmem",
    "vmmemwsl",
    "parsecd.exe",
];

/// Executable name prefixes exempt from automatic background throttling (covers helper/worker
/// binaries such as `docker*`, `com.docker.*`, `vmmem*`, `wsl*`, `tailscale*`, `ollama*`).
pub const BACKGROUND_THROTTLE_EXEMPT_PREFIXES: &[&str] = &[
    "docker",
    "com.docker.",
    "vmmem",
    "wsl",
    "tailscale",
    "ollama",
];

#[derive(Debug, Error)]
pub enum SchedulerError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("Win32 API error: {0}")]
    Windows(#[from] windows::core::Error),

    #[error("NT native call '{func}' failed with NTSTATUS 0x{status:08X}")]
    NtStatus { func: &'static str, status: u32 },

    #[error("Failed to resolve '{symbol}' from ntdll.dll")]
    SymbolMissing { symbol: &'static str },

    #[error("Refused to modify protected process pid={pid} ({name}): {reason}")]
    ProtectedProcess {
        pid: u32,
        name: String,
        reason: &'static str,
    },

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type SchedulerResult<T> = Result<T, SchedulerError>;

// ============================================================================
// Dynamic ntdll.dll FFI: NtSetTimerResolution / NtQueryTimerResolution
// ============================================================================

type NtSetTimerResolutionFn = unsafe extern "system" fn(
    desired_resolution: u32,
    set_resolution: u8,
    current_resolution: *mut u32,
) -> i32;

type NtQueryTimerResolutionFn = unsafe extern "system" fn(
    minimum_resolution: *mut u32,
    maximum_resolution: *mut u32,
    current_resolution: *mut u32,
) -> i32;

struct NtTimerApi {
    set_timer_resolution: NtSetTimerResolutionFn,
    query_timer_resolution: NtQueryTimerResolutionFn,
}

fn nt_timer_api() -> SchedulerResult<&'static NtTimerApi> {
    static API: OnceLock<Result<NtTimerApi, &'static str>> = OnceLock::new();
    let res = API.get_or_init(|| {
        let dll = to_wide_null("ntdll.dll");
        // SAFETY: `ntdll.dll` is permanently mapped in every Win32 process; `dll` is NUL-terminated.
        let hmod =
            unsafe { GetModuleHandleW(PCWSTR(dll.as_ptr())) }.map_err(|_| "ntdll.dll")?;

        // SAFETY: `hmod` is the permanently mapped `ntdll.dll` module; symbol name is a C string literal.
        let set_raw = unsafe {
            GetProcAddress(hmod, PCSTR(c"NtSetTimerResolution".as_ptr().cast::<u8>()))
        }
        .ok_or("NtSetTimerResolution")?;

        // SAFETY: `hmod` is valid; symbol name is a C string literal.
        let query_raw = unsafe {
            GetProcAddress(hmod, PCSTR(c"NtQueryTimerResolution".as_ptr().cast::<u8>()))
        }
        .ok_or("NtQueryTimerResolution")?;

        // SAFETY: Function signatures match Windows NT x64/x86 `NtSetTimerResolution` and
        // `NtQueryTimerResolution` (`extern "system"`).
        let (set_timer_resolution, query_timer_resolution) = unsafe {
            (
                std::mem::transmute::<unsafe extern "system" fn() -> isize, NtSetTimerResolutionFn>(
                    set_raw,
                ),
                std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    NtQueryTimerResolutionFn,
                >(query_raw),
            )
        };

        Ok(NtTimerApi {
            set_timer_resolution,
            query_timer_resolution,
        })
    });

    res.as_ref()
        .map_err(|&symbol| SchedulerError::SymbolMissing { symbol })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerResolutionInfo {
    /// Coarsest supported resolution in 100-ns units (e.g. 156_250 = 15.625 ms).
    pub minimum_100ns: u32,
    /// Finest supported resolution in 100-ns units (e.g. 5_000 = 0.5 ms).
    pub maximum_100ns: u32,
    /// Current system-wide timer resolution in 100-ns units.
    pub current_100ns: u32,
}

impl TimerResolutionInfo {
    #[inline]
    pub fn minimum_ms(self) -> f64 {
        f64::from(self.minimum_100ns) / 10_000.0
    }

    #[inline]
    pub fn maximum_ms(self) -> f64 {
        f64::from(self.maximum_100ns) / 10_000.0
    }

    #[inline]
    pub fn current_ms(self) -> f64 {
        f64::from(self.current_100ns) / 10_000.0
    }
}

/// Queries the hardware/OS minimum, maximum, and current NT timer resolution.
pub fn query_timer_resolution() -> SchedulerResult<TimerResolutionInfo> {
    let api = nt_timer_api()?;
    let (mut min_res, mut max_res, mut cur_res) = (0u32, 0u32, 0u32);
    // SAFETY: All three out-pointers point to valid stack `u32` variables.
    let status = unsafe { (api.query_timer_resolution)(&mut min_res, &mut max_res, &mut cur_res) };
    if status < 0 {
        return Err(SchedulerError::NtStatus {
            func: "NtQueryTimerResolution",
            status: status as u32,
        });
    }
    Ok(TimerResolutionInfo {
        minimum_100ns: min_res,
        maximum_100ns: max_res,
        current_100ns: cur_res,
    })
}

/// Process-wide tracker because NT keeps a single timer-resolution slot per EPROCESS:
/// calling `NtSetTimerResolution(_, FALSE, _)` clears the process's request immediately.
struct ActiveTimerState {
    active_requests: Vec<u32>,
    applied_100ns: Option<u32>,
}

static TIMER_STATE: OnceLock<Mutex<ActiveTimerState>> = OnceLock::new();

fn timer_state() -> &'static Mutex<ActiveTimerState> {
    TIMER_STATE.get_or_init(|| {
        Mutex::new(ActiveTimerState {
            active_requests: Vec::new(),
            applied_100ns: None,
        })
    })
}

/// Returns the timer resolution currently requested by this process (if any guard is active).
pub fn active_process_timer_request_100ns() -> Option<u32> {
    let guard = timer_state().lock().unwrap_or_else(|e| e.into_inner());
    guard.applied_100ns
}

/// Safe RAII guard requesting high-resolution system timer (e.g., 5000 = 0.5 ms).
/// Automatically restores/cancels the process timer request (`set_resolution = 0`) on `Drop`.
#[derive(Debug)]
pub struct TimerResolutionGuard {
    requested_100ns: u32,
    effective_100ns: u32,
    released: bool,
}

impl TimerResolutionGuard {
    /// Acquires the requested timer resolution (clamped to hardware `[maximum_100ns..=minimum_100ns]`).
    pub fn acquire(desired_100ns: u32) -> SchedulerResult<Self> {
        let api = nt_timer_api()?;
        let info = query_timer_resolution()?;
        // NT naming note: `maximum_100ns` is the smallest (finest) numeric value.
        let low = info.maximum_100ns.min(info.minimum_100ns);
        let high = info.maximum_100ns.max(info.minimum_100ns);
        let clamped = desired_100ns.clamp(low, high);

        let mut guard = timer_state().lock().unwrap_or_else(|e| e.into_inner());
        let finest_needed = guard
            .active_requests
            .iter()
            .copied()
            .chain(std::iter::once(clamped))
            .min()
            .unwrap_or(clamped);

        let mut current = info.current_100ns;
        if guard.applied_100ns != Some(finest_needed) {
            // SAFETY: `current` is a valid writable `u32`; `set_resolution = 1` activates the request.
            let status = unsafe { (api.set_timer_resolution)(finest_needed, 1, &mut current) };
            if status < 0 {
                return Err(SchedulerError::NtStatus {
                    func: "NtSetTimerResolution(TRUE)",
                    status: status as u32,
                });
            }
            guard.applied_100ns = Some(finest_needed);
        }
        guard.active_requests.push(clamped);

        Ok(Self {
            requested_100ns: clamped,
            effective_100ns: current,
            released: false,
        })
    }

    #[inline]
    pub fn requested_100ns(&self) -> u32 {
        self.requested_100ns
    }

    #[inline]
    pub fn effective_100ns(&self) -> u32 {
        self.effective_100ns
    }

    /// Explicitly releases this timer request before `Drop`.
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;

        let Ok(api) = nt_timer_api() else {
            return;
        };
        let mut guard = timer_state().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard
            .active_requests
            .iter()
            .position(|&v| v == self.requested_100ns)
        {
            guard.active_requests.swap_remove(pos);
        }

        let mut current = 0u32;
        if let Some(next_finest) = guard.active_requests.iter().copied().min() {
            if guard.applied_100ns != Some(next_finest) {
                // SAFETY: Re-applies the finest remaining active request with `set_resolution = 1`.
                let status = unsafe { (api.set_timer_resolution)(next_finest, 1, &mut current) };
                if status >= 0 {
                    guard.applied_100ns = Some(next_finest);
                }
            }
        } else if let Some(prev) = guard.applied_100ns.take() {
            // SAFETY: `set_resolution = 0` (`FALSE`) releases this process's kernel timer request.
            let _ = unsafe { (api.set_timer_resolution)(prev, 0, &mut current) };
        }
    }
}

impl Drop for TimerResolutionGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

// ============================================================================
// ProcessPowerThrottling (EcoQoS / HighQoS) via SetProcessInformation
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessPowerThrottlingState {
    pub version: u32,
    pub control_mask: u32,
    pub state_mask: u32,
}

const _: () = assert!(size_of::<ProcessPowerThrottlingState>() == 12);
const _: () = assert!(std::mem::align_of::<ProcessPowerThrottlingState>() == 4);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PowerThrottleMode {
    /// Enables EcoQoS execution-speed throttling (for background/minimized windows).
    EcoQos,
    /// Explicitly disables execution-speed throttling (for active foreground processes).
    HighQos,
    /// Returns power throttling decisions to Windows' default scheduler heuristics.
    SystemDefault,
}

impl PowerThrottleMode {
    #[inline]
    pub const fn to_abi_state(self) -> ProcessPowerThrottlingState {
        let (control_mask, state_mask) = match self {
            Self::EcoQos => (
                PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            ),
            Self::HighQos => (PROCESS_POWER_THROTTLING_EXECUTION_SPEED, 0),
            Self::SystemDefault => (0, 0),
        };
        ProcessPowerThrottlingState {
            version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            control_mask,
            state_mask,
        }
    }
}

fn apply_power_throttling(handle: HANDLE, mode: PowerThrottleMode) -> SchedulerResult<()> {
    let state = mode.to_abi_state();
    // SAFETY: `handle` has `PROCESS_SET_INFORMATION`; `state` matches `PROCESS_POWER_THROTTLING_STATE` (12 bytes).
    unsafe {
        SetProcessInformation(
            handle,
            ProcessPowerThrottling,
            (&state as *const ProcessPowerThrottlingState).cast::<c_void>(),
            size_of::<ProcessPowerThrottlingState>() as u32,
        )
    }?;
    Ok(())
}

/// Priority class mapping for foreground boosting and background throttling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PriorityLevel {
    BelowNormal,
    Normal,
    AboveNormal,
    High,
}

impl PriorityLevel {
    #[inline]
    pub const fn to_win32(self) -> PROCESS_CREATION_FLAGS {
        match self {
            Self::BelowNormal => BELOW_NORMAL_PRIORITY_CLASS,
            Self::Normal => NORMAL_PRIORITY_CLASS,
            Self::AboveNormal => ABOVE_NORMAL_PRIORITY_CLASS,
            Self::High => HIGH_PRIORITY_CLASS,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BelowNormal => "below-normal",
            Self::Normal => "normal",
            Self::AboveNormal => "above-normal",
            Self::High => "high",
        }
    }
}

impl std::str::FromStr for PriorityLevel {
    type Err = SchedulerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "below-normal" | "belownormal" | "low" => Ok(Self::BelowNormal),
            "normal" => Ok(Self::Normal),
            "above-normal" | "abovenormal" => Ok(Self::AboveNormal),
            "high" => Ok(Self::High),
            other => Err(SchedulerError::InvalidArgument(format!(
                "unsupported priority '{other}' (expected: high, above-normal, normal, below-normal)"
            ))),
        }
    }
}

pub fn format_priority_class(raw: u32) -> &'static str {
    match raw {
        x if x == NORMAL_PRIORITY_CLASS.0 => "NORMAL_PRIORITY_CLASS",
        x if x == ABOVE_NORMAL_PRIORITY_CLASS.0 => "ABOVE_NORMAL_PRIORITY_CLASS",
        x if x == HIGH_PRIORITY_CLASS.0 => "HIGH_PRIORITY_CLASS",
        x if x == BELOW_NORMAL_PRIORITY_CLASS.0 => "BELOW_NORMAL_PRIORITY_CLASS",
        0x0000_0040 => "IDLE_PRIORITY_CLASS",
        0x0000_0100 => "REALTIME_PRIORITY_CLASS",
        _ => "UNKNOWN_PRIORITY_CLASS",
    }
}

// ============================================================================
// Critical OS Safelist / Blocklist & Process Introspection
// ============================================================================

/// Enforces that critical Windows OS processes and self are never accidentally throttled or boosted.
#[derive(Debug, Clone)]
pub struct SafelistPolicy {
    self_pid: u32,
    user_approved_exes: HashSet<String>,
}

impl Default for SafelistPolicy {
    fn default() -> Self {
        Self::new(std::iter::empty::<String>())
    }
}

impl SafelistPolicy {
    /// Creates a policy blocking PIDs 0/4, current process PID, and all [`CRITICAL_OS_EXECUTABLES`]
    /// unless explicitly included in `user_approved_exes`.
    pub fn new<I, S>(user_approved_exes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let user_approved_exes = user_approved_exes
            .into_iter()
            .map(|s| normalize_exe_name(s.as_ref()))
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            self_pid: std::process::id(),
            user_approved_exes,
        }
    }

    #[inline]
    pub fn is_system_pid(&self, pid: u32) -> bool {
        pid == 0 || pid == 4 || pid == self.self_pid
    }

    #[inline]
    pub fn is_protected_exe_name(&self, exe_name: &str) -> bool {
        let norm = normalize_exe_name(exe_name);
        if norm.is_empty() {
            return true;
        }
        if self.user_approved_exes.contains(&norm) {
            return false;
        }
        CRITICAL_OS_EXECUTABLES.contains(&norm.as_str())
    }

    /// Validates both PID and executable name (if known) before modifying a process.
    pub fn validate(&self, pid: u32, exe_name: Option<&str>) -> SchedulerResult<()> {
        if pid == 0 || pid == 4 {
            return Err(SchedulerError::ProtectedProcess {
                pid,
                name: exe_name.unwrap_or("System").to_string(),
                reason: "kernel/idle PID (0 or 4) is unconditionally protected",
            });
        }
        if pid == self.self_pid {
            return Err(SchedulerError::ProtectedProcess {
                pid,
                name: exe_name.unwrap_or("self").to_string(),
                reason: "self process PID is excluded from scheduler mutation",
            });
        }
        if let Some(name) = exe_name {
            if self.is_protected_exe_name(name) {
                return Err(SchedulerError::ProtectedProcess {
                    pid,
                    name: name.to_string(),
                    reason: "critical Windows system executable is blocklisted",
                });
            }
        }
        Ok(())
    }

    /// Resolves the executable name of `pid` (if accessible) and validates against the safelist.
    pub fn check_pid(&self, pid: u32) -> SchedulerResult<Option<String>> {
        if self.is_system_pid(pid) {
            self.validate(pid, None)?;
        }
        let name = query_process_name(pid);
        if let Some(ref exe) = name {
            self.validate(pid, Some(exe))?;
        }
        Ok(name)
    }
}

pub fn normalize_exe_name(raw: &str) -> String {
    let trimmed = raw.trim();
    Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

/// Returns `true` if `exe_name` is exempt from automatic background throttling (`--throttle-bg`).
/// Covers empty/unknown names, [`CRITICAL_OS_EXECUTABLES`], [`BACKGROUND_THROTTLE_EXEMPT_EXES`],
/// and [`BACKGROUND_THROTTLE_EXEMPT_PREFIXES`].
pub fn is_background_throttle_exempt(exe_name: &str) -> bool {
    let norm = normalize_exe_name(exe_name);
    if norm.is_empty() {
        return true;
    }
    if CRITICAL_OS_EXECUTABLES.contains(&norm.as_str()) {
        return true;
    }
    if BACKGROUND_THROTTLE_EXEMPT_EXES.contains(&norm.as_str()) {
        return true;
    }
    BACKGROUND_THROTTLE_EXEMPT_PREFIXES
        .iter()
        .any(|prefix| norm.starts_with(prefix))
}

/// Evaluates whether a process is eligible for automatic daemon background throttling.
pub fn is_eligible_for_background_throttle(
    pid: u32,
    exe_name: &str,
    policy: &SafelistPolicy,
    boost_set: &HashSet<String>,
    active_fg_pids: &HashSet<u32>,
) -> bool {
    if active_fg_pids.contains(&pid) {
        return false;
    }
    if policy.is_system_pid(pid) || policy.is_protected_exe_name(exe_name) {
        return false;
    }
    if is_background_throttle_exempt(exe_name) {
        return false;
    }
    let norm = normalize_exe_name(exe_name);
    !boost_set.contains(&norm)
}

/// Queries the executable basename (e.g. `"notepad.exe"`) for `pid` using `QueryFullProcessImageNameW`.
pub fn query_process_name(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is safe for any PID.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    // SAFETY: `raw` was just returned by `OpenProcess`.
    let handle = OwnedHandle::from_raw_checked(raw, "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)").ok()?;
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    // SAFETY: `handle` is valid and `buf` is a writable UTF-16 buffer of length `len`.
    unsafe {
        QueryFullProcessImageNameW(
            handle.raw(),
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .ok()?;
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    Path::new(&full)
        .file_name()
        .and_then(|n| n.to_str())
        .map(ToString::to_string)
}

trait OwnedHandleExt {
    fn from_raw_checked(handle: HANDLE, context: &'static str) -> SchedulerResult<OwnedHandle>;
}

impl OwnedHandleExt for OwnedHandle {
    fn from_raw_checked(handle: HANDLE, context: &'static str) -> SchedulerResult<OwnedHandle> {
        // SAFETY: Caller passes a newly acquired kernel HANDLE from Win32 API.
        unsafe { OwnedHandle::from_raw(handle, context) }.map_err(SchedulerError::from)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub exe_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTreeEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
}

/// Enumerates active processes with parent PIDs (`th32ParentProcessID`) via
/// `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`.
pub fn enumerate_process_tree() -> SchedulerResult<Vec<ProcessTreeEntry>> {
    // SAFETY: `TH32CS_SNAPPROCESS` with pid=0 snapshots all processes on the system.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?;
    let snap = OwnedHandle::from_raw_checked(raw, "CreateToolhelp32Snapshot")?;

    // SAFETY: `PROCESSENTRY32W` is a C POD struct that must be zero-initialized before setting `dwSize`.
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut out = Vec::with_capacity(256);
    // SAFETY: `snap` is a valid toolhelp snapshot handle and `entry.dwSize` is initialized.
    if unsafe { Process32FirstW(snap.raw(), &mut entry) }.is_err() {
        return Ok(out);
    }
    loop {
        let nul_pos = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let exe_name = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
        out.push(ProcessTreeEntry {
            pid: entry.th32ProcessID,
            parent_pid: entry.th32ParentProcessID,
            exe_name,
        });

        // SAFETY: `snap` and `entry` remain valid for subsequent `Process32NextW` calls.
        if unsafe { Process32NextW(snap.raw(), &mut entry) }.is_err() {
            break;
        }
    }
    Ok(out)
}

/// Enumerates active processes via `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`.
pub fn enumerate_processes() -> SchedulerResult<Vec<ProcessSnapshot>> {
    Ok(enumerate_process_tree()?
        .into_iter()
        .map(|p| ProcessSnapshot {
            pid: p.pid,
            exe_name: p.exe_name,
        })
        .collect())
}

/// Collects all PIDs belonging to the foreground application's process group:
/// - `root_pid` itself (owner of the active `HWND`),
/// - all sibling/ancestor processes sharing the same normalized executable name (for
///   multi-process Electron/Chromium/AI apps), and
/// - all descendant processes reachable via `parent_pid` (`th32ParentProcessID`), such as
///   renderers, GPU workers, MCP servers, and child runtimes (`node.exe`, `python.exe`, etc.).
///
/// Critical OS shell hosts (e.g. `explorer.exe`) return only `{root_pid}` so focusing the
/// desktop/taskbar does not pull unrelated user applications into the foreground group.
pub fn collect_foreground_process_group(
    root_pid: u32,
    procs: &[ProcessTreeEntry],
) -> HashSet<u32> {
    let mut group = HashSet::new();
    if root_pid == 0 || root_pid == 4 {
        return group;
    }
    group.insert(root_pid);

    let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::with_capacity(procs.len());
    let mut root_exe: Option<String> = None;

    for p in procs {
        if p.pid == root_pid {
            let norm = normalize_exe_name(&p.exe_name);
            if !norm.is_empty() {
                root_exe = Some(norm);
            }
        }
        if p.pid != 0 && p.pid != 4 && p.parent_pid != 0 && p.parent_pid != p.pid {
            children_by_parent
                .entry(p.parent_pid)
                .or_default()
                .push(p.pid);
        }
    }

    let mut queue = VecDeque::new();
    queue.push_back(root_pid);

    if let Some(ref target_exe) = root_exe {
        if CRITICAL_OS_EXECUTABLES.contains(&target_exe.as_str()) {
            return group;
        }
        for p in procs {
            if p.pid != 0
                && p.pid != 4
                && normalize_exe_name(&p.exe_name) == *target_exe
                && group.insert(p.pid)
            {
                queue.push_back(p.pid);
            }
        }
    }

    while let Some(curr) = queue.pop_front() {
        if let Some(children) = children_by_parent.get(&curr) {
            for &child_pid in children {
                if group.insert(child_pid) {
                    queue.push_back(child_pid);
                }
            }
        }
    }

    group
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForegroundWindowInfo {
    pub hwnd: usize,
    pub pid: u32,
    pub thread_id: u32,
    pub process_name: Option<String>,
    pub window_title: String,
    pub priority_class: Option<u32>,
    pub priority_label: Option<String>,
}

/// Inspects the current Win32 foreground window (`GetForegroundWindow`).
pub fn foreground_window_info() -> Option<ForegroundWindowInfo> {
    // SAFETY: `GetForegroundWindow` takes no arguments and returns a handle or null.
    let hwnd = unsafe { GetForegroundWindow() };
    inspect_hwnd(hwnd)
}

fn inspect_hwnd(hwnd: HWND) -> Option<ForegroundWindowInfo> {
    if hwnd.is_invalid() {
        return None;
    }
    let mut pid = 0u32;
    // SAFETY: `hwnd` is non-null and `&mut pid` is a valid writable `u32`.
    let thread_id = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if pid == 0 {
        return None;
    }

    let mut title_buf = [0u16; 256];
    // SAFETY: `hwnd` is valid and `title_buf` is a writable UTF-16 slice.
    let title_len = unsafe { GetWindowTextW(hwnd, &mut title_buf) }.max(0) as usize;
    let window_title = String::from_utf16_lossy(&title_buf[..title_len]);

    let process_name = query_process_name(pid);
    let priority_class = query_process_priority_class(pid);
    let priority_label = priority_class.map(|p| format_priority_class(p).to_string());

    Some(ForegroundWindowInfo {
        hwnd: hwnd.0 as usize,
        pid,
        thread_id,
        process_name,
        window_title,
        priority_class,
        priority_label,
    })
}

fn query_process_priority_class(pid: u32) -> Option<u32> {
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is safe for any PID.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let handle = OwnedHandle::from_raw_checked(raw, "OpenProcess(priority)").ok()?;
    // SAFETY: `handle` is valid with `PROCESS_QUERY_LIMITED_INFORMATION`.
    let prio = unsafe { GetPriorityClass(handle.raw()) };
    if prio == 0 {
        None
    } else {
        Some(prio)
    }
}

// ============================================================================
// Safe ProcessThrottleGuard & EcoQosController (100% Reversible)
// ============================================================================

/// Toggles `PROCESS_POWER_THROTTLING_EXECUTION_SPEED` for `pid` (`true` = EcoQoS, `false` = HighQoS).
/// Refuses critical OS PIDs, self PID, and blocklisted OS executables.
pub fn set_process_power_throttling(pid: u32, enable_eco_qos: bool) -> SchedulerResult<()> {
    let policy = SafelistPolicy::default();
    let _ = policy.check_pid(pid)?;
    // SAFETY: `OpenProcess` with `PROCESS_SET_INFORMATION` is safe for any non-protected PID.
    let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }?;
    let handle = OwnedHandle::from_raw_checked(raw, "OpenProcess(PROCESS_SET_INFORMATION)")?;
    let mode = if enable_eco_qos {
        PowerThrottleMode::EcoQos
    } else {
        PowerThrottleMode::HighQos
    };
    apply_power_throttling(handle.raw(), mode)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessBoostReport {
    pub pid: u32,
    pub exe_name: Option<String>,
    pub previous_priority: Option<String>,
    pub applied_priority: String,
    pub throttle_mode: PowerThrottleMode,
}

/// Applies foreground boost (`HighQos` + `priority`) or restores defaults (`--restore`) for a PID.
pub fn boost_or_restore_pid(
    pid: u32,
    priority: PriorityLevel,
    restore: bool,
    policy: &SafelistPolicy,
) -> SchedulerResult<ProcessBoostReport> {
    let exe_name = policy.check_pid(pid)?;
    // SAFETY: `OpenProcess` with `PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION` is safe.
    let raw = unsafe {
        OpenProcess(
            PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }?;
    let handle = OwnedHandle::from_raw_checked(raw, "OpenProcess(boost_or_restore)")?;

    // SAFETY: `handle` is valid with `PROCESS_QUERY_LIMITED_INFORMATION`.
    let prev_raw = unsafe { GetPriorityClass(handle.raw()) };
    let previous_priority = (prev_raw != 0).then(|| format_priority_class(prev_raw).to_string());

    if restore {
        apply_power_throttling(handle.raw(), PowerThrottleMode::SystemDefault)?;
        // SAFETY: `handle` has `PROCESS_SET_INFORMATION`.
        unsafe { SetPriorityClass(handle.raw(), NORMAL_PRIORITY_CLASS) }?;
        Ok(ProcessBoostReport {
            pid,
            exe_name,
            previous_priority,
            applied_priority: "NORMAL_PRIORITY_CLASS".to_string(),
            throttle_mode: PowerThrottleMode::SystemDefault,
        })
    } else {
        apply_power_throttling(handle.raw(), PowerThrottleMode::HighQos)?;
        // SAFETY: `handle` has `PROCESS_SET_INFORMATION`.
        unsafe { SetPriorityClass(handle.raw(), priority.to_win32()) }?;
        Ok(ProcessBoostReport {
            pid,
            exe_name,
            previous_priority,
            applied_priority: format_priority_class(priority.to_win32().0).to_string(),
            throttle_mode: PowerThrottleMode::HighQos,
        })
    }
}

/// Safe RAII guard managing `ProcessPowerThrottling` for a target PID.
/// Restores `PowerThrottleMode::SystemDefault` on `Drop`.
#[derive(Debug)]
pub struct ProcessThrottleGuard {
    pid: u32,
    handle: OwnedHandle,
    mode: PowerThrottleMode,
}

impl ProcessThrottleGuard {
    pub fn attach(pid: u32, initial_mode: PowerThrottleMode) -> SchedulerResult<Self> {
        Self::attach_with_policy(pid, initial_mode, &SafelistPolicy::default())
    }

    pub fn attach_with_policy(
        pid: u32,
        initial_mode: PowerThrottleMode,
        policy: &SafelistPolicy,
    ) -> SchedulerResult<Self> {
        let _ = policy.check_pid(pid)?;
        // SAFETY: `OpenProcess` with `PROCESS_SET_INFORMATION` is safe for any valid PID.
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }?;
        let handle = OwnedHandle::from_raw_checked(raw, "OpenProcess(PROCESS_SET_INFORMATION)")?;
        apply_power_throttling(handle.raw(), initial_mode)?;
        Ok(Self {
            pid,
            handle,
            mode: initial_mode,
        })
    }

    pub fn set_mode(&mut self, mode: PowerThrottleMode) -> SchedulerResult<()> {
        if self.mode == mode {
            return Ok(());
        }
        apply_power_throttling(self.handle.raw(), mode)?;
        self.mode = mode;
        Ok(())
    }

    #[inline]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    #[inline]
    pub fn mode(&self) -> PowerThrottleMode {
        self.mode
    }
}

impl Drop for ProcessThrottleGuard {
    fn drop(&mut self) {
        if self.mode != PowerThrottleMode::SystemDefault {
            // Target process may have exited; ignore errors during cleanup.
            let _ = apply_power_throttling(self.handle.raw(), PowerThrottleMode::SystemDefault);
        }
    }
}

#[derive(Debug)]
struct ManagedProcess {
    handle: OwnedHandle,
    exe_name: String,
    original_priority: Option<PROCESS_CREATION_FLAGS>,
    original_io_priority: Option<IoPriorityHint>,
    original_page_priority: Option<MemoryPriority>,
    current_mode: PowerThrottleMode,
    priority_modified: bool,
    io_priority_modified: bool,
    page_priority_modified: bool,
}

/// Tracks every process whose power throttling, priority class, I/O priority, or page priority
/// was altered so that ALL modified processes are restored cleanly on `Drop` or daemon shutdown.
#[derive(Debug)]
pub struct EcoQosController {
    policy: SafelistPolicy,
    managed: HashMap<u32, ManagedProcess>,
}

impl Default for EcoQosController {
    fn default() -> Self {
        Self::new(SafelistPolicy::default())
    }
}

impl EcoQosController {
    pub fn new(policy: SafelistPolicy) -> Self {
        Self {
            policy,
            managed: HashMap::new(),
        }
    }

    #[inline]
    pub fn tracked_count(&self) -> usize {
        self.managed.len()
    }

    #[inline]
    pub fn policy(&self) -> &SafelistPolicy {
        &self.policy
    }

    /// Unthrottles (`HighQos`), restores `IoPriorityHint::Normal` + `MemoryPriority::Normal`,
    /// and boosts priority of a foreground PID if allowed by safelist and not PPL-protected.
    /// Returns `Ok(false)` if the PID is protected/safelisted/PPL (skipped cleanly).
    pub fn apply_foreground_boost(
        &mut self,
        pid: u32,
        priority: PriorityLevel,
    ) -> SchedulerResult<bool> {
        self.apply_process_state(
            pid,
            PowerThrottleMode::HighQos,
            Some(priority),
            Some(IoPriorityHint::Normal),
            Some(MemoryPriority::Normal),
        )
    }

    /// Unthrottles a companion process (descendant or same-executable sibling of the active
    /// foreground window): applies `HighQos`, restores `IoPriorityHint::Normal` +
    /// `MemoryPriority::Normal`, and lifts `BelowNormal`/`Idle` CPU priority back to `Normal`
    /// without pushing normal/high workers above their natural CPU priority.
    pub fn unthrottle_foreground_companion(&mut self, pid: u32) -> SchedulerResult<bool> {
        if self.policy.is_system_pid(pid) {
            return Ok(false);
        }

        if let Some(entry) = self.managed.get_mut(&pid) {
            if entry.current_mode != PowerThrottleMode::HighQos {
                apply_power_throttling(entry.handle.raw(), PowerThrottleMode::HighQos)?;
                entry.current_mode = PowerThrottleMode::HighQos;
            }
            if entry.priority_modified {
                let target = match entry.original_priority {
                    Some(orig)
                        if orig.0 != BELOW_NORMAL_PRIORITY_CLASS.0
                            && orig.0 != IDLE_PRIORITY_CLASS_RAW =>
                    {
                        orig
                    }
                    _ => NORMAL_PRIORITY_CLASS,
                };
                // SAFETY: `entry.handle` was opened with `PROCESS_SET_INFORMATION`.
                if unsafe { SetPriorityClass(entry.handle.raw(), target) }.is_ok()
                    && entry.original_priority == Some(target)
                {
                    entry.priority_modified = false;
                }
            }
            if set_process_io_priority(entry.handle.raw(), IoPriorityHint::Normal).is_ok()
                && entry.original_io_priority != Some(IoPriorityHint::Normal)
            {
                entry.io_priority_modified = true;
            }
            if set_process_page_priority(entry.handle.raw(), MemoryPriority::Normal).is_ok()
                && entry.original_page_priority != Some(MemoryPriority::Normal)
            {
                entry.page_priority_modified = true;
            }
            return Ok(true);
        }

        let target_prio = match query_process_priority_class(pid) {
            Some(raw)
                if raw == BELOW_NORMAL_PRIORITY_CLASS.0 || raw == IDLE_PRIORITY_CLASS_RAW =>
            {
                Some(PriorityLevel::Normal)
            }
            _ => None,
        };

        self.apply_process_state(
            pid,
            PowerThrottleMode::HighQos,
            target_prio,
            Some(IoPriorityHint::Normal),
            Some(MemoryPriority::Normal),
        )
    }

    /// Boosts `root_pid` with `priority` and unthrottles/restores all descendants and
    /// same-executable siblings present in `procs`. Returns the resolved foreground PID group.
    pub fn apply_foreground_boost_tree(
        &mut self,
        root_pid: u32,
        priority: PriorityLevel,
        procs: &[ProcessTreeEntry],
    ) -> SchedulerResult<HashSet<u32>> {
        let group = collect_foreground_process_group(root_pid, procs);
        if self.apply_foreground_boost(root_pid, priority)? {
            for &pid in &group {
                if pid != root_pid {
                    let _ = self.unthrottle_foreground_companion(pid);
                }
            }
        }
        Ok(group)
    }

    /// Throttles (`EcoQos`), demotes I/O + Page priorities to `VeryLow`, and optionally lowers
    /// CPU priority (`BELOW_NORMAL_PRIORITY_CLASS`) of a background PID.
    /// Returns `Ok(false)` if the PID is protected/safelisted/PPL (skipped cleanly).
    pub fn apply_background_throttle(
        &mut self,
        pid: u32,
        demote_priority: bool,
    ) -> SchedulerResult<bool> {
        self.apply_background_throttle_with_options(pid, demote_priority, true)
    }

    /// Throttles (`EcoQos`) and optionally lowers CPU priority (`BELOW_NORMAL_PRIORITY_CLASS`)
    /// of a background PID. Only demotes I/O and Page priorities to `VeryLow` when
    /// `aggressive_io_mem` is explicitly `true`.
    /// Returns `Ok(false)` if the PID is protected/safelisted/PPL (skipped cleanly).
    pub fn apply_background_throttle_with_options(
        &mut self,
        pid: u32,
        demote_priority: bool,
        aggressive_io_mem: bool,
    ) -> SchedulerResult<bool> {
        let target_prio = demote_priority.then_some(PriorityLevel::BelowNormal);
        let target_io = aggressive_io_mem.then_some(IoPriorityHint::VeryLow);
        let target_page = aggressive_io_mem.then_some(MemoryPriority::VeryLow);
        self.apply_process_state(
            pid,
            PowerThrottleMode::EcoQos,
            target_prio,
            target_io,
            target_page,
        )
    }

    fn apply_process_state(
        &mut self,
        pid: u32,
        mode: PowerThrottleMode,
        target_priority: Option<PriorityLevel>,
        target_io_priority: Option<IoPriorityHint>,
        target_page_priority: Option<MemoryPriority>,
    ) -> SchedulerResult<bool> {
        if self.policy.is_system_pid(pid) {
            return Ok(false);
        }

        if let Some(entry) = self.managed.get_mut(&pid) {
            if entry.current_mode != mode {
                apply_power_throttling(entry.handle.raw(), mode)?;
                entry.current_mode = mode;
            }
            if let Some(prio) = target_priority {
                // SAFETY: `entry.handle` was opened with `PROCESS_SET_INFORMATION`.
                unsafe { SetPriorityClass(entry.handle.raw(), prio.to_win32()) }?;
                entry.priority_modified = true;
            }
            if let Some(io_hint) = target_io_priority {
                // Tolerate `AccessDenied` cleanly on restricted targets.
                if set_process_io_priority(entry.handle.raw(), io_hint).is_ok() {
                    entry.io_priority_modified = true;
                }
            }
            if let Some(page_prio) = target_page_priority {
                // Tolerate `AccessDenied` cleanly on restricted targets.
                if set_process_page_priority(entry.handle.raw(), page_prio).is_ok() {
                    entry.page_priority_modified = true;
                }
            }
            return Ok(true);
        }

        let exe_name = match query_process_name(pid) {
            Some(name) => {
                if self.policy.is_protected_exe_name(&name) {
                    return Ok(false);
                }
                name
            }
            None => return Ok(false),
        };

        // SAFETY: `OpenProcess` with `PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION` is safe.
        let raw = match unsafe {
            OpenProcess(
                PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        } {
            Ok(h) => h,
            Err(_) => return Ok(false),
        };
        let handle = OwnedHandle::from_raw_checked(raw, "OpenProcess(EcoQosController)")?;

        // Mandatory PPL check: skip cleanly if protected or unverifiable.
        match is_process_protected_ppl(handle.raw()) {
            Ok(false) => {}
            Ok(true) | Err(_) => return Ok(false),
        }

        // SAFETY: `handle` has `PROCESS_QUERY_LIMITED_INFORMATION`.
        let orig_raw = unsafe { GetPriorityClass(handle.raw()) };
        let original_priority = (orig_raw != 0).then_some(PROCESS_CREATION_FLAGS(orig_raw));
        let original_io_priority = get_process_io_priority(handle.raw()).ok();
        let original_page_priority = get_process_page_priority(handle.raw()).ok();

        apply_power_throttling(handle.raw(), mode)?;

        let mut priority_modified = false;
        if let Some(prio) = target_priority {
            if original_priority != Some(prio.to_win32()) {
                // SAFETY: `handle` has `PROCESS_SET_INFORMATION`.
                if unsafe { SetPriorityClass(handle.raw(), prio.to_win32()) }.is_ok() {
                    priority_modified = true;
                }
            }
        }

        let mut io_priority_modified = false;
        if let Some(io_hint) = target_io_priority {
            if original_io_priority != Some(io_hint)
                && set_process_io_priority(handle.raw(), io_hint).is_ok()
            {
                io_priority_modified = true;
            }
        }

        let mut page_priority_modified = false;
        if let Some(page_prio) = target_page_priority {
            if original_page_priority != Some(page_prio)
                && set_process_page_priority(handle.raw(), page_prio).is_ok()
            {
                page_priority_modified = true;
            }
        }

        self.managed.insert(
            pid,
            ManagedProcess {
                handle,
                exe_name,
                original_priority,
                original_io_priority,
                original_page_priority,
                current_mode: mode,
                priority_modified,
                io_priority_modified,
                page_priority_modified,
            },
        );
        Ok(true)
    }

    /// Restores a single tracked PID to `SystemDefault` + its original priority class.
    pub fn restore_pid(&mut self, pid: u32) -> bool {
        let Some(entry) = self.managed.remove(&pid) else {
            return false;
        };
        restore_managed_entry(&entry);
        true
    }

    /// Restores all tracked processes to their original priority and `SystemDefault` power throttling.
    pub fn restore_all(&mut self) -> usize {
        let count = self.managed.len();
        for (_, entry) in self.managed.drain() {
            restore_managed_entry(&entry);
        }
        count
    }
}

fn restore_managed_entry(entry: &ManagedProcess) {
    let _ = &entry.exe_name;
    if entry.current_mode != PowerThrottleMode::SystemDefault {
        let _ = apply_power_throttling(entry.handle.raw(), PowerThrottleMode::SystemDefault);
    }
    if entry.priority_modified {
        if let Some(orig) = entry.original_priority {
            // SAFETY: `entry.handle` has `PROCESS_SET_INFORMATION`; ignore errors if target already exited.
            let _ = unsafe { SetPriorityClass(entry.handle.raw(), orig) };
        }
    }
    if entry.io_priority_modified {
        if let Some(orig_io) = entry.original_io_priority {
            let _ = set_process_io_priority(entry.handle.raw(), orig_io);
        }
    }
    if entry.page_priority_modified {
        if let Some(orig_page) = entry.original_page_priority {
            let _ = set_process_page_priority(entry.handle.raw(), orig_page);
        }
    }
}

impl Drop for EcoQosController {
    fn drop(&mut self) {
        let _ = self.restore_all();
    }
}

// ============================================================================
// Daemon: SetWinEventHook(EVENT_SYSTEM_FOREGROUND) + SetConsoleCtrlHandler
// ============================================================================

static DAEMON_STOP: AtomicBool = AtomicBool::new(false);
static DAEMON_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static FG_EVENT_DIRTY: AtomicBool = AtomicBool::new(false);
static FG_EVENT_HWND: AtomicUsize = AtomicUsize::new(0);

unsafe extern "system" fn daemon_ctrl_handler(ctrl_type: u32) -> BOOL {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT
        | CTRL_SHUTDOWN_EVENT => {
            DAEMON_STOP.store(true, Ordering::Release);
            let tid = DAEMON_THREAD_ID.load(Ordering::Acquire);
            if tid != 0 {
                // SAFETY: Posting `WM_NULL` wakes `MsgWaitForMultipleObjectsEx` cleanly.
                let _ = unsafe { PostThreadMessageW(tid, WM_NULL, WPARAM(0), LPARAM(0)) };
            }
            BOOL(1)
        }
        _ => BOOL(0),
    }
}

/// Installs the console control handler (`Ctrl+C`, `Ctrl+Break`, close) for clean daemon exit.
pub fn install_ctrl_handler() -> SchedulerResult<()> {
    DAEMON_STOP.store(false, Ordering::Release);
    // SAFETY: `daemon_ctrl_handler` conforms to `PHANDLER_ROUTINE`.
    unsafe { SetConsoleCtrlHandler(Some(daemon_ctrl_handler), true) }?;
    Ok(())
}

/// Requests daemon shutdown programmatically (used by tests or external triggers).
pub fn request_daemon_stop() {
    DAEMON_STOP.store(true, Ordering::Release);
    let tid = DAEMON_THREAD_ID.load(Ordering::Acquire);
    if tid != 0 {
        // SAFETY: `tid` belongs to the daemon message-loop thread.
        let _ = unsafe { PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0)) };
    }
}

/// RAII wrapper around `HWINEVENTHOOK` registered via `SetWinEventHook`.
pub struct OwnedWinEventHook(HWINEVENTHOOK);

impl OwnedWinEventHook {
    pub fn register_foreground() -> SchedulerResult<Self> {
        // SAFETY: `WINEVENT_OUTOFCONTEXT` delivers callbacks on the registering thread's message loop
        // without injecting a DLL into target processes.
        let hook = unsafe {
            SetWinEventHook(
                EVENT_SYSTEM_FOREGROUND,
                EVENT_SYSTEM_FOREGROUND,
                HMODULE::default(),
                Some(foreground_win_event_proc),
                0,
                0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
            )
        };
        if hook.is_invalid() {
            return Err(WinError::last_os("SetWinEventHook").into());
        }
        Ok(Self(hook))
    }
}

impl Drop for OwnedWinEventHook {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was returned by `SetWinEventHook` and is unhooked once.
            let _ = unsafe { UnhookWinEvent(self.0) };
        }
    }
}

unsafe extern "system" fn foreground_win_event_proc(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    _id_object: i32,
    _id_child: i32,
    _id_event_thread: u32,
    _event_time: u32,
) {
    if event == EVENT_SYSTEM_FOREGROUND && !hwnd.is_invalid() {
        FG_EVENT_HWND.store(hwnd.0 as usize, Ordering::Release);
        FG_EVENT_DIRTY.store(true, Ordering::Release);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    /// Target timer resolution in 100-ns units (default `5000` = 0.5 ms).
    pub timer_100ns: u32,
    /// Optional explicit list of foreground executable names to boost (lowercased).
    /// When empty, any non-protected foreground process is unthrottled + boosted.
    pub boost_exes: Vec<String>,
    /// Enable EcoQoS + `BELOW_NORMAL_PRIORITY_CLASS` throttling on eligible non-exempt background processes.
    pub throttle_bg: bool,
    /// Opt-in: also demote I/O priority and Memory/Page priority to `VeryLow` on throttled
    /// background processes. Disabled (`false`) by default to prevent paging storms and I/O stalls.
    #[serde(default)]
    pub aggressive_io_mem: bool,
    /// Priority class applied to active boosted foreground processes.
    pub foreground_priority: PriorityLevel,
    /// Protected system exes explicitly approved by the user for management.
    pub allow_exes: Vec<String>,
    /// Optional finite run duration in seconds (for safe automated runs/testing).
    pub duration_secs: Option<u64>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            timer_100ns: TIMER_RES_HALF_MS_100NS,
            boost_exes: Vec::new(),
            throttle_bg: false,
            aggressive_io_mem: false,
            foreground_priority: PriorityLevel::High,
            allow_exes: Vec::new(),
            duration_secs: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStats {
    pub events_processed: u64,
    pub boosts_applied: u64,
    pub bg_throttles_applied: u64,
    pub restored_processes: usize,
    pub elapsed_ms: u64,
}

/// Runs the `SetWinEventHook(EVENT_SYSTEM_FOREGROUND)` foreground responsiveness daemon.
/// Guarantees full cleanup of timer resolution, WinEvent hook, and all modified processes on exit.
pub fn run_foreground_daemon(config: &DaemonConfig) -> SchedulerResult<DaemonStats> {
    install_ctrl_handler()?;
    // SAFETY: `GetCurrentThreadId` has no preconditions and always succeeds.
    let tid = unsafe { GetCurrentThreadId() };
    DAEMON_THREAD_ID.store(tid, Ordering::Release);
    FG_EVENT_DIRTY.store(false, Ordering::Release);
    FG_EVENT_HWND.store(0, Ordering::Release);

    let boost_set: HashSet<String> = config
        .boost_exes
        .iter()
        .map(|s| normalize_exe_name(s))
        .filter(|s| !s.is_empty())
        .collect();

    let policy = SafelistPolicy::new(&config.allow_exes);
    let mut controller = EcoQosController::new(policy);
    let _hook = OwnedWinEventHook::register_foreground()?;
    let mut timer_guard: Option<TimerResolutionGuard> = None;

    let mut stats = DaemonStats {
        events_processed: 0,
        boosts_applied: 0,
        bg_throttles_applied: 0,
        restored_processes: 0,
        elapsed_ms: 0,
    };

    let start = Instant::now();
    let deadline = config.duration_secs.map(|s| start + Duration::from_secs(s));
    let mut active_fg_pids: HashSet<u32> = HashSet::new();

    // Seed initial foreground window state immediately on startup.
    if let Some(fg) = foreground_window_info() {
        let procs = enumerate_process_tree().unwrap_or_default();
        process_foreground_change(
            &fg,
            &procs,
            config,
            &boost_set,
            &mut controller,
            &mut timer_guard,
            &mut active_fg_pids,
            &mut stats,
        );
        if config.throttle_bg {
            throttle_background_processes_with_snapshot(
                &procs,
                &active_fg_pids,
                config,
                &boost_set,
                &mut controller,
                &mut stats,
            );
        }
    } else if config.throttle_bg {
        throttle_background_processes(
            &active_fg_pids,
            config,
            &boost_set,
            &mut controller,
            &mut stats,
        );
    }

    loop {
        if DAEMON_STOP.load(Ordering::Acquire) {
            break;
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break;
            }
        }

        let wait_ms = deadline
            .map(|dl| {
                dl.saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(100) as u32
            })
            .unwrap_or(100);

        // SAFETY: Waits for thread message queue input or up to `wait_ms` without busy-polling.
        let _ = unsafe {
            MsgWaitForMultipleObjectsEx(None, wait_ms, QS_ALLINPUT, MWMO_INPUTAVAILABLE)
        };

        let mut msg = MSG::default();
        // SAFETY: Drains queued Win32 messages on the hook thread so `EVENT_SYSTEM_FOREGROUND` fires.
        while unsafe { PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_REMOVE) }.as_bool() {
            if msg.message == WM_QUIT {
                DAEMON_STOP.store(true, Ordering::Release);
                break;
            }
            // SAFETY: `msg` was retrieved by `PeekMessageW`.
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        if FG_EVENT_DIRTY.swap(false, Ordering::AcqRel) {
            let raw_hwnd = FG_EVENT_HWND.load(Ordering::Acquire);
            let hwnd = HWND(raw_hwnd as *mut c_void);
            if let Some(fg) = inspect_hwnd(hwnd).or_else(foreground_window_info) {
                let procs = enumerate_process_tree().unwrap_or_default();
                process_foreground_change(
                    &fg,
                    &procs,
                    config,
                    &boost_set,
                    &mut controller,
                    &mut timer_guard,
                    &mut active_fg_pids,
                    &mut stats,
                );
                if config.throttle_bg {
                    throttle_background_processes_with_snapshot(
                        &procs,
                        &active_fg_pids,
                        config,
                        &boost_set,
                        &mut controller,
                        &mut stats,
                    );
                }
            }
        }
    }

    drop(timer_guard);
    stats.restored_processes = controller.restore_all();
    stats.elapsed_ms = start.elapsed().as_millis() as u64;
    DAEMON_THREAD_ID.store(0, Ordering::Release);
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn process_foreground_change(
    fg: &ForegroundWindowInfo,
    procs: &[ProcessTreeEntry],
    config: &DaemonConfig,
    boost_set: &HashSet<String>,
    controller: &mut EcoQosController,
    timer_guard: &mut Option<TimerResolutionGuard>,
    active_fg_pids: &mut HashSet<u32>,
    stats: &mut DaemonStats,
) {
    stats.events_processed += 1;

    let new_fg_pids = collect_foreground_process_group(fg.pid, procs);
    let exe_by_pid: HashMap<u32, &str> = procs
        .iter()
        .map(|p| (p.pid, p.exe_name.as_str()))
        .collect();

    let outgoing: Vec<u32> = active_fg_pids
        .iter()
        .copied()
        .filter(|pid| !new_fg_pids.contains(pid))
        .collect();

    for prev_pid in outgoing {
        let prev_exe_fallback;
        let prev_exe = if let Some(&name) = exe_by_pid.get(&prev_pid) {
            name
        } else {
            prev_exe_fallback = query_process_name(prev_pid).unwrap_or_default();
            prev_exe_fallback.as_str()
        };

        if config.throttle_bg
            && is_eligible_for_background_throttle(
                prev_pid,
                prev_exe,
                controller.policy(),
                boost_set,
                &new_fg_pids,
            )
        {
            if controller
                .apply_background_throttle_with_options(
                    prev_pid,
                    true,
                    config.aggressive_io_mem,
                )
                .unwrap_or(false)
            {
                stats.bg_throttles_applied += 1;
            }
        } else {
            let _ = controller.restore_pid(prev_pid);
        }
    }

    let exe_norm = fg
        .process_name
        .as_deref()
        .map(normalize_exe_name)
        .unwrap_or_default();

    let is_target = if boost_set.is_empty() {
        !controller.policy().is_system_pid(fg.pid)
            && !controller.policy().is_protected_exe_name(&exe_norm)
    } else {
        boost_set.contains(&exe_norm)
    };

    if is_target {
        if controller
            .apply_foreground_boost(fg.pid, config.foreground_priority)
            .unwrap_or(false)
        {
            stats.boosts_applied += 1;
        }

        // Unthrottle / restore all descendants and same-exe siblings of the foreground window.
        for &companion_pid in &new_fg_pids {
            if companion_pid != fg.pid {
                let _ = controller.unthrottle_foreground_companion(companion_pid);
            }
        }

        *active_fg_pids = new_fg_pids;

        if timer_guard.is_none() {
            if let Ok(guard) = TimerResolutionGuard::acquire(config.timer_100ns) {
                *timer_guard = Some(guard);
            }
        }
    } else {
        // Restore any previously throttled process in the newly focused app's group and
        // exclude the entire group from background throttling while focused.
        for &fg_pid in &new_fg_pids {
            let _ = controller.restore_pid(fg_pid);
        }
        *active_fg_pids = new_fg_pids;

        // Release high-res timer demand when foreground window is not a boosted target.
        if !boost_set.is_empty() {
            *timer_guard = None;
        }
    }
}

fn throttle_background_processes(
    active_fg_pids: &HashSet<u32>,
    config: &DaemonConfig,
    boost_set: &HashSet<String>,
    controller: &mut EcoQosController,
    stats: &mut DaemonStats,
) {
    let Ok(procs) = enumerate_process_tree() else {
        return;
    };
    throttle_background_processes_with_snapshot(
        &procs,
        active_fg_pids,
        config,
        boost_set,
        controller,
        stats,
    );
}

fn throttle_background_processes_with_snapshot(
    procs: &[ProcessTreeEntry],
    active_fg_pids: &HashSet<u32>,
    config: &DaemonConfig,
    boost_set: &HashSet<String>,
    controller: &mut EcoQosController,
    stats: &mut DaemonStats,
) {
    for p in procs {
        if !is_eligible_for_background_throttle(
            p.pid,
            &p.exe_name,
            controller.policy(),
            boost_set,
            active_fg_pids,
        ) {
            continue;
        }
        if controller
            .apply_background_throttle_with_options(p.pid, true, config.aggressive_io_mem)
            .unwrap_or(false)
        {
            stats.bg_throttles_applied += 1;
        }
    }
}

// ============================================================================
// Recovery Utility: Restore Demoted / Stuck User Processes (`restore-procs`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoredProcessEntry {
    pub pid: u32,
    pub exe_name: String,
    pub previous_priority: String,
    pub cpu_restored: bool,
    pub io_restored: bool,
    pub memory_restored: bool,
    pub power_throttling_restored: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreProcessOutcome {
    Restored(RestoredProcessEntry),
    SkippedProtectedOrOs,
    SkippedInaccessibleOrPpl,
    SkippedAlreadyNormal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreProcsReport {
    pub dry_run: bool,
    pub scanned_processes: usize,
    pub restored_count: usize,
    pub skipped_protected_or_os: usize,
    pub skipped_inaccessible_or_ppl: usize,
    pub skipped_already_normal: usize,
    pub restored: Vec<RestoredProcessEntry>,
}

/// Inspects a single PID and, if it is a non-OS, non-PPL user process left in
/// `BELOW_NORMAL_PRIORITY_CLASS` / `IDLE_PRIORITY_CLASS` (or `VeryLow` I/O or Memory priority),
/// restores `NORMAL_PRIORITY_CLASS`, `PowerThrottleMode::SystemDefault`, `IoPriorityHint::Normal`,
/// and `MemoryPriority::Normal`.
pub fn restore_process_if_demoted(
    pid: u32,
    exe_name_hint: Option<&str>,
    policy: &SafelistPolicy,
    dry_run: bool,
) -> RestoreProcessOutcome {
    if policy.is_system_pid(pid) {
        return RestoreProcessOutcome::SkippedProtectedOrOs;
    }
    if let Some(hint) = exe_name_hint {
        if policy.is_protected_exe_name(hint) {
            return RestoreProcessOutcome::SkippedProtectedOrOs;
        }
    }

    let resolved_name =
        query_process_name(pid).or_else(|| exe_name_hint.map(ToString::to_string));
    let Some(exe_name) = resolved_name else {
        return RestoreProcessOutcome::SkippedInaccessibleOrPpl;
    };
    if policy.is_protected_exe_name(&exe_name) {
        return RestoreProcessOutcome::SkippedProtectedOrOs;
    }

    let desired_access = if dry_run {
        PROCESS_QUERY_LIMITED_INFORMATION
    } else {
        PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION
    };

    // SAFETY: `OpenProcess` with limited query / set information is safe for any PID.
    let raw = match unsafe { OpenProcess(desired_access, false, pid) } {
        Ok(h) => h,
        Err(_) => return RestoreProcessOutcome::SkippedInaccessibleOrPpl,
    };
    let Ok(handle) = OwnedHandle::from_raw_checked(raw, "OpenProcess(restore_process)") else {
        return RestoreProcessOutcome::SkippedInaccessibleOrPpl;
    };

    // Mandatory PPL check: never touch protected processes.
    match is_process_protected_ppl(handle.raw()) {
        Ok(false) => {}
        Ok(true) | Err(_) => return RestoreProcessOutcome::SkippedInaccessibleOrPpl,
    }

    // SAFETY: `handle` has `PROCESS_QUERY_LIMITED_INFORMATION`.
    let prio_raw = unsafe { GetPriorityClass(handle.raw()) };
    if prio_raw == 0 {
        return RestoreProcessOutcome::SkippedInaccessibleOrPpl;
    }

    let is_low_cpu =
        prio_raw == BELOW_NORMAL_PRIORITY_CLASS.0 || prio_raw == IDLE_PRIORITY_CLASS_RAW;
    let orig_io = get_process_io_priority(handle.raw()).ok();
    let orig_page = get_process_page_priority(handle.raw()).ok();
    let is_low_io = orig_io == Some(IoPriorityHint::VeryLow);
    let is_low_page = orig_page == Some(MemoryPriority::VeryLow);

    if !is_low_cpu && !is_low_io && !is_low_page {
        return RestoreProcessOutcome::SkippedAlreadyNormal;
    }

    let (cpu_restored, power_throttling_restored, io_restored, memory_restored) = if dry_run {
        (is_low_cpu, true, true, true)
    } else {
        let cpu = if is_low_cpu {
            // SAFETY: `handle` has `PROCESS_SET_INFORMATION`.
            unsafe { SetPriorityClass(handle.raw(), NORMAL_PRIORITY_CLASS) }.is_ok()
        } else {
            false
        };
        let power = apply_power_throttling(handle.raw(), PowerThrottleMode::SystemDefault).is_ok();
        let io = set_process_io_priority(handle.raw(), IoPriorityHint::Normal).is_ok();
        let mem = set_process_page_priority(handle.raw(), MemoryPriority::Normal).is_ok();
        (cpu, power, io, mem)
    };

    RestoreProcessOutcome::Restored(RestoredProcessEntry {
        pid,
        exe_name,
        previous_priority: format_priority_class(prio_raw).to_string(),
        cpu_restored,
        io_restored,
        memory_restored,
        power_throttling_restored,
    })
}

/// Scans all active processes and cleanly restores `NORMAL_PRIORITY_CLASS`,
/// `PowerThrottleMode::SystemDefault`, `IoPriorityHint::Normal`, and `MemoryPriority::Normal`
/// on non-OS, non-PPL user processes left in `BelowNormal`/`Idle` (or `VeryLow` I/O/Memory).
pub fn restore_throttled_processes(
    policy: &SafelistPolicy,
    dry_run: bool,
) -> SchedulerResult<RestoreProcsReport> {
    let procs = enumerate_process_tree()?;
    let mut report = RestoreProcsReport {
        dry_run,
        scanned_processes: procs.len(),
        restored_count: 0,
        skipped_protected_or_os: 0,
        skipped_inaccessible_or_ppl: 0,
        skipped_already_normal: 0,
        restored: Vec::new(),
    };

    for p in procs {
        match restore_process_if_demoted(p.pid, Some(&p.exe_name), policy, dry_run) {
            RestoreProcessOutcome::Restored(entry) => {
                report.restored_count += 1;
                report.restored.push(entry);
            }
            RestoreProcessOutcome::SkippedProtectedOrOs => {
                report.skipped_protected_or_os += 1;
            }
            RestoreProcessOutcome::SkippedInaccessibleOrPpl => {
                report.skipped_inaccessible_or_ppl += 1;
            }
            RestoreProcessOutcome::SkippedAlreadyNormal => {
                report.skipped_already_normal += 1;
            }
        }
    }

    Ok(report)
}

// ============================================================================
// Status & Timer Jitter Benchmark (without permanent system mutation)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerStatus {
    pub timer: TimerResolutionInfo,
    pub foreground: Option<ForegroundWindowInfo>,
    pub self_pid: u32,
}

pub fn collect_status() -> SchedulerResult<SchedulerStatus> {
    Ok(SchedulerStatus {
        timer: query_timer_resolution()?,
        foreground: foreground_window_info(),
        self_pid: std::process::id(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JitterPhaseStats {
    pub samples: usize,
    pub target_sleep_ms: f64,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
    pub jitter_p95_ms: f64,
    pub timer_current_100ns: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimerBenchReport {
    pub duration_ms: u64,
    pub baseline: JitterPhaseStats,
    pub high_res: JitterPhaseStats,
    pub timer_before: TimerResolutionInfo,
    pub timer_during: TimerResolutionInfo,
    pub timer_after: TimerResolutionInfo,
    pub restored_cleanly: bool,
}

/// Benchmarks 1 ms sleep wakeup latency/jitter before and during a scoped [`TimerResolutionGuard`]
/// at 0.5 ms (`5000` * 100ns), verifying that the timer resolution reverts cleanly afterwards.
pub fn run_timer_jitter_bench(duration_ms: u64) -> SchedulerResult<TimerBenchReport> {
    let total_ms = duration_ms.max(40);
    let phase_ms = (total_ms / 2).max(20);
    let timer_before = query_timer_resolution()?;

    let baseline = sample_sleep_jitter(Duration::from_millis(phase_ms), timer_before.current_100ns);

    let (high_res, timer_during) = {
        let _guard = TimerResolutionGuard::acquire(TIMER_RES_HALF_MS_100NS)?;
        let during = query_timer_resolution()?;
        let stats = sample_sleep_jitter(Duration::from_millis(phase_ms), during.current_100ns);
        (stats, during)
    };

    let timer_after = query_timer_resolution()?;
    let restored_cleanly = active_process_timer_request_100ns().is_none()
        && timer_after.current_100ns >= timer_during.current_100ns;

    Ok(TimerBenchReport {
        duration_ms: total_ms,
        baseline,
        high_res,
        timer_before,
        timer_during,
        timer_after,
        restored_cleanly,
    })
}

fn sample_sleep_jitter(phase_duration: Duration, timer_current_100ns: u32) -> JitterPhaseStats {
    const TARGET_SLEEP: Duration = Duration::from_millis(1);
    const TARGET_MS: f64 = 1.0;

    let mut samples_ms = Vec::with_capacity(512);
    let phase_start = Instant::now();
    while phase_start.elapsed() < phase_duration || samples_ms.is_empty() {
        let t0 = Instant::now();
        std::thread::sleep(TARGET_SLEEP);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        samples_ms.push(elapsed_ms);
        if samples_ms.len() >= 2000 {
            break;
        }
    }

    samples_ms.sort_by(|a, b| a.total_cmp(b));
    let n = samples_ms.len();
    let sum: f64 = samples_ms.iter().sum();
    let mean_ms = sum / (n as f64);
    let min_ms = samples_ms[0];
    let max_ms = samples_ms[n - 1];
    let p50_ms = percentile_sorted(&samples_ms, 0.50);
    let p95_ms = percentile_sorted(&samples_ms, 0.95);
    let p99_ms = percentile_sorted(&samples_ms, 0.99);

    JitterPhaseStats {
        samples: n,
        target_sleep_ms: TARGET_MS,
        min_ms,
        p50_ms,
        p95_ms,
        p99_ms,
        max_ms,
        mean_ms,
        jitter_p95_ms: (p95_ms - TARGET_MS).max(0.0),
        timer_current_100ns,
    }
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of};
    use std::process::{Child, Command};

    struct ChildKiller(Child);

    impl Drop for ChildKiller {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn query_timer_caps_returns_valid_bounds() {
        let info = query_timer_resolution().expect("NtQueryTimerResolution must succeed");
        assert!(info.minimum_100ns >= info.maximum_100ns);
        assert!(info.maximum_100ns > 0);
        assert!(info.current_100ns >= info.maximum_100ns);
        assert!(info.current_100ns <= info.minimum_100ns);
    }

    #[test]
    fn timer_resolution_guard_raii_round_trip_restores_cleanly() {
        let before = query_timer_resolution().expect("query before");
        {
            let g1 = TimerResolutionGuard::acquire(TIMER_RES_HALF_MS_100NS)
                .expect("acquire 0.5ms guard");
            assert_eq!(active_process_timer_request_100ns(), Some(g1.requested_100ns()));

            let during = query_timer_resolution().expect("query during");
            assert!(during.current_100ns <= g1.requested_100ns());

            {
                let g2 = TimerResolutionGuard::acquire(10_000).expect("nested coarser guard");
                // Process slot must remain at the finer 5000 (0.5 ms) request.
                assert_eq!(active_process_timer_request_100ns(), Some(g1.requested_100ns()));
                drop(g2);
                assert_eq!(active_process_timer_request_100ns(), Some(g1.requested_100ns()));
            }
        }
        assert_eq!(active_process_timer_request_100ns(), None);
        let after = query_timer_resolution().expect("query after");
        assert!(after.current_100ns >= before.maximum_100ns);
    }

    #[test]
    fn system_pid_and_critical_exe_blocklist_enforced() {
        let policy = SafelistPolicy::default();
        assert!(matches!(
            policy.validate(0, None),
            Err(SchedulerError::ProtectedProcess { pid: 0, .. })
        ));
        assert!(matches!(
            policy.validate(4, Some("System")),
            Err(SchedulerError::ProtectedProcess { pid: 4, .. })
        ));
        let self_pid = std::process::id();
        assert!(matches!(
            policy.validate(self_pid, Some("win_scheduler.exe")),
            Err(SchedulerError::ProtectedProcess { .. })
        ));
        for exe in CRITICAL_OS_EXECUTABLES {
            assert!(
                policy.is_protected_exe_name(exe),
                "{exe} must be blocklisted"
            );
            assert!(matches!(
                policy.validate(99999, Some(exe)),
                Err(SchedulerError::ProtectedProcess { .. })
            ));
        }

        // User-approved opt-in allows explorer.exe while keeping kernel PIDs blocked.
        let approved = SafelistPolicy::new(["explorer.exe"]);
        assert!(!approved.is_protected_exe_name("EXPLORER.EXE"));
        assert!(approved.validate(99999, Some("explorer.exe")).is_ok());
        assert!(approved.validate(99999, Some("csrss.exe")).is_err());
        assert!(approved.validate(4, Some("explorer.exe")).is_err());

        assert!(set_process_power_throttling(0, true).is_err());
        assert!(set_process_power_throttling(4, false).is_err());
        assert!(set_process_power_throttling(self_pid, true).is_err());
    }

    #[test]
    fn power_throttling_state_struct_layout_and_abi() {
        assert_eq!(size_of::<ProcessPowerThrottlingState>(), 12);
        assert_eq!(align_of::<ProcessPowerThrottlingState>(), 4);
        assert_eq!(offset_of!(ProcessPowerThrottlingState, version), 0);
        assert_eq!(offset_of!(ProcessPowerThrottlingState, control_mask), 4);
        assert_eq!(offset_of!(ProcessPowerThrottlingState, state_mask), 8);

        let eco = PowerThrottleMode::EcoQos.to_abi_state();
        assert_eq!(eco.version, 1);
        assert_eq!(eco.control_mask, PROCESS_POWER_THROTTLING_EXECUTION_SPEED);
        assert_eq!(eco.state_mask, PROCESS_POWER_THROTTLING_EXECUTION_SPEED);

        let high = PowerThrottleMode::HighQos.to_abi_state();
        assert_eq!(high.version, 1);
        assert_eq!(high.control_mask, PROCESS_POWER_THROTTLING_EXECUTION_SPEED);
        assert_eq!(high.state_mask, 0);

        let def = PowerThrottleMode::SystemDefault.to_abi_state();
        assert_eq!(def.version, 1);
        assert_eq!(def.control_mask, 0);
        assert_eq!(def.state_mask, 0);
    }

    #[test]
    fn eco_qos_controller_tracks_and_restores_child_process() {
        let child = Command::new("cmd.exe")
            .args(["/C", "ping -n 6 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn benign child cmd.exe");
        let child_pid = child.id();
        let _killer = ChildKiller(child);

        {
            let mut ctrl = EcoQosController::default();
            assert!(!ctrl
                .apply_background_throttle(std::process::id(), true)
                .expect("self skipped cleanly"));
            assert_eq!(ctrl.tracked_count(), 0);

            let boosted = ctrl
                .apply_foreground_boost(child_pid, PriorityLevel::AboveNormal)
                .expect("foreground boost on child");
            assert!(boosted);
            assert_eq!(ctrl.tracked_count(), 1);

            let throttled = ctrl
                .apply_background_throttle(child_pid, true)
                .expect("background throttle on child");
            assert!(throttled);
            assert_eq!(ctrl.tracked_count(), 1);
        }

        // Verify direct `set_process_power_throttling` + `ProcessThrottleGuard` work and restore cleanly.
        set_process_power_throttling(child_pid, true).expect("enable EcoQoS");
        set_process_power_throttling(child_pid, false).expect("disable EcoQoS");
        let guard = ProcessThrottleGuard::attach(child_pid, PowerThrottleMode::EcoQos)
            .expect("attach ProcessThrottleGuard");
        assert_eq!(guard.pid(), child_pid);
        assert_eq!(guard.mode(), PowerThrottleMode::EcoQos);
        drop(guard);
    }

    #[test]
    fn quick_timer_jitter_bench_runs_and_reverts() {
        let report = run_timer_jitter_bench(80).expect("timer jitter bench");
        assert!(report.baseline.samples > 0);
        assert!(report.high_res.samples > 0);
        assert!(report.timer_during.current_100ns <= TIMER_RES_HALF_MS_100NS);
        assert!(report.restored_cleanly);
    }

    #[test]
    fn eco_qos_controller_demotes_and_restores_child_io_and_page_priority() {
        use std::process::Command;

        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let child = Command::new("cmd.exe")
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn harmless child");
        let child_guard = ChildGuard(child);
        let pid = child_guard.0.id();
        std::thread::sleep(Duration::from_millis(80));

        // SAFETY: Read-only observer handle on the spawned child process.
        let raw_obs = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .expect("open child observer");
        let obs = OwnedHandle::from_raw_checked(raw_obs, "child_obs").expect("checked handle");

        let orig_io = get_process_io_priority(obs.raw()).expect("query orig io priority");
        let orig_page = get_process_page_priority(obs.raw()).expect("query orig page priority");

        {
            let mut ctrl = EcoQosController::default();

            let throttled = ctrl
                .apply_background_throttle(pid, true)
                .expect("apply_background_throttle");
            assert!(throttled, "child process should be throttled");
            assert_eq!(
                get_process_io_priority(obs.raw()).expect("query demoted io"),
                IoPriorityHint::VeryLow
            );
            assert_eq!(
                get_process_page_priority(obs.raw()).expect("query demoted page"),
                MemoryPriority::VeryLow
            );

            let boosted = ctrl
                .apply_foreground_boost(pid, PriorityLevel::Normal)
                .expect("apply_foreground_boost");
            assert!(boosted, "child process should be boosted");
            assert_eq!(
                get_process_io_priority(obs.raw()).expect("query boosted io"),
                IoPriorityHint::Normal
            );
            assert_eq!(
                get_process_page_priority(obs.raw()).expect("query boosted page"),
                MemoryPriority::Normal
            );

            assert!(ctrl
                .apply_background_throttle(pid, true)
                .expect("re-throttle before drop"));
            assert_eq!(
                get_process_io_priority(obs.raw()).expect("query pre-drop io"),
                IoPriorityHint::VeryLow
            );
            assert_eq!(
                get_process_page_priority(obs.raw()).expect("query pre-drop page"),
                MemoryPriority::VeryLow
            );
        }

        assert_eq!(
            get_process_io_priority(obs.raw()).expect("query restored io"),
            orig_io,
            "I/O priority must restore to original value on Drop"
        );
        assert_eq!(
            get_process_page_priority(obs.raw()).expect("query restored page"),
            orig_page,
            "Page priority must restore to original value on Drop"
        );
    }

    #[test]
    fn background_throttle_exemptions_cover_ai_browsers_vpn_vm_and_winturbo() {
        let required_exempt = [
            // WinTurbo
            "win-bg.exe",
            "win-guard.exe",
            "win-mem.exe",
            "win-ui-daemon.exe",
            "ntfs-index.exe",
            "win-scheduler.exe",
            // Browsers
            "thorium.exe",
            "chrome.exe",
            "msedge.exe",
            "msedgewebview2.exe",
            "firefox.exe",
            "brave.exe",
            // IDEs, AI agents, shells & runtimes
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
            "lm studio.exe",
            // VPN / containers / VM
            "tailscaled.exe",
            "tailscale-ipn.exe",
            "docker.exe",
            "com.docker.service",
            "com.docker.backend.exe",
            "wsl.exe",
            "wslhost.exe",
            "vmmem",
            "vmmemwsl",
            "parsecd.exe",
            // Dynamic prefix matches & full paths
            r"C:\Program Files\Antigravity\Antigravity.EXE",
            r"C:\Program Files\Docker\docker-buildx.exe",
            "com.docker.build.exe",
            "VmmemWSL",
            "wslrelay.exe",
            "tailscale.exe",
            "ollama_llama_server.exe",
        ];

        let policy = SafelistPolicy::default();
        let boost_set = HashSet::new();
        let active_fg_pids = HashSet::new();

        for exe in required_exempt {
            assert!(
                is_background_throttle_exempt(exe),
                "{exe} must be exempt from background throttling"
            );
            assert!(
                !is_eligible_for_background_throttle(
                    4242,
                    exe,
                    &policy,
                    &boost_set,
                    &active_fg_pids
                ),
                "{exe} must not be eligible for background throttling"
            );
        }

        // Ordinary non-exempt apps remain eligible when not in foreground or boost_set.
        for normal_app in ["notepad.exe", "vlc.exe", "blender.exe"] {
            assert!(!is_background_throttle_exempt(normal_app));
            assert!(is_eligible_for_background_throttle(
                4242,
                normal_app,
                &policy,
                &boost_set,
                &active_fg_pids
            ));
        }

        // Foreground group PIDs and boost_set apps are always excluded from background throttling.
        let mut fg_group = HashSet::new();
        fg_group.insert(4242);
        assert!(!is_eligible_for_background_throttle(
            4242,
            "vlc.exe",
            &policy,
            &boost_set,
            &fg_group
        ));

        let mut custom_boost = HashSet::new();
        custom_boost.insert("vlc.exe".to_string());
        assert!(!is_eligible_for_background_throttle(
            9999,
            "VLC.EXE",
            &policy,
            &custom_boost,
            &active_fg_pids
        ));
    }

    #[test]
    fn daemon_config_defaults_are_non_destructive() {
        let cfg = DaemonConfig::default();
        assert!(!cfg.throttle_bg);
        assert!(!cfg.aggressive_io_mem);

        // Missing `aggressive_io_mem` in serialized JSON must default to `false`.
        let json = r#"{
            "timer_100ns": 5000,
            "boost_exes": [],
            "throttle_bg": true,
            "foreground_priority": "High",
            "allow_exes": [],
            "duration_secs": 1
        }"#;
        let parsed: DaemonConfig = serde_json::from_str(json).expect("deserialize DaemonConfig");
        assert!(parsed.throttle_bg);
        assert!(!parsed.aggressive_io_mem);
    }

    #[test]
    fn safe_background_throttle_preserves_io_and_page_priority_by_default() {
        let child = Command::new("cmd.exe")
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn harmless child");
        let child_guard = ChildKiller(child);
        let pid = child_guard.0.id();
        std::thread::sleep(Duration::from_millis(80));

        // SAFETY: Read-only observer handle on the spawned child process.
        let raw_obs = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .expect("open child observer");
        let obs = OwnedHandle::from_raw_checked(raw_obs, "child_obs").expect("checked handle");

        let orig_prio = unsafe { GetPriorityClass(obs.raw()) };
        let orig_io = get_process_io_priority(obs.raw()).expect("query orig io priority");
        let orig_page = get_process_page_priority(obs.raw()).expect("query orig page priority");

        {
            let mut ctrl = EcoQosController::default();
            let throttled = ctrl
                .apply_background_throttle_with_options(pid, true, false)
                .expect("safe background throttle");
            assert!(throttled);

            assert_eq!(
                unsafe { GetPriorityClass(obs.raw()) },
                BELOW_NORMAL_PRIORITY_CLASS.0,
                "safe background throttle should demote CPU priority to BelowNormal"
            );
            assert_eq!(
                get_process_io_priority(obs.raw()).expect("query io after safe throttle"),
                orig_io,
                "safe background throttle must not lower I/O priority when aggressive_io_mem is false"
            );
            assert_eq!(
                get_process_page_priority(obs.raw()).expect("query page after safe throttle"),
                orig_page,
                "safe background throttle must not lower Page priority when aggressive_io_mem is false"
            );
        }

        assert_eq!(
            unsafe { GetPriorityClass(obs.raw()) },
            orig_prio,
            "CPU priority must restore cleanly on Drop"
        );
    }

    #[test]
    fn collect_foreground_process_group_includes_siblings_and_descendants_without_os_leak() {
        let procs = vec![
            ProcessTreeEntry {
                pid: 10,
                parent_pid: 4,
                exe_name: "explorer.exe".to_string(),
            },
            ProcessTreeEntry {
                pid: 100,
                parent_pid: 10,
                exe_name: "Antigravity.exe".to_string(),
            },
            ProcessTreeEntry {
                pid: 101,
                parent_pid: 100,
                exe_name: "Antigravity.exe".to_string(),
            },
            ProcessTreeEntry {
                pid: 102,
                parent_pid: 100,
                exe_name: "Antigravity.exe".to_string(),
            },
            ProcessTreeEntry {
                pid: 103,
                parent_pid: 100,
                exe_name: "node.exe".to_string(),
            },
            ProcessTreeEntry {
                pid: 104,
                parent_pid: 103,
                exe_name: "python.exe".to_string(),
            },
            ProcessTreeEntry {
                pid: 105,
                parent_pid: 9999,
                exe_name: "ANTIGRAVITY.EXE".to_string(),
            },
            ProcessTreeEntry {
                pid: 106,
                parent_pid: 105,
                exe_name: "worker.exe".to_string(),
            },
            ProcessTreeEntry {
                pid: 200,
                parent_pid: 10,
                exe_name: "vlc.exe".to_string(),
            },
            // Synthetic parent cycle to verify BFS terminates cleanly.
            ProcessTreeEntry {
                pid: 300,
                parent_pid: 301,
                exe_name: "cycle_a.exe".to_string(),
            },
            ProcessTreeEntry {
                pid: 301,
                parent_pid: 300,
                exe_name: "cycle_b.exe".to_string(),
            },
        ];

        // Focusing renderer PID 101 pulls in all Antigravity siblings plus node/python/worker descendants.
        let fg_group = collect_foreground_process_group(101, &procs);
        let expected: HashSet<u32> = [100, 101, 102, 103, 104, 105, 106].into_iter().collect();
        assert_eq!(fg_group, expected);
        assert!(!fg_group.contains(&10));
        assert!(!fg_group.contains(&200));

        // Focusing explorer.exe must not pull all desktop-launched user apps into its group.
        let explorer_group = collect_foreground_process_group(10, &procs);
        assert_eq!(explorer_group, HashSet::from([10]));

        // Cycle resilience check.
        let cycle_group = collect_foreground_process_group(300, &procs);
        assert_eq!(cycle_group, HashSet::from([300, 301]));
    }

    #[test]
    fn restore_process_if_demoted_recovers_stuck_process_and_skips_protected_or_normal() {
        let policy = SafelistPolicy::default();
        assert_eq!(
            restore_process_if_demoted(0, None, &policy, false),
            RestoreProcessOutcome::SkippedProtectedOrOs
        );
        assert_eq!(
            restore_process_if_demoted(4, Some("System"), &policy, false),
            RestoreProcessOutcome::SkippedProtectedOrOs
        );
        assert_eq!(
            restore_process_if_demoted(std::process::id(), None, &policy, false),
            RestoreProcessOutcome::SkippedProtectedOrOs
        );
        assert_eq!(
            restore_process_if_demoted(99999, Some("csrss.exe"), &policy, false),
            RestoreProcessOutcome::SkippedProtectedOrOs
        );

        let child = Command::new("cmd.exe")
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn harmless child");
        let child_guard = ChildKiller(child);
        let pid = child_guard.0.id();
        std::thread::sleep(Duration::from_millis(80));

        // SAFETY: Open handle to observe and simulate a forcibly-killed daemon leaving a child stuck.
        let raw = unsafe {
            OpenProcess(
                PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        }
        .expect("open child process");
        let handle = OwnedHandle::from_raw_checked(raw, "child_restore_test").expect("checked");

        let init_prio = unsafe { GetPriorityClass(handle.raw()) };
        let init_io = get_process_io_priority(handle.raw()).ok();
        let init_page = get_process_page_priority(handle.raw()).ok();
        if init_prio == NORMAL_PRIORITY_CLASS.0
            && init_io != Some(IoPriorityHint::VeryLow)
            && init_page != Some(MemoryPriority::VeryLow)
        {
            assert_eq!(
                restore_process_if_demoted(pid, Some("cmd.exe"), &policy, false),
                RestoreProcessOutcome::SkippedAlreadyNormal
            );
        }

        // Simulate a stuck process left in BelowNormal + EcoQoS + VeryLow I/O + VeryLow Page.
        apply_power_throttling(handle.raw(), PowerThrottleMode::EcoQos).expect("set ecoqos");
        unsafe { SetPriorityClass(handle.raw(), BELOW_NORMAL_PRIORITY_CLASS) }
            .expect("set below normal");
        set_process_io_priority(handle.raw(), IoPriorityHint::VeryLow).expect("set low io");
        set_process_page_priority(handle.raw(), MemoryPriority::VeryLow).expect("set low page");

        // Dry-run detects the stuck process without modifying it.
        match restore_process_if_demoted(pid, Some("cmd.exe"), &policy, true) {
            RestoreProcessOutcome::Restored(entry) => {
                assert_eq!(entry.pid, pid);
                assert!(entry.cpu_restored);
            }
            other => panic!("expected dry-run Restored outcome, got {other:?}"),
        }
        assert_eq!(
            unsafe { GetPriorityClass(handle.raw()) },
            BELOW_NORMAL_PRIORITY_CLASS.0
        );

        // Actual restore recovers Normal CPU, Normal I/O, Normal Page, and SystemDefault EcoQoS.
        match restore_process_if_demoted(pid, Some("cmd.exe"), &policy, false) {
            RestoreProcessOutcome::Restored(entry) => {
                assert_eq!(entry.pid, pid);
                assert!(entry.cpu_restored);
                assert!(entry.power_throttling_restored);
                assert!(entry.io_restored);
                assert!(entry.memory_restored);
            }
            other => panic!("expected Restored outcome, got {other:?}"),
        }

        assert_eq!(
            unsafe { GetPriorityClass(handle.raw()) },
            NORMAL_PRIORITY_CLASS.0
        );
        assert_eq!(
            get_process_io_priority(handle.raw()).expect("query restored io"),
            IoPriorityHint::Normal
        );
        assert_eq!(
            get_process_page_priority(handle.raw()).expect("query restored page"),
            MemoryPriority::Normal
        );

        // Full scan dry-run exercises process enumeration safely without mutating host apps.
        let scan = restore_throttled_processes(&policy, true).expect("dry-run restore scan");
        assert!(scan.dry_run);
        assert!(scan.scanned_processes > 0);
    }
}
