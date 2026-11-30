//! WASAPI shared-mode audio latency/APO auditing, low-level input hook benchmarking,
//! and clipboard lock-owner detection for `win-turbo`.

use std::ffi::OsStr;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::core::{Error as WinError, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT,
    MAX_PATH, RPC_E_CHANGED_MODE, S_FALSE, S_OK, WIN32_ERROR, WPARAM,
};
use windows::Win32::Media::Audio::{
    eRender, IAudioClient3, IMMDevice, IMMDeviceEnumerator, MMDeviceEnumerator,
    DEVICE_STATE_ACTIVE, WAVEFORMATEX,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
    COINIT_MULTITHREADED, STGM_READ,
};
use windows::Win32::System::DataExchange::GetOpenClipboardWindow;
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, REG_DWORD, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Threading::{
    GetCurrentThreadId, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Shell::PropertiesSystem::{IPropertyStore, PROPERTYKEY};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GetWindowThreadProcessId, PeekMessageW, PostThreadMessageW, SetWindowsHookExW,
    UnhookWindowsHookEx, HHOOK, MSG, PM_NOREMOVE, PM_REMOVE, WH_MOUSE_LL, WM_APP,
};

/// `PKEY_Device_FriendlyName` (`{a45c254e-df1c-4efd-8020-67d146a850e0}`, 14).
pub const PKEY_DEVICE_FRIENDLY_NAME: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_values(
        0xa45c_254e,
        0xdf1c,
        0x4efd,
        [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0],
    ),
    pid: 14,
};

/// `PKEY_AudioEndpoint_Disable_SysFx` (`{1da5d803-d492-4edd-8c23-e0c0ffee7f0e}`, 5).
pub const PKEY_AUDIO_ENDPOINT_DISABLE_SYSFX: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_values(
        0x1da5_d803,
        0xd492,
        0x4edd,
        [0x8c, 0x23, 0xe0, 0xc0, 0xff, 0xee, 0x7f, 0x0e],
    ),
    pid: 5,
};

/// Registry value name for `PKEY_AudioEndpoint_Disable_SysFx` inside `FxProperties`.
pub const FX_DISABLE_SYSFX_REG_VALUE: &str = "{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},5";

/// Registry subkey under `HKCU` containing `LowLevelHooksTimeout`.
pub const DESKTOP_REG_SUBKEY: &str = r"Control Panel\Desktop";

/// Windows default timeout (in milliseconds) for low-level input hooks when unset.
pub const DEFAULT_LOW_LEVEL_HOOKS_TIMEOUT_MS: u32 = 300;

/// Errors returned by `win-media-audit`.
#[derive(Debug, Error)]
pub enum MediaAuditError {
    /// COM initialization or interface failure.
    #[error("COM error: {0}")]
    Com(#[from] WinError),

    /// Win32 API failure with an explicit error code.
    #[error("Win32 API `{api}` failed with code {code}: {message}")]
    Win32 {
        /// Name of the failing Win32 API.
        api: &'static str,
        /// Raw Win32 error code.
        code: u32,
        /// System error description.
        message: String,
    },

    /// JSON serialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// RAII guard for COM initialization on the current thread.
///
/// Handles `S_OK`, `S_FALSE`, and `RPC_E_CHANGED_MODE` safely so `CoUninitialize` is
/// invoked if and only if this scope initialized COM.
struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init_mta() -> Result<Self, MediaAuditError> {
        // SAFETY: Initializing COM on the current thread with `COINIT_MULTITHREADED`.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(MediaAuditError::Com(WinError::from(hr)))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Balanced `CoUninitialize` matching a prior `S_OK` or `S_FALSE` from `CoInitializeEx`.
            unsafe { CoUninitialize() };
        }
    }
}

/// RAII wrapper freeing a COM task-memory allocation via `CoTaskMemFree`.
struct CoTaskMemPtr<T>(*mut T);

impl<T> CoTaskMemPtr<T> {
    fn as_ptr(&self) -> *const T {
        self.0
    }
}

impl<T> Drop for CoTaskMemPtr<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by COM (`GetId` / `GetMixFormat`) and is owned uniquely here.
            unsafe { CoTaskMemFree(Some(self.0.cast())) };
        }
    }
}

/// RAII wrapper closing an open Win32 registry key.
struct OwnedRegKey(HKEY);

impl OwnedRegKey {
    fn raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            // SAFETY: `self.0` was returned by `RegOpenKeyExW` and is owned uniquely by this guard.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

/// RAII wrapper closing a Win32 process handle.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            // SAFETY: `self.0` is a valid, uniquely owned Win32 handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// RAII wrapper uninstalling a Win32 hook via `UnhookWindowsHookEx`.
struct OwnedHook(HHOOK);

impl Drop for OwnedHook {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            // SAFETY: `self.0` was installed by `SetWindowsHookExW` and is removed exactly once.
            let _ = unsafe { UnhookWindowsHookEx(self.0) };
        }
    }
}

/// Compatibility helper bridging `HWND` and `Result<HWND>` return types cleanly.
trait IntoOptionalHwnd {
    fn into_opt_hwnd(self) -> Option<HWND>;
}

impl IntoOptionalHwnd for HWND {
    fn into_opt_hwnd(self) -> Option<HWND> {
        if self.0.is_null() {
            None
        } else {
            Some(self)
        }
    }
}

impl IntoOptionalHwnd for windows::core::Result<HWND> {
    fn into_opt_hwnd(self) -> Option<HWND> {
        self.ok().filter(|h| !h.0.is_null())
    }
}

/// Shared-mode WASAPI engine period metrics from `IAudioClient3`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioEnginePeriods {
    /// Mix format sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Number of audio channels in the shared-mode mix format.
    pub channels: u16,
    /// Bits per sample in the shared-mode mix format.
    pub bits_per_sample: u16,
    /// Default engine period in frames.
    pub default_period_frames: u32,
    /// Fundamental (granularity) period in frames.
    pub fundamental_period_frames: u32,
    /// Minimum supported low-latency period in frames.
    pub min_period_frames: u32,
    /// Maximum supported period in frames.
    pub max_period_frames: u32,
    /// Default engine period in milliseconds.
    pub default_period_ms: f64,
    /// Fundamental period in milliseconds.
    pub fundamental_period_ms: f64,
    /// Minimum supported period in milliseconds.
    pub min_period_ms: f64,
    /// Maximum supported period in milliseconds.
    pub max_period_ms: f64,
}

/// Audit summary for a single active WASAPI render endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioEndpointAudit {
    /// Full WASAPI endpoint identifier string.
    pub endpoint_id: String,
    /// Endpoint GUID portion used under `HKLM\...\MMDevices\Audio\Render`.
    pub endpoint_guid: String,
    /// Friendly display name from `PKEY_Device_FriendlyName`.
    pub friendly_name: String,
    /// `PKEY_AudioEndpoint_Disable_SysFx` read from the endpoint `IPropertyStore`.
    pub property_disable_sysfx: Option<u32>,
    /// `Disable_SysFx` DWORD read from `HKLM\...\FxProperties`.
    pub registry_disable_sysfx: Option<u32>,
    /// Read-only registry path inspected for `FxProperties`.
    pub fx_properties_reg_path: String,
    /// Shared-mode `IAudioClient3` engine period timings when activation succeeds.
    pub engine_periods: Option<AudioEnginePeriods>,
    /// Optional diagnostic note (e.g., if `IAudioClient3` activation failed).
    pub note: Option<String>,
}

/// Report produced by [`audit_audio_endpoints`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioAuditReport {
    /// Number of active render endpoints enumerated.
    pub active_render_count: usize,
    /// Detailed per-endpoint audit results.
    pub endpoints: Vec<AudioEndpointAudit>,
    /// Top-level diagnostic note (e.g., headless VM with no audio render devices).
    pub note: Option<String>,
}

/// Information about the process currently holding the Win32 clipboard lock, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardOwnerInfo {
    /// `true` if a window currently holds the clipboard open.
    pub locked: bool,
    /// Raw `HWND` numeric value if locked.
    pub hwnd: Option<usize>,
    /// Owning process ID if locked.
    pub pid: Option<u32>,
    /// Owning thread ID if locked.
    pub tid: Option<u32>,
    /// Full executable image path when `OpenProcess` + `QueryFullProcessImageNameW` succeed.
    pub process_image: Option<String>,
    /// Diagnostic note describing lock status or permission constraints.
    pub note: String,
}

/// Self-contained local message-pump probe measuring `WH_MOUSE_LL` dispatch overhead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookProbeMetrics {
    /// Whether `SetWindowsHookExW(WH_MOUSE_LL, ...)` succeeded.
    pub hook_installed: bool,
    /// Number of `PostThreadMessageW` + `PeekMessageW` pings completed.
    pub iterations: u32,
    /// Baseline average round-trip time (microseconds) without hook installed.
    pub baseline_avg_us: u64,
    /// Average round-trip time (microseconds) with a local no-op `WH_MOUSE_LL` hook active.
    pub with_hook_avg_us: u64,
    /// Diagnostic note explaining the measurement or headless limitations.
    pub note: String,
}

/// Combined input hook policy, message-pump benchmark, and clipboard lock-owner report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputHooksAndClipboardAudit {
    /// Registry path queried for `LowLevelHooksTimeout`.
    pub hooks_timeout_reg_path: String,
    /// Configured `LowLevelHooksTimeout` in milliseconds (`None` if unset in `HKCU`).
    pub low_level_hooks_timeout_ms: Option<u32>,
    /// Effective timeout in milliseconds (configured value or Windows default `300`).
    pub effective_timeout_ms: u32,
    /// Local message-pump and `WH_MOUSE_LL` hook overhead benchmark.
    pub hook_probe: HookProbeMetrics,
    /// Current Win32 clipboard lock holder.
    pub clipboard_owner: ClipboardOwnerInfo,
}

/// Combined media, audio, input-hook, and clipboard audit report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FullMediaAudit {
    /// WASAPI audio endpoints and `IAudioClient3` latency report.
    pub audio: AudioAuditReport,
    /// Input hooks and clipboard lock-owner report.
    pub input_and_clipboard: InputHooksAndClipboardAudit,
}

fn to_wide_null(input: &str) -> Vec<u16> {
    OsStr::new(input)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn open_reg_key(root: HKEY, subkey: &str) -> Result<OwnedRegKey, WIN32_ERROR> {
    let subkey_w = to_wide_null(subkey);
    let mut handle = HKEY::default();
    // SAFETY: `subkey_w` is nul-terminated UTF-16 and `handle` is a valid out-pointer.
    let status = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_QUERY_VALUE,
            &mut handle,
        )
    };
    if status == ERROR_SUCCESS {
        Ok(OwnedRegKey(handle))
    } else {
        Err(status)
    }
}

fn query_reg_dword_or_sz_u32(key: HKEY, value_name: &str) -> Option<u32> {
    let name_w = to_wide_null(value_name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut buf = [0u8; 256];
    let mut buf_len = u32::try_from(buf.len()).ok()?;

    // SAFETY: `name_w` is nul-terminated UTF-16 and `buf` has `buf_len` writable bytes.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut buf_len),
        )
    };
    if status == ERROR_FILE_NOT_FOUND || status != ERROR_SUCCESS {
        return None;
    }

    let len = usize::try_from(buf_len).ok()?.min(buf.len());
    if reg_type == REG_DWORD && len >= size_of::<u32>() {
        let arr: [u8; 4] = buf[..4].try_into().ok()?;
        return Some(u32::from_le_bytes(arr));
    }
    if reg_type == REG_SZ && len >= 2 {
        let wide: Vec<u16> = buf[..len]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        let text = String::from_utf16_lossy(&wide);
        return text.trim().parse::<u32>().ok();
    }
    None
}

/// Converts a WASAPI frame count into milliseconds for a given `sample_rate_hz`.
#[must_use]
pub fn frames_to_ms(frames: u32, sample_rate_hz: u32) -> f64 {
    if sample_rate_hz == 0 {
        return 0.0;
    }
    f64::from(frames) * 1000.0 / f64::from(sample_rate_hz)
}

/// Extracts the `{GUID}` suffix from a WASAPI endpoint ID like `{0.0.0.00000000}.{GUID}`.
#[must_use]
pub fn extract_endpoint_guid(endpoint_id: &str) -> &str {
    endpoint_id
        .rsplit_once("}.")
        .map_or(endpoint_id, |(_, guid)| guid)
}

fn read_device_id(device: &IMMDevice) -> Result<String, MediaAuditError> {
    // SAFETY: `GetId` allocates a COM task-memory UTF-16 string owned by the caller.
    let raw_pwstr: PWSTR = unsafe { device.GetId()? };
    let _guard = CoTaskMemPtr(raw_pwstr.0);
    // SAFETY: `raw_pwstr` is a valid nul-terminated UTF-16 string returned by `IMMDevice::GetId`.
    let text = unsafe { raw_pwstr.to_string() }.unwrap_or_default();
    Ok(text)
}

fn read_endpoint_properties(device: &IMMDevice) -> (String, Option<u32>) {
    // SAFETY: Opening the endpoint's read-only COM property store.
    let Ok(store): Result<IPropertyStore, _> = (unsafe { device.OpenPropertyStore(STGM_READ) })
    else {
        return ("<unavailable>".to_owned(), None);
    };

    // SAFETY: `PKEY_DEVICE_FRIENDLY_NAME` is a valid `PROPERTYKEY` reference.
    let friendly = unsafe { store.GetValue(&PKEY_DEVICE_FRIENDLY_NAME) }
        .map(|pv| pv.to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "<unnamed audio endpoint>".to_owned());

    // SAFETY: `PKEY_AUDIO_ENDPOINT_DISABLE_SYSFX` is a valid `PROPERTYKEY` reference.
    let disable_sysfx = unsafe { store.GetValue(&PKEY_AUDIO_ENDPOINT_DISABLE_SYSFX) }
        .ok()
        .and_then(|pv| pv.to_string().trim().parse::<u32>().ok());

    (friendly, disable_sysfx)
}

fn query_fx_properties_disable_sysfx(endpoint_guid: &str) -> (String, Option<u32>) {
    let subkey = format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render\{endpoint_guid}\FxProperties"
    );
    let full_path = format!(r"HKLM\{subkey}");
    let val = open_reg_key(HKEY_LOCAL_MACHINE, &subkey)
        .ok()
        .and_then(|key| query_reg_dword_or_sz_u32(key.raw(), FX_DISABLE_SYSFX_REG_VALUE));
    (full_path, val)
}

fn query_audio_client_periods(device: &IMMDevice) -> Result<AudioEnginePeriods, WinError> {
    // SAFETY: Activating `IAudioClient3` on a valid `IMMDevice` in `CLSCTX_ALL`.
    let client: IAudioClient3 = unsafe { device.Activate(CLSCTX_ALL, None)? };

    // SAFETY: `GetMixFormat` allocates a `WAVEFORMATEX` via COM task memory owned by the caller.
    let raw_fmt: *mut WAVEFORMATEX = unsafe { client.GetMixFormat()? };
    let fmt_guard = CoTaskMemPtr(raw_fmt);

    // SAFETY: `raw_fmt` is a non-null, properly aligned `WAVEFORMATEX` returned by `GetMixFormat`.
    let (sample_rate_hz, channels, bits_per_sample) = unsafe {
        let f = &*fmt_guard.as_ptr();
        (f.nSamplesPerSec, f.nChannels, f.wBitsPerSample)
    };

    let mut default_frames: u32 = 0;
    let mut fundamental_frames: u32 = 0;
    let mut min_frames: u32 = 0;
    let mut max_frames: u32 = 0;

    // SAFETY: `fmt_guard.as_ptr()` is valid and all four period out-pointers are writable `u32`s.
    unsafe {
        client.GetSharedModeEnginePeriod(
            fmt_guard.as_ptr(),
            &mut default_frames,
            &mut fundamental_frames,
            &mut min_frames,
            &mut max_frames,
        )?;
    }

    Ok(AudioEnginePeriods {
        sample_rate_hz,
        channels,
        bits_per_sample,
        default_period_frames: default_frames,
        fundamental_period_frames: fundamental_frames,
        min_period_frames: min_frames,
        max_period_frames: max_frames,
        default_period_ms: frames_to_ms(default_frames, sample_rate_hz),
        fundamental_period_ms: frames_to_ms(fundamental_frames, sample_rate_hz),
        min_period_ms: frames_to_ms(min_frames, sample_rate_hz),
        max_period_ms: frames_to_ms(max_frames, sample_rate_hz),
    })
}

/// Enumerates active WASAPI render endpoints, queries `IAudioClient3` shared-mode engine
/// periods, and inspects `Disable_SysFx` in both `IPropertyStore` and `HKLM\...\FxProperties`.
///
/// Headless environments with zero audio render devices return a valid empty report cleanly.
///
/// # Errors
/// Returns [`MediaAuditError::Com`] if COM initialization or `MMDeviceEnumerator` creation fails.
pub fn audit_audio_endpoints() -> Result<AudioAuditReport, MediaAuditError> {
    let _com = ComGuard::init_mta()?;

    // SAFETY: COM is initialized on this thread; instantiating the system `MMDeviceEnumerator`.
    let enumerator: IMMDeviceEnumerator =
        match unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) } {
            Ok(e) => e,
            Err(err) => {
                return Ok(AudioAuditReport {
                    active_render_count: 0,
                    endpoints: Vec::new(),
                    note: Some(format!(
                        "MMDeviceEnumerator unavailable in this environment ({}): {}",
                        err.code(),
                        err.message()
                    )),
                });
            }
        };

    // SAFETY: Enumerating active render audio endpoints through a valid `IMMDeviceEnumerator`.
    let collection = match unsafe { enumerator.EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE) } {
        Ok(c) => c,
        Err(err) => {
            return Ok(AudioAuditReport {
                active_render_count: 0,
                endpoints: Vec::new(),
                note: Some(format!(
                    "EnumAudioEndpoints failed ({}): {}",
                    err.code(),
                    err.message()
                )),
            });
        }
    };

    // SAFETY: Querying count on a valid `IMMDeviceCollection`.
    let count = unsafe { collection.GetCount()? };
    if count == 0 {
        return Ok(AudioAuditReport {
            active_render_count: 0,
            endpoints: Vec::new(),
            note: Some(
                "No active audio render endpoints detected (headless VM or audio service disabled)."
                    .to_owned(),
            ),
        });
    }

    let mut endpoints = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for idx in 0..count {
        // SAFETY: `idx` is strictly less than `count` returned by `GetCount`.
        let device = unsafe { collection.Item(idx)? };
        let endpoint_id = read_device_id(&device)?;
        let endpoint_guid = extract_endpoint_guid(&endpoint_id).to_owned();
        let (friendly_name, property_disable_sysfx) = read_endpoint_properties(&device);
        let (fx_properties_reg_path, registry_disable_sysfx) =
            query_fx_properties_disable_sysfx(&endpoint_guid);

        let (engine_periods, note) = match query_audio_client_periods(&device) {
            Ok(periods) => (Some(periods), None),
            Err(err) => (
                None,
                Some(format!(
                    "IAudioClient3 shared-mode query failed ({}): {}",
                    err.code(),
                    err.message()
                )),
            ),
        };

        endpoints.push(AudioEndpointAudit {
            endpoint_id,
            endpoint_guid,
            friendly_name,
            property_disable_sysfx,
            registry_disable_sysfx,
            fx_properties_reg_path,
            engine_periods,
            note,
        });
    }

    Ok(AudioAuditReport {
        active_render_count: endpoints.len(),
        endpoints,
        note: None,
    })
}

/// Inspects which window and process currently hold the Win32 clipboard open.
#[must_use]
pub fn inspect_clipboard_owner() -> ClipboardOwnerInfo {
    // SAFETY: `GetOpenClipboardWindow` takes no pointers and safely queries clipboard lock state.
    let raw_hwnd = unsafe { GetOpenClipboardWindow() };
    let Some(hwnd) = raw_hwnd.into_opt_hwnd() else {
        return ClipboardOwnerInfo {
            locked: false,
            hwnd: None,
            pid: None,
            tid: None,
            process_image: None,
            note: "No window currently holds the clipboard lock.".to_owned(),
        };
    };

    let mut pid: u32 = 0;
    // SAFETY: `hwnd` is a non-null window handle and `pid` is a valid out-pointer.
    let tid = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };

    let mut process_image = None;
    let mut note = format!("Clipboard is currently locked by PID {pid} (TID {tid}).");

    if pid != 0 {
        // SAFETY: Opening the process with minimal query-only access (`PROCESS_QUERY_LIMITED_INFORMATION`).
        match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
            Ok(raw_handle) => {
                let handle = OwnedHandle(raw_handle);
                let mut buf = vec![0u16; usize::try_from(MAX_PATH).unwrap_or(260) * 4];
                let mut len = u32::try_from(buf.len()).unwrap_or(1024);
                // SAFETY: `handle.raw()` is valid and `buf` has capacity for `len` UTF-16 code units.
                let query_res = unsafe {
                    QueryFullProcessImageNameW(
                        handle.raw(),
                        PROCESS_NAME_WIN32,
                        PWSTR(buf.as_mut_ptr()),
                        &mut len,
                    )
                };
                if query_res.is_ok() {
                    let count = usize::try_from(len).unwrap_or(0).min(buf.len());
                    process_image = Some(String::from_utf16_lossy(&buf[..count]));
                } else {
                    note.push_str(" (image name query unavailable)");
                }
            }
            Err(_) => {
                note.push_str(" (process image inaccessible without elevation)");
            }
        }
    }

    ClipboardOwnerInfo {
        locked: true,
        hwnd: Some(hwnd.0 as usize),
        pid: Some(pid),
        tid: Some(tid),
        process_image,
        note,
    }
}

unsafe extern "system" fn noop_ll_mouse_hook(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: Forwarding low-level mouse hook event directly to the next hook in the chain.
    unsafe { CallNextHookEx(HHOOK::default(), code, wparam, lparam) }
}

fn measure_thread_ping_avg_us(tid: u32, iterations: u32) -> u64 {
    let mut msg = MSG::default();
    // SAFETY: Initializing the current thread's message queue via `PeekMessageW(..., PM_NOREMOVE)`.
    let _ = unsafe { PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_NOREMOVE) };

    let ping_msg = WM_APP + 0x42;
    let start = Instant::now();
    let mut completed: u32 = 0;

    for i in 0..iterations {
        // SAFETY: Posting a private `WM_APP` ping to our own thread ID `tid`.
        let posted = unsafe { PostThreadMessageW(tid, ping_msg, WPARAM(i as usize), LPARAM(0)) };
        if posted.is_err() {
            continue;
        }
        // SAFETY: Draining the queued message from the current thread's message queue.
        while unsafe { PeekMessageW(&mut msg, HWND::default(), ping_msg, ping_msg, PM_REMOVE) }
            .as_bool()
        {
            if msg.message == ping_msg {
                completed = completed.saturating_add(1);
                break;
            }
        }
    }

    if completed == 0 {
        return 0;
    }
    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    elapsed_us / u64::from(completed)
}

fn benchmark_local_mouse_hook(iterations: u32) -> HookProbeMetrics {
    // SAFETY: `GetCurrentThreadId` has no preconditions and returns the calling thread's ID.
    let tid = unsafe { GetCurrentThreadId() };
    let baseline_avg_us = measure_thread_ping_avg_us(tid, iterations);

    // SAFETY: Installing a local no-op `WH_MOUSE_LL` hook on the current process; immediately wrapped in `OwnedHook` for RAII removal.
    let hook_res = unsafe {
        SetWindowsHookExW(
            WH_MOUSE_LL,
            Some(noop_ll_mouse_hook),
            HINSTANCE::default(),
            0,
        )
    };

    match hook_res {
        Ok(hhook) => {
            let _hook_guard = OwnedHook(hhook);
            let with_hook_avg_us = measure_thread_ping_avg_us(tid, iterations);
            HookProbeMetrics {
                hook_installed: true,
                iterations,
                baseline_avg_us,
                with_hook_avg_us,
                note: "Installed temporary WH_MOUSE_LL hook, timed thread message-pump ping, and cleanly unhooked via RAII Drop."
                    .to_owned(),
            }
        }
        Err(err) => HookProbeMetrics {
            hook_installed: false,
            iterations,
            baseline_avg_us,
            with_hook_avg_us: baseline_avg_us,
            note: format!(
                "SetWindowsHookExW(WH_MOUSE_LL) skipped in restricted/headless session ({}): {}",
                err.code(),
                err.message()
            ),
        },
    }
}

/// Audits `HKCU\Control Panel\Desktop\LowLevelHooksTimeout`, runs a local `WH_MOUSE_LL`
/// message-pump probe, and inspects the current clipboard lock owner.
#[must_use]
pub fn audit_input_hooks_and_clipboard() -> InputHooksAndClipboardAudit {
    let configured_timeout = open_reg_key(HKEY_CURRENT_USER, DESKTOP_REG_SUBKEY)
        .ok()
        .and_then(|key| query_reg_dword_or_sz_u32(key.raw(), "LowLevelHooksTimeout"));

    let effective_timeout_ms = configured_timeout.unwrap_or(DEFAULT_LOW_LEVEL_HOOKS_TIMEOUT_MS);
    let hook_probe = benchmark_local_mouse_hook(32);
    let clipboard_owner = inspect_clipboard_owner();

    InputHooksAndClipboardAudit {
        hooks_timeout_reg_path: format!(r"HKCU\{DESKTOP_REG_SUBKEY}\LowLevelHooksTimeout"),
        low_level_hooks_timeout_ms: configured_timeout,
        effective_timeout_ms,
        hook_probe,
        clipboard_owner,
    }
}

/// Runs both the WASAPI audio audit and the input-hooks/clipboard audit.
///
/// # Errors
/// Propagates unrecoverable COM initialization errors from [`audit_audio_endpoints`].
pub fn run_full_media_audit() -> Result<FullMediaAudit, MediaAuditError> {
    let audio = audit_audio_endpoints()?;
    let input_and_clipboard = audit_input_hooks_and_clipboard();
    Ok(FullMediaAudit {
        audio,
        input_and_clipboard,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn property_keys_and_period_math_are_accurate() {
        assert_eq!(PKEY_DEVICE_FRIENDLY_NAME.pid, 14);
        assert_eq!(PKEY_DEVICE_FRIENDLY_NAME.fmtid.data1, 0xa45c_254e);
        assert_eq!(PKEY_AUDIO_ENDPOINT_DISABLE_SYSFX.pid, 5);
        assert_eq!(PKEY_AUDIO_ENDPOINT_DISABLE_SYSFX.fmtid.data1, 0x1da5_d803);

        // 480 frames @ 48 kHz = 10.0 ms; 128 frames @ 48 kHz = 2.6667 ms.
        let ten_ms = frames_to_ms(480, 48_000);
        assert!((ten_ms - 10.0).abs() < 1e-9);
        assert!((frames_to_ms(480, 0) - 0.0).abs() < 1e-9);

        assert_eq!(
            extract_endpoint_guid("{0.0.0.00000000}.{11111111-2222-3333-4444-555555555555}"),
            "{11111111-2222-3333-4444-555555555555}"
        );
    }

    #[test]
    fn audit_audio_endpoints_headless_smoke() {
        let report = audit_audio_endpoints().expect("audio audit must not fail on headless hosts");
        assert_eq!(report.active_render_count, report.endpoints.len());
        if report.endpoints.is_empty() {
            assert!(report.note.is_some());
        }
    }

    #[test]
    fn inspect_clipboard_owner_non_panicking_smoke() {
        let info = inspect_clipboard_owner();
        assert!(!info.note.is_empty());
        if !info.locked {
            assert!(info.hwnd.is_none());
            assert!(info.pid.is_none());
        }
    }

    #[test]
    fn audit_input_hooks_and_json_serialization_smoke() {
        let report = audit_input_hooks_and_clipboard();
        assert!(report.effective_timeout_ms > 0);
        assert_eq!(report.hook_probe.iterations, 32);
        assert!(!report.hook_probe.note.is_empty());

        let json = serde_json::to_string(&report).expect("report should serialize to JSON");
        let parsed: InputHooksAndClipboardAudit =
            serde_json::from_str(&json).expect("report should round-trip from JSON");
        assert_eq!(parsed, report);
    }
}
