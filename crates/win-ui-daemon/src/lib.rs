#![cfg(windows)]

pub mod actions;
pub mod clipboard;
pub mod math;
pub mod query;
pub mod renderer;

use std::cell::RefCell;
use std::collections::HashMap;
use std::mem::size_of;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{collect_self_metrics, to_wide_null, OwnedHandle, ProcessSelfMetrics, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    BOOL, ERROR_BROKEN_PIPE, ERROR_NO_DATA, GENERIC_READ, GENERIC_WRITE, HANDLE, HINSTANCE,
    HMODULE, HWND, LPARAM, LRESULT, WIN32_ERROR, WPARAM,
};
use windows::Win32::Graphics::Gdi::ValidateRect;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows::Win32::System::Console::SetConsoleCtrlHandler;
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, RemoveClipboardFormatListener,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, VK_DOWN,
    VK_ESCAPE, VK_RETURN, VK_SPACE, VK_TAB, VK_UP, VK_V,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, GetWindowTextW,
    GetWindowThreadProcessId, PeekMessageW, PostQuitMessage, RegisterClassExW,
    SetForegroundWindow, ShowWindow, TranslateMessage, UnregisterClassW, CS_HREDRAW, CS_VREDRAW,
    EVENT_SYSTEM_FOREGROUND, HMENU, MSG, PM_REMOVE, SW_HIDE, SW_SHOW, SW_SHOWNOACTIVATE,
    WA_INACTIVE, WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS, WM_ACTIVATE, WM_CHAR,
    WM_CLIPBOARDUPDATE, WM_DESTROY, WM_HOTKEY, WM_KEYDOWN, WM_PAINT, WNDCLASSEXW, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP,
};

use actions::{center_window_on_active_monitor, launch_shell_target, lock_workstation};
use clipboard::read_clipboard_unicode;
pub use clipboard::{
    default_clipboard_path, write_clipboard_unicode, ClipboardRing, MAX_CLIPBOARD_ENTRY_BYTES,
};
pub use math::{eval_expression, evaluate_math_query, MathError, MathEval};
use query::{default_recent_path, AsyncPipeQueryWorker, WM_APP_QUERY_RESULTS};
pub use query::{
    rank_index_hits, resolve_instant_items, LauncherItem, RecentLaunchTracker, ResultKind,
    MAX_VISIBLE_RESULTS,
};
pub use renderer::{D2dRenderer, LauncherViewState, LAUNCHER_HEIGHT, LAUNCHER_WIDTH};

pub const DEFAULT_INDEX_PIPE: &str = r"\\.\pipe\win-turbo-index";
const LAUNCHER_HOTKEY_ID: i32 = 0x5754;
const CLIPBOARD_HOTKEY_ID: i32 = 0x5755;

static DAEMON_STOP: AtomicBool = AtomicBool::new(false);
static CLASS_SEQ: AtomicU64 = AtomicU64::new(1);
static WINDOW_VISIBLE: AtomicBool = AtomicBool::new(false);
static FOCUS_CHANGE_COUNT: AtomicU64 = AtomicU64::new(0);
static LAST_FOCUSED_TITLE: Mutex<String> = Mutex::new(String::new());
static SHARED_CLIPBOARD: Mutex<Option<ClipboardRing>> = Mutex::new(None);

thread_local! {
    static INTERACTIVE_HOSTS: RefCell<HashMap<isize, InteractiveSession>> = RefCell::new(HashMap::new());
}

#[derive(Debug, Error)]
pub enum UiError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(String),

    #[error("Index pipe protocol error: {0}")]
    Pipe(String),
}

pub type UiResult<T> = Result<T, UiError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexHit {
    pub frn: u64,
    pub path: String,
    pub is_dir: bool,
    pub attributes: u32,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum IndexPipeResponse {
    Hits { hits: Vec<IndexHit>, elapsed_us: u64 },
    Error { message: String },
    #[serde(other)]
    Other,
}

pub fn query_ntfs_index_pipe(
    pipe_name: &str,
    pattern: &str,
    limit: usize,
) -> UiResult<(Vec<IndexHit>, u64)> {
    let wide = to_wide_null(pipe_name);
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 local Named Pipe path.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(index_pipe)", e))?;

    // SAFETY: `raw` was just returned by `CreateFileW`.
    let pipe = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(index_pipe)")? };

    let req = serde_json::json!({
        "cmd": "query",
        "pattern": pattern,
        "limit": limit,
    });
    let mut payload = serde_json::to_vec(&req)?;
    payload.push(b'\n');

    let mut remaining: &[u8] = &payload;
    while !remaining.is_empty() {
        let mut written = 0u32;
        // SAFETY: `pipe.raw()` and `remaining` are valid for the duration of `WriteFile`.
        unsafe { WriteFile(pipe.raw(), Some(remaining), Some(&mut written), None) }
            .map_err(|e| WinError::from_windows("WriteFile(index_pipe)", e))?;
        if written == 0 {
            return Err(UiError::Pipe("zero bytes written".to_string()));
        }
        remaining = &remaining[written as usize..];
    }

    let mut acc = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let mut read_n = 0u32;
        // SAFETY: `pipe.raw()` and `chunk` are valid.
        let res = unsafe { ReadFile(pipe.raw(), Some(&mut chunk), Some(&mut read_n), None) };
        if let Err(err) = res {
            let code = WIN32_ERROR::from_error(&err);
            if code == Some(ERROR_BROKEN_PIPE) || code == Some(ERROR_NO_DATA) {
                break;
            }
            return Err(WinError::from_windows("ReadFile(index_pipe)", err).into());
        }
        if read_n == 0 {
            break;
        }
        let slice = &chunk[..read_n as usize];
        if let Some(nl) = memchr::memchr(b'\n', slice) {
            acc.extend_from_slice(&slice[..nl]);
            break;
        }
        acc.extend_from_slice(slice);
    }

    let text = String::from_utf8(acc).map_err(|e| UiError::Pipe(e.to_string()))?;
    match serde_json::from_str::<IndexPipeResponse>(&text)? {
        IndexPipeResponse::Hits { hits, elapsed_us } => Ok((hits, elapsed_us)),
        IndexPipeResponse::Error { message } => Err(UiError::Pipe(message)),
        IndexPipeResponse::Other => Err(UiError::Pipe("unexpected pipe response".to_string())),
    }
}

pub struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    pub fn init_sta() -> UiResult<Self> {
        // SAFETY: Initializes COM STA on the current UI thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        let should_uninit = hr.is_ok();
        Ok(Self { should_uninit })
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Paired 1:1 with successful `CoInitializeEx` on the same thread.
            unsafe { CoUninitialize() };
        }
    }
}

pub struct OwnedWinEventHook(HWINEVENTHOOK);

impl OwnedWinEventHook {
    pub fn register_foreground() -> UiResult<Self> {
        // SAFETY: `WINEVENT_OUTOFCONTEXT` delivers events on our message loop without DLL injection.
        let hook = unsafe {
            SetWinEventHook(
                EVENT_SYSTEM_FOREGROUND,
                EVENT_SYSTEM_FOREGROUND,
                HMODULE::default(),
                Some(win_event_proc),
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
            // SAFETY: `self.0` was created by `SetWinEventHook` and is unhooked once.
            let _ = unsafe { UnhookWinEvent(self.0) };
        }
    }
}

unsafe extern "system" fn win_event_proc(
    _hook: HWINEVENTHOOK,
    _event: u32,
    hwnd: HWND,
    _id_object: i32,
    _id_child: i32,
    _id_event_thread: u32,
    _event_time: u32,
) {
    if hwnd.is_invalid() {
        return;
    }
    let mut buf = [0u16; 256];
    // SAFETY: `buf` is a valid 256-element UTF-16 buffer.
    let len = unsafe { GetWindowTextW(hwnd, &mut buf) };
    let mut pid = 0u32;
    // SAFETY: `hwnd` is valid and `&mut pid` is a valid out-pointer.
    let _ = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };

    let title = if len > 0 {
        String::from_utf16_lossy(&buf[..len as usize])
    } else {
        format!("pid:{pid}")
    };
    FOCUS_CHANGE_COUNT.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut guard) = LAST_FOCUSED_TITLE.lock() {
        *guard = title;
    }
}

struct InteractiveSession {
    renderer: Rc<D2dRenderer>,
    worker: AsyncPipeQueryWorker,
    query: String,
    selected: usize,
    cached_hits: Vec<IndexHit>,
    items: Vec<LauncherItem>,
    recent: RecentLaunchTracker,
    clipboard_path: PathBuf,
    recent_path: PathBuf,
    last_pipe_us: Option<u64>,
    pipe_online: bool,
    last_gen: u64,
    suppress_deactivate: bool,
}

impl InteractiveSession {
    fn refresh_instant_and_render(&mut self) {
        let items = if let Ok(guard) = SHARED_CLIPBOARD.lock() {
            let empty_ring = ClipboardRing::new(1);
            let ring = guard.as_ref().unwrap_or(&empty_ring);
            resolve_instant_items(
                &self.query,
                ring,
                &self.cached_hits,
                &self.recent,
                MAX_VISIBLE_RESULTS,
            )
        } else {
            Vec::new()
        };
        if self.selected >= items.len() {
            self.selected = items.len().saturating_sub(1);
        }
        self.items = items;

        let status = self.build_status_text();
        let view = LauncherViewState {
            query: &self.query,
            items: &self.items,
            selected: self.selected,
            status_right: &status,
            placeholder: "Search files, =math, >clip, >lock...",
        };
        let _ = self.renderer.render_state(&view);
    }

    fn build_status_text(&self) -> String {
        let trimmed = self.query.trim_start();
        if trimmed.starts_with('=') {
            "MATH".to_string()
        } else if trimmed.starts_with(">clip") {
            let count = SHARED_CLIPBOARD
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(ClipboardRing::len))
                .unwrap_or(0);
            format!("CLIP • {count}")
        } else if trimmed.starts_with('>') {
            "COMMAND".to_string()
        } else if self.pipe_online {
            if let Some(us) = self.last_pipe_us {
                format!("{} hits • {us} µs", self.items.len())
            } else {
                format!("{} hits", self.items.len())
            }
        } else {
            "LOCAL".to_string()
        }
    }

    fn submit_query(&mut self) {
        self.selected = 0;
        self.refresh_instant_and_render();
        let trimmed = self.query.trim_start();
        if !trimmed.starts_with('=') && !trimmed.starts_with('>') {
            self.last_gen = self.worker.submit(self.query.clone(), MAX_VISIBLE_RESULTS);
        } else if let Some(arg) = trimmed.strip_prefix(">copy-path").map(str::trim) {
            if !arg.is_empty() {
                self.last_gen = self.worker.submit(arg.to_string(), MAX_VISIBLE_RESULTS);
            }
        }
    }
}

struct InteractiveHostGuard(isize);

impl Drop for InteractiveHostGuard {
    fn drop(&mut self) {
        let session = INTERACTIVE_HOSTS.with(|hosts| hosts.borrow_mut().remove(&self.0));
        if let Some(s) = session {
            let _ = s.recent.save_to_path(&s.recent_path);
            if let Ok(mut guard) = SHARED_CLIPBOARD.lock() {
                if let Some(ring) = guard.as_mut() {
                    if ring.is_dirty() {
                        let _ = ring.save_to_path(&s.clipboard_path);
                    }
                }
            }
        }
    }
}

pub struct LauncherWindow {
    hwnd: HWND,
    hinstance: HINSTANCE,
    class_name_wide: Vec<u16>,
    hotkey_registered: bool,
    clip_hotkey_registered: bool,
    clipboard_listening: bool,
    renderer: Rc<D2dRenderer>,
}

impl LauncherWindow {
    pub fn create(register_hotkey: bool, listen_clipboard: bool) -> UiResult<Self> {
        // SAFETY: `GetModuleHandleW(None)` returns the current executable module handle.
        let module = unsafe { GetModuleHandleW(None) }
            .map_err(|e| WinError::from_windows("GetModuleHandleW(self)", e))?;
        let hinstance: HINSTANCE = module.into();

        let seq = CLASS_SEQ.fetch_add(1, Ordering::Relaxed);
        let class_name = format!("WinTurboUiLauncher_{}_{}", std::process::id(), seq);
        let class_name_wide = to_wide_null(&class_name);
        let title_wide = to_wide_null("win-turbo launcher");

        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(launcher_wnd_proc),
            hInstance: hinstance,
            lpszClassName: PCWSTR(class_name_wide.as_ptr()),
            ..Default::default()
        };

        // SAFETY: `wc` is properly sized and `class_name_wide` outlives registration.
        let atom = unsafe { RegisterClassExW(&wc) };
        if atom == 0 {
            return Err(WinError::last_os("RegisterClassExW").into());
        }

        // SAFETY: Creates a hidden topmost tool window (`WS_POPUP` without `WS_VISIBLE`).
        let hwnd_res = unsafe {
            CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                PCWSTR(class_name_wide.as_ptr()),
                PCWSTR(title_wide.as_ptr()),
                WS_POPUP,
                120,
                120,
                LAUNCHER_WIDTH as i32,
                LAUNCHER_HEIGHT as i32,
                HWND::default(),
                HMENU::default(),
                hinstance,
                None,
            )
        };

        let hwnd = match hwnd_res {
            Ok(h) => h,
            Err(err) => {
                // SAFETY: Unregisters window class on window creation failure.
                let _ = unsafe { UnregisterClassW(PCWSTR(class_name_wide.as_ptr()), hinstance) };
                return Err(WinError::from_windows("CreateWindowExW", err).into());
            }
        };

        let renderer = match D2dRenderer::new(hwnd, LAUNCHER_WIDTH, LAUNCHER_HEIGHT) {
            Ok(r) => Rc::new(r),
            Err(err) => {
                // SAFETY: Destroys window and class before returning error.
                let _ = unsafe { DestroyWindow(hwnd) };
                // SAFETY: Window associated with class has been destroyed.
                let _ = unsafe { UnregisterClassW(PCWSTR(class_name_wide.as_ptr()), hinstance) };
                return Err(err);
            }
        };

        let hotkey_registered = if register_hotkey {
            // SAFETY: Registers global `Alt+Space` hotkey bound to `hwnd`.
            unsafe {
                RegisterHotKey(
                    hwnd,
                    LAUNCHER_HOTKEY_ID,
                    MOD_ALT | MOD_NOREPEAT,
                    u32::from(VK_SPACE.0),
                )
            }
            .is_ok()
        } else {
            false
        };

        let clip_hotkey_registered = if register_hotkey {
            // SAFETY: Registers global `Ctrl+Shift+V` hotkey bound to `hwnd`.
            unsafe {
                RegisterHotKey(
                    hwnd,
                    CLIPBOARD_HOTKEY_ID,
                    MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT,
                    u32::from(VK_V.0),
                )
            }
            .is_ok()
        } else {
            false
        };

        let clipboard_listening = if listen_clipboard {
            // SAFETY: Subscribes `hwnd` to `WM_CLIPBOARDUPDATE` notifications.
            unsafe { AddClipboardFormatListener(hwnd) }.is_ok()
        } else {
            false
        };

        Ok(Self {
            hwnd,
            hinstance,
            class_name_wide,
            hotkey_registered,
            clip_hotkey_registered,
            clipboard_listening,
            renderer,
        })
    }

    #[inline]
    pub fn hwnd(&self) -> HWND {
        self.hwnd
    }

    pub fn render(&self, query: &str, items: &[String]) -> UiResult<()> {
        self.renderer.render_frame(query, items)
    }

    pub fn render_state(&self, state: &LauncherViewState<'_>) -> UiResult<()> {
        self.renderer.render_state(state)
    }

    pub fn set_visible(&self, visible: bool) {
        let cmd = if visible { SW_SHOWNOACTIVATE } else { SW_HIDE };
        WINDOW_VISIBLE.store(visible, Ordering::Release);
        // SAFETY: `self.hwnd` is a valid launcher window handle.
        let _ = unsafe { ShowWindow(self.hwnd, cmd) };
    }

    pub fn drain_messages(&self) {
        let mut msg = MSG::default();
        // SAFETY: Non-blocking message pump drain on current UI thread.
        while unsafe { PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_REMOVE) }.as_bool() {
            // SAFETY: `msg` was retrieved by `PeekMessageW`.
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

impl Drop for LauncherWindow {
    fn drop(&mut self) {
        if self.clipboard_listening {
            // SAFETY: `self.hwnd` is still valid; removes clipboard listener before destroy.
            let _ = unsafe { RemoveClipboardFormatListener(self.hwnd) };
        }
        if self.hotkey_registered {
            // SAFETY: Unregisters `Alt+Space` hotkey.
            let _ = unsafe { UnregisterHotKey(self.hwnd, LAUNCHER_HOTKEY_ID) };
        }
        if self.clip_hotkey_registered {
            // SAFETY: Unregisters `Ctrl+Shift+V` hotkey.
            let _ = unsafe { UnregisterHotKey(self.hwnd, CLIPBOARD_HOTKEY_ID) };
        }
        // SAFETY: `self.hwnd` is exclusively owned by `LauncherWindow`.
        let _ = unsafe { DestroyWindow(self.hwnd) };
        // SAFETY: No windows of this unique class remain.
        let _ = unsafe {
            UnregisterClassW(PCWSTR(self.class_name_wide.as_ptr()), self.hinstance)
        };
    }
}

fn show_and_focus_launcher(hwnd: HWND, preset_query: Option<&str>) {
    center_window_on_active_monitor(hwnd, LAUNCHER_WIDTH as i32, LAUNCHER_HEIGHT as i32);
    INTERACTIVE_HOSTS.with(|hosts| {
        if let Some(session) = hosts.borrow_mut().get_mut(&(hwnd.0 as isize)) {
            session.suppress_deactivate = true;
            if let Some(q) = preset_query {
                session.query = q.to_string();
            } else {
                session.query.clear();
            }
            session.submit_query();
        }
    });
    WINDOW_VISIBLE.store(true, Ordering::Release);
    // SAFETY: `hwnd` is a valid window owned by this thread.
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
    }
    INTERACTIVE_HOSTS.with(|hosts| {
        if let Some(session) = hosts.borrow_mut().get_mut(&(hwnd.0 as isize)) {
            session.suppress_deactivate = false;
        }
    });
}

fn hide_launcher(hwnd: HWND) {
    WINDOW_VISIBLE.store(false, Ordering::Release);
    // SAFETY: `hwnd` is a valid window owned by this thread.
    let _ = unsafe { ShowWindow(hwnd, SW_HIDE) };
}

fn handle_keydown(hwnd: HWND, vk: u16) -> bool {
    let mut handled = false;
    let mut action_to_run: Option<LauncherItem> = None;

    INTERACTIVE_HOSTS.with(|hosts| {
        let mut map = hosts.borrow_mut();
        let Some(session) = map.get_mut(&(hwnd.0 as isize)) else {
            return;
        };

        if vk == VK_ESCAPE.0 {
            handled = true;
            hide_launcher(hwnd);
            return;
        }
        if vk == VK_UP.0 {
            handled = true;
            session.selected = session.selected.saturating_sub(1);
            session.refresh_instant_and_render();
            return;
        }
        if vk == VK_DOWN.0 {
            handled = true;
            if !session.items.is_empty() {
                let max_idx = session.items.len().min(MAX_VISIBLE_RESULTS) - 1;
                session.selected = (session.selected + 1).min(max_idx);
                session.refresh_instant_and_render();
            }
            return;
        }
        if vk == VK_TAB.0 {
            handled = true;
            if let Some(item) = session.items.get(session.selected).cloned() {
                match item.kind {
                    ResultKind::Cmd if item.payload == "cmd:open-clip" => {
                        session.query = ">clip ".to_string();
                        session.submit_query();
                    }
                    ResultKind::Cmd if item.payload == "cmd:open-copy-path" => {
                        session.query = ">copy-path ".to_string();
                        session.submit_query();
                    }
                    ResultKind::Dir => {
                        session.query = format!("{}\\", item.payload.trim_end_matches('\\'));
                        session.submit_query();
                    }
                    _ => {}
                }
            }
            return;
        }
        if vk == VK_RETURN.0 {
            handled = true;
            action_to_run = session.items.get(session.selected).cloned();
        }
    });

    if let Some(item) = action_to_run {
        execute_launcher_item(hwnd, &item);
    }
    handled
}

fn execute_launcher_item(hwnd: HWND, item: &LauncherItem) {
    match item.kind {
        ResultKind::Math => {
            if !item.payload.is_empty() {
                let _ = write_clipboard_unicode(hwnd, &item.payload);
                if let Ok(mut guard) = SHARED_CLIPBOARD.lock() {
                    if let Some(ring) = guard.as_mut() {
                        ring.push(item.payload.clone());
                    }
                }
                hide_launcher(hwnd);
            }
        }
        ResultKind::Clip => {
            if !item.payload.is_empty() {
                let _ = write_clipboard_unicode(hwnd, &item.payload);
                hide_launcher(hwnd);
            }
        }
        ResultKind::Dir | ResultKind::File | ResultKind::App => {
            if !item.payload.is_empty() {
                INTERACTIVE_HOSTS.with(|hosts| {
                    if let Some(session) = hosts.borrow_mut().get_mut(&(hwnd.0 as isize)) {
                        session.recent.record(&item.payload);
                        let _ = session.recent.save_to_path(&session.recent_path);
                    }
                });
                hide_launcher(hwnd);
                let _ = launch_shell_target(hwnd, &item.payload);
            }
        }
        ResultKind::Cmd => match item.payload.as_str() {
            "cmd:lock" => {
                hide_launcher(hwnd);
                let _ = lock_workstation();
            }
            "cmd:quit" => {
                DAEMON_STOP.store(true, Ordering::Release);
                // SAFETY: Signals message loop exit on clean quit command.
                unsafe { PostQuitMessage(0) };
            }
            "cmd:clear-clip" => {
                let clip_path = INTERACTIVE_HOSTS.with(|hosts| {
                    hosts
                        .borrow()
                        .get(&(hwnd.0 as isize))
                        .map(|s| s.clipboard_path.clone())
                });
                if let Ok(mut guard) = SHARED_CLIPBOARD.lock() {
                    if let Some(ring) = guard.as_mut() {
                        ring.clear();
                        if let Some(p) = clip_path {
                            let _ = ring.save_to_path(&p);
                        }
                    }
                }
                INTERACTIVE_HOSTS.with(|hosts| {
                    if let Some(session) = hosts.borrow_mut().get_mut(&(hwnd.0 as isize)) {
                        session.refresh_instant_and_render();
                    }
                });
            }
            "cmd:open-clip" => {
                INTERACTIVE_HOSTS.with(|hosts| {
                    if let Some(session) = hosts.borrow_mut().get_mut(&(hwnd.0 as isize)) {
                        session.query = ">clip ".to_string();
                        session.submit_query();
                    }
                });
            }
            "cmd:open-copy-path" => {
                INTERACTIVE_HOSTS.with(|hosts| {
                    if let Some(session) = hosts.borrow_mut().get_mut(&(hwnd.0 as isize)) {
                        session.query = ">copy-path ".to_string();
                        session.submit_query();
                    }
                });
            }
            other => {
                if let Some(path) = other.strip_prefix("cmd:copy-path:") {
                    if !path.is_empty() {
                        let _ = write_clipboard_unicode(hwnd, path);
                        hide_launcher(hwnd);
                    }
                }
            }
        },
        ResultKind::Info => {}
    }
}

fn handle_char_input(hwnd: HWND, wparam: WPARAM) {
    let Some(ch) = u32::try_from(wparam.0).ok().and_then(char::from_u32) else {
        return;
    };

    INTERACTIVE_HOSTS.with(|hosts| {
        let mut map = hosts.borrow_mut();
        let Some(session) = map.get_mut(&(hwnd.0 as isize)) else {
            return;
        };

        if ch == '\x08' {
            session.query.pop();
            session.submit_query();
        } else if ch == '\x7f' {
            let trimmed = session.query.trim_end();
            let cut = trimmed
                .rfind(|c: char| c.is_whitespace() || c == '\\' || c == '/')
                .map(|i| i + 1)
                .unwrap_or(0);
            session.query.truncate(cut);
            session.submit_query();
        } else if !ch.is_control() {
            session.query.push(ch);
            session.submit_query();
        }
    });
}

unsafe extern "system" fn launcher_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_HOTKEY if wparam.0 as i32 == LAUNCHER_HOTKEY_ID => {
            if WINDOW_VISIBLE.load(Ordering::Acquire) {
                hide_launcher(hwnd);
            } else {
                show_and_focus_launcher(hwnd, None);
            }
            LRESULT(0)
        }
        WM_HOTKEY if wparam.0 as i32 == CLIPBOARD_HOTKEY_ID => {
            show_and_focus_launcher(hwnd, Some(">clip "));
            LRESULT(0)
        }
        WM_KEYDOWN => {
            if handle_keydown(hwnd, (wparam.0 & 0xFFFF) as u16) {
                LRESULT(0)
            } else {
                // SAFETY: Delegates unhandled keys to default window proc.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
        WM_CHAR => {
            handle_char_input(hwnd, wparam);
            LRESULT(0)
        }
        WM_APP_QUERY_RESULTS => {
            INTERACTIVE_HOSTS.with(|hosts| {
                let mut map = hosts.borrow_mut();
                if let Some(session) = map.get_mut(&(hwnd.0 as isize)) {
                    if let Some(res) = session.worker.take_latest() {
                        session.pipe_online = res.pipe_ok;
                        session.last_pipe_us = res.pipe_ok.then_some(res.elapsed_us);
                        if res.pipe_ok {
                            session.cached_hits = res.hits;
                        }
                        if res.generation >= session.last_gen || !session.cached_hits.is_empty() {
                            session.refresh_instant_and_render();
                        }
                    }
                }
            });
            LRESULT(0)
        }
        WM_ACTIVATE => {
            let state = (wparam.0 & 0xFFFF) as u32;
            if state == WA_INACTIVE && WINDOW_VISIBLE.load(Ordering::Acquire) {
                let should_hide = INTERACTIVE_HOSTS.with(|hosts| {
                    hosts
                        .borrow()
                        .get(&(hwnd.0 as isize))
                        .is_some_and(|s| !s.suppress_deactivate)
                });
                if should_hide {
                    hide_launcher(hwnd);
                }
            }
            LRESULT(0)
        }
        WM_CLIPBOARDUPDATE => {
            if let Some(text) = read_clipboard_unicode(hwnd) {
                let clip_path = INTERACTIVE_HOSTS.with(|hosts| {
                    hosts
                        .borrow()
                        .get(&(hwnd.0 as isize))
                        .map(|s| s.clipboard_path.clone())
                });
                if let Ok(mut guard) = SHARED_CLIPBOARD.lock() {
                    if let Some(ring) = guard.as_mut() {
                        if ring.push(text) {
                            if let Some(path) = clip_path {
                                let _ = ring.save_debounced(&path, Duration::from_secs(1));
                            }
                        }
                    }
                }
                INTERACTIVE_HOSTS.with(|hosts| {
                    if let Some(session) = hosts.borrow_mut().get_mut(&(hwnd.0 as isize)) {
                        if session.query.trim_start().starts_with(">clip") {
                            session.refresh_instant_and_render();
                        }
                    }
                });
            }
            LRESULT(0)
        }
        WM_PAINT => {
            // SAFETY: Validates client rect first to prevent WM_PAINT spin.
            let _ = unsafe { ValidateRect(hwnd, None) };
            INTERACTIVE_HOSTS.with(|hosts| {
                if let Some(session) = hosts.borrow_mut().get_mut(&(hwnd.0 as isize)) {
                    let status = session.build_status_text();
                    let view = LauncherViewState {
                        query: &session.query,
                        items: &session.items,
                        selected: session.selected,
                        status_right: &status,
                        placeholder: "Search files, =math, >clip, >lock...",
                    };
                    let _ = session.renderer.render_state(&view);
                }
            });
            LRESULT(0)
        }
        WM_DESTROY => {
            // SAFETY: Terminates `GetMessageW` loop cleanly when window is destroyed.
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => {
            // SAFETY: Delegates unhandled messages to default Win32 procedure.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

unsafe extern "system" fn daemon_ctrl_handler(_ctrl_type: u32) -> BOOL {
    DAEMON_STOP.store(true, Ordering::Release);
    BOOL(1)
}

pub fn install_daemon_ctrl_handler() -> UiResult<()> {
    DAEMON_STOP.store(false, Ordering::Release);
    // SAFETY: `daemon_ctrl_handler` matches `PHANDLER_ROUTINE` ABI.
    unsafe { SetConsoleCtrlHandler(Some(daemon_ctrl_handler), true) }
        .map_err(|e| WinError::from_windows("SetConsoleCtrlHandler", e))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiBenchReport {
    pub cycles: usize,
    pub cold_start_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub private_ram_mb: f64,
    pub gdi_objects: u32,
    pub user_objects: u32,
    pub handle_count: u32,
    pub gdi_delta: i64,
    pub user_delta: i64,
    pub handle_delta: i64,
    pub self_metrics: ProcessSelfMetrics,
}

pub fn run_ui_bench_cycles(
    cycles: usize,
    pipe_name: Option<&str>,
) -> UiResult<UiBenchReport> {
    let _com = ComGuard::init_sta()?;
    let cold_t0 = Instant::now();
    let window = LauncherWindow::create(false, false)?;
    let cold_start_ms = cold_t0.elapsed().as_secs_f64() * 1000.0;

    let mut ring = ClipboardRing::new(128);
    for i in 0..64 {
        ring.push(format!(
            "win-turbo item #{i:03} — C:\\workspace\\crates\\module_{i:02}.rs"
        ));
    }

    let mut recent = RecentLaunchTracker::default();
    recent.record(r"C:\Windows\System32\notepad.exe");
    let cached_hits: Vec<IndexHit> = (0..32)
        .map(|i| IndexHit {
            frn: i as u64 + 1,
            path: format!(r"C:\workspace\crates\module_{i:02}.rs"),
            is_dir: i % 5 == 0,
            attributes: 0,
        })
        .collect();

    for _ in 0..3 {
        let items = resolve_instant_items("module", &ring, &cached_hits, &recent, MAX_VISIBLE_RESULTS);
        let view = LauncherViewState {
            query: "module",
            items: &items,
            selected: 0,
            status_right: "BENCH",
            placeholder: "Search files, =math, >clip, >lock...",
        };
        window.render_state(&view)?;
        window.drain_messages();
    }

    let metrics_before = collect_self_metrics()?;
    let pipe_available = pipe_name.is_some_and(|p| query_ntfs_index_pipe(p, "a", 1).is_ok());
    let queries = [
        "module",
        "= 128 * 1024 + 512",
        ">clip item",
        "notepad",
        ">lock",
        "crates",
    ];
    let mut latencies_ms = Vec::with_capacity(cycles);

    for i in 0..cycles {
        let q = queries[i % queries.len()];
        let t0 = Instant::now();

        let items = if pipe_available && !q.starts_with('=') && !q.starts_with('>') {
            if let Some(pipe) = pipe_name {
                if let Ok((hits, _)) = query_ntfs_index_pipe(pipe, q, 16) {
                    resolve_instant_items(q, &ring, &hits, &recent, MAX_VISIBLE_RESULTS)
                } else {
                    resolve_instant_items(q, &ring, &cached_hits, &recent, MAX_VISIBLE_RESULTS)
                }
            } else {
                resolve_instant_items(q, &ring, &cached_hits, &recent, MAX_VISIBLE_RESULTS)
            }
        } else {
            resolve_instant_items(q, &ring, &cached_hits, &recent, MAX_VISIBLE_RESULTS)
        };

        let view = LauncherViewState {
            query: q,
            items: &items,
            selected: i % items.len().max(1),
            status_right: "10 hits",
            placeholder: "Search files, =math, >clip, >lock...",
        };
        window.render_state(&view)?;
        window.drain_messages();

        latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let metrics_after = collect_self_metrics()?;
    drop(window);

    latencies_ms.sort_by(f64::total_cmp);
    let private_ram_mb = metrics_after.private_working_set_bytes as f64 / (1024.0 * 1024.0);

    Ok(UiBenchReport {
        cycles,
        cold_start_ms,
        p50_ms: percentile(&latencies_ms, 50.0),
        p95_ms: percentile(&latencies_ms, 95.0),
        p99_ms: percentile(&latencies_ms, 99.0),
        min_ms: latencies_ms.first().copied().unwrap_or(0.0),
        max_ms: latencies_ms.last().copied().unwrap_or(0.0),
        private_ram_mb,
        gdi_objects: metrics_after.gdi_objects,
        user_objects: metrics_after.user_objects,
        handle_count: metrics_after.handle_count,
        gdi_delta: i64::from(metrics_after.gdi_objects) - i64::from(metrics_before.gdi_objects),
        user_delta: i64::from(metrics_after.user_objects) - i64::from(metrics_before.user_objects),
        handle_delta: i64::from(metrics_after.handle_count)
            - i64::from(metrics_before.handle_count),
        self_metrics: metrics_after,
    })
}

pub fn run_headless_soak(duration_secs: Option<u64>, tick_ms: u64) -> UiResult<()> {
    let _com = ComGuard::init_sta()?;
    let window = LauncherWindow::create(false, true)?;
    let _hook = OwnedWinEventHook::register_foreground().ok();

    if let Ok(mut guard) = SHARED_CLIPBOARD.lock() {
        *guard = Some(ClipboardRing::new(128));
    }

    let deadline = duration_secs.map(|s| Instant::now() + Duration::from_secs(s));
    let tick = Duration::from_millis(tick_ms.max(50));
    let mut cycle = 0u64;

    while !DAEMON_STOP.load(Ordering::Acquire) {
        if let Some(end) = deadline {
            if Instant::now() >= end {
                break;
            }
        }

        let items = if let Ok(mut guard) = SHARED_CLIPBOARD.lock() {
            if let Some(ring) = guard.as_mut() {
                ring.push(format!("soak-entry-{}", cycle % 32));
                ring.filter("soak", 8)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        window.render("soak", &items)?;
        window.drain_messages();
        cycle = cycle.saturating_add(1);
        std::thread::sleep(tick);
    }

    Ok(())
}

pub fn run_interactive_daemon(pipe_name: &str) -> UiResult<()> {
    let _com = ComGuard::init_sta()?;
    let window = LauncherWindow::create(true, true)?;
    let _hook = OwnedWinEventHook::register_foreground().ok();

    let clipboard_path = default_clipboard_path();
    let recent_path = default_recent_path();

    let ring = ClipboardRing::load_from_path(&clipboard_path, 128)
        .unwrap_or_else(|_| ClipboardRing::new(128));
    if let Ok(mut guard) = SHARED_CLIPBOARD.lock() {
        *guard = Some(ring);
    }

    let recent = RecentLaunchTracker::load_from_path(&recent_path).unwrap_or_default();
    let worker = AsyncPipeQueryWorker::spawn(pipe_name.to_string(), window.hwnd());
    let hwnd_key = window.hwnd().0 as isize;

    let mut session = InteractiveSession {
        renderer: Rc::clone(&window.renderer),
        worker,
        query: String::new(),
        selected: 0,
        cached_hits: Vec::new(),
        items: Vec::new(),
        recent,
        clipboard_path,
        recent_path,
        last_pipe_us: None,
        pipe_online: false,
        last_gen: 0,
        suppress_deactivate: false,
    };
    session.submit_query();

    INTERACTIVE_HOSTS.with(|hosts| {
        hosts.borrow_mut().insert(hwnd_key, session);
    });
    let _host_guard = InteractiveHostGuard(hwnd_key);

    let mut msg = MSG::default();
    while !DAEMON_STOP.load(Ordering::Acquire) {
        // SAFETY: Standard Win32 message loop for the launcher UI thread.
        let ret = unsafe { GetMessageW(&mut msg, HWND::default(), 0, 0) };
        if ret.0 <= 0 {
            break;
        }
        // SAFETY: `msg` came from `GetMessageW`.
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    Ok(())
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((p / 100.0) * (sorted.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_ring_deduplicates_and_respects_capacity() {
        let mut ring = ClipboardRing::new(3);
        assert!(!ring.push("   "));
        assert!(ring.push("alpha"));
        assert!(ring.push("beta"));
        assert!(ring.push("gamma"));
        assert_eq!(ring.len(), 3);

        assert!(ring.push("alpha"));
        assert_eq!(ring.filter("", 10), vec!["alpha", "gamma", "beta"]);

        assert!(ring.push("delta"));
        assert_eq!(ring.filter("", 10), vec!["delta", "alpha", "gamma"]);
        assert_eq!(ring.filter("GAM", 10), vec!["gamma"]);
    }

    #[test]
    fn direct2d_and_dwrite_factories_initialize_cleanly() {
        let _com = ComGuard::init_sta().expect("COM STA init");
        let (d2d, dwrite) = D2dRenderer::create_factories().expect("D2D + DWrite factory init");
        drop(dwrite);
        drop(d2d);
    }

    #[test]
    fn ten_ui_render_cycles_do_not_leak_gdi_or_user_objects() {
        let report = run_ui_bench_cycles(10, None).expect("10 Direct2D UI cycles must succeed");
        assert_eq!(report.cycles, 10);
        assert!(
            report.gdi_delta <= 4,
            "GDI leak detected during 10 UI cycles: delta={}",
            report.gdi_delta
        );
        assert!(
            report.user_delta <= 4,
            "USER object leak detected during 10 UI cycles: delta={}",
            report.user_delta
        );
    }
}
