#![cfg(windows)]

use std::collections::VecDeque;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{collect_self_metrics, to_wide_null, OwnedHandle, ProcessSelfMetrics, WinError};
use windows::core::{Interface, PCWSTR};
use windows::Win32::Foundation::{
    BOOL, ERROR_BROKEN_PIPE, ERROR_NO_DATA, GENERIC_READ, GENERIC_WRITE, HANDLE, HGLOBAL,
    HINSTANCE, HMODULE, HWND, LPARAM, LRESULT, RECT, WIN32_ERROR, WPARAM,
};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_IGNORE, D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_RECT_F, D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Brush, ID2D1Factory, ID2D1RenderTarget, ID2D1SolidColorBrush,
    D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_FACTORY_TYPE_SINGLE_THREADED,
    D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_PRESENT_OPTIONS_IMMEDIATELY,
    D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_SOFTWARE,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat, DWRITE_FACTORY_TYPE_SHARED,
    DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_WEIGHT_NORMAL,
    DWRITE_MEASURING_MODE_NATURAL,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, SelectObject, ValidateRect, HBITMAP,
    HDC, HGDIOBJ,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows::Win32::System::Console::SetConsoleCtrlHandler;
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, GetClipboardData, OpenClipboard,
    RemoveClipboardFormatListener,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GlobalLock, GlobalUnlock};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_NOREPEAT, VK_SPACE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, GetWindowTextW,
    GetWindowThreadProcessId, PeekMessageW, PostQuitMessage, RegisterClassExW, ShowWindow,
    TranslateMessage, UnregisterClassW, CS_HREDRAW, CS_VREDRAW, EVENT_SYSTEM_FOREGROUND, HMENU,
    MSG, PM_REMOVE, SW_HIDE, SW_SHOWNOACTIVATE, WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS,
    WM_CLIPBOARDUPDATE, WM_DESTROY, WM_HOTKEY, WM_PAINT, WNDCLASSEXW, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP,
};

pub const DEFAULT_INDEX_PIPE: &str = r"\\.\pipe\win-turbo-index";
const LAUNCHER_HOTKEY_ID: i32 = 0x5754;
const LAUNCHER_WIDTH: u32 = 680;
const LAUNCHER_HEIGHT: u32 = 340;
const MAX_CLIPBOARD_CHARS: usize = 4096;

static DAEMON_STOP: AtomicBool = AtomicBool::new(false);
static CLASS_SEQ: AtomicU64 = AtomicU64::new(1);
static WINDOW_VISIBLE: AtomicBool = AtomicBool::new(false);
static FOCUS_CHANGE_COUNT: AtomicU64 = AtomicU64::new(0);
static LAST_FOCUSED_TITLE: Mutex<String> = Mutex::new(String::new());
static SHARED_CLIPBOARD: Mutex<Option<ClipboardRing>> = Mutex::new(None);

#[derive(Debug, Error)]
pub enum UiError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Index pipe protocol error: {0}")]
    Pipe(String),
}

pub type UiResult<T> = Result<T, UiError>;

#[derive(Debug, Clone)]
pub struct ClipboardRing {
    capacity: usize,
    entries: VecDeque<String>,
}

impl ClipboardRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            entries: VecDeque::with_capacity(cap),
        }
    }

    pub fn push(&mut self, text: impl Into<String>) -> bool {
        let raw = text.into();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let normalized: String = trimmed.chars().take(MAX_CLIPBOARD_CHARS).collect();
        if let Some(pos) = self.entries.iter().position(|e| e == &normalized) {
            self.entries.remove(pos);
        }
        if self.entries.len() == self.capacity {
            self.entries.pop_back();
        }
        self.entries.push_front(normalized);
        true
    }

    pub fn filter(&self, query: &str, limit: usize) -> Vec<String> {
        if limit == 0 {
            return Vec::new();
        }
        if query.is_empty() {
            return self.entries.iter().take(limit).cloned().collect();
        }
        let needle = query.to_lowercase();
        self.entries
            .iter()
            .filter(|item| item.to_lowercase().contains(&needle))
            .take(limit)
            .cloned()
            .collect()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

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
    // SAFETY: `wide` est une chaîne UTF-16 NUL-terminée valide; ouverture du Named Pipe local.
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

    // SAFETY: `raw` vient d'être retourné par `CreateFileW`.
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
        // SAFETY: `pipe.raw()` et `remaining` sont valides pendant `WriteFile`.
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
        // SAFETY: `pipe.raw()` et `chunk` sont valides.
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
        // SAFETY: Initialisation COM STA sur le thread UI courant.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        let should_uninit = hr.is_ok();
        Ok(Self { should_uninit })
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Apparié 1:1 avec `CoInitializeEx` réussi sur le même thread.
            unsafe { CoUninitialize() };
        }
    }
}

pub struct OwnedWinEventHook(HWINEVENTHOOK);

impl OwnedWinEventHook {
    pub fn register_foreground() -> UiResult<Self> {
        // SAFETY: `WINEVENT_OUTOFCONTEXT` exécute le callback dans notre propre boucle de messages sans injection DLL.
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
            // SAFETY: `self.0` provient de `SetWinEventHook` et est désenregistré une seule fois.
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
    // SAFETY: `buf` est un tampon UTF-16 valide de 256 éléments.
    let len = unsafe { GetWindowTextW(hwnd, &mut buf) };
    let mut pid = 0u32;
    // SAFETY: `hwnd` est valide et `&mut pid` est un pointeur valide.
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

struct OffscreenDcTarget {
    hdc: HDC,
    bitmap: HBITMAP,
    prev_obj: HGDIOBJ,
}

impl OffscreenDcTarget {
    fn create(width: u32, height: u32) -> UiResult<Self> {
        // SAFETY: `CreateCompatibleDC(HDC::default())` alloue un DC mémoire indépendant.
        let hdc = unsafe { CreateCompatibleDC(HDC::default()) };
        if hdc.is_invalid() {
            return Err(WinError::last_os("CreateCompatibleDC").into());
        }
        // SAFETY: `CreateBitmap` 32bpp crée un bitmap BGRA compatible `CreateDCRenderTarget` même en Session 0.
        let bitmap = unsafe { CreateBitmap(width as i32, height as i32, 1, 32, None) };
        if bitmap.is_invalid() {
            let err = WinError::last_os("CreateBitmap");
            // SAFETY: Libère `hdc` en cas d'échec de création bitmap.
            unsafe {
                let _ = DeleteDC(hdc);
            }
            return Err(err.into());
        }
        // SAFETY: `hdc` et `bitmap` sont valides; `prev_obj` est restauré dans `Drop`.
        let prev_obj = unsafe { SelectObject(hdc, HGDIOBJ(bitmap.0)) };
        Ok(Self {
            hdc,
            bitmap,
            prev_obj,
        })
    }
}

impl Drop for OffscreenDcTarget {
    fn drop(&mut self) {
        // SAFETY: Restaure l'objet GDI précédent et libère le bitmap et le DC dans l'ordre inverse.
        unsafe {
            if !self.prev_obj.is_invalid() {
                let _ = SelectObject(self.hdc, self.prev_obj);
            }
            if !self.bitmap.is_invalid() {
                let _ = DeleteObject(HGDIOBJ(self.bitmap.0));
            }
            if !self.hdc.is_invalid() {
                let _ = DeleteDC(self.hdc);
            }
        }
    }
}

pub struct D2dRenderer {
    _d2d_factory: ID2D1Factory,
    _dwrite_factory: IDWriteFactory,
    render_target: ID2D1RenderTarget,
    _offscreen_dc: Option<OffscreenDcTarget>,
    text_format: IDWriteTextFormat,
    panel_brush: ID2D1SolidColorBrush,
    accent_brush: ID2D1SolidColorBrush,
    text_brush: ID2D1Brush,
    width: f32,
    height: f32,
}

impl D2dRenderer {
    pub fn create_factories() -> UiResult<(ID2D1Factory, IDWriteFactory)> {
        // SAFETY: Création d'une factory Direct2D mono-thread sur le thread UI.
        let d2d: ID2D1Factory =
            unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None) }
                .map_err(|e| WinError::from_windows("D2D1CreateFactory", e))?;

        // SAFETY: Création d'une factory DirectWrite partagée.
        let dwrite: IDWriteFactory = unsafe { DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED) }
            .map_err(|e| WinError::from_windows("DWriteCreateFactory", e))?;

        Ok((d2d, dwrite))
    }

    pub fn new(hwnd: HWND, width: u32, height: u32) -> UiResult<Self> {
        let (d2d_factory, dwrite_factory) = Self::create_factories()?;

        let rt_props = D2D1_RENDER_TARGET_PROPERTIES::default();
        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd,
            pixelSize: D2D_SIZE_U { width, height },
            presentOptions: D2D1_PRESENT_OPTIONS_IMMEDIATELY,
        };

        let mut offscreen_dc = None;
        // SAFETY: `hwnd` est valide; fallback vers logiciel puis DCRenderTarget en Session 0 / sans swapchain DXGI.
        let render_target: ID2D1RenderTarget = match unsafe {
            d2d_factory.CreateHwndRenderTarget(&rt_props, &hwnd_props)
        } {
            Ok(hwnd_rt) => hwnd_rt
                .cast()
                .map_err(|e| WinError::from_windows("ID2D1HwndRenderTarget::cast", e))?,
            Err(_) => {
                let sw_props = D2D1_RENDER_TARGET_PROPERTIES {
                    r#type: D2D1_RENDER_TARGET_TYPE_SOFTWARE,
                    ..Default::default()
                };
                // SAFETY: Fallback Direct2D logiciel sur `hwnd` valide.
                match unsafe { d2d_factory.CreateHwndRenderTarget(&sw_props, &hwnd_props) } {
                    Ok(hwnd_rt) => hwnd_rt
                        .cast()
                        .map_err(|e| WinError::from_windows("ID2D1HwndRenderTarget::cast", e))?,
                    Err(_) => {
                        let dc_props = D2D1_RENDER_TARGET_PROPERTIES {
                            r#type: D2D1_RENDER_TARGET_TYPE_SOFTWARE,
                            pixelFormat: D2D1_PIXEL_FORMAT {
                                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                                alphaMode: D2D1_ALPHA_MODE_IGNORE,
                            },
                            ..Default::default()
                        };
                        let dc_target = OffscreenDcTarget::create(width, height)?;
                        // SAFETY: `dc_props` spécifie `DXGI_FORMAT_B8G8R8A8_UNORM` compatible avec le bitmap 32bpp.
                        let dc_rt = unsafe { d2d_factory.CreateDCRenderTarget(&dc_props) }
                            .map_err(|e| WinError::from_windows("CreateDCRenderTarget", e))?;
                        let bind_rect = RECT {
                            left: 0,
                            top: 0,
                            right: width as i32,
                            bottom: height as i32,
                        };
                        // SAFETY: `dc_target.hdc` et `bind_rect` sont valides et restent vivants tant que `dc_rt` vit.
                        unsafe { dc_rt.BindDC(dc_target.hdc, &bind_rect) }
                            .map_err(|e| WinError::from_windows("ID2D1DCRenderTarget::BindDC", e))?;
                        offscreen_dc = Some(dc_target);
                        dc_rt
                            .cast()
                            .map_err(|e| WinError::from_windows("ID2D1DCRenderTarget::cast", e))?
                    }
                }
            }
        };

        let font_wide = to_wide_null("Segoe UI");
        let locale_wide = to_wide_null("en-US");
        // SAFETY: Les chaînes UTF-16 sont NUL-terminées et les constantes DirectWrite sont valides.
        let text_format = unsafe {
            dwrite_factory.CreateTextFormat(
                PCWSTR(font_wide.as_ptr()),
                None,
                DWRITE_FONT_WEIGHT_NORMAL,
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                15.0,
                PCWSTR(locale_wide.as_ptr()),
            )
        }
        .map_err(|e| WinError::from_windows("CreateTextFormat", e))?;

        let panel_color = D2D1_COLOR_F {
            r: 0.13,
            g: 0.15,
            b: 0.19,
            a: 1.0,
        };
        let accent_color = D2D1_COLOR_F {
            r: 0.22,
            g: 0.56,
            b: 0.96,
            a: 1.0,
        };
        let text_color = D2D1_COLOR_F {
            r: 0.93,
            g: 0.95,
            b: 0.98,
            a: 1.0,
        };

        // SAFETY: `render_target` est valide et les couleurs sont finies dans [0, 1].
        let panel_brush = unsafe { render_target.CreateSolidColorBrush(&panel_color, None) }
            .map_err(|e| WinError::from_windows("CreateSolidColorBrush(panel)", e))?;
        // SAFETY: Idem.
        let accent_brush = unsafe { render_target.CreateSolidColorBrush(&accent_color, None) }
            .map_err(|e| WinError::from_windows("CreateSolidColorBrush(accent)", e))?;
        // SAFETY: Idem.
        let text_solid = unsafe { render_target.CreateSolidColorBrush(&text_color, None) }
            .map_err(|e| WinError::from_windows("CreateSolidColorBrush(text)", e))?;
        let text_brush: ID2D1Brush = text_solid
            .cast()
            .map_err(|e| WinError::from_windows("ID2D1SolidColorBrush::cast(ID2D1Brush)", e))?;

        Ok(Self {
            _d2d_factory: d2d_factory,
            _dwrite_factory: dwrite_factory,
            render_target,
            _offscreen_dc: offscreen_dc,
            text_format,
            panel_brush,
            accent_brush,
            text_brush,
            width: width as f32,
            height: height as f32,
        })
    }

    pub fn render_frame(&self, query: &str, items: &[String]) -> UiResult<()> {
        let bg = D2D1_COLOR_F {
            r: 0.08,
            g: 0.09,
            b: 0.12,
            a: 1.0,
        };
        let header_rect = D2D_RECT_F {
            left: 12.0,
            top: 12.0,
            right: self.width - 12.0,
            bottom: 52.0,
        };
        let accent_bar = D2D_RECT_F {
            left: 12.0,
            top: 54.0,
            right: self.width - 12.0,
            bottom: 57.0,
        };

        let header_utf16: Vec<u16> = format!("> {query}").encode_utf16().collect();

        // SAFETY: Toutes les ressources Direct2D appartiennent à `self.render_target`.
        unsafe {
            self.render_target.BeginDraw();
            self.render_target.Clear(Some(&bg));
            self.render_target
                .FillRectangle(&header_rect, &self.panel_brush);
            self.render_target
                .FillRectangle(&accent_bar, &self.accent_brush);

            let header_text_rect = D2D_RECT_F {
                left: 22.0,
                top: 20.0,
                right: self.width - 22.0,
                bottom: 48.0,
            };
            self.render_target.DrawText(
                &header_utf16,
                &self.text_format,
                &header_text_rect,
                &self.text_brush,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );

            let mut y = 68.0f32;
            for item in items.iter().take(8) {
                if y + 28.0 > self.height - 10.0 {
                    break;
                }
                let row_rect = D2D_RECT_F {
                    left: 16.0,
                    top: y,
                    right: self.width - 16.0,
                    bottom: y + 26.0,
                };
                let utf16: Vec<u16> = item.encode_utf16().collect();
                self.render_target.DrawText(
                    &utf16,
                    &self.text_format,
                    &row_rect,
                    &self.text_brush,
                    D2D1_DRAW_TEXT_OPTIONS_CLIP,
                    DWRITE_MEASURING_MODE_NATURAL,
                );
                y += 30.0;
            }

            self.render_target
                .EndDraw(None, None)
                .map_err(|e| WinError::from_windows("ID2D1RenderTarget::EndDraw", e))?;
        }

        Ok(())
    }
}

pub struct LauncherWindow {
    hwnd: HWND,
    hinstance: HINSTANCE,
    class_name_wide: Vec<u16>,
    hotkey_registered: bool,
    clipboard_listening: bool,
    renderer: D2dRenderer,
}

impl LauncherWindow {
    pub fn create(register_hotkey: bool, listen_clipboard: bool) -> UiResult<Self> {
        // SAFETY: `GetModuleHandleW(None)` retourne le handle de l'exécutable courant.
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

        // SAFETY: `wc` est initialisé correctement et `class_name_wide` reste vivant durant l'enregistrement.
        let atom = unsafe { RegisterClassExW(&wc) };
        if atom == 0 {
            return Err(WinError::last_os("RegisterClassExW").into());
        }

        // SAFETY: Crée une fenêtre popup cachée (WS_POPUP sans WS_VISIBLE).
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
                // SAFETY: Désenregistre la classe si la création de la fenêtre a échoué.
                let _ = unsafe { UnregisterClassW(PCWSTR(class_name_wide.as_ptr()), hinstance) };
                return Err(WinError::from_windows("CreateWindowExW", err).into());
            }
        };

        let renderer = match D2dRenderer::new(hwnd, LAUNCHER_WIDTH, LAUNCHER_HEIGHT) {
            Ok(r) => r,
            Err(err) => {
                // SAFETY: Détruit la fenêtre et la classe avant de retourner l'erreur.
                let _ = unsafe { DestroyWindow(hwnd) };
                // SAFETY: La fenêtre associée a été détruite.
                let _ = unsafe { UnregisterClassW(PCWSTR(class_name_wide.as_ptr()), hinstance) };
                return Err(err);
            }
        };

        let hotkey_registered = if register_hotkey {
            // SAFETY: Enregistre `Alt+Space` associé à `hwnd`.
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

        let clipboard_listening = if listen_clipboard {
            // SAFETY: Abonne `hwnd` aux notifications `WM_CLIPBOARDUPDATE`.
            unsafe { AddClipboardFormatListener(hwnd) }.is_ok()
        } else {
            false
        };

        Ok(Self {
            hwnd,
            hinstance,
            class_name_wide,
            hotkey_registered,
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

    pub fn set_visible(&self, visible: bool) {
        let cmd = if visible { SW_SHOWNOACTIVATE } else { SW_HIDE };
        WINDOW_VISIBLE.store(visible, Ordering::Release);
        // SAFETY: `self.hwnd` est un handle de fenêtre valide.
        let _ = unsafe { ShowWindow(self.hwnd, cmd) };
    }

    pub fn drain_messages(&self) {
        let mut msg = MSG::default();
        // SAFETY: Vide la file de messages du thread courant sans bloquer.
        while unsafe { PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_REMOVE) }.as_bool() {
            // SAFETY: `msg` vient d'être extrait par `PeekMessageW`.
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
            // SAFETY: `self.hwnd` est encore valide; retire le listener avant destruction.
            let _ = unsafe { RemoveClipboardFormatListener(self.hwnd) };
        }
        if self.hotkey_registered {
            // SAFETY: Désenregistre le raccourci `LAUNCHER_HOTKEY_ID`.
            let _ = unsafe { UnregisterHotKey(self.hwnd, LAUNCHER_HOTKEY_ID) };
        }
        // SAFETY: `self.hwnd` appartient exclusivement à `LauncherWindow`.
        let _ = unsafe { DestroyWindow(self.hwnd) };
        // SAFETY: Aucune fenêtre de cette classe ne subsiste.
        let _ = unsafe {
            UnregisterClassW(PCWSTR(self.class_name_wide.as_ptr()), self.hinstance)
        };
    }
}

unsafe extern "system" fn launcher_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_HOTKEY if wparam.0 as i32 == LAUNCHER_HOTKEY_ID => {
            let next = !WINDOW_VISIBLE.load(Ordering::Acquire);
            WINDOW_VISIBLE.store(next, Ordering::Release);
            let cmd = if next { SW_SHOWNOACTIVATE } else { SW_HIDE };
            // SAFETY: `hwnd` est la fenêtre courante du callback.
            let _ = unsafe { ShowWindow(hwnd, cmd) };
            LRESULT(0)
        }
        WM_CLIPBOARDUPDATE => {
            if let Some(text) = read_clipboard_unicode(hwnd) {
                if let Ok(mut guard) = SHARED_CLIPBOARD.lock() {
                    if let Some(ring) = guard.as_mut() {
                        ring.push(text);
                    }
                }
            }
            LRESULT(0)
        }
        WM_PAINT => {
            // SAFETY: Valide la zone client pour éviter une boucle WM_PAINT infinie.
            let _ = unsafe { ValidateRect(hwnd, None) };
            LRESULT(0)
        }
        WM_DESTROY => {
            // SAFETY: Signale la fin si une boucle `GetMessageW` est active.
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => {
            // SAFETY: Délègue les autres messages à la procédure Win32 par défaut.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

fn read_clipboard_unicode(owner: HWND) -> Option<String> {
    // SAFETY: Ouvre temporairement le presse-papiers et garantit `CloseClipboard` avant de retourner.
    if unsafe { OpenClipboard(owner) }.is_err() {
        return None;
    }

    let result = (|| -> Option<String> {
        // SAFETY: `CF_UNICODETEXT` est un format presse-papiers standard.
        let handle = unsafe { GetClipboardData(u32::from(CF_UNICODETEXT.0)) }.ok()?;
        let hglobal = HGLOBAL(handle.0);
        // SAFETY: Verrouille le bloc mémoire global UTF-16 NUL-terminé.
        let ptr = unsafe { GlobalLock(hglobal) }.cast::<u16>();
        if ptr.is_null() {
            return None;
        }

        let mut len = 0usize;
        while len < MAX_CLIPBOARD_CHARS {
            // SAFETY: Le presse-papiers `CF_UNICODETEXT` est NUL-terminé; borne stricte.
            let ch = unsafe { *ptr.add(len) };
            if ch == 0 {
                break;
            }
            len += 1;
        }
        // SAFETY: `ptr` pointe sur au moins `len` unités `u16` valides tant que le verrou `GlobalLock` est tenu.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        let text = String::from_utf16_lossy(slice);
        // SAFETY: Déverrouille `hglobal` avant de fermer le presse-papiers.
        let _ = unsafe { GlobalUnlock(hglobal) };
        Some(text)
    })();

    // SAFETY: Toujours apparié avec `OpenClipboard` réussi.
    let _ = unsafe { CloseClipboard() };
    result
}

unsafe extern "system" fn daemon_ctrl_handler(_ctrl_type: u32) -> BOOL {
    DAEMON_STOP.store(true, Ordering::Release);
    BOOL(1)
}

pub fn install_daemon_ctrl_handler() -> UiResult<()> {
    DAEMON_STOP.store(false, Ordering::Release);
    // SAFETY: `daemon_ctrl_handler` respecte l'ABI `PHANDLER_ROUTINE`.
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

    for _ in 0..3 {
        let filtered = ring.filter("module", 8);
        window.render("module", &filtered)?;
        window.drain_messages();
    }

    let metrics_before = collect_self_metrics()?;
    let pipe_available = pipe_name.is_some_and(|p| query_ntfs_index_pipe(p, "a", 1).is_ok());
    let queries = ["module", "crates", "02", "win-turbo", "item", "04"];
    let mut latencies_ms = Vec::with_capacity(cycles);

    for i in 0..cycles {
        let q = queries[i % queries.len()];
        let t0 = Instant::now();

        let mut rows = ring.filter(q, 8);
        if pipe_available {
            if let Some(pipe) = pipe_name {
                if let Ok((hits, _)) = query_ntfs_index_pipe(pipe, q, 4) {
                    for h in hits {
                        rows.push(h.path);
                    }
                }
            }
        }
        window.render(q, &rows)?;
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

    if let Ok(mut guard) = SHARED_CLIPBOARD.lock() {
        *guard = Some(ClipboardRing::new(128));
    }

    let initial_rows = query_ntfs_index_pipe(pipe_name, "", 8)
        .map(|(hits, _)| hits.into_iter().map(|h| h.path).collect::<Vec<_>>())
        .unwrap_or_else(|_| vec!["win-turbo ready (Alt+Space to toggle)".to_string()]);
    window.render("", &initial_rows)?;

    let mut msg = MSG::default();
    while !DAEMON_STOP.load(Ordering::Acquire) {
        // SAFETY: Boucle de messages Win32 standard du thread UI.
        let ret = unsafe { GetMessageW(&mut msg, HWND::default(), 0, 0) };
        if ret.0 <= 0 {
            break;
        }
        // SAFETY: `msg` provient de `GetMessageW`.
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
