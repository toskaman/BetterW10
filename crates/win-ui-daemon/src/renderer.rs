use std::cell::RefCell;

use win_safe::{to_wide_null, WinError};
use windows::core::{Interface, PCWSTR};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_IGNORE, D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_RECT_F, D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Brush, ID2D1Factory, ID2D1RenderTarget, ID2D1SolidColorBrush,
    D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_FACTORY_TYPE_SINGLE_THREADED,
    D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_PRESENT_OPTIONS_IMMEDIATELY,
    D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_SOFTWARE, D2D1_ROUNDED_RECT,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat, DWRITE_FACTORY_TYPE_SHARED,
    DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_WEIGHT_BOLD,
    DWRITE_FONT_WEIGHT_NORMAL, DWRITE_MEASURING_MODE_NATURAL, DWRITE_TEXT_ALIGNMENT_CENTER,
    DWRITE_TEXT_ALIGNMENT_TRAILING,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, SelectObject, HBITMAP, HDC, HGDIOBJ,
};

use crate::query::{LauncherItem, ResultKind, MAX_VISIBLE_RESULTS};
use crate::UiResult;

pub const LAUNCHER_WIDTH: u32 = 760;
pub const LAUNCHER_HEIGHT: u32 = 530;

pub struct LauncherViewState<'a> {
    pub query: &'a str,
    pub items: &'a [LauncherItem],
    pub selected: usize,
    pub status_right: &'a str,
    pub placeholder: &'a str,
}

struct OffscreenDcTarget {
    hdc: HDC,
    bitmap: HBITMAP,
    prev_obj: HGDIOBJ,
}

impl OffscreenDcTarget {
    fn create(width: u32, height: u32) -> UiResult<Self> {
        // SAFETY: `CreateCompatibleDC(HDC::default())` allocates a memory DC independent of display desktop.
        let hdc = unsafe { CreateCompatibleDC(HDC::default()) };
        if hdc.is_invalid() {
            return Err(WinError::last_os("CreateCompatibleDC").into());
        }
        // SAFETY: 32bpp `CreateBitmap` provides BGRA pixels compatible with `CreateDCRenderTarget` in Session 0.
        let bitmap = unsafe { CreateBitmap(width as i32, height as i32, 1, 32, None) };
        if bitmap.is_invalid() {
            let err = WinError::last_os("CreateBitmap");
            // SAFETY: Releases `hdc` on bitmap allocation failure.
            unsafe {
                let _ = DeleteDC(hdc);
            }
            return Err(err.into());
        }
        // SAFETY: `hdc` and `bitmap` are valid; `prev_obj` is restored in `Drop`.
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
        // SAFETY: Restores previous GDI object and frees bitmap and memory DC in reverse order.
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

struct RenderScratch {
    query_u16: Vec<u16>,
    status_u16: Vec<u16>,
    badge_u16: Vec<u16>,
    title_u16: Vec<u16>,
    sub_u16: Vec<u16>,
}

impl RenderScratch {
    fn new() -> Self {
        Self {
            query_u16: Vec::with_capacity(256),
            status_u16: Vec::with_capacity(64),
            badge_u16: Vec::with_capacity(16),
            title_u16: Vec::with_capacity(256),
            sub_u16: Vec::with_capacity(256),
        }
    }
}

pub struct D2dRenderer {
    _d2d_factory: ID2D1Factory,
    _dwrite_factory: IDWriteFactory,
    render_target: ID2D1RenderTarget,
    _offscreen_dc: Option<OffscreenDcTarget>,
    text_format: IDWriteTextFormat,
    small_format: IDWriteTextFormat,
    status_format: IDWriteTextFormat,
    badge_format: IDWriteTextFormat,
    panel_brush: ID2D1SolidColorBrush,
    selected_brush: ID2D1SolidColorBrush,
    accent_brush: ID2D1SolidColorBrush,
    badge_dir_brush: ID2D1SolidColorBrush,
    badge_app_brush: ID2D1SolidColorBrush,
    badge_math_brush: ID2D1SolidColorBrush,
    badge_clip_brush: ID2D1SolidColorBrush,
    badge_cmd_brush: ID2D1SolidColorBrush,
    badge_file_brush: ID2D1SolidColorBrush,
    text_brush: ID2D1Brush,
    muted_brush: ID2D1Brush,
    accent_text_brush: ID2D1Brush,
    width: f32,
    height: f32,
    scratch: RefCell<RenderScratch>,
}

impl D2dRenderer {
    pub fn create_factories() -> UiResult<(ID2D1Factory, IDWriteFactory)> {
        // SAFETY: Single-threaded Direct2D factory for UI thread.
        let d2d: ID2D1Factory =
            unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None) }
                .map_err(|e| WinError::from_windows("D2D1CreateFactory", e))?;

        // SAFETY: Shared DirectWrite factory.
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
        // SAFETY: `hwnd` is valid; falls back to software HWND RT, then Session-0 `OffscreenDcTarget`.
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
                // SAFETY: Software `HwndRenderTarget` fallback on valid `hwnd`.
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
                        // SAFETY: `dc_props` uses `DXGI_FORMAT_B8G8R8A8_UNORM` matching 32bpp memory bitmap.
                        let dc_rt = unsafe { d2d_factory.CreateDCRenderTarget(&dc_props) }
                            .map_err(|e| WinError::from_windows("CreateDCRenderTarget", e))?;
                        let bind_rect = RECT {
                            left: 0,
                            top: 0,
                            right: width as i32,
                            bottom: height as i32,
                        };
                        // SAFETY: `dc_target.hdc` stays alive inside `Self::_offscreen_dc` as long as `render_target`.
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

        // SAFETY: Valid UTF-16 NUL-terminated font family and locale strings.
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
        .map_err(|e| WinError::from_windows("CreateTextFormat(main)", e))?;

        // SAFETY: Valid UTF-16 NUL-terminated font family and locale strings.
        let small_format = unsafe {
            dwrite_factory.CreateTextFormat(
                PCWSTR(font_wide.as_ptr()),
                None,
                DWRITE_FONT_WEIGHT_NORMAL,
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                11.5,
                PCWSTR(locale_wide.as_ptr()),
            )
        }
        .map_err(|e| WinError::from_windows("CreateTextFormat(small)", e))?;

        // SAFETY: Valid UTF-16 NUL-terminated font family and locale strings.
        let status_format = unsafe {
            dwrite_factory.CreateTextFormat(
                PCWSTR(font_wide.as_ptr()),
                None,
                DWRITE_FONT_WEIGHT_NORMAL,
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                11.5,
                PCWSTR(locale_wide.as_ptr()),
            )
        }
        .map_err(|e| WinError::from_windows("CreateTextFormat(status)", e))?;
        // SAFETY: Sets right alignment on pre-created `status_format`.
        let _ = unsafe { status_format.SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING) };

        // SAFETY: Valid UTF-16 NUL-terminated font family and locale strings.
        let badge_format = unsafe {
            dwrite_factory.CreateTextFormat(
                PCWSTR(font_wide.as_ptr()),
                None,
                DWRITE_FONT_WEIGHT_BOLD,
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                10.5,
                PCWSTR(locale_wide.as_ptr()),
            )
        }
        .map_err(|e| WinError::from_windows("CreateTextFormat(badge)", e))?;
        // SAFETY: Centers badge label horizontally inside pill.
        let _ = unsafe { badge_format.SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER) };

        let panel_brush = create_brush(&render_target, 0.13, 0.15, 0.19, 1.0)?;
        let selected_brush = create_brush(&render_target, 0.19, 0.24, 0.34, 1.0)?;
        let accent_brush = create_brush(&render_target, 0.22, 0.56, 0.96, 1.0)?;
        let badge_dir_brush = create_brush(&render_target, 0.18, 0.34, 0.45, 1.0)?;
        let badge_app_brush = create_brush(&render_target, 0.18, 0.42, 0.30, 1.0)?;
        let badge_math_brush = create_brush(&render_target, 0.44, 0.28, 0.62, 1.0)?;
        let badge_clip_brush = create_brush(&render_target, 0.48, 0.34, 0.16, 1.0)?;
        let badge_cmd_brush = create_brush(&render_target, 0.46, 0.22, 0.28, 1.0)?;
        let badge_file_brush = create_brush(&render_target, 0.22, 0.25, 0.31, 1.0)?;

        let text_brush: ID2D1Brush = create_brush(&render_target, 0.94, 0.96, 0.99, 1.0)?
            .cast()
            .map_err(|e| WinError::from_windows("cast(text_brush)", e))?;
        let muted_brush: ID2D1Brush = create_brush(&render_target, 0.60, 0.66, 0.75, 1.0)?
            .cast()
            .map_err(|e| WinError::from_windows("cast(muted_brush)", e))?;
        let accent_text_brush: ID2D1Brush = create_brush(&render_target, 0.52, 0.78, 1.0, 1.0)?
            .cast()
            .map_err(|e| WinError::from_windows("cast(accent_text_brush)", e))?;

        Ok(Self {
            _d2d_factory: d2d_factory,
            _dwrite_factory: dwrite_factory,
            render_target,
            _offscreen_dc: offscreen_dc,
            text_format,
            small_format,
            status_format,
            badge_format,
            panel_brush,
            selected_brush,
            accent_brush,
            badge_dir_brush,
            badge_app_brush,
            badge_math_brush,
            badge_clip_brush,
            badge_cmd_brush,
            badge_file_brush,
            text_brush,
            muted_brush,
            accent_text_brush,
            width: width as f32,
            height: height as f32,
            scratch: RefCell::new(RenderScratch::new()),
        })
    }

    pub fn render_frame(&self, query: &str, items: &[String]) -> UiResult<()> {
        let converted: Vec<LauncherItem> = items
            .iter()
            .take(MAX_VISIBLE_RESULTS)
            .map(|s| LauncherItem {
                kind: ResultKind::File,
                title: s.clone(),
                subtitle: String::new(),
                payload: s.clone(),
                score: 0,
            })
            .collect();
        let state = LauncherViewState {
            query,
            items: &converted,
            selected: 0,
            status_right: "",
            placeholder: "Search files, =math, >clip, >lock...",
        };
        self.render_state(&state)
    }

    pub fn render_state(&self, state: &LauncherViewState<'_>) -> UiResult<()> {
        let bg = D2D1_COLOR_F {
            r: 0.08,
            g: 0.09,
            b: 0.12,
            a: 1.0,
        };
        let header_rect = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left: 12.0,
                top: 12.0,
                right: self.width - 12.0,
                bottom: 56.0,
            },
            radiusX: 8.0,
            radiusY: 8.0,
        };
        let accent_bar = D2D_RECT_F {
            left: 12.0,
            top: 58.0,
            right: self.width - 12.0,
            bottom: 60.5,
        };

        let is_empty_query = state.query.is_empty();
        let mut scratch = self.scratch.borrow_mut();
        scratch.query_u16.clear();
        scratch.query_u16.extend([b'>' as u16, b' ' as u16]);
        if is_empty_query {
            scratch.query_u16.extend(state.placeholder.encode_utf16());
        } else {
            scratch.query_u16.extend(state.query.encode_utf16());
            scratch.query_u16.push(b'_' as u16);
        }
        scratch.status_u16.clear();
        scratch.status_u16.extend(state.status_right.encode_utf16());

        // SAFETY: All Direct2D brushes and text formats belong to `self.render_target`.
        unsafe {
            self.render_target.BeginDraw();
            self.render_target.Clear(Some(&bg));
            self.render_target
                .FillRoundedRectangle(&header_rect, &self.panel_brush);
            self.render_target
                .FillRectangle(&accent_bar, &self.accent_brush);

            let header_text_rect = D2D_RECT_F {
                left: 22.0,
                top: 23.0,
                right: self.width - 170.0,
                bottom: 49.0,
            };
            let query_brush = if is_empty_query {
                &self.muted_brush
            } else {
                &self.text_brush
            };
            self.render_target.DrawText(
                &scratch.query_u16,
                &self.text_format,
                &header_text_rect,
                query_brush,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );

            if !scratch.status_u16.is_empty() {
                let status_rect = D2D_RECT_F {
                    left: self.width - 168.0,
                    top: 26.0,
                    right: self.width - 22.0,
                    bottom: 46.0,
                };
                self.render_target.DrawText(
                    &scratch.status_u16,
                    &self.status_format,
                    &status_rect,
                    &self.accent_text_brush,
                    D2D1_DRAW_TEXT_OPTIONS_CLIP,
                    DWRITE_MEASURING_MODE_NATURAL,
                );
            }

            let mut y = 68.0f32;
            let row_h = 41.0f32;
            let row_stride = 45.0f32;
            for (idx, item) in state.items.iter().take(MAX_VISIBLE_RESULTS).enumerate() {
                if y + row_h > self.height - 8.0 {
                    break;
                }
                let is_selected = idx == state.selected;
                let row_bg = D2D1_ROUNDED_RECT {
                    rect: D2D_RECT_F {
                        left: 12.0,
                        top: y,
                        right: self.width - 12.0,
                        bottom: y + row_h,
                    },
                    radiusX: 6.0,
                    radiusY: 6.0,
                };
                self.render_target.FillRoundedRectangle(
                    &row_bg,
                    if is_selected {
                        &self.selected_brush
                    } else {
                        &self.panel_brush
                    },
                );

                if is_selected {
                    let sel_bar = D2D_RECT_F {
                        left: 12.0,
                        top: y + 5.0,
                        right: 15.5,
                        bottom: y + row_h - 5.0,
                    };
                    self.render_target
                        .FillRectangle(&sel_bar, &self.accent_brush);
                }

                let badge_brush = match item.kind {
                    ResultKind::Dir => &self.badge_dir_brush,
                    ResultKind::App => &self.badge_app_brush,
                    ResultKind::Math => &self.badge_math_brush,
                    ResultKind::Clip => &self.badge_clip_brush,
                    ResultKind::Cmd => &self.badge_cmd_brush,
                    ResultKind::File | ResultKind::Info => &self.badge_file_brush,
                };
                let badge_pill = D2D1_ROUNDED_RECT {
                    rect: D2D_RECT_F {
                        left: 22.0,
                        top: y + 10.0,
                        right: 70.0,
                        bottom: y + 30.0,
                    },
                    radiusX: 4.0,
                    radiusY: 4.0,
                };
                self.render_target
                    .FillRoundedRectangle(&badge_pill, badge_brush);

                scratch.badge_u16.clear();
                scratch.badge_u16.extend(item.kind.badge().encode_utf16());
                let badge_text_rect = D2D_RECT_F {
                    left: 22.0,
                    top: y + 12.5,
                    right: 70.0,
                    bottom: y + 28.5,
                };
                self.render_target.DrawText(
                    &scratch.badge_u16,
                    &self.badge_format,
                    &badge_text_rect,
                    &self.text_brush,
                    D2D1_DRAW_TEXT_OPTIONS_CLIP,
                    DWRITE_MEASURING_MODE_NATURAL,
                );

                let has_sub = !item.subtitle.is_empty();
                let title_rect = D2D_RECT_F {
                    left: 80.0,
                    top: if has_sub { y + 4.0 } else { y + 10.0 },
                    right: self.width - 20.0,
                    bottom: if has_sub { y + 24.0 } else { y + 32.0 },
                };
                scratch.title_u16.clear();
                scratch.title_u16.extend(item.title.encode_utf16());
                let title_brush = if item.kind == ResultKind::Math {
                    &self.accent_text_brush
                } else {
                    &self.text_brush
                };
                self.render_target.DrawText(
                    &scratch.title_u16,
                    &self.text_format,
                    &title_rect,
                    title_brush,
                    D2D1_DRAW_TEXT_OPTIONS_CLIP,
                    DWRITE_MEASURING_MODE_NATURAL,
                );

                if has_sub {
                    let sub_rect = D2D_RECT_F {
                        left: 80.0,
                        top: y + 23.0,
                        right: self.width - 20.0,
                        bottom: y + 38.0,
                    };
                    scratch.sub_u16.clear();
                    scratch.sub_u16.extend(item.subtitle.encode_utf16());
                    self.render_target.DrawText(
                        &scratch.sub_u16,
                        &self.small_format,
                        &sub_rect,
                        &self.muted_brush,
                        D2D1_DRAW_TEXT_OPTIONS_CLIP,
                        DWRITE_MEASURING_MODE_NATURAL,
                    );
                }

                y += row_stride;
            }

            self.render_target
                .EndDraw(None, None)
                .map_err(|e| WinError::from_windows("ID2D1RenderTarget::EndDraw", e))?;
        }

        Ok(())
    }
}

fn create_brush(
    rt: &ID2D1RenderTarget,
    r: f32,
    g: f32,
    b: f32,
    a: f32,
) -> UiResult<ID2D1SolidColorBrush> {
    let color = D2D1_COLOR_F { r, g, b, a };
    // SAFETY: `rt` is a valid render target and `color` components are finite in [0, 1].
    let brush = unsafe { rt.CreateSolidColorBrush(&color, None) }
        .map_err(|e| WinError::from_windows("CreateSolidColorBrush", e))?;
    Ok(brush)
}
