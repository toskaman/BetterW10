use win_safe::{to_wide_null, WinError};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HWND, POINT, RECT};
use windows::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows::Win32::System::Shutdown::LockWorkStation;
use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_DEFAULT, SHELLEXECUTEINFOW};
use windows::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, SetWindowPos, HWND_TOPMOST, SWP_NOACTIVATE, SWP_NOSIZE, SW_SHOWNORMAL,
};

use crate::UiResult;

/// Launches an indexed file, folder, or application via `ShellExecuteExW`.
pub fn launch_shell_target(hwnd: HWND, target: &str) -> UiResult<()> {
    let target_wide = to_wide_null(target);
    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_DEFAULT,
        hwnd,
        lpVerb: w!("open"),
        lpFile: PCWSTR(target_wide.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };

    // SAFETY: `sei` is properly sized and `target_wide` outlives `ShellExecuteExW`.
    unsafe { ShellExecuteExW(&mut sei) }
        .map_err(|e| WinError::from_windows("ShellExecuteExW", e))?;
    Ok(())
}

/// Locks the current Windows workstation via `LockWorkStation`.
pub fn lock_workstation() -> UiResult<()> {
    // SAFETY: `LockWorkStation` takes no pointers and locks the interactive desktop session.
    unsafe { LockWorkStation() }.map_err(|e| WinError::from_windows("LockWorkStation", e))?;
    Ok(())
}

/// Centers `hwnd` on the monitor currently containing the mouse cursor.
pub fn center_window_on_active_monitor(hwnd: HWND, width: i32, height: i32) {
    let mut pt = POINT::default();
    // SAFETY: `pt` is a valid out-pointer.
    let _ = unsafe { GetCursorPos(&mut pt) };
    // SAFETY: `MONITOR_DEFAULTTONEAREST` always returns a valid monitor handle when any display exists.
    let monitor = unsafe { MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST) };
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `info.cbSize` is initialized and `monitor` comes from `MonitorFromPoint`.
    let work: RECT = if unsafe { GetMonitorInfoW(monitor, &mut info) }.as_bool() {
        info.rcWork
    } else {
        RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        }
    };

    let x = work.left + ((work.right - work.left) - width) / 2;
    let y = work.top + ((work.bottom - work.top) - height) / 3;
    // SAFETY: `hwnd` is a valid launcher window handle.
    let _ = unsafe {
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            x.max(work.left),
            y.max(work.top),
            0,
            0,
            SWP_NOSIZE | SWP_NOACTIVATE,
        )
    };
}
