use std::fmt::Write as _;
use std::io::{IsTerminal, Write};
use std::str::FromStr;
use std::time::{Duration, Instant};

use win_safe::WinError;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_CHAR};
use windows::Win32::System::Console::{
    GetConsoleMode, GetConsoleScreenBufferInfo, GetNumberOfConsoleInputEvents, GetStdHandle,
    ReadConsoleInputW, SetConsoleMode, CONSOLE_MODE, CONSOLE_SCREEN_BUFFER_INFO,
    DISABLE_NEWLINE_AUTO_RETURN, ENABLE_ECHO_INPUT, ENABLE_EXTENDED_FLAGS, ENABLE_LINE_INPUT,
    ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, ENABLE_WINDOW_INPUT, INPUT_RECORD,
    KEY_EVENT, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, WINDOW_BUFFER_SIZE_EVENT,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::GetCurrentProcessId;

use crate::control::{
    kill_process, resume_process, set_process_priority, suspend_process, ProcessPriority,
};
use crate::handles::{query_process_handles, HandleQueryReport};
use crate::{
    capture_snapshot_with_scratch, ctrl_stop_requested, query_system_processes_with_scratch,
    OwnedPdhQuery, ProcessEntry, ProcessQueryScratch, SystemSnapshot, TelemetryError,
    TelemetryResult,
};

const VK_BACK: u16 = 0x08;
const VK_RETURN: u16 = 0x0D;
const VK_ESCAPE: u16 = 0x1B;
const VK_PRIOR: u16 = 0x21;
const VK_NEXT: u16 = 0x22;
const VK_END: u16 = 0x23;
const VK_HOME: u16 = 0x24;
const VK_UP: u16 = 0x26;
const VK_DOWN: u16 = 0x28;
const VK_DELETE: u16 = 0x2E;
const LEFT_CTRL_PRESSED: u32 = 0x0008;
const RIGHT_CTRL_PRESSED: u32 = 0x0004;

/// Active sort column for the interactive process table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    #[default]
    Cpu,
    Memory,
    Io,
    Handles,
    Pid,
}

impl SortColumn {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cpu => "CPU%",
            Self::Memory => "RAM",
            Self::Io => "I/O",
            Self::Handles => "HANDLES",
            Self::Pid => "PID",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Cpu => Self::Memory,
            Self::Memory => Self::Io,
            Self::Io => Self::Handles,
            Self::Handles => Self::Pid,
            Self::Pid => Self::Cpu,
        }
    }
}

impl FromStr for SortColumn {
    type Err = TelemetryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "cpu" | "cpu%" => Ok(Self::Cpu),
            "ram" | "mem" | "memory" => Ok(Self::Memory),
            "io" | "disk" => Ok(Self::Io),
            "handles" | "handle" => Ok(Self::Handles),
            "pid" => Ok(Self::Pid),
            other => Err(TelemetryError::InvalidInput(format!(
                "unknown sort column '{other}' (expected cpu|ram|io|handles|pid)"
            ))),
        }
    }
}

/// Configuration for `win-telemetry top`.
#[derive(Debug, Clone)]
pub struct TuiConfig {
    pub interval_ms: u64,
    pub sort_by: SortColumn,
    pub descending: bool,
    pub filter: String,
    pub once: bool,
    pub force: bool,
    pub limit: usize,
}

impl Default for TuiConfig {
    fn default() -> Self {
        Self {
            interval_ms: 1000,
            sort_by: SortColumn::Cpu,
            descending: true,
            filter: String::new(),
            once: false,
            force: false,
            limit: 64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingControl {
    Kill { pid: u32, name: String },
    Suspend { pid: u32, name: String },
    Resume { pid: u32, name: String },
    Priority {
        pid: u32,
        name: String,
        priority: ProcessPriority,
    },
}

#[derive(Debug, Clone)]
pub struct TuiState {
    pub selected_idx: usize,
    pub scroll_offset: usize,
    pub sort_by: SortColumn,
    pub descending: bool,
    pub filter: String,
    pub editing_filter: bool,
    pub paused: bool,
    pub show_handles: bool,
    pub show_help: bool,
    pub force: bool,
    pub should_exit: bool,
    pub pending_control: Option<PendingControl>,
    pub status_message: String,
    pub priority_cursor: ProcessPriority,
}

impl TuiState {
    pub fn from_config(cfg: &TuiConfig) -> Self {
        Self {
            selected_idx: 0,
            scroll_offset: 0,
            sort_by: cfg.sort_by,
            descending: cfg.descending,
            filter: cfg.filter.clone(),
            editing_filter: false,
            paused: false,
            show_handles: false,
            show_help: false,
            force: cfg.force,
            should_exit: false,
            pending_control: None,
            status_message: String::from("Ready (q/Esc quit, / filter, s sort, h handles)"),
            priority_cursor: ProcessPriority::Normal,
        }
    }

    pub fn clamp_selection(&mut self, visible_rows: usize, table_height: usize) {
        if visible_rows == 0 {
            self.selected_idx = 0;
            self.scroll_offset = 0;
            return;
        }
        if self.selected_idx >= visible_rows {
            self.selected_idx = visible_rows - 1;
        }
        let view_h = table_height.max(1);
        if self.selected_idx < self.scroll_offset {
            self.scroll_offset = self.selected_idx;
        } else if self.selected_idx >= self.scroll_offset + view_h {
            self.scroll_offset = self.selected_idx + 1 - view_h;
        }
    }
}

/// Returns `true` when running inside an interactive non-Session-0 Windows console.
pub fn is_interactive_console() -> bool {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return false;
    }

    // SAFETY: `GetCurrentProcessId` is always safe and returns the caller PID.
    let pid = unsafe { GetCurrentProcessId() };
    let mut session_id: u32 = 0;
    // SAFETY: `pid` is valid and `session_id` points to a stack `u32`.
    if unsafe { ProcessIdToSessionId(pid, &mut session_id) }.is_err() || session_id == 0 {
        return false;
    }

    // SAFETY: `GetStdHandle` returns standard I/O handles for the current process.
    let Ok(h_in) = (unsafe { GetStdHandle(STD_INPUT_HANDLE) }) else {
        return false;
    };
    // SAFETY: `GetStdHandle` returns standard I/O handles for the current process.
    let Ok(h_out) = (unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }) else {
        return false;
    };

    is_console_char_handle(h_in) && is_console_char_handle(h_out)
}

fn is_console_char_handle(handle: HANDLE) -> bool {
    if handle.is_invalid() {
        return false;
    }
    // SAFETY: `handle` is non-invalid and checked with `GetFileType`.
    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_CHAR {
        return false;
    }
    let mut mode = CONSOLE_MODE(0);
    // SAFETY: `handle` is a character device handle; `GetConsoleMode` validates console support.
    unsafe { GetConsoleMode(handle, &mut mode) }.is_ok()
}

struct ConsoleGuard {
    h_in: HANDLE,
    h_out: HANDLE,
    orig_in_mode: CONSOLE_MODE,
    orig_out_mode: CONSOLE_MODE,
}

impl ConsoleGuard {
    fn enter() -> TelemetryResult<Self> {
        // SAFETY: Standard console input handle retrieval.
        let h_in = unsafe { GetStdHandle(STD_INPUT_HANDLE) }
            .map_err(|e| WinError::from_windows("GetStdHandle(STD_INPUT_HANDLE)", e))?;
        // SAFETY: Standard console output handle retrieval.
        let h_out = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
            .map_err(|e| WinError::from_windows("GetStdHandle(STD_OUTPUT_HANDLE)", e))?;

        let mut orig_in_mode = CONSOLE_MODE(0);
        // SAFETY: `h_in` is a valid console handle.
        unsafe { GetConsoleMode(h_in, &mut orig_in_mode) }
            .map_err(|e| WinError::from_windows("GetConsoleMode(stdin)", e))?;

        let mut orig_out_mode = CONSOLE_MODE(0);
        // SAFETY: `h_out` is a valid console handle.
        unsafe { GetConsoleMode(h_out, &mut orig_out_mode) }
            .map_err(|e| WinError::from_windows("GetConsoleMode(stdout)", e))?;

        let desired_out =
            orig_out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN;
        // SAFETY: `h_out` is a valid console output handle.
        if unsafe { SetConsoleMode(h_out, desired_out) }.is_err() {
            let fallback_out = orig_out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            // SAFETY: Fallback enabling `ENABLE_VIRTUAL_TERMINAL_PROCESSING` alone.
            unsafe { SetConsoleMode(h_out, fallback_out) }
                .map_err(|e| WinError::from_windows("SetConsoleMode(stdout VT)", e))?;
        }

        let desired_in = (orig_in_mode | ENABLE_EXTENDED_FLAGS | ENABLE_WINDOW_INPUT | ENABLE_PROCESSED_INPUT)
            & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT);
        // SAFETY: `h_in` is a valid console input handle.
        unsafe { SetConsoleMode(h_in, desired_in) }
            .map_err(|e| WinError::from_windows("SetConsoleMode(stdin raw)", e))?;

        let mut out = std::io::stdout().lock();
        let _ = out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");
        let _ = out.flush();

        Ok(Self {
            h_in,
            h_out,
            orig_in_mode,
            orig_out_mode,
        })
    }
}

impl Drop for ConsoleGuard {
    fn drop(&mut self) {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
        let _ = out.flush();
        // SAFETY: Restoring saved original console modes on exit.
        let _ = unsafe { SetConsoleMode(self.h_in, self.orig_in_mode) };
        // SAFETY: Restoring saved original console output mode on exit.
        let _ = unsafe { SetConsoleMode(self.h_out, self.orig_out_mode) };
    }
}

fn query_console_dimensions() -> (usize, usize) {
    // SAFETY: Retrieving stdout handle for dimension query.
    let Ok(h_out) = (unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }) else {
        return (120, 36);
    };
    let mut csbi = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: `csbi` is default-initialized and `h_out` is a console output handle.
    if unsafe { GetConsoleScreenBufferInfo(h_out, &mut csbi) }.is_ok() {
        let cols = (csbi.srWindow.Right - csbi.srWindow.Left + 1).max(60) as usize;
        let rows = (csbi.srWindow.Bottom - csbi.srWindow.Top + 1).max(16) as usize;
        (cols, rows)
    } else {
        (120, 36)
    }
}

/// Filters and sorts a slice of [`ProcessEntry`] according to `sort`, `descending`, and substring `filter`.
pub fn sort_and_filter_processes<'a>(
    procs: &'a [ProcessEntry],
    sort: SortColumn,
    descending: bool,
    filter: &str,
) -> Vec<&'a ProcessEntry> {
    let needle = filter.trim().to_ascii_lowercase();
    let mut filtered: Vec<&ProcessEntry> = if needle.is_empty() {
        procs.iter().collect()
    } else {
        procs
            .iter()
            .filter(|p| {
                p.name.to_ascii_lowercase().contains(&needle) || p.pid.to_string().contains(&needle)
            })
            .collect()
    };

    filtered.sort_unstable_by(|a, b| {
        let ord = match sort {
            SortColumn::Cpu => a
                .cpu_pct
                .total_cmp(&b.cpu_pct)
                .then_with(|| a.cycle_time.cmp(&b.cycle_time)),
            SortColumn::Memory => a.private_working_set_bytes.cmp(&b.private_working_set_bytes),
            SortColumn::Io => a
                .io_bytes_per_sec
                .total_cmp(&b.io_bytes_per_sec)
                .then_with(|| (a.read_bytes + a.write_bytes).cmp(&(b.read_bytes + b.write_bytes))),
            SortColumn::Handles => a.handles.cmp(&b.handles),
            SortColumn::Pid => a.pid.cmp(&b.pid),
        };
        let ordered = if descending { ord.reverse() } else { ord };
        ordered.then_with(|| a.pid.cmp(&b.pid))
    });

    filtered
}

/// Formats bytes/sec concisely for the TUI table.
pub fn format_rate(bytes_per_sec: f64) -> String {
    if bytes_per_sec >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1}G/s", bytes_per_sec / (1024.0 * 1024.0 * 1024.0))
    } else if bytes_per_sec >= 1024.0 * 1024.0 {
        format!("{:.1}M/s", bytes_per_sec / (1024.0 * 1024.0))
    } else if bytes_per_sec >= 1024.0 {
        format!("{:.1}K/s", bytes_per_sec / 1024.0)
    } else {
        format!("{:.0}B/s", bytes_per_sec.max(0.0))
    }
}

/// Renders one complete VT dashboard frame into an ANSI string.
pub fn render_tui_frame(
    state: &TuiState,
    snap: &SystemSnapshot,
    sorted_procs: &[&ProcessEntry],
    handle_report: Option<&HandleQueryReport>,
    cols: usize,
    rows: usize,
    vt_cursor_home: bool,
) -> String {
    let mut out = String::with_capacity(8192);
    if vt_cursor_home {
        out.push_str("\x1b[H");
    }

    let cpu_total = snap.pdh.map_or(0.0, |p| p.cpu_total_pct);
    let disk_q = snap.pdh.map_or(0.0, |p| p.disk_queue_length);
    let priv_gib = snap.total_private_working_set_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let ws_gib = snap.total_working_set_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let dir_arrow = if state.descending { "▼" } else { "▲" };
    let pause_badge = if state.paused { " [PAUSED]" } else { "" };
    let force_badge = if state.force { " [FORCE]" } else { "" };

    let _ = writeln!(
        out,
        "\x1b[1;36mWIN-TELEMETRY TOP\x1b[0m{}{} | Procs: {} | Threads: {} | Handles: {} | CPUs: {} | Query: {}us",
        pause_badge,
        force_badge,
        snap.process_count,
        snap.total_threads,
        snap.total_handles,
        snap.logical_cpus,
        snap.query_elapsed_us,
    );

    let _ = writeln!(
        out,
        "CPU: \x1b[1;33m{:.1}%\x1b[0m | PrivWS: \x1b[1;32m{:.2} GiB\x1b[0m (WS {:.2} GiB) | Disk I/O: \x1b[1;35m{}\x1b[0m (q={:.2}) | Sort: \x1b[1m{} {}\x1b[0m | Filter: {}{}",
        cpu_total,
        priv_gib,
        ws_gib,
        format_rate(snap.total_io_bytes_per_sec),
        disk_q,
        state.sort_by.label(),
        dir_arrow,
        if state.filter.is_empty() { "<none>" } else { &state.filter },
        if state.editing_filter { "_" } else { "" },
    );

    let width = cols.max(80);
    let separator: String = "─".repeat(width.min(130));
    let _ = writeln!(out, "\x1b[90m{separator}\x1b[0m");

    let _ = writeln!(
        out,
        "\x1b[1;37m{:<7} {:<26} {:>7} {:>10} {:>10} {:>10} {:>8} {:>7}\x1b[0m",
        "PID", "NAME", "CPU%", "PRIV_MB", "COMMIT_MB", "IO/s", "HANDLES", "THRD"
    );

    let reserved_rows = if state.show_handles && handle_report.is_some() {
        13
    } else if state.show_help {
        9
    } else {
        7
    };
    let table_height = rows.saturating_sub(reserved_rows).max(4);
    let visible = sorted_procs
        .iter()
        .skip(state.scroll_offset)
        .take(table_height);

    for (rel_idx, p) in visible.enumerate() {
        let abs_idx = state.scroll_offset + rel_idx;
        let is_selected = abs_idx == state.selected_idx;
        let name_trunc: String = p.name.chars().take(26).collect();
        let priv_mb = p.private_working_set_bytes as f64 / (1024.0 * 1024.0);
        let commit_mb = p.private_commit_bytes as f64 / (1024.0 * 1024.0);
        let io_rate = format_rate(p.io_bytes_per_sec);

        if is_selected && vt_cursor_home {
            let _ = writeln!(
                out,
                "\x1b[7m{:<7} {:<26} {:>6.1}% {:>10.1} {:>10.1} {:>10} {:>8} {:>7}\x1b[0m",
                p.pid, name_trunc, p.cpu_pct, priv_mb, commit_mb, io_rate, p.handles, p.threads
            );
        } else {
            let _ = writeln!(
                out,
                "{:<7} {:<26} {:>6.1}% {:>10.1} {:>10.1} {:>10} {:>8} {:>7}",
                p.pid, name_trunc, p.cpu_pct, priv_mb, commit_mb, io_rate, p.handles, p.threads
            );
        }
    }

    if state.show_handles {
        if let Some(hr) = handle_report {
            let _ = writeln!(out, "\x1b[90m{separator}\x1b[0m");
            let _ = writeln!(
                out,
                "\x1b[1;34mHANDLES\x1b[0m (matching={}, sys_total={}, truncated={}):",
                hr.matching_handles, hr.total_system_handles, hr.truncated
            );
            for h in hr.handles.iter().take(4) {
                let _ = writeln!(
                    out,
                    "  handle=0x{:X} type={} access=0x{:08X} obj=0x{:016X}",
                    h.handle_value, h.object_type_index, h.granted_access, h.object_ptr
                );
            }
        }
    }

    let _ = writeln!(out, "\x1b[90m{separator}\x1b[0m");
    if let Some(pending) = &state.pending_control {
        let prompt = match pending {
            PendingControl::Kill { pid, name } => {
                format!("CONFIRM KILL PID {pid} ({name}) via TerminateProcess? [y/N]")
            }
            PendingControl::Suspend { pid, name } => {
                format!("CONFIRM SUSPEND PID {pid} ({name}) via NtSuspendProcess? [y/N]")
            }
            PendingControl::Resume { pid, name } => {
                format!("CONFIRM RESUME PID {pid} ({name}) via NtResumeProcess? [y/N]")
            }
            PendingControl::Priority {
                pid,
                name,
                priority,
            } => format!("CONFIRM PRIORITY {priority} for PID {pid} ({name})? [y/N]"),
        };
        let _ = writeln!(out, "\x1b[1;31m{prompt}\x1b[0m");
    } else {
        let _ = writeln!(out, "\x1b[33mStatus:\x1b[0m {}", state.status_message);
    }

    if state.show_help {
        let _ = writeln!(
            out,
            "Keys: [↑/↓/jk] Select | [1:CPU 2:RAM 3:IO 4:HND 5:PID s:Next r:Rev] | [/] Filter [c] Clear | [K/Del] Kill [p] Suspend [R] Resume [+/-] Priority | [h] Handles [Space] Pause [q/Esc] Quit"
        );
    } else {
        let _ = writeln!(
            out,
            "Keys: [↑/↓] Move  [1-5/s/r] Sort  [/] Filter  [h] Handles  [K] Kill  [p/R] Suspend/Resume  [+/-] Priority  [?] Help  [q/Esc] Quit"
        );
    }

    if vt_cursor_home {
        out.push_str("\x1b[J");
    }
    out
}

fn execute_pending_control(pending: &PendingControl, force: bool) -> String {
    match pending {
        PendingControl::Kill { pid, name } => match kill_process(*pid, 1, force) {
            Ok(()) => format!("Terminated PID {pid} ({name})"),
            Err(e) => format!("Kill PID {pid} refused/failed: {e}"),
        },
        PendingControl::Suspend { pid, name } => match suspend_process(*pid, force) {
            Ok(()) => format!("Suspended PID {pid} ({name})"),
            Err(e) => format!("Suspend PID {pid} refused/failed: {e}"),
        },
        PendingControl::Resume { pid, name } => match resume_process(*pid, force) {
            Ok(()) => format!("Resumed PID {pid} ({name})"),
            Err(e) => format!("Resume PID {pid} refused/failed: {e}"),
        },
        PendingControl::Priority {
            pid,
            name,
            priority,
        } => match set_process_priority(*pid, *priority, force) {
            Ok(()) => format!("Set PID {pid} ({name}) priority to {priority}"),
            Err(e) => format!("SetPriorityClass PID {pid} refused/failed: {e}"),
        },
    }
}

fn handle_key_event(
    state: &mut TuiState,
    vk: u16,
    ch: Option<char>,
    ctrl_pressed: bool,
    selected_proc: Option<(u32, String)>,
    visible_len: usize,
    table_height: usize,
) {
    if ctrl_pressed && matches!(ch, Some('c' | 'C')) {
        state.should_exit = true;
        return;
    }

    if state.editing_filter {
        match vk {
            VK_ESCAPE => {
                state.editing_filter = false;
                state.status_message = if state.filter.is_empty() {
                    "Filter cleared".to_string()
                } else {
                    format!("Filter active: '{}'", state.filter)
                };
            }
            VK_RETURN => {
                state.editing_filter = false;
                state.status_message = format!("Filter applied: '{}'", state.filter);
            }
            VK_BACK => {
                state.filter.pop();
                state.selected_idx = 0;
                state.scroll_offset = 0;
            }
            _ => {
                if let Some(c) = ch {
                    if !c.is_control() {
                        state.filter.push(c);
                        state.selected_idx = 0;
                        state.scroll_offset = 0;
                    }
                }
            }
        }
        return;
    }

    if let Some(pending) = state.pending_control.take() {
        match ch {
            Some('y' | 'Y') => {
                state.status_message = execute_pending_control(&pending, state.force);
            }
            _ if vk == VK_RETURN => {
                state.status_message = execute_pending_control(&pending, state.force);
            }
            _ => {
                state.status_message = "Action cancelled".to_string();
            }
        }
        return;
    }

    match vk {
        VK_ESCAPE => {
            state.should_exit = true;
            return;
        }
        VK_UP => state.selected_idx = state.selected_idx.saturating_sub(1),
        VK_DOWN => {
            if visible_len > 0 {
                state.selected_idx = (state.selected_idx + 1).min(visible_len - 1);
            }
        }
        VK_PRIOR => state.selected_idx = state.selected_idx.saturating_sub(table_height.max(1)),
        VK_NEXT => {
            if visible_len > 0 {
                state.selected_idx =
                    (state.selected_idx + table_height.max(1)).min(visible_len - 1);
            }
        }
        VK_HOME => state.selected_idx = 0,
        VK_END => {
            if visible_len > 0 {
                state.selected_idx = visible_len - 1;
            }
        }
        VK_DELETE => {
            if let Some((pid, name)) = selected_proc {
                state.pending_control = Some(PendingControl::Kill { pid, name });
            }
        }
        _ => match ch {
            Some('q' | 'Q') => state.should_exit = true,
            Some('k') => state.selected_idx = state.selected_idx.saturating_sub(1),
            Some('j') => {
                if visible_len > 0 {
                    state.selected_idx = (state.selected_idx + 1).min(visible_len - 1);
                }
            }
            Some('1') => {
                state.sort_by = SortColumn::Cpu;
                state.selected_idx = 0;
            }
            Some('2') => {
                state.sort_by = SortColumn::Memory;
                state.selected_idx = 0;
            }
            Some('3') => {
                state.sort_by = SortColumn::Io;
                state.selected_idx = 0;
            }
            Some('4') => {
                state.sort_by = SortColumn::Handles;
                state.selected_idx = 0;
            }
            Some('5') => {
                state.sort_by = SortColumn::Pid;
                state.selected_idx = 0;
            }
            Some('s') => {
                state.sort_by = state.sort_by.next();
                state.selected_idx = 0;
                state.status_message = format!("Sorted by {}", state.sort_by.label());
            }
            Some('r') => {
                state.descending = !state.descending;
                state.status_message = format!(
                    "Sort order: {}",
                    if state.descending { "descending" } else { "ascending" }
                );
            }
            Some('/') => {
                state.editing_filter = true;
                state.status_message = "Type filter substring, Enter to confirm, Esc to exit".to_string();
            }
            Some('c') => {
                state.filter.clear();
                state.selected_idx = 0;
                state.scroll_offset = 0;
                state.status_message = "Filter cleared".to_string();
            }
            Some(' ') => {
                state.paused = !state.paused;
                state.status_message = if state.paused {
                    "Paused refresh".to_string()
                } else {
                    "Resumed refresh".to_string()
                };
            }
            Some('h') => {
                state.show_handles = !state.show_handles;
            }
            Some('?') => {
                state.show_help = !state.show_help;
            }
            Some('K' | 'x') => {
                if let Some((pid, name)) = selected_proc {
                    state.pending_control = Some(PendingControl::Kill { pid, name });
                }
            }
            Some('p') => {
                if let Some((pid, name)) = selected_proc {
                    state.pending_control = Some(PendingControl::Suspend { pid, name });
                }
            }
            Some('R') => {
                if let Some((pid, name)) = selected_proc {
                    state.pending_control = Some(PendingControl::Resume { pid, name });
                }
            }
            Some('+' | '=') => {
                if let Some((pid, name)) = selected_proc {
                    state.priority_cursor = state.priority_cursor.step_up();
                    state.pending_control = Some(PendingControl::Priority {
                        pid,
                        name,
                        priority: state.priority_cursor,
                    });
                }
            }
            Some('-') => {
                if let Some((pid, name)) = selected_proc {
                    state.priority_cursor = state.priority_cursor.step_down();
                    state.pending_control = Some(PendingControl::Priority {
                        pid,
                        name,
                        priority: state.priority_cursor,
                    });
                }
            }
            _ => {}
        },
    }

    state.clamp_selection(visible_len, table_height);
}

fn poll_console_events(
    h_in: HANDLE,
    state: &mut TuiState,
    selected_proc: Option<(u32, String)>,
    visible_len: usize,
    table_height: usize,
) -> bool {
    let mut pending_events: u32 = 0;
    // SAFETY: `h_in` is a valid console input handle and `pending_events` is a valid `u32` pointer.
    if unsafe { GetNumberOfConsoleInputEvents(h_in, &mut pending_events) }.is_err()
        || pending_events == 0
    {
        return false;
    }

    let mut records = [INPUT_RECORD::default(); 32];
    let mut read_count: u32 = 0;
    // SAFETY: `h_in` is valid and `records` is a stack buffer of `INPUT_RECORD`.
    if unsafe { ReadConsoleInputW(h_in, &mut records, &mut read_count) }.is_err() {
        return false;
    }

    let mut dirty = false;
    for rec in records.iter().take(read_count as usize) {
        if rec.EventType == WINDOW_BUFFER_SIZE_EVENT as u16 {
            dirty = true;
            continue;
        }
        if rec.EventType != KEY_EVENT as u16 {
            continue;
        }
        // SAFETY: `rec.EventType == KEY_EVENT` guarantees `KeyEvent` union variant is active.
        let key = unsafe { rec.Event.KeyEvent };
        if !key.bKeyDown.as_bool() {
            continue;
        }
        // SAFETY: `UnicodeChar` is a `u16` field inside the `uChar` union of `KEY_EVENT_RECORD`.
        let raw_u16 = unsafe { key.uChar.UnicodeChar };
        let ch = if raw_u16 != 0 {
            char::from_u32(u32::from(raw_u16))
        } else {
            None
        };
        let ctrl_pressed = (key.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
        handle_key_event(
            state,
            key.wVirtualKeyCode,
            ch,
            ctrl_pressed,
            selected_proc.clone(),
            visible_len,
            table_height,
        );
        dirty = true;
        if state.should_exit {
            break;
        }
    }
    dirty
}

/// Runs the real-time Task Manager TUI (`win-telemetry top`).
///
/// In `--once` mode or when no interactive console is available (e.g., Session 0 or piped CI),
/// captures two short samples for valid CPU/I/O deltas, renders a single frame, and returns cleanly.
pub fn run_tui(config: TuiConfig) -> TelemetryResult<()> {
    let mut pdh = OwnedPdhQuery::open().ok();
    let mut scratch = ProcessQueryScratch::default();
    let mut state = TuiState::from_config(&config);

    // Prime baseline counters so CPU% and I/O deltas are non-zero on the first rendered frame.
    let _ = query_system_processes_with_scratch(&mut scratch)?;
    std::thread::sleep(Duration::from_millis(60));

    let interactive = !config.once && is_interactive_console();
    if !interactive {
        let snap = capture_snapshot_with_scratch(pdh.as_mut(), usize::MAX, &mut scratch)?;
        let sorted = sort_and_filter_processes(
            &snap.top_processes,
            state.sort_by,
            state.descending,
            &state.filter,
        );
        let limited: Vec<&ProcessEntry> = sorted.into_iter().take(config.limit.max(1)).collect();
        let (cols, rows) = if std::io::stdout().is_terminal() {
            query_console_dimensions()
        } else {
            (120, 36)
        };
        let frame = render_tui_frame(&state, &snap, &limited, None, cols, rows, false);
        let mut out = std::io::stdout().lock();
        out.write_all(frame.as_bytes())?;
        out.flush()?;
        return Ok(());
    }

    let guard = ConsoleGuard::enter()?;
    let refresh_period = Duration::from_millis(config.interval_ms.max(100));
    let mut last_refresh = Instant::now() - refresh_period;
    let mut cached_procs: Vec<ProcessEntry> = Vec::new();
    let mut cached_snap: Option<SystemSnapshot> = None;
    let mut cached_handles: Option<HandleQueryReport> = None;
    let mut needs_redraw = true;

    while !ctrl_stop_requested() && !state.should_exit {
        let now = Instant::now();
        if !state.paused && (cached_snap.is_none() || now.duration_since(last_refresh) >= refresh_period) {
            let mut snap = capture_snapshot_with_scratch(pdh.as_mut(), usize::MAX, &mut scratch)?;
            cached_procs = std::mem::take(&mut snap.top_processes);
            cached_snap = Some(snap);
            last_refresh = now;
            needs_redraw = true;
        }

        let (cols, rows) = query_console_dimensions();
        let table_height = rows.saturating_sub(if state.show_handles { 13 } else { 7 }).max(4);

        let selected_proc = if let Some(snap) = &cached_snap {
            let sorted = sort_and_filter_processes(
                &cached_procs,
                state.sort_by,
                state.descending,
                &state.filter,
            );
            state.clamp_selection(sorted.len(), table_height);
            let sel = sorted.get(state.selected_idx).map(|p| (p.pid, p.name.clone()));

            if state.show_handles && needs_redraw {
                cached_handles = sel
                    .as_ref()
                    .and_then(|(pid, _)| query_process_handles(Some(*pid), 8).ok());
            }

            if needs_redraw {
                let frame = render_tui_frame(
                    &state,
                    snap,
                    &sorted,
                    cached_handles.as_ref(),
                    cols,
                    rows,
                    true,
                );
                let mut out = std::io::stdout().lock();
                out.write_all(frame.as_bytes())?;
                out.flush()?;
                needs_redraw = false;
            }
            sel
        } else {
            None
        };

        let visible_len = sort_and_filter_processes(
            &cached_procs,
            state.sort_by,
            state.descending,
            &state.filter,
        )
        .len();
        if poll_console_events(
            guard.h_in,
            &mut state,
            selected_proc,
            visible_len,
            table_height,
        ) {
            needs_redraw = true;
        } else {
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    drop(guard);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_process(
        pid: u32,
        name: &str,
        cpu_pct: f64,
        priv_ws: u64,
        io_bps: f64,
        handles: u32,
    ) -> ProcessEntry {
        ProcessEntry {
            pid,
            parent_pid: 4,
            name: name.to_string(),
            threads: 4,
            handles,
            session_id: 1,
            working_set_bytes: priv_ws,
            private_working_set_bytes: priv_ws,
            private_commit_bytes: priv_ws,
            user_time_100ns: 0,
            kernel_time_100ns: 0,
            read_bytes: 0,
            write_bytes: 0,
            cycle_time: 0,
            create_time_100ns: 1,
            cpu_pct,
            read_bytes_per_sec: io_bps / 2.0,
            write_bytes_per_sec: io_bps / 2.0,
            io_bytes_per_sec: io_bps,
        }
    }

    #[test]
    fn sorts_and_filters_processes_across_all_metrics() {
        let procs = vec![
            mock_process(10, "alpha.exe", 5.0, 100_000_000, 1_000.0, 120),
            mock_process(20, "beta.exe", 25.0, 50_000_000, 50_000.0, 900),
            mock_process(30, "gamma.exe", 12.0, 300_000_000, 500.0, 450),
        ];

        let by_cpu = sort_and_filter_processes(&procs, SortColumn::Cpu, true, "");
        assert_eq!(by_cpu.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![20, 30, 10]);

        let by_ram = sort_and_filter_processes(&procs, SortColumn::Memory, true, "");
        assert_eq!(by_ram.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![30, 10, 20]);

        let by_io = sort_and_filter_processes(&procs, SortColumn::Io, true, "");
        assert_eq!(by_io.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![20, 10, 30]);

        let by_handles = sort_and_filter_processes(&procs, SortColumn::Handles, true, "");
        assert_eq!(
            by_handles.iter().map(|p| p.pid).collect::<Vec<_>>(),
            vec![20, 30, 10]
        );

        let filtered = sort_and_filter_processes(&procs, SortColumn::Pid, false, "gam");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].pid, 30);
    }

    #[test]
    fn key_events_support_q_esc_exit_and_guarded_confirmations() {
        let mut state = TuiState::from_config(&TuiConfig::default());
        handle_key_event(
            &mut state,
            0,
            Some('K'),
            false,
            Some((4, "System".to_string())),
            5,
            10,
        );
        assert!(matches!(
            state.pending_control,
            Some(PendingControl::Kill { pid: 4, .. })
        ));
        handle_key_event(
            &mut state,
            VK_RETURN,
            Some('y'),
            false,
            Some((4, "System".to_string())),
            5,
            10,
        );
        assert!(state.pending_control.is_none());
        assert!(state.status_message.contains("refused/failed"));

        handle_key_event(&mut state, VK_ESCAPE, None, false, None, 5, 10);
        assert!(state.should_exit);
    }

    #[test]
    fn run_tui_once_completes_without_blocking_in_headless_ci() {
        let cfg = TuiConfig {
            once: true,
            limit: 10,
            ..TuiConfig::default()
        };
        run_tui(cfg).expect("headless --once TUI render must succeed");
    }
}
