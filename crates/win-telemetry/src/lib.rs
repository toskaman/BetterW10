#![cfg(windows)]

pub mod control;
pub mod handles;
pub mod trace;
pub mod tui;

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{
    collect_self_metrics, stop_etw_session_by_name, to_wide_null, OwnedTraceHandle,
    ProcessSelfMetrics, WinError,
};
use windows::core::{GUID, PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    BOOL, ERROR_ALREADY_EXISTS, ERROR_WMI_INSTANCE_NOT_FOUND, WIN32_ERROR,
};
use windows::Win32::System::Console::SetConsoleCtrlHandler;
use windows::Win32::System::Diagnostics::Etw::{
    EnableTraceEx2, StartTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterValue,
    PdhOpenQueryW, PDH_FMT_COUNTERVALUE, PDH_FMT_DOUBLE,
};

pub use control::{
    kill_process, query_process_cycle_time, resume_process, set_process_priority, suspend_process,
    validate_target_pid, ProcessPriority, CRITICAL_SYSTEM_MAX_PID,
};
pub use handles::{
    parse_extended_handle_information, query_process_handles, HandleEntry, HandleQueryReport,
    ProcessHandleSummary,
};
pub use trace::{
    decode_disk_io_event, decode_perfinfo_dpc_isr, qpc_ticks_to_us, run_stall_trace,
    summarize_stall_events, DecodedDiskIo, DecodedDpcIsr, PerfInfoKind, StallAccumulator,
    StallCulprit, StallTraceReport,
};
pub use tui::{
    is_interactive_console, render_tui_frame, run_tui, sort_and_filter_processes, SortColumn,
    TuiConfig, TuiState,
};

type PdhQueryHandle = isize;
type PdhCounterHandle = isize;

pub const ETW_SESSION_NAME: &str = "WinTurboTelemetryEtw";

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
pub(crate) const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
const ETW_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
const ETW_TRACE_LEVEL_INFORMATION: u8 = 4;

const KERNEL_PROCESS_PROVIDER_GUID: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);

static GLOBAL_CTRL_STOP: AtomicBool = AtomicBool::new(false);
static GLOBAL_ETW_ACTIVE: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Error)]
pub enum TelemetryError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("NtQuerySystemInformation failed with NTSTATUS 0x{status:08X}")]
    NtStatus { status: u32 },

    #[error("PDH call '{context}' failed with status 0x{status:08X}")]
    Pdh { context: &'static str, status: u32 },

    #[error("Failed to resolve symbol '{0}' from ntdll.dll")]
    MissingSymbol(&'static str),

    #[error("Refused protected target PID {pid}: {reason}")]
    ProtectedProcess { pid: u32, reason: &'static str },

    #[error("Invalid buffer: {context}")]
    InvalidBuffer { context: &'static str },

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type TelemetryResult<T> = Result<T, TelemetryError>;

pub(crate) type NtQuerySystemInformationFn =
    unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;

#[repr(C)]
struct UnicodeStringAbi {
    length: u16,
    maximum_length: u16,
    _pad: u32,
    buffer: *const u16,
}

#[repr(C)]
struct SystemProcessInformationAbi {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeStringAbi,
    base_priority: i32,
    _pad_pid: u32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    _pad_ws: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: i64,
    write_operation_count: i64,
    other_operation_count: i64,
    read_transfer_count: i64,
    write_transfer_count: i64,
    other_transfer_count: i64,
}

pub(crate) fn load_nt_query_system_information() -> TelemetryResult<NtQuerySystemInformationFn> {
    let wide = to_wide_null("ntdll.dll");
    // SAFETY: `ntdll.dll` est toujours chargé dans tout processus Windows et `wide` est NUL-terminé.
    let module = unsafe { GetModuleHandleW(PCWSTR(wide.as_ptr())) }
        .map_err(|e| WinError::from_windows("GetModuleHandleW(ntdll.dll)", e))?;

    // SAFETY: `module` est un HMODULE valide et le nom du symbole est NUL-terminé.
    let proc_ptr = unsafe { GetProcAddress(module, PCSTR(c"NtQuerySystemInformation".as_ptr().cast::<u8>())) }
        .ok_or(TelemetryError::MissingSymbol("NtQuerySystemInformation"))?;

    // SAFETY: Signature exacte de `NtQuerySystemInformation` dans `winternl.h`.
    let func = unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQuerySystemInformationFn>(
            proc_ptr,
        )
    };
    Ok(func)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub threads: u32,
    pub handles: u32,
    pub session_id: u32,
    pub working_set_bytes: u64,
    pub private_working_set_bytes: u64,
    pub private_commit_bytes: u64,
    pub user_time_100ns: u64,
    pub kernel_time_100ns: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub cycle_time: u64,
    pub create_time_100ns: i64,
    pub cpu_pct: f64,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    pub io_bytes_per_sec: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub timestamp_unix_ms: u64,
    pub query_elapsed_us: u64,
    pub resize_retries: u32,
    pub process_count: usize,
    pub total_threads: u64,
    pub total_handles: u64,
    pub total_working_set_bytes: u64,
    pub total_private_working_set_bytes: u64,
    pub total_io_bytes_per_sec: f64,
    pub logical_cpus: usize,
    pub pdh: Option<PdhSample>,
    pub top_processes: Vec<ProcessEntry>,
}

#[derive(Debug, Clone, Copy, Default)]
struct PrevProcessSample {
    create_time_100ns: i64,
    cpu_time_100ns: u64,
    read_bytes: u64,
    write_bytes: u64,
}

impl PrevProcessSample {
    fn from_entry(entry: &ProcessEntry) -> Self {
        Self {
            create_time_100ns: entry.create_time_100ns,
            cpu_time_100ns: entry.user_time_100ns.saturating_add(entry.kernel_time_100ns),
            read_bytes: entry.read_bytes,
            write_bytes: entry.write_bytes,
        }
    }
}

fn apply_delta_to_entry(
    entry: &mut ProcessEntry,
    prev: Option<&PrevProcessSample>,
    elapsed_secs: f64,
    logical_cpus: usize,
) {
    if elapsed_secs <= 0.0 {
        entry.cpu_pct = 0.0;
        entry.read_bytes_per_sec = 0.0;
        entry.write_bytes_per_sec = 0.0;
        entry.io_bytes_per_sec = 0.0;
        return;
    }

    let Some(prev) = prev else {
        entry.cpu_pct = 0.0;
        entry.read_bytes_per_sec = 0.0;
        entry.write_bytes_per_sec = 0.0;
        entry.io_bytes_per_sec = 0.0;
        return;
    };

    // Guard against PID reuse by ensuring process creation timestamp matches.
    if prev.create_time_100ns != entry.create_time_100ns {
        entry.cpu_pct = 0.0;
        entry.read_bytes_per_sec = 0.0;
        entry.write_bytes_per_sec = 0.0;
        entry.io_bytes_per_sec = 0.0;
        return;
    }

    let curr_cpu_100ns = entry.user_time_100ns.saturating_add(entry.kernel_time_100ns);
    let delta_cpu_100ns = curr_cpu_100ns.saturating_sub(prev.cpu_time_100ns);
    let total_capacity_100ns = elapsed_secs * 10_000_000.0 * (logical_cpus.max(1) as f64);
    entry.cpu_pct = if total_capacity_100ns > 0.0 {
        ((delta_cpu_100ns as f64) / total_capacity_100ns * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };

    let delta_read = entry.read_bytes.saturating_sub(prev.read_bytes);
    let delta_write = entry.write_bytes.saturating_sub(prev.write_bytes);
    entry.read_bytes_per_sec = (delta_read as f64) / elapsed_secs;
    entry.write_bytes_per_sec = (delta_write as f64) / elapsed_secs;
    entry.io_bytes_per_sec = entry.read_bytes_per_sec + entry.write_bytes_per_sec;
}

/// Computes per-process CPU % and disk I/O bytes/sec deltas between two process snapshots.
pub fn compute_process_deltas(
    prev: &[ProcessEntry],
    curr: &mut [ProcessEntry],
    elapsed: Duration,
    logical_cpus: usize,
) {
    let elapsed_secs = elapsed.as_secs_f64();
    let mut prev_map = FxHashMap::with_capacity_and_hasher(prev.len(), Default::default());
    for p in prev {
        prev_map.insert(p.pid, PrevProcessSample::from_entry(p));
    }
    for entry in curr.iter_mut() {
        apply_delta_to_entry(entry, prev_map.get(&entry.pid), elapsed_secs, logical_cpus);
    }
}

pub struct ProcessQueryScratch {
    buf: Vec<u64>,
    entries: Vec<ProcessEntry>,
    prev_samples: FxHashMap<u32, PrevProcessSample>,
    next_samples: FxHashMap<u32, PrevProcessSample>,
    prev_sample_instant: Option<Instant>,
    logical_cpus: usize,
}

impl Default for ProcessQueryScratch {
    fn default() -> Self {
        Self::with_capacity(256 * 1024)
    }
}

impl ProcessQueryScratch {
    pub fn with_capacity(initial_bytes: usize) -> Self {
        let cap_u64 = initial_bytes.max(64).div_ceil(size_of::<u64>());
        let logical_cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        Self {
            buf: vec![0u64; cap_u64],
            entries: Vec::with_capacity(256),
            prev_samples: FxHashMap::with_capacity_and_hasher(256, Default::default()),
            next_samples: FxHashMap::with_capacity_and_hasher(256, Default::default()),
            prev_sample_instant: None,
            logical_cpus,
        }
    }
}

pub fn query_system_processes_with_scratch(
    scratch: &mut ProcessQueryScratch,
) -> TelemetryResult<(&mut Vec<ProcessEntry>, u32)> {
    query_system_processes_internal(scratch, true)
}

fn query_system_processes_internal(
    scratch: &mut ProcessQueryScratch,
    resolve_names: bool,
) -> TelemetryResult<(&mut Vec<ProcessEntry>, u32)> {
    let nt_query = load_nt_query_system_information()?;
    let mut retries: u32 = 0;
    let mut return_len: u32 = 0;

    loop {
        let byte_len = std::mem::size_of_val(scratch.buf.as_slice()) as u32;
        // SAFETY: `scratch.buf` est aligné sur 8 octets et `byte_len` correspond exactement à sa taille en octets.
        let status = unsafe {
            nt_query(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                scratch.buf.as_mut_ptr().cast::<c_void>(),
                byte_len,
                &mut return_len,
            )
        };

        if status == STATUS_INFO_LENGTH_MISMATCH {
            retries = retries.saturating_add(1);
            if retries > 16 {
                return Err(TelemetryError::NtStatus {
                    status: status as u32,
                });
            }
            let needed =
                (return_len as usize).max(std::mem::size_of_val(scratch.buf.as_slice()) * 2);
            let cap_u64 = (needed + 65_536).div_ceil(size_of::<u64>());
            scratch.buf.resize(cap_u64, 0);
            continue;
        }

        if status < 0 {
            return Err(TelemetryError::NtStatus {
                status: status as u32,
            });
        }
        break;
    }

    let sample_now = if resolve_names {
        Some(Instant::now())
    } else {
        None
    };
    let elapsed_secs = match (sample_now, scratch.prev_sample_instant) {
        (Some(now), Some(prev)) => now.duration_since(prev).as_secs_f64(),
        _ => 0.0,
    };

    let buf_bytes = std::mem::size_of_val(scratch.buf.as_slice());
    let valid_bytes = if return_len > 0 {
        (return_len as usize).min(buf_bytes)
    } else {
        buf_bytes
    };

    let base_ptr = scratch.buf.as_ptr().cast::<u8>();
    let mut offset = 0usize;
    scratch.entries.clear();
    if resolve_names {
        scratch.next_samples.clear();
    }

    while offset + size_of::<SystemProcessInformationAbi>() <= valid_bytes {
        // SAFETY: `offset` est aligné (garanti par le noyau) et reste dans les bornes de `valid_bytes`.
        let info = unsafe { &*(base_ptr.add(offset).cast::<SystemProcessInformationAbi>()) };

        let name = if !resolve_names {
            String::new()
        } else if info.image_name.length > 0 && !info.image_name.buffer.is_null() {
            let char_len = usize::from(info.image_name.length / 2);
            // SAFETY: `image_name.buffer` pointe à l'intérieur de `scratch.buf` sur `char_len` unités UTF-16.
            let slice = unsafe { std::slice::from_raw_parts(info.image_name.buffer, char_len) };
            String::from_utf16_lossy(slice)
        } else if info.unique_process_id == 0 {
            "System Idle Process".to_string()
        } else {
            format!("pid-{}", info.unique_process_id)
        };

        let private_ws = if info.working_set_private_size > 0 {
            info.working_set_private_size as u64
        } else {
            info.working_set_size as u64
        };

        let mut entry = ProcessEntry {
            pid: info.unique_process_id as u32,
            parent_pid: info.inherited_from_unique_process_id as u32,
            name,
            threads: info.number_of_threads,
            handles: info.handle_count,
            session_id: info.session_id,
            working_set_bytes: info.working_set_size as u64,
            private_working_set_bytes: private_ws,
            private_commit_bytes: info.private_page_count as u64,
            user_time_100ns: info.user_time.max(0) as u64,
            kernel_time_100ns: info.kernel_time.max(0) as u64,
            read_bytes: info.read_transfer_count.max(0) as u64,
            write_bytes: info.write_transfer_count.max(0) as u64,
            cycle_time: info.cycle_time,
            create_time_100ns: info.create_time,
            cpu_pct: 0.0,
            read_bytes_per_sec: 0.0,
            write_bytes_per_sec: 0.0,
            io_bytes_per_sec: 0.0,
        };

        if resolve_names {
            let pid = entry.pid;
            apply_delta_to_entry(
                &mut entry,
                scratch.prev_samples.get(&pid),
                elapsed_secs,
                scratch.logical_cpus,
            );
            scratch
                .next_samples
                .insert(pid, PrevProcessSample::from_entry(&entry));
        }

        scratch.entries.push(entry);

        if info.next_entry_offset == 0 {
            break;
        }
        let next = offset.saturating_add(info.next_entry_offset as usize);
        if next <= offset || next >= valid_bytes {
            break;
        }
        offset = next;
    }

    if let Some(now) = sample_now {
        std::mem::swap(&mut scratch.prev_samples, &mut scratch.next_samples);
        scratch.next_samples.clear();
        scratch.prev_sample_instant = Some(now);
    }

    Ok((&mut scratch.entries, retries))
}

pub fn query_system_processes_with_initial_capacity(
    initial_bytes: usize,
) -> TelemetryResult<(Vec<ProcessEntry>, u32)> {
    let mut scratch = ProcessQueryScratch::with_capacity(initial_bytes);
    let (entries, retries) = query_system_processes_with_scratch(&mut scratch)?;
    Ok((std::mem::take(entries), retries))
}

pub fn query_system_processes() -> TelemetryResult<(Vec<ProcessEntry>, u32)> {
    query_system_processes_with_initial_capacity(256 * 1024)
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct PdhSample {
    pub cpu_total_pct: f64,
    pub disk_queue_length: f64,
    pub interrupts_per_sec: f64,
}

pub struct OwnedPdhQuery {
    query: PdhQueryHandle,
    cpu_counter: Option<PdhCounterHandle>,
    disk_queue_counter: Option<PdhCounterHandle>,
    interrupts_counter: Option<PdhCounterHandle>,
    primed: bool,
}

// SAFETY: Les handles PDH peuvent être déplacés entre threads tant qu'ils ne sont pas utilisés concurremment.
unsafe impl Send for OwnedPdhQuery {}

impl OwnedPdhQuery {
    pub fn open() -> TelemetryResult<Self> {
        let mut query: PdhQueryHandle = 0;
        // SAFETY: `PdhOpenQueryW` initialise `query` pour une collecte temps réel (`PCWSTR::null()`).
        let status = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut query) };
        if status != 0 {
            return Err(TelemetryError::Pdh {
                context: "PdhOpenQueryW",
                status,
            });
        }

        let mut this = Self {
            query,
            cpu_counter: None,
            disk_queue_counter: None,
            interrupts_counter: None,
            primed: false,
        };

        this.cpu_counter = add_english_counter_optional(
            this.query,
            r"\Processor(_Total)\% Processor Time",
        );
        this.disk_queue_counter = add_english_counter_optional(
            this.query,
            r"\PhysicalDisk(_Total)\Current Disk Queue Length",
        );
        this.interrupts_counter = add_english_counter_optional(
            this.query,
            r"\Processor(_Total)\Interrupts/sec",
        );

        let _ = this.collect_raw();
        this.primed = true;
        Ok(this)
    }

    fn collect_raw(&self) -> TelemetryResult<()> {
        // SAFETY: `self.query` est une requête PDH ouverte valide.
        let status = unsafe { PdhCollectQueryData(self.query) };
        if status != 0 {
            return Err(TelemetryError::Pdh {
                context: "PdhCollectQueryData",
                status,
            });
        }
        Ok(())
    }

    pub fn sample(&mut self) -> TelemetryResult<PdhSample> {
        if !self.primed {
            self.collect_raw()?;
            self.primed = true;
        }
        self.collect_raw()?;

        Ok(PdhSample {
            cpu_total_pct: self
                .cpu_counter
                .and_then(read_double_counter)
                .unwrap_or(0.0)
                .clamp(0.0, 100.0),
            disk_queue_length: self
                .disk_queue_counter
                .and_then(read_double_counter)
                .unwrap_or(0.0)
                .max(0.0),
            interrupts_per_sec: self
                .interrupts_counter
                .and_then(read_double_counter)
                .unwrap_or(0.0)
                .max(0.0),
        })
    }
}

impl Drop for OwnedPdhQuery {
    fn drop(&mut self) {
        if self.query != 0 {
            // SAFETY: `self.query` provient de `PdhOpenQueryW` et est fermé exactement une fois.
            let _ = unsafe { PdhCloseQuery(self.query) };
            self.query = 0;
        }
    }
}

fn add_english_counter_optional(query: PdhQueryHandle, path: &str) -> Option<PdhCounterHandle> {
    let wide = to_wide_null(path);
    let mut counter: PdhCounterHandle = 0;
    // SAFETY: `query` est valide et `wide` est une chaîne UTF-16 NUL-terminée.
    let status = unsafe { PdhAddEnglishCounterW(query, PCWSTR(wide.as_ptr()), 0, &mut counter) };
    if status == 0 {
        Some(counter)
    } else {
        None
    }
}

fn read_double_counter(counter: PdhCounterHandle) -> Option<f64> {
    // SAFETY: `PDH_FMT_COUNTERVALUE` est un POD C zéro-initialisable.
    let mut val: PDH_FMT_COUNTERVALUE = unsafe { zeroed() };
    // SAFETY: `counter` est un handle valide attaché à une requête PDH collectée.
    let status = unsafe { PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, None, &mut val) };
    if status != 0 || val.CStatus != 0 {
        return None;
    }
    // SAFETY: `PDH_FMT_DOUBLE` garantit que la variante `doubleValue` de l'union est initialisée.
    let v = unsafe { val.Anonymous.doubleValue };
    if v.is_finite() {
        Some(v)
    } else {
        None
    }
}

pub struct EtwTelemetrySession {
    handle: OwnedTraceHandle,
    session_name: String,
    provider_enabled: bool,
}

impl EtwTelemetrySession {
    pub fn start(session_name: &str) -> TelemetryResult<Self> {
        let _ = stop_etw_session_by_name(session_name);

        let name_wide = to_wide_null(session_name);
        let header_size = size_of::<EVENT_TRACE_PROPERTIES>();
        let name_bytes = std::mem::size_of_val(name_wide.as_slice());
        let total_bytes = header_size + name_bytes + 512;
        let total_u64 = total_bytes.div_ceil(size_of::<u64>());
        let mut aligned_buf = vec![0u64; total_u64];

        let props_ptr = aligned_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        // SAFETY: `aligned_buf` est aligné sur 8 octets, initialisé à zéro et dimensionné pour `EVENT_TRACE_PROPERTIES` + nom.
        unsafe {
            (*props_ptr).Wnode.BufferSize = (total_u64 * size_of::<u64>()) as u32;
            (*props_ptr).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*props_ptr).Wnode.ClientContext = 1;
            (*props_ptr).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*props_ptr).BufferSize = 64;
            (*props_ptr).MinimumBuffers = 2;
            (*props_ptr).MaximumBuffers = 8;
            (*props_ptr).FlushTimer = 1;
            (*props_ptr).LoggerNameOffset = header_size as u32;

            let dst_name = aligned_buf
                .as_mut_ptr()
                .cast::<u8>()
                .add(header_size)
                .cast::<u16>();
            ptr::copy_nonoverlapping(name_wide.as_ptr(), dst_name, name_wide.len());
        }

        let mut trace_handle = CONTROLTRACE_HANDLE::default();
        // SAFETY: `props_ptr` et `name_wide` sont valides et correctement alignés pour `StartTraceW`.
        let mut status =
            unsafe { StartTraceW(&mut trace_handle, PCWSTR(name_wide.as_ptr()), props_ptr) };

        if status == ERROR_ALREADY_EXISTS {
            let _ = stop_etw_session_by_name(session_name);
            // SAFETY: Seconde tentative après arrêt de la session existante.
            status =
                unsafe { StartTraceW(&mut trace_handle, PCWSTR(name_wide.as_ptr()), props_ptr) };
        }

        if status != WIN32_ERROR(0) {
            return Err(WinError::from_win32_code("StartTraceW", status).into());
        }

        // SAFETY: `trace_handle` vient d'être créé par `StartTraceW` pour `session_name`.
        let owned = unsafe { OwnedTraceHandle::from_session(trace_handle, session_name)? };
        GLOBAL_ETW_ACTIVE.store(true, Ordering::Release);

        // SAFETY: `trace_handle` est actif et `KERNEL_PROCESS_PROVIDER_GUID` est un GUID valide.
        let enable_err = unsafe {
            EnableTraceEx2(
                trace_handle,
                &KERNEL_PROCESS_PROVIDER_GUID,
                ETW_CONTROL_CODE_ENABLE_PROVIDER,
                ETW_TRACE_LEVEL_INFORMATION,
                0x10,
                0,
                0,
                None,
            )
        };

        Ok(Self {
            handle: owned,
            session_name: session_name.to_string(),
            provider_enabled: enable_err == WIN32_ERROR(0),
        })
    }

    pub fn session_name(&self) -> &str {
        &self.session_name
    }

    pub fn provider_enabled(&self) -> bool {
        self.provider_enabled
    }

    pub fn stop_now(&mut self) -> TelemetryResult<()> {
        GLOBAL_ETW_ACTIVE.store(false, Ordering::Release);
        match self.handle.close_now() {
            Ok(()) => Ok(()),
            Err(err) if err.win32_code() == Some(ERROR_WMI_INSTANCE_NOT_FOUND.0) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

impl Drop for EtwTelemetrySession {
    fn drop(&mut self) {
        let _ = self.stop_now();
    }
}

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> BOOL {
    GLOBAL_CTRL_STOP.store(true, Ordering::Release);
    if GLOBAL_ETW_ACTIVE.swap(false, Ordering::AcqRel) {
        let _ = stop_etw_session_by_name(ETW_SESSION_NAME);
    }
    BOOL(1)
}

pub fn install_ctrl_handler() -> TelemetryResult<()> {
    GLOBAL_CTRL_STOP.store(false, Ordering::Release);
    // SAFETY: `console_ctrl_handler` respecte l'ABI `PHANDLER_ROUTINE`.
    unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) }
        .map_err(|e| WinError::from_windows("SetConsoleCtrlHandler", e))?;
    Ok(())
}

#[inline]
pub fn ctrl_stop_requested() -> bool {
    GLOBAL_CTRL_STOP.load(Ordering::Acquire)
}

pub fn capture_snapshot_with_scratch(
    pdh: Option<&mut OwnedPdhQuery>,
    top_n: usize,
    scratch: &mut ProcessQueryScratch,
) -> TelemetryResult<SystemSnapshot> {
    let t0 = Instant::now();
    let (procs, retries) = query_system_processes_internal(scratch, top_n > 0)?;
    let pdh_sample = match pdh {
        Some(q) => q.sample().ok(),
        None => None,
    };
    let elapsed_us = t0.elapsed().as_micros() as u64;

    let mut total_threads = 0u64;
    let mut total_handles = 0u64;
    let mut total_ws = 0u64;
    let mut total_private_ws = 0u64;
    let mut total_io_bps = 0.0f64;

    for p in procs.iter() {
        total_threads = total_threads.saturating_add(u64::from(p.threads));
        total_handles = total_handles.saturating_add(u64::from(p.handles));
        total_ws = total_ws.saturating_add(p.working_set_bytes);
        total_private_ws = total_private_ws.saturating_add(p.private_working_set_bytes);
        total_io_bps += p.io_bytes_per_sec;
    }

    let process_count = procs.len();
    let top_processes = if top_n == 0 {
        Vec::new()
    } else {
        procs.sort_unstable_by_key(|a| std::cmp::Reverse(a.private_working_set_bytes));
        procs.truncate(top_n);
        procs.clone()
    };

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);

    Ok(SystemSnapshot {
        timestamp_unix_ms: now_ms,
        query_elapsed_us: elapsed_us,
        resize_retries: retries,
        process_count,
        total_threads,
        total_handles,
        total_working_set_bytes: total_ws,
        total_private_working_set_bytes: total_private_ws,
        total_io_bytes_per_sec: total_io_bps,
        logical_cpus: scratch.logical_cpus,
        pdh: pdh_sample,
        top_processes,
    })
}

pub fn capture_snapshot(
    pdh: Option<&mut OwnedPdhQuery>,
    top_n: usize,
) -> TelemetryResult<SystemSnapshot> {
    let mut scratch = ProcessQueryScratch::default();
    capture_snapshot_with_scratch(pdh, top_n, &mut scratch)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryBenchReport {
    pub duration_secs: u64,
    pub hz: f64,
    pub samples: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub private_ram_mb: f64,
    pub cpu_pct: f64,
    pub self_metrics: ProcessSelfMetrics,
}

pub fn run_telemetry_bench(
    seconds: u64,
    hz: f64,
    external_stop: Option<Arc<AtomicBool>>,
) -> TelemetryResult<TelemetryBenchReport> {
    let clamped_hz = hz.clamp(0.5, 100.0);
    let interval = Duration::from_secs_f64(1.0 / clamped_hz);
    let total_samples = ((seconds.max(1) as f64) * clamped_hz).round().max(1.0) as usize;

    let mut pdh = OwnedPdhQuery::open().ok();
    let mut scratch = ProcessQueryScratch::default();
    let mut latencies_ms = Vec::with_capacity(total_samples);
    let mut cpu_sum = 0.0f64;
    let mut cpu_samples = 0usize;

    let start_all = Instant::now();
    for i in 0..total_samples {
        if ctrl_stop_requested()
            || external_stop
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Acquire))
        {
            break;
        }
        let tick = Instant::now();
        let snap = capture_snapshot_with_scratch(pdh.as_mut(), 15, &mut scratch)?;
        let elapsed_ms = tick.elapsed().as_secs_f64() * 1000.0;
        latencies_ms.push(elapsed_ms);

        if let Some(p) = snap.pdh {
            cpu_sum += p.cpu_total_pct;
            cpu_samples += 1;
        }

        if i + 1 < total_samples {
            let target_next = start_all + interval.mul_f64((i + 1) as f64);
            let now = Instant::now();
            if target_next > now {
                std::thread::sleep(target_next - now);
            }
        }
    }

    latencies_ms.sort_by(f64::total_cmp);
    let self_metrics = collect_self_metrics()?;
    let private_ram_mb = self_metrics.private_working_set_bytes as f64 / (1024.0 * 1024.0);
    let avg_cpu_pct = if cpu_samples > 0 {
        cpu_sum / (cpu_samples as f64)
    } else {
        0.0
    };

    Ok(TelemetryBenchReport {
        duration_secs: seconds,
        hz: clamped_hz,
        samples: latencies_ms.len(),
        p50_ms: percentile(&latencies_ms, 50.0),
        p95_ms: percentile(&latencies_ms, 95.0),
        p99_ms: percentile(&latencies_ms, 99.0),
        min_ms: latencies_ms.first().copied().unwrap_or(0.0),
        max_ms: latencies_ms.last().copied().unwrap_or(0.0),
        private_ram_mb,
        cpu_pct: avg_cpu_pct,
        self_metrics,
    })
}

pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((p / 100.0) * (sorted.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

pub fn is_ifeo_bare_taskmgr(raw_args: &[String]) -> bool {
    if raw_args.len() >= 2 {
        let lower = raw_args[1].to_ascii_lowercase();
        if lower.ends_with("taskmgr.exe") || lower.ends_with("taskmgr") {
            return raw_args[2..].iter().all(|a| a.starts_with('/'));
        }
    }
    false
}

pub fn sanitize_ifeo_args(raw_args: Vec<String>) -> Vec<String> {
    if raw_args.len() >= 2 {
        let lower = raw_args[1].to_ascii_lowercase();
        if lower.ends_with("taskmgr.exe") || lower.ends_with("taskmgr") {
            let mut out = Vec::with_capacity(raw_args.len() + 1);
            out.push(raw_args[0].clone());
            let rest: Vec<String> = raw_args[2..]
                .iter()
                .filter(|a| !a.starts_with('/'))
                .cloned()
                .collect();
            if rest.is_empty() {
                out.push("watch".to_string());
            } else {
                out.extend(rest);
            }
            return out;
        }
    }
    raw_args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(
        pid: u32,
        create_time_100ns: i64,
        user_100ns: u64,
        kernel_100ns: u64,
        read_bytes: u64,
        write_bytes: u64,
    ) -> ProcessEntry {
        ProcessEntry {
            pid,
            parent_pid: 4,
            name: format!("proc-{pid}.exe"),
            threads: 2,
            handles: 50,
            session_id: 1,
            working_set_bytes: 4096,
            private_working_set_bytes: 2048,
            private_commit_bytes: 2048,
            user_time_100ns: user_100ns,
            kernel_time_100ns: kernel_100ns,
            read_bytes,
            write_bytes,
            cycle_time: 1000,
            create_time_100ns,
            cpu_pct: 0.0,
            read_bytes_per_sec: 0.0,
            write_bytes_per_sec: 0.0,
            io_bytes_per_sec: 0.0,
        }
    }

    #[test]
    fn nt_query_system_information_returns_non_empty_and_resizes_on_mismatch() {
        let (procs, retries) = query_system_processes_with_initial_capacity(64)
            .expect("NtQuerySystemInformation must succeed after resizing");
        assert!(!procs.is_empty(), "process list must not be empty");
        assert!(
            retries >= 1,
            "64-byte initial buffer must trigger at least one STATUS_INFO_LENGTH_MISMATCH resize"
        );

        let my_pid = std::process::id();
        assert!(
            procs.iter().any(|p| p.pid == my_pid),
            "current process PID {my_pid} must appear in SystemProcessInformation"
        );
    }

    #[test]
    fn computes_cpu_and_io_deltas_and_guards_pid_reuse() {
        let prev = vec![
            sample_entry(100, 5000, 10_000_000, 10_000_000, 1000, 2000),
            sample_entry(200, 6000, 50_000_000, 0, 5000, 5000),
        ];
        // Over 1.0s with 4 logical CPUs (= 40_000_000 100ns units capacity):
        // PID 100 adds 10_000_000 100ns CPU -> 25.0%, +4096 read + 2048 write -> 6144.0 B/s.
        // PID 200 has different create_time_100ns (PID reused) -> deltas must reset to 0.0.
        let mut curr = vec![
            sample_entry(100, 5000, 15_000_000, 15_000_000, 5096, 4048),
            sample_entry(200, 9999, 60_000_000, 0, 9000, 9000),
            sample_entry(300, 7000, 1_000_000, 0, 100, 100),
        ];

        compute_process_deltas(&prev, &mut curr, Duration::from_secs(1), 4);

        assert!((curr[0].cpu_pct - 25.0).abs() < 1e-6);
        assert!((curr[0].read_bytes_per_sec - 4096.0).abs() < 1e-6);
        assert!((curr[0].write_bytes_per_sec - 2048.0).abs() < 1e-6);
        assert!((curr[0].io_bytes_per_sec - 6144.0).abs() < 1e-6);

        // PID reuse resets to zero
        assert_eq!(curr[1].cpu_pct, 0.0);
        assert_eq!(curr[1].io_bytes_per_sec, 0.0);

        // Brand-new PID resets to zero
        assert_eq!(curr[2].cpu_pct, 0.0);
        assert_eq!(curr[2].io_bytes_per_sec, 0.0);
    }

    #[test]
    fn scratch_populates_cpu_and_io_deltas_across_two_samples() {
        let mut scratch = ProcessQueryScratch::default();
        let (first, _) = query_system_processes_with_scratch(&mut scratch).expect("first sample");
        assert!(first.iter().all(|p| p.cpu_pct == 0.0 && p.io_bytes_per_sec == 0.0));

        // Spin briefly on CPU to accumulate measurable user/cycle time on self.
        let spin_until = Instant::now() + Duration::from_millis(40);
        let mut acc = 0u64;
        while Instant::now() < spin_until {
            acc = acc.wrapping_add(1);
        }
        std::hint::black_box(acc);

        let my_pid = std::process::id();
        let (second, _) =
            query_system_processes_with_scratch(&mut scratch).expect("second sample");
        let self_entry = second
            .iter()
            .find(|p| p.pid == my_pid)
            .expect("self process must exist");
        assert!(self_entry.handles > 0);
        assert!(self_entry.private_working_set_bytes > 0);
        assert!(self_entry.cycle_time > 0);
        assert!(self_entry.cpu_pct >= 0.0 && self_entry.cpu_pct <= 100.0);
    }

    #[test]
    fn pdh_query_opens_samples_and_drops_without_handle_leak() {
        // Warm up lazy PDH/PerfLib initialization once per process before leak delta measurement.
        {
            let mut warmup = OwnedPdhQuery::open().expect("OwnedPdhQuery warmup");
            std::thread::sleep(Duration::from_millis(25));
            let _ = warmup.sample();
        }

        let before = collect_self_metrics().expect("self metrics before");
        for _ in 0..10 {
            let mut q = OwnedPdhQuery::open().expect("OwnedPdhQuery::open must succeed");
            std::thread::sleep(Duration::from_millis(25));
            let sample = q.sample().expect("PDH sample must succeed");
            assert!(sample.cpu_total_pct.is_finite());
            assert!(sample.disk_queue_length.is_finite());
            assert!(sample.interrupts_per_sec.is_finite());
        }
        let after = collect_self_metrics().expect("self metrics after");
        let delta = after.handle_count.saturating_sub(before.handle_count);
        assert!(
            delta < 20,
            "unexpected handle growth after 10 OwnedPdhQuery cycles: before={}, after={}",
            before.handle_count,
            after.handle_count
        );
    }

    #[test]
    fn ifeo_taskmgr_argument_is_sanitized_cleanly() {
        let args = vec![
            r"C:\win-turbo\win-telemetry.exe".to_string(),
            r"C:\Windows\System32\taskmgr.exe".to_string(),
        ];
        assert!(is_ifeo_bare_taskmgr(&args));
        let cleaned = sanitize_ifeo_args(args);
        assert_eq!(cleaned, vec![r"C:\win-turbo\win-telemetry.exe", "watch"]);

        let args_with_subcmd = vec![
            r"C:\win-turbo\win-telemetry.exe".to_string(),
            r"C:\Windows\System32\taskmgr.exe".to_string(),
            "snapshot".to_string(),
            "--json".to_string(),
        ];
        assert!(!is_ifeo_bare_taskmgr(&args_with_subcmd));
        assert_eq!(
            sanitize_ifeo_args(args_with_subcmd),
            vec![
                r"C:\win-turbo\win-telemetry.exe",
                "snapshot",
                "--json"
            ]
        );

        let normal = vec![
            r"C:\win-turbo\win-telemetry.exe".to_string(),
            "bench".to_string(),
            "--json".to_string(),
        ];
        assert_eq!(sanitize_ifeo_args(normal.clone()), normal);
    }
}
