#![cfg(windows)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use win_safe::{to_wide_null, WinError};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_WMI_INSTANCE_NOT_FOUND, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG_DISK_IO, EVENT_TRACE_FLAG_DISPATCHER,
    EVENT_TRACE_FLAG_DPC, EVENT_TRACE_FLAG_INTERRUPT, EVENT_TRACE_FLAG_MEMORY_HARD_FAULTS,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Performance::QueryPerformanceFrequency;

use crate::{ctrl_stop_requested, TelemetryResult};

pub const NT_KERNEL_LOGGER_NAME: &str = "NT Kernel Logger";

/// `SystemTraceControlGuid` `{9e814aad-3204-11d2-9a82-006008a86939}`.
const SYSTEM_TRACE_CONTROL_GUID: GUID = GUID::from_u128(0x9e814aad_3204_11d2_9a82_006008a86939);
/// `PerfInfoGuid` `{ce1dbfb4-137e-4da6-87b0-3f59aa102cbc}` (DPC/ISR opcodes 66..=69).
const PERFINFO_GUID: GUID = GUID::from_u128(0xce1dbfb4_137e_4da6_87b0_3f59aa102cbc);
/// `PageFaultGuid` `{3d6fa8d3-fe05-11d0-9dda-00c04fd7ba7c}` (HardFault opcode 32).
const PAGEFAULT_GUID: GUID = GUID::from_u128(0x3d6fa8d3_fe05_11d0_9dda_00c04fd7ba7c);
/// `ThreadGuid` `{3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c}` (CSwitch opcode 36).
const THREAD_GUID: GUID = GUID::from_u128(0x3d6fa8d1_fe05_11d0_9dda_00c04fd7ba7c);
/// `DiskIoGuid` `{3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c}` (Read=10, Write=11).
const DISKIO_GUID: GUID = GUID::from_u128(0x3d6fa8d4_fe05_11d0_9dda_00c04fd7ba7c);

const OPCODE_PERFINFO_THREADED_DPC: u8 = 66;
const OPCODE_PERFINFO_ISR: u8 = 67;
const OPCODE_PERFINFO_DPC: u8 = 68;
const OPCODE_PERFINFO_TIMER_DPC: u8 = 69;
const OPCODE_PAGEFAULT_HARD: u8 = 32;
const OPCODE_THREAD_CSWITCH: u8 = 36;
const OPCODE_DISKIO_READ: u8 = 10;
const OPCODE_DISKIO_WRITE: u8 = 11;

const INVALID_TRACE_HANDLE_VALUE: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PerfInfoKind {
    Dpc,
    Isr,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DecodedDpcIsr {
    pub kind: PerfInfoKind,
    pub routine_addr: u64,
    pub duration_us: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DecodedDiskIo {
    pub disk_number: u32,
    pub is_write: bool,
    pub transfer_bytes: u32,
    pub latency_us: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StallCulprit {
    pub category: String,
    pub identifier: String,
    pub count: u64,
    pub total_us: f64,
    pub max_us: f64,
    pub avg_us: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StallTraceReport {
    pub captured: bool,
    pub duration_secs: u64,
    pub note: Option<String>,
    pub qpc_frequency_hz: u64,
    pub total_events: u64,
    pub dpc_count: u64,
    pub dpc_max_us: f64,
    pub dpc_total_us: f64,
    pub isr_count: u64,
    pub isr_max_us: f64,
    pub isr_total_us: f64,
    pub hard_fault_count: u64,
    pub context_switch_count: u64,
    pub disk_io_count: u64,
    pub disk_io_bytes: u64,
    pub disk_io_max_us: f64,
    pub top_culprits: Vec<StallCulprit>,
    pub verdict: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CulpritKey {
    Dpc(u64),
    Isr(u64),
    Disk(u32),
    HardFaultPid(u32),
}

#[derive(Debug, Default, Clone, Copy)]
struct CulpritStats {
    count: u64,
    total_us: f64,
    max_us: f64,
}

impl CulpritStats {
    fn record(&mut self, duration_us: f64) {
        self.count = self.count.saturating_add(1);
        self.total_us += duration_us;
        if duration_us > self.max_us {
            self.max_us = duration_us;
        }
    }
}

/// Mutable event accumulator shared between the ETW callback and unit tests.
#[derive(Debug, Default)]
pub struct StallAccumulator {
    pub total_events: u64,
    pub dpc_count: u64,
    pub dpc_max_us: f64,
    pub dpc_total_us: f64,
    pub isr_count: u64,
    pub isr_max_us: f64,
    pub isr_total_us: f64,
    pub hard_fault_count: u64,
    pub context_switch_count: u64,
    pub disk_io_count: u64,
    pub disk_io_bytes: u64,
    pub disk_io_max_us: f64,
    culprits: FxHashMap<CulpritKey, CulpritStats>,
}

impl StallAccumulator {
    pub fn record_dpc_isr(&mut self, ev: DecodedDpcIsr) {
        self.total_events = self.total_events.saturating_add(1);
        match ev.kind {
            PerfInfoKind::Dpc => {
                self.dpc_count = self.dpc_count.saturating_add(1);
                self.dpc_total_us += ev.duration_us;
                if ev.duration_us > self.dpc_max_us {
                    self.dpc_max_us = ev.duration_us;
                }
                self.culprits
                    .entry(CulpritKey::Dpc(ev.routine_addr))
                    .or_default()
                    .record(ev.duration_us);
            }
            PerfInfoKind::Isr => {
                self.isr_count = self.isr_count.saturating_add(1);
                self.isr_total_us += ev.duration_us;
                if ev.duration_us > self.isr_max_us {
                    self.isr_max_us = ev.duration_us;
                }
                self.culprits
                    .entry(CulpritKey::Isr(ev.routine_addr))
                    .or_default()
                    .record(ev.duration_us);
            }
        }
    }

    pub fn record_disk_io(&mut self, ev: DecodedDiskIo) {
        self.total_events = self.total_events.saturating_add(1);
        self.disk_io_count = self.disk_io_count.saturating_add(1);
        self.disk_io_bytes = self.disk_io_bytes.saturating_add(u64::from(ev.transfer_bytes));
        if ev.latency_us > self.disk_io_max_us {
            self.disk_io_max_us = ev.latency_us;
        }
        self.culprits
            .entry(CulpritKey::Disk(ev.disk_number))
            .or_default()
            .record(ev.latency_us);
    }

    pub fn record_hard_fault(&mut self, pid: u32, duration_us: f64) {
        self.total_events = self.total_events.saturating_add(1);
        self.hard_fault_count = self.hard_fault_count.saturating_add(1);
        self.culprits
            .entry(CulpritKey::HardFaultPid(pid))
            .or_default()
            .record(duration_us);
    }

    pub fn record_context_switch(&mut self) {
        self.total_events = self.total_events.saturating_add(1);
        self.context_switch_count = self.context_switch_count.saturating_add(1);
    }
}

/// Converts a QPC tick delta into microseconds using `qpc_freq_hz`.
#[must_use]
pub fn qpc_ticks_to_us(ticks: u64, qpc_freq_hz: u64) -> f64 {
    if qpc_freq_hz == 0 {
        return 0.0;
    }
    (ticks as f64) * 1_000_000.0 / (qpc_freq_hz as f64)
}

/// Decodes x64 `PerfInfo` DPC/ISR MOF payloads (opcodes 66, 67, 68, 69).
///
/// Layout on x64: bytes `0..8` = `InitialTime` (QPC ticks), bytes `8..16` = `Routine` pointer.
#[must_use]
pub fn decode_perfinfo_dpc_isr(
    opcode: u8,
    end_qpc: i64,
    user_data: &[u8],
    qpc_freq_hz: u64,
) -> Option<DecodedDpcIsr> {
    let kind = match opcode {
        OPCODE_PERFINFO_ISR => PerfInfoKind::Isr,
        OPCODE_PERFINFO_THREADED_DPC | OPCODE_PERFINFO_DPC | OPCODE_PERFINFO_TIMER_DPC => {
            PerfInfoKind::Dpc
        }
        _ => return None,
    };

    if user_data.len() < 16 || end_qpc <= 0 || qpc_freq_hz == 0 {
        return None;
    }

    let initial_time = u64::from_le_bytes(user_data[0..8].try_into().ok()?);
    let routine_addr = u64::from_le_bytes(user_data[8..16].try_into().ok()?);
    let end_u64 = u64::try_from(end_qpc).ok()?;
    if initial_time == 0 || end_u64 < initial_time {
        return None;
    }

    let delta_ticks = end_u64 - initial_time;
    let duration_us = qpc_ticks_to_us(delta_ticks, qpc_freq_hz);
    // Discard impossible >10s artifacts from clock domain mismatch.
    if duration_us > 10_000_000.0 {
        return None;
    }

    Some(DecodedDpcIsr {
        kind,
        routine_addr,
        duration_us,
    })
}

/// Decodes x64 `DiskIo_TypeGroup1` Read/Write payloads (opcodes 10 and 11).
#[must_use]
pub fn decode_disk_io_event(
    opcode: u8,
    user_data: &[u8],
    qpc_freq_hz: u64,
) -> Option<DecodedDiskIo> {
    let is_write = match opcode {
        OPCODE_DISKIO_READ => false,
        OPCODE_DISKIO_WRITE => true,
        _ => return None,
    };
    if user_data.len() < 48 {
        return None;
    }

    let disk_number = u32::from_le_bytes(user_data[0..4].try_into().ok()?);
    let transfer_bytes = u32::from_le_bytes(user_data[8..12].try_into().ok()?);
    let high_res_ticks = u64::from_le_bytes(user_data[40..48].try_into().ok()?);
    let latency_us = qpc_ticks_to_us(high_res_ticks, qpc_freq_hz);

    Some(DecodedDiskIo {
        disk_number,
        is_write,
        transfer_bytes,
        latency_us,
    })
}

/// Summarizes accumulated ETW stall telemetry into ranked top culprits and a diagnostic verdict.
#[must_use]
pub fn summarize_stall_events(
    acc: &StallAccumulator,
    duration_secs: u64,
    qpc_frequency_hz: u64,
    top_n: usize,
) -> StallTraceReport {
    let mut culprits: Vec<StallCulprit> = acc
        .culprits
        .iter()
        .map(|(&key, stats)| {
            let (category, identifier) = match key {
                CulpritKey::Dpc(addr) => ("DPC".to_owned(), format!("0x{addr:016X}")),
                CulpritKey::Isr(addr) => ("ISR".to_owned(), format!("0x{addr:016X}")),
                CulpritKey::Disk(num) => ("DiskIO".to_owned(), format!("Disk #{num}")),
                CulpritKey::HardFaultPid(pid) => ("HardFault".to_owned(), format!("PID {pid}")),
            };
            let avg_us = if stats.count > 0 {
                stats.total_us / (stats.count as f64)
            } else {
                0.0
            };
            StallCulprit {
                category,
                identifier,
                count: stats.count,
                total_us: stats.total_us,
                max_us: stats.max_us,
                avg_us,
            }
        })
        .collect();

    culprits.sort_by(|a, b| {
        b.max_us
            .total_cmp(&a.max_us)
            .then_with(|| b.total_us.total_cmp(&a.total_us))
            .then_with(|| b.count.cmp(&a.count))
    });
    if top_n > 0 {
        culprits.truncate(top_n);
    }

    let verdict = if acc.dpc_max_us >= 1_000.0 || acc.isr_max_us >= 500.0 {
        format!(
            "HIGH_DPC_ISR_LATENCY: peak DPC={:.1}us / ISR={:.1}us exceeds real-time frame/audio budget",
            acc.dpc_max_us, acc.isr_max_us
        )
    } else if acc.disk_io_max_us >= 25_000.0 || acc.hard_fault_count >= 500 {
        format!(
            "STORAGE_OR_MEMORY_STALL: disk_max={:.1}us hard_faults={}",
            acc.disk_io_max_us, acc.hard_fault_count
        )
    } else if acc.dpc_max_us >= 250.0 || acc.isr_max_us >= 150.0 {
        format!(
            "MODERATE_LATENCY: minor DPC/ISR spikes (DPC={:.1}us, ISR={:.1}us)",
            acc.dpc_max_us, acc.isr_max_us
        )
    } else {
        "HEALTHY: no significant DPC/ISR, hard-fault, or disk stalls observed".to_owned()
    };

    StallTraceReport {
        captured: true,
        duration_secs,
        note: None,
        qpc_frequency_hz,
        total_events: acc.total_events,
        dpc_count: acc.dpc_count,
        dpc_max_us: acc.dpc_max_us,
        dpc_total_us: acc.dpc_total_us,
        isr_count: acc.isr_count,
        isr_max_us: acc.isr_max_us,
        isr_total_us: acc.isr_total_us,
        hard_fault_count: acc.hard_fault_count,
        context_switch_count: acc.context_switch_count,
        disk_io_count: acc.disk_io_count,
        disk_io_bytes: acc.disk_io_bytes,
        disk_io_max_us: acc.disk_io_max_us,
        top_culprits: culprits,
        verdict,
    }
}

fn empty_unavail_report(duration_secs: u64, qpc_freq: u64, note: String) -> StallTraceReport {
    StallTraceReport {
        captured: false,
        duration_secs,
        note: Some(note),
        qpc_frequency_hz: qpc_freq,
        total_events: 0,
        dpc_count: 0,
        dpc_max_us: 0.0,
        dpc_total_us: 0.0,
        isr_count: 0,
        isr_max_us: 0.0,
        isr_total_us: 0.0,
        hard_fault_count: 0,
        context_switch_count: 0,
        disk_io_count: 0,
        disk_io_bytes: 0,
        disk_io_max_us: 0.0,
        top_culprits: Vec::new(),
        verdict: "UNAVAILABLE: kernel trace session could not be started".to_owned(),
    }
}

fn query_qpc_frequency() -> u64 {
    let mut freq: i64 = 0;
    // SAFETY: `freq` is a valid aligned mutable pointer for `QueryPerformanceFrequency`.
    if unsafe { QueryPerformanceFrequency(&mut freq) }.is_ok() && freq > 0 {
        u64::try_from(freq).unwrap_or(10_000_000)
    } else {
        10_000_000
    }
}

fn build_kernel_logger_properties(name_wide: &[u16]) -> Vec<u64> {
    let header_size = size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = std::mem::size_of_val(name_wide);
    let total_bytes = header_size + name_bytes + 512;
    let total_u64 = total_bytes.div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; total_u64];

    let props_ptr = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // SAFETY: `buf` is 8-byte aligned, zero-initialized, and large enough for `EVENT_TRACE_PROPERTIES` + `name_wide`.
    unsafe {
        (*props_ptr).Wnode.BufferSize = u32::try_from(total_u64 * size_of::<u64>()).unwrap_or(0);
        (*props_ptr).Wnode.Guid = SYSTEM_TRACE_CONTROL_GUID;
        (*props_ptr).Wnode.ClientContext = 1; // QPC timestamps
        (*props_ptr).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props_ptr).EnableFlags = EVENT_TRACE_FLAG_DPC
            | EVENT_TRACE_FLAG_INTERRUPT
            | EVENT_TRACE_FLAG_DISK_IO
            | EVENT_TRACE_FLAG_DISPATCHER
            | EVENT_TRACE_FLAG_MEMORY_HARD_FAULTS;
        (*props_ptr).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*props_ptr).BufferSize = 64;
        (*props_ptr).MinimumBuffers = 4;
        (*props_ptr).MaximumBuffers = 32;
        (*props_ptr).FlushTimer = 1;
        (*props_ptr).LoggerNameOffset = u32::try_from(header_size).unwrap_or(0);

        let dst_name = buf
            .as_mut_ptr()
            .cast::<u8>()
            .add(header_size)
            .cast::<u16>();
        ptr::copy_nonoverlapping(name_wide.as_ptr(), dst_name, name_wide.len());
    }

    buf
}

fn stop_kernel_logger(handle: CONTROLTRACE_HANDLE, name_wide: &[u16]) {
    let mut props_buf = build_kernel_logger_properties(name_wide);
    let props_ptr = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // SAFETY: `props_ptr` points to a properly sized, 8-byte aligned `EVENT_TRACE_PROPERTIES` buffer.
    let status = unsafe {
        ControlTraceW(
            handle,
            PCWSTR(name_wide.as_ptr()),
            props_ptr,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    let _ = status == WIN32_ERROR(0) || status == ERROR_WMI_INSTANCE_NOT_FOUND;
}

struct KernelSessionGuard {
    handle: CONTROLTRACE_HANDLE,
    name_wide: Vec<u16>,
    active: bool,
}

impl KernelSessionGuard {
    fn stop_now(&mut self) {
        if self.active {
            stop_kernel_logger(self.handle, &self.name_wide);
            self.active = false;
        }
    }
}

impl Drop for KernelSessionGuard {
    fn drop(&mut self) {
        self.stop_now();
    }
}

struct ConsumerHandleGuard(PROCESSTRACE_HANDLE);

impl Drop for ConsumerHandleGuard {
    fn drop(&mut self) {
        if self.0.Value != INVALID_TRACE_HANDLE_VALUE {
            // SAFETY: `self.0` was opened by `OpenTraceW` and is closed once.
            let _ = unsafe { CloseTrace(self.0) };
            self.0.Value = INVALID_TRACE_HANDLE_VALUE;
        }
    }
}

struct TraceCallbackContext {
    qpc_freq: u64,
    stop: AtomicBool,
    acc: Mutex<StallAccumulator>,
}

unsafe extern "system" fn etw_buffer_callback(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if logfile.is_null() {
        return 0;
    }
    // SAFETY: `logfile` is provided by ETW `ProcessTrace` and `Context` points to `TraceCallbackContext`
    // kept alive for the full lifetime of `ProcessTrace`.
    let ctx_ptr = unsafe { (*logfile).Context.cast::<TraceCallbackContext>() };
    if ctx_ptr.is_null() {
        return 0;
    }
    // SAFETY: `ctx_ptr` points to a live `TraceCallbackContext` pinned inside an `Arc` on the calling thread.
    let ctx = unsafe { &*ctx_ptr };
    if ctx.stop.load(Ordering::Acquire) || ctrl_stop_requested() {
        0
    } else {
        1
    }
}

unsafe extern "system" fn etw_event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: `record` is a valid `EVENT_RECORD` delivered by ETW `ProcessTrace`.
    let rec = unsafe { &*record };
    let ctx_ptr = rec.UserContext.cast::<TraceCallbackContext>();
    if ctx_ptr.is_null() {
        return;
    }
    // SAFETY: `UserContext` is the `TraceCallbackContext` pointer registered on `EVENT_TRACE_LOGFILEW.Context`.
    let ctx = unsafe { &*ctx_ptr };
    if ctx.stop.load(Ordering::Acquire) {
        return;
    }

    let provider = rec.EventHeader.ProviderId;
    let opcode = rec.EventHeader.EventDescriptor.Opcode;
    let user_data: &[u8] = if rec.UserDataLength > 0 && !rec.UserData.is_null() {
        // SAFETY: `rec.UserData` is valid for `rec.UserDataLength` bytes for the duration of this callback.
        unsafe { std::slice::from_raw_parts(rec.UserData.cast::<u8>(), usize::from(rec.UserDataLength)) }
    } else {
        &[]
    };

    let mut acc = ctx.acc.lock().unwrap_or_else(|e| e.into_inner());
    if provider == PERFINFO_GUID {
        if let Some(ev) =
            decode_perfinfo_dpc_isr(opcode, rec.EventHeader.TimeStamp, user_data, ctx.qpc_freq)
        {
            acc.record_dpc_isr(ev);
        }
    } else if provider == DISKIO_GUID {
        if let Some(ev) = decode_disk_io_event(opcode, user_data, ctx.qpc_freq) {
            acc.record_disk_io(ev);
        }
    } else if provider == PAGEFAULT_GUID && opcode == OPCODE_PAGEFAULT_HARD {
        let mut dur_us = 0.0;
        if user_data.len() >= 8 && rec.EventHeader.TimeStamp > 0 {
            if let (Ok(init_bytes), Ok(end_u64)) = (
                user_data[0..8].try_into(),
                u64::try_from(rec.EventHeader.TimeStamp),
            ) {
                let init_qpc = u64::from_le_bytes(init_bytes);
                if init_qpc > 0 && end_u64 >= init_qpc {
                    dur_us = qpc_ticks_to_us(end_u64 - init_qpc, ctx.qpc_freq).min(10_000_000.0);
                }
            }
        }
        acc.record_hard_fault(rec.EventHeader.ProcessId, dur_us);
    } else if provider == THREAD_GUID && opcode == OPCODE_THREAD_CSWITCH {
        acc.record_context_switch();
    }
}

/// Runs a short rolling ETW `NT Kernel Logger` capture to attribute DPC/ISR spikes,
/// hard page faults, context switches, and Disk I/O stalls.
///
/// Gracefully returns `Ok(StallTraceReport { captured: false, note: Some(...), .. })`
/// when run without Administrator privileges (`ERROR_ACCESS_DENIED`) or when another
/// profiler already owns `NT Kernel Logger` (`ERROR_ALREADY_EXISTS`).
pub fn run_stall_trace(duration_secs: u64) -> TelemetryResult<StallTraceReport> {
    let clamped_secs = duration_secs.clamp(1, 30);
    let qpc_freq = query_qpc_frequency();
    let name_wide = to_wide_null(NT_KERNEL_LOGGER_NAME);
    let mut props_buf = build_kernel_logger_properties(&name_wide);
    let props_ptr = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();

    let mut session_handle = CONTROLTRACE_HANDLE::default();
    // SAFETY: `props_ptr` and `name_wide` are properly aligned and valid for `StartTraceW`.
    let status = unsafe { StartTraceW(&mut session_handle, PCWSTR(name_wide.as_ptr()), props_ptr) };

    if status == ERROR_ACCESS_DENIED {
        return Ok(empty_unavail_report(
            clamped_secs,
            qpc_freq,
            "Administrator privileges (SeSystemProfilePrivilege) are required for NT Kernel Logger".to_owned(),
        ));
    }
    if status == ERROR_ALREADY_EXISTS {
        return Ok(empty_unavail_report(
            clamped_secs,
            qpc_freq,
            "NT Kernel Logger is already active in another session; skipped without disrupting it"
                .to_owned(),
        ));
    }
    if status != WIN32_ERROR(0) {
        return Err(WinError::from_win32_code("StartTraceW(NT Kernel Logger)", status).into());
    }

    let mut session_guard = KernelSessionGuard {
        handle: session_handle,
        name_wide: name_wide.clone(),
        active: true,
    };

    let ctx = Arc::new(TraceCallbackContext {
        qpc_freq,
        stop: AtomicBool::new(false),
        acc: Mutex::new(StallAccumulator::default()),
    });

    let ctx_thread = Arc::clone(&ctx);
    let mut logger_name_mut = name_wide;
    let consumer_join = std::thread::spawn(move || -> Result<(), WIN32_ERROR> {
        // SAFETY: `EVENT_TRACE_LOGFILEW` is a C POD struct that is valid when zero-initialized.
        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
        logfile.LoggerName = PWSTR(logger_name_mut.as_mut_ptr());
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);
        logfile.BufferCallback = Some(etw_buffer_callback);
        logfile.Context = Arc::as_ptr(&ctx_thread).cast::<c_void>().cast_mut();

        // SAFETY: `logfile` is initialized with valid pointers and callbacks matching Win32 ABI.
        let open_handle = unsafe { OpenTraceW(&mut logfile) };
        if open_handle.Value == INVALID_TRACE_HANDLE_VALUE {
            return Err(WIN32_ERROR(
                u32::try_from(windows::core::Error::from_win32().code().0 & 0xFFFF).unwrap_or(1),
            ));
        }
        let _guard = ConsumerHandleGuard(open_handle);

        // SAFETY: `open_handle` is a live trace consumer handle and `ctx_thread` stays alive until return.
        let rc = unsafe { ProcessTrace(&[open_handle], None, None) };
        if rc != WIN32_ERROR(0) {
            return Err(rc);
        }
        Ok(())
    });

    let deadline = Instant::now() + Duration::from_secs(clamped_secs);
    while Instant::now() < deadline && !ctrl_stop_requested() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }

    ctx.stop.store(true, Ordering::Release);
    session_guard.stop_now();
    let _ = consumer_join.join();

    let acc = ctx.acc.lock().unwrap_or_else(|e| e.into_inner());
    Ok(summarize_stall_events(&acc, clamped_secs, qpc_freq, 10))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qpc_conversion_and_perfinfo_dpc_isr_decoding() {
        let freq = 10_000_000u64; // 10 MHz -> 10 ticks = 1 us
        assert!((qpc_ticks_to_us(2_500, freq) - 250.0).abs() < 1e-6);
        assert_eq!(qpc_ticks_to_us(2_500, 0), 0.0);

        let initial_qpc: u64 = 100_000_000;
        let end_qpc: i64 = 100_012_500; // +12,500 ticks = 1,250 us
        let routine: u64 = 0xFFFF_F800_1234_5678;

        let mut payload = Vec::with_capacity(16);
        payload.extend_from_slice(&initial_qpc.to_le_bytes());
        payload.extend_from_slice(&routine.to_le_bytes());

        let dpc = decode_perfinfo_dpc_isr(OPCODE_PERFINFO_DPC, end_qpc, &payload, freq)
            .expect("decode DPC");
        assert_eq!(dpc.kind, PerfInfoKind::Dpc);
        assert_eq!(dpc.routine_addr, routine);
        assert!((dpc.duration_us - 1_250.0).abs() < 1e-6);

        let isr = decode_perfinfo_dpc_isr(OPCODE_PERFINFO_ISR, end_qpc, &payload, freq)
            .expect("decode ISR");
        assert_eq!(isr.kind, PerfInfoKind::Isr);

        // Short payload or unknown opcode safely returns None
        assert!(decode_perfinfo_dpc_isr(OPCODE_PERFINFO_DPC, end_qpc, &[0u8; 8], freq).is_none());
        assert!(decode_perfinfo_dpc_isr(99, end_qpc, &payload, freq).is_none());
    }

    #[test]
    fn test_disk_io_decoding_and_top_culprit_ranking() {
        let freq = 10_000_000u64;
        let mut disk_payload = [0u8; 52];
        disk_payload[0..4].copy_from_slice(&1u32.to_le_bytes()); // Disk #1
        disk_payload[8..12].copy_from_slice(&65_536u32.to_le_bytes()); // 64 KiB
        disk_payload[40..48].copy_from_slice(&40_000u64.to_le_bytes()); // 4,000 us

        let disk = decode_disk_io_event(OPCODE_DISKIO_WRITE, &disk_payload, freq)
            .expect("decode disk write");
        assert_eq!(disk.disk_number, 1);
        assert!(disk.is_write);
        assert_eq!(disk.transfer_bytes, 65_536);
        assert!((disk.latency_us - 4_000.0).abs() < 1e-6);

        let mut acc = StallAccumulator::default();
        acc.record_dpc_isr(DecodedDpcIsr {
            kind: PerfInfoKind::Dpc,
            routine_addr: 0xFFFF_F800_0000_0001,
            duration_us: 350.0,
        });
        acc.record_dpc_isr(DecodedDpcIsr {
            kind: PerfInfoKind::Isr,
            routine_addr: 0xFFFF_F800_0000_0002,
            duration_us: 620.0,
        });
        acc.record_disk_io(disk);
        acc.record_hard_fault(4242, 800.0);
        acc.record_context_switch();

        let report = summarize_stall_events(&acc, 3, freq, 3);
        assert!(report.captured);
        assert_eq!(report.total_events, 5);
        assert_eq!(report.dpc_count, 1);
        assert_eq!(report.isr_count, 1);
        assert_eq!(report.disk_io_count, 1);
        assert_eq!(report.disk_io_bytes, 65_536);
        assert_eq!(report.hard_fault_count, 1);
        assert_eq!(report.context_switch_count, 1);
        assert_eq!(report.top_culprits.len(), 3);
        assert_eq!(report.top_culprits[0].category, "DiskIO");
        assert_eq!(report.top_culprits[1].category, "HardFault");
        assert_eq!(report.top_culprits[2].category, "ISR");
        assert!(report.verdict.starts_with("HIGH_DPC_ISR_LATENCY"));
    }

    #[test]
    fn test_unavail_report_and_json_roundtrip() {
        let unavail = empty_unavail_report(2, 10_000_000, "non-admin test".to_owned());
        assert!(!unavail.captured);
        assert_eq!(unavail.note.as_deref(), Some("non-admin test"));

        let json = serde_json::to_string(&unavail).expect("serialize StallTraceReport");
        let back: StallTraceReport =
            serde_json::from_str(&json).expect("deserialize StallTraceReport");
        assert!(!back.captured);
        assert_eq!(back.duration_secs, 2);
        assert_eq!(back.qpc_frequency_hz, 10_000_000);
        assert_eq!(back.note.as_deref(), Some("non-admin test"));
    }
}
