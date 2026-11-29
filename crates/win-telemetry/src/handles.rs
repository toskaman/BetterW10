use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::{
    load_nt_query_system_information, query_system_processes, TelemetryError, TelemetryResult,
    STATUS_INFO_LENGTH_MISMATCH,
};

const SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS: u32 = 64;
const INITIAL_HANDLE_BUF_BYTES: usize = 1024 * 1024;
const MAX_HANDLE_BUF_BYTES: usize = 256 * 1024 * 1024;
const MAX_HANDLE_QUERY_RETRIES: u32 = 16;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SystemHandleInformationExHeaderAbi {
    number_of_handles: usize,
    reserved: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SystemHandleTableEntryInfoExAbi {
    object: usize,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

/// Information about a single kernel handle returned by `SystemExtendedHandleInformation`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandleEntry {
    pub pid: u32,
    pub handle_value: u64,
    pub object_ptr: u64,
    pub granted_access: u32,
    pub object_type_index: u16,
    pub handle_attributes: u32,
}

/// Aggregated handle count for a process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessHandleSummary {
    pub pid: u32,
    pub name: String,
    pub handle_count: usize,
}

/// Result of querying system-wide or per-PID extended handle information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandleQueryReport {
    pub total_system_handles: usize,
    pub matching_handles: usize,
    pub truncated: bool,
    pub resize_retries: u32,
    pub handles: Vec<HandleEntry>,
    pub top_consumers: Vec<ProcessHandleSummary>,
}

/// Queries open kernel handles via `NtQuerySystemInformation(SystemExtendedHandleInformation = 64)`.
///
/// When `pid` is `Some(target_pid)`, `handles` contains up to `limit` handles owned by that process.
/// When `pid` is `None`, `top_consumers` contains up to `limit` processes sorted by handle count,
/// and `handles` contains up to `limit` sampled handle entries.
pub fn query_process_handles(pid: Option<u32>, limit: usize) -> TelemetryResult<HandleQueryReport> {
    let nt_query = load_nt_query_system_information()?;
    let mut cap_u64 = INITIAL_HANDLE_BUF_BYTES.div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; cap_u64];
    let mut retries: u32 = 0;
    let mut return_len: u32 = 0;

    loop {
        let byte_len = std::mem::size_of_val(buf.as_slice());
        let clamped_len = u32::try_from(byte_len).unwrap_or(u32::MAX);

        // SAFETY: `buf` is 8-byte aligned and `clamped_len` does not exceed its allocated byte length.
        let status = unsafe {
            nt_query(
                SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                clamped_len,
                &mut return_len,
            )
        };

        if status == STATUS_INFO_LENGTH_MISMATCH {
            retries = retries.saturating_add(1);
            if retries > MAX_HANDLE_QUERY_RETRIES {
                return Err(TelemetryError::NtStatus {
                    status: status as u32,
                });
            }
            let current_bytes = std::mem::size_of_val(buf.as_slice());
            let desired = (return_len as usize)
                .saturating_add(256 * 1024)
                .max(current_bytes.saturating_mul(2))
                .min(MAX_HANDLE_BUF_BYTES);
            if desired <= current_bytes {
                return Err(TelemetryError::NtStatus {
                    status: status as u32,
                });
            }
            cap_u64 = desired.div_ceil(size_of::<u64>());
            buf.resize(cap_u64, 0);
            continue;
        }

        if status < 0 {
            return Err(TelemetryError::NtStatus {
                status: status as u32,
            });
        }
        break;
    }

    let buf_bytes = std::mem::size_of_val(buf.as_slice());
    let valid_bytes = if return_len > 0 {
        (return_len as usize).min(buf_bytes)
    } else {
        buf_bytes
    };

    // SAFETY: `buf` is valid for `buf_bytes` contiguous bytes and `valid_bytes <= buf_bytes`.
    let raw_bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), valid_bytes) };

    let mut name_map = FxHashMap::default();
    if let Ok((procs, _)) = query_system_processes() {
        name_map.reserve(procs.len());
        for p in procs {
            name_map.insert(p.pid, p.name);
        }
    }

    let mut report = parse_extended_handle_information(raw_bytes, pid, limit, Some(&name_map))?;
    report.resize_retries = retries;
    Ok(report)
}

/// Parses a raw `SYSTEM_HANDLE_INFORMATION_EX` buffer safely with bounds clamping and truncation.
pub fn parse_extended_handle_information(
    bytes: &[u8],
    pid_filter: Option<u32>,
    limit: usize,
    name_lookup: Option<&FxHashMap<u32, String>>,
) -> TelemetryResult<HandleQueryReport> {
    let header_size = size_of::<SystemHandleInformationExHeaderAbi>();
    let entry_size = size_of::<SystemHandleTableEntryInfoExAbi>();

    if bytes.len() < header_size {
        return Err(TelemetryError::InvalidBuffer {
            context: "SystemExtendedHandleInformation header smaller than ABI size",
        });
    }

    // SAFETY: Verified `bytes.len() >= header_size`; `read_unaligned` handles arbitrary slice alignment.
    let header = unsafe {
        ptr::read_unaligned(bytes.as_ptr().cast::<SystemHandleInformationExHeaderAbi>())
    };

    let max_entries = (bytes.len() - header_size) / entry_size;
    let entry_count = header.number_of_handles.min(max_entries);
    let buffer_truncated = header.number_of_handles > max_entries;

    let mut counts_by_pid: FxHashMap<u32, usize> = FxHashMap::default();
    let mut handles = Vec::with_capacity(limit.min(entry_count));
    let mut matching_handles = 0usize;

    for idx in 0..entry_count {
        let offset = header_size + idx * entry_size;
        // SAFETY: `idx < entry_count <= max_entries`, so `offset + entry_size <= bytes.len()`.
        let raw = unsafe {
            ptr::read_unaligned(
                bytes
                    .as_ptr()
                    .add(offset)
                    .cast::<SystemHandleTableEntryInfoExAbi>(),
            )
        };

        let entry_pid = u32::try_from(raw.unique_process_id).unwrap_or(u32::MAX);
        *counts_by_pid.entry(entry_pid).or_insert(0) += 1;

        let matches = pid_filter.is_none_or(|target| target == entry_pid);
        if matches {
            matching_handles = matching_handles.saturating_add(1);
            if handles.len() < limit {
                handles.push(HandleEntry {
                    pid: entry_pid,
                    handle_value: raw.handle_value as u64,
                    object_ptr: raw.object as u64,
                    granted_access: raw.granted_access,
                    object_type_index: raw.object_type_index,
                    handle_attributes: raw.handle_attributes,
                });
            }
        }
    }

    let resolve_name = |pid: u32| -> String {
        if let Some(map) = name_lookup {
            if let Some(name) = map.get(&pid) {
                return name.clone();
            }
        }
        if pid == 0 {
            "System Idle Process".to_string()
        } else if pid == 4 {
            "System".to_string()
        } else {
            format!("pid-{pid}")
        }
    };

    let mut top_consumers: Vec<ProcessHandleSummary> = if let Some(target_pid) = pid_filter {
        if limit == 0 {
            Vec::new()
        } else {
            vec![ProcessHandleSummary {
                pid: target_pid,
                name: resolve_name(target_pid),
                handle_count: matching_handles,
            }]
        }
    } else {
        let mut all: Vec<ProcessHandleSummary> = counts_by_pid
            .into_iter()
            .map(|(p, handle_count)| ProcessHandleSummary {
                pid: p,
                name: resolve_name(p),
                handle_count,
            })
            .collect();
        all.sort_unstable_by(|a, b| {
            b.handle_count
                .cmp(&a.handle_count)
                .then_with(|| a.pid.cmp(&b.pid))
        });
        all.truncate(limit);
        all
    };

    if pid_filter.is_some() && matching_handles == 0 && limit > 0 {
        top_consumers.clear();
    }

    let list_truncated = matching_handles > handles.len();
    Ok(HandleQueryReport {
        total_system_handles: entry_count,
        matching_handles,
        truncated: buffer_truncated || list_truncated,
        resize_retries: 0,
        handles,
        top_consumers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_handle_buffer(
        reported_count: usize,
        entries: &[(u32, u64, u32, u16)],
    ) -> Vec<u8> {
        let header_size = size_of::<SystemHandleInformationExHeaderAbi>();
        let entry_size = size_of::<SystemHandleTableEntryInfoExAbi>();
        let mut buf = vec![0u8; header_size + entries.len() * entry_size];

        let header = SystemHandleInformationExHeaderAbi {
            number_of_handles: reported_count,
            reserved: 0,
        };
        // SAFETY: `buf` is sized for `header_size` bytes at offset 0.
        unsafe {
            ptr::write_unaligned(
                buf.as_mut_ptr().cast::<SystemHandleInformationExHeaderAbi>(),
                header,
            );
        }

        for (i, &(pid, handle_val, access, obj_type)) in entries.iter().enumerate() {
            let entry = SystemHandleTableEntryInfoExAbi {
                object: 0xFFFF_8000_0000_0000usize.wrapping_add(i * 64),
                unique_process_id: pid as usize,
                handle_value: handle_val as usize,
                granted_access: access,
                creator_back_trace_index: 0,
                object_type_index: obj_type,
                handle_attributes: 0x02,
                reserved: 0,
            };
            // SAFETY: `i < entries.len()` so write stays within `buf`.
            unsafe {
                ptr::write_unaligned(
                    buf.as_mut_ptr()
                        .add(header_size + i * entry_size)
                        .cast::<SystemHandleTableEntryInfoExAbi>(),
                    entry,
                );
            }
        }
        buf
    }

    #[test]
    fn parses_synthetic_extended_handles_with_pid_filter_and_truncation() {
        let raw = build_synthetic_handle_buffer(
            5,
            &[
                (100, 0x10, 0x001F_0003, 7),
                (200, 0x20, 0x0010_0001, 35),
                (100, 0x14, 0x001F_0003, 7),
                (100, 0x18, 0x0002_0000, 12),
                (300, 0x30, 0x0012_0089, 35),
            ],
        );
        let mut names = FxHashMap::default();
        names.insert(100, "worker.exe".to_string());
        names.insert(200, "helper.exe".to_string());

        let report_pid = parse_extended_handle_information(&raw, Some(100), 2, Some(&names))
            .expect("must parse synthetic buffer");
        assert_eq!(report_pid.total_system_handles, 5);
        assert_eq!(report_pid.matching_handles, 3);
        assert_eq!(report_pid.handles.len(), 2);
        assert!(report_pid.truncated);
        assert_eq!(report_pid.top_consumers[0].name, "worker.exe");
        assert_eq!(report_pid.top_consumers[0].handle_count, 3);

        let report_all = parse_extended_handle_information(&raw, None, 2, Some(&names))
            .expect("must aggregate top consumers");
        assert_eq!(report_all.top_consumers.len(), 2);
        assert_eq!(report_all.top_consumers[0].pid, 100);
        assert_eq!(report_all.top_consumers[0].handle_count, 3);
    }

    #[test]
    fn clamps_oversized_header_count_without_oob_read() {
        let raw = build_synthetic_handle_buffer(999_999, &[(42, 0x4, 0x1, 3)]);
        let report = parse_extended_handle_information(&raw, None, 10, None)
            .expect("must safely clamp oversized header count");
        assert_eq!(report.total_system_handles, 1);
        assert_eq!(report.handles.len(), 1);
        assert!(report.truncated);
    }

    #[test]
    fn rejects_short_header_buffer() {
        let short = [0u8; 4];
        let err = parse_extended_handle_information(&short, None, 10, None)
            .expect_err("short buffer must return InvalidBuffer");
        assert!(matches!(err, TelemetryError::InvalidBuffer { .. }));
    }

    #[test]
    fn live_query_process_handles_finds_self_handles() {
        let my_pid = std::process::id();
        let report = query_process_handles(Some(my_pid), 25)
            .expect("live SystemExtendedHandleInformation query must succeed");
        assert!(report.total_system_handles > 0);
        assert!(report.matching_handles > 0);
        assert!(!report.handles.is_empty());
        assert!(report.handles.iter().all(|h| h.pid == my_pid));
    }
}
