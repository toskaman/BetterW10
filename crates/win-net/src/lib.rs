//! Dynamic kernel Windows Filtering Platform (WFP) rules, reversible MMCSS/TCP registry
//! tuning, live IpHelper interface/TCP statistics, and loopback latency benchmarking.

use std::ffi::c_void;
use std::fs;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS,
    ERROR_SUCCESS, HANDLE, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, GetTcpTable2, MIB_IF_TABLE2, MIB_TCP_STATE_CLOSE_WAIT,
    MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSING, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
    MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_RCVD,
    MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT, MIB_TCPTABLE2,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_EMPTY, FWP_MATCH_EQUAL,
    FWP_UINT16, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_VALUE0, FWPM_ACTION0,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0,
    FwpmFilterAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, INVALID_SOCKET, IPPROTO_TCP, SIO_LOOPBACK_FAST_PATH, SOCK_STREAM, SOCKET,
    SOCKET_ERROR, WSACleanup, WSADATA, WSAGetLastError, WSAIoctl, WSAStartup, closesocket, socket,
};
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_MULTI_SZ, REG_SAM_FLAGS,
    REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// Default backup manifest file path for network registry tuning.
pub const DEFAULT_NET_BACKUP_PATH: &str = "backup-net.json";

/// MMCSS SystemProfile registry subkey beneath `HKLM`.
pub const MMCSS_SYSTEM_PROFILE_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";

/// Per-interface TCP/IP parameters registry root beneath `HKLM`.
pub const TCPIP_INTERFACES_KEY: &str =
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";

/// Target `NetworkThrottlingIndex` disabling MMCSS 10-packet/ms background throttling.
pub const TARGET_NETWORK_THROTTLING_OFF: u32 = 0xFFFF_FFFF;

/// Target `SystemResponsiveness` percentage (10%).
pub const TARGET_SYSTEM_RESPONSIVENESS: u32 = 10;

/// Stable sublayer GUID owned by `win-net` dynamic WFP sessions.
pub const WINTURBO_WFP_SUBLAYER_GUID: GUID =
    GUID::from_u128(0x9a3d_6c10_4e2f_4b81_a512_7e34_9b01_c801);

/// Crate error type.
#[derive(Debug, Error)]
pub enum NetError {
    /// Win32 or WFP API error.
    #[error("{operation} failed with Win32/WFP error {code}")]
    Win32 {
        /// Failing operation name.
        operation: &'static str,
        /// Win32/WFP error code.
        code: u32,
    },
    /// Access denied (requires Administrator privileges).
    #[error("{operation} requires Administrator privileges (ERROR_ACCESS_DENIED)")]
    AccessDenied {
        /// Failing operation name.
        operation: &'static str,
    },
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// RAII wrapper for an open Win32 registry key handle.
struct OwnedRegKey(HKEY);

impl OwnedRegKey {
    fn open(root: HKEY, subkey: &str, access: REG_SAM_FLAGS) -> Result<Self, WIN32_ERROR> {
        let wide = encode_utf16_z(subkey);
        let mut handle = HKEY::default();
        // SAFETY: `wide` is null-terminated UTF-16 and `handle` is a valid out-pointer.
        let status = unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), 0, access, &mut handle) };
        if status == ERROR_SUCCESS {
            Ok(Self(handle))
        } else {
            Err(status)
        }
    }

    fn raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned registry key handle opened via `RegOpenKeyExW`.
            let _ = unsafe { RegCloseKey(self.0) };
            self.0 = HKEY::default();
        }
    }
}

/// RAII wrapper around a `FWPM_SESSION_FLAG_DYNAMIC` WFP engine handle.
///
/// Any sublayers and filters added through this handle are automatically purged by the
/// Windows kernel the moment the handle is closed or the process terminates/crashes.
pub struct OwnedWfpEngine {
    handle: HANDLE,
    sublayer_guid: GUID,
}

impl OwnedWfpEngine {
    /// Opens a dynamic WFP engine session (`FWPM_SESSION_FLAG_DYNAMIC`).
    ///
    /// # Errors
    /// Returns [`NetError::AccessDenied`] when non-elevated, or [`NetError::Win32`] on failure.
    pub fn open_dynamic(session_name: &str, description: &str) -> Result<Self, NetError> {
        let mut name_wide = encode_utf16_z(session_name);
        let mut desc_wide = encode_utf16_z(description);

        // SAFETY: Zero-initializing `FWPM_SESSION0` is valid prior to populating fields.
        let mut session: FWPM_SESSION0 = unsafe { zeroed() };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = 5_000;
        session.displayData = FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_wide.as_mut_ptr()),
            description: PWSTR(desc_wide.as_mut_ptr()),
        };

        let mut engine_handle = HANDLE::default();
        // SAFETY: `session` and its display strings remain valid for the duration of
        // `FwpmEngineOpen0`; `engine_handle` is a valid out-pointer.
        let status = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut engine_handle,
            )
        };

        if status == ERROR_ACCESS_DENIED.0 {
            return Err(NetError::AccessDenied {
                operation: "FwpmEngineOpen0",
            });
        }
        if status != ERROR_SUCCESS.0 {
            return Err(NetError::Win32 {
                operation: "FwpmEngineOpen0",
                code: status,
            });
        }

        Ok(Self {
            handle: engine_handle,
            sublayer_guid: WINTURBO_WFP_SUBLAYER_GUID,
        })
    }

    /// Returns the sublayer GUID used by this engine instance.
    #[must_use]
    pub fn sublayer_guid(&self) -> GUID {
        self.sublayer_guid
    }

    /// Adds a dynamic sublayer and outbound IPv4 ALE connect block filter inside a single
    /// atomic WFP transaction (`FWPM_LAYER_ALE_AUTH_CONNECT_V4`).
    ///
    /// # Errors
    /// Returns [`NetError`] if transaction or filter registration fails.
    pub fn add_ipv4_block_rule(
        &self,
        remote_ip: Ipv4Addr,
        remote_port: Option<u16>,
    ) -> Result<u64, NetError> {
        // SAFETY: `self.handle` is a valid open WFP engine handle.
        let begin_status = unsafe { FwpmTransactionBegin0(self.handle, 0) };
        if begin_status == ERROR_ACCESS_DENIED.0 {
            return Err(NetError::AccessDenied {
                operation: "FwpmTransactionBegin0",
            });
        }
        if begin_status != ERROR_SUCCESS.0 {
            return Err(NetError::Win32 {
                operation: "FwpmTransactionBegin0",
                code: begin_status,
            });
        }

        let result = self.add_sublayer_and_filter_in_txn(remote_ip, remote_port);
        match result {
            Ok(filter_id) => {
                // SAFETY: `self.handle` has an open WFP transaction started above.
                let commit_status = unsafe { FwpmTransactionCommit0(self.handle) };
                if commit_status != ERROR_SUCCESS.0 {
                    // SAFETY: Abort best-effort if commit failed.
                    let _ = unsafe { FwpmTransactionAbort0(self.handle) };
                    return Err(NetError::Win32 {
                        operation: "FwpmTransactionCommit0",
                        code: commit_status,
                    });
                }
                Ok(filter_id)
            }
            Err(err) => {
                // SAFETY: Roll back the open WFP transaction on error.
                let _ = unsafe { FwpmTransactionAbort0(self.handle) };
                Err(err)
            }
        }
    }

    fn add_sublayer_and_filter_in_txn(
        &self,
        remote_ip: Ipv4Addr,
        remote_port: Option<u16>,
    ) -> Result<u64, NetError> {
        let mut sub_name = encode_utf16_z("WinTurbo Dynamic Sublayer");
        let mut sub_desc = encode_utf16_z("Auto-cleaned dynamic WFP filtering sublayer");

        // SAFETY: Zero-initializing `FWPM_SUBLAYER0` is valid prior to populating fields.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { zeroed() };
        sublayer.subLayerKey = self.sublayer_guid;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: PWSTR(sub_name.as_mut_ptr()),
            description: PWSTR(sub_desc.as_mut_ptr()),
        };
        sublayer.weight = 0x8000;

        // SAFETY: `sublayer` and its UTF-16 display strings remain alive across the call.
        let sub_status =
            unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, PSECURITY_DESCRIPTOR::default()) };
        if sub_status != ERROR_SUCCESS.0 {
            return Err(NetError::Win32 {
                operation: "FwpmSubLayerAdd0",
                code: sub_status,
            });
        }

        let mut addr_mask = FWP_V4_ADDR_AND_MASK {
            addr: u32::from(remote_ip),
            mask: 0xFFFF_FFFF,
        };

        let mut conditions = Vec::with_capacity(2);
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: ptr::addr_of_mut!(addr_mask),
                },
            },
        });

        if let Some(port) = remote_port {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                },
            });
        }

        let filter_label = match remote_port {
            Some(p) => format!("WinTurbo Block {remote_ip}:{p}"),
            None => format!("WinTurbo Block {remote_ip}"),
        };
        let mut flt_name = encode_utf16_z(&filter_label);
        let mut flt_desc =
            encode_utf16_z("Dynamic outbound IPv4 ALE connect block (auto-removed on exit)");

        // SAFETY: Zero-initializing `FWPM_FILTER0` is valid before setting fields.
        let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: PWSTR(flt_name.as_mut_ptr()),
            description: PWSTR(flt_desc.as_mut_ptr()),
        };
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        filter.subLayerKey = self.sublayer_guid;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_EMPTY,
            // SAFETY: Zeroed union payload is valid for `FWP_EMPTY`.
            Anonymous: unsafe { zeroed() },
        };
        filter.numFilterConditions = u32::try_from(conditions.len()).unwrap_or(0);
        filter.filterCondition = conditions.as_mut_ptr();
        filter.action = FWPM_ACTION0 {
            r#type: FWP_ACTION_BLOCK,
            // SAFETY: Zeroed union payload is valid for `FWP_ACTION_BLOCK`.
            Anonymous: unsafe { zeroed() },
        };

        let mut filter_id: u64 = 0;
        // SAFETY: `filter`, `conditions`, `addr_mask`, and display strings all live through
        // `FwpmFilterAdd0`.
        let add_status = unsafe {
            FwpmFilterAdd0(
                self.handle,
                &filter,
                PSECURITY_DESCRIPTOR::default(),
                Some(&mut filter_id),
            )
        };
        if add_status != ERROR_SUCCESS.0 {
            return Err(NetError::Win32 {
                operation: "FwpmFilterAdd0",
                code: add_status,
            });
        }

        Ok(filter_id)
    }
}

impl Drop for OwnedWfpEngine {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            // SAFETY: `self.handle` was returned by `FwpmEngineOpen0` and is closed once here,
            // automatically purging all dynamic sublayers and filters.
            let _ = unsafe { FwpmEngineClose0(self.handle) };
            self.handle = HANDLE::default();
        }
    }
}

/// Result of running a temporary dynamic WFP IP/port block rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WfpBlockReport {
    /// Target remote IPv4 address.
    pub ip: String,
    /// Optional target remote port.
    pub port: Option<u16>,
    /// Requested hold duration in seconds.
    pub duration_secs: u64,
    /// True if the rule was installed and automatically cleaned up.
    pub applied: bool,
    /// Kernel WFP filter ID if installed.
    pub filter_id: Option<u64>,
    /// Diagnostic note (e.g. non-admin graceful explanation).
    pub note: Option<String>,
}

/// Installs a temporary dynamic WFP outbound block rule for `duration_secs` and lets RAII
/// close the dynamic session automatically on return.
///
/// Gracefully reports non-elevated `ERROR_ACCESS_DENIED` without panicking.
///
/// # Errors
/// Returns [`NetError`] only for unexpected non-permission WFP errors.
pub fn run_dynamic_wfp_block(
    remote_ip: Ipv4Addr,
    remote_port: Option<u16>,
    duration_secs: u64,
) -> Result<WfpBlockReport, NetError> {
    let duration_secs = duration_secs.clamp(1, 300);

    let engine = match OwnedWfpEngine::open_dynamic(
        "WinTurbo Dynamic WFP Session",
        "Temporary kernel-enforced IP/port filter automatically deleted on close or crash",
    ) {
        Ok(e) => e,
        Err(NetError::AccessDenied { .. }) => {
            return Ok(WfpBlockReport {
                ip: remote_ip.to_string(),
                port: remote_port,
                duration_secs,
                applied: false,
                filter_id: None,
                note: Some(
                    "Administrator privileges required to open the WFP engine (ERROR_ACCESS_DENIED)."
                        .to_string(),
                ),
            });
        }
        Err(err) => return Err(err),
    };

    let filter_id = match engine.add_ipv4_block_rule(remote_ip, remote_port) {
        Ok(id) => id,
        Err(NetError::AccessDenied { .. }) => {
            return Ok(WfpBlockReport {
                ip: remote_ip.to_string(),
                port: remote_port,
                duration_secs,
                applied: false,
                filter_id: None,
                note: Some(
                    "Administrator privileges required to register WFP rules (ERROR_ACCESS_DENIED)."
                        .to_string(),
                ),
            });
        }
        Err(err) => return Err(err),
    };

    thread::sleep(Duration::from_secs(duration_secs));
    drop(engine);

    Ok(WfpBlockReport {
        ip: remote_ip.to_string(),
        port: remote_port,
        duration_secs,
        applied: true,
        filter_id: Some(filter_id),
        note: Some("Dynamic WFP session closed; sublayer and filter automatically purged by OS."
            .to_string()),
    })
}

/// Per-interface TCP Nagle / Delayed ACK registry snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InterfaceTcpTuning {
    /// Interface GUID subkey name.
    pub interface_guid: String,
    /// Detected IPv4 address string (DHCP or static) for identification.
    pub ip_address: String,
    /// Original `TCPNoDelay` value before modification.
    pub tcp_no_delay: Option<u32>,
    /// Original `TcpAckFrequency` value before modification.
    pub tcp_ack_frequency: Option<u32>,
}

/// Read-only audit of MMCSS network throttling and per-interface TCP settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetAuditReport {
    /// Current `NetworkThrottlingIndex` (`None` = OS default `10`).
    pub network_throttling_index: Option<u32>,
    /// Current `SystemResponsiveness` (`None` = OS default `20`).
    pub system_responsiveness: Option<u32>,
    /// Active IPv4 interfaces under `Tcpip\Parameters\Interfaces`.
    pub interfaces: Vec<InterfaceTcpTuning>,
}

/// Reversible backup manifest for MMCSS + per-interface TCP registry changes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetBackupManifest {
    /// Schema version.
    pub schema_version: u32,
    /// Unix timestamp in seconds.
    pub created_unix_secs: u64,
    /// True if registry changes were committed (`false` for dry-run).
    pub applied: bool,
    /// Whether `NetworkThrottlingIndex = 0xFFFFFFFF` was requested.
    pub throttle_off_requested: bool,
    /// Original `NetworkThrottlingIndex` value (`None` if absent).
    pub original_network_throttling_index: Option<u32>,
    /// Original `SystemResponsiveness` value (`None` if absent).
    pub original_system_responsiveness: Option<u32>,
    /// Original per-interface TCP values for every modified interface.
    pub original_interfaces: Vec<InterfaceTcpTuning>,
}

/// Result of restoring network registry settings from a backup manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetRestoreReport {
    /// True if executed as a dry-run preview.
    pub dry_run: bool,
    /// Number of registry values restored or removed.
    pub values_restored: usize,
    /// Human-readable status summary.
    pub message: String,
}

/// Per-interface live traffic counters from `GetIfTable2`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceStat {
    /// Interface index.
    pub index: u32,
    /// Interface alias (e.g., `"Ethernet"`).
    pub alias: String,
    /// Hardware description.
    pub description: String,
    /// True if operational status is `IfOperStatusUp`.
    pub oper_up: bool,
    /// Transmit link speed in Mbps.
    pub tx_link_mbps: u64,
    /// Receive link speed in Mbps.
    pub rx_link_mbps: u64,
    /// Total received bytes.
    pub in_octets: u64,
    /// Total transmitted bytes.
    pub out_octets: u64,
    /// Inbound errors + discards.
    pub in_errors_and_discards: u64,
    /// Outbound errors + discards.
    pub out_errors_and_discards: u64,
}

/// Aggregate live interface and TCP socket statistics from `IpHelper`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveNetStatsReport {
    /// Active (up) interfaces from `GetIfTable2`.
    pub up_interfaces: Vec<InterfaceStat>,
    /// Total interfaces returned by `GetIfTable2`.
    pub total_interface_count: usize,
    /// Total IPv4 TCP table entries returned by `GetTcpTable2`.
    pub total_tcp_connections: usize,
    /// TCP connection counts grouped by state name (`ESTABLISHED`, `LISTEN`, `TIME_WAIT`, etc.).
    pub tcp_states: Vec<(String, usize)>,
}

/// Probe result for `SIO_LOOPBACK_FAST_PATH` support on the current Windows build.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopbackFastPathProbe {
    /// True if `WSAIoctl(SIO_LOOPBACK_FAST_PATH)` succeeded.
    pub supported: bool,
    /// WinSock error code if unsupported (e.g. `10045` `WSAEOPNOTSUPP` on newer Win10/11).
    pub wsa_error: Option<i32>,
    /// Human-readable explanation.
    pub note: String,
}

/// Loopback TCP connect latency benchmark result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopbackBenchReport {
    /// Iterations completed.
    pub iterations: usize,
    /// Minimum connect latency in microseconds.
    pub min_us: f64,
    /// Median (p50) connect latency in microseconds.
    pub p50_us: f64,
    /// 95th-percentile connect latency in microseconds.
    pub p95_us: f64,
    /// 99th-percentile connect latency in microseconds.
    pub p99_us: f64,
    /// Maximum connect latency in microseconds.
    pub max_us: f64,
    /// Arithmetic mean connect latency in microseconds.
    pub mean_us: f64,
    /// Result of probing `SIO_LOOPBACK_FAST_PATH` via `WSAIoctl`.
    pub fast_path_probe: LoopbackFastPathProbe,
}

fn encode_utf16_z(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn read_reg_dword(key: HKEY, name: &str) -> Option<u32> {
    let wide = encode_utf16_z(name);
    let mut reg_type = REG_VALUE_TYPE(0);
    let mut buf = [0u8; 4];
    let mut len: u32 = 4;

    // SAFETY: `buf` is a 4-byte buffer matching `REG_DWORD`.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
    };
    if status == ERROR_SUCCESS && reg_type == REG_DWORD && len == 4 {
        Some(u32::from_le_bytes(buf))
    } else {
        None
    }
}

fn read_reg_first_string(key: HKEY, name: &str) -> Option<String> {
    let wide = encode_utf16_z(name);
    let mut reg_type = REG_VALUE_TYPE(0);
    let mut byte_len: u32 = 0;

    // SAFETY: Querying required byte length with `None` output buffer.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        )
    };
    if status != ERROR_SUCCESS || byte_len == 0 {
        return None;
    }
    if reg_type != REG_SZ && reg_type != REG_MULTI_SZ {
        return None;
    }

    let mut bytes = vec![0u8; byte_len as usize];
    // SAFETY: `bytes` has size `byte_len` matching the previous query.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(bytes.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }

    let units = (byte_len as usize) / 2;
    let mut utf16 = Vec::with_capacity(units);
    for chunk in bytes[..(units * 2)].chunks_exact(2) {
        utf16.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let nul_pos = utf16.iter().position(|&c| c == 0).unwrap_or(utf16.len());
    let first = String::from_utf16_lossy(&utf16[..nul_pos]).trim().to_string();
    if first.is_empty() || first == "0.0.0.0" {
        None
    } else {
        Some(first)
    }
}

fn write_reg_dword(key: HKEY, name: &str, value: u32) -> Result<(), NetError> {
    let wide = encode_utf16_z(name);
    let bytes = value.to_le_bytes();
    // SAFETY: `wide` is null-terminated UTF-16 and `bytes` is a valid 4-byte `REG_DWORD`.
    let status = unsafe { RegSetValueExW(key, PCWSTR(wide.as_ptr()), 0, REG_DWORD, Some(&bytes)) };
    if status == ERROR_ACCESS_DENIED {
        return Err(NetError::AccessDenied {
            operation: "RegSetValueExW",
        });
    }
    if status != ERROR_SUCCESS {
        return Err(NetError::Win32 {
            operation: "RegSetValueExW",
            code: status.0,
        });
    }
    Ok(())
}

fn delete_reg_value(key: HKEY, name: &str) -> Result<(), NetError> {
    let wide = encode_utf16_z(name);
    // SAFETY: `wide` is null-terminated UTF-16.
    let status = unsafe { RegDeleteValueW(key, PCWSTR(wide.as_ptr())) };
    if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else if status == ERROR_ACCESS_DENIED {
        Err(NetError::AccessDenied {
            operation: "RegDeleteValueW",
        })
    } else {
        Err(NetError::Win32 {
            operation: "RegDeleteValueW",
            code: status.0,
        })
    }
}

fn enum_subkeys(key: HKEY) -> Vec<String> {
    let mut keys = Vec::new();
    let mut index: u32 = 0;
    let mut buf = vec![0u16; 256];

    loop {
        let mut len = u32::try_from(buf.len()).unwrap_or(256);
        // SAFETY: `buf` holds `len` UTF-16 code units; optional params are null/`None`.
        let status = unsafe {
            RegEnumKeyExW(
                key,
                index,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_SUCCESS {
            keys.push(String::from_utf16_lossy(&buf[..(len as usize)]));
        }
        index = index.saturating_add(1);
    }
    keys
}

/// Performs a read-only audit of MMCSS network settings and configured IPv4 interfaces.
///
/// # Errors
/// Returns [`NetError::Win32`] if the required registry keys cannot be opened for reading.
pub fn audit_network_registry() -> Result<NetAuditReport, NetError> {
    let mmcss = OwnedRegKey::open(HKEY_LOCAL_MACHINE, MMCSS_SYSTEM_PROFILE_KEY, KEY_READ)
        .map_err(|code| NetError::Win32 {
            operation: "RegOpenKeyExW(Multimedia\\SystemProfile)",
            code: code.0,
        })?;
    let network_throttling_index = read_reg_dword(mmcss.raw(), "NetworkThrottlingIndex");
    let system_responsiveness = read_reg_dword(mmcss.raw(), "SystemResponsiveness");

    let mut interfaces = Vec::new();
    if let Ok(if_root) = OwnedRegKey::open(HKEY_LOCAL_MACHINE, TCPIP_INTERFACES_KEY, KEY_READ) {
        for guid_name in enum_subkeys(if_root.raw()) {
            let Ok(if_key) = OwnedRegKey::open(if_root.raw(), &guid_name, KEY_READ) else {
                continue;
            };
            let ip_addr = read_reg_first_string(if_key.raw(), "DhcpIPAddress")
                .or_else(|| read_reg_first_string(if_key.raw(), "IPAddress"));
            let Some(ip_address) = ip_addr else {
                continue;
            };

            interfaces.push(InterfaceTcpTuning {
                interface_guid: guid_name,
                ip_address,
                tcp_no_delay: read_reg_dword(if_key.raw(), "TCPNoDelay"),
                tcp_ack_frequency: read_reg_dword(if_key.raw(), "TcpAckFrequency"),
            });
        }
    }

    Ok(NetAuditReport {
        network_throttling_index,
        system_responsiveness,
        interfaces,
    })
}

/// Backs up and optionally applies reversible MMCSS (`SystemResponsiveness = 10`, optional
/// `NetworkThrottlingIndex = 0xFFFFFFFF`) and per-interface `TCPNoDelay = 1` /
/// `TcpAckFrequency = 1` settings.
///
/// Defaults to dry-run preview when `dry_run` is `true`.
///
/// # Errors
/// Returns [`NetError`] on registry permission/API or manifest write failures.
pub fn apply_network_tuning(
    throttle_off: bool,
    backup_path: &Path,
    dry_run: bool,
) -> Result<NetBackupManifest, NetError> {
    let audit = audit_network_registry()?;
    let mut manifest = NetBackupManifest {
        schema_version: 1,
        created_unix_secs: unix_timestamp_secs(),
        applied: false,
        throttle_off_requested: throttle_off,
        original_network_throttling_index: audit.network_throttling_index,
        original_system_responsiveness: audit.system_responsiveness,
        original_interfaces: audit.interfaces,
    };

    if dry_run {
        return Ok(manifest);
    }

    // Write backup manifest to disk BEFORE mutating any registry key (applied=false until verified).
    let json = serde_json::to_string_pretty(&manifest)?;
    fs::write(backup_path, json)?;

    let mmcss = OwnedRegKey::open(
        HKEY_LOCAL_MACHINE,
        MMCSS_SYSTEM_PROFILE_KEY,
        KEY_READ | KEY_SET_VALUE,
    )
    .map_err(|code| {
        if code == ERROR_ACCESS_DENIED {
            NetError::AccessDenied {
                operation: "RegOpenKeyExW(Multimedia\\SystemProfile, KEY_SET_VALUE)",
            }
        } else {
            NetError::Win32 {
                operation: "RegOpenKeyExW(Multimedia\\SystemProfile)",
                code: code.0,
            }
        }
    })?;

    write_reg_dword(
        mmcss.raw(),
        "SystemResponsiveness",
        TARGET_SYSTEM_RESPONSIVENESS,
    )?;
    if throttle_off {
        write_reg_dword(
            mmcss.raw(),
            "NetworkThrottlingIndex",
            TARGET_NETWORK_THROTTLING_OFF,
        )?;
    }

    if !manifest.original_interfaces.is_empty() {
        let if_root =
            OwnedRegKey::open(HKEY_LOCAL_MACHINE, TCPIP_INTERFACES_KEY, KEY_READ).map_err(
                |code| NetError::Win32 {
                    operation: "RegOpenKeyExW(Tcpip\\Interfaces)",
                    code: code.0,
                },
            )?;

        let mut applied_interfaces = 0usize;
        let mut last_if_err: Option<NetError> = None;

        for iface in &manifest.original_interfaces {
            let if_key = match OwnedRegKey::open(
                if_root.raw(),
                &iface.interface_guid,
                KEY_READ | KEY_SET_VALUE,
            ) {
                Ok(k) => k,
                Err(code) => {
                    last_if_err = Some(if code == ERROR_ACCESS_DENIED {
                        NetError::AccessDenied {
                            operation: "RegOpenKeyExW(Tcpip\\Interfaces\\<guid>, KEY_SET_VALUE)",
                        }
                    } else {
                        NetError::Win32 {
                            operation: "RegOpenKeyExW(Tcpip\\Interfaces\\<guid>)",
                            code: code.0,
                        }
                    });
                    continue;
                }
            };

            if let Err(err) = write_reg_dword(if_key.raw(), "TCPNoDelay", 1) {
                last_if_err = Some(err);
                continue;
            }
            if let Err(err) = write_reg_dword(if_key.raw(), "TcpAckFrequency", 1) {
                last_if_err = Some(err);
                continue;
            }

            if read_reg_dword(if_key.raw(), "TCPNoDelay") == Some(1)
                && read_reg_dword(if_key.raw(), "TcpAckFrequency") == Some(1)
            {
                applied_interfaces += 1;
            }
        }

        if applied_interfaces == 0 {
            return Err(last_if_err.unwrap_or(NetError::Win32 {
                operation: "apply_network_tuning(readback verification failed on all interfaces)",
                code: ERROR_ACCESS_DENIED.0,
            }));
        }
    }

    manifest.applied = true;
    let final_json = serde_json::to_string_pretty(&manifest)?;
    fs::write(backup_path, final_json)?;

    Ok(manifest)
}

/// Restores MMCSS and per-interface TCP registry keys from a `backup-net.json` manifest.
///
/// # Errors
/// Returns [`NetError`] on manifest read or registry write errors.
pub fn restore_network_tuning(
    backup_path: &Path,
    dry_run: bool,
) -> Result<NetRestoreReport, NetError> {
    let raw = fs::read_to_string(backup_path)?;
    let manifest: NetBackupManifest = serde_json::from_str(&raw)?;
    let planned_ops =
        1 + usize::from(manifest.throttle_off_requested) + (manifest.original_interfaces.len() * 2);

    if dry_run {
        return Ok(NetRestoreReport {
            dry_run: true,
            values_restored: planned_ops,
            message: format!(
                "Dry-run: would restore {planned_ops} registry value(s) from {}.",
                backup_path.display()
            ),
        });
    }

    let mmcss = OwnedRegKey::open(
        HKEY_LOCAL_MACHINE,
        MMCSS_SYSTEM_PROFILE_KEY,
        KEY_READ | KEY_SET_VALUE,
    )
    .map_err(|code| {
        if code == ERROR_ACCESS_DENIED {
            NetError::AccessDenied {
                operation: "RegOpenKeyExW(Multimedia\\SystemProfile, KEY_SET_VALUE)",
            }
        } else {
            NetError::Win32 {
                operation: "RegOpenKeyExW(Multimedia\\SystemProfile)",
                code: code.0,
            }
        }
    })?;

    let mut restored = 0usize;
    match manifest.original_system_responsiveness {
        Some(v) => write_reg_dword(mmcss.raw(), "SystemResponsiveness", v)?,
        None => delete_reg_value(mmcss.raw(), "SystemResponsiveness")?,
    }
    restored += 1;

    if manifest.throttle_off_requested {
        match manifest.original_network_throttling_index {
            Some(v) => write_reg_dword(mmcss.raw(), "NetworkThrottlingIndex", v)?,
            None => delete_reg_value(mmcss.raw(), "NetworkThrottlingIndex")?,
        }
        restored += 1;
    }

    if let Ok(if_root) = OwnedRegKey::open(HKEY_LOCAL_MACHINE, TCPIP_INTERFACES_KEY, KEY_READ) {
        for iface in &manifest.original_interfaces {
            let Ok(if_key) =
                OwnedRegKey::open(if_root.raw(), &iface.interface_guid, KEY_READ | KEY_SET_VALUE)
            else {
                continue;
            };
            match iface.tcp_no_delay {
                Some(v) => write_reg_dword(if_key.raw(), "TCPNoDelay", v)?,
                None => delete_reg_value(if_key.raw(), "TCPNoDelay")?,
            }
            match iface.tcp_ack_frequency {
                Some(v) => write_reg_dword(if_key.raw(), "TcpAckFrequency", v)?,
                None => delete_reg_value(if_key.raw(), "TcpAckFrequency")?,
            }
            restored += 2;
        }
    }

    Ok(NetRestoreReport {
        dry_run: false,
        values_restored: restored,
        message: format!("Restored {restored} network registry value(s)."),
    })
}

/// RAII wrapper for MIB tables allocated by `GetIfTable2`.
struct OwnedMibIfTable(*mut MIB_IF_TABLE2);

impl Drop for OwnedMibIfTable {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `GetIfTable2` and must be released with `FreeMibTable`.
            unsafe { FreeMibTable(self.0.cast()) };
            self.0 = ptr::null_mut();
        }
    }
}

fn utf16_array_to_string(slice: &[u16]) -> String {
    let nul = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..nul])
}

fn tcp_state_name(state: u32) -> &'static str {
    let s = state as i32;
    if s == MIB_TCP_STATE_CLOSED.0 {
        "CLOSED"
    } else if s == MIB_TCP_STATE_LISTEN.0 {
        "LISTEN"
    } else if s == MIB_TCP_STATE_SYN_SENT.0 {
        "SYN_SENT"
    } else if s == MIB_TCP_STATE_SYN_RCVD.0 {
        "SYN_RCVD"
    } else if s == MIB_TCP_STATE_ESTAB.0 {
        "ESTABLISHED"
    } else if s == MIB_TCP_STATE_FIN_WAIT1.0 {
        "FIN_WAIT1"
    } else if s == MIB_TCP_STATE_FIN_WAIT2.0 {
        "FIN_WAIT2"
    } else if s == MIB_TCP_STATE_CLOSE_WAIT.0 {
        "CLOSE_WAIT"
    } else if s == MIB_TCP_STATE_CLOSING.0 {
        "CLOSING"
    } else if s == MIB_TCP_STATE_LAST_ACK.0 {
        "LAST_ACK"
    } else if s == MIB_TCP_STATE_TIME_WAIT.0 {
        "TIME_WAIT"
    } else {
        "OTHER"
    }
}

/// Collects live network interface statistics (`GetIfTable2`) and IPv4 TCP connection states
/// (`GetTcpTable2`) via `IpHelper`.
///
/// # Errors
/// Returns [`NetError::Win32`] if `GetIfTable2` or `GetTcpTable2` fails.
pub fn collect_live_net_stats() -> Result<LiveNetStatsReport, NetError> {
    let mut table_ptr: *mut MIB_IF_TABLE2 = ptr::null_mut();
    // SAFETY: `table_ptr` is a valid out-pointer; `GetIfTable2` allocates a table freed by
    // `OwnedMibIfTable`.
    let if_status = unsafe { GetIfTable2(&mut table_ptr) };
    let owned_if = OwnedMibIfTable(table_ptr);
    if if_status != ERROR_SUCCESS {
        return Err(NetError::Win32 {
            operation: "GetIfTable2",
            code: if_status.0,
        });
    }

    let mut up_interfaces = Vec::new();
    let total_interface_count = if owned_if.0.is_null() {
        0
    } else {
        // SAFETY: `owned_if.0` is non-null and holds `NumEntries` contiguous `MIB_IF_ROW2` elements.
        let (count, rows) = unsafe {
            let tbl = &*owned_if.0;
            let count = tbl.NumEntries as usize;
            (count, std::slice::from_raw_parts(tbl.Table.as_ptr(), count))
        };
        for row in rows {
            if row.OperStatus == IfOperStatusUp && (row.InOctets > 0 || row.OutOctets > 0) {
                up_interfaces.push(InterfaceStat {
                    index: row.InterfaceIndex,
                    alias: utf16_array_to_string(&row.Alias),
                    description: utf16_array_to_string(&row.Description),
                    oper_up: true,
                    tx_link_mbps: row.TransmitLinkSpeed / 1_000_000,
                    rx_link_mbps: row.ReceiveLinkSpeed / 1_000_000,
                    in_octets: row.InOctets,
                    out_octets: row.OutOctets,
                    in_errors_and_discards: row.InErrors.saturating_add(row.InDiscards),
                    out_errors_and_discards: row.OutErrors.saturating_add(row.OutDiscards),
                });
            }
        }
        count
    };

    // Query `GetTcpTable2` with 8-byte aligned storage (`Vec<u64>`) and retry on growth.
    let mut buf_size: u32 = 0;
    let mut storage: Vec<u64> = Vec::new();
    let mut tcp_status;
    let mut attempts = 0;

    loop {
        let ptr_opt = if storage.is_empty() {
            None
        } else {
            Some(storage.as_mut_ptr().cast::<MIB_TCPTABLE2>())
        };
        // SAFETY: `ptr_opt` is either `None` (size probe) or points to an 8-byte aligned buffer
        // of at least `buf_size` bytes.
        tcp_status = unsafe { GetTcpTable2(ptr_opt, &mut buf_size, true) };
        if tcp_status == ERROR_SUCCESS.0 {
            break;
        }
        if tcp_status != ERROR_INSUFFICIENT_BUFFER.0 || attempts >= 4 {
            return Err(NetError::Win32 {
                operation: "GetTcpTable2",
                code: tcp_status,
            });
        }
        let u64_words = (buf_size as usize).div_ceil(size_of::<u64>()) + 64;
        storage.resize(u64_words, 0);
        buf_size = u32::try_from(storage.len() * size_of::<u64>()).unwrap_or(u32::MAX);
        attempts += 1;
    }

    let mut state_counts: FxHashMap<&'static str, usize> = FxHashMap::default();
    let total_tcp_connections = if storage.is_empty() {
        0
    } else {
        // SAFETY: `GetTcpTable2` succeeded and populated `MIB_TCPTABLE2` inside `storage`.
        let rows = unsafe {
            let tbl = &*storage.as_ptr().cast::<MIB_TCPTABLE2>();
            std::slice::from_raw_parts(tbl.table.as_ptr(), tbl.dwNumEntries as usize)
        };
        for row in rows {
            *state_counts.entry(tcp_state_name(row.dwState)).or_insert(0) += 1;
        }
        rows.len()
    };

    let mut tcp_states: Vec<(String, usize)> = state_counts
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    tcp_states.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    Ok(LiveNetStatsReport {
        up_interfaces,
        total_interface_count,
        total_tcp_connections,
        tcp_states,
    })
}

/// RAII WinSock initializer.
struct WsaGuard;

impl WsaGuard {
    fn init() -> Result<Self, NetError> {
        let mut data = WSADATA::default();
        // SAFETY: `data` is a valid writable `WSADATA` struct for WinSock 2.2 (`0x0202`).
        let rc = unsafe { WSAStartup(0x0202, &mut data) };
        if rc != 0 {
            return Err(NetError::Win32 {
                operation: "WSAStartup",
                code: u32::try_from(rc).unwrap_or(1),
            });
        }
        Ok(Self)
    }
}

impl Drop for WsaGuard {
    fn drop(&mut self) {
        // SAFETY: Matches the successful `WSAStartup` in `WsaGuard::init`.
        let _ = unsafe { WSACleanup() };
    }
}

/// RAII WinSock `SOCKET` guard.
struct OwnedSocket(SOCKET);

impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if self.0 != INVALID_SOCKET {
            // SAFETY: `self.0` is a valid WinSock handle owned exclusively by this guard.
            let _ = unsafe { closesocket(self.0) };
            self.0 = INVALID_SOCKET;
        }
    }
}

/// Probes whether the current Windows TCP/IP stack accepts `SIO_LOOPBACK_FAST_PATH`.
///
/// Modern Windows 10/11 builds deprecated `SIO_LOOPBACK_FAST_PATH` (`WSAEOPNOTSUPP = 10045`);
/// this helper always returns a graceful structured result without failing.
#[must_use]
pub fn probe_loopback_fast_path() -> LoopbackFastPathProbe {
    let Ok(_wsa) = WsaGuard::init() else {
        return LoopbackFastPathProbe {
            supported: false,
            wsa_error: None,
            note: "WSAStartup failed while probing SIO_LOOPBACK_FAST_PATH.".to_string(),
        };
    };

    // SAFETY: WinSock is initialized by `_wsa`; creating a standard IPv4 TCP socket.
    let raw_sock = match unsafe { socket(i32::from(AF_INET.0), SOCK_STREAM, IPPROTO_TCP.0) } {
        Ok(s) if s != INVALID_SOCKET => s,
        Ok(_) | Err(_) => {
            // SAFETY: `WSAGetLastError` reads the calling thread's last WinSock error.
            let err = unsafe { WSAGetLastError().0 };
            return LoopbackFastPathProbe {
                supported: false,
                wsa_error: Some(err),
                note: format!("Failed to create probe socket (WSA error {err})."),
            };
        }
    };
    let sock = OwnedSocket(raw_sock);

    let option_val: i32 = 1;
    let mut bytes_returned: u32 = 0;
    // SAFETY: `sock.0` is an unconnected TCP socket; `option_val` and `bytes_returned` are
    // valid stack buffers matching `size_of::<i32>()`.
    let rc = unsafe {
        WSAIoctl(
            sock.0,
            SIO_LOOPBACK_FAST_PATH,
            Some(ptr::from_ref(&option_val).cast::<c_void>()),
            u32::try_from(size_of::<i32>()).unwrap_or(4),
            None,
            0,
            &mut bytes_returned,
            None,
            None,
        )
    };

    if rc == SOCKET_ERROR {
        // SAFETY: `WSAGetLastError` reads the calling thread's last WinSock error.
        let err = unsafe { WSAGetLastError().0 };
        LoopbackFastPathProbe {
            supported: false,
            wsa_error: Some(err),
            note: if err == 10045 {
                "SIO_LOOPBACK_FAST_PATH deprecated/unsupported on this Windows build (WSAEOPNOTSUPP 10045); standard optimized loopback path is active."
                    .to_string()
            } else {
                format!("SIO_LOOPBACK_FAST_PATH rejected by stack (WSA error {err}).")
            },
        }
    } else {
        LoopbackFastPathProbe {
            supported: true,
            wsa_error: None,
            note: "SIO_LOOPBACK_FAST_PATH accepted by Windows TCP/IP stack.".to_string(),
        }
    }
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let max_idx = sorted.len() - 1;
    let idx = ((max_idx as f64) * pct).round() as usize;
    sorted[idx.min(max_idx)]
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

/// Measures sequential loopback TCP connect latencies across `iterations` handshakes and
/// includes a graceful `SIO_LOOPBACK_FAST_PATH` probe.
///
/// # Errors
/// Returns [`NetError::Io`] if binding or connecting on `127.0.0.1` fails.
pub fn bench_loopback_connect(iterations: usize) -> Result<LoopbackBenchReport, NetError> {
    let iterations = iterations.clamp(1, 20_000);
    let fast_path_probe = probe_loopback_fast_path();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;

    let accept_thread = thread::spawn(move || {
        for _ in 0..iterations {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
            } else {
                break;
            }
        }
    });

    let mut samples_us = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let stream = TcpStream::connect(addr)?;
        let _ = stream.set_nodelay(true);
        let elapsed_us = start.elapsed().as_secs_f64() * 1_000_000.0;
        samples_us.push(elapsed_us);
        drop(stream);
    }
    let _ = accept_thread.join();

    samples_us.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let sum: f64 = samples_us.iter().copied().sum();
    let mean = sum / (samples_us.len() as f64);

    Ok(LoopbackBenchReport {
        iterations: samples_us.len(),
        min_us: round2(samples_us[0]),
        p50_us: round2(percentile(&samples_us, 0.50)),
        p95_us: round2(percentile(&samples_us, 0.95)),
        p99_us: round2(percentile(&samples_us, 0.99)),
        max_us: round2(*samples_us.last().unwrap_or(&0.0)),
        mean_us: round2(mean),
        fast_path_probe,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wfp_sublayer_guid_and_layer_constants_valid() {
        assert_ne!(WINTURBO_WFP_SUBLAYER_GUID, GUID::zeroed());
        assert_ne!(FWPM_LAYER_ALE_AUTH_CONNECT_V4, GUID::zeroed());
        assert_eq!(FWPM_SESSION_FLAG_DYNAMIC, 0x0000_0001);
        assert_eq!(
            size_of::<OwnedWfpEngine>(),
            size_of::<HANDLE>() + size_of::<GUID>()
        );
    }

    #[test]
    fn live_iphelper_stats_smoke() {
        let stats = collect_live_net_stats().expect("GetIfTable2 + GetTcpTable2 should succeed");
        assert!(
            stats.total_interface_count > 0,
            "expected at least one network interface from GetIfTable2"
        );
    }

    #[test]
    fn loopback_bench_and_fast_path_probe_smoke() {
        let bench = bench_loopback_connect(25).expect("loopback benchmark should succeed");
        assert_eq!(bench.iterations, 25);
        assert!(bench.min_us >= 0.0);
        assert!(bench.p50_us >= bench.min_us);
        assert!(bench.max_us >= bench.p99_us);
        assert!(!bench.fast_path_probe.note.is_empty());
    }

    #[test]
    fn net_backup_manifest_dry_run_and_serialization() {
        let manifest = apply_network_tuning(true, Path::new("unused-dry-run-net.json"), true)
            .expect("dry-run network tuning should succeed without elevation");
        assert!(!manifest.applied);
        assert!(manifest.throttle_off_requested);

        let json = serde_json::to_string_pretty(&manifest).expect("serialize net manifest");
        let parsed: NetBackupManifest =
            serde_json::from_str(&json).expect("deserialize net manifest");
        assert_eq!(manifest, parsed);
    }
}
