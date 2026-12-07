//! NTFS geometry auditing, filesystem registry tuning, dynamic ProjFS probing,
//! and developer `VHDX` provisioning for `win-turbo`.

use std::ffi::OsStr;
use std::fs;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::core::{w, Error as WinError, PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, ERROR_ACCESS_DENIED, ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND,
    ERROR_SUCCESS, HANDLE, HMODULE, INVALID_HANDLE_VALUE, WIN32_ERROR,
};
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::Storage::Vhd::{
    CreateVirtualDisk, CREATE_VIRTUAL_DISK_FLAG_NONE, CREATE_VIRTUAL_DISK_PARAMETERS,
    CREATE_VIRTUAL_DISK_VERSION_2, VIRTUAL_DISK_ACCESS_NONE, VIRTUAL_STORAGE_TYPE,
    VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{FSCTL_GET_NTFS_VOLUME_DATA, NTFS_VOLUME_DATA_BUFFER};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SAM_FLAGS, REG_VALUE_TYPE,
};

/// Registry key controlling NTFS and filesystem kernel policies.
pub const FILESYSTEM_REG_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\FileSystem";

/// Full display path of the filesystem policy registry key.
pub const FILESYSTEM_REG_FULL_PATH: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem";

/// Recommended NTFS allocation unit size (64 KiB) for large developer build trees.
pub const RECOMMENDED_DEV_NTFS_CLUSTER_BYTES: u32 = 65_536;

/// Standard logical sector size (512 bytes) for developer `VHDX` images.
pub const DEV_VHDX_LOGICAL_SECTOR_BYTES: u32 = 512;

/// Standard physical sector size (4096 bytes) for developer `VHDX` images.
pub const DEV_VHDX_PHYSICAL_SECTOR_BYTES: u32 = 4096;

/// Maximum virtual disk size supported by the `VHDX` specification (64 TiB in GiB).
pub const MAX_VHDX_SIZE_GB: u64 = 65_536;

/// Errors returned by `win-io-boost` operations.
#[derive(Debug, Error)]
pub enum IoBoostError {
    /// Invalid caller input (drive letter, path, or `VHDX` size).
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Operation requires administrative elevation.
    #[error("access denied while {operation} (run elevated to apply)")]
    AccessDenied {
        /// Human-readable description of the blocked operation.
        operation: String,
    },

    /// Win32 API failure with an explicit status code.
    #[error("Win32 API `{api}` failed with code {code}: {message}")]
    Win32 {
        /// Name of the failing Win32 API.
        api: &'static str,
        /// Raw Win32 error code.
        code: u32,
        /// Formatted system message.
        message: String,
    },

    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// RAII wrapper for a Win32 `HANDLE` closed via `CloseHandle`.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn from_valid(handle: HANDLE) -> Option<Self> {
        if handle == INVALID_HANDLE_VALUE || handle.0.is_null() {
            None
        } else {
            Some(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.0.is_null() {
            // SAFETY: `self.0` is a valid, uniquely owned Win32 handle not yet closed.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// RAII wrapper for a dynamically loaded DLL module freed via `FreeLibrary`.
struct LoadedLibrary(HMODULE);

impl LoadedLibrary {
    fn raw(&self) -> HMODULE {
        self.0
    }
}

impl Drop for LoadedLibrary {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            // SAFETY: `self.0` was returned by `LoadLibraryW` and is owned exclusively by this guard.
            let _ = unsafe { FreeLibrary(self.0) };
        }
    }
}

/// RAII wrapper for an open registry key closed via `RegCloseKey`.
struct OwnedRegKey(HKEY);

impl OwnedRegKey {
    fn raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            // SAFETY: `self.0` was opened via `RegOpenKeyExW` and is owned exclusively by this guard.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

/// Computed NTFS volume metrics derived from `NTFS_VOLUME_DATA_BUFFER`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsVolumeMetrics {
    /// Volume serial number reported by NTFS.
    pub volume_serial: u64,
    /// Formatted volume serial in `XXXX-XXXX` style (low 32 bits) or full hex.
    pub volume_serial_hex: String,
    /// Bytes per sector on the underlying volume.
    pub bytes_per_sector: u32,
    /// Bytes per NTFS cluster (allocation unit size).
    pub bytes_per_cluster: u32,
    /// Bytes per MFT file record segment.
    pub bytes_per_file_record_segment: u32,
    /// Clusters per MFT file record segment.
    pub clusters_per_file_record_segment: u32,
    /// Total clusters on the volume.
    pub total_clusters: u64,
    /// Free clusters on the volume.
    pub free_clusters: u64,
    /// Total volume capacity in bytes.
    pub total_bytes: u64,
    /// Free volume capacity in bytes.
    pub free_bytes: u64,
    /// Used space in basis points (`0..=10_000`, where `10_000` is `100.00%`).
    pub used_basis_points: u32,
    /// Starting Logical Cluster Number (LCN) of the primary `$MFT`.
    pub mft_start_lcn: u64,
    /// Starting LCN of the mirror `$MFTMirr`.
    pub mft2_start_lcn: u64,
    /// Valid data length of `$MFT` in bytes.
    pub mft_valid_data_bytes: u64,
    /// Starting LCN of the reserved MFT zone.
    pub mft_zone_start_lcn: u64,
    /// Ending LCN of the reserved MFT zone.
    pub mft_zone_end_lcn: u64,
    /// Number of clusters currently spanned by the MFT zone.
    pub mft_zone_clusters: u64,
    /// Size of the MFT zone in bytes.
    pub mft_zone_bytes: u64,
}

/// Result of auditing an NTFS volume via `FSCTL_GET_NTFS_VOLUME_DATA`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsVolumeAudit {
    /// Uppercase drive letter audited (e.g., `'C'`).
    pub drive_letter: char,
    /// Device path opened (e.g., `\\.\C:`).
    pub volume_path: String,
    /// `true` when non-elevated execution prevented opening the volume handle.
    pub access_denied: bool,
    /// Diagnostic explanation when metrics could not be collected.
    pub note: Option<String>,
    /// Populated NTFS geometry when the IOCTL succeeded.
    pub metrics: Option<NtfsVolumeMetrics>,
}

/// Read-only snapshot of key NTFS registry policies under `HKLM\...\FileSystem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemRegistryAudit {
    /// Registry path inspected.
    pub registry_path: String,
    /// Value of `NtfsDisable8dot3NameCreation` if present (`2` = per-volume default).
    pub ntfs_disable_8dot3_name_creation: Option<u32>,
    /// Value of `NtfsDisableLastAccessUpdate` if present.
    pub ntfs_disable_last_access_update: Option<u32>,
    /// Value of `NtfsMftZoneReservation` if present (`1..=4`, default `1`).
    pub ntfs_mft_zone_reservation: Option<u32>,
    /// Human-readable assessment notes.
    pub notes: Vec<String>,
}

/// Dynamic runtime probe report for Windows Projected File System (`ProjectedFSLib.dll`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedFsProbe {
    /// Name of the DLL probed dynamically via `LoadLibraryW`.
    pub dll_name: String,
    /// Export probed via `GetProcAddress`.
    pub symbol_name: String,
    /// Whether `ProjectedFSLib.dll` loaded cleanly.
    pub dll_loaded: bool,
    /// Whether `PrjStartVirtualizing` resolved inside the loaded DLL.
    pub entry_point_found: bool,
    /// `true` when both the DLL and symbol are available at runtime.
    pub available: bool,
    /// Diagnostic note describing availability or missing optional feature.
    pub note: String,
}

/// Combined I/O audit payload returned by the CLI `audit` subcommand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullIoAudit {
    /// NTFS volume geometry probe.
    pub ntfs_volume: NtfsVolumeAudit,
    /// Registry policy snapshot.
    pub registry: FilesystemRegistryAudit,
    /// Dynamic Projected File System availability check.
    pub projected_fs: ProjectedFsProbe,
}

/// Bit 31 flag required by Windows 10 1803+ for `NtfsDisableLastAccessUpdate` persistence across reboots.
pub const NTFS_LAST_ACCESS_WIN10_FLAG: u32 = 0x8000_0000;

/// User-managed disabled value for `NtfsDisableLastAccessUpdate` (`fsutil behavior set disablelastaccess 1`).
pub const NTFS_LAST_ACCESS_USER_DISABLED: u32 = NTFS_LAST_ACCESS_WIN10_FLAG | 1;

/// Target DWORD values to apply to `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsTuningTargets {
    /// Target value for `NtfsDisable8dot3NameCreation` (e.g., `2` = per-volume, `1` = disabled globally).
    pub disable_8dot3_name_creation: Option<u32>,
    /// Target value for `NtfsDisableLastAccessUpdate` (e.g., `0x8000_0001` = user-managed disabled on Windows 10 1803+).
    pub disable_last_access_update: Option<u32>,
    /// Target value for `NtfsMftZoneReservation` (`1..=4`; `2` reserves ~25% of volume).
    pub mft_zone_reservation: Option<u32>,
}

impl Default for NtfsTuningTargets {
    fn default() -> Self {
        Self {
            disable_8dot3_name_creation: Some(2),
            disable_last_access_update: Some(NTFS_LAST_ACCESS_USER_DISABLED),
            mft_zone_reservation: Some(2),
        }
    }
}

/// Single DWORD entry stored inside a backup manifest before mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryBackupEntry {
    /// Registry value name under `FILESYSTEM_REG_SUBKEY`.
    pub value_name: String,
    /// Original DWORD value before tuning (`None` if value did not exist).
    pub previous_value: Option<u32>,
    /// Planned DWORD value written by tuning.
    pub target_value: u32,
}

/// Serializable JSON backup manifest written prior to applying NTFS registry changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsBackupManifest {
    /// Manifest schema version for forward compatibility.
    pub schema_version: u32,
    /// Registry key path backed up.
    pub registry_path: String,
    /// Captured values prior to modification.
    pub entries: Vec<RegistryBackupEntry>,
}

impl NtfsBackupManifest {
    /// Saves the backup manifest as pretty-printed JSON to `path`.
    ///
    /// # Errors
    /// Returns [`IoBoostError::Json`] or [`IoBoostError::Io`] if serialization or file write fails.
    pub fn save_to_path(&self, path: &Path) -> Result<(), IoBoostError> {
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }

    /// Loads a previously saved backup manifest from `path`.
    ///
    /// # Errors
    /// Returns [`IoBoostError::Io`] or [`IoBoostError::Json`] if reading or parsing fails.
    pub fn load_from_path(path: &Path) -> Result<Self, IoBoostError> {
        let raw = fs::read_to_string(path)?;
        let manifest: Self = serde_json::from_str(&raw)?;
        Ok(manifest)
    }
}

/// Result of applying or previewing NTFS registry tuning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsTuningResult {
    /// `true` when executed in preview mode without mutating the registry.
    pub dry_run: bool,
    /// `true` when registry values were actually modified.
    pub applied: bool,
    /// Path where the backup manifest was saved (or will be saved on `--apply`).
    pub backup_path: PathBuf,
    /// Backup manifest capturing original and target DWORDs.
    pub manifest: NtfsBackupManifest,
    /// Human-readable status summary.
    pub note: String,
}

/// Result of restoring or previewing a restore of NTFS registry settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsRestoreResult {
    /// `true` when executed in preview mode without mutating the registry.
    pub dry_run: bool,
    /// `true` when registry values were restored.
    pub restored: bool,
    /// Backup manifest path read.
    pub backup_path: PathBuf,
    /// Number of registry values restored or deleted.
    pub entries_processed: usize,
    /// Human-readable status summary.
    pub note: String,
}

/// Parameters and outcome for inspecting or creating a developer `VHDX` disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevVhdxReport {
    /// Target `.vhdx` file path.
    pub path: PathBuf,
    /// Requested virtual disk size in GiB.
    pub size_gb: u64,
    /// Virtual disk size in bytes.
    pub size_bytes: u64,
    /// `VIRTUAL_STORAGE_TYPE.DeviceId` (`3` = `VIRTUAL_STORAGE_TYPE_DEVICE_VHDX`).
    pub storage_device_id: u32,
    /// Logical sector size in bytes (`512`).
    pub logical_sector_bytes: u32,
    /// Physical sector size in bytes (`4096`).
    pub physical_sector_bytes: u32,
    /// Recommended NTFS allocation unit size (`65536` = `64K`) for build trees.
    pub recommended_ntfs_cluster_bytes: u32,
    /// Whether the target file already existed prior to inspection/creation.
    pub already_exists: bool,
    /// `true` if `CreateVirtualDisk` created the file.
    pub created: bool,
    /// `true` if `CreateVirtualDisk` failed due to `ERROR_ACCESS_DENIED`.
    pub access_denied: bool,
    /// Suggested PowerShell/diskpart formatting command using `64K` clusters.
    pub recommended_format_hint: String,
    /// Human-readable status note.
    pub note: String,
}

fn to_wide_null(input: &str) -> Vec<u16> {
    OsStr::new(input)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn to_wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn win32_err(api: &'static str, err: WIN32_ERROR) -> IoBoostError {
    let message = WinError::from(err).message();
    IoBoostError::Win32 {
        api,
        code: err.0,
        message,
    }
}

fn open_hklm_key(subkey: &str, access: REG_SAM_FLAGS) -> Result<OwnedRegKey, WIN32_ERROR> {
    let subkey_w = to_wide_null(subkey);
    let mut handle = HKEY::default();
    // SAFETY: `subkey_w` is nul-terminated UTF-16 and `handle` is a valid out-pointer.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            0,
            access,
            &mut handle,
        )
    };
    if status == ERROR_SUCCESS {
        Ok(OwnedRegKey(handle))
    } else {
        Err(status)
    }
}

fn query_reg_dword(key: HKEY, value_name: &str) -> Result<Option<u32>, IoBoostError> {
    let name_w = to_wide_null(value_name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut data: u32 = 0;
    let mut data_len = u32::try_from(size_of::<u32>())
        .map_err(|_| IoBoostError::Io(std::io::Error::other("DWORD size overflow")))?;

    // SAFETY: `name_w` is nul-terminated UTF-16, `data` is a 4-byte aligned buffer, and `data_len` matches its byte length.
    let status = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some((&mut data as *mut u32).cast::<u8>()),
            Some(&mut data_len),
        )
    };

    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(win32_err("RegQueryValueExW", status));
    }
    if reg_type != REG_DWORD || usize::try_from(data_len).unwrap_or(0) != size_of::<u32>() {
        return Ok(None);
    }
    Ok(Some(data))
}

fn set_reg_dword(key: HKEY, value_name: &str, value: u32) -> Result<(), IoBoostError> {
    let name_w = to_wide_null(value_name);
    let bytes = value.to_le_bytes();
    // SAFETY: `name_w` is nul-terminated UTF-16 and `bytes` is a valid 4-byte DWORD payload.
    let status = unsafe { RegSetValueExW(key, PCWSTR(name_w.as_ptr()), 0, REG_DWORD, Some(&bytes)) };
    if status == ERROR_ACCESS_DENIED {
        return Err(IoBoostError::AccessDenied {
            operation: format!("writing {FILESYSTEM_REG_FULL_PATH}\\{value_name}"),
        });
    }
    if status != ERROR_SUCCESS {
        return Err(win32_err("RegSetValueExW", status));
    }
    Ok(())
}

fn delete_reg_value(key: HKEY, value_name: &str) -> Result<(), IoBoostError> {
    let name_w = to_wide_null(value_name);
    // SAFETY: `name_w` is nul-terminated UTF-16 and `key` is an open registry key with write rights.
    let status = unsafe { RegDeleteValueW(key, PCWSTR(name_w.as_ptr())) };
    if status == ERROR_FILE_NOT_FOUND || status == ERROR_SUCCESS {
        return Ok(());
    }
    if status == ERROR_ACCESS_DENIED {
        return Err(IoBoostError::AccessDenied {
            operation: format!("deleting {FILESYSTEM_REG_FULL_PATH}\\{value_name}"),
        });
    }
    Err(win32_err("RegDeleteValueW", status))
}

/// Computes structured NTFS metrics and MFT zone sizes from a raw `NTFS_VOLUME_DATA_BUFFER`.
#[must_use]
pub fn compute_ntfs_metrics(raw: &NTFS_VOLUME_DATA_BUFFER) -> NtfsVolumeMetrics {
    let volume_serial = u64::from_ne_bytes(raw.VolumeSerialNumber.to_ne_bytes());
    let total_clusters = u64::try_from(raw.TotalClusters).unwrap_or(0);
    let free_clusters = u64::try_from(raw.FreeClusters).unwrap_or(0);
    let cluster_bytes = u64::from(raw.BytesPerCluster);

    let total_bytes = total_clusters.saturating_mul(cluster_bytes);
    let free_bytes = free_clusters.saturating_mul(cluster_bytes);
    let used_clusters = total_clusters.saturating_sub(free_clusters);

    let used_basis_points = if total_clusters == 0 {
        0
    } else {
        let bps = u128::from(used_clusters)
            .saturating_mul(10_000)
            .checked_div(u128::from(total_clusters))
            .unwrap_or(0);
        u32::try_from(bps).unwrap_or(10_000)
    };

    let mft_start_lcn = u64::try_from(raw.MftStartLcn).unwrap_or(0);
    let mft2_start_lcn = u64::try_from(raw.Mft2StartLcn).unwrap_or(0);
    let mft_valid_data_bytes = u64::try_from(raw.MftValidDataLength).unwrap_or(0);
    let mft_zone_start_lcn = u64::try_from(raw.MftZoneStart).unwrap_or(0);
    let mft_zone_end_lcn = u64::try_from(raw.MftZoneEnd).unwrap_or(0);
    let mft_zone_clusters = mft_zone_end_lcn.saturating_sub(mft_zone_start_lcn);
    let mft_zone_bytes = mft_zone_clusters.saturating_mul(cluster_bytes);

    NtfsVolumeMetrics {
        volume_serial,
        volume_serial_hex: format!("{volume_serial:016X}"),
        bytes_per_sector: raw.BytesPerSector,
        bytes_per_cluster: raw.BytesPerCluster,
        bytes_per_file_record_segment: raw.BytesPerFileRecordSegment,
        clusters_per_file_record_segment: raw.ClustersPerFileRecordSegment,
        total_clusters,
        free_clusters,
        total_bytes,
        free_bytes,
        used_basis_points,
        mft_start_lcn,
        mft2_start_lcn,
        mft_valid_data_bytes,
        mft_zone_start_lcn,
        mft_zone_end_lcn,
        mft_zone_clusters,
        mft_zone_bytes,
    }
}

/// Audits an NTFS volume using `CreateFileW` + `FSCTL_GET_NTFS_VOLUME_DATA`.
///
/// When executed without administrative privileges, returns a structured report with
/// `access_denied = true` rather than failing hard.
///
/// # Errors
/// Returns [`IoBoostError::InvalidArgument`] if `drive_letter` is not an ASCII letter,
/// or [`IoBoostError::Win32`] for non-permission Win32 failures.
pub fn audit_ntfs_volume(drive_letter: char) -> Result<NtfsVolumeAudit, IoBoostError> {
    if !drive_letter.is_ascii_alphabetic() {
        return Err(IoBoostError::InvalidArgument(format!(
            "drive letter must be A-Z, got `{drive_letter}`"
        )));
    }
    let upper = drive_letter.to_ascii_uppercase();
    let volume_path = format!(r"\\.\{upper}:");
    let path_w = to_wide_null(&volume_path);

    // SAFETY: `path_w` is nul-terminated UTF-16; `FILE_READ_DATA` (not just `FILE_READ_ATTRIBUTES`)
    // is required so `IopParseDevice` routes the handle through the mounted `ntfs.sys` VPB
    // instead of the raw `volmgr.sys` device object (which returns `ERROR_INVALID_FUNCTION` /
    // `0x80070001` on `FSCTL_GET_NTFS_VOLUME_DATA`).
    let opened = unsafe {
        CreateFileW(
            PCWSTR(path_w.as_ptr()),
            (FILE_READ_DATA | FILE_READ_ATTRIBUTES).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    };

    let handle = match opened {
        Ok(raw) => match OwnedHandle::from_valid(raw) {
            Some(owned) => owned,
            None => {
                return Err(IoBoostError::Io(std::io::Error::other(format!(
                    "CreateFileW returned an invalid handle for {volume_path}"
                ))));
            }
        },
        Err(err) => {
            if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                return Ok(NtfsVolumeAudit {
                    drive_letter: upper,
                    volume_path,
                    access_denied: true,
                    note: Some(
                        "Opening raw volume handle requires Administrator privileges; re-run elevated for NTFS MFT telemetry."
                            .to_owned(),
                    ),
                    metrics: None,
                });
            }
            return Ok(NtfsVolumeAudit {
                drive_letter: upper,
                volume_path,
                access_denied: false,
                note: Some(format!(
                    "Could not open volume handle ({}): {}",
                    err.code(),
                    err.message()
                )),
                metrics: None,
            });
        }
    };

    let mut data = NTFS_VOLUME_DATA_BUFFER::default();
    let mut bytes_returned: u32 = 0;
    let out_size = u32::try_from(size_of::<NTFS_VOLUME_DATA_BUFFER>()).map_err(|_| {
        IoBoostError::Io(std::io::Error::other(
            "NTFS_VOLUME_DATA_BUFFER size overflow",
        ))
    })?;

    // SAFETY: `handle.raw()` is a valid open volume handle and `data` is a writable buffer of `out_size` bytes.
    let ioctl_res = unsafe {
        DeviceIoControl(
            handle.raw(),
            FSCTL_GET_NTFS_VOLUME_DATA,
            None,
            0,
            Some((&mut data as *mut NTFS_VOLUME_DATA_BUFFER).cast()),
            out_size,
            Some(&mut bytes_returned),
            None,
        )
    };

    match ioctl_res {
        Ok(()) => Ok(NtfsVolumeAudit {
            drive_letter: upper,
            volume_path,
            access_denied: false,
            note: None,
            metrics: Some(compute_ntfs_metrics(&data)),
        }),
        Err(err) => {
            let is_denied = err.code() == ERROR_ACCESS_DENIED.to_hresult();
            let note = if is_denied {
                "FSCTL_GET_NTFS_VOLUME_DATA requires Administrator privileges on this volume."
                    .to_owned()
            } else {
                format!(
                    "FSCTL_GET_NTFS_VOLUME_DATA unavailable (non-NTFS or restricted volume: {} - {}).",
                    err.code(),
                    err.message()
                )
            };
            Ok(NtfsVolumeAudit {
                drive_letter: upper,
                volume_path,
                access_denied: is_denied,
                note: Some(note),
                metrics: None,
            })
        }
    }
}

/// Reads key NTFS tuning values from `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem`.
///
/// # Errors
/// Returns [`IoBoostError::Win32`] if the read-only `HKLM` query fails unexpectedly.
pub fn audit_filesystem_registry() -> Result<FilesystemRegistryAudit, IoBoostError> {
    let key = open_hklm_key(FILESYSTEM_REG_SUBKEY, KEY_QUERY_VALUE)
        .map_err(|err| win32_err("RegOpenKeyExW", err))?;

    let disable_8dot3 = query_reg_dword(key.raw(), "NtfsDisable8dot3NameCreation")?;
    let disable_last_access = query_reg_dword(key.raw(), "NtfsDisableLastAccessUpdate")?;
    let mft_zone = query_reg_dword(key.raw(), "NtfsMftZoneReservation")?;

    let mut notes = Vec::new();
    match disable_8dot3 {
        Some(0) => notes.push(
            "8.3 short name creation is enabled globally (0); consider 2 (per-volume) or 1 (disabled) for faster directory operations."
                .to_owned(),
        ),
        Some(1) => notes.push("8.3 short name creation is disabled on all volumes (1).".to_owned()),
        Some(2) => notes.push("8.3 short name creation is configured per-volume (2).".to_owned()),
        Some(other) => notes.push(format!("NtfsDisable8dot3NameCreation has custom value {other}.")),
        None => notes.push("NtfsDisable8dot3NameCreation is not explicitly set (OS default applies).".to_owned()),
    }

    match disable_last_access {
        Some(val) if (val & NTFS_LAST_ACCESS_WIN10_FLAG) == 0 => {
            notes.push(format!(
                "Legacy NtfsDisableLastAccessUpdate value (0x{val:X}) lacks bit 31 (0x80000000); Windows 10 1803+ resets it to System Managed on reboot."
            ));
        }
        Some(val) if (val & 1) == 1 => {
            let scope = if (val & 2) != 0 {
                "System Managed"
            } else {
                "User Managed"
            };
            notes.push(format!(
                "Last-access timestamp updates are disabled ({scope}, 0x{val:X})."
            ));
        }
        Some(val) => {
            let scope = if (val & 2) != 0 {
                "System Managed"
            } else {
                "User Managed"
            };
            notes.push(format!(
                "Last-access timestamp updates are enabled ({scope}, 0x{val:X}); set 0x80000001 (User Managed, Disabled) to persist across reboots."
            ));
        }
        None => notes.push("NtfsDisableLastAccessUpdate is unset (Windows 10 defaults to system-managed).".to_owned()),
    }

    match mft_zone {
        Some(1) | None => notes.push(
            "MFT zone reservation is at default level 1 (~12.5%); level 2 (~25%) helps heavy build/repo volumes."
                .to_owned(),
        ),
        Some(val @ 2..=4) => {
            notes.push(format!("MFT zone reservation is elevated to level {val}."));
        }
        Some(other) => {
            notes.push(format!("NtfsMftZoneReservation has non-standard value {other}."));
        }
    }

    Ok(FilesystemRegistryAudit {
        registry_path: FILESYSTEM_REG_FULL_PATH.to_owned(),
        ntfs_disable_8dot3_name_creation: disable_8dot3,
        ntfs_disable_last_access_update: disable_last_access,
        ntfs_mft_zone_reservation: mft_zone,
        notes,
    })
}

/// Dynamically probes `ProjectedFSLib.dll` and `PrjStartVirtualizing` at runtime without
/// statically linking `libprojectedfslib.a` (which is absent in MinGW-w64).
#[must_use]
pub fn probe_projected_fs() -> ProjectedFsProbe {
    const DLL_NAME: &str = "ProjectedFSLib.dll";
    const SYMBOL_NAME: &str = "PrjStartVirtualizing";

    // SAFETY: `w!("ProjectedFSLib.dll")` is a static nul-terminated UTF-16 string.
    let loaded = unsafe { LoadLibraryW(w!("ProjectedFSLib.dll")) };

    let Ok(hmod) = loaded else {
        return ProjectedFsProbe {
            dll_name: DLL_NAME.to_owned(),
            symbol_name: SYMBOL_NAME.to_owned(),
            dll_loaded: false,
            entry_point_found: false,
            available: false,
            note: "ProjectedFSLib.dll is not installed or enabled (enable Windows Optional Feature `Client-ProjFS`)."
                .to_owned(),
        };
    };

    let guard = LoadedLibrary(hmod);
    let symbol = PCSTR(c"PrjStartVirtualizing".as_ptr().cast::<u8>());
    // SAFETY: `guard.raw()` is a valid loaded HMODULE and `symbol` is a static nul-terminated ASCII name.
    let proc_addr = unsafe { GetProcAddress(guard.raw(), symbol) };
    let found = proc_addr.is_some();

    let note = if found {
        "Windows Projected File System runtime is installed and `PrjStartVirtualizing` resolved."
            .to_owned()
    } else {
        "ProjectedFSLib.dll loaded, but `PrjStartVirtualizing` export was not found.".to_owned()
    };

    ProjectedFsProbe {
        dll_name: DLL_NAME.to_owned(),
        symbol_name: SYMBOL_NAME.to_owned(),
        dll_loaded: true,
        entry_point_found: found,
        available: found,
        note,
    }
}

/// Runs all read-only I/O diagnostics (`NTFS` volume, filesystem registry, and `ProjFS`).
///
/// # Errors
/// Propagates validation or unexpected Win32 read errors from sub-audits.
pub fn run_full_io_audit(drive_letter: char) -> Result<FullIoAudit, IoBoostError> {
    let ntfs_volume = audit_ntfs_volume(drive_letter)?;
    let registry = audit_filesystem_registry()?;
    let projected_fs = probe_projected_fs();
    Ok(FullIoAudit {
        ntfs_volume,
        registry,
        projected_fs,
    })
}

/// Builds a backup manifest and optionally applies NTFS tuning DWORDs under `HKLM`.
///
/// When `dry_run` is `true`, no registry keys or backup files are modified.
/// When `dry_run` is `false`, the original values are persisted to `backup_path`
/// BEFORE opening the registry key for write access.
///
/// # Errors
/// Returns [`IoBoostError::AccessDenied`] when non-admin attempts to apply changes,
/// or [`IoBoostError::Io`] / [`IoBoostError::Win32`] on failure.
pub fn apply_ntfs_tuning(
    targets: &NtfsTuningTargets,
    backup_path: &Path,
    dry_run: bool,
) -> Result<NtfsTuningResult, IoBoostError> {
    let current = audit_filesystem_registry()?;
    let mut entries = Vec::new();

    if let Some(target) = targets.disable_8dot3_name_creation {
        entries.push(RegistryBackupEntry {
            value_name: "NtfsDisable8dot3NameCreation".to_owned(),
            previous_value: current.ntfs_disable_8dot3_name_creation,
            target_value: target,
        });
    }
    if let Some(target) = targets.disable_last_access_update {
        // Windows 10 1803+ requires bit 31 (0x8000_0000) to persist across reboots;
        // legacy values 0..=3 without bit 31 are overwritten back to 0x8000_0002 at boot.
        let normalized = match target {
            0..=3 => target | NTFS_LAST_ACCESS_WIN10_FLAG,
            0x8000_0000..=0x8000_0003 => target,
            other => {
                return Err(IoBoostError::InvalidArgument(format!(
                    "NtfsDisableLastAccessUpdate must be 0..=3 or 0x80000000..=0x80000003, got 0x{other:X}"
                )));
            }
        };
        entries.push(RegistryBackupEntry {
            value_name: "NtfsDisableLastAccessUpdate".to_owned(),
            previous_value: current.ntfs_disable_last_access_update,
            target_value: normalized,
        });
    }
    if let Some(target) = targets.mft_zone_reservation {
        if !(1..=4).contains(&target) {
            return Err(IoBoostError::InvalidArgument(format!(
                "NtfsMftZoneReservation must be in 1..=4, got {target}"
            )));
        }
        entries.push(RegistryBackupEntry {
            value_name: "NtfsMftZoneReservation".to_owned(),
            previous_value: current.ntfs_mft_zone_reservation,
            target_value: target,
        });
    }

    let manifest = NtfsBackupManifest {
        schema_version: 1,
        registry_path: FILESYSTEM_REG_FULL_PATH.to_owned(),
        entries,
    };

    if dry_run {
        return Ok(NtfsTuningResult {
            dry_run: true,
            applied: false,
            backup_path: backup_path.to_path_buf(),
            manifest,
            note: "Dry-run complete: no registry values were modified. Re-run with `--apply` as Administrator to commit."
                .to_owned(),
        });
    }

    let write_key = match open_hklm_key(FILESYSTEM_REG_SUBKEY, KEY_SET_VALUE) {
        Ok(k) => k,
        Err(ERROR_ACCESS_DENIED) => {
            return Err(IoBoostError::AccessDenied {
                operation: format!("opening {FILESYSTEM_REG_FULL_PATH} for write"),
            });
        }
        Err(other) => return Err(win32_err("RegOpenKeyExW", other)),
    };

    // Persist backup manifest before mutating any registry value.
    manifest.save_to_path(backup_path)?;

    for entry in &manifest.entries {
        set_reg_dword(write_key.raw(), &entry.value_name, entry.target_value)?;
    }

    Ok(NtfsTuningResult {
        dry_run: false,
        applied: true,
        backup_path: backup_path.to_path_buf(),
        manifest,
        note: "Applied NTFS registry tuning; reboot required for all kernel filesystem policies to take effect."
            .to_owned(),
    })
}

/// Restores NTFS registry DWORDs from a JSON manifest previously written by [`apply_ntfs_tuning`].
///
/// # Errors
/// Returns [`IoBoostError::AccessDenied`] when non-admin attempts to restore values,
/// or [`IoBoostError::Io`] / [`IoBoostError::Json`] / [`IoBoostError::Win32`] on failure.
pub fn restore_ntfs_tuning(
    backup_path: &Path,
    dry_run: bool,
) -> Result<NtfsRestoreResult, IoBoostError> {
    let manifest = NtfsBackupManifest::load_from_path(backup_path)?;
    let count = manifest.entries.len();

    if dry_run {
        return Ok(NtfsRestoreResult {
            dry_run: true,
            restored: false,
            backup_path: backup_path.to_path_buf(),
            entries_processed: count,
            note: format!(
                "Dry-run restore: would process {count} value(s) from {}.",
                backup_path.display()
            ),
        });
    }

    let write_key = match open_hklm_key(FILESYSTEM_REG_SUBKEY, KEY_SET_VALUE) {
        Ok(k) => k,
        Err(ERROR_ACCESS_DENIED) => {
            return Err(IoBoostError::AccessDenied {
                operation: format!("restoring {FILESYSTEM_REG_FULL_PATH}"),
            });
        }
        Err(other) => return Err(win32_err("RegOpenKeyExW", other)),
    };

    for entry in &manifest.entries {
        match entry.previous_value {
            Some(prev) => set_reg_dword(write_key.raw(), &entry.value_name, prev)?,
            None => delete_reg_value(write_key.raw(), &entry.value_name)?,
        }
    }

    Ok(NtfsRestoreResult {
        dry_run: false,
        restored: true,
        backup_path: backup_path.to_path_buf(),
        entries_processed: count,
        note: format!(
            "Restored {count} NTFS registry value(s); reboot to restore prior kernel defaults."
        ),
    })
}

/// Constructs the Microsoft `VHDX` `VIRTUAL_STORAGE_TYPE` descriptor.
#[must_use]
pub fn vhdx_storage_type() -> VIRTUAL_STORAGE_TYPE {
    VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    }
}

/// Validates developer `VHDX` parameters, previews optimal `64K` NTFS layout in dry-run,
/// and invokes `CreateVirtualDisk` when `apply` is `true`.
///
/// # Errors
/// Returns [`IoBoostError::InvalidArgument`] for invalid paths or sizes,
/// or [`IoBoostError::Win32`] for non-permission `CreateVirtualDisk` failures.
pub fn inspect_or_create_dev_vhdx(
    path: &Path,
    size_gb: u64,
    apply: bool,
) -> Result<DevVhdxReport, IoBoostError> {
    let ext_ok = path
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("vhdx"));
    if !ext_ok {
        return Err(IoBoostError::InvalidArgument(format!(
            "virtual disk path must end with `.vhdx`, got `{}`",
            path.display()
        )));
    }
    if size_gb == 0 || size_gb > MAX_VHDX_SIZE_GB {
        return Err(IoBoostError::InvalidArgument(format!(
            "size_gb must be between 1 and {MAX_VHDX_SIZE_GB}, got {size_gb}"
        )));
    }

    let size_bytes = size_gb
        .checked_mul(1024 * 1024 * 1024)
        .ok_or_else(|| IoBoostError::InvalidArgument("VHDX byte size overflow".to_owned()))?;
    let storage_type = vhdx_storage_type();
    let already_exists = path.exists();
    let format_hint = format!(
        "Mount-VHD -Path '{}' | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -UseMaximumSize -AssignDriveLetter | Format-Volume -FileSystem NTFS -AllocationUnitSize 65536 -NewFileSystemLabel 'DevTree' -Confirm:$false",
        path.display()
    );

    if !apply {
        let note = if already_exists {
            "Dry-run: target .vhdx already exists; no disk was modified.".to_owned()
        } else {
            "Dry-run: parameters validated (dynamic VHDX, 512B logical / 4KB physical sectors, 64K NTFS recommended). Pass `--apply` to create."
                .to_owned()
        };
        return Ok(DevVhdxReport {
            path: path.to_path_buf(),
            size_gb,
            size_bytes,
            storage_device_id: storage_type.DeviceId,
            logical_sector_bytes: DEV_VHDX_LOGICAL_SECTOR_BYTES,
            physical_sector_bytes: DEV_VHDX_PHYSICAL_SECTOR_BYTES,
            recommended_ntfs_cluster_bytes: RECOMMENDED_DEV_NTFS_CLUSTER_BYTES,
            already_exists,
            created: false,
            access_denied: false,
            recommended_format_hint: format_hint,
            note,
        });
    }

    let mut params = CREATE_VIRTUAL_DISK_PARAMETERS {
        Version: CREATE_VIRTUAL_DISK_VERSION_2,
        ..Default::default()
    };
    params.Anonymous.Version2.MaximumSize = size_bytes;
    params.Anonymous.Version2.BlockSizeInBytes = 0;
    params.Anonymous.Version2.SectorSizeInBytes = DEV_VHDX_LOGICAL_SECTOR_BYTES;
    params.Anonymous.Version2.PhysicalSectorSizeInBytes = DEV_VHDX_PHYSICAL_SECTOR_BYTES;

    let path_w = to_wide_path(path);
    let mut raw_handle = HANDLE::default();

    // SAFETY: `storage_type`, `path_w`, `params`, and `raw_handle` are valid for the duration of `CreateVirtualDisk`.
    let status = unsafe {
        CreateVirtualDisk(
            &storage_type,
            PCWSTR(path_w.as_ptr()),
            VIRTUAL_DISK_ACCESS_NONE,
            PSECURITY_DESCRIPTOR::default(),
            CREATE_VIRTUAL_DISK_FLAG_NONE,
            0,
            &params,
            None,
            &mut raw_handle,
        )
    };

    let _owned_handle = OwnedHandle::from_valid(raw_handle);

    if status == ERROR_SUCCESS {
        return Ok(DevVhdxReport {
            path: path.to_path_buf(),
            size_gb,
            size_bytes,
            storage_device_id: storage_type.DeviceId,
            logical_sector_bytes: DEV_VHDX_LOGICAL_SECTOR_BYTES,
            physical_sector_bytes: DEV_VHDX_PHYSICAL_SECTOR_BYTES,
            recommended_ntfs_cluster_bytes: RECOMMENDED_DEV_NTFS_CLUSTER_BYTES,
            already_exists,
            created: true,
            access_denied: false,
            recommended_format_hint: format_hint,
            note: "Created dynamic VHDX successfully.".to_owned(),
        });
    }

    if status == ERROR_ACCESS_DENIED {
        return Ok(DevVhdxReport {
            path: path.to_path_buf(),
            size_gb,
            size_bytes,
            storage_device_id: storage_type.DeviceId,
            logical_sector_bytes: DEV_VHDX_LOGICAL_SECTOR_BYTES,
            physical_sector_bytes: DEV_VHDX_PHYSICAL_SECTOR_BYTES,
            recommended_ntfs_cluster_bytes: RECOMMENDED_DEV_NTFS_CLUSTER_BYTES,
            already_exists,
            created: false,
            access_denied: true,
            recommended_format_hint: format_hint,
            note: "CreateVirtualDisk returned ERROR_ACCESS_DENIED; run elevated or choose a writable path."
                .to_owned(),
        });
    }

    if status == ERROR_FILE_EXISTS {
        return Ok(DevVhdxReport {
            path: path.to_path_buf(),
            size_gb,
            size_bytes,
            storage_device_id: storage_type.DeviceId,
            logical_sector_bytes: DEV_VHDX_LOGICAL_SECTOR_BYTES,
            physical_sector_bytes: DEV_VHDX_PHYSICAL_SECTOR_BYTES,
            recommended_ntfs_cluster_bytes: RECOMMENDED_DEV_NTFS_CLUSTER_BYTES,
            already_exists: true,
            created: false,
            access_denied: false,
            recommended_format_hint: format_hint,
            note: "Target .vhdx file already exists; refusing to overwrite.".to_owned(),
        });
    }

    Err(win32_err("CreateVirtualDisk", status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntfs_metrics_and_zone_calculations_are_exact() {
        let raw = NTFS_VOLUME_DATA_BUFFER {
            VolumeSerialNumber: i64::from_ne_bytes(0x1234_5678_9ABC_DEF0_u64.to_ne_bytes()),
            NumberSectors: 8_000_000,
            TotalClusters: 1_000_000,
            FreeClusters: 250_000,
            TotalReserved: 0,
            BytesPerSector: 512,
            BytesPerCluster: 4096,
            BytesPerFileRecordSegment: 1024,
            ClustersPerFileRecordSegment: 0,
            MftValidDataLength: 67_108_864,
            MftStartLcn: 786_432,
            Mft2StartLcn: 2,
            MftZoneStart: 786_432,
            MftZoneEnd: 819_200,
        };

        let m = compute_ntfs_metrics(&raw);
        assert_eq!(m.volume_serial, 0x1234_5678_9ABC_DEF0);
        assert_eq!(m.volume_serial_hex, "123456789ABCDEF0");
        assert_eq!(m.total_bytes, 4_096_000_000);
        assert_eq!(m.free_bytes, 1_024_000_000);
        assert_eq!(m.used_basis_points, 7_500);
        assert_eq!(m.mft_zone_clusters, 32_768);
        assert_eq!(m.mft_zone_bytes, 32_768 * 4096);
    }

    #[test]
    fn probe_projected_fs_smoke() {
        let probe = probe_projected_fs();
        assert_eq!(probe.dll_name, "ProjectedFSLib.dll");
        assert_eq!(probe.symbol_name, "PrjStartVirtualizing");
        assert_eq!(probe.available, probe.dll_loaded && probe.entry_point_found);
        assert!(!probe.note.is_empty());
    }

    #[test]
    fn audit_filesystem_registry_smoke() {
        let audit = audit_filesystem_registry().expect("HKLM FileSystem read should succeed");
        assert_eq!(audit.registry_path, FILESYSTEM_REG_FULL_PATH);
        assert!(!audit.notes.is_empty());
    }

    #[test]
    fn audit_ntfs_volume_handles_non_admin_gracefully() {
        let report = audit_ntfs_volume('c').expect("drive letter C should validate");
        assert_eq!(report.drive_letter, 'C');
        assert_eq!(report.volume_path, r"\\.\C:");
        assert!(report.metrics.is_some() || report.note.is_some());
    }

    #[test]
    fn dry_run_tuning_and_manifest_json_roundtrip() {
        let tmp_dir = std::env::temp_dir();
        let backup_path = tmp_dir.join(format!(
            "win-io-boost-test-backup-{}.json",
            std::process::id()
        ));
        let targets = NtfsTuningTargets::default();

        let res = apply_ntfs_tuning(&targets, &backup_path, true)
            .expect("dry-run tuning should succeed without admin");
        assert!(res.dry_run);
        assert!(!res.applied);
        assert_eq!(res.manifest.entries.len(), 3);

        res.manifest
            .save_to_path(&backup_path)
            .expect("manifest save should succeed");
        let reloaded =
            NtfsBackupManifest::load_from_path(&backup_path).expect("manifest load should succeed");
        assert_eq!(reloaded, res.manifest);

        let restore_preview =
            restore_ntfs_tuning(&backup_path, true).expect("dry-run restore should succeed");
        assert!(restore_preview.dry_run);
        assert!(!restore_preview.restored);
        assert_eq!(restore_preview.entries_processed, 3);

        let _ = fs::remove_file(&backup_path);
    }

    #[test]
    fn dev_vhdx_dry_run_validation() {
        let storage = vhdx_storage_type();
        assert_eq!(storage.DeviceId, VIRTUAL_STORAGE_TYPE_DEVICE_VHDX);
        assert_eq!(storage.VendorId, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT);

        let path = std::env::temp_dir().join("win-io-boost-preview.vhdx");
        let report =
            inspect_or_create_dev_vhdx(&path, 32, false).expect("valid dry-run VHDX should pass");
        assert!(!report.created);
        assert!(!report.access_denied);
        assert_eq!(report.size_bytes, 32 * 1024 * 1024 * 1024);
        assert_eq!(report.logical_sector_bytes, 512);
        assert_eq!(report.physical_sector_bytes, 4096);
        assert_eq!(report.recommended_ntfs_cluster_bytes, 65_536);

        let bad_ext = inspect_or_create_dev_vhdx(Path::new("disk.img"), 32, false);
        assert!(bad_ext.is_err());

        let bad_size = inspect_or_create_dev_vhdx(&path, 0, false);
        assert!(bad_size.is_err());
    }
}
