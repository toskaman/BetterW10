#![cfg(windows)]

use std::alloc::{alloc, dealloc, Layout};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::{c_void, OsString};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, OnceLock};
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{
    query_ioring_capabilities, supports_ioring_write, to_wide_null, OwnedHandle, OwnedIoRing,
    WinError,
};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    GetLastError, ERROR_ALREADY_EXISTS, ERROR_BLOCK_TOO_MANY_REFERENCES, ERROR_FILE_NOT_FOUND,
    ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING,
    ERROR_MORE_DATA, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED, ERROR_NO_MORE_FILES,
    ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, FILETIME, GENERIC_READ, GENERIC_WRITE, HANDLE, HMODULE,
    INVALID_HANDLE_VALUE, LUID, WIN32_ERROR,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FileAllocationInfo, FileBasicInfo, FileEndOfFileInfo,
    FileRenameInfo, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW,
    FindNextFileW, GetDiskFreeSpaceW, GetFileAttributesExW, GetFileAttributesW,
    GetFileExInfoStandard, GetFileInformationByHandle, GetVolumeInformationW,
    GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, MoveFileExW, ReadFile,
    SetFileAttributesW, SetFileInformationByHandle, SetFilePointerEx, SetFileTime, WriteFile,
    BY_HANDLE_FILE_INFORMATION, CREATE_ALWAYS, FILE_ALLOCATION_INFO, FILE_ATTRIBUTE_ARCHIVE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY, FILE_BASIC_INFO,
    FILE_BEGIN, FILE_END_OF_FILE_INFO, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_NO_BUFFERING,
    FILE_FLAG_OVERLAPPED, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_WRITE_FLAGS, FILE_WRITE_FLAGS_NONE, FIND_FIRST_EX_LARGE_FETCH,
    INVALID_FILE_ATTRIBUTES, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, IORING_BUFFER_REF,
    IORING_BUFFER_REF_0, IORING_CQE, IORING_HANDLE_REF, IORING_HANDLE_REF_0, IORING_REF_RAW,
    IORING_SQE_FLAGS, IOSQE_FLAGS_NONE, MOVEFILE_REPLACE_EXISTING, OPEN_EXISTING,
    WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAW,
};
use windows::Win32::System::Ioctl::{
    DUPLICATE_EXTENTS_DATA, FILE_ALLOCATED_RANGE_BUFFER, FILE_ZERO_DATA_INFORMATION,
    FSCTL_DUPLICATE_EXTENTS_TO_FILE, FSCTL_QUERY_ALLOCATED_RANGES, FSCTL_SET_SPARSE,
    FSCTL_SET_ZERO_DATA, IOCTL_STORAGE_QUERY_PROPERTY,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    GetLargePageMinimum, VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_LARGE_PAGES, MEM_RELEASE,
    MEM_RESERVE, PAGE_READWRITE,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::SystemServices::{
    FILE_SUPPORTS_BLOCK_REFCOUNTING, FILE_SUPPORTS_SPARSE_FILES,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, INFINITE};
use windows::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, DeviceIoControl, GetQueuedCompletionStatus, OVERLAPPED,
};

pub const TMP_SUFFIX: &str = ".fastcopy.tmp";
pub const SECTOR_ALIGNMENT: usize = 4096;
pub const NO_BUFFERING_THRESHOLD: u64 = 4 * 1024 * 1024;
const LARGE_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const MEDIUM_CHUNK_BYTES: usize = 1024 * 1024;
const HASH_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const SYNC_READ_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const SYNC_WRITE_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const TL_MAX_BUF_BYTES: usize = 32 * 1024 * 1024;
const RAM_STAGING_MIN_BYTES: usize = 256 * 1024 * 1024;
const RAM_STAGING_MAX_BYTES: usize = 4 * 1024 * 1024 * 1024;
const RAM_STAGING_DEFAULT_BYTES: usize = 1024 * 1024 * 1024;
const ACCESS_DELETE: u32 = 0x0001_0000;
const FILE_RENAME_INFO_HEADER_BYTES: usize = 20;

const KEY_READ: usize = 1;
const KEY_WRITE: usize = 2;

const PRESERVED_ATTR_MASK: u32 = FILE_ATTRIBUTE_READONLY.0
    | FILE_ATTRIBUTE_HIDDEN.0
    | FILE_ATTRIBUTE_SYSTEM.0
    | FILE_ATTRIBUTE_ARCHIVE.0
    | FILE_ATTRIBUTE_NORMAL.0
    | FILE_ATTRIBUTE_TEMPORARY.0
    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0;

#[derive(Debug, Error)]
pub enum CopyError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("BLAKE3 mismatch on '{dst}': src={src_hash} != dst={dst_hash}")]
    HashMismatch {
        dst: String,
        src_hash: String,
        dst_hash: String,
    },

    #[error("Invalid path: {0}")]
    InvalidPath(String),

    #[error("Thread pool error: {0}")]
    ThreadPool(String),
}

pub type CopyResult<T> = Result<T, CopyError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageKind {
    Nvme,
    Ssd,
    Hdd,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct StorageProfile {
    pub kind: StorageKind,
    pub incurs_seek_penalty: Option<bool>,
    pub bus_type: u32,
    pub recommended_workers: usize,
    pub recommended_queue_depth: usize,
    pub ioring_available: bool,
}

#[repr(C)]
struct StoragePropertyQueryAbi {
    property_id: u32,
    query_type: u32,
    additional_parameters: [u8; 4],
}

#[repr(C)]
#[derive(Default)]
struct DeviceSeekPenaltyDescriptorAbi {
    version: u32,
    size: u32,
    incurs_seek_penalty: u8,
    _pad: [u8; 3],
}

#[repr(C)]
struct StorageDeviceDescriptorHeaderAbi {
    version: u32,
    size: u32,
    device_type: u8,
    device_type_modifier: u8,
    removable_media: u8,
    command_queueing: u8,
    vendor_id_offset: u32,
    product_id_offset: u32,
    product_revision_offset: u32,
    serial_number_offset: u32,
    bus_type: u32,
    raw_properties_length: u32,
}

const STORAGE_DEVICE_PROPERTY_ID: u32 = 0;
const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY_ID: u32 = 7;
const PROPERTY_STANDARD_QUERY: u32 = 0;
const BUS_TYPE_NVME: u32 = 17;

pub fn detect_storage_profile(path: &Path) -> StorageProfile {
    let ioring_available = query_ioring_capabilities()
        .ok()
        .flatten()
        .is_some_and(|c| c.max_version > 0);
    let logical_cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4);

    let Some(drive_letter) = extract_drive_letter(path) else {
        return StorageProfile {
            kind: StorageKind::Unknown,
            incurs_seek_penalty: None,
            bus_type: 0,
            recommended_workers: logical_cpus.clamp(2, 8),
            recommended_queue_depth: 16,
            ioring_available,
        };
    };

    let vol_path = format!(r"\\.\{drive_letter}:");
    let wide = to_wide_null(&vol_path);
    // SAFETY: `wide` est NUL-terminé; `dwDesiredAccess = 0` permet d'interroger les propriétés sans droits admin.
    let handle_res = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    };

    let Ok(raw_handle) = handle_res else {
        return StorageProfile {
            kind: StorageKind::Unknown,
            incurs_seek_penalty: None,
            bus_type: 0,
            recommended_workers: logical_cpus.clamp(2, 8),
            recommended_queue_depth: 16,
            ioring_available,
        };
    };
    // SAFETY: `raw_handle` vient d'être retourné par `CreateFileW`.
    let Ok(vol_handle) = (unsafe { OwnedHandle::from_raw(raw_handle, "CreateFileW(storage)") })
    else {
        return StorageProfile {
            kind: StorageKind::Unknown,
            incurs_seek_penalty: None,
            bus_type: 0,
            recommended_workers: logical_cpus.clamp(2, 8),
            recommended_queue_depth: 16,
            ioring_available,
        };
    };

    let seek_penalty = query_seek_penalty(&vol_handle);
    let bus_type = query_bus_type(&vol_handle).unwrap_or(0);

    let kind = if bus_type == BUS_TYPE_NVME {
        StorageKind::Nvme
    } else if seek_penalty == Some(true) {
        StorageKind::Hdd
    } else if seek_penalty == Some(false) {
        StorageKind::Ssd
    } else {
        StorageKind::Unknown
    };

    let (recommended_workers, recommended_queue_depth) = match kind {
        StorageKind::Nvme => (logical_cpus.clamp(8, 16), 64),
        StorageKind::Ssd => (logical_cpus.clamp(6, 12), 32),
        StorageKind::Hdd => (logical_cpus.clamp(4, 8), 8),
        StorageKind::Unknown => (logical_cpus.clamp(4, 8), 8),
    };

    StorageProfile {
        kind,
        incurs_seek_penalty: seek_penalty,
        bus_type,
        recommended_workers,
        recommended_queue_depth,
        ioring_available,
    }
}

fn query_seek_penalty(vol: &OwnedHandle) -> Option<bool> {
    let query = StoragePropertyQueryAbi {
        property_id: STORAGE_DEVICE_SEEK_PENALTY_PROPERTY_ID,
        query_type: PROPERTY_STANDARD_QUERY,
        additional_parameters: [0; 4],
    };
    let mut out = DeviceSeekPenaltyDescriptorAbi::default();
    let mut returned: u32 = 0;

    // SAFETY: `query` et `out` respectent les layouts ABI `STORAGE_PROPERTY_QUERY` et `DEVICE_SEEK_PENALTY_DESCRIPTOR`.
    let ok = unsafe {
        DeviceIoControl(
            vol.raw(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&query as *const StoragePropertyQueryAbi).cast::<c_void>()),
            size_of::<StoragePropertyQueryAbi>() as u32,
            Some((&mut out as *mut DeviceSeekPenaltyDescriptorAbi).cast::<c_void>()),
            size_of::<DeviceSeekPenaltyDescriptorAbi>() as u32,
            Some(&mut returned),
            None,
        )
    }
    .is_ok();

    if ok && returned as usize >= size_of::<DeviceSeekPenaltyDescriptorAbi>() - 3 {
        Some(out.incurs_seek_penalty != 0)
    } else {
        None
    }
}

fn query_bus_type(vol: &OwnedHandle) -> Option<u32> {
    let query = StoragePropertyQueryAbi {
        property_id: STORAGE_DEVICE_PROPERTY_ID,
        query_type: PROPERTY_STANDARD_QUERY,
        additional_parameters: [0; 4],
    };
    let mut buf = [0u64; 128];
    let mut returned: u32 = 0;

    // SAFETY: `query` est valide et `buf` est un tampon de 1024 octets suffisamment grand pour `STORAGE_DEVICE_DESCRIPTOR`.
    let ok = unsafe {
        DeviceIoControl(
            vol.raw(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&query as *const StoragePropertyQueryAbi).cast::<c_void>()),
            size_of::<StoragePropertyQueryAbi>() as u32,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            std::mem::size_of_val(&buf) as u32,
            Some(&mut returned),
            None,
        )
    }
    .is_ok();

    if ok && returned as usize >= size_of::<StorageDeviceDescriptorHeaderAbi>() {
        // SAFETY: `buf` est aligné sur 8 octets et initialisé sur au moins `size_of::<StorageDeviceDescriptorHeaderAbi>()`.
        let header = unsafe { &*(buf.as_ptr().cast::<StorageDeviceDescriptorHeaderAbi>()) };
        Some(header.bus_type)
    } else {
        None
    }
}

fn extract_drive_letter(path: &Path) -> Option<char> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let s = abs.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let mut chars = stripped.chars();
    let drive = chars.next()?;
    if drive.is_ascii_alphabetic() && chars.next() == Some(':') {
        Some(drive.to_ascii_uppercase())
    } else {
        None
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct DiskExtentAbi {
    disk_number: u32,
    _pad: u32,
    starting_offset: i64,
    extent_length: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct VolumeDiskExtentsHeaderAbi {
    number_of_disk_extents: u32,
    _pad: u32,
}

const _: () = assert!(size_of::<DiskExtentAbi>() == 24);
const _: () = assert!(size_of::<VolumeDiskExtentsHeaderAbi>() == 8);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskTopology {
    SamePhysicalDisk { shared_disks: Vec<u32> },
    DifferentPhysicalDisks { src_disks: Vec<u32>, dst_disks: Vec<u32> },
    Unknown,
}

impl DiskTopology {
    #[inline]
    pub fn is_same_physical_disk(&self) -> bool {
        // Repli conservateur: traiter Unknown comme même disque pour éviter la contention de têtes inconnues.
        !matches!(self, Self::DifferentPhysicalDisks { .. })
    }
}

/// Résout un chemin quelconque (lettre de lecteur, point de montage, `\\?\Volume{...}\`)
/// vers un chemin périphérique volume ouvrable par `CreateFileW`.
fn resolve_volume_device_path(path: &Path) -> Option<String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let raw = abs.to_string_lossy();

    if let Some(rest) = raw.strip_prefix(r"\\?\Volume{") {
        if let Some(end_brace) = rest.find('}') {
            return Some(format!(r"\\?\Volume{{{}}}", &rest[..end_brace]));
        }
    }

    let mut probe = abs.as_path();
    while !probe.exists() {
        match probe.parent() {
            Some(p) if !p.as_os_str().is_empty() => probe = p,
            _ => break,
        }
    }

    let probe_wide = to_wide_null(probe);
    let mut mount_point = vec![0u16; 512];
    // SAFETY: `probe_wide` est NUL-terminé; `mount_point` est un tampon UTF-16 valide en écriture.
    let got_mount = unsafe { GetVolumePathNameW(PCWSTR(probe_wide.as_ptr()), &mut mount_point) }.is_ok();
    if got_mount {
        let mut vol_guid = vec![0u16; 128];
        // SAFETY: `mount_point` est NUL-terminé par `GetVolumePathNameW`; `vol_guid` est valide en écriture.
        if unsafe { GetVolumeNameForVolumeMountPointW(PCWSTR(mount_point.as_ptr()), &mut vol_guid) }
            .is_ok()
        {
            let len = vol_guid.iter().position(|&c| c == 0).unwrap_or(vol_guid.len());
            let mut guid = String::from_utf16_lossy(&vol_guid[..len]);
            while guid.ends_with('\\') {
                guid.pop();
            }
            if !guid.is_empty() {
                return Some(guid);
            }
        }
    }

    extract_drive_letter(&abs).map(|letter| format!(r"\\.\{letter}:"))
}

/// Interroge les numéros de disques physiques (`DiskNumber`) portant le volume de `path`
/// via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`.
pub fn volume_disk_extents(path: &Path) -> Option<Vec<u32>> {
    let vol_dev = resolve_volume_device_path(path)?;
    let wide = to_wide_null(&vol_dev);

    // SAFETY: `wide` est NUL-terminé; `dwDesiredAccess = 0` interroge les métadonnées volume sans élévation.
    let raw_handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .ok()?;

    // SAFETY: `raw_handle` vient d'être retourné par `CreateFileW`.
    let vol_handle = unsafe { OwnedHandle::from_raw(raw_handle, "CreateFileW(volume_extents)") }.ok()?;

    let mut max_extents: usize = 16;
    for _ in 0..3 {
        let byte_len =
            size_of::<VolumeDiskExtentsHeaderAbi>() + max_extents * size_of::<DiskExtentAbi>();
        let mut buf = vec![0u64; byte_len.div_ceil(size_of::<u64>())];
        let mut returned: u32 = 0;

        // SAFETY: `vol_handle` est valide; `buf` est aligné sur 8 octets et dimensionné pour `buf.len() * 8`.
        let ioctl_res = unsafe {
            DeviceIoControl(
                vol_handle.raw(),
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                None,
                0,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                (buf.len() * size_of::<u64>()) as u32,
                Some(&mut returned),
                None,
            )
        };

        match ioctl_res {
            Ok(()) => {
                if (returned as usize) < size_of::<VolumeDiskExtentsHeaderAbi>() {
                    return None;
                }
                // SAFETY: `buf` est aligné sur 8 octets et initialisé sur `returned` octets.
                let header = unsafe { &*(buf.as_ptr().cast::<VolumeDiskExtentsHeaderAbi>()) };
                let count = header.number_of_disk_extents as usize;
                let needed = size_of::<VolumeDiskExtentsHeaderAbi>()
                    .saturating_add(count.saturating_mul(size_of::<DiskExtentAbi>()));
                if (returned as usize) < needed {
                    return None;
                }

                // SAFETY: `extents_ptr` suit immédiatement l'en-tête 8 octets, aligné sur 8 octets,
                // et `count` éléments `DiskExtentAbi` tiennent dans `returned` octets.
                let extents = unsafe {
                    let extents_ptr = buf
                        .as_ptr()
                        .cast::<u8>()
                        .add(size_of::<VolumeDiskExtentsHeaderAbi>())
                        .cast::<DiskExtentAbi>();
                    std::slice::from_raw_parts(extents_ptr, count)
                };

                let mut disks: Vec<u32> = extents.iter().map(|e| e.disk_number).collect();
                disks.sort_unstable();
                disks.dedup();
                return Some(disks);
            }
            Err(err)
                if WIN32_ERROR::from_error(&err) == Some(ERROR_MORE_DATA)
                    && (returned as usize) >= size_of::<VolumeDiskExtentsHeaderAbi>() =>
            {
                // SAFETY: Sur `ERROR_MORE_DATA`, Windows écrit le `NumberOfDiskExtents` requis dans l'en-tête.
                let header = unsafe { &*(buf.as_ptr().cast::<VolumeDiskExtentsHeaderAbi>()) };
                max_extents = (header.number_of_disk_extents as usize).clamp(max_extents * 2, 4096);
                continue;
            }
            Err(_) => return None,
        }
    }

    None
}

/// Détermine si `src` et `dst` partagent au moins un disque physique sous-jacent.
pub fn detect_disk_topology(src: &Path, dst: &Path) -> DiskTopology {
    match (volume_disk_extents(src), volume_disk_extents(dst)) {
        (Some(src_disks), Some(dst_disks)) if !src_disks.is_empty() && !dst_disks.is_empty() => {
            let shared: Vec<u32> = src_disks
                .iter()
                .copied()
                .filter(|d| dst_disks.contains(d))
                .collect();
            if shared.is_empty() {
                DiskTopology::DifferentPhysicalDisks { src_disks, dst_disks }
            } else {
                DiskTopology::SamePhysicalDisk {
                    shared_disks: shared,
                }
            }
        }
        _ => DiskTopology::Unknown,
    }
}

/// Retourne `true` si `src` et `dst` partagent un disque physique (ou si la topologie est inconnue).
pub fn same_physical_disk(src: &Path, dst: &Path) -> bool {
    detect_disk_topology(src, dst).is_same_physical_disk()
}

pub fn to_extended_path(path: &Path) -> CopyResult<PathBuf> {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return Ok(path.to_path_buf());
    }

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| CopyError::Io {
                path: path.display().to_string(),
                source,
            })?
            .join(path)
    };

    let mut normalized = PathBuf::new();
    for comp in absolute.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(r"\"),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(seg) => normalized.push(seg),
        }
    }

    let s = normalized.to_string_lossy().replace('/', r"\");
    if let Some(unc_tail) = s.strip_prefix(r"\\") {
        Ok(PathBuf::from(format!(r"\\?\UNC\{unc_tail}")))
    } else if s.len() >= 2 && s.as_bytes()[1] == b':' {
        Ok(PathBuf::from(format!(r"\\?\{s}")))
    } else {
        Err(CopyError::InvalidPath(s))
    }
}

pub fn temp_path_for(dst: &Path) -> PathBuf {
    let mut os = dst.as_os_str().to_os_string();
    os.push(TMP_SUFFIX);
    PathBuf::from(os)
}

struct AlignedBuffer {
    ptr: NonNull<u8>,
    len: usize,
    layout: Layout,
}

impl AlignedBuffer {
    fn new(len: usize) -> Self {
        let aligned_len = round_up_usize(len.max(SECTOR_ALIGNMENT), SECTOR_ALIGNMENT);
        let layout = Layout::from_size_align(aligned_len, SECTOR_ALIGNMENT)
            .expect("valid 4 KiB aligned layout");
        // SAFETY: `layout` a une taille non nulle et un alignement puissance de 2 valide.
        let raw = unsafe { alloc(layout) };
        let ptr = NonNull::new(raw).expect("aligned buffer allocation failed");
        Self {
            ptr,
            len: aligned_len,
            layout,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` est valide en lecture sur `self.len` octets pendant la durée de vie de `self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` est détenu exclusivement et valide en écriture sur `self.len` octets.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` a été alloué avec exactement `self.layout`.
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

#[inline]
fn round_up_usize(val: usize, align: usize) -> usize {
    val.div_ceil(align) * align
}

#[inline]
fn round_up_u64(val: u64, align: u64) -> u64 {
    val.div_ceil(align) * align
}

#[repr(C)]
struct IoSlot {
    overlapped: OVERLAPPED,
    slot_id: usize,
    file_offset: u64,
    valid_bytes: usize,
    buf: AlignedBuffer,
}

struct IoSlotPool {
    slots: Vec<*mut IoSlot>,
}

impl IoSlotPool {
    fn new(count: usize, chunk_bytes: usize) -> Self {
        let mut slots = Vec::with_capacity(count);
        for slot_id in 0..count {
            // SAFETY: `OVERLAPPED` est un POD C zéro-initialisable.
            let overlapped: OVERLAPPED = unsafe { zeroed() };
            let boxed = Box::new(IoSlot {
                overlapped,
                slot_id,
                file_offset: 0,
                valid_bytes: 0,
                buf: AlignedBuffer::new(chunk_bytes),
            });
            slots.push(Box::into_raw(boxed));
        }
        Self { slots }
    }

    #[inline]
    fn len(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    fn ptr(&self, idx: usize) -> *mut IoSlot {
        self.slots[idx]
    }
}

impl Drop for IoSlotPool {
    fn drop(&mut self) {
        for &raw in &self.slots {
            // SAFETY: Chaque pointeur provient de `Box::into_raw` et tous les I/O sont drainés avant le Drop.
            let _ = unsafe { Box::from_raw(raw) };
        }
    }
}

fn reset_overlapped(ov: &mut OVERLAPPED, offset: u64) {
    // SAFETY: `OVERLAPPED` est un POD C zéro-initialisable.
    *ov = unsafe { zeroed() };
    ov.Anonymous.Anonymous.Offset = (offset & 0xFFFF_FFFF) as u32;
    ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
}

/// # Safety
/// `slot` doit être un pointeur valide vers un `IoSlot` actuellement inactif.
unsafe fn submit_read(
    src: &OwnedHandle,
    slot: *mut IoSlot,
    offset: u64,
    file_size: u64,
    use_no_buffering: bool,
) -> CopyResult<()> {
    // SAFETY: Le slot est garanti inactif par le prérequis de la fonction.
    let s = unsafe { &mut *slot };
    let remaining = (file_size - offset) as usize;
    let logical_len = remaining.min(s.buf.len());
    let req_len = if use_no_buffering {
        round_up_usize(logical_len, SECTOR_ALIGNMENT).min(s.buf.len())
    } else {
        logical_len
    };

    s.file_offset = offset;
    s.valid_bytes = logical_len;
    reset_overlapped(&mut s.overlapped, offset);

    let ov_ptr: *mut OVERLAPPED = &mut s.overlapped;
    let slice = &mut s.buf.as_mut_slice()[..req_len];

    // SAFETY: `slice` et `ov_ptr` résident dans un `IoSlot` à adresse fixe jusqu'à complétion IOCP.
    let res = unsafe { ReadFile(src.raw(), Some(slice), None, Some(ov_ptr)) };
    match res {
        Ok(()) => Ok(()),
        Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_IO_PENDING) => Ok(()),
        Err(err) => Err(WinError::from_windows("ReadFile(OVERLAPPED)", err).into()),
    }
}

/// # Safety
/// `slot` doit être un pointeur valide vers un `IoSlot` actuellement inactif.
unsafe fn submit_write(
    dst: &OwnedHandle,
    slot: *mut IoSlot,
    valid_bytes: usize,
    use_no_buffering: bool,
) -> CopyResult<()> {
    // SAFETY: Le slot est garanti inactif par le prérequis de la fonction.
    let s = unsafe { &mut *slot };
    let write_len = if use_no_buffering {
        let padded = round_up_usize(valid_bytes, SECTOR_ALIGNMENT);
        s.buf.as_mut_slice()[valid_bytes..padded].fill(0);
        padded
    } else {
        valid_bytes
    };

    s.valid_bytes = valid_bytes;
    reset_overlapped(&mut s.overlapped, s.file_offset);

    let ov_ptr: *mut OVERLAPPED = &mut s.overlapped;
    let slice = &s.buf.as_slice()[..write_len];

    // SAFETY: `slice` et `ov_ptr` résident dans `IoSlot` à adresse stable jusqu'au paquet IOCP.
    let res = unsafe { WriteFile(dst.raw(), Some(slice), None, Some(ov_ptr)) };
    match res {
        Ok(()) => Ok(()),
        Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_IO_PENDING) => Ok(()),
        Err(err) => Err(WinError::from_windows("WriteFile(OVERLAPPED)", err).into()),
    }
}

fn cancel_and_drain(
    src: &OwnedHandle,
    dst: &OwnedHandle,
    iocp: &OwnedHandle,
    mut in_flight: usize,
) {
    if in_flight == 0 {
        return;
    }
    // SAFETY: Annule tous les I/O en attente sur les deux handles avant libération des tampons.
    let _ = unsafe { CancelIoEx(src.raw(), None) };
    // SAFETY: Idem pour le handle destination.
    let _ = unsafe { CancelIoEx(dst.raw(), None) };

    while in_flight > 0 {
        let mut transferred: u32 = 0;
        let mut key: usize = 0;
        let mut ov_ptr: *mut OVERLAPPED = ptr::null_mut();
        // SAFETY: `iocp` est un port de complétion valide.
        let _ = unsafe {
            GetQueuedCompletionStatus(
                iocp.raw(),
                &mut transferred,
                &mut key,
                &mut ov_ptr,
                5_000,
            )
        };
        if ov_ptr.is_null() {
            break;
        }
        in_flight -= 1;
    }
}

fn set_end_of_file(handle: &OwnedHandle, size: u64) -> CopyResult<()> {
    let info = FILE_END_OF_FILE_INFO {
        EndOfFile: i64::try_from(size).unwrap_or(i64::MAX),
    };
    // SAFETY: `info` a le layout exact `FILE_END_OF_FILE_INFO` pour `FileEndOfFileInfo`.
    unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileEndOfFileInfo,
            (&info as *const FILE_END_OF_FILE_INFO).cast::<c_void>(),
            size_of::<FILE_END_OF_FILE_INFO>() as u32,
        )
    }
    .map_err(|e| WinError::from_windows("SetFileInformationByHandle(FileEndOfFileInfo)", e))?;
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CopyConfig {
    pub verify_blake3: bool,
    pub workers: Option<usize>,
    pub queue_depth: Option<usize>,
    pub sync: bool,
    pub verify_sync_hash: bool,
    pub mtime_tolerance_100ns: u64,
    pub use_ioring: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CopyOptions {
    pub base: CopyConfig,
    pub sparse: bool,
    pub clone_refs: bool,
}

impl From<CopyConfig> for CopyOptions {
    fn from(base: CopyConfig) -> Self {
        Self {
            base,
            sparse: false,
            clone_refs: false,
        }
    }
}

impl From<&CopyConfig> for CopyOptions {
    fn from(base: &CopyConfig) -> Self {
        Self {
            base: base.clone(),
            sparse: false,
            clone_refs: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopyReport {
    pub engine: String,
    pub storage_profile: StorageProfile,
    pub workers_used: usize,
    pub queue_depth_used: usize,
    pub files_copied: u64,
    #[serde(default)]
    pub files_skipped: u64,
    pub bytes_copied: u64,
    pub no_buffering_files: u64,
    pub verified_blake3: bool,
    #[serde(default)]
    pub same_physical_disk: bool,
    #[serde(default)]
    pub large_pages_used: bool,
    #[serde(default)]
    pub ioring_used: bool,
    #[serde(default)]
    pub sparse_files_copied: u64,
    #[serde(default)]
    pub sparse_holes_skipped_bytes: u64,
    #[serde(default)]
    pub refs_cloned_files: u64,
    #[serde(default)]
    pub refs_cloned_bytes: u64,
    pub elapsed_ms: f64,
    pub throughput_mib_s: f64,
    pub files_per_sec: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupReport {
    pub root: String,
    pub removed_files: u64,
    pub reclaimed_bytes: u64,
}

#[derive(Clone, Copy)]
struct SourceFileMeta {
    size: u64,
    attrs: u32,
    creation: FILETIME,
    access: FILETIME,
    write: FILETIME,
}

struct WorkEntry {
    src: PathBuf,
    dst: PathBuf,
    meta: SourceFileMeta,
}

struct CachedIocpPool {
    pool: IoSlotPool,
    slots: usize,
    chunk_bytes: usize,
}

thread_local! {
    static SCRATCH_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static IOCP_POOL: RefCell<Option<CachedIocpPool>> = const { RefCell::new(None) };
}

fn try_enable_lock_memory_privilege() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        let mut raw_token = HANDLE::default();
        // SAFETY: `GetCurrentProcess` retourne un pseudo-handle valide; `raw_token` reçoit le jeton ouvert.
        let opened = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut raw_token,
            )
        };
        if opened.is_err() {
            return false;
        }
        // SAFETY: `raw_token` vient d'être retourné par `OpenProcessToken`.
        let Ok(token) = (unsafe { OwnedHandle::from_raw(raw_token, "OpenProcessToken") }) else {
            return false;
        };

        let priv_name = to_wide_null("SeLockMemoryPrivilege");
        let mut luid = LUID::default();
        // SAFETY: `priv_name` est NUL-terminé; `luid` est un pointeur de sortie valide.
        if unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(priv_name.as_ptr()), &mut luid) }
            .is_err()
        {
            return false;
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        // SAFETY: `token` est valide avec `TOKEN_ADJUST_PRIVILEGES`; `tp` est initialisé pour 1 privilège.
        if unsafe { AdjustTokenPrivileges(token.raw(), false, Some(&tp), 0, None, None) }.is_err()
        {
            return false;
        }

        // `AdjustTokenPrivileges` peut retourner Ok même avec `ERROR_NOT_ALL_ASSIGNED`; vérifier `GetLastError`.
        // SAFETY: `GetLastError` lit le code d'erreur du thread appelant.
        unsafe { GetLastError() == ERROR_SUCCESS }
    })
}

pub(crate) struct StagingSlab {
    ptr: NonNull<u8>,
    capacity: usize,
    used: usize,
    large_pages: bool,
}

// SAFETY: `StagingSlab` possède exclusivement sa région `VirtualAlloc` et n'expose que `&[u8]` en parallèle.
unsafe impl Send for StagingSlab {}
// SAFETY: L'accès concurrent depuis les workers Rayon se fait uniquement en lecture partagée (`&[u8]`).
unsafe impl Sync for StagingSlab {}

impl StagingSlab {
    pub(crate) fn allocate(requested_bytes: usize) -> CopyResult<Self> {
        let clamped = requested_bytes.clamp(SECTOR_ALIGNMENT, RAM_STAGING_MAX_BYTES);

        // Tente `MEM_LARGE_PAGES` uniquement si le privilège est actif et la taille >= page large minimum.
        if try_enable_lock_memory_privilege() {
            // SAFETY: `GetLargePageMinimum` est une requête Win32 pure sans précondition.
            let lp_min = unsafe { GetLargePageMinimum() };
            if lp_min > 0 && clamped >= lp_min {
                let lp_size = round_up_usize(clamped, lp_min);
                // SAFETY: `lp_size` est un multiple non nul de `GetLargePageMinimum()`.
                let raw = unsafe {
                    VirtualAlloc(
                        None,
                        lp_size,
                        MEM_COMMIT | MEM_RESERVE | MEM_LARGE_PAGES,
                        PAGE_READWRITE,
                    )
                };
                if let Some(ptr) = NonNull::new(raw.cast::<u8>()) {
                    return Ok(Self {
                        ptr,
                        capacity: lp_size,
                        used: 0,
                        large_pages: true,
                    });
                }
            }
        }

        // Repli transparent vers `VirtualAlloc` standard 4 KiB.
        let std_size = round_up_usize(clamped, SECTOR_ALIGNMENT);
        // SAFETY: `std_size` est non nul et aligné; `MEM_COMMIT | MEM_RESERVE` alloue des pages RW privées.
        let raw = unsafe { VirtualAlloc(None, std_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        let ptr = NonNull::new(raw.cast::<u8>()).ok_or_else(|| CopyError::Io {
            path: "<StagingSlab>".to_owned(),
            source: std::io::Error::last_os_error(),
        })?;

        Ok(Self {
            ptr,
            capacity: std_size,
            used: 0,
            large_pages: false,
        })
    }

    #[inline]
    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn remaining(&self) -> usize {
        self.capacity.saturating_sub(self.used)
    }

    #[inline]
    pub(crate) fn used_large_pages(&self) -> bool {
        self.large_pages
    }

    #[inline]
    pub(crate) fn reset(&mut self) {
        self.used = 0;
    }

    /// Réserve une tranche alignée 4 KiB dans le slab pour un fichier mis en cache RAM.
    pub(crate) fn alloc_slice_mut(&mut self, len: usize) -> Option<(usize, &mut [u8])> {
        let aligned_start = round_up_usize(self.used, SECTOR_ALIGNMENT);
        let end = aligned_start.checked_add(len)?;
        if end > self.capacity {
            return None;
        }
        self.used = end;
        // SAFETY: `[aligned_start..end]` est strictement inclus dans `[0..self.capacity]` et `&mut self` garantit l'exclusivité.
        let slice =
            unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr().add(aligned_start), len) };
        Some((aligned_start, slice))
    }

    #[inline]
    pub(crate) fn slice(&self, offset: usize, len: usize) -> &[u8] {
        debug_assert!(offset.saturating_add(len) <= self.capacity);
        // SAFETY: L'appelant passe `(offset, len)` produit par `alloc_slice_mut`, dans `[0..self.capacity]`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().add(offset), len) }
    }
}

impl Drop for StagingSlab {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` a été alloué par `VirtualAlloc` avec `MEM_RESERVE`; `dwSize = 0` est requis pour `MEM_RELEASE`.
        let _ = unsafe { VirtualFree(self.ptr.as_ptr().cast::<c_void>(), 0, MEM_RELEASE) };
    }
}

pub(crate) struct StagedWaveItem<M> {
    pub meta: M,
    pub offset: usize,
    pub len: usize,
}

struct FilledWave<M> {
    slab: StagingSlab,
    items: Vec<StagedWaveItem<M>>,
}

/// Exécute un pipeline double-buffering en vagues lorsque `src_disk != dst_disk`:
/// le lecteur remplit la vague N+1 pendant que le pool écrivain vide la vague N.
/// Retourne `Ok(used_large_pages)`.
pub(crate) fn run_cross_disk_double_buffered_waves<M, FSize, FRead, FWrite, FBig>(
    items: Vec<M>,
    total_ram_budget: usize,
    writer_pool: &rayon::ThreadPool,
    item_size: FSize,
    read_into_slice: FRead,
    write_from_slice: FWrite,
    oversized_fallback: FBig,
) -> CopyResult<bool>
where
    M: Send + Sync,
    FSize: Fn(&M) -> u64 + Send + Sync,
    FRead: Fn(&M, &mut [u8]) -> CopyResult<usize> + Send + Sync,
    FWrite: Fn(&M, &[u8]) -> CopyResult<()> + Sync,
    FBig: Fn(&M) -> CopyResult<()> + Send + Sync,
{
    if items.is_empty() {
        return Ok(false);
    }

    let total_payload: u64 = items.iter().map(&item_size).sum();
    let half_budget = (total_ram_budget / 2).clamp(SECTOR_ALIGNMENT, RAM_STAGING_MAX_BYTES / 2);
    // Prévoir la marge d'alignement 4 KiB par fichier afin que les petits lots tiennent en une seule vague.
    let align_overhead = items.len().saturating_mul(SECTOR_ALIGNMENT);
    let desired = usize::try_from(total_payload)
        .unwrap_or(half_budget)
        .saturating_add(align_overhead)
        .clamp(SECTOR_ALIGNMENT, half_budget);

    let slab_a = StagingSlab::allocate(desired)?;
    let slab_b = StagingSlab::allocate(desired)?;
    let used_large_pages = slab_a.used_large_pages() || slab_b.used_large_pages();
    let slab_cap = slab_a.capacity();

    let (free_tx, free_rx) = mpsc::sync_channel::<StagingSlab>(2);
    let (ready_tx, ready_rx) = mpsc::sync_channel::<FilledWave<M>>(2);
    free_tx.send(slab_a).expect("channel capacity is 2");
    free_tx.send(slab_b).expect("channel capacity is 2");

    let abort = AtomicBool::new(false);

    std::thread::scope(|scope| {
        let abort_ref = &abort;
        let reader_handle = scope.spawn(move || -> CopyResult<()> {
            let mut active_slab: Option<StagingSlab> = None;
            let mut batch: Vec<StagedWaveItem<M>> = Vec::with_capacity(256);

            for meta in items {
                if abort_ref.load(Ordering::Acquire) {
                    break;
                }

                let sz = item_size(&meta);
                if sz as usize > slab_cap {
                    // Vide la vague courante avant de streamer directement un fichier dépassant la capacité du slab.
                    if !batch.is_empty() {
                        if let Some(slab) = active_slab.take() {
                            let send_items = std::mem::take(&mut batch);
                            if ready_tx.send(FilledWave { slab, items: send_items }).is_err() {
                                return Ok(());
                            }
                        }
                    }
                    if let Err(err) = oversized_fallback(&meta) {
                        abort_ref.store(true, Ordering::Release);
                        return Err(err);
                    }
                    continue;
                }

                let needed = sz as usize;
                let need_new_slab = match active_slab.as_ref() {
                    None => true,
                    Some(s) => {
                        round_up_usize(s.used, SECTOR_ALIGNMENT).saturating_add(needed)
                            > s.capacity()
                    }
                };

                if need_new_slab {
                    if let Some(slab) = active_slab.take() {
                        if !batch.is_empty() {
                            let send_items = std::mem::take(&mut batch);
                            if ready_tx.send(FilledWave { slab, items: send_items }).is_err() {
                                return Ok(());
                            }
                        } else {
                            let mut reused = slab;
                            reused.reset();
                            active_slab = Some(reused);
                        }
                    }
                    if active_slab.is_none() {
                        let Ok(mut next_slab) = free_rx.recv() else {
                            return Ok(());
                        };
                        next_slab.reset();
                        active_slab = Some(next_slab);
                    }
                }

                let slab = active_slab.as_mut().expect("active slab initialized");
                let (offset, dst_slice) = slab
                    .alloc_slice_mut(needed)
                    .expect("slab capacity verified above");
                match read_into_slice(&meta, dst_slice) {
                    Ok(actual) => batch.push(StagedWaveItem {
                        meta,
                        offset,
                        len: actual,
                    }),
                    Err(err) => {
                        abort_ref.store(true, Ordering::Release);
                        return Err(err);
                    }
                }
            }

            if let Some(slab) = active_slab.take() {
                if !batch.is_empty() {
                    let _ = ready_tx.send(FilledWave { slab, items: batch });
                }
            }
            drop(ready_tx);
            Ok(())
        });

        let mut writer_err: Option<CopyError> = None;
        while let Ok(wave) = ready_rx.recv() {
            if abort.load(Ordering::Acquire) {
                let _ = free_tx.send(wave.slab);
                break;
            }

            let slab_ref = &wave.slab;
            let res: CopyResult<()> = writer_pool.install(|| {
                wave.items.par_iter().try_for_each(|entry| {
                    if abort.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    let bytes = slab_ref.slice(entry.offset, entry.len);
                    write_from_slice(&entry.meta, bytes)
                })
            });

            if let Err(err) = res {
                abort.store(true, Ordering::Release);
                writer_err = Some(err);
                break;
            }

            // Rend le slab au lecteur (ignorer si le lecteur a déjà terminé).
            let _ = free_tx.send(wave.slab);
        }
        drop(ready_rx);
        drop(free_tx);

        let reader_res = reader_handle
            .join()
            .unwrap_or_else(|_| Err(CopyError::ThreadPool("reader thread panicked".to_owned())));

        if let Some(err) = writer_err {
            return Err(err);
        }
        reader_res?;
        Ok(used_large_pages)
    })
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SyncCheckOptions {
    /// Lorsque `true`, vérifie aussi l'empreinte BLAKE3 si taille et mtime correspondent.
    pub verify_blake3: bool,
    /// Tolérance sur le delta `FILETIME` (en tranches de 100 ns; 0 pour NTFS strict).
    pub mtime_tolerance_100ns: u64,
}

#[inline]
fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[inline]
fn file_size_from_attr(attr: &WIN32_FILE_ATTRIBUTE_DATA) -> u64 {
    ((attr.nFileSizeHigh as u64) << 32) | (attr.nFileSizeLow as u64)
}

fn query_file_attributes_ex(ext_path: &Path) -> CopyResult<Option<WIN32_FILE_ATTRIBUTE_DATA>> {
    let wide = to_wide_null(ext_path);
    // SAFETY: `WIN32_FILE_ATTRIBUTE_DATA` est un POD C zéro-initialisable.
    let mut data: WIN32_FILE_ATTRIBUTE_DATA = unsafe { zeroed() };

    // SAFETY: `wide` est NUL-terminé; `data` correspond à `GetFileExInfoStandard`.
    let res = unsafe {
        GetFileAttributesExW(
            PCWSTR(wide.as_ptr()),
            GetFileExInfoStandard,
            (&mut data as *mut WIN32_FILE_ATTRIBUTE_DATA).cast::<c_void>(),
        )
    };

    match res {
        Ok(()) => Ok(Some(data)),
        Err(err) => {
            if matches!(
                WIN32_ERROR::from_error(&err),
                Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
            ) {
                Ok(None)
            } else {
                Err(CopyError::Io {
                    path: ext_path.display().to_string(),
                    source: std::io::Error::from_raw_os_error(err.code().0),
                })
            }
        }
    }
}

/// Vérification sync rapide lorsque les métadonnées source proviennent déjà de `FindFirstFileExW`.
pub fn should_skip_sync_with_src_meta(
    src_ext: &Path,
    dst_ext: &Path,
    src_size: u64,
    src_last_write: FILETIME,
    opts: SyncCheckOptions,
) -> CopyResult<bool> {
    let Some(dst_attr) = query_file_attributes_ex(dst_ext)? else {
        return Ok(false);
    };

    if (dst_attr.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        return Ok(false);
    }

    if file_size_from_attr(&dst_attr) != src_size {
        return Ok(false);
    }

    let src_ticks = filetime_to_u64(src_last_write);
    let dst_ticks = filetime_to_u64(dst_attr.ftLastWriteTime);
    if src_ticks.abs_diff(dst_ticks) > opts.mtime_tolerance_100ns {
        return Ok(false);
    }

    if opts.verify_blake3 {
        let src_hash = hash_file_blake3(src_ext)?;
        let dst_hash = hash_file_blake3(dst_ext)?;
        return Ok(src_hash == dst_hash);
    }

    Ok(true)
}

/// Vérification complète `--sync`: compare taille, timestamp `FILETIME` et digest BLAKE3 optionnel.
pub fn should_skip_sync(src: &Path, dst: &Path, opts: SyncCheckOptions) -> CopyResult<bool> {
    let src_ext = to_extended_path(src)?;
    let dst_ext = to_extended_path(dst)?;

    let Some(src_attr) = query_file_attributes_ex(&src_ext)? else {
        return Ok(false);
    };
    if (src_attr.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        return Ok(false);
    }

    should_skip_sync_with_src_meta(
        &src_ext,
        &dst_ext,
        file_size_from_attr(&src_attr),
        src_attr.ftLastWriteTime,
        opts,
    )
}

type BuildIoRingReadFileFn = unsafe extern "system" fn(
    *mut c_void,
    IORING_HANDLE_REF,
    IORING_BUFFER_REF,
    u32,
    u64,
    usize,
    IORING_SQE_FLAGS,
) -> i32;
type BuildIoRingWriteFileFn = unsafe extern "system" fn(
    *mut c_void,
    IORING_HANDLE_REF,
    IORING_BUFFER_REF,
    u32,
    u64,
    FILE_WRITE_FLAGS,
    usize,
    IORING_SQE_FLAGS,
) -> i32;
type SubmitIoRingFn = unsafe extern "system" fn(*mut c_void, u32, u32, *mut u32) -> i32;
type PopIoRingCompletionFn = unsafe extern "system" fn(*mut c_void, *mut IORING_CQE) -> i32;

struct IoRingBatchOps {
    build_read: BuildIoRingReadFileFn,
    build_write: BuildIoRingWriteFileFn,
    submit: SubmitIoRingFn,
    pop_completion: PopIoRingCompletionFn,
}

fn find_proc_in_kernel_dlls(symbol_nul: &[u8]) -> Option<unsafe extern "system" fn() -> isize> {
    for dll in ["kernelbase.dll", "kernel32.dll"] {
        let wide = to_wide_null(dll);
        // SAFETY: `wide` est UTF-16 NUL-terminé; `GetModuleHandleW` retourne un module déjà chargé.
        if let Ok(module) = unsafe { GetModuleHandleW(PCWSTR(wide.as_ptr())) } {
            if !module.is_invalid() && module != HMODULE::default() {
                // SAFETY: `module` est un HMODULE chargé valide et `symbol_nul` est NUL-terminé.
                if let Some(proc_ptr) = unsafe { GetProcAddress(module, PCSTR(symbol_nul.as_ptr())) }
                {
                    return Some(proc_ptr);
                }
            }
        }
    }
    None
}

impl IoRingBatchOps {
    fn load() -> Option<&'static Self> {
        static OPS: OnceLock<Option<IoRingBatchOps>> = OnceLock::new();
        OPS.get_or_init(|| {
            if !supports_ioring_write() {
                return None;
            }
            let r_ptr = find_proc_in_kernel_dlls(b"BuildIoRingReadFile\0")?;
            let w_ptr = find_proc_in_kernel_dlls(b"BuildIoRingWriteFile\0")?;
            let s_ptr = find_proc_in_kernel_dlls(b"SubmitIoRing\0")?;
            let p_ptr = find_proc_in_kernel_dlls(b"PopIoRingCompletion\0")?;

            // SAFETY: Les 4 pointeurs proviennent de `GetProcAddress` sur `kernelbase.dll`/`kernel32.dll`
            // avec les signatures ABI exactes de `ioringapi.h`.
            unsafe {
                Some(Self {
                    build_read: std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        BuildIoRingReadFileFn,
                    >(r_ptr),
                    build_write: std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        BuildIoRingWriteFileFn,
                    >(w_ptr),
                    submit: std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        SubmitIoRingFn,
                    >(s_ptr),
                    pop_completion: std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        PopIoRingCompletionFn,
                    >(p_ptr),
                })
            }
        })
        .as_ref()
    }
}

#[inline]
fn ioring_available_for_write() -> bool {
    IoRingBatchOps::load().is_some()
}

struct FindHandleGuard(HANDLE);

impl Drop for FindHandleGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` est un handle de recherche valide retourné par `FindFirstFileExW`.
        let _ = unsafe { FindClose(self.0) };
    }
}

fn query_ram_staging_budget() -> usize {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `status.dwLength` vaut `size_of::<MEMORYSTATUSEX>()` avant l'appel Win32.
    if unsafe { GlobalMemoryStatusEx(&mut status) }.is_ok() && status.ullAvailPhys > 0 {
        let target = (status.ullAvailPhys / 100).saturating_mul(65);
        let budget = usize::try_from(target).unwrap_or(RAM_STAGING_MAX_BYTES);
        return budget.clamp(RAM_STAGING_MIN_BYTES, RAM_STAGING_MAX_BYTES);
    }
    RAM_STAGING_DEFAULT_BYTES
}

#[inline]
fn filetime_to_i64(ft: FILETIME) -> i64 {
    (((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)) as i64
}

fn probe_handle_meta(handle: &OwnedHandle) -> CopyResult<SourceFileMeta> {
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` est un POD C zéro-initialisable.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: `handle.raw()` et `&mut info` sont valides.
    unsafe { GetFileInformationByHandle(handle.raw(), &mut info) }
        .map_err(|e| WinError::from_windows("GetFileInformationByHandle", e))?;
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    Ok(SourceFileMeta {
        size,
        attrs: info.dwFileAttributes,
        creation: info.ftCreationTime,
        access: info.ftLastAccessTime,
        write: info.ftLastWriteTime,
    })
}

fn ensure_dir_fast(dir: &Path) -> CopyResult<()> {
    let wide = to_wide_null(dir);
    // SAFETY: `wide` est une chaîne UTF-16 NUL-terminée valide.
    match unsafe { CreateDirectoryW(PCWSTR(wide.as_ptr()), None) } {
        Ok(()) => Ok(()),
        Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_ALREADY_EXISTS) => Ok(()),
        Err(_) => fs::create_dir_all(dir).map_err(|source| CopyError::Io {
            path: dir.display().to_string(),
            source,
        }),
    }
}

fn open_tmp_handle(tmp_wide: &[u16], flags: FILE_FLAGS_AND_ATTRIBUTES) -> CopyResult<OwnedHandle> {
    // SAFETY: `tmp_wide` est NUL-terminé; `GENERIC_WRITE | ACCESS_DELETE` autorise écriture et `FileRenameInfo` sur le même handle.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(tmp_wide.as_ptr()),
            GENERIC_WRITE.0 | ACCESS_DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            CREATE_ALWAYS,
            flags,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(tmp)", e))?;
    // SAFETY: `raw` est un handle valide retourné par `CreateFileW`.
    Ok(unsafe { OwnedHandle::from_raw(raw, "CreateFileW(tmp)")? })
}

fn read_exact_sync(handle: &OwnedHandle, dst: &mut [u8]) -> CopyResult<usize> {
    let mut offset = 0usize;
    while offset < dst.len() {
        let end = (offset + SYNC_READ_CHUNK_BYTES).min(dst.len());
        let mut read_now: u32 = 0;
        // SAFETY: `handle.raw()` est un handle synchrone valide et `&mut dst[offset..end]` est initialisé.
        unsafe { ReadFile(handle.raw(), Some(&mut dst[offset..end]), Some(&mut read_now), None) }
            .map_err(|e| WinError::from_windows("ReadFile(sync)", e))?;
        if read_now == 0 {
            break;
        }
        offset += read_now as usize;
    }
    Ok(offset)
}

fn write_all_sync(handle: &OwnedHandle, src: &[u8]) -> CopyResult<()> {
    let mut offset = 0usize;
    while offset < src.len() {
        let end = (offset + SYNC_WRITE_CHUNK_BYTES).min(src.len());
        let mut written: u32 = 0;
        // SAFETY: `handle.raw()` est un handle synchrone ouvert en écriture et `&src[offset..end]` est valide.
        unsafe { WriteFile(handle.raw(), Some(&src[offset..end]), Some(&mut written), None) }
            .map_err(|e| WinError::from_windows("WriteFile(sync)", e))?;
        if written == 0 {
            return Err(CopyError::Io {
                path: "<write_sync>".to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "WriteFile returned 0 bytes written",
                ),
            });
        }
        offset += written as usize;
    }
    Ok(())
}

fn try_rename_handle(handle: &OwnedHandle, dst_ext: &Path) -> bool {
    let Some(file_name) = dst_ext.file_name() else {
        return false;
    };
    let name_wide: Vec<u16> = file_name.encode_wide().collect();
    if name_wide.is_empty()
        || name_wide
            .iter()
            .any(|&c| c == b'\\' as u16 || c == b'/' as u16 || c == b':' as u16)
    {
        return false;
    }

    let name_bytes = name_wide.len() * 2;
    let total_bytes = FILE_RENAME_INFO_HEADER_BYTES + name_bytes + 2;
    let mut words = vec![0u64; total_bytes.div_ceil(8)];

    // SAFETY: `words` est aligné sur 8 octets et contient `words.len() * 8 >= total_bytes` octets initialisés à 0.
    let raw = unsafe {
        std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 8)
    };
    // ABI Win32 x64 de `FILE_RENAME_INFO`:
    // offset 0: ReplaceIfExists = 1 (BOOLEAN), offset 8: RootDirectory = NULL (0),
    // offset 16: FileNameLength (u32 en octets sans NUL), offset 20: FileName (UTF-16LE + NUL).
    raw[0] = 1;
    raw[16..20].copy_from_slice(&(name_bytes as u32).to_ne_bytes());
    let mut dst_pos = FILE_RENAME_INFO_HEADER_BYTES;
    for unit in name_wide {
        raw[dst_pos..dst_pos + 2].copy_from_slice(&unit.to_ne_bytes());
        dst_pos += 2;
    }

    // SAFETY: Le tampon suit le layout ABI exact de `FILE_RENAME_INFO` avec `total_bytes` octets valides.
    unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileRenameInfo,
            words.as_ptr().cast::<c_void>(),
            total_bytes as u32,
        )
    }
    .is_ok()
}

fn set_basic_info(handle: &OwnedHandle, meta: &SourceFileMeta, preserved_attrs: u32) -> bool {
    let info = FILE_BASIC_INFO {
        CreationTime: filetime_to_i64(meta.creation),
        LastAccessTime: filetime_to_i64(meta.access),
        LastWriteTime: filetime_to_i64(meta.write),
        ChangeTime: 0,
        FileAttributes: preserved_attrs,
    };
    // SAFETY: `info` a le layout exact `FILE_BASIC_INFO` pour `FileBasicInfo`.
    unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileBasicInfo,
            (&info as *const FILE_BASIC_INFO).cast::<c_void>(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .is_ok()
}

fn commit_tmp_to_dst(
    tmp_handle: OwnedHandle,
    tmp_ext: &Path,
    tmp_wide: &[u16],
    dst_ext: &Path,
    dst_wide: &[u16],
    meta: &SourceFileMeta,
) -> CopyResult<()> {
    let preserved = if meta.attrs != INVALID_FILE_ATTRIBUTES {
        meta.attrs & PRESERVED_ATTR_MASK
    } else {
        0
    };

    if try_rename_handle(&tmp_handle, dst_ext) {
        if !set_basic_info(&tmp_handle, meta, preserved) {
            // SAFETY: `tmp_handle` reste ouvert avec droit d'écriture après `FileRenameInfo`.
            let _ = unsafe {
                SetFileTime(
                    tmp_handle.raw(),
                    Some(&meta.creation),
                    Some(&meta.access),
                    Some(&meta.write),
                )
            };
            drop(tmp_handle);
            if preserved != 0 {
                // SAFETY: `dst_wide` est NUL-terminé et valide.
                let _ = unsafe {
                    SetFileAttributesW(
                        PCWSTR(dst_wide.as_ptr()),
                        FILE_FLAGS_AND_ATTRIBUTES(preserved),
                    )
                };
            }
        }
        return Ok(());
    }

    // Fallback: cible existante READONLY ou système de fichiers sans `FileRenameInfo` in-handle.
    // SAFETY: Préserve les timestamps avant fermeture et renommage `MoveFileExW`.
    let _ = unsafe {
        SetFileTime(
            tmp_handle.raw(),
            Some(&meta.creation),
            Some(&meta.access),
            Some(&meta.write),
        )
    };
    drop(tmp_handle);

    // SAFETY: `dst_wide` est une chaîne UTF-16 NUL-terminée valide.
    let existing_dst_attrs = unsafe { GetFileAttributesW(PCWSTR(dst_wide.as_ptr())) };
    if existing_dst_attrs != INVALID_FILE_ATTRIBUTES
        && (existing_dst_attrs & FILE_ATTRIBUTE_READONLY.0) != 0
    {
        let cleared = existing_dst_attrs & !FILE_ATTRIBUTE_READONLY.0;
        // SAFETY: Retire uniquement le bit READONLY avant remplacement.
        let _ = unsafe {
            SetFileAttributesW(PCWSTR(dst_wide.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(cleared))
        };
    }

    // SAFETY: `tmp_wide` et `dst_wide` sont NUL-terminés et valides.
    if let Err(err) = unsafe {
        MoveFileExW(
            PCWSTR(tmp_wide.as_ptr()),
            PCWSTR(dst_wide.as_ptr()),
            MOVEFILE_REPLACE_EXISTING,
        )
    } {
        let _ = fs::remove_file(tmp_ext);
        return Err(WinError::from_windows("MoveFileExW", err).into());
    }

    if preserved != 0 {
        // SAFETY: Applique les attributs Win32 préservables sur la destination finale.
        let _ = unsafe {
            SetFileAttributesW(
                PCWSTR(dst_wide.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(preserved),
            )
        };
    }

    Ok(())
}

fn verify_dst_hash(
    src_ext: &Path,
    dst_ext: &Path,
    in_flight_src_hash: Option<blake3::Hash>,
) -> CopyResult<()> {
    let src_hash = match in_flight_src_hash {
        Some(h) => h,
        None => hash_file_blake3(src_ext)?,
    };
    let dst_hash = hash_file_blake3(dst_ext)?;
    if src_hash != dst_hash {
        return Err(CopyError::HashMismatch {
            dst: dst_ext.display().to_string(),
            src_hash: src_hash.to_hex().to_string(),
            dst_hash: dst_hash.to_hex().to_string(),
        });
    }
    Ok(())
}

pub fn copy_file_iocp(
    src: &Path,
    dst: &Path,
    queue_depth: usize,
    verify_blake3: bool,
) -> CopyResult<(u64, bool)> {
    copy_file_with_threshold(src, dst, queue_depth, verify_blake3, NO_BUFFERING_THRESHOLD)
}

fn copy_file_with_threshold(
    src: &Path,
    dst: &Path,
    queue_depth: usize,
    verify_blake3: bool,
    no_buffering_threshold: u64,
) -> CopyResult<(u64, bool)> {
    let (bytes, nb, _) = copy_file_with_threshold_ex(
        src,
        dst,
        queue_depth,
        verify_blake3,
        no_buffering_threshold,
        false,
    )?;
    Ok((bytes, nb))
}

fn copy_file_with_threshold_ex(
    src: &Path,
    dst: &Path,
    queue_depth: usize,
    verify_blake3: bool,
    no_buffering_threshold: u64,
    prefer_ioring: bool,
) -> CopyResult<(u64, bool, bool)> {
    let src_ext = to_extended_path(src)?;
    let dst_ext = to_extended_path(dst)?;

    if let Some(parent) = dst_ext.parent() {
        ensure_dir_fast(parent)?;
    }

    let src_wide = to_wide_null(&src_ext);
    // SAFETY: Ouverture source unique en lecture séquentielle pour sonder métadonnées (et lire directement si < seuil).
    let raw_src = unsafe {
        CreateFileW(
            PCWSTR(src_wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(src)", e))?;
    // SAFETY: `raw_src` est un handle valide retourné par `CreateFileW`.
    let src_handle = unsafe { OwnedHandle::from_raw(raw_src, "CreateFileW(src)")? };
    let meta = probe_handle_meta(&src_handle)?;

    let entry = WorkEntry {
        src: src_ext,
        dst: dst_ext,
        meta,
    };

    if meta.size >= no_buffering_threshold && meta.size > 0 {
        drop(src_handle);
        let (bytes, used_ioring) =
            copy_file_large_known_meta(&entry, queue_depth, verify_blake3, true, prefer_ioring)?;
        Ok((bytes, true, used_ioring))
    } else {
        let bytes = copy_file_buffered_from_handle(&entry, Some(src_handle), verify_blake3)?;
        Ok((bytes, false, false))
    }
}

fn copy_file_known_meta(
    entry: &WorkEntry,
    queue_depth: usize,
    verify_blake3: bool,
    no_buffering_threshold: u64,
    prefer_ioring: bool,
) -> CopyResult<(u64, bool, bool)> {
    if entry.meta.size >= no_buffering_threshold && entry.meta.size > 0 {
        let (bytes, used_ioring) =
            copy_file_large_known_meta(entry, queue_depth, verify_blake3, true, prefer_ioring)?;
        Ok((bytes, true, used_ioring))
    } else {
        let bytes = copy_file_buffered_from_handle(entry, None, verify_blake3)?;
        Ok((bytes, false, false))
    }
}

fn copy_file_large_known_meta(
    entry: &WorkEntry,
    queue_depth: usize,
    verify_blake3: bool,
    use_no_buffering: bool,
    prefer_ioring: bool,
) -> CopyResult<(u64, bool)> {
    if prefer_ioring {
        if let Some(bytes) =
            try_copy_file_ioring_known_meta(entry, queue_depth, verify_blake3, use_no_buffering)?
        {
            return Ok((bytes, true));
        }
    }
    let bytes = copy_file_iocp_known_meta(entry, queue_depth, verify_blake3, use_no_buffering)?;
    Ok((bytes, false))
}

fn try_copy_file_ioring_known_meta(
    entry: &WorkEntry,
    queue_depth: usize,
    verify_blake3: bool,
    use_no_buffering: bool,
) -> CopyResult<Option<u64>> {
    let Some(ops) = IoRingBatchOps::load() else {
        return Ok(None);
    };
    let batch_depth = queue_depth.clamp(2, 32);
    let ring = match OwnedIoRing::try_create(batch_depth as u32, (batch_depth * 2) as u32) {
        Ok(r) => r,
        Err(WinError::IoRingUnsupported) => return Ok(None),
        Err(err) => return Err(err.into()),
    };

    let src_wide = to_wide_null(&entry.src);
    let dst_wide = to_wide_null(&entry.dst);
    let tmp_ext = temp_path_for(&entry.dst);
    let tmp_wide = to_wide_null(&tmp_ext);
    let file_size = entry.meta.size;

    let io_flags = if use_no_buffering {
        FILE_FLAG_NO_BUFFERING
    } else {
        FILE_FLAG_SEQUENTIAL_SCAN
    };

    // SAFETY: Ouverture source en lecture pour soumission batch `IoRing`.
    let raw_src = unsafe {
        CreateFileW(
            PCWSTR(src_wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            io_flags,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(src ioring)", e))?;
    // SAFETY: `raw_src` est un handle valide retourné par `CreateFileW`.
    let src_handle = unsafe { OwnedHandle::from_raw(raw_src, "CreateFileW(src ioring)")? };

    let tmp_handle = open_tmp_handle(&tmp_wide, io_flags)?;
    let prealloc_size = if use_no_buffering {
        round_up_u64(file_size, SECTOR_ALIGNMENT as u64)
    } else {
        file_size
    };

    let run_res = (|| -> CopyResult<Option<blake3::Hash>> {
        set_end_of_file(&tmp_handle, prealloc_size)?;

        let chunk_bytes = if use_no_buffering {
            LARGE_CHUNK_BYTES
        } else {
            MEDIUM_CHUNK_BYTES
        };
        let mut buffers: Vec<AlignedBuffer> = (0..batch_depth)
            .map(|_| AlignedBuffer::new(chunk_bytes))
            .collect();
        let mut hasher = verify_blake3.then(blake3::Hasher::new);

        let src_ref = IORING_HANDLE_REF {
            Kind: IORING_REF_RAW,
            Handle: IORING_HANDLE_REF_0 {
                Handle: src_handle.raw(),
            },
        };
        let dst_ref = IORING_HANDLE_REF {
            Kind: IORING_REF_RAW,
            Handle: IORING_HANDLE_REF_0 {
                Handle: tmp_handle.raw(),
            },
        };

        let mut offset: u64 = 0;
        let mut wave_meta: Vec<(u64, usize, usize)> = Vec::with_capacity(batch_depth);

        while offset < file_size {
            wave_meta.clear();
            for (slot_idx, buf) in buffers.iter_mut().enumerate() {
                if offset >= file_size {
                    break;
                }
                let remaining = (file_size - offset) as usize;
                let logical_len = remaining.min(buf.len());
                let req_len = if use_no_buffering {
                    round_up_usize(logical_len, SECTOR_ALIGNMENT).min(buf.len())
                } else {
                    logical_len
                };
                let buf_ref = IORING_BUFFER_REF {
                    Kind: IORING_REF_RAW,
                    Buffer: IORING_BUFFER_REF_0 {
                        Address: buf.as_mut_slice().as_mut_ptr().cast::<c_void>(),
                    },
                };
                // SAFETY: `ring.raw()`, `src_ref` et `buf_ref` restent valides jusqu'à complétion de la vague.
                let hr = unsafe {
                    (ops.build_read)(
                        ring.raw(),
                        src_ref,
                        buf_ref,
                        req_len as u32,
                        offset,
                        slot_idx,
                        IOSQE_FLAGS_NONE,
                    )
                };
                if hr < 0 {
                    return Err(WinError::from_hresult("BuildIoRingReadFile", hr).into());
                }
                wave_meta.push((offset, logical_len, req_len));
                offset = offset.saturating_add(logical_len as u64);
            }

            let count = wave_meta.len() as u32;
            // SAFETY: `ring.raw()` est un `HIORING` valide avec `count` SQE de lecture en attente.
            let hr_sub = unsafe { (ops.submit)(ring.raw(), count, INFINITE, ptr::null_mut()) };
            if hr_sub < 0 {
                return Err(WinError::from_hresult("SubmitIoRing(read)", hr_sub).into());
            }

            for _ in 0..count {
                // SAFETY: `IORING_CQE` est un POD C zéro-initialisable.
                let mut cqe: IORING_CQE = unsafe { zeroed() };
                // SAFETY: `ring.raw()` est valide et `cqe` est un pointeur de sortie valide.
                let hr_pop = unsafe { (ops.pop_completion)(ring.raw(), &mut cqe) };
                if hr_pop != 0 {
                    return Err(WinError::from_hresult("PopIoRingCompletion(read)", hr_pop).into());
                }
                if cqe.ResultCode.0 < 0 {
                    return Err(WinError::from_hresult(
                        "IoRing read CQE",
                        cqe.ResultCode.0,
                    )
                    .into());
                }
            }

            for (slot_idx, &(chunk_off, logical_len, write_len)) in wave_meta.iter().enumerate() {
                let slice = buffers[slot_idx].as_mut_slice();
                if let Some(ref mut h) = hasher {
                    h.update(&slice[..logical_len]);
                }
                if use_no_buffering && write_len > logical_len {
                    slice[logical_len..write_len].fill(0);
                }
                let buf_ref = IORING_BUFFER_REF {
                    Kind: IORING_REF_RAW,
                    Buffer: IORING_BUFFER_REF_0 {
                        Address: slice.as_mut_ptr().cast::<c_void>(),
                    },
                };
                // SAFETY: `ring.raw()`, `dst_ref` et `buf_ref` restent valides jusqu'à complétion d'écriture.
                let hr = unsafe {
                    (ops.build_write)(
                        ring.raw(),
                        dst_ref,
                        buf_ref,
                        write_len as u32,
                        chunk_off,
                        FILE_WRITE_FLAGS_NONE,
                        slot_idx,
                        IOSQE_FLAGS_NONE,
                    )
                };
                if hr < 0 {
                    return Err(WinError::from_hresult("BuildIoRingWriteFile", hr).into());
                }
            }

            // SAFETY: `ring.raw()` est un `HIORING` valide avec `count` SQE d'écriture en attente.
            let hr_sub_w = unsafe { (ops.submit)(ring.raw(), count, INFINITE, ptr::null_mut()) };
            if hr_sub_w < 0 {
                return Err(WinError::from_hresult("SubmitIoRing(write)", hr_sub_w).into());
            }

            for _ in 0..count {
                // SAFETY: `IORING_CQE` est un POD C zéro-initialisable.
                let mut cqe: IORING_CQE = unsafe { zeroed() };
                // SAFETY: `ring.raw()` est valide et `cqe` est un pointeur de sortie valide.
                let hr_pop = unsafe { (ops.pop_completion)(ring.raw(), &mut cqe) };
                if hr_pop != 0 {
                    return Err(WinError::from_hresult("PopIoRingCompletion(write)", hr_pop).into());
                }
                if cqe.ResultCode.0 < 0 {
                    return Err(WinError::from_hresult(
                        "IoRing write CQE",
                        cqe.ResultCode.0,
                    )
                    .into());
                }
            }
        }

        Ok(hasher.map(|h| h.finalize()))
    })();

    let in_flight_src_hash = match run_res {
        Ok(h) => h,
        Err(err) => {
            drop(tmp_handle);
            let _ = fs::remove_file(&tmp_ext);
            return Err(err);
        }
    };

    if use_no_buffering && prealloc_size != file_size {
        if let Err(err) = set_end_of_file(&tmp_handle, file_size) {
            drop(tmp_handle);
            let _ = fs::remove_file(&tmp_ext);
            return Err(err);
        }
    }

    drop(src_handle);
    commit_tmp_to_dst(
        tmp_handle,
        &tmp_ext,
        &tmp_wide,
        &entry.dst,
        &dst_wide,
        &entry.meta,
    )?;

    if verify_blake3 {
        verify_dst_hash(&entry.src, &entry.dst, in_flight_src_hash)?;
    }

    Ok(Some(file_size))
}

fn copy_file_buffered_from_handle(
    entry: &WorkEntry,
    existing_src: Option<OwnedHandle>,
    verify_blake3: bool,
) -> CopyResult<u64> {
    let tmp_ext = temp_path_for(&entry.dst);
    let tmp_wide = to_wide_null(&tmp_ext);
    let dst_wide = to_wide_null(&entry.dst);

    if entry.meta.size == 0 {
        drop(existing_src);
        let tmp_handle = open_tmp_handle(&tmp_wide, FILE_FLAG_SEQUENTIAL_SCAN)?;
        commit_tmp_to_dst(tmp_handle, &tmp_ext, &tmp_wide, &entry.dst, &dst_wide, &entry.meta)?;
        if verify_blake3 {
            let empty_hash = blake3::Hasher::new().finalize();
            verify_dst_hash(&entry.src, &entry.dst, Some(empty_hash))?;
        }
        return Ok(0);
    }

    let src_handle = match existing_src {
        Some(h) => h,
        None => {
            let src_wide = to_wide_null(&entry.src);
            // SAFETY: `src_wide` est NUL-terminé; ouverture unique en lecture séquentielle.
            let raw_src = unsafe {
                CreateFileW(
                    PCWSTR(src_wide.as_ptr()),
                    GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_SEQUENTIAL_SCAN,
                    HANDLE::default(),
                )
            }
            .map_err(|e| WinError::from_windows("CreateFileW(src buffered)", e))?;
            // SAFETY: `raw_src` est un handle valide retourné par `CreateFileW`.
            unsafe { OwnedHandle::from_raw(raw_src, "CreateFileW(src buffered)")? }
        }
    };

    let size_usize = usize::try_from(entry.meta.size).unwrap_or(TL_MAX_BUF_BYTES);
    let mut src_hash: Option<blake3::Hash> = None;
    let total_written: u64 = if size_usize <= TL_MAX_BUF_BYTES {
        let copied_len = SCRATCH_BUF.with(|cell| -> CopyResult<usize> {
            let mut buf = cell.borrow_mut();
            if buf.len() < size_usize {
                buf.resize(size_usize, 0);
            }
            let n = read_exact_sync(&src_handle, &mut buf[..size_usize])?;
            drop(src_handle);

            if verify_blake3 {
                src_hash = Some(blake3::hash(&buf[..n]));
            }

            let tmp_handle = open_tmp_handle(&tmp_wide, FILE_FLAG_SEQUENTIAL_SCAN)?;
            if let Err(err) = write_all_sync(&tmp_handle, &buf[..n]) {
                drop(tmp_handle);
                let _ = fs::remove_file(&tmp_ext);
                return Err(err);
            }
            commit_tmp_to_dst(
                tmp_handle,
                &tmp_ext,
                &tmp_wide,
                &entry.dst,
                &dst_wide,
                &entry.meta,
            )?;
            Ok(n)
        })?;
        copied_len as u64
    } else {
        let tmp_handle = open_tmp_handle(&tmp_wide, FILE_FLAG_SEQUENTIAL_SCAN)?;
        let mut hasher = verify_blake3.then(blake3::Hasher::new);
        let mut copied: u64 = 0;

        let stream_res = SCRATCH_BUF.with(|cell| -> CopyResult<()> {
            let mut buf = cell.borrow_mut();
            if buf.len() < SYNC_READ_CHUNK_BYTES {
                buf.resize(SYNC_READ_CHUNK_BYTES, 0);
            }
            loop {
                let n = read_exact_sync(&src_handle, &mut buf[..SYNC_READ_CHUNK_BYTES])?;
                if n == 0 {
                    break;
                }
                if let Some(ref mut h) = hasher {
                    h.update(&buf[..n]);
                }
                write_all_sync(&tmp_handle, &buf[..n])?;
                copied = copied.saturating_add(n as u64);
            }
            Ok(())
        });

        drop(src_handle);
        if let Err(err) = stream_res {
            drop(tmp_handle);
            let _ = fs::remove_file(&tmp_ext);
            return Err(err);
        }
        src_hash = hasher.map(|h| h.finalize());
        commit_tmp_to_dst(
            tmp_handle,
            &tmp_ext,
            &tmp_wide,
            &entry.dst,
            &dst_wide,
            &entry.meta,
        )?;
        copied
    };

    if verify_blake3 {
        verify_dst_hash(&entry.src, &entry.dst, src_hash)?;
    }

    Ok(total_written)
}

fn copy_file_iocp_known_meta(
    entry: &WorkEntry,
    queue_depth: usize,
    verify_blake3: bool,
    use_no_buffering: bool,
) -> CopyResult<u64> {
    let src_wide = to_wide_null(&entry.src);
    let dst_wide = to_wide_null(&entry.dst);
    let tmp_ext = temp_path_for(&entry.dst);
    let tmp_wide = to_wide_null(&tmp_ext);
    let file_size = entry.meta.size;

    let io_flags = if use_no_buffering {
        FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING
    } else {
        FILE_FLAG_OVERLAPPED | FILE_FLAG_SEQUENTIAL_SCAN
    };

    // SAFETY: Ouverture source en mode asynchrone OVERLAPPED.
    let raw_src = unsafe {
        CreateFileW(
            PCWSTR(src_wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            io_flags,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(src overlapped)", e))?;
    // SAFETY: `raw_src` est un handle valide.
    let src_handle = unsafe { OwnedHandle::from_raw(raw_src, "CreateFileW(src overlapped)")? };

    let tmp_handle = open_tmp_handle(&tmp_wide, io_flags)?;
    let prealloc_size = if use_no_buffering {
        round_up_u64(file_size, SECTOR_ALIGNMENT as u64)
    } else {
        file_size
    };

    let in_flight_src_hash = match run_iocp_transfer(
        &src_handle,
        &tmp_handle,
        file_size,
        prealloc_size,
        queue_depth,
        use_no_buffering,
        verify_blake3,
    ) {
        Ok(h) => h,
        Err(err) => {
            drop(tmp_handle);
            let _ = fs::remove_file(&tmp_ext);
            return Err(err);
        }
    };

    if use_no_buffering && prealloc_size != file_size {
        if let Err(err) = set_end_of_file(&tmp_handle, file_size) {
            drop(tmp_handle);
            let _ = fs::remove_file(&tmp_ext);
            return Err(err);
        }
    }

    drop(src_handle);
    commit_tmp_to_dst(
        tmp_handle,
        &tmp_ext,
        &tmp_wide,
        &entry.dst,
        &dst_wide,
        &entry.meta,
    )?;

    if verify_blake3 {
        verify_dst_hash(&entry.src, &entry.dst, in_flight_src_hash)?;
    }

    Ok(file_size)
}

fn copy_staged_slice_to_dst(
    entry: &WorkEntry,
    data: &[u8],
    verify_blake3: bool,
) -> CopyResult<u64> {
    let tmp_ext = temp_path_for(&entry.dst);
    let tmp_wide = to_wide_null(&tmp_ext);
    let dst_wide = to_wide_null(&entry.dst);

    let tmp_handle = open_tmp_handle(&tmp_wide, FILE_FLAG_SEQUENTIAL_SCAN)?;
    if data.len() >= 64 * 1024 {
        let alloc_info = FILE_ALLOCATION_INFO {
            AllocationSize: i64::try_from(data.len()).unwrap_or(i64::MAX),
        };
        // SAFETY: `alloc_info` correspond exactement au layout `FILE_ALLOCATION_INFO`.
        let _ = unsafe {
            SetFileInformationByHandle(
                tmp_handle.raw(),
                FileAllocationInfo,
                (&alloc_info as *const FILE_ALLOCATION_INFO).cast::<c_void>(),
                size_of::<FILE_ALLOCATION_INFO>() as u32,
            )
        };
    }
    if !data.is_empty() {
        if let Err(err) = write_all_sync(&tmp_handle, data) {
            drop(tmp_handle);
            let _ = fs::remove_file(&tmp_ext);
            return Err(err);
        }
    }

    commit_tmp_to_dst(
        tmp_handle,
        &tmp_ext,
        &tmp_wide,
        &entry.dst,
        &dst_wide,
        &entry.meta,
    )?;

    if verify_blake3 {
        let src_hash = blake3::hash(data);
        verify_dst_hash(&entry.src, &entry.dst, Some(src_hash))?;
    }

    Ok(data.len() as u64)
}

fn read_entry_into_slice(entry: &WorkEntry, dst_slice: &mut [u8]) -> CopyResult<usize> {
    if dst_slice.is_empty() {
        return Ok(0);
    }
    let src_wide = to_wide_null(&entry.src);
    // SAFETY: `src_wide` est NUL-terminé; lecture séquentielle sans concurrence disque.
    let raw_src = unsafe {
        CreateFileW(
            PCWSTR(src_wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(src stage)", e))?;
    // SAFETY: `raw_src` est un handle valide retourné par `CreateFileW`.
    let src_handle = unsafe { OwnedHandle::from_raw(raw_src, "CreateFileW(src stage)")? };
    read_exact_sync(&src_handle, dst_slice)
}

fn run_hdd_ram_staged_waves(
    items: &[WorkEntry],
    pool: &rayon::ThreadPool,
    verify_blake3: bool,
    files_copied: &AtomicU64,
    bytes_copied: &AtomicU64,
) -> CopyResult<bool> {
    if items.is_empty() {
        return Ok(false);
    }

    let ram_budget = query_ram_staging_budget();
    let total_bytes: u64 = items.iter().map(|e| e.meta.size).sum();
    let align_overhead = items.len().saturating_mul(SECTOR_ALIGNMENT);
    let slab_cap = usize::try_from(total_bytes)
        .unwrap_or(ram_budget)
        .saturating_add(align_overhead)
        .clamp(SECTOR_ALIGNMENT, ram_budget);
    let mut slab = StagingSlab::allocate(slab_cap)?;
    let used_large_pages = slab.used_large_pages();

    let mut cursor = 0usize;
    let mut wave: Vec<(usize, usize, usize)> = Vec::new();

    while cursor < items.len() {
        wave.clear();
        slab.reset();

        // Phase 1: Lecture purement séquentielle (1 seul thread, 0 écriture disque) pour éliminer les seeks HDD.
        while cursor < items.len() {
            let entry = &items[cursor];
            let file_len = usize::try_from(entry.meta.size).unwrap_or(usize::MAX);

            if file_len > slab.capacity() {
                if !wave.is_empty() {
                    break;
                }
                let copied = copy_file_buffered_from_handle(entry, None, verify_blake3)?;
                files_copied.fetch_add(1, Ordering::Relaxed);
                bytes_copied.fetch_add(copied, Ordering::Relaxed);
                cursor += 1;
                continue;
            }

            let Some((off, dst_slice)) = slab.alloc_slice_mut(file_len) else {
                break;
            };
            let actual_len = read_entry_into_slice(entry, dst_slice)?;
            wave.push((cursor, off, actual_len));
            cursor += 1;
        }

        if wave.is_empty() {
            continue;
        }

        // Phase 2: Rafale d'écritures parallèles depuis la RAM vers le Windows Cache Manager (0 lecture disque).
        pool.install(|| -> CopyResult<()> {
            wave.par_iter()
                .try_for_each(|&(idx, off, len)| -> CopyResult<()> {
                    let copied = copy_staged_slice_to_dst(
                        &items[idx],
                        slab.slice(off, len),
                        verify_blake3,
                    )?;
                    files_copied.fetch_add(1, Ordering::Relaxed);
                    bytes_copied.fetch_add(copied, Ordering::Relaxed);
                    Ok(())
                })
        })?;
    }

    Ok(used_large_pages)
}

fn collect_tree_fast_win32(
    src_dir: &Path,
    dst_dir: &Path,
    dirs: &mut Vec<PathBuf>,
    entries: &mut Vec<WorkEntry>,
) -> CopyResult<()> {
    dirs.push(dst_dir.to_path_buf());

    let mut pattern_os = src_dir.as_os_str().to_os_string();
    let needs_sep = !src_dir
        .as_os_str()
        .encode_wide()
        .last()
        .is_some_and(|c| c == b'\\' as u16 || c == b'/' as u16);
    if needs_sep {
        pattern_os.push("\\");
    }
    pattern_os.push("*");
    let mut pattern_wide: Vec<u16> = pattern_os.encode_wide().collect();
    pattern_wide.push(0);

    // SAFETY: `WIN32_FIND_DATAW` est un POD C zéro-initialisable.
    let mut find_data: WIN32_FIND_DATAW = unsafe { zeroed() };
    // SAFETY: `pattern_wide` est UTF-16 NUL-terminé et `&mut find_data` est valide.
    let handle_res = unsafe {
        FindFirstFileExW(
            PCWSTR(pattern_wide.as_ptr()),
            FindExInfoBasic,
            (&mut find_data as *mut WIN32_FIND_DATAW).cast::<c_void>(),
            FindExSearchNameMatch,
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };

    let raw_find = match handle_res {
        Ok(h) => h,
        Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_FILE_NOT_FOUND) => {
            return Ok(());
        }
        Err(err) => return Err(WinError::from_windows("FindFirstFileExW", err).into()),
    };
    let _guard = FindHandleGuard(raw_find);

    loop {
        let name_len = find_data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(find_data.cFileName.len());
        let name_slice = &find_data.cFileName[..name_len];
        let is_dot = name_slice == [b'.' as u16] || name_slice == [b'.' as u16, b'.' as u16];

        if !is_dot && name_len > 0 {
            let os_name = OsString::from_wide(name_slice);
            let src_child = src_dir.join(&os_name);
            let dst_child = dst_dir.join(&os_name);
            let attrs = find_data.dwFileAttributes;

            if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
                if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0 {
                    collect_tree_fast_win32(&src_child, &dst_child, dirs, entries)?;
                }
            } else {
                let size = ((find_data.nFileSizeHigh as u64) << 32) | (find_data.nFileSizeLow as u64);
                entries.push(WorkEntry {
                    src: src_child,
                    dst: dst_child,
                    meta: SourceFileMeta {
                        size,
                        attrs,
                        creation: find_data.ftCreationTime,
                        access: find_data.ftLastAccessTime,
                        write: find_data.ftLastWriteTime,
                    },
                });
            }
        }

        // SAFETY: `raw_find` est un handle actif géré par `_guard` et `&mut find_data` est valide.
        match unsafe { FindNextFileW(raw_find, &mut find_data) } {
            Ok(()) => {}
            Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_NO_MORE_FILES) => break,
            Err(err) => return Err(WinError::from_windows("FindNextFileW", err).into()),
        }
    }

    Ok(())
}

fn run_iocp_transfer(
    src_handle: &OwnedHandle,
    tmp_handle: &OwnedHandle,
    file_size: u64,
    prealloc_size: u64,
    queue_depth: usize,
    use_no_buffering: bool,
    compute_src_hash: bool,
) -> CopyResult<Option<blake3::Hash>> {
    set_end_of_file(tmp_handle, prealloc_size)?;

    // SAFETY: Création d'un nouveau port de complétion IOCP.
    let raw_iocp =
        unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, HANDLE::default(), 0, 1) }
            .map_err(|e| WinError::from_windows("CreateIoCompletionPort(new)", e))?;
    // SAFETY: `raw_iocp` est un handle IOCP valide fraîchement créé.
    let iocp = unsafe { OwnedHandle::from_raw(raw_iocp, "CreateIoCompletionPort(new)")? };

    // SAFETY: Associe `src_handle` au port `iocp`.
    unsafe { CreateIoCompletionPort(src_handle.raw(), iocp.raw(), KEY_READ, 0) }
        .map_err(|e| WinError::from_windows("CreateIoCompletionPort(src)", e))?;
    // SAFETY: Associe `tmp_handle` au port `iocp`.
    unsafe { CreateIoCompletionPort(tmp_handle.raw(), iocp.raw(), KEY_WRITE, 0) }
        .map_err(|e| WinError::from_windows("CreateIoCompletionPort(tmp)", e))?;

    let chunk_bytes = if use_no_buffering {
        LARGE_CHUNK_BYTES
    } else {
        MEDIUM_CHUNK_BYTES
    };
    let max_chunks = usize::try_from(file_size.div_ceil(chunk_bytes as u64)).unwrap_or(usize::MAX);
    let slot_count = queue_depth.clamp(1, 64).min(max_chunks.max(1));

    IOCP_POOL.with(|cell| -> CopyResult<Option<blake3::Hash>> {
        let mut guard = cell.borrow_mut();
        let needs_alloc = match guard.as_ref() {
            Some(cached) => cached.slots < slot_count || cached.chunk_bytes != chunk_bytes,
            None => true,
        };
        if needs_alloc {
            *guard = Some(CachedIocpPool {
                pool: IoSlotPool::new(slot_count, chunk_bytes),
                slots: slot_count,
                chunk_bytes,
            });
        }
        let pool = &guard.as_ref().expect("IOCP pool initialized").pool;

        let mut next_offset: u64 = 0;
        let mut in_flight: usize = 0;
        let mut hasher = if compute_src_hash {
            Some(blake3::Hasher::new())
        } else {
            None
        };
        let mut next_hash_offset: u64 = 0;
        let mut pending_hash_chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();

        for idx in 0..slot_count.min(pool.len()) {
            if next_offset >= file_size {
                break;
            }
            let slot_ptr = pool.ptr(idx);
            // SAFETY: Le slot est inactif et n'a aucun I/O en vol.
            if let Err(err) = unsafe {
                submit_read(src_handle, slot_ptr, next_offset, file_size, use_no_buffering)
            } {
                cancel_and_drain(src_handle, tmp_handle, &iocp, in_flight);
                return Err(err);
            }
            next_offset = next_offset.saturating_add(chunk_bytes as u64);
            in_flight += 1;
        }

        while in_flight > 0 {
            let mut transferred: u32 = 0;
            let mut key: usize = 0;
            let mut ov_ptr: *mut OVERLAPPED = ptr::null_mut();

            // SAFETY: `iocp` est valide et les pointeurs de sortie sont initialisés.
            let status = unsafe {
                GetQueuedCompletionStatus(
                    iocp.raw(),
                    &mut transferred,
                    &mut key,
                    &mut ov_ptr,
                    INFINITE,
                )
            };

            if let Err(err) = status {
                if !ov_ptr.is_null() {
                    in_flight -= 1;
                    if WIN32_ERROR::from_error(&err) == Some(ERROR_HANDLE_EOF) {
                        continue;
                    }
                }
                cancel_and_drain(src_handle, tmp_handle, &iocp, in_flight);
                return Err(WinError::from_windows("GetQueuedCompletionStatus", err).into());
            }

            if ov_ptr.is_null() {
                cancel_and_drain(src_handle, tmp_handle, &iocp, in_flight);
                return Err(WinError::InvalidHandle {
                    context: "GetQueuedCompletionStatus(null overlapped)",
                }
                .into());
            }

            in_flight -= 1;
            // SAFETY: `OVERLAPPED` est à l'offset 0 de `IoSlot` (`#[repr(C)]`) et cet I/O vient d'être complété.
            let slot_id = unsafe { (*ov_ptr.cast::<IoSlot>()).slot_id };
            let slot_ptr = pool.ptr(slot_id);

            match key {
                KEY_READ => {
                    // SAFETY: L'opération de lecture sur `slot_ptr` vient de terminer.
                    let expected = unsafe { (*slot_ptr).valid_bytes };
                    let valid = (transferred as usize).min(expected);
                    if valid > 0 {
                        if let Some(ref mut h) = hasher {
                            // SAFETY: Le slot vient de compléter sa lecture et n'est pas encore soumis en écriture.
                            let (chunk_off, slice) = unsafe {
                                let s = &*slot_ptr;
                                (s.file_offset, &s.buf.as_slice()[..valid])
                            };
                            if chunk_off == next_hash_offset {
                                h.update(slice);
                                next_hash_offset = next_hash_offset.saturating_add(valid as u64);
                                while let Some(buf) = pending_hash_chunks.remove(&next_hash_offset) {
                                    next_hash_offset =
                                        next_hash_offset.saturating_add(buf.len() as u64);
                                    h.update(&buf);
                                }
                            } else if chunk_off > next_hash_offset {
                                pending_hash_chunks.insert(chunk_off, slice.to_vec());
                            }
                        }
                        if let Err(err) =
                            // SAFETY: Le slot est inactif et contient `valid` octets lus.
                            unsafe { submit_write(tmp_handle, slot_ptr, valid, use_no_buffering) }
                        {
                            cancel_and_drain(src_handle, tmp_handle, &iocp, in_flight);
                            return Err(err);
                        }
                        in_flight += 1;
                    } else if next_offset < file_size {
                        // SAFETY: Le slot est inactif.
                        if let Err(err) = unsafe {
                            submit_read(
                                src_handle,
                                slot_ptr,
                                next_offset,
                                file_size,
                                use_no_buffering,
                            )
                        } {
                            cancel_and_drain(src_handle, tmp_handle, &iocp, in_flight);
                            return Err(err);
                        }
                        next_offset = next_offset.saturating_add(chunk_bytes as u64);
                        in_flight += 1;
                    }
                }
                KEY_WRITE if next_offset < file_size => {
                    // SAFETY: L'écriture sur `slot_ptr` vient de se terminer; le slot est libre.
                    if let Err(err) = unsafe {
                        submit_read(src_handle, slot_ptr, next_offset, file_size, use_no_buffering)
                    } {
                        cancel_and_drain(src_handle, tmp_handle, &iocp, in_flight);
                        return Err(err);
                    }
                    next_offset = next_offset.saturating_add(chunk_bytes as u64);
                    in_flight += 1;
                }
                _ => {}
            }
        }

        let final_hash = match hasher {
            Some(mut h) => {
                while let Some(buf) = pending_hash_chunks.remove(&next_hash_offset) {
                    next_hash_offset = next_hash_offset.saturating_add(buf.len() as u64);
                    h.update(&buf);
                }
                if next_hash_offset == file_size && pending_hash_chunks.is_empty() {
                    Some(h.finalize())
                } else {
                    None
                }
            }
            None => None,
        };

        Ok(final_hash)
    })
}

#[derive(Debug, Clone, Copy, Default)]
struct VolumeCapabilities {
    supports_sparse: bool,
    supports_block_refcounting: bool,
    cluster_size: u64,
}

fn resolve_volume_root_wide(path: &Path) -> Option<Vec<u16>> {
    if let Some(vol_dev) = resolve_volume_device_path(path) {
        let with_slash = if vol_dev.ends_with('\\') {
            vol_dev
        } else {
            format!("{vol_dev}\\")
        };
        return Some(to_wide_null(&with_slash));
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut probe = abs.as_path();
    while !probe.exists() {
        match probe.parent() {
            Some(p) if !p.as_os_str().is_empty() => probe = p,
            _ => break,
        }
    }
    let probe_wide = to_wide_null(probe);
    let mut root_buf = vec![0u16; 512];
    // SAFETY: `probe_wide` est NUL-terminé et `root_buf` est valide en écriture.
    if unsafe { GetVolumePathNameW(PCWSTR(probe_wide.as_ptr()), &mut root_buf) }.is_ok() {
        let len = root_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(root_buf.len());
        if len > 0 {
            root_buf.truncate(len + 1);
            return Some(root_buf);
        }
    }
    None
}

fn query_volume_capabilities(path: &Path) -> VolumeCapabilities {
    let Some(root_wide) = resolve_volume_root_wide(path) else {
        return VolumeCapabilities {
            supports_sparse: false,
            supports_block_refcounting: false,
            cluster_size: SECTOR_ALIGNMENT as u64,
        };
    };

    let mut fs_flags: u32 = 0;
    // SAFETY: `root_wide` est UTF-16 NUL-terminé; `fs_flags` est un pointeur de sortie valide.
    let got_flags = unsafe {
        GetVolumeInformationW(
            PCWSTR(root_wide.as_ptr()),
            None,
            None,
            None,
            Some(&mut fs_flags),
            None,
        )
    }
    .is_ok();

    let mut sectors_per_cluster: u32 = 0;
    let mut bytes_per_sector: u32 = 0;
    // SAFETY: `root_wide` est UTF-16 NUL-terminé; les pointeurs de sortie sont valides.
    let got_space = unsafe {
        GetDiskFreeSpaceW(
            PCWSTR(root_wide.as_ptr()),
            Some(&mut sectors_per_cluster),
            Some(&mut bytes_per_sector),
            None,
            None,
        )
    }
    .is_ok();

    let cluster_size = if got_space && sectors_per_cluster > 0 && bytes_per_sector > 0 {
        u64::from(sectors_per_cluster) * u64::from(bytes_per_sector)
    } else {
        SECTOR_ALIGNMENT as u64
    };

    VolumeCapabilities {
        supports_sparse: got_flags && (fs_flags & FILE_SUPPORTS_SPARSE_FILES) != 0,
        supports_block_refcounting: got_flags && (fs_flags & FILE_SUPPORTS_BLOCK_REFCOUNTING) != 0,
        cluster_size,
    }
}

fn same_volume(src: &Path, dst: &Path) -> bool {
    match (
        resolve_volume_device_path(src),
        resolve_volume_device_path(dst),
    ) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(&b),
        _ => false,
    }
}

pub fn set_file_sparse(handle: &OwnedHandle) -> CopyResult<()> {
    let mut returned: u32 = 0;
    // SAFETY: `handle.raw()` est un handle ouvert en écriture; `FSCTL_SET_SPARSE` sans tampon d'entrée active l'attribut sparse.
    unsafe {
        DeviceIoControl(
            handle.raw(),
            FSCTL_SET_SPARSE,
            None,
            0,
            None,
            0,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|e| WinError::from_windows("DeviceIoControl(FSCTL_SET_SPARSE)", e))?;
    Ok(())
}

pub fn set_file_zero_data(handle: &OwnedHandle, offset: u64, len: u64) -> CopyResult<()> {
    if len == 0 {
        return Ok(());
    }
    let start = i64::try_from(offset).unwrap_or(i64::MAX);
    let beyond = i64::try_from(offset.saturating_add(len)).unwrap_or(i64::MAX);
    let info = FILE_ZERO_DATA_INFORMATION {
        FileOffset: start,
        BeyondFinalZero: beyond,
    };
    let mut returned: u32 = 0;
    // SAFETY: `handle.raw()` est un handle ouvert en écriture et `info` a le layout exact `FILE_ZERO_DATA_INFORMATION`.
    unsafe {
        DeviceIoControl(
            handle.raw(),
            FSCTL_SET_ZERO_DATA,
            Some((&info as *const FILE_ZERO_DATA_INFORMATION).cast::<c_void>()),
            size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
            None,
            0,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|e| WinError::from_windows("DeviceIoControl(FSCTL_SET_ZERO_DATA)", e))?;
    Ok(())
}

pub fn query_allocated_ranges(
    handle: &OwnedHandle,
    file_size: u64,
) -> CopyResult<Vec<FILE_ALLOCATED_RANGE_BUFFER>> {
    if file_size == 0 {
        return Ok(Vec::new());
    }
    let total_i64 = i64::try_from(file_size).unwrap_or(i64::MAX);
    let mut query = FILE_ALLOCATED_RANGE_BUFFER {
        FileOffset: 0,
        Length: total_i64,
    };
    let mut out_buf = vec![FILE_ALLOCATED_RANGE_BUFFER::default(); 256];
    let mut ranges = Vec::new();

    loop {
        let mut bytes_returned: u32 = 0;
        // SAFETY: `handle.raw()` est valide; `query` et `out_buf` respectent le contrat `FSCTL_QUERY_ALLOCATED_RANGES`.
        let res = unsafe {
            DeviceIoControl(
                handle.raw(),
                FSCTL_QUERY_ALLOCATED_RANGES,
                Some((&query as *const FILE_ALLOCATED_RANGE_BUFFER).cast::<c_void>()),
                size_of::<FILE_ALLOCATED_RANGE_BUFFER>() as u32,
                Some(out_buf.as_mut_ptr().cast::<c_void>()),
                (out_buf.len() * size_of::<FILE_ALLOCATED_RANGE_BUFFER>()) as u32,
                Some(&mut bytes_returned),
                None,
            )
        };

        let count = (bytes_returned as usize) / size_of::<FILE_ALLOCATED_RANGE_BUFFER>();
        ranges.extend_from_slice(&out_buf[..count]);

        match res {
            Ok(()) => break,
            Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_MORE_DATA) => {
                let Some(last) = out_buf[..count].last() else {
                    break;
                };
                let next_offset = last.FileOffset.saturating_add(last.Length);
                if next_offset >= total_i64 {
                    break;
                }
                query.FileOffset = next_offset;
                query.Length = total_i64 - next_offset;
            }
            Err(err) => {
                return Err(
                    WinError::from_windows("DeviceIoControl(FSCTL_QUERY_ALLOCATED_RANGES)", err)
                        .into(),
                );
            }
        }
    }

    Ok(ranges)
}

fn set_file_pointer(handle: &OwnedHandle, offset: u64) -> CopyResult<()> {
    let dist = i64::try_from(offset).unwrap_or(i64::MAX);
    // SAFETY: `handle.raw()` est un handle de fichier synchrone valide.
    unsafe { SetFilePointerEx(handle.raw(), dist, None, FILE_BEGIN) }
        .map_err(|e| WinError::from_windows("SetFilePointerEx", e))?;
    Ok(())
}

fn open_src_sync(src_ext: &Path) -> CopyResult<OwnedHandle> {
    let src_wide = to_wide_null(src_ext);
    // SAFETY: `src_wide` est UTF-16 NUL-terminé; ouverture en lecture partagée.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(src_wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(src sync)", e))?;
    // SAFETY: `raw` vient d'être retourné par `CreateFileW`.
    Ok(unsafe { OwnedHandle::from_raw(raw, "CreateFileW(src sync)")? })
}

fn is_fsctl_fallback_error(err: &windows::core::Error) -> bool {
    matches!(
        WIN32_ERROR::from_error(err),
        Some(
            ERROR_NOT_SUPPORTED
                | ERROR_INVALID_FUNCTION
                | ERROR_INVALID_PARAMETER
                | ERROR_NOT_SAME_DEVICE
                | ERROR_BLOCK_TOO_MANY_REFERENCES
        )
    )
}

fn try_copy_file_sparse_known_meta(
    entry: &WorkEntry,
    existing_src: Option<OwnedHandle>,
    verify_blake3: bool,
) -> CopyResult<Option<(u64, u64)>> {
    let file_size = entry.meta.size;
    if file_size == 0 {
        return Ok(None);
    }

    let src_handle = match existing_src {
        Some(h) => h,
        None => open_src_sync(&entry.src)?,
    };

    let ranges = match query_allocated_ranges(&src_handle, file_size) {
        Ok(r) => r,
        Err(_) => return Ok(None),
    };

    let tmp_ext = temp_path_for(&entry.dst);
    let tmp_wide = to_wide_null(&tmp_ext);
    let dst_wide = to_wide_null(&entry.dst);
    let tmp_handle = open_tmp_handle(&tmp_wide, FILE_FLAG_SEQUENTIAL_SCAN)?;

    if set_file_sparse(&tmp_handle).is_err() {
        drop(tmp_handle);
        let _ = fs::remove_file(&tmp_ext);
        return Ok(None);
    }

    if let Err(err) = set_end_of_file(&tmp_handle, file_size) {
        drop(tmp_handle);
        let _ = fs::remove_file(&tmp_ext);
        return Err(err);
    }

    let copy_res = SCRATCH_BUF.with(|cell| -> CopyResult<u64> {
        let mut buf = cell.borrow_mut();
        if buf.len() < SYNC_READ_CHUNK_BYTES {
            buf.resize(SYNC_READ_CHUNK_BYTES, 0);
        }
        let mut copied_allocated: u64 = 0;

        for range in &ranges {
            if range.FileOffset < 0 || range.Length <= 0 {
                continue;
            }
            let start = (range.FileOffset as u64).min(file_size);
            let end = start.saturating_add(range.Length as u64).min(file_size);
            if end <= start {
                continue;
            }

            set_file_pointer(&src_handle, start)?;
            set_file_pointer(&tmp_handle, start)?;

            let mut remaining = end - start;
            while remaining > 0 {
                let to_read = remaining.min(SYNC_READ_CHUNK_BYTES as u64) as usize;
                let n = read_exact_sync(&src_handle, &mut buf[..to_read])?;
                if n == 0 {
                    break;
                }
                write_all_sync(&tmp_handle, &buf[..n])?;
                copied_allocated = copied_allocated.saturating_add(n as u64);
                remaining = remaining.saturating_sub(n as u64);
            }
        }
        Ok(copied_allocated)
    });

    drop(src_handle);
    let allocated_copied = match copy_res {
        Ok(v) => v,
        Err(err) => {
            drop(tmp_handle);
            let _ = fs::remove_file(&tmp_ext);
            return Err(err);
        }
    };

    commit_tmp_to_dst(
        tmp_handle,
        &tmp_ext,
        &tmp_wide,
        &entry.dst,
        &dst_wide,
        &entry.meta,
    )?;

    if verify_blake3 {
        verify_dst_hash(&entry.src, &entry.dst, None)?;
    }

    let skipped_holes = file_size.saturating_sub(allocated_copied);
    Ok(Some((allocated_copied, skipped_holes)))
}

fn try_clone_refs_extents_known_meta(
    entry: &WorkEntry,
    dst_caps: VolumeCapabilities,
    verify_blake3: bool,
) -> CopyResult<Option<u64>> {
    if !dst_caps.supports_block_refcounting || !same_volume(&entry.src, &entry.dst) {
        return Ok(None);
    }

    let file_size = entry.meta.size;
    let src_handle = open_src_sync(&entry.src)?;
    let tmp_ext = temp_path_for(&entry.dst);
    let tmp_wide = to_wide_null(&tmp_ext);
    let dst_wide = to_wide_null(&entry.dst);
    let tmp_handle = open_tmp_handle(&tmp_wide, FILE_FLAG_SEQUENTIAL_SCAN)?;

    if (entry.meta.attrs & FILE_ATTRIBUTE_SPARSE_FILE.0) != 0 && set_file_sparse(&tmp_handle).is_err()
    {
        drop(tmp_handle);
        let _ = fs::remove_file(&tmp_ext);
        return Ok(None);
    }

    if file_size > 0 {
        if let Err(err) = set_end_of_file(&tmp_handle, file_size) {
            drop(tmp_handle);
            let _ = fs::remove_file(&tmp_ext);
            return Err(err);
        }
    }

    let cluster = dst_caps.cluster_size.max(SECTOR_ALIGNMENT as u64);
    let aligned_len = (file_size / cluster) * cluster;
    let max_chunk = ((1024 * 1024 * 1024) / cluster).max(1) * cluster;

    let mut offset: u64 = 0;
    while offset < aligned_len {
        let chunk = (aligned_len - offset).min(max_chunk);
        let dup = DUPLICATE_EXTENTS_DATA {
            FileHandle: src_handle.raw(),
            SourceFileOffset: offset as i64,
            TargetFileOffset: offset as i64,
            ByteCount: chunk as i64,
        };
        let mut returned: u32 = 0;
        // SAFETY: `src_handle` et `tmp_handle` sont des handles valides sur le même volume; `dup` a le layout `DUPLICATE_EXTENTS_DATA`.
        let res = unsafe {
            DeviceIoControl(
                tmp_handle.raw(),
                FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                Some((&dup as *const DUPLICATE_EXTENTS_DATA).cast::<c_void>()),
                size_of::<DUPLICATE_EXTENTS_DATA>() as u32,
                None,
                0,
                Some(&mut returned),
                None,
            )
        };

        if let Err(err) = res {
            drop(tmp_handle);
            let _ = fs::remove_file(&tmp_ext);
            if is_fsctl_fallback_error(&err) || offset == 0 {
                return Ok(None);
            }
            return Err(WinError::from_windows("DeviceIoControl(FSCTL_DUPLICATE_EXTENTS_TO_FILE)", err).into());
        }
        offset = offset.saturating_add(chunk);
    }

    if file_size > aligned_len {
        let tail_len = (file_size - aligned_len) as usize;
        let tail_res = SCRATCH_BUF.with(|cell| -> CopyResult<()> {
            let mut buf = cell.borrow_mut();
            if buf.len() < tail_len {
                buf.resize(tail_len, 0);
            }
            set_file_pointer(&src_handle, aligned_len)?;
            set_file_pointer(&tmp_handle, aligned_len)?;
            let n = read_exact_sync(&src_handle, &mut buf[..tail_len])?;
            if n > 0 {
                write_all_sync(&tmp_handle, &buf[..n])?;
            }
            Ok(())
        });
        if let Err(err) = tail_res {
            drop(tmp_handle);
            let _ = fs::remove_file(&tmp_ext);
            return Err(err);
        }
    }

    drop(src_handle);
    commit_tmp_to_dst(
        tmp_handle,
        &tmp_ext,
        &tmp_wide,
        &entry.dst,
        &dst_wide,
        &entry.meta,
    )?;

    if verify_blake3 {
        verify_dst_hash(&entry.src, &entry.dst, None)?;
    }

    Ok(Some(file_size))
}

pub fn try_clone_refs_extents(
    src: &Path,
    dst: &Path,
    verify_blake3: bool,
) -> CopyResult<Option<u64>> {
    let src_ext = to_extended_path(src)?;
    let dst_ext = to_extended_path(dst)?;
    if let Some(parent) = dst_ext.parent() {
        ensure_dir_fast(parent)?;
    }
    let dst_caps = query_volume_capabilities(&dst_ext);
    if !dst_caps.supports_block_refcounting || !same_volume(&src_ext, &dst_ext) {
        return Ok(None);
    }
    let src_handle = open_src_sync(&src_ext)?;
    let meta = probe_handle_meta(&src_handle)?;
    drop(src_handle);

    let entry = WorkEntry {
        src: src_ext,
        dst: dst_ext,
        meta,
    };
    try_clone_refs_extents_known_meta(&entry, dst_caps, verify_blake3)
}

pub fn copy_path(src: &Path, dst: &Path, cfg: &CopyConfig) -> CopyResult<CopyReport> {
    let opts = CopyOptions::from(cfg);
    copy_path_with_options(src, dst, &opts)
}

pub fn copy_path_with_options(
    src: &Path,
    dst: &Path,
    opts: &CopyOptions,
) -> CopyResult<CopyReport> {
    let cfg = &opts.base;
    let start = Instant::now();
    let profile = detect_storage_profile(dst);
    let workers = cfg.workers.unwrap_or(profile.recommended_workers).max(1);
    let queue_depth = cfg
        .queue_depth
        .unwrap_or(profile.recommended_queue_depth)
        .clamp(1, 64);

    let src_ext = to_extended_path(src)?;
    let dst_ext = to_extended_path(dst)?;
    let meta = fs::metadata(&src_ext).map_err(|source| CopyError::Io {
        path: src.display().to_string(),
        source,
    })?;

    let is_same_disk = if meta.is_dir() {
        detect_disk_topology(&src_ext, &dst_ext).is_same_physical_disk()
    } else {
        same_volume(&src_ext, &dst_ext)
    };
    let (dst_caps, try_refs, allow_sparse) = if opts.clone_refs || opts.sparse {
        let caps = query_volume_capabilities(&dst_ext);
        let refs = opts.clone_refs && caps.supports_block_refcounting && same_volume(&src_ext, &dst_ext);
        let sparse = opts.sparse && caps.supports_sparse;
        (caps, refs, sparse)
    } else {
        (
            VolumeCapabilities {
                cluster_size: SECTOR_ALIGNMENT as u64,
                supports_sparse: false,
                supports_block_refcounting: false,
            },
            false,
            false,
        )
    };
    let prefer_ioring = (cfg.use_ioring || (meta.is_dir() && profile.ioring_available))
        && ioring_available_for_write();
    let sync_opts = SyncCheckOptions {
        verify_blake3: cfg.verify_sync_hash,
        mtime_tolerance_100ns: cfg.mtime_tolerance_100ns,
    };

    let files_copied = AtomicU64::new(0);
    let files_skipped = AtomicU64::new(0);
    let bytes_copied = AtomicU64::new(0);
    let no_buffering_files = AtomicU64::new(0);
    let sparse_files_copied = AtomicU64::new(0);
    let sparse_holes_skipped_bytes = AtomicU64::new(0);
    let refs_cloned_files = AtomicU64::new(0);
    let refs_cloned_bytes = AtomicU64::new(0);
    let ioring_used = AtomicBool::new(false);
    let mut large_pages_used = false;
    let mut cross_disk_double_buffered = false;

    // Garantit `no_buffering_files == 1` pour >= NO_BUFFERING_THRESHOLD sur NVMe et en mode `verify_blake3`,
    // tout en gardant les fichiers 1-64 MiB dans le moteur RAM-staged sur HDD/VHDX sans verify.
    let no_buffering_threshold = if cfg.verify_blake3 || profile.kind == StorageKind::Nvme {
        NO_BUFFERING_THRESHOLD
    } else {
        match profile.kind {
            StorageKind::Nvme => NO_BUFFERING_THRESHOLD,
            StorageKind::Ssd => 32 * 1024 * 1024,
            StorageKind::Hdd | StorageKind::Unknown => 64 * 1024 * 1024,
        }
    };

    if meta.is_file() {
        if cfg.sync && should_skip_sync(&src_ext, &dst_ext, sync_opts)? {
            files_skipped.store(1, Ordering::Relaxed);
        } else {
            if let Some(parent) = dst_ext.parent() {
                ensure_dir_fast(parent)?;
            }
            let src_handle = open_src_sync(&src_ext)?;
            let src_meta = probe_handle_meta(&src_handle)?;
            let entry = WorkEntry {
                src: src_ext,
                dst: dst_ext,
                meta: src_meta,
            };

            let mut handled = false;
            if try_refs {
                drop(src_handle);
                if let Some(cloned_bytes) =
                    try_clone_refs_extents_known_meta(&entry, dst_caps, cfg.verify_blake3)?
                {
                    files_copied.store(1, Ordering::Relaxed);
                    bytes_copied.store(cloned_bytes, Ordering::Relaxed);
                    refs_cloned_files.store(1, Ordering::Relaxed);
                    refs_cloned_bytes.store(cloned_bytes, Ordering::Relaxed);
                    handled = true;
                }
            } else if allow_sparse
                && (entry.meta.attrs & FILE_ATTRIBUTE_SPARSE_FILE.0) != 0
                && entry.meta.size > 0
            {
                if let Some((allocated_bytes, skipped_holes)) = try_copy_file_sparse_known_meta(
                    &entry,
                    Some(src_handle),
                    cfg.verify_blake3,
                )? {
                    files_copied.store(1, Ordering::Relaxed);
                    bytes_copied.store(allocated_bytes, Ordering::Relaxed);
                    sparse_files_copied.store(1, Ordering::Relaxed);
                    sparse_holes_skipped_bytes.store(skipped_holes, Ordering::Relaxed);
                    handled = true;
                }
            } else {
                drop(src_handle);
            }

            if !handled {
                if allow_sparse
                    && try_refs
                    && (entry.meta.attrs & FILE_ATTRIBUTE_SPARSE_FILE.0) != 0
                    && entry.meta.size > 0
                {
                    if let Some((allocated_bytes, skipped_holes)) =
                        try_copy_file_sparse_known_meta(&entry, None, cfg.verify_blake3)?
                    {
                        files_copied.store(1, Ordering::Relaxed);
                        bytes_copied.store(allocated_bytes, Ordering::Relaxed);
                        sparse_files_copied.store(1, Ordering::Relaxed);
                        sparse_holes_skipped_bytes.store(skipped_holes, Ordering::Relaxed);
                        handled = true;
                    }
                }
                if !handled {
                    let (bytes, nb, used_ir) = copy_file_known_meta(
                        &entry,
                        queue_depth,
                        cfg.verify_blake3,
                        no_buffering_threshold,
                        prefer_ioring,
                    )?;
                    files_copied.store(1, Ordering::Relaxed);
                    bytes_copied.store(bytes, Ordering::Relaxed);
                    if nb {
                        no_buffering_files.store(1, Ordering::Relaxed);
                    }
                    if used_ir {
                        ioring_used.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
    } else if meta.is_dir() {
        let src_profile = detect_storage_profile(src);
        let mut dirs: Vec<PathBuf> = Vec::new();
        let mut entries: Vec<WorkEntry> = Vec::new();
        let mut fallback_items: Vec<(PathBuf, PathBuf)> = Vec::new();

        let used_fast_scan =
            collect_tree_fast_win32(&src_ext, &dst_ext, &mut dirs, &mut entries).is_ok();
        if !used_fast_scan {
            dirs.clear();
            collect_tree(&src_ext, &dst_ext, &mut dirs, &mut fallback_items)?;
        }

        for dir in &dirs {
            ensure_dir_fast(dir)?;
        }

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .map_err(|e| CopyError::ThreadPool(e.to_string()))?;

        if !used_fast_scan {
            let per_file_qd = if fallback_items.len() > workers * 4 {
                (queue_depth / workers).clamp(2, 16)
            } else {
                queue_depth
            };
            pool.install(|| -> CopyResult<()> {
                fallback_items
                    .par_iter()
                    .try_for_each(|(s, d)| -> CopyResult<()> {
                        if cfg.sync && should_skip_sync(s, d, sync_opts)? {
                            files_skipped.fetch_add(1, Ordering::Relaxed);
                            return Ok(());
                        }
                        if try_refs {
                            if let Some(cloned_bytes) =
                                try_clone_refs_extents(s, d, cfg.verify_blake3)?
                            {
                                files_copied.fetch_add(1, Ordering::Relaxed);
                                bytes_copied.fetch_add(cloned_bytes, Ordering::Relaxed);
                                refs_cloned_files.fetch_add(1, Ordering::Relaxed);
                                refs_cloned_bytes.fetch_add(cloned_bytes, Ordering::Relaxed);
                                return Ok(());
                            }
                        }
                        if allow_sparse {
                            let src_h = open_src_sync(s)?;
                            let fmeta = probe_handle_meta(&src_h)?;
                            if (fmeta.attrs & FILE_ATTRIBUTE_SPARSE_FILE.0) != 0 && fmeta.size > 0 {
                                let w = WorkEntry {
                                    src: s.clone(),
                                    dst: d.clone(),
                                    meta: fmeta,
                                };
                                if let Some((allocated_bytes, skipped_holes)) =
                                    try_copy_file_sparse_known_meta(
                                        &w,
                                        Some(src_h),
                                        cfg.verify_blake3,
                                    )?
                                {
                                    files_copied.fetch_add(1, Ordering::Relaxed);
                                    bytes_copied.fetch_add(allocated_bytes, Ordering::Relaxed);
                                    sparse_files_copied.fetch_add(1, Ordering::Relaxed);
                                    sparse_holes_skipped_bytes
                                        .fetch_add(skipped_holes, Ordering::Relaxed);
                                    return Ok(());
                                }
                            }
                        }
                        let (bytes, nb, used_ir) = copy_file_with_threshold_ex(
                            s,
                            d,
                            per_file_qd,
                            cfg.verify_blake3,
                            no_buffering_threshold,
                            prefer_ioring,
                        )?;
                        files_copied.fetch_add(1, Ordering::Relaxed);
                        bytes_copied.fetch_add(bytes, Ordering::Relaxed);
                        if nb {
                            no_buffering_files.fetch_add(1, Ordering::Relaxed);
                        }
                        if used_ir {
                            ioring_used.store(true, Ordering::Relaxed);
                        }
                        Ok(())
                    })
            })?;
        } else {
            let entries = if cfg.sync {
                pool.install(|| -> CopyResult<Vec<WorkEntry>> {
                    entries
                        .into_par_iter()
                        .filter_map(|entry| {
                            match should_skip_sync_with_src_meta(
                                &entry.src,
                                &entry.dst,
                                entry.meta.size,
                                entry.meta.write,
                                sync_opts,
                            ) {
                                Ok(true) => {
                                    files_skipped.fetch_add(1, Ordering::Relaxed);
                                    None
                                }
                                Ok(false) => Some(Ok(entry)),
                                Err(err) => Some(Err(err)),
                            }
                        })
                        .collect()
                })?
            } else {
                entries
            };

            let entries = if try_refs && !entries.is_empty() {
                pool.install(|| -> CopyResult<Vec<WorkEntry>> {
                    entries
                        .into_par_iter()
                        .filter_map(|entry| {
                            match try_clone_refs_extents_known_meta(
                                &entry,
                                dst_caps,
                                cfg.verify_blake3,
                            ) {
                                Ok(Some(cloned_bytes)) => {
                                    files_copied.fetch_add(1, Ordering::Relaxed);
                                    bytes_copied.fetch_add(cloned_bytes, Ordering::Relaxed);
                                    refs_cloned_files.fetch_add(1, Ordering::Relaxed);
                                    refs_cloned_bytes.fetch_add(cloned_bytes, Ordering::Relaxed);
                                    None
                                }
                                Ok(None) => Some(Ok(entry)),
                                Err(err) => Some(Err(err)),
                            }
                        })
                        .collect()
                })?
            } else {
                entries
            };

            let mut sparse_items: Vec<WorkEntry> = Vec::new();
            let mut buffered_items: Vec<WorkEntry> = Vec::new();
            let mut large_nb_items: Vec<WorkEntry> = Vec::new();
            for entry in entries {
                if allow_sparse
                    && (entry.meta.attrs & FILE_ATTRIBUTE_SPARSE_FILE.0) != 0
                    && entry.meta.size > 0
                {
                    sparse_items.push(entry);
                } else if entry.meta.size >= no_buffering_threshold && entry.meta.size > 0 {
                    large_nb_items.push(entry);
                } else {
                    buffered_items.push(entry);
                }
            }

            if !sparse_items.is_empty() {
                let per_file_qd = if sparse_items.len() > workers {
                    (queue_depth / workers).clamp(4, 16)
                } else {
                    queue_depth
                };
                pool.install(|| -> CopyResult<()> {
                    sparse_items
                        .par_iter()
                        .try_for_each(|entry| -> CopyResult<()> {
                            if let Some((allocated_bytes, skipped_holes)) =
                                try_copy_file_sparse_known_meta(entry, None, cfg.verify_blake3)?
                            {
                                files_copied.fetch_add(1, Ordering::Relaxed);
                                bytes_copied.fetch_add(allocated_bytes, Ordering::Relaxed);
                                sparse_files_copied.fetch_add(1, Ordering::Relaxed);
                                sparse_holes_skipped_bytes
                                    .fetch_add(skipped_holes, Ordering::Relaxed);
                            } else {
                                let (bytes, nb, used_ir) = copy_file_known_meta(
                                    entry,
                                    per_file_qd,
                                    cfg.verify_blake3,
                                    no_buffering_threshold,
                                    prefer_ioring,
                                )?;
                                files_copied.fetch_add(1, Ordering::Relaxed);
                                bytes_copied.fetch_add(bytes, Ordering::Relaxed);
                                if nb {
                                    no_buffering_files.fetch_add(1, Ordering::Relaxed);
                                }
                                if used_ir {
                                    ioring_used.store(true, Ordering::Relaxed);
                                }
                            }
                            Ok(())
                        })
                })?;
            }

            let is_seek_sensitive = matches!(profile.kind, StorageKind::Hdd | StorageKind::Unknown)
                || matches!(src_profile.kind, StorageKind::Hdd | StorageKind::Unknown);

            if !is_same_disk && !buffered_items.is_empty() {
                cross_disk_double_buffered = true;
                let ram_budget = query_ram_staging_budget();
                let lp_used = run_cross_disk_double_buffered_waves(
                    buffered_items,
                    ram_budget,
                    &pool,
                    |e| e.meta.size,
                    read_entry_into_slice,
                    |e, bytes| {
                        let copied = copy_staged_slice_to_dst(e, bytes, cfg.verify_blake3)?;
                        files_copied.fetch_add(1, Ordering::Relaxed);
                        bytes_copied.fetch_add(copied, Ordering::Relaxed);
                        Ok(())
                    },
                    |e| {
                        let copied = copy_file_buffered_from_handle(e, None, cfg.verify_blake3)?;
                        files_copied.fetch_add(1, Ordering::Relaxed);
                        bytes_copied.fetch_add(copied, Ordering::Relaxed);
                        Ok(())
                    },
                )?;
                large_pages_used |= lp_used;
            } else if is_seek_sensitive {
                let lp_used = run_hdd_ram_staged_waves(
                    &buffered_items,
                    &pool,
                    cfg.verify_blake3,
                    &files_copied,
                    &bytes_copied,
                )?;
                large_pages_used |= lp_used;
            } else {
                let per_file_qd = if buffered_items.len() > workers {
                    (queue_depth / workers).clamp(4, 16)
                } else {
                    queue_depth
                };
                pool.install(|| -> CopyResult<()> {
                    buffered_items
                        .par_iter()
                        .try_for_each(|entry| -> CopyResult<()> {
                            let (bytes, nb, used_ir) = copy_file_known_meta(
                                entry,
                                per_file_qd,
                                cfg.verify_blake3,
                                no_buffering_threshold,
                                prefer_ioring,
                            )?;
                            files_copied.fetch_add(1, Ordering::Relaxed);
                            bytes_copied.fetch_add(bytes, Ordering::Relaxed);
                            if nb {
                                no_buffering_files.fetch_add(1, Ordering::Relaxed);
                            }
                            if used_ir {
                                ioring_used.store(true, Ordering::Relaxed);
                            }
                            Ok(())
                        })
                })?;
            }

            if !large_nb_items.is_empty() {
                if is_seek_sensitive && is_same_disk {
                    for entry in &large_nb_items {
                        let (copied, used_ir) = copy_file_large_known_meta(
                            entry,
                            queue_depth,
                            cfg.verify_blake3,
                            true,
                            prefer_ioring,
                        )?;
                        files_copied.fetch_add(1, Ordering::Relaxed);
                        bytes_copied.fetch_add(copied, Ordering::Relaxed);
                        no_buffering_files.fetch_add(1, Ordering::Relaxed);
                        if used_ir {
                            ioring_used.store(true, Ordering::Relaxed);
                        }
                    }
                } else {
                    let per_file_qd = if large_nb_items.len() > workers {
                        (queue_depth / workers).clamp(4, 16)
                    } else {
                        queue_depth
                    };
                    pool.install(|| -> CopyResult<()> {
                        large_nb_items
                            .par_iter()
                            .try_for_each(|entry| -> CopyResult<()> {
                                let (bytes, used_ir) = copy_file_large_known_meta(
                                    entry,
                                    per_file_qd,
                                    cfg.verify_blake3,
                                    true,
                                    prefer_ioring,
                                )?;
                                files_copied.fetch_add(1, Ordering::Relaxed);
                                bytes_copied.fetch_add(bytes, Ordering::Relaxed);
                                no_buffering_files.fetch_add(1, Ordering::Relaxed);
                                if used_ir {
                                    ioring_used.store(true, Ordering::Relaxed);
                                }
                                Ok(())
                            })
                    })?;
                }
            }
        }
    } else {
        return Err(CopyError::InvalidPath(src.display().to_string()));
    }

    let elapsed_secs = start.elapsed().as_secs_f64();
    let total_files = files_copied.load(Ordering::Relaxed);
    let total_bytes = bytes_copied.load(Ordering::Relaxed);
    let throughput_mib_s = if elapsed_secs > 0.0 {
        (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs
    } else {
        0.0
    };
    let files_per_sec = if elapsed_secs > 0.0 {
        total_files as f64 / elapsed_secs
    } else {
        0.0
    };

    let used_ioring = ioring_used.load(Ordering::Relaxed);
    let total_sparse_files = sparse_files_copied.load(Ordering::Relaxed);
    let total_sparse_holes = sparse_holes_skipped_bytes.load(Ordering::Relaxed);
    let total_refs_files = refs_cloned_files.load(Ordering::Relaxed);
    let total_refs_bytes = refs_cloned_bytes.load(Ordering::Relaxed);

    let engine = if total_refs_files > 0 && total_sparse_files > 0 {
        "refs-clone+sparse".to_string()
    } else if total_refs_files > 0 {
        "refs-block-clone".to_string()
    } else if total_sparse_files > 0 && total_files == total_sparse_files {
        "sparse-range-copy".to_string()
    } else {
        match (used_ioring, cross_disk_double_buffered, profile.ioring_available) {
            (true, true, _) => "ioring+cross-disk-double-buffer".to_string(),
            (true, false, _) => "ioring-batched".to_string(),
            (false, true, _) => "iocp+cross-disk-double-buffer".to_string(),
            (false, false, true) => "iocp-overlapped (ioring-detected)".to_string(),
            (false, false, false) => "iocp-overlapped (win10)".to_string(),
        }
    };

    Ok(CopyReport {
        engine,
        storage_profile: profile,
        workers_used: workers,
        queue_depth_used: queue_depth,
        files_copied: total_files,
        files_skipped: files_skipped.load(Ordering::Relaxed),
        bytes_copied: total_bytes,
        no_buffering_files: no_buffering_files.load(Ordering::Relaxed),
        verified_blake3: cfg.verify_blake3,
        same_physical_disk: is_same_disk,
        large_pages_used,
        ioring_used: used_ioring,
        sparse_files_copied: total_sparse_files,
        sparse_holes_skipped_bytes: total_sparse_holes,
        refs_cloned_files: total_refs_files,
        refs_cloned_bytes: total_refs_bytes,
        elapsed_ms: elapsed_secs * 1000.0,
        throughput_mib_s,
        files_per_sec,
    })
}

fn collect_tree(
    src_dir: &Path,
    dst_dir: &Path,
    dirs: &mut Vec<PathBuf>,
    files: &mut Vec<(PathBuf, PathBuf)>,
) -> CopyResult<()> {
    dirs.push(dst_dir.to_path_buf());
    let entries = fs::read_dir(src_dir).map_err(|source| CopyError::Io {
        path: src_dir.display().to_string(),
        source,
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|source| CopyError::Io {
            path: src_dir.display().to_string(),
            source,
        })?;
        let file_type = entry.file_type().map_err(|source| CopyError::Io {
            path: entry.path().display().to_string(),
            source,
        })?;
        let src_child = entry.path();
        let dst_child = dst_dir.join(entry.file_name());

        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_tree(&src_child, &dst_child, dirs, files)?;
        } else if file_type.is_file() {
            files.push((src_child, dst_child));
        }
    }
    Ok(())
}

pub fn hash_file_blake3(path: &Path) -> CopyResult<blake3::Hash> {
    let ext = to_extended_path(path)?;
    let full_share = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0;
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(full_share)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN.0)
        .open(&ext)
        .map_err(|source| CopyError::Io {
            path: ext.display().to_string(),
            source,
        })?;

    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_BUFFER_BYTES];
    loop {
        let n = file.read(&mut buf).map_err(|source| CopyError::Io {
            path: ext.display().to_string(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashBenchReport {
    pub path: String,
    pub files_hashed: u64,
    pub bytes_hashed: u64,
    pub combined_blake3: String,
    pub elapsed_ms: f64,
    pub throughput_mib_s: f64,
}

pub fn bench_hash_path(path: &Path) -> CopyResult<HashBenchReport> {
    let start = Instant::now();
    let ext = to_extended_path(path)?;
    let meta = fs::metadata(&ext).map_err(|source| CopyError::Io {
        path: path.display().to_string(),
        source,
    })?;

    let mut file_list = Vec::new();
    if meta.is_file() {
        file_list.push(ext.clone());
    } else if meta.is_dir() {
        let mut dirs = Vec::new();
        let mut pairs = Vec::new();
        collect_tree(&ext, &ext, &mut dirs, &mut pairs)?;
        file_list.extend(pairs.into_iter().map(|(s, _)| s));
        file_list.sort();
    } else {
        return Err(CopyError::InvalidPath(path.display().to_string()));
    }

    let results: Vec<(u64, blake3::Hash)> = file_list
        .par_iter()
        .map(|p| -> CopyResult<(u64, blake3::Hash)> {
            let sz = fs::metadata(p)
                .map_err(|source| CopyError::Io {
                    path: p.display().to_string(),
                    source,
                })?
                .len();
            let h = hash_file_blake3(p)?;
            Ok((sz, h))
        })
        .collect::<CopyResult<Vec<_>>>()?;

    let mut combined = blake3::Hasher::new();
    let mut total_bytes: u64 = 0;
    for (sz, h) in &results {
        total_bytes = total_bytes.saturating_add(*sz);
        combined.update(h.as_bytes());
    }

    let elapsed_secs = start.elapsed().as_secs_f64();
    let throughput_mib_s = if elapsed_secs > 0.0 {
        (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs
    } else {
        0.0
    };

    Ok(HashBenchReport {
        path: path.display().to_string(),
        files_hashed: results.len() as u64,
        bytes_hashed: total_bytes,
        combined_blake3: combined.finalize().to_hex().to_string(),
        elapsed_ms: elapsed_secs * 1000.0,
        throughput_mib_s,
    })
}

pub fn cleanup_temp_files(root: &Path) -> CopyResult<CleanupReport> {
    let ext = to_extended_path(root)?;
    let mut removed_files: u64 = 0;
    let mut reclaimed_bytes: u64 = 0;

    if !ext.exists() {
        return Ok(CleanupReport {
            root: root.display().to_string(),
            removed_files: 0,
            reclaimed_bytes: 0,
        });
    }

    if ext.is_file() {
        if ext.to_string_lossy().ends_with(TMP_SUFFIX) {
            let len = fs::metadata(&ext).map(|m| m.len()).unwrap_or(0);
            fs::remove_file(&ext).map_err(|source| CopyError::Io {
                path: ext.display().to_string(),
                source,
            })?;
            removed_files += 1;
            reclaimed_bytes += len;
        }
    } else if ext.is_dir() {
        cleanup_dir_recursive(&ext, &mut removed_files, &mut reclaimed_bytes)?;
    }

    Ok(CleanupReport {
        root: root.display().to_string(),
        removed_files,
        reclaimed_bytes,
    })
}

fn cleanup_dir_recursive(
    dir: &Path,
    removed_files: &mut u64,
    reclaimed_bytes: &mut u64,
) -> CopyResult<()> {
    let entries = fs::read_dir(dir).map_err(|source| CopyError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|source| CopyError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let ft = entry.file_type().map_err(|source| CopyError::Io {
            path: entry.path().display().to_string(),
            source,
        })?;
        let path = entry.path();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            cleanup_dir_recursive(&path, removed_files, reclaimed_bytes)?;
        } else if ft.is_file() && entry.file_name().to_string_lossy().ends_with(TMP_SUFFIX) {
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            fs::remove_file(&path).map_err(|source| CopyError::Io {
                path: path.display().to_string(),
                source,
            })?;
            *removed_files += 1;
            *reclaimed_bytes += len;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_temp_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "win_turbo_fast_copy_{tag}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn copy_small_and_large_unaligned_files_with_blake3_verify() {
        let root = make_temp_dir("iocp_verify");
        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        fs::create_dir_all(&src_dir).unwrap();

        File::create(src_dir.join("empty.bin")).unwrap();

        let small_data: Vec<u8> = (0..13_337usize)
            .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
            .collect();
        fs::write(src_dir.join("small.bin"), &small_data).unwrap();

        let large_size = (NO_BUFFERING_THRESHOLD as usize) + 137;
        let large_data: Vec<u8> = (0..large_size)
            .map(|i| ((i.wrapping_mul(17) ^ (i >> 8)) & 0xFF) as u8)
            .collect();
        fs::write(src_dir.join("large.bin"), &large_data).unwrap();

        let cfg = CopyConfig {
            verify_blake3: true,
            workers: Some(2),
            queue_depth: Some(4),
            ..Default::default()
        };
        let report = copy_path(&src_dir, &dst_dir, &cfg).expect("copy_path must succeed");
        assert_eq!(report.files_copied, 3);
        assert_eq!(report.files_skipped, 0);
        assert_eq!(report.no_buffering_files, 1);
        assert_eq!(report.bytes_copied, (small_data.len() + large_data.len()) as u64);

        assert_eq!(fs::metadata(dst_dir.join("empty.bin")).unwrap().len(), 0);
        assert_eq!(
            fs::metadata(dst_dir.join("large.bin")).unwrap().len(),
            large_size as u64
        );
        assert_eq!(
            hash_file_blake3(&src_dir.join("large.bin")).unwrap(),
            hash_file_blake3(&dst_dir.join("large.bin")).unwrap()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cleanup_removes_only_fastcopy_tmp_files() {
        let root = make_temp_dir("cleanup");
        let sub = root.join("nested");
        fs::create_dir_all(&sub).unwrap();

        let keep = sub.join("valid.dat");
        let tmp1 = root.join(format!("partial.bin{TMP_SUFFIX}"));
        let tmp2 = sub.join(format!("interrupted.dat{TMP_SUFFIX}"));
        fs::write(&keep, b"keep-me").unwrap();
        fs::write(&tmp1, b"12345").unwrap();
        fs::write(&tmp2, b"678901").unwrap();

        let rep = cleanup_temp_files(&root).expect("cleanup must succeed");
        assert_eq!(rep.removed_files, 2);
        assert_eq!(rep.reclaimed_bytes, 11);
        assert!(keep.exists());
        assert!(!tmp1.exists());
        assert!(!tmp2.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn long_path_over_260_chars_copies_and_hashes_cleanly() {
        let root = make_temp_dir("longpath");
        let mut deep_src = root.join("s");
        let mut deep_dst = root.join("d");
        for i in 0..8 {
            let seg = format!("segment_{i:02}_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
            deep_src = deep_src.join(&seg);
            deep_dst = deep_dst.join(&seg);
        }
        let src_file = deep_src.join("long_payload_file.bin");
        let dst_file = deep_dst.join("long_payload_file.bin");
        assert!(
            src_file.to_string_lossy().len() > 260,
            "test path must exceed MAX_PATH"
        );

        let ext_src_dir = to_extended_path(&deep_src).unwrap();
        fs::create_dir_all(&ext_src_dir).unwrap();
        let ext_src_file = to_extended_path(&src_file).unwrap();
        let mut f = File::create(&ext_src_file).unwrap();
        f.write_all(b"win-turbo-long-path-payload").unwrap();
        drop(f);

        let (bytes, _) = copy_file_iocp(&src_file, &dst_file, 2, true).expect("long path copy");
        assert_eq!(bytes, 27);
        assert_eq!(
            hash_file_blake3(&src_file).unwrap(),
            hash_file_blake3(&dst_file).unwrap()
        );

        let ext_root = to_extended_path(&root).unwrap();
        let _ = fs::remove_dir_all(&ext_root);
    }

    #[test]
    fn volume_disk_extents_and_same_physical_disk_on_temp_dir() {
        let root = make_temp_dir("disk_extents");
        let src = root.join("src");
        let nonexistent_dst = root.join("does_not_exist_yet").join("dst");
        fs::create_dir_all(&src).unwrap();

        let src_disks = volume_disk_extents(&src).expect("temp dir should resolve disk extents");
        assert!(!src_disks.is_empty(), "volume should have >= 1 physical disk");

        let dst_disks =
            volume_disk_extents(&nonexistent_dst).expect("ancestor resolution must find disk extents");
        assert_eq!(src_disks, dst_disks);
        assert!(same_physical_disk(&src, &nonexistent_dst));
        assert!(matches!(
            detect_disk_topology(&src, &nonexistent_dst),
            DiskTopology::SamePhysicalDisk { .. }
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn staging_slab_allocates_slices_and_falls_back_cleanly() {
        let mut slab = StagingSlab::allocate(16 * 1024).expect("slab allocation must succeed");
        assert!(slab.capacity() >= 16 * 1024);
        assert_eq!(slab.remaining(), slab.capacity());

        let (off1, s1) = slab.alloc_slice_mut(100).expect("first slice fits");
        assert_eq!(off1, 0);
        s1.fill(0xAA);

        let (off2, s2) = slab.alloc_slice_mut(200).expect("second slice fits");
        assert_eq!(off2, SECTOR_ALIGNMENT);
        s2.fill(0xBB);

        assert_eq!(slab.slice(off1, 100)[0], 0xAA);
        assert_eq!(slab.slice(off2, 200)[199], 0xBB);

        slab.reset();
        assert_eq!(slab.remaining(), slab.capacity());
        // Sur Win10/11 sans privilège SeLockMemoryPrivilege, large_pages vaut false (repli 4 KiB).
        let _ = slab.used_large_pages();

        let _ = slab.alloc_slice_mut(slab.capacity() + 1).is_none();
        assert!(slab.alloc_slice_mut(slab.capacity() + 1).is_none());
    }

    #[test]
    fn sync_skips_identical_and_updates_when_size_mtime_or_hash_differs() {
        let root = make_temp_dir("sync_mode");
        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        fs::create_dir_all(&src_dir).unwrap();

        let a_src = src_dir.join("alpha.bin");
        let b_src = src_dir.join("beta.bin");
        fs::write(&a_src, b"alpha-payload-1234").unwrap();
        fs::write(&b_src, b"beta-payload-5678").unwrap();

        let sync_cfg = CopyConfig {
            sync: true,
            workers: Some(2),
            queue_depth: Some(4),
            ..Default::default()
        };

        // 1) Copie initiale: rien n'est sauté.
        let r1 = copy_path(&src_dir, &dst_dir, &sync_cfg).expect("initial sync copy");
        assert_eq!(r1.files_copied, 2);
        assert_eq!(r1.files_skipped, 0);

        // 2) Deuxième passe sans modification: tout est sauté.
        let r2 = copy_path(&src_dir, &dst_dir, &sync_cfg).expect("second sync pass");
        assert_eq!(r2.files_copied, 0);
        assert_eq!(r2.files_skipped, 2);
        assert!(should_skip_sync(&a_src, &dst_dir.join("alpha.bin"), SyncCheckOptions::default()).unwrap());

        // 3) Modification de taille sur alpha.bin -> seul alpha.bin est recopié.
        fs::write(&a_src, b"alpha-payload-1234-extended").unwrap();
        let r3 = copy_path(&src_dir, &dst_dir, &sync_cfg).expect("size change sync pass");
        assert_eq!(r3.files_copied, 1);
        assert_eq!(r3.files_skipped, 1);
        assert_eq!(
            fs::read(dst_dir.join("alpha.bin")).unwrap(),
            b"alpha-payload-1234-extended"
        );

        // 4) Modification du contenu de beta.bin en conservant EXACTEMENT la même taille et le même mtime.
        let orig_mtime = fs::metadata(&b_src).unwrap().modified().unwrap();
        fs::write(&b_src, b"BETA-PAYLOAD-5678").unwrap();
        OpenOptions::new()
            .write(true)
            .open(&b_src)
            .unwrap()
            .set_modified(orig_mtime)
            .unwrap();

        // Sans vérification BLAKE3, taille + mtime identiques -> sauté.
        let r4 = copy_path(&src_dir, &dst_dir, &sync_cfg).expect("metadata-only sync pass");
        assert_eq!(r4.files_copied, 0);
        assert_eq!(r4.files_skipped, 2);

        // Avec `--verify-sync-hash`, la divergence BLAKE3 force la mise à jour de beta.bin.
        let hash_sync_cfg = CopyConfig {
            sync: true,
            verify_sync_hash: true,
            workers: Some(2),
            queue_depth: Some(4),
            ..Default::default()
        };
        let r5 = copy_path(&src_dir, &dst_dir, &hash_sync_cfg).expect("hash-verified sync pass");
        assert_eq!(r5.files_copied, 1);
        assert_eq!(r5.files_skipped, 1);
        assert_eq!(fs::read(dst_dir.join("beta.bin")).unwrap(), b"BETA-PAYLOAD-5678");

        // 5) Modification du mtime uniquement (même taille, même contenu) -> re-copié.
        let bumped_mtime = orig_mtime + std::time::Duration::from_secs(5);
        OpenOptions::new()
            .write(true)
            .open(&b_src)
            .unwrap()
            .set_modified(bumped_mtime)
            .unwrap();
        let r6 = copy_path(&src_dir, &dst_dir, &sync_cfg).expect("mtime change sync pass");
        assert_eq!(r6.files_copied, 1);
        assert_eq!(r6.files_skipped, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cross_disk_double_buffered_waves_transfers_multi_wave_and_oversized() {
        let root = make_temp_dir("double_buffer");
        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let mut entries = Vec::new();
        for i in 0..6u32 {
            let size = if i == 3 { 12_000 } else { 3_000 };
            let payload: Vec<u8> = (0..size).map(|k| ((k + i as usize) & 0xFF) as u8).collect();
            let s = src_dir.join(format!("f_{i}.bin"));
            let d = dst_dir.join(format!("f_{i}.bin"));
            fs::write(&s, &payload).unwrap();
            // SAFETY: `WIN32_FILE_ATTRIBUTE_DATA` est un POD C zéro-initialisable.
            let mut attr_data: WIN32_FILE_ATTRIBUTE_DATA = unsafe { zeroed() };
            let s_wide = to_wide_null(to_extended_path(&s).unwrap());
            // SAFETY: `s_wide` est NUL-terminé; `attr_data` correspond à `GetFileExInfoStandard`.
            unsafe {
                GetFileAttributesExW(
                    PCWSTR(s_wide.as_ptr()),
                    GetFileExInfoStandard,
                    (&mut attr_data as *mut WIN32_FILE_ATTRIBUTE_DATA).cast::<c_void>(),
                )
            }
            .unwrap();
            entries.push(WorkEntry {
                src: to_extended_path(&s).unwrap(),
                dst: to_extended_path(&d).unwrap(),
                meta: SourceFileMeta {
                    size: size as u64,
                    attrs: attr_data.dwFileAttributes,
                    creation: attr_data.ftCreationTime,
                    access: attr_data.ftLastAccessTime,
                    write: attr_data.ftLastWriteTime,
                },
            });
        }

        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
        let copied_files = AtomicU64::new(0);
        let copied_bytes = AtomicU64::new(0);

        // Budget total 16 KiB -> 2 slabs de 8 KiB: force plusieurs vagues + 1 fichier oversized (12_000 > 8_192).
        run_cross_disk_double_buffered_waves(
            entries,
            16 * 1024,
            &pool,
            |e| e.meta.size,
            read_entry_into_slice,
            |e, bytes| {
                let n = copy_staged_slice_to_dst(e, bytes, true)?;
                copied_files.fetch_add(1, Ordering::Relaxed);
                copied_bytes.fetch_add(n, Ordering::Relaxed);
                Ok(())
            },
            |e| {
                let n = copy_file_buffered_from_handle(e, None, true)?;
                copied_files.fetch_add(1, Ordering::Relaxed);
                copied_bytes.fetch_add(n, Ordering::Relaxed);
                Ok(())
            },
        )
        .expect("double-buffered waves must succeed");

        assert_eq!(copied_files.load(Ordering::Relaxed), 6);
        assert_eq!(copied_bytes.load(Ordering::Relaxed), 5 * 3_000 + 12_000);
        for i in 0..6u32 {
            assert_eq!(
                hash_file_blake3(&src_dir.join(format!("f_{i}.bin"))).unwrap(),
                hash_file_blake3(&dst_dir.join(format!("f_{i}.bin"))).unwrap()
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ioring_flag_falls_back_gracefully_without_runtime_errors() {
        let root = make_temp_dir("ioring_fallback");
        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        fs::create_dir_all(&src_dir).unwrap();

        let large_size = (NO_BUFFERING_THRESHOLD as usize) + 513;
        let large_data: Vec<u8> = (0..large_size)
            .map(|i| ((i.wrapping_mul(29) ^ (i >> 5)) & 0xFF) as u8)
            .collect();
        fs::write(src_dir.join("payload.bin"), &large_data).unwrap();

        let cfg = CopyConfig {
            verify_blake3: true,
            use_ioring: true,
            workers: Some(2),
            queue_depth: Some(4),
            ..Default::default()
        };
        let report = copy_path(&src_dir, &dst_dir, &cfg).expect("copy with use_ioring must succeed");
        assert_eq!(report.files_copied, 1);
        assert_eq!(report.bytes_copied, large_size as u64);
        assert_eq!(report.ioring_used, supports_ioring_write());
        assert_eq!(
            hash_file_blake3(&src_dir.join("payload.bin")).unwrap(),
            hash_file_blake3(&dst_dir.join("payload.bin")).unwrap()
        );

        let _ = fs::remove_dir_all(&root);
    }

    fn create_test_sparse_file(path: &Path, logical_size: u64, hole_offset: u64, hole_len: u64) {
        let ext = to_extended_path(path).unwrap();
        let wide = to_wide_null(&ext);
        // SAFETY: `wide` est UTF-16 NUL-terminé; création d'un fichier temporaire de test en écriture.
        let raw = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                HANDLE::default(),
            )
        }
        .expect("CreateFileW sparse test file");
        // SAFETY: `raw` vient d'être retourné par `CreateFileW`.
        let handle = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(sparse test)") }.unwrap();

        set_file_sparse(&handle).expect("FSCTL_SET_SPARSE must succeed on NTFS temp volume");
        set_end_of_file(&handle, logical_size).expect("set_end_of_file sparse test");

        // Données connues avant et après le trou creux.
        let head_pattern: Vec<u8> = (0..128 * 1024usize)
            .map(|i| ((i.wrapping_mul(19) ^ (i >> 4)) & 0xFF) as u8)
            .collect();
        set_file_pointer(&handle, 0).unwrap();
        write_all_sync(&handle, &head_pattern).unwrap();

        let tail_offset = hole_offset + hole_len;
        let tail_len = logical_size.saturating_sub(tail_offset) as usize;
        let tail_pattern: Vec<u8> = (0..tail_len)
            .map(|i| ((i.wrapping_mul(43) ^ (i >> 6)) & 0xFF) as u8)
            .collect();
        set_file_pointer(&handle, tail_offset).unwrap();
        write_all_sync(&handle, &tail_pattern).unwrap();

        set_file_zero_data(&handle, hole_offset, hole_len)
            .expect("FSCTL_SET_ZERO_DATA must punch sparse hole");
    }

    #[test]
    fn sparse_copy_preserves_holes_and_blake3_hash() {
        let root = make_temp_dir("sparse_single");
        let caps = query_volume_capabilities(&root);
        if !caps.supports_sparse {
            let _ = fs::remove_dir_all(&root);
            return;
        }

        let src = root.join("sparse_8mib.bin");
        let dst = root.join("sparse_8mib_copy.bin");
        let logical_size: u64 = 8 * 1024 * 1024;
        let hole_offset: u64 = 1024 * 1024;
        let hole_len: u64 = 6 * 1024 * 1024;
        create_test_sparse_file(&src, logical_size, hole_offset, hole_len);

        let opts = CopyOptions {
            base: CopyConfig {
                verify_blake3: true,
                workers: Some(2),
                queue_depth: Some(4),
                ..Default::default()
            },
            sparse: true,
            clone_refs: false,
        };
        let report = copy_path_with_options(&src, &dst, &opts).expect("sparse copy must succeed");
        assert_eq!(report.files_copied, 1);
        assert_eq!(report.sparse_files_copied, 1);
        assert!(
            report.sparse_holes_skipped_bytes >= 5 * 1024 * 1024,
            "expected multi-MiB hole skipped, got {}",
            report.sparse_holes_skipped_bytes
        );
        assert_eq!(fs::metadata(&dst).unwrap().len(), logical_size);
        assert_eq!(
            hash_file_blake3(&src).unwrap(),
            hash_file_blake3(&dst).unwrap()
        );

        let dst_ext = to_extended_path(&dst).unwrap();
        let dst_h = open_src_sync(&dst_ext).unwrap();
        let dst_meta = probe_handle_meta(&dst_h).unwrap();
        assert_ne!(
            dst_meta.attrs & FILE_ATTRIBUTE_SPARSE_FILE.0,
            0,
            "destination file must retain FILE_ATTRIBUTE_SPARSE_FILE"
        );
        let dst_ranges = query_allocated_ranges(&dst_h, logical_size).unwrap();
        let dst_alloc_bytes: u64 = dst_ranges
            .iter()
            .filter_map(|r| u64::try_from(r.Length).ok())
            .sum();
        assert!(
            dst_alloc_bytes < logical_size,
            "destination allocated bytes ({dst_alloc_bytes}) must be < logical size ({logical_size})"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sparse_directory_tree_copies_sparse_and_regular_files() {
        let root = make_temp_dir("sparse_tree");
        let caps = query_volume_capabilities(&root);
        if !caps.supports_sparse {
            let _ = fs::remove_dir_all(&root);
            return;
        }

        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        fs::create_dir_all(&src_dir).unwrap();

        let logical_size: u64 = 8 * 1024 * 1024;
        create_test_sparse_file(
            &src_dir.join("vm_disk.raw"),
            logical_size,
            1024 * 1024,
            6 * 1024 * 1024,
        );
        let regular_data: Vec<u8> = (0..65_537usize).map(|i| (i & 0xFF) as u8).collect();
        fs::write(src_dir.join("regular.bin"), &regular_data).unwrap();

        let opts = CopyOptions {
            base: CopyConfig {
                verify_blake3: true,
                workers: Some(2),
                queue_depth: Some(4),
                ..Default::default()
            },
            sparse: true,
            clone_refs: false,
        };
        let report =
            copy_path_with_options(&src_dir, &dst_dir, &opts).expect("sparse dir copy succeeds");
        assert_eq!(report.files_copied, 2);
        assert_eq!(report.sparse_files_copied, 1);
        assert!(report.sparse_holes_skipped_bytes >= 5 * 1024 * 1024);
        assert_eq!(
            hash_file_blake3(&src_dir.join("vm_disk.raw")).unwrap(),
            hash_file_blake3(&dst_dir.join("vm_disk.raw")).unwrap()
        );
        assert_eq!(
            hash_file_blake3(&src_dir.join("regular.bin")).unwrap(),
            hash_file_blake3(&dst_dir.join("regular.bin")).unwrap()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refs_block_clone_falls_back_gracefully_on_ntfs() {
        let root = make_temp_dir("refs_fallback");
        let src = root.join("source.bin");
        let dst_direct = root.join("direct_clone.bin");
        let dst_copy = root.join("copy_fallback.bin");

        let payload: Vec<u8> = (0..128 * 1024usize)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xFF) as u8)
            .collect();
        fs::write(&src, &payload).unwrap();

        let caps = query_volume_capabilities(&root);
        let direct_res = try_clone_refs_extents(&src, &dst_direct, true)
            .expect("try_clone_refs_extents must not error on NTFS fallback");
        if !caps.supports_block_refcounting {
            assert_eq!(direct_res, None);
            assert!(!dst_direct.exists());
        } else {
            assert_eq!(direct_res, Some(payload.len() as u64));
            assert_eq!(
                hash_file_blake3(&src).unwrap(),
                hash_file_blake3(&dst_direct).unwrap()
            );
        }

        let opts = CopyOptions {
            base: CopyConfig {
                verify_blake3: true,
                workers: Some(2),
                queue_depth: Some(4),
                ..Default::default()
            },
            sparse: true,
            clone_refs: true,
        };
        let report =
            copy_path_with_options(&src, &dst_copy, &opts).expect("copy with clone_refs succeeds");
        assert_eq!(report.files_copied, 1);
        assert_eq!(report.bytes_copied, payload.len() as u64);
        assert_eq!(
            hash_file_blake3(&src).unwrap(),
            hash_file_blake3(&dst_copy).unwrap()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_options_from_copy_config_preserves_defaults() {
        let cfg = CopyConfig {
            verify_blake3: true,
            workers: Some(4),
            queue_depth: Some(8),
            sync: true,
            verify_sync_hash: true,
            mtime_tolerance_100ns: 10,
            use_ioring: false,
        };
        let opts = CopyOptions::from(&cfg);
        assert!(opts.base.verify_blake3);
        assert_eq!(opts.base.workers, Some(4));
        assert_eq!(opts.base.queue_depth, Some(8));
        assert!(opts.base.sync);
        assert!(opts.base.verify_sync_hash);
        assert_eq!(opts.base.mtime_tolerance_100ns, 10);
        assert!(!opts.sparse);
        assert!(!opts.clone_refs);
    }
}
