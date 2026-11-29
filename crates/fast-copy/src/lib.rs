#![cfg(windows)]

use std::alloc::{alloc, dealloc, Layout};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{query_ioring_capabilities, to_wide_null, OwnedHandle, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_HANDLE_EOF, ERROR_IO_PENDING, FILETIME, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FileEndOfFileInfo, GetFileAttributesW, GetFileSizeEx, GetFileTime, MoveFileExW,
    ReadFile, SetFileAttributesW, SetFileInformationByHandle, SetFileTime, WriteFile,
    CREATE_ALWAYS, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM,
    FILE_ATTRIBUTE_TEMPORARY, FILE_END_OF_FILE_INFO, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING,
    OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::IOCTL_STORAGE_QUERY_PROPERTY;
use windows::Win32::System::Threading::INFINITE;
use windows::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, DeviceIoControl, GetQueuedCompletionStatus, OVERLAPPED,
};

pub const TMP_SUFFIX: &str = ".fastcopy.tmp";
pub const SECTOR_ALIGNMENT: usize = 4096;
pub const NO_BUFFERING_THRESHOLD: u64 = 4 * 1024 * 1024;
const LARGE_CHUNK_BYTES: usize = 1024 * 1024;
const MEDIUM_CHUNK_BYTES: usize = 256 * 1024;
const HASH_BUFFER_BYTES: usize = 1024 * 1024;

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
        StorageKind::Nvme => (logical_cpus.clamp(4, 16), 64),
        StorageKind::Ssd => (logical_cpus.clamp(4, 12), 32),
        StorageKind::Hdd => (2, 4),
        StorageKind::Unknown => (logical_cpus.clamp(2, 3), 8),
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

#[derive(Debug, Clone, Default)]
pub struct CopyConfig {
    pub verify_blake3: bool,
    pub workers: Option<usize>,
    pub queue_depth: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopyReport {
    pub engine: String,
    pub storage_profile: StorageProfile,
    pub workers_used: usize,
    pub queue_depth_used: usize,
    pub files_copied: u64,
    pub bytes_copied: u64,
    pub no_buffering_files: u64,
    pub verified_blake3: bool,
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
    let src_ext = to_extended_path(src)?;
    let dst_ext = to_extended_path(dst)?;
    let tmp_ext = temp_path_for(&dst_ext);

    if let Some(parent) = dst_ext.parent() {
        fs::create_dir_all(parent).map_err(|source| CopyError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let src_wide = to_wide_null(&src_ext);
    let dst_wide = to_wide_null(&dst_ext);
    let tmp_wide = to_wide_null(&tmp_ext);

    // SAFETY: `src_wide` est une chaîne UTF-16 NUL-terminée valide.
    let src_attrs = unsafe { GetFileAttributesW(PCWSTR(src_wide.as_ptr())) };

    let (file_size, creation_ft, access_ft, write_ft) = {
        // SAFETY: Ouverture en lecture seule avec partage complet.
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
        .map_err(|e| WinError::from_windows("CreateFileW(src probe)", e))?;
        // SAFETY: `raw` est un handle valide retourné par `CreateFileW`.
        let h = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(src probe)")? };

        let mut size_i64: i64 = 0;
        // SAFETY: `h.raw()` et `&mut size_i64` sont valides.
        unsafe { GetFileSizeEx(h.raw(), &mut size_i64) }
            .map_err(|e| WinError::from_windows("GetFileSizeEx", e))?;

        let mut c_ft = FILETIME::default();
        let mut a_ft = FILETIME::default();
        let mut w_ft = FILETIME::default();
        // SAFETY: Les pointeurs `FILETIME` sont valides.
        unsafe { GetFileTime(h.raw(), Some(&mut c_ft), Some(&mut a_ft), Some(&mut w_ft)) }
            .map_err(|e| WinError::from_windows("GetFileTime", e))?;

        (size_i64.max(0) as u64, c_ft, a_ft, w_ft)
    };

    let use_no_buffering = file_size >= no_buffering_threshold;
    let mut in_flight_src_hash: Option<blake3::Hash> = None;

    if file_size == 0 {
        if verify_blake3 {
            in_flight_src_hash = Some(blake3::Hasher::new().finalize());
        }
        // SAFETY: Crée un fichier temporaire vide avant renommage atomique.
        let raw_tmp = unsafe {
            CreateFileW(
                PCWSTR(tmp_wide.as_ptr()),
                GENERIC_WRITE.0,
                FILE_SHARE_READ,
                None,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                HANDLE::default(),
            )
        }
        .map_err(|e| WinError::from_windows("CreateFileW(tmp empty)", e))?;
        // SAFETY: `raw_tmp` est un handle de fichier valide.
        let tmp_handle = unsafe { OwnedHandle::from_raw(raw_tmp, "CreateFileW(tmp empty)")? };
        set_end_of_file(&tmp_handle, 0)?;
        // SAFETY: `tmp_handle` est ouvert avec `GENERIC_WRITE`.
        let _ = unsafe {
            SetFileTime(
                tmp_handle.raw(),
                Some(&creation_ft),
                Some(&access_ft),
                Some(&write_ft),
            )
        };
        drop(tmp_handle);
    } else {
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
        let src_handle =
            unsafe { OwnedHandle::from_raw(raw_src, "CreateFileW(src overlapped)")? };

        // SAFETY: Ouverture destination temporaire en mode asynchrone OVERLAPPED.
        let raw_tmp = unsafe {
            CreateFileW(
                PCWSTR(tmp_wide.as_ptr()),
                GENERIC_WRITE.0,
                FILE_SHARE_READ,
                None,
                CREATE_ALWAYS,
                io_flags,
                HANDLE::default(),
            )
        }
        .map_err(|e| WinError::from_windows("CreateFileW(tmp overlapped)", e))?;
        // SAFETY: `raw_tmp` est un handle valide.
        let tmp_handle =
            unsafe { OwnedHandle::from_raw(raw_tmp, "CreateFileW(tmp overlapped)")? };

        let prealloc_size = if use_no_buffering {
            round_up_u64(file_size, SECTOR_ALIGNMENT as u64)
        } else {
            file_size
        };

        match run_iocp_transfer(
            &src_handle,
            &tmp_handle,
            file_size,
            prealloc_size,
            queue_depth,
            use_no_buffering,
            verify_blake3,
        ) {
            Ok(h) => in_flight_src_hash = h,
            Err(err) => {
                drop(tmp_handle);
                let _ = fs::remove_file(&tmp_ext);
                return Err(err);
            }
        }

        if use_no_buffering && prealloc_size != file_size {
            if let Err(err) = set_end_of_file(&tmp_handle, file_size) {
                drop(tmp_handle);
                let _ = fs::remove_file(&tmp_ext);
                return Err(err);
            }
        }

        // SAFETY: Préserve les timestamps d'origine avant fermeture du handle temporaire.
        let _ = unsafe {
            SetFileTime(
                tmp_handle.raw(),
                Some(&creation_ft),
                Some(&access_ft),
                Some(&write_ft),
            )
        };
        drop(tmp_handle);
        drop(src_handle);
    }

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
        let _ = fs::remove_file(&tmp_ext);
        return Err(WinError::from_windows("MoveFileExW", err).into());
    }

    if src_attrs != INVALID_FILE_ATTRIBUTES {
        let preserved = src_attrs & PRESERVED_ATTR_MASK;
        if preserved != 0 {
            // SAFETY: Applique les attributs Win32 préservables sur la destination finale.
            let _ = unsafe {
                SetFileAttributesW(
                    PCWSTR(dst_wide.as_ptr()),
                    FILE_FLAGS_AND_ATTRIBUTES(preserved),
                )
            };
        }
    }

    if verify_blake3 {
        let src_hash = match in_flight_src_hash {
            Some(h) => h,
            None => hash_file_blake3(&src_ext)?,
        };
        let dst_hash = hash_file_blake3(&dst_ext)?;
        if src_hash != dst_hash {
            return Err(CopyError::HashMismatch {
                dst: dst.display().to_string(),
                src_hash: src_hash.to_hex().to_string(),
                dst_hash: dst_hash.to_hex().to_string(),
            });
        }
    }

    Ok((file_size, use_no_buffering))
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
    let pool = IoSlotPool::new(slot_count, chunk_bytes);

    let mut next_offset: u64 = 0;
    let mut in_flight: usize = 0;
    let mut hasher = if compute_src_hash {
        Some(blake3::Hasher::new())
    } else {
        None
    };
    let mut next_hash_offset: u64 = 0;
    let mut pending_hash_chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();

    for idx in 0..pool.len() {
        if next_offset >= file_size {
            break;
        }
        let slot_ptr = pool.ptr(idx);
        // SAFETY: Le slot vient d'être alloué et n'a aucun I/O actif.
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
                                next_hash_offset = next_hash_offset.saturating_add(buf.len() as u64);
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
                        submit_read(src_handle, slot_ptr, next_offset, file_size, use_no_buffering)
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
}

pub fn copy_path(src: &Path, dst: &Path, cfg: &CopyConfig) -> CopyResult<CopyReport> {
    let start = Instant::now();
    let profile = detect_storage_profile(dst);
    let workers = cfg.workers.unwrap_or(profile.recommended_workers).max(1);
    let queue_depth = cfg
        .queue_depth
        .unwrap_or(profile.recommended_queue_depth)
        .clamp(1, 64);

    let src_ext = to_extended_path(src)?;
    let meta = fs::metadata(&src_ext).map_err(|source| CopyError::Io {
        path: src.display().to_string(),
        source,
    })?;

    let files_copied = AtomicU64::new(0);
    let bytes_copied = AtomicU64::new(0);
    let no_buffering_files = AtomicU64::new(0);

    let no_buffering_threshold = match profile.kind {
        StorageKind::Nvme => NO_BUFFERING_THRESHOLD,
        StorageKind::Ssd => 16 * 1024 * 1024,
        StorageKind::Hdd | StorageKind::Unknown => 64 * 1024 * 1024,
    };

    if meta.is_file() {
        let (bytes, nb) = copy_file_with_threshold(
            src,
            dst,
            queue_depth,
            cfg.verify_blake3,
            no_buffering_threshold,
        )?;
        files_copied.store(1, Ordering::Relaxed);
        bytes_copied.store(bytes, Ordering::Relaxed);
        if nb {
            no_buffering_files.store(1, Ordering::Relaxed);
        }
    } else if meta.is_dir() {
        let mut work_items: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut dirs: Vec<PathBuf> = Vec::new();
        collect_tree(&src_ext, &to_extended_path(dst)?, &mut dirs, &mut work_items)?;

        for dir in &dirs {
            fs::create_dir_all(dir).map_err(|source| CopyError::Io {
                path: dir.display().to_string(),
                source,
            })?;
        }

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .map_err(|e| CopyError::ThreadPool(e.to_string()))?;

        let per_file_qd = if work_items.len() > workers * 4 {
            (queue_depth / workers).clamp(2, 16)
        } else {
            queue_depth
        };

        pool.install(|| -> CopyResult<()> {
            work_items.par_iter().try_for_each(|(s, d)| -> CopyResult<()> {
                let (bytes, nb) = copy_file_with_threshold(
                    s,
                    d,
                    per_file_qd,
                    cfg.verify_blake3,
                    no_buffering_threshold,
                )?;
                files_copied.fetch_add(1, Ordering::Relaxed);
                bytes_copied.fetch_add(bytes, Ordering::Relaxed);
                if nb {
                    no_buffering_files.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            })
        })?;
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

    let engine = if profile.ioring_available {
        "iocp-overlapped (ioring-detected)".to_string()
    } else {
        "iocp-overlapped (win10)".to_string()
    };

    Ok(CopyReport {
        engine,
        storage_profile: profile,
        workers_used: workers,
        queue_depth_used: queue_depth,
        files_copied: total_files,
        bytes_copied: total_bytes,
        no_buffering_files: no_buffering_files.load(Ordering::Relaxed),
        verified_blake3: cfg.verify_blake3,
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
        };
        let report = copy_path(&src_dir, &dst_dir, &cfg).expect("copy_path must succeed");
        assert_eq!(report.files_copied, 3);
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
}
