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
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{query_ioring_capabilities, to_wide_null, OwnedHandle, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_IO_PENDING,
    ERROR_MORE_DATA, ERROR_NO_MORE_FILES, FILETIME, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FileAllocationInfo, FileBasicInfo, FileEndOfFileInfo,
    FileRenameInfo, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW,
    FindNextFileW, GetFileAttributesW, GetFileInformationByHandle, MoveFileExW, ReadFile,
    SetFileAttributesW, SetFileInformationByHandle, SetFileTime, WriteFile,
    BY_HANDLE_FILE_INFORMATION, CREATE_ALWAYS, FILE_ALLOCATION_INFO, FILE_ATTRIBUTE_ARCHIVE,
    FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_ENCRYPTED,
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE,
    FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY, FILE_BASIC_INFO, FILE_END_OF_FILE_INFO,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED,
    FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FIND_FIRST_EX_LARGE_FETCH, INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING, OPEN_EXISTING,
    WIN32_FIND_DATAW,
};
use windows::Win32::System::Ioctl::{FSCTL_GET_RETRIEVAL_POINTERS, IOCTL_STORAGE_QUERY_PROPERTY};
use windows::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::INFINITE;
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
const STAGE_ASYNC_MIN_BYTES: usize = 64 * 1024;
const STAGE_ASYNC_CHUNK_BYTES: usize = 8 * 1024 * 1024;
const STAGE_READ_QD: usize = 4;
const STAGE_LCN_BATCH_MAX: usize = 128;
const STAGE_NON_DIRECT_ATTR_MASK: u32 =
    FILE_ATTRIBUTE_COMPRESSED.0 | FILE_ATTRIBUTE_SPARSE_FILE.0 | FILE_ATTRIBUTE_ENCRYPTED.0;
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

struct StagingSlab {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: `StagingSlab` possède exclusivement son allocation VirtualAlloc et n'expose que `&[u8]` en parallèle.
unsafe impl Send for StagingSlab {}
// SAFETY: L'accès concurrent depuis les workers Rayon se fait uniquement en lecture partagée (`&[u8]`).
unsafe impl Sync for StagingSlab {}

impl StagingSlab {
    fn new(len: usize) -> Self {
        if len == 0 {
            return Self {
                ptr: NonNull::dangling(),
                len: 0,
            };
        }
        let aligned_len = round_up_usize(len, SECTOR_ALIGNMENT);
        // SAFETY: `VirtualAlloc(MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)` retourne une région alignée 64 KiB
        // garantie initialisée à zéro à la demande (demand-zero) par le noyau Windows, sans `memset` préalable.
        let raw = unsafe {
            VirtualAlloc(
                None,
                aligned_len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        let ptr = NonNull::new(raw.cast::<u8>()).expect("StagingSlab VirtualAlloc OOM");
        Self {
            ptr,
            len: aligned_len,
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    fn as_slice(&self) -> &[u8] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: `self.ptr` pointe vers `self.len` octets demand-zero valides pour la durée de `&self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.len == 0 {
            return &mut [];
        }
        // SAFETY: `self.ptr` pointe vers `self.len` octets demand-zero exclusivement empruntés par `&mut self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for StagingSlab {
    fn drop(&mut self) {
        if self.len > 0 {
            // SAFETY: `self.ptr` a été retourné par `VirtualAlloc` avec `MEM_RESERVE`; `dwSize = 0` avec `MEM_RELEASE` libère tout le bloc.
            let _ = unsafe { VirtualFree(self.ptr.as_ptr().cast::<c_void>(), 0, MEM_RELEASE) };
        }
    }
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
        let bytes = copy_file_iocp_known_meta(&entry, queue_depth, verify_blake3, true)?;
        Ok((bytes, true))
    } else {
        let bytes = copy_file_buffered_from_handle(&entry, Some(src_handle), verify_blake3)?;
        Ok((bytes, false))
    }
}

fn copy_file_known_meta(
    entry: &WorkEntry,
    queue_depth: usize,
    verify_blake3: bool,
    no_buffering_threshold: u64,
) -> CopyResult<(u64, bool)> {
    if entry.meta.size >= no_buffering_threshold && entry.meta.size > 0 {
        let bytes = copy_file_iocp_known_meta(entry, queue_depth, verify_blake3, true)?;
        Ok((bytes, true))
    } else {
        let bytes = copy_file_buffered_from_handle(entry, None, verify_blake3)?;
        Ok((bytes, false))
    }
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

#[repr(C)]
struct StartingVcnInputAbi {
    starting_vcn: i64,
}

#[repr(C)]
struct RetrievalPointersOneExtentAbi {
    extent_count: u32,
    _pad: u32,
    starting_vcn: i64,
    next_vcn: i64,
    lcn: i64,
}

struct AsyncStageFile {
    cursor_idx: usize,
    slab_offset: usize,
    file_len: usize,
    first_lcn: i64,
    handle: Option<OwnedHandle>,
    remaining_tasks: usize,
    bytes_read: usize,
}

struct StageReadTask {
    batch_idx: usize,
    slab_offset: usize,
    file_offset: u64,
    logical_len: usize,
    req_len: usize,
}

#[repr(C)]
struct StageSlot {
    overlapped: OVERLAPPED,
    slot_idx: usize,
    task_idx: usize,
}

fn set_allocation_size(handle: &OwnedHandle, size: u64) {
    if size < STAGE_ASYNC_MIN_BYTES as u64 {
        return;
    }
    let info = FILE_ALLOCATION_INFO {
        AllocationSize: i64::try_from(size).unwrap_or(i64::MAX),
    };
    // SAFETY: `info` a le layout exact `FILE_ALLOCATION_INFO` pour `FileAllocationInfo`.
    let _ = unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileAllocationInfo,
            (&info as *const FILE_ALLOCATION_INFO).cast::<c_void>(),
            size_of::<FILE_ALLOCATION_INFO>() as u32,
        )
    };
}

fn query_first_lcn(handle: &OwnedHandle) -> i64 {
    let input = StartingVcnInputAbi { starting_vcn: 0 };
    let mut output = RetrievalPointersOneExtentAbi {
        extent_count: 0,
        _pad: 0,
        starting_vcn: 0,
        next_vcn: 0,
        lcn: i64::MAX,
    };
    let mut returned: u32 = 0;
    // SAFETY: `input` et `output` respectent exactement l'ABI x64 de `FSCTL_GET_RETRIEVAL_POINTERS`.
    let res = unsafe {
        DeviceIoControl(
            handle.raw(),
            FSCTL_GET_RETRIEVAL_POINTERS,
            Some((&input as *const StartingVcnInputAbi).cast::<c_void>()),
            size_of::<StartingVcnInputAbi>() as u32,
            Some((&mut output as *mut RetrievalPointersOneExtentAbi).cast::<c_void>()),
            size_of::<RetrievalPointersOneExtentAbi>() as u32,
            Some(&mut returned),
            None,
        )
    };
    let ok = match res {
        Ok(()) => true,
        Err(err) => WIN32_ERROR::from_error(&err) == Some(ERROR_MORE_DATA),
    };
    if ok && output.extent_count > 0 && output.lcn >= 0 {
        output.lcn
    } else {
        i64::MAX
    }
}

/// # Safety
/// `slot` doit pointer vers un `StageSlot` inactif à adresse fixe et `[slab_base + task.slab_offset .. + task.req_len)`
/// doit être aligné sur 4096, dans les bornes du slab VirtualAlloc et disjoint de tout autre I/O en vol.
unsafe fn submit_stage_read(
    handle: &OwnedHandle,
    slab_base: *mut u8,
    slot: *mut StageSlot,
    task_idx: usize,
    task: &StageReadTask,
) -> CopyResult<()> {
    // SAFETY: `slot` est garanti inactif par le prérequis de la fonction.
    let s = unsafe { &mut *slot };
    s.task_idx = task_idx;
    reset_overlapped(&mut s.overlapped, task.file_offset);

    let ov_ptr: *mut OVERLAPPED = &mut s.overlapped;
    // SAFETY: La tranche demandée est bornée dans le slab demand-zero et strictement disjointe des autres slots.
    let slice = unsafe {
        std::slice::from_raw_parts_mut(slab_base.add(task.slab_offset), task.req_len)
    };

    // SAFETY: `slice` et `ov_ptr` restent valides à adresse stable jusqu'au paquet de complétion IOCP.
    let res = unsafe { ReadFile(handle.raw(), Some(slice), None, Some(ov_ptr)) };
    match res {
        Ok(()) => Ok(()),
        Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_IO_PENDING) => Ok(()),
        Err(err) => Err(WinError::from_windows("ReadFile(stage async)", err).into()),
    }
}

fn cancel_and_drain_stage(batch: &[AsyncStageFile], iocp: &OwnedHandle, mut in_flight: usize) {
    if in_flight == 0 {
        return;
    }
    for file in batch {
        if let Some(ref handle) = file.handle {
            // SAFETY: Annule les I/O asynchrones en attente avant libération des slots et du slab.
            let _ = unsafe { CancelIoEx(handle.raw(), None) };
        }
    }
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

fn execute_stage_async_batch(
    slab: &mut StagingSlab,
    batch: &mut Vec<AsyncStageFile>,
    wave: &mut Vec<(usize, usize, usize)>,
) -> CopyResult<()> {
    if batch.is_empty() {
        return Ok(());
    }

    // Tri ascenseur par LCN physique pour minimiser les seeks sur HDD/VHDX.
    batch.sort_unstable_by_key(|f| (f.first_lcn, f.cursor_idx));

    // SAFETY: Création d'un unique port IOCP pour tout le lot de lectures directes.
    let raw_iocp =
        unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, HANDLE::default(), 0, 1) }
            .map_err(|e| WinError::from_windows("CreateIoCompletionPort(stage)", e))?;
    // SAFETY: `raw_iocp` est un handle IOCP valide fraîchement créé.
    let iocp = unsafe { OwnedHandle::from_raw(raw_iocp, "CreateIoCompletionPort(stage)")? };

    let mut tasks: Vec<StageReadTask> = Vec::with_capacity(batch.len() * 2);
    for (batch_idx, file) in batch.iter_mut().enumerate() {
        let handle = file.handle.as_ref().expect("stage handle open");
        // SAFETY: Associe le handle `OVERLAPPED` au port IOCP du lot.
        unsafe { CreateIoCompletionPort(handle.raw(), iocp.raw(), batch_idx, 0) }
            .map_err(|e| WinError::from_windows("CreateIoCompletionPort(stage file)", e))?;

        let mut pos = 0usize;
        let mut task_count = 0usize;
        while pos < file.file_len {
            let logical_len = (file.file_len - pos).min(STAGE_ASYNC_CHUNK_BYTES);
            let req_len = round_up_usize(logical_len, SECTOR_ALIGNMENT);
            tasks.push(StageReadTask {
                batch_idx,
                slab_offset: file.slab_offset + pos,
                file_offset: pos as u64,
                logical_len,
                req_len,
            });
            pos += logical_len;
            task_count += 1;
        }
        file.remaining_tasks = task_count;
    }

    let slot_count = STAGE_READ_QD.min(tasks.len());
    let mut slots: Box<[StageSlot]> = (0..slot_count)
        .map(|slot_idx| StageSlot {
            // SAFETY: `OVERLAPPED` est un POD C zéro-initialisable.
            overlapped: unsafe { zeroed() },
            slot_idx,
            task_idx: 0,
        })
        .collect::<Vec<_>>()
        .into_boxed_slice();

    let slab_base = slab.as_mut_ptr();
    let slots_base = slots.as_mut_ptr();
    let mut next_task = 0usize;
    let mut in_flight = 0usize;

    for slot_idx in 0..slot_count {
        let task = &tasks[next_task];
        let handle = batch[task.batch_idx]
            .handle
            .as_ref()
            .expect("stage handle open");
        // SAFETY: `slot_idx < slot_count`; le slot est inactif et la plage slab de `task` est disjointe.
        let slot_ptr = unsafe { slots_base.add(slot_idx) };
        // SAFETY: Voir préconditions ci-dessus.
        if let Err(err) = unsafe { submit_stage_read(handle, slab_base, slot_ptr, next_task, task) }
        {
            cancel_and_drain_stage(batch, &iocp, in_flight);
            return Err(err);
        }
        next_task += 1;
        in_flight += 1;
    }

    while in_flight > 0 {
        let mut transferred: u32 = 0;
        let mut key: usize = 0;
        let mut ov_ptr: *mut OVERLAPPED = ptr::null_mut();

        // SAFETY: `iocp` est valide et les variables de sortie sont initialisées.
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
                    // SAFETY: `OVERLAPPED` est à l'offset 0 de `StageSlot` (`#[repr(C)]`) et cet I/O vient de se terminer.
                    let completed = unsafe { &*ov_ptr.cast::<StageSlot>() };
                    let task = &tasks[completed.task_idx];
                    let file = &mut batch[task.batch_idx];
                    file.remaining_tasks = file.remaining_tasks.saturating_sub(1);
                    if file.remaining_tasks == 0 {
                        file.handle = None;
                    }
                    if next_task < tasks.len() {
                        let next_t = &tasks[next_task];
                        let h = batch[next_t.batch_idx]
                            .handle
                            .as_ref()
                            .expect("stage handle open");
                        // SAFETY: `completed.slot_idx < slot_count` et le slot vient d'être complété.
                        let slot_ptr = unsafe { slots_base.add(completed.slot_idx) };
                        let sub_res = {
                            // SAFETY: Le slot est libre et la plage slab de `next_t` est disjointe.
                            unsafe { submit_stage_read(h, slab_base, slot_ptr, next_task, next_t) }
                        };
                        if let Err(sub_err) = sub_res {
                            cancel_and_drain_stage(batch, &iocp, in_flight);
                            return Err(sub_err);
                        }
                        next_task += 1;
                        in_flight += 1;
                    }
                    continue;
                }
            }
            cancel_and_drain_stage(batch, &iocp, in_flight);
            return Err(WinError::from_windows("GetQueuedCompletionStatus(stage)", err).into());
        }

        if ov_ptr.is_null() {
            cancel_and_drain_stage(batch, &iocp, in_flight);
            return Err(WinError::InvalidHandle {
                context: "GetQueuedCompletionStatus(stage null overlapped)",
            }
            .into());
        }

        in_flight -= 1;
        // SAFETY: `OVERLAPPED` est à l'offset 0 de `StageSlot` (`#[repr(C)]`) et cet I/O vient d'être complété.
        let (slot_idx, task_idx) = unsafe {
            let s = &*ov_ptr.cast::<StageSlot>();
            (s.slot_idx, s.task_idx)
        };
        let completed_task = &tasks[task_idx];
        let valid = (transferred as usize).min(completed_task.logical_len);
        let file = &mut batch[completed_task.batch_idx];
        file.bytes_read = file.bytes_read.saturating_add(valid);
        file.remaining_tasks = file.remaining_tasks.saturating_sub(1);
        if file.remaining_tasks == 0 {
            file.handle = None;
        }

        if next_task < tasks.len() {
            let next_t = &tasks[next_task];
            let handle = batch[next_t.batch_idx]
                .handle
                .as_ref()
                .expect("stage handle open");
            // SAFETY: `slot_idx < slot_count` et le slot vient d'être complété.
            let slot_ptr = unsafe { slots_base.add(slot_idx) };
            let sub_res = {
                // SAFETY: Le slot est libre et la plage slab de `next_t` est disjointe.
                unsafe { submit_stage_read(handle, slab_base, slot_ptr, next_task, next_t) }
            };
            if let Err(err) = sub_res {
                cancel_and_drain_stage(batch, &iocp, in_flight);
                return Err(err);
            }
            next_task += 1;
            in_flight += 1;
        }
    }

    for file in batch.drain(..) {
        wave.push((file.cursor_idx, file.slab_offset, file.bytes_read));
    }
    Ok(())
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
    if !data.is_empty() {
        set_allocation_size(&tmp_handle, data.len() as u64);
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

fn run_hdd_ram_staged_waves(
    items: &[WorkEntry],
    pool: &rayon::ThreadPool,
    verify_blake3: bool,
    files_copied: &AtomicU64,
    bytes_copied: &AtomicU64,
) -> CopyResult<()> {
    if items.is_empty() {
        return Ok(());
    }

    let ram_budget = query_ram_staging_budget();
    let total_aligned: u64 = items
        .iter()
        .map(|e| round_up_u64(e.meta.size, SECTOR_ALIGNMENT as u64))
        .sum();
    let slab_cap = usize::try_from(total_aligned)
        .unwrap_or(ram_budget)
        .min(ram_budget);
    let mut slab = StagingSlab::new(slab_cap);

    let mut cursor = 0usize;
    let mut wave: Vec<(usize, usize, usize)> = Vec::new();
    let mut async_batch: Vec<AsyncStageFile> = Vec::with_capacity(STAGE_LCN_BATCH_MAX);

    while cursor < items.len() {
        wave.clear();
        async_batch.clear();
        let mut slab_offset = 0usize;

        // Phase 1: Lecture pure (0 écriture disque) — DMA NO_BUFFERING trié par LCN (QD=4) + fallback buffered < 64 KiB.
        while cursor < items.len() {
            let entry = &items[cursor];
            let file_len = usize::try_from(entry.meta.size).unwrap_or(usize::MAX);
            let aligned_len = if file_len == 0 {
                0
            } else {
                round_up_usize(file_len, SECTOR_ALIGNMENT)
            };

            if aligned_len > slab.len() {
                if !wave.is_empty() || !async_batch.is_empty() {
                    break;
                }
                let copied = copy_file_buffered_from_handle(entry, None, verify_blake3)?;
                files_copied.fetch_add(1, Ordering::Relaxed);
                bytes_copied.fetch_add(copied, Ordering::Relaxed);
                cursor += 1;
                continue;
            }

            if slab_offset.saturating_add(aligned_len) > slab.len() {
                break;
            }

            if file_len == 0 {
                wave.push((cursor, slab_offset, 0));
                cursor += 1;
                continue;
            }

            let can_direct = file_len >= STAGE_ASYNC_MIN_BYTES
                && (entry.meta.attrs & STAGE_NON_DIRECT_ATTR_MASK) == 0;

            if can_direct {
                let src_wide = to_wide_null(&entry.src);
                // SAFETY: `src_wide` est NUL-terminé; ouverture directe sans polluer le Cache Manager.
                let direct_open = unsafe {
                    CreateFileW(
                        PCWSTR(src_wide.as_ptr()),
                        GENERIC_READ.0,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        None,
                        OPEN_EXISTING,
                        FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED,
                        HANDLE::default(),
                    )
                };

                if let Ok(raw_src) = direct_open {
                    // SAFETY: `raw_src` est un handle valide retourné par `CreateFileW`.
                    let src_handle =
                        unsafe { OwnedHandle::from_raw(raw_src, "CreateFileW(src stage direct)")? };
                    let first_lcn = query_first_lcn(&src_handle);
                    async_batch.push(AsyncStageFile {
                        cursor_idx: cursor,
                        slab_offset,
                        file_len,
                        first_lcn,
                        handle: Some(src_handle),
                        remaining_tasks: 0,
                        bytes_read: 0,
                    });
                    slab_offset += aligned_len;
                    cursor += 1;

                    if async_batch.len() >= STAGE_LCN_BATCH_MAX {
                        execute_stage_async_batch(&mut slab, &mut async_batch, &mut wave)?;
                    }
                    continue;
                }
            }

            // Fallback buffered pour petits fichiers (< 64 KiB), compressés/sparse/chiffrés ou échec NO_BUFFERING.
            let src_wide = to_wide_null(&entry.src);
            // SAFETY: `src_wide` est NUL-terminé; lecture séquentielle buffered.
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
            // SAFETY: `raw_src` est un handle valide.
            let src_handle =
                unsafe { OwnedHandle::from_raw(raw_src, "CreateFileW(src stage)")? };
            let actual_len = read_exact_sync(
                &src_handle,
                &mut slab.as_mut_slice()[slab_offset..slab_offset + file_len],
            )?;
            wave.push((cursor, slab_offset, actual_len));
            slab_offset += aligned_len;
            cursor += 1;
        }

        if !async_batch.is_empty() {
            execute_stage_async_batch(&mut slab, &mut async_batch, &mut wave)?;
        }

        if wave.is_empty() {
            continue;
        }

        // Phase 2: Rafale d'écritures parallèles depuis la RAM vers le Windows Cache Manager (0 lecture disque).
        let slab_view = slab.as_slice();
        pool.install(|| -> CopyResult<()> {
            wave.par_iter()
                .try_for_each(|&(idx, off, len)| -> CopyResult<()> {
                    let copied = copy_staged_slice_to_dst(
                        &items[idx],
                        &slab_view[off..off + len],
                        verify_blake3,
                    )?;
                    files_copied.fetch_add(1, Ordering::Relaxed);
                    bytes_copied.fetch_add(copied, Ordering::Relaxed);
                    Ok(())
                })
        })?;
    }

    Ok(())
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
        let dst_ext = to_extended_path(dst)?;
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
            let mut buffered_items: Vec<WorkEntry> = Vec::new();
            let mut large_nb_items: Vec<WorkEntry> = Vec::new();
            for entry in entries {
                if entry.meta.size >= no_buffering_threshold && entry.meta.size > 0 {
                    large_nb_items.push(entry);
                } else {
                    buffered_items.push(entry);
                }
            }

            let is_seek_sensitive = matches!(profile.kind, StorageKind::Hdd | StorageKind::Unknown);

            if is_seek_sensitive {
                run_hdd_ram_staged_waves(
                    &buffered_items,
                    &pool,
                    cfg.verify_blake3,
                    &files_copied,
                    &bytes_copied,
                )?;

                for entry in &large_nb_items {
                    let copied = copy_file_iocp_known_meta(
                        entry,
                        queue_depth,
                        cfg.verify_blake3,
                        true,
                    )?;
                    files_copied.fetch_add(1, Ordering::Relaxed);
                    bytes_copied.fetch_add(copied, Ordering::Relaxed);
                    no_buffering_files.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                let per_file_qd = if large_nb_items.len() > workers {
                    (queue_depth / workers).clamp(4, 16)
                } else {
                    queue_depth
                };

                pool.install(|| -> CopyResult<()> {
                    buffered_items
                        .par_iter()
                        .try_for_each(|entry| -> CopyResult<()> {
                            let (bytes, nb) = copy_file_known_meta(
                                entry,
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
                        })?;

                    large_nb_items
                        .par_iter()
                        .try_for_each(|entry| -> CopyResult<()> {
                            let bytes = copy_file_iocp_known_meta(
                                entry,
                                per_file_qd,
                                cfg.verify_blake3,
                                true,
                            )?;
                            files_copied.fetch_add(1, Ordering::Relaxed);
                            bytes_copied.fetch_add(bytes, Ordering::Relaxed);
                            no_buffering_files.fetch_add(1, Ordering::Relaxed);
                            Ok(())
                        })
                })?;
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
