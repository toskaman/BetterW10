#![cfg(windows)]

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::mem::size_of;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use memmap2::Mmap;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{
    get_process_io_priority, set_process_io_priority, to_long_path_wide, to_wide_null,
    IoPriorityHint, OwnedHandle, WinError,
};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GENERIC_WRITE, HMODULE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, MoveFileExW, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_NO_BUFFERING, FILE_FLAG_SEQUENTIAL_SCAN, FILE_FLAG_WRITE_THROUGH,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH,
};
use windows::Win32::System::Memory::{PrefetchVirtualMemory, WIN32_MEMORY_RANGE_ENTRY};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModules, EnumProcesses, GetModuleFileNameExW,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

const PROFILE_MAGIC: [u8; 8] = *b"WTPROF01";
const PROFILE_VERSION: u32 = 1;
const PROFILE_HEADER_BYTES: usize = 128;
const PROFILE_HASH_OFFSET: usize = 96;

/// Default maximum bytes to include in a generated startup profile (512 MiB).
pub const DEFAULT_MAX_PROFILE_BYTES: u64 = 512 * 1024 * 1024;
/// Default chunk size for splitting large binaries/bundles across parallel prefetch ranges (4 MiB).
pub const DEFAULT_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
/// Page size on x86/x64 Windows.
const PAGE_SIZE: usize = 4096;
/// Maximum `WIN32_MEMORY_RANGE_ENTRY` items passed in a single `PrefetchVirtualMemory` syscall.
const PREFETCH_BATCH_ENTRIES: usize = 128;
/// Maximum total bytes prefetched per `PrefetchVirtualMemory` batch (16 MiB).
const PREFETCH_BATCH_BYTES: usize = 16 * 1024 * 1024;
/// Maximum recursive directory scan depth during static profiling.
const MAX_DIR_SCAN_DEPTH: usize = 6;
/// Maximum number of PE sections accepted when parsing untrusted PE binaries.
const MAX_PE_SECTIONS: usize = 256;
/// Maximum number of import descriptors walked per PE binary.
const MAX_PE_IMPORTS: usize = 4096;

/// Errors returned by `win-startup-cache`.
#[derive(Debug, Error)]
pub enum CacheError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid startup profile: {0}")]
    InvalidProfile(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("thread pool error: {0}")]
    ThreadPool(String),
}

pub type CacheResult<T> = Result<T, CacheError>;

/// A contiguous byte range within a file recorded in a `.wtprof` startup profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileEntry {
    pub path: String,
    pub offset: u64,
    pub len: u64,
}

/// Complete deterministic cold-start profile for an application or directory bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupProfile {
    pub app_name: String,
    pub created_utc: u64,
    pub total_bytes: u64,
    pub entries: Vec<ProfileEntry>,
}

/// Configuration for [`profile_directory_or_pe_with_options`].
#[derive(Debug, Clone)]
pub struct ProfileOptions {
    pub pid: Option<u32>,
    pub max_bytes: u64,
    pub chunk_bytes: u64,
}

impl Default for ProfileOptions {
    fn default() -> Self {
        Self {
            pid: None,
            max_bytes: DEFAULT_MAX_PROFILE_BYTES,
            chunk_bytes: DEFAULT_CHUNK_BYTES,
        }
    }
}

/// Summary report returned after saving a `.wtprof` profile from the CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileBuildSummary {
    pub app_name: String,
    pub profile_path: String,
    pub entry_count: usize,
    pub unique_files: usize,
    pub total_bytes: u64,
    pub created_utc: u64,
    pub elapsed_ms: f64,
}

/// Summary report returned by [`warm_profile`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarmReport {
    pub app_name: String,
    pub entries_total: usize,
    pub files_warmed: usize,
    pub files_missing: usize,
    pub files_empty: usize,
    pub batches_dispatched: usize,
    pub prefetch_errors: usize,
    pub bytes_prefetched: u64,
    pub io_priority_lowered: bool,
    pub elapsed_ms: f64,
}

/// Summary report returned by [`run_bench`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub target_dir: String,
    pub size_mb: u64,
    pub size_bytes: u64,
    pub page_size: usize,
    pub pages_touched: usize,
    pub used_no_buffering: bool,
    pub cold_touch_ms: f64,
    pub prefetch_ms: f64,
    pub warm_touch_ms: f64,
    pub warm_total_ms: f64,
    pub cold_mb_s: f64,
    pub warm_touch_mb_s: f64,
    pub speedup_ratio: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct ProfileHeader {
    magic: [u8; 8],
    version: u32,
    flags: u32,
    created_utc: u64,
    total_bytes: u64,
    entry_count: u64,
    app_name_offset: u64,
    app_name_len: u64,
    entries_offset: u64,
    paths_offset: u64,
    paths_pool_len: u64,
    reserved: [u64; 2],
    blake3_hash: [u8; 32],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RawProfileEntry {
    path_offset: u32,
    path_len: u32,
    offset: u64,
    len: u64,
}

const _: () = assert!(cfg!(target_endian = "little"));
const _: () = assert!(size_of::<ProfileHeader>() == PROFILE_HEADER_BYTES);
const _: () = assert!(size_of::<RawProfileEntry>() == 24);

#[inline]
const fn align8(val: usize) -> usize {
    (val + 7) & !7
}

#[inline]
fn unix_timestamp_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Saves a [`StartupProfile`] to disk in `.wtprof` binary format with BLAKE3 integrity protection.
///
/// Writes to a temporary sibling file, flushes with `sync_data()`, and atomically replaces `path`
/// via `MoveFileExW`.
pub fn save_profile(profile: &StartupProfile, path: &Path) -> CacheResult<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    let app_bytes = profile.app_name.as_bytes();
    let app_name_offset = PROFILE_HEADER_BYTES;
    let app_name_len = app_bytes.len();
    let entries_offset = align8(app_name_offset + app_name_len);
    let app_pad = entries_offset - (app_name_offset + app_name_len);

    // Deduplicate path strings inside the UTF-8 pool so chunked files stay compact.
    let mut paths_pool = Vec::<u8>::new();
    let mut path_table: FxHashMap<&str, (u32, u32)> = FxHashMap::default();
    let mut raw_entries = Vec::<RawProfileEntry>::with_capacity(profile.entries.len());

    for entry in &profile.entries {
        let (path_offset, path_len) = if let Some(&cached) = path_table.get(entry.path.as_str()) {
            cached
        } else {
            let p_bytes = entry.path.as_bytes();
            let off = u32::try_from(paths_pool.len()).map_err(|_| {
                CacheError::InvalidProfile("paths pool exceeds u32 offset limit".to_owned())
            })?;
            let len = u32::try_from(p_bytes.len()).map_err(|_| {
                CacheError::InvalidProfile("path length exceeds u32 limit".to_owned())
            })?;
            paths_pool.extend_from_slice(p_bytes);
            path_table.insert(entry.path.as_str(), (off, len));
            (off, len)
        };

        raw_entries.push(RawProfileEntry {
            path_offset,
            path_len,
            offset: entry.offset,
            len: entry.len,
        });
    }

    let entries_bytes_len = raw_entries
        .len()
        .checked_mul(size_of::<RawProfileEntry>())
        .ok_or_else(|| CacheError::InvalidProfile("entries byte size overflow".to_owned()))?;
    let paths_offset = align8(entries_offset + entries_bytes_len);
    let entries_pad = paths_offset - (entries_offset + entries_bytes_len);

    let mut header = ProfileHeader {
        magic: PROFILE_MAGIC,
        version: PROFILE_VERSION,
        flags: 0,
        created_utc: profile.created_utc,
        total_bytes: profile.total_bytes,
        entry_count: raw_entries.len() as u64,
        app_name_offset: app_name_offset as u64,
        app_name_len: app_name_len as u64,
        entries_offset: entries_offset as u64,
        paths_offset: paths_offset as u64,
        paths_pool_len: paths_pool.len() as u64,
        reserved: [0u64; 2],
        blake3_hash: [0u8; 32],
    };

    // SAFETY: `ProfileHeader` is `#[repr(C)]` with every field and padding byte explicitly zero-initialized.
    let header_prefix = unsafe {
        std::slice::from_raw_parts(
            (&header as *const ProfileHeader).cast::<u8>(),
            PROFILE_HASH_OFFSET,
        )
    };
    // SAFETY: `RawProfileEntry` is `#[repr(C)]` with no padding bytes (`u32, u32, u64, u64`).
    let entries_raw = unsafe {
        std::slice::from_raw_parts(raw_entries.as_ptr().cast::<u8>(), entries_bytes_len)
    };

    let zero_pad = [0u8; 8];
    let mut hasher = blake3::Hasher::new();
    hasher.update(header_prefix);
    hasher.update(app_bytes);
    if app_pad > 0 {
        hasher.update(&zero_pad[..app_pad]);
    }
    hasher.update(entries_raw);
    if entries_pad > 0 {
        hasher.update(&zero_pad[..entries_pad]);
    }
    hasher.update(&paths_pool);
    header.blake3_hash = *hasher.finalize().as_bytes();

    // SAFETY: `header` is completely initialized including the finalized `blake3_hash`.
    let full_header_bytes = unsafe {
        std::slice::from_raw_parts(
            (&header as *const ProfileHeader).cast::<u8>(),
            PROFILE_HEADER_BYTES,
        )
    };

    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.tmp", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let write_res = (|| -> CacheResult<()> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        writer.write_all(full_header_bytes)?;
        writer.write_all(app_bytes)?;
        if app_pad > 0 {
            writer.write_all(&zero_pad[..app_pad])?;
        }
        writer.write_all(entries_raw)?;
        if entries_pad > 0 {
            writer.write_all(&zero_pad[..entries_pad])?;
        }
        writer.write_all(&paths_pool)?;
        writer.flush()?;
        writer.get_ref().sync_data()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = atomic_replace_file(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Loads and integrity-verifies a `.wtprof` binary profile using `memmap2::Mmap` and BLAKE3.
pub fn load_profile(path: &Path) -> CacheResult<StartupProfile> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < PROFILE_HEADER_BYTES as u64 {
        return Err(CacheError::InvalidProfile(
            "profile truncated (<128B header)".to_owned(),
        ));
    }

    // SAFETY: `.wtprof` files are replaced atomically via `MoveFileExW` and never mutated in place;
    // all bytes are BLAKE3-verified and copied into owned Rust structures before `mmap` is dropped.
    let mmap = unsafe { Mmap::map(&file)? };
    let data: &[u8] = &mmap;

    if data.len() < PROFILE_HEADER_BYTES {
        return Err(CacheError::InvalidProfile(
            "profile truncated (<128B header)".to_owned(),
        ));
    }

    // SAFETY: `data.len() >= PROFILE_HEADER_BYTES`; `read_unaligned` handles arbitrary base alignment.
    let header: ProfileHeader =
        unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<ProfileHeader>()) };

    if header.magic != PROFILE_MAGIC {
        return Err(CacheError::InvalidProfile("invalid profile magic".to_owned()));
    }
    if header.version != PROFILE_VERSION {
        return Err(CacheError::InvalidProfile(format!(
            "unsupported profile version {}",
            header.version
        )));
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(&data[..PROFILE_HASH_OFFSET]);
    hasher.update(&data[PROFILE_HEADER_BYTES..]);
    if hasher.finalize() != blake3::Hash::from(header.blake3_hash) {
        return Err(CacheError::InvalidProfile(
            "BLAKE3 integrity checksum mismatch".to_owned(),
        ));
    }

    let app_off = usize::try_from(header.app_name_offset)
        .map_err(|_| CacheError::InvalidProfile("app_name_offset overflow".to_owned()))?;
    let app_len = usize::try_from(header.app_name_len)
        .map_err(|_| CacheError::InvalidProfile("app_name_len overflow".to_owned()))?;
    let app_end = app_off
        .checked_add(app_len)
        .ok_or_else(|| CacheError::InvalidProfile("app_name bounds overflow".to_owned()))?;

    let entry_count = usize::try_from(header.entry_count)
        .map_err(|_| CacheError::InvalidProfile("entry_count overflow".to_owned()))?;
    let entries_off = usize::try_from(header.entries_offset)
        .map_err(|_| CacheError::InvalidProfile("entries_offset overflow".to_owned()))?;
    let entries_bytes = entry_count
        .checked_mul(size_of::<RawProfileEntry>())
        .ok_or_else(|| CacheError::InvalidProfile("entries byte size overflow".to_owned()))?;
    let entries_end = entries_off
        .checked_add(entries_bytes)
        .ok_or_else(|| CacheError::InvalidProfile("entries bounds overflow".to_owned()))?;

    let paths_off = usize::try_from(header.paths_offset)
        .map_err(|_| CacheError::InvalidProfile("paths_offset overflow".to_owned()))?;
    let paths_len = usize::try_from(header.paths_pool_len)
        .map_err(|_| CacheError::InvalidProfile("paths_pool_len overflow".to_owned()))?;
    let paths_end = paths_off
        .checked_add(paths_len)
        .ok_or_else(|| CacheError::InvalidProfile("paths pool bounds overflow".to_owned()))?;

    if app_off < PROFILE_HEADER_BYTES
        || app_end > data.len()
        || entries_off < app_end
        || entries_end > data.len()
        || paths_off < entries_end
        || paths_end > data.len()
    {
        return Err(CacheError::InvalidProfile(
            "profile section offsets out of bounds".to_owned(),
        ));
    }

    let app_name = std::str::from_utf8(&data[app_off..app_end])
        .map_err(|_| CacheError::InvalidProfile("app_name is not valid UTF-8".to_owned()))?
        .to_owned();

    let paths_pool = &data[paths_off..paths_end];
    let mut entries = Vec::with_capacity(entry_count);

    for i in 0..entry_count {
        let rec_off = entries_off + i * size_of::<RawProfileEntry>();
        // SAFETY: `rec_off + size_of::<RawProfileEntry>() <= entries_end <= data.len()`.
        let raw: RawProfileEntry = unsafe {
            std::ptr::read_unaligned(data[rec_off..].as_ptr().cast::<RawProfileEntry>())
        };
        let p_off = raw.path_offset as usize;
        let p_len = raw.path_len as usize;
        let p_end = p_off
            .checked_add(p_len)
            .ok_or_else(|| CacheError::InvalidProfile("entry path bounds overflow".to_owned()))?;
        if p_end > paths_pool.len() {
            return Err(CacheError::InvalidProfile(
                "entry path slice exceeds paths pool".to_owned(),
            ));
        }
        let path_str = std::str::from_utf8(&paths_pool[p_off..p_end]).map_err(|_| {
            CacheError::InvalidProfile("entry path in pool is not valid UTF-8".to_owned())
        })?;
        entries.push(ProfileEntry {
            path: path_str.to_owned(),
            offset: raw.offset,
            len: raw.len,
        });
    }

    Ok(StartupProfile {
        app_name,
        created_utc: header.created_utc,
        total_bytes: header.total_bytes,
        entries,
    })
}

fn atomic_replace_file(tmp: &Path, dst: &Path) -> CacheResult<()> {
    let src_w = to_wide_null(tmp.as_os_str());
    let dst_w = to_wide_null(dst.as_os_str());
    // SAFETY: `src_w` and `dst_w` are valid NUL-terminated UTF-16 strings.
    unsafe {
        MoveFileExW(
            PCWSTR(src_w.as_ptr()),
            PCWSTR(dst_w.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|e| WinError::from_windows("MoveFileExW", e))?;
    Ok(())
}

// ============================================================================
// Pure-safe PE Import Directory & Live Process Module Inspection
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct PeSection {
    virtual_address: u32,
    virtual_size: u32,
    pointer_to_raw_data: u32,
    size_of_raw_data: u32,
}

#[inline]
fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn rva_to_file_offset(rva: u32, sections: &[PeSection], size_of_headers: u32) -> Option<usize> {
    for sec in sections {
        let span = if sec.virtual_size > 0 {
            sec.virtual_size
        } else {
            sec.size_of_raw_data
        };
        if rva >= sec.virtual_address {
            let delta = rva - sec.virtual_address;
            if delta < span && delta < sec.size_of_raw_data {
                return sec.pointer_to_raw_data.checked_add(delta).map(|v| v as usize);
            }
        }
    }
    if rva < size_of_headers {
        Some(rva as usize)
    } else {
        None
    }
}

fn read_c_ascii_name(bytes: &[u8], offset: usize) -> Option<String> {
    let tail = bytes.get(offset..)?;
    let max_len = tail.len().min(260);
    let end = tail[..max_len].iter().position(|&b| b == 0)?;
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

/// Parses imported DLL names from a PE32 or PE32+ image in pure bounds-checked Rust without loading it.
///
/// Inspects both standard imports (`IMAGE_DIRECTORY_ENTRY_IMPORT`, index 1) and delay-load imports
/// (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`, index 13). Returns `None` if `bytes` is not a valid PE image.
pub fn parse_pe_imports(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.len() < 64 || bytes.get(0..2)? != b"MZ" {
        return None;
    }
    let e_lfanew = read_u32_le(bytes, 0x3C)? as usize;
    if bytes.get(e_lfanew..e_lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }

    let coff_off = e_lfanew.checked_add(4)?;
    let num_sections = read_u16_le(bytes, coff_off + 2)? as usize;
    let opt_size = read_u16_le(bytes, coff_off + 16)? as usize;
    if num_sections > MAX_PE_SECTIONS {
        return None;
    }

    let opt_off = coff_off.checked_add(20)?;
    let sections_off = opt_off.checked_add(opt_size)?;
    let sections_end = sections_off.checked_add(num_sections.checked_mul(40)?)?;
    if sections_end > bytes.len() {
        return None;
    }

    let opt_magic = read_u16_le(bytes, opt_off)?;
    let (num_rva_rel, data_dir_rel) = match opt_magic {
        0x010B => (92usize, 96usize),  // PE32
        0x020B => (108usize, 112usize), // PE32+
        _ => return None,
    };
    if opt_size < data_dir_rel {
        return None;
    }
    let size_of_headers = read_u32_le(bytes, opt_off + 60).unwrap_or(0);
    let num_rva = read_u32_le(bytes, opt_off + num_rva_rel)? as usize;
    let data_dir_off = opt_off + data_dir_rel;

    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = sections_off + i * 40;
        sections.push(PeSection {
            virtual_size: read_u32_le(bytes, s + 8)?,
            virtual_address: read_u32_le(bytes, s + 12)?,
            size_of_raw_data: read_u32_le(bytes, s + 16)?,
            pointer_to_raw_data: read_u32_le(bytes, s + 20)?,
        });
    }

    let mut seen = FxHashSet::default();
    let mut imports = Vec::new();
    let mut push_name = |name: String| {
        let key = name.to_ascii_lowercase();
        if seen.insert(key) {
            imports.push(name);
        }
    };

    // Standard Import Directory (index 1, 20-byte IMAGE_IMPORT_DESCRIPTOR entries).
    if num_rva > 1 && data_dir_rel + 16 <= opt_size {
        let import_rva = read_u32_le(bytes, data_dir_off + 8)?;
        if import_rva != 0 {
            if let Some(mut desc_off) = rva_to_file_offset(import_rva, &sections, size_of_headers) {
                for _ in 0..MAX_PE_IMPORTS {
                    if desc_off + 20 > bytes.len() {
                        break;
                    }
                    let orig_thunk = read_u32_le(bytes, desc_off)?;
                    let name_rva = read_u32_le(bytes, desc_off + 12)?;
                    let first_thunk = read_u32_le(bytes, desc_off + 16)?;
                    if orig_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                        break;
                    }
                    if name_rva != 0 {
                        if let Some(name_off) =
                            rva_to_file_offset(name_rva, &sections, size_of_headers)
                        {
                            if let Some(dll) = read_c_ascii_name(bytes, name_off) {
                                push_name(dll);
                            }
                        }
                    }
                    desc_off += 20;
                }
            }
        }
    }

    // Delay-Load Import Directory (index 13, 32-byte IMAGE_DELAYLOAD_DESCRIPTOR entries).
    if num_rva > 13 && data_dir_rel + 14 * 8 <= opt_size {
        let delay_rva = read_u32_le(bytes, data_dir_off + 13 * 8)?;
        if delay_rva != 0 {
            if let Some(mut desc_off) = rva_to_file_offset(delay_rva, &sections, size_of_headers) {
                for _ in 0..MAX_PE_IMPORTS {
                    if desc_off + 32 > bytes.len() {
                        break;
                    }
                    let name_rva = read_u32_le(bytes, desc_off + 4)?;
                    if name_rva == 0 {
                        break;
                    }
                    if let Some(name_off) =
                        rva_to_file_offset(name_rva, &sections, size_of_headers)
                    {
                        if let Some(dll) = read_c_ascii_name(bytes, name_off) {
                            push_name(dll);
                        }
                    }
                    desc_off += 32;
                }
            }
        }
    }

    Some(imports)
}

/// Inspects a PE file on disk via read-only `Mmap` and extracts its imported DLL names.
pub fn inspect_pe_imports_file(path: &Path) -> CacheResult<Vec<String>> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .open(path)?;
    let len = file.metadata()?.len();
    if len < 64 {
        return Ok(Vec::new());
    }
    // SAFETY: Read-only mapping of a regular file opened with shared read/write/delete access.
    let mmap = unsafe { Mmap::map(&file)? };
    Ok(parse_pe_imports(&mmap).unwrap_or_default())
}

/// Enumerates loaded module paths of a running Windows process via `EnumProcessModules` and `GetModuleFileNameExW`.
pub fn enumerate_process_modules(pid: u32) -> CacheResult<Vec<PathBuf>> {
    if pid == 0 {
        return Err(CacheError::InvalidInput("PID 0 is not inspectable".to_owned()));
    }

    // SAFETY: `OpenProcess` with read/query rights requests a valid handle or returns an error.
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
        .map_err(|e| WinError::from_windows("OpenProcess", e))?;
    // SAFETY: `raw_proc` was just returned by `OpenProcess`.
    let proc_handle = unsafe { OwnedHandle::from_raw(raw_proc, "OpenProcess")? };

    let mut capacity = 512usize;
    let mut modules = vec![HMODULE(std::ptr::null_mut()); capacity];
    let mut needed = 0u32;

    loop {
        let buf_bytes = u32::try_from(modules.len() * size_of::<HMODULE>()).unwrap_or(u32::MAX);
        // SAFETY: `proc_handle.raw()` is valid and `modules` has writable capacity `buf_bytes`.
        unsafe {
            EnumProcessModules(
                proc_handle.raw(),
                modules.as_mut_ptr(),
                buf_bytes,
                &mut needed,
            )
        }
        .map_err(|e| WinError::from_windows("EnumProcessModules", e))?;

        let count = (needed as usize) / size_of::<HMODULE>();
        if count <= modules.len() || capacity >= 16_384 {
            modules.truncate(count.min(modules.len()));
            break;
        }
        capacity = count.min(16_384);
        modules.resize(capacity, HMODULE(std::ptr::null_mut()));
    }

    let mut seen = FxHashSet::default();
    let mut paths = Vec::with_capacity(modules.len());
    let mut name_buf = vec![0u16; 4096];

    for hmod in modules {
        // SAFETY: `proc_handle.raw()` is valid, `hmod` came from `EnumProcessModules`, and `name_buf` is valid UTF-16 space.
        let len =
            unsafe { GetModuleFileNameExW(proc_handle.raw(), hmod, &mut name_buf) } as usize;
        if len > 0 && len <= name_buf.len() {
            let raw_str = String::from_utf16_lossy(&name_buf[..len]);
            let normalized = strip_extended_prefix(&raw_str);
            let key = normalized.to_ascii_lowercase();
            if seen.insert(key) {
                paths.push(PathBuf::from(normalized));
            }
        }
    }

    Ok(paths)
}

#[inline]
fn strip_extended_prefix(s: &str) -> String {
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        s.to_owned()
    }
}

#[inline]
fn normalized_path_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    strip_extended_prefix(&raw)
}

#[inline]
fn extension_priority_tier(path: &Path) -> Option<u8> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "exe" => Some(0),
        "dll" | "node" | "so" | "pyd" => Some(1),
        "pak" | "asar" | "dat" | "bin" | "wasm" | "v8" => Some(2),
        "json" | "toml" | "ini" | "cfg" | "config" | "yaml" | "yml" | "xml" => Some(3),
        _ => None,
    }
}

fn is_pe_extension(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("exe" | "dll" | "node" | "pyd")
    )
}

/// Scans `target` (an application directory or PE binary) plus optional live `pid` modules,
/// recursively discovers co-located PE imports without loading untrusted code, and produces
/// a deterministic [`StartupProfile`] capped at `max_bytes`.
pub fn profile_directory_or_pe(
    target: &Path,
    pid: Option<u32>,
    max_bytes: u64,
) -> CacheResult<StartupProfile> {
    profile_directory_or_pe_with_options(
        target,
        &ProfileOptions {
            pid,
            max_bytes,
            chunk_bytes: DEFAULT_CHUNK_BYTES,
        },
    )
}

/// Configurable version of [`profile_directory_or_pe`].
pub fn profile_directory_or_pe_with_options(
    target: &Path,
    options: &ProfileOptions,
) -> CacheResult<StartupProfile> {
    let canonical_target = std::fs::canonicalize(target).map_err(|e| {
        CacheError::InvalidInput(format!(
            "cannot resolve target '{}': {e}",
            target.display()
        ))
    })?;
    let clean_target = PathBuf::from(normalized_path_string(&canonical_target));
    let root_dir = if clean_target.is_file() {
        clean_target
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    } else if clean_target.is_dir() {
        clean_target.clone()
    } else {
        return Err(CacheError::InvalidInput(format!(
            "target '{}' is neither a file nor a directory",
            target.display()
        )));
    };

    let app_name = clean_target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("application")
        .to_owned();

    // Ranked candidate map: lowercase path -> (tier, PathBuf, size_bytes)
    let mut candidates: FxHashMap<String, (u8, PathBuf, u64)> = FxHashMap::default();
    let mut pe_queue = VecDeque::<PathBuf>::new();
    let mut pe_visited = FxHashSet::<String>::default();

    let register_file = |path: &Path,
                         tier: u8,
                         candidates: &mut FxHashMap<String, (u8, PathBuf, u64)>| {
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        if !meta.is_file() || meta.len() == 0 {
            return;
        }
        let norm = normalized_path_string(path);
        let key = norm.to_ascii_lowercase();
        candidates
            .entry(key)
            .and_modify(|existing| {
                if tier < existing.0 {
                    existing.0 = tier;
                }
            })
            .or_insert_with(|| (tier, PathBuf::from(norm), meta.len()));
    };

    if clean_target.is_file() {
        register_file(&clean_target, 0, &mut candidates);
        if is_pe_extension(&clean_target) {
            pe_queue.push_back(clean_target.clone());
        }
    }

    // Scan root directory tree boundedly for startup artifacts (.exe, .dll, .pak, .asar, .node, .so, configs).
    let mut dir_queue = VecDeque::from([(root_dir.clone(), 0usize)]);
    while let Some((dir, depth)) = dir_queue.pop_front() {
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut child_paths: Vec<PathBuf> = read_dir.filter_map(|e| e.ok().map(|de| de.path())).collect();
        child_paths.sort();

        for child in child_paths {
            let Ok(meta) = std::fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if depth < MAX_DIR_SCAN_DEPTH {
                    dir_queue.push_back((child, depth + 1));
                }
                continue;
            }
            if !meta.is_file() || meta.len() == 0 {
                continue;
            }
            if let Some(tier) = extension_priority_tier(&child) {
                register_file(&child, tier, &mut candidates);
                if is_pe_extension(&child) && depth <= 1 {
                    pe_queue.push_back(child);
                }
            }
        }
    }

    // Recursively inspect PE import directories to discover co-located DLL dependencies cleanly.
    while let Some(pe_path) = pe_queue.pop_front() {
        let key = normalized_path_string(&pe_path).to_ascii_lowercase();
        if !pe_visited.insert(key) {
            continue;
        }
        let Ok(imports) = inspect_pe_imports_file(&pe_path) else {
            continue;
        };
        let pe_dir = pe_path.parent().unwrap_or(&root_dir);
        for dll_name in imports {
            let local_candidate = pe_dir.join(&dll_name);
            let root_candidate = root_dir.join(&dll_name);
            for cand in [local_candidate, root_candidate] {
                if cand.is_file() {
                    register_file(&cand, 0, &mut candidates);
                    let cand_key = normalized_path_string(&cand).to_ascii_lowercase();
                    if !pe_visited.contains(&cand_key) {
                        pe_queue.push_back(cand);
                    }
                    break;
                }
            }
        }
    }

    // Optional live PID module capture via EnumProcessModules.
    if let Some(pid) = options.pid {
        let mods = enumerate_process_modules(pid)?;
        for mpath in mods {
            register_file(&mpath, 0, &mut candidates);
        }
    }

    build_profile_from_candidates(
        app_name,
        candidates,
        options.max_bytes,
        options.chunk_bytes,
    )
}

fn build_profile_from_candidates(
    app_name: String,
    candidates: FxHashMap<String, (u8, PathBuf, u64)>,
    max_bytes: u64,
    chunk_bytes: u64,
) -> CacheResult<StartupProfile> {
    let mut ordered: Vec<(u8, PathBuf, u64)> = candidates.into_values().collect();
    ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let chunk_bytes = chunk_bytes.max(PAGE_SIZE as u64);
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;

    for (_tier, path, file_size) in ordered {
        if max_bytes > 0 && total_bytes >= max_bytes {
            break;
        }
        let allowed_for_file = if max_bytes > 0 {
            let remaining = max_bytes - total_bytes;
            file_size.min(remaining)
        } else {
            file_size
        };
        if allowed_for_file == 0 {
            continue;
        }

        let path_str = normalized_path_string(&path);
        let mut offset = 0u64;
        while offset < allowed_for_file {
            let len = (allowed_for_file - offset).min(chunk_bytes);
            entries.push(ProfileEntry {
                path: path_str.clone(),
                offset,
                len,
            });
            offset += len;
        }
        total_bytes = total_bytes.saturating_add(allowed_for_file);
    }

    Ok(StartupProfile {
        app_name,
        created_utc: unix_timestamp_now(),
        total_bytes,
        entries,
    })
}

#[inline]
fn is_learnable_session_module(path: &Path) -> bool {
    let lower = normalized_path_string(path).to_ascii_lowercase();
    if lower.contains(r"\windows\winsxs\") || lower.contains(r"\temp\") {
        return false;
    }
    is_pe_extension(path)
        || extension_priority_tier(path).is_some()
}

fn enumerate_active_pids() -> CacheResult<Vec<u32>> {
    let mut cap = 1024usize;
    let mut pids = vec![0u32; cap];
    let mut bytes_returned = 0u32;

    loop {
        let buf_bytes = u32::try_from(pids.len() * size_of::<u32>()).unwrap_or(u32::MAX);
        // SAFETY: `pids` is writable for `buf_bytes` and `bytes_returned` is valid out storage.
        unsafe { EnumProcesses(pids.as_mut_ptr(), buf_bytes, &mut bytes_returned) }
            .map_err(|e| WinError::from_windows("EnumProcesses", e))?;
        let count = (bytes_returned as usize) / size_of::<u32>();
        if count < pids.len() || cap >= 32_768 {
            pids.truncate(count.min(pids.len()));
            break;
        }
        cap *= 2;
        pids.resize(cap, 0);
    }

    Ok(pids.into_iter().filter(|&pid| pid > 4).collect())
}

/// Captures active non-system PE/module working paths across running processes over `duration`
/// via `EnumProcesses` + `EnumProcessModules` and packs them into a bounded [`StartupProfile`].
pub fn learn_active_session_modules(
    duration: Duration,
    max_bytes: u64,
) -> CacheResult<StartupProfile> {
    let mut candidates: FxHashMap<String, (u8, PathBuf, u64)> = FxHashMap::default();
    let deadline = Instant::now() + duration;
    let mut pass = 0usize;

    loop {
        if let Ok(pids) = enumerate_active_pids() {
            for pid in pids {
                let Ok(mods) = enumerate_process_modules(pid) else {
                    continue;
                };
                for mpath in mods {
                    if !is_learnable_session_module(&mpath) {
                        continue;
                    }
                    let Ok(meta) = std::fs::metadata(&mpath) else {
                        continue;
                    };
                    if !meta.is_file() || meta.len() == 0 {
                        continue;
                    }
                    let norm = normalized_path_string(&mpath);
                    let lower = norm.to_ascii_lowercase();
                    // Prefer user-space executables/DLLs (tier 0-1) before System32/WinDir binaries (tier 2).
                    let is_windows_dir = lower.contains(r"\windows\");
                    let is_exe = mpath
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
                    let tier = match (is_windows_dir, is_exe) {
                        (false, true) => 0,
                        (false, false) => 1,
                        (true, true) => 2,
                        (true, false) => 3,
                    };
                    candidates
                        .entry(lower)
                        .and_modify(|existing| {
                            if tier < existing.0 {
                                existing.0 = tier;
                            }
                        })
                        .or_insert_with(|| (tier, PathBuf::from(norm), meta.len()));
                }
            }
        }

        pass += 1;
        if Instant::now() >= deadline || pass >= 60 {
            break;
        }
        std::thread::sleep(Duration::from_millis(250).min(deadline.saturating_duration_since(Instant::now())));
    }

    build_profile_from_candidates(
        "active-session".to_owned(),
        candidates,
        max_bytes,
        DEFAULT_CHUNK_BYTES,
    )
}

// ============================================================================
// Parallel Idle-I/O Pre-Warmer (`PrefetchVirtualMemory` + `rayon` + `memmap2`)
// ============================================================================

struct IoPriorityGuard {
    previous: Option<IoPriorityHint>,
}

impl IoPriorityGuard {
    fn try_lower() -> Self {
        // SAFETY: `GetCurrentProcess()` returns a valid non-owning process pseudo-handle.
        let current = unsafe { GetCurrentProcess() };
        let previous = get_process_io_priority(current).ok();
        if set_process_io_priority(current, IoPriorityHint::Low).is_ok() {
            Self { previous }
        } else {
            Self { previous: None }
        }
    }
}

impl Drop for IoPriorityGuard {
    fn drop(&mut self) {
        if let Some(prev) = self.previous {
            // SAFETY: `GetCurrentProcess()` returns a valid non-owning process pseudo-handle.
            let current = unsafe { GetCurrentProcess() };
            let _ = set_process_io_priority(current, prev);
        }
    }
}

struct MappedFileGroup {
    mmap: Arc<Mmap>,
    ranges: Vec<(usize, usize)>,
}

/// Pre-warms all files and byte ranges in `profile` into the Windows OS Standby List using
/// read-only `memmap2` mappings and parallel `PrefetchVirtualMemory` batches across a `rayon` pool.
pub fn warm_profile(
    profile: &StartupProfile,
    threads: Option<usize>,
    low_io_priority: bool,
) -> CacheResult<WarmReport> {
    let t0 = Instant::now();
    let _io_guard = if low_io_priority {
        Some(IoPriorityGuard::try_lower())
    } else {
        None
    };
    let io_priority_lowered = _io_guard
        .as_ref()
        .is_some_and(|g| g.previous.is_some());

    if profile.entries.is_empty() {
        return Ok(WarmReport {
            app_name: profile.app_name.clone(),
            entries_total: 0,
            files_warmed: 0,
            files_missing: 0,
            files_empty: 0,
            batches_dispatched: 0,
            prefetch_errors: 0,
            bytes_prefetched: 0,
            io_priority_lowered,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    // Group entries by unique file path so each file is opened & mapped exactly once.
    let mut grouped: FxHashMap<&str, Vec<(u64, u64)>> = FxHashMap::default();
    let mut file_order = Vec::<&str>::new();
    for entry in &profile.entries {
        if !grouped.contains_key(entry.path.as_str()) {
            file_order.push(entry.path.as_str());
        }
        grouped
            .entry(entry.path.as_str())
            .or_default()
            .push((entry.offset, entry.len));
    }

    let pool = build_rayon_pool(threads)?;

    let files_warmed = AtomicUsize::new(0);
    let files_missing = AtomicUsize::new(0);
    let files_empty = AtomicUsize::new(0);
    let batches_dispatched = AtomicUsize::new(0);
    let prefetch_errors = AtomicUsize::new(0);
    let bytes_prefetched = AtomicU64::new(0);

    let mapped_groups: Vec<MappedFileGroup> = pool.install(|| {
        file_order
            .par_iter()
            .filter_map(|&path_str| {
                let raw_ranges = grouped.get(path_str)?;
                let file = match OpenOptions::new()
                    .read(true)
                    .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
                    .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN.0)
                    .open(path_str)
                {
                    Ok(f) => f,
                    Err(_) => {
                        files_missing.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                };

                let file_len = match file.metadata() {
                    Ok(m) => m.len(),
                    Err(_) => {
                        files_missing.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                };
                if file_len == 0 {
                    files_empty.fetch_add(1, Ordering::Relaxed);
                    return None;
                }

                // SAFETY: File is opened read-only with `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`,
                // and `PrefetchVirtualMemory` only submits OS paging hints over the mapped region.
                let mmap = match unsafe { Mmap::map(&file) } {
                    Ok(m) => Arc::new(m),
                    Err(_) => {
                        files_missing.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                };

                let clamped = coalesce_ranges(raw_ranges, mmap.len());
                if clamped.is_empty() {
                    files_empty.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                files_warmed.fetch_add(1, Ordering::Relaxed);
                Some(MappedFileGroup {
                    mmap,
                    ranges: clamped,
                })
            })
            .collect()
    });

    struct PrefetchWorkBatch {
        mmap: Arc<Mmap>,
        ranges: Vec<(usize, usize)>,
    }

    // Split mapped ranges into parallel batches while keeping every `Arc<Mmap>` alive across the parallel phase.
    let mut work_batches: Vec<PrefetchWorkBatch> = Vec::new();
    for group in &mapped_groups {
        let mut current_batch = Vec::new();
        let mut current_bytes = 0usize;

        for &(off, len) in &group.ranges {
            current_batch.push((off, len));
            current_bytes = current_bytes.saturating_add(len);
            if current_batch.len() >= PREFETCH_BATCH_ENTRIES
                || current_bytes >= PREFETCH_BATCH_BYTES
            {
                work_batches.push(PrefetchWorkBatch {
                    mmap: Arc::clone(&group.mmap),
                    ranges: std::mem::take(&mut current_batch),
                });
                current_bytes = 0;
            }
        }
        if !current_batch.is_empty() {
            work_batches.push(PrefetchWorkBatch {
                mmap: Arc::clone(&group.mmap),
                ranges: current_batch,
            });
        }
    }

    pool.install(|| {
        work_batches.par_iter().for_each(|item| {
            let mmap = &item.mmap;
            let base = mmap.as_ptr();
            let mut entries = Vec::with_capacity(item.ranges.len());
            let mut batch_bytes = 0u64;

            for &(off, len) in &item.ranges {
                if off + len <= mmap.len() && len > 0 {
                    // SAFETY: `off + len <= mmap.len()`, so `base.add(off)` stays strictly inside the live mapping.
                    let ptr = unsafe { base.add(off) }.cast_mut().cast();
                    entries.push(WIN32_MEMORY_RANGE_ENTRY {
                        VirtualAddress: ptr,
                        NumberOfBytes: len,
                    });
                    batch_bytes = batch_bytes.saturating_add(len as u64);
                }
            }

            if entries.is_empty() {
                return;
            }
            batches_dispatched.fetch_add(1, Ordering::Relaxed);
            // SAFETY: `GetCurrentProcess()` is a valid pseudo-handle, `entries` points to live `Arc<Mmap>` ranges,
            // and `Flags` is 0 as required by `PrefetchVirtualMemory`.
            let res = unsafe { PrefetchVirtualMemory(GetCurrentProcess(), &entries, 0) };
            if res.is_ok() {
                bytes_prefetched.fetch_add(batch_bytes, Ordering::Relaxed);
            } else {
                prefetch_errors.fetch_add(1, Ordering::Relaxed);
            }
        });
    });

    drop(work_batches);
    drop(mapped_groups);

    Ok(WarmReport {
        app_name: profile.app_name.clone(),
        entries_total: profile.entries.len(),
        files_warmed: files_warmed.load(Ordering::Relaxed),
        files_missing: files_missing.load(Ordering::Relaxed),
        files_empty: files_empty.load(Ordering::Relaxed),
        batches_dispatched: batches_dispatched.load(Ordering::Relaxed),
        prefetch_errors: prefetch_errors.load(Ordering::Relaxed),
        bytes_prefetched: bytes_prefetched.load(Ordering::Relaxed),
        io_priority_lowered,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

fn build_rayon_pool(threads: Option<usize>) -> CacheResult<rayon::ThreadPool> {
    let mut builder = rayon::ThreadPoolBuilder::new();
    if let Some(n) = threads {
        builder = builder.num_threads(n.max(1));
    }
    builder
        .build()
        .map_err(|e| CacheError::ThreadPool(e.to_string()))
}

fn coalesce_ranges(raw: &[(u64, u64)], mmap_len: usize) -> Vec<(usize, usize)> {
    let mut clamped: Vec<(usize, usize)> = raw
        .iter()
        .filter_map(|&(off, len)| {
            let start = usize::try_from(off).ok()?;
            if start >= mmap_len || len == 0 {
                return None;
            }
            let avail = mmap_len - start;
            let take = usize::try_from(len).unwrap_or(avail).min(avail);
            (take > 0).then_some((start, start + take))
        })
        .collect();

    if clamped.is_empty() {
        return Vec::new();
    }

    clamped.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged = Vec::with_capacity(clamped.len());
    let (mut cur_s, mut cur_e) = clamped[0];
    for &(s, e) in &clamped[1..] {
        if s <= cur_e {
            cur_e = cur_e.max(e);
        } else {
            merged.push((cur_s, cur_e - cur_s));
            cur_s = s;
            cur_e = e;
        }
    }
    merged.push((cur_s, cur_e - cur_s));
    merged
}

// ============================================================================
// Benchmark: Uncached Sequential 4 KiB Page-Fault Touch vs PrefetchVirtualMemory
// ============================================================================

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[repr(align(4096))]
struct PageAlignedBuf([u8; 64 * 1024]);

fn write_bench_payload(path: &Path, total_bytes: usize) -> CacheResult<bool> {
    let mut pattern = Box::new(PageAlignedBuf([0u8; 64 * 1024]));
    for (idx, b) in pattern.0.iter_mut().enumerate() {
        *b = ((idx.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8;
    }

    // Attempt unbuffered direct disk write so the file starts absent from the Windows Standby List.
    let wide = to_long_path_wide(path);
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path; `CreateFileW` returns a valid handle or error.
    let unbuffered_handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
            None,
        )
    };

    if let Ok(raw_handle) = unbuffered_handle {
        // SAFETY: `raw_handle` was just returned by `CreateFileW`.
        if let Ok(owned) = unsafe { OwnedHandle::from_raw(raw_handle, "CreateFileW(bench)") } {
            let mut written_total = 0usize;
            let mut write_ok = true;
            while written_total < total_bytes {
                let chunk = (total_bytes - written_total).min(pattern.0.len());
                let mut written = 0u32;
                // SAFETY: `owned.raw()` is valid, `pattern.0` is 4 KiB aligned and `chunk` is a multiple of 4 KiB.
                let res = unsafe {
                    WriteFile(
                        owned.raw(),
                        Some(&pattern.0[..chunk]),
                        Some(&mut written),
                        None,
                    )
                };
                if res.is_err() || written as usize != chunk {
                    write_ok = false;
                    break;
                }
                written_total += chunk;
            }
            if write_ok {
                return Ok(true);
            }
        }
    }

    // Fallback to standard buffered write if filesystem rejects `FILE_FLAG_NO_BUFFERING`.
    let mut file = File::create(path)?;
    let mut written_total = 0usize;
    while written_total < total_bytes {
        let chunk = (total_bytes - written_total).min(pattern.0.len());
        file.write_all(&pattern.0[..chunk])?;
        written_total += chunk;
    }
    file.sync_all()?;
    Ok(false)
}

#[inline(never)]
fn touch_pages_sequentially(mmap: &Mmap) -> (usize, u64) {
    let mut acc = 0u64;
    let mut pages = 0usize;
    let mut off = 0usize;
    while off < mmap.len() {
        acc = acc.wrapping_add(u64::from(mmap[off]));
        pages += 1;
        off += PAGE_SIZE;
    }
    (pages, std::hint::black_box(acc))
}

/// Benchmarks uncached sequential 4 KiB page-fault traversal against `PrefetchVirtualMemory` pre-warming.
pub fn run_bench(target_dir: &Path, size_mb: u64, threads: Option<usize>) -> CacheResult<BenchReport> {
    if size_mb == 0 {
        return Err(CacheError::InvalidInput(
            "size_mb must be >= 1".to_owned(),
        ));
    }
    if !target_dir.exists() {
        std::fs::create_dir_all(target_dir)?;
    } else if !target_dir.is_dir() {
        return Err(CacheError::InvalidInput(format!(
            "'{}' is not a directory",
            target_dir.display()
        )));
    }

    let size_bytes = usize::try_from(size_mb)
        .ok()
        .and_then(|mb| mb.checked_mul(1024 * 1024))
        .ok_or_else(|| CacheError::InvalidInput("size_mb overflows usize".to_owned()))?;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let bench_dir = target_dir.join(format!(".wtprof-bench-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(&bench_dir)?;
    let _guard = TempDirGuard(bench_dir.clone());

    let cold_path = bench_dir.join("cold_payload.bin");
    let warm_path = bench_dir.join("warm_payload.bin");
    let prof_path = bench_dir.join("warm_payload.wtprof");

    let no_buf_a = write_bench_payload(&cold_path, size_bytes)?;
    let no_buf_b = write_bench_payload(&warm_path, size_bytes)?;

    // Build and round-trip a real `.wtprof` profile for `warm_payload.bin`.
    let prof = profile_directory_or_pe_with_options(
        &warm_path,
        &ProfileOptions {
            pid: None,
            max_bytes: size_bytes as u64,
            chunk_bytes: DEFAULT_CHUNK_BYTES,
        },
    )?;
    save_profile(&prof, &prof_path)?;
    let loaded_prof = load_profile(&prof_path)?;

    // 1) Baseline: sequential 4 KiB page-fault traversal without PrefetchVirtualMemory.
    let cold_file = File::open(&cold_path)?;
    // SAFETY: `cold_file` is read-only and never modified during this benchmark.
    let cold_mmap = unsafe { Mmap::map(&cold_file)? };
    let t_cold = Instant::now();
    let (pages_cold, acc_cold) = touch_pages_sequentially(&cold_mmap);
    let cold_touch_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
    drop(cold_mmap);
    drop(cold_file);

    // 2) Pre-warmed: parallel `PrefetchVirtualMemory` + sequential 4 KiB page traversal.
    let warm_report = warm_profile(&loaded_prof, threads, false)?;
    let prefetch_ms = warm_report.elapsed_ms;

    let warm_file = File::open(&warm_path)?;
    // SAFETY: `warm_file` is read-only and never modified during this benchmark.
    let warm_mmap = unsafe { Mmap::map(&warm_file)? };
    let t_warm = Instant::now();
    let (pages_warm, acc_warm) = touch_pages_sequentially(&warm_mmap);
    let warm_touch_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
    drop(warm_mmap);
    drop(warm_file);

    if pages_cold != pages_warm || acc_cold != acc_warm {
        return Err(CacheError::InvalidProfile(
            "benchmark page checksum mismatch between cold and warm payloads".to_owned(),
        ));
    }

    let warm_total_ms = prefetch_ms + warm_touch_ms;
    let mb_f = size_bytes as f64 / (1024.0 * 1024.0);
    let cold_mb_s = if cold_touch_ms > 0.0 {
        mb_f / (cold_touch_ms / 1000.0)
    } else {
        0.0
    };
    let warm_touch_mb_s = if warm_touch_ms > 0.0 {
        mb_f / (warm_touch_ms / 1000.0)
    } else {
        0.0
    };
    let speedup_ratio = if warm_touch_ms > 0.0 {
        cold_touch_ms / warm_touch_ms
    } else {
        1.0
    };

    Ok(BenchReport {
        target_dir: normalized_path_string(target_dir),
        size_mb,
        size_bytes: size_bytes as u64,
        page_size: PAGE_SIZE,
        pages_touched: pages_cold,
        used_no_buffering: no_buf_a && no_buf_b,
        cold_touch_ms,
        prefetch_ms,
        warm_touch_ms,
        warm_total_ms,
        cold_mb_s,
        warm_touch_mb_s,
        speedup_ratio,
    })
}

/// Converts a raw byte count created by `OwnedHandle` helper if needed via `FromRawHandle` (unused helper kept private).
#[allow(dead_code)]
fn _open_shared_read_win32(path: &Path) -> CacheResult<File> {
    let wide = to_long_path_wide(path);
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            windows::Win32::Foundation::GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            windows::Win32::Storage::FileSystem::OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            None,
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(read)", e))?;
    if raw == windows::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(WinError::InvalidHandle {
            context: "CreateFileW(read)",
        }
        .into());
    }
    // SAFETY: `raw` is a newly created valid Windows file handle owned exclusively by this `File`.
    Ok(unsafe { File::from_raw_handle(raw.0) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> TempDirGuard {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "win_startup_cache_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        TempDirGuard(dir)
    }

    #[test]
    fn wtprof_save_load_roundtrip_and_corruption_rejection() {
        let dir = temp_test_dir("roundtrip");
        let prof_path = dir.0.join("app.wtprof");

        let profile = StartupProfile {
            app_name: "demo_app.exe".to_owned(),
            created_utc: 1_764_000_000,
            total_bytes: 12 * 1024 * 1024,
            entries: vec![
                ProfileEntry {
                    path: r"C:\Apps\Demo\demo_app.exe".to_owned(),
                    offset: 0,
                    len: 4 * 1024 * 1024,
                },
                ProfileEntry {
                    path: r"C:\Apps\Demo\demo_app.exe".to_owned(),
                    offset: 4 * 1024 * 1024,
                    len: 4 * 1024 * 1024,
                },
                ProfileEntry {
                    path: r"C:\Apps\Demo\resources.pak".to_owned(),
                    offset: 0,
                    len: 4 * 1024 * 1024,
                },
            ],
        };

        save_profile(&profile, &prof_path).expect("save_profile failed");
        let loaded = load_profile(&prof_path).expect("load_profile failed");
        assert_eq!(loaded, profile);

        // Corrupt a single payload byte and verify BLAKE3 checksum rejects it.
        let mut bytes = std::fs::read(&prof_path).expect("read saved profile");
        let last = bytes.len() - 1;
        bytes[last] ^= 0x5A;
        let corrupt_path = dir.0.join("corrupt.wtprof");
        std::fs::write(&corrupt_path, &bytes).expect("write corrupt profile");
        let err = load_profile(&corrupt_path).expect_err("corrupt profile must fail");
        assert!(
            matches!(err, CacheError::InvalidProfile(_)),
            "unexpected error variant: {err:?}"
        );

        // Truncate the profile and verify clean rejection.
        let trunc_path = dir.0.join("truncated.wtprof");
        std::fs::write(&trunc_path, &bytes[..64]).expect("write truncated profile");
        let err_trunc = load_profile(&trunc_path).expect_err("truncated profile must fail");
        assert!(matches!(err_trunc, CacheError::InvalidProfile(_)));
    }

    #[test]
    fn profile_own_binary_and_directory_without_panics() {
        let exe = std::env::current_exe().expect("current_exe");
        let prof = profile_directory_or_pe(&exe, Some(std::process::id()), 64 * 1024 * 1024)
            .expect("profile_directory_or_pe on self failed");

        assert!(!prof.app_name.is_empty());
        assert!(!prof.entries.is_empty());
        assert!(prof.total_bytes > 0);
        assert!(prof.total_bytes <= 64 * 1024 * 1024);

        // Verify pure-safe PE parser returns valid imports on our own test executable.
        let imports = inspect_pe_imports_file(&exe).expect("inspect_pe_imports_file failed");
        assert!(
            imports
                .iter()
                .any(|dll| dll.eq_ignore_ascii_case("kernel32.dll")),
            "expected kernel32.dll in own PE imports, got: {imports:?}"
        );
    }

    #[test]
    fn warm_profile_live_prefetch_roundtrip_on_temp_bundle() {
        let dir = temp_test_dir("warm");
        let dll_path = dir.0.join("engine.dll");
        let pak_path = dir.0.join("assets.pak");
        let cfg_path = dir.0.join("config.json");
        let prof_path = dir.0.join("bundle.wtprof");

        // 5 MiB DLL + 4 MiB PAK + small config JSON (> 9 MiB multi-chunk bundle)
        std::fs::write(&dll_path, vec![0xABu8; 5 * 1024 * 1024]).expect("write engine.dll");
        std::fs::write(&pak_path, vec![0xCDu8; 4 * 1024 * 1024]).expect("write assets.pak");
        std::fs::write(&cfg_path, br#"{"preload":true}"#).expect("write config.json");

        let profile = profile_directory_or_pe_with_options(
            &dir.0,
            &ProfileOptions {
                pid: None,
                max_bytes: 32 * 1024 * 1024,
                chunk_bytes: 2 * 1024 * 1024,
            },
        )
        .expect("profile bundle failed");

        assert!(profile.entries.len() >= 5);
        save_profile(&profile, &prof_path).expect("save bundle profile");
        let reloaded = load_profile(&prof_path).expect("reload bundle profile");

        let report = warm_profile(&reloaded, Some(4), true).expect("warm_profile failed");
        assert_eq!(report.files_warmed, 3);
        assert_eq!(report.files_missing, 0);
        assert_eq!(report.prefetch_errors, 0);
        assert_eq!(report.bytes_prefetched, reloaded.total_bytes);
        assert!(report.batches_dispatched >= 3);
    }

    #[test]
    fn bench_smoke_test() {
        let dir = temp_test_dir("bench");
        let report = run_bench(&dir.0, 4, Some(2)).expect("run_bench failed");
        assert_eq!(report.size_mb, 4);
        assert_eq!(report.size_bytes, 4 * 1024 * 1024);
        assert_eq!(report.pages_touched, 1024);
        assert!(report.cold_touch_ms >= 0.0);
        assert!(report.warm_touch_ms >= 0.0);
    }

    #[test]
    fn learn_active_session_modules_filters_winsxs_and_respects_budget() {
        assert!(!is_learnable_session_module(Path::new(
            r"C:\Windows\WinSxS\amd64_foo\bar.dll"
        )));
        assert!(is_learnable_session_module(Path::new(
            r"C:\win-turbo\bin\wt.exe"
        )));

        let max_bytes = 8 * 1024 * 1024;
        let prof = learn_active_session_modules(Duration::from_millis(50), max_bytes)
            .expect("learn_active_session_modules failed");
        assert_eq!(prof.app_name, "active-session");
        assert!(!prof.entries.is_empty());
        assert!(prof.total_bytes <= max_bytes);
        assert!(
            prof.entries
                .iter()
                .all(|e| !e.path.to_ascii_lowercase().contains(r"\windows\winsxs\")),
            "WinSxS path leaked into learned profile"
        );
    }
}
