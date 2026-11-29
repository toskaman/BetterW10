#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::mem::size_of;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use clap::ValueEnum;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression as FlateCompression;
use lz4_flex::frame::{FrameDecoder, FrameEncoder};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{to_long_path_wide, OwnedHandle, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    GetLastError, SetLastError, ERROR_COMPRESSION_NOT_BENEFICIAL, ERROR_NOT_FOUND,
    ERROR_OBJECT_NOT_EXTERNALLY_BACKED, ERROR_OBJECT_NOT_FOUND, GENERIC_READ, GENERIC_WRITE,
    HANDLE, NO_ERROR, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetCompressedFileSizeW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_SEQUENTIAL_SCAN,
    FILE_PROVIDER_COMPRESSION_LZX, FILE_PROVIDER_COMPRESSION_XPRESS16K,
    FILE_PROVIDER_COMPRESSION_XPRESS4K, FILE_PROVIDER_COMPRESSION_XPRESS8K, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_SIZE, OPEN_EXISTING,
    WOF_PROVIDER_FILE,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FILE_PROVIDER_CURRENT_VERSION, FILE_PROVIDER_EXTERNAL_INFO_V1, FSCTL_DELETE_EXTERNAL_BACKING,
    FSCTL_GET_EXTERNAL_BACKING, FSCTL_SET_EXTERNAL_BACKING, WOF_CURRENT_VERSION, WOF_EXTERNAL_INFO,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

/// Default chunk size (2 MiB) used to split streaming `.zst` / `.lz4` payloads across rayon workers.
const STREAM_CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// Maximum per-file size compressed in-memory via rayon before merging into a `.zip` archive.
const ZIP_IN_MEMORY_THRESHOLD: u64 = 32 * 1024 * 1024;

/// Maximum sample bytes collected from a path for `bench`.
const BENCH_MAX_SAMPLE_BYTES: usize = 64 * 1024 * 1024;

/// Typed errors for `win-compress`.
#[derive(Debug, Error)]
pub enum CompressError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Windows API error: {0}")]
    Win(#[from] WinError),

    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("Path traversal rejected in archive entry: {0}")]
    PathTraversal(String),

    #[error("Unsupported archive format for path: {0}")]
    UnsupportedFormat(String),

    #[error("Corrupt or invalid archive: {0}")]
    ArchiveCorrupt(String),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),
}

pub type CompressResult<T> = Result<T, CompressError>;

/// Runs `op` either inside a dedicated rayon pool of `threads` workers or on the global rayon pool.
fn run_in_pool<F, R>(threads: Option<usize>, op: F) -> CompressResult<R>
where
    F: FnOnce() -> CompressResult<R> + Send,
    R: Send,
{
    match threads.filter(|&n| n > 0) {
        Some(n) => {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(n)
                .build()
                .map_err(|e| CompressError::InvalidArgument(format!("rayon pool error: {e}")))?;
            pool.install(op)
        }
        None => op(),
    }
}

fn effective_threads(threads: Option<usize>) -> usize {
    threads
        .filter(|&n| n > 0)
        .unwrap_or_else(rayon::current_num_threads)
        .max(1)
}

// ============================================================================
// Part 1: Windows WOF / CompactOS Folder Compression & Status
// ============================================================================

/// Supported Windows Overlay Filter (WOF) file-provider compression algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WofAlgo {
    Xpress4k,
    Xpress8k,
    Xpress16k,
    Lzx,
}

impl WofAlgo {
    /// Returns the Win32 `FILE_PROVIDER_COMPRESSION_*` constant.
    #[must_use]
    pub const fn as_win32(self) -> u32 {
        match self {
            Self::Xpress4k => FILE_PROVIDER_COMPRESSION_XPRESS4K,
            Self::Xpress8k => FILE_PROVIDER_COMPRESSION_XPRESS8K,
            Self::Xpress16k => FILE_PROVIDER_COMPRESSION_XPRESS16K,
            Self::Lzx => FILE_PROVIDER_COMPRESSION_LZX,
        }
    }

    /// Maps a Win32 `FILE_PROVIDER_COMPRESSION_*` constant back to `WofAlgo`.
    #[must_use]
    pub const fn from_win32(val: u32) -> Option<Self> {
        match val {
            FILE_PROVIDER_COMPRESSION_XPRESS4K => Some(Self::Xpress4k),
            FILE_PROVIDER_COMPRESSION_XPRESS8K => Some(Self::Xpress8k),
            FILE_PROVIDER_COMPRESSION_XPRESS16K => Some(Self::Xpress16k),
            FILE_PROVIDER_COMPRESSION_LZX => Some(Self::Lzx),
            _ => None,
        }
    }

    /// Human-readable algorithm name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xpress4k => "xpress4k",
            Self::Xpress8k => "xpress8k",
            Self::Xpress16k => "xpress16k",
            Self::Lzx => "lzx",
        }
    }
}

/// Contiguous input buffer passed to `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)`.
#[repr(C)]
#[derive(Clone, Copy)]
struct WofFileBackingInfoV1 {
    external: WOF_EXTERNAL_INFO,
    provider: FILE_PROVIDER_EXTERNAL_INFO_V1,
}

/// Options controlling parallel WOF folder compression / decompression.
#[derive(Debug, Clone, Copy)]
pub struct NtfsCompressOptions {
    pub algo: WofAlgo,
    pub threads: Option<usize>,
    pub min_size: u64,
}

impl Default for NtfsCompressOptions {
    fn default() -> Self {
        Self {
            algo: WofAlgo::Xpress4k,
            threads: None,
            min_size: 4096,
        }
    }
}

/// Outcome for an individual file processed by WOF compression/decompression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WofFileOutcome {
    Compressed,
    SkippedMinSize,
    SkippedAlreadyCompressed,
    SkippedNotBeneficial,
    Decompressed,
    AlreadyUncompressed,
}

/// Summary report returned by `compress_ntfs` / `decompress_ntfs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NtfsCompressReport {
    pub path: String,
    pub algo: Option<WofAlgo>,
    pub files_scanned: u64,
    pub files_compressed: u64,
    pub files_decompressed: u64,
    pub files_skipped_min_size: u64,
    pub files_skipped_already: u64,
    pub files_skipped_not_beneficial: u64,
    pub files_failed: u64,
    pub logical_bytes: u64,
    pub disk_bytes: u64,
    pub saved_bytes: u64,
    pub ratio: f64,
    pub elapsed_ms: u64,
    pub errors: Vec<String>,
}

/// Compression status summary returned by `query_ntfs_status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NtfsStatusReport {
    pub path: String,
    pub files: u64,
    pub wof_compressed_files: u64,
    pub logical_bytes: u64,
    pub disk_bytes: u64,
    pub saved_bytes: u64,
    pub ratio: f64,
    pub space_savings_pct: f64,
    pub algo_breakdown: BTreeMap<String, u64>,
}

fn open_file_for_wof(path: &Path, desired_access: u32) -> Result<OwnedHandle, WinError> {
    let wide = to_long_path_wide(path);
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let flags: FILE_FLAGS_AND_ATTRIBUTES =
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN;

    // SAFETY: `wide` is NUL-terminated UTF-16; `CreateFileW` returns a valid owned handle or error.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            desired_access,
            share,
            None,
            OPEN_EXISTING,
            flags,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW", e))?;

    // SAFETY: `raw` was just returned successfully by `CreateFileW`.
    unsafe { OwnedHandle::from_raw(raw, "CreateFileW") }
}

/// Queries the physical on-disk size of `path` using `GetCompressedFileSizeW`.
pub fn get_compressed_file_size(path: &Path) -> Result<u64, WinError> {
    let wide = to_long_path_wide(path);
    // SAFETY: `SetLastError(NO_ERROR)` clears any stale thread-local Win32 error before
    // `GetCompressedFileSizeW`, which distinguishes a legitimate `0xFFFF_FFFF` low DWORD from failure.
    unsafe { SetLastError(NO_ERROR) };

    let mut high: u32 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `high` is a valid mutable `u32`.
    let low = unsafe { GetCompressedFileSizeW(PCWSTR(wide.as_ptr()), Some(&mut high)) };
    if low == INVALID_FILE_SIZE {
        // SAFETY: Reading last error set by `GetCompressedFileSizeW` on the current thread.
        let err = unsafe { GetLastError() };
        if err != NO_ERROR {
            return Err(WinError::from_win32_code("GetCompressedFileSizeW", err));
        }
    }
    Ok(((high as u64) << 32) | (low as u64))
}

/// Queries whether a file currently has WOF file-provider compression (`FSCTL_GET_EXTERNAL_BACKING`).
pub fn query_file_wof_algo(path: &Path) -> Result<Option<WofAlgo>, WinError> {
    let handle = open_file_for_wof(path, FILE_READ_ATTRIBUTES.0)?;
    query_handle_wof_algo(&handle)
}

fn query_handle_wof_algo(handle: &OwnedHandle) -> Result<Option<WofAlgo>, WinError> {
    // Buffer large enough for WOF_EXTERNAL_INFO + FILE_PROVIDER_EXTERNAL_INFO_V1 (or V0 / WIM).
    let mut out_buf = [0u64; 32];
    let mut bytes_returned: u32 = 0;

    // SAFETY: `handle.raw()` is valid and `out_buf` is 8-byte aligned with exact byte length.
    let res = unsafe {
        DeviceIoControl(
            handle.raw(),
            FSCTL_GET_EXTERNAL_BACKING,
            None,
            0,
            Some(out_buf.as_mut_ptr().cast::<c_void>()),
            std::mem::size_of_val(&out_buf) as u32,
            Some(&mut bytes_returned),
            None,
        )
    };

    if let Err(err) = res {
        if let Some(code) = WIN32_ERROR::from_error(&err) {
            if code == ERROR_OBJECT_NOT_EXTERNALLY_BACKED
                || code == ERROR_OBJECT_NOT_FOUND
                || code == ERROR_NOT_FOUND
            {
                return Ok(None);
            }
        }
        return Err(WinError::from_windows("FSCTL_GET_EXTERNAL_BACKING", err));
    }

    let min_bytes = size_of::<WOF_EXTERNAL_INFO>() + size_of::<u32>() * 2;
    if (bytes_returned as usize) < min_bytes {
        return Ok(None);
    }

    // SAFETY: `bytes_returned >= min_bytes`, `out_buf` is 8-byte aligned and initialized.
    let ext = unsafe { std::ptr::read(out_buf.as_ptr().cast::<WOF_EXTERNAL_INFO>()) };
    if ext.Provider != WOF_PROVIDER_FILE {
        return Ok(None);
    }

    // SAFETY: Immediately after `WOF_EXTERNAL_INFO` sits `FILE_PROVIDER_EXTERNAL_INFO_V0/V1`.
    let info = unsafe {
        std::ptr::read(
            out_buf
                .as_ptr()
                .cast::<u8>()
                .add(size_of::<WOF_EXTERNAL_INFO>())
                .cast::<FILE_PROVIDER_EXTERNAL_INFO_V1>(),
        )
    };
    Ok(WofAlgo::from_win32(info.Algorithm))
}

/// Applies Windows WOF file compression (`FSCTL_SET_EXTERNAL_BACKING`) to a single file.
pub fn compress_file_wof(path: &Path, algo: WofAlgo) -> Result<WofFileOutcome, WinError> {
    if let Ok(Some(current)) = query_file_wof_algo(path) {
        if current == algo {
            return Ok(WofFileOutcome::SkippedAlreadyCompressed);
        }
    }

    let handle = open_file_for_wof(path, GENERIC_READ.0 | GENERIC_WRITE.0)?;

    let info = WofFileBackingInfoV1 {
        external: WOF_EXTERNAL_INFO {
            Version: WOF_CURRENT_VERSION,
            Provider: WOF_PROVIDER_FILE,
        },
        provider: FILE_PROVIDER_EXTERNAL_INFO_V1 {
            Version: FILE_PROVIDER_CURRENT_VERSION,
            Algorithm: algo.as_win32(),
            Flags: 0,
        },
    };
    let mut bytes_returned: u32 = 0;

    // SAFETY: `handle.raw()` is a valid read/write handle and `info` has exact C layout for
    // `WOF_EXTERNAL_INFO` followed by `FILE_PROVIDER_EXTERNAL_INFO_V1`.
    let res = unsafe {
        DeviceIoControl(
            handle.raw(),
            FSCTL_SET_EXTERNAL_BACKING,
            Some((&info as *const WofFileBackingInfoV1).cast::<c_void>()),
            size_of::<WofFileBackingInfoV1>() as u32,
            None,
            0,
            Some(&mut bytes_returned),
            None,
        )
    };

    match res {
        Ok(()) => Ok(WofFileOutcome::Compressed),
        Err(err) => {
            if WIN32_ERROR::from_error(&err) == Some(ERROR_COMPRESSION_NOT_BENEFICIAL) {
                Ok(WofFileOutcome::SkippedNotBeneficial)
            } else {
                Err(WinError::from_windows("FSCTL_SET_EXTERNAL_BACKING", err))
            }
        }
    }
}

/// Removes Windows WOF external backing (`FSCTL_DELETE_EXTERNAL_BACKING`) from a single file.
pub fn decompress_file_wof(path: &Path) -> Result<WofFileOutcome, WinError> {
    let was_backed = matches!(query_file_wof_algo(path), Ok(Some(_)));
    if !was_backed {
        return Ok(WofFileOutcome::AlreadyUncompressed);
    }

    // Try read-only handle first so WOF doesn't pre-hydrate on open; fall back to read-write if needed.
    let handle = open_file_for_wof(path, GENERIC_READ.0)
        .or_else(|_| open_file_for_wof(path, GENERIC_READ.0 | GENERIC_WRITE.0))?;
    let mut bytes_returned: u32 = 0;

    // SAFETY: `handle.raw()` is a valid file handle and `FSCTL_DELETE_EXTERNAL_BACKING` takes no buffers.
    let res = unsafe {
        DeviceIoControl(
            handle.raw(),
            FSCTL_DELETE_EXTERNAL_BACKING,
            None,
            0,
            None,
            0,
            Some(&mut bytes_returned),
            None,
        )
    };

    match res {
        Ok(()) => Ok(WofFileOutcome::Decompressed),
        Err(err) => {
            if let Some(code) = WIN32_ERROR::from_error(&err) {
                if code == ERROR_OBJECT_NOT_EXTERNALLY_BACKED
                    || code == ERROR_OBJECT_NOT_FOUND
                    || code == ERROR_NOT_FOUND
                {
                    return Ok(if was_backed {
                        WofFileOutcome::Decompressed
                    } else {
                        WofFileOutcome::AlreadyUncompressed
                    });
                }
            }
            drop(handle);
            // If `GENERIC_READ` wasn't enough for `FSCTL_DELETE_EXTERNAL_BACKING`, retry with write access.
            let rw_handle = open_file_for_wof(path, GENERIC_READ.0 | GENERIC_WRITE.0)?;
            let mut br2: u32 = 0;
            // SAFETY: `rw_handle.raw()` is a valid read/write handle and `FSCTL_DELETE_EXTERNAL_BACKING` takes no buffers.
            let res2 = unsafe {
                DeviceIoControl(
                    rw_handle.raw(),
                    FSCTL_DELETE_EXTERNAL_BACKING,
                    None,
                    0,
                    None,
                    0,
                    Some(&mut br2),
                    None,
                )
            };
            match res2 {
                Ok(()) => Ok(WofFileOutcome::Decompressed),
                Err(err2) => {
                    if let Some(code2) = WIN32_ERROR::from_error(&err2) {
                        if code2 == ERROR_OBJECT_NOT_EXTERNALLY_BACKED
                            || code2 == ERROR_OBJECT_NOT_FOUND
                            || code2 == ERROR_NOT_FOUND
                        {
                            return Ok(WofFileOutcome::Decompressed);
                        }
                    }
                    Err(WinError::from_windows("FSCTL_DELETE_EXTERNAL_BACKING", err2))
                }
            }
        }
    }
}

fn collect_regular_files(root: &Path) -> io::Result<Vec<(PathBuf, u64)>> {
    let meta = fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() {
        return Ok(Vec::new());
    }
    if meta.is_file() {
        return Ok(vec![(root.to_path_buf(), meta.len())]);
    }

    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(m) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = m.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                use std::os::windows::fs::MetadataExt;
                // Avoid traversing NTFS junctions / reparse directories.
                if (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0 {
                    stack.push(path);
                }
            } else if ft.is_file() {
                files.push((path, m.len()));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

#[derive(Default)]
struct NtfsAcc {
    compressed: u64,
    decompressed: u64,
    skipped_min_size: u64,
    skipped_already: u64,
    skipped_not_beneficial: u64,
    failed: u64,
    logical_bytes: u64,
    disk_bytes: u64,
    errors: Vec<String>,
}

impl NtfsAcc {
    fn merge(mut self, other: Self) -> Self {
        self.compressed += other.compressed;
        self.decompressed += other.decompressed;
        self.skipped_min_size += other.skipped_min_size;
        self.skipped_already += other.skipped_already;
        self.skipped_not_beneficial += other.skipped_not_beneficial;
        self.failed += other.failed;
        self.logical_bytes += other.logical_bytes;
        self.disk_bytes += other.disk_bytes;
        if self.errors.len() < 32 {
            let take = 32 - self.errors.len();
            self.errors.extend(other.errors.into_iter().take(take));
        }
        self
    }
}

/// Compresses all regular files under `path` in parallel using Windows WOF compression.
pub fn compress_ntfs(path: &Path, options: NtfsCompressOptions) -> CompressResult<NtfsCompressReport> {
    let start = Instant::now();
    let files = collect_regular_files(path)?;
    let scanned = files.len() as u64;

    let acc = run_in_pool(options.threads, || {
        let res = files
            .par_iter()
            .fold(NtfsAcc::default, |mut acc, (file_path, logical)| {
                acc.logical_bytes += *logical;
                if *logical < options.min_size || *logical == 0 {
                    acc.skipped_min_size += 1;
                    acc.disk_bytes += get_compressed_file_size(file_path).unwrap_or(*logical);
                    return acc;
                }
                match compress_file_wof(file_path, options.algo) {
                    Ok(WofFileOutcome::Compressed) => acc.compressed += 1,
                    Ok(WofFileOutcome::SkippedAlreadyCompressed) => acc.skipped_already += 1,
                    Ok(WofFileOutcome::SkippedNotBeneficial) => acc.skipped_not_beneficial += 1,
                    Ok(_) => {}
                    Err(e) => {
                        acc.failed += 1;
                        if acc.errors.len() < 32 {
                            acc.errors.push(format!("{}: {e}", file_path.display()));
                        }
                    }
                }
                acc.disk_bytes += get_compressed_file_size(file_path).unwrap_or(*logical);
                acc
            })
            .reduce(NtfsAcc::default, NtfsAcc::merge);
        Ok(res)
    })?;

    let saved_bytes = acc.logical_bytes.saturating_sub(acc.disk_bytes);
    let ratio = if acc.disk_bytes > 0 {
        acc.logical_bytes as f64 / acc.disk_bytes as f64
    } else {
        1.0
    };

    Ok(NtfsCompressReport {
        path: path.display().to_string(),
        algo: Some(options.algo),
        files_scanned: scanned,
        files_compressed: acc.compressed,
        files_decompressed: 0,
        files_skipped_min_size: acc.skipped_min_size,
        files_skipped_already: acc.skipped_already,
        files_skipped_not_beneficial: acc.skipped_not_beneficial,
        files_failed: acc.failed,
        logical_bytes: acc.logical_bytes,
        disk_bytes: acc.disk_bytes,
        saved_bytes,
        ratio,
        elapsed_ms: start.elapsed().as_millis() as u64,
        errors: acc.errors,
    })
}

/// Decompresses all WOF-backed files under `path` in parallel.
pub fn decompress_ntfs(path: &Path, threads: Option<usize>) -> CompressResult<NtfsCompressReport> {
    let start = Instant::now();
    let files = collect_regular_files(path)?;
    let scanned = files.len() as u64;

    let acc = run_in_pool(threads, || {
        let res = files
            .par_iter()
            .fold(NtfsAcc::default, |mut acc, (file_path, logical)| {
                acc.logical_bytes += *logical;
                match decompress_file_wof(file_path) {
                    Ok(WofFileOutcome::Decompressed) => acc.decompressed += 1,
                    Ok(WofFileOutcome::AlreadyUncompressed) => acc.skipped_already += 1,
                    Ok(_) => {}
                    Err(e) => {
                        acc.failed += 1;
                        if acc.errors.len() < 32 {
                            acc.errors.push(format!("{}: {e}", file_path.display()));
                        }
                    }
                }
                acc.disk_bytes += get_compressed_file_size(file_path).unwrap_or(*logical);
                acc
            })
            .reduce(NtfsAcc::default, NtfsAcc::merge);
        Ok(res)
    })?;

    let saved_bytes = acc.logical_bytes.saturating_sub(acc.disk_bytes);
    let ratio = if acc.disk_bytes > 0 {
        acc.logical_bytes as f64 / acc.disk_bytes as f64
    } else {
        1.0
    };

    Ok(NtfsCompressReport {
        path: path.display().to_string(),
        algo: None,
        files_scanned: scanned,
        files_compressed: 0,
        files_decompressed: acc.decompressed,
        files_skipped_min_size: 0,
        files_skipped_already: acc.skipped_already,
        files_skipped_not_beneficial: 0,
        files_failed: acc.failed,
        logical_bytes: acc.logical_bytes,
        disk_bytes: acc.disk_bytes,
        saved_bytes,
        ratio,
        elapsed_ms: start.elapsed().as_millis() as u64,
        errors: acc.errors,
    })
}

#[derive(Default)]
struct StatusAcc {
    files: u64,
    wof_compressed_files: u64,
    logical_bytes: u64,
    disk_bytes: u64,
    algo_counts: BTreeMap<String, u64>,
}

impl StatusAcc {
    fn merge(mut self, other: Self) -> Self {
        self.files += other.files;
        self.wof_compressed_files += other.wof_compressed_files;
        self.logical_bytes += other.logical_bytes;
        self.disk_bytes += other.disk_bytes;
        for (k, v) in other.algo_counts {
            *self.algo_counts.entry(k).or_insert(0) += v;
        }
        self
    }
}

/// Queries logical vs compressed on-disk sizes across `path` in parallel.
pub fn query_ntfs_status(path: &Path, threads: Option<usize>) -> CompressResult<NtfsStatusReport> {
    let files = collect_regular_files(path)?;

    let acc = run_in_pool(threads, || {
        let res = files
            .par_iter()
            .fold(StatusAcc::default, |mut acc, (file_path, logical)| {
                acc.files += 1;
                acc.logical_bytes += *logical;
                let disk = get_compressed_file_size(file_path).unwrap_or(*logical);
                acc.disk_bytes += disk;

                let algo_name = match query_file_wof_algo(file_path) {
                    Ok(Some(algo)) => {
                        acc.wof_compressed_files += 1;
                        algo.as_str().to_string()
                    }
                    _ => {
                        if disk < *logical {
                            "ntfs-lznt1".to_string()
                        } else {
                            "uncompressed".to_string()
                        }
                    }
                };
                *acc.algo_counts.entry(algo_name).or_insert(0) += 1;
                acc
            })
            .reduce(StatusAcc::default, StatusAcc::merge);
        Ok(res)
    })?;

    let saved_bytes = acc.logical_bytes.saturating_sub(acc.disk_bytes);
    let ratio = if acc.disk_bytes > 0 {
        acc.logical_bytes as f64 / acc.disk_bytes as f64
    } else {
        1.0
    };
    let space_savings_pct = if acc.logical_bytes > 0 {
        (saved_bytes as f64 / acc.logical_bytes as f64) * 100.0
    } else {
        0.0
    };

    Ok(NtfsStatusReport {
        path: path.display().to_string(),
        files: acc.files,
        wof_compressed_files: acc.wof_compressed_files,
        logical_bytes: acc.logical_bytes,
        disk_bytes: acc.disk_bytes,
        saved_bytes,
        ratio,
        space_savings_pct,
        algo_breakdown: acc.algo_counts,
    })
}

// ============================================================================
// Part 2: Path-Traversal Sanitization & Parallel Archive Engine (zst/lz4/zip)
// ============================================================================

/// Supported archive container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArchiveFormat {
    Zst,
    Lz4,
    Zip,
}

impl ArchiveFormat {
    /// Infers archive format from file extension (supports `.tar.zst`, `.zst`, `.tar.lz4`, `.lz4`, `.zip`).
    pub fn from_path(path: &Path) -> CompressResult<Self> {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name.ends_with(".zst") {
            Ok(Self::Zst)
        } else if name.ends_with(".lz4") {
            Ok(Self::Lz4)
        } else if name.ends_with(".zip") {
            Ok(Self::Zip)
        } else {
            Err(CompressError::UnsupportedFormat(path.display().to_string()))
        }
    }
}

/// Options for `pack`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PackOptions {
    pub level: Option<i32>,
    pub threads: Option<usize>,
}

/// Summary report returned by `pack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackReport {
    pub format: ArchiveFormat,
    pub src: String,
    pub dst: String,
    pub files_packed: u64,
    pub dirs_packed: u64,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub ratio: f64,
    pub elapsed_ms: u64,
}

/// Summary report returned by `unpack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnpackReport {
    pub format: ArchiveFormat,
    pub archive: String,
    pub dst_dir: String,
    pub files_extracted: u64,
    pub dirs_created: u64,
    pub extracted_bytes: u64,
    pub elapsed_ms: u64,
}

/// Validates an archive entry path against Zip-Slip / path-traversal attacks.
///
/// Rejects empty paths, NUL bytes, leading `/` or `\`, Windows drive letters or alternate data
/// streams (`:`), any `..` segment, and any non-normal `Path` component.
pub fn sanitize_archive_rel_path(raw: &str) -> CompressResult<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(CompressError::PathTraversal(raw.to_string()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(CompressError::PathTraversal(raw.to_string()));
    }
    // Reject any colon (catches `C:foo`, `C:\foo`, `\\?\...`, and NTFS `:stream` ADS).
    if raw.contains(':') {
        return Err(CompressError::PathTraversal(raw.to_string()));
    }

    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(CompressError::PathTraversal(raw.to_string()));
    }

    let mut clean = PathBuf::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(CompressError::PathTraversal(raw.to_string()));
        }
        clean.push(seg);
    }

    // Defense-in-depth with `std::path::Path::components()`.
    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(CompressError::PathTraversal(raw.to_string()));
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(CompressError::PathTraversal(raw.to_string()));
    }
    Ok(clean)
}

#[derive(Debug, Clone)]
enum SourceItemKind {
    Dir,
    File { size: u64 },
}

#[derive(Debug, Clone)]
struct SourceItem {
    abs_path: PathBuf,
    rel_posix: String,
    kind: SourceItemKind,
}

fn collect_archive_sources(src: &Path) -> CompressResult<(Vec<SourceItem>, u64)> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(CompressError::InvalidArgument(format!(
            "source path is a symlink: {}",
            src.display()
        )));
    }

    if meta.is_file() {
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| CompressError::InvalidArgument("invalid source filename".to_string()))?;
        let size = meta.len();
        return Ok((
            vec![SourceItem {
                abs_path: src.to_path_buf(),
                rel_posix: name.to_string(),
                kind: SourceItemKind::File { size },
            }],
            size,
        ));
    }

    if !meta.is_dir() {
        return Err(CompressError::InvalidArgument(format!(
            "source is neither file nor directory: {}",
            src.display()
        )));
    }

    let mut items = Vec::new();
    let mut total_bytes = 0u64;
    let mut stack = vec![(src.to_path_buf(), String::new())];

    while let Some((dir, prefix)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)?.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let m = fs::symlink_metadata(&path)?;
            if m.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };

            if m.is_dir() {
                use std::os::windows::fs::MetadataExt;
                if (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0 {
                    items.push(SourceItem {
                        abs_path: path.clone(),
                        rel_posix: rel.clone(),
                        kind: SourceItemKind::Dir,
                    });
                    stack.push((path, rel));
                }
            } else if m.is_file() {
                let size = m.len();
                total_bytes += size;
                items.push(SourceItem {
                    abs_path: path,
                    rel_posix: rel,
                    kind: SourceItemKind::File { size },
                });
            }
        }
    }

    items.sort_by(|a, b| a.rel_posix.cmp(&b.rel_posix));
    Ok((items, total_bytes))
}

// ----------------------------------------------------------------------------
// Minimal streaming USTAR + GNU LongName tar writer/reader (zero extra deps)
// ----------------------------------------------------------------------------

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let formatted = format!("{val:0width$o}");
    let bytes = formatted.as_bytes();
    let copy_len = bytes.len().min(width);
    dst[..width].fill(b'0');
    let start = width - copy_len;
    dst[start..width].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    dst[width] = 0;
}

fn build_tar_header(name_bytes: &[u8], size: u64, typeflag: u8, mode: u32) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let n_len = name_bytes.len().min(100);
    hdr[..n_len].copy_from_slice(&name_bytes[..n_len]);
    write_octal(&mut hdr[100..108], u64::from(mode));
    write_octal(&mut hdr[108..116], 0);
    write_octal(&mut hdr[116..124], 0);
    if size <= 0o777_7777_7777 {
        write_octal(&mut hdr[124..136], size);
    } else {
        // GNU base-256 extension for files >= 8 GiB.
        hdr[124] = 0x80;
        hdr[128..136].copy_from_slice(&size.to_be_bytes());
    }
    write_octal(&mut hdr[136..148], 0);
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");

    let chksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk_str = format!("{chksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk_str.as_bytes());
    hdr
}

fn emit_tar_entry_header<F: FnMut(&[u8]) -> CompressResult<()>>(
    rel_posix: &str,
    size: u64,
    typeflag: u8,
    mut sink: F,
) -> CompressResult<()> {
    let name_bytes = rel_posix.as_bytes();
    if name_bytes.len() > 100 {
        let mut long_payload = Vec::with_capacity(name_bytes.len() + 1);
        long_payload.extend_from_slice(name_bytes);
        long_payload.push(0);
        let long_hdr = build_tar_header(b"././@LongLink", long_payload.len() as u64, b'L', 0o644);
        sink(&long_hdr)?;
        sink(&long_payload)?;
        let rem = long_payload.len() % 512;
        if rem != 0 {
            let pad = [0u8; 512];
            sink(&pad[..512 - rem])?;
        }
    }
    let mode = if typeflag == b'5' { 0o755 } else { 0o644 };
    let hdr = build_tar_header(name_bytes, size, typeflag, mode);
    sink(&hdr)
}

/// Buffers tar stream into `STREAM_CHUNK_BYTES` blocks and compresses batches in parallel on rayon.
struct ParallelChunkWriter<W: Write> {
    out: W,
    pending: Vec<u8>,
    batch: Vec<Vec<u8>>,
    batch_limit: usize,
    format: ArchiveFormat,
    level: i32,
}

impl<W: Write> ParallelChunkWriter<W> {
    fn new(out: W, format: ArchiveFormat, level: i32, batch_limit: usize) -> Self {
        Self {
            out,
            pending: Vec::with_capacity(STREAM_CHUNK_BYTES),
            batch: Vec::with_capacity(batch_limit),
            batch_limit: batch_limit.max(1),
            format,
            level,
        }
    }

    fn push(&mut self, mut data: &[u8]) -> CompressResult<()> {
        while !data.is_empty() {
            let avail = STREAM_CHUNK_BYTES - self.pending.len();
            let take = avail.min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.pending.len() == STREAM_CHUNK_BYTES {
                let full = std::mem::replace(
                    &mut self.pending,
                    Vec::with_capacity(STREAM_CHUNK_BYTES),
                );
                self.batch.push(full);
                if self.batch.len() >= self.batch_limit {
                    self.flush_batch()?;
                }
            }
        }
        Ok(())
    }

    fn flush_batch(&mut self) -> CompressResult<()> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let chunks = std::mem::take(&mut self.batch);
        let format = self.format;
        let level = self.level;
        let compressed: Vec<CompressResult<Vec<u8>>> = chunks
            .into_par_iter()
            .map(|chunk| compress_frame_chunk(&chunk, format, level))
            .collect();

        for item in compressed {
            let frame = item?;
            self.out.write_all(&frame)?;
        }
        Ok(())
    }

    fn finish(mut self) -> CompressResult<W> {
        if !self.pending.is_empty() {
            let tail = std::mem::take(&mut self.pending);
            self.batch.push(tail);
        }
        self.flush_batch()?;
        self.out.flush()?;
        Ok(self.out)
    }
}

fn compress_frame_chunk(chunk: &[u8], format: ArchiveFormat, level: i32) -> CompressResult<Vec<u8>> {
    match format {
        ArchiveFormat::Zst => {
            let mut enc = zstd::stream::write::Encoder::new(Vec::new(), level)?;
            enc.set_pledged_src_size(Some(chunk.len() as u64))?;
            enc.include_contentsize(true)?;
            enc.write_all(chunk)?;
            Ok(enc.finish()?)
        }
        ArchiveFormat::Lz4 => {
            let mut enc = FrameEncoder::new(Vec::new());
            enc.write_all(chunk)?;
            enc.finish().map_err(|e| CompressError::Io(io::Error::other(e)))
        }
        ArchiveFormat::Zip => Err(CompressError::InvalidArgument(
            "compress_frame_chunk called for zip".to_string(),
        )),
    }
}

fn pack_tar_compressed(
    items: &[SourceItem],
    dst: &Path,
    format: ArchiveFormat,
    level: i32,
    threads: Option<usize>,
) -> CompressResult<(u64, u64)> {
    let out_file = File::create(dst)?;
    let batch_limit = effective_threads(threads) * 2;
    let mut writer = ParallelChunkWriter::new(BufWriter::new(out_file), format, level, batch_limit);
    let mut files_packed = 0u64;
    let mut dirs_packed = 0u64;
    let mut io_buf = vec![0u8; 256 * 1024];
    let zero_block = [0u8; 512];

    for item in items {
        match item.kind {
            SourceItemKind::Dir => {
                dirs_packed += 1;
                let dir_name = format!("{}/", item.rel_posix);
                emit_tar_entry_header(&dir_name, 0, b'5', |b| writer.push(b))?;
            }
            SourceItemKind::File { size } => {
                files_packed += 1;
                emit_tar_entry_header(&item.rel_posix, size, b'0', |b| writer.push(b))?;
                let mut f = File::open(&item.abs_path)?;
                let mut written = 0u64;
                loop {
                    let n = f.read(&mut io_buf)?;
                    if n == 0 {
                        break;
                    }
                    writer.push(&io_buf[..n])?;
                    written += n as u64;
                }
                if written != size {
                    return Err(CompressError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!(
                            "file size changed while archiving {}: expected {size}, read {written}",
                            item.abs_path.display()
                        ),
                    )));
                }
                let rem = (size % 512) as usize;
                if rem != 0 {
                    writer.push(&zero_block[..512 - rem])?;
                }
            }
        }
    }

    // Two 512-byte zero blocks terminate a USTAR tar stream.
    writer.push(&zero_block)?;
    writer.push(&zero_block)?;
    let _ = writer.finish()?;
    Ok((files_packed, dirs_packed))
}

fn pack_zip(
    items: &[SourceItem],
    dst: &Path,
    level: i32,
) -> CompressResult<(u64, u64)> {
    let out_file = File::create(dst)?;
    let mut zip_out = ZipWriter::new(BufWriter::new(out_file));

    let base_opts = if level <= 0 {
        SimpleFileOptions::default().compression_method(CompressionMethod::Stored)
    } else {
        SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .compression_level(Some(i64::from(level.clamp(1, 9))))
    };

    let mut small_files: Vec<&SourceItem> = Vec::new();
    let mut large_files: Vec<&SourceItem> = Vec::new();
    let mut dirs_packed = 0u64;

    for item in items {
        match item.kind {
            SourceItemKind::Dir => {
                dirs_packed += 1;
                let dir_name = format!("{}/", item.rel_posix);
                zip_out.add_directory(dir_name, SimpleFileOptions::default())?;
            }
            SourceItemKind::File { size } => {
                if size <= ZIP_IN_MEMORY_THRESHOLD {
                    small_files.push(item);
                } else {
                    large_files.push(item);
                }
            }
        }
    }

    // Compress small/medium files in parallel into in-memory ZIP fragments, then merge zero-copy.
    let batch_size = rayon::current_num_threads().max(1) * 4;
    let mut files_packed = 0u64;
    for chunk in small_files.chunks(batch_size) {
        let compressed: Vec<CompressResult<Vec<u8>>> = chunk
            .par_iter()
            .map(|item| {
                let data = fs::read(&item.abs_path)?;
                let mut cursor = Cursor::new(Vec::with_capacity(data.len() / 2 + 128));
                {
                    let mut zw = ZipWriter::new(&mut cursor);
                    zw.start_file(&item.rel_posix, base_opts)?;
                    zw.write_all(&data)?;
                    zw.finish()?;
                }
                Ok(cursor.into_inner())
            })
            .collect();

        for res in compressed {
            let buf = res?;
            let frag = ZipArchive::new(Cursor::new(buf))?;
            zip_out.merge_archive(frag)?;
            files_packed += 1;
        }
    }

    // Stream very large files directly without holding full buffers in RAM.
    let mut io_buf = vec![0u8; 512 * 1024];
    for item in large_files {
        zip_out.start_file(&item.rel_posix, base_opts)?;
        let mut f = File::open(&item.abs_path)?;
        loop {
            let n = f.read(&mut io_buf)?;
            if n == 0 {
                break;
            }
            zip_out.write_all(&io_buf[..n])?;
        }
        files_packed += 1;
    }

    zip_out.finish()?;
    Ok((files_packed, dirs_packed))
}

/// Packs `src` (file or directory) into `dst` (`.zst`, `.lz4`, or `.zip`) using parallel workers.
pub fn pack(src: &Path, dst: &Path, options: PackOptions) -> CompressResult<PackReport> {
    let start = Instant::now();
    let format = ArchiveFormat::from_path(dst)?;
    if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let (items, raw_bytes) = collect_archive_sources(src)?;
    let (files_packed, dirs_packed) = run_in_pool(options.threads, || match format {
        ArchiveFormat::Zst => {
            let level = options.level.unwrap_or(3).clamp(-7, 22);
            pack_tar_compressed(&items, dst, ArchiveFormat::Zst, level, options.threads)
        }
        ArchiveFormat::Lz4 => {
            let level = options.level.unwrap_or(0);
            pack_tar_compressed(&items, dst, ArchiveFormat::Lz4, level, options.threads)
        }
        ArchiveFormat::Zip => {
            let level = options.level.unwrap_or(6).clamp(0, 9);
            pack_zip(&items, dst, level)
        }
    })?;

    let archive_bytes = fs::metadata(dst)?.len();
    let ratio = if archive_bytes > 0 {
        raw_bytes as f64 / archive_bytes as f64
    } else {
        1.0
    };

    Ok(PackReport {
        format,
        src: src.display().to_string(),
        dst: dst.display().to_string(),
        files_packed,
        dirs_packed,
        raw_bytes,
        archive_bytes,
        ratio,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

fn parse_tar_octal(field: &[u8]) -> CompressResult<u64> {
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        // GNU base-256 big-endian integer.
        let mut buf = [0u8; 8];
        let src_tail = &field[field.len().saturating_sub(8)..];
        let start = 8 - src_tail.len();
        buf[start..].copy_from_slice(src_tail);
        if field.len() <= 8 {
            buf[0] &= 0x7F;
        }
        return Ok(u64::from_be_bytes(buf));
    }

    let s = std::str::from_utf8(field)
        .map_err(|_| CompressError::ArchiveCorrupt("non-UTF8 tar header number".to_string()))?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8)
        .map_err(|_| CompressError::ArchiveCorrupt(format!("invalid tar octal field: {s:?}")))
}

fn verify_tar_checksum(hdr: &[u8; 512]) -> CompressResult<()> {
    let expected = parse_tar_octal(&hdr[148..156])?;
    let mut sum = 0u64;
    for (idx, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&idx) {
            sum += u64::from(b' ');
        } else {
            sum += u64::from(b);
        }
    }
    if sum != expected {
        return Err(CompressError::ArchiveCorrupt(format!(
            "tar checksum mismatch: expected {expected}, computed {sum}"
        )));
    }
    Ok(())
}

fn parse_tar_cstring(bytes: &[u8]) -> CompressResult<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end])
        .map(str::to_string)
        .map_err(|_| CompressError::ArchiveCorrupt("non-UTF8 tar entry name".to_string()))
}

fn resolve_safe_target(canonical_dst: &Path, raw_name: &str) -> CompressResult<PathBuf> {
    let rel = sanitize_archive_rel_path(raw_name)?;
    let target = canonical_dst.join(&rel);

    // Ensure no existing ancestor inside `dst_dir` is a symlink escaping the destination.
    let mut cur = canonical_dst.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(CompressError::PathTraversal(raw_name.to_string()));
            }
        }
    }
    if !target.starts_with(canonical_dst) {
        return Err(CompressError::PathTraversal(raw_name.to_string()));
    }
    Ok(target)
}

fn unpack_tar_stream<R: Read>(mut reader: R, canonical_dst: &Path) -> CompressResult<(u64, u64, u64)> {
    let mut files_extracted = 0u64;
    let mut dirs_created = 0u64;
    let mut extracted_bytes = 0u64;
    let mut next_long_name: Option<String> = None;
    let mut hdr = [0u8; 512];
    let mut io_buf = vec![0u8; 256 * 1024];

    loop {
        match reader.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(CompressError::Io(e)),
        }

        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        verify_tar_checksum(&hdr)?;

        let size = parse_tar_octal(&hdr[124..136])?;
        let typeflag = hdr[156];

        if typeflag == b'L' {
            if size > 64 * 1024 {
                return Err(CompressError::ArchiveCorrupt(
                    "GNU LongLink name too large".to_string(),
                ));
            }
            let mut name_buf = vec![0u8; size as usize];
            reader.read_exact(&mut name_buf)?;
            let rem = (size % 512) as usize;
            if rem != 0 {
                let mut pad = [0u8; 512];
                reader.read_exact(&mut pad[..512 - rem])?;
            }
            next_long_name = Some(parse_tar_cstring(&name_buf)?);
            continue;
        }

        let raw_name = if let Some(long_name) = next_long_name.take() {
            long_name
        } else {
            let name = parse_tar_cstring(&hdr[0..100])?;
            let prefix = parse_tar_cstring(&hdr[345..500])?;
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };

        let rem = (size % 512) as usize;
        let pad_len = if rem == 0 { 0 } else { 512 - rem };

        // Skip PAX/extended headers cleanly.
        if typeflag == b'x' || typeflag == b'g' {
            io::copy(&mut (&mut reader).take(size + pad_len as u64), &mut io::sink())?;
            continue;
        }

        // Reject symlinks/hardlinks or special device nodes for safety.
        if typeflag == b'1' || typeflag == b'2' {
            return Err(CompressError::PathTraversal(format!(
                "tar link entry rejected: {raw_name}"
            )));
        }

        let is_dir = typeflag == b'5' || raw_name.ends_with('/');
        let target = resolve_safe_target(canonical_dst, &raw_name)?;

        if is_dir {
            fs::create_dir_all(&target)?;
            dirs_created += 1;
            if size + pad_len as u64 > 0 {
                io::copy(&mut (&mut reader).take(size + pad_len as u64), &mut io::sink())?;
            }
        } else if typeflag == b'0' || typeflag == 0 {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::new(File::create(&target)?);
            let mut remaining = size;
            while remaining > 0 {
                let to_read = remaining.min(io_buf.len() as u64) as usize;
                reader.read_exact(&mut io_buf[..to_read])?;
                out.write_all(&io_buf[..to_read])?;
                remaining -= to_read as u64;
            }
            out.flush()?;
            if pad_len > 0 {
                let mut pad = [0u8; 512];
                reader.read_exact(&mut pad[..pad_len])?;
            }
            files_extracted += 1;
            extracted_bytes += size;
        } else {
            io::copy(&mut (&mut reader).take(size + pad_len as u64), &mut io::sink())?;
        }
    }

    Ok((files_extracted, dirs_created, extracted_bytes))
}

fn unpack_zip(archive_path: &Path, canonical_dst: &Path) -> CompressResult<(u64, u64, u64)> {
    let f = File::open(archive_path)?;
    let mut zip = ZipArchive::new(BufReader::new(f))?;
    let mut files_extracted = 0u64;
    let mut dirs_created = 0u64;
    let mut extracted_bytes = 0u64;

    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)?;
        let raw_name = entry.name().to_string();
        let target = resolve_safe_target(canonical_dst, &raw_name)?;

        if entry.is_dir() || raw_name.ends_with('/') {
            fs::create_dir_all(&target)?;
            dirs_created += 1;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::new(File::create(&target)?);
            let copied = io::copy(&mut entry, &mut out)?;
            out.flush()?;
            files_extracted += 1;
            extracted_bytes += copied;
        }
    }

    Ok((files_extracted, dirs_created, extracted_bytes))
}

/// Wraps `lz4_flex::frame::FrameDecoder` so concatenated LZ4 frames are decoded seamlessly until true EOF.
struct MultiFrameLz4Reader<R: io::BufRead> {
    dec: FrameDecoder<R>,
}

impl<R: io::BufRead> MultiFrameLz4Reader<R> {
    fn new(inner: R) -> Self {
        Self {
            dec: FrameDecoder::new(inner),
        }
    }
}

impl<R: io::BufRead> Read for MultiFrameLz4Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let n = self.dec.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            if self.dec.get_mut().fill_buf()?.is_empty() {
                return Ok(0);
            }
        }
    }
}

/// Unpacks `.zst`, `.lz4`, or `.zip` archive into `dst_dir` with Zip-Slip path sanitization.
pub fn unpack(archive: &Path, dst_dir: &Path) -> CompressResult<UnpackReport> {
    let start = Instant::now();
    let format = ArchiveFormat::from_path(archive)?;
    fs::create_dir_all(dst_dir)?;
    let canonical_dst = fs::canonicalize(dst_dir)?;

    let (files_extracted, dirs_created, extracted_bytes) = match format {
        ArchiveFormat::Zst => {
            let f = BufReader::new(File::open(archive)?);
            let decoder = zstd::stream::read::Decoder::new(f)?;
            unpack_tar_stream(decoder, &canonical_dst)?
        }
        ArchiveFormat::Lz4 => {
            let f = BufReader::new(File::open(archive)?);
            let decoder = MultiFrameLz4Reader::new(f);
            unpack_tar_stream(decoder, &canonical_dst)?
        }
        ArchiveFormat::Zip => unpack_zip(archive, &canonical_dst)?,
    };

    Ok(UnpackReport {
        format,
        archive: archive.display().to_string(),
        dst_dir: dst_dir.display().to_string(),
        files_extracted,
        dirs_created,
        extracted_bytes,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

// ============================================================================
// Part 3: Compression Benchmark (`bench`)
// ============================================================================

/// Single algorithm benchmark row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchEntry {
    pub codec: String,
    pub level: i32,
    pub compressed_bytes: u64,
    pub ratio: f64,
    pub compress_ms: f64,
    pub decompress_ms: f64,
    pub compress_mib_s: f64,
    pub decompress_mib_s: f64,
}

/// Benchmark report returned by `bench_path`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub path: String,
    pub sample_bytes: u64,
    pub threads: usize,
    pub results: Vec<BenchEntry>,
}

fn load_bench_sample(path: &Path) -> CompressResult<Vec<u8>> {
    let files = collect_regular_files(path)?;
    if files.is_empty() {
        return Err(CompressError::InvalidArgument(format!(
            "no regular files found under {}",
            path.display()
        )));
    }
    let mut sample = Vec::new();
    for (file_path, _) in files {
        if sample.len() >= BENCH_MAX_SAMPLE_BYTES {
            break;
        }
        let mut f = File::open(&file_path)?;
        let remaining = BENCH_MAX_SAMPLE_BYTES - sample.len();
        let mut limited = (&mut f).take(remaining as u64);
        limited.read_to_end(&mut sample)?;
    }
    if sample.is_empty() {
        return Err(CompressError::InvalidArgument(
            "cannot benchmark empty 0-byte input".to_string(),
        ));
    }
    Ok(sample)
}

fn bench_parallel_chunks<C, D>(
    sample: &[u8],
    codec: &str,
    level: i32,
    compress_fn: C,
    decompress_fn: D,
) -> CompressResult<BenchEntry>
where
    C: Fn(&[u8]) -> CompressResult<Vec<u8>> + Sync,
    D: Fn(&[u8]) -> CompressResult<Vec<u8>> + Sync,
{
    let chunks: Vec<&[u8]> = sample.chunks(STREAM_CHUNK_BYTES).collect();

    let t0 = Instant::now();
    let compressed_chunks: Vec<Vec<u8>> = chunks
        .par_iter()
        .map(|c| compress_fn(c))
        .collect::<CompressResult<Vec<_>>>()?;
    let compress_secs = t0.elapsed().as_secs_f64().max(1e-9);

    let compressed_bytes: u64 = compressed_chunks.iter().map(|c| c.len() as u64).sum();

    let t1 = Instant::now();
    let decompressed_chunks: Vec<Vec<u8>> = compressed_chunks
        .par_iter()
        .map(|c| decompress_fn(c))
        .collect::<CompressResult<Vec<_>>>()?;
    let decompress_secs = t1.elapsed().as_secs_f64().max(1e-9);

    let total_out: usize = decompressed_chunks.iter().map(Vec::len).sum();
    if total_out != sample.len() {
        return Err(CompressError::ArchiveCorrupt(format!(
            "bench verification mismatch for {codec}: expected {}, got {total_out}",
            sample.len()
        )));
    }

    let sample_mib = sample.len() as f64 / (1024.0 * 1024.0);
    let ratio = if compressed_bytes > 0 {
        sample.len() as f64 / compressed_bytes as f64
    } else {
        1.0
    };

    Ok(BenchEntry {
        codec: codec.to_string(),
        level,
        compressed_bytes,
        ratio,
        compress_ms: compress_secs * 1000.0,
        decompress_ms: decompress_secs * 1000.0,
        compress_mib_s: sample_mib / compress_secs,
        decompress_mib_s: sample_mib / decompress_secs,
    })
}

/// Benchmarks parallel `lz4_flex`, `zstd` (levels 1, 3, 9), and `deflate` (level 6) on `path`.
pub fn bench_path(path: &Path, threads: Option<usize>) -> CompressResult<BenchReport> {
    let sample = load_bench_sample(path)?;
    let used_threads = effective_threads(threads);

    let results = run_in_pool(threads, || {
        let mut rows = Vec::new();

        rows.push(bench_parallel_chunks(
            &sample,
            "lz4",
            0,
            |chunk| compress_frame_chunk(chunk, ArchiveFormat::Lz4, 0),
            |frame| {
                let mut dec = FrameDecoder::new(frame);
                let mut out = Vec::with_capacity(STREAM_CHUNK_BYTES);
                dec.read_to_end(&mut out)?;
                Ok(out)
            },
        )?);

        for level in [1, 3, 9] {
            rows.push(bench_parallel_chunks(
                &sample,
                "zstd",
                level,
                |chunk| compress_frame_chunk(chunk, ArchiveFormat::Zst, level),
                |frame| {
                    let mut dec = zstd::stream::read::Decoder::new(frame)?;
                    let mut out = Vec::with_capacity(STREAM_CHUNK_BYTES);
                    dec.read_to_end(&mut out)?;
                    Ok(out)
                },
            )?);
        }

        rows.push(bench_parallel_chunks(
            &sample,
            "deflate",
            6,
            |chunk| {
                let mut enc = DeflateEncoder::new(Vec::new(), FlateCompression::new(6));
                enc.write_all(chunk)?;
                Ok(enc.finish()?)
            },
            |frame| {
                let mut dec = DeflateDecoder::new(frame);
                let mut out = Vec::with_capacity(STREAM_CHUNK_BYTES);
                dec.read_to_end(&mut out)?;
                Ok(out)
            },
        )?);

        Ok(rows)
    })?;

    Ok(BenchReport {
        path: path.display().to_string(),
        sample_bytes: sample.len() as u64,
        threads: used_threads,
        results,
    })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "win_compress_test_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    struct TempGuard(PathBuf);
    impl Drop for TempGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn build_sample_tree(root: &Path) {
        fs::create_dir_all(root.join("sub/nested")).expect("mkdirs");
        let payload_a = "BetterW10 WOF & Parallel Archiver Test Data!\n".repeat(4000);
        let payload_b: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
        fs::write(root.join("readme.txt"), &payload_a).expect("write readme");
        fs::write(root.join("sub/data.bin"), &payload_b).expect("write data.bin");
        fs::write(root.join("sub/nested/empty.txt"), b"").expect("write empty");
        // Long filename (> 100 chars) to exercise GNU LongLink tar support.
        let long_name = format!("{}.txt", "a".repeat(120));
        fs::write(root.join("sub").join(long_name), b"long filename payload").expect("write long");
    }

    fn assert_trees_equal(expected: &Path, actual: &Path) {
        let (exp_items, _) = collect_archive_sources(expected).expect("collect expected");
        let (act_items, _) = collect_archive_sources(actual).expect("collect actual");
        assert_eq!(exp_items.len(), act_items.len(), "entry count mismatch");
        for (e, a) in exp_items.iter().zip(act_items.iter()) {
            assert_eq!(e.rel_posix, a.rel_posix, "relative path mismatch");
            match (&e.kind, &a.kind) {
                (SourceItemKind::Dir, SourceItemKind::Dir) => {}
                (SourceItemKind::File { size: s1 }, SourceItemKind::File { size: s2 }) => {
                    assert_eq!(s1, s2, "size mismatch for {}", e.rel_posix);
                    let b1 = fs::read(&e.abs_path).expect("read expected");
                    let b2 = fs::read(&a.abs_path).expect("read actual");
                    assert_eq!(b1, b2, "content mismatch for {}", e.rel_posix);
                }
                _ => panic!("entry kind mismatch for {}", e.rel_posix),
            }
        }
    }

    #[test]
    fn wof_compress_status_decompress_roundtrip() {
        let dir = make_temp_dir("wof");
        let _guard = TempGuard(dir.clone());

        let file_path = dir.join("compressible.txt");
        // 512 KiB of highly compressible text so NTFS WOF yields undeniable savings.
        let content = "Windows Overlay Filter XPRESS4K compression benchmark line.\r\n".repeat(8500);
        fs::write(&file_path, content.as_bytes()).expect("write compressible file");

        let before = query_ntfs_status(&dir, Some(2)).expect("status before");
        assert_eq!(before.files, 1);
        assert_eq!(before.logical_bytes, content.len() as u64);

        let comp_rep = compress_ntfs(
            &dir,
            NtfsCompressOptions {
                algo: WofAlgo::Xpress4k,
                threads: Some(2),
                min_size: 4096,
            },
        )
        .expect("compress_ntfs");
        assert_eq!(comp_rep.files_failed, 0, "errors: {:?}", comp_rep.errors);
        assert_eq!(comp_rep.files_compressed, 1);

        let during = query_ntfs_status(&dir, Some(2)).expect("status during");
        assert_eq!(during.wof_compressed_files, 1);
        assert!(
            during.disk_bytes < during.logical_bytes,
            "expected disk_bytes ({}) < logical_bytes ({})",
            during.disk_bytes,
            during.logical_bytes
        );
        assert_eq!(
            query_file_wof_algo(&file_path).expect("query wof algo"),
            Some(WofAlgo::Xpress4k)
        );
        // Verify transparent OS read back of compressed file contents.
        assert_eq!(fs::read(&file_path).expect("read compressed"), content.as_bytes());

        let decomp_rep = decompress_ntfs(&dir, Some(2)).expect("decompress_ntfs");
        assert_eq!(decomp_rep.files_failed, 0, "errors: {:?}", decomp_rep.errors);
        assert_eq!(decomp_rep.files_decompressed, 1);
        assert_eq!(
            query_file_wof_algo(&file_path).expect("query after decompress"),
            None
        );
        assert_eq!(fs::read(&file_path).expect("read decompressed"), content.as_bytes());
    }

    #[test]
    fn archive_roundtrip_zst_lz4_zip() {
        let root = make_temp_dir("archive_rt");
        let _guard = TempGuard(root.clone());
        let src = root.join("src");
        build_sample_tree(&src);

        for ext in ["zst", "lz4", "zip"] {
            let archive = root.join(format!("bundle.{ext}"));
            let out = root.join(format!("out_{ext}"));
            let pack_rep = pack(
                &src,
                &archive,
                PackOptions {
                    level: Some(3),
                    threads: Some(2),
                },
            )
            .expect("pack succeeds");
            assert_eq!(pack_rep.files_packed, 4);
            assert!(pack_rep.archive_bytes > 0);

            let unpack_rep = unpack(&archive, &out).expect("unpack succeeds");
            assert_eq!(unpack_rep.files_extracted, 4);
            assert_trees_equal(&src, &out);
        }
    }

    #[test]
    fn archive_roundtrip_multiframe_zst_and_lz4_over_chunk_size() {
        let root = make_temp_dir("multiframe");
        let _guard = TempGuard(root.clone());
        let src = root.join("big.bin");
        // > 2 * STREAM_CHUNK_BYTES (5 MiB) to exercise multi-frame parallel encoding & decoding.
        let data: Vec<u8> = (0..(5 * 1024 * 1024 + 123))
            .map(|i| ((i * 31) % 256) as u8)
            .collect();
        fs::write(&src, &data).expect("write 5 MiB file");

        for ext in ["zst", "lz4", "zip"] {
            let archive = root.join(format!("big.{ext}"));
            let out = root.join(format!("out_{ext}"));
            pack(
                &src,
                &archive,
                PackOptions {
                    level: Some(1),
                    threads: Some(4),
                },
            )
            .expect("pack big file");
            unpack(&archive, &out).expect("unpack big file");
            let restored = fs::read(out.join("big.bin")).expect("read restored big.bin");
            assert_eq!(restored, data);
        }
    }

    #[test]
    fn zip_slip_path_traversal_is_rejected() {
        for bad in [
            "../evil.txt",
            "a/../../evil.txt",
            "..\\evil.txt",
            "/etc/passwd",
            "\\Windows\\System32\\cmd.exe",
            "C:\\evil.txt",
            "C:evil.txt",
            "foo.txt:ads",
            "bad\0name.txt",
            "",
        ] {
            let res = sanitize_archive_rel_path(bad);
            assert!(
                matches!(res, Err(CompressError::PathTraversal(_))),
                "expected PathTraversal for {bad:?}, got {res:?}"
            );
        }

        // End-to-end malicious `.zip` archive test.
        let root = make_temp_dir("zipslip");
        let _guard = TempGuard(root.clone());
        let mal_zip = root.join("malicious.zip");
        let dst = root.join("extract");

        {
            let f = File::create(&mal_zip).expect("create malicious zip");
            let mut zw = ZipWriter::new(f);
            zw.start_file("../escaped.txt", SimpleFileOptions::default())
                .expect("start traversal entry");
            zw.write_all(b"pwned").expect("write");
            zw.finish().expect("finish");
        }

        let err = unpack(&mal_zip, &dst).expect_err("must reject Zip-Slip");
        assert!(matches!(err, CompressError::PathTraversal(_)));
        assert!(!root.join("escaped.txt").exists());
    }

    #[test]
    fn bench_runs_and_verifies_payload() {
        let root = make_temp_dir("bench");
        let _guard = TempGuard(root.clone());
        let src = root.join("sample.txt");
        let payload = "BetterW10 benchmark compressible text block!\n".repeat(4096);
        fs::write(&src, payload.as_bytes()).expect("write sample");

        let report = bench_path(&src, Some(2)).expect("bench succeeds");
        assert_eq!(report.sample_bytes, payload.len() as u64);
        assert_eq!(report.results.len(), 5);
        for row in &report.results {
            assert!(row.compressed_bytes > 0);
            assert!(row.ratio > 1.0);
            assert!(row.compress_mib_s > 0.0);
            assert!(row.decompress_mib_s > 0.0);
        }
    }
}
