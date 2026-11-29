#![cfg(windows)]

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::Instant;

use aho_corasick::AhoCorasick;
use evtx::EvtxParser;
use memchr::memmem;
use memmap2::Mmap;
use rayon::prelude::*;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{has_avx2, WinError};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows::Win32::System::Memory::{PrefetchVirtualMemory, WIN32_MEMORY_RANGE_ENTRY};
use windows::Win32::System::Threading::GetCurrentProcess;

const PARALLEL_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 2 * 1024 * 1024;
const PREFETCH_THRESHOLD_BYTES: usize = 1024 * 1024;
const MAX_LINE_PREVIEW_BYTES: usize = 160;
const MAX_CONTEXT_LINE_BYTES: usize = 512;
const EVTX_MAGIC: &[u8; 8] = b"ElfFile\0";
const EVTX_MIN_HEADER_BYTES: usize = 4096;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Empty search pattern is not allowed")]
    EmptyPattern,

    #[error("Invalid regex pattern '{pattern}': {source}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("Multi-pattern automaton build failed: {0}")]
    MultiPatternBuild(String),

    #[error("Corrupted or invalid EVTX data: {0}")]
    CorruptEvtx(String),
}

pub type ParseResult<T> = Result<T, ParseError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BufferAccessMode {
    MmapZeroCopy,
    SnapshotCopy,
    Empty,
}

pub enum SafeFileBuffer {
    Mapped {
        _file: File,
        mmap: Mmap,
    },
    Owned(Vec<u8>),
    Empty,
}

impl SafeFileBuffer {
    pub fn open(path: &Path) -> ParseResult<Self> {
        let exclusive_read_share = FILE_SHARE_READ.0 | FILE_SHARE_DELETE.0;
        let full_share = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0;

        if let Ok(file) = OpenOptions::new()
            .read(true)
            .share_mode(exclusive_read_share)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN.0)
            .open(path)
        {
            let len = file
                .metadata()
                .map_err(|source| ParseError::Io {
                    path: path.display().to_string(),
                    source,
                })?
                .len();
            if len == 0 {
                return Ok(Self::Empty);
            }
            // SAFETY: `file` a été ouvert sans `FILE_SHARE_WRITE`; Windows interdit toute troncature
            // ou écriture concurrente pendant toute la durée de vie du handle `_file`.
            if let Ok(mmap) = unsafe { Mmap::map(&file) } {
                return Ok(Self::Mapped { _file: file, mmap });
            }
        }

        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(full_share)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN.0)
            .open(path)
            .map_err(|source| ParseError::Io {
                path: path.display().to_string(),
                source,
            })?;

        let capacity = file.metadata().map(|m| m.len() as usize).unwrap_or(0);
        let mut data = Vec::with_capacity(capacity);
        file.read_to_end(&mut data).map_err(|source| ParseError::Io {
            path: path.display().to_string(),
            source,
        })?;

        if data.is_empty() {
            Ok(Self::Empty)
        } else {
            Ok(Self::Owned(data))
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Mapped { mmap, .. } => mmap.as_ref(),
            Self::Owned(v) => v.as_slice(),
            Self::Empty => &[],
        }
    }

    #[inline]
    pub fn mode(&self) -> BufferAccessMode {
        match self {
            Self::Mapped { .. } => BufferAccessMode::MmapZeroCopy,
            Self::Owned(_) => BufferAccessMode::SnapshotCopy,
            Self::Empty => BufferAccessMode::Empty,
        }
    }

    /// Issues an OS `PrefetchVirtualMemory` paging hint for large `MmapZeroCopy` buffers.
    pub fn prefetch_if_large(&self, min_bytes: usize) -> bool {
        match self {
            Self::Mapped { mmap, .. } if mmap.len() >= min_bytes => {
                prefetch_virtual_memory_hint(mmap.as_ref())
            }
            _ => false,
        }
    }
}

/// Advises Windows memory manager to prefetch the given byte range; errors/unsupported OS are ignored.
pub fn prefetch_virtual_memory_hint(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let entry = WIN32_MEMORY_RANGE_ENTRY {
        VirtualAddress: bytes.as_ptr().cast_mut().cast(),
        NumberOfBytes: bytes.len(),
    };
    // SAFETY: `GetCurrentProcess()` returns a valid process pseudo-handle, and `entry` covers
    // the live readable byte slice `bytes` for the duration of this synchronous Win32 hint call.
    unsafe { PrefetchVirtualMemory(GetCurrentProcess(), &[entry], 0) }.is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchEngine {
    Avx2,
    Memchr,
    Scalar,
    AhoCorasick,
    Regex,
}

#[inline]
pub fn best_search_engine() -> SearchEngine {
    // memchr::memmem::Finder sélectionne déjà AVX2/SSE2 optimal sans défauts de page mmap aléatoires.
    SearchEngine::Memchr
}

#[inline]
fn count_overlapping_with_finder(haystack: &[u8], finder: &memmem::Finder<'_>) -> usize {
    let needle_len = finder.needle().len();
    if needle_len == 0 || needle_len > haystack.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut start = 0usize;
    while let Some(rel) = finder.find(&haystack[start..]) {
        count += 1;
        start += rel + 1;
    }
    count
}

fn read_exact_or_eof(file: &mut File, dst: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let n = file.read(&mut dst[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

pub fn count_matches_streaming(
    files: &[PathBuf],
    needle: &[u8],
    chunk_bytes: usize,
) -> ParseResult<(u64, usize, usize)> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Mutex};

    if needle.is_empty() || files.is_empty() {
        return Ok((0, 0, 0));
    }

    let chunk_cap = chunk_bytes.max(needle.len().saturating_mul(2));
    let overlap = needle.len() - 1;
    let ring_size = 10usize;
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(1, 4);

    let (tx_work, rx_work) = mpsc::sync_channel::<(Vec<u8>, usize)>(ring_size);
    let (tx_free, rx_free) = mpsc::sync_channel::<Vec<u8>>(ring_size);
    for _ in 0..ring_size {
        let _ = tx_free.send(vec![0u8; chunk_cap + overlap]);
    }

    let total_matches = AtomicUsize::new(0);
    let rx_work_shared = Mutex::new(rx_work);
    let finder = memmem::Finder::new(needle);
    let full_share = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0;

    let (bytes_scanned, non_empty_files) = std::thread::scope(|scope| -> ParseResult<(u64, usize)> {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let rx_work_ref = &rx_work_shared;
            let tx_free_ref = tx_free.clone();
            let total_ref = &total_matches;
            let finder_ref = &finder;
            handles.push(scope.spawn(move || loop {
                let job = {
                    let guard = rx_work_ref.lock().expect("work rx mutex");
                    guard.recv()
                };
                let Ok((buf, valid_len)) = job else {
                    break;
                };
                let hits = count_overlapping_with_finder(&buf[..valid_len], finder_ref);
                total_ref.fetch_add(hits, Ordering::Relaxed);
                let _ = tx_free_ref.send(buf);
            }));
        }
        drop(tx_free);

        let mut total_bytes = 0u64;
        let mut scanned_files = 0usize;
        let mut tail_buf = vec![0u8; overlap];

        let read_loop_res: ParseResult<()> = (|| {
            for file_path in files {
                let mut file = OpenOptions::new()
                    .read(true)
                    .share_mode(full_share)
                    .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN.0)
                    .open(file_path)
                    .map_err(|source| ParseError::Io {
                        path: file_path.display().to_string(),
                        source,
                    })?;

                let mut has_tail = false;
                let mut file_has_bytes = false;

                loop {
                    let mut buf = rx_free
                        .recv()
                        .unwrap_or_else(|_| vec![0u8; chunk_cap + overlap]);
                    let prefix_len = if has_tail && overlap > 0 {
                        buf[..overlap].copy_from_slice(&tail_buf);
                        overlap
                    } else {
                        0
                    };

                    let n_read = read_exact_or_eof(
                        &mut file,
                        &mut buf[prefix_len..prefix_len + chunk_cap],
                    )
                    .map_err(|source| ParseError::Io {
                        path: file_path.display().to_string(),
                        source,
                    })?;

                    if n_read == 0 {
                        break;
                    }

                    file_has_bytes = true;
                    total_bytes = total_bytes.saturating_add(n_read as u64);
                    let valid_len = prefix_len + n_read;

                    if n_read == chunk_cap && overlap > 0 {
                        tail_buf.copy_from_slice(&buf[valid_len - overlap..valid_len]);
                        has_tail = true;
                    } else {
                        has_tail = false;
                    }

                    if tx_work.send((buf, valid_len)).is_err() {
                        break;
                    }
                }

                if file_has_bytes {
                    scanned_files += 1;
                }
            }
            Ok(())
        })();

        drop(tx_work);
        for h in handles {
            let _ = h.join();
        }
        read_loop_res?;
        Ok((total_bytes, scanned_files))
    })?;

    Ok((
        bytes_scanned,
        non_empty_files,
        total_matches.load(Ordering::Relaxed),
    ))
}

pub fn find_all_offsets(haystack: &[u8], needle: &[u8], engine: SearchEngine) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    match engine {
        SearchEngine::Avx2 => {
            #[cfg(target_arch = "x86_64")]
            {
                if has_avx2() {
                    // SAFETY: `has_avx2()` garantit la prise en charge matérielle d'AVX2 sur ce CPU.
                    return unsafe { find_all_offsets_avx2(haystack, needle) };
                }
            }
            find_all_offsets_memchr(haystack, needle)
        }
        SearchEngine::Memchr | SearchEngine::AhoCorasick | SearchEngine::Regex => {
            find_all_offsets_memchr(haystack, needle)
        }
        SearchEngine::Scalar => find_all_offsets_scalar(haystack, needle),
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn find_all_offsets_avx2(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    use std::arch::x86_64::{
        __m256i, _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_set1_epi8,
    };

    let n = needle.len();
    let h_len = haystack.len();
    let mut matches = Vec::new();
    if n == 0 || n > h_len {
        return matches;
    }

    let first = needle[0] as i8;
    let last_idx = n - 1;
    let last = needle[last_idx] as i8;

    let v_first = _mm256_set1_epi8(first);
    let v_last = _mm256_set1_epi8(last);

    let ptr = haystack.as_ptr();
    let mut offset = 0usize;

    while offset + last_idx + 32 <= h_len {
        // SAFETY: `offset + 32 <= offset + last_idx + 32 <= h_len`.
        let block_first = unsafe { _mm256_loadu_si256(ptr.add(offset).cast::<__m256i>()) };
        // SAFETY: `offset + last_idx + 32 <= h_len`.
        let block_last =
            unsafe { _mm256_loadu_si256(ptr.add(offset + last_idx).cast::<__m256i>()) };

        let eq_first = _mm256_cmpeq_epi8(block_first, v_first);
        let eq_last = _mm256_cmpeq_epi8(block_last, v_last);
        let both = _mm256_and_si256(eq_first, eq_last);
        let mut mask = _mm256_movemask_epi8(both) as u32;

        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            let pos = offset + bit;
            if n <= 2 || haystack[pos + 1..pos + last_idx] == needle[1..last_idx] {
                matches.push(pos);
            }
            mask &= mask - 1;
        }

        offset += 32;
    }

    let tail_end = h_len - n + 1;
    while offset < tail_end {
        if haystack[offset..offset + n] == *needle {
            matches.push(offset);
        }
        offset += 1;
    }

    matches
}

pub fn find_all_offsets_memchr(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut matches = Vec::new();
    if needle.is_empty() || needle.len() > haystack.len() {
        return matches;
    }
    let finder = memmem::Finder::new(needle);
    let mut start = 0usize;
    while start + needle.len() <= haystack.len() {
        match finder.find(&haystack[start..]) {
            Some(rel) => {
                let pos = start + rel;
                matches.push(pos);
                start = pos + 1;
            }
            None => break,
        }
    }
    matches
}

pub fn find_all_offsets_scalar(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut matches = Vec::new();
    if needle.is_empty() || needle.len() > haystack.len() {
        return matches;
    }
    let first = needle[0];
    let n = needle.len();
    let end = haystack.len() - n + 1;
    for i in 0..end {
        if haystack[i] == first && haystack[i..i + n] == *needle {
            matches.push(i);
        }
    }
    matches
}

pub fn search_bytes_parallel(haystack: &[u8], needle: &[u8], engine: SearchEngine) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    if haystack.len() <= PARALLEL_CHUNK_BYTES {
        return find_all_offsets(haystack, needle, engine);
    }

    let overlap = needle.len() - 1;
    let chunk_count = haystack.len().div_ceil(PARALLEL_CHUNK_BYTES);

    let per_chunk: Vec<Vec<usize>> = (0..chunk_count)
        .into_par_iter()
        .map(|chunk_idx| {
            let start = chunk_idx * PARALLEL_CHUNK_BYTES;
            let logical_end = (start + PARALLEL_CHUNK_BYTES).min(haystack.len());
            let slice_end = (logical_end + overlap).min(haystack.len());
            let slice = &haystack[start..slice_end];

            let mut local = find_all_offsets(slice, needle, engine);
            let max_rel = logical_end - start;
            local.retain(|&rel| rel < max_rel);
            for off in &mut local {
                *off += start;
            }
            local
        })
        .collect();

    let total: usize = per_chunk.iter().map(Vec::len).sum();
    let mut merged = Vec::with_capacity(total);
    for mut chunk_hits in per_chunk {
        merged.append(&mut chunk_hits);
    }
    merged
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub file: String,
    pub offset: usize,
    pub line_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchReport {
    pub path: String,
    pub pattern: String,
    pub engine: SearchEngine,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub mmap_files: usize,
    pub snapshot_files: usize,
    pub total_matches: usize,
    pub elapsed_ms: f64,
    pub throughput_gib_s: f64,
    pub hits: Vec<SearchHit>,
}

pub fn search_path(
    path: &Path,
    pattern: &str,
    count_only: bool,
    max_hits: usize,
) -> ParseResult<SearchReport> {
    if pattern.is_empty() {
        return Err(ParseError::EmptyPattern);
    }
    let start = Instant::now();
    let engine = best_search_engine();
    let needle = pattern.as_bytes();

    let files = collect_target_files(path, None)?;
    if count_only || max_hits == 0 {
        let (bytes_scanned, snapshot_files, total_matches) =
            count_matches_streaming(&files, needle, STREAM_CHUNK_BYTES)?;
        let elapsed_secs = start.elapsed().as_secs_f64();
        let throughput_gib_s = if elapsed_secs > 0.0 {
            (bytes_scanned as f64 / (1024.0 * 1024.0 * 1024.0)) / elapsed_secs
        } else {
            0.0
        };
        return Ok(SearchReport {
            path: path.display().to_string(),
            pattern: pattern.to_string(),
            engine,
            files_scanned: files.len(),
            bytes_scanned,
            mmap_files: 0,
            snapshot_files,
            total_matches,
            elapsed_ms: elapsed_secs * 1000.0,
            throughput_gib_s,
            hits: Vec::new(),
        });
    }

    type FileSearchBatch = Vec<ParseResult<(u64, BufferAccessMode, usize, Vec<SearchHit>)>>;
    let per_file: FileSearchBatch = files
        .par_iter()
        .map(|file_path| {
            let buf = SafeFileBuffer::open(file_path)?;
            let _ = prefetch_mapped_file(&buf);
            let mode = buf.mode();
            let bytes = buf.as_bytes();
            let offsets = search_bytes_parallel(bytes, needle, engine);
            let match_count = offsets.len();

            let hits = if count_only || max_hits == 0 {
                Vec::new()
            } else {
                let file_str = file_path.display().to_string();
                offsets
                    .into_iter()
                    .take(max_hits)
                    .map(|off| SearchHit {
                        file: file_str.clone(),
                        offset: off,
                        line_preview: extract_line_preview(bytes, off, 160),
                    })
                    .collect()
            };

            Ok((bytes.len() as u64, mode, match_count, hits))
        })
        .collect();

    let mut bytes_scanned = 0u64;
    let mut mmap_files = 0usize;
    let mut snapshot_files = 0usize;
    let mut total_matches = 0usize;
    let mut hits = Vec::new();

    for res in per_file {
        let (bytes, mode, count, mut file_hits) = res?;
        bytes_scanned = bytes_scanned.saturating_add(bytes);
        match mode {
            BufferAccessMode::MmapZeroCopy => mmap_files += 1,
            BufferAccessMode::SnapshotCopy => snapshot_files += 1,
            BufferAccessMode::Empty => {}
        }
        total_matches = total_matches.saturating_add(count);
        if !count_only && hits.len() < max_hits {
            let remaining = max_hits - hits.len();
            file_hits.truncate(remaining);
            hits.append(&mut file_hits);
        }
    }

    let elapsed_secs = start.elapsed().as_secs_f64();
    let throughput_gib_s = if elapsed_secs > 0.0 {
        (bytes_scanned as f64 / (1024.0 * 1024.0 * 1024.0)) / elapsed_secs
    } else {
        0.0
    };

    Ok(SearchReport {
        path: path.display().to_string(),
        pattern: pattern.to_string(),
        engine,
        files_scanned: files.len(),
        bytes_scanned,
        mmap_files,
        snapshot_files,
        total_matches,
        elapsed_ms: elapsed_secs * 1000.0,
        throughput_gib_s,
        hits,
    })
}

fn extract_line_preview(bytes: &[u8], offset: usize, max_len: usize) -> String {
    let line_start = memchr::memrchr(b'\n', &bytes[..offset]).map_or(0, |p| p + 1);
    let line_end =
        memchr::memchr(b'\n', &bytes[offset..]).map_or(bytes.len(), |rel| offset + rel);
    let clamped_end = line_end.min(line_start.saturating_add(max_len));
    String::from_utf8_lossy(&bytes[line_start..clamped_end])
        .trim_end_matches('\r')
        .to_string()
}

#[derive(Debug, Clone, Default)]
pub struct EvtxFilter {
    pub event_id: Option<u64>,
    pub level: Option<u64>,
    pub pattern: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvtxRecordSummary {
    pub source_file: String,
    pub event_record_id: u64,
    pub timestamp: String,
    pub event_id: Option<u64>,
    pub level: Option<u64>,
    pub provider: Option<String>,
    pub channel: Option<String>,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvtxReport {
    pub path: String,
    pub files_parsed: usize,
    pub bytes_processed: u64,
    pub records_scanned: u64,
    pub records_matched: u64,
    pub records_corrupted: u64,
    pub elapsed_ms: f64,
    pub throughput_mib_s: f64,
    pub matches: Vec<EvtxRecordSummary>,
}

pub fn parse_evtx_buffer(
    bytes: &[u8],
    source_name: &str,
    filter: &EvtxFilter,
) -> ParseResult<(u64, u64, Vec<EvtxRecordSummary>)> {
    if bytes.len() < EVTX_MIN_HEADER_BYTES {
        return Err(ParseError::CorruptEvtx(format!(
            "buffer too short ({} bytes < {} minimum EVTX header)",
            bytes.len(),
            EVTX_MIN_HEADER_BYTES
        )));
    }
    if &bytes[..8] != EVTX_MAGIC {
        return Err(ParseError::CorruptEvtx(
            "invalid EVTX magic header (expected ElfFile\\0)".to_string(),
        ));
    }

    let owned = bytes.to_vec();
    let pattern_lower = filter.pattern.as_ref().map(|p| p.to_lowercase());
    let limit = if filter.limit == 0 {
        usize::MAX
    } else {
        filter.limit
    };

    let outcome = catch_unwind(AssertUnwindSafe(move || {
        let mut parser = EvtxParser::from_buffer(owned)
            .map_err(|e| ParseError::CorruptEvtx(e.to_string()))?;

        let mut scanned: u64 = 0;
        let mut corrupted: u64 = 0;
        let mut matched: Vec<EvtxRecordSummary> = Vec::new();

        for rec_res in parser.records_json_value() {
            match rec_res {
                Ok(rec) => {
                    scanned = scanned.saturating_add(1);
                    let system = rec.data.get("Event").and_then(|e| e.get("System"));
                    let ev_id = system.and_then(|s| extract_u64_json(s.get("EventID")));
                    let level = system.and_then(|s| extract_u64_json(s.get("Level")));

                    if let Some(wanted_id) = filter.event_id {
                        if ev_id != Some(wanted_id) {
                            continue;
                        }
                    }
                    if let Some(wanted_lvl) = filter.level {
                        if level != Some(wanted_lvl) {
                            continue;
                        }
                    }

                    let serialized = rec.data.to_string();
                    if let Some(ref pat) = pattern_lower {
                        if !serialized.to_lowercase().contains(pat) {
                            continue;
                        }
                    }

                    if matched.len() < limit {
                        let provider = system
                            .and_then(|s| s.get("Provider"))
                            .and_then(|p| p.get("#attributes"))
                            .and_then(|a| a.get("Name"))
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        let channel = system
                            .and_then(|s| s.get("Channel"))
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        let snippet = truncate_chars(&serialized, 240);

                        matched.push(EvtxRecordSummary {
                            source_file: source_name.to_string(),
                            event_record_id: rec.event_record_id,
                            timestamp: rec.timestamp.to_string(),
                            event_id: ev_id,
                            level,
                            provider,
                            channel,
                            snippet,
                        });
                    }
                }
                Err(_) => {
                    corrupted = corrupted.saturating_add(1);
                }
            }
        }

        Ok((scanned, corrupted, matched))
    }));

    match outcome {
        Ok(res) => res,
        Err(_) => Err(ParseError::CorruptEvtx(
            "evtx parser encountered malformed internal structure".to_string(),
        )),
    }
}

pub fn parse_evtx_path(path: &Path, filter: &EvtxFilter) -> ParseResult<EvtxReport> {
    let start = Instant::now();
    type FileEvtxBatch = Vec<ParseResult<(u64, u64, u64, Vec<EvtxRecordSummary>)>>;
    let files = collect_target_files(path, Some("evtx"))?;

    let per_file: FileEvtxBatch = files
        .par_iter()
        .map(|file_path| {
            let buf = SafeFileBuffer::open(file_path)?;
            let bytes = buf.as_bytes();
            let (scanned, corrupted, recs) =
                parse_evtx_buffer(bytes, &file_path.display().to_string(), filter)?;
            Ok((bytes.len() as u64, scanned, corrupted, recs))
        })
        .collect();

    let mut bytes_processed = 0u64;
    let mut records_scanned = 0u64;
    let mut records_corrupted = 0u64;
    let mut matches = Vec::new();
    let max_out = if filter.limit == 0 {
        usize::MAX
    } else {
        filter.limit
    };

    for res in per_file {
        let (bytes, scanned, corrupted, mut recs) = res?;
        bytes_processed = bytes_processed.saturating_add(bytes);
        records_scanned = records_scanned.saturating_add(scanned);
        records_corrupted = records_corrupted.saturating_add(corrupted);
        if matches.len() < max_out {
            let rem = max_out - matches.len();
            recs.truncate(rem);
            matches.append(&mut recs);
        }
    }

    let elapsed_secs = start.elapsed().as_secs_f64();
    let throughput_mib_s = if elapsed_secs > 0.0 {
        (bytes_processed as f64 / (1024.0 * 1024.0)) / elapsed_secs
    } else {
        0.0
    };

    Ok(EvtxReport {
        path: path.display().to_string(),
        files_parsed: files.len(),
        bytes_processed,
        records_scanned,
        records_matched: matches.len() as u64,
        records_corrupted,
        elapsed_ms: elapsed_secs * 1000.0,
        throughput_mib_s,
        matches,
    })
}

fn extract_u64_json(val: Option<&serde_json::Value>) -> Option<u64> {
    let v = val?;
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    if let Some(s) = v.as_str() {
        return s.parse::<u64>().ok();
    }
    if let Some(obj) = v.as_object() {
        return extract_u64_json(obj.get("#text"));
    }
    None
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
}

fn collect_target_files(path: &Path, extension_filter: Option<&str>) -> ParseResult<Vec<PathBuf>> {
    let meta = fs::metadata(path).map_err(|source| ParseError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if meta.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut out = Vec::new();
    collect_files_rec(path, extension_filter, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_files_rec(
    dir: &Path,
    extension_filter: Option<&str>,
    out: &mut Vec<PathBuf>,
) -> ParseResult<()> {
    let entries = fs::read_dir(dir).map_err(|source| ParseError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|source| ParseError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let ft = entry.file_type().map_err(|source| ParseError::Io {
            path: entry.path().display().to_string(),
            source,
        })?;
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            collect_files_rec(&p, extension_filter, out)?;
        } else if ft.is_file() {
            if let Some(ext) = extension_filter {
                let matches_ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case(ext));
                if !matches_ext {
                    continue;
                }
            }
            out.push(p);
        }
    }
    Ok(())
}

// ============================================================================
// Prefetching, Multi-Pattern (Aho-Corasick), Regex & Line/Context Extraction
// ============================================================================

/// Issues `PrefetchVirtualMemory` for large `MmapZeroCopy` buffers (`>= 1 MiB`).
/// Gracefully returns `false` on small buffers, snapshot copies, or OS error.
#[inline]
pub fn prefetch_mapped_file(buf: &SafeFileBuffer) -> bool {
    buf.prefetch_if_large(PREFETCH_THRESHOLD_BYTES)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiMatch {
    pub offset: usize,
    pub len: usize,
    pub pattern_index: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegexMatch {
    pub offset: usize,
    pub len: usize,
}

/// Multi-pattern SIMD search using `aho_corasick::AhoCorasick` (Teddy / DFA prefilter).
pub fn search_multi_bytes(haystack: &[u8], patterns: &[&[u8]]) -> ParseResult<Vec<MultiMatch>> {
    if patterns.is_empty() || patterns.iter().any(|p| p.is_empty()) {
        return Err(ParseError::EmptyPattern);
    }
    let ac = AhoCorasick::new(patterns)
        .map_err(|e| ParseError::MultiPatternBuild(e.to_string()))?;
    Ok(search_multi_compiled(haystack, &ac))
}

/// Searches `haystack` with a precompiled `AhoCorasick` automaton.
pub fn search_multi_compiled(haystack: &[u8], ac: &AhoCorasick) -> Vec<MultiMatch> {
    if haystack.is_empty() {
        return Vec::new();
    }
    ac.find_iter(haystack)
        .map(|m| MultiMatch {
            offset: m.start(),
            len: m.end() - m.start(),
            pattern_index: m.pattern().as_usize(),
        })
        .collect()
}

/// Byte-level regex search using `regex::bytes::Regex` (SIMD literal prefilter).
pub fn search_regex_bytes(haystack: &[u8], pattern: &str) -> ParseResult<Vec<RegexMatch>> {
    if pattern.is_empty() {
        return Err(ParseError::EmptyPattern);
    }
    let re = Regex::new(pattern).map_err(|source| ParseError::InvalidRegex {
        pattern: pattern.to_owned(),
        source,
    })?;
    Ok(search_regex_compiled(haystack, &re))
}

/// Searches `haystack` with a precompiled `regex::bytes::Regex`.
pub fn search_regex_compiled(haystack: &[u8], re: &Regex) -> Vec<RegexMatch> {
    if haystack.is_empty() {
        return Vec::new();
    }
    re.find_iter(haystack)
        .map(|m| RegexMatch {
            offset: m.start(),
            len: m.end() - m.start(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContextHit {
    pub file: String,
    pub offset: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_number: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_index: Option<usize>,
    pub line_preview: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_before: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_after: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvancedSearchReport {
    pub path: String,
    pub query: String,
    pub engine: SearchEngine,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub mmap_files: usize,
    pub snapshot_files: usize,
    pub total_matches: usize,
    pub elapsed_ms: f64,
    pub throughput_gib_s: f64,
    pub hits: Vec<ContextHit>,
}

#[derive(Debug, Clone)]
pub enum SearchQuery {
    Literal(String),
    Multi(Vec<String>),
    Regex(String),
}

#[derive(Debug, Clone)]
pub struct SearchOptions {
    pub count_only: bool,
    pub max_hits: usize,
    pub show_lines: bool,
    pub context_lines: usize,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            count_only: false,
            max_hits: 100,
            show_lines: false,
            context_lines: 0,
        }
    }
}

fn clean_line_slice(raw: &[u8], max_bytes: usize) -> String {
    let trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
    let clamped = &trimmed[..trimmed.len().min(max_bytes)];
    String::from_utf8_lossy(clamped).into_owned()
}

/// Extracts `N` lines strictly before `line_start` (in chronological order) via SIMD `memrchr`.
fn extract_context_before(bytes: &[u8], line_start: usize, count: usize) -> Vec<String> {
    if count == 0 || line_start == 0 {
        return Vec::new();
    }
    let mut lines = Vec::with_capacity(count);
    let mut cursor = line_start;
    for _ in 0..count {
        if cursor == 0 {
            break;
        }
        // `cursor` points immediately after a `'\n'`.
        let prev_end = cursor - 1;
        let prev_start = memchr::memrchr(b'\n', &bytes[..prev_end]).map_or(0, |p| p + 1);
        lines.push(clean_line_slice(&bytes[prev_start..prev_end], MAX_CONTEXT_LINE_BYTES));
        cursor = prev_start;
    }
    lines.reverse();
    lines
}

/// Extracts `N` lines strictly after `line_end` via SIMD `memchr`.
fn extract_context_after(bytes: &[u8], line_end: usize, count: usize) -> Vec<String> {
    if count == 0 || line_end >= bytes.len() {
        return Vec::new();
    }
    let mut lines = Vec::with_capacity(count);
    let mut cursor = line_end;
    for _ in 0..count {
        // `cursor` points at `'\n'`.
        let next_start = cursor + 1;
        if next_start >= bytes.len() {
            break;
        }
        let next_end = memchr::memchr(b'\n', &bytes[next_start..])
            .map_or(bytes.len(), |rel| next_start + rel);
        lines.push(clean_line_slice(&bytes[next_start..next_end], MAX_CONTEXT_LINE_BYTES));
        cursor = next_end;
    }
    lines
}

/// Single-pass `memchr` line-number + `-C` context extractor over sorted `(offset, pattern_idx)` hits.
/// Only invoked when `show_lines` or `context_lines > 0` or preview extraction is requested.
pub fn build_context_hits(
    file_label: &str,
    bytes: &[u8],
    matches: &[(usize, Option<usize>)],
    max_hits: usize,
    show_lines: bool,
    context_lines: usize,
) -> Vec<ContextHit> {
    if max_hits == 0 || matches.is_empty() {
        return Vec::new();
    }

    let need_line_no = show_lines || context_lines > 0;
    let take_n = matches.len().min(max_hits);
    let mut out = Vec::with_capacity(take_n);

    let mut current_line: usize = 1;
    let mut last_counted_pos: usize = 0;

    for &(offset, pattern_index) in matches.iter().take(take_n) {
        let clamped_off = offset.min(bytes.len());

        let line_number = if need_line_no {
            if clamped_off >= last_counted_pos {
                current_line +=
                    memchr::memchr_iter(b'\n', &bytes[last_counted_pos..clamped_off]).count();
            } else {
                current_line = 1 + memchr::memchr_iter(b'\n', &bytes[..clamped_off]).count();
            }
            last_counted_pos = clamped_off;
            Some(current_line)
        } else {
            None
        };

        let line_start = memchr::memrchr(b'\n', &bytes[..clamped_off]).map_or(0, |p| p + 1);
        let line_end = memchr::memchr(b'\n', &bytes[clamped_off..])
            .map_or(bytes.len(), |rel| clamped_off + rel);

        let preview_limit = if context_lines > 0 {
            MAX_CONTEXT_LINE_BYTES
        } else {
            MAX_LINE_PREVIEW_BYTES
        };
        let line_preview = clean_line_slice(&bytes[line_start..line_end], preview_limit);
        let context_before = extract_context_before(bytes, line_start, context_lines);
        let context_after = extract_context_after(bytes, line_end, context_lines);

        out.push(ContextHit {
            file: file_label.to_owned(),
            offset: clamped_off,
            line_number,
            pattern_index,
            line_preview,
            context_before,
            context_after,
        });
    }

    out
}

/// Unified high-speed search supporting literal, multi-pattern (`AhoCorasick`), and `Regex`,
/// with optional 1-based `--lines` and `-C/--context <N>` extraction.
/// Preserves the zero-alloc streaming fast path for literal `--count-only`.
pub fn search_path_with_options(
    path: &Path,
    query: &SearchQuery,
    opts: &SearchOptions,
) -> ParseResult<AdvancedSearchReport> {
    let start = Instant::now();

    enum CompiledQuery {
        Literal {
            bytes: Vec<u8>,
            engine: SearchEngine,
            label: String,
        },
        Multi {
            ac: AhoCorasick,
            label: String,
        },
        Regex {
            re: Regex,
            label: String,
        },
    }

    let compiled = match query {
        SearchQuery::Literal(pat) => {
            if pat.is_empty() {
                return Err(ParseError::EmptyPattern);
            }
            CompiledQuery::Literal {
                bytes: pat.as_bytes().to_vec(),
                engine: best_search_engine(),
                label: pat.clone(),
            }
        }
        SearchQuery::Multi(pats) => {
            if pats.is_empty() || pats.iter().any(String::is_empty) {
                return Err(ParseError::EmptyPattern);
            }
            let ac = AhoCorasick::new(pats)
                .map_err(|e| ParseError::MultiPatternBuild(e.to_string()))?;
            CompiledQuery::Multi {
                ac,
                label: pats.join(","),
            }
        }
        SearchQuery::Regex(expr) => {
            if expr.is_empty() {
                return Err(ParseError::EmptyPattern);
            }
            let re = Regex::new(expr).map_err(|source| ParseError::InvalidRegex {
                pattern: expr.clone(),
                source,
            })?;
            CompiledQuery::Regex {
                re,
                label: expr.clone(),
            }
        }
    };

    let files = collect_target_files(path, None)?;

    // Preserve untouched zero-alloc streaming fast path for literal `--count-only`.
    if opts.count_only || opts.max_hits == 0 {
        if let CompiledQuery::Literal {
            ref bytes,
            engine,
            ref label,
        } = compiled
        {
            let (bytes_scanned, snapshot_files, total_matches) =
                count_matches_streaming(&files, bytes, STREAM_CHUNK_BYTES)?;
            let elapsed_secs = start.elapsed().as_secs_f64();
            let throughput_gib_s = if elapsed_secs > 0.0 {
                (bytes_scanned as f64 / (1024.0 * 1024.0 * 1024.0)) / elapsed_secs
            } else {
                0.0
            };
            return Ok(AdvancedSearchReport {
                path: path.display().to_string(),
                query: label.clone(),
                engine,
                files_scanned: files.len(),
                bytes_scanned,
                mmap_files: 0,
                snapshot_files,
                total_matches,
                elapsed_ms: elapsed_secs * 1000.0,
                throughput_gib_s,
                hits: Vec::new(),
            });
        }
    }

    let (engine, query_label) = match &compiled {
        CompiledQuery::Literal { engine, label, .. } => (*engine, label.clone()),
        CompiledQuery::Multi { label, .. } => (SearchEngine::AhoCorasick, label.clone()),
        CompiledQuery::Regex { label, .. } => (SearchEngine::Regex, label.clone()),
    };

    type BatchOut = Vec<ParseResult<(u64, BufferAccessMode, usize, Vec<ContextHit>)>>;
    let per_file: BatchOut = files
        .par_iter()
        .map(|file_path| {
            let buf = SafeFileBuffer::open(file_path)?;
            let _ = prefetch_mapped_file(&buf);
            let mode = buf.mode();
            let bytes = buf.as_bytes();

            let raw_matches: Vec<(usize, Option<usize>)> = match &compiled {
                CompiledQuery::Literal {
                    bytes: needle,
                    engine,
                    ..
                } => search_bytes_parallel(bytes, needle, *engine)
                    .into_iter()
                    .map(|off| (off, None))
                    .collect(),
                CompiledQuery::Multi { ac, .. } => search_multi_compiled(bytes, ac)
                    .into_iter()
                    .map(|m| (m.offset, Some(m.pattern_index)))
                    .collect(),
                CompiledQuery::Regex { re, .. } => search_regex_compiled(bytes, re)
                    .into_iter()
                    .map(|m| (m.offset, None))
                    .collect(),
            };

            let match_count = raw_matches.len();
            let hits = if opts.count_only || opts.max_hits == 0 {
                Vec::new()
            } else {
                let file_str = file_path.display().to_string();
                build_context_hits(
                    &file_str,
                    bytes,
                    &raw_matches,
                    opts.max_hits,
                    opts.show_lines,
                    opts.context_lines,
                )
            };

            Ok((bytes.len() as u64, mode, match_count, hits))
        })
        .collect();

    let mut bytes_scanned = 0u64;
    let mut mmap_files = 0usize;
    let mut snapshot_files = 0usize;
    let mut total_matches = 0usize;
    let mut hits = Vec::new();

    for res in per_file {
        let (b, mode, count, mut file_hits) = res?;
        bytes_scanned = bytes_scanned.saturating_add(b);
        match mode {
            BufferAccessMode::MmapZeroCopy => mmap_files += 1,
            BufferAccessMode::SnapshotCopy => snapshot_files += 1,
            BufferAccessMode::Empty => {}
        }
        total_matches = total_matches.saturating_add(count);
        if !opts.count_only && hits.len() < opts.max_hits {
            let rem = opts.max_hits - hits.len();
            file_hits.truncate(rem);
            hits.append(&mut file_hits);
        }
    }

    let elapsed_secs = start.elapsed().as_secs_f64();
    let throughput_gib_s = if elapsed_secs > 0.0 {
        (bytes_scanned as f64 / (1024.0 * 1024.0 * 1024.0)) / elapsed_secs
    } else {
        0.0
    };

    Ok(AdvancedSearchReport {
        path: path.display().to_string(),
        query: query_label,
        engine,
        files_scanned: files.len(),
        bytes_scanned,
        mmap_files,
        snapshot_files,
        total_matches,
        elapsed_ms: elapsed_secs * 1000.0,
        throughput_gib_s,
        hits,
    })
}

#[cfg(test)]
mod upgraded_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_line_numbers_and_context_crlf_edges() {
        let data = b"alpha\r\nbeta target one\r\ngamma\r\ndelta target two\r\nepsilon\r\n";
        let offsets: Vec<(usize, Option<usize>)> =
            find_all_offsets_memchr(data, b"target")
                .into_iter()
                .map(|o| (o, None))
                .collect();
        assert_eq!(offsets.len(), 2);

        let hits = build_context_hits("sample.log", data, &offsets, 10, true, 1);
        assert_eq!(hits.len(), 2);

        assert_eq!(hits[0].line_number, Some(2));
        assert_eq!(hits[0].line_preview, "beta target one");
        assert_eq!(hits[0].context_before, vec!["alpha"]);
        assert_eq!(hits[0].context_after, vec!["gamma"]);

        assert_eq!(hits[1].line_number, Some(4));
        assert_eq!(hits[1].line_preview, "delta target two");
        assert_eq!(hits[1].context_before, vec!["gamma"]);
        assert_eq!(hits[1].context_after, vec!["epsilon"]);

        // When show_lines=false and context_lines=0, line_number is omitted (not computed).
        let no_lines = build_context_hits("sample.log", data, &offsets, 10, false, 0);
        assert_eq!(no_lines[0].line_number, None);
        assert!(no_lines[0].context_before.is_empty());
        assert!(no_lines[0].context_after.is_empty());
    }

    #[test]
    fn test_search_multi_bytes_and_regex_bytes() {
        let log = b"2026-11-29 ERROR disk=0 latency=42ms\n2026-11-29 WARN retry=3\n2026-11-29 FATAL crash\n";
        let multi = search_multi_bytes(log, &[b"ERROR", b"FATAL", b"WARN"]).expect("multi");
        assert_eq!(multi.len(), 3);
        assert_eq!(multi[0].pattern_index, 0);
        assert_eq!(multi[1].pattern_index, 2);
        assert_eq!(multi[2].pattern_index, 1);

        let re_hits = search_regex_bytes(log, r"latency=\d+ms|retry=\d+").expect("regex");
        assert_eq!(re_hits.len(), 2);
        assert_eq!(&log[re_hits[0].offset..re_hits[0].offset + re_hits[0].len], b"latency=42ms");
        assert_eq!(&log[re_hits[1].offset..re_hits[1].offset + re_hits[1].len], b"retry=3");

        assert!(search_multi_bytes(log, &[]).is_err());
        assert!(search_regex_bytes(log, "[invalid").is_err());
    }

    #[test]
    fn test_prefetch_mapped_file_and_options_e2e() {
        let dir = std::env::temp_dir().join(format!("fast_parse_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let fpath = dir.join("big_test.log");
        {
            let mut f = File::create(&fpath).expect("create test file");
            let line = b"2026-11-29 INFO steady payload line 0123456789abcdef\n";
            // Write ~1.2 MiB so `PREFETCH_THRESHOLD_BYTES` (1 MiB) is triggered.
            for i in 0..24_000 {
                if i == 100 || i == 20_000 {
                    f.write_all(b"2026-11-29 CRITICAL needle_hit_here\n").expect("write");
                } else {
                    f.write_all(line).expect("write");
                }
            }
        }

        let buf = SafeFileBuffer::open(&fpath).expect("open");
        // Must never panic regardless of OS prefetch support.
        let _prefetched = prefetch_mapped_file(&buf);
        drop(buf);

        let report = search_path_with_options(
            &fpath,
            &SearchQuery::Multi(vec!["CRITICAL".to_owned(), "needle_hit_here".to_owned()]),
            &SearchOptions {
                count_only: false,
                max_hits: 10,
                show_lines: true,
                context_lines: 1,
            },
        )
        .expect("multi search");
        assert_eq!(report.total_matches, 4);
        assert_eq!(report.hits[0].line_number, Some(101));
        assert_eq!(report.hits[0].context_before.len(), 1);
        assert_eq!(report.hits[0].context_after.len(), 1);

        // Count-only literal fast path still returns exact count with 0 hits materialized.
        let count_rep = search_path_with_options(
            &fpath,
            &SearchQuery::Literal("CRITICAL".to_owned()),
            &SearchOptions {
                count_only: true,
                ..Default::default()
            },
        )
        .expect("count_only");
        assert_eq!(count_rep.total_matches, 2);
        assert!(count_rep.hits.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_ID: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn avx2_memchr_scalar_and_parallel_match_exactly() {
        let mut buf = vec![b'x'; PARALLEL_CHUNK_BYTES + 128];
        let pat = b"ERR_CODE_42";
        let positions = [
            0usize,
            31,
            64,
            97,
            PARALLEL_CHUNK_BYTES - 5,
            PARALLEL_CHUNK_BYTES + 16,
            buf.len() - pat.len(),
        ];
        for &p in &positions {
            buf[p..p + pat.len()].copy_from_slice(pat);
        }

        let scalar = find_all_offsets(&buf, pat, SearchEngine::Scalar);
        let memchr_hits = find_all_offsets(&buf, pat, SearchEngine::Memchr);
        let avx2_hits = find_all_offsets(&buf, pat, SearchEngine::Avx2);
        let par_hits = search_bytes_parallel(&buf, pat, best_search_engine());

        assert_eq!(scalar, positions);
        assert_eq!(memchr_hits, scalar);
        assert_eq!(avx2_hits, scalar);
        assert_eq!(par_hits, scalar);
    }

    #[test]
    fn streaming_count_matches_scalar_across_chunk_boundaries() {
        let id = TEST_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "win_turbo_fast_parse_stream_{}_{}",
            std::process::id(),
            id
        ));
        fs::create_dir_all(&dir).unwrap();
        let f1 = dir.join("a.log");
        let f2 = dir.join("b.log");

        // Trigger overlapping matches right across small 64-byte chunk boundary.
        let mut p1 = vec![b'a'; 200];
        p1[62..67].copy_from_slice(b"ERROR");
        p1[126..131].copy_from_slice(b"ERROR");
        fs::write(&f1, &p1).unwrap();

        let p2 = b"aaaaaERRORaaaaa";
        fs::write(&f2, p2).unwrap();

        let expected_err = find_all_offsets_scalar(&p1, b"ERROR").len()
            + find_all_offsets_scalar(p2, b"ERROR").len();
        let (_, _, got_err) =
            count_matches_streaming(&[f1.clone(), f2.clone()], b"ERROR", 64).unwrap();
        assert_eq!(got_err, expected_err);

        let expected_aa = find_all_offsets_scalar(&p1, b"aa").len()
            + find_all_offsets_scalar(p2, b"aa").len();
        let (_, _, got_aa) = count_matches_streaming(&[f1, f2], b"aa", 64).unwrap();
        assert_eq!(got_aa, expected_aa);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_file_buffer_falls_back_to_snapshot_when_writer_holds_file() {
        let id = TEST_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "win_turbo_fast_parse_share_{}_{}.log",
            std::process::id(),
            id
        ));

        let mut writer = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .open(&path)
            .expect("open active writer");
        writer.write_all(b"line1 ERROR active log\n").unwrap();
        writer.flush().unwrap();

        let buf = SafeFileBuffer::open(&path).expect("safe open active file");
        assert_eq!(buf.mode(), BufferAccessMode::SnapshotCopy);
        assert!(buf.as_bytes().starts_with(b"line1 ERROR"));

        drop(buf);
        drop(writer);

        let buf2 = SafeFileBuffer::open(&path).expect("mmap inactive file");
        assert_eq!(buf2.mode(), BufferAccessMode::MmapZeroCopy);
        drop(buf2);

        let _ = fs::remove_file(&path);
    }

    proptest! {
        #[test]
        fn simd_engines_agree_with_scalar_oracle(
            haystack in proptest::collection::vec(any::<u8>(), 0..512),
            needle in proptest::collection::vec(any::<u8>(), 1..32),
        ) {
            let scalar = find_all_offsets(&haystack, &needle, SearchEngine::Scalar);
            let memchr_res = find_all_offsets(&haystack, &needle, SearchEngine::Memchr);
            let avx2_res = find_all_offsets(&haystack, &needle, SearchEngine::Avx2);
            prop_assert_eq!(&memchr_res, &scalar);
            prop_assert_eq!(&avx2_res, &scalar);
        }

        #[test]
        fn parse_evtx_buffer_never_panics_on_corrupted_or_truncated_data(
            mut data in proptest::collection::vec(any::<u8>(), 0..8192),
            inject_magic in any::<bool>(),
        ) {
            if inject_magic && data.len() >= 8 {
                data[..8].copy_from_slice(EVTX_MAGIC);
            }
            let filter = EvtxFilter::default();
            let _ = parse_evtx_buffer(&data, "fuzz.evtx", &filter);
        }
    }
}
