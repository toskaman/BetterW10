#![cfg(windows)]

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT};

use crate::error::{CleanerError, CleanerResult};
use crate::win_fs::{find_dir_entries, get_file_attributes, get_file_identity};

const PARTIAL_WINDOW_BYTES: usize = 4096;
const FULL_HASH_BUF_BYTES: usize = 128 * 1024;

/// Options controlling duplicate scanning.
#[derive(Debug, Clone, Copy)]
pub struct DupOptions {
    /// Minimum file size in bytes (default: 1, skipping 0-byte files).
    pub min_size: u64,
    /// Include 0-byte empty files if `min_size == 0` and `include_empty == true`.
    pub include_empty: bool,
    /// Follow reparse points (symlinks/junctions). Disabled by default for safety.
    pub follow_reparse_points: bool,
}

impl Default for DupOptions {
    fn default() -> Self {
        Self {
            min_size: 1,
            include_empty: false,
            follow_reparse_points: false,
        }
    }
}

/// One file entry inside a `DuplicateGroup`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateFile {
    pub path: PathBuf,
    pub volume_serial: u32,
    pub file_index: u64,
    pub link_count: u32,
}

/// A set of byte-identical files spanning at least 2 distinct NTFS MFT file records.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub size_bytes: u64,
    pub blake3: String,
    pub unique_inodes: usize,
    pub reclaimable_bytes: u64,
    pub files: Vec<DuplicateFile>,
}

/// Full output report of `find_duplicates`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateReport {
    pub root: PathBuf,
    pub files_scanned: u64,
    pub total_bytes_scanned: u64,
    pub size_candidate_files: u64,
    pub partial_hash_checks: u64,
    pub full_hash_checks: u64,
    pub already_hardlinked_groups: u64,
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub total_reclaimable_bytes: u64,
    pub elapsed_ms: f64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct ScannedFile {
    path: PathBuf,
    size: u64,
}

#[derive(Default)]
struct WalkAcc {
    files: Vec<ScannedFile>,
    files_scanned: u64,
    total_bytes: u64,
    warnings: Vec<String>,
}

struct Stage2Match {
    size: u64,
    digest: [u8; 32],
    path: PathBuf,
    is_direct_full: bool,
}

/// Multi-stage parallel BLAKE3 duplicate scanner:
/// 1. Parallel Win32 directory walk (`FindFirstFileExW` + `FIND_FIRST_EX_LARGE_FETCH`).
/// 2. O(N) grouping by exact byte size (skipping unique sizes and 0-byte files by default).
/// 3. Parallel 4KB header + 4KB tail BLAKE3 pre-filter for files > 8KB.
/// 4. Parallel full streaming BLAKE3 verification + NTFS file-ID deduplication awareness.
pub fn find_duplicates(root: &Path, options: &DupOptions) -> CleanerResult<DuplicateReport> {
    let start = Instant::now();
    let attrs = get_file_attributes(root)?;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
        return Err(CleanerError::InvalidInput(format!(
            "duplicate scan root is not a directory: {}",
            root.display()
        )));
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 && !options.follow_reparse_points {
        return Err(CleanerError::InvalidInput(format!(
            "refusing to scan reparse point root without follow_reparse_points: {}",
            root.display()
        )));
    }

    let effective_min = if options.include_empty {
        options.min_size
    } else {
        options.min_size.max(1)
    };

    let walk = walk_dir_parallel(root, effective_min, options.follow_reparse_points)?;
    let files_scanned = walk.files_scanned;
    let total_bytes_scanned = walk.total_bytes;
    let warnings = Mutex::new(walk.warnings);

    // Stage 1: Group by exact size (O(N)).
    let mut by_size: FxHashMap<u64, Vec<PathBuf>> = FxHashMap::default();
    for f in walk.files {
        by_size.entry(f.size).or_default().push(f.path);
    }

    let size_buckets: Vec<(u64, Vec<PathBuf>)> = by_size
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .collect();

    let size_candidate_files: u64 = size_buckets.iter().map(|(_, p)| p.len() as u64).sum();
    let partial_checks = AtomicU64::new(0);
    let full_checks = AtomicU64::new(0);

    // Stage 2: Partial 4KB header + 4KB tail hash for > 8KB files; direct full hash for <= 8KB files.
    let small_threshold = (PARTIAL_WINDOW_BYTES * 2) as u64;
    let mut full_candidates: Vec<(u64, PathBuf)> = Vec::new();

    let stage2_results: Vec<Vec<Stage2Match>> = size_buckets
        .into_par_iter()
        .map(|(size, paths)| {
            let mut by_partial: FxHashMap<[u8; 32], Vec<PathBuf>> = FxHashMap::default();
            let is_direct_full = size <= small_threshold;

            let hashes: Vec<(PathBuf, Option<[u8; 32]>)> = paths
                .into_par_iter()
                .map(|path| {
                    let res = if is_direct_full {
                        full_checks.fetch_add(1, Ordering::Relaxed);
                        hash_file_full(&path)
                    } else {
                        partial_checks.fetch_add(1, Ordering::Relaxed);
                        hash_file_partial(&path, size)
                    };
                    match res {
                        Ok(digest) => (path, Some(digest)),
                        Err(e) => {
                            if let Ok(mut w) = warnings.lock() {
                                w.push(format!("skip {}: {e}", path.display()));
                            }
                            (path, None)
                        }
                    }
                })
                .collect();

            for (path, maybe_digest) in hashes {
                if let Some(digest) = maybe_digest {
                    by_partial.entry(digest).or_default().push(path);
                }
            }

            let mut surviving = Vec::new();
            for (digest, bucket) in by_partial {
                if bucket.len() >= 2 {
                    for path in bucket {
                        surviving.push(Stage2Match {
                            size,
                            digest,
                            path,
                            is_direct_full,
                        });
                    }
                }
            }
            surviving
        })
        .collect();

    let mut pre_hashed_groups: FxHashMap<(u64, [u8; 32]), Vec<PathBuf>> = FxHashMap::default();
    for chunk in stage2_results {
        for m in chunk {
            if m.is_direct_full {
                pre_hashed_groups
                    .entry((m.size, m.digest))
                    .or_default()
                    .push(m.path);
            } else {
                full_candidates.push((m.size, m.path));
            }
        }
    }

    // Stage 3: Full BLAKE3 hash for > 8KB partial-hash collision candidates.
    let hashed_large: Vec<Option<(u64, [u8; 32], PathBuf)>> = full_candidates
        .into_par_iter()
        .map(|(size, path)| {
            full_checks.fetch_add(1, Ordering::Relaxed);
            match hash_file_full(&path) {
                Ok(digest) => Some((size, digest, path)),
                Err(e) => {
                    if let Ok(mut w) = warnings.lock() {
                        w.push(format!("skip {}: {e}", path.display()));
                    }
                    None
                }
            }
        })
        .collect();

    for item in hashed_large.into_iter().flatten() {
        let (size, digest, path) = item;
        pre_hashed_groups.entry((size, digest)).or_default().push(path);
    }

    // Stage 4: Check NTFS file identities (`volume_serial`, `file_index`) so already-hardlinked
    // paths aren't double-counted as wasted space.
    let mut duplicate_groups: Vec<DuplicateGroup> = Vec::new();
    let already_hardlinked_groups = AtomicU64::new(0);

    let verified_groups: Vec<Option<DuplicateGroup>> = pre_hashed_groups
        .into_par_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .map(|((size_bytes, digest), mut paths)| {
            paths.sort();
            let mut files = Vec::with_capacity(paths.len());
            let mut unique_ids: FxHashSet<(u32, u64)> = FxHashSet::default();

            for path in paths {
                match get_file_identity(&path) {
                    Ok(id) => {
                        unique_ids.insert((id.volume_serial, id.file_index));
                        files.push(DuplicateFile {
                            path,
                            volume_serial: id.volume_serial,
                            file_index: id.file_index,
                            link_count: id.link_count,
                        });
                    }
                    Err(e) => {
                        if let Ok(mut w) = warnings.lock() {
                            w.push(format!("identity skip {}: {e}", path.display()));
                        }
                    }
                }
            }

            if files.len() < 2 {
                return None;
            }
            let unique_inodes = unique_ids.len();
            if unique_inodes < 2 {
                already_hardlinked_groups.fetch_add(1, Ordering::Relaxed);
                return None;
            }

            let reclaimable_bytes = (unique_inodes as u64).saturating_sub(1) * size_bytes;
            Some(DuplicateGroup {
                size_bytes,
                blake3: blake3::Hash::from(digest).to_hex().to_string(),
                unique_inodes,
                reclaimable_bytes,
                files,
            })
        })
        .collect();

    for g in verified_groups.into_iter().flatten() {
        duplicate_groups.push(g);
    }

    duplicate_groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.blake3.cmp(&b.blake3))
    });

    let total_reclaimable_bytes = duplicate_groups.iter().map(|g| g.reclaimable_bytes).sum();
    let warnings = warnings.into_inner().unwrap_or_default();

    Ok(DuplicateReport {
        root: root.to_path_buf(),
        files_scanned,
        total_bytes_scanned,
        size_candidate_files,
        partial_hash_checks: partial_checks.load(Ordering::Relaxed),
        full_hash_checks: full_checks.load(Ordering::Relaxed),
        already_hardlinked_groups: already_hardlinked_groups.load(Ordering::Relaxed),
        duplicate_groups,
        total_reclaimable_bytes,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        warnings,
    })
}

fn walk_dir_parallel(
    dir: &Path,
    min_size: u64,
    follow_reparse_points: bool,
) -> CleanerResult<WalkAcc> {
    let entries = match find_dir_entries(dir) {
        Ok(e) => e,
        Err(e) => {
            return Ok(WalkAcc {
                warnings: vec![format!("walk {}: {e}", dir.display())],
                ..Default::default()
            });
        }
    };

    let mut acc = WalkAcc::default();
    let mut subdirs = Vec::new();

    for entry in entries {
        if entry.is_reparse_point() && !follow_reparse_points {
            continue;
        }
        if entry.is_dir() {
            subdirs.push(entry.path);
        } else {
            acc.files_scanned += 1;
            acc.total_bytes = acc.total_bytes.saturating_add(entry.size);
            if entry.size >= min_size {
                acc.files.push(ScannedFile {
                    path: entry.path,
                    size: entry.size,
                });
            }
        }
    }

    let child_accs: Vec<WalkAcc> = subdirs
        .into_par_iter()
        .map(|sub| walk_dir_parallel(&sub, min_size, follow_reparse_points))
        .collect::<CleanerResult<Vec<_>>>()?;

    for child in child_accs {
        acc.files_scanned += child.files_scanned;
        acc.total_bytes = acc.total_bytes.saturating_add(child.total_bytes);
        acc.files.extend(child.files);
        acc.warnings.extend(child.warnings);
    }

    Ok(acc)
}

pub(crate) fn hash_file_partial(path: &Path, size: u64) -> CleanerResult<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());

    let mut buf = [0u8; PARTIAL_WINDOW_BYTES];
    read_exact_or_eof(&mut file, &mut buf, &mut hasher)?;

    if size > (PARTIAL_WINDOW_BYTES as u64) {
        let tail_offset = size.saturating_sub(PARTIAL_WINDOW_BYTES as u64);
        file.seek(SeekFrom::Start(tail_offset))?;
        read_exact_or_eof(&mut file, &mut buf, &mut hasher)?;
    }

    Ok(*hasher.finalize().as_bytes())
}

pub(crate) fn hash_file_full(path: &Path) -> CleanerResult<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; FULL_HASH_BUF_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

fn read_exact_or_eof(
    file: &mut File,
    buf: &mut [u8],
    hasher: &mut blake3::Hasher,
) -> std::io::Result<()> {
    let mut total = 0;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    hasher.update(&buf[..total]);
    Ok(())
}
