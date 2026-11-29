#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
};

use crate::error::{CleanerError, CleanerResult};
use crate::win_fs::{
    clear_readonly_attribute, delete_file, find_dir_entries, get_file_attributes, remove_directory,
    WinDirEntry,
};

/// Options controlling parallel Win32 removal.
#[derive(Debug, Clone, Copy)]
pub struct RemoveOptions {
    /// Clear `FILE_ATTRIBUTE_READONLY` and ignore non-existent paths.
    pub force: bool,
    /// Traverse and count without modifying or deleting anything on disk.
    pub dry_run: bool,
    /// Unlink symlinks/junctions themselves (never recurse into targets).
    /// When `false`, reparse points are skipped entirely.
    pub unlink_reparse_points: bool,
}

impl Default for RemoveOptions {
    fn default() -> Self {
        Self {
            force: false,
            dry_run: false,
            unlink_reparse_points: true,
        }
    }
}

/// Summary report for `fast_remove_dir_all` / `fast_remove_paths`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoveReport {
    pub paths: Vec<PathBuf>,
    pub dry_run: bool,
    pub force: bool,
    pub files_deleted: u64,
    pub dirs_deleted: u64,
    pub reparse_points_unlinked: u64,
    pub reparse_points_skipped: u64,
    pub bytes_removed: u64,
    pub elapsed_ms: f64,
}

#[derive(Default)]
struct AtomicCounters {
    files_deleted: AtomicU64,
    dirs_deleted: AtomicU64,
    reparse_points_unlinked: AtomicU64,
    reparse_points_skipped: AtomicU64,
    bytes_removed: AtomicU64,
}

impl AtomicCounters {
    fn snapshot(&self, paths: Vec<PathBuf>, options: &RemoveOptions, elapsed_ms: f64) -> RemoveReport {
        RemoveReport {
            paths,
            dry_run: options.dry_run,
            force: options.force,
            files_deleted: self.files_deleted.load(Ordering::Relaxed),
            dirs_deleted: self.dirs_deleted.load(Ordering::Relaxed),
            reparse_points_unlinked: self.reparse_points_unlinked.load(Ordering::Relaxed),
            reparse_points_skipped: self.reparse_points_skipped.load(Ordering::Relaxed),
            bytes_removed: self.bytes_removed.load(Ordering::Relaxed),
            elapsed_ms,
        }
    }
}

/// Ultra-fast parallel Win32 recursive removal using `FindFirstFileExW` (`FindExInfoBasic` +
/// `FIND_FIRST_EX_LARGE_FETCH`) with `\\?\` long paths and strict reparse-point isolation.
pub fn fast_remove_dir_all(path: &Path, options: &RemoveOptions) -> CleanerResult<RemoveReport> {
    let start = Instant::now();
    let counters = AtomicCounters::default();
    remove_single_root(path, options, &counters)?;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok(counters.snapshot(vec![path.to_path_buf()], options, elapsed_ms))
}

/// Removes multiple paths in parallel via rayon.
pub fn fast_remove_paths(paths: &[PathBuf], options: &RemoveOptions) -> CleanerResult<RemoveReport> {
    if paths.is_empty() {
        return Err(CleanerError::InvalidInput("no paths provided".to_string()));
    }
    let start = Instant::now();
    let counters = AtomicCounters::default();
    paths
        .par_iter()
        .try_for_each(|p| remove_single_root(p, options, &counters))?;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok(counters.snapshot(paths.to_vec(), options, elapsed_ms))
}

fn remove_single_root(
    path: &Path,
    options: &RemoveOptions,
    counters: &AtomicCounters,
) -> CleanerResult<()> {
    let attrs = match get_file_attributes(path) {
        Ok(a) => a,
        Err(CleanerError::NotFound(_)) if options.force => return Ok(()),
        Err(e) => return Err(e),
    };

    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
    let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;

    if is_reparse {
        return handle_reparse_point(path, attrs, is_dir, options, counters);
    }

    if !is_dir {
        let meta_size = std::fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0);
        if !options.dry_run {
            if options.force && (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
                clear_readonly_attribute(path, attrs)?;
            }
            delete_file(path)?;
        }
        counters.files_deleted.fetch_add(1, Ordering::Relaxed);
        counters.bytes_removed.fetch_add(meta_size, Ordering::Relaxed);
        return Ok(());
    }

    process_real_dir(path, attrs, options, counters)
}

fn process_real_dir(
    dir: &Path,
    dir_attrs: u32,
    options: &RemoveOptions,
    counters: &AtomicCounters,
) -> CleanerResult<()> {
    let entries = match find_dir_entries(dir) {
        Ok(e) => e,
        Err(CleanerError::NotFound(_)) if options.force => return Ok(()),
        Err(e) => return Err(e),
    };

    let mut files: Vec<WinDirEntry> = Vec::new();
    let mut dir_reparse: Vec<WinDirEntry> = Vec::new();
    let mut subdirs: Vec<WinDirEntry> = Vec::new();

    for entry in entries {
        if entry.is_reparse_point() {
            if entry.is_dir() {
                dir_reparse.push(entry);
            } else {
                files.push(entry);
            }
        } else if entry.is_dir() {
            subdirs.push(entry);
        } else {
            files.push(entry);
        }
    }

    let (leaf_res, sub_res) = rayon::join(
        || -> CleanerResult<()> {
            files.par_iter().try_for_each(|entry| {
                if entry.is_reparse_point() {
                    return handle_reparse_point(
                        &entry.path,
                        entry.attributes,
                        false,
                        options,
                        counters,
                    );
                }
                if !options.dry_run {
                    if options.force && entry.is_readonly() {
                        clear_readonly_attribute(&entry.path, entry.attributes)?;
                    }
                    delete_file(&entry.path)?;
                }
                counters.files_deleted.fetch_add(1, Ordering::Relaxed);
                counters.bytes_removed.fetch_add(entry.size, Ordering::Relaxed);
                Ok(())
            })?;

            dir_reparse.par_iter().try_for_each(|entry| {
                // CRITICAL SAFETY: Never recurse into directory reparse points (junctions / symlinks).
                handle_reparse_point(&entry.path, entry.attributes, true, options, counters)
            })?;

            Ok(())
        },
        || -> CleanerResult<()> {
            subdirs.par_iter().try_for_each(|sub| {
                process_real_dir(&sub.path, sub.attributes, options, counters)
            })
        },
    );

    leaf_res?;
    sub_res?;

    // Drop entry lists before removing directory itself.
    drop(files);
    drop(dir_reparse);
    drop(subdirs);

    if !options.dry_run {
        if options.force && (dir_attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
            clear_readonly_attribute(dir, dir_attrs)?;
        }
        remove_directory(dir)?;
    }
    counters.dirs_deleted.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn handle_reparse_point(
    path: &Path,
    attrs: u32,
    is_dir: bool,
    options: &RemoveOptions,
    counters: &AtomicCounters,
) -> CleanerResult<()> {
    if !options.unlink_reparse_points {
        counters
            .reparse_points_skipped
            .fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }

    if !options.dry_run {
        if options.force && (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
            clear_readonly_attribute(path, attrs)?;
        }
        if is_dir {
            remove_directory(path)?;
        } else {
            delete_file(path)?;
        }
    }
    counters
        .reparse_points_unlinked
        .fetch_add(1, Ordering::Relaxed);
    Ok(())
}
