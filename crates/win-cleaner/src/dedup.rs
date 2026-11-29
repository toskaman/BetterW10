#![cfg(windows)]

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;

use crate::dupes::{find_duplicates, hash_file_full, DupOptions};
use crate::error::{CleanerError, CleanerResult};
use crate::win_fs::{
    clear_readonly_attribute, create_hard_link, delete_file, get_file_identity,
    move_file_no_replace, move_file_replace, set_readonly_attribute,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Options controlling NTFS hardlink deduplication.
#[derive(Debug, Clone)]
pub struct DedupOptions {
    /// When `false` (default), performs a dry-run without modifying files.
    pub apply: bool,
    /// Minimum file size in bytes (default: 1).
    pub min_size: u64,
    /// Optional path to write the JSON reversibility manifest when `apply == true`.
    pub manifest_path: Option<PathBuf>,
}

impl Default for DedupOptions {
    fn default() -> Self {
        Self {
            apply: false,
            min_size: 1,
            manifest_path: None,
        }
    }
}

/// Traceable record for one deduplicated file replacement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupEntry {
    pub canonical_path: PathBuf,
    pub deduped_path: PathBuf,
    pub size_bytes: u64,
    pub blake3: String,
    pub volume_serial: u32,
    pub canonical_file_id: u64,
    pub canonical_links_before: u32,
    pub canonical_links_after: u32,
    pub was_readonly: bool,
    pub restored: bool,
}

/// Persisted JSON manifest allowing reversible hardlink restoration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupManifest {
    pub version: u32,
    pub root: PathBuf,
    pub total_bytes_reclaimed: u64,
    pub entries: Vec<DedupEntry>,
}

/// Report returned by `dedup_hardlink`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupReport {
    pub root: PathBuf,
    pub applied: bool,
    pub manifest_path: Option<PathBuf>,
    pub groups_processed: u64,
    pub files_linked: u64,
    pub bytes_reclaimed: u64,
    pub skipped_cross_volume: u64,
    pub warnings: Vec<String>,
    pub entries: Vec<DedupEntry>,
    pub elapsed_ms: f64,
}

/// Report returned by `restore_manifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub manifest_path: PathBuf,
    pub dry_run: bool,
    pub files_restored: u64,
    pub bytes_restored: u64,
    pub skipped_entries: u64,
    pub warnings: Vec<String>,
    pub elapsed_ms: f64,
}

/// Replaces identical duplicate files on the same NTFS volume with hardlinks (`CreateHardLinkW`)
/// using an atomic temp-swap so a crash never loses data, and optionally writes a JSON manifest.
pub fn dedup_hardlink(root: &Path, options: &DedupOptions) -> CleanerResult<DedupReport> {
    let start = Instant::now();
    let dup_report = find_duplicates(
        root,
        &DupOptions {
            min_size: options.min_size,
            include_empty: false,
            follow_reparse_points: false,
        },
    )?;

    let mut warnings = dup_report.warnings;
    let mut entries: Vec<DedupEntry> = Vec::new();
    let mut groups_processed: u64 = 0;
    let mut files_linked: u64 = 0;
    let mut bytes_reclaimed: u64 = 0;
    let mut skipped_cross_volume: u64 = 0;

    for group in dup_report.duplicate_groups {
        groups_processed += 1;

        // Partition by NTFS volume serial number since hardlinks cannot cross volumes.
        let mut by_vol: FxHashMap<u32, Vec<_>> = FxHashMap::default();
        for f in group.files {
            by_vol.entry(f.volume_serial).or_default().push(f);
        }

        if by_vol.len() > 1 {
            // Multiple volumes present in this group; count how many have only 1 file on their volume.
            for files_on_vol in by_vol.values() {
                if files_on_vol.len() == 1 {
                    skipped_cross_volume += 1;
                }
            }
        }

        for (volume_serial, mut files_on_vol) in by_vol {
            if files_on_vol.len() < 2 {
                continue;
            }
            // Prefer keeping an entry that already has higher link count, then lexicographically first.
            files_on_vol.sort_by(|a, b| {
                b.link_count
                    .cmp(&a.link_count)
                    .then_with(|| a.path.cmp(&b.path))
            });

            let canonical = files_on_vol.remove(0);
            let mut canonical_links_now = canonical.link_count;

            for dup in files_on_vol {
                if dup.file_index == canonical.file_index {
                    continue;
                }

                if !options.apply {
                    canonical_links_now += 1;
                    files_linked += 1;
                    bytes_reclaimed = bytes_reclaimed.saturating_add(group.size_bytes);
                    entries.push(DedupEntry {
                        canonical_path: canonical.path.clone(),
                        deduped_path: dup.path,
                        size_bytes: group.size_bytes,
                        blake3: group.blake3.clone(),
                        volume_serial,
                        canonical_file_id: canonical.file_index,
                        canonical_links_before: canonical.link_count,
                        canonical_links_after: canonical_links_now,
                        was_readonly: false,
                        restored: false,
                    });
                    continue;
                }

                match apply_single_hardlink(
                    &canonical.path,
                    &dup.path,
                    group.size_bytes,
                    &group.blake3,
                    volume_serial,
                    canonical.file_index,
                ) {
                    Ok(entry) => {
                        files_linked += 1;
                        bytes_reclaimed = bytes_reclaimed.saturating_add(group.size_bytes);
                        entries.push(entry);
                    }
                    Err(e) => {
                        warnings.push(format!(
                            "failed linking {} -> {}: {e}",
                            dup.path.display(),
                            canonical.path.display()
                        ));
                    }
                }
            }
        }
    }

    let written_manifest = if options.apply {
        if let Some(manifest_path) = &options.manifest_path {
            let manifest = DedupManifest {
                version: 1,
                root: root.to_path_buf(),
                total_bytes_reclaimed: bytes_reclaimed,
                entries: entries.clone(),
            };
            write_json_atomic(manifest_path, &manifest)?;
            Some(manifest_path.clone())
        } else {
            None
        }
    } else {
        options.manifest_path.clone()
    };

    Ok(DedupReport {
        root: root.to_path_buf(),
        applied: options.apply,
        manifest_path: written_manifest,
        groups_processed,
        files_linked,
        bytes_reclaimed,
        skipped_cross_volume,
        warnings,
        entries,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    })
}

fn apply_single_hardlink(
    canonical: &Path,
    duplicate: &Path,
    expected_size: u64,
    expected_blake3: &str,
    expected_vol: u32,
    expected_canonical_id: u64,
) -> CleanerResult<DedupEntry> {
    // Re-verify identity & hashes immediately before swap to defend against concurrent modifications.
    let id_c_before = get_file_identity(canonical)?;
    let id_d_before = get_file_identity(duplicate)?;

    if id_c_before.volume_serial != expected_vol || id_d_before.volume_serial != expected_vol {
        return Err(CleanerError::CrossVolume {
            src: canonical.to_path_buf(),
            dst: duplicate.to_path_buf(),
        });
    }
    if id_c_before.file_index != expected_canonical_id {
        return Err(CleanerError::Integrity {
            path: canonical.to_path_buf(),
            reason: "canonical file identity changed before link".to_string(),
        });
    }
    if id_c_before.size != expected_size || id_d_before.size != expected_size {
        return Err(CleanerError::Integrity {
            path: duplicate.to_path_buf(),
            reason: "file size changed before link".to_string(),
        });
    }

    let c_hash = blake3::Hash::from(hash_file_full(canonical)?).to_hex().to_string();
    let d_hash = blake3::Hash::from(hash_file_full(duplicate)?).to_hex().to_string();
    if c_hash != expected_blake3 || d_hash != expected_blake3 {
        return Err(CleanerError::Integrity {
            path: duplicate.to_path_buf(),
            reason: "BLAKE3 content mismatch before link".to_string(),
        });
    }

    let was_readonly = (id_d_before.attributes & FILE_ATTRIBUTE_READONLY.0) != 0;
    if was_readonly {
        clear_readonly_attribute(duplicate, id_d_before.attributes)?;
    }

    let tmp_link = make_temp_sibling(duplicate, "wclink")?;
    let tmp_bak = make_temp_sibling(duplicate, "wcbak")?;

    // 1. Create staging hardlink pointing to canonical file.
    if let Err(e) = create_hard_link(&tmp_link, canonical) {
        if was_readonly {
            let _ = set_readonly_attribute(duplicate);
        }
        return Err(e);
    }

    // 2. Move original duplicate aside to backup path (never overwrites existing).
    if let Err(e) = move_file_no_replace(duplicate, &tmp_bak) {
        let _ = delete_file(&tmp_link);
        if was_readonly {
            let _ = set_readonly_attribute(duplicate);
        }
        return Err(e);
    }

    // 3. Atomically swap staging hardlink into duplicate's path.
    if let Err(e) = move_file_replace(&tmp_link, duplicate) {
        let _ = move_file_no_replace(&tmp_bak, duplicate);
        let _ = delete_file(&tmp_link);
        if was_readonly {
            let _ = set_readonly_attribute(duplicate);
        }
        return Err(e);
    }

    // 4. Verify NTFS link count and shared file index before removing backup.
    let id_d_after = match get_file_identity(duplicate) {
        Ok(id) => id,
        Err(e) => {
            let _ = move_file_replace(&tmp_bak, duplicate);
            return Err(e);
        }
    };

    if id_d_after.file_index != id_c_before.file_index || id_d_after.link_count < 2 {
        let _ = move_file_replace(&tmp_bak, duplicate);
        return Err(CleanerError::Integrity {
            path: duplicate.to_path_buf(),
            reason: format!(
                "post-link verification failed (file_index={}, links={})",
                id_d_after.file_index, id_d_after.link_count
            ),
        });
    }

    // Safe to remove backup now that hardlink is live and verified.
    delete_file(&tmp_bak)?;

    Ok(DedupEntry {
        canonical_path: canonical.to_path_buf(),
        deduped_path: duplicate.to_path_buf(),
        size_bytes: expected_size,
        blake3: expected_blake3.to_string(),
        volume_serial: expected_vol,
        canonical_file_id: id_c_before.file_index,
        canonical_links_before: id_c_before.link_count,
        canonical_links_after: id_d_after.link_count,
        was_readonly,
        restored: false,
    })
}

/// Restores deduplicated hardlinks recorded in `manifest_path` back into independent
/// NTFS files with their own MFT file records (`nNumberOfLinks == 1`).
pub fn restore_manifest(manifest_path: &Path, dry_run: bool) -> CleanerResult<RestoreReport> {
    let start = Instant::now();
    let raw = std::fs::read_to_string(manifest_path)?;
    let mut manifest: DedupManifest = serde_json::from_str(&raw)?;

    let mut files_restored: u64 = 0;
    let mut bytes_restored: u64 = 0;
    let mut skipped_entries: u64 = 0;
    let mut warnings: Vec<String> = Vec::new();

    for entry in &mut manifest.entries {
        if entry.restored {
            skipped_entries += 1;
            continue;
        }

        let id_dup = match get_file_identity(&entry.deduped_path) {
            Ok(id) => id,
            Err(e) => {
                skipped_entries += 1;
                warnings.push(format!("missing {}: {e}", entry.deduped_path.display()));
                continue;
            }
        };

        if id_dup.file_index != entry.canonical_file_id || id_dup.link_count < 2 {
            skipped_entries += 1;
            warnings.push(format!(
                "skip {}: not currently linked to canonical file_id {}",
                entry.deduped_path.display(),
                entry.canonical_file_id
            ));
            continue;
        }

        if dry_run {
            files_restored += 1;
            bytes_restored = bytes_restored.saturating_add(entry.size_bytes);
            continue;
        }

        match break_hardlink_atomic(entry) {
            Ok(()) => {
                entry.restored = true;
                files_restored += 1;
                bytes_restored = bytes_restored.saturating_add(entry.size_bytes);
            }
            Err(e) => {
                skipped_entries += 1;
                warnings.push(format!(
                    "restore failed {}: {e}",
                    entry.deduped_path.display()
                ));
            }
        }
    }

    if !dry_run {
        write_json_atomic(manifest_path, &manifest)?;
    }

    Ok(RestoreReport {
        manifest_path: manifest_path.to_path_buf(),
        dry_run,
        files_restored,
        bytes_restored,
        skipped_entries,
        warnings,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    })
}

fn break_hardlink_atomic(entry: &DedupEntry) -> CleanerResult<()> {
    let tmp_restore = make_temp_sibling(&entry.deduped_path, "wcrestore")?;

    let copy_res = (|| -> CleanerResult<()> {
        let mut src = File::open(&entry.deduped_path)?;
        let mut dst = File::create(&tmp_restore)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 128 * 1024];
        let mut written: u64 = 0;

        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
            written += n as u64;
        }
        dst.sync_all()?;

        let digest = hasher.finalize().to_hex().to_string();
        if written != entry.size_bytes || digest != entry.blake3 {
            return Err(CleanerError::Integrity {
                path: entry.deduped_path.clone(),
                reason: "content hash/size mismatch during restore".to_string(),
            });
        }
        Ok(())
    })();

    if let Err(e) = copy_res {
        let _ = delete_file(&tmp_restore);
        return Err(e);
    }

    // Clear readonly if set on the shared MFT record before replacing the directory entry.
    let id_before = get_file_identity(&entry.deduped_path)?;
    let shared_was_ro = (id_before.attributes & FILE_ATTRIBUTE_READONLY.0) != 0;
    if shared_was_ro {
        clear_readonly_attribute(&entry.deduped_path, id_before.attributes)?;
    }

    if let Err(e) = move_file_replace(&tmp_restore, &entry.deduped_path) {
        let _ = delete_file(&tmp_restore);
        return Err(e);
    }

    if entry.was_readonly {
        set_readonly_attribute(&entry.deduped_path)?;
    }

    let id_after = get_file_identity(&entry.deduped_path)?;
    if id_after.file_index == entry.canonical_file_id || id_after.link_count != 1 {
        return Err(CleanerError::Integrity {
            path: entry.deduped_path.clone(),
            reason: format!(
                "restore post-check failed (file_index={}, links={})",
                id_after.file_index, id_after.link_count
            ),
        });
    }

    Ok(())
}

fn make_temp_sibling(target: &Path, tag: &str) -> CleanerResult<PathBuf> {
    let parent = target.parent().ok_or_else(|| {
        CleanerError::InvalidInput(format!("path has no parent directory: {}", target.display()))
    })?;
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    Ok(parent.join(format!(".{name}.{tag}_{pid}_{seq}.tmp")))
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> CleanerResult<()> {
    let tmp = make_temp_sibling(path, "wcjson")?;
    let json = serde_json::to_string_pretty(value)?;
    {
        let mut f = File::create(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    if let Err(e) = move_file_replace(&tmp, path) {
        let _ = delete_file(&tmp);
        return Err(e);
    }
    Ok(())
}
