#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::to_wide_null;
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};

#[derive(Debug, Error)]
pub enum CacheMgrError {
    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type CacheMgrResult<T> = Result<T, CacheMgrError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheFileEntry {
    pub path: String,
    pub kind: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheAuditReport {
    pub explorer_dir: Option<String>,
    pub icon_cache_count: usize,
    pub icon_cache_bytes: u64,
    pub thumb_cache_count: usize,
    pub thumb_cache_bytes: u64,
    pub font_cache_count: usize,
    pub font_cache_bytes: u64,
    pub total_bytes: u64,
    pub files: Vec<CacheFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheRebuildReport {
    pub dry_run: bool,
    pub deleted_count: usize,
    pub scheduled_reboot_count: usize,
    pub reclaimed_bytes: u64,
    pub shell_notified: bool,
    pub errors: Vec<String>,
}

fn explorer_cache_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|p| p.join("Microsoft").join("Windows").join("Explorer"))
}

fn font_cache_dir() -> Option<PathBuf> {
    std::env::var_os("WINDIR").map(PathBuf::from).map(|p| {
        p.join("ServiceProfiles")
            .join("LocalService")
            .join("AppData")
            .join("Local")
            .join("FontCache")
    })
}

pub fn classify_cache_file(file_name: &str) -> Option<&'static str> {
    let lower = file_name.to_ascii_lowercase();
    if lower.starts_with("iconcache_") && lower.ends_with(".db") {
        Some("icon")
    } else if lower.starts_with("thumbcache_") && lower.ends_with(".db") {
        Some("thumb")
    } else if lower.ends_with(".dat") && lower.contains("fntcache") {
        Some("font")
    } else {
        None
    }
}

pub fn audit_caches_in_dirs(
    explorer_dir: Option<&Path>,
    font_dir: Option<&Path>,
) -> CacheAuditReport {
    let mut files = Vec::new();
    let mut icon_count = 0usize;
    let mut icon_bytes = 0u64;
    let mut thumb_count = 0usize;
    let mut thumb_bytes = 0u64;
    let mut font_count = 0usize;
    let mut font_bytes = 0u64;

    for dir_opt in [explorer_dir, font_dir] {
        let Some(dir) = dir_opt else {
            continue;
        };
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(kind) = classify_cache_file(&name) else {
                continue;
            };
            let bytes = meta.len();
            match kind {
                "icon" => {
                    icon_count += 1;
                    icon_bytes = icon_bytes.saturating_add(bytes);
                }
                "thumb" => {
                    thumb_count += 1;
                    thumb_bytes = thumb_bytes.saturating_add(bytes);
                }
                "font" => {
                    font_count += 1;
                    font_bytes = font_bytes.saturating_add(bytes);
                }
                _ => {}
            }
            files.push(CacheFileEntry {
                path: entry.path().display().to_string(),
                kind: kind.to_string(),
                bytes,
            });
        }
    }

    let total_bytes = icon_bytes
        .saturating_add(thumb_bytes)
        .saturating_add(font_bytes);

    CacheAuditReport {
        explorer_dir: explorer_dir.map(|p| p.display().to_string()),
        icon_cache_count: icon_count,
        icon_cache_bytes: icon_bytes,
        thumb_cache_count: thumb_count,
        thumb_cache_bytes: thumb_bytes,
        font_cache_count: font_count,
        font_cache_bytes: font_bytes,
        total_bytes,
        files,
    }
}

pub fn audit_caches() -> CacheAuditReport {
    let exp = explorer_cache_dir();
    let fnt = font_cache_dir();
    audit_caches_in_dirs(exp.as_deref(), fnt.as_deref())
}

pub fn notify_shell_assoc_changed() {
    // SAFETY: `SHChangeNotify` with `SHCNE_ASSOCCHANGED | SHCNF_IDLIST` and null pointers is valid Win32.
    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
    }
}

pub fn rebuild_caches(
    include_icons: bool,
    include_thumbs: bool,
    include_fonts: bool,
    dry_run: bool,
) -> CacheRebuildReport {
    let report = audit_caches();
    let mut deleted_count = 0usize;
    let mut scheduled_reboot_count = 0usize;
    let mut reclaimed_bytes = 0u64;
    let mut errors = Vec::new();

    for entry in &report.files {
        let selected = match entry.kind.as_str() {
            "icon" => include_icons,
            "thumb" => include_thumbs,
            "font" => include_fonts,
            _ => false,
        };
        if !selected {
            continue;
        }
        if dry_run {
            deleted_count += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(entry.bytes);
            continue;
        }

        let p = Path::new(&entry.path);
        match fs::remove_file(p) {
            Ok(()) => {
                deleted_count += 1;
                reclaimed_bytes = reclaimed_bytes.saturating_add(entry.bytes);
            }
            Err(err) => {
                let wide = to_wide_null(p);
                // SAFETY: `wide` is NUL-terminated; `MOVEFILE_DELAY_UNTIL_REBOOT` with NULL dst schedules safe delete.
                let scheduled = unsafe {
                    MoveFileExW(
                        PCWSTR(wide.as_ptr()),
                        PCWSTR::null(),
                        MOVEFILE_DELAY_UNTIL_REBOOT,
                    )
                };
                if scheduled.is_ok() {
                    scheduled_reboot_count += 1;
                } else {
                    errors.push(format!("{}: {err}", entry.path));
                }
            }
        }
    }

    let mut shell_notified = false;
    if !dry_run && (include_icons || include_thumbs) {
        notify_shell_assoc_changed();
        shell_notified = true;
    }

    CacheRebuildReport {
        dry_run,
        deleted_count,
        scheduled_reboot_count,
        reclaimed_bytes,
        shell_notified,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_only_known_windows_cache_files() {
        assert_eq!(classify_cache_file("iconcache_256.db"), Some("icon"));
        assert_eq!(classify_cache_file("ThumbCache_1024.db"), Some("thumb"));
        assert_eq!(classify_cache_file("FNTCACHE.DAT"), Some("font"));
        assert_eq!(classify_cache_file("important.docx"), None);
    }

    #[test]
    fn audit_scans_synthetic_cache_dir_safely() {
        let dir = std::env::temp_dir().join("win-cache-mgr-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("iconcache_32.db"), b"12345").expect("write icon");
        fs::write(dir.join("thumbcache_96.db"), b"1234567890").expect("write thumb");
        fs::write(dir.join("other.txt"), b"skip").expect("write other");

        let rep = audit_caches_in_dirs(Some(&dir), None);
        assert_eq!(rep.icon_cache_count, 1);
        assert_eq!(rep.icon_cache_bytes, 5);
        assert_eq!(rep.thumb_cache_count, 1);
        assert_eq!(rep.thumb_cache_bytes, 10);
        assert_eq!(rep.total_bytes, 15);

        let _ = fs::remove_dir_all(&dir);
    }
}
