use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use win_safe::WinError;
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Ole::CF_UNICODETEXT;

use crate::{UiError, UiResult};

/// Maximum UTF-8 byte length stored per clipboard entry (64 KiB).
pub const MAX_CLIPBOARD_ENTRY_BYTES: usize = 64 * 1024;
const MAX_CLIPBOARD_UTF16_UNITS: usize = MAX_CLIPBOARD_ENTRY_BYTES / 2;
const DEFAULT_RING_CAPACITY: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardRing {
    capacity: usize,
    entries: VecDeque<String>,
    #[serde(skip)]
    dirty: bool,
    #[serde(skip)]
    last_saved: Option<Instant>,
}

impl ClipboardRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            entries: VecDeque::with_capacity(cap),
            dirty: false,
            last_saved: None,
        }
    }

    pub fn push(&mut self, text: impl Into<String>) -> bool {
        let raw = text.into();
        let cleaned = raw.replace('\0', "");
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            return false;
        }
        let normalized = truncate_utf8_bytes(trimmed, MAX_CLIPBOARD_ENTRY_BYTES).to_string();
        if normalized.is_empty() {
            return false;
        }

        if let Some(pos) = self.entries.iter().position(|e| e == &normalized) {
            self.entries.remove(pos);
        }
        while self.entries.len() >= self.capacity {
            self.entries.pop_back();
        }
        self.entries.push_front(normalized);
        self.dirty = true;
        true
    }

    pub fn clear(&mut self) {
        if !self.entries.is_empty() {
            self.entries.clear();
            self.dirty = true;
        }
    }

    pub fn filter(&self, query: &str, limit: usize) -> Vec<String> {
        if limit == 0 {
            return Vec::new();
        }
        if query.is_empty() {
            return self.entries.iter().take(limit).cloned().collect();
        }
        let needle = query.to_lowercase();
        self.entries
            .iter()
            .filter(|item| item.to_lowercase().contains(&needle))
            .take(limit)
            .cloned()
            .collect()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Loads a persisted clipboard ring from disk, enforcing capacity and 64 KiB item cap.
    pub fn load_from_path(path: &Path, capacity: usize) -> UiResult<Self> {
        if !path.exists() {
            return Ok(Self::new(capacity));
        }
        let raw = fs::read_to_string(path).map_err(|e| UiError::Io(e.to_string()))?;
        let disk: DiskClipboardRing = serde_json::from_str(&raw)?;
        let cap = capacity.max(disk.capacity.max(1)).min(1024);
        let mut ring = Self::new(cap);
        for item in disk.entries.into_iter().rev() {
            ring.push(item);
        }
        ring.dirty = false;
        ring.last_saved = Some(Instant::now());
        Ok(ring)
    }

    /// Atomically persists the clipboard ring to `path` via a sibling temp file + rename.
    pub fn save_to_path(&mut self, path: &Path) -> UiResult<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| UiError::Io(e.to_string()))?;
            }
        }
        let payload = DiskClipboardRing {
            version: 1,
            capacity: self.capacity,
            entries: self.entries.iter().cloned().collect(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)?;
        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("clipboard.json"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        fs::write(&tmp_path, &bytes).map_err(|e| UiError::Io(e.to_string()))?;
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(UiError::Io(err.to_string()));
        }
        self.dirty = false;
        self.last_saved = Some(Instant::now());
        Ok(())
    }

    /// Saves only if dirty and `min_interval` elapsed since the previous save.
    pub fn save_debounced(&mut self, path: &Path, min_interval: Duration) -> UiResult<bool> {
        if !self.dirty {
            return Ok(false);
        }
        if let Some(prev) = self.last_saved {
            if prev.elapsed() < min_interval {
                return Ok(false);
            }
        }
        self.save_to_path(path)?;
        Ok(true)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct DiskClipboardRing {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default = "default_cap")]
    capacity: usize,
    #[serde(default)]
    entries: Vec<String>,
}

fn default_version() -> u32 {
    1
}

fn default_cap() -> usize {
    DEFAULT_RING_CAPACITY
}

/// Returns `%LOCALAPPDATA%\win-turbo\clipboard.json` (or temp fallback if unset).
pub fn default_clipboard_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("win-turbo").join("clipboard.json")
}

/// Formats a single-line UI preview for a clipboard entry.
pub fn single_line_preview(entry: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(max_chars.min(entry.len()));
    let mut count = 0usize;
    let mut prev_space = false;
    for ch in entry.chars() {
        let mapped = if ch == '\r' || ch == '\n' || ch == '\t' {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if prev_space || out.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if count >= max_chars {
            out.push('…');
            break;
        }
        out.push(mapped);
        count += 1;
    }
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(crate) fn read_clipboard_unicode(owner: HWND) -> Option<String> {
    // SAFETY: Opens clipboard temporarily and always pairs with `CloseClipboard`.
    if unsafe { OpenClipboard(owner) }.is_err() {
        return None;
    }

    let result = (|| -> Option<String> {
        // SAFETY: `CF_UNICODETEXT` is a standard Win32 clipboard format.
        let handle = unsafe { GetClipboardData(u32::from(CF_UNICODETEXT.0)) }.ok()?;
        let hglobal = HGLOBAL(handle.0);
        // SAFETY: Locks global UTF-16 NUL-terminated clipboard buffer.
        let ptr = unsafe { GlobalLock(hglobal) }.cast::<u16>();
        if ptr.is_null() {
            return None;
        }

        let mut len = 0usize;
        while len < MAX_CLIPBOARD_UTF16_UNITS {
            // SAFETY: Clipboard `CF_UNICODETEXT` buffer is NUL-terminated and bounded by cap.
            let ch = unsafe { *ptr.add(len) };
            if ch == 0 {
                break;
            }
            len += 1;
        }
        // SAFETY: `ptr` points to at least `len` valid `u16` units while `GlobalLock` is held.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        let text = String::from_utf16_lossy(slice);
        // SAFETY: Unlocks `hglobal` before closing clipboard.
        let _ = unsafe { GlobalUnlock(hglobal) };
        Some(text)
    })();

    // SAFETY: Paired 1:1 with successful `OpenClipboard`.
    let _ = unsafe { CloseClipboard() };
    result
}

/// Writes UTF-8 text as `CF_UNICODETEXT` onto the Windows clipboard.
pub fn write_clipboard_unicode(owner: HWND, text: &str) -> UiResult<()> {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len().saturating_mul(std::mem::size_of::<u16>());

    // SAFETY: `GlobalAlloc(GMEM_MOVEABLE, ...)` allocates moveable memory required by `SetClipboardData`.
    let hglobal = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) }
        .map_err(|e| WinError::from_windows("GlobalAlloc", e))?;

    // SAFETY: `hglobal` is freshly allocated with `byte_len` bytes.
    let ptr = unsafe { GlobalLock(hglobal) }.cast::<u16>();
    if ptr.is_null() {
        // SAFETY: `SetClipboardData` was not called, so we still own `hglobal`.
        let _ = unsafe { GlobalFree(hglobal) };
        return Err(WinError::last_os("GlobalLock").into());
    }

    // SAFETY: `ptr` has capacity for `wide.len()` `u16` elements and does not overlap `wide`.
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        let _ = GlobalUnlock(hglobal);
    }

    // SAFETY: Opens clipboard for exclusive write; always closed before returning.
    if let Err(err) = unsafe { OpenClipboard(owner) } {
        // SAFETY: `SetClipboardData` was not called, so caller retains ownership of `hglobal`.
        let _ = unsafe { GlobalFree(hglobal) };
        return Err(WinError::from_windows("OpenClipboard", err).into());
    }

    let write_res = (|| -> UiResult<()> {
        // SAFETY: Clipboard is open and owned by this process.
        unsafe { EmptyClipboard() }.map_err(|e| WinError::from_windows("EmptyClipboard", e))?;
        // SAFETY: `hglobal` contains NUL-terminated UTF-16; on `Ok`, OS assumes ownership.
        unsafe { SetClipboardData(u32::from(CF_UNICODETEXT.0), HANDLE(hglobal.0)) }
            .map_err(|e| WinError::from_windows("SetClipboardData", e))?;
        Ok(())
    })();

    // SAFETY: Paired 1:1 with successful `OpenClipboard`.
    let _ = unsafe { CloseClipboard() };

    if write_res.is_err() {
        // SAFETY: `SetClipboardData` failed, so OS did not assume ownership of `hglobal`.
        let _ = unsafe { GlobalFree(hglobal) };
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_ring_caps_entries_at_64kib_utf8_boundary() {
        let mut ring = ClipboardRing::new(8);
        let huge = "€".repeat(30_000); // 90,000 bytes (> 64 KiB)
        assert!(ring.push(huge));
        let stored = ring.filter("", 1).pop().expect("stored entry");
        assert!(stored.len() <= MAX_CLIPBOARD_ENTRY_BYTES);
        assert!(stored.len() >= MAX_CLIPBOARD_ENTRY_BYTES - 3);
        assert!(std::str::from_utf8(stored.as_bytes()).is_ok());
    }

    #[test]
    fn clipboard_ring_save_and_load_roundtrip() {
        let unique = format!(
            "win-ui-daemon-clip-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        let path = dir.join("clipboard.json");

        let mut ring = ClipboardRing::new(16);
        assert!(ring.push("first entry"));
        assert!(ring.push("second\nentry"));
        assert!(ring.is_dirty());
        ring.save_to_path(&path).expect("save clipboard.json");
        assert!(!ring.is_dirty());

        let loaded = ClipboardRing::load_from_path(&path, 16).expect("load clipboard.json");
        assert_eq!(loaded.filter("", 10), vec!["second\nentry", "first entry"]);
        assert!(!loaded.is_dirty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_debounce_respects_interval() {
        let unique = format!("win-ui-daemon-debounce-{}", std::process::id());
        let dir = std::env::temp_dir().join(unique);
        let path = dir.join("clipboard.json");

        let mut ring = ClipboardRing::new(8);
        ring.push("alpha");
        assert!(ring
            .save_debounced(&path, Duration::from_secs(60))
            .expect("initial save"));
        ring.push("beta");
        assert!(!ring
            .save_debounced(&path, Duration::from_secs(60))
            .expect("debounced skip"));
        assert!(ring
            .save_debounced(&path, Duration::ZERO)
            .expect("zero interval flushes"));

        let _ = fs::remove_dir_all(&dir);
    }
}
