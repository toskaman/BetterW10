#![cfg(windows)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::{Component, Path, PathBuf};

use win_safe::{to_wide_null, OwnedFindHandle, OwnedHandle, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND, HANDLE, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, CreateHardLinkW, DeleteFileW, FindExInfoBasic, FindExSearchNameMatch,
    FindFirstFileExW, FindNextFileW, FileBasicInfo, GetFileAttributesW,
    GetFileInformationByHandle, MoveFileExW, RemoveDirectoryW, SetFileAttributesW,
    SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, FIND_FIRST_EX_LARGE_FETCH, INVALID_FILE_ATTRIBUTES,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, WIN32_FIND_DATAW,
};

use crate::error::{CleanerError, CleanerResult};

/// File entry returned by `FindFirstFileExW`.
#[derive(Debug, Clone)]
pub struct WinDirEntry {
    pub name: String,
    pub path: PathBuf,
    pub attributes: u32,
    pub size: u64,
}

impl WinDirEntry {
    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0
    }

    #[inline]
    pub fn is_reparse_point(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
    }

    #[inline]
    pub fn is_readonly(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_READONLY.0) != 0
    }
}

/// File identity and hardlink count queried from NTFS via `GetFileInformationByHandle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
    pub link_count: u32,
    pub size: u64,
    pub attributes: u32,
}

/// Lexically normalizes a path without resolving symlinks/reparse points and converts it to
/// an extended-length `\\?\` (or `\\?\UNC\`) UTF-16 NUL-terminated buffer.
pub fn to_extended_wide(path: &Path) -> Vec<u16> {
    let s = normalize_extended_string(path);
    to_wide_null(s)
}

/// Returns a display/Win32 extended string (`\\?\...`) with `.` and `..` collapsed lexically
/// and without following reparse points.
pub fn normalize_extended_string(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    if raw.starts_with(r"\\?\") {
        return trim_trailing_sep(&raw);
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };

    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Only pop normal path segments; never pop past root/prefix.
                if matches!(normalized.components().next_back(), Some(Component::Normal(_))) {
                    normalized.pop();
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }

    let cleaned = trim_trailing_sep(&normalized.to_string_lossy().replace('/', "\\"));
    if let Some(unc) = cleaned.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}")
    } else {
        format!(r"\\?\{cleaned}")
    }
}

fn trim_trailing_sep(s: &str) -> String {
    // Keep root backslashes like `C:\` or `\\?\C:\`, trim trailing `\` elsewhere.
    let bytes = s.as_bytes();
    if bytes.len() <= 3 && s.ends_with('\\') {
        return s.to_string();
    }
    if s.starts_with(r"\\?\") && s.len() <= 7 && s.ends_with(":\\") {
        return s.to_string();
    }
    let trimmed = s.trim_end_matches('\\');
    if trimmed.ends_with(':') {
        format!("{trimmed}\\")
    } else if trimmed.is_empty() {
        s.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Queries Win32 attributes without following reparse points (returns attributes of the link itself).
pub fn get_file_attributes(path: &Path) -> CleanerResult<u32> {
    let wide = to_extended_wide(path);
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path string.
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = std::io::Error::last_os_error();
        let code = err.raw_os_error().unwrap_or(0) as u32;
        if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0 {
            return Err(CleanerError::NotFound(path.to_path_buf()));
        }
        return Err(WinError::last_os("GetFileAttributesW").into());
    }
    Ok(attrs)
}

/// Clears `FILE_ATTRIBUTE_READONLY` on a file, directory, or reparse point.
/// For reparse points, operates on the reparse point handle itself (`FILE_FLAG_OPEN_REPARSE_POINT`)
/// so the link target's attributes are never altered.
pub fn clear_readonly_attribute(path: &Path, attrs: u32) -> CleanerResult<()> {
    if (attrs & FILE_ATTRIBUTE_READONLY.0) == 0 {
        return Ok(());
    }
    let new_attrs = attrs & !FILE_ATTRIBUTE_READONLY.0;
    let wide = to_extended_wide(path);

    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0 {
        let target_attrs = if new_attrs == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            FILE_FLAGS_AND_ATTRIBUTES(new_attrs)
        };
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 path and `path` is not a reparse point.
        unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), target_attrs) }
            .map_err(|e| WinError::from_windows("SetFileAttributesW", e))?;
        return Ok(());
    }

    // Reparse point: open the link itself and update FileBasicInfo without touching the target.
    // SAFETY: `wide` is valid UTF-16 NUL-terminated; `FILE_FLAG_OPEN_REPARSE_POINT` targets the link itself.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(reparse clear readonly)", e))?;
    // SAFETY: `raw` is a newly created valid Win32 handle.
    let owned = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(reparse clear readonly)")? };

    // SAFETY: `FILE_BASIC_INFO` is a plain C struct zero-initializable; 0 timestamps mean unchanged.
    let mut basic: FILE_BASIC_INFO = unsafe { zeroed() };
    basic.FileAttributes = if new_attrs == 0 {
        FILE_ATTRIBUTE_NORMAL.0
    } else {
        new_attrs
    };
    // SAFETY: `owned` is valid and `basic` has exact size `size_of::<FILE_BASIC_INFO>()`.
    unsafe {
        SetFileInformationByHandle(
            owned.raw(),
            FileBasicInfo,
            (&raw const basic).cast::<c_void>(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .map_err(|e| WinError::from_windows("SetFileInformationByHandle(FileBasicInfo)", e))?;

    Ok(())
}

/// Sets `FILE_ATTRIBUTE_READONLY` on an existing regular file.
pub fn set_readonly_attribute(path: &Path) -> CleanerResult<()> {
    let attrs = get_file_attributes(path)?;
    if (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
        return Ok(());
    }
    let wide = to_extended_wide(path);
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path.
    unsafe {
        SetFileAttributesW(
            PCWSTR(wide.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(attrs | FILE_ATTRIBUTE_READONLY.0),
        )
    }
    .map_err(|e| WinError::from_windows("SetFileAttributesW(readonly)", e))?;
    Ok(())
}

/// Enumerates immediate children of `dir` using `FindFirstFileExW` with
/// `FindExInfoBasic` and `FIND_FIRST_EX_LARGE_FETCH` over `\\?\` long paths.
pub fn find_dir_entries(dir: &Path) -> CleanerResult<Vec<WinDirEntry>> {
    let base = normalize_extended_string(dir);
    let pattern_str = if base.ends_with('\\') {
        format!("{base}*")
    } else {
        format!("{base}\\*")
    };
    let pattern = to_wide_null(pattern_str);

    // SAFETY: `WIN32_FIND_DATAW` is a plain C struct safe to zero-initialize.
    let mut find_data: WIN32_FIND_DATAW = unsafe { zeroed() };

    // SAFETY: `pattern` is valid UTF-16 NUL-terminated, `find_data` is properly sized & aligned.
    let first_res = unsafe {
        FindFirstFileExW(
            PCWSTR(pattern.as_ptr()),
            FindExInfoBasic,
            (&raw mut find_data).cast::<c_void>(),
            FindExSearchNameMatch,
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };

    let raw_handle = match first_res {
        Ok(h) => h,
        Err(e) => {
            if let Some(code) = WIN32_ERROR::from_error(&e) {
                if code == ERROR_FILE_NOT_FOUND || code == ERROR_NO_MORE_FILES {
                    return Ok(Vec::new());
                }
                if code == ERROR_PATH_NOT_FOUND {
                    return Err(CleanerError::NotFound(dir.to_path_buf()));
                }
            }
            return Err(WinError::from_windows("FindFirstFileExW", e).into());
        }
    };

    // SAFETY: `raw_handle` was just returned by `FindFirstFileExW`.
    let find_handle = unsafe { OwnedFindHandle::from_raw(raw_handle, "FindFirstFileExW")? };
    let mut entries = Vec::with_capacity(64);

    loop {
        let len = find_data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(find_data.cFileName.len());
        let name = String::from_utf16_lossy(&find_data.cFileName[..len]);
        if name != "." && name != ".." {
            let size = ((find_data.nFileSizeHigh as u64) << 32) | (find_data.nFileSizeLow as u64);
            entries.push(WinDirEntry {
                path: dir.join(&name),
                name,
                attributes: find_data.dwFileAttributes,
                size,
            });
        }

        // SAFETY: `find_handle` is valid and `find_data` is mutable & aligned.
        match unsafe { FindNextFileW(find_handle.raw(), &raw mut find_data) } {
            Ok(()) => {}
            Err(e) => {
                if WIN32_ERROR::from_error(&e) == Some(ERROR_NO_MORE_FILES) {
                    break;
                }
                return Err(WinError::from_windows("FindNextFileW", e).into());
            }
        }
    }

    Ok(entries)
}

/// Deletes a file or file-reparse-point (`DeleteFileW`) without following symlinks.
pub fn delete_file(path: &Path) -> CleanerResult<()> {
    let wide = to_extended_wide(path);
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path.
    unsafe { DeleteFileW(PCWSTR(wide.as_ptr())) }
        .map_err(|e| WinError::from_windows("DeleteFileW", e))?;
    Ok(())
}

/// Removes an empty directory or unlinks a directory reparse point/junction (`RemoveDirectoryW`).
pub fn remove_directory(path: &Path) -> CleanerResult<()> {
    let wide = to_extended_wide(path);
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path.
    unsafe { RemoveDirectoryW(PCWSTR(wide.as_ptr())) }
        .map_err(|e| WinError::from_windows("RemoveDirectoryW", e))?;
    Ok(())
}

/// Queries volume serial number, NTFS file index, and `nNumberOfLinks` via `GetFileInformationByHandle`.
pub fn get_file_identity(path: &Path) -> CleanerResult<FileIdentity> {
    let wide = to_extended_wide(path);
    // SAFETY: `wide` is valid UTF-16 NUL-terminated; access mask `0` queries metadata without locking data.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(identity)", e))?;
    // SAFETY: `raw` was returned by `CreateFileW`.
    let owned = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(identity)")? };

    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain C struct zero-initializable.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: `owned` is valid and `info` is properly aligned.
    unsafe { GetFileInformationByHandle(owned.raw(), &raw mut info) }
        .map_err(|e| WinError::from_windows("GetFileInformationByHandle", e))?;

    let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    Ok(FileIdentity {
        volume_serial: info.dwVolumeSerialNumber,
        file_index,
        link_count: info.nNumberOfLinks,
        size,
        attributes: info.dwFileAttributes,
    })
}

/// Creates an NTFS hardlink at `link_path` pointing to `existing_path`.
pub fn create_hard_link(link_path: &Path, existing_path: &Path) -> CleanerResult<()> {
    let link_wide = to_extended_wide(link_path);
    let existing_wide = to_extended_wide(existing_path);
    // SAFETY: Both buffers are valid NUL-terminated UTF-16 path strings.
    unsafe { CreateHardLinkW(PCWSTR(link_wide.as_ptr()), PCWSTR(existing_wide.as_ptr()), None) }
        .map_err(|e| WinError::from_windows("CreateHardLinkW", e))?;
    Ok(())
}

/// Renames `src` to `dst` with write-through without overwriting `dst`.
pub fn move_file_no_replace(src: &Path, dst: &Path) -> CleanerResult<()> {
    let src_wide = to_extended_wide(src);
    let dst_wide = to_extended_wide(dst);
    // SAFETY: Both buffers are valid NUL-terminated UTF-16 path strings.
    unsafe {
        MoveFileExW(
            PCWSTR(src_wide.as_ptr()),
            PCWSTR(dst_wide.as_ptr()),
            MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|e| WinError::from_windows("MoveFileExW(no_replace)", e))?;
    Ok(())
}

/// Atomically replaces `dst` with `src` on the same NTFS volume (`MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`).
pub fn move_file_replace(src: &Path, dst: &Path) -> CleanerResult<()> {
    let src_wide = to_extended_wide(src);
    let dst_wide = to_extended_wide(dst);
    // SAFETY: Both buffers are valid NUL-terminated UTF-16 path strings.
    unsafe {
        MoveFileExW(
            PCWSTR(src_wide.as_ptr()),
            PCWSTR(dst_wide.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|e| WinError::from_windows("MoveFileExW(replace)", e))?;
    Ok(())
}
