#![cfg(windows)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use win_safe::{to_wide_null, OwnedFindHandle, OwnedHandle, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_GEN_FAILURE, ERROR_INVALID_FUNCTION,
    ERROR_INVALID_PARAMETER, ERROR_IO_DEVICE, ERROR_NOT_SUPPORTED, ERROR_NO_MORE_FILES,
    ERROR_PATH_NOT_FOUND, HANDLE, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, CreateHardLinkW, DeleteFileW, FindExInfoBasic, FindExSearchNameMatch,
    FindFirstFileExW, FindNextFileW, FileBasicInfo, GetDriveTypeW, GetFileAttributesW,
    GetFileInformationByHandle, GetFileSizeEx, GetVolumeNameForVolumeMountPointW,
    GetVolumePathNameW, MoveFileExW, RemoveDirectoryW, SetFileAttributesW,
    SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FIND_FIRST_EX_LARGE_FETCH, INVALID_FILE_ATTRIBUTES,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, WIN32_FIND_DATAW,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceTrimProperty, DEVICE_TRIM_DESCRIPTOR, FILE_LEVEL_TRIM,
    FILE_LEVEL_TRIM_OUTPUT, FILE_LEVEL_TRIM_RANGE, FSCTL_FILE_LEVEL_TRIM,
    IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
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

/// Win32 `DRIVE_REMOTE` constant (`4`) from `GetDriveTypeW`.
const DRIVE_REMOTE_TYPE: u32 = 4;
/// Win32 `ERROR_FILE_LEVEL_TRIM_NOT_SUPPORTED` (`326`).
const ERROR_FILE_LEVEL_TRIM_NOT_SUPPORTED_CODE: u32 = 326;
/// Page size for `FSCTL_FILE_LEVEL_TRIM` extent alignment.
const TRIM_PAGE_SIZE: u64 = 4096;

/// Summary report returned by `trim_file_extents`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileTrimReport {
    pub path: PathBuf,
    pub trim_supported: bool,
    pub executed: bool,
    pub file_bytes: u64,
    pub aligned_trim_bytes: u64,
    pub ranges_submitted: u32,
    pub ranges_processed: u32,
    pub note: String,
}

/// Summary report returned by `run_volume_retrim`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeRetrimReport {
    pub target_path: PathBuf,
    pub volume_mount: String,
    pub trim_supported: bool,
    pub retrim_executed: bool,
    pub method: String,
    pub note: String,
}

fn is_trim_unsupported_win32(code: u32) -> bool {
    code == ERROR_INVALID_FUNCTION.0
        || code == ERROR_NOT_SUPPORTED.0
        || code == ERROR_INVALID_PARAMETER.0
        || code == ERROR_GEN_FAILURE.0
        || code == ERROR_IO_DEVICE.0
        || code == ERROR_FILE_LEVEL_TRIM_NOT_SUPPORTED_CODE
}

fn extract_drive_letter(path: &Path) -> Option<char> {
    let s = path.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let mut chars = stripped.chars();
    let drive = chars.next()?;
    if drive.is_ascii_alphabetic() && chars.next() == Some(':') {
        Some(drive.to_ascii_uppercase())
    } else {
        None
    }
}

fn is_unc_network_path(path: &Path) -> bool {
    let s = path.to_string_lossy().replace('/', "\\");
    (s.starts_with(r"\\") && !s.starts_with(r"\\?\") && !s.starts_with(r"\\.\"))
        || s.starts_with(r"\\?\UNC\")
}

/// Resolves `(volume_mount_point, volume_device_path)` for any path (even if the leaf was deleted).
/// Returns `Ok(None)` for UNC/remote network shares.
fn resolve_volume_mount_and_device(path: &Path) -> CleanerResult<Option<(String, String)>> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    if is_unc_network_path(&abs) {
        return Ok(None);
    }

    let raw_str = abs.to_string_lossy();
    if let Some(rest) = raw_str.strip_prefix(r"\\?\Volume{") {
        if let Some(end_brace) = rest.find('}') {
            let dev = format!(r"\\?\Volume{{{}}}", &rest[..end_brace]);
            let mount = format!(r"{dev}\");
            return Ok(Some((mount, dev)));
        }
    }

    // Walk up until an existing ancestor is found (works post-delete in `rm --trim`).
    let mut probe = abs.as_path();
    while !probe.exists() {
        match probe.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
            _ => break,
        }
    }

    let probe_wide = to_wide_null(probe);
    let mut mount_buf = vec![0u16; 512];
    // SAFETY: `probe_wide` is NUL-terminated; `mount_buf` is a writable UTF-16 buffer.
    let got_mount =
        unsafe { GetVolumePathNameW(PCWSTR(probe_wide.as_ptr()), &mut mount_buf) }.is_ok();

    let mount_point = if got_mount {
        let len = mount_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(mount_buf.len());
        String::from_utf16_lossy(&mount_buf[..len])
    } else if let Some(letter) = extract_drive_letter(&abs) {
        format!(r"{letter}:\")
    } else {
        return Ok(None);
    };

    let mount_wide = to_wide_null(&mount_point);
    // SAFETY: `mount_wide` is a valid NUL-terminated UTF-16 root path.
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(mount_wide.as_ptr())) };
    if drive_type == DRIVE_REMOTE_TYPE {
        return Ok(None);
    }

    let mut vol_guid = vec![0u16; 128];
    // SAFETY: `mount_wide` is NUL-terminated; `vol_guid` is writable UTF-16.
    if unsafe { GetVolumeNameForVolumeMountPointW(PCWSTR(mount_wide.as_ptr()), &mut vol_guid) }
        .is_ok()
    {
        let len = vol_guid
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(vol_guid.len());
        let mut dev = String::from_utf16_lossy(&vol_guid[..len]);
        while dev.ends_with('\\') {
            dev.pop();
        }
        if !dev.is_empty() {
            return Ok(Some((mount_point, dev)));
        }
    }

    if let Some(letter) = extract_drive_letter(&abs) {
        return Ok(Some((mount_point, format!(r"\\.\{letter}:"))));
    }

    Ok(None)
}

/// Queries whether the storage device backing `volume_root` (or any path on that volume)
/// supports hardware TRIM (`IOCTL_STORAGE_QUERY_PROPERTY` + `StorageDeviceTrimProperty`).
///
/// Gracefully returns `Ok(false)` on network shares, virtual/RAM disks, or drivers that
/// report TRIM as unsupported.
pub fn query_volume_trim_support(volume_root: &Path) -> CleanerResult<bool> {
    let Some((_mount, dev_path)) = resolve_volume_mount_and_device(volume_root)? else {
        return Ok(false);
    };

    let wide = to_wide_null(&dev_path);
    // SAFETY: `wide` is NUL-terminated; access `0` queries storage properties without elevation.
    let raw_res = unsafe {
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

    let raw_handle = match raw_res {
        Ok(h) => h,
        Err(err) => {
            if let Some(code) = WIN32_ERROR::from_error(&err) {
                if is_trim_unsupported_win32(code.0) || code == ERROR_ACCESS_DENIED {
                    return Ok(false);
                }
                if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                    return Err(CleanerError::NotFound(volume_root.to_path_buf()));
                }
            }
            return Err(WinError::from_windows("CreateFileW(volume_trim_query)", err).into());
        }
    };

    // SAFETY: `raw_handle` was returned by `CreateFileW`.
    let handle = unsafe { OwnedHandle::from_raw(raw_handle, "CreateFileW(volume_trim_query)")? };

    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceTrimProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0; 1],
    };
    let mut descriptor = DEVICE_TRIM_DESCRIPTOR::default();
    let mut returned: u32 = 0;

    // SAFETY: `query` and `descriptor` match exact Win32 ABI for `IOCTL_STORAGE_QUERY_PROPERTY`.
    let ioctl_res = unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&raw const query).cast::<c_void>()),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some((&raw mut descriptor).cast::<c_void>()),
            size_of::<DEVICE_TRIM_DESCRIPTOR>() as u32,
            Some(&mut returned),
            None,
        )
    };

    match ioctl_res {
        Ok(()) => {
            Ok((returned as usize) >= size_of::<DEVICE_TRIM_DESCRIPTOR>()
                && descriptor.TrimEnabled.as_bool())
        }
        Err(err) => {
            if let Some(code) = WIN32_ERROR::from_error(&err) {
                if is_trim_unsupported_win32(code.0) || code == ERROR_ACCESS_DENIED {
                    return Ok(false);
                }
            }
            Err(WinError::from_windows("DeviceIoControl(StorageDeviceTrimProperty)", err).into())
        }
    }
}

/// Issues `FSCTL_FILE_LEVEL_TRIM` over the extents of a file when the backing volume supports TRIM.
///
/// Note: Like Windows `FSCTL_FILE_LEVEL_TRIM`, trimmed byte ranges may subsequently read as
/// zeros/unmapped; only invoke on scratch/disposable files or pre-delete targets.
/// Gracefully reports `supported = false` / `executed = false` on virtual or RAM disks.
pub fn trim_file_extents(path: &Path) -> CleanerResult<FileTrimReport> {
    let attrs = get_file_attributes(path)?;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        return Err(CleanerError::InvalidInput(format!(
            "{} is a directory; use run_volume_retrim instead",
            path.display()
        )));
    }

    let trim_supported = query_volume_trim_support(path)?;
    let wide = to_extended_wide(path);

    // SAFETY: `wide` is NUL-terminated; `FILE_GENERIC_WRITE` is required by `FSCTL_FILE_LEVEL_TRIM`.
    let raw_handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(trim_file_extents)", e))?;
    // SAFETY: `raw_handle` was returned by `CreateFileW`.
    let handle = unsafe { OwnedHandle::from_raw(raw_handle, "CreateFileW(trim_file_extents)")? };

    let mut raw_size: i64 = 0;
    // SAFETY: `handle` is valid and `raw_size` is a valid writable `i64`.
    unsafe { GetFileSizeEx(handle.raw(), &mut raw_size) }
        .map_err(|e| WinError::from_windows("GetFileSizeEx", e))?;
    let file_bytes = u64::try_from(raw_size).unwrap_or(0);
    let aligned_trim_bytes = file_bytes - (file_bytes % TRIM_PAGE_SIZE);

    if !trim_supported {
        return Ok(FileTrimReport {
            path: path.to_path_buf(),
            trim_supported: false,
            executed: false,
            file_bytes,
            aligned_trim_bytes: 0,
            ranges_submitted: 0,
            ranges_processed: 0,
            note: "volume does not advertise TRIM support (HDD, virtual/RAM disk, or remote)"
                .to_string(),
        });
    }

    if aligned_trim_bytes == 0 {
        return Ok(FileTrimReport {
            path: path.to_path_buf(),
            trim_supported: true,
            executed: false,
            file_bytes,
            aligned_trim_bytes: 0,
            ranges_submitted: 0,
            ranges_processed: 0,
            note: "file smaller than 4096-byte TRIM page alignment".to_string(),
        });
    }

    let trim_req = FILE_LEVEL_TRIM {
        Key: 0,
        NumRanges: 1,
        Ranges: [FILE_LEVEL_TRIM_RANGE {
            Offset: 0,
            Length: aligned_trim_bytes,
        }],
    };
    let mut trim_out = FILE_LEVEL_TRIM_OUTPUT::default();
    let mut bytes_returned: u32 = 0;

    // SAFETY: `handle` is open for write and `trim_req` / `trim_out` match `FSCTL_FILE_LEVEL_TRIM` ABI.
    let ioctl_res = unsafe {
        DeviceIoControl(
            handle.raw(),
            FSCTL_FILE_LEVEL_TRIM,
            Some((&raw const trim_req).cast::<c_void>()),
            size_of::<FILE_LEVEL_TRIM>() as u32,
            Some((&raw mut trim_out).cast::<c_void>()),
            size_of::<FILE_LEVEL_TRIM_OUTPUT>() as u32,
            Some(&mut bytes_returned),
            None,
        )
    };

    match ioctl_res {
        Ok(()) => Ok(FileTrimReport {
            path: path.to_path_buf(),
            trim_supported: true,
            executed: true,
            file_bytes,
            aligned_trim_bytes,
            ranges_submitted: 1,
            ranges_processed: trim_out.NumRangesProcessed,
            note: "FSCTL_FILE_LEVEL_TRIM completed".to_string(),
        }),
        Err(err) => {
            if let Some(code) = WIN32_ERROR::from_error(&err) {
                if is_trim_unsupported_win32(code.0) {
                    return Ok(FileTrimReport {
                        path: path.to_path_buf(),
                        trim_supported: false,
                        executed: false,
                        file_bytes,
                        aligned_trim_bytes,
                        ranges_submitted: 1,
                        ranges_processed: 0,
                        note: format!(
                            "FSCTL_FILE_LEVEL_TRIM unsupported on target/filesystem (Win32 {})",
                            code.0
                        ),
                    });
                }
            }
            Err(WinError::from_windows("DeviceIoControl(FSCTL_FILE_LEVEL_TRIM)", err).into())
        }
    }
}

/// Runs a safe post-delete volume retrim hint (`defrag <vol> /L`) when the target volume
/// advertises hardware TRIM support. Gracefully reports unsupported on virtual/RAM disks
/// or unprivileged sessions without crashing.
pub fn run_volume_retrim(path: &Path) -> CleanerResult<VolumeRetrimReport> {
    let Some((mount_point, _dev)) = resolve_volume_mount_and_device(path)? else {
        return Ok(VolumeRetrimReport {
            target_path: path.to_path_buf(),
            volume_mount: String::new(),
            trim_supported: false,
            retrim_executed: false,
            method: "none".to_string(),
            note: "remote/unc or non-local volume does not support TRIM".to_string(),
        });
    };

    let trim_supported = query_volume_trim_support(path)?;
    if !trim_supported {
        return Ok(VolumeRetrimReport {
            target_path: path.to_path_buf(),
            volume_mount: mount_point,
            trim_supported: false,
            retrim_executed: false,
            method: "none".to_string(),
            note: "volume does not advertise TRIM support (HDD, virtual/RAM disk, or remote)"
                .to_string(),
        });
    }

    let defrag_target = mount_point.trim_end_matches('\\').to_string();
    let out = Command::new("defrag.exe")
        .args([&defrag_target, "/L"])
        .output();

    match out {
        Ok(res) if res.status.success() => {
            let summary = String::from_utf8_lossy(&res.stdout)
                .lines()
                .map(str::trim)
                .rfind(|l| !l.is_empty())
                .unwrap_or("retrim completed")
                .to_string();
            Ok(VolumeRetrimReport {
                target_path: path.to_path_buf(),
                volume_mount: mount_point,
                trim_supported: true,
                retrim_executed: true,
                method: format!("defrag.exe {defrag_target} /L"),
                note: summary,
            })
        }
        Ok(res) => {
            let stderr = String::from_utf8_lossy(&res.stderr);
            let stdout = String::from_utf8_lossy(&res.stdout);
            let msg = stderr
                .lines()
                .chain(stdout.lines())
                .map(str::trim)
                .rfind(|l| !l.is_empty())
                .unwrap_or("defrag /L returned non-zero (elevation or driver support required)")
                .to_string();
            Ok(VolumeRetrimReport {
                target_path: path.to_path_buf(),
                volume_mount: mount_point,
                trim_supported: true,
                retrim_executed: false,
                method: format!("defrag.exe {defrag_target} /L"),
                note: msg,
            })
        }
        Err(err) => Ok(VolumeRetrimReport {
            target_path: path.to_path_buf(),
            volume_mount: mount_point,
            trim_supported: true,
            retrim_executed: false,
            method: format!("defrag.exe {defrag_target} /L"),
            note: format!("failed to launch defrag.exe: {err}"),
        }),
    }
}

/// Deduplicates volumes across `paths` and runs `run_volume_retrim` once per unique volume.
pub fn run_retrim_for_paths(paths: &[PathBuf]) -> CleanerResult<Vec<VolumeRetrimReport>> {
    let mut seen_mounts: Vec<String> = Vec::new();
    let mut reports = Vec::new();

    for path in paths {
        let mount_key = resolve_volume_mount_and_device(path)?
            .map(|(m, _)| m.to_ascii_uppercase())
            .unwrap_or_default();
        if !mount_key.is_empty() && seen_mounts.contains(&mount_key) {
            continue;
        }
        if !mount_key.is_empty() {
            seen_mounts.push(mount_key);
        }
        reports.push(run_volume_retrim(path)?);
    }

    Ok(reports)
}
