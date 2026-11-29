use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use walkdir::WalkDir;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, DeleteFileW, RemoveDirectoryW, SetFileAttributesW, CREATE_ALWAYS,
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
    FILE_SHARE_READ,
};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX};
use windows::Win32::System::Threading::{
    GetGuiResources, GetProcessHandleCount, OpenProcess, GR_GDIOBJECTS, GR_USEROBJECTS,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(Debug, Error)]
pub enum E2eError {
    #[error("win-safe error: {0}")]
    WinSafe(#[from] win_safe::WinError),
    #[error("required binary not found: {0}")]
    MissingBinary(String),
    #[error("differential oracle mismatch: {0}")]
    OracleMismatch(String),
    #[error("soak leak threshold exceeded: {0}")]
    SoakLeak(String),
}

pub mod paths {
    use super::*;

    /// Adapter supporting either `Vec<u16>` or `Result<Vec<u16>, E>` from `win_safe::to_long_path_wide`.
    pub trait IntoWideResult {
        fn into_wide_result(self) -> Result<Vec<u16>>;
    }

    impl IntoWideResult for Vec<u16> {
        fn into_wide_result(self) -> Result<Vec<u16>> {
            Ok(self)
        }
    }

    impl<E: std::error::Error + Send + Sync + 'static> IntoWideResult for std::result::Result<Vec<u16>, E> {
        fn into_wide_result(self) -> Result<Vec<u16>> {
            self.map_err(anyhow::Error::from)
        }
    }

    /// Converts a path into a null-terminated UTF-16 `\\?\` extended-length buffer via `win_safe`.
    pub fn to_extended_wide(path: &Path) -> Result<Vec<u16>> {
        let mut wide = win_safe::to_long_path_wide(path).into_wide_result()?;
        if !wide.ends_with(&[0]) {
            wide.push(0);
        }
        Ok(wide)
    }

    /// Builds a verbatim `\\?\` UTF-16 path without Win32 normalization (preserves trailing spaces/dots and `:ads`).
    pub fn to_verbatim_extended_wide(abs_path: &str) -> Vec<u16> {
        let normalized = abs_path.replace('/', "\\");
        let prefixed = if normalized.starts_with(r"\\?\") {
            normalized
        } else if let Some(unc) = normalized.strip_prefix(r"\\") {
            format!(r"\\?\UNC\{}", unc)
        } else {
            format!(r"\\?\{}", normalized)
        };
        prefixed.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn to_extended_path_buf(path: &Path) -> PathBuf {
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(path)
        };
        let wide = to_verbatim_extended_wide(&abs.to_string_lossy());
        let without_nul = &wide[..wide.len().saturating_sub(1)];
        PathBuf::from(std::ffi::OsString::from_wide(without_nul))
    }

    pub fn open_verbatim_write(abs_path: &str, share_none: bool) -> Result<File> {
        use std::os::windows::io::FromRawHandle;
        let wide = to_verbatim_extended_wide(abs_path);
        let share = if share_none { FILE_SHARE_NONE } else { FILE_SHARE_READ };
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_GENERIC_WRITE.0,
                share,
                None,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .with_context(|| format!("CreateFileW write failed for {abs_path}"))?;
        let file = unsafe { File::from_raw_handle(handle.0 as *mut _) };
        Ok(file)
    }

    pub fn open_verbatim_read(abs_path: &str) -> Result<File> {
        use std::os::windows::io::FromRawHandle;
        let wide = to_verbatim_extended_wide(abs_path);
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ,
                None,
                windows::Win32::Storage::FileSystem::OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .with_context(|| format!("CreateFileW read failed for {abs_path}"))?;
        let file = unsafe { File::from_raw_handle(handle.0 as *mut _) };
        Ok(file)
    }

    pub fn clear_readonly_verbatim(abs_path: &str) -> Result<()> {
        let wide = to_verbatim_extended_wide(abs_path);
        unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_ATTRIBUTE_NORMAL) }
            .with_context(|| format!("SetFileAttributesW failed for {abs_path}"))
    }

    pub fn delete_tree_verbatim(root: &Path) -> Result<()> {
        let ext_root = to_extended_path_buf(root);
        if !ext_root.exists() {
            return Ok(());
        }
        // Walk bottom-up so children are removed before directories.
        for entry in WalkDir::new(&ext_root).contents_first(true).follow_links(false) {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let path_str = entry.path().to_string_lossy().to_string();
            let wide = to_verbatim_extended_wide(&path_str);
            unsafe {
                let _ = SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_ATTRIBUTE_NORMAL);
                if entry.file_type().is_dir() {
                    let _ = RemoveDirectoryW(PCWSTR(wide.as_ptr()));
                } else {
                    let _ = DeleteFileW(PCWSTR(wide.as_ptr()));
                }
            }
        }
        let root_wide = to_verbatim_extended_wide(&ext_root.to_string_lossy());
        unsafe {
            let _ = SetFileAttributesW(PCWSTR(root_wide.as_ptr()), FILE_ATTRIBUTE_NORMAL);
            let _ = RemoveDirectoryW(PCWSTR(root_wide.as_ptr()));
        }
        Ok(())
    }
}

pub mod corpus {
    use super::*;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct HostileCorpusConfig {
        pub root: PathBuf,
        pub file_count: usize,
        pub include_ads: bool,
        pub include_symlinks: bool,
        pub include_locked: bool,
        pub long_path_depth: usize,
    }

    impl HostileCorpusConfig {
        pub fn from_env_or_root(root: PathBuf) -> Self {
            let file_count = std::env::var("WIN_TURBO_CORPUS_COUNT")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(50_000);
            Self {
                root,
                file_count,
                include_ads: true,
                include_symlinks: true,
                include_locked: true,
                long_path_depth: 12,
            }
        }
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct HostileCorpusReport {
        pub root: PathBuf,
        pub total_files: usize,
        pub unicode_files: usize,
        pub trailing_space_files: usize,
        pub long_path_files: usize,
        pub ads_streams: usize,
        pub symlinks_or_junctions: usize,
        pub readonly_files: usize,
        pub locked_files: usize,
        pub long_path_max_chars: usize,
    }

    pub struct LockedFileGuard {
        path: PathBuf,
        _file: Option<File>,
    }

    impl LockedFileGuard {
        pub fn release(&mut self) {
            self._file.take();
        }

        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    pub struct CorpusGuard {
        pub root: PathBuf,
        pub locked_files: Vec<LockedFileGuard>,
        pub cleanup_on_drop: bool,
    }

    impl CorpusGuard {
        pub fn release_locks(&mut self) {
            for guard in &mut self.locked_files {
                guard.release();
            }
        }

        pub fn cleanup(&mut self) -> Result<()> {
            self.release_locks();
            paths::delete_tree_verbatim(&self.root)
        }
    }

    impl Drop for CorpusGuard {
        fn drop(&mut self) {
            if self.cleanup_on_drop {
                let _ = self.cleanup();
            }
        }
    }

    pub fn resolve_test_root(subdir: &str) -> Result<(PathBuf, Option<tempfile::TempDir>)> {
        if let Ok(custom) = std::env::var("WIN_TURBO_TEST_ROOT") {
            let root = PathBuf::from(custom).join(subdir);
            fs::create_dir_all(&root)?;
            return Ok((root, None));
        }
        if std::env::var("WIN_TURBO_USE_VHDX").as_deref() == Ok("1") && Path::new(r"X:\").exists() {
            let root = PathBuf::from(r"X:\win-turbo-e2e").join(subdir);
            fs::create_dir_all(&root)?;
            return Ok((root, None));
        }
        let tmp = tempfile::Builder::new().prefix("win-turbo-e2e-").tempdir()?;
        let root = tmp.path().join(subdir);
        fs::create_dir_all(&root)?;
        Ok((root, Some(tmp)))
    }

    pub fn generate_hostile_corpus(cfg: &HostileCorpusConfig) -> Result<(CorpusGuard, HostileCorpusReport)> {
        let ext_root = paths::to_extended_path_buf(&cfg.root);
        fs::create_dir_all(&ext_root)
            .with_context(|| format!("failed to create corpus root {}", ext_root.display()))?;

        let mut report = HostileCorpusReport {
            root: cfg.root.clone(),
            ..Default::default()
        };
        let mut locked_files = Vec::new();

        // 1. Bulk small files sharded across 64 buckets so single-directory limits never dominate.
        let shard_count = 64usize;
        for bucket in 0..shard_count {
            let dir = ext_root.join(format!("shard_{bucket:02}"));
            fs::create_dir_all(&dir)?;
        }

        for i in 0..cfg.file_count {
            let bucket = i % shard_count;
            let file_path = ext_root.join(format!("shard_{bucket:02}")).join(format!("f_{i:06}.dat"));
            let mut f = File::create(&file_path)?;
            writeln!(f, "win-turbo-payload-{i}")?;
            report.total_files += 1;
        }

        // 2. Hostile Unicode filenames
        let unicode_dir = ext_root.join("hostile_unicode");
        fs::create_dir_all(&unicode_dir)?;
        let unicode_names = [
            "日本語ファイル.txt",
            "тест_файл.log",
            "ملف_اختبار.dat",
            "🚀_rocket_🧪.bin",
            "cafe\u{0301}_nfd.txt",
            "Ελληνικά_δεδομένα.csv",
        ];
        for (idx, name) in unicode_names.iter().enumerate() {
            let p = unicode_dir.join(name);
            let mut f = File::create(&p)?;
            writeln!(f, "unicode-{idx}-{name}")?;
            report.unicode_files += 1;
            report.total_files += 1;
        }

        // 3. Verbatim trailing-space and trailing-dot NTFS filenames via \\?\
        let verbatim_dir = ext_root.join("hostile_verbatim");
        fs::create_dir_all(&verbatim_dir)?;
        let trailing_names = [
            "trailing_space ",
            "trailing_double_space  ",
            "trailing_dot.",
        ];
        for name in trailing_names {
            let abs = format!("{}\\{}", verbatim_dir.to_string_lossy(), name);
            let mut f = paths::open_verbatim_write(&abs, false)?;
            writeln!(f, "verbatim-trailing:{name}")?;
            report.trailing_space_files += 1;
            report.total_files += 1;
        }

        // 4. Extended-length >260 char paths using \\?\
        let mut deep_dir = ext_root.join("hostile_long");
        for level in 0..cfg.long_path_depth {
            deep_dir = deep_dir.join(format!("segment_{level:02}_abcdefghij0123456789"));
        }
        fs::create_dir_all(&deep_dir)?;
        let _deep_wide = paths::to_extended_wide(&deep_dir)?;
        let deep_file = deep_dir.join("deep_leaf_file_exceeding_max_path.txt");
        let deep_str = deep_file.to_string_lossy().to_string();
        let logical_len = deep_str.strip_prefix(r"\\?\").unwrap_or(&deep_str).len();
        report.long_path_max_chars = logical_len;
        {
            let mut f = paths::open_verbatim_write(&deep_str, false)?;
            writeln!(f, "deep-path-len={logical_len}")?;
            report.long_path_files += 1;
            report.total_files += 1;
        }

        // 5. NTFS Alternate Data Streams (:ads)
        if cfg.include_ads {
            let ads_host = ext_root.join("hostile_ads_host.txt");
            fs::write(&ads_host, b"primary-stream-content\n")?;
            report.total_files += 1;

            for stream_name in ["zone_meta", "hidden_payload"] {
                let ads_path = format!("{}:{}", ads_host.to_string_lossy(), stream_name);
                if let Ok(mut f) = paths::open_verbatim_write(&ads_path, false) {
                    writeln!(f, "ads-stream={stream_name}")?;
                    report.ads_streams += 1;
                }
            }
        }

        // 6. Symlink or NTFS Junction (junction fallback works without SeCreateSymbolicLinkPrivilege)
        if cfg.include_symlinks {
            let link_target = ext_root.join("symlink_target_dir");
            fs::create_dir_all(&link_target)?;
            fs::write(link_target.join("inside_target.txt"), b"target-data\n")?;
            report.total_files += 1;

            let sym_dir = ext_root.join("symlink_alias_dir");
            if std::os::windows::fs::symlink_dir(&link_target, &sym_dir).is_ok() {
                report.symlinks_or_junctions += 1;
            } else {
                // Non-elevated NTFS junction via mklink /J
                let status = Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(&sym_dir)
                    .arg(&link_target)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                if status.map(|s| s.success()).unwrap_or(false) {
                    report.symlinks_or_junctions += 1;
                }
            }
        }

        // 7. Read-only and locked files
        let ro_file = ext_root.join("hostile_readonly.txt");
        fs::write(&ro_file, b"readonly-content\n")?;
        let mut perms = fs::metadata(&ro_file)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_file, perms)?;
        report.readonly_files += 1;
        report.total_files += 1;

        if cfg.include_locked {
            let locked_path = ext_root.join("hostile_locked.lock");
            let lock_file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .share_mode(0)
                .open(&locked_path)?;
            locked_files.push(LockedFileGuard {
                path: locked_path,
                _file: Some(lock_file),
            });
            report.locked_files += 1;
            report.total_files += 1;
        }

        Ok((
            CorpusGuard {
                root: cfg.root.clone(),
                locked_files,
                cleanup_on_drop: true,
            },
            report,
        ))
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct MutationSummary {
        pub created: usize,
        pub renamed: usize,
        pub deleted: usize,
    }

    /// Executes `total_ops` rapid create/rename/delete operations under `root/rapid_ops`.
    pub fn apply_rapid_mutations(root: &Path, total_ops: usize) -> Result<MutationSummary> {
        let mut dir = paths::to_extended_path_buf(root).join("rapid_ops");
        fs::create_dir_all(&dir)?;
        let mut summary = MutationSummary::default();
        let mut live_files: Vec<PathBuf> = Vec::new();

        for idx in 0..total_ops {
            match idx % 3 {
                0 => {
                    let p = dir.join(format!("dyn_{idx:05}_λ.txt"));
                    fs::write(&p, format!("mutation-{idx}"))?;
                    live_files.push(p);
                    summary.created += 1;
                }
                1 => {
                    if let Some(src) = live_files.pop() {
                        let dst = dir.join(format!("renamed_{idx:05}.txt"));
                        if fs::rename(&src, &dst).is_ok() {
                            live_files.push(dst);
                            summary.renamed += 1;
                        } else {
                            let p = dir.join(format!("dyn_{idx:05}.txt"));
                            fs::write(&p, b"fallback-create")?;
                            live_files.push(p);
                            summary.created += 1;
                        }
                    } else {
                        let p = dir.join(format!("dyn_{idx:05}.txt"));
                        fs::write(&p, b"initial-create")?;
                        live_files.push(p);
                        summary.created += 1;
                    }
                }
                _ => {
                    if let Some(target) = live_files.pop() {
                        fs::remove_file(&target)?;
                        summary.deleted += 1;
                    } else {
                        let p = dir.join(format!("ephemeral_{idx:05}.txt"));
                        fs::write(&p, b"ephemeral")?;
                        fs::remove_file(&p)?;
                        summary.deleted += 1;
                    }
                }
            }
            if idx % 250 == 249 {
                let sub = dir.join(format!("sub_{idx}"));
                fs::create_dir_all(&sub)?;
                dir = sub;
            }
        }
        Ok(summary)
    }
}

pub mod oracle_index {
    use super::*;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SymmetricDiff {
        pub oracle_count: usize,
        pub index_count: usize,
        pub missing_in_index: Vec<String>,
        pub extra_in_index: Vec<String>,
    }

    impl SymmetricDiff {
        pub fn is_zero(&self) -> bool {
            self.missing_in_index.is_empty() && self.extra_in_index.is_empty()
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct IndexOracleResult {
        pub pre_mutation_diff: SymmetricDiff,
        pub mutations: corpus::MutationSummary,
        pub post_mutation_diff: SymmetricDiff,
    }

    pub fn resolve_binary(bin_name: &str, env_var: &str) -> Option<PathBuf> {
        if let Ok(explicit) = std::env::var(env_var) {
            let p = PathBuf::from(explicit);
            if p.exists() {
                return Some(p);
            }
        }
        let candidates = [
            PathBuf::from(r"D:\cargo-target\win-turbo\release").join(bin_name),
            PathBuf::from(r"D:\cargo-target\win-turbo\debug").join(bin_name),
            PathBuf::from(r"C:\win-turbo\bin").join(bin_name),
        ];
        for c in candidates {
            if c.exists() {
                return Some(c);
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sibling = dir.join(bin_name);
                if sibling.exists() {
                    return Some(sibling);
                }
            }
        }
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let p = dir.join(bin_name);
                if p.exists() {
                    return Some(p);
                }
            }
        }
        None
    }

    pub fn normalize_rel_path(root: &Path, full: &Path) -> Option<String> {
        let root_str = root.to_string_lossy();
        let full_str = full.to_string_lossy();
        let root_clean = root_str.strip_prefix(r"\\?\").unwrap_or(&root_str).trim_end_matches('\\');
        let full_clean = full_str.strip_prefix(r"\\?\").unwrap_or(&full_str);

        let rel = if full_clean.len() > root_clean.len()
            && full_clean[..root_clean.len()].eq_ignore_ascii_case(root_clean)
        {
            full_clean[root_clean.len()..].trim_start_matches('\\')
        } else {
            full_clean.trim_start_matches('\\')
        };

        if rel.is_empty() {
            None
        } else {
            Some(rel.replace('/', "\\").to_lowercase())
        }
    }

    /// Reference Win32 traversal oracle via `walkdir` over `\\?\` extended root (no symlink loops).
    pub fn traverse_win32_oracle(root: &Path) -> Result<BTreeSet<String>> {
        let ext_root = paths::to_extended_path_buf(root);
        let mut set = BTreeSet::new();
        for entry in WalkDir::new(&ext_root).follow_links(false) {
            let entry = entry.with_context(|| format!("walkdir failed under {}", ext_root.display()))?;
            if entry.depth() == 0 {
                continue;
            }
            if entry.file_type().is_file() {
                if let Some(rel) = normalize_rel_path(&ext_root, entry.path()) {
                    set.insert(rel);
                }
            }
        }
        Ok(set)
    }

    pub fn compute_symmetric_diff(
        oracle: &BTreeSet<String>,
        indexed: &BTreeSet<String>,
    ) -> SymmetricDiff {
        let missing_in_index: Vec<String> = oracle.difference(indexed).take(200).cloned().collect();
        let extra_in_index: Vec<String> = indexed.difference(oracle).take(200).cloned().collect();
        SymmetricDiff {
            oracle_count: oracle.len(),
            index_count: indexed.len(),
            missing_in_index,
            extra_in_index,
        }
    }

    pub fn query_ntfs_index(bin: &Path, root: &Path) -> Result<BTreeSet<String>> {
        let root_str = root.to_string_lossy().to_string();
        let root_clean = root_str
            .strip_prefix(r"\\?\")
            .unwrap_or(&root_str)
            .trim_end_matches('\\');
        let vol_char = root_clean
            .chars()
            .next()
            .filter(|c| c.is_ascii_alphabetic())
            .context("root path lacks drive letter for ntfs-index")?;
        let vol_str = vol_char.to_ascii_uppercase().to_string();

        let dump_file = tempfile::NamedTempFile::new()?;
        let dump_path = dump_file.path().to_path_buf();

        let output = Command::new(bin)
            .args([
                "scan",
                "--volume",
                &vol_str,
                "--dump",
                &dump_path.to_string_lossy(),
            ])
            .output()
            .with_context(|| format!("failed to launch {}", bin.display()))?;

        if !output.status.success() {
            bail!(
                "ntfs-index scan --volume {} failed ({}): {}",
                vol_str,
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let dump_text = fs::read_to_string(&dump_path)
            .with_context(|| format!("failed to read dump {}", dump_path.display()))?;
        let prefix_with_slash = format!("{}\\", root_clean.to_lowercase());
        let mut results = BTreeSet::new();

        for line in dump_text.lines() {
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.replace('/', "\\").to_lowercase();
            if !lower.starts_with(&prefix_with_slash) {
                continue;
            }
            let ext = paths::to_extended_path_buf(Path::new(trimmed));
            if let Ok(meta) = fs::symlink_metadata(&ext) {
                if meta.file_type().is_file() {
                    if let Some(rel) = normalize_rel_path(root, Path::new(trimmed)) {
                        results.insert(rel);
                    }
                }
            }
        }
        Ok(results)
    }

    pub fn verify_ntfs_index_differential(
        bin: &Path,
        root: &Path,
        rapid_ops: usize,
    ) -> Result<IndexOracleResult> {
        let oracle_pre = traverse_win32_oracle(root)?;
        let index_pre = query_ntfs_index(bin, root)?;
        let pre_diff = compute_symmetric_diff(&oracle_pre, &index_pre);
        if !pre_diff.is_zero() {
            return Err(E2eError::OracleMismatch(format!(
                "pre-mutation ntfs-index symmetric diff != 0 (missing={}, extra={})",
                pre_diff.missing_in_index.len(),
                pre_diff.extra_in_index.len()
            ))
            .into());
        }

        let mutations = corpus::apply_rapid_mutations(root, rapid_ops)?;

        let oracle_post = traverse_win32_oracle(root)?;
        let index_post = query_ntfs_index(bin, root)?;
        let post_diff = compute_symmetric_diff(&oracle_post, &index_post);
        if !post_diff.is_zero() {
            return Err(E2eError::OracleMismatch(format!(
                "post-mutation ntfs-index symmetric diff != 0 (missing={}, extra={})",
                post_diff.missing_in_index.len(),
                post_diff.extra_in_index.len()
            ))
            .into());
        }

        Ok(IndexOracleResult {
            pre_mutation_diff: pre_diff,
            mutations,
            post_mutation_diff: post_diff,
        })
    }
}

pub mod oracle_copy {
    use super::*;

    const ATTRIBUTE_MASK: u32 =
        FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_HIDDEN.0 | FILE_ATTRIBUTE_SYSTEM.0;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct FileSnapshot {
        pub rel_path: String,
        pub size: u64,
        pub blake3_hex: String,
        pub modified_100ns: u64,
        pub created_100ns: u64,
        pub attributes: u32,
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct CopyParityReport {
        pub checked_files: usize,
        pub missing_files: Vec<String>,
        pub extra_files: Vec<String>,
        pub stray_tmp_files: Vec<String>,
        pub mismatches: Vec<String>,
    }

    impl CopyParityReport {
        pub fn is_clean(&self) -> bool {
            self.missing_files.is_empty()
                && self.extra_files.is_empty()
                && self.stray_tmp_files.is_empty()
                && self.mismatches.is_empty()
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct AbruptKillReport {
        pub corrupted_post_kill: Vec<String>,
        pub tmp_files_after_kill: usize,
        pub post_recovery_parity: CopyParityReport,
    }

    fn hash_file_blake3(path: &Path) -> Result<String> {
        let mut file = paths::open_verbatim_read(&path.to_string_lossy())?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hasher.finalize().to_hex().to_string())
    }

    pub fn snapshot_tree(root: &Path) -> Result<(BTreeMap<String, FileSnapshot>, Vec<String>)> {
        let ext_root = paths::to_extended_path_buf(root);
        let mut files = BTreeMap::new();
        let mut tmp_files = Vec::new();

        for entry in WalkDir::new(&ext_root).follow_links(false) {
            let entry = entry?;
            if entry.depth() == 0 || !entry.file_type().is_file() {
                continue;
            }
            let rel = match oracle_index::normalize_rel_path(&ext_root, entry.path()) {
                Some(r) => r,
                None => continue,
            };
            if rel.ends_with(".tmp") {
                tmp_files.push(rel);
                continue;
            }
            let meta = fs::metadata(entry.path())
                .with_context(|| format!("metadata failed for {}", entry.path().display()))?;
            let blake3_hex = hash_file_blake3(entry.path())?;
            let snap = FileSnapshot {
                rel_path: rel.clone(),
                size: meta.len(),
                blake3_hex,
                modified_100ns: meta.last_write_time(),
                created_100ns: meta.creation_time(),
                attributes: meta.file_attributes()
                    & !(FILE_ATTRIBUTE_ARCHIVE.0 | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0),
            };
            files.insert(rel, snap);
        }
        Ok((files, tmp_files))
    }

    pub fn verify_copy_parity(src: &Path, dst: &Path) -> Result<CopyParityReport> {
        let (src_map, _) = snapshot_tree(src)?;
        let (dst_map, dst_tmps) = snapshot_tree(dst)?;
        let mut report = CopyParityReport {
            stray_tmp_files: dst_tmps,
            ..Default::default()
        };

        for (rel, src_snap) in &src_map {
            match dst_map.get(rel) {
                None => report.missing_files.push(rel.clone()),
                Some(dst_snap) => {
                    report.checked_files += 1;
                    if src_snap.size != dst_snap.size {
                        report.mismatches.push(format!(
                            "{rel}: size src={} dst={}",
                            src_snap.size, dst_snap.size
                        ));
                    } else if src_snap.blake3_hex != dst_snap.blake3_hex {
                        report.mismatches.push(format!(
                            "{rel}: blake3 src={} dst={}",
                            src_snap.blake3_hex, dst_snap.blake3_hex
                        ));
                    } else if src_snap.modified_100ns != dst_snap.modified_100ns {
                        report.mismatches.push(format!(
                            "{rel}: mtime_100ns src={} dst={}",
                            src_snap.modified_100ns, dst_snap.modified_100ns
                        ));
                    } else if (src_snap.attributes & ATTRIBUTE_MASK)
                        != (dst_snap.attributes & ATTRIBUTE_MASK)
                    {
                        report.mismatches.push(format!(
                            "{rel}: attrs src={:#x} dst={:#x}",
                            src_snap.attributes & ATTRIBUTE_MASK,
                            dst_snap.attributes & ATTRIBUTE_MASK
                        ));
                    }
                }
            }
        }

        for rel in dst_map.keys() {
            if !src_map.contains_key(rel) {
                report.extra_files.push(rel.clone());
            }
        }

        Ok(report)
    }

    pub fn invoke_fast_copy(bin: &Path, src: &Path, dst: &Path) -> Result<()> {
        let status = Command::new(bin)
            .arg("copy")
            .arg(src)
            .arg(dst)
            .status()
            .with_context(|| format!("failed to spawn {}", bin.display()))?;
        if !status.success() {
            bail!("fast-copy exited with status {status}");
        }
        Ok(())
    }

    /// Spawns `fast-copy`, kills it abruptly mid-flight, asserts 0 corrupted target files,
    /// then completes/recovers and asserts 0 `.tmp` files and 100% BLAKE3 parity.
    pub fn run_abrupt_kill_test(
        bin: &Path,
        src: &Path,
        dst: &Path,
        kill_after: Duration,
    ) -> Result<AbruptKillReport> {
        fs::create_dir_all(dst)?;
        let mut child = Command::new(bin)
            .arg("copy")
            .arg(src)
            .arg(dst)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("failed to spawn {}", bin.display()))?;

        std::thread::sleep(kill_after);
        let _ = child.kill();
        let _ = child.wait();

        let (src_map, _) = snapshot_tree(src)?;
        let (dst_partial, tmps_after_kill) = snapshot_tree(dst)?;
        let mut corrupted_post_kill = Vec::new();
        for (rel, dst_snap) in &dst_partial {
            match src_map.get(rel) {
                Some(src_snap) => {
                    if src_snap.size != dst_snap.size || src_snap.blake3_hex != dst_snap.blake3_hex
                    {
                        corrupted_post_kill.push(rel.clone());
                    }
                }
                None => corrupted_post_kill.push(format!("unexpected:{rel}")),
            }
        }
        if !corrupted_post_kill.is_empty() {
            return Err(E2eError::OracleMismatch(format!(
                "corrupted target files after abrupt kill: {:?}",
                corrupted_post_kill
            ))
            .into());
        }

        // Recovery run cleans stale .tmp files and finishes 100% parity
        let _ = Command::new(bin).arg("cleanup").arg(dst).status();
        invoke_fast_copy(bin, src, dst)?;
        let post_recovery_parity = verify_copy_parity(src, dst)?;
        if !post_recovery_parity.is_clean() {
            return Err(E2eError::OracleMismatch(format!(
                "post-kill recovery parity failed: {:?}",
                post_recovery_parity
            ))
            .into());
        }

        Ok(AbruptKillReport {
            corrupted_post_kill,
            tmp_files_after_kill: tmps_after_kill.len(),
            post_recovery_parity,
        })
    }
}

pub mod soak {
    use super::*;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ProcessSample {
        pub elapsed_secs: f64,
        pub handle_count: u32,
        pub gdi_objects: u32,
        pub user_objects: u32,
        pub private_working_set_bytes: u64,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SoakConfig {
        pub warmup_samples: usize,
        pub sample_count: usize,
        pub interval: Duration,
        pub max_handle_slope_per_sec: f64,
        pub max_gdi_slope_per_sec: f64,
        pub max_user_slope_per_sec: f64,
        pub max_private_bytes_slope_per_sec: f64,
    }

    impl Default for SoakConfig {
        fn default() -> Self {
            Self {
                warmup_samples: 2,
                sample_count: 10,
                interval: Duration::from_millis(250),
                max_handle_slope_per_sec: 1.0,
                max_gdi_slope_per_sec: 0.5,
                max_user_slope_per_sec: 0.5,
                max_private_bytes_slope_per_sec: 1024.0 * 1024.0,
            }
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SoakReport {
        pub samples: Vec<ProcessSample>,
        pub handle_slope: f64,
        pub gdi_slope: f64,
        pub user_slope: f64,
        pub private_bytes_slope: f64,
        pub passed: bool,
        pub violations: Vec<String>,
    }

    /// Samples current process metrics via the frozen `win-safe` contract.
    pub fn sample_current_process(elapsed_secs: f64) -> Result<ProcessSample> {
        let m = win_safe::current_process_metrics().map_err(E2eError::from)?;
        Ok(ProcessSample {
            elapsed_secs,
            handle_count: m.handle_count as u32,
            gdi_objects: m.gdi_objects as u32,
            user_objects: m.user_objects as u32,
            private_working_set_bytes: m.private_working_set_bytes as u64,
        })
    }

    /// Samples an arbitrary target PID via Win32 (`GetProcessHandleCount`, `GetGuiResources`, `GetProcessMemoryInfo`).
    pub fn sample_pid(pid: u32, elapsed_secs: f64) -> Result<ProcessSample> {
        unsafe {
            let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                .with_context(|| format!("OpenProcess failed for pid {pid}"))?;

            let result = (|| -> Result<ProcessSample> {
                let mut handle_count: u32 = 0;
                GetProcessHandleCount(handle, &mut handle_count)
                    .context("GetProcessHandleCount failed")?;

                let gdi_objects = GetGuiResources(handle, GR_GDIOBJECTS);
                let user_objects = GetGuiResources(handle, GR_USEROBJECTS);

                let mut pmc: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
                pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
                GetProcessMemoryInfo(
                    handle,
                    &mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX as *mut PROCESS_MEMORY_COUNTERS,
                    pmc.cb,
                )
                .context("GetProcessMemoryInfo failed")?;

                Ok(ProcessSample {
                    elapsed_secs,
                    handle_count,
                    gdi_objects,
                    user_objects,
                    private_working_set_bytes: pmc.PrivateUsage as u64,
                })
            })();

            let _ = CloseHandle(handle);
            result
        }
    }

    /// Computes ordinary least-squares slope dy/dx.
    pub fn linear_slope(points: &[(f64, f64)]) -> f64 {
        if points.len() < 2 {
            return 0.0;
        }
        let n = points.len() as f64;
        let mean_x = points.iter().map(|(x, _)| *x).sum::<f64>() / n;
        let mean_y = points.iter().map(|(_, y)| *y).sum::<f64>() / n;
        let mut num = 0.0;
        let mut den = 0.0;
        for (x, y) in points {
            let dx = x - mean_x;
            num += dx * (y - mean_y);
            den += dx * dx;
        }
        if den.abs() < f64::EPSILON {
            0.0
        } else {
            num / den
        }
    }

    pub fn evaluate_soak_samples(samples: &[ProcessSample], cfg: &SoakConfig) -> SoakReport {
        let steady = if samples.len() > cfg.warmup_samples + 1 {
            &samples[cfg.warmup_samples..]
        } else {
            samples
        };

        let h_pts: Vec<(f64, f64)> = steady
            .iter()
            .map(|s| (s.elapsed_secs, s.handle_count as f64))
            .collect();
        let g_pts: Vec<(f64, f64)> = steady
            .iter()
            .map(|s| (s.elapsed_secs, s.gdi_objects as f64))
            .collect();
        let u_pts: Vec<(f64, f64)> = steady
            .iter()
            .map(|s| (s.elapsed_secs, s.user_objects as f64))
            .collect();
        let m_pts: Vec<(f64, f64)> = steady
            .iter()
            .map(|s| (s.elapsed_secs, s.private_working_set_bytes as f64))
            .collect();

        let handle_slope = linear_slope(&h_pts);
        let gdi_slope = linear_slope(&g_pts);
        let user_slope = linear_slope(&u_pts);
        let private_bytes_slope = linear_slope(&m_pts);

        let mut violations = Vec::new();
        if handle_slope > cfg.max_handle_slope_per_sec {
            violations.push(format!(
                "handle slope {handle_slope:.3}/s > {:.3}/s",
                cfg.max_handle_slope_per_sec
            ));
        }
        if gdi_slope > cfg.max_gdi_slope_per_sec {
            violations.push(format!(
                "GDI slope {gdi_slope:.3}/s > {:.3}/s",
                cfg.max_gdi_slope_per_sec
            ));
        }
        if user_slope > cfg.max_user_slope_per_sec {
            violations.push(format!(
                "USER slope {user_slope:.3}/s > {:.3}/s",
                cfg.max_user_slope_per_sec
            ));
        }
        if private_bytes_slope > cfg.max_private_bytes_slope_per_sec {
            violations.push(format!(
                "private bytes slope {private_bytes_slope:.1} B/s > {:.1} B/s",
                cfg.max_private_bytes_slope_per_sec
            ));
        }

        SoakReport {
            samples: samples.to_vec(),
            handle_slope,
            gdi_slope,
            user_slope,
            private_bytes_slope,
            passed: violations.is_empty(),
            violations,
        }
    }

    pub fn run_soak_monitor(pid: Option<u32>, cfg: &SoakConfig) -> Result<SoakReport> {
        let start = Instant::now();
        let mut samples = Vec::with_capacity(cfg.sample_count);
        for idx in 0..cfg.sample_count {
            if idx > 0 {
                std::thread::sleep(cfg.interval);
            }
            let elapsed = start.elapsed().as_secs_f64();
            let sample = match pid {
                Some(p) => sample_pid(p, elapsed)?,
                None => sample_current_process(elapsed)?,
            };
            samples.push(sample);
        }
        Ok(evaluate_soak_samples(&samples, cfg))
    }
}
