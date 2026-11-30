#![cfg(windows)]

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use fast_copy::{copy_path, hash_file_blake3, CopyConfig, CopyError};
use fast_parse::{search_path_with_options, ParseError, SearchOptions, SearchQuery};
use ntfs_index::{
    load_or_build_index, parse_volume_letter, parse_volume_list, send_pipe_request, IndexError,
    MultiVolumeIndex, PipeRequest, PipeResponse, QueryHit, DEFAULT_PIPE_NAME,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_cleaner::{
    fast_remove_dir_all, fast_remove_paths, find_duplicates, CleanerError, DupOptions,
    RemoveOptions,
};
use win_compress::{pack, unpack, CompressError, PackOptions};
use win_safe::{collect_self_metrics, WinError};
use win_telemetry::{
    capture_snapshot, install_ctrl_handler, run_tui, OwnedPdhQuery, SortColumn, TelemetryError,
    TuiConfig,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE,
};

const HASH_STREAM_BUF_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ShimError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    Win(#[from] WinError),

    #[error(transparent)]
    Copy(#[from] CopyError),

    #[error(transparent)]
    Parse(#[from] ParseError),

    #[error(transparent)]
    Index(#[from] IndexError),

    #[error(transparent)]
    Compress(#[from] CompressError),

    #[error(transparent)]
    Cleaner(#[from] CleanerError),

    #[error(transparent)]
    Telemetry(#[from] TelemetryError),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),
}

pub type ShimResult<T> = Result<T, ShimError>;

// ============================================================================
// Pure-Rust FIPS 180-4 Streaming SHA-256 (zero `unsafe`)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Pure-Rust streaming FIPS 180-4 SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: SHA256_H0,
            block: [0u8; 64],
            block_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);

        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];

            if self.block_len == 64 {
                let full_block = self.block;
                self.compress_block(&full_block);
                self.block_len = 0;
            }
        }

        while data.len() >= 64 {
            let (chunk, rest) = data.split_at(64);
            self.compress_block(chunk);
            data = rest;
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    #[must_use]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            self.block[self.block_len..].fill(0);
            let full_block = self.block;
            self.compress_block(&full_block);
            self.block_len = 0;
        }

        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let final_block = self.block;
        self.compress_block(&final_block);

        let mut digest = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    fn compress_block(&mut self, block: &[u8]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block[..64].chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn hash_file_sha256(path: &Path) -> ShimResult<(String, u64)> {
    let full_share = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0;
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(full_share)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN.0)
        .open(path)?;

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_STREAM_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok((encode_hex_lower(&digest), total))
}

// ============================================================================
// Parallel File / Directory Hasher (`wt hash`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HashAlgo {
    Blake3,
    Sha256,
}

impl HashAlgo {
    #[must_use]
    pub const fn as_upper_str(self) -> &'static str {
        match self {
            Self::Blake3 => "BLAKE3",
            Self::Sha256 => "SHA256",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileHashEntry {
    pub algorithm: String,
    pub hash: String,
    pub path: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashReport {
    pub algorithm: String,
    pub path: String,
    pub files_hashed: u64,
    pub bytes_hashed: u64,
    pub elapsed_ms: f64,
    pub throughput_mib_s: f64,
    pub combined_hash: String,
    pub entries: Vec<FileHashEntry>,
}

fn collect_regular_files(root: &Path) -> ShimResult<Vec<(PathBuf, u64)>> {
    let meta = fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() {
        return Err(ShimError::InvalidArgument(format!(
            "refusing to hash symlink directly: {}",
            root.display()
        )));
    }
    if meta.is_file() {
        return Ok(vec![(root.to_path_buf(), meta.len())]);
    }
    if !meta.is_dir() {
        return Err(ShimError::InvalidArgument(format!(
            "path is neither a file nor directory: {}",
            root.display()
        )));
    }

    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            let ft = m.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                // Skip NTFS junctions/reparse directories to avoid cycles.
                if (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0 {
                    stack.push(p);
                }
            } else if ft.is_file() {
                files.push((p, m.len()));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

fn run_in_rayon_pool<F, R>(threads: Option<usize>, op: F) -> ShimResult<R>
where
    F: FnOnce() -> ShimResult<R> + Send,
    R: Send,
{
    match threads.filter(|&n| n > 0) {
        Some(n) => {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(n)
                .build()
                .map_err(|e| ShimError::InvalidArgument(format!("rayon pool error: {e}")))?;
            pool.install(op)
        }
        None => op(),
    }
}

pub fn hash_path(path: &Path, algo: HashAlgo, threads: Option<usize>) -> ShimResult<HashReport> {
    let start = Instant::now();
    let files = collect_regular_files(path)?;
    let algo_str = algo.as_upper_str();

    let entries: Vec<FileHashEntry> = run_in_rayon_pool(threads, || {
        files
            .par_iter()
            .map(|(file_path, meta_bytes)| {
                let (hash_hex, bytes) = match algo {
                    HashAlgo::Blake3 => {
                        let h = hash_file_blake3(file_path)?;
                        (h.to_hex().to_string(), *meta_bytes)
                    }
                    HashAlgo::Sha256 => hash_file_sha256(file_path)?,
                };
                Ok(FileHashEntry {
                    algorithm: algo_str.to_string(),
                    hash: hash_hex,
                    path: file_path.display().to_string(),
                    bytes,
                })
            })
            .collect()
    })?;

    let bytes_hashed: u64 = entries.iter().map(|e| e.bytes).sum();
    let files_hashed = entries.len() as u64;

    let combined_hash = if entries.len() == 1 {
        entries[0].hash.clone()
    } else {
        match algo {
            HashAlgo::Blake3 => {
                let mut h = blake3::Hasher::new();
                for entry in &entries {
                    h.update(entry.hash.as_bytes());
                    h.update(b"\0");
                    h.update(entry.path.as_bytes());
                    h.update(b"\n");
                }
                h.finalize().to_hex().to_string()
            }
            HashAlgo::Sha256 => {
                let mut h = Sha256::new();
                for entry in &entries {
                    h.update(entry.hash.as_bytes());
                    h.update(b"\0");
                    h.update(entry.path.as_bytes());
                    h.update(b"\n");
                }
                encode_hex_lower(&h.finalize())
            }
        }
    };

    let elapsed_secs = start.elapsed().as_secs_f64();
    let throughput_mib_s = if elapsed_secs > 0.0 {
        (bytes_hashed as f64 / (1024.0 * 1024.0)) / elapsed_secs
    } else {
        0.0
    };

    Ok(HashReport {
        algorithm: algo_str.to_string(),
        path: path.display().to_string(),
        files_hashed,
        bytes_hashed,
        elapsed_ms: elapsed_secs * 1000.0,
        throughput_mib_s,
        combined_hash,
        entries,
    })
}

// ============================================================================
// Multi-call CLI (`wt.exe`) + `argv[0]` Applet Dispatch
// ============================================================================

const KNOWN_APPLETS: &[&str] = &[
    "hash", "zip", "unzip", "pack", "unpack", "find", "grep", "rm", "dupes", "copy", "top", "sys",
];

/// Resolves `argv[0]` for BusyBox-style multicall invocation (e.g. `wt-hash.exe`, `hash.exe`).
///
/// When invoked as `wt.exe` (or `wt`), arguments are passed straight through to `clap`.
#[must_use]
pub fn resolve_multicall_args<I, S>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut raw: Vec<OsString> = args.into_iter().map(Into::into).collect();
    if raw.is_empty() {
        raw.push(OsString::from("wt"));
        return raw;
    }

    let stem = Path::new(&raw[0])
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let candidate = stem
        .strip_prefix("wt-")
        .or_else(|| stem.strip_prefix("wt_"))
        .unwrap_or(stem.as_str());

    if KNOWN_APPLETS.contains(&candidate) {
        let already_named = raw
            .get(1)
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case(candidate));
        if !already_named {
            let mut out = Vec::with_capacity(raw.len() + 1);
            out.push(OsString::from("wt"));
            out.push(OsString::from(candidate));
            out.extend(raw.into_iter().skip(1));
            return out;
        }
    }

    raw
}

#[derive(Debug, Parser)]
#[command(
    name = "wt",
    version,
    about = "WinTurbo unified multi-call Windows accelerator (hash, zip/unzip, pack/unpack, find, grep, rm, dupes, copy, top, sys)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Parallel BLAKE3 / SHA-256 file and directory hasher.
    Hash {
        /// Target file or directory.
        path: PathBuf,
        /// Hash algorithm (blake3 or sha256).
        #[arg(long, value_enum, default_value_t = HashAlgo::Blake3)]
        algo: HashAlgo,
        /// Worker threads (defaults to all logical CPUs).
        #[arg(long)]
        threads: Option<usize>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Pack a file or directory into a .zip archive in parallel.
    Zip {
        /// Source file or directory.
        src: PathBuf,
        /// Destination .zip archive.
        dst: PathBuf,
        /// Deflate compression level (0..9, default 6).
        #[arg(long)]
        level: Option<i32>,
        /// Worker threads.
        #[arg(long)]
        threads: Option<usize>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Extract a .zip (or .zst / .lz4) archive into a destination directory.
    Unzip {
        /// Source archive.
        archive: PathBuf,
        /// Destination extraction directory.
        dst_dir: PathBuf,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Pack a file or directory into .zst, .lz4, or .zip in parallel.
    Pack {
        /// Source file or directory.
        src: PathBuf,
        /// Destination archive (.zst, .tar.zst, .lz4, .tar.lz4, or .zip).
        dst: PathBuf,
        /// Compression level.
        #[arg(long)]
        level: Option<i32>,
        /// Worker threads.
        #[arg(long)]
        threads: Option<usize>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Unpack a .zst, .lz4, or .zip archive into dst_dir.
    Unpack {
        /// Source archive.
        archive: PathBuf,
        /// Destination extraction directory.
        dst_dir: PathBuf,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Fast NTFS MFT / USN index file search.
    Find {
        /// Optional positional search pattern.
        #[arg(value_name = "PATTERN", conflicts_with = "pattern_flag")]
        pattern_pos: Option<String>,
        /// Substring search pattern (case-insensitive).
        #[arg(short = 'p', long = "pattern", conflicts_with = "pattern_pos")]
        pattern_flag: Option<String>,
        /// NTFS volume letter (e.g. C, D).
        #[arg(short, long, default_value = "C")]
        volume: String,
        /// Comma-separated NTFS volume letters (e.g. C,D). Overrides --volume.
        #[arg(long, value_delimiter = ',')]
        volumes: Vec<String>,
        /// Maximum number of matches.
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
        /// Named Pipe endpoint for live WinTurboIndex service.
        #[arg(long, default_value = DEFAULT_PIPE_NAME)]
        pipe: String,
        /// Skip Named Pipe daemon and scan NTFS MFT directly.
        #[arg(long)]
        direct: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Parallel SIMD/mmap text search across files and directories.
    Grep {
        /// Target file or directory.
        path: PathBuf,
        /// Positional literal pattern.
        #[arg(value_name = "PATTERN", conflicts_with_all = ["pattern_flag", "patterns", "regex"])]
        pattern_pos: Option<String>,
        /// Literal pattern flag.
        #[arg(short = 'p', long = "pattern", conflicts_with_all = ["pattern_pos", "patterns", "regex"])]
        pattern_flag: Option<String>,
        /// Comma-separated multi-pattern list (Aho-Corasick).
        #[arg(long, value_delimiter = ',', conflicts_with_all = ["pattern_pos", "pattern_flag", "regex"])]
        patterns: Option<Vec<String>>,
        /// Byte regex expression.
        #[arg(short = 'e', long, conflicts_with_all = ["pattern_pos", "pattern_flag", "patterns"])]
        regex: Option<String>,
        /// Count matches only without materializing line previews.
        #[arg(long)]
        count_only: bool,
        /// Compute and display 1-based line numbers.
        #[arg(short = 'n', long)]
        lines: bool,
        /// Include N lines of before/after context.
        #[arg(short = 'C', long, default_value_t = 0)]
        context: usize,
        /// Maximum number of hits to materialize.
        #[arg(long = "max-hits", visible_alias = "limit", default_value_t = 100)]
        max_hits: usize,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Parallel Win32 directory/file removal with reparse-point safety.
    Rm {
        /// Target path(s) to remove.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Clear READONLY attributes and ignore non-existent paths.
        #[arg(short, long)]
        force: bool,
        /// Traverse and count without deleting anything on disk.
        #[arg(long)]
        dry_run: bool,
        /// Skip junctions/symlinks without unlinking them.
        #[arg(long)]
        no_unlink_reparse: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Multi-stage parallel BLAKE3 duplicate file finder.
    Dupes {
        /// Root directory to scan.
        path: PathBuf,
        /// Minimum file size in bytes (default: 1).
        #[arg(long, default_value_t = 1)]
        min_size: u64,
        /// Include 0-byte empty files (implies --min-size 0).
        #[arg(long)]
        include_empty: bool,
        /// Follow symlinks/junctions (disabled by default).
        #[arg(long)]
        follow_reparse: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// IOCP parallel copy/sync engine with optional BLAKE3 verification.
    Copy {
        /// Source file or directory.
        src: PathBuf,
        /// Destination file or directory.
        dst: PathBuf,
        /// Incremental sync (skip matching size/mtime files).
        #[arg(long)]
        sync: bool,
        /// Verify BLAKE3 digest of copied files.
        #[arg(long)]
        verify_blake3: bool,
        /// Verify BLAKE3 digest when checking sync skips.
        #[arg(long)]
        verify_sync_hash: bool,
        /// Opt-in Windows 11 IoRing hint.
        #[arg(long)]
        ioring: bool,
        /// Worker threads.
        #[arg(long)]
        workers: Option<usize>,
        /// IOCP queue depth.
        #[arg(long)]
        queue_depth: Option<usize>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Interactive real-time process & NT telemetry TUI.
    Top {
        /// Refresh interval in milliseconds.
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// Sort column (cpu|ram|io|handles|pid).
        #[arg(long, default_value = "cpu")]
        sort: SortColumn,
        /// Initial process name filter.
        #[arg(long, default_value = "")]
        filter: String,
        /// Render one frame and exit.
        #[arg(long)]
        once: bool,
        /// Allow process control actions on protected PIDs.
        #[arg(long)]
        force: bool,
        /// Maximum process rows to display.
        #[arg(long, default_value_t = 64)]
        limit: usize,
    },

    /// Capture an instant NT system & process snapshot.
    Sys {
        /// Number of top processes by private working set.
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

pub fn run_from_args<I, S>(args: I) -> ShimResult<()>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let resolved = resolve_multicall_args(args);
    let cli = Cli::parse_from(resolved);

    match cli.command {
        Commands::Hash {
            path,
            algo,
            threads,
            json,
        } => cmd_hash(&path, algo, threads, json),
        Commands::Zip {
            src,
            dst,
            level,
            threads,
            json,
        } => cmd_pack(&src, &dst, level, threads, json, true),
        Commands::Unzip {
            archive,
            dst_dir,
            json,
        } => cmd_unpack(&archive, &dst_dir, json),
        Commands::Pack {
            src,
            dst,
            level,
            threads,
            json,
        } => cmd_pack(&src, &dst, level, threads, json, false),
        Commands::Unpack {
            archive,
            dst_dir,
            json,
        } => cmd_unpack(&archive, &dst_dir, json),
        Commands::Find {
            pattern_pos,
            pattern_flag,
            volume,
            volumes,
            limit,
            pipe,
            direct,
            json,
        } => cmd_find(
            pattern_flag.or(pattern_pos).as_deref(),
            &volume,
            &volumes,
            limit,
            &pipe,
            direct,
            json,
        ),
        Commands::Grep {
            path,
            pattern_pos,
            pattern_flag,
            patterns,
            regex,
            count_only,
            lines,
            context,
            max_hits,
            json,
        } => {
            let query = if let Some(p) = pattern_flag.or(pattern_pos) {
                SearchQuery::Literal(p)
            } else if let Some(ps) = patterns {
                SearchQuery::Multi(ps)
            } else if let Some(rx) = regex {
                SearchQuery::Regex(rx)
            } else {
                return Err(ShimError::InvalidArgument(
                    "specify <PATTERN>, -p/--pattern, --patterns, or -e/--regex".to_string(),
                ));
            };
            cmd_grep(
                &path,
                &query,
                &SearchOptions {
                    count_only,
                    max_hits,
                    show_lines: lines,
                    context_lines: context,
                },
                json,
            )
        }
        Commands::Rm {
            paths,
            force,
            dry_run,
            no_unlink_reparse,
            json,
        } => cmd_rm(
            &paths,
            &RemoveOptions {
                force,
                dry_run,
                unlink_reparse_points: !no_unlink_reparse,
            },
            json,
        ),
        Commands::Dupes {
            path,
            min_size,
            include_empty,
            follow_reparse,
            json,
        } => cmd_dupes(
            &path,
            &DupOptions {
                min_size: if include_empty { 0 } else { min_size },
                include_empty,
                follow_reparse_points: follow_reparse,
            },
            json,
        ),
        Commands::Copy {
            src,
            dst,
            sync,
            verify_blake3,
            verify_sync_hash,
            ioring,
            workers,
            queue_depth,
            json,
        } => cmd_copy(
            &src,
            &dst,
            &CopyConfig {
                verify_blake3,
                workers,
                queue_depth,
                sync,
                verify_sync_hash,
                mtime_tolerance_100ns: 0,
                use_ioring: ioring,
            },
            json,
        ),
        Commands::Top {
            interval_ms,
            sort,
            filter,
            once,
            force,
            limit,
        } => {
            let _ = install_ctrl_handler();
            run_tui(TuiConfig {
                interval_ms,
                sort_by: sort,
                descending: true,
                filter,
                once,
                force,
                limit,
            })?;
            Ok(())
        }
        Commands::Sys { top, json } => cmd_sys(top, json),
    }
}

fn cmd_hash(path: &Path, algo: HashAlgo, threads: Option<usize>, json: bool) -> ShimResult<()> {
    let report = hash_path(path, algo, threads)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for entry in &report.entries {
            println!("{}  {}", entry.hash, entry.path);
        }
        if report.files_hashed > 1 {
            println!(
                "combined({})={} | files={} bytes={} elapsed={:.2} ms ({:.1} MiB/s)",
                report.algorithm,
                report.combined_hash,
                report.files_hashed,
                report.bytes_hashed,
                report.elapsed_ms,
                report.throughput_mib_s,
            );
        }
    }
    Ok(())
}

fn cmd_pack(
    src: &Path,
    dst: &Path,
    level: Option<i32>,
    threads: Option<usize>,
    json: bool,
    require_zip_ext: bool,
) -> ShimResult<()> {
    if require_zip_ext
        && !dst
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
    {
        return Err(ShimError::InvalidArgument(format!(
            "destination for `wt zip` must end with .zip: {}",
            dst.display()
        )));
    }
    let report = pack(src, dst, PackOptions { level, threads })?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "packed {:?} {} -> {} | files={} dirs={} raw={}B archive={}B ratio={:.2}x in {} ms",
            report.format,
            report.src,
            report.dst,
            report.files_packed,
            report.dirs_packed,
            report.raw_bytes,
            report.archive_bytes,
            report.ratio,
            report.elapsed_ms,
        );
    }
    Ok(())
}

fn cmd_unpack(archive: &Path, dst_dir: &Path, json: bool) -> ShimResult<()> {
    let report = unpack(archive, dst_dir)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "unpacked {:?} {} -> {} | files={} dirs={} bytes={} in {} ms",
            report.format,
            report.archive,
            report.dst_dir,
            report.files_extracted,
            report.dirs_created,
            report.extracted_bytes,
            report.elapsed_ms,
        );
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct FindOutput {
    source: &'static str,
    pattern: String,
    elapsed_us: u64,
    hits: Vec<QueryHit>,
}

fn cmd_find(
    pattern: Option<&str>,
    volume: &str,
    volumes: &[String],
    limit: usize,
    pipe: &str,
    direct: bool,
    json: bool,
) -> ShimResult<()> {
    let pat = pattern.unwrap_or("");
    let explicit_volumes = !volumes.is_empty();

    if !direct && !explicit_volumes {
        if let Ok(PipeResponse::Hits { hits, elapsed_us }) = send_pipe_request(
            pipe,
            &PipeRequest::Query {
                pattern: pat.to_string(),
                limit,
            },
        ) {
            let vol_prefix = format!("{}:\\", parse_volume_letter(volume)?);
            let filtered: Vec<QueryHit> = hits
                .into_iter()
                .filter(|h| {
                    h.path
                        .get(..3)
                        .is_some_and(|p| p.eq_ignore_ascii_case(&vol_prefix))
                })
                .collect();
            return print_find_output(
                FindOutput {
                    source: "named_pipe",
                    pattern: pat.to_string(),
                    elapsed_us,
                    hits: filtered,
                },
                json,
            );
        }
    }

    let t0 = Instant::now();
    let letters = if volumes.is_empty() {
        vec![parse_volume_letter(volume)?]
    } else {
        parse_volume_list(&volumes.join(","))?
    };

    let mut multi = MultiVolumeIndex::new();
    let mut _handles = Vec::with_capacity(letters.len());
    for letter in letters {
        let (handle, index) = load_or_build_index(letter, None)?;
        _handles.push(handle);
        multi.add_volume(index);
    }
    let hits = multi.query(pat, limit)?;
    let elapsed_us = t0.elapsed().as_micros() as u64;

    print_find_output(
        FindOutput {
            source: "direct_mft",
            pattern: pat.to_string(),
            elapsed_us,
            hits,
        },
        json,
    )
}

fn print_find_output(out: FindOutput, json: bool) -> ShimResult<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        for hit in &out.hits {
            println!("{}", hit.path);
        }
    }
    Ok(())
}

fn cmd_grep(
    path: &Path,
    query: &SearchQuery,
    opts: &SearchOptions,
    json: bool,
) -> ShimResult<()> {
    let report = search_path_with_options(path, query, opts)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "engine={:?} files={} bytes={} matches={} elapsed={:.2}ms throughput={:.2} GiB/s",
            report.engine,
            report.files_scanned,
            report.bytes_scanned,
            report.total_matches,
            report.elapsed_ms,
            report.throughput_gib_s,
        );
        for hit in &report.hits {
            for before in &hit.context_before {
                println!("  - {before}");
            }
            match hit.line_number {
                Some(ln) => println!("{}:{}: {}", hit.file, ln, hit.line_preview),
                None => println!("{}@{}: {}", hit.file, hit.offset, hit.line_preview),
            }
            for after in &hit.context_after {
                println!("  + {after}");
            }
            if !hit.context_before.is_empty() || !hit.context_after.is_empty() {
                println!("--");
            }
        }
    }
    Ok(())
}

fn cmd_rm(paths: &[PathBuf], opts: &RemoveOptions, json: bool) -> ShimResult<()> {
    let report = if paths.len() == 1 {
        fast_remove_dir_all(&paths[0], opts)?
    } else {
        fast_remove_paths(paths, opts)?
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let mode = if report.dry_run { "DRY-RUN " } else { "" };
        println!(
            "{}removed files={} dirs={} reparse_unlinked={} bytes={} elapsed={:.2} ms",
            mode,
            report.files_deleted,
            report.dirs_deleted,
            report.reparse_points_unlinked,
            report.bytes_removed,
            report.elapsed_ms,
        );
    }
    Ok(())
}

fn cmd_dupes(path: &Path, opts: &DupOptions, json: bool) -> ShimResult<()> {
    let report = find_duplicates(path, opts)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "scanned={} files ({} bytes) | groups={} reclaimable={} bytes | elapsed={:.2} ms",
            report.files_scanned,
            report.total_bytes_scanned,
            report.duplicate_groups.len(),
            report.total_reclaimable_bytes,
            report.elapsed_ms,
        );
        for grp in &report.duplicate_groups {
            println!(
                "  [{} B | blake3={} | {} files]",
                grp.size_bytes,
                &grp.blake3[..16.min(grp.blake3.len())],
                grp.files.len()
            );
            for f in &grp.files {
                println!("    {}", f.path.display());
            }
        }
    }
    Ok(())
}

fn cmd_copy(src: &Path, dst: &Path, cfg: &CopyConfig, json: bool) -> ShimResult<()> {
    let report = copy_path(src, dst, cfg)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "engine={} | files={} skipped={} bytes={} | {:.2} ms | {:.1} MiB/s | verified={}",
            report.engine,
            report.files_copied,
            report.files_skipped,
            report.bytes_copied,
            report.elapsed_ms,
            report.throughput_mib_s,
            report.verified_blake3,
        );
    }
    Ok(())
}

fn cmd_sys(top: usize, json: bool) -> ShimResult<()> {
    let mut pdh = OwnedPdhQuery::open().ok();
    let snap = capture_snapshot(pdh.as_mut(), top)?;
    let self_metrics = collect_self_metrics()?;
    if json {
        let payload = serde_json::json!({
            "snapshot": snap,
            "self_metrics": self_metrics,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        let cpu = snap.pdh.map_or(0.0, |p| p.cpu_total_pct);
        println!(
            "procs={} threads={} handles={} cpu={:.1}% ws={:.1} MiB priv_ws={:.1} MiB query={} us",
            snap.process_count,
            snap.total_threads,
            snap.total_handles,
            cpu,
            snap.total_working_set_bytes as f64 / (1024.0 * 1024.0),
            snap.total_private_working_set_bytes as f64 / (1024.0 * 1024.0),
            snap.query_elapsed_us,
        );
        for p in &snap.top_processes {
            println!(
                "  PID {:>6} | {:<28} | {:>7.1} MiB | thr {:>4} | hnd {:>5}",
                p.pid,
                p.name,
                p.private_working_set_bytes as f64 / (1024.0 * 1024.0),
                p.threads,
                p.handles,
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("win_cli_shims_test_{label}_{pid}_{seq}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fast_remove_dir_all(
                &self.path,
                &RemoveOptions {
                    force: true,
                    dry_run: false,
                    unlink_reparse_points: true,
                },
            );
        }
    }

    #[test]
    fn sha256_nist_vectors() {
        // Empty string
        assert_eq!(
            encode_hex_lower(&Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // "abc"
        assert_eq!(
            encode_hex_lower(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Two-block NIST message (448 bits)
        assert_eq!(
            encode_hex_lower(&Sha256::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // 1,000,000 repetitions of 'a' (NIST CAVP long message)
        let mut h = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        assert_eq!(
            encode_hex_lower(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn hash_path_blake3_and_sha256_directory_roundtrip() {
        let tmp = TempDirGuard::new("hash_dir");
        let sub = tmp.path().join("nested");
        fs::create_dir_all(&sub).expect("create nested");

        let f1 = tmp.path().join("alpha.txt");
        let f2 = sub.join("beta.bin");
        fs::write(&f1, b"abc").expect("write alpha");
        fs::write(&f2, vec![0x42u8; 64 * 1024]).expect("write beta");

        let b3 = hash_path(tmp.path(), HashAlgo::Blake3, Some(2)).expect("blake3 dir hash");
        assert_eq!(b3.algorithm, "BLAKE3");
        assert_eq!(b3.files_hashed, 2);
        assert_eq!(b3.bytes_hashed, 3 + 64 * 1024);
        assert_eq!(b3.entries.len(), 2);

        let f1_expected_b3 = hash_file_blake3(&f1).expect("f1 b3").to_hex().to_string();
        assert_eq!(b3.entries[0].hash, f1_expected_b3);

        let sha = hash_path(tmp.path(), HashAlgo::Sha256, Some(2)).expect("sha256 dir hash");
        assert_eq!(sha.algorithm, "SHA256");
        assert_eq!(sha.files_hashed, 2);
        assert_eq!(
            sha.entries[0].hash,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let single = hash_path(&f1, HashAlgo::Sha256, None).expect("single file sha256");
        assert_eq!(single.files_hashed, 1);
        assert_eq!(single.combined_hash, single.entries[0].hash);
    }

    #[test]
    fn zip_unzip_roundtrip_via_win_compress() {
        let tmp = TempDirGuard::new("zip_roundtrip");
        let src = tmp.path().join("src");
        let out_dir = tmp.path().join("out");
        let archive = tmp.path().join("bundle.zip");
        fs::create_dir_all(src.join("sub")).expect("create src");
        fs::write(src.join("hello.txt"), b"hello winturbo zip").expect("write hello");
        let mut big = File::create(src.join("sub/data.bin")).expect("create data");
        big.write_all(&vec![0xABu8; 16_384]).expect("write data");
        drop(big);

        cmd_pack(&src, &archive, Some(6), Some(2), false, true).expect("wt zip");
        assert!(archive.exists());

        cmd_unpack(&archive, &out_dir, false).expect("wt unzip");
        assert_eq!(
            fs::read(out_dir.join("hello.txt")).expect("read hello"),
            b"hello winturbo zip"
        );
        assert_eq!(
            fs::read(out_dir.join("sub/data.bin")).expect("read data"),
            vec![0xABu8; 16_384]
        );
    }

    #[test]
    fn grep_dupes_copy_rm_smoke() {
        let tmp = TempDirGuard::new("multi_smoke");
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(&src).expect("create src");
        fs::write(src.join("a.log"), b"line1\nERROR boom\nline3\n").expect("write a.log");
        fs::write(src.join("b.log"), b"line1\nERROR boom\nline3\n").expect("write b.log");

        // grep
        let grep_rep = search_path_with_options(
            &src,
            &SearchQuery::Literal("ERROR".to_string()),
            &SearchOptions {
                count_only: false,
                max_hits: 10,
                show_lines: true,
                context_lines: 1,
            },
        )
        .expect("grep");
        assert_eq!(grep_rep.total_matches, 2);
        assert_eq!(grep_rep.hits[0].line_number, Some(2));

        // dupes
        let dup_rep = find_duplicates(&src, &DupOptions::default()).expect("dupes");
        assert_eq!(dup_rep.duplicate_groups.len(), 1);

        // copy
        cmd_copy(
            &src,
            &dst,
            &CopyConfig {
                verify_blake3: true,
                ..Default::default()
            },
            false,
        )
        .expect("copy");
        assert!(dst.join("a.log").exists());

        // rm dry-run then real
        cmd_rm(
            std::slice::from_ref(&dst),
            &RemoveOptions {
                force: true,
                dry_run: true,
                unlink_reparse_points: true,
            },
            false,
        )
        .expect("rm dry-run");
        assert!(dst.exists());

        cmd_rm(std::slice::from_ref(&dst), &RemoveOptions::default(), false).expect("rm real");
        assert!(!dst.exists());
    }

    #[test]
    fn multicall_argv0_resolution() {
        let direct = resolve_multicall_args(["wt.exe", "hash", "C:\\tmp"]);
        assert_eq!(direct, vec!["wt.exe", "hash", "C:\\tmp"]);

        let prefixed = resolve_multicall_args(["C:\\tools\\wt-hash.exe", "C:\\tmp", "--json"]);
        assert_eq!(prefixed, vec!["wt", "hash", "C:\\tmp", "--json"]);

        let bare = resolve_multicall_args(["grep.exe", ".", "needle"]);
        assert_eq!(bare, vec!["wt", "grep", ".", "needle"]);

        let parse_check = Cli::try_parse_from(resolve_multicall_args([
            "wt-zip.exe",
            "src_dir",
            "out.zip",
            "--level",
            "3",
        ]));
        assert!(parse_check.is_ok());
    }
}
