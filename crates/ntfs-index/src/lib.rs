#![cfg(windows)]

use std::collections::BinaryHeap;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use memchr::memmem;
use memmap2::Mmap;
use rustc_hash::{FxBuildHasher, FxHashMap};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{to_wide_null, OwnedHandle, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_JOURNAL_ENTRY_DELETED, ERROR_JOURNAL_NOT_ACTIVE,
    ERROR_NO_DATA, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, GetFileInformationByHandle, MoveFileExW, ReadFile, WriteFile,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Ioctl::{
    CREATE_USN_JOURNAL_DATA, FSCTL_CREATE_USN_JOURNAL, FSCTL_ENUM_USN_DATA,
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, MFT_ENUM_DATA_V0, READ_USN_JOURNAL_DATA_V0,
    USN_JOURNAL_DATA_V0, USN_REASON_BASIC_INFO_CHANGE, USN_REASON_FILE_CREATE,
    USN_REASON_FILE_DELETE, USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::IO::DeviceIoControl;

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\win-turbo-index";
const NTFS_ROOT_RECORD_INDEX: u64 = 5;
const NTFS_FRN_INDEX_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
const ENUM_BUFFER_BYTES: usize = 1024 * 1024;
const READ_BUFFER_BYTES: usize = 256 * 1024;
const MAX_PATH_DEPTH: usize = 256;
const PIPE_IO_BUF_BYTES: u32 = 64 * 1024;
const MAX_PIPE_REQUEST_BYTES: usize = 64 * 1024;

const SNAPSHOT_MAGIC: [u8; 8] = *b"WTNIDX01";
const SNAPSHOT_VERSION: u32 = 1;
const SNAPSHOT_HEADER_BYTES: usize = 128;
const SNAPSHOT_HASH_OFFSET: usize = 96;
const SNAPSHOT_FLAG_HAS_LOWER_POOL: u8 = 0x01;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SnapshotHeader {
    magic: [u8; 8],
    version: u32,
    volume_char: u8,
    flags: u8,
    _pad0: [u8; 2],
    volume_serial: u32,
    _pad1: u32,
    root_frn: u64,
    journal_id: u64,
    next_usn: i64,
    record_count: u64,
    names_pool_len: u64,
    names_lower_pool_len: u64,
    records_offset: u64,
    names_offset: u64,
    names_lower_offset: u64,
    blake3_hash: [u8; 32],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SnapshotRecord {
    frn: u64,
    parent_frn: u64,
    name_offset: u32,
    attributes: u32,
    name_len: u16,
    _pad: [u8; 6],
}

const _: () = assert!(cfg!(target_endian = "little"));
const _: () = assert!(size_of::<SnapshotHeader>() == SNAPSHOT_HEADER_BYTES);
const _: () = assert!(size_of::<SnapshotRecord>() == 32);

/// Erreurs de l'indexeur NTFS et du serveur Named Pipe.
#[derive(Debug, Error)]
pub enum IndexError {
    #[error("Invalid volume letter '{0}' (expected A-Z)")]
    InvalidVolume(String),

    #[error(transparent)]
    Win(#[from] WinError),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Pipe protocol error: {0}")]
    Protocol(String),

    #[error("USN journal entry deleted (full resync required)")]
    JournalEntryDeleted,
}

impl IndexError {
    /// Indique si l'erreur signale un journal USN tronqué, recréé ou désynchronisé nécessitant un rescan complet.
    pub fn is_journal_desync(&self) -> bool {
        match self {
            Self::JournalEntryDeleted => true,
            Self::Win(win_err) => matches!(
                win_err.win32_code(),
                Some(c) if c == ERROR_JOURNAL_ENTRY_DELETED.0 || c == ERROR_JOURNAL_NOT_ACTIVE.0
            ),
            _ => false,
        }
    }
}

pub type IndexResult<T> = Result<T, IndexError>;

/// Enregistrement USN_RECORD_V2 décodé sans `unsafe` ni problème d'alignement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUsnRecord {
    pub frn: u64,
    pub parent_frn: u64,
    pub usn: i64,
    pub reason: u32,
    pub attributes: u32,
    pub name: String,
}

/// Résultat d'une requête sur l'index.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QueryHit {
    pub frn: u64,
    pub path: String,
    pub is_dir: bool,
    pub attributes: u32,
}

/// Statistiques de l'index en mémoire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexStats {
    pub volume: String,
    pub root_frn: u64,
    pub journal_id: u64,
    pub next_usn: i64,
    pub entry_count: usize,
    pub total_slots: usize,
    pub name_pool_bytes: usize,
    pub initial_scan_ms: f64,
    pub deltas_applied: u64,
}

/// Requête JSON newline-delimited envoyée sur le Named Pipe.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum PipeRequest {
    Query {
        pattern: String,
        #[serde(default = "default_limit")]
        limit: usize,
    },
    Stats,
    DumpPaths {
        #[serde(default)]
        limit: Option<usize>,
    },
    Ping,
}

fn default_limit() -> usize {
    50
}

/// Réponse JSON newline-delimited renvoyée par le serveur Named Pipe.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PipeResponse {
    Hits {
        hits: Vec<QueryHit>,
        elapsed_us: u64,
    },
    Stats {
        stats: IndexStats,
    },
    Paths {
        paths: Vec<String>,
    },
    Pong,
    Error {
        message: String,
    },
}

// ============================================================================
// Arène Structure-of-Arrays (SoA) : FRN -> ParentFRN + offset UTF-8 compact
// ============================================================================

/// Index NTFS en mémoire organisé en Structure-of-Arrays pour minimiser les cache misses
/// et éliminer les allocations heap par fichier.
#[derive(Debug)]
pub struct NtfsIndex {
    volume_root: String,
    volume_serial: u32,
    root_frn: u64,
    journal_id: u64,
    next_usn: i64,
    initial_scan_ms: f64,
    deltas_applied: u64,

    frns: Vec<u64>,
    parent_frns: Vec<u64>,
    name_offsets: Vec<u32>,
    name_lens: Vec<u16>,
    attributes: Vec<u32>,
    alive: Vec<bool>,

    names_pool: String,
    names_lower_pool: String,

    frn_to_slot: FxHashMap<u64, u32>,
    free_slots: Vec<u32>,
}

impl NtfsIndex {
    /// Initialise une arène vide dimensionnée pour limiter les réallocations lors du scan MFT.
    pub fn with_capacity(volume_letter: char, root_frn: u64, capacity: usize) -> Self {
        let upper = volume_letter.to_ascii_uppercase();
        Self {
            volume_root: format!("{upper}:\\"),
            volume_serial: 0,
            root_frn,
            journal_id: 0,
            next_usn: 0,
            initial_scan_ms: 0.0,
            deltas_applied: 0,
            frns: Vec::with_capacity(capacity),
            parent_frns: Vec::with_capacity(capacity),
            name_offsets: Vec::with_capacity(capacity),
            name_lens: Vec::with_capacity(capacity),
            attributes: Vec::with_capacity(capacity),
            alive: Vec::with_capacity(capacity),
            names_pool: String::with_capacity(capacity.saturating_mul(24)),
            names_lower_pool: String::new(),
            frn_to_slot: FxHashMap::with_capacity_and_hasher(capacity, FxBuildHasher),
            free_slots: Vec::new(),
        }
    }

    /// Insère ou met à jour une entrée dans l'arène SoA.
    pub fn upsert(&mut self, frn: u64, parent_frn: u64, name: &str, attrs: u32) {
        if frn == self.root_frn {
            return;
        }
        let name_len_u16 = u16::try_from(name.len()).unwrap_or(u16::MAX);
        let safe_name = truncate_utf8(name, usize::from(name_len_u16));

        if let Some(&slot) = self.frn_to_slot.get(&frn) {
            let idx = slot as usize;
            self.parent_frns[idx] = parent_frn;
            self.attributes[idx] = attrs;
            self.alive[idx] = true;

            let current_name = self.slot_name(idx);
            if current_name != safe_name {
                let (offset, len) = self.append_name(safe_name);
                self.name_offsets[idx] = offset;
                self.name_lens[idx] = len;
            }
            return;
        }

        let (offset, len) = self.append_name(safe_name);
        if let Some(slot) = self.free_slots.pop() {
            let idx = slot as usize;
            self.frns[idx] = frn;
            self.parent_frns[idx] = parent_frn;
            self.name_offsets[idx] = offset;
            self.name_lens[idx] = len;
            self.attributes[idx] = attrs;
            self.alive[idx] = true;
            self.frn_to_slot.insert(frn, slot);
        } else {
            let slot = self.frns.len() as u32;
            self.frns.push(frn);
            self.parent_frns.push(parent_frn);
            self.name_offsets.push(offset);
            self.name_lens.push(len);
            self.attributes.push(attrs);
            self.alive.push(true);
            self.frn_to_slot.insert(frn, slot);
        }
    }

    /// Supprime une entrée par FRN en O(1) via tombstone et recyclage du slot.
    pub fn remove(&mut self, frn: u64) -> bool {
        if let Some(slot) = self.frn_to_slot.remove(&frn) {
            let idx = slot as usize;
            if self.alive[idx] {
                self.alive[idx] = false;
                self.free_slots.push(slot);
                return true;
            }
        }
        false
    }

    /// Applique un enregistrement USN delta reçu en temps réel.
    pub fn apply_usn_record(&mut self, rec: &ParsedUsnRecord) {
        let r = rec.reason;
        if (r & USN_REASON_FILE_DELETE) != 0 {
            self.remove(rec.frn);
            self.deltas_applied = self.deltas_applied.saturating_add(1);
            return;
        }

        if (r & USN_REASON_RENAME_OLD_NAME) != 0
            && (r & (USN_REASON_RENAME_NEW_NAME | USN_REASON_FILE_CREATE)) == 0
        {
            return;
        }

        if (r & (USN_REASON_FILE_CREATE
            | USN_REASON_RENAME_NEW_NAME
            | USN_REASON_BASIC_INFO_CHANGE))
            != 0
            || !self.frn_to_slot.contains_key(&rec.frn)
        {
            self.upsert(rec.frn, rec.parent_frn, &rec.name, rec.attributes);
            self.deltas_applied = self.deltas_applied.saturating_add(1);
        }
    }

    fn append_name(&mut self, name: &str) -> (u32, u16) {
        let offset = self.names_pool.len() as u32;
        self.names_pool.push_str(name);
        (offset, name.len() as u16)
    }

    #[inline]
    fn slot_name(&self, idx: usize) -> &str {
        let start = self.name_offsets[idx] as usize;
        let end = start + usize::from(self.name_lens[idx]);
        &self.names_pool[start..end]
    }

    #[allow(dead_code)]
    #[inline]
    fn slot_name_lower(&self, idx: usize) -> &str {
        let start = self.name_offsets[idx] as usize;
        let end = start + usize::from(self.name_lens[idx]);
        if end <= self.names_lower_pool.len() {
            &self.names_lower_pool[start..end]
        } else {
            &self.names_pool[start..end]
        }
    }

    #[inline]
    fn find_ascii_case_insensitive(hay: &[u8], needle_lower: &[u8]) -> Option<usize> {
        let nlen = needle_lower.len();
        if nlen == 0 {
            return Some(0);
        }
        if hay.len() < nlen {
            return None;
        }

        let b0 = needle_lower[0];
        let b0_upper = b0.to_ascii_uppercase();
        if nlen == 1 {
            return if b0 == b0_upper {
                memchr::memchr(b0, hay)
            } else {
                memchr::memchr2(b0, b0_upper, hay)
            };
        }

        let tail = &needle_lower[1..];
        let max_start = hay.len() - nlen;
        let mut offset = 0usize;
        while offset <= max_start {
            let search = &hay[offset..=max_start];
            let rel = if b0 == b0_upper {
                memchr::memchr(b0, search)?
            } else {
                memchr::memchr2(b0, b0_upper, search)?
            };
            let pos = offset + rel;
            if hay[pos + 1..pos + nlen].eq_ignore_ascii_case(tail) {
                return Some(pos);
            }
            offset = pos + 1;
        }
        None
    }

    #[inline]
    fn is_root(&self, frn: u64) -> bool {
        frn == self.root_frn || (frn & NTFS_FRN_INDEX_MASK) == NTFS_ROOT_RECORD_INDEX
    }

    /// Résout le chemin complet (`C:\dir\sub\file.ext`) en remontant la chaîne de `ParentFRN`.
    pub fn resolve_path(&self, frn: u64) -> Option<String> {
        if self.is_root(frn) {
            return Some(self.volume_root.clone());
        }

        let mut segments: Vec<&str> = Vec::with_capacity(12);
        let mut current = frn;
        let mut total_len = self.volume_root.len();

        for _ in 0..MAX_PATH_DEPTH {
            if self.is_root(current) {
                let mut out = String::with_capacity(total_len);
                out.push_str(&self.volume_root);
                for (i, seg) in segments.iter().rev().enumerate() {
                    if i > 0 {
                        out.push('\\');
                    }
                    out.push_str(seg);
                }
                return Some(out);
            }

            let &slot = self.frn_to_slot.get(&current)?;
            let idx = slot as usize;
            if !self.alive[idx] {
                return None;
            }

            let seg = self.slot_name(idx);
            total_len += seg.len() + 1;
            segments.push(seg);

            let parent = self.parent_frns[idx];
            if parent == current {
                return None;
            }
            current = parent;
        }
        None
    }

    /// Recherche par sous-chaîne insensible à la casse (chemin SIMD `memchr::memmem` pour l'ASCII),
    /// classée par pertinence (correspondance exacte > préfixe > sous-chaîne).
    pub fn query(&self, pattern: &str, limit: usize) -> Vec<QueryHit> {
        self.query_ranked(pattern, limit)
            .into_iter()
            .map(|(_, hit)| hit)
            .collect()
    }

    /// Recherche classée retournant `(rank_key, QueryHit)` pour fusion multi-volumes sans sur-allocation.
    pub fn query_ranked(&self, pattern: &str, limit: usize) -> Vec<(u64, QueryHit)> {
        if limit == 0 {
            return Vec::new();
        }

        if pattern.is_empty() {
            let mut hits = Vec::with_capacity(limit.min(256));
            for idx in 0..self.frns.len() {
                if !self.alive[idx] {
                    continue;
                }
                let frn = self.frns[idx];
                if let Some(path) = self.resolve_path(frn) {
                    let attrs = self.attributes[idx];
                    hits.push((
                        0u64,
                        QueryHit {
                            frn,
                            path,
                            is_dir: (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0,
                            attributes: attrs,
                        },
                    ));
                    if hits.len() >= limit {
                        break;
                    }
                }
            }
            return hits;
        }

        let candidate_cap = limit.saturating_add(16).max(limit);
        let mut heap: BinaryHeap<(u64, usize)> = BinaryHeap::with_capacity(candidate_cap.min(1024));

        if pattern.is_ascii() {
            let needle = pattern.to_ascii_lowercase();
            let needle_bytes = needle.as_bytes();
            let has_alpha = needle_bytes.iter().any(u8::is_ascii_alphabetic);
            let finder = (!has_alpha).then(|| memmem::Finder::new(needle_bytes));
            for idx in 0..self.frns.len() {
                if !self.alive[idx] {
                    continue;
                }
                let name = self.slot_name(idx);
                if name.is_ascii() {
                    let hay = name.as_bytes();
                    let found = match &finder {
                        Some(f) => f.find(hay),
                        None => Self::find_ascii_case_insensitive(hay, needle_bytes),
                    };
                    if let Some(pos) = found {
                        let key = compute_rank_key(hay.len(), needle_bytes.len(), pos);
                        push_top_candidate(&mut heap, (key, idx), candidate_cap);
                    }
                } else {
                    let lowered = name.to_lowercase();
                    if let Some(pos) = lowered.find(&needle) {
                        let key = compute_rank_key(lowered.len(), needle.len(), pos);
                        push_top_candidate(&mut heap, (key, idx), candidate_cap);
                    }
                }
            }
        } else {
            let needle = pattern.to_lowercase();
            for idx in 0..self.frns.len() {
                if !self.alive[idx] {
                    continue;
                }
                let lowered = self.slot_name(idx).to_lowercase();
                if let Some(pos) = lowered.find(&needle) {
                    let key = compute_rank_key(lowered.len(), needle.len(), pos);
                    push_top_candidate(&mut heap, (key, idx), candidate_cap);
                }
            }
        }

        let sorted = heap.into_sorted_vec();
        let mut hits = Vec::with_capacity(limit.min(sorted.len()));
        for (key, idx) in sorted {
            let frn = self.frns[idx];
            if let Some(path) = self.resolve_path(frn) {
                let attrs = self.attributes[idx];
                hits.push((
                    key,
                    QueryHit {
                        frn,
                        path,
                        is_dir: (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0,
                        attributes: attrs,
                    },
                ));
                if hits.len() >= limit {
                    break;
                }
            }
        }
        hits
    }

    /// Exporte tous les chemins résolus (triés), utile pour l'oracle différentiel sur VHDX (Gate 1).
    pub fn export_all_paths(&self, limit: Option<usize>) -> Vec<String> {
        let mut out = Vec::with_capacity(self.frn_to_slot.len());
        for idx in 0..self.frns.len() {
            if !self.alive[idx] {
                continue;
            }
            if let Some(path) = self.resolve_path(self.frns[idx]) {
                out.push(path);
            }
        }
        out.sort_unstable();
        if let Some(max) = limit {
            out.truncate(max);
        }
        out
    }

    pub fn stats(&self) -> IndexStats {
        IndexStats {
            volume: self.volume_root.clone(),
            root_frn: self.root_frn,
            journal_id: self.journal_id,
            next_usn: self.next_usn,
            entry_count: self.frn_to_slot.len(),
            total_slots: self.frns.len(),
            name_pool_bytes: self.names_pool.len() + self.names_lower_pool.len(),
            initial_scan_ms: self.initial_scan_ms,
            deltas_applied: self.deltas_applied,
        }
    }

    /// Libère la sur-allocation accumulée lors du scan initial MFT.
    pub fn shrink_to_fit(&mut self) {
        self.frns.shrink_to_fit();
        self.parent_frns.shrink_to_fit();
        self.name_offsets.shrink_to_fit();
        self.name_lens.shrink_to_fit();
        self.attributes.shrink_to_fit();
        self.alive.shrink_to_fit();
        self.names_pool.shrink_to_fit();
        self.names_lower_pool.clear();
        self.names_lower_pool.shrink_to_fit();
        self.frn_to_slot.shrink_to_fit();
        self.free_slots.shrink_to_fit();
    }

    #[inline]
    pub fn journal_id(&self) -> u64 {
        self.journal_id
    }

    #[inline]
    pub fn next_usn(&self) -> i64 {
        self.next_usn
    }

    #[inline]
    pub fn volume_serial(&self) -> u32 {
        self.volume_serial
    }

    #[inline]
    pub fn set_volume_serial(&mut self, serial: u32) {
        self.volume_serial = serial;
    }

    #[inline]
    pub fn volume_char(&self) -> char {
        self.volume_root
            .chars()
            .next()
            .unwrap_or('C')
            .to_ascii_uppercase()
    }

    pub fn set_journal_cursor(&mut self, journal_id: u64, next_usn: i64) {
        self.journal_id = journal_id;
        self.next_usn = next_usn;
    }

    pub fn set_initial_scan_ms(&mut self, ms: f64) {
        self.initial_scan_ms = ms;
    }

    /// Sauvegarde un snapshot binaire compact vérifié par BLAKE3 de manière atomique (`.tmp` + `MoveFileExW`).
    /// Purge les tombstones et fragments morts issus des renommages précédents.
    pub fn save_snapshot(&self, path: &Path) -> IndexResult<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let live_count = self.frn_to_slot.len();
        let mut records: Vec<SnapshotRecord> = Vec::with_capacity(live_count);
        let mut names_blob: Vec<u8> = Vec::with_capacity(self.names_pool.len());
        let mut names_lower_blob: Vec<u8> = Vec::with_capacity(self.names_lower_pool.len());

        for idx in 0..self.frns.len() {
            if !self.alive[idx] {
                continue;
            }
            let name = self.slot_name(idx);
            let name_lower = self.slot_name_lower(idx);
            let new_offset = u32::try_from(names_blob.len()).map_err(|_| {
                IndexError::Protocol("names pool exceeds 4 GiB snapshot limit".to_owned())
            })?;
            let new_len = u16::try_from(name.len()).unwrap_or(u16::MAX);
            let safe_name = truncate_utf8(name, usize::from(new_len));
            let safe_len = safe_name.len() as u16;
            let safe_lower = truncate_utf8(name_lower, safe_name.len());

            names_blob.extend_from_slice(safe_name.as_bytes());
            names_lower_blob.extend_from_slice(safe_lower.as_bytes());

            records.push(SnapshotRecord {
                frn: self.frns[idx],
                parent_frn: self.parent_frns[idx],
                name_offset: new_offset,
                attributes: self.attributes[idx],
                name_len: safe_len,
                _pad: [0; 6],
            });
        }

        let records_bytes_len = records.len() * size_of::<SnapshotRecord>();
        let records_offset = SNAPSHOT_HEADER_BYTES;
        let names_offset = align8(records_offset + records_bytes_len);
        let names_pad = names_offset - (records_offset + records_bytes_len);
        let names_lower_offset = align8(names_offset + names_blob.len());
        let lower_pad = names_lower_offset - (names_offset + names_blob.len());

        let mut header = SnapshotHeader {
            magic: SNAPSHOT_MAGIC,
            version: SNAPSHOT_VERSION,
            volume_char: self.volume_char() as u8,
            flags: SNAPSHOT_FLAG_HAS_LOWER_POOL,
            _pad0: [0; 2],
            volume_serial: self.volume_serial,
            _pad1: 0,
            root_frn: self.root_frn,
            journal_id: self.journal_id,
            next_usn: self.next_usn,
            record_count: records.len() as u64,
            names_pool_len: names_blob.len() as u64,
            names_lower_pool_len: names_lower_blob.len() as u64,
            records_offset: records_offset as u64,
            names_offset: names_offset as u64,
            names_lower_offset: names_lower_offset as u64,
            blake3_hash: [0u8; 32],
        };

        // SAFETY: `SnapshotHeader` est `#[repr(C)]` avec padding explicite initialisé à zéro.
        let header_prefix = unsafe {
            std::slice::from_raw_parts(
                (&header as *const SnapshotHeader).cast::<u8>(),
                SNAPSHOT_HASH_OFFSET,
            )
        };
        // SAFETY: `SnapshotRecord` est `#[repr(C)]` avec `_pad: [0; 6]` initialisé à zéro.
        let records_raw = unsafe {
            std::slice::from_raw_parts(records.as_ptr().cast::<u8>(), records_bytes_len)
        };

        let zero_pad = [0u8; 8];
        let mut hasher = blake3::Hasher::new();
        hasher.update(header_prefix);
        hasher.update(records_raw);
        if names_pad > 0 {
            hasher.update(&zero_pad[..names_pad]);
        }
        hasher.update(&names_blob);
        if lower_pad > 0 {
            hasher.update(&zero_pad[..lower_pad]);
        }
        hasher.update(&names_lower_blob);
        header.blake3_hash = *hasher.finalize().as_bytes();

        // SAFETY: `header` est entièrement initialisé, padding nul compris, avec `blake3_hash` finalisé.
        let full_header_bytes = unsafe {
            std::slice::from_raw_parts(
                (&header as *const SnapshotHeader).cast::<u8>(),
                SNAPSHOT_HEADER_BYTES,
            )
        };

        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);

        {
            let file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)?;
            let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, file);
            writer.write_all(full_header_bytes)?;
            writer.write_all(records_raw)?;
            if names_pad > 0 {
                writer.write_all(&zero_pad[..names_pad])?;
            }
            writer.write_all(&names_blob)?;
            if lower_pad > 0 {
                writer.write_all(&zero_pad[..lower_pad])?;
            }
            writer.write_all(&names_lower_blob)?;
            writer.flush()?;
            writer.get_ref().sync_data()?;
        }

        if let Err(err) = atomic_replace_file(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }

    /// Charge un snapshot via `memmap2::Mmap`, vérifie le digest BLAKE3 et réhydrate l'arène SoA (< 50 ms à froid).
    pub fn load_snapshot(path: &Path) -> IndexResult<Self> {
        let t0 = Instant::now();
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < SNAPSHOT_HEADER_BYTES as u64 {
            return Err(IndexError::Protocol("snapshot truncated (<128B header)".to_owned()));
        }

        // SAFETY: Les snapshots sont remplacés atomiquement via `MoveFileExW` (jamais mutés en place);
        // tous les octets sont vérifiés par BLAKE3 et copiés dans des buffers détenus avant le drop du mapping.
        let mmap = unsafe { Mmap::map(&file)? };
        let data: &[u8] = &mmap;

        if data.len() < SNAPSHOT_HEADER_BYTES {
            return Err(IndexError::Protocol("snapshot truncated (<128B header)".to_owned()));
        }

        // SAFETY: `data.len() >= 128`; `read_unaligned` est sûr quel que soit l'alignement de base.
        let header: SnapshotHeader =
            unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<SnapshotHeader>()) };

        if header.magic != SNAPSHOT_MAGIC {
            return Err(IndexError::Protocol("invalid snapshot magic".to_owned()));
        }
        if header.version != SNAPSHOT_VERSION {
            return Err(IndexError::Protocol(format!(
                "unsupported snapshot version {}",
                header.version
            )));
        }
        if !header.volume_char.is_ascii_alphabetic() {
            return Err(IndexError::Protocol("invalid snapshot volume_char".to_owned()));
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(&data[..SNAPSHOT_HASH_OFFSET]);
        hasher.update(&data[SNAPSHOT_HEADER_BYTES..]);
        if hasher.finalize().as_bytes() != &header.blake3_hash {
            return Err(IndexError::Protocol("snapshot BLAKE3 checksum mismatch".to_owned()));
        }

        let count = usize::try_from(header.record_count)
            .map_err(|_| IndexError::Protocol("record_count overflow".to_owned()))?;
        let rec_off = usize::try_from(header.records_offset)
            .map_err(|_| IndexError::Protocol("records_offset overflow".to_owned()))?;
        let rec_bytes = count
            .checked_mul(size_of::<SnapshotRecord>())
            .ok_or_else(|| IndexError::Protocol("records size overflow".to_owned()))?;
        let rec_end = rec_off
            .checked_add(rec_bytes)
            .ok_or_else(|| IndexError::Protocol("records end overflow".to_owned()))?;

        let names_off = usize::try_from(header.names_offset)
            .map_err(|_| IndexError::Protocol("names_offset overflow".to_owned()))?;
        let names_len = usize::try_from(header.names_pool_len)
            .map_err(|_| IndexError::Protocol("names_pool_len overflow".to_owned()))?;
        let names_end = names_off
            .checked_add(names_len)
            .ok_or_else(|| IndexError::Protocol("names end overflow".to_owned()))?;

        let lower_off = usize::try_from(header.names_lower_offset)
            .map_err(|_| IndexError::Protocol("names_lower_offset overflow".to_owned()))?;
        let lower_len = usize::try_from(header.names_lower_pool_len)
            .map_err(|_| IndexError::Protocol("names_lower_pool_len overflow".to_owned()))?;
        let lower_end = lower_off
            .checked_add(lower_len)
            .ok_or_else(|| IndexError::Protocol("names_lower end overflow".to_owned()))?;

        if rec_off < SNAPSHOT_HEADER_BYTES
            || rec_end > data.len()
            || names_off < rec_end
            || names_end > data.len()
            || lower_end > data.len()
        {
            return Err(IndexError::Protocol("snapshot section bounds out of range".to_owned()));
        }

        let names_str = std::str::from_utf8(&data[names_off..names_end])
            .map_err(|_| IndexError::Protocol("snapshot names_pool invalid UTF-8".to_owned()))?;
        let names_pool = names_str.to_owned();

        let names_lower_pool = if (header.flags & SNAPSHOT_FLAG_HAS_LOWER_POOL) != 0
            && lower_len == names_len
            && lower_off >= names_end
        {
            std::str::from_utf8(&data[lower_off..lower_end])
                .map_err(|_| IndexError::Protocol("snapshot names_lower_pool invalid UTF-8".to_owned()))?
                .to_owned()
        } else {
            let mut lowered = names_pool.clone();
            lowered.make_ascii_lowercase();
            lowered
        };

        let mut frns = Vec::with_capacity(count);
        let mut parent_frns = Vec::with_capacity(count);
        let mut name_offsets = Vec::with_capacity(count);
        let mut name_lens = Vec::with_capacity(count);
        let mut attributes = Vec::with_capacity(count);
        let alive = vec![true; count];
        let mut frn_to_slot = FxHashMap::with_capacity_and_hasher(count, FxBuildHasher);

        let rec_slice = &data[rec_off..rec_end];
        for (slot_idx, chunk) in rec_slice.chunks_exact(size_of::<SnapshotRecord>()).enumerate() {
            // SAFETY: Chaque tranche fait exactement `size_of::<SnapshotRecord>()` octets; `read_unaligned` est sûr.
            let rec: SnapshotRecord =
                unsafe { std::ptr::read_unaligned(chunk.as_ptr().cast::<SnapshotRecord>()) };

            let n_start = rec.name_offset as usize;
            let n_end = n_start + usize::from(rec.name_len);
            if n_end > names_pool.len()
                || !names_pool.is_char_boundary(n_start)
                || !names_pool.is_char_boundary(n_end)
                || !names_lower_pool.is_char_boundary(n_start)
                || !names_lower_pool.is_char_boundary(n_end)
            {
                return Err(IndexError::Protocol("corrupt name offset in snapshot record".to_owned()));
            }
            if frn_to_slot.insert(rec.frn, slot_idx as u32).is_some() {
                return Err(IndexError::Protocol("duplicate FRN in snapshot".to_owned()));
            }

            frns.push(rec.frn);
            parent_frns.push(rec.parent_frn);
            name_offsets.push(rec.name_offset);
            name_lens.push(rec.name_len);
            attributes.push(rec.attributes);
        }

        let vol_char = (header.volume_char as char).to_ascii_uppercase();
        Ok(Self {
            volume_root: format!("{vol_char}:\\"),
            volume_serial: header.volume_serial,
            root_frn: header.root_frn,
            journal_id: header.journal_id,
            next_usn: header.next_usn,
            initial_scan_ms: t0.elapsed().as_secs_f64() * 1000.0,
            deltas_applied: 0,
            frns,
            parent_frns,
            name_offsets,
            name_lens,
            attributes,
            alive,
            names_pool,
            names_lower_pool,
            frn_to_slot,
            free_slots: Vec::new(),
        })
    }

    /// Vérifie si un snapshot chargé peut rattraper les deltas via `FSCTL_READ_USN_JOURNAL`
    /// sans rescan complet de la MFT.
    pub fn can_catch_up_from_journal(
        &self,
        expected_volume: char,
        live_volume_serial: u32,
        live_journal: &USN_JOURNAL_DATA_V0,
    ) -> bool {
        self.volume_char() == expected_volume.to_ascii_uppercase()
            && self.volume_serial == live_volume_serial
            && self.journal_id == live_journal.UsnJournalID
            && self.next_usn >= live_journal.FirstUsn
            && self.next_usn <= live_journal.NextUsn
    }
}

#[inline]
const fn align8(n: usize) -> usize {
    (n + 7) & !7
}

#[inline]
fn compute_rank_key(name_len: usize, needle_len: usize, pos: usize) -> u64 {
    let tier: u64 = if name_len == needle_len {
        0
    } else if pos == 0 {
        1
    } else {
        2
    };
    let pos_u16 = pos.min(u16::MAX as usize) as u64;
    let len_u16 = name_len.min(u16::MAX as usize) as u64;
    (tier << 48) | (pos_u16 << 32) | (len_u16 << 16)
}

#[inline]
fn push_top_candidate(heap: &mut BinaryHeap<(u64, usize)>, item: (u64, usize), cap: usize) {
    if heap.len() < cap {
        heap.push(item);
    } else if let Some(&worst) = heap.peek() {
        if item < worst {
            heap.pop();
            heap.push(item);
        }
    }
}

fn atomic_replace_file(tmp: &Path, dst: &Path) -> IndexResult<()> {
    let src_w = to_wide_null(tmp.as_os_str());
    let dst_w = to_wide_null(dst.as_os_str());
    // SAFETY: `src_w` et `dst_w` sont des chemins UTF-16 NUL-terminés valides.
    unsafe {
        MoveFileExW(
            PCWSTR(src_w.as_ptr()),
            PCWSTR(dst_w.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|e| IndexError::Io(std::io::Error::from_raw_os_error(e.code().0)))
}

// ============================================================================
// Index multi-volumes : agrégation + fusion top-K classée entre volumes NTFS
// ============================================================================

/// Conteneur thread-safe regroupant plusieurs `NtfsIndex` (un verrou `RwLock` par volume
/// afin qu'un delta USN sur un volume ne bloque pas les requêtes sur les autres).
#[derive(Debug, Clone, Default)]
pub struct MultiVolumeIndex {
    volumes: Vec<Arc<RwLock<NtfsIndex>>>,
}

impl MultiVolumeIndex {
    pub fn new() -> Self {
        Self {
            volumes: Vec::new(),
        }
    }

    pub fn from_indexes(indexes: Vec<NtfsIndex>) -> Self {
        let mut multi = Self::new();
        for idx in indexes {
            multi.add_volume(idx);
        }
        multi
    }

    /// Ajoute ou remplace un volume dans l'index multi-volumes.
    pub fn add_volume(&mut self, index: NtfsIndex) {
        let vol = index.volume_char();
        if let Some(existing) = self.get_shared_volume(vol) {
            if let Ok(mut guard) = existing.write() {
                *guard = index;
                return;
            }
        }
        self.volumes.push(Arc::new(RwLock::new(index)));
    }

    /// Enregistre un volume déjà encapsulé dans `Arc<RwLock<NtfsIndex>>` (partage direct avec un watcher USN).
    pub fn add_shared_volume(&mut self, index: Arc<RwLock<NtfsIndex>>) {
        let vol = index.read().map(|g| g.volume_char()).ok();
        if let Some(v) = vol {
            self.volumes.retain(|existing| {
                existing.read().map(|g| g.volume_char() != v).unwrap_or(true)
            });
        }
        self.volumes.push(index);
    }

    pub fn get_shared_volume(&self, volume_letter: char) -> Option<Arc<RwLock<NtfsIndex>>> {
        let target = volume_letter.to_ascii_uppercase();
        self.volumes
            .iter()
            .find(|v| v.read().map(|g| g.volume_char() == target).unwrap_or(false))
            .cloned()
    }

    pub fn volume_count(&self) -> usize {
        self.volumes.len()
    }

    pub fn volume_letters(&self) -> Vec<char> {
        self.volumes
            .iter()
            .filter_map(|v| v.read().ok().map(|g| g.volume_char()))
            .collect()
    }

    /// Fusionne et classe les meilleurs résultats top-K sur l'ensemble des volumes montés.
    pub fn query(&self, pattern: &str, limit: usize) -> IndexResult<Vec<QueryHit>> {
        if limit == 0 || self.volumes.is_empty() {
            return Ok(Vec::new());
        }

        let mut merged: Vec<(u64, QueryHit)> = Vec::with_capacity(limit.saturating_mul(self.volumes.len()).min(1024));
        for vol in &self.volumes {
            let guard = vol
                .read()
                .map_err(|_| IndexError::Protocol("volume index lock poisoned".into()))?;
            merged.extend(guard.query_ranked(pattern, limit));
        }

        merged.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.path.cmp(&b.1.path)));
        merged.truncate(limit);
        Ok(merged.into_iter().map(|(_, hit)| hit).collect())
    }

    /// Exporte tous les chemins triés sur l'ensemble des volumes.
    pub fn export_all_paths(&self, limit: Option<usize>) -> IndexResult<Vec<String>> {
        let mut all = Vec::new();
        for vol in &self.volumes {
            let guard = vol
                .read()
                .map_err(|_| IndexError::Protocol("volume index lock poisoned".into()))?;
            all.extend(guard.export_all_paths(None));
        }
        all.sort_unstable();
        if let Some(max) = limit {
            all.truncate(max);
        }
        Ok(all)
    }

    /// Agrège les statistiques en conservant la compatibilité filaire exacte de `IndexStats`.
    pub fn stats(&self) -> IndexResult<IndexStats> {
        let per_vol = self.per_volume_stats()?;
        if per_vol.len() == 1 {
            return Ok(per_vol.into_iter().next().expect("len == 1"));
        }
        if per_vol.is_empty() {
            return Ok(IndexStats {
                volume: String::new(),
                root_frn: 0,
                journal_id: 0,
                next_usn: 0,
                entry_count: 0,
                total_slots: 0,
                name_pool_bytes: 0,
                initial_scan_ms: 0.0,
                deltas_applied: 0,
            });
        }

        let volume = per_vol
            .iter()
            .map(|s| s.volume.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let first = &per_vol[0];
        Ok(IndexStats {
            volume,
            root_frn: first.root_frn,
            journal_id: first.journal_id,
            next_usn: first.next_usn,
            entry_count: per_vol.iter().map(|s| s.entry_count).sum(),
            total_slots: per_vol.iter().map(|s| s.total_slots).sum(),
            name_pool_bytes: per_vol.iter().map(|s| s.name_pool_bytes).sum(),
            initial_scan_ms: per_vol
                .iter()
                .map(|s| s.initial_scan_ms)
                .fold(0.0_f64, f64::max),
            deltas_applied: per_vol.iter().map(|s| s.deltas_applied).sum(),
        })
    }

    pub fn per_volume_stats(&self) -> IndexResult<Vec<IndexStats>> {
        let mut out = Vec::with_capacity(self.volumes.len());
        for vol in &self.volumes {
            let guard = vol
                .read()
                .map_err(|_| IndexError::Protocol("volume index lock poisoned".into()))?;
            out.push(guard.stats());
        }
        Ok(out)
    }
}

/// Abstraction commune permettant à `PipeServer` de servir indifféremment un `RwLock<NtfsIndex>`
/// ou un `MultiVolumeIndex` avec le même protocole filaire JSON.
pub trait IndexBackend: Send + Sync {
    fn query_hits(&self, pattern: &str, limit: usize) -> IndexResult<Vec<QueryHit>>;
    fn index_stats(&self) -> IndexResult<IndexStats>;
    fn dump_paths(&self, limit: Option<usize>) -> IndexResult<Vec<String>>;
}

impl IndexBackend for RwLock<NtfsIndex> {
    fn query_hits(&self, pattern: &str, limit: usize) -> IndexResult<Vec<QueryHit>> {
        let guard = self
            .read()
            .map_err(|_| IndexError::Protocol("index lock poisoned".into()))?;
        Ok(guard.query(pattern, limit))
    }

    fn index_stats(&self) -> IndexResult<IndexStats> {
        let guard = self
            .read()
            .map_err(|_| IndexError::Protocol("index lock poisoned".into()))?;
        Ok(guard.stats())
    }

    fn dump_paths(&self, limit: Option<usize>) -> IndexResult<Vec<String>> {
        let guard = self
            .read()
            .map_err(|_| IndexError::Protocol("index lock poisoned".into()))?;
        Ok(guard.export_all_paths(limit))
    }
}

impl IndexBackend for MultiVolumeIndex {
    fn query_hits(&self, pattern: &str, limit: usize) -> IndexResult<Vec<QueryHit>> {
        self.query(pattern, limit)
    }

    fn index_stats(&self) -> IndexResult<IndexStats> {
        self.stats()
    }

    fn dump_paths(&self, limit: Option<usize>) -> IndexResult<Vec<String>> {
        self.export_all_paths(limit)
    }
}

impl IndexBackend for RwLock<MultiVolumeIndex> {
    fn query_hits(&self, pattern: &str, limit: usize) -> IndexResult<Vec<QueryHit>> {
        let guard = self
            .read()
            .map_err(|_| IndexError::Protocol("index lock poisoned".into()))?;
        guard.query(pattern, limit)
    }

    fn index_stats(&self) -> IndexResult<IndexStats> {
        let guard = self
            .read()
            .map_err(|_| IndexError::Protocol("index lock poisoned".into()))?;
        guard.stats()
    }

    fn dump_paths(&self, limit: Option<usize>) -> IndexResult<Vec<String>> {
        let guard = self
            .read()
            .map_err(|_| IndexError::Protocol("index lock poisoned".into()))?;
        guard.export_all_paths(limit)
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// ============================================================================
// Parseur sûr (zéro unsafe) de buffers FSCTL_ENUM_USN_DATA / FSCTL_READ_USN_JOURNAL
// ============================================================================

/// Parcourt sans allocations heap par entrée un tampon retourné par `FSCTL_ENUM_USN_DATA` / `FSCTL_READ_USN_JOURNAL`.
pub fn for_each_usn_record<F>(buf: &[u8], name_scratch: &mut String, mut on_record: F) -> Option<u64>
where
    F: FnMut(u64, u64, i64, u32, u32, &str),
{
    if buf.len() < 8 {
        return None;
    }
    let cursor = u64::from_le_bytes(buf[0..8].try_into().ok()?);
    let mut offset = 8usize;

    while offset + 8 <= buf.len() {
        let rec_len = u32::from_le_bytes(buf[offset..offset + 4].try_into().ok()?) as usize;
        if rec_len < 8 || offset.saturating_add(rec_len) > buf.len() {
            break;
        }
        let major = u16::from_le_bytes(buf[offset + 4..offset + 6].try_into().ok()?);
        if major == 2 && rec_len >= 60 {
            let slice = &buf[offset..offset + rec_len];
            let frn = u64::from_le_bytes(slice[8..16].try_into().ok()?);
            let parent_frn = u64::from_le_bytes(slice[16..24].try_into().ok()?);
            let usn = i64::from_le_bytes(slice[24..32].try_into().ok()?);
            let reason = u32::from_le_bytes(slice[40..44].try_into().ok()?);
            let attributes = u32::from_le_bytes(slice[52..56].try_into().ok()?);
            let name_len = u16::from_le_bytes(slice[56..58].try_into().ok()?) as usize;
            let name_off = u16::from_le_bytes(slice[58..60].try_into().ok()?) as usize;

            if name_off >= 60
                && name_len % 2 == 0
                && name_off.saturating_add(name_len) <= slice.len()
            {
                let raw_name = &slice[name_off..name_off + name_len];
                name_scratch.clear();
                let utf16_iter = raw_name
                    .chunks_exact(2)
                    .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]));
                for ch_res in std::char::decode_utf16(utf16_iter) {
                    name_scratch.push(ch_res.unwrap_or(std::char::REPLACEMENT_CHARACTER));
                }
                on_record(frn, parent_frn, usn, reason, attributes, name_scratch.as_str());
            }
        }
        offset += rec_len;
    }

    Some(cursor)
}

/// Décode un tampon retourné par `FSCTL_ENUM_USN_DATA` ou `FSCTL_READ_USN_JOURNAL`.
pub fn parse_usn_buffer(buf: &[u8]) -> Option<(u64, Vec<ParsedUsnRecord>)> {
    let mut records = Vec::new();
    let mut name_scratch = String::with_capacity(128);
    let cursor = for_each_usn_record(buf, &mut name_scratch, |frn, parent_frn, usn, reason, attributes, name| {
        records.push(ParsedUsnRecord {
            frn,
            parent_frn,
            usn,
            reason,
            attributes,
            name: name.to_string(),
        });
    })?;
    Some((cursor, records))
}

// ============================================================================
// Accès Volume NTFS : FSCTL_QUERY_USN_JOURNAL + ENUM + READ
// ============================================================================

/// Normalise un argument volume (`C`, `C:`, `C:\`) vers une lettre ASCII majuscule.
pub fn parse_volume_letter(input: &str) -> IndexResult<char> {
    let trimmed = input.trim();
    let first = trimmed
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .ok_or_else(|| IndexError::InvalidVolume(input.to_string()))?;
    Ok(first.to_ascii_uppercase())
}

/// Ouvre le volume brut `\\.\X:` en lecture/écriture (nécessite élévation admin, fallback lecture seule).
pub fn open_volume_handle(volume_letter: char) -> IndexResult<OwnedHandle> {
    let path = format!(r"\\.\{}:", volume_letter.to_ascii_uppercase());
    let wide = to_wide_null(&path);

    // SAFETY: `wide` est NUL-terminé; l'ouverture avec partage complet ne modifie pas les données fichiers
    // et permet `FSCTL_CREATE_USN_JOURNAL` si le journal n'est pas encore initialisé.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            (GENERIC_READ | GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .or_else(|_| {
        // SAFETY: Fallback en lecture seule si le volume est protégé en écriture.
        unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                HANDLE::default(),
            )
        }
    })
    .map_err(|e| WinError::from_windows("CreateFileW(volume)", e))?;

    // SAFETY: `raw` vient d'être retourné par `CreateFileW` avec succès.
    Ok(unsafe { OwnedHandle::from_raw(raw, "CreateFileW(volume)")? })
}

/// Normalise une liste de volumes séparés par virgules (`"C,D"` ou `"C:,D:\"`) sans doublons.
pub fn parse_volume_list(input: &str) -> IndexResult<Vec<char>> {
    let mut out = Vec::new();
    for part in input.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let letter = parse_volume_letter(trimmed)?;
        if !out.contains(&letter) {
            out.push(letter);
        }
    }
    if out.is_empty() {
        return Err(IndexError::InvalidVolume(input.to_string()));
    }
    Ok(out)
}

/// Récupère `(root_frn, volume_serial)` pour la racine `X:\` via `GetFileInformationByHandle`.
pub fn query_root_info(volume_letter: char) -> IndexResult<(u64, u32)> {
    let root_path = format!(r"{}:\", volume_letter.to_ascii_uppercase());
    let wide = to_wide_null(&root_path);

    // SAFETY: `FILE_FLAG_BACKUP_SEMANTICS` permet d'ouvrir un répertoire sans droit d'écriture.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(root_dir)", e))?;

    // SAFETY: `raw` est un handle de répertoire valide.
    let owned = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(root_dir)")? };

    // SAFETY: `BY_HANDLE_FILE_INFORMATION` est un POD C zéro-initialisable.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: `owned.raw()` et `&mut info` sont valides.
    unsafe { GetFileInformationByHandle(owned.raw(), &mut info) }
        .map_err(|e| WinError::from_windows("GetFileInformationByHandle", e))?;

    let frn = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((frn, info.dwVolumeSerialNumber))
}

/// Récupère le véritable FRN 64 bits de la racine `X:\` via `GetFileInformationByHandle`.
pub fn query_root_frn(volume_letter: char) -> IndexResult<u64> {
    let (frn, _) = query_root_info(volume_letter)?;
    Ok(frn)
}

/// Crée le journal USN sur un volume NTFS fraîchement formaté s'il est inactif.
pub fn create_usn_journal(volume: &OwnedHandle) -> IndexResult<()> {
    let create_data = CREATE_USN_JOURNAL_DATA {
        MaximumSize: 32 * 1024 * 1024,
        AllocationDelta: 4 * 1024 * 1024,
    };
    let mut bytes_returned: u32 = 0;

    // SAFETY: `create_data` est un POD C valide passé à `FSCTL_CREATE_USN_JOURNAL`.
    unsafe {
        DeviceIoControl(
            volume.raw(),
            FSCTL_CREATE_USN_JOURNAL,
            Some((&create_data as *const CREATE_USN_JOURNAL_DATA).cast::<c_void>()),
            size_of::<CREATE_USN_JOURNAL_DATA>() as u32,
            None,
            0,
            Some(&mut bytes_returned),
            None,
        )
    }
    .map_err(|e| WinError::from_windows("FSCTL_CREATE_USN_JOURNAL", e))?;
    Ok(())
}

/// Interroge les métadonnées du journal USN via `FSCTL_QUERY_USN_JOURNAL`,
/// en créant le journal automatiquement s'il n'est pas encore actif (`ERROR_JOURNAL_NOT_ACTIVE`).
pub fn query_usn_journal(volume: &OwnedHandle) -> IndexResult<USN_JOURNAL_DATA_V0> {
    let query_once = || -> Result<USN_JOURNAL_DATA_V0, windows::core::Error> {
        // SAFETY: `USN_JOURNAL_DATA_V0` est un POD C zéro-initialisable.
        let mut data: USN_JOURNAL_DATA_V0 = unsafe { zeroed() };
        let mut bytes_returned: u32 = 0;

        // SAFETY: Le tampon de sortie correspond exactement à `USN_JOURNAL_DATA_V0`.
        unsafe {
            DeviceIoControl(
                volume.raw(),
                FSCTL_QUERY_USN_JOURNAL,
                None,
                0,
                Some((&mut data as *mut USN_JOURNAL_DATA_V0).cast::<c_void>()),
                size_of::<USN_JOURNAL_DATA_V0>() as u32,
                Some(&mut bytes_returned),
                None,
            )?;
        }
        Ok(data)
    };

    match query_once() {
        Ok(data) => Ok(data),
        Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_JOURNAL_NOT_ACTIVE) => {
            create_usn_journal(volume)?;
            Ok(query_once().map_err(|e| WinError::from_windows("FSCTL_QUERY_USN_JOURNAL", e))?)
        }
        Err(err) => Err(WinError::from_windows("FSCTL_QUERY_USN_JOURNAL", err).into()),
    }
}

fn build_initial_index_with_volume(
    volume_letter: char,
    volume: &OwnedHandle,
    root_frn: u64,
    volume_serial: u32,
    journal: &USN_JOURNAL_DATA_V0,
) -> IndexResult<NtfsIndex> {
    let start = Instant::now();
    let mut index = NtfsIndex::with_capacity(volume_letter, root_frn, 262_144);
    index.set_volume_serial(volume_serial);
    index.set_journal_cursor(journal.UsnJournalID, journal.NextUsn);

    let mut enum_data = MFT_ENUM_DATA_V0 {
        StartFileReferenceNumber: 0,
        LowUsn: 0,
        HighUsn: journal.NextUsn,
    };

    let mut aligned_buf = vec![0u64; ENUM_BUFFER_BYTES / size_of::<u64>()];
    let out_bytes_len = (aligned_buf.len() * size_of::<u64>()) as u32;
    let mut name_scratch = String::with_capacity(256);

    loop {
        let mut bytes_returned: u32 = 0;
        // SAFETY: `enum_data` et `aligned_buf` sont valides, alignés et dimensionnés exactement.
        let res = unsafe {
            DeviceIoControl(
                volume.raw(),
                FSCTL_ENUM_USN_DATA,
                Some((&enum_data as *const MFT_ENUM_DATA_V0).cast::<c_void>()),
                size_of::<MFT_ENUM_DATA_V0>() as u32,
                Some(aligned_buf.as_mut_ptr().cast::<c_void>()),
                out_bytes_len,
                Some(&mut bytes_returned),
                None,
            )
        };

        if let Err(err) = res {
            if WIN32_ERROR::from_error(&err) == Some(ERROR_HANDLE_EOF) {
                break;
            }
            return Err(WinError::from_windows("FSCTL_ENUM_USN_DATA", err).into());
        }

        let len = (bytes_returned as usize).min(aligned_buf.len() * size_of::<u64>());
        if len <= 8 {
            break;
        }

        // SAFETY: `aligned_buf` est initialisé sur toute sa longueur et `len` est borné à sa taille en octets.
        let byte_slice =
            unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), len) };

        let Some(next_start_frn) =
            for_each_usn_record(byte_slice, &mut name_scratch, |frn, parent_frn, _usn, _reason, attributes, name| {
                index.upsert(frn, parent_frn, name, attributes);
            })
        else {
            break;
        };

        if next_start_frn == enum_data.StartFileReferenceNumber {
            break;
        }
        enum_data.StartFileReferenceNumber = next_start_frn;
    }

    index.shrink_to_fit();
    index.set_initial_scan_ms(start.elapsed().as_secs_f64() * 1000.0);
    Ok(index)
}

/// Effectue un scan initial complet de la MFT via `FSCTL_ENUM_USN_DATA`.
pub fn build_initial_index(volume_letter: char) -> IndexResult<(OwnedHandle, NtfsIndex)> {
    let volume = open_volume_handle(volume_letter)?;
    let (root_frn, volume_serial) = query_root_info(volume_letter)?;
    let journal = query_usn_journal(&volume)?;
    let index =
        build_initial_index_with_volume(volume_letter, &volume, root_frn, volume_serial, &journal)?;
    Ok((volume, index))
}

/// Charge un snapshot valide s'il peut rattraper les deltas via USN Journal, sinon reconstruit
/// l'index complet depuis la MFT et sauvegarde un snapshot à jour.
pub fn load_or_build_index(
    volume_letter: char,
    snapshot_path: Option<&Path>,
) -> IndexResult<(OwnedHandle, NtfsIndex)> {
    let volume = open_volume_handle(volume_letter)?;
    let (root_frn, volume_serial) = query_root_info(volume_letter)?;
    let journal = query_usn_journal(&volume)?;

    if let Some(path) = snapshot_path {
        if path.exists() {
            if let Ok(mut idx) = NtfsIndex::load_snapshot(path) {
                if idx.can_catch_up_from_journal(volume_letter, volume_serial, &journal)
                    && idx.root_frn == root_frn
                {
                    match catch_up_usn_on_index(&volume, &mut idx) {
                        Ok(_applied) => return Ok((volume, idx)),
                        Err(err) if err.is_journal_desync() => {
                            // Le journal a wrappé pendant le rattrapage : fallback vers rescan MFT complet.
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
        }
    }

    let index =
        build_initial_index_with_volume(volume_letter, &volume, root_frn, volume_serial, &journal)?;
    if let Some(path) = snapshot_path {
        if let Err(err) = index.save_snapshot(path) {
            eprintln!(
                "[ntfs-index] warning: failed to save snapshot {}: {err}",
                path.display()
            );
        }
    }
    Ok((volume, index))
}

fn read_usn_journal_batch(
    volume: &OwnedHandle,
    journal_id: u64,
    start_usn: i64,
    aligned_buf: &mut [u64],
) -> IndexResult<Option<(i64, Vec<ParsedUsnRecord>)>> {
    let read_data = READ_USN_JOURNAL_DATA_V0 {
        StartUsn: start_usn,
        ReasonMask: 0xFFFF_FFFF,
        ReturnOnlyOnClose: 0,
        Timeout: 0,
        BytesToWaitFor: 0,
        UsnJournalID: journal_id,
    };

    let mut bytes_returned: u32 = 0;
    let out_len = std::mem::size_of_val(aligned_buf) as u32;

    // SAFETY: `read_data` et `aligned_buf` sont valides et alignés sur 8 octets.
    let io_res = unsafe {
        DeviceIoControl(
            volume.raw(),
            FSCTL_READ_USN_JOURNAL,
            Some((&read_data as *const READ_USN_JOURNAL_DATA_V0).cast::<c_void>()),
            size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
            Some(aligned_buf.as_mut_ptr().cast::<c_void>()),
            out_len,
            Some(&mut bytes_returned),
            None,
        )
    };

    if let Err(err) = io_res {
        if WIN32_ERROR::from_error(&err) == Some(ERROR_JOURNAL_ENTRY_DELETED) {
            return Err(IndexError::JournalEntryDeleted);
        }
        return Err(WinError::from_windows("FSCTL_READ_USN_JOURNAL", err).into());
    }

    let len = (bytes_returned as usize).min(std::mem::size_of_val(aligned_buf));
    if len <= 8 {
        return Ok(None);
    }

    // SAFETY: `aligned_buf` est initialisé et `len` est borné à sa capacité en octets.
    let byte_slice =
        unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), len) };

    let Some((next_usn_raw, records)) = parse_usn_buffer(byte_slice) else {
        return Ok(None);
    };
    Ok(Some((next_usn_raw as i64, records)))
}

fn catch_up_usn_on_index(volume: &OwnedHandle, index: &mut NtfsIndex) -> IndexResult<usize> {
    let mut aligned_buf = vec![0u64; READ_BUFFER_BYTES / size_of::<u64>()];
    let mut total_applied = 0usize;
    let journal_id = index.journal_id();

    loop {
        let start_usn = index.next_usn();
        let Some((next_usn, records)) =
            read_usn_journal_batch(volume, journal_id, start_usn, &mut aligned_buf)?
        else {
            break;
        };
        if records.is_empty() {
            index.set_journal_cursor(journal_id, next_usn);
            break;
        }
        for rec in &records {
            index.apply_usn_record(rec);
        }
        index.set_journal_cursor(journal_id, next_usn);
        total_applied = total_applied.saturating_add(records.len());
    }

    Ok(total_applied)
}

/// Consomme un lot de deltas depuis le journal USN via `FSCTL_READ_USN_JOURNAL`.
pub fn poll_usn_deltas(
    volume: &OwnedHandle,
    index: &Arc<RwLock<NtfsIndex>>,
    aligned_buf: &mut [u64],
) -> IndexResult<usize> {
    let (journal_id, start_usn) = {
        let guard = index
            .read()
            .map_err(|_| IndexError::Protocol("RwLock poisoned".into()))?;
        (guard.journal_id(), guard.next_usn())
    };

    let Some((next_usn, records)) =
        read_usn_journal_batch(volume, journal_id, start_usn, aligned_buf)?
    else {
        return Ok(0);
    };

    let mut guard = index
        .write()
        .map_err(|_| IndexError::Protocol("RwLock poisoned".into()))?;
    for rec in &records {
        guard.apply_usn_record(rec);
    }
    guard.set_journal_cursor(journal_id, next_usn);

    Ok(records.len())
}

/// Boucle temps réel de consommation du journal USN jusqu'à l'activation de `stop_flag`.
/// En cas d'erreur `ERROR_JOURNAL_ENTRY_DELETED`, reconstruit automatiquement l'index via rescan MFT.
pub fn run_usn_watch_loop(
    mut volume: OwnedHandle,
    index: Arc<RwLock<NtfsIndex>>,
    stop_flag: Arc<AtomicBool>,
    poll_interval: Duration,
) -> IndexResult<()> {
    let mut aligned_buf = vec![0u64; READ_BUFFER_BYTES / size_of::<u64>()];
    while !stop_flag.load(Ordering::Acquire) {
        match poll_usn_deltas(&volume, &index, &mut aligned_buf) {
            Ok(0) => std::thread::sleep(poll_interval),
            Ok(_) => {}
            Err(err) if err.is_journal_desync() => {
                let vol_char = {
                    let guard = index
                        .read()
                        .map_err(|_| IndexError::Protocol("RwLock poisoned".into()))?;
                    guard.volume_char()
                };
                let (new_vol, rebuilt) = build_initial_index(vol_char)?;
                {
                    let mut guard = index
                        .write()
                        .map_err(|_| IndexError::Protocol("RwLock poisoned".into()))?;
                    *guard = rebuilt;
                }
                volume = new_vol;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

// ============================================================================
// Serveur & Client Named Pipe (`\\.\pipe\win-turbo-index`)
// ============================================================================

/// Serveur Named Pipe local (`\\.\pipe\win-turbo-index`) compatible mono-volume et multi-volumes.
#[derive(Debug, Clone)]
pub struct PipeServer {
    pipe_name: String,
}

impl PipeServer {
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
        }
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Lance le serveur Named Pipe synchrone sur un backend `NtfsIndex` ou `MultiVolumeIndex`.
    pub fn serve<B: IndexBackend>(
        &self,
        backend: Arc<B>,
        stop_flag: Arc<AtomicBool>,
    ) -> IndexResult<()> {
        let pipe_wide = to_wide_null(&self.pipe_name);

        while !stop_flag.load(Ordering::Acquire) {
            // SAFETY: `pipe_wide` est NUL-terminé; les paramètres de tampon et mode sont valides.
            let raw_pipe = unsafe {
                CreateNamedPipeW(
                    PCWSTR(pipe_wide.as_ptr()),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    PIPE_IO_BUF_BYTES,
                    PIPE_IO_BUF_BYTES,
                    0,
                    None,
                )
            };
            if raw_pipe == INVALID_HANDLE_VALUE || raw_pipe.is_invalid() {
                return Err(WinError::last_os("CreateNamedPipeW").into());
            }

            // SAFETY: `raw_pipe` est un handle de Named Pipe fraîchement créé et valide.
            let pipe = unsafe { OwnedHandle::from_raw(raw_pipe, "CreateNamedPipeW")? };

            // SAFETY: `pipe.raw()` est un serveur Named Pipe valide en attente de connexion.
            let connect_res = unsafe { ConnectNamedPipe(pipe.raw(), None) };
            if let Err(err) = connect_res {
                if WIN32_ERROR::from_error(&err) != Some(ERROR_PIPE_CONNECTED) {
                    continue;
                }
            }

            if stop_flag.load(Ordering::Acquire) {
                // SAFETY: Déconnexion propre avant destruction du handle.
                let _ = unsafe { DisconnectNamedPipe(pipe.raw()) };
                break;
            }

            handle_pipe_client(&pipe, backend.as_ref());
            // SAFETY: `pipe.raw()` est connecté; flush puis déconnexion propre.
            let _ = unsafe { FlushFileBuffers(pipe.raw()) };
            // SAFETY: Déconnexion explicite du client avant `CloseHandle` dans `Drop`.
            let _ = unsafe { DisconnectNamedPipe(pipe.raw()) };
        }

        Ok(())
    }
}

/// Lance le serveur Named Pipe synchrone multi-requêtes jusqu'à `stop_flag`.
pub fn run_named_pipe_server(
    pipe_name: &str,
    index: Arc<RwLock<NtfsIndex>>,
    stop_flag: Arc<AtomicBool>,
) -> IndexResult<()> {
    PipeServer::new(pipe_name).serve(index, stop_flag)
}

/// Réveille immédiatement `ConnectNamedPipe` lors d'un arrêt propre.
pub fn wake_named_pipe_server(pipe_name: &str) {
    let wide = to_wide_null(pipe_name);
    // SAFETY: Connexion éphémère au pipe local uniquement pour débloquer `ConnectNamedPipe`.
    if let Ok(raw) = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    } {
        // SAFETY: `raw` est un handle valide immédiatement refermé par `Drop`.
        let _ = unsafe { OwnedHandle::from_raw(raw, "wake_named_pipe_server") };
    }
}

fn handle_pipe_client<B: IndexBackend>(pipe: &OwnedHandle, backend: &B) {
    let Ok(line) = read_line_from_handle(pipe, MAX_PIPE_REQUEST_BYTES) else {
        return;
    };
    if line.trim().is_empty() {
        return;
    }

    let response = match serde_json::from_str::<PipeRequest>(&line) {
        Ok(PipeRequest::Ping) => PipeResponse::Pong,
        Ok(PipeRequest::Stats) => match backend.index_stats() {
            Ok(stats) => PipeResponse::Stats { stats },
            Err(err) => PipeResponse::Error {
                message: err.to_string(),
            },
        },
        Ok(PipeRequest::Query { pattern, limit }) => {
            let t0 = Instant::now();
            match backend.query_hits(&pattern, limit) {
                Ok(hits) => PipeResponse::Hits {
                    hits,
                    elapsed_us: t0.elapsed().as_micros() as u64,
                },
                Err(err) => PipeResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        Ok(PipeRequest::DumpPaths { limit }) => match backend.dump_paths(limit) {
            Ok(paths) => PipeResponse::Paths { paths },
            Err(err) => PipeResponse::Error {
                message: err.to_string(),
            },
        },
        Err(err) => PipeResponse::Error {
            message: format!("invalid request JSON: {err}"),
        },
    };

    if let Ok(mut payload) = serde_json::to_vec(&response) {
        payload.push(b'\n');
        let _ = write_all_to_handle(pipe, &payload);
    }
}

/// Client Named Pipe : envoie une requête JSON et lit la réponse JSON.
pub fn send_pipe_request(pipe_name: &str, req: &PipeRequest) -> IndexResult<PipeResponse> {
    let wide = to_wide_null(pipe_name);
    // SAFETY: `wide` est NUL-terminé; ouvre le Named Pipe existant en lecture/écriture.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .map_err(|e| WinError::from_windows("CreateFileW(named_pipe)", e))?;

    // SAFETY: `raw` est un handle client Named Pipe valide.
    let pipe = unsafe { OwnedHandle::from_raw(raw, "CreateFileW(named_pipe)")? };

    let mut payload = serde_json::to_vec(req)?;
    payload.push(b'\n');
    write_all_to_handle(&pipe, &payload)?;

    let response_line = read_line_from_handle(&pipe, 64 * 1024 * 1024)?;
    let resp: PipeResponse = serde_json::from_str(&response_line)?;
    Ok(resp)
}

fn write_all_to_handle(handle: &OwnedHandle, mut data: &[u8]) -> IndexResult<()> {
    while !data.is_empty() {
        let mut written: u32 = 0;
        // SAFETY: `handle.raw()` est valide et `data` reste valide pendant `WriteFile`.
        unsafe { WriteFile(handle.raw(), Some(data), Some(&mut written), None) }
            .map_err(|e| WinError::from_windows("WriteFile(pipe)", e))?;
        if written == 0 {
            return Err(IndexError::Protocol("zero bytes written to pipe".into()));
        }
        data = &data[written as usize..];
    }
    Ok(())
}

fn read_line_from_handle(handle: &OwnedHandle, max_bytes: usize) -> IndexResult<String> {
    let mut acc = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    loop {
        let mut read_bytes: u32 = 0;
        // SAFETY: `handle.raw()` est valide et `chunk` est un tampon mutable contigu.
        let res = unsafe { ReadFile(handle.raw(), Some(&mut chunk), Some(&mut read_bytes), None) };
        if let Err(err) = res {
            let code = WIN32_ERROR::from_error(&err);
            if code == Some(ERROR_BROKEN_PIPE) || code == Some(ERROR_NO_DATA) {
                break;
            }
            return Err(WinError::from_windows("ReadFile(pipe)", err).into());
        }
        if read_bytes == 0 {
            break;
        }
        let slice = &chunk[..read_bytes as usize];
        if let Some(pos) = memchr::memchr(b'\n', slice) {
            acc.extend_from_slice(&slice[..pos]);
            break;
        }
        if acc.len().saturating_add(slice.len()) > max_bytes {
            return Err(IndexError::Protocol(format!(
                "pipe message exceeded limit of {max_bytes} bytes"
            )));
        }
        acc.extend_from_slice(slice);
    }

    String::from_utf8(acc).map_err(|e| IndexError::Protocol(format!("invalid UTF-8: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn encode_usn_v2(
        frn: u64,
        parent_frn: u64,
        usn: i64,
        reason: u32,
        attrs: u32,
        name: &str,
    ) -> Vec<u8> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = utf16.len() * 2;
        let raw_len = 60 + name_bytes;
        let padded_len = (raw_len + 7) & !7;

        let mut buf = vec![0u8; padded_len];
        buf[0..4].copy_from_slice(&(padded_len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&2u16.to_le_bytes());
        buf[6..8].copy_from_slice(&0u16.to_le_bytes());
        buf[8..16].copy_from_slice(&frn.to_le_bytes());
        buf[16..24].copy_from_slice(&parent_frn.to_le_bytes());
        buf[24..32].copy_from_slice(&usn.to_le_bytes());
        buf[40..44].copy_from_slice(&reason.to_le_bytes());
        buf[52..56].copy_from_slice(&attrs.to_le_bytes());
        buf[56..58].copy_from_slice(&(name_bytes as u16).to_le_bytes());
        buf[58..60].copy_from_slice(&60u16.to_le_bytes());

        for (i, ch) in utf16.iter().enumerate() {
            let off = 60 + i * 2;
            buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
        buf
    }

    #[test]
    fn arena_path_resolution_rename_and_delete() {
        let root = 0x0005_0000_0000_0005;
        let mut idx = NtfsIndex::with_capacity('D', root, 16);

        idx.upsert(10, root, "corpus", FILE_ATTRIBUTE_DIRECTORY.0);
        idx.upsert(20, 10, "sub", FILE_ATTRIBUTE_DIRECTORY.0);
        idx.upsert(30, 20, "Report_Alpha.evtx", 0x20);

        assert_eq!(
            idx.resolve_path(30).as_deref(),
            Some(r"D:\corpus\sub\Report_Alpha.evtx")
        );

        let hits = idx.query("report_alpha", 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, r"D:\corpus\sub\Report_Alpha.evtx");

        idx.apply_usn_record(&ParsedUsnRecord {
            frn: 30,
            parent_frn: 20,
            usn: 100,
            reason: USN_REASON_RENAME_OLD_NAME,
            attributes: 0x20,
            name: "Report_Alpha.evtx".into(),
        });
        idx.apply_usn_record(&ParsedUsnRecord {
            frn: 30,
            parent_frn: root,
            usn: 101,
            reason: USN_REASON_RENAME_NEW_NAME,
            attributes: 0x20,
            name: "Report_Beta.evtx".into(),
        });
        assert_eq!(
            idx.resolve_path(30).as_deref(),
            Some(r"D:\Report_Beta.evtx")
        );

        idx.apply_usn_record(&ParsedUsnRecord {
            frn: 30,
            parent_frn: root,
            usn: 102,
            reason: USN_REASON_FILE_DELETE,
            attributes: 0x20,
            name: "Report_Beta.evtx".into(),
        });
        assert!(idx.resolve_path(30).is_none());
        assert_eq!(idx.query("beta", 10).len(), 0);
    }

    #[test]
    fn parse_valid_usn_buffer_roundtrip() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&999u64.to_le_bytes());
        raw.extend_from_slice(&encode_usn_v2(
            42,
            5,
            1234,
            USN_REASON_FILE_CREATE,
            0x20,
            "café_🚀.txt",
        ));

        let (cursor, recs) = parse_usn_buffer(&raw).expect("buffer must parse");
        assert_eq!(cursor, 999);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].frn, 42);
        assert_eq!(recs[0].name, "café_🚀.txt");
    }

    #[test]
    fn snapshot_save_and_load_roundtrip_strips_tombstones() {
        let dir = std::env::temp_dir().join(format!("ntfs_idx_test_rt_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let snap_path = dir.join("c_vol.snap");

        let root = 0x0005_0000_0000_0005;
        let mut idx = NtfsIndex::with_capacity('C', root, 16);
        idx.set_volume_serial(0xAABB_CCDD);
        idx.set_journal_cursor(0x1122_3344_5566_7788, 98_765);

        idx.upsert(10, root, "Users", FILE_ATTRIBUTE_DIRECTORY.0);
        idx.upsert(20, 10, "OldName.txt", 0x20);
        idx.upsert(20, 10, "NewName_🚀.txt", 0x20);
        idx.upsert(30, 10, "ToDelete.log", 0x20);
        assert!(idx.remove(30));

        idx.save_snapshot(&snap_path).expect("save_snapshot");
        let loaded = NtfsIndex::load_snapshot(&snap_path).expect("load_snapshot");

        assert_eq!(loaded.volume_char(), 'C');
        assert_eq!(loaded.volume_serial(), 0xAABB_CCDD);
        assert_eq!(loaded.journal_id(), 0x1122_3344_5566_7788);
        assert_eq!(loaded.next_usn(), 98_765);
        assert_eq!(loaded.stats().entry_count, 2);
        assert_eq!(loaded.stats().total_slots, 2);
        assert_eq!(
            loaded.resolve_path(20).as_deref(),
            Some(r"C:\Users\NewName_🚀.txt")
        );
        assert!(loaded.resolve_path(30).is_none());
        assert_eq!(loaded.query("newname_🚀", 10).len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_rejects_corruption_version_and_truncation() {
        let dir = std::env::temp_dir().join(format!("ntfs_idx_test_bad_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let snap_path = dir.join("bad.snap");

        let root = 5;
        let mut idx = NtfsIndex::with_capacity('D', root, 8);
        idx.set_volume_serial(42);
        idx.upsert(10, root, "hello.txt", 0x20);
        idx.save_snapshot(&snap_path).expect("save_snapshot");

        let original = std::fs::read(&snap_path).expect("read snap");
        assert!(original.len() > SNAPSHOT_HEADER_BYTES);

        // Bitflip in payload -> BLAKE3 mismatch
        let mut flipped = original.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0xFF;
        std::fs::write(&snap_path, &flipped).expect("write flipped");
        assert!(NtfsIndex::load_snapshot(&snap_path).is_err());

        // Unsupported version (even with updated checksum? here header change triggers version check first)
        let mut bad_ver = original.clone();
        bad_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
        std::fs::write(&snap_path, &bad_ver).expect("write bad version");
        let err = NtfsIndex::load_snapshot(&snap_path).unwrap_err();
        assert!(err.to_string().contains("unsupported snapshot version"));

        // Invalid magic
        let mut bad_magic = original.clone();
        bad_magic[0..8].copy_from_slice(b"BADMAGIC");
        std::fs::write(&snap_path, &bad_magic).expect("write bad magic");
        let err = NtfsIndex::load_snapshot(&snap_path).unwrap_err();
        assert!(err.to_string().contains("invalid snapshot magic"));

        // Truncated (<128B)
        std::fs::write(&snap_path, &original[..64]).expect("write truncated");
        assert!(NtfsIndex::load_snapshot(&snap_path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_can_catch_up_from_journal_checks() {
        let mut idx = NtfsIndex::with_capacity('C', 5, 4);
        idx.set_volume_serial(0x1234);
        idx.set_journal_cursor(777, 500);

        let live = USN_JOURNAL_DATA_V0 {
            UsnJournalID: 777,
            FirstUsn: 100,
            NextUsn: 900,
            LowestValidUsn: 0,
            MaxUsn: 100_000,
            MaximumSize: 32 * 1024 * 1024,
            AllocationDelta: 4 * 1024 * 1024,
        };
        assert!(idx.can_catch_up_from_journal('c', 0x1234, &live));
        assert!(!idx.can_catch_up_from_journal('D', 0x1234, &live));
        assert!(!idx.can_catch_up_from_journal('C', 0x9999, &live));

        let mut wrapped = live;
        wrapped.FirstUsn = 600;
        assert!(!idx.can_catch_up_from_journal('C', 0x1234, &wrapped));

        let mut recreated = live;
        recreated.UsnJournalID = 888;
        assert!(!idx.can_catch_up_from_journal('C', 0x1234, &recreated));
    }

    #[test]
    fn multi_volume_index_merges_and_ranks_topk_across_volumes() {
        let mut idx_c = NtfsIndex::with_capacity('C', 5, 16);
        idx_c.set_volume_serial(1);
        idx_c.upsert(10, 5, "work", FILE_ATTRIBUTE_DIRECTORY.0);
        idx_c.upsert(11, 10, "archive_target_2024.log", 0x20);
        idx_c.upsert(12, 10, "target_notes.md", 0x20);

        let mut idx_d = NtfsIndex::with_capacity('D', 5, 16);
        idx_d.set_volume_serial(2);
        idx_d.upsert(20, 5, "data", FILE_ATTRIBUTE_DIRECTORY.0);
        idx_d.upsert(21, 20, "target", 0x20);
        idx_d.upsert(22, 20, "target_fast.txt", 0x20);

        let multi = MultiVolumeIndex::from_indexes(vec![idx_c, idx_d]);
        assert_eq!(multi.volume_count(), 2);
        assert_eq!(multi.volume_letters(), vec!['C', 'D']);

        let hits = multi.query("target", 3).expect("multi query");
        assert_eq!(hits.len(), 3);
        // Exact match on D:\ must rank #1 ahead of prefix/substring matches on C:\ and D:\
        assert_eq!(hits[0].path, r"D:\data\target");
        // Prefix matches (`target_fast.txt`, `target_notes.md`) must beat substring (`archive_target_2024.log`)
        assert!(
            hits[1].path.ends_with("target_fast.txt") || hits[1].path.ends_with("target_notes.md")
        );
        assert!(hits.iter().all(|h| !h.path.ends_with("archive_target_2024.log")));

        let stats = multi.stats().expect("stats");
        assert_eq!(stats.volume, r"C:\,D:\");
        assert_eq!(stats.entry_count, 6);

        let all_paths = multi.export_all_paths(None).expect("export");
        assert_eq!(all_paths.len(), 6);
        assert!(all_paths.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn pipe_server_serves_multi_volume_requests_roundtrip() {
        let mut idx_c = NtfsIndex::with_capacity('C', 5, 8);
        idx_c.upsert(10, 5, "alpha_c.txt", 0x20);
        let mut idx_d = NtfsIndex::with_capacity('D', 5, 8);
        idx_d.upsert(20, 5, "alpha", 0x20);

        let multi = Arc::new(MultiVolumeIndex::from_indexes(vec![idx_c, idx_d]));
        static TEST_PIPE_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let seq = TEST_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pipe_name = format!(
            r"\\.\pipe\win-turbo-index-test-{}-{}-{}",
            std::process::id(),
            ts_nanos,
            seq
        );
        let stop = Arc::new(AtomicBool::new(false));

        let srv_pipe = pipe_name.clone();
        let srv_stop = Arc::clone(&stop);
        let srv_multi = Arc::clone(&multi);
        let handle = std::thread::spawn(move || {
            PipeServer::new(srv_pipe).serve(srv_multi, srv_stop)
        });

        // Wait briefly for CreateNamedPipeW to bind
        let mut pong = None;
        for _ in 0..40 {
            if let Ok(resp) = send_pipe_request(&pipe_name, &PipeRequest::Ping) {
                pong = Some(resp);
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(matches!(pong, Some(PipeResponse::Pong)));

        match send_pipe_request(
            &pipe_name,
            &PipeRequest::Query {
                pattern: "alpha".to_string(),
                limit: 5,
            },
        )
        .expect("query via pipe")
        {
            PipeResponse::Hits { hits, .. } => {
                assert_eq!(hits.len(), 2);
                assert_eq!(hits[0].path, r"D:\alpha");
                assert_eq!(hits[1].path, r"C:\alpha_c.txt");
            }
            other => panic!("unexpected response: {other:?}"),
        }

        match send_pipe_request(&pipe_name, &PipeRequest::Stats).expect("stats via pipe") {
            PipeResponse::Stats { stats } => {
                assert_eq!(stats.entry_count, 2);
                assert_eq!(stats.volume, r"C:\,D:\");
            }
            other => panic!("unexpected response: {other:?}"),
        }

        stop.store(true, Ordering::Release);
        wake_named_pipe_server(&pipe_name);
        handle.join().expect("server thread join").expect("server exit ok");
    }

    proptest! {
        #[test]
        fn parse_usn_buffer_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse_usn_buffer(&data);
        }

        #[test]
        fn load_snapshot_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let dir = std::env::temp_dir().join(format!("ntfs_idx_prop_bad_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join("fuzz.snap");
            std::fs::write(&path, &data).expect("write fuzz snapshot");
            let _ = NtfsIndex::load_snapshot(&path);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn snapshot_roundtrip_preserves_arbitrary_entries(
            names in proptest::collection::vec("[A-Za-z0-9_\\-\\.]{1,24}", 1..32)
        ) {
            let dir = std::env::temp_dir().join(format!("ntfs_idx_prop_rt_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join("prop.snap");

            let root = 5u64;
            let mut idx = NtfsIndex::with_capacity('C', root, names.len());
            idx.set_volume_serial(77);
            idx.set_journal_cursor(99, 123);
            for (i, name) in names.iter().enumerate() {
                idx.upsert(100 + i as u64, root, name, 0x20);
            }
            idx.save_snapshot(&path).expect("save_snapshot");
            let loaded = NtfsIndex::load_snapshot(&path).expect("load_snapshot");
            let expected = idx.export_all_paths(None);
            let actual = loaded.export_all_paths(None);
            let _ = std::fs::remove_dir_all(&dir);
            prop_assert_eq!(actual, expected);
        }
    }
}
