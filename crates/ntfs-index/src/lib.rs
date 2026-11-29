#![cfg(windows)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use memchr::memmem;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{to_wide_null, OwnedHandle, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_JOURNAL_NOT_ACTIVE, ERROR_NO_DATA,
    ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, GetFileInformationByHandle, ReadFile, WriteFile,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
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

    frn_to_slot: HashMap<u64, u32>,
    free_slots: Vec<u32>,
}

impl NtfsIndex {
    /// Initialise une arène vide dimensionnée pour limiter les réallocations lors du scan MFT.
    pub fn with_capacity(volume_letter: char, root_frn: u64, capacity: usize) -> Self {
        let upper = volume_letter.to_ascii_uppercase();
        Self {
            volume_root: format!("{upper}:\\"),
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
            names_lower_pool: String::with_capacity(capacity.saturating_mul(24)),
            frn_to_slot: HashMap::with_capacity(capacity),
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

        let start = self.names_lower_pool.len();
        self.names_lower_pool.push_str(name);
        // SAFETY: `make_ascii_lowercase` ne modifie que les octets ASCII `0x41..=0x5A`, ce qui préserve toujours UTF-8.
        let slice = unsafe { self.names_lower_pool.as_bytes_mut() };
        slice[start..].make_ascii_lowercase();

        (offset, name.len() as u16)
    }

    #[inline]
    fn slot_name(&self, idx: usize) -> &str {
        let start = self.name_offsets[idx] as usize;
        let end = start + usize::from(self.name_lens[idx]);
        &self.names_pool[start..end]
    }

    #[inline]
    fn slot_name_lower(&self, idx: usize) -> &str {
        let start = self.name_offsets[idx] as usize;
        let end = start + usize::from(self.name_lens[idx]);
        &self.names_lower_pool[start..end]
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

    /// Recherche par sous-chaîne insensible à la casse (chemin SIMD `memchr::memmem` pour l'ASCII).
    pub fn query(&self, pattern: &str, limit: usize) -> Vec<QueryHit> {
        if limit == 0 {
            return Vec::new();
        }
        let mut hits = Vec::with_capacity(limit.min(256));

        if pattern.is_empty() {
            for idx in 0..self.frns.len() {
                if !self.alive[idx] {
                    continue;
                }
                let frn = self.frns[idx];
                if let Some(path) = self.resolve_path(frn) {
                    let attrs = self.attributes[idx];
                    hits.push(QueryHit {
                        frn,
                        path,
                        is_dir: (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0,
                        attributes: attrs,
                    });
                    if hits.len() >= limit {
                        break;
                    }
                }
            }
            return hits;
        }

        if pattern.is_ascii() {
            let needle = pattern.to_ascii_lowercase();
            let finder = memmem::Finder::new(needle.as_bytes());
            for idx in 0..self.frns.len() {
                if !self.alive[idx] {
                    continue;
                }
                if finder.find(self.slot_name_lower(idx).as_bytes()).is_some() {
                    let frn = self.frns[idx];
                    if let Some(path) = self.resolve_path(frn) {
                        let attrs = self.attributes[idx];
                        hits.push(QueryHit {
                            frn,
                            path,
                            is_dir: (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0,
                            attributes: attrs,
                        });
                        if hits.len() >= limit {
                            break;
                        }
                    }
                }
            }
        } else {
            let needle = pattern.to_lowercase();
            for idx in 0..self.frns.len() {
                if !self.alive[idx] {
                    continue;
                }
                if self.slot_name(idx).to_lowercase().contains(&needle) {
                    let frn = self.frns[idx];
                    if let Some(path) = self.resolve_path(frn) {
                        let attrs = self.attributes[idx];
                        hits.push(QueryHit {
                            frn,
                            path,
                            is_dir: (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0,
                            attributes: attrs,
                        });
                        if hits.len() >= limit {
                            break;
                        }
                    }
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

    #[inline]
    pub fn journal_id(&self) -> u64 {
        self.journal_id
    }

    #[inline]
    pub fn next_usn(&self) -> i64 {
        self.next_usn
    }

    pub fn set_journal_cursor(&mut self, journal_id: u64, next_usn: i64) {
        self.journal_id = journal_id;
        self.next_usn = next_usn;
    }

    pub fn set_initial_scan_ms(&mut self, ms: f64) {
        self.initial_scan_ms = ms;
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

/// Récupère le véritable FRN 64 bits de la racine `X:\` via `GetFileInformationByHandle`.
pub fn query_root_frn(volume_letter: char) -> IndexResult<u64> {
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

/// Effectue un scan initial complet de la MFT via `FSCTL_ENUM_USN_DATA`.
pub fn build_initial_index(volume_letter: char) -> IndexResult<(OwnedHandle, NtfsIndex)> {
    let start = Instant::now();
    let volume = open_volume_handle(volume_letter)?;
    let root_frn = query_root_frn(volume_letter)?;
    let journal = query_usn_journal(&volume)?;

    let mut index = NtfsIndex::with_capacity(volume_letter, root_frn, 262_144);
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

    index.set_initial_scan_ms(start.elapsed().as_secs_f64() * 1000.0);
    Ok((volume, index))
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
    unsafe {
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
    }
    .map_err(|e| WinError::from_windows("FSCTL_READ_USN_JOURNAL", e))?;

    let len = (bytes_returned as usize).min(std::mem::size_of_val(aligned_buf));
    if len <= 8 {
        return Ok(0);
    }

    // SAFETY: `aligned_buf` est initialisé et `len` est borné à sa capacité en octets.
    let byte_slice =
        unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), len) };

    let Some((next_usn_raw, records)) = parse_usn_buffer(byte_slice) else {
        return Ok(0);
    };
    let next_usn = next_usn_raw as i64;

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
pub fn run_usn_watch_loop(
    volume: OwnedHandle,
    index: Arc<RwLock<NtfsIndex>>,
    stop_flag: Arc<AtomicBool>,
    poll_interval: Duration,
) -> IndexResult<()> {
    let mut aligned_buf = vec![0u64; READ_BUFFER_BYTES / size_of::<u64>()];
    while !stop_flag.load(Ordering::Acquire) {
        let applied = poll_usn_deltas(&volume, &index, &mut aligned_buf)?;
        if applied == 0 {
            std::thread::sleep(poll_interval);
        }
    }
    Ok(())
}

// ============================================================================
// Serveur & Client Named Pipe (`\\.\pipe\win-turbo-index`)
// ============================================================================

/// Lance le serveur Named Pipe synchrone multi-requêtes jusqu'à `stop_flag`.
pub fn run_named_pipe_server(
    pipe_name: &str,
    index: Arc<RwLock<NtfsIndex>>,
    stop_flag: Arc<AtomicBool>,
) -> IndexResult<()> {
    let pipe_wide = to_wide_null(pipe_name);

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

        handle_pipe_client(&pipe, &index);
        // SAFETY: `pipe.raw()` est connecté; flush puis déconnexion propre.
        let _ = unsafe { FlushFileBuffers(pipe.raw()) };
        // SAFETY: Déconnexion explicite du client avant `CloseHandle` dans `Drop`.
        let _ = unsafe { DisconnectNamedPipe(pipe.raw()) };
    }

    Ok(())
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

fn handle_pipe_client(pipe: &OwnedHandle, index: &Arc<RwLock<NtfsIndex>>) {
    let Ok(line) = read_line_from_handle(pipe, MAX_PIPE_REQUEST_BYTES) else {
        return;
    };
    if line.trim().is_empty() {
        return;
    }

    let response = match serde_json::from_str::<PipeRequest>(&line) {
        Ok(PipeRequest::Ping) => PipeResponse::Pong,
        Ok(PipeRequest::Stats) => match index.read() {
            Ok(guard) => PipeResponse::Stats {
                stats: guard.stats(),
            },
            Err(_) => PipeResponse::Error {
                message: "index lock poisoned".to_string(),
            },
        },
        Ok(PipeRequest::Query { pattern, limit }) => {
            let t0 = Instant::now();
            match index.read() {
                Ok(guard) => PipeResponse::Hits {
                    hits: guard.query(&pattern, limit),
                    elapsed_us: t0.elapsed().as_micros() as u64,
                },
                Err(_) => PipeResponse::Error {
                    message: "index lock poisoned".to_string(),
                },
            }
        }
        Ok(PipeRequest::DumpPaths { limit }) => match index.read() {
            Ok(guard) => PipeResponse::Paths {
                paths: guard.export_all_paths(limit),
            },
            Err(_) => PipeResponse::Error {
                message: "index lock poisoned".to_string(),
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

    proptest! {
        #[test]
        fn parse_usn_buffer_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse_usn_buffer(&data);
        }
    }
}
