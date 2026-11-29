use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};

use crate::clipboard::{single_line_preview, ClipboardRing};
use crate::math::evaluate_math_query;
use crate::{query_ntfs_index_pipe, IndexHit, UiError, UiResult};

pub const WM_APP_QUERY_RESULTS: u32 = WM_APP + 1;
pub const MAX_VISIBLE_RESULTS: usize = 10;
const MAX_RECENT_ITEMS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultKind {
    Dir,
    File,
    App,
    Math,
    Clip,
    Cmd,
    Info,
}

impl ResultKind {
    #[inline]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Dir => "DIR",
            Self::File => "FILE",
            Self::App => "APP",
            Self::Math => "MATH",
            Self::Clip => "CLIP",
            Self::Cmd => "CMD",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LauncherItem {
    pub kind: ResultKind,
    pub title: String,
    pub subtitle: String,
    pub payload: String,
    pub score: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecentLaunchTracker {
    counts: HashMap<String, u32>,
    order: VecDeque<String>,
}

impl RecentLaunchTracker {
    pub fn record(&mut self, path: &str) {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = trimmed.to_lowercase();
        let entry = self.counts.entry(key.clone()).or_insert(0);
        *entry = entry.saturating_add(1);

        if let Some(pos) = self.order.iter().position(|p| p.eq_ignore_ascii_case(trimmed)) {
            self.order.remove(pos);
        }
        if self.order.len() >= MAX_RECENT_ITEMS {
            if let Some(old) = self.order.pop_back() {
                self.counts.remove(&old.to_lowercase());
            }
        }
        self.order.push_front(trimmed.to_string());
    }

    pub fn boost_for(&self, path: &str) -> i64 {
        let key = path.to_lowercase();
        let count_boost = self
            .counts
            .get(&key)
            .map(|&c| i64::from(c.min(20)) * 250)
            .unwrap_or(0);
        let recency_boost = self
            .order
            .iter()
            .take(32)
            .position(|p| p.eq_ignore_ascii_case(path))
            .map(|idx| (32 - idx as i64) * 60)
            .unwrap_or(0);
        count_boost + recency_boost
    }

    pub fn recent_paths(&self, limit: usize) -> Vec<String> {
        self.order.iter().take(limit).cloned().collect()
    }

    pub fn load_from_path(path: &Path) -> UiResult<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path).map_err(|e| UiError::Io(e.to_string()))?;
        let tracker: Self = serde_json::from_str(&raw)?;
        Ok(tracker)
    }

    pub fn save_to_path(&self, path: &Path) -> UiResult<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| UiError::Io(e.to_string()))?;
            }
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        let tmp_path = path.with_file_name(format!("recent.json.tmp.{}", std::process::id()));
        fs::write(&tmp_path, bytes).map_err(|e| UiError::Io(e.to_string()))?;
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(UiError::Io(err.to_string()));
        }
        Ok(())
    }
}

/// Returns `%LOCALAPPDATA%\win-turbo\recent.json` (or temp fallback).
pub fn default_recent_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("win-turbo").join("recent.json")
}

#[inline]
fn file_name_from_path(path: &str) -> &str {
    path.rsplit(['\\', '/'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(path)
}

#[inline]
fn is_executable_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".exe")
        || lower.ends_with(".lnk")
        || lower.ends_with(".cmd")
        || lower.ends_with(".bat")
        || lower.ends_with(".ps1")
        || lower.ends_with(".msc")
}

#[inline]
fn kind_for_hit(path: &str, is_dir: bool) -> ResultKind {
    if is_dir {
        ResultKind::Dir
    } else if is_executable_path(path) {
        ResultKind::App
    } else {
        ResultKind::File
    }
}

fn score_path(query_lower: &str, path: &str, is_dir: bool, recent: &RecentLaunchTracker) -> i64 {
    let name = file_name_from_path(path);
    let name_lower = name.to_lowercase();
    let path_lower = path.to_lowercase();

    let mut score = 0i64;
    if !query_lower.is_empty() {
        if name_lower == query_lower {
            score += 10_000;
        } else if name_lower.starts_with(query_lower) {
            score += 5_000;
        } else if let Some(pos) = name_lower.find(query_lower) {
            let prev = name_lower[..pos].chars().next_back();
            if matches!(prev, Some('_' | '-' | '.' | ' ')) {
                score += 2_600;
            } else {
                score += 1_500;
            }
        } else if path_lower.contains(query_lower) {
            score += 500;
        } else {
            return i64::MIN / 2;
        }
    }

    if !is_dir && is_executable_path(path) {
        score += 800;
    } else if is_dir {
        score += 200;
    }

    score += recent.boost_for(path);

    let depth = path.bytes().filter(|&b| b == b'\\' || b == b'/').count() as i64;
    score -= depth * 25;
    score -= path.len() as i64;
    score
}

/// Ranks NTFS index hits using exact/prefix filename priority, executable/dir signals, and MRU recency.
pub fn rank_index_hits(
    query: &str,
    hits: &[IndexHit],
    recent: &RecentLaunchTracker,
    limit: usize,
) -> Vec<LauncherItem> {
    if limit == 0 {
        return Vec::new();
    }
    let q_lower = query.trim().to_lowercase();
    let mut seen = HashSet::with_capacity(hits.len());
    let mut ranked: Vec<LauncherItem> = Vec::with_capacity(hits.len());

    for hit in hits {
        let dedup_key = hit.path.to_lowercase();
        if !seen.insert(dedup_key) {
            continue;
        }
        let score = score_path(&q_lower, &hit.path, hit.is_dir, recent);
        if !q_lower.is_empty() && score <= i64::MIN / 4 {
            continue;
        }
        let kind = kind_for_hit(&hit.path, hit.is_dir);
        let title = file_name_from_path(&hit.path).to_string();
        ranked.push(LauncherItem {
            kind,
            title,
            subtitle: hit.path.clone(),
            payload: hit.path.clone(),
            score,
        });
    }

    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            .then_with(|| a.payload.to_lowercase().cmp(&b.payload.to_lowercase()))
    });
    ranked.truncate(limit);
    ranked
}

/// Resolves `>` power commands (`>clip`, `>lock`, `>copy-path`, `>clear-clip`, `>quit`).
pub fn build_power_commands(
    raw_query: &str,
    ring: &ClipboardRing,
    cached_hits: &[IndexHit],
    recent: &RecentLaunchTracker,
    limit: usize,
) -> Vec<LauncherItem> {
    let trimmed = raw_query.trim_start();
    let body = trimmed.strip_prefix('>').unwrap_or(trimmed).trim_start();
    let body_lower = body.to_lowercase();

    if let Some(filter_arg) = body.strip_prefix("clip").map(str::trim) {
        if body_lower == "clip" || body_lower.starts_with("clip ") {
            let entries = ring.filter(filter_arg, limit.max(1));
            if entries.is_empty() {
                return vec![LauncherItem {
                    kind: ResultKind::Info,
                    title: "Clipboard ring is empty".to_string(),
                    subtitle: "Copy text anywhere to capture it automatically".to_string(),
                    payload: String::new(),
                    score: 0,
                }];
            }
            return entries
                .into_iter()
                .enumerate()
                .map(|(idx, full)| {
                    let preview = single_line_preview(&full, 72);
                    let chars = full.chars().count();
                    LauncherItem {
                        kind: ResultKind::Clip,
                        title: preview,
                        subtitle: format!("Clipboard #{idx_1} • {chars} chars • Enter to copy", idx_1 = idx + 1),
                        payload: full,
                        score: 1000 - idx as i64,
                    }
                })
                .collect();
        }
    }

    if let Some(arg) = body.strip_prefix("copy-path").map(str::trim) {
        if body_lower == "copy-path" || body_lower.starts_with("copy-path ") {
            let mut candidates = Vec::new();
            if !arg.is_empty() {
                let ranked = rank_index_hits(arg, cached_hits, recent, limit);
                for item in ranked {
                    candidates.push(LauncherItem {
                        kind: ResultKind::Cmd,
                        title: format!("Copy path: {}", item.title),
                        subtitle: item.payload.clone(),
                        payload: format!("cmd:copy-path:{}", item.payload),
                        score: item.score,
                    });
                }
                if candidates.is_empty() {
                    candidates.push(LauncherItem {
                        kind: ResultKind::Cmd,
                        title: format!("Copy literal path: {arg}"),
                        subtitle: "Enter to copy path to clipboard".to_string(),
                        payload: format!("cmd:copy-path:{arg}"),
                        score: 100,
                    });
                }
            } else {
                for p in recent.recent_paths(limit.min(5)) {
                    candidates.push(LauncherItem {
                        kind: ResultKind::Cmd,
                        title: format!("Copy path: {}", file_name_from_path(&p)),
                        subtitle: p.clone(),
                        payload: format!("cmd:copy-path:{p}"),
                        score: 500,
                    });
                }
                for hit in cached_hits.iter().take(limit.saturating_sub(candidates.len())) {
                    candidates.push(LauncherItem {
                        kind: ResultKind::Cmd,
                        title: format!("Copy path: {}", file_name_from_path(&hit.path)),
                        subtitle: hit.path.clone(),
                        payload: format!("cmd:copy-path:{}", hit.path),
                        score: 200,
                    });
                }
                if candidates.is_empty() {
                    candidates.push(LauncherItem {
                        kind: ResultKind::Info,
                        title: "Type >copy-path <query> to pick an indexed path".to_string(),
                        subtitle: "Copies the selected file or folder path to clipboard".to_string(),
                        payload: String::new(),
                        score: 0,
                    });
                }
            }
            candidates.truncate(limit);
            return candidates;
        }
    }

    let catalog = [
        (
            "clip",
            ">clip — Browse Clipboard History",
            "Filter persisted clipboard ring (Ctrl+Shift+V)",
            "cmd:open-clip",
        ),
        (
            "lock",
            ">lock — Lock Workstation",
            "Immediately lock Windows desktop (LockWorkStation)",
            "cmd:lock",
        ),
        (
            "copy-path",
            ">copy-path — Copy Indexed Path",
            "Usage: >copy-path <name> to copy full path to clipboard",
            "cmd:open-copy-path",
        ),
        (
            "clear-clip",
            ">clear-clip — Clear Clipboard History",
            "Clear all saved entries in clipboard.json",
            "cmd:clear-clip",
        ),
        (
            "quit",
            ">quit — Stop win-ui-daemon",
            "Shut down the background launcher daemon cleanly",
            "cmd:quit",
        ),
    ];

    let mut out = Vec::new();
    for (idx, (key, title, subtitle, payload)) in catalog.iter().enumerate() {
        if body_lower.is_empty()
            || key.starts_with(&body_lower)
            || title.to_lowercase().contains(&body_lower)
        {
            out.push(LauncherItem {
                kind: ResultKind::Cmd,
                title: (*title).to_string(),
                subtitle: (*subtitle).to_string(),
                payload: (*payload).to_string(),
                score: 1000 - idx as i64,
            });
        }
    }
    if out.is_empty() {
        out.push(LauncherItem {
            kind: ResultKind::Info,
            title: format!("Unknown command: >{body}"),
            subtitle: "Try >clip, >lock, >copy-path, >clear-clip, or >quit".to_string(),
            payload: String::new(),
            score: 0,
        });
    }
    out.truncate(limit);
    out
}

/// Synchronously builds up to `limit` display items in `< 1 ms` from math, commands, cached hits, recent launches, and clipboard.
pub fn resolve_instant_items(
    query: &str,
    ring: &ClipboardRing,
    cached_hits: &[IndexHit],
    recent: &RecentLaunchTracker,
    limit: usize,
) -> Vec<LauncherItem> {
    if limit == 0 {
        return Vec::new();
    }

    if let Some(math_res) = evaluate_math_query(query) {
        return match math_res {
            Ok(eval) => {
                let hex_part = eval
                    .hex_preview
                    .as_deref()
                    .map(|h| format!(" • {h}"))
                    .unwrap_or_default();
                vec![LauncherItem {
                    kind: ResultKind::Math,
                    title: format!("= {}", eval.formatted),
                    subtitle: format!(
                        "{}{} • Enter to copy result",
                        eval.expression, hex_part
                    ),
                    payload: eval.formatted,
                    score: 100_000,
                }]
            }
            Err(err) => vec![LauncherItem {
                kind: ResultKind::Math,
                title: format!("= ({err})"),
                subtitle: "Supports + - * / % ( ) e.g. = 128 * 1024 + 512".to_string(),
                payload: String::new(),
                score: 0,
            }],
        };
    }

    if query.trim_start().starts_with('>') {
        return build_power_commands(query, ring, cached_hits, recent, limit);
    }

    let mut out = Vec::with_capacity(limit);
    let mut seen_paths = HashSet::new();

    // Blend recent launches matching query first when pipe results haven't arrived yet.
    let q_lower = query.trim().to_lowercase();
    let mut merged_hits: Vec<IndexHit> = Vec::with_capacity(cached_hits.len() + 16);
    for path in recent.recent_paths(16) {
        if (q_lower.is_empty() || path.to_lowercase().contains(&q_lower))
            && seen_paths.insert(path.to_lowercase())
        {
            let is_dir = Path::new(&path).is_dir();
            merged_hits.push(IndexHit {
                frn: 0,
                path,
                is_dir,
                attributes: 0,
            });
        }
    }
    for hit in cached_hits {
        if seen_paths.insert(hit.path.to_lowercase()) {
            merged_hits.push(hit.clone());
        }
    }

    out.extend(rank_index_hits(query, &merged_hits, recent, limit));

    if out.len() < limit && !q_lower.is_empty() {
        let rem = limit - out.len();
        for clip in ring.filter(query.trim(), rem.min(3)) {
            out.push(LauncherItem {
                kind: ResultKind::Clip,
                title: single_line_preview(&clip, 72),
                subtitle: "Clipboard match • Enter to copy".to_string(),
                payload: clip,
                score: -5000,
            });
        }
    }

    if out.is_empty() && q_lower.is_empty() {
        out.push(LauncherItem {
            kind: ResultKind::Info,
            title: "win-turbo ready — type to search NTFS index".to_string(),
            subtitle: "Try = 128 * 1024 + 512, >clip (Ctrl+Shift+V), >lock, >copy-path".to_string(),
            payload: String::new(),
            score: 0,
        });
    }

    out.truncate(limit);
    out
}

#[derive(Debug, Clone)]
pub struct PipeQueryResult {
    pub generation: u64,
    pub query: String,
    pub hits: Vec<IndexHit>,
    pub elapsed_us: u64,
    pub pipe_ok: bool,
}

struct PipeWorkerShared {
    pending: Option<(u64, String, usize)>,
    latest_result: Option<PipeQueryResult>,
    generation: u64,
    stop: bool,
}

/// Non-blocking background worker querying `\\.\pipe\win-turbo-index` without stalling the Win32 message loop.
pub struct AsyncPipeQueryWorker {
    shared: Arc<(Mutex<PipeWorkerShared>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl AsyncPipeQueryWorker {
    pub fn spawn(pipe_name: String, notify_hwnd: HWND) -> Self {
        let hwnd_raw = notify_hwnd.0 as isize;
        let shared = Arc::new((
            Mutex::new(PipeWorkerShared {
                pending: None,
                latest_result: None,
                generation: 0,
                stop: false,
            }),
            Condvar::new(),
        ));

        let shared_bg = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("win-ui-pipe-query".to_string())
            .spawn(move || {
                let (lock, cvar) = &*shared_bg;
                loop {
                    let task = {
                        let mut guard = match lock.lock() {
                            Ok(g) => g,
                            Err(_) => break,
                        };
                        while guard.pending.is_none() && !guard.stop {
                            guard = match cvar.wait(guard) {
                                Ok(g) => g,
                                Err(_) => return,
                            };
                        }
                        if guard.stop {
                            break;
                        }
                        guard.pending.take()
                    };

                    let Some((gen_id, query, limit)) = task else {
                        continue;
                    };

                    let fetch_limit = limit.saturating_mul(4).clamp(16, 128);
                    let res = match query_ntfs_index_pipe(&pipe_name, &query, fetch_limit) {
                        Ok((hits, elapsed_us)) => PipeQueryResult {
                            generation: gen_id,
                            query,
                            hits,
                            elapsed_us,
                            pipe_ok: true,
                        },
                        Err(_) => PipeQueryResult {
                            generation: gen_id,
                            query,
                            hits: Vec::new(),
                            elapsed_us: 0,
                            pipe_ok: false,
                        },
                    };

                    if let Ok(mut guard) = lock.lock() {
                        guard.latest_result = Some(res);
                    }

                    if hwnd_raw != 0 {
                        let target = HWND(hwnd_raw as *mut std::ffi::c_void);
                        // SAFETY: `target` is a valid launcher `HWND` alive until after `Drop` joins this thread.
                        let _ = unsafe {
                            PostMessageW(
                                target,
                                WM_APP_QUERY_RESULTS,
                                WPARAM(gen_id as usize),
                                LPARAM(0),
                            )
                        };
                    }
                }
            })
            .ok();

        Self { shared, handle }
    }

    /// Enqueues a query and coalesces any older unstarted query; never blocks on I/O.
    pub fn submit(&self, query: String, limit: usize) -> u64 {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut guard) = lock.lock() {
            guard.generation = guard.generation.saturating_add(1);
            let gen_id = guard.generation;
            guard.pending = Some((gen_id, query, limit));
            cvar.notify_one();
            gen_id
        } else {
            0
        }
    }

    pub fn take_latest(&self) -> Option<PipeQueryResult> {
        let (lock, _) = &*self.shared;
        lock.lock().ok().and_then(|mut g| g.latest_result.take())
    }
}

impl Drop for AsyncPipeQueryWorker {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut guard) = lock.lock() {
            guard.stop = true;
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(path: &str, is_dir: bool) -> IndexHit {
        IndexHit {
            frn: 1,
            path: path.to_string(),
            is_dir,
            attributes: 0,
        }
    }

    #[test]
    fn ranks_prefix_exact_executable_and_recent_hits_highest() {
        let mut recent = RecentLaunchTracker::default();
        recent.record(r"D:\Tools\note_helper.exe");

        let hits = vec![
            hit(r"C:\Users\dev\docs\my_notepad_notes.txt", false),
            hit(r"C:\Windows\System32\notepad.exe", false),
            hit(r"C:\Windows\notepad_backup", true),
            hit(r"D:\Tools\note_helper.exe", false),
        ];

        let ranked = rank_index_hits("notepad", &hits, &recent, 10);
        assert_eq!(ranked[0].payload, r"C:\Windows\System32\notepad.exe");
        assert_eq!(ranked[0].kind, ResultKind::App);
        assert_eq!(ranked[1].payload, r"C:\Windows\notepad_backup");
        assert_eq!(ranked[1].kind, ResultKind::Dir);

        let recent_ranked = rank_index_hits("note", &hits, &recent, 10);
        assert_eq!(recent_ranked[0].payload, r"D:\Tools\note_helper.exe");
    }

    #[test]
    fn instant_resolver_handles_math_and_power_commands() {
        let mut ring = ClipboardRing::new(8);
        ring.push("https://example.com/token");
        let recent = RecentLaunchTracker::default();

        let math_items = resolve_instant_items("= 128 * 1024 + 512", &ring, &[], &recent, 10);
        assert_eq!(math_items.len(), 1);
        assert_eq!(math_items[0].kind, ResultKind::Math);
        assert_eq!(math_items[0].payload, "131584");

        let clip_items = resolve_instant_items(">clip example", &ring, &[], &recent, 10);
        assert_eq!(clip_items.len(), 1);
        assert_eq!(clip_items[0].kind, ResultKind::Clip);
        assert_eq!(clip_items[0].payload, "https://example.com/token");

        let lock_items = resolve_instant_items(">lo", &ring, &[], &recent, 10);
        assert_eq!(lock_items.len(), 1);
        assert_eq!(lock_items[0].payload, "cmd:lock");
    }
}
