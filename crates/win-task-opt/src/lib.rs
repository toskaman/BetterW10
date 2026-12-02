use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;
use windows::core::{BSTR, VARIANT};
use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::TaskScheduler::{
    IRegisteredTask, ITaskFolder, ITaskService, TaskScheduler, TASK_STATE, TASK_STATE_DISABLED,
    TASK_STATE_QUEUED, TASK_STATE_READY, TASK_STATE_RUNNING,
};

pub const BACKUP_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum TaskOptError {
    #[error("COM/TaskScheduler error: {0}")]
    Windows(#[from] windows::core::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid backup manifest schema version {found} (expected {expected})")]
    UnsupportedSchema { found: u32, expected: u32 },
    #[error("invalid scheduled task path: {0}")]
    InvalidTaskPath(String),
}

pub type TaskOptResult<T> = Result<T, TaskOptError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    /// Exact full task path match (case-insensitive).
    ExactPath(&'static str),
    /// Task path starts with folder prefix (case-insensitive).
    PathPrefix(&'static str),
    /// Task leaf name starts with prefix (case-insensitive).
    NamePrefix(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub struct TaskRule {
    pub id: &'static str,
    pub category: &'static str,
    pub matcher: MatchKind,
    pub requires_ngen_flag: bool,
    pub rationale: &'static str,
}

/// Curated non-critical Windows 10 background tasks safe to disable on low-RAM/low-CPU systems.
pub const TASK_CATALOG: &[TaskRule] = &[
    TaskRule {
        id: "edge_update",
        category: "updater",
        matcher: MatchKind::NamePrefix("MicrosoftEdgeUpdate"),
        requires_ngen_flag: false,
        rationale: "Periodic Microsoft Edge background updater wakeups",
    },
    TaskRule {
        id: "dotnet_ngen",
        category: "runtime_opt",
        matcher: MatchKind::NamePrefix(".NET Framework NGEN"),
        requires_ngen_flag: true,
        rationale: "Background .NET native image compilation (opt-in via --include-ngen)",
    },
    TaskRule {
        id: "ceip_consolidator",
        category: "telemetry",
        matcher: MatchKind::ExactPath(
            r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
        ),
        requires_ngen_flag: false,
        rationale: "Windows Customer Experience Improvement Program telemetry",
    },
    TaskRule {
        id: "ceip_usb",
        category: "telemetry",
        matcher: MatchKind::ExactPath(
            r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
        ),
        requires_ngen_flag: false,
        rationale: "USB Customer Experience Improvement Program telemetry",
    },
    TaskRule {
        id: "ceip_kernel",
        category: "telemetry",
        matcher: MatchKind::ExactPath(
            r"\Microsoft\Windows\Customer Experience Improvement Program\KernelCeipTask",
        ),
        requires_ngen_flag: false,
        rationale: "Kernel Customer Experience Improvement Program telemetry",
    },
    TaskRule {
        id: "appexp_compat_appraiser",
        category: "telemetry",
        matcher: MatchKind::ExactPath(
            r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
        ),
        requires_ngen_flag: false,
        rationale: "Heavy disk/CPU compatibility telemetry scan",
    },
    TaskRule {
        id: "appexp_program_data",
        category: "telemetry",
        matcher: MatchKind::ExactPath(
            r"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
        ),
        requires_ngen_flag: false,
        rationale: "Application Experience telemetry aggregator",
    },
    TaskRule {
        id: "appexp_startup_app",
        category: "telemetry",
        matcher: MatchKind::ExactPath(
            r"\Microsoft\Windows\Application Experience\StartupAppTask",
        ),
        requires_ngen_flag: false,
        rationale: "Startup application inventory telemetry",
    },
    TaskRule {
        id: "autochk_proxy",
        category: "telemetry",
        matcher: MatchKind::ExactPath(r"\Microsoft\Windows\Autochk\Proxy"),
        requires_ngen_flag: false,
        rationale: "Uploads autochk SQM telemetry data",
    },
    TaskRule {
        id: "disk_diag_collector",
        category: "diagnostics",
        matcher: MatchKind::ExactPath(
            r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
        ),
        requires_ngen_flag: false,
        rationale: "Reports disk diagnostic telemetry to Microsoft",
    },
    TaskRule {
        id: "feedback_siuf",
        category: "telemetry",
        matcher: MatchKind::PathPrefix(r"\Microsoft\Windows\Feedback\Siuf\"),
        requires_ngen_flag: false,
        rationale: "System-initiated user feedback prompts and diagnostics",
    },
    TaskRule {
        id: "maps_background",
        category: "bloat",
        matcher: MatchKind::PathPrefix(r"\Microsoft\Windows\Maps\"),
        requires_ngen_flag: false,
        rationale: "Offline Windows Maps background update/toast tasks",
    },
    TaskRule {
        id: "appuriverifier_daily",
        category: "telemetry",
        matcher: MatchKind::ExactPath(r"\Microsoft\Windows\ApplicationData\appuriverifierdaily"),
        requires_ngen_flag: false,
        rationale: "App URI handler verification background wake",
    },
    TaskRule {
        id: "appuriverifier_install",
        category: "telemetry",
        matcher: MatchKind::ExactPath(r"\Microsoft\Windows\ApplicationData\appuriverifierinstall"),
        requires_ngen_flag: false,
        rationale: "App URI handler install verification wake",
    },
    TaskRule {
        id: "winsat",
        category: "diagnostics",
        matcher: MatchKind::ExactPath(r"\Microsoft\Windows\WinSAT\WinSAT"),
        requires_ngen_flag: false,
        rationale: "Windows System Assessment Tool periodic benchmark",
    },
];

/// Path prefixes that must NEVER be modified by `win-task-opt`.
pub const PROTECTED_PATH_PREFIXES: &[&str] = &[
    r"\Microsoft\Windows\Servicing\",
    r"\Microsoft\Windows\Defender\",
    r"\Microsoft\Windows\Windows Defender\",
    r"\Microsoft\Windows\Security\",
    r"\Microsoft\Windows\SystemRestore\",
    r"\Microsoft\Windows\Registry\",
    r"\Microsoft\Windows\Time Synchronization\",
    r"\Microsoft\Windows\Chkdsk\",
    r"\Microsoft\Windows\Wininit\",
    r"\Microsoft\Windows\Plug and Play\",
    r"\Microsoft\Windows\TaskScheduler\",
    r"\Microsoft\Windows\WindowsUpdate\",
    r"\Microsoft\Windows\UpdateOrchestrator\",
    r"\Microsoft\Windows\WaaSMedic\",
];

/// Returns `true` if a task path/name belongs to protected OS/security/BetterW10 components.
pub fn is_protected_task(path: &str, name: &str) -> bool {
    let norm_path = normalize_task_path(path);
    let lower_path = norm_path.to_ascii_lowercase();
    let lower_name = name.to_ascii_lowercase();

    if lower_name.starts_with("winturbo") || lower_path.contains(r"\winturbo") {
        return true;
    }

    PROTECTED_PATH_PREFIXES
        .iter()
        .any(|prefix| lower_path.starts_with(&prefix.to_ascii_lowercase()))
}

/// Normalizes a task path so it always starts with a leading `\`.
pub fn normalize_task_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.starts_with('\\') {
        trimmed.to_string()
    } else {
        format!(r"\{trimmed}")
    }
}

/// Extracts the leaf task name from a full task path.
pub fn task_leaf_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// Checks if a scheduled task matches any curated rule (always denying protected tasks).
pub fn match_catalog_task(path: &str, name: &str, include_ngen: bool) -> Option<&'static TaskRule> {
    if is_protected_task(path, name) {
        return None;
    }

    let norm_path = normalize_task_path(path);
    let lower_path = norm_path.to_ascii_lowercase();
    let lower_name = name.to_ascii_lowercase();

    for rule in TASK_CATALOG {
        if rule.requires_ngen_flag && !include_ngen {
            continue;
        }
        let matched = match rule.matcher {
            MatchKind::ExactPath(p) => lower_path == p.to_ascii_lowercase(),
            MatchKind::PathPrefix(prefix) => lower_path.starts_with(&prefix.to_ascii_lowercase()),
            MatchKind::NamePrefix(prefix) => lower_name.starts_with(&prefix.to_ascii_lowercase()),
        };
        if matched {
            return Some(rule);
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskEntry {
    pub path: String,
    pub name: String,
    pub rule_id: String,
    pub category: String,
    pub rationale: String,
    pub enabled: bool,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub scanned_tasks: usize,
    pub matched_tasks: usize,
    pub enabled_candidates: usize,
    pub already_disabled: usize,
    pub include_ngen: bool,
    pub tasks: Vec<TaskEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskBackupRecord {
    pub path: String,
    pub name: String,
    pub rule_id: String,
    /// Original enabled state before `apply`. Restore MUST NOT re-enable when `false`.
    pub was_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskBackupManifest {
    pub schema_version: u32,
    pub include_ngen: bool,
    pub records: Vec<TaskBackupRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskActionResult {
    pub path: String,
    pub rule_id: String,
    pub action: String,
    pub status: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyReport {
    pub dry_run: bool,
    pub backup_path: String,
    pub disabled_count: usize,
    pub skipped_already_disabled: usize,
    pub failed_count: usize,
    pub actions: Vec<TaskActionResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub dry_run: bool,
    pub backup_path: String,
    pub reenabled_count: usize,
    pub skipped_originally_disabled: usize,
    pub skipped_already_enabled: usize,
    pub skipped_protected: usize,
    pub failed_count: usize,
    pub actions: Vec<TaskActionResult>,
}

/// RAII guard for COM multithreaded initialization on the current thread.
struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init() -> TaskOptResult<Self> {
        // SAFETY: `CoInitializeEx` with `None` and `COINIT_MULTITHREADED` is valid on any thread;
        // every `S_OK` / `S_FALSE` return is paired with `CoUninitialize` in `Drop`.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == RPC_E_CHANGED_MODE {
            return Ok(Self {
                should_uninit: false,
            });
        }
        hr.ok()?;
        Ok(Self {
            should_uninit: true,
        })
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Paired 1:1 with a successful `CoInitializeEx` on this thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct TaskSchedulerSession {
    service: ITaskService,
    _com: ComGuard,
}

impl TaskSchedulerSession {
    fn connect() -> TaskOptResult<Self> {
        let com = ComGuard::init()?;
        // SAFETY: COM is initialized on this thread; `TaskScheduler` is the standard system CLSID.
        let service: ITaskService =
            unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }?;
        let empty = VARIANT::default();
        // SAFETY: Connecting to the local Task Scheduler service with default empty VARIANTs.
        unsafe {
            service.Connect(&empty, &empty, &empty, &empty)?;
        }
        Ok(Self { service, _com: com })
    }

    fn root_folder(&self) -> TaskOptResult<ITaskFolder> {
        let root = BSTR::from(r"\");
        // SAFETY: `self.service` is connected and `root` is a valid `BSTR`.
        let folder = unsafe { self.service.GetFolder(&root) }?;
        Ok(folder)
    }

    fn get_task_by_path(&self, full_path: &str) -> TaskOptResult<IRegisteredTask> {
        let norm = normalize_task_path(full_path);
        let Some(sep) = norm.rfind('\\') else {
            return Err(TaskOptError::InvalidTaskPath(full_path.to_string()));
        };
        let folder_path = if sep == 0 { r"\" } else { &norm[..sep] };
        let task_name = &norm[sep + 1..];
        if task_name.is_empty() {
            return Err(TaskOptError::InvalidTaskPath(full_path.to_string()));
        }

        let folder_bstr = BSTR::from(folder_path);
        let task_bstr = BSTR::from(task_name);
        // SAFETY: `self.service` is connected and both `BSTR` arguments are valid.
        let folder = unsafe { self.service.GetFolder(&folder_bstr) }?;
        // SAFETY: `folder` is a valid `ITaskFolder` COM interface.
        let task = unsafe { folder.GetTask(&task_bstr) }?;
        Ok(task)
    }
}

fn task_state_label(state: TASK_STATE) -> &'static str {
    match state {
        TASK_STATE_DISABLED => "Disabled",
        TASK_STATE_QUEUED => "Queued",
        TASK_STATE_READY => "Ready",
        TASK_STATE_RUNNING => "Running",
        _ => "Unknown",
    }
}

fn walk_folder(
    folder: &ITaskFolder,
    include_ngen: bool,
    scanned: &mut usize,
    matched: &mut Vec<TaskEntry>,
) -> TaskOptResult<()> {
    // SAFETY: `folder` is a valid `ITaskFolder`; flags=0 enumerates non-hidden tasks.
    if let Ok(tasks) = unsafe { folder.GetTasks(0) } {
        // SAFETY: `tasks` is a valid `IRegisteredTaskCollection`.
        let count = unsafe { tasks.Count() }.unwrap_or(0);
        for idx in 1..=count {
            let index = VARIANT::from(idx);
            // SAFETY: `idx` is within 1..=count for COM 1-based collection indexing.
            let Ok(task) = (unsafe { tasks.get_Item(&index) }) else {
                continue;
            };
            *scanned += 1;

            // SAFETY: `task` is a valid `IRegisteredTask`.
            let path = unsafe { task.Path() }
                .map(|b| b.to_string())
                .unwrap_or_default();
            // SAFETY: `task` is a valid `IRegisteredTask`.
            let name = unsafe { task.Name() }
                .map(|b| b.to_string())
                .unwrap_or_else(|_| task_leaf_name(&path).to_string());

            if let Some(rule) = match_catalog_task(&path, &name, include_ngen) {
                // SAFETY: `task` is a valid `IRegisteredTask`.
                let enabled = unsafe { task.Enabled() }
                    .map(|v| v.as_bool())
                    .unwrap_or(false);
                // SAFETY: `task` is a valid `IRegisteredTask`.
                let state = unsafe { task.State() }
                    .map(task_state_label)
                    .unwrap_or("Unknown")
                    .to_string();

                matched.push(TaskEntry {
                    path: normalize_task_path(&path),
                    name,
                    rule_id: rule.id.to_string(),
                    category: rule.category.to_string(),
                    rationale: rule.rationale.to_string(),
                    enabled,
                    state,
                });
            }
        }
    }

    // SAFETY: `folder` is a valid `ITaskFolder`; flags=0 enumerates child folders.
    if let Ok(subfolders) = unsafe { folder.GetFolders(0) } {
        // SAFETY: `subfolders` is a valid `ITaskFolderCollection`.
        let count = unsafe { subfolders.Count() }.unwrap_or(0);
        for idx in 1..=count {
            let index = VARIANT::from(idx);
            // SAFETY: `idx` is within 1..=count for COM 1-based collection indexing.
            if let Ok(sub) = unsafe { subfolders.get_Item(&index) } {
                let _ = walk_folder(&sub, include_ngen, scanned, matched);
            }
        }
    }

    Ok(())
}

/// Read-only audit of all scheduled tasks matching the curated non-critical catalog.
pub fn audit_tasks(include_ngen: bool) -> TaskOptResult<AuditReport> {
    let session = TaskSchedulerSession::connect()?;
    let root = session.root_folder()?;

    let mut scanned_tasks = 0usize;
    let mut tasks = Vec::new();
    walk_folder(&root, include_ngen, &mut scanned_tasks, &mut tasks)?;
    drop(root);
    drop(session);
    tasks.sort_by(|a, b| a.path.cmp(&b.path));

    let enabled_candidates = tasks.iter().filter(|t| t.enabled).count();
    let already_disabled = tasks.len().saturating_sub(enabled_candidates);

    Ok(AuditReport {
        scanned_tasks,
        matched_tasks: tasks.len(),
        enabled_candidates,
        already_disabled,
        include_ngen,
        tasks,
    })
}

pub fn save_backup_manifest(path: &Path, manifest: &TaskBackupManifest) -> TaskOptResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(manifest)?;
    std::fs::write(path, json)?;
    Ok(())
}

pub fn load_backup_manifest(path: &Path) -> TaskOptResult<TaskBackupManifest> {
    let raw = std::fs::read_to_string(path)?;
    let manifest: TaskBackupManifest = serde_json::from_str(&raw)?;
    if manifest.schema_version != BACKUP_SCHEMA_VERSION {
        return Err(TaskOptError::UnsupportedSchema {
            found: manifest.schema_version,
            expected: BACKUP_SCHEMA_VERSION,
        });
    }
    Ok(manifest)
}

/// Disables matched enabled tasks (or previews changes when `apply == false`), saving a backup manifest first.
pub fn apply_tasks(
    apply: bool,
    backup_path: &Path,
    include_ngen: bool,
) -> TaskOptResult<ApplyReport> {
    let audit = audit_tasks(include_ngen)?;
    let session = TaskSchedulerSession::connect()?;

    let manifest = TaskBackupManifest {
        schema_version: BACKUP_SCHEMA_VERSION,
        include_ngen,
        records: audit
            .tasks
            .iter()
            .map(|t| TaskBackupRecord {
                path: t.path.clone(),
                name: t.name.clone(),
                rule_id: t.rule_id.clone(),
                was_enabled: t.enabled,
            })
            .collect(),
    };

    if apply && !backup_path.exists() {
        save_backup_manifest(backup_path, &manifest)?;
    }

    let mut disabled_count = 0usize;
    let mut skipped_already_disabled = 0usize;
    let mut failed_count = 0usize;
    let mut actions = Vec::with_capacity(audit.tasks.len());

    for entry in &audit.tasks {
        if is_protected_task(&entry.path, &entry.name) {
            continue;
        }
        if !entry.enabled {
            skipped_already_disabled += 1;
            actions.push(TaskActionResult {
                path: entry.path.clone(),
                rule_id: entry.rule_id.clone(),
                action: "skip".to_string(),
                status: "already_disabled".to_string(),
                detail: None,
            });
            continue;
        }

        if !apply {
            disabled_count += 1;
            actions.push(TaskActionResult {
                path: entry.path.clone(),
                rule_id: entry.rule_id.clone(),
                action: "disable".to_string(),
                status: "dry_run".to_string(),
                detail: None,
            });
            continue;
        }

        match session.get_task_by_path(&entry.path) {
            Ok(task) => {
                // SAFETY: `task` is a valid `IRegisteredTask`; disabling via `VARIANT_FALSE`.
                match unsafe { task.SetEnabled(VARIANT_FALSE) } {
                    Ok(()) => {
                        disabled_count += 1;
                        actions.push(TaskActionResult {
                            path: entry.path.clone(),
                            rule_id: entry.rule_id.clone(),
                            action: "disable".to_string(),
                            status: "disabled".to_string(),
                            detail: None,
                        });
                    }
                    Err(e) => {
                        failed_count += 1;
                        actions.push(TaskActionResult {
                            path: entry.path.clone(),
                            rule_id: entry.rule_id.clone(),
                            action: "disable".to_string(),
                            status: "error".to_string(),
                            detail: Some(e.to_string()),
                        });
                    }
                }
            }
            Err(e) => {
                failed_count += 1;
                actions.push(TaskActionResult {
                    path: entry.path.clone(),
                    rule_id: entry.rule_id.clone(),
                    action: "disable".to_string(),
                    status: "error".to_string(),
                    detail: Some(e.to_string()),
                });
            }
        }
    }

    Ok(ApplyReport {
        dry_run: !apply,
        backup_path: backup_path.display().to_string(),
        disabled_count,
        skipped_already_disabled,
        failed_count,
        actions,
    })
}

/// Restores tasks that were originally enabled according to the JSON backup manifest.
/// Strictly NEVER re-enables a task whose `was_enabled` was `false`.
pub fn restore_tasks(apply: bool, backup_path: &Path) -> TaskOptResult<RestoreReport> {
    let manifest = load_backup_manifest(backup_path)?;
    let session = TaskSchedulerSession::connect()?;

    let mut reenabled_count = 0usize;
    let mut skipped_originally_disabled = 0usize;
    let mut skipped_already_enabled = 0usize;
    let mut skipped_protected = 0usize;
    let mut failed_count = 0usize;
    let mut actions = Vec::with_capacity(manifest.records.len());

    for rec in &manifest.records {
        if is_protected_task(&rec.path, &rec.name) {
            skipped_protected += 1;
            actions.push(TaskActionResult {
                path: rec.path.clone(),
                rule_id: rec.rule_id.clone(),
                action: "skip".to_string(),
                status: "protected".to_string(),
                detail: None,
            });
            continue;
        }

        if !rec.was_enabled {
            skipped_originally_disabled += 1;
            actions.push(TaskActionResult {
                path: rec.path.clone(),
                rule_id: rec.rule_id.clone(),
                action: "skip".to_string(),
                status: "was_already_disabled".to_string(),
                detail: None,
            });
            continue;
        }

        let task = match session.get_task_by_path(&rec.path) {
            Ok(t) => t,
            Err(e) => {
                failed_count += 1;
                actions.push(TaskActionResult {
                    path: rec.path.clone(),
                    rule_id: rec.rule_id.clone(),
                    action: "enable".to_string(),
                    status: "error".to_string(),
                    detail: Some(e.to_string()),
                });
                continue;
            }
        };

        // SAFETY: `task` is a valid `IRegisteredTask`.
        let currently_enabled = unsafe { task.Enabled() }
            .map(|v| v.as_bool())
            .unwrap_or(false);
        if currently_enabled {
            skipped_already_enabled += 1;
            actions.push(TaskActionResult {
                path: rec.path.clone(),
                rule_id: rec.rule_id.clone(),
                action: "skip".to_string(),
                status: "already_enabled".to_string(),
                detail: None,
            });
            continue;
        }

        if !apply {
            reenabled_count += 1;
            actions.push(TaskActionResult {
                path: rec.path.clone(),
                rule_id: rec.rule_id.clone(),
                action: "enable".to_string(),
                status: "dry_run".to_string(),
                detail: None,
            });
            continue;
        }

        // SAFETY: `task` is a valid `IRegisteredTask`; restoring prior enabled state with `VARIANT_TRUE`.
        match unsafe { task.SetEnabled(VARIANT_TRUE) } {
            Ok(()) => {
                reenabled_count += 1;
                actions.push(TaskActionResult {
                    path: rec.path.clone(),
                    rule_id: rec.rule_id.clone(),
                    action: "enable".to_string(),
                    status: "reenabled".to_string(),
                    detail: None,
                });
            }
            Err(e) => {
                failed_count += 1;
                actions.push(TaskActionResult {
                    path: rec.path.clone(),
                    rule_id: rec.rule_id.clone(),
                    action: "enable".to_string(),
                    status: "error".to_string(),
                    detail: Some(e.to_string()),
                });
            }
        }
    }

    Ok(RestoreReport {
        dry_run: !apply,
        backup_path: backup_path.display().to_string(),
        reenabled_count,
        skipped_originally_disabled,
        skipped_already_enabled,
        skipped_protected,
        failed_count,
        actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_never_overlaps_protected_paths() {
        for rule in TASK_CATALOG {
            let sample_path = match rule.matcher {
                MatchKind::ExactPath(p) => p.to_string(),
                MatchKind::PathPrefix(prefix) => format!("{prefix}SampleTask"),
                MatchKind::NamePrefix(prefix) => format!(r"\{prefix}Task"),
            };
            let sample_name = task_leaf_name(&sample_path);
            assert!(
                !is_protected_task(&sample_path, sample_name),
                "catalog rule `{}` overlaps protected guard for `{sample_path}`",
                rule.id
            );
            assert!(
                match_catalog_task(&sample_path, sample_name, true).is_some(),
                "catalog rule `{}` should match its own sample `{sample_path}`",
                rule.id
            );
        }

        let protected_samples = [
            (
                r"\Microsoft\Windows\Servicing\StartComponentCleanup",
                "StartComponentCleanup",
            ),
            (
                r"\Microsoft\Windows\Defender\MicrosoftEdgeUpdateFake",
                "MicrosoftEdgeUpdateFake",
            ),
            (
                r"\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan",
                "Windows Defender Scheduled Scan",
            ),
            (r"\WinTurboIndex", "WinTurboIndex"),
            (
                r"\Microsoft\Windows\Application Experience\WinTurboGuard",
                "WinTurboGuard",
            ),
        ];

        for (path, name) in protected_samples {
            assert!(
                is_protected_task(path, name),
                "expected `{path}` to be protected"
            );
            assert!(
                match_catalog_task(path, name, true).is_none(),
                "protected task `{path}` must never match catalog"
            );
        }

        assert!(
            match_catalog_task(
                r"\Microsoft\Windows\.NET Framework\.NET Framework NGEN v4.0.30319",
                ".NET Framework NGEN v4.0.30319",
                false
            )
            .is_none(),
            "NGEN task must require --include-ngen"
        );
        assert!(
            match_catalog_task(
                r"\Microsoft\Windows\.NET Framework\.NET Framework NGEN v4.0.30319",
                ".NET Framework NGEN v4.0.30319",
                true
            )
            .is_some(),
            "NGEN task must match when include_ngen=true"
        );
    }

    #[test]
    fn backup_manifest_json_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "win_task_opt_test_{}.json",
            std::process::id()
        ));
        let manifest = TaskBackupManifest {
            schema_version: BACKUP_SCHEMA_VERSION,
            include_ngen: true,
            records: vec![
                TaskBackupRecord {
                    path: r"\Microsoft\Windows\WinSAT\WinSAT".to_string(),
                    name: "WinSAT".to_string(),
                    rule_id: "winsat".to_string(),
                    was_enabled: true,
                },
                TaskBackupRecord {
                    path: r"\Microsoft\Windows\Maps\MapsUpdateTask".to_string(),
                    name: "MapsUpdateTask".to_string(),
                    rule_id: "maps_background".to_string(),
                    was_enabled: false,
                },
            ],
        };

        save_backup_manifest(&tmp, &manifest).expect("save manifest");
        let loaded = load_backup_manifest(&tmp).expect("load manifest");
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(loaded, manifest);
        assert!(loaded.records[0].was_enabled);
        assert!(!loaded.records[1].was_enabled);
    }

    #[test]
    fn audit_tasks_read_only_smoke() {
        let report = audit_tasks(false).expect("read-only task scheduler audit should succeed");
        assert!(
            report.scanned_tasks > 0,
            "expected at least one Windows scheduled task to be scanned"
        );
        for entry in &report.tasks {
            assert!(
                !is_protected_task(&entry.path, &entry.name),
                "audit returned protected task `{}`",
                entry.path
            );
        }
    }
}
