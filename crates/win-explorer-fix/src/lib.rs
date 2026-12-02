#![cfg(windows)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_void, OsStr};
use std::fs;
use std::mem::size_of;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE, LPARAM,
    WIN32_ERROR, WPARAM,
};
use windows::Win32::Graphics::Dwm::DwmIsCompositionEnabled;
use windows::Win32::NetworkManagement::WNet::{
    WNetCloseEnum, WNetEnumResourceW, WNetGetConnectionW, WNetOpenEnumW, NETRESOURCEW,
    RESOURCETYPE_DISK, RESOURCE_REMEMBERED, WNET_OPEN_ENUM_USAGE,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
    KEY_READ, KEY_SET_VALUE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_QWORD, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, PostMessageW, SystemParametersInfoW, ANIMATIONINFO,
    SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SPI_GETANIMATION, SPI_GETCLIENTAREAANIMATION,
    SPI_GETMENUANIMATION, SPI_SETANIMATION, SPI_SETCLIENTAREAANIMATION, SPI_SETMENUANIMATION,
};

pub const SUBKEY_BAGS_ALLFOLDERS_SHELL: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags\AllFolders\Shell";
pub const VALUE_FOLDER_TYPE: &str = "FolderType";
pub const TARGET_FOLDER_TYPE: &str = "NotSpecified";

pub const SUBKEY_SHELL_ROOT: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell";
pub const VALUE_BAGMRU_SIZE: &str = "BagMRU Size";
pub const TARGET_BAGMRU_SIZE: u32 = 20_000;

pub const SUBKEY_WINDOW_METRICS: &str = r"Control Panel\Desktop\WindowMetrics";
pub const VALUE_MIN_ANIMATE: &str = "MinAnimate";
pub const TARGET_MIN_ANIMATE: &str = "0";

pub const SUBKEY_PERSONALIZE: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
pub const VALUE_ENABLE_TRANSPARENCY: &str = "EnableTransparency";
pub const TARGET_ENABLE_TRANSPARENCY: u32 = 0;

const SUBKEY_COMDLG32: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32";

/// Message interne Explorer (`WM_USER + 436`) demandant une fermeture propre sans crash.
const WM_EXPLORER_GRACEFUL_EXIT: u32 = 0x05B4;

/// Erreurs typées du crate `win-explorer-fix`.
#[derive(Debug, Error)]
pub enum ExplorerFixError {
    #[error("{context} failed with Win32 error {code} (0x{code:08X})")]
    Win32 { context: &'static str, code: u32 },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{0}")]
    Message(String),
}

pub type Result<T> = std::result::Result<T, ExplorerFixError>;

/// Scope de registre HKCU (vide en production, préfixe isolé dans les tests unitaires).
#[derive(Debug, Clone, Default)]
pub struct RegistryScope {
    prefix: Option<String>,
}

impl RegistryScope {
    /// Scope réel `HKEY_CURRENT_USER`.
    pub fn hkcu() -> Self {
        Self { prefix: None }
    }

    /// Scope isolé sous `HKEY_CURRENT_USER\<prefix>\...` pour les tests.
    pub fn hkcu_prefixed(prefix: impl Into<String>) -> Self {
        let p = prefix.into();
        let trimmed = p.trim_matches('\\').to_string();
        Self {
            prefix: if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            },
        }
    }

    /// Résout le sous-chemin complet dans `HKEY_CURRENT_USER`.
    pub fn resolve(&self, subkey: &str) -> String {
        match &self.prefix {
            Some(prefix) => format!(r"{prefix}\{subkey}"),
            None => subkey.to_string(),
        }
    }

    /// Retourne le préfixe isolé si présent.
    pub fn prefix(&self) -> Option<&str> {
        self.prefix.as_deref()
    }
}

/// Wrapper RAII pour un `HKEY` Win32.
struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` est un `HKEY` ouvert possédé exclusivement par `OwnedRegKey`.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

/// Wrapper RAII pour un handle d'énumération `WNetOpenEnumW`.
struct OwnedWNetEnum(HANDLE);

impl Drop for OwnedWNetEnum {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` est un handle retourné par `WNetOpenEnumW`.
            let _ = unsafe { WNetCloseEnum(self.0) };
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn win32_err(context: &'static str, err: WIN32_ERROR) -> ExplorerFixError {
    ExplorerFixError::Win32 {
        context,
        code: err.0,
    }
}

fn open_hkcu_key(subkey: &str, sam: REG_SAM_FLAGS) -> Result<Option<OwnedRegKey>> {
    let wide = to_wide_null(subkey);
    let mut hkey = HKEY::default();
    // SAFETY: `wide` est une chaîne UTF-16 terminée par NUL et `hkey` est une cible valide.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR::from_raw(wide.as_ptr()),
            0,
            sam,
            &mut hkey,
        )
    };
    if status == ERROR_SUCCESS {
        Ok(Some(OwnedRegKey(hkey)))
    } else if status == ERROR_FILE_NOT_FOUND {
        Ok(None)
    } else {
        Err(win32_err("RegOpenKeyExW", status))
    }
}

fn create_hkcu_key(subkey: &str, sam: REG_SAM_FLAGS) -> Result<OwnedRegKey> {
    let wide = to_wide_null(subkey);
    let mut hkey = HKEY::default();
    // SAFETY: `wide` est terminé par NUL ; `HKEY_CURRENT_USER` est une racine prédéfinie valide.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR::from_raw(wide.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            sam,
            None,
            &mut hkey,
            None,
        )
    };
    if status == ERROR_SUCCESS {
        Ok(OwnedRegKey(hkey))
    } else {
        Err(win32_err("RegCreateKeyExW", status))
    }
}

/// Valeur de registre sérialisable avec préservation exacte du type Win32.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum RegValueData {
    Sz(String),
    ExpandSz(String),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
    Raw { reg_type: u32, bytes: Vec<u8> },
}

impl RegValueData {
    fn from_raw(reg_type: REG_VALUE_TYPE, bytes: Vec<u8>) -> Self {
        match reg_type {
            REG_SZ => Self::Sz(decode_utf16le_z(&bytes)),
            REG_EXPAND_SZ => Self::ExpandSz(decode_utf16le_z(&bytes)),
            REG_DWORD if bytes.len() == 4 => {
                Self::Dword(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            }
            REG_QWORD if bytes.len() == 8 => Self::Qword(u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])),
            REG_BINARY => Self::Binary(bytes),
            other => Self::Raw {
                reg_type: other.0,
                bytes,
            },
        }
    }

    fn to_raw(&self) -> (REG_VALUE_TYPE, Vec<u8>) {
        match self {
            Self::Sz(s) => (REG_SZ, encode_utf16le_z(s)),
            Self::ExpandSz(s) => (REG_EXPAND_SZ, encode_utf16le_z(s)),
            Self::Dword(v) => (REG_DWORD, v.to_le_bytes().to_vec()),
            Self::Qword(v) => (REG_QWORD, v.to_le_bytes().to_vec()),
            Self::Binary(b) => (REG_BINARY, b.clone()),
            Self::Raw { reg_type, bytes } => (REG_VALUE_TYPE(*reg_type), bytes.clone()),
        }
    }

    /// Extrait une chaîne si la valeur est `REG_SZ` ou `REG_EXPAND_SZ`.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Sz(s) | Self::ExpandSz(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Extrait un `u32` si la valeur est `REG_DWORD`.
    pub fn as_dword(&self) -> Option<u32> {
        match self {
            Self::Dword(v) => Some(*v),
            _ => None,
        }
    }
}

fn encode_utf16le_z(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in OsStr::new(s).encode_wide().chain(std::iter::once(0)) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn decode_utf16le_z(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

fn query_hkcu_value(subkey: &str, value_name: &str) -> Result<Option<RegValueData>> {
    let Some(key) = open_hkcu_key(subkey, KEY_QUERY_VALUE)? else {
        return Ok(None);
    };
    let val_w = to_wide_null(value_name);
    let mut reg_type = REG_VALUE_TYPE(0);
    let mut size: u32 = 0;

    // SAFETY: Appel de mesure de taille uniquement (`lpdata = None`).
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR::from_raw(val_w.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut size),
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
        return Err(win32_err("RegQueryValueExW(size)", status));
    }

    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` dispose d'au moins `size` octets inscriptibles.
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR::from_raw(val_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_err("RegQueryValueExW(data)", status));
    }
    buf.truncate(size as usize);
    Ok(Some(RegValueData::from_raw(reg_type, buf)))
}

fn set_hkcu_value(subkey: &str, value_name: &str, data: &RegValueData) -> Result<()> {
    let key = create_hkcu_key(subkey, KEY_SET_VALUE)?;
    let val_w = to_wide_null(value_name);
    let (reg_type, bytes) = data.to_raw();
    // SAFETY: `key.0` est ouvert avec `KEY_SET_VALUE`, `val_w` est NUL-terminé et `bytes` est valide.
    let status = unsafe {
        RegSetValueExW(
            key.0,
            PCWSTR::from_raw(val_w.as_ptr()),
            0,
            reg_type,
            Some(bytes.as_slice()),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(win32_err("RegSetValueExW", status))
    }
}

fn delete_hkcu_value(subkey: &str, value_name: &str) -> Result<()> {
    let Some(key) = open_hkcu_key(subkey, KEY_SET_VALUE)? else {
        return Ok(());
    };
    let val_w = to_wide_null(value_name);
    // SAFETY: `key.0` est valide et `val_w` est NUL-terminé.
    let status = unsafe { RegDeleteValueW(key.0, PCWSTR::from_raw(val_w.as_ptr())) };
    if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(win32_err("RegDeleteValueW", status))
    }
}

/// Supprime récursivement une sous-clé sous `HKCU` (utilisé pour le nettoyage de tests isolés).
pub fn delete_hkcu_tree(subkey: &str) -> Result<()> {
    let wide = to_wide_null(subkey);
    // SAFETY: `HKEY_CURRENT_USER` est une racine valide et `wide` est NUL-terminé.
    let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR::from_raw(wide.as_ptr())) };
    if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(win32_err("RegDeleteTreeW", status))
    }
}

/// Snapshot des paramètres live d'animations Win32 (`SystemParametersInfoW`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpiAnimationState {
    pub min_animate: bool,
    pub menu_animation: bool,
    pub client_area_animation: bool,
}

/// Lit l'état live des animations fenêtre/menu/zone cliente via `SystemParametersInfoW`.
pub fn query_spi_animation_state() -> Result<SpiAnimationState> {
    let mut anim = ANIMATIONINFO {
        cbSize: size_of::<ANIMATIONINFO>() as u32,
        iMinAnimate: 0,
    };
    // SAFETY: `anim.cbSize` correspond exactement à `size_of::<ANIMATIONINFO>()`.
    unsafe {
        SystemParametersInfoW(
            SPI_GETANIMATION,
            anim.cbSize,
            Some((&mut anim as *mut ANIMATIONINFO).cast::<c_void>()),
            Default::default(),
        )
    }
    .map_err(|e| ExplorerFixError::Message(format!("SPI_GETANIMATION failed: {e}")))?;

    let mut menu_anim: i32 = 0;
    // SAFETY: `SPI_GETMENUANIMATION` écrit un `BOOL` (`i32`) dans `pvparam`.
    unsafe {
        SystemParametersInfoW(
            SPI_GETMENUANIMATION,
            0,
            Some((&mut menu_anim as *mut i32).cast::<c_void>()),
            Default::default(),
        )
    }
    .map_err(|e| ExplorerFixError::Message(format!("SPI_GETMENUANIMATION failed: {e}")))?;

    let mut client_anim: i32 = 0;
    // SAFETY: `SPI_GETCLIENTAREAANIMATION` écrit un `BOOL` (`i32`) dans `pvparam`.
    unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            Some((&mut client_anim as *mut i32).cast::<c_void>()),
            Default::default(),
        )
    }
    .map_err(|e| ExplorerFixError::Message(format!("SPI_GETCLIENTAREAANIMATION failed: {e}")))?;

    Ok(SpiAnimationState {
        min_animate: anim.iMinAnimate != 0,
        menu_animation: menu_anim != 0,
        client_area_animation: client_anim != 0,
    })
}

/// Applique les paramètres live d'animations via `SystemParametersInfoW`.
pub fn apply_spi_animation_state(state: SpiAnimationState) -> Result<()> {
    let flags = SPIF_UPDATEINIFILE | SPIF_SENDCHANGE;
    let mut anim = ANIMATIONINFO {
        cbSize: size_of::<ANIMATIONINFO>() as u32,
        iMinAnimate: i32::from(state.min_animate),
    };

    // SAFETY: `anim` est correctement initialisé avec `cbSize == size_of::<ANIMATIONINFO>()`.
    unsafe {
        SystemParametersInfoW(
            SPI_SETANIMATION,
            anim.cbSize,
            Some((&mut anim as *mut ANIMATIONINFO).cast::<c_void>()),
            flags,
        )
    }
    .map_err(|e| ExplorerFixError::Message(format!("SPI_SETANIMATION failed: {e}")))?;

    // SAFETY: `SPI_SETMENUANIMATION` attend un `BOOL` converti en pointeur `pvParam`.
    unsafe {
        SystemParametersInfoW(
            SPI_SETMENUANIMATION,
            0,
            Some(ptr::without_provenance_mut(usize::from(
                state.menu_animation,
            ))),
            flags,
        )
    }
    .map_err(|e| ExplorerFixError::Message(format!("SPI_SETMENUANIMATION failed: {e}")))?;

    // SAFETY: `SPI_SETCLIENTAREAANIMATION` attend un `BOOL` converti en pointeur `pvParam`.
    unsafe {
        SystemParametersInfoW(
            SPI_SETCLIENTAREAANIMATION,
            0,
            Some(ptr::without_provenance_mut(usize::from(
                state.client_area_animation,
            ))),
            flags,
        )
    }
    .map_err(|e| ExplorerFixError::Message(format!("SPI_SETCLIENTAREAANIMATION failed: {e}")))?;

    Ok(())
}

/// Rapport d'audit lecture seule de la configuration Explorer & UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplorerAuditReport {
    pub folder_type: Option<String>,
    pub folder_type_optimized: bool,
    pub bagmru_size: Option<u32>,
    pub bagmru_optimized: bool,
    pub min_animate: Option<String>,
    pub enable_transparency: Option<u32>,
    pub dwm_composition_enabled: Option<bool>,
    pub live_spi: Option<SpiAnimationState>,
    pub recommendations: Vec<String>,
}

/// Audite l'état courant d'Explorer et des animations UI dans `scope` (sans rien modifier).
pub fn audit_explorer_in_scope(scope: &RegistryScope) -> Result<ExplorerAuditReport> {
    let folder_type = query_hkcu_value(
        &scope.resolve(SUBKEY_BAGS_ALLFOLDERS_SHELL),
        VALUE_FOLDER_TYPE,
    )?
    .and_then(|v| v.as_str().map(str::to_string));

    let bagmru_size =
        query_hkcu_value(&scope.resolve(SUBKEY_SHELL_ROOT), VALUE_BAGMRU_SIZE)?
            .and_then(|v| v.as_dword());

    let min_animate =
        query_hkcu_value(&scope.resolve(SUBKEY_WINDOW_METRICS), VALUE_MIN_ANIMATE)?
            .and_then(|v| v.as_str().map(str::to_string));

    let enable_transparency = query_hkcu_value(
        &scope.resolve(SUBKEY_PERSONALIZE),
        VALUE_ENABLE_TRANSPARENCY,
    )?
    .and_then(|v| v.as_dword());

    // SAFETY: `DwmIsCompositionEnabled` n'a pas de préconditions mémoire.
    let dwm_composition_enabled = unsafe { DwmIsCompositionEnabled() }
        .ok()
        .map(|b| b.as_bool());

    let live_spi = query_spi_animation_state().ok();

    let folder_type_optimized = folder_type
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case(TARGET_FOLDER_TYPE));
    let bagmru_optimized = bagmru_size.is_some_and(|v| v >= TARGET_BAGMRU_SIZE);

    let mut recommendations = Vec::new();
    if !folder_type_optimized {
        recommendations.push(format!(
            "Set HKCU\\{SUBKEY_BAGS_ALLFOLDERS_SHELL}\\{VALUE_FOLDER_TYPE} = \"{TARGET_FOLDER_TYPE}\" to stop Explorer auto-sniffing large folders."
        ));
    }
    if !bagmru_optimized {
        recommendations.push(format!(
            "Raise HKCU\\{SUBKEY_SHELL_ROOT}\\{VALUE_BAGMRU_SIZE} to {TARGET_BAGMRU_SIZE} (default 5000 causes bag cache eviction)."
        ));
    }
    if min_animate.as_deref() != Some("0") {
        recommendations.push(
            "Optional (--snappy-ui): set MinAnimate=\"0\" and disable SPI menu/window animations."
                .to_string(),
        );
    }
    if enable_transparency != Some(0) {
        recommendations.push(
            "Optional (--snappy-ui): set EnableTransparency=0 to remove DWM blur shader copies."
                .to_string(),
        );
    }

    Ok(ExplorerAuditReport {
        folder_type,
        folder_type_optimized,
        bagmru_size,
        bagmru_optimized,
        min_animate,
        enable_transparency,
        dwm_composition_enabled,
        live_spi,
        recommendations,
    })
}

/// Audite la configuration réelle `HKCU`.
pub fn audit_explorer() -> Result<ExplorerAuditReport> {
    audit_explorer_in_scope(&RegistryScope::hkcu())
}

/// Entrée individuelle sauvegardée pour restauration exacte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryBackupEntry {
    pub subkey: String,
    pub value_name: String,
    pub existed: bool,
    pub previous: Option<RegValueData>,
    pub applied: RegValueData,
}

/// Manifeste JSON complet permettant un rollback bit-à-bit de `win-explorer-fix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplorerBackupManifest {
    pub schema_version: u32,
    pub created_unix_secs: u64,
    pub snappy_ui: bool,
    pub registry_prefix: Option<String>,
    pub entries: Vec<RegistryBackupEntry>,
    pub previous_spi: Option<SpiAnimationState>,
}

impl ExplorerBackupManifest {
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }
}

/// Options pour `apply`.
#[derive(Debug, Clone)]
pub struct ApplyOptions {
    pub snappy_ui: bool,
    pub dry_run: bool,
    pub restart_explorer: bool,
    pub apply_live_spi: bool,
    pub backup_path: Option<PathBuf>,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            snappy_ui: false,
            dry_run: false,
            restart_explorer: false,
            apply_live_spi: true,
            backup_path: None,
        }
    }
}

/// Résultat d'une opération `apply`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyReport {
    pub dry_run: bool,
    pub backup_written: Option<String>,
    pub explorer_restarted: bool,
    pub live_spi_updated: bool,
    pub manifest: ExplorerBackupManifest,
}

/// Résultat d'une opération `restore`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub dry_run: bool,
    pub restored_values: usize,
    pub deleted_values: usize,
    pub live_spi_restored: bool,
}

/// Retourne le chemin de sauvegarde par défaut `%LOCALAPPDATA%\WinTurbo\explorer-backup.json`.
pub fn default_backup_path() -> PathBuf {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        PathBuf::from(local)
            .join("WinTurbo")
            .join("explorer-backup.json")
    } else {
        PathBuf::from("explorer-backup.json")
    }
}

fn build_target_plan(snappy_ui: bool) -> Vec<(&'static str, &'static str, RegValueData)> {
    let mut plan = vec![
        (
            SUBKEY_BAGS_ALLFOLDERS_SHELL,
            VALUE_FOLDER_TYPE,
            RegValueData::Sz(TARGET_FOLDER_TYPE.to_string()),
        ),
        (
            SUBKEY_SHELL_ROOT,
            VALUE_BAGMRU_SIZE,
            RegValueData::Dword(TARGET_BAGMRU_SIZE),
        ),
    ];
    if snappy_ui {
        plan.push((
            SUBKEY_WINDOW_METRICS,
            VALUE_MIN_ANIMATE,
            RegValueData::Sz(TARGET_MIN_ANIMATE.to_string()),
        ));
        plan.push((
            SUBKEY_PERSONALIZE,
            VALUE_ENABLE_TRANSPARENCY,
            RegValueData::Dword(TARGET_ENABLE_TRANSPARENCY),
        ));
    }
    plan
}

/// Applique les correctifs Explorer/BagMRU (+ UI snappy optionnel) dans `scope`, avec manifeste de backup.
pub fn apply_explorer_fix_in_scope(
    scope: &RegistryScope,
    opts: &ApplyOptions,
) -> Result<ApplyReport> {
    let plan = build_target_plan(opts.snappy_ui);
    let mut entries = Vec::with_capacity(plan.len());

    for (subkey, value_name, target_value) in plan {
        let resolved = scope.resolve(subkey);
        let previous = query_hkcu_value(&resolved, value_name)?;
        entries.push(RegistryBackupEntry {
            subkey: resolved,
            value_name: value_name.to_string(),
            existed: previous.is_some(),
            previous,
            applied: target_value,
        });
    }

    let previous_spi = if opts.snappy_ui && opts.apply_live_spi {
        query_spi_animation_state().ok()
    } else {
        None
    };

    let created_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let manifest = ExplorerBackupManifest {
        schema_version: 1,
        created_unix_secs,
        snappy_ui: opts.snappy_ui,
        registry_prefix: scope.prefix().map(str::to_string),
        entries,
        previous_spi,
    };

    if opts.dry_run {
        return Ok(ApplyReport {
            dry_run: true,
            backup_written: None,
            explorer_restarted: false,
            live_spi_updated: false,
            manifest,
        });
    }

    let backup_path = opts.backup_path.clone().unwrap_or_else(default_backup_path);
    manifest.save_to_path(&backup_path)?;

    for entry in &manifest.entries {
        set_hkcu_value(&entry.subkey, &entry.value_name, &entry.applied)?;
    }

    let mut live_spi_updated = false;
    if opts.snappy_ui && opts.apply_live_spi {
        apply_spi_animation_state(SpiAnimationState {
            min_animate: false,
            menu_animation: false,
            client_area_animation: false,
        })?;
        live_spi_updated = true;
    }

    let mut explorer_restarted = false;
    if opts.restart_explorer {
        restart_explorer_gracefully()?;
        explorer_restarted = true;
    }

    Ok(ApplyReport {
        dry_run: false,
        backup_written: Some(backup_path.display().to_string()),
        explorer_restarted,
        live_spi_updated,
        manifest,
    })
}

/// Restaure exactement l'état capturé par un `ExplorerBackupManifest`.
pub fn restore_from_manifest(
    manifest: &ExplorerBackupManifest,
    dry_run: bool,
    restore_live_spi: bool,
) -> Result<RestoreReport> {
    let mut restored_values = 0usize;
    let mut deleted_values = 0usize;

    for entry in &manifest.entries {
        if entry.existed {
            if let Some(prev) = &entry.previous {
                if !dry_run {
                    set_hkcu_value(&entry.subkey, &entry.value_name, prev)?;
                }
                restored_values += 1;
            }
        } else {
            if !dry_run {
                delete_hkcu_value(&entry.subkey, &entry.value_name)?;
            }
            deleted_values += 1;
        }
    }

    let mut live_spi_restored = false;
    if restore_live_spi {
        if let Some(prev_spi) = manifest.previous_spi {
            if !dry_run {
                apply_spi_animation_state(prev_spi)?;
            }
            live_spi_restored = true;
        }
    }

    Ok(RestoreReport {
        dry_run,
        restored_values,
        deleted_values,
        live_spi_restored,
    })
}

/// Redémarre proprement `explorer.exe` via `WM_USER + 436` (`0x05B4`) puis relance le shell.
///
/// Ne doit jamais être invoqué automatiquement en test.
pub fn restart_explorer_gracefully() -> Result<()> {
    let tray_class = to_wide_null("Shell_TrayWnd");

    // SAFETY: `tray_class` est une chaîne UTF-16 NUL-terminée valide.
    let tray_hwnd = unsafe { FindWindowW(PCWSTR::from_raw(tray_class.as_ptr()), PCWSTR::null()) }
        .map_err(|e| ExplorerFixError::Message(format!("Shell_TrayWnd not found: {e}")))?;

    // SAFETY: `tray_hwnd` vient d'être résolu par `FindWindowW` ; `0x05B4` ferme Explorer proprement.
    unsafe { PostMessageW(tray_hwnd, WM_EXPLORER_GRACEFUL_EXIT, WPARAM(0), LPARAM(0)) }
        .map_err(|e| ExplorerFixError::Message(format!("PostMessageW(0x05B4) failed: {e}")))?;

    // Attend la disparition propre de Shell_TrayWnd (max 4 s).
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        // SAFETY: `tray_class` est toujours valide.
        if unsafe { FindWindowW(PCWSTR::from_raw(tray_class.as_ptr()), PCWSTR::null()) }.is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    let explorer_exe = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("explorer.exe"))
        .unwrap_or_else(|| PathBuf::from("explorer.exe"));

    Command::new(explorer_exe).spawn()?;

    // Attend brièvement la réapparition du shell.
    let reopen_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < reopen_deadline {
        // SAFETY: `tray_class` est toujours valide.
        if unsafe { FindWindowW(PCWSTR::from_raw(tray_class.as_ptr()), PCWSTR::null()) }.is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    Ok(())
}

// ============================================================================
// Zero-COM UNC Share Hang Detector (AutomaticDestinations / LNK / ComDlg32 / WNet)
// ============================================================================

/// Chemin UNC normalisé extrait d'un fichier binaire ou du registre.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UncTarget {
    pub host: String,
    pub share: String,
    pub unc_root: String,
}

fn is_valid_host_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':')
}

fn is_valid_share_char(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\\' | '/' | '<' | '>' | '"' | '|' | '?' | '*' | '\0'
        )
}

fn parse_unc_candidate(raw: &str) -> Option<UncTarget> {
    let trimmed = raw.trim();
    let rest = if let Some(r) = trimmed.strip_prefix(r"\\?\UNC\") {
        r
    } else if let Some(r) = trimmed.strip_prefix(r"\\?\unc\") {
        r
    } else if trimmed.starts_with(r"\\?\") || trimmed.starts_with(r"\\.\") {
        return None;
    } else {
        trimmed.strip_prefix(r"\\")?
    };

    let mut parts = rest.split('\\');
    let host_raw = parts.next()?.trim();
    let share_raw = parts.next()?.trim();

    if host_raw.is_empty()
        || host_raw.len() > 253
        || !host_raw.chars().all(is_valid_host_char)
        || host_raw.starts_with('.')
        || host_raw.starts_with('-')
    {
        return None;
    }

    if share_raw.is_empty()
        || share_raw.len() > 128
        || !share_raw.chars().all(is_valid_share_char)
        || share_raw == "."
        || share_raw == ".."
    {
        return None;
    }

    let host = host_raw.to_string();
    let share = share_raw.to_string();
    let unc_root = format!(r"\\{host}\{share}");
    Some(UncTarget {
        host,
        share,
        unc_root,
    })
}

/// Extrait tous les chemins UNC (`\\server\share` et `\\?\UNC\server\share`) depuis un tampon binaire
/// en UTF-16LE et en ASCII, sans jamais invoquer COM (`IShellLink::Resolve`).
pub fn extract_unc_paths_from_bytes(bytes: &[u8]) -> Vec<UncTarget> {
    let mut found = BTreeSet::new();

    // 1. Scan UTF-16LE (alignement pair ET impair pour gérer les offsets non alignés dans CFB/LNK/PIDL).
    if bytes.len() >= 10 {
        let mut i = 0usize;
        while i + 4 <= bytes.len() {
            if bytes[i] == b'\\'
                && bytes[i + 1] == 0
                && bytes[i + 2] == b'\\'
                && bytes[i + 3] == 0
            {
                let mut units = Vec::with_capacity(64);
                let mut j = i;
                while j + 2 <= bytes.len() && units.len() < 260 {
                    let u = u16::from_le_bytes([bytes[j], bytes[j + 1]]);
                    if u == 0 || u < 0x20 || matches!(u, 0x3C | 0x3E | 0x22 | 0x7C | 0x2A) {
                        break;
                    }
                    units.push(u);
                    j += 2;
                }
                if units.len() >= 5 {
                    let candidate = String::from_utf16_lossy(&units);
                    if let Some(unc) = parse_unc_candidate(&candidate) {
                        found.insert(unc);
                        i = j;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }

    // 2. Scan ASCII / UTF-8 brut.
    if bytes.len() >= 5 {
        let mut i = 0usize;
        while i + 2 <= bytes.len() {
            if bytes[i] == b'\\' && bytes[i + 1] == b'\\' {
                let mut j = i;
                while j < bytes.len() && (j - i) < 260 {
                    let b = bytes[j];
                    if !(0x20..0x7F).contains(&b) || matches!(b, b'<' | b'>' | b'"' | b'|' | b'*') {
                        break;
                    }
                    j += 1;
                }
                if j - i >= 5 {
                    if let Ok(candidate) = std::str::from_utf8(&bytes[i..j]) {
                        if let Some(unc) = parse_unc_candidate(candidate) {
                            found.insert(unc);
                            i = j;
                            continue;
                        }
                    }
                }
            }
            i += 1;
        }
    }

    found.into_iter().collect()
}

/// Lecteur réseau mappé (`WNetOpenEnumW(RESOURCE_REMEMBERED)` + `WNetGetConnectionW`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MappedDriveEntry {
    pub local_name: String,
    pub remote_unc: String,
    pub host: Option<String>,
}

fn pwstr_to_string(ptr: PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` provient d'un tampon `NETRESOURCEW` valide rempli par `WNetEnumResourceW`.
    unsafe { ptr.to_string() }.ok()
}

fn query_wnet_connection(local_name: &str) -> Option<String> {
    let local_w = to_wide_null(local_name);
    let mut len: u32 = 260;
    let mut buf = vec![0u16; len as usize];

    // SAFETY: `local_w` est NUL-terminé et `buf` contient `len` éléments `u16`.
    let mut status = unsafe {
        WNetGetConnectionW(
            PCWSTR::from_raw(local_w.as_ptr()),
            PWSTR::from_raw(buf.as_mut_ptr()),
            &mut len,
        )
    };
    if status == ERROR_MORE_DATA && len > 0 {
        buf.resize(len as usize, 0);
        // SAFETY: `buf` a été redimensionné à la taille demandée `len`.
        status = unsafe {
            WNetGetConnectionW(
                PCWSTR::from_raw(local_w.as_ptr()),
                PWSTR::from_raw(buf.as_mut_ptr()),
                &mut len,
            )
        };
    }
    if status != ERROR_SUCCESS {
        return None;
    }
    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..nul_pos]))
}

/// Énumère les lecteurs réseau persistants (`RESOURCE_REMEMBERED`) via `WNetOpenEnumW` / `WNetGetConnectionW`.
pub fn enumerate_remembered_mapped_drives() -> Vec<MappedDriveEntry> {
    let mut out = Vec::new();
    let mut seen_locals = BTreeSet::new();

    let mut raw_handle = HANDLE::default();
    // SAFETY: Appel Win32 standard d'énumération des partages persistants `RESOURCE_REMEMBERED`.
    let open_status = unsafe {
        WNetOpenEnumW(
            RESOURCE_REMEMBERED,
            RESOURCETYPE_DISK,
            WNET_OPEN_ENUM_USAGE(0),
            None,
            &mut raw_handle,
        )
    };

    if open_status == ERROR_SUCCESS && !raw_handle.is_invalid() {
        let guard = OwnedWNetEnum(raw_handle);
        // Alignement 8 octets garanti pour `NETRESOURCEW`.
        let mut aligned_buf = vec![0u64; 2048];

        loop {
            let mut count: u32 = u32::MAX;
            let mut buf_bytes: u32 = (aligned_buf.len() * size_of::<u64>()) as u32;
            // SAFETY: `guard.0` est valide et `aligned_buf` est correctement aligné pour `NETRESOURCEW`.
            let status = unsafe {
                WNetEnumResourceW(
                    guard.0,
                    &mut count,
                    aligned_buf.as_mut_ptr().cast::<c_void>(),
                    &mut buf_bytes,
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS || count == 0 {
                break;
            }

            let max_entries = (buf_bytes as usize) / size_of::<NETRESOURCEW>();
            let actual = (count as usize).min(max_entries);
            let entries_ptr = aligned_buf.as_ptr().cast::<NETRESOURCEW>();

            for idx in 0..actual {
                // SAFETY: `idx < actual <= max_entries` dans `aligned_buf` rempli par `WNetEnumResourceW`.
                let item = unsafe { &*entries_ptr.add(idx) };
                let local = pwstr_to_string(item.lpLocalName).unwrap_or_default();
                let mut remote = pwstr_to_string(item.lpRemoteName).unwrap_or_default();
                if !local.is_empty() && remote.is_empty() {
                    if let Some(resolved) = query_wnet_connection(&local) {
                        remote = resolved;
                    }
                }
                if !remote.is_empty() {
                    let key = format!("{local}|{remote}");
                    if seen_locals.insert(key) {
                        let host = parse_unc_candidate(&remote).map(|u| u.host);
                        out.push(MappedDriveEntry {
                            local_name: local,
                            remote_unc: remote,
                            host,
                        });
                    }
                }
            }
        }
    }

    out
}

fn scan_directory_for_unc(
    dir: &Path,
    allowed_exts: &[&str],
    out: &mut BTreeMap<UncTarget, BTreeSet<String>>,
    files_scanned: &mut usize,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext_ok = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| allowed_exts.iter().any(|a| ext.eq_ignore_ascii_case(a)));
        if !ext_ok {
            continue;
        }
        // Limite de sécurité par fichier (32 MiB) pour éviter de charger un blob anormal.
        if entry.metadata().map(|m| m.len()).unwrap_or(0) > 32 * 1024 * 1024 {
            continue;
        }
        if let Ok(bytes) = fs::read(&path) {
            *files_scanned += 1;
            let src = path.display().to_string();
            for unc in extract_unc_paths_from_bytes(&bytes) {
                out.entry(unc).or_default().insert(src.clone());
            }
        }
    }
}

fn scan_registry_tree_for_unc(
    subkey: &str,
    depth: usize,
    out: &mut BTreeMap<UncTarget, BTreeSet<String>>,
    keys_scanned: &mut usize,
) {
    if depth > 4 {
        return;
    }
    let Ok(Some(key)) = open_hkcu_key(subkey, KEY_READ) else {
        return;
    };
    *keys_scanned += 1;

    // 1. Énumère les valeurs de la clé.
    let mut val_idx: u32 = 0;
    let mut name_buf = vec![0u16; 256];
    let mut data_buf = vec![0u8; 4096];
    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut raw_type: u32 = 0;

        // SAFETY: `key.0` est valide ; `name_buf` et `data_buf` disposent des tailles indiquées.
        let status = unsafe {
            RegEnumValueW(
                key.0,
                val_idx,
                PWSTR::from_raw(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut raw_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_MORE_DATA {
            if (data_len as usize) > data_buf.len() && data_len <= 1024 * 1024 {
                data_buf.resize(data_len as usize, 0);
                continue;
            }
            val_idx += 1;
            continue;
        }
        if status != ERROR_SUCCESS {
            break;
        }

        let slice = &data_buf[..(data_len as usize).min(data_buf.len())];
        let val_name = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
        for unc in extract_unc_paths_from_bytes(slice) {
            out.entry(unc)
                .or_default()
                .insert(format!(r"HKCU\{subkey}\{val_name}"));
        }
        val_idx += 1;
    }

    // 2. Descente dans les sous-clés.
    let mut sub_idx: u32 = 0;
    let mut sub_buf = vec![0u16; 256];
    let mut subkeys = Vec::new();
    loop {
        let mut sub_len = sub_buf.len() as u32;
        // SAFETY: `key.0` est valide et `sub_buf` a la capacité `sub_len`.
        let status = unsafe {
            RegEnumKeyExW(
                key.0,
                sub_idx,
                PWSTR::from_raw(sub_buf.as_mut_ptr()),
                &mut sub_len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_SUCCESS {
            let child = String::from_utf16_lossy(&sub_buf[..(sub_len as usize).min(sub_buf.len())]);
            subkeys.push(format!(r"{subkey}\{child}"));
        }
        sub_idx += 1;
    }
    drop(key);

    for child_path in subkeys {
        scan_registry_tree_for_unc(&child_path, depth + 1, out, keys_scanned);
    }
}

/// Timeout DNS/LLMNR/NetBIOS par défaut lors du scan UNC (en millisecondes).
pub const DEFAULT_DNS_TIMEOUT_MS: u64 = 1200;
/// Timeout TCP:445 par défaut lors du scan UNC (en millisecondes).
pub const DEFAULT_TCP_TIMEOUT_MS: u64 = 150;

/// Phase terminale d'une sonde SMB (`ok`, `dns` ou `tcp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbePhase {
    Ok,
    Dns,
    Tcp,
}

impl ProbePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Dns => "dns",
            Self::Tcp => "tcp",
        }
    }
}

/// Résultat d'une sonde TCP (port 445 par défaut) sur un hôte SMB.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostProbeResult {
    pub host: String,
    pub port: u16,
    pub reachable: bool,
    pub probe_phase: ProbePhase,
    pub dns_latency_ms: f64,
    pub tcp_latency_ms: f64,
    pub latency_ms: f64,
    pub resolved_ips: Vec<String>,
    pub error: Option<String>,
}

fn sort_socket_addrs_ipv4_first(addrs: &mut [SocketAddr]) {
    addrs.sort_by_key(|a| !a.is_ipv4());
}

fn deduplicate_hosts_case_insensitive<'a>(
    hosts: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for host in hosts {
        let key = host.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(host.to_string());
        }
    }
    out
}

fn connect_addrs_with_deadline(
    addrs: &[SocketAddr],
    tcp_timeout: Duration,
) -> std::result::Result<(), String> {
    if addrs.is_empty() {
        return Err("no socket addresses returned".to_string());
    }

    let deadline = Instant::now() + tcp_timeout;
    let mut last_err = "no socket addresses connected".to_string();
    let mut saw_timeout = false;

    for (idx, addr) in addrs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            saw_timeout = true;
            break;
        }
        let remaining_addrs = u32::try_from(addrs.len() - idx).unwrap_or(u32::MAX);
        let per_addr_budget = if remaining_addrs > 1 {
            let min_slice = Duration::from_millis(25).min(remaining);
            (remaining / remaining_addrs).max(min_slice)
        } else {
            remaining
        };

        match TcpStream::connect_timeout(addr, per_addr_budget) {
            Ok(_) => return Ok(()),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    saw_timeout = true;
                }
                last_err = format!("{addr}: {e}");
            }
        }
    }

    if saw_timeout {
        Err(format!(
            "TCP connect timed out after {} ms ({last_err})",
            tcp_timeout.as_millis()
        ))
    } else {
        Err(last_err)
    }
}

/// Sonde un hôte TCP sur `port` en séparant le budget DNS (`dns_timeout`) du budget TCP (`tcp_timeout`).
pub fn probe_host_port_with_timeouts(
    host: &str,
    port: u16,
    dns_timeout: Duration,
    tcp_timeout: Duration,
) -> HostProbeResult {
    let total_start = Instant::now();

    // Chemin rapide sans DNS si l'hôte est déjà une adresse IP.
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        let tcp_start = Instant::now();
        let outcome = connect_addrs_with_deadline(&[addr], tcp_timeout);
        let tcp_ms = tcp_start.elapsed().as_secs_f64() * 1000.0;
        let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;
        return match outcome {
            Ok(()) => HostProbeResult {
                host: host.to_string(),
                port,
                reachable: true,
                probe_phase: ProbePhase::Ok,
                dns_latency_ms: 0.0,
                tcp_latency_ms: tcp_ms,
                latency_ms: total_ms,
                resolved_ips: vec![ip.to_string()],
                error: None,
            },
            Err(err) => HostProbeResult {
                host: host.to_string(),
                port,
                reachable: false,
                probe_phase: ProbePhase::Tcp,
                dns_latency_ms: 0.0,
                tcp_latency_ms: tcp_ms,
                latency_ms: total_ms,
                resolved_ips: vec![ip.to_string()],
                error: Some(err),
            },
        };
    }

    // Phase 1 : isole `to_socket_addrs` dans un thread dédié pour borner DNS/LLMNR/NetBIOS à `dns_timeout`.
    let dns_start = Instant::now();
    let (tx, rx) = mpsc::channel::<std::io::Result<Vec<SocketAddr>>>();
    let host_owned = host.to_string();
    thread::spawn(move || {
        let resolved = (host_owned.as_str(), port)
            .to_socket_addrs()
            .map(Iterator::collect);
        let _ = tx.send(resolved);
    });

    let mut addrs = match rx.recv_timeout(dns_timeout) {
        Ok(Ok(list)) if !list.is_empty() => list,
        Ok(Ok(_)) => {
            let dns_ms = dns_start.elapsed().as_secs_f64() * 1000.0;
            return HostProbeResult {
                host: host.to_string(),
                port,
                reachable: false,
                probe_phase: ProbePhase::Dns,
                dns_latency_ms: dns_ms,
                tcp_latency_ms: 0.0,
                latency_ms: total_start.elapsed().as_secs_f64() * 1000.0,
                resolved_ips: Vec::new(),
                error: Some("DNS resolve failed: no socket addresses returned".to_string()),
            };
        }
        Ok(Err(e)) => {
            let dns_ms = dns_start.elapsed().as_secs_f64() * 1000.0;
            return HostProbeResult {
                host: host.to_string(),
                port,
                reachable: false,
                probe_phase: ProbePhase::Dns,
                dns_latency_ms: dns_ms,
                tcp_latency_ms: 0.0,
                latency_ms: total_start.elapsed().as_secs_f64() * 1000.0,
                resolved_ips: Vec::new(),
                error: Some(format!("DNS resolve failed: {e}")),
            };
        }
        Err(_) => {
            let dns_ms = dns_start.elapsed().as_secs_f64() * 1000.0;
            return HostProbeResult {
                host: host.to_string(),
                port,
                reachable: false,
                probe_phase: ProbePhase::Dns,
                dns_latency_ms: dns_ms,
                tcp_latency_ms: 0.0,
                latency_ms: total_start.elapsed().as_secs_f64() * 1000.0,
                resolved_ips: Vec::new(),
                error: Some(format!(
                    "DNS resolve timed out after {} ms",
                    dns_timeout.as_millis()
                )),
            };
        }
    };

    let dns_ms = dns_start.elapsed().as_secs_f64() * 1000.0;
    sort_socket_addrs_ipv4_first(&mut addrs);
    let mut resolved_ips = Vec::with_capacity(addrs.len());
    for addr in &addrs {
        let ip_str = addr.ip().to_string();
        if !resolved_ips.contains(&ip_str) {
            resolved_ips.push(ip_str);
        }
    }

    // Phase 2 : connexion TCP bornée par la deadline globale `tcp_timeout`.
    let tcp_start = Instant::now();
    let outcome = connect_addrs_with_deadline(&addrs, tcp_timeout);
    let tcp_ms = tcp_start.elapsed().as_secs_f64() * 1000.0;
    let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;

    match outcome {
        Ok(()) => HostProbeResult {
            host: host.to_string(),
            port,
            reachable: true,
            probe_phase: ProbePhase::Ok,
            dns_latency_ms: dns_ms,
            tcp_latency_ms: tcp_ms,
            latency_ms: total_ms,
            resolved_ips,
            error: None,
        },
        Err(err) => HostProbeResult {
            host: host.to_string(),
            port,
            reachable: false,
            probe_phase: ProbePhase::Tcp,
            dns_latency_ms: dns_ms,
            tcp_latency_ms: tcp_ms,
            latency_ms: total_ms,
            resolved_ips,
            error: Some(err),
        },
    }
}

/// Sonde un hôte TCP sur `port` avec un timeout unique (compatibilité ascendante).
pub fn probe_host_port(host: &str, port: u16, timeout: Duration) -> HostProbeResult {
    probe_host_port_with_timeouts(host, port, timeout, timeout)
}

/// Sonde plusieurs hôtes en parallèle sur `port` avec budgets DNS et TCP distincts.
pub fn probe_hosts_parallel_with_timeouts(
    hosts: &[String],
    port: u16,
    dns_timeout: Duration,
    tcp_timeout: Duration,
) -> Vec<HostProbeResult> {
    if hosts.is_empty() {
        return Vec::new();
    }
    let handles: Vec<_> = hosts
        .iter()
        .cloned()
        .map(|host| {
            thread::spawn(move || {
                probe_host_port_with_timeouts(&host, port, dns_timeout, tcp_timeout)
            })
        })
        .collect();
    handles
        .into_iter()
        .filter_map(|h| h.join().ok())
        .collect()
}

/// Sonde plusieurs hôtes en parallèle sur `port` avec un timeout unique par hôte.
pub fn probe_hosts_parallel(
    hosts: &[String],
    port: u16,
    timeout: Duration,
) -> Vec<HostProbeResult> {
    probe_hosts_parallel_with_timeouts(hosts, port, timeout, timeout)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredUncShare {
    pub unc: String,
    pub host: String,
    pub share: String,
    pub sources: Vec<String>,
    pub reachable: bool,
    pub probe_phase: ProbePhase,
    pub dns_latency_ms: f64,
    pub tcp_latency_ms: f64,
    pub probe_latency_ms: f64,
    pub resolved_ips: Vec<String>,
    pub probe_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareScanReport {
    pub files_scanned: usize,
    pub registry_keys_scanned: usize,
    pub mapped_drives: Vec<MappedDriveEntry>,
    pub discovered_shares: Vec<DiscoveredUncShare>,
    pub dead_share_count: usize,
    pub dns_timeout_ms: u64,
    pub probe_timeout_ms: u64,
}

/// Détecte sans appel COM bloquant les partages UNC présents dans Quick Access,
/// `ComDlg32` et les lecteurs réseau `WNet`, puis sonde le port TCP 445 en parallèle
/// avec des timeouts DNS et TCP distincts.
pub fn scan_shares_with_timeouts(dns_timeout_ms: u64, tcp_timeout_ms: u64) -> ShareScanReport {
    let mut unc_map: BTreeMap<UncTarget, BTreeSet<String>> = BTreeMap::new();
    let mut files_scanned = 0usize;
    let mut keys_scanned = 0usize;

    if let Ok(appdata) = std::env::var("APPDATA") {
        let base_recent = PathBuf::from(appdata).join(r"Microsoft\Windows\Recent");
        scan_directory_for_unc(
            &base_recent.join("AutomaticDestinations"),
            &["automaticDestinations-ms"],
            &mut unc_map,
            &mut files_scanned,
        );
        scan_directory_for_unc(
            &base_recent.join("CustomDestinations"),
            &["customDestinations-ms"],
            &mut unc_map,
            &mut files_scanned,
        );
        scan_directory_for_unc(
            &base_recent,
            &["lnk"],
            &mut unc_map,
            &mut files_scanned,
        );
    }

    scan_registry_tree_for_unc(SUBKEY_COMDLG32, 0, &mut unc_map, &mut keys_scanned);

    let mapped_drives = enumerate_remembered_mapped_drives();
    for m in &mapped_drives {
        if let Some(unc) = parse_unc_candidate(&m.remote_unc) {
            unc_map
                .entry(unc)
                .or_default()
                .insert(format!("WNet:{}", m.local_name));
        }
    }

    let host_vec = deduplicate_hosts_case_insensitive(unc_map.keys().map(|u| u.host.as_str()));
    let probe_results = probe_hosts_parallel_with_timeouts(
        &host_vec,
        445,
        Duration::from_millis(dns_timeout_ms.max(10)),
        Duration::from_millis(tcp_timeout_ms.max(10)),
    );
    let probe_by_host: BTreeMap<String, HostProbeResult> = probe_results
        .into_iter()
        .map(|p| (p.host.to_ascii_lowercase(), p))
        .collect();

    let mut discovered_shares = Vec::with_capacity(unc_map.len());
    let mut dead_share_count = 0usize;
    for (unc, sources) in unc_map {
        let probe = probe_by_host.get(&unc.host.to_ascii_lowercase());
        let reachable = probe.is_some_and(|p| p.reachable);
        if !reachable {
            dead_share_count += 1;
        }
        discovered_shares.push(DiscoveredUncShare {
            unc: format!(r"\\{}\{}", unc.host, unc.share),
            host: unc.host,
            share: unc.share,
            sources: sources.into_iter().collect(),
            reachable,
            probe_phase: probe.map_or(ProbePhase::Dns, |p| p.probe_phase),
            dns_latency_ms: probe.map_or(0.0, |p| p.dns_latency_ms),
            tcp_latency_ms: probe.map_or(0.0, |p| p.tcp_latency_ms),
            probe_latency_ms: probe.map_or(0.0, |p| p.latency_ms),
            resolved_ips: probe.map_or_else(Vec::new, |p| p.resolved_ips.clone()),
            probe_error: probe.and_then(|p| p.error.clone()),
        });
    }

    ShareScanReport {
        files_scanned,
        registry_keys_scanned: keys_scanned,
        mapped_drives,
        discovered_shares,
        dead_share_count,
        dns_timeout_ms,
        probe_timeout_ms: tcp_timeout_ms,
    }
}

/// Détecte sans appel COM bloquant les partages UNC présents dans Quick Access,
/// `ComDlg32` et les lecteurs réseau `WNet`, puis sonde le port TCP 445 en parallèle.
pub fn scan_shares(timeout_ms: u64) -> ShareScanReport {
    scan_shares_with_timeouts(DEFAULT_DNS_TIMEOUT_MS, timeout_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    struct IsolatedHkcuCleanup(String);
    impl Drop for IsolatedHkcuCleanup {
        fn drop(&mut self) {
            let _ = delete_hkcu_tree(&self.0);
        }
    }

    #[test]
    fn isolated_hkcu_apply_and_restore_roundtrip() {
        let prefix = format!(r"Software\BetterW10Test\ExplorerFix_{}", std::process::id());
        let _cleanup = IsolatedHkcuCleanup(prefix.clone());
        let scope = RegistryScope::hkcu_prefixed(prefix);

        let before = audit_explorer_in_scope(&scope).expect("audit before");
        assert_eq!(before.folder_type, None);
        assert_eq!(before.bagmru_size, None);

        let backup_path = std::env::temp_dir().join(format!(
            "win_explorer_fix_test_{}.json",
            std::process::id()
        ));
        let opts = ApplyOptions {
            snappy_ui: true,
            dry_run: false,
            restart_explorer: false,
            apply_live_spi: false,
            backup_path: Some(backup_path.clone()),
        };

        let applied = apply_explorer_fix_in_scope(&scope, &opts).expect("apply");
        assert!(!applied.dry_run);

        let mid = audit_explorer_in_scope(&scope).expect("audit mid");
        assert_eq!(mid.folder_type.as_deref(), Some(TARGET_FOLDER_TYPE));
        assert_eq!(mid.bagmru_size, Some(TARGET_BAGMRU_SIZE));
        assert_eq!(mid.min_animate.as_deref(), Some(TARGET_MIN_ANIMATE));
        assert_eq!(mid.enable_transparency, Some(TARGET_ENABLE_TRANSPARENCY));

        let loaded = ExplorerBackupManifest::load_from_path(&backup_path).expect("load backup");
        let restored = restore_from_manifest(&loaded, false, false).expect("restore");
        assert!(!restored.dry_run);

        let after = audit_explorer_in_scope(&scope).expect("audit after");
        assert_eq!(after.folder_type, None);
        assert_eq!(after.bagmru_size, None);

        let _ = fs::remove_file(&backup_path);
    }

    #[test]
    fn extract_unc_paths_detects_ascii_and_utf16le_without_com() {
        let mut blob = Vec::new();
        blob.extend_from_slice(b"\x00\x01junk\\\\nas-dead\\media\\movies\x00more");
        let utf16_unc = r"\\10.99.99.99\archive\builds";
        let utf16_bytes: Vec<u8> = utf16_unc
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        blob.extend_from_slice(&utf16_bytes);
        blob.extend_from_slice(&[0u8, 0u8, 0xFF]);

        let hits = extract_unc_paths_from_bytes(&blob);
        assert!(hits.iter().any(|u| u.host.eq_ignore_ascii_case("nas-dead") && u.share.eq_ignore_ascii_case("media")));
        assert!(hits.iter().any(|u| u.host == "10.99.99.99" && u.share.eq_ignore_ascii_case("archive")));
    }

    #[test]
    fn probe_host_port_distinguishes_live_loopback_from_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let live_port = listener.local_addr().unwrap().port();

        let probe_ok = probe_host_port("127.0.0.1", live_port, Duration::from_millis(200));
        assert!(probe_ok.reachable);
        assert_eq!(probe_ok.probe_phase, ProbePhase::Ok);
        assert_eq!(probe_ok.resolved_ips, vec!["127.0.0.1".to_string()]);
        assert!(probe_ok.error.is_none());

        drop(listener);
        let probe_closed = probe_host_port("127.0.0.1", live_port, Duration::from_millis(80));
        assert!(!probe_closed.reachable);
        assert_eq!(probe_closed.probe_phase, ProbePhase::Tcp);
        assert!(probe_closed.error.is_some());
    }

    #[test]
    fn deduplicate_hosts_case_insensitive_collapses_mixed_case() {
        let deduped = deduplicate_hosts_case_insensitive([
            "FREEBOX_SERVER",
            "Freebox_Server",
            "192.168.1.254",
            "freebox_server",
        ]);
        assert_eq!(deduped, vec!["FREEBOX_SERVER", "192.168.1.254"]);
    }

    #[test]
    fn sort_socket_addrs_prefers_ipv4_over_ipv6() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let mut addrs = vec![
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 445),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 445),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 445),
        ];
        sort_socket_addrs_ipv4_first(&mut addrs);
        assert!(addrs[0].is_ipv4());
        assert!(addrs[1].is_ipv6());
        assert!(addrs[2].is_ipv6());
    }

    #[test]
    fn connect_addrs_with_deadline_falls_back_to_live_addr() {
        let dead_listener = TcpListener::bind("127.0.0.1:0").expect("bind dead port");
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").expect("bind live port");
        let live_addr = live_listener.local_addr().unwrap();

        let res = connect_addrs_with_deadline(
            &[dead_addr, live_addr],
            Duration::from_millis(500),
        );
        assert!(res.is_ok(), "expected fallback to live address, got {res:?}");
    }

    #[test]
    fn probe_host_port_with_timeouts_reports_dns_phase_for_unknown_host() {
        let probe = probe_host_port_with_timeouts(
            "nonexistent-win-explorer-fix-test-host.invalid",
            445,
            Duration::from_millis(300),
            Duration::from_millis(50),
        );
        assert!(!probe.reachable);
        assert_eq!(probe.probe_phase, ProbePhase::Dns);
        assert!(probe.resolved_ips.is_empty());
        assert!(probe.error.is_some());
    }

    #[test]
    fn discovered_unc_share_json_preserves_legacy_fields() {
        let share = DiscoveredUncShare {
            unc: r"\\FREEBOX_SERVER\DISQUE 5 1".to_string(),
            host: "FREEBOX_SERVER".to_string(),
            share: "DISQUE 5 1".to_string(),
            sources: vec!["WNet:Z:".to_string()],
            reachable: false,
            probe_phase: ProbePhase::Dns,
            dns_latency_ms: 120.5,
            tcp_latency_ms: 0.0,
            probe_latency_ms: 120.5,
            resolved_ips: Vec::new(),
            probe_error: Some("DNS resolve failed: Hôte inconnu. (os error 11001)".to_string()),
        };
        let v = serde_json::to_value(&share).expect("serialize share");
        for field in [
            "unc",
            "host",
            "share",
            "sources",
            "reachable",
            "probe_phase",
            "probe_latency_ms",
            "probe_error",
        ] {
            assert!(v.get(field).is_some(), "missing JSON field {field}");
        }
        assert_eq!(v["probe_phase"], "dns");
    }
}
