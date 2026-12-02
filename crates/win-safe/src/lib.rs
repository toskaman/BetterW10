#![cfg(windows)]

use std::ffi::{c_void, OsStr};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

pub use mimalloc::MiMalloc;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HMODULE, INVALID_HANDLE_VALUE, WIN32_ERROR};
use windows::Win32::Storage::FileSystem::FindClose;
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_PROPERTIES, PROCESSTRACE_HANDLE, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{SetProcessWorkingSetSizeEx, SETPROCESSWORKINGSETSIZEEX_FLAGS};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::Services::{CloseServiceHandle, SC_HANDLE};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetGuiResources, GetProcessHandleCount, GR_GDIOBJECTS, GR_USEROBJECTS,
};

/// Erreurs Win32 typées et contextualisées.
#[derive(Debug, Error)]
pub enum WinError {
    #[error("{context} failed with Win32 error {code} (0x{code:08X}): {message}")]
    Win32 {
        context: &'static str,
        code: u32,
        message: String,
    },

    #[error("{context} failed with HRESULT 0x{hr:08X}: {message}")]
    HResult {
        context: &'static str,
        hr: u32,
        message: String,
    },

    #[error("{context}: invalid or null handle returned")]
    InvalidHandle { context: &'static str },

    #[error("IoRing API is not available on this Windows build (requires Windows 11 22000+)")]
    IoRingUnsupported,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Message(String),
}

impl WinError {
    /// Construit une erreur à partir de `GetLastError()` via `std::io::Error::last_os_error()`.
    pub fn last_os(context: &'static str) -> Self {
        let io_err = std::io::Error::last_os_error();
        let code = io_err.raw_os_error().unwrap_or(0) as u32;
        Self::Win32 {
            context,
            code,
            message: io_err.to_string(),
        }
    }

    /// Construit une erreur à partir d'un `windows::core::Error`.
    pub fn from_windows(context: &'static str, err: windows::core::Error) -> Self {
        let hr = err.code().0 as u32;
        if let Some(win32) = WIN32_ERROR::from_error(&err) {
            Self::Win32 {
                context,
                code: win32.0,
                message: err.message(),
            }
        } else {
            Self::HResult {
                context,
                hr,
                message: err.message(),
            }
        }
    }

    /// Construit une erreur à partir d'un code `WIN32_ERROR`.
    pub fn from_win32_code(context: &'static str, code: WIN32_ERROR) -> Self {
        let io_err = std::io::Error::from_raw_os_error(code.0 as i32);
        Self::Win32 {
            context,
            code: code.0,
            message: io_err.to_string(),
        }
    }

    /// Construit une erreur à partir d'un `HRESULT` brut (négatif).
    pub fn from_hresult(context: &'static str, hr: i32) -> Self {
        let err = windows::core::Error::from_hresult(windows::core::HRESULT(hr));
        Self::HResult {
            context,
            hr: hr as u32,
            message: err.message(),
        }
    }

    /// Retourne le code Win32 si disponible.
    pub fn win32_code(&self) -> Option<u32> {
        match self {
            Self::Win32 { code, .. } => Some(*code),
            _ => None,
        }
    }
}

pub type WinResult<T> = Result<T, WinError>;

/// Encode une chaîne Rust en tampon UTF-16 terminé par NUL (`\0`).
pub fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Convertit un chemin en chemin étendu Win32 (`\\?\...` ou `\\?\UNC\...`) UTF-16 terminé par NUL.
pub fn to_long_path_wide(path: &Path) -> Vec<u16> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_default()
            .join(path)
    };
    let s = abs.to_string_lossy().replace('/', "\\");
    let extended = if s.starts_with(r"\\?\") {
        s
    } else if let Some(unc) = s.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}")
    } else {
        format!(r"\\?\{s}")
    };
    extended.encode_utf16().chain(std::iter::once(0)).collect()
}

// ============================================================================
// Wrappers RAII Win32
// ============================================================================

/// Wrapper RAII autour d'un `HANDLE` noyau Win32 fermé via `CloseHandle`.
#[derive(Debug)]
pub struct OwnedHandle(HANDLE);

// SAFETY: Les handles noyau Win32 sont valides à l'échelle du processus et transférables entre threads.
unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    /// Prend possession d'un `HANDLE` valide. Retourne une erreur si nul ou `INVALID_HANDLE_VALUE`.
    ///
    /// # Safety
    /// Le handle doit être un handle noyau valide et détenu exclusivement par l'appelant.
    pub unsafe fn from_raw(handle: HANDLE, context: &'static str) -> WinResult<Self> {
        if handle.is_invalid() || handle == INVALID_HANDLE_VALUE {
            return Err(WinError::InvalidHandle { context });
        }
        Ok(Self(handle))
    }

    /// Retourne le `HANDLE` brut pour les appels FFI sans transférer la propriété.
    #[inline]
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` est un handle noyau valide détenu exclusivement par `OwnedHandle`.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// Wrapper RAII autour d'un handle `FindFirstFile*` fermé via `FindClose`.
#[derive(Debug)]
pub struct OwnedFindHandle(HANDLE);

// SAFETY: Un handle d'énumération FindFirstFile peut être déplacé entre threads tant qu'il n'est pas accédé concurremment.
unsafe impl Send for OwnedFindHandle {}

impl OwnedFindHandle {
    /// Prend possession d'un handle retourné par `FindFirstFile*`.
    ///
    /// # Safety
    /// Le handle doit provenir d'une API `FindFirstFile*` et ne pas avoir déjà été fermé.
    pub unsafe fn from_raw(handle: HANDLE, context: &'static str) -> WinResult<Self> {
        if handle.is_invalid() || handle == INVALID_HANDLE_VALUE {
            return Err(WinError::InvalidHandle { context });
        }
        Ok(Self(handle))
    }

    #[inline]
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedFindHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` est un handle valide créé par `FindFirstFile*`.
            let _ = unsafe { FindClose(self.0) };
        }
    }
}

/// Wrapper RAII autour d'un `SC_HANDLE` (Service Control Manager) fermé via `CloseServiceHandle`.
#[derive(Debug)]
pub struct OwnedScHandle(SC_HANDLE);

// SAFETY: Un `SC_HANDLE` est un handle opaque transférable entre threads.
unsafe impl Send for OwnedScHandle {}

impl OwnedScHandle {
    /// Prend possession d'un `SC_HANDLE` valide.
    ///
    /// # Safety
    /// Le handle doit provenir d'une API SCM (`OpenSCManagerW`, `OpenServiceW`, `CreateServiceW`).
    pub unsafe fn from_raw(handle: SC_HANDLE, context: &'static str) -> WinResult<Self> {
        if handle.is_invalid() {
            return Err(WinError::InvalidHandle { context });
        }
        Ok(Self(handle))
    }

    #[inline]
    pub fn raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for OwnedScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` est un `SC_HANDLE` valide détenu exclusivement.
            let _ = unsafe { CloseServiceHandle(self.0) };
        }
    }
}

/// Type interne géré par `OwnedTraceHandle` : session ETW active ou consommateur `OpenTraceW`.
#[derive(Debug)]
enum TraceHandleKind {
    Session {
        handle: CONTROLTRACE_HANDLE,
        session_name_wide: Vec<u16>,
        stopped: bool,
    },
    Consumer {
        handle: PROCESSTRACE_HANDLE,
        closed: bool,
    },
}

/// Wrapper RAII ETW garantissant l'arrêt propre de la session (`ControlTraceW(..., STOP)`)
/// ou la fermeture du consommateur (`CloseTrace`) lors du `Drop`, afin de ne jamais laisser
/// de session noyau orpheline.
#[derive(Debug)]
pub struct OwnedTraceHandle {
    kind: TraceHandleKind,
}

// SAFETY: Les handles ETW (`CONTROLTRACE_HANDLE` / `PROCESSTRACE_HANDLE`) sont des identifiants 64 bits
// pouvant être fermés depuis un autre thread lors du shutdown.
unsafe impl Send for OwnedTraceHandle {}

impl OwnedTraceHandle {
    /// Enveloppe une session ETW démarrée via `StartTraceW`.
    ///
    /// # Safety
    /// `handle` doit provenir de `StartTraceW` et correspondre à `session_name`.
    pub unsafe fn from_session(
        handle: CONTROLTRACE_HANDLE,
        session_name: &str,
    ) -> WinResult<Self> {
        if handle.Value == 0 || handle.Value == u64::MAX {
            return Err(WinError::InvalidHandle {
                context: "StartTraceW",
            });
        }
        Ok(Self {
            kind: TraceHandleKind::Session {
                handle,
                session_name_wide: to_wide_null(session_name),
                stopped: false,
            },
        })
    }

    /// Enveloppe un handle consommateur retourné par `OpenTraceW`.
    ///
    /// # Safety
    /// `handle` doit provenir de `OpenTraceW` et ne pas être `INVALID_PROCESSTRACE_HANDLE` (`u64::MAX`).
    pub unsafe fn from_consumer(handle: PROCESSTRACE_HANDLE) -> WinResult<Self> {
        if handle.Value == 0 || handle.Value == u64::MAX {
            return Err(WinError::InvalidHandle {
                context: "OpenTraceW",
            });
        }
        Ok(Self {
            kind: TraceHandleKind::Consumer {
                handle,
                closed: false,
            },
        })
    }

    /// Retourne la valeur brute 64 bits du handle ETW.
    #[inline]
    pub fn raw_value(&self) -> u64 {
        match &self.kind {
            TraceHandleKind::Session { handle, .. } => handle.Value,
            TraceHandleKind::Consumer { handle, .. } => handle.Value,
        }
    }

    /// Arrête explicitement la session ou ferme le consommateur et remonte l'éventuelle erreur Win32.
    pub fn close_now(&mut self) -> WinResult<()> {
        match &mut self.kind {
            TraceHandleKind::Session {
                handle,
                session_name_wide,
                stopped,
            } => {
                if *stopped {
                    return Ok(());
                }
                *stopped = true;
                stop_etw_session(*handle, session_name_wide)
            }
            TraceHandleKind::Consumer { handle, closed } => {
                if *closed {
                    return Ok(());
                }
                *closed = true;
                // SAFETY: `handle` est un `PROCESSTRACE_HANDLE` valide ouvert par `OpenTraceW`.
                let err = unsafe { CloseTrace(*handle) };
                if err.0 == 0 {
                    Ok(())
                } else {
                    Err(WinError::from_win32_code("CloseTrace", err))
                }
            }
        }
    }
}

impl Drop for OwnedTraceHandle {
    fn drop(&mut self) {
        let _ = self.close_now();
    }
}

pub fn stop_etw_session_by_name(session_name: &str) -> WinResult<()> {
    let wide = to_wide_null(session_name);
    stop_etw_session(CONTROLTRACE_HANDLE::default(), &wide)
}

fn stop_etw_session(handle: CONTROLTRACE_HANDLE, session_name_wide: &[u16]) -> WinResult<()> {
    let header_size = size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = std::mem::size_of_val(session_name_wide);
    let total_bytes = header_size + name_bytes + 512;
    let total_u64 = total_bytes.div_ceil(size_of::<u64>());
    let mut aligned_buf = vec![0u64; total_u64];

    let props_ptr = aligned_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // SAFETY: `aligned_buf` est aligné sur 8 octets, initialisé à zéro et plus grand que `EVENT_TRACE_PROPERTIES`.
    unsafe {
        (*props_ptr).Wnode.BufferSize = (total_u64 * size_of::<u64>()) as u32;
        (*props_ptr).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props_ptr).LoggerNameOffset = header_size as u32;
        let dst_name = aligned_buf
            .as_mut_ptr()
            .cast::<u8>()
            .add(header_size)
            .cast::<u16>();
        ptr::copy_nonoverlapping(session_name_wide.as_ptr(), dst_name, session_name_wide.len());
    }

    // SAFETY: `props_ptr` pointe sur un tampon `EVENT_TRACE_PROPERTIES` valide et dimensionné correctement.
    let err = unsafe {
        ControlTraceW(
            handle,
            PCWSTR(session_name_wide.as_ptr()),
            props_ptr,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if err.0 == 0 {
        Ok(())
    } else {
        Err(WinError::from_win32_code("ControlTraceW(STOP)", err))
    }
}

// ============================================================================
// IoRing dynamique (sans crash au chargement sur Windows 10)
// ============================================================================

/// Structure ABI Win32 `IORING_CAPABILITIES`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct IoRingCapabilities {
    pub max_version: u32,
    pub max_submission_queue_size: u32,
    pub max_completion_queue_size: u32,
    pub feature_flags: u32,
}

/// Structure ABI Win32 `IORING_CREATE_FLAGS`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoRingCreateFlags {
    pub required: u32,
    pub advisory: u32,
}

type QueryIoRingCapabilitiesFn = unsafe extern "system" fn(*mut IoRingCapabilities) -> i32;
type CreateIoRingFn =
    unsafe extern "system" fn(u32, IoRingCreateFlags, u32, u32, *mut *mut c_void) -> i32;
type CloseIoRingFn = unsafe extern "system" fn(*mut c_void) -> i32;

struct IoRingDispatch {
    query_capabilities: QueryIoRingCapabilitiesFn,
    create: CreateIoRingFn,
    close: CloseIoRingFn,
}

impl IoRingDispatch {
    fn load() -> Option<Self> {
        let module = find_ioring_module()?;

        let q_ptr = get_proc(module, b"QueryIoRingCapabilities\0")?;
        let c_ptr = get_proc(module, b"CreateIoRing\0")?;
        let cl_ptr = get_proc(module, b"CloseIoRing\0")?;

        // SAFETY: Les symboles proviennent de `kernelbase.dll` / `kernel32.dll` avec les signatures
        // ABI Win32 documentées dans `ioringapi.h`.
        let query_capabilities = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, QueryIoRingCapabilitiesFn>(
                q_ptr,
            )
        };
        // SAFETY: Signature exacte de `CreateIoRing` dans `ioringapi.h`.
        let create = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, CreateIoRingFn>(c_ptr)
        };
        // SAFETY: Signature exacte de `CloseIoRing` dans `ioringapi.h`.
        let close = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, CloseIoRingFn>(cl_ptr)
        };

        Some(Self {
            query_capabilities,
            create,
            close,
        })
    }
}

fn find_ioring_module() -> Option<HMODULE> {
    for dll in ["kernelbase.dll", "kernel32.dll"] {
        let wide = to_wide_null(dll);
        // SAFETY: `wide` est une chaîne UTF-16 NUL-terminée valide; `GetModuleHandleW` ne nécessite pas `FreeLibrary`.
        if let Ok(module) = unsafe { GetModuleHandleW(PCWSTR(wide.as_ptr())) } {
            if !module.is_invalid() && get_proc(module, b"QueryIoRingCapabilities\0").is_some() {
                return Some(module);
            }
        }
    }
    None
}

fn get_proc(module: HMODULE, symbol_nul: &[u8]) -> Option<unsafe extern "system" fn() -> isize> {
    // SAFETY: `module` est un HMODULE chargé dans le processus et `symbol_nul` est NUL-terminé.
    unsafe { GetProcAddress(module, PCSTR(symbol_nul.as_ptr())) }
}

/// Interroge dynamiquement la disponibilité d'IoRing via `GetProcAddress("QueryIoRingCapabilities")`.
/// Retourne `Ok(None)` sur Windows 10 sans jamais échouer au chargement binaire.
pub fn query_ioring_capabilities() -> WinResult<Option<IoRingCapabilities>> {
    let Some(dispatch) = IoRingDispatch::load() else {
        return Ok(None);
    };

    let mut caps = IoRingCapabilities::default();
    // SAFETY: `caps` est initialisé et aligné selon le layout `IORING_CAPABILITIES`.
    let hr = unsafe { (dispatch.query_capabilities)(&mut caps) };
    if hr < 0 {
        return Err(WinError::from_hresult("QueryIoRingCapabilities", hr));
    }
    Ok(Some(caps))
}

/// Retourne `true` si IoRing est supporté pour écritures asynchrones (Win11 22621+ / v2+).
pub fn supports_ioring_write() -> bool {
    query_ioring_capabilities()
        .ok()
        .flatten()
        .is_some_and(|c| c.max_version >= 2)
}

/// Wrapper RAII autour d'un `HIORING` créé dynamiquement (Win11+), fermé via `CloseIoRing`.
pub struct OwnedIoRing {
    handle: *mut c_void,
    close_fn: CloseIoRingFn,
    capabilities: IoRingCapabilities,
}

// SAFETY: `HIORING` est un handle noyau transférable entre threads tant qu'il n'est pas partagé sans synchronisation.
unsafe impl Send for OwnedIoRing {}

impl std::fmt::Debug for OwnedIoRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedIoRing")
            .field("handle", &self.handle)
            .field("capabilities", &self.capabilities)
            .finish()
    }
}

impl OwnedIoRing {
    /// Crée un `HIORING` si supporté par l'OS, sinon retourne `Err(WinError::IoRingUnsupported)`.
    pub fn try_create(submission_queue_size: u32, completion_queue_size: u32) -> WinResult<Self> {
        let dispatch = IoRingDispatch::load().ok_or(WinError::IoRingUnsupported)?;

        let mut caps = IoRingCapabilities::default();
        // SAFETY: `caps` est un tampon valide pour `QueryIoRingCapabilities`.
        let hr_caps = unsafe { (dispatch.query_capabilities)(&mut caps) };
        if hr_caps < 0 {
            return Err(WinError::from_hresult("QueryIoRingCapabilities", hr_caps));
        }
        if caps.max_version == 0 {
            return Err(WinError::IoRingUnsupported);
        }

        let sq = submission_queue_size.clamp(1, caps.max_submission_queue_size.max(1));
        let cq = completion_queue_size.clamp(1, caps.max_completion_queue_size.max(1));
        let mut handle: *mut c_void = ptr::null_mut();

        // SAFETY: Tous les pointeurs et bornes de files proviennent de `QueryIoRingCapabilities`.
        let hr_create = unsafe {
            (dispatch.create)(
                caps.max_version,
                IoRingCreateFlags::default(),
                sq,
                cq,
                &mut handle,
            )
        };
        if hr_create < 0 {
            return Err(WinError::from_hresult("CreateIoRing", hr_create));
        }
        if handle.is_null() {
            return Err(WinError::InvalidHandle {
                context: "CreateIoRing",
            });
        }

        Ok(Self {
            handle,
            close_fn: dispatch.close,
            capabilities: caps,
        })
    }

    #[inline]
    pub fn raw(&self) -> *mut c_void {
        self.handle
    }

    #[inline]
    pub fn capabilities(&self) -> IoRingCapabilities {
        self.capabilities
    }
}

impl Drop for OwnedIoRing {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` est un `HIORING` valide créé par `CreateIoRing`.
            let _ = unsafe { (self.close_fn)(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

// ============================================================================
// Détection CPU & Self-Metrics (anti-fuite handles/GDI/RAM)
// ============================================================================

/// Capacités CPU & OS utiles pour le routage des chemins rapides (SIMD, IoRing).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RuntimeCapabilities {
    pub avx2: bool,
    pub sse42: bool,
    pub ioring_supported: bool,
    pub ioring_max_version: u32,
}

/// Détecte dynamiquement la présence d'AVX2 sur x86_64.
#[inline]
pub fn has_avx2() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        false
    }
}

/// Détecte dynamiquement la présence de SSE4.2 sur x86_64.
#[inline]
pub fn has_sse42() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("sse4.2")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        false
    }
}

/// Résume les capacités matérielles et OS de la machine courante.
pub fn detect_runtime_capabilities() -> RuntimeCapabilities {
    let ioring = query_ioring_capabilities().ok().flatten();
    RuntimeCapabilities {
        avx2: has_avx2(),
        sse42: has_sse42(),
        ioring_supported: ioring.is_some_and(|c| c.max_version > 0),
        ioring_max_version: ioring.map_or(0, |c| c.max_version),
    }
}

/// Layout ABI Win32 `PROCESS_MEMORY_COUNTERS_EX2` (Windows 10 20H1+ / 19041+).
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcessMemoryCountersEx2 {
    base: PROCESS_MEMORY_COUNTERS_EX,
    private_working_set_size: usize,
    shared_commit_usage: u64,
}

/// Instantané de santé du processus courant pour les soak tests (Gate 2).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ProcessSelfMetrics {
    pub handle_count: u32,
    pub gdi_objects: u32,
    pub user_objects: u32,
    pub working_set_bytes: u64,
    pub private_commit_bytes: u64,
    pub private_working_set_bytes: u64,
    pub exact_private_working_set: bool,
}

pub type ProcessMetrics = ProcessSelfMetrics;

/// Collecte en un appel les handles, objets GDI/User et métriques mémoire du processus courant.
pub fn collect_self_metrics() -> WinResult<ProcessSelfMetrics> {
    // SAFETY: `GetCurrentProcess` retourne un pseudo-handle valide qui ne doit pas être fermé.
    let proc_handle = unsafe { GetCurrentProcess() };

    let mut handle_count: u32 = 0;
    // SAFETY: `proc_handle` est valide et `handle_count` est un pointeur valide.
    unsafe { GetProcessHandleCount(proc_handle, &mut handle_count) }
        .map_err(|e| WinError::from_windows("GetProcessHandleCount", e))?;

    // SAFETY: `GetGuiResources` est sûr avec le pseudo-handle du processus courant.
    let gdi_objects = unsafe { GetGuiResources(proc_handle, GR_GDIOBJECTS) };
    // SAFETY: Idem pour les objets USER.
    let user_objects = unsafe { GetGuiResources(proc_handle, GR_USEROBJECTS) };

    // Tente d'abord PROCESS_MEMORY_COUNTERS_EX2 (PrivateWorkingSetSize exact sur Win10 20H1+).
    // SAFETY: `ProcessMemoryCountersEx2` est un POD C entièrement zéro-initialisable.
    let mut pmc2: ProcessMemoryCountersEx2 = unsafe { zeroed() };
    pmc2.base.cb = size_of::<ProcessMemoryCountersEx2>() as u32;

    // SAFETY: `pmc2` commence par `PROCESS_MEMORY_COUNTERS` et `cb` reflète sa taille exacte.
    let ex2_ok = unsafe {
        GetProcessMemoryInfo(
            proc_handle,
            (&mut pmc2 as *mut ProcessMemoryCountersEx2).cast::<PROCESS_MEMORY_COUNTERS>(),
            pmc2.base.cb,
        )
    }
    .is_ok();

    if ex2_ok && pmc2.private_working_set_size > 0 {
        return Ok(ProcessSelfMetrics {
            handle_count,
            gdi_objects,
            user_objects,
            working_set_bytes: pmc2.base.WorkingSetSize as u64,
            private_commit_bytes: pmc2.base.PrivateUsage as u64,
            private_working_set_bytes: pmc2.private_working_set_size as u64,
            exact_private_working_set: true,
        });
    }

    // Fallback Windows 10 1809 / LTSC 2019 : PROCESS_MEMORY_COUNTERS_EX.
    // SAFETY: `PROCESS_MEMORY_COUNTERS_EX` est un POD C zéro-initialisable.
    let mut pmc: PROCESS_MEMORY_COUNTERS_EX = unsafe { zeroed() };
    pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;

    // SAFETY: `pmc` commence par `PROCESS_MEMORY_COUNTERS` et `cb` vaut `size_of::<PROCESS_MEMORY_COUNTERS_EX>()`.
    unsafe {
        GetProcessMemoryInfo(
            proc_handle,
            (&mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            pmc.cb,
        )
    }
    .map_err(|e| WinError::from_windows("GetProcessMemoryInfo", e))?;

    Ok(ProcessSelfMetrics {
        handle_count,
        gdi_objects,
        user_objects,
        working_set_bytes: pmc.WorkingSetSize as u64,
        private_commit_bytes: pmc.PrivateUsage as u64,
        private_working_set_bytes: pmc.WorkingSetSize as u64,
        exact_private_working_set: false,
    })
}

/// Alias compatible pour les appelants du contrat `current_process_metrics`.
#[inline]
pub fn current_process_metrics() -> WinResult<ProcessMetrics> {
    collect_self_metrics()
}

/// Priorité I/O d'un processus Windows (`IO_PRIORITY_HINT`, classe NT `ProcessIoPriority = 33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u32)]
pub enum IoPriorityHint {
    VeryLow = 0,
    Low = 1,
    Normal = 2,
    High = 3,
}

impl IoPriorityHint {
    /// Convertit une valeur NT brute en `IoPriorityHint`.
    pub fn from_raw(value: u32) -> WinResult<Self> {
        match value {
            0 => Ok(Self::VeryLow),
            1 => Ok(Self::Low),
            2 => Ok(Self::Normal),
            3 => Ok(Self::High),
            other => Err(WinError::Message(format!(
                "invalid IO_PRIORITY_HINT value returned by kernel: {other}"
            ))),
        }
    }
}

/// Priorité de pagination d'un processus Windows (`MEMORY_PRIORITY_*`, classe NT `ProcessPagePriority = 39`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u32)]
pub enum MemoryPriority {
    VeryLow = 1,
    Low = 2,
    Medium = 3,
    BelowNormal = 4,
    Normal = 5,
}

impl MemoryPriority {
    /// Convertit une valeur NT brute en `MemoryPriority`.
    pub fn from_raw(value: u32) -> WinResult<Self> {
        match value {
            1 => Ok(Self::VeryLow),
            2 => Ok(Self::Low),
            3 => Ok(Self::Medium),
            4 => Ok(Self::BelowNormal),
            5 => Ok(Self::Normal),
            other => Err(WinError::Message(format!(
                "invalid MEMORY_PRIORITY value returned by kernel: {other}"
            ))),
        }
    }
}

const PROCESS_INFO_CLASS_IO_PRIORITY: u32 = 33;
const PROCESS_INFO_CLASS_PAGE_PRIORITY: u32 = 39;
const PROCESS_INFO_CLASS_PROTECTION: u32 = 61;

type NtSetInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *const c_void,
    process_information_length: u32,
) -> i32;

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

#[repr(C)]
struct MemoryPriorityInformation {
    memory_priority: u32,
}

#[repr(C)]
struct PsProtection {
    level: u8,
}

struct NtdllProcessApi {
    set_info: NtSetInformationProcessFn,
    query_info: NtQueryInformationProcessFn,
}

fn ntdll_process_api() -> WinResult<&'static NtdllProcessApi> {
    static API: std::sync::OnceLock<Result<NtdllProcessApi, String>> = std::sync::OnceLock::new();

    let res = API.get_or_init(|| {
        const NTDLL_W: &[u16] = &[
            b'n' as u16,
            b't' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];

        // SAFETY: `NTDLL_W` est une chaîne UTF-16 terminée par NUL ; `ntdll.dll` est toujours chargé.
        let module: HMODULE = unsafe { GetModuleHandleW(PCWSTR::from_raw(NTDLL_W.as_ptr())) }
            .map_err(|e| format!("GetModuleHandleW(ntdll.dll) failed: {e}"))?;

        // SAFETY: `module` est un handle valide de `ntdll.dll` et le littéral C est terminé par NUL.
        let set_proc = unsafe {
            GetProcAddress(
                module,
                PCSTR::from_raw(c"NtSetInformationProcess".as_ptr().cast::<u8>()),
            )
        }
        .ok_or_else(|| "GetProcAddress(NtSetInformationProcess) returned null".to_string())?;

        // SAFETY: `module` est un handle valide de `ntdll.dll` et le littéral C est terminé par NUL.
        let query_proc = unsafe {
            GetProcAddress(
                module,
                PCSTR::from_raw(c"NtQueryInformationProcess".as_ptr().cast::<u8>()),
            )
        }
        .ok_or_else(|| "GetProcAddress(NtQueryInformationProcess) returned null".to_string())?;

        // SAFETY: `NtSetInformationProcess` dans `ntdll.dll` suit exactement l'ABI `NtSetInformationProcessFn`.
        let set_info: NtSetInformationProcessFn = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, NtSetInformationProcessFn>(
                set_proc,
            )
        };

        // SAFETY: `NtQueryInformationProcess` dans `ntdll.dll` suit exactement l'ABI `NtQueryInformationProcessFn`.
        let query_info: NtQueryInformationProcessFn = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQueryInformationProcessFn>(
                query_proc,
            )
        };

        Ok(NtdllProcessApi {
            set_info,
            query_info,
        })
    });

    res.as_ref().map_err(|msg| WinError::Message(msg.clone()))
}

#[inline]
fn ntstatus_to_result(context: &'static str, status: i32) -> WinResult<()> {
    if status >= 0 {
        Ok(())
    } else {
        Err(WinError::Win32 {
            context,
            code: status as u32,
            message: format!("NTSTATUS 0x{:08X}", status as u32),
        })
    }
}

/// Définit la priorité I/O d'un processus (`NtSetInformationProcess`, classe `ProcessIoPriority = 33`).
///
/// Remarque : passer à `IoPriorityHint::High` requiert `SeIncreaseBasePriorityPrivilege`.
pub fn set_process_io_priority(process: HANDLE, prio: IoPriorityHint) -> WinResult<()> {
    let api = ntdll_process_api()?;
    let raw: u32 = prio as u32;
    // SAFETY: `raw` est un `u32` valide sur la pile pendant toute la durée de l'appel NT.
    let status = unsafe {
        (api.set_info)(
            process,
            PROCESS_INFO_CLASS_IO_PRIORITY,
            (&raw as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        )
    };
    ntstatus_to_result("NtSetInformationProcess(ProcessIoPriority)", status)
}

/// Lit la priorité I/O courante d'un processus (`NtQueryInformationProcess`, classe `33`).
pub fn get_process_io_priority(process: HANDLE) -> WinResult<IoPriorityHint> {
    let api = ntdll_process_api()?;
    let mut raw: u32 = 0;
    let mut ret_len: u32 = 0;
    // SAFETY: `raw` et `ret_len` sont valides et correctement alignés pour un `u32`.
    let status = unsafe {
        (api.query_info)(
            process,
            PROCESS_INFO_CLASS_IO_PRIORITY,
            (&mut raw as *mut u32).cast::<c_void>(),
            size_of::<u32>() as u32,
            &mut ret_len,
        )
    };
    ntstatus_to_result("NtQueryInformationProcess(ProcessIoPriority)", status)?;
    IoPriorityHint::from_raw(raw)
}

/// Définit la priorité de pagination d'un processus (`NtSetInformationProcess`, classe `ProcessPagePriority = 39`).
pub fn set_process_page_priority(process: HANDLE, prio: MemoryPriority) -> WinResult<()> {
    let api = ntdll_process_api()?;
    let info = MemoryPriorityInformation {
        memory_priority: prio as u32,
    };
    // SAFETY: `info` est un POD `#[repr(C)]` de 4 octets valide pendant toute la durée de l'appel.
    let status = unsafe {
        (api.set_info)(
            process,
            PROCESS_INFO_CLASS_PAGE_PRIORITY,
            (&info as *const MemoryPriorityInformation).cast::<c_void>(),
            size_of::<MemoryPriorityInformation>() as u32,
        )
    };
    ntstatus_to_result("NtSetInformationProcess(ProcessPagePriority)", status)
}

/// Lit la priorité de pagination courante d'un processus (`NtQueryInformationProcess`, classe `39`).
pub fn get_process_page_priority(process: HANDLE) -> WinResult<MemoryPriority> {
    let api = ntdll_process_api()?;
    let mut info = MemoryPriorityInformation { memory_priority: 0 };
    let mut ret_len: u32 = 0;
    // SAFETY: `info` et `ret_len` sont valides et correctement alignés.
    let status = unsafe {
        (api.query_info)(
            process,
            PROCESS_INFO_CLASS_PAGE_PRIORITY,
            (&mut info as *mut MemoryPriorityInformation).cast::<c_void>(),
            size_of::<MemoryPriorityInformation>() as u32,
            &mut ret_len,
        )
    };
    ntstatus_to_result("NtQueryInformationProcess(ProcessPagePriority)", status)?;
    MemoryPriority::from_raw(info.memory_priority)
}

/// Détermine si le processus cible est protégé (PP/PPL) via `ProcessProtectionInformation` (classe `61`).
///
/// `PS_PROTECTION` (1 octet) : les bits `0..3` encodent `Type` (`0 = None`, `1 = ProtectedLight`, `2 = Protected`).
pub fn is_process_protected_ppl(process: HANDLE) -> WinResult<bool> {
    let api = ntdll_process_api()?;
    let mut prot = PsProtection { level: 0 };
    let mut ret_len: u32 = 0;
    // SAFETY: `prot` est un POD `#[repr(C)]` de 1 octet correspondant à `PS_PROTECTION`.
    let status = unsafe {
        (api.query_info)(
            process,
            PROCESS_INFO_CLASS_PROTECTION,
            (&mut prot as *mut PsProtection).cast::<c_void>(),
            size_of::<PsProtection>() as u32,
            &mut ret_len,
        )
    };
    ntstatus_to_result("NtQueryInformationProcess(ProcessProtectionInformation)", status)?;
    let prot_type = prot.level & 0x07;
    Ok(prot_type > 0)
}

/// Demande au noyau de libérer les pages de working set inutilisées du processus courant (`(SIZE_T)-1`).
pub fn trim_current_process_working_set() -> WinResult<()> {
    // SAFETY: `GetCurrentProcess()` retourne un pseudo-handle valide; passer `usize::MAX` pour min et max
    // demande à Windows de vider les pages de travail excédentaires sans fixer de plafond dur.
    unsafe {
        SetProcessWorkingSetSizeEx(
            GetCurrentProcess(),
            usize::MAX,
            usize::MAX,
            SETPROCESSWORKINGSETSIZEEX_FLAGS(0),
        )
    }
    .map_err(|e| WinError::from_windows("SetProcessWorkingSetSizeEx(trim)", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_metrics_returns_nonzero_handles_and_memory() {
        let m = collect_self_metrics().expect("collect_self_metrics must succeed");
        assert!(m.handle_count > 0);
        assert!(m.working_set_bytes > 0);
        assert!(m.private_working_set_bytes > 0);
    }

    #[test]
    fn ioring_probe_never_crashes_on_windows_10() {
        let caps = query_ioring_capabilities().expect("probe must not fail");
        let rt = detect_runtime_capabilities();
        assert_eq!(rt.ioring_supported, caps.is_some_and(|c| c.max_version > 0));
    }

    #[test]
    fn invalid_handles_are_rejected() {
        // SAFETY: On passe volontairement un handle invalide pour vérifier le rejet.
        let res = unsafe { OwnedHandle::from_raw(INVALID_HANDLE_VALUE, "test") };
        assert!(matches!(res, Err(WinError::InvalidHandle { .. })));
    }
    #[test]
    fn process_io_priority_roundtrip_restores_normal() {
        // SAFETY: `GetCurrentProcess()` retourne un pseudo-handle valide sans ownership.
        let current = unsafe { GetCurrentProcess() };
        let original = get_process_io_priority(current).expect("get_process_io_priority failed");

        struct RestoreGuard(HANDLE, IoPriorityHint);
        impl Drop for RestoreGuard {
            fn drop(&mut self) {
                let _ = set_process_io_priority(self.0, self.1);
            }
        }
        let _guard = RestoreGuard(current, original);

        set_process_io_priority(current, IoPriorityHint::Low)
            .expect("set_process_io_priority(Low) failed");
        assert_eq!(
            get_process_io_priority(current).expect("readback Low failed"),
            IoPriorityHint::Low
        );

        set_process_io_priority(current, IoPriorityHint::VeryLow)
            .expect("set_process_io_priority(VeryLow) failed");
        assert_eq!(
            get_process_io_priority(current).expect("readback VeryLow failed"),
            IoPriorityHint::VeryLow
        );

        set_process_io_priority(current, IoPriorityHint::Normal)
            .expect("set_process_io_priority(Normal) failed");
        assert_eq!(
            get_process_io_priority(current).expect("readback Normal failed"),
            IoPriorityHint::Normal
        );
    }

    #[test]
    fn process_page_priority_roundtrip_restores_normal() {
        // SAFETY: `GetCurrentProcess()` retourne un pseudo-handle valide sans ownership.
        let current = unsafe { GetCurrentProcess() };
        let original = get_process_page_priority(current).expect("get_process_page_priority failed");

        struct RestoreGuard(HANDLE, MemoryPriority);
        impl Drop for RestoreGuard {
            fn drop(&mut self) {
                let _ = set_process_page_priority(self.0, self.1);
            }
        }
        let _guard = RestoreGuard(current, original);

        set_process_page_priority(current, MemoryPriority::VeryLow)
            .expect("set_process_page_priority(VeryLow) failed");
        assert_eq!(
            get_process_page_priority(current).expect("readback VeryLow failed"),
            MemoryPriority::VeryLow
        );

        set_process_page_priority(current, MemoryPriority::Normal)
            .expect("set_process_page_priority(Normal) failed");
        assert_eq!(
            get_process_page_priority(current).expect("readback Normal failed"),
            MemoryPriority::Normal
        );
    }

    #[test]
    fn current_process_is_not_ppl_protected() {
        // SAFETY: `GetCurrentProcess()` retourne un pseudo-handle valide sans ownership.
        let current = unsafe { GetCurrentProcess() };
        let protected =
            is_process_protected_ppl(current).expect("is_process_protected_ppl must succeed");
        assert!(!protected);
    }
}
