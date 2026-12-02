#![cfg(windows)]
#![cfg_attr(not(test), windows_subsystem = "windows")]

use std::ffi::{c_void, OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, BOOL, HANDLE};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_ALWAYS, OPEN_EXISTING,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, ResumeThread, WaitForSingleObject, CREATE_NO_WINDOW,
    CREATE_SUSPENDED, INFINITE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

const MAX_LOG_BYTES: u64 = 1024 * 1024;
const ACCESS_SYNCHRONIZE: u32 = 0x0010_0000;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an exclusively owned Win32 kernel handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct LaunchConfig {
    log_path: Option<PathBuf>,
    exe: PathBuf,
    args: Vec<OsString>,
}

fn parse_launch_args<I, S>(args: I) -> Result<LaunchConfig, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut iter = args.into_iter().map(Into::into);
    let _self_bin = iter.next();

    let mut log_path: Option<PathBuf> = None;
    let mut exe: Option<PathBuf> = None;
    let mut child_args: Vec<OsString> = Vec::new();

    while let Some(arg) = iter.next() {
        if exe.is_none() {
            if let Some(s) = arg.to_str() {
                if s == "--" {
                    if let Some(next_exe) = iter.next() {
                        exe = Some(PathBuf::from(next_exe));
                        child_args.extend(iter);
                        break;
                    }
                    return Err("missing executable path after `--`".to_string());
                }
                if s == "--log" {
                    let val = iter
                        .next()
                        .ok_or_else(|| "missing path after `--log`".to_string())?;
                    if val.is_empty() {
                        return Err("empty path passed to `--log`".to_string());
                    }
                    log_path = Some(PathBuf::from(val));
                    continue;
                }
                if let Some(val) = s.strip_prefix("--log=") {
                    if val.is_empty() {
                        return Err("empty path passed to `--log=`".to_string());
                    }
                    log_path = Some(PathBuf::from(val));
                    continue;
                }
            }
            exe = Some(PathBuf::from(arg));
            child_args.extend(iter);
            break;
        }
    }

    let exe = exe.ok_or_else(|| "usage: win-bg.exe [--log <PATH>] <EXE_PATH> [ARGS...]".to_string())?;
    if exe.as_os_str().is_empty() {
        return Err("empty executable path".to_string());
    }

    Ok(LaunchConfig {
        log_path,
        exe,
        args: child_args,
    })
}

fn derive_default_log_path(exe: &Path) -> PathBuf {
    let stem = exe
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("win-bg");
    let file_name = format!("{stem}.log");

    if let Some(base_dir) = exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
    {
        return base_dir.join("logs").join(file_name);
    }

    PathBuf::from(r"C:\win-turbo\logs").join(file_name)
}

fn quote_win_arg(arg: &OsStr) -> String {
    let text = arg.to_string_lossy();
    if text.is_empty() {
        return "\"\"".to_string();
    }
    let needs_quotes = text
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '"'));
    if !needs_quotes {
        return text.into_owned();
    }

    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in text.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_command_line(exe: &OsStr, args: &[OsString]) -> Vec<u16> {
    let mut cmd = quote_win_arg(exe);
    for arg in args {
        cmd.push(' ');
        cmd.push_str(&quote_win_arg(arg.as_os_str()));
    }
    let mut wide: Vec<u16> = OsStr::new(&cmd).encode_wide().collect();
    wide.push(0);
    wide
}

fn path_to_wide_null(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
}

fn inheritable_security_attrs() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: BOOL::from(true),
    }
}

fn open_nul_handle(desired_access: u32) -> windows::core::Result<OwnedHandle> {
    let wide = path_to_wide_null(Path::new(r"\\.\NUL"));
    let sa = inheritable_security_attrs();
    // SAFETY: `wide` is null-terminated UTF-16, `sa` is initialized and valid for the call,
    // and `HANDLE::default()` represents a null template handle.
    let h = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            Some(&sa),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            HANDLE::default(),
        )
    }?;
    Ok(OwnedHandle(h))
}

fn open_log_handle(log_path: &Path) -> windows::core::Result<OwnedHandle> {
    if let Some(parent) = log_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = fs::create_dir_all(parent);
    }
    if fs::metadata(log_path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        let _ = OpenOptions::new().write(true).truncate(true).open(log_path);
    }

    let wide = path_to_wide_null(log_path);
    let sa = inheritable_security_attrs();
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    // SAFETY: `wide` is null-terminated UTF-16, `sa` is valid for the call, and opening with
    // `FILE_APPEND_DATA | ACCESS_SYNCHRONIZE` guarantees atomic appends across stdout/stderr.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_APPEND_DATA.0 | ACCESS_SYNCHRONIZE,
            share,
            Some(&sa),
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            HANDLE::default(),
        )
    }?;
    Ok(OwnedHandle(handle))
}

fn create_kill_on_close_job() -> windows::core::Result<OwnedHandle> {
    // SAFETY: Creating an unnamed job object with default security attributes is safe.
    let raw_job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }?;
    let job = OwnedHandle(raw_job);

    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

    // SAFETY: `job.0` is a valid job handle and `info` matches `JobObjectExtendedLimitInformation`.
    unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    }?;

    Ok(job)
}

fn launch_and_wait(cfg: &LaunchConfig) -> Result<u32, String> {
    let resolved_log = cfg
        .log_path
        .clone()
        .unwrap_or_else(|| derive_default_log_path(&cfg.exe));

    let nul_in = open_nul_handle(FILE_GENERIC_READ.0)
        .map_err(|e| format!("failed to open NUL stdin: {e}"))?;
    let log_out = open_log_handle(&resolved_log)
        .or_else(|_| open_nul_handle(FILE_GENERIC_WRITE.0))
        .map_err(|e| format!("failed to open output handle: {e}"))?;

    let mut cmd_line = build_command_line(cfg.exe.as_os_str(), &cfg.args);
    let si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESTDHANDLES,
        hStdInput: nul_in.0,
        hStdOutput: log_out.0,
        hStdError: log_out.0,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();

    // SAFETY: `cmd_line` is a mutable null-terminated UTF-16 buffer, `si` holds valid
    // inheritable handles for stdin/stdout/stderr, and `pi` is valid writable memory.
    unsafe {
        CreateProcessW(
            PCWSTR::null(),
            PWSTR(cmd_line.as_mut_ptr()),
            None,
            None,
            true,
            CREATE_NO_WINDOW | CREATE_SUSPENDED,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        )
    }
    .map_err(|e| format!("CreateProcessW failed: {e}"))?;

    let child_proc = OwnedHandle(pi.hProcess);
    let child_thread = OwnedHandle(pi.hThread);

    // Parent no longer needs the inherited file handles once the child exists.
    drop(nul_in);
    drop(log_out);

    let _job = create_kill_on_close_job().ok().and_then(|job| {
        // SAFETY: Both `job.0` and `child_proc.0` are valid active kernel handles.
        unsafe { AssignProcessToJobObject(job.0, child_proc.0) }
            .ok()
            .map(|()| job)
    });

    // SAFETY: `child_thread.0` is the suspended primary thread returned by `CreateProcessW`.
    unsafe {
        ResumeThread(child_thread.0);
    }

    // SAFETY: `child_proc.0` is a valid process handle; wait until child terminates.
    unsafe {
        WaitForSingleObject(child_proc.0, INFINITE);
    }

    let mut exit_code: u32 = 0;
    // SAFETY: `child_proc.0` is valid and `exit_code` is writable stack memory.
    let _ = unsafe { GetExitCodeProcess(child_proc.0, &mut exit_code) };
    Ok(exit_code)
}

fn main() {
    let cfg = match parse_launch_args(std::env::args_os()) {
        Ok(c) => c,
        Err(_) => std::process::exit(2),
    };

    match launch_and_wait(&cfg) {
        Ok(code) => std::process::exit(code as i32),
        Err(_) => std::process::exit(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn parse_args_supports_optional_log_and_separator() {
        let bare = parse_launch_args([
            "win-bg.exe",
            r"C:\win-turbo\bin\win-scheduler.exe",
            "daemon",
            "--throttle-bg",
        ])
        .expect("bare parse");
        assert_eq!(bare.log_path, None);
        assert_eq!(bare.exe, PathBuf::from(r"C:\win-turbo\bin\win-scheduler.exe"));
        assert_eq!(
            bare.args,
            vec![OsString::from("daemon"), OsString::from("--throttle-bg")]
        );

        let with_log = parse_launch_args([
            "win-bg.exe",
            "--log",
            r"C:\win-turbo\logs\guard.log",
            r"C:\win-turbo\bin\win-guard.exe",
            "daemon",
        ])
        .expect("with --log");
        assert_eq!(
            with_log.log_path,
            Some(PathBuf::from(r"C:\win-turbo\logs\guard.log"))
        );
        assert_eq!(with_log.exe, PathBuf::from(r"C:\win-turbo\bin\win-guard.exe"));
        assert_eq!(with_log.args, vec![OsString::from("daemon")]);

        let with_eq_and_sep = parse_launch_args([
            "win-bg.exe",
            r"--log=C:\win-turbo\logs\mem.log",
            "--",
            r"C:\win-turbo\bin\win-mem.exe",
            "watch",
            "--threshold-pct",
            "78",
        ])
        .expect("with --log= and --");
        assert_eq!(
            with_eq_and_sep.log_path,
            Some(PathBuf::from(r"C:\win-turbo\logs\mem.log"))
        );
        assert_eq!(
            with_eq_and_sep.exe,
            PathBuf::from(r"C:\win-turbo\bin\win-mem.exe")
        );
        assert_eq!(
            with_eq_and_sep.args,
            vec![
                OsString::from("watch"),
                OsString::from("--threshold-pct"),
                OsString::from("78"),
            ]
        );
    }

    #[test]
    fn parse_args_rejects_missing_values() {
        assert!(parse_launch_args(["win-bg.exe"]).is_err());
        assert!(parse_launch_args(["win-bg.exe", "--log"]).is_err());
        assert!(parse_launch_args(["win-bg.exe", "--log", "out.log"]).is_err());
        assert!(parse_launch_args(["win-bg.exe", "--log=", "app.exe"]).is_err());
        assert!(parse_launch_args(["win-bg.exe", "--"]).is_err());
    }

    #[test]
    fn derive_default_log_path_resolves_sibling_logs_or_fallback() {
        assert_eq!(
            derive_default_log_path(Path::new(r"C:\win-turbo\bin\win-scheduler.exe")),
            PathBuf::from(r"C:\win-turbo\logs\win-scheduler.log")
        );
        assert_eq!(
            derive_default_log_path(Path::new(r"D:\custom\bin\win-guard.exe")),
            PathBuf::from(r"D:\custom\logs\win-guard.log")
        );
        assert_eq!(
            derive_default_log_path(Path::new("win-mem.exe")),
            PathBuf::from(r"C:\win-turbo\logs\win-mem.log")
        );
    }

    #[test]
    fn quote_and_build_command_line_handles_windows_escaping() {
        assert_eq!(quote_win_arg(OsStr::new("daemon")), "daemon");
        assert_eq!(quote_win_arg(OsStr::new("")), "\"\"");
        assert_eq!(
            quote_win_arg(OsStr::new(r"C:\Program Files\WinTurbo\app.exe")),
            r#""C:\Program Files\WinTurbo\app.exe""#
        );
        assert_eq!(
            quote_win_arg(OsStr::new(r"C:\Program Files\Dir\")),
            r#""C:\Program Files\Dir\\""#
        );
        assert_eq!(quote_win_arg(OsStr::new(r#"a"b"#)), r#""a\"b""#);
        assert_eq!(quote_win_arg(OsStr::new(r#"a\"b"#)), r#""a\\\"b""#);

        let wide = build_command_line(
            OsStr::new(r"C:\Program Files\app.exe"),
            &[OsString::from("--msg"), OsString::from("hello world")],
        );
        assert_eq!(wide.last().copied(), Some(0));
        let rendered = String::from_utf16(&wide[..wide.len() - 1]).expect("valid utf16");
        assert_eq!(
            rendered,
            r#""C:\Program Files\app.exe" --msg "hello world""#
        );
    }

    #[test]
    fn open_log_handle_truncates_files_over_one_mib() {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("win_bg_test_{}_{}", std::process::id(), seq));
        let log = dir.join("logs").join("daemon.log");
        fs::create_dir_all(log.parent().expect("parent")).expect("mkdir");
        fs::write(&log, vec![b'x'; (MAX_LOG_BYTES as usize) + 256]).expect("write big log");

        let handle = open_log_handle(&log).expect("open_log_handle");
        drop(handle);

        let size_after = fs::metadata(&log).expect("metadata").len();
        assert_eq!(size_after, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
