# BetterW10 (`win-turbo`)

Modular Windows 10 native performance suite in Rust — replacing legacy Windows Explorer/Search/Copy/Find/TaskMgr/Launcher hotspots with native Win32/NTFS/IOCP/SIMD/Direct2D tools, reversible OS integration, E2E differential oracles, and an automated Hyper-V Windows 10 benchmark & non-regression lab.

## Architecture (7-Crate Rust Workspace)

| Crate | Role | Key Windows 10 Mechanisms |
| --- | --- | --- |
| `win-safe` | Safe Win32/NT RAII & metrics | `OwnedHandle`, `OwnedFindHandle`, `OwnedScHandle`, `OwnedTraceHandle`, dynamic `OwnedIoRing` (`GetProcAddress`), `GetProcessMemoryInfo` / `GetProcessHandleCount` / `GetGuiResources` |
| `ntfs-index` | NTFS MFT indexer & Named Pipe service | `FSCTL_QUERY_USN_JOURNAL`, `FSCTL_CREATE_USN_JOURNAL`, `FSCTL_ENUM_USN_DATA`, `FSCTL_READ_USN_JOURNAL`, zero-alloc USN scan, SoA arena, Named Pipe `\\.\pipe\win-turbo-index`, Windows Service `WinTurboIndex` |
| `fast-copy` | High-speed tree/file copier + BLAKE3 | Storage-profile detection (`IOCTL_STORAGE_QUERY_PROPERTY`), decoupled RAM-staged waves (`VirtualAlloc`) for HDD/VHDX, `FILE_FLAG_SEQUENTIAL_SCAN` / `FILE_FLAG_NO_BUFFERING` + IOCP `OVERLAPPED`, `FileAllocationInfo`, atomic `.fastcopy.tmp` + `FileRenameInfo`/`FileBasicInfo` |
| `fast-parse` | Parallel log & EVTX scanner | Sequential `FILE_FLAG_SEQUENTIAL_SCAN` ring pipeline + `memchr::memmem`, `SafeFileBuffer` (mmap or snapshot fallback on active writers), AVX2 intrinsics, `evtx` parser |
| `win-telemetry` | Live OS process & kernel telemetry | `NtQuerySystemInformation(SystemProcessInformation)` with reusable `ProcessQueryScratch`, RAII `OwnedPdhQuery`, ETW session (`WinTurboTelemetryEtw`), IFEO `taskmgr.exe` argument sanitization |
| `win-ui-daemon` | Hardware/Session-safe Direct2D launcher | `RegisterHotKey`, `AddClipboardFormatListener` + `ClipboardRing`, `SetWinEventHook(WINEVENT_OUTOFCONTEXT)`, Direct2D + DirectWrite (`CreateHwndRenderTarget` with software/`CreateDCRenderTarget` fallback) |
| `tests-e2e` | Hostile NTFS corpus, E2E oracles & soak | Differential `ntfs-index` vs Win32 walk (`diff == 0`), `fast-copy` BLAKE3/size/mtime/attrs parity + abrupt kill cleanup, handle/GDI/RAM linear-regression leak check |

## Verified VM Benchmarks (`Win10-RustLab`, Cold Cache, 7 Measured Runs)

Measured inside isolated Hyper-V Windows 10 Pro VM (`6 vCPU`, Fixed VHDXs on SATA HDD, cold cache purged via disk offline/online before each run, `4/4` Quality Gates `PASS`):

| Module | Win10 Native (`p95`) | Rust (`p50` / `p95`) | Result vs Win10 | Source Run |
| --- | ---: | ---: | --- | --- |
| `ntfs-index` vs `dir /s /b` | 13,542.98 ms | 276.28 ms / 821.62 ms | **16.48x faster** (14.9 MB RAM) | [`34ca6fa`](benchmarks/results/34ca6fa_20261129T070804Z.md) |
| `fast-parse` vs `findstr /S` | 4,303.59 ms | 2,657.03 ms / 2,770.25 ms | **1.55x faster** (4.6 MB RAM) | [`34ca6fa`](benchmarks/results/34ca6fa_20261129T070804Z.md) |
| `fast-copy` vs `robocopy /MT:16` | 7,873.07 ms | 5,726.80 ms / 6,008.48 ms | **1.31x faster** on HDD/VHDX (`df3a877`: **1.33x**) | [`ae71806`](benchmarks/results/ae71806_20261129T133913Z.json) |
| `win-telemetry` vs `Get-CimInstance` | 29.24 ms | 1.33 ms / 1.41 ms | **20.81x faster** (10.7 MB RAM) | [`34ca6fa`](benchmarks/results/34ca6fa_20261129T070804Z.md) |
| `win-ui-daemon` vs WebView/Electron ref | 350.00 ms | 0.55 ms / 0.68 ms | **516.68x faster** (13.6 MB vs 280 MB) | [`34ca6fa`](benchmarks/results/34ca6fa_20261129T070804Z.md) |

On host NVMe (`tests-e2e --test vhdx_oracle`, 2,013 hostile NTFS files): **5,024–6,002 files/s** with `100%` BLAKE3, size, timestamp, attribute parity and zero stray `.fastcopy.tmp` files after abrupt mid-copy termination.

## Build & Verification

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

## Safe OS Integration & Hyper-V Lab

- `scripts/deploy.ps1` / `scripts/rollback.ps1`: reversible non-destructive registration (service `WinTurboIndex`, IFEO `taskmgr.exe`, user `PATH`, scheduled logon task `WinTurboUiDaemon`, clipboard history toggle) with state snapshot in `backup-state.json`. Never touches `C:\Windows\System32` or `Winlogon\Shell`.
- `lab/01-setup-vm.ps1` – `lab/06-optimize-pgo.ps1`: automated Hyper-V VM setup, deterministic hostile/log/EVTX corpus builder, PowerShell Direct benchmark orchestration, 4 Quality Gates (Differential Oracle, Soak leak slope, Zero CrashDump/EventLog/orphan ETW, Deploy+Rollback + `sfc /verifyonly` + `DISM /CheckHealth`), and statistical comparator (`05-compare-runs.py`).
