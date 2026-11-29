# BetterW10 (`win-turbo`)

Modular Windows 10 native performance suite in Rust — 12 performance tools + shared Win32/NT RAII core + E2E differential oracle & automated Hyper-V Windows 10 QA lab. Zero kernel drivers, zero `C:\Windows\System32` patching, 100% reversible OS integration.

![BetterW10 Before vs After Performance Chart](benchmarks/win-turbo-before-after.png)

## Architecture (13-Crate Rust Workspace)

### Core Suite & Upgraded Native Replacements
| Crate | Role | Key Windows 10 Mechanisms |
| --- | --- | --- |
| `win-safe` | Safe Win32/NT RAII & metrics | `OwnedHandle`, `OwnedFindHandle`, `OwnedScHandle`, `OwnedTraceHandle`, dynamic `OwnedIoRing` (`GetProcAddress`), `GetProcessMemoryInfo` / `GetProcessHandleCount` / `GetGuiResources` |
| `ntfs-index` | Multi-volume NTFS MFT indexer & Named Pipe service | `FSCTL_QUERY_USN_JOURNAL`, `FSCTL_CREATE_USN_JOURNAL`, `FSCTL_ENUM_USN_DATA`, `FSCTL_READ_USN_JOURNAL` (+ `ERROR_JOURNAL_ENTRY_DELETED` auto-rebuild), `WTNIDX01` `memmap2`+BLAKE3 disk snapshot persistence, `FxHashMap`, `MultiVolumeIndex`, Named Pipe `\\.\pipe\win-turbo-index`, service `WinTurboIndex` |
| `fast-copy` | High-speed copier, cross-disk overlap & `--sync` | `IOCTL_STORAGE_QUERY_PROPERTY`, `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` cross-disk double-buffered RAM slabs (`VirtualAlloc` + `MEM_LARGE_PAGES` fallback), `FILE_FLAG_SEQUENTIAL_SCAN` / `FILE_FLAG_NO_BUFFERING` IOCP, `FileAllocationInfo`, atomic `.fastcopy.tmp` + `FileRenameInfo`, `--sync` size+FILETIME/BLAKE3 skip, dynamic Win11 `IoRing` fallback |
| `fast-parse` | Parallel SIMD log, regex & EVTX scanner | Sequential streaming ring pipeline + `memchr::memmem`, SIMD `--lines` / `-C/--context`, `aho-corasick` multi-pattern (`--patterns`), `regex` (`-e`), `PrefetchVirtualMemory` mmap hint, `SafeFileBuffer` snapshot fallback, `evtx` parser |
| `win-telemetry` | Interactive TUI Task Manager & NT telemetry | `NtQuerySystemInformation(SystemProcessInformation)` + `SystemExtendedHandleInformation` (class 64), CPU%/Disk I/O deltas via `ProcessQueryScratch`, raw VT TUI (`top`) + guarded kill/suspend/priority controls, PDH + ETW session, IFEO `taskmgr.exe` integration |
| `win-ui-daemon` | Hardware/Session-safe Direct2D `Alt+Space` launcher | `RegisterHotKey`, async `\\.\pipe\win-turbo-index` ranking, `=` math evaluator, `>clip` persisted ring (`clipboard.json`) + `AddClipboardFormatListener`, `ShellExecuteExW`, Direct2D + DirectWrite (`OffscreenDcTarget` Session 0 fallback, `RenderScratch`) |

### New User-Space Windows 10 Performance Tools
| Crate | Role | Key Windows 10 Mechanisms |
| --- | --- | --- |
| `win-scheduler` | Foreground responsiveness & EcoQoS daemon | Dynamic `NtSetTimerResolution` (`0.5 ms` RAII `TimerResolutionGuard` restored on drop), `SetProcessInformation(ProcessPowerThrottling)` EcoQoS/HighQoS, `SetWinEventHook(EVENT_SYSTEM_FOREGROUND)`, critical OS PID/exe blocklist |
| `win-mem` | Pressure-gated Standby List monitor | `GlobalMemoryStatusEx` + `SeProfileSingleProcessPrivilege` + cooldown-gated `NtSetSystemInformation(SystemMemoryListInformation)` (`PurgeStandbyList` / `PurgeLowPriorityStandbyList`) |
| `win-cleaner` | Parallel delete, BLAKE3 dupes & NTFS hardlink dedup | Rayon + `FindFirstFileExW` (`FIND_FIRST_EX_LARGE_FETCH`, strict `FILE_ATTRIBUTE_REPARSE_POINT` isolation), `O(N)` size + 4 KiB partial + full BLAKE3 dupe scan, reversible `CreateHardLinkW` + `MoveFileExW` manifest restore |
| `win-compress` | Native NTFS WOF compressor & parallel archiver | `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)` (`XPRESS4K`/`8K`/`16K`/`LZX`) + `GetCompressedFileSizeW`, parallel chunked `.zst`/`.lz4`/`.zip` `pack`/`unpack` with Zip-Slip path sanitization |
| `win-shell-audit` | Reversible Explorer/Startup/Defender auditor | `RegEnumKeyExW`/`RegEnumValueW` ContextMenuHandlers + `StartupApproved`, reversible `Shell Extensions\Blocked` disable + JSON backup/restore, read-only Defender dev-exclusion audit |
| `win-dns` | Local caching/racing DNS proxy & socket table | RFC 1035 wire parser, `FxHashMap` TTL + prefetch cache, concurrent upstream UDP race (`serve`), `GetExtendedTcpTable`/`GetExtendedUdpTable` (`sockets`) |

### End-to-End Verification
| Crate | Role | Scope |
| --- | --- | --- |
| `tests-e2e` | Hostile NTFS corpus, E2E oracles & soak | Differential `ntfs-index` vs Win32 walk (`diff == 0`), `fast-copy` BLAKE3/size/mtime/attrs parity + abrupt kill cleanup, handle/GDI/RAM linear-regression leak check |

## Verified Benchmarks

### Baseline Cold-Cache Run (`Win10-RustLab`, 7 Measured Runs, Idle 8 GB VM)
| Module | Win10 Native (`p95`) | Rust (`p50` / `p95`) | Speedup vs Win10 | Source Run |
| --- | ---: | ---: | --- | --- |
| `ntfs-index` vs `dir /s /b` | 13,542.98 ms | 276.28 ms / 821.62 ms | **16.48x faster** (14.9 MB RAM) | [`34ca6fa`](benchmarks/results/34ca6fa_20261129T070804Z.md) |
| `fast-parse` vs `findstr /S` | 4,303.59 ms | 2,657.03 ms / 2,770.25 ms | **1.55x faster** (4.6 MB RAM) | [`34ca6fa`](benchmarks/results/34ca6fa_20261129T070804Z.md) |
| `fast-copy` vs `robocopy /MT:16` | 7,873.07 ms | 5,726.80 ms / 6,008.48 ms | **1.31x faster** on HDD/VHDX (`df3a877`: **1.33x**) | [`ae71806`](benchmarks/results/ae71806_20261129T133913Z.json) |
| `win-telemetry` vs `Get-CimInstance` | 29.24 ms | 1.33 ms / 1.41 ms | **20.81x faster** (10.7 MB RAM) | [`34ca6fa`](benchmarks/results/34ca6fa_20261129T070804Z.md) |
| `win-ui-daemon` vs WebView/Electron ref | 350.00 ms | 0.55 ms / 0.68 ms | **516.68x faster** (13.6 MB vs 280 MB) | [`34ca6fa`](benchmarks/results/34ca6fa_20261129T070804Z.md) |

### Full-Suite VM Verification Run (`Win10-RustLab`, 5 Cold Runs, [`5adf131`](benchmarks/results/5adf131_20261129T170443Z.json))

| Module | Win10 Before (`p95`) | Rust After (`p95`) | Latency Change (`%`) | RAM Before → After | RAM Saved (`%`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `win-ui-daemon` vs WebView/Electron | 350.00 ms | 1.67 ms | **-99.5%** (209.2x) | 280.0 → 19.3 MB | **-93.1%** |
| `win-dns` (hit vs 10ms mock upstream, `p50`) | 10.37 ms | 53.6 µs | **-99.5%** (193.5x) | — | — |
| `win-telemetry` vs `Get-CimInstance` | 21.94 ms | 1.05 ms | **-95.2%** (20.9x) | 65.0 → 11.0 MB | **-83.1%** |
| `ntfs-index` vs `dir /s /b` | 30,105.49 ms | 2,460.78 ms | **-91.8%** (12.2x) | 45.0 → 14.9 MB | **-66.9%** |
| `fast-parse` vs `findstr /S` | 2,146.98 ms | 953.47 ms | **-55.6%** (2.25x) | 40.0 → 4.6 MB | **-88.4%** |
| `fast-copy` vs `robocopy /MT:16` | 20,962.63 ms | 15,472.60 ms | **-26.2%** (1.35x) | 35.0 → 5.6 MB | **-84.0%** |

- `win-compress` (VM 64 MiB logs, 6 vCPU): `lz4` **2,925.9 MiB/s** compress (`9.99x` ratio); `zstd -3` **2,685.5 MiB/s** compress (`16.23x` ratio); `zstd -1` **6,272.2 MiB/s** decompress (`16.29x` ratio)
- `win-scheduler`: `NtSetTimerResolution` verified `156250` -> `5000` (0.5 ms) -> `156250` (`restored_cleanly: true`)
- `win-shell-audit`: read-only scan `27` handlers (`27` inbox, `0` blocked)
- `win-cleaner`: `10,941 files/s` synthetic cleanup in VM SATA VHDX (`> 21,000 files/s` in host unit bench)

On host NVMe (`tests-e2e --test vhdx_oracle`, 2,013 hostile NTFS files): **5,024–6,002 files/s** with `100%` BLAKE3, size, timestamp, attribute parity and zero stray `.fastcopy.tmp` files after abrupt mid-copy termination.

## Build & Verification

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

## Safe OS Integration & Hyper-V Lab

- `scripts/deploy.ps1` / `scripts/rollback.ps1`: copies all 11 CLI/daemon binaries into `BinDir` and applies reversible non-destructive registration (service `WinTurboIndex`, IFEO `taskmgr.exe`, user `PATH`, scheduled logon task `WinTurboUiDaemon`, clipboard history toggle) with state snapshot in `backup-state.json`. Never touches `C:\Windows\System32` or `Winlogon\Shell`.
- `lab/01-setup-vm.ps1` – `lab/06-optimize-pgo.ps1`: automated Hyper-V VM setup, deterministic hostile/log/EVTX corpus builder, PowerShell Direct benchmark orchestration, 4 Quality Gates (Differential Oracle, 3m+ Soak leak slope, Zero CrashDump/EventLog/orphan ETW, Deploy+Rollback + `sfc /verifyonly` + `DISM /CheckHealth`), and statistical comparator (`05-compare-runs.py`).
