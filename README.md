# BetterW10 (`win-turbo`)

Modular Windows 10 native performance suite in Rust — **25-crate workspace** (`25` stripped native CLI/daemon/test binaries totaling `32.49 MB` under `[profile.release]` + shared Win32/NT RAII core + E2E differential oracle & automated Hyper-V Windows 10 QA lab). Zero kernel drivers, zero `C:\Windows\System32` patching, 100% reversible OS integration.

![BetterW10 Before vs After Performance Chart](benchmarks/win-turbo-before-after.png)

## Architecture (25-Crate Rust Workspace)

### Core Suite & Upgraded Native Replacements (`v2`)
| Crate | Role | Key Windows 10 Mechanisms |
| --- | --- | --- |
| `win-safe` | Safe Win32/NT RAII, I/O/Page Priority & PPL Guard | `OwnedHandle`, `OwnedFindHandle`, `OwnedScHandle`, `OwnedTraceHandle`, dynamic `OwnedIoRing`, `NtSetInformationProcess` (`IoPriorityHint` / `MemoryPriority`), `NtQueryInformationProcess(61)` PPL check, process/GDI/RAM metrics |
| `ntfs-index` | Multi-volume NTFS MFT indexer & Named Pipe service | `FSCTL_QUERY_USN_JOURNAL`, `FSCTL_CREATE_USN_JOURNAL`, `FSCTL_ENUM_USN_DATA`, `FSCTL_READ_USN_JOURNAL` (+ auto-rebuild), `WTNIDX01` `memmap2`+BLAKE3 snapshot, single uppercase `names_pool` + zero-alloc SIMD `memchr2` case-insensitive query, `FxHashMap`, `\\.\pipe\win-turbo-index`, service `WinTurboIndex` |
| `fast-copy` (`v2`) | High-speed copier, `--sparse`, ReFS clone & `--sync` | `IOCTL_STORAGE_QUERY_PROPERTY`, cross-disk double-buffered RAM slabs (`VirtualAlloc` + `MEM_LARGE_PAGES` fallback), `FILE_FLAG_SEQUENTIAL_SCAN` / `FILE_FLAG_NO_BUFFERING` IOCP, `--sparse` (`FSCTL_QUERY_ALLOCATED_RANGES` + `FSCTL_SET_SPARSE`), `--clone-refs` (`FSCTL_DUPLICATE_EXTENTS_TO_FILE` fallback), atomic `.fastcopy.tmp`, `--sync` |
| `fast-parse` | Parallel SIMD log, regex & EVTX scanner | Sequential streaming ring pipeline + `memchr::memmem`, SIMD `--lines` / `-C/--context`, `aho-corasick` (`--patterns`), `regex` (`-e`), `PrefetchVirtualMemory` mmap hint, `SafeFileBuffer` fallback, `evtx` parser |
| `win-telemetry` (`v2`) | Interactive TUI Task Manager & ETW Stall Tracer | `NtQuerySystemInformation` (class 5 & 64 handles), instant `snapshot` mode (zero PDH/sleep by default; opt-in `--pdh`), CPU%/Disk I/O deltas via `ProcessQueryScratch`, raw VT TUI (`top`) + guarded controls, PDH + ETW session, `trace` rolling `NT Kernel Logger` stall attribution (DPC/ISR/DiskIo/CSwitch/HardFault), IFEO `taskmgr.exe` |
| `win-ui-daemon` | Hardware/Session-safe Direct2D `Alt+Space` launcher | `RegisterHotKey`, async `\\.\pipe\win-turbo-index` ranking, `=` math evaluator, `>clip` persisted ring (`clipboard.json`), `ShellExecuteExW`, Direct2D + DirectWrite (`OffscreenDcTarget` Session 0 fallback, `RenderScratch`) |

### System Optimizers & Privacy / Stability Tools
| Crate | Role | Key Windows 10 Mechanisms |
| --- | --- | --- |
| `win-scheduler` (`v2`) | Foreground responsiveness & EcoQoS daemon | Dynamic `NtSetTimerResolution` (`0.5 ms` RAII `TimerResolutionGuard`), `SetProcessInformation(ProcessPowerThrottling)` EcoQoS/HighQoS + `IoPriorityHint::VeryLow` + `MemoryPriority::VeryLow` + PPL skip + Drop restore, `SetWinEventHook` |
| `win-mem` (`v2`) | Hard-fault-gated Standby List, Idle Trimmer, Focus WS & Pagefile Guard | `PurgeLowPriorityStandbyList` + `SystemPerformanceInformation(2)` hard-fault gating, fault-gated `IdleTrimmer` (`K32EmptyWorkingSet`, `--trim-idle-ws`, skips PPL/foreground/Defender), focus `WorkingSetGuard` (`HARDWS_MIN_ENABLE`, <=25% RAM), `PagefileGuard` (`EnumPageFilesW` + reversible `PagingFiles` backup/restore) |
| `win-cleaner` (`v2`) | Parallel delete, BLAKE3 dupes, hardlink dedup & SSD TRIM | Rayon + `FindFirstFileExW` (`LARGE_FETCH`, reparse-point isolation), `O(N)` partial+full BLAKE3 dupes, reversible `CreateHardLinkW` + `MoveFileExW`, `StorageDeviceTrimProperty` + `FSCTL_FILE_LEVEL_TRIM` / `defrag /L` (`--trim`) |
| `win-compress` | Native NTFS WOF compressor & parallel archiver | `FSCTL_SET_EXTERNAL_BACKING` (`XPRESS4K`/`8K`/`16K`/`LZX`) + `GetCompressedFileSizeW`, parallel chunked `.zst`/`.lz4`/`.zip` `pack`/`unpack` with Zip-Slip path sanitization |
| `win-shell-audit` | Reversible Explorer/Startup/Defender auditor | `RegEnumKeyExW`/`RegEnumValueW` ContextMenuHandlers + `StartupApproved`, reversible `Shell Extensions\Blocked` disable + JSON backup/restore, read-only Defender dev-exclusion audit |
| `win-dns` (`v2`) | Caching/racing DNS proxy, mmap blocklist trie, DoH & mDNS `.local` cache | RFC 1035 parser, `FxHashMap` TTL+prefetch cache, RFC 6762 `.local` `MdnsCache` + `mdns-resolve`, zero-alloc mmap reverse-label suffix-trie (`BlocklistTrie`, <0.1 µs lookup, zero `hosts` edits), pooled `WinHTTP` TLS RFC 8484 DoH racer, `GetExtendedTcpTable`/`UdpTable` |

### Next-Wave Windows 10 Rust Crates
| Crate | Role | Key Windows 10 Mechanisms |
| --- | --- | --- |
| `win-explorer-fix` | Zero-COM `.lnk`/MPR/FolderType fix | Binary OLE/CFB `.lnk` UTF-16LE+ASCII UNC extractor (zero COM timeout), `WNetOpenEnumW` + split DNS (`1200ms`) vs TCP `:445` (`150ms`) reachability probe with `probe_phase`, IPv4-first ordering, and case-insensitive dedup, `FolderType=NotSpecified` + `BagMRU Size=20000` + optional `--snappy-ui` with JSON backup/restore |
| `win-guard` | Idle maintenance & runaway cpu tamer | `GetLastInputInfo` + `SHQueryUserNotificationState` (`QUNS_BUSY`/`D3D_FULL_SCREEN`), whitelisted background tamer (`EcoQoS` + `VeryLow` IO/Page + optional `JobObjectCpuRateControlInformation`), strict PPL/Defender/system-exe blocklist + Drop restore |
| `win-cli-shims` (`wt.exe` + `win-bg.exe`) | Unified PowerShell replacement CLI, `WinTurbo.psm1` & windowless launcher | Single multicall `wt.exe` (`hash` BLAKE3/SHA-256, `zip`/`unzip`/`pack`/`unpack`, `find`, `grep`, `rm`, `dupes`, `copy`, `top`, `sys`, plus CIM-free `ps`, `svc`, `du`, `netstat`) + GUI-subsystem `win-bg.exe` (`#![windows_subsystem = "windows"]`, `CREATE_NO_WINDOW`, `KILL_ON_JOB_CLOSE`) for zero-console background daemons + drop-in `scripts/WinTurbo.psm1` cmdlets |
| `win-power` | Cloned AC power plan, PCIe MSI-X & DPC monitor | Clones active scheme to `"WinTurbo Low-Latency"` (`PowerDuplicateScheme`, AC-only `CPMINCORES`/`PERFEPP`/`AHCI_LPM`/`NVME_IDLE`/`USB_SS`, keeps `IDLEDISABLE=0`), `HKLM\Enum\PCI` MSI-X/Affinity auditor (Gen2-safe), ETW DPC/ISR monitor |
| `win-startup-cache` | Deterministic cold-start pre-warmer & adaptive profiler | `.wtprof` mmap+BLAKE3 binary profile (`WTPROF01`), safe PE32/PE32+ import/delay-load parser, live session `learn` (`EnumProcesses` + `EnumProcessModules`), `rayon` batched `PrefetchVirtualMemory` under RAII `IoPriorityHint::Low`, `bench` uncached 4K vs warm pre-warm |
| `win-net` | Dynamic kernel WFP filter, MMCSS/TCP & IpHelper | Crash-safe `FWPM_SESSION_FLAG_DYNAMIC` WFP engine (auto-purged on exit/crash), reversible `SystemResponsiveness`/`TCPNoDelay`/`TcpAckFrequency` backup/restore, `GetIfTable2`/`GetTcpTable2`, `SIO_LOOPBACK_FAST_PATH` probe & loopback bench |
| `win-io-boost` | NTFS geometry, ProjFS dynamic probe & Dev VHDX | `FSCTL_GET_NTFS_VOLUME_DATA`, reversible `NtfsDisable8dot3`/`LastAccess`/`MftZoneReservation` backup/restore, dynamic `LoadLibraryW("ProjectedFSLib.dll")` probe, `CreateVirtualDisk` Dev VHDX 64K cluster layout |
| `win-media-audit` | WASAPI low-latency audio & hook/clipboard auditor | RAII `ComGuard` (`MMDeviceEnumerator` + `IAudioClient3::GetSharedModeEnginePeriod` min/default ms + `Disable_SysFx` inspect), `LowLevelHooksTimeout` + local `WH_MOUSE_LL` ping overhead bench, `GetOpenClipboardWindow` lock culprit |
| `win-svc-opt` | Reversible telemetry & bloat service optimizer | `OpenSCManagerW` + `QueryServiceConfigW` + `ChangeServiceConfigW` (`OwnedScHandle` RAII), curated non-critical Win10 service catalog with strict protected-OS guard (`RpcSs`/`WinDefend`/`WinTurboIndex`), never downgrades already-disabled services, JSON backup/restore (`audit`/`apply`/`restore`) |
| `win-task-opt` | Reversible Scheduled Task telemetry & updater optimizer | COM `ITaskService` (`CoInitializeEx`, RAII drop before `CoUninitialize`) catalog disabling EdgeUpdate/CEIP/CompatAppraiser/AppUriVerifier bloat while protecting `\Microsoft\Windows\Servicing\*` & `Defender\*`, JSON backup/restore (`audit`/`apply`/`restore`) |
| `win-crash-guard` | WER dump cap, EventLog culprit audit & orphan ETW reaper | Reversible WER `LocalDumps` cap (`DumpCount<=2`, `DumpType=1`) with JSON backup/restore, `OpenEventLogW`/`ReadEventLogW` crash-loop culprit profiler, safe `ControlTraceW` reaper for non-system stale ETW sessions |
| `win-cache-mgr` | Explorer icon, thumbnail & font cache auditor/rebuilder | Inspects `%LocalAppData%` `iconcache_*.db` / `thumbcache_*.db` and system `FontCache*.dat`, safe non-running rebuilder with `SHChangeNotify(SHCNE_ASSOCCHANGED)` |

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

### Complete 21-Crate VM Verification Run (`Win10-RustLab`, [`2448542`](benchmarks/results/2448542_20261130T002902Z.json))

| Module / Benchmark | Win10 Before | Rust After | Change (`%`) / Speedup | RAM Before → After |
| --- | ---: | ---: | ---: | ---: |
| `win-ui-daemon` vs WebView (`p95`) | 350.00 ms | 1.71 ms (`p50` 0.82 ms) | **-99.5%** (204.2x) | 280.0 → 18.3 MB (**-93.5%**) |
| `win-dns v2` hit vs 10ms upstream (`p50`) | 10.45 ms | 63.1 µs (`p95` 85.4 µs) | **-99.4%** (165.6x) | — |
| `win-startup-cache` warm vs uncached 4K (`16 MiB`) | 450.75 ms | 3.40 ms (4,708 MiB/s) | **-99.2%** (132.6x) | — |
| `win-telemetry` vs `Get-CimInstance` (`p95`) | 548.53 ms | 21.95 ms (`p50` 1.01 ms) | **-96.0%** (25.0x) | 65.0 → 10.6 MB (**-83.6%**) |
| `ntfs-index` warm vs `dir /s /b` (`p95`) | 3,163.91 ms | 173.47 ms (`p50` 146.6 ms) | **-94.5%** (18.2x) | 45.0 → 14.9 MB (**-66.9%**) |
| `win-cleaner` parallel vs sequential (`1k files`) | 81.97 ms | 26.51 ms (37,721 files/s) | **-67.7%** (3.09x) | — |
| `fast-parse` vs `findstr /S` (`p95` cold / warm) | 1,503.89 ms | 489.10 ms / 154.78 ms | **-67.5%** cold (3.07x) / **-89.7%** warm | 40.0 → 4.62 MB (**-88.5%**) |
| `fast-copy` vs `robocopy /MT:16` (`p95` VHDX) | 19,346.51 ms | 14,478.05 ms | **-25.2%** (1.34x) | 35.0 → 5.60 MB (**-84.0%**) |

Additional live VM metrics from [`2448542`](benchmarks/results/2448542_20261130T002902Z.json):
- `wt hash` (`win-cli-shims`): `193.5 MiB` (3 logs) BLAKE3 hashed in `31.68 ms` (**5,826.8 MiB/s**)
- `win-compress`: `zstd -1` **4,061.7 MiB/s** compress / **5,110.8 MiB/s** decompress (`16.29x` ratio); `lz4` **2,780.3 MiB/s** (`9.99x` ratio)
- `win-dns v2` suffix-trie blocklist: **48.9 ns** (`0.0489 µs`) average lookup across `5,000` checks (zero `hosts` edits)
- `win-net`: **`85.2 µs`** `p50` loopback TCP connect (`GetIfTable2`/`GetTcpTable2` + dynamic WFP)
- `win-media-audit`: local `WH_MOUSE_LL` probe **2 µs** avg ping overhead; headless 0 audio endpoints handled gracefully
- `win-guard`: live idle & fullscreen detector + active background candidate flagging (`68` running procs scanned)
- `win-telemetry trace`: live `NT Kernel Logger` stall capture (`disk_max=25.7 ms`, `hard_faults=2`)
- `win-scheduler` / `win-power` / `win-io-boost` / `win-mem` / `win-explorer-fix` / `win-shell-audit`: all verified non-destructive with `all_quality_gates: true` (`DISM`/`SFC` clean, `0` leaks, `0` dumps).

### Low-Spec Hardware Verification Run (PC 2: Acer Aspire ES1-731, Celeron N3060 2c / 4 GB RAM, Win10 17763)

Live hardware run on Win10 LTSC 1809 (`17763`) via [`lab/bench-pc2.ps1`](lab/bench-pc2.ps1) (raw report: [`benchmarks/results/pc2_20261202.json`](benchmarks/results/pc2_20261202.json)):

| Module / Benchmark | Win10 Native (`p50`) | Rust (`p50`) | Speedup |
| --- | ---: | ---: | --- |
| `ntfs-index` vs `dir /s /b *.dll` | 1,020.35 ms | 92.58 ms | **11.02x** |
| `wt du` vs `Get-ChildItem -Recurse` (`C:\Windows\System32`) | 4,141.9 ms | 640.6 ms | **6.47x** |
| `wt hash` (`BLAKE3` 16 MiB vs `Get-FileHash SHA256`) | 370.62 ms | 107.72 ms | **3.44x** |
| `fast-parse` vs `findstr /I` (10 MiB / 200k lines) | 146.50 ms | 55.02 ms | **2.66x** |
| `win-telemetry` (`snapshot` instant mode) vs `Get-CimInstance`/`Get-Process` | 87.39 ms | 46.54 ms | **1.88x** (`19.1x` faster than prior 889 ms PDH init) |
| `win-compress` vs `Compress-Archive` (16 MiB ZIP) | 1,837.94 ms | 1,326.88 ms | **1.39x** |

Host verification (`x86_64-pc-windows-gnu`, `rustc 1.98`):
- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings across all 25 crates**
- `cargo test --workspace`: **186 passed, 0 failed across 25 crates** (including `tests-e2e --test vhdx_oracle`, 2,015 hostile NTFS files with 100% BLAKE3/size/mtime/attribute parity)

Additional live PC 2 checks (`2026-12-02` run, `pc2_20261202.json` — `5` runs, `Win10 LTSC 17763`, `3.91 GB RAM`):
- `ntfs-index` working set compacted to `62.0–69.1 MB` after removing duplicate `names_lower_pool`; pipe `.dll` query `114.8 ms` (`p50` `175.2 ms` vs native `1,026.0 ms` = **5.86x faster**)
- `win-task-opt apply`: disabled `5` active EdgeUpdate/AppUriVerifier bloat tasks (`130` scanned, `8` already disabled, `0` failed, reversible `task-opt-backup.json`)
- `win-mem pagefile apply`: clamped fixed `8192 MB` `pagefile.sys` (`272 MB` in use, `504 MB` peak) to `1024–2048 MB` (`pagefile-backup.json`)
- `win-crash-guard`: `wer-apply` capped `LocalDumps` (`DumpCount=2, DumpType=1`, `wer-backup.json`); `audit` verified `0` crash culprits
- `win-dns mdns-resolve Freebox-Server.local`: `192.168.1.254` in **`8.26 ms`** | `wt netstat`: `32` TCP/UDP sockets in **`7.74 ms`**
- `win-startup-cache learn` & `warm`: captured `46` active modules (`64.00 MiB`) in `2.53 s`, pre-warmed in `0.95 s`
- All `5` active background daemons (`WinTurboIndex`, `WinTurboUiDaemon`, `WinTurboScheduler`, `WinTurboGuard`, `WinTurboMem`) confirmed windowless (`MainWindowHandle = 0`).

## Build & Verification

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

## Safe OS Integration & Hyper-V Lab

- `scripts/deploy.ps1` / `scripts/rollback.ps1` + `scripts/WinTurbo.psm1`: deploys the `24` stripped runtime binaries (total workspace `32.49 MB` across `25` executables via `[profile.release]` `strip = "symbols"`) into `BinDir` with `backup-state.json` schema v2 idempotency. Routes `WinTurboUiDaemon` and opt-in daemons (`-EnableScheduler`, `-EnableGuard`, `-EnableMem`) through `win-bg.exe` (`#![windows_subsystem = "windows"]`, `CREATE_NO_WINDOW`, `KILL_ON_JOB_CLOSE`) for zero console windows, disables/restores `WSearch` and `SysMain`, wires `$PROFILE.CurrentUserAllHosts` with a fenced `WinTurbo.psm1` block, configures IFEO `taskmgr.exe` (opt-in `-ReplaceTaskMgr`) + user `PATH` + clipboard toggle, integrates `win-svc-opt` / `win-task-opt` / `win-crash-guard` / `win-mem pagefile` restore hooks, and stages a self-elevating `Desktop\Revert-BetterW10\REVERT_BETTERW10.bat` backed by local `rollback.ps1`. Never touches `C:\Windows\System32` or `Winlogon\Shell`.
- `lab/01-setup-vm.ps1` – `lab/06-optimize-pgo.ps1` + `lab/bench-pc2.ps1`: automated Hyper-V VM setup, deterministic hostile/log/EVTX corpus builder, PowerShell Direct & live low-spec hardware benchmark harnesses, 4 Quality Gates (Differential Oracle, Soak leak slope, Zero CrashDump/EventLog/orphan ETW, Deploy+Rollback + `sfc /verifyonly` + `DISM /CheckHealth`), and statistical comparator (`05-compare-runs.py`).
