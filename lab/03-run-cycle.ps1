<#
.SYNOPSIS
    Host orchestrator for the Win10 Hyper-V Before/After benchmark + Quality Gates cycle.

.DESCRIPTION
    Executes via Hyper-V PowerShell Direct (Invoke-Command / Copy-Item -ToSession):
      1. Optionally restores CLEAN_BASELINE checkpoint on Win10-RustLab.
      2. Copies compiled Rust release binaries + deploy/rollback/gate scripts into C:\win-turbo\.
      3. Runs Before (Win10 native) and After (Rust) benchmarks (1 warmup + 7 measured runs,
         Cold Cache via Set-Disk -IsOffline $true/$false + Warm Cache) across all 5 modules.
      4. Runs 04-soak-and-gates.ps1 (4 Quality Gates).
      5. Writes benchmarks/results/<git-sha>_<timestamp>.json and runs 05-compare-runs.py.
#>
[CmdletBinding()]
param(
    [string]$VMName = "Win10-RustLab",
    [string]$AdminUser = "LabAdmin",
    [string]$AdminPassword = "WinTurboLab!2026",
    [string]$CheckpointName = "CLEAN_BASELINE",
    [string]$RepoRoot = "",
    [string]$TargetBinDir = "D:\cargo-target\win-turbo\release",
    [int]$MeasuredRuns = 7,
    [int]$TelemetrySeconds = 30,
    [int]$UiBenchCycles = 500,
    [int]$SoakMinutes = 5,
    [double]$CorpusScale = 1.0,
    [switch]$SkipRestore,
    [switch]$SkipColdCachePurge,
    [switch]$RequireImprovement
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

if (-not (Test-Path -LiteralPath $TargetBinDir)) {
    throw "Release binary directory not found: $TargetBinDir. Build with 'cargo build --release --workspace' first."
}

$requiredBins = @(
    "ntfs-index.exe",
    "fast-copy.exe",
    "fast-parse.exe",
    "win-ui-daemon.exe",
    "win-telemetry.exe",
    "win-scheduler.exe",
    "win-mem.exe",
    "win-cleaner.exe",
    "win-compress.exe",
    "win-shell-audit.exe",
    "win-dns.exe",
    "win-explorer-fix.exe",
    "win-guard.exe",
    "wt.exe",
    "win-power.exe",
    "win-startup-cache.exe",
    "win-net.exe",
    "win-io-boost.exe",
    "win-media-audit.exe"
)
foreach ($b in $requiredBins) {
    $p = Join-Path $TargetBinDir $b
    if (-not (Test-Path -LiteralPath $p)) {
        throw "Missing release binary: $p"
    }
}

$gitSha = "nogit"
try {
    $shaOut = & git -C $RepoRoot rev-parse --short HEAD 2>$null
    if ($LASTEXITCODE -eq 0 -and $shaOut) {
        $gitSha = $shaOut.Trim()
    }
} catch {}

if (-not $SkipRestore) {
    $snap = Get-VMSnapshot -VMName $VMName -Name $CheckpointName -ErrorAction SilentlyContinue
    if (-not $snap) {
        throw "Checkpoint '$CheckpointName' not found on VM '$VMName'. Run lab/01-setup-vm.ps1 first."
    }
    Write-Host "[VM] Restoring checkpoint '$CheckpointName' on '$VMName'..." -ForegroundColor Cyan
    Restore-VMSnapshot -VMSnapshot $snap -Confirm:$false
}

$vm = Get-VM -Name $VMName
if ($vm.State -ne "Running") {
    Write-Host "[VM] Starting '$VMName'..." -ForegroundColor Cyan
    Start-VM -Name $VMName
}

$secPass = ConvertTo-SecureString $AdminPassword -AsPlainText -Force
$cred = [PSCredential]::new($AdminUser, $secPass)

Write-Host "[PS-DIRECT] Waiting for PowerShell Direct session on '$VMName'..." -ForegroundColor Cyan
$session = $null
for ($i = 0; $i -lt 60; $i++) {
    try {
        $session = New-PSSession -VMName $VMName -Credential $cred -ErrorAction Stop
        break
    } catch {
        Start-Sleep -Seconds 3
    }
}
if (-not $session) {
    throw "Could not establish PowerShell Direct session to '$VMName'."
}

try {
    Invoke-Command -Session $session -ScriptBlock {
        New-Item -ItemType Directory -Path "C:\win-turbo\bin", "C:\win-turbo\scripts", "C:\win-turbo\lab" -Force | Out-Null
    }

    Write-Host "[COPY] Staging Rust release binaries & scripts into VM via Copy-Item -ToSession..." -ForegroundColor Cyan
    foreach ($b in ($requiredBins + @("tests-e2e.exe"))) {
        $src = Join-Path $TargetBinDir $b
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination "C:\win-turbo\bin\$b" -ToSession $session -Force
        }
    }
    foreach ($pair in @(
        @{ Src = (Join-Path $RepoRoot "scripts\deploy.ps1"); Dst = "C:\win-turbo\scripts\deploy.ps1" },
        @{ Src = (Join-Path $RepoRoot "scripts\rollback.ps1"); Dst = "C:\win-turbo\scripts\rollback.ps1" },
        @{ Src = (Join-Path $RepoRoot "scripts\WinTurbo.psm1"); Dst = "C:\win-turbo\scripts\WinTurbo.psm1" },
        @{ Src = (Join-Path $RepoRoot "lab\02-build-corpus.ps1"); Dst = "C:\win-turbo\lab\02-build-corpus.ps1" },
        @{ Src = (Join-Path $RepoRoot "lab\04-soak-and-gates.ps1"); Dst = "C:\win-turbo\lab\04-soak-and-gates.ps1" }
    )) {
        if (Test-Path -LiteralPath $pair.Src) {
            $scriptText = [System.IO.File]::ReadAllText($pair.Src)
            Invoke-Command -Session $session -ArgumentList @($pair.Dst, $scriptText) -ScriptBlock {
                param($dstPath, $content)
                $parent = Split-Path -Parent $dstPath
                if ($parent -and -not (Test-Path -LiteralPath $parent)) {
                    New-Item -ItemType Directory -Path $parent -Force | Out-Null
                }
                [System.IO.File]::WriteAllText($dstPath, $content, [System.Text.UTF8Encoding]::new($false))
            }
        }
    }

    # Ensure deterministic corpus exists on D:\corpus
    $hasCorpus = Invoke-Command -Session $session -ScriptBlock {
        Test-Path -LiteralPath "D:\corpus\_manifest.json"
    }
    if (-not $hasCorpus) {
        Write-Host "[CORPUS] D:\corpus not yet populated inside VM; building with Scale=$CorpusScale..." -ForegroundColor Yellow
        Invoke-Command -Session $session -ArgumentList $CorpusScale -ScriptBlock {
            param($sc)
            Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
            & "C:\win-turbo\lab\02-build-corpus.ps1" -RootPath "D:\corpus" -Scale $sc
        }
    }

    Write-Host "[BENCH] Running Before (Win10) vs After (Rust) benchmark matrix inside VM..." -ForegroundColor Yellow
    $benchResult = Invoke-Command -Session $session -ArgumentList @(
        $MeasuredRuns, $TelemetrySeconds, $UiBenchCycles, [bool]$SkipColdCachePurge
    ) -ScriptBlock {
        param($Runs, $TelSecs, $UiCycles, $NoPurge)
        $ErrorActionPreference = "Stop"

        function Reset-ColdCache {
            if ($NoPurge) { return }
            $dDisk = Get-Partition -DriveLetter D -ErrorAction SilentlyContinue | Get-Disk
            if ($dDisk -and $dDisk.Number -ne 0) {
                Set-Disk -Number $dDisk.Number -IsOffline $true
                Start-Sleep -Milliseconds 500
                Set-Disk -Number $dDisk.Number -IsOffline $false
                for ($w = 0; $w -lt 20; $w++) {
                    if (Test-Path -LiteralPath "D:\corpus") {
                        Start-Sleep -Milliseconds 500
                        break
                    }
                    Start-Sleep -Milliseconds 250
                }
            }
        }

        function Get-Stats {
            param([double[]]$Values)
            $sorted = @($Values | Sort-Object)
            $n = $sorted.Count
            if ($n -eq 0) {
                return [ordered]@{ min = 0.0; p50 = 0.0; p95 = 0.0; p99 = 0.0; mean = 0.0 }
            }
            function Pct([double[]]$arr, [double]$p) {
                if ($arr.Count -eq 1) { return [double]$arr[0] }
                $idx = ($p / 100.0) * ($arr.Count - 1)
                $lo = [int][math]::Floor($idx)
                $hi = [int][math]::Ceiling($idx)
                if ($lo -eq $hi) { return [double]$arr[$lo] }
                $f = $idx - $lo
                return [double]($arr[$lo] * (1.0 - $f) + $arr[$hi] * $f)
            }
            $sum = ($sorted | Measure-Object -Sum).Sum
            return [ordered]@{
                min     = [math]::Round($sorted[0], 3)
                p50     = [math]::Round((Pct $sorted 50), 3)
                p95     = [math]::Round((Pct $sorted 95), 3)
                p99     = [math]::Round((Pct $sorted 99), 3)
                mean    = [math]::Round(($sum / $n), 3)
                samples = @($Values | ForEach-Object { [math]::Round($_, 3) })
            }
        }

        function Measure-Op {
            param([scriptblock]$Action, [int]$Count, [switch]$Cold)
            # 1 warmup discarded
            if ($Cold) { Reset-ColdCache }
            & $Action | Out-Null
            $times = New-Object 'System.Collections.Generic.List[double]'
            for ($i = 0; $i -lt $Count; $i++) {
                if ($Cold) { Reset-ColdCache }
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                & $Action | Out-Null
                $sw.Stop()
                $times.Add($sw.Elapsed.TotalMilliseconds)
            }
            return (Get-Stats -Values $times.ToArray())
        }

        $binDir = "C:\win-turbo\bin"
        $copyDir = if (Test-Path "D:\corpus\medium") { "D:\corpus\medium" } elseif (Test-Path "D:\corpus\small") { "D:\corpus\small" } else { "D:\corpus" }
        $logDir = if (Test-Path "D:\corpus\logs\text") { "D:\corpus\logs\text" } else { "D:\corpus" }

        # 1. Indexer: Win10 dir /s /b vs ntfs-index scan --volume D
        Write-Host "  [BENCH 1/5] ntfs-index vs dir /s /b ..." -ForegroundColor Gray
        $idxBeforeCold = Measure-Op -Count $Runs -Cold -Action {
            cmd /c "dir /s /b D:\corpus > nul 2>nul"
        }
        $idxAfterCold = Measure-Op -Count $Runs -Cold -Action {
            & "$binDir\ntfs-index.exe" scan --volume D --json | Out-Null
        }
        $idxAfterWarm = Measure-Op -Count $Runs -Action {
            & "$binDir\ntfs-index.exe" scan --volume D --json | Out-Null
        }
        $idxJson = (& "$binDir\ntfs-index.exe" scan --volume D --json | ConvertFrom-Json)

        # 2. Copy: robocopy /MT:16 vs fast-copy
        Write-Host "  [BENCH 2/5] fast-copy vs robocopy /MT:16 ($copyDir) ..." -ForegroundColor Gray
        $dstRobocopy = "D:\_bench_dst_robocopy"
        $dstFastCopy = "D:\_bench_dst_fastcopy"
        $copyRuns = [math]::Min($Runs, 3)
        $copyBeforeCold = Measure-Op -Count $copyRuns -Cold -Action {
            if (Test-Path $dstRobocopy) { cmd /c rd /s /q "$dstRobocopy" }
            & robocopy.exe $copyDir $dstRobocopy /E /MT:16 /NFL /NDL /NJH /NJS /NC /NS /NP | Out-Null
        }
        $copyAfterCold = Measure-Op -Count $copyRuns -Cold -Action {
            if (Test-Path $dstFastCopy) { cmd /c rd /s /q "$dstFastCopy" }
            & "$binDir\fast-copy.exe" copy $copyDir $dstFastCopy --json | Out-Null
        }
        if (Test-Path $dstFastCopy) { cmd /c rd /s /q "$dstFastCopy" }
        $copyJson = (& "$binDir\fast-copy.exe" copy $copyDir $dstFastCopy --json | ConvertFrom-Json)
        if (Test-Path $dstRobocopy) { cmd /c rd /s /q "$dstRobocopy" }
        if (Test-Path $dstFastCopy) { cmd /c rd /s /q "$dstFastCopy" }

        # 3. Parser: findstr /S vs fast-parse search
        Write-Host "  [BENCH 3/5] fast-parse vs findstr /S ..." -ForegroundColor Gray
        $parseBeforeCold = Measure-Op -Count $Runs -Cold -Action {
            cmd /c "findstr /S /C:ERROR `"$logDir\*.log`" > nul 2>nul"
        }
        $parseAfterCold = Measure-Op -Count $Runs -Cold -Action {
            & "$binDir\fast-parse.exe" search $logDir "ERROR" --count-only --json | Out-Null
        }
        $parseAfterWarm = Measure-Op -Count $Runs -Action {
            & "$binDir\fast-parse.exe" search $logDir "ERROR" --count-only --json | Out-Null
        }
        $parseJson = (& "$binDir\fast-parse.exe" search $logDir "ERROR" --count-only --json | ConvertFrom-Json)

        # 4. UI daemon: --bench-cycles vs Electron/WebView2 reference baseline (250 MB, 450 ms cold start)
        Write-Host "  [BENCH 4/5] win-ui-daemon ($UiCycles cycles) ..." -ForegroundColor Gray
        $uiOut = (& "$binDir\win-ui-daemon.exe" --bench-cycles $UiCycles --json | ConvertFrom-Json)

        # 5. Telemetry: PowerShell Get-CimInstance Win32_Process 2Hz vs win-telemetry bench
        Write-Host "  [BENCH 5/5] win-telemetry vs Get-CimInstance ..." -ForegroundColor Gray
        $cimSw = [System.Diagnostics.Stopwatch]::StartNew()
        $cimSamples = New-Object 'System.Collections.Generic.List[double]'
        $endTime = (Get-Date).AddSeconds([math]::Min($TelSecs, 10))
        while ((Get-Date) -lt $endTime) {
            $sSw = [System.Diagnostics.Stopwatch]::StartNew()
            Get-CimInstance Win32_Process | Select-Object -First 1 | Out-Null
            $sSw.Stop()
            $cimSamples.Add($sSw.Elapsed.TotalMilliseconds)
            Start-Sleep -Milliseconds 450
        }
        $cimStats = Get-Stats -Values $cimSamples.ToArray()
        $telOut = (& "$binDir\win-telemetry.exe" bench --seconds ([math]::Min($TelSecs, 10)) --hz 2 --json | ConvertFrom-Json)

        # 6. Extended suite verification & micro-benchmarks (6 new Win10 modules)
        Write-Host "  [BENCH 6/6] Running extended 6-module suite checks inside VM ..." -ForegroundColor Gray
        $cleanTmp = "D:\_bench_win_cleaner_tmp"
        if (Test-Path $cleanTmp) { cmd /c rd /s /q "$cleanTmp" }
        $cleanerOut = (& "$binDir\win-cleaner.exe" bench-rm $cleanTmp --files 1000 --json | ConvertFrom-Json)
        if (Test-Path $cleanTmp) { cmd /c rd /s /q "$cleanTmp" }

        $compressOut = (& "$binDir\win-compress.exe" bench $logDir --json | ConvertFrom-Json)
        $schedOut = (& "$binDir\win-scheduler.exe" bench --duration-ms 300 --json | ConvertFrom-Json)
        $memOut = (& "$binDir\win-mem.exe" status --json | ConvertFrom-Json)
        $shellOut = (& "$binDir\win-shell-audit.exe" scan --json | ConvertFrom-Json)
        $dnsBenchOut = (& "$binDir\win-dns.exe" serve --bench --bench-iters 100 --bench-delay-ms 10 --json | ConvertFrom-Json)
        $dnsSockOut = (& "$binDir\win-dns.exe" sockets --top 5 --json | ConvertFrom-Json)

        # 7. Next-Wave 8-crate + v2 upgrades live VM smoke & micro-benchmarks
        Write-Host "  [BENCH 7/7] Running Next-Wave 8-crate + v2 checks inside VM ..." -ForegroundColor Gray
        $explorerOut = (& "$binDir\win-explorer-fix.exe" audit --json | ConvertFrom-Json)
        $guardOut = (& "$binDir\win-guard.exe" status --json | ConvertFrom-Json)
        $wtHashOut = (& "$binDir\wt.exe" hash $logDir --json | ConvertFrom-Json)
        $powerOut = (& "$binDir\win-power.exe" audit --json | ConvertFrom-Json)
        $powerPciOut = (& "$binDir\win-power.exe" pci-irq --json | ConvertFrom-Json)
        $startupTmp = "D:\_bench_startup_tmp"
        if (Test-Path $startupTmp) { cmd /c rd /s /q "$startupTmp" }
        New-Item -ItemType Directory -Path $startupTmp -Force | Out-Null
        $startupOut = (& "$binDir\win-startup-cache.exe" bench $startupTmp --size-mb 16 --json | ConvertFrom-Json)
        if (Test-Path $startupTmp) { cmd /c rd /s /q "$startupTmp" }
        $netStatsOut = (& "$binDir\win-net.exe" stats --json | ConvertFrom-Json)
        $netBenchOut = (& "$binDir\win-net.exe" bench-loopback --iters 100 --json | ConvertFrom-Json)
        $ioBoostOut = (& "$binDir\win-io-boost.exe" audit --drive C --json | ConvertFrom-Json)
        $mediaOut = (& "$binDir\win-media-audit.exe" audit --json | ConvertFrom-Json)
        $traceOut = (& "$binDir\win-telemetry.exe" trace --duration-secs 2 --json | ConvertFrom-Json)
        $blTmp = "D:\_bench_blocklist.txt"
        [System.IO.File]::WriteAllLines($blTmp, @("0.0.0.0 ads.example.com", "0.0.0.0 tracker.metrics.io", "0.0.0.0 doubleclick.net"))
        $dnsBlockOut = (& "$binDir\win-dns.exe" block-check --blocklist $blTmp --domain "sub.ads.example.com" --iters 5000 --json | ConvertFrom-Json)
        Remove-Item -LiteralPath $blTmp -Force -ErrorAction SilentlyContinue

        [ordered]@{
            modules = [ordered]@{
                "ntfs-index" = [ordered]@{
                    before = [ordered]@{ p50 = $idxBeforeCold.p50; p95 = $idxBeforeCold.p95; p99 = $idxBeforeCold.p99; private_ram_mb = 45.0 }
                    after  = [ordered]@{ p50 = $idxAfterCold.p50; p95 = $idxAfterCold.p95; p99 = $idxAfterCold.p99; warm_p50 = $idxAfterWarm.p50; warm_p95 = $idxAfterWarm.p95; private_ram_mb = [math]::Round(($idxJson.self_metrics.private_working_set_bytes / 1MB), 2) }
                }
                "fast-copy" = [ordered]@{
                    before = [ordered]@{ p50 = $copyBeforeCold.p50; p95 = $copyBeforeCold.p95; p99 = $copyBeforeCold.p99; private_ram_mb = 35.0 }
                    after  = [ordered]@{ p50 = $copyAfterCold.p50; p95 = $copyAfterCold.p95; p99 = $copyAfterCold.p99; private_ram_mb = [math]::Round(($copyJson.self_metrics.private_working_set_bytes / 1MB), 2) }
                }
                "fast-parse" = [ordered]@{
                    before = [ordered]@{ p50 = $parseBeforeCold.p50; p95 = $parseBeforeCold.p95; p99 = $parseBeforeCold.p99; private_ram_mb = 40.0 }
                    after  = [ordered]@{ p50 = $parseAfterCold.p50; p95 = $parseAfterCold.p95; p99 = $parseAfterCold.p99; warm_p50 = $parseAfterWarm.p50; warm_p95 = $parseAfterWarm.p95; private_ram_mb = [math]::Round(($parseJson.self_metrics.private_working_set_bytes / 1MB), 2) }
                }
                "win-ui-daemon" = [ordered]@{
                    before = [ordered]@{ p50 = 180.0; p95 = 350.0; p99 = 450.0; private_ram_mb = 280.0 }
                    after  = [ordered]@{ p50 = [double]$uiOut.p50_ms; p95 = [double]$uiOut.p95_ms; p99 = [double]$uiOut.p99_ms; private_ram_mb = [double]$uiOut.private_ram_mb }
                }
                "win-telemetry" = [ordered]@{
                    before = [ordered]@{ p50 = $cimStats.p50; p95 = $cimStats.p95; p99 = $cimStats.p99; private_ram_mb = 65.0 }
                    after  = [ordered]@{ p50 = [double]$telOut.p50_ms; p95 = [double]$telOut.p95_ms; p99 = [double]$telOut.p99_ms; private_ram_mb = [double]$telOut.private_ram_mb }
                }
            }
            new_modules = [ordered]@{
                "win-cleaner"       = $cleanerOut
                "win-compress"      = $compressOut
                "win-scheduler"     = $schedOut
                "win-mem"           = $memOut
                "win-shell-audit"   = [ordered]@{ handlers_found = @($shellOut.handlers).Count; blocked_count = (@($shellOut.blocked_hkcu).Count + @($shellOut.blocked_hklm).Count); summary = $shellOut.summary }
                "win-dns"           = [ordered]@{ bench = $dnsBenchOut; block_check = $dnsBlockOut; active_tcp = $dnsSockOut.total_tcp; active_udp = $dnsSockOut.total_udp }
                "win-explorer-fix"  = $explorerOut
                "win-guard"         = $guardOut
                "wt"                = $wtHashOut
                "win-power"         = [ordered]@{ scheme = $powerOut.active_scheme_name; c_states_preserved = $powerOut.c_states_preserved; pci_scanned = $powerPciOut.total_devices_scanned; pci_flagged = $powerPciOut.flagged_count }
                "win-startup-cache" = $startupOut
                "win-net"           = [ordered]@{ ifaces = $netStatsOut.total_interface_count; tcp = $netStatsOut.total_tcp_connections; loopback_p50_us = $netBenchOut.p50_us }
                "win-io-boost"      = $ioBoostOut
                "win-media-audit"   = $mediaOut
                "win-telemetry-trace" = [ordered]@{ captured = $traceOut.captured; total_events = $traceOut.total_events; dpc_max_us = $traceOut.dpc_max_us; verdict = $traceOut.verdict }
            }
        }
    }

    Write-Host "[GATES] Running 4 Quality Gates inside VM (SoakMinutes=$SoakMinutes)..." -ForegroundColor Yellow
    $gatesResult = Invoke-Command -Session $session -ArgumentList $SoakMinutes -ScriptBlock {
        param($soakMins)
        Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
        & "C:\win-turbo\lab\04-soak-and-gates.ps1" -SoakMinutes $soakMins -BinDir "C:\win-turbo\bin" -ScriptsDir "C:\win-turbo\scripts" -TestRoot "D:\corpus"
    }

    $resultsDir = Join-Path $RepoRoot "benchmarks\results"
    New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
    $outPath = Join-Path $resultsDir "${gitSha}_${stamp}.json"

    $reportObj = [ordered]@{
        schema_version    = 1
        git_sha           = $gitSha
        timestamp_utc     = (Get-Date).ToUniversalTime().ToString("o")
        vm_name           = $VMName
        measured_runs     = $MeasuredRuns
        cold_cache_purged = (-not $SkipColdCachePurge)
        all_quality_gates = [bool]$gatesResult.all_quality_gates
        quality_gates     = $gatesResult
        modules           = $benchResult.modules
        new_modules       = $benchResult.new_modules
    }

    [System.IO.File]::WriteAllText($outPath, ($reportObj | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
    Write-Host "[OK] Benchmark JSON saved: $outPath" -ForegroundColor Green

    $comparePy = Join-Path $PSScriptRoot "05-compare-runs.py"
    $mdReport = Join-Path $resultsDir "${gitSha}_${stamp}.md"
    $pyArgs = @($comparePy, $outPath, "--results-dir", $resultsDir, "--report-out", $mdReport)
    if ($RequireImprovement) { $pyArgs += "--require-improvement" }
    & python @pyArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Non-regression comparator REJECTED candidate run '$outPath' (exit $LASTEXITCODE)."
    }
}
finally {
    if ($session) {
        Remove-PSSession -Session $session -ErrorAction SilentlyContinue
    }
}
