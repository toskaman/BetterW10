<#
.SYNOPSIS
    Executes the 4 automated Quality Gates inside the Windows 10 VM:
      Gate 1: Strict Differential Oracle (ntfs-index + fast-copy + crash safety)
      Gate 2: Soak test & handle/GDI/PrivateMemory linear regression leak detection
      Gate 3: Zero crash (C:\CrashDumps empty, EventLog clean, zero orphan ETW session)
      Gate 4: Full OS integrity & rollback verification (rollback.ps1 + SFC + DISM)
#>
[CmdletBinding()]
param(
    [string]$BinDir = "C:\win-turbo\bin",
    [string]$ScriptsDir = "C:\win-turbo\scripts",
    [string]$TestRoot = "D:\corpus",
    [int]$SoakMinutes = 5,
    [int]$SampleIntervalSeconds = 15
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Remove-TreeSafe {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $lp = if ($Path.StartsWith("\\?\")) { $Path } else { "\\?\$Path" }
    # Clear ReadOnly attributes if present (robocopy/hostile corpus), then remove using \\?\ long-path prefix
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    cmd /c "attrib -r `"$lp\*`" /s /d >nul 2>nul & rd /s /q `"$lp`" >nul 2>nul" | Out-Null
    $ErrorActionPreference = $prevPref
    if (Test-Path -LiteralPath $Path) {
        $emptyDir = Join-Path ([System.IO.Path]::GetDirectoryName($Path)) ("_empty_" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
        New-Item -ItemType Directory -Path $emptyDir -Force | Out-Null
        $ErrorActionPreference = "Continue"
        & robocopy.exe $emptyDir $Path /MIR /NFL /NDL /NJH /NJS /NC /NS /NP >$null 2>$null
        $ErrorActionPreference = $prevPref
        Remove-Item -LiteralPath $emptyDir -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $Path -Force -Recurse -ErrorAction SilentlyContinue
    }
    $global:LASTEXITCODE = 0
}

function Get-LinearSlopePercent {
    param([double[]]$Values)
    $n = $Values.Count
    if ($n -lt 3) { return 0.0 }
    $base = $Values[0]
    if ($base -le 0) { return 0.0 }
    $sumX = 0.0; $sumY = 0.0; $sumXX = 0.0; $sumXY = 0.0
    for ($i = 0; $i -lt $n; $i++) {
        $x = [double]$i
        $y = [double]$Values[$i]
        $sumX += $x
        $sumY += $y
        $sumXX += ($x * $x)
        $sumXY += ($x * $y)
    }
    $denom = ($n * $sumXX) - ($sumX * $sumX)
    if ([math]::Abs($denom) -lt 1e-9) { return 0.0 }
    $slopePerSample = (($n * $sumXY) - ($sumX * $sumY)) / $denom
    $totalDelta = $slopePerSample * ($n - 1)
    return (($totalDelta / $base) * 100.0)
}

$testStartUtc = (Get-Date).ToUniversalTime()

# ----------------------------------------------------------------------------
# Gate 1: Strict Differential Oracle (tests-e2e.exe if staged, plus live checks)
# ----------------------------------------------------------------------------
Write-Host "[GATE 1] Running Differential Oracle..." -ForegroundColor Cyan
$gate1Pass = $true
$gate1Details = @{}
$e2eExe = Join-Path $BinDir "tests-e2e.exe"
$oracleWork = "D:\_gate1_oracle"
Remove-TreeSafe -Path $oracleWork
New-Item -ItemType Directory -Path $oracleWork -Force | Out-Null

try {
    if (Test-Path -LiteralPath $e2eExe) {
        $env:WIN_TURBO_BIN_DIR = $BinDir
        $env:WIN_TURBO_NTFS_INDEX_BIN = Join-Path $BinDir "ntfs-index.exe"
        $env:WIN_TURBO_FAST_COPY_BIN = Join-Path $BinDir "fast-copy.exe"
        $env:WIN_TURBO_TEST_ROOT = $oracleWork
        $env:WIN_TURBO_CORPUS_COUNT = "2000"
        $e2eOut = & $e2eExe run-all --root $oracleWork --count 2000 2>&1
        if ($LASTEXITCODE -ne 0) {
            $gate1Pass = $false
        }
        $gate1Details["e2e_output"] = ($e2eOut -join "`n")
    } else {
        # Fallback direct CLI verification
        $srcDir = Join-Path $oracleWork "src"
        $dstDir = Join-Path $oracleWork "dst"
        New-Item -ItemType Directory -Path $srcDir -Force | Out-Null
        1..200 | ForEach-Object {
            [System.IO.File]::WriteAllText((Join-Path $srcDir "f_$_.txt"), "oracle-payload-$_`n")
        }
        & (Join-Path $BinDir "fast-copy.exe") copy $srcDir $dstDir --verify-blake3 --json | Out-Null
        if ($LASTEXITCODE -ne 0) { $gate1Pass = $false }
        & (Join-Path $BinDir "ntfs-index.exe") scan --volume D --json | Out-Null
        if ($LASTEXITCODE -ne 0) { $gate1Pass = $false }
    }
} finally {
    Remove-TreeSafe -Path $oracleWork
}

# ----------------------------------------------------------------------------
# Gate 2: Soak test & leak detection
# ----------------------------------------------------------------------------
Write-Host "[GATE 2] Running ${SoakMinutes}m concurrent soak test..." -ForegroundColor Cyan
$soakRoot = "D:\_gate2_soak"
Remove-TreeSafe -Path $soakRoot
New-Item -ItemType Directory -Path $soakRoot -Force | Out-Null

$procs = @()
$gate2Pass = $true
$soakSummary = @{}

try {
    $pIndex = Start-Process -FilePath (Join-Path $BinDir "ntfs-index.exe") -ArgumentList @("watch", "--volume", "D", "--poll-ms", "50") -PassThru -WindowStyle Hidden
    $pTel = Start-Process -FilePath (Join-Path $BinDir "win-telemetry.exe") -ArgumentList @("watch", "--interval-ms", "500", "--quiet") -PassThru -WindowStyle Hidden
    $pUi = Start-Process -FilePath (Join-Path $BinDir "win-ui-daemon.exe") -ArgumentList @("--headless-soak") -PassThru -WindowStyle Hidden
    $procs = @($pIndex, $pTel, $pUi)

    $totalSecs = [math]::Max(30, $SoakMinutes * 60)
    $samplesMap = @{}
    foreach ($p in $procs) {
        $samplesMap[$p.Id] = [ordered]@{
            name    = $p.ProcessName
            handles = New-Object 'System.Collections.Generic.List[double]'
            priv_mb = New-Object 'System.Collections.Generic.List[double]'
        }
    }

    $elapsed = 0
    $iter = 0
    while ($elapsed -lt $totalSecs) {
        # Churn files in D:\_gate2_soak and query pipe
        $f = Join-Path $soakRoot "churn_$($iter % 50).txt"
        [System.IO.File]::WriteAllText($f, "churn=$iter")
        if (($iter % 5) -eq 0) {
            & (Join-Path $BinDir "ntfs-index.exe") query --pattern "churn" --limit 5 --json 2>$null | Out-Null
        }
        Start-Sleep -Seconds $SampleIntervalSeconds
        $elapsed += $SampleIntervalSeconds
        $iter++

        foreach ($p in $procs) {
            $live = Get-Process -Id $p.Id -ErrorAction SilentlyContinue
            if (-not $live) {
                $gate2Pass = $false
                continue
            }
            $samplesMap[$p.Id].handles.Add([double]$live.HandleCount)
            $samplesMap[$p.Id].priv_mb.Add([double]($live.PrivateMemorySize64 / 1MB))
        }
    }

    foreach ($pidKey in $samplesMap.Keys) {
        $entry = $samplesMap[$pidKey]
        $hArr = $entry.handles.ToArray()
        $mArr = $entry.priv_mb.ToArray()
        $skip = if ($hArr.Count -ge 6) { [math]::Max(2, [int][math]::Floor($hArr.Count * 0.25)) } else { [int][math]::Floor($hArr.Count * 0.2) }
        $hTail = if ($hArr.Count - $skip -ge 3) { $hArr[$skip..($hArr.Count - 1)] } else { $hArr }
        $mTail = if ($mArr.Count - $skip -ge 3) { $mArr[$skip..($mArr.Count - 1)] } else { $mArr }

        $hDrift = Get-LinearSlopePercent -Values $hTail
        $mDrift = Get-LinearSlopePercent -Values $mTail
        if ($hDrift -gt 1.0 -or $mDrift -gt 1.0) {
            $gate2Pass = $false
        }
        $soakSummary[$entry.name] = [ordered]@{
            samples           = $hArr.Count
            handle_drift_pct  = [math]::Round($hDrift, 3)
            priv_mem_drift_pct = [math]::Round($mDrift, 3)
        }
    }
}
finally {
    foreach ($p in $procs) {
        if ($p -and -not $p.HasExited) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-TreeSafe -Path $soakRoot
}

# ----------------------------------------------------------------------------
# Gate 3: Zero crash dumps, zero EventLog criticals, zero orphan ETW session
# ----------------------------------------------------------------------------
Write-Host "[GATE 3] Checking CrashDumps, EventLog, and ETW sessions..." -ForegroundColor Cyan
$dumps = @()
if (Test-Path -LiteralPath "C:\CrashDumps") {
    $dumps = @(Get-ChildItem -LiteralPath "C:\CrashDumps" -Filter "*.dmp" -ErrorAction SilentlyContinue)
}
$appErrors = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000, 1001, 1002; StartTime = $testStartUtc.ToLocalTime() } -ErrorAction SilentlyContinue)
$sysErrors = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = (7000..7034 + @(41)); StartTime = $testStartUtc.ToLocalTime() } -ErrorAction SilentlyContinue)
$etwOut = (& logman.exe query -ets 2>&1) -join "`n"
$orphanEtw = ($etwOut -match "WinTurbo")
$gate3Pass = ($dumps.Count -eq 0) -and ($appErrors.Count -eq 0) -and ($sysErrors.Count -eq 0) -and (-not $orphanEtw)

# ----------------------------------------------------------------------------
# Gate 4: Deploy -> Rollback -> SFC + DISM health check
# ----------------------------------------------------------------------------
Write-Host "[GATE 4] Verifying deploy/rollback reversibility + SFC/DISM..." -ForegroundColor Cyan
$gate4Pass = $true
$deployScript = Join-Path $ScriptsDir "deploy.ps1"
$rollbackScript = Join-Path $ScriptsDir "rollback.ps1"
if ((Test-Path -LiteralPath $deployScript) -and (Test-Path -LiteralPath $rollbackScript)) {
    Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
    & $deployScript -BinDir $BinDir -SkipServiceStart -SkipDaemonStart
    if ($LASTEXITCODE -ne 0) { $gate4Pass = $false }
    & $rollbackScript
    if ($LASTEXITCODE -ne 0) { $gate4Pass = $false }
}
& sfc.exe /verifyonly | Out-Null
$sfcOk = ($LASTEXITCODE -eq 0)
$dismOut = (& dism.exe /Online /Cleanup-Image /CheckHealth 2>&1) -join "`n"
$dismOk = ($LASTEXITCODE -eq 0) -and ($dismOut -match "No component store corruption detected|Aucune corruption|Aucun endommagement|Healthy")
if (-not $sfcOk -or -not $dismOk) { $gate4Pass = $false }

$allPass = $gate1Pass -and $gate2Pass -and $gate3Pass -and $gate4Pass

[ordered]@{
    all_quality_gates = $allPass
    gate1_oracle      = [ordered]@{ pass = $gate1Pass; details = $gate1Details }
    gate2_soak        = [ordered]@{ pass = $gate2Pass; summary = $soakSummary }
    gate3_zero_crash  = [ordered]@{ pass = $gate3Pass; dumps = $dumps.Count; app_errors = $appErrors.Count; sys_errors = $sysErrors.Count; orphan_etw = $orphanEtw }
    gate4_os_health   = [ordered]@{ pass = $gate4Pass; sfc_ok = $sfcOk; dism_ok = $dismOk }
}
