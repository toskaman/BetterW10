#Requires -Version 5.1
<#
.SYNOPSIS
    Runs live PC 2 Windows 10 benchmarks and read-only WinTurbo subsystem audits.
.DESCRIPTION
    Collects hardware/OS metadata, executes 6 real-world benchmark pairs
    (1 warmup + $Runs measured iterations each), gathers read-only audit snapshots
    from WinTurbo binaries and WinTurbo* tasks/services, writes structured JSON,
    and prints a concise summary table.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\lab\bench-pc2.ps1 -BinDir C:\win-turbo\bin -Runs 5
#>
[CmdletBinding()]
param(
    [string]$BinDir = "C:\win-turbo\bin",
    [string]$OutputJson = "C:\win-turbo\pc2-bench-results.json",
    [ValidateRange(1, 100)]
    [int]$Runs = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-Percentile {
    param(
        [double[]]$Values,
        [double]$Percentile
    )
    $arr = @($Values)
    if ($arr.Count -eq 0) { return 0.0 }
    $sorted = @($arr | Sort-Object)
    if ($sorted.Count -eq 1) { return [Math]::Round([double]$sorted[0], 3) }
    $rank = ($Percentile / 100.0) * ($sorted.Count - 1)
    $lower = [int][Math]::Floor($rank)
    $upper = [int][Math]::Ceiling($rank)
    if ($lower -eq $upper) { return [Math]::Round([double]$sorted[$lower], 3) }
    $weight = $rank - $lower
    $interp = [double]$sorted[$lower] + ([double]$sorted[$upper] - [double]$sorted[$lower]) * $weight
    return [Math]::Round($interp, 3)
}

function Invoke-NativeQuiet {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [int]$MaxSuccessExitCode = 0
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $global:LASTEXITCODE = 0
        $out = & $FilePath @Arguments 2>&1
        $code = [int]$global:LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -gt $MaxSuccessExitCode -or $code -lt 0) {
        $msg = (@($out) -join "`n").Trim()
        if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
        throw "Command '$FilePath $($Arguments -join ' ')' exited with code $code. $msg"
    }
}

function Measure-Workload {
    param(
        [scriptblock]$Action,
        [scriptblock]$BeforeEach = $null,
        [int]$MeasuredRuns = 5
    )
    # Warmup run
    if ($null -ne $BeforeEach) { & $BeforeEach }
    & $Action

    $samples = New-Object 'System.Collections.Generic.List[double]'
    for ($i = 0; $i -lt $MeasuredRuns; $i++) {
        if ($null -ne $BeforeEach) { & $BeforeEach }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $Action
        $sw.Stop()
        $samples.Add([Math]::Round($sw.Elapsed.TotalMilliseconds, 3))
    }

    $arr = [double[]]$samples.ToArray()
    $sorted = @($arr | Sort-Object)
    return [ordered]@{
        runs       = $MeasuredRuns
        p50_ms     = Get-Percentile -Values $arr -Percentile 50
        p95_ms     = Get-Percentile -Values $arr -Percentile 95
        min_ms     = [Math]::Round([double]$sorted[0], 3)
        max_ms     = [Math]::Round([double]$sorted[$sorted.Count - 1], 3)
        samples_ms = $arr
    }
}

function New-BenchmarkComparison {
    param(
        [string]$Id,
        [string]$Label,
        [string]$NativeDesc,
        [string]$RustDesc,
        [object]$NativeStats = $null,
        [scriptblock]$NativeAction = $null,
        [scriptblock]$NativeBeforeEach = $null,
        [string]$RustExePath,
        [scriptblock]$RustAction,
        [scriptblock]$RustBeforeEach = $null,
        [int]$MeasuredRuns = 5
    )

    Write-Host "[BENCH] $Label ..."
    $nativeResult = $NativeStats
    $rustResult = $null
    $status = "ok"
    $errMsg = $null

    try {
        if ($null -eq $nativeResult) {
            $nativeResult = Measure-Workload -Action $NativeAction -BeforeEach $NativeBeforeEach -MeasuredRuns $MeasuredRuns
        }
        if (-not (Test-Path -LiteralPath $RustExePath)) {
            throw "Binary not found: $RustExePath"
        }
        $rustResult = Measure-Workload -Action $RustAction -BeforeEach $RustBeforeEach -MeasuredRuns $MeasuredRuns
    }
    catch {
        $status = "error"
        $errMsg = $_.Exception.Message
        Write-Warning "[BENCH FAIL] ${Label}: $errMsg"
    }

    $speedupP50 = $null
    $speedupP95 = $null
    if ($status -eq "ok" -and $null -ne $nativeResult -and $null -ne $rustResult) {
        if ([double]$rustResult.p50_ms -gt 0.0) {
            $speedupP50 = [Math]::Round([double]$nativeResult.p50_ms / [double]$rustResult.p50_ms, 2)
        }
        if ([double]$rustResult.p95_ms -gt 0.0) {
            $speedupP95 = [Math]::Round([double]$nativeResult.p95_ms / [double]$rustResult.p95_ms, 2)
        }
    }

    return [ordered]@{
        id           = $Id
        label        = $Label
        status       = $status
        error        = $errMsg
        native_cmd   = $NativeDesc
        rust_cmd     = $RustDesc
        native       = $nativeResult
        rust         = $rustResult
        speedup      = $speedupP50
        speedup_p95  = $speedupP95
    }
}

function Invoke-AuditSnapshot {
    param(
        [string]$Name,
        [string]$ExePath,
        [string[]]$Arguments = @(),
        [switch]$ParseJson
    )
    if (-not (Test-Path -LiteralPath $ExePath)) {
        return [ordered]@{
            name       = $Name
            status     = "missing"
            exit_code  = $null
            elapsed_ms = 0.0
            output     = "Binary not found: $ExePath"
        }
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $global:LASTEXITCODE = 0
        $rawLines = & $ExePath @Arguments 2>&1
        $exitCode = [int]$global:LASTEXITCODE
    }
    catch {
        $rawLines = @($_.Exception.Message)
        $exitCode = -1
    }
    finally {
        $ErrorActionPreference = $prevEap
        $sw.Stop()
    }

    $text = (@($rawLines | ForEach-Object { $_.ToString() }) -join "`n").Trim()
    $parsed = $null
    if ($ParseJson -and -not [string]::IsNullOrWhiteSpace($text)) {
        try {
            $parsed = $text | ConvertFrom-Json
        }
        catch {
            $parsed = $null
        }
    }

    return [ordered]@{
        name       = $Name
        status     = if ($exitCode -eq 0) { "ok" } else { "nonzero" }
        exit_code  = $exitCode
        elapsed_ms = [Math]::Round($sw.Elapsed.TotalMilliseconds, 3)
        data       = $parsed
        raw_output = if ($null -ne $parsed) { $null } else { $text }
    }
}

function New-TempLogFile {
    param(
        [string]$Path,
        [int]$TotalLines = 200000,
        [int]$ErrorLines = 500
    )
    $errorInterval = [int][Math]::Floor($TotalLines / $ErrorLines)
    $infoLine = "2026-12-02T12:00:00Z INFO  worker=04 status=ok msg=tick"
    $errLine  = "2026-12-02T12:00:00Z ERROR worker=04 code=E503 msg=fail"
    $enc = [System.Text.UTF8Encoding]::new($false)
    $writer = New-Object System.IO.StreamWriter($Path, $false, $enc, 65536)
    try {
        $errWritten = 0
        for ($i = 1; $i -le $TotalLines; $i++) {
            if ($errWritten -lt $ErrorLines -and ($i % $errorInterval) -eq 0) {
                $writer.WriteLine($errLine)
                $errWritten++
            }
            else {
                $writer.WriteLine($infoLine)
            }
        }
    }
    finally {
        $writer.Dispose()
    }
}

function New-TempBinaryFile {
    param(
        [string]$Path,
        [int]$SizeMiB = 16
    )
    $chunkSize = 1024 * 1024
    $buffer = New-Object byte[] $chunkSize
    $rng = [System.Random]::new(42)
    $pattern = [System.Text.Encoding]::ASCII.GetBytes("WinTurbo-PC2-Benchmark-Payload-Block-0123456789ABCDEF`r`n")
    $half = [int]($chunkSize / 2)
    for ($offset = 0; $offset -lt $half; $offset += $pattern.Length) {
        $copyLen = [Math]::Min($pattern.Length, $half - $offset)
        [Array]::Copy($pattern, 0, $buffer, $offset, $copyLen)
    }
    $randHalf = New-Object byte[] ($chunkSize - $half)
    $rng.NextBytes($randHalf)
    [Array]::Copy($randHalf, 0, $buffer, $half, $randHalf.Length)

    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        for ($i = 0; $i -lt $SizeMiB; $i++) {
            $fs.Write($buffer, 0, $buffer.Length)
        }
        $fs.Flush()
    }
    finally {
        $fs.Dispose()
    }
}

$resolvedBinDir = [System.IO.Path]::GetFullPath($BinDir)
$benchRoot = Join-Path $env:TEMP "wt-bench"

try {
    # 1. Gather system info
    Write-Host "[SYS] Gathering hardware and OS metadata..."
    $cs = @(Get-CimInstance -ClassName Win32_ComputerSystem)[0]
    $cpu = @(Get-CimInstance -ClassName Win32_Processor)[0]
    $os = @(Get-CimInstance -ClassName Win32_OperatingSystem)[0]

    $systemInfo = [ordered]@{
        timestamp_utc      = [DateTime]::UtcNow.ToString("o")
        hostname           = $env:COMPUTERNAME
        manufacturer       = [string]$cs.Manufacturer
        model              = [string]$cs.Model
        total_ram_gb       = [Math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 2)
        cpu_name           = ([string]$cpu.Name).Trim()
        cpu_cores          = [int]$cpu.NumberOfCores
        cpu_logical        = [int]$cpu.NumberOfLogicalProcessors
        cpu_max_clock_mhz  = [int]$cpu.MaxClockSpeed
        os_caption         = ([string]$os.Caption).Trim()
        os_version         = [string]$os.Version
        os_build           = [string]$os.BuildNumber
        os_arch            = [string]$os.OSArchitecture
        ps_version         = $PSVersionTable.PSVersion.ToString()
        bin_dir            = $resolvedBinDir
        runs               = $Runs
    }

    # Prepare temporary benchmark workspace
    if (Test-Path -LiteralPath $benchRoot) {
        Remove-Item -LiteralPath $benchRoot -Recurse -Force
    }
    New-Item -ItemType Directory -Path $benchRoot -Force | Out-Null

    $logFile = Join-Path $benchRoot "sample.log"
    $copySrcDir = Join-Path $benchRoot "src"
    $copyDstNativeDir = Join-Path $benchRoot "dst-native"
    $copyDstRustDir = Join-Path $benchRoot "dst-rust"
    $archiveDir = Join-Path $benchRoot "archive"
    New-Item -ItemType Directory -Path $copySrcDir, $copyDstNativeDir, $copyDstRustDir, $archiveDir -Force | Out-Null

    $file16m = Join-Path $copySrcDir "test16m.bin"
    $copyDstNativeFile = Join-Path $copyDstNativeDir "test16m.bin"
    $copyDstRustFile = Join-Path $copyDstRustDir "test16m.bin"
    $zipNativeOut = Join-Path $archiveDir "out-native.zip"
    $zipRustOut = Join-Path $archiveDir "out-rust.zip"

    Write-Host "[PREP] Generating 10 MiB sample.log (200k lines, 500 ERROR) and 16 MiB test16m.bin..."
    New-TempLogFile -Path $logFile -TotalLines 200000 -ErrorLines 500
    New-TempBinaryFile -Path $file16m -SizeMiB 16

    $ntfsIndexExe    = Join-Path $resolvedBinDir "ntfs-index.exe"
    $fastParseExe    = Join-Path $resolvedBinDir "fast-parse.exe"
    $winTelemetryExe = Join-Path $resolvedBinDir "win-telemetry.exe"
    $wtExe           = Join-Path $resolvedBinDir "wt.exe"
    $fastCopyExe     = Join-Path $resolvedBinDir "fast-copy.exe"
    $winCompressExe  = Join-Path $resolvedBinDir "win-compress.exe"

    # 2. Run 6 real workloads (1 warmup + $Runs measured)
    $benchmarks = New-Object 'System.Collections.Generic.List[object]'

    # Workload 1: File Search
    $benchmarks.Add((New-BenchmarkComparison `
        -Id "file_search" `
        -Label "File Search (*.dll)" `
        -NativeDesc 'cmd /c "dir /s /b C:\Windows\System32\*.dll >nul"' `
        -RustDesc 'ntfs-index.exe query -p ".dll" -l 200 --json' `
        -NativeAction {
            Invoke-NativeQuiet -FilePath "cmd.exe" -Arguments @("/c", "dir /s /b C:\Windows\System32\*.dll >nul")
        } `
        -RustExePath $ntfsIndexExe `
        -RustAction {
            Invoke-NativeQuiet -FilePath $ntfsIndexExe -Arguments @("query", "-p", ".dll", "-l", "200", "--json")
        } `
        -MeasuredRuns $Runs))

    # Workload 2: Log Search
    $benchmarks.Add((New-BenchmarkComparison `
        -Id "log_search" `
        -Label "Log Search (10 MiB / 200k lines)" `
        -NativeDesc 'findstr /I "ERROR" sample.log >nul' `
        -RustDesc 'fast-parse.exe search sample.log "ERROR" --count-only --json' `
        -NativeAction {
            Invoke-NativeQuiet -FilePath "cmd.exe" -Arguments @("/c", "findstr /I `"ERROR`" `"$logFile`" >nul")
        } `
        -RustExePath $fastParseExe `
        -RustAction {
            Invoke-NativeQuiet -FilePath $fastParseExe -Arguments @("search", $logFile, "ERROR", "--count-only", "--json")
        } `
        -MeasuredRuns $Runs))

    # Workload 3: Telemetry
    $benchmarks.Add((New-BenchmarkComparison `
        -Id "telemetry" `
        -Label "Telemetry (OS + Top 20 procs)" `
        -NativeDesc "Get-CimInstance Win32_OperatingSystem; Get-Process | Select -First 20" `
        -RustDesc "win-telemetry.exe snapshot --top 20 --json" `
        -NativeAction {
            Get-CimInstance -ClassName Win32_OperatingSystem | Out-Null
            Get-Process | Select-Object -First 20 | Out-Null
        } `
        -RustExePath $winTelemetryExe `
        -RustAction {
            Invoke-NativeQuiet -FilePath $winTelemetryExe -Arguments @("snapshot", "--top", "20", "--json")
        } `
        -MeasuredRuns $Runs))

    # Workload 4: Hashing (16 MiB) - SHA-256 and BLAKE3 vs Get-FileHash SHA256
    $hashSha256Bench = New-BenchmarkComparison `
        -Id "hash_sha256" `
        -Label "Hash 16 MiB (SHA-256)" `
        -NativeDesc "Get-FileHash -Algorithm SHA256" `
        -RustDesc "wt.exe hash test16m.bin --algo sha256 --json" `
        -NativeAction {
            Get-FileHash -LiteralPath $file16m -Algorithm SHA256 | Out-Null
        } `
        -RustExePath $wtExe `
        -RustAction {
            Invoke-NativeQuiet -FilePath $wtExe -Arguments @("hash", $file16m, "--algo", "sha256", "--json")
        } `
        -MeasuredRuns $Runs
    $benchmarks.Add($hashSha256Bench)

    $benchmarks.Add((New-BenchmarkComparison `
        -Id "hash_blake3" `
        -Label "Hash 16 MiB (BLAKE3 vs SHA-256)" `
        -NativeDesc "Get-FileHash -Algorithm SHA256" `
        -RustDesc "wt.exe hash test16m.bin --algo blake3 --json" `
        -NativeStats $hashSha256Bench.native `
        -RustExePath $wtExe `
        -RustAction {
            Invoke-NativeQuiet -FilePath $wtExe -Arguments @("hash", $file16m, "--algo", "blake3", "--json")
        } `
        -MeasuredRuns $Runs))

    # Workload 5: File Copy (16 MiB)
    $benchmarks.Add((New-BenchmarkComparison `
        -Id "file_copy" `
        -Label "File Copy (16 MiB)" `
        -NativeDesc "robocopy /MT:4 test16m.bin" `
        -RustDesc "fast-copy.exe copy test16m.bin --json" `
        -NativeBeforeEach {
            if (Test-Path -LiteralPath $copyDstNativeFile) {
                Remove-Item -LiteralPath $copyDstNativeFile -Force
            }
        } `
        -NativeAction {
            Invoke-NativeQuiet -FilePath "robocopy.exe" -Arguments @(
                $copySrcDir, $copyDstNativeDir, "test16m.bin",
                "/MT:4", "/NFL", "/NDL", "/NJH", "/NJS", "/NC", "/NS", "/NP"
            ) -MaxSuccessExitCode 7
        } `
        -RustExePath $fastCopyExe `
        -RustBeforeEach {
            if (Test-Path -LiteralPath $copyDstRustFile) {
                Remove-Item -LiteralPath $copyDstRustFile -Force
            }
        } `
        -RustAction {
            Invoke-NativeQuiet -FilePath $fastCopyExe -Arguments @("copy", $file16m, $copyDstRustFile, "--json")
        } `
        -MeasuredRuns $Runs))

    # Workload 6: Archive Pack (16 MiB)
    $benchmarks.Add((New-BenchmarkComparison `
        -Id "archive_pack" `
        -Label "Archive Pack (16 MiB ZIP)" `
        -NativeDesc "Compress-Archive -Force" `
        -RustDesc "win-compress.exe pack test16m.bin out.zip" `
        -NativeBeforeEach {
            if (Test-Path -LiteralPath $zipNativeOut) {
                Remove-Item -LiteralPath $zipNativeOut -Force
            }
        } `
        -NativeAction {
            Compress-Archive -LiteralPath $file16m -DestinationPath $zipNativeOut -Force
        } `
        -RustExePath $winCompressExe `
        -RustBeforeEach {
            if (Test-Path -LiteralPath $zipRustOut) {
                Remove-Item -LiteralPath $zipRustOut -Force
            }
        } `
        -RustAction {
            Invoke-NativeQuiet -FilePath $winCompressExe -Arguments @("pack", $file16m, $zipRustOut)
        } `
        -MeasuredRuns $Runs))

    # 3. Read-only audit snapshots + WinTurbo* tasks/services
    Write-Host "[AUDIT] Collecting read-only WinTurbo audit snapshots..."
    $audits = [ordered]@{
        win_power_audit            = Invoke-AuditSnapshot -Name "win-power audit" -ExePath (Join-Path $resolvedBinDir "win-power.exe") -Arguments @("audit")
        win_net_audit              = Invoke-AuditSnapshot -Name "win-net audit" -ExePath (Join-Path $resolvedBinDir "win-net.exe") -Arguments @("audit")
        win_io_boost_audit         = Invoke-AuditSnapshot -Name "win-io-boost audit" -ExePath (Join-Path $resolvedBinDir "win-io-boost.exe") -Arguments @("audit")
        win_explorer_fix_audit     = Invoke-AuditSnapshot -Name "win-explorer-fix audit" -ExePath (Join-Path $resolvedBinDir "win-explorer-fix.exe") -Arguments @("audit")
        win_explorer_fix_shares    = Invoke-AuditSnapshot -Name "win-explorer-fix scan-shares --json" -ExePath (Join-Path $resolvedBinDir "win-explorer-fix.exe") -Arguments @("scan-shares", "--json") -ParseJson
        win_mem_status             = Invoke-AuditSnapshot -Name "win-mem status" -ExePath (Join-Path $resolvedBinDir "win-mem.exe") -Arguments @("status")
        win_guard_status           = Invoke-AuditSnapshot -Name "win-guard status" -ExePath (Join-Path $resolvedBinDir "win-guard.exe") -Arguments @("status")
        win_scheduler_status       = Invoke-AuditSnapshot -Name "win-scheduler status" -ExePath (Join-Path $resolvedBinDir "win-scheduler.exe") -Arguments @("status")
    }

    $servicesList = New-Object 'System.Collections.Generic.List[object]'
    foreach ($svc in @(Get-Service -Name "WinTurbo*" -ErrorAction SilentlyContinue)) {
        $servicesList.Add([ordered]@{
            name         = $svc.Name
            display_name = $svc.DisplayName
            status       = $svc.Status.ToString()
            start_type   = $svc.StartType.ToString()
        })
    }

    $tasksList = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($task in @(Get-ScheduledTask -TaskName "WinTurbo*" -ErrorAction SilentlyContinue)) {
            $tasksList.Add([ordered]@{
                task_name = $task.TaskName
                task_path = $task.TaskPath
                state     = $task.State.ToString()
            })
        }
    }
    catch {
        $tasksList.Add([ordered]@{ error = $_.Exception.Message })
    }

    $report = [ordered]@{
        schema_version = 1
        system         = $systemInfo
        benchmarks     = $benchmarks.ToArray()
        audits         = $audits
        winturbo_state = [ordered]@{
            services = $servicesList.ToArray()
            tasks    = $tasksList.ToArray()
        }
    }

    # 5. Write JSON & print concise summary table
    $outFullPath = [System.IO.Path]::GetFullPath($OutputJson)
    $outDir = Split-Path -Parent $outFullPath
    if (-not [string]::IsNullOrWhiteSpace($outDir) -and -not (Test-Path -LiteralPath $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $jsonText = $report | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($outFullPath, $jsonText, [System.Text.UTF8Encoding]::new($false))
    Write-Host ""
    Write-Host "[SAVED] Benchmark JSON written to $outFullPath"
    Write-Host ""

    $summaryRows = foreach ($b in $benchmarks) {
        [PSCustomObject]@{
            Workload    = $b.label
            Native_p50  = if ($null -ne $b.native) { "{0:N2} ms" -f [double]$b.native.p50_ms } else { "ERR" }
            Rust_p50    = if ($null -ne $b.rust)   { "{0:N2} ms" -f [double]$b.rust.p50_ms }   else { "ERR" }
            Native_p95  = if ($null -ne $b.native) { "{0:N2} ms" -f [double]$b.native.p95_ms } else { "ERR" }
            Rust_p95    = if ($null -ne $b.rust)   { "{0:N2} ms" -f [double]$b.rust.p95_ms }   else { "ERR" }
            Speedup_p50 = if ($null -ne $b.speedup) { "{0:N2}x" -f [double]$b.speedup }        else { "-" }
            Status      = $b.status
        }
    }

    Write-Host ("=== BetterW10 PC 2 Benchmark Summary ({0} | {1} GB RAM | {2} runs) ===" -f $systemInfo.cpu_name, $systemInfo.total_ram_gb, $Runs)
    $summaryRows | Format-Table -AutoSize | Out-String | Write-Host
}
finally {
    # 4. Always clean up temporary benchmark data
    if (Test-Path -LiteralPath $benchRoot) {
        Remove-Item -LiteralPath $benchRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
