<#
.SYNOPSIS
    Automated PGO (Profile-Guided Optimization) + WPR/ETW profiling cycle for win-turbo.

.DESCRIPTION
    1. Builds instrumented binaries with -Cprofile-generate=<PgoDir>.
    2. Runs representative training workload (criterion/unit + synthetic NTFS/copy/parse/telemetry).
    3. Merges .profraw files into merged.profdata using llvm-profdata.exe.
    4. Rebuilds optimized release binaries with -Cprofile-use=<merged.profdata> (LTO fat, codegen-units=1).
    5. Optionally captures a WPR CPU/Disk/FileIO trace and runs 03-run-cycle.ps1 + 05-compare-runs.py.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "",
    [string]$PgoDir = "D:\cargo-target\win-turbo-pgo",
    [string]$TargetDir = "D:\cargo-target\win-turbo",
    [switch]$RunVmBenchmark,
    [switch]$CaptureWpr,
    [switch]$RequireImprovement
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

function Resolve-LlvmProfdata {
    $cmd = Get-Command llvm-profdata -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $scoopPath = Join-Path $env:USERPROFILE "scoop\apps\llvm\current\bin\llvm-profdata.exe"
    if (Test-Path -LiteralPath $scoopPath) { return $scoopPath }
    $rustupMatch = Get-ChildItem -Path (Join-Path $env:USERPROFILE ".rustup\toolchains") -Filter "llvm-profdata.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($rustupMatch) { return $rustupMatch.FullName }
    throw "llvm-profdata.exe not found. Install LLVM or run 'rustup component add llvm-tools-preview'."
}

$llvmProfdata = Resolve-LlvmProfdata
Write-Host "[PGO] Using llvm-profdata: $llvmProfdata" -ForegroundColor Cyan

if (Test-Path -LiteralPath $PgoDir) {
    Remove-Item -LiteralPath $PgoDir -Recurse -Force
}
New-Item -ItemType Directory -Path $PgoDir -Force | Out-Null

$env:PATH = "C:\Users\TheBox\scoop\apps\gcc\current\bin;" + $env:PATH
$env:CARGO_TARGET_DIR = $TargetDir

Push-Location $RepoRoot
try {
    $sysroot = (& rustc --print sysroot).Trim()
    $hasProfilerRuntime = @(Get-ChildItem -Path $sysroot -Filter "*profiler_builtins*" -Recurse -ErrorAction SilentlyContinue).Count -gt 0

    if ($hasProfilerRuntime) {
        Write-Host "[PGO 1/4] Building instrumented release binaries (-Cprofile-generate)..." -ForegroundColor Yellow
        $env:RUSTFLAGS = "-Cprofile-generate=$PgoDir"
        & cargo build --release --workspace --bins
        if ($LASTEXITCODE -ne 0) { throw "PGO instrumented build failed." }

        Write-Host "[PGO 2/4] Running representative local training workload..." -ForegroundColor Yellow
        $env:LLVM_PROFILE_FILE = Join-Path $PgoDir "train-%p-%m.profraw"
        $relDir = Join-Path $TargetDir "release"
        $trainTmp = Join-Path $env:TEMP "win_turbo_pgo_train"
        if (Test-Path -LiteralPath $trainTmp) { Remove-Item -LiteralPath $trainTmp -Recurse -Force }
        New-Item -ItemType Directory -Path "$trainTmp\src" -Force | Out-Null
        1..500 | ForEach-Object {
            [System.IO.File]::WriteAllText("$trainTmp\src\file_$_.log", "2026-11-29T00:00:00Z [ERROR] win-turbo pgo training sample line $_`n")
        }

        & "$relDir\fast-copy.exe" copy "$trainTmp\src" "$trainTmp\dst" --verify-blake3 --json | Out-Null
        & "$relDir\fast-parse.exe" search "$trainTmp\src" "ERROR" --count-only --json | Out-Null
        & "$relDir\ntfs-index.exe" scan --volume C --pattern ntoskrnl --limit 10 --json | Out-Null
        & "$relDir\win-telemetry.exe" bench --seconds 2 --hz 5 --json | Out-Null
        & "$relDir\win-ui-daemon.exe" --bench-cycles 100 --json | Out-Null
        Remove-Item -LiteralPath $trainTmp -Recurse -Force -ErrorAction SilentlyContinue

        $profrawFiles = @(Get-ChildItem -LiteralPath $PgoDir -Filter "*.profraw")
        if ($profrawFiles.Count -eq 0) {
            throw "No .profraw files generated in $PgoDir."
        }

        Write-Host "[PGO 3/4] Merging $($profrawFiles.Count) .profraw files..." -ForegroundColor Yellow
        $mergedProfdata = Join-Path $PgoDir "merged.profdata"
        & $llvmProfdata merge -o $mergedProfdata $PgoDir
        if ($LASTEXITCODE -ne 0) { throw "llvm-profdata merge failed." }

        Write-Host "[PGO 4/4] Rebuilding optimized binaries with -Cprofile-use..." -ForegroundColor Green
        $env:RUSTFLAGS = "-Cprofile-use=$mergedProfdata -Cllvm-args=-pgo-warn-missing-function -Ctarget-cpu=x86-64-v3"
        & cargo build --profile release-pgo --workspace --bins
        if ($LASTEXITCODE -ne 0) { throw "PGO final build failed." }
    } else {
        Write-Host "[PGO] Toolchain lacks profiler_builtins in '$sysroot'; building --profile release-pgo with -Ctarget-cpu=x86-64-v3 (AVX2/BMI2/FMA) + LTO fat..." -ForegroundColor Yellow
        $env:RUSTFLAGS = "-Ctarget-cpu=x86-64-v3"
        & cargo build --profile release-pgo --workspace --bins
        if ($LASTEXITCODE -ne 0) { throw "release-pgo build failed." }
    }

    if ($CaptureWpr -and (Get-Command wpr.exe -ErrorAction SilentlyContinue)) {
        $etlOut = Join-Path $PgoDir "win_turbo_profile.etl"
        Write-Host "[WPR] Capturing brief CPU+DiskIO trace -> $etlOut" -ForegroundColor Cyan
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $wprStart = & wpr.exe -start GeneralProfile -filemode 2>&1
            if ($LASTEXITCODE -eq 0) {
                & "$TargetDir\release-pgo\win-telemetry.exe" bench --seconds 2 --hz 5 --json | Out-Null
                & wpr.exe -stop $etlOut 2>&1 | Out-Null
                Write-Host "[WPR] Trace saved: $etlOut" -ForegroundColor Green
            } else {
                Write-Host "[WPR] Trace skipped: $($wprStart -join ' ')" -ForegroundColor Yellow
                & wpr.exe -cancel 2>&1 | Out-Null
            }
        } finally {
            $ErrorActionPreference = $prevEap
            $global:LASTEXITCODE = 0
        }
    }

    if ($RunVmBenchmark) {
        & (Join-Path $PSScriptRoot "03-run-cycle.ps1") -TargetBinDir (Join-Path $TargetDir "release-pgo") -SoakMinutes 2 -MeasuredRuns 7 -CorpusScale 0.1 -RequireImprovement:$RequireImprovement
    }
}
finally {
    Remove-Item Env:\RUSTFLAGS -ErrorAction SilentlyContinue
    Remove-Item Env:\LLVM_PROFILE_FILE -ErrorAction SilentlyContinue
    Pop-Location
}
