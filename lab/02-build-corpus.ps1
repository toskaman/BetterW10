<#
.SYNOPSIS
    Deterministic seeded corpus generator on D:\corpus for Windows 10 benchmarks.

.DESCRIPTION
    Generates a reproducible benchmark corpus with configurable -Scale and -Seed:
      - Small files (1-16KB, default 200,000 * Scale)
      - Medium files (1-10MB, default 500 * Scale)
      - Large files (default 4 x 1GB, scaled cleanly when Scale < 1)
      - Logs/EVTX corpus (real System32\Winevt\Logs copy + deterministic logs up to 2GB * Scale)
      - Long paths (\\?\ > 260 chars)
      - Unicode filenames (French accents, Japanese, Cyrillic, Greek/Symbols)
      - Symlinks (with automatic fallback if unprivileged)
    Can execute locally inside the VM or remotely from the host via -VMName.
#>
[CmdletBinding()]
param(
    [string]$RootPath = "D:\corpus",
    [int]$Seed = 20260401,
    [double]$Scale = 1.0,
    [int]$BaseSmallCount = 200000,
    [int]$BaseMediumCount = 500,
    [int]$BaseLargeCount = 4,
    [int]$LargeFileSizeMB = 1024,
    [int]$BaseLogsTotalMB = 2048,
    [string]$VMName = "",
    [string]$AdminUser = "LabAdmin",
    [string]$AdminPassword = "WinTurboLab!2026",
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if ($Scale -le 0) {
    throw "Scale must be > 0 (got $Scale)."
}

if ($VMName) {
    $secPass = ConvertTo-SecureString $AdminPassword -AsPlainText -Force
    $cred = [PSCredential]::new($AdminUser, $secPass)
    $selfText = [System.IO.File]::ReadAllText($PSCommandPath, [System.Text.UTF8Encoding]::new($false))
    Write-Host "[HOST->VM] Executing corpus builder inside '$VMName' (Scale=$Scale, Seed=$Seed)..." -ForegroundColor Cyan
    Invoke-Command -VMName $VMName -Credential $cred -ArgumentList @(
        $selfText, $RootPath, $Seed, $Scale, $BaseSmallCount, $BaseMediumCount,
        $BaseLargeCount, $LargeFileSizeMB, $BaseLogsTotalMB, [bool]$Clean
    ) -ScriptBlock {
        param($ScriptBody, $r, $sd, $sc, $sm, $md, $lg, $lgMb, $logMb, $doClean)
        Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
        $tmpScript = Join-Path $env:TEMP "win_turbo_build_corpus.ps1"
        [System.IO.File]::WriteAllText($tmpScript, $ScriptBody, [System.Text.UTF8Encoding]::new($true))
        try {
            & $tmpScript -RootPath $r -Seed $sd -Scale $sc -BaseSmallCount $sm -BaseMediumCount $md `
                -BaseLargeCount $lg -LargeFileSizeMB $lgMb -BaseLogsTotalMB $logMb -Clean:$doClean
        } finally {
            Remove-Item -LiteralPath $tmpScript -Force -ErrorAction SilentlyContinue
        }
    }
    return
}

$corpusHelperCode = @"
using System;
using System.IO;
using System.Text;

namespace BetterW10Lab
{
    public static class CorpusGen
    {
        private static byte[] CreatePatternBlock(int seed, int blockSize)
        {
            var rng = new Random(seed);
            var buf = new byte[blockSize];
            rng.NextBytes(buf);
            return buf;
        }

        public static long GenerateSmallFiles(string baseDir, int count, int seed)
        {
            Directory.CreateDirectory(baseDir);
            var rng = new Random(seed);
            var master = CreatePatternBlock(seed ^ 0x13572468, 65536);
            long totalBytes = 0;

            for (int i = 0; i < count; i++)
            {
                int bucket1 = i % 64;
                int bucket2 = (i / 64) % 64;
                string dir = Path.Combine(baseDir, "b" + bucket1.ToString("D2"), "s" + bucket2.ToString("D2"));
                if ((i % 64) == 0 || !Directory.Exists(dir))
                    Directory.CreateDirectory(dir);

                int size = rng.Next(1024, 16385);
                int offset = rng.Next(0, master.Length - size);
                string path = Path.Combine(dir, "sm_" + i.ToString("D7") + ".dat");
                using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 16384))
                {
                    fs.Write(master, offset, size);
                }
                totalBytes += size;
            }
            return totalBytes;
        }

        public static long GenerateSizedFiles(string baseDir, string prefix, int count, long minBytes, long maxBytes, int seed)
        {
            Directory.CreateDirectory(baseDir);
            var rng = new Random(seed);
            const int chunkSize = 1024 * 1024;
            var pattern = CreatePatternBlock(seed ^ 0x24681357, chunkSize);
            long totalBytes = 0;

            for (int i = 0; i < count; i++)
            {
                long size = minBytes == maxBytes
                    ? minBytes
                    : minBytes + (long)(rng.NextDouble() * (maxBytes - minBytes));

                string sub = Path.Combine(baseDir, "g" + (i % 16).ToString("D2"));
                Directory.CreateDirectory(sub);
                string path = Path.Combine(sub, prefix + "_" + i.ToString("D4") + ".bin");

                using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, chunkSize))
                {
                    long remaining = size;
                    int rot = (i * 4099) % chunkSize;
                    while (remaining > 0)
                    {
                        int toWrite = (int)Math.Min(remaining, chunkSize - rot);
                        fs.Write(pattern, rot, toWrite);
                        remaining -= toWrite;
                        rot = 0;
                    }
                }
                totalBytes += size;
            }
            return totalBytes;
        }

        public static long GenerateDeterministicLogs(string baseDir, long targetBytes, int seed)
        {
            Directory.CreateDirectory(baseDir);
            var rng = new Random(seed);
            string[] levels = new[] { "INFO", "WARN", "ERROR", "DEBUG" };
            string[] modules = new[] { "ntfs-index", "fast-copy", "fast-parse", "win-ui", "telemetry", "kernel-io" };
            var sb = new StringBuilder(1024 * 128);
            long written = 0;
            int fileIdx = 0;
            const long maxPerFile = 64L * 1024L * 1024L;

            while (written < targetBytes)
            {
                string path = Path.Combine(baseDir, "synth_" + fileIdx.ToString("D4") + ".log");
                long fileBytes = 0;
                using (var sw = new StreamWriter(path, false, new UTF8Encoding(false), 65536))
                {
                    long limit = Math.Min(maxPerFile, targetBytes - written);
                    while (fileBytes < limit)
                    {
                        sb.Clear();
                        for (int line = 0; line < 512 && fileBytes < limit; line++)
                        {
                            string lvl = levels[rng.Next(levels.Length)];
                            string mod = modules[rng.Next(modules.Length)];
                            int code = rng.Next(100, 999);
                            int lat = rng.Next(10, 25000);
                            string entry = string.Format(
                                "2026-04-01T{0:D2}:{1:D2}:{2:D2}.{3:D3}Z [{4}] {5} code={6} latency_us={7} msg=\"deterministic synthetic log payload seq={8}\"\n",
                                rng.Next(24), rng.Next(60), rng.Next(60), rng.Next(1000),
                                lvl, mod, code, lat, fileIdx * 100000 + line);
                            sb.Append(entry);
                            fileBytes += Encoding.UTF8.GetByteCount(entry);
                        }
                        sw.Write(sb.ToString());
                    }
                }
                written += fileBytes;
                fileIdx++;
            }
            return written;
        }
    }
}
"@

if (-not ("BetterW10Lab.CorpusGen" -as [type])) {
    Add-Type -TypeDefinition $corpusHelperCode -Language CSharp
}

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$driveRoot = Split-Path -Path $RootPath -Qualifier
if ($driveRoot -and (-not (Test-Path -LiteralPath "$driveRoot\"))) {
    throw "Target drive '$driveRoot' does not exist."
}

if ($Clean -and (Test-Path -LiteralPath $RootPath)) {
    Write-Host "[CLEAN] Removing existing corpus at $RootPath ..." -ForegroundColor Yellow
    cmd /c rd /s /q "$RootPath"
}

New-Item -ItemType Directory -Path $RootPath -Force | Out-Null

$smallCount = [int][math]::Max(1, [math]::Round($BaseSmallCount * $Scale))
$mediumCount = [int][math]::Max(1, [math]::Round($BaseMediumCount * $Scale))
$largeCount = [int][math]::Max(1, [math]::Round($BaseLargeCount * $Scale))
$effectiveLargeMB = if ($Scale -lt 0.25) { [int][math]::Max(16, [math]::Round($LargeFileSizeMB * $Scale)) } else { $LargeFileSizeMB }
$logsTargetBytes = [int64][math]::Max(1MB, [math]::Round($BaseLogsTotalMB * 1MB * $Scale))

Write-Host "[1/6] Generating $smallCount small files (1-16KB)..." -ForegroundColor Cyan
$smallBytes = [BetterW10Lab.CorpusGen]::GenerateSmallFiles((Join-Path $RootPath "small"), $smallCount, $Seed)

Write-Host "[2/6] Generating $mediumCount medium files (1-10MB)..." -ForegroundColor Cyan
$mediumBytes = [BetterW10Lab.CorpusGen]::GenerateSizedFiles((Join-Path $RootPath "medium"), "med", $mediumCount, 1MB, 10MB, $Seed + 1)

Write-Host "[3/6] Generating $largeCount large files (${effectiveLargeMB}MB each)..." -ForegroundColor Cyan
$largeFileBytes = [int64]$effectiveLargeMB * 1MB
$largeBytes = [BetterW10Lab.CorpusGen]::GenerateSizedFiles((Join-Path $RootPath "large"), "lg", $largeCount, $largeFileBytes, $largeFileBytes, $Seed + 2)

Write-Host "[4/6] Copying EVTX samples & generating deterministic logs (target ~$([math]::Round($logsTargetBytes / 1MB, 1)) MB)..." -ForegroundColor Cyan
$logsDir = Join-Path $RootPath "logs"
$evtxDest = Join-Path $logsDir "evtx"
New-Item -ItemType Directory -Path $evtxDest -Force | Out-Null

$evtxCopiedBytes = [int64]0
$evtxSrcDir = Join-Path $env:SystemRoot "System32\Winevt\Logs"
if (Test-Path -LiteralPath $evtxSrcDir) {
    $evtxFiles = Get-ChildItem -LiteralPath $evtxSrcDir -Filter "*.evtx" -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -gt 0 } |
        Sort-Object Length -Descending |
        Select-Object -First 25
    foreach ($f in $evtxFiles) {
        try {
            $dst = Join-Path $evtxDest $f.Name
            Copy-Item -LiteralPath $f.FullName -Destination $dst -Force -ErrorAction Stop
            $evtxCopiedBytes += $f.Length
        } catch {
            # Some locked live EVTX channels may reject direct copy without elevation/VSS; skip safely
        }
    }
}

$remainingLogBytes = [int64][math]::Max(1MB, $logsTargetBytes - $evtxCopiedBytes)
$synthLogBytes = [BetterW10Lab.CorpusGen]::GenerateDeterministicLogs((Join-Path $logsDir "text"), $remainingLogBytes, $Seed + 3)

Write-Host "[5/6] Generating long paths (>260 chars) & Unicode filenames ..." -ForegroundColor Cyan
$longBase = "\\?\" + (Join-Path $RootPath "longpaths")
$deepSegments = @(
    "segment_alpha_0123456789abcdef",
    "segment_beta_0123456789abcdef",
    "segment_gamma_0123456789abcdef",
    "segment_delta_0123456789abcdef",
    "segment_epsilon_0123456789abcdef",
    "segment_zeta_0123456789abcdef",
    "segment_eta_0123456789abcdef",
    "segment_theta_0123456789abcdef"
)
$deepPath = $longBase
foreach ($seg in $deepSegments) {
    $deepPath = [System.IO.Path]::Combine($deepPath, $seg)
}
[System.IO.Directory]::CreateDirectory($deepPath) | Out-Null
$longFilesCreated = 0
for ($i = 0; $i -lt 20; $i++) {
    $lpFile = [System.IO.Path]::Combine($deepPath, "longpath_deterministic_file_index_${i}_padding_abcdefghij.txt")
    if ($lpFile.Length -lt 280) {
        throw "Expected long path > 280 chars, got $($lpFile.Length)."
    }
    [System.IO.File]::WriteAllText($lpFile, "seed=$Seed;index=$i;len=$($lpFile.Length)`n", [System.Text.UTF8Encoding]::new($false))
    $longFilesCreated++
}

$unicodeDir = Join-Path $RootPath "unicode"
New-Item -ItemType Directory -Path $unicodeDir -Force | Out-Null
$unicodeNames = @(
    [regex]::Unescape("r\u00e9sum\u00e9_fran\u00e7ais_\u00e9\u00e0\u00f9\u00e7\u0153_01.txt"),
    [regex]::Unescape("\u65e5\u672c\u8a9e_\u30c6\u30b9\u30c8_\u30d5\u30a1\u30a4\u30eb_02.bin"),
    [regex]::Unescape("\u043a\u0438\u0440\u0438\u043b\u043b\u0438\u0446\u0430_\u0442\u0435\u0441\u0442_\u0436\u0443\u0440\u043d\u0430\u043b_03.log"),
    [regex]::Unescape("\u03b5\u03bb\u03bb\u03b7\u03bd\u03b9\u03ba\u03ac_\u03b1\u03b2\u03b3\u03b4_\u03b4\u03bf\u03ba\u03b9\u03bc\u03ae_04.dat"),
    "bench_$([char]::ConvertFromUtf32(0x1F680))_unicode_mix_05.txt"
)
foreach ($uname in $unicodeNames) {
    $upath = Join-Path $unicodeDir $uname
    [System.IO.File]::WriteAllText($upath, "unicode-deterministic-seed=$Seed;name=$uname`n", [System.Text.UTF8Encoding]::new($false))
}

Write-Host "[6/6] Creating symlinks (with unprivileged fallback)..." -ForegroundColor Cyan
$symDir = Join-Path $RootPath "symlinks"
New-Item -ItemType Directory -Path $symDir -Force | Out-Null
$symTargetFile = Join-Path $unicodeDir $unicodeNames[0]
$symTargetDir = $unicodeDir
$symlinkMode = "symlink"
$symlinkErrors = @()

try {
    $fileLink = Join-Path $symDir "link_to_unicode_file.txt"
    if (Test-Path -LiteralPath $fileLink) { Remove-Item -LiteralPath $fileLink -Force }
    New-Item -ItemType SymbolicLink -Path $fileLink -Target $symTargetFile -ErrorAction Stop | Out-Null

    $dirLink = Join-Path $symDir "link_to_unicode_dir"
    if (Test-Path -LiteralPath $dirLink) { cmd /c rmdir "$dirLink" 2>$null }
    New-Item -ItemType SymbolicLink -Path $dirLink -Target $symTargetDir -ErrorAction Stop | Out-Null
} catch {
    $symlinkErrors += $_.Exception.Message
    $symlinkMode = "junction_fallback"
    try {
        $juncDir = Join-Path $symDir "junction_to_unicode_dir"
        if (Test-Path -LiteralPath $juncDir) { cmd /c rmdir "$juncDir" 2>$null }
        New-Item -ItemType Junction -Path $juncDir -Target $symTargetDir -ErrorAction Stop | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $symDir "symlink_fallback.txt"), "Symlink unprivileged fallback: $($_.Exception.Message)`n")
    } catch {
        $symlinkMode = "marker_fallback"
        $symlinkErrors += $_.Exception.Message
        [System.IO.File]::WriteAllText((Join-Path $symDir "symlink_fallback.txt"), "Symlink+Junction fallback: $($_.Exception.Message)`n")
    }
}

$sw.Stop()
$manifest = [pscustomobject]@{
    schema_version    = 1
    seed              = $Seed
    scale             = $Scale
    root_path         = $RootPath
    created_utc       = (Get-Date).ToUniversalTime().ToString("o")
    elapsed_sec       = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    counts            = [pscustomobject]@{
        small_files     = $smallCount
        medium_files    = $mediumCount
        large_files     = $largeCount
        long_path_files = $longFilesCreated
        unicode_files   = $unicodeNames.Count
        symlink_mode    = $symlinkMode
    }
    bytes             = [pscustomobject]@{
        small_bytes      = $smallBytes
        medium_bytes     = $mediumBytes
        large_bytes      = $largeBytes
        evtx_bytes       = $evtxCopiedBytes
        synth_log_bytes  = $synthLogBytes
        total_approx     = ($smallBytes + $mediumBytes + $largeBytes + $evtxCopiedBytes + $synthLogBytes)
    }
    symlink_warnings  = $symlinkErrors
}

$manifestPath = Join-Path $RootPath "_manifest.json"
$manifestJson = $manifest | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText($manifestPath, $manifestJson, [System.Text.UTF8Encoding]::new($false))

Write-Host "[OK] Corpus ready at $RootPath in $($manifest.elapsed_sec)s (Manifest: $manifestPath)" -ForegroundColor Green
