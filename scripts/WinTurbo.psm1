#Requires -Version 5.1
<#
.SYNOPSIS
    Opt-in PowerShell accelerator module backed by WinTurbo's native Rust binary (`wt.exe`).
.DESCRIPTION
    Provides fast multi-threaded drop-in wrappers for file hashing, zip archiving, NTFS index search,
    and SIMD/mmap text search without touching System32 or overriding system PATH tools like find.exe/sort.exe.
#>

Set-StrictMode -Version Latest

function Resolve-WinTurboExecutable {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $candidates = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($env:WINTURBO_WT_PATH)) {
        $candidates.Add($env:WINTURBO_WT_PATH)
    }

    $repoRoot = Split-Path -Path $PSScriptRoot -Parent
    if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
        $candidates.Add((Join-Path -Path $env:CARGO_TARGET_DIR -ChildPath 'release\wt.exe'))
        $candidates.Add((Join-Path -Path $env:CARGO_TARGET_DIR -ChildPath 'debug\wt.exe'))
    }

    $cargoCfg = Join-Path -Path $repoRoot -ChildPath '.cargo\config.toml'
    if (Test-Path -LiteralPath $cargoCfg -PathType Leaf) {
        $cfgText = Get-Content -LiteralPath $cargoCfg -Raw -ErrorAction SilentlyContinue
        if ($cfgText -match '(?m)^\s*target-dir\s*=\s*"([^"]+)"') {
            $cfgTarget = $Matches[1]
            if (-not [System.IO.Path]::IsPathRooted($cfgTarget)) {
                $cfgTarget = Join-Path -Path $repoRoot -ChildPath $cfgTarget
            }
            $candidates.Add((Join-Path -Path $cfgTarget -ChildPath 'release\wt.exe'))
            $candidates.Add((Join-Path -Path $cfgTarget -ChildPath 'debug\wt.exe'))
        }
    }

    $candidates.Add((Join-Path -Path $repoRoot -ChildPath 'bin\wt.exe'))
    $candidates.Add((Join-Path -Path $repoRoot -ChildPath 'target\release\wt.exe'))
    $candidates.Add((Join-Path -Path $repoRoot -ChildPath 'target\debug\wt.exe'))
    $candidates.Add((Join-Path -Path $PSScriptRoot -ChildPath 'wt.exe'))

    foreach ($candidate in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $candidate).ProviderPath
        }
    }

    throw "WinTurbo executable 'wt.exe' not found. Build it with 'cargo build --release -p win-cli-shims' or set `$env:WINTURBO_WT_PATH."
}

function Get-FastFileHash {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(ParameterSetName = 'Path', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string[]]$Path,

        [Parameter(ParameterSetName = 'LiteralPath', Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('PSPath', 'FullName')]
        [string[]]$LiteralPath,

        [Parameter(ParameterSetName = 'Stream', Mandatory = $true)]
        [System.IO.Stream]$InputStream,

        [Parameter(Position = 1)]
        [ValidateSet('SHA1', 'SHA256', 'SHA384', 'SHA512', 'MD5', 'BLAKE3')]
        [string]$Algorithm = 'SHA256',

        [Parameter()]
        [ValidateRange(1, 256)]
        [int]$Threads
    )

    begin {
        $delegateToBuiltin = ($PSCmdlet.ParameterSetName -eq 'Stream') -or
            $PSBoundParameters.ContainsKey('InputStream') -or
            ($Algorithm -in @('MD5', 'SHA1', 'SHA384', 'SHA512'))
        if (-not $delegateToBuiltin) {
            $wtExe = Resolve-WinTurboExecutable
            $algoArg = $Algorithm.ToLowerInvariant()
        }
    }

    process {
        if ($delegateToBuiltin) {
            if (($PSCmdlet.ParameterSetName -eq 'Stream' -or $PSBoundParameters.ContainsKey('InputStream')) -and $Algorithm -eq 'BLAKE3') {
                throw "Algorithm 'BLAKE3' is not supported with -InputStream."
            }
            if ($PSBoundParameters.ContainsKey('Threads')) {
                $delegateParams = @{}
                foreach ($key in $PSBoundParameters.Keys) {
                    if ($key -ne 'Threads') {
                        $delegateParams[$key] = $PSBoundParameters[$key]
                    }
                }
                Microsoft.PowerShell.Utility\Get-FileHash @delegateParams
            } else {
                Microsoft.PowerShell.Utility\Get-FileHash @PSBoundParameters
            }
        } else {
            $targets = New-Object System.Collections.Generic.List[string]

            if ($PSCmdlet.ParameterSetName -eq 'LiteralPath') {
                foreach ($lp in $LiteralPath) {
                    $resolved = Resolve-Path -LiteralPath $lp -ErrorAction Stop
                    foreach ($item in $resolved) { $targets.Add($item.ProviderPath) }
                }
            } else {
                foreach ($p in $Path) {
                    $resolved = Resolve-Path -Path $p -ErrorAction Stop
                    foreach ($item in $resolved) { $targets.Add($item.ProviderPath) }
                }
            }

            foreach ($target in $targets) {
                $cliArgs = @('hash', $target, '--algo', $algoArg, '--json')
                if ($PSBoundParameters.ContainsKey('Threads')) {
                    $cliArgs += @('--threads', $Threads.ToString())
                }

                $raw = & $wtExe @cliArgs
                if ($LASTEXITCODE -ne 0) {
                    throw "wt hash failed (exit $LASTEXITCODE) for '$target'."
                }

                $report = ($raw -join [Environment]::NewLine) | ConvertFrom-Json
                foreach ($entry in $report.entries) {
                    [PSCustomObject]@{
                        Algorithm = [string]$entry.algorithm
                        Hash      = ([string]$entry.hash).ToUpperInvariant()
                        Path      = [string]$entry.path
                    }
                }
            }
        }
    }
}

function Compress-FastArchive {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(ParameterSetName = 'Path', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string[]]$Path,

        [Parameter(ParameterSetName = 'LiteralPath', Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('PSPath')]
        [string[]]$LiteralPath,

        [Parameter(Mandatory = $true, Position = 1)]
        [string]$DestinationPath,

        [Parameter()]
        [ValidateSet('Optimal', 'NoCompression', 'Fastest')]
        [string]$CompressionLevel = 'Optimal',

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [ValidateRange(1, 256)]
        [int]$Threads
    )

    begin {
        $wtExe = Resolve-WinTurboExecutable
        $collected = New-Object System.Collections.Generic.List[string]
    }

    process {
        if ($PSCmdlet.ParameterSetName -eq 'LiteralPath') {
            foreach ($lp in $LiteralPath) {
                $resolved = Resolve-Path -LiteralPath $lp -ErrorAction Stop
                foreach ($item in $resolved) { $collected.Add($item.ProviderPath) }
            }
        } else {
            foreach ($p in $Path) {
                $resolved = Resolve-Path -Path $p -ErrorAction Stop
                foreach ($item in $resolved) { $collected.Add($item.ProviderPath) }
            }
        }
    }

    end {
        if ($collected.Count -eq 0) {
            throw 'Compress-FastArchive: no source paths resolved.'
        }

        $dst = $DestinationPath
        if (-not ($dst.EndsWith('.zip', [System.StringComparison]::OrdinalIgnoreCase) -or
                  $dst.EndsWith('.zst', [System.StringComparison]::OrdinalIgnoreCase) -or
                  $dst.EndsWith('.lz4', [System.StringComparison]::OrdinalIgnoreCase))) {
            $dst = "$dst.zip"
        }
        $dst = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($dst)

        if (Test-Path -LiteralPath $dst) {
            if ($Force) {
                Remove-Item -LiteralPath $dst -Force
            } else {
                throw "Destination archive already exists: '$dst'. Use -Force to overwrite."
            }
        }

        $levelArg = switch ($CompressionLevel) {
            'NoCompression' { '0' }
            'Fastest'       { '1' }
            default         { '6' }
        }

        $stagingDir = $null
        try {
            $packSrc = if ($collected.Count -eq 1) {
                $collected[0]
            } else {
                $stagingDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("wt_pack_" + [System.Guid]::NewGuid().ToString('N'))
                New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null
                foreach ($item in $collected) {
                    $leaf = Split-Path -Path $item -Leaf
                    Copy-Item -LiteralPath $item -Destination (Join-Path -Path $stagingDir -ChildPath $leaf) -Recurse -Force
                }
                $stagingDir
            }

            $cliArgs = @('pack', $packSrc, $dst, '--level', $levelArg, '--json')
            if ($PSBoundParameters.ContainsKey('Threads')) {
                $cliArgs += @('--threads', $Threads.ToString())
            }

            $raw = & $wtExe @cliArgs
            if ($LASTEXITCODE -ne 0) {
                throw "wt pack failed (exit $LASTEXITCODE) for '$dst'."
            }

            ($raw -join [Environment]::NewLine) | ConvertFrom-Json
        } finally {
            if ($stagingDir -and (Test-Path -LiteralPath $stagingDir)) {
                Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

function Expand-FastArchive {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(ParameterSetName = 'Path', Mandatory = $true, Position = 0, ValueFromPipeline = $true)]
        [string[]]$Path,

        [Parameter(ParameterSetName = 'LiteralPath', Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('PSPath')]
        [string[]]$LiteralPath,

        [Parameter(Position = 1)]
        [string]$DestinationPath = (Get-Location).ProviderPath,

        [Parameter()]
        [switch]$Force
    )

    begin {
        $wtExe = Resolve-WinTurboExecutable
        $dstResolved = $null

        $supportsForceFlag = $false
        if ($Force) {
            try {
                $unpackHelp = (& $wtExe 'unpack' '--help' 2>&1) -join "`n"
                if ($unpackHelp -match '(?m)(?:^|\s)--force(?:\s|,|$)') {
                    $supportsForceFlag = $true
                }
            } catch {
                $supportsForceFlag = $false
            }
        }
    }

    process {
        $targets = New-Object System.Collections.Generic.List[string]

        if ($PSCmdlet.ParameterSetName -eq 'LiteralPath') {
            foreach ($lp in $LiteralPath) {
                $resolved = Resolve-Path -LiteralPath $lp -ErrorAction Stop
                foreach ($item in $resolved) { $targets.Add($item.ProviderPath) }
            }
        } else {
            foreach ($p in $Path) {
                $resolved = Resolve-Path -Path $p -ErrorAction Stop
                foreach ($item in $resolved) { $targets.Add($item.ProviderPath) }
            }
        }

        if ($targets.Count -eq 0) {
            return
        }

        if ($null -eq $dstResolved) {
            if ([string]::IsNullOrWhiteSpace($DestinationPath)) {
                throw 'DestinationPath cannot be empty.'
            }
            if (Test-Path -LiteralPath $DestinationPath) {
                if (-not (Test-Path -LiteralPath $DestinationPath -PathType Container)) {
                    throw "DestinationPath '$DestinationPath' already exists and is not a directory."
                }
            } else {
                New-Item -ItemType Directory -Path $DestinationPath -Force -ErrorAction Stop | Out-Null
            }
            $dstResolved = (Resolve-Path -LiteralPath $DestinationPath -ErrorAction Stop).ProviderPath
        }

        foreach ($archivePath in $targets) {
            $raw = $null
            $usedStaging = $false
            $stagingDir = $null
            $stagingResolved = $null

            if ($Force -and -not $supportsForceFlag) {
                $usedStaging = $true
                $stagingDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("wt_unpack_" + [System.Guid]::NewGuid().ToString('N'))
                try {
                    New-Item -ItemType Directory -Path $stagingDir -Force -ErrorAction Stop | Out-Null
                    $stagingResolved = (Resolve-Path -LiteralPath $stagingDir -ErrorAction Stop).ProviderPath
                    $raw = & $wtExe 'unpack' $archivePath $stagingResolved '--json'
                    if ($LASTEXITCODE -ne 0) {
                        throw "wt unpack failed (exit $LASTEXITCODE) for '$archivePath'."
                    }
                    Get-ChildItem -LiteralPath $stagingResolved -Force | ForEach-Object {
                        Copy-Item -LiteralPath $_.FullName -Destination $dstResolved -Recurse -Force -ErrorAction Stop
                    }
                } finally {
                    if ($stagingDir -and (Test-Path -LiteralPath $stagingDir)) {
                        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
            } else {
                $cliArgs = @('unpack', $archivePath, $dstResolved, '--json')
                if ($Force -and $supportsForceFlag) {
                    $cliArgs += '--force'
                }

                $raw = & $wtExe @cliArgs
                if ($LASTEXITCODE -ne 0) {
                    throw "wt unpack failed (exit $LASTEXITCODE) for '$archivePath'."
                }
            }

            $result = ($raw -join [Environment]::NewLine) | ConvertFrom-Json
            if ($usedStaging -and $null -ne $result) {
                $trimChars = [char[]]@('\', '/')
                $normStagingRaw = $stagingDir.TrimEnd($trimChars)
                $normStagingResolved = $stagingResolved.TrimEnd($trimChars)
                $updatedDest = $false
                foreach ($prop in @($result.PSObject.Properties)) {
                    if ($prop.MemberType -eq 'NoteProperty' -and $prop.Value -is [string]) {
                        $valNorm = $prop.Value
                        if ($valNorm.StartsWith('\\?\')) { $valNorm = $valNorm.Substring(4) }
                        $valNorm = $valNorm.TrimEnd($trimChars)
                        if ($valNorm -ieq $normStagingRaw -or $valNorm -ieq $normStagingResolved) {
                            $prop.Value = $dstResolved
                            $updatedDest = $true
                        }
                    }
                }
                if (-not $updatedDest) {
                    foreach ($destPropName in @('destination', 'dest', 'dst', 'output', 'output_dir', 'out_dir', 'target', 'target_dir')) {
                        $destProp = $result.PSObject.Properties[$destPropName]
                        if ($null -ne $destProp) {
                            $destProp.Value = $dstResolved
                            break
                        }
                    }
                }
            }

            $result
        }
    }
}

function Find-FastFiles {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [string]$Pattern = '',

        [Parameter()]
        [string]$Volume = 'C',

        [Parameter()]
        [ValidateRange(1, 100000)]
        [int]$Limit = 50,

        [Parameter()]
        [switch]$Direct
    )

    $wtExe = Resolve-WinTurboExecutable
    $cliArgs = @('find', '--volume', $Volume, '--limit', $Limit.ToString(), '--json')
    if (-not [string]::IsNullOrEmpty($Pattern)) {
        $cliArgs += @('--pattern', $Pattern)
    }
    if ($Direct) {
        $cliArgs += '--direct'
    }

    $raw = & $wtExe @cliArgs
    if ($LASTEXITCODE -ne 0) {
        throw "wt find failed (exit $LASTEXITCODE)."
    }

    $res = ($raw -join [Environment]::NewLine) | ConvertFrom-Json
    foreach ($hit in $res.hits) {
        [PSCustomObject]@{
            Path       = [string]$hit.path
            IsDir      = [bool]$hit.is_dir
            Frn        = [uint64]$hit.frn
            Attributes = [uint32]$hit.attributes
        }
    }
}

function Search-FastText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Path,

        [Parameter(Mandatory = $true, Position = 1)]
        [string]$Pattern,

        [Parameter()]
        [switch]$CountOnly,

        [Parameter()]
        [Alias('Lines')]
        [switch]$LineNumbers,

        [Parameter()]
        [ValidateRange(0, 100)]
        [int]$Context = 0,

        [Parameter()]
        [switch]$Regex,

        [Parameter()]
        [ValidateRange(0, 100000)]
        [int]$MaxHits = 100
    )

    $wtExe = Resolve-WinTurboExecutable
    $resolvedPath = (Resolve-Path -Path $Path -ErrorAction Stop).ProviderPath

    $cliArgs = @('grep', $resolvedPath)
    if ($Regex) {
        $cliArgs += @('--regex', $Pattern)
    } else {
        $cliArgs += @('--pattern', $Pattern)
    }
    if ($CountOnly) { $cliArgs += '--count-only' }
    if ($LineNumbers) { $cliArgs += '--lines' }
    if ($Context -gt 0) { $cliArgs += @('--context', $Context.ToString()) }
    $cliArgs += @('--max-hits', $MaxHits.ToString(), '--json')

    $raw = & $wtExe @cliArgs
    if ($LASTEXITCODE -ne 0) {
        throw "wt grep failed (exit $LASTEXITCODE)."
    }

    ($raw -join [Environment]::NewLine) | ConvertFrom-Json
}

function Enable-WinTurboAliases {
    [CmdletBinding()]
    param()

    # Opt-in session-only aliases; never touches System32 or system PATH binaries.
    Set-Alias -Name 'Get-FileHash' -Value 'Get-FastFileHash' -Scope Global -Force
    Set-Alias -Name 'Compress-Archive' -Value 'Compress-FastArchive' -Scope Global -Force
    Set-Alias -Name 'Expand-Archive' -Value 'Expand-FastArchive' -Scope Global -Force
}

function Disable-WinTurboAliases {
    [CmdletBinding()]
    param()

    foreach ($aliasName in @('Get-FileHash', 'Compress-Archive', 'Expand-Archive')) {
        if (Test-Path -LiteralPath "Alias:\$aliasName") {
            Remove-Item -LiteralPath "Alias:\$aliasName" -Force -ErrorAction SilentlyContinue
        }
    }
}

Export-ModuleMember -Function @(
    'Get-FastFileHash',
    'Compress-FastArchive',
    'Expand-FastArchive',
    'Find-FastFiles',
    'Search-FastText',
    'Enable-WinTurboAliases',
    'Disable-WinTurboAliases'
)
