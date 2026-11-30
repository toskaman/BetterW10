<#
.SYNOPSIS
    Deploys WinTurbo OS integration idempotently and 100% reversibly.
.DESCRIPTION
    - Backs up pre-existing registry, service, and User PATH state to C:\win-turbo\backup-state.json (once).
    - Disables WSearch and registers/starts ntfs-index.exe as Windows Service WinTurboIndex.
    - Sets official IFEO Debugger key on taskmgr.exe -> win-telemetry.exe (Sysinternals pattern).
    - Prepends BinDir to User PATH cleanly without duplicates and broadcasts WM_SETTINGCHANGE.
    - Disables native Windows Clipboard History (EnableClipboardHistory = 0) and registers/starts win-ui-daemon.exe.
    - NEVER modifies C:\Windows\System32 binaries or Winlogon\Shell.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\deploy.ps1 -BinDir "C:\win-turbo\bin"
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$BinDir = "C:\win-turbo\bin",
    [string]$SourceBinDir = "",
    [string]$BackupPath = "C:\win-turbo\backup-state.json",
    [string]$ServiceName = "WinTurboIndex",
    [string]$TaskName = "WinTurboUiDaemon",
    [switch]$SkipServiceStart,
    [switch]$SkipDaemonStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Normalize-PathEntry {
    param([string]$Entry)
    if ([string]::IsNullOrWhiteSpace($Entry)) { return "" }
    return $Entry.Trim().TrimEnd('\')
}

function Ensure-EnvironmentBroadcastType {
    if (-not ([System.Management.Automation.PSTypeName]'WinTurbo.NativeEnv').Type) {
        Add-Type -Namespace WinTurbo -Name NativeEnv -MemberDefinition @'
            [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
            public static extern System.IntPtr SendMessageTimeoutW(
                System.IntPtr hWnd,
                uint Msg,
                System.UIntPtr wParam,
                string lParam,
                uint fuFlags,
                uint uTimeout,
                out System.UIntPtr lpdwResult);
'@
    }
}

function Send-EnvironmentSettingChange {
    Ensure-EnvironmentBroadcastType
    $HWND_BROADCAST = [IntPtr]0xffff
    $WM_SETTINGCHANGE = [uint32]0x001A
    $SMTO_ABORTIFHUNG = [uint32]0x0002
    $result = [UIntPtr]::Zero
    [void][WinTurbo.NativeEnv]::SendMessageTimeoutW(
        $HWND_BROADCAST,
        $WM_SETTINGCHANGE,
        [UIntPtr]::Zero,
        "Environment",
        $SMTO_ABORTIFHUNG,
        5000,
        [ref]$result
    )
}

function Get-WSearchBackupState {
    $svcRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\WSearch"
    $svc = Get-Service -Name "WSearch" -ErrorAction SilentlyContinue
    if (-not $svc -and -not (Test-Path -LiteralPath $svcRegPath)) {
        return [ordered]@{
            existed          = $false
            startDword       = $null
            delayedAutostart = $null
            scStartType      = "delayed-auto"
            wasRunning       = $false
        }
    }

    $props = Get-ItemProperty -LiteralPath $svcRegPath -ErrorAction SilentlyContinue
    $startDword = if ($null -ne $props.Start) { [int]$props.Start } else { 2 }
    $delayed = if ($null -ne $props.DelayedAutostart) { [int]$props.DelayedAutostart } else { 0 }

    $scStartType = switch ($startDword) {
        2 { if ($delayed -eq 1) { "delayed-auto" } else { "auto" } }
        3 { "demand" }
        4 { "disabled" }
        default { "delayed-auto" }
    }

    return [ordered]@{
        existed          = $true
        startDword       = $startDword
        delayedAutostart = $delayed
        scStartType      = $scStartType
        wasRunning       = ($null -ne $svc -and $svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running)
    }
}

function Get-IfeoBackupState {
    $ifeoPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe"
    if (-not (Test-Path -LiteralPath $ifeoPath)) {
        return [ordered]@{
            keyPath          = $ifeoPath
            keyExisted       = $false
            hadDebugger      = $false
            originalDebugger = $null
        }
    }

    $item = Get-Item -LiteralPath $ifeoPath
    $valNames = @($item.GetValueNames())
    $hasDebugger = $valNames -contains "Debugger"
    $orig = if ($hasDebugger) { [string]$item.GetValue("Debugger") } else { $null }

    return [ordered]@{
        keyPath          = $ifeoPath
        keyExisted       = $true
        hadDebugger      = $hasDebugger
        originalDebugger = $orig
    }
}

function Get-UserPathBackupState {
    $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $false)
    if ($null -eq $envKey) {
        return [ordered]@{
            hadValue    = $false
            valueKind   = "ExpandString"
            originalRaw = $null
        }
    }
    try {
        $valNames = @($envKey.GetValueNames())
        $pathName = $valNames | Where-Object { $_ -ieq "Path" } | Select-Object -First 1
        if (-not $pathName) {
            return [ordered]@{
                hadValue    = $false
                valueKind   = "ExpandString"
                originalRaw = $null
            }
        }
        $raw = [string]$envKey.GetValue($pathName, "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $kind = $envKey.GetValueKind($pathName).ToString()
        return [ordered]@{
            hadValue    = $true
            valueKind   = $kind
            originalRaw = $raw
        }
    }
    finally {
        $envKey.Dispose()
    }
}

function Get-ClipboardBackupState {
    $clipPath = "HKCU:\Software\Microsoft\Clipboard"
    if (-not (Test-Path -LiteralPath $clipPath)) {
        return [ordered]@{
            keyPath       = $clipPath
            keyExisted    = $false
            hadValue      = $false
            originalValue = $null
        }
    }
    $item = Get-Item -LiteralPath $clipPath
    $valNames = @($item.GetValueNames())
    $hasVal = $valNames -contains "EnableClipboardHistory"
    $orig = if ($hasVal) { [int]$item.GetValue("EnableClipboardHistory") } else { $null }
    return [ordered]@{
        keyPath       = $clipPath
        keyExisted    = $true
        hadValue      = $hasVal
        originalValue = $orig
    }
}

function Resolve-NtfsIndexServiceArgs {
    param([string]$ExePath)
    try {
        $helpOut = (& $ExePath --help 2>&1) -join "`n"
        if ($helpOut -match "(?m)(?:^|\s)--service(?:\s|,|$)") {
            return "`"$ExePath`" --service"
        }
        if ($helpOut -match "(?m)^\s+service\b") {
            return "`"$ExePath`" service"
        }
    }
    catch {
        # Fallback to plain executable path if --help is unsupported
    }
    return "`"$ExePath`""
}

if (-not $WhatIfPreference -and -not (Test-IsAdministrator)) {
    throw "deploy.ps1 must be run from an elevated (Administrator) PowerShell session."
}

$resolvedBinDir = [System.IO.Path]::GetFullPath($BinDir)
$backupDir = Split-Path -Parent $BackupPath

if (-not [string]::IsNullOrWhiteSpace($SourceBinDir)) {
    $resolvedSource = [System.IO.Path]::GetFullPath($SourceBinDir)
    if (-not (Test-Path -LiteralPath $resolvedSource)) {
        throw "SourceBinDir does not exist: $resolvedSource"
    }
    if ($PSCmdlet.ShouldProcess($resolvedBinDir, "Copy WinTurbo binaries from $resolvedSource")) {
        if (-not (Test-Path -LiteralPath $resolvedBinDir)) {
            New-Item -ItemType Directory -Path $resolvedBinDir -Force | Out-Null
        }
        foreach ($binName in @(
            "ntfs-index.exe",
            "fast-copy.exe",
            "fast-parse.exe",
            "win-telemetry.exe",
            "win-ui-daemon.exe",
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
        )) {
            $srcFile = Join-Path $resolvedSource $binName
            if (Test-Path -LiteralPath $srcFile) {
                Copy-Item -LiteralPath $srcFile -Destination (Join-Path $resolvedBinDir $binName) -Force
            }
        }
        $shimModule = Join-Path (Split-Path -Parent $PSScriptRoot) "scripts\WinTurbo.psm1"
        if (Test-Path -LiteralPath $shimModule) {
            Copy-Item -LiteralPath $shimModule -Destination (Join-Path (Split-Path -Parent $resolvedBinDir) "scripts\WinTurbo.psm1") -Force -ErrorAction SilentlyContinue
        }
    }
}

$ntfsIndexExe   = Join-Path $resolvedBinDir "ntfs-index.exe"
$winTelemetryExe = Join-Path $resolvedBinDir "win-telemetry.exe"
$winUiDaemonExe = Join-Path $resolvedBinDir "win-ui-daemon.exe"

foreach ($requiredExe in @($ntfsIndexExe, $winTelemetryExe, $winUiDaemonExe)) {
    if (-not (Test-Path -LiteralPath $requiredExe)) {
        throw "Required WinTurbo binary not found: $requiredExe (pass -SourceBinDir or place binaries in -BinDir)."
    }
}

# 1. Backup current state once (idempotent: never overwrite existing pre-deploy backup)
if (-not (Test-Path -LiteralPath $BackupPath)) {
    if ($PSCmdlet.ShouldProcess($BackupPath, "Create pre-deployment backup-state.json")) {
        if (-not (Test-Path -LiteralPath $backupDir)) {
            New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
        }
        $backupObj = [ordered]@{
            schemaVersion     = 1
            createdAtUtc      = [DateTime]::UtcNow.ToString("o")
            binDir            = $resolvedBinDir
            serviceName       = $ServiceName
            scheduledTaskName = $TaskName
            wsearch           = Get-WSearchBackupState
            ifeoTaskmgr       = Get-IfeoBackupState
            userPath          = Get-UserPathBackupState
            clipboard         = Get-ClipboardBackupState
        }
        $tmpBackup = "$BackupPath.tmp"
        $json = $backupObj | ConvertTo-Json -Depth 6
        [System.IO.File]::WriteAllText($tmpBackup, $json, [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmpBackup -Destination $BackupPath -Force
        Write-Host "[BACKUP] Saved original state to $BackupPath"
    }
}
else {
    Write-Host "[BACKUP] Existing backup preserved at $BackupPath"
}

# 2. Disable WSearch & register/start WinTurboIndex service
$wsearchSvc = Get-Service -Name "WSearch" -ErrorAction SilentlyContinue
if ($null -ne $wsearchSvc) {
    if ($wsearchSvc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        if ($PSCmdlet.ShouldProcess("WSearch", "Stop Windows Search service")) {
            Stop-Service -Name "WSearch" -Force -ErrorAction Stop
            $wsearchSvc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
        }
    }
    if ($PSCmdlet.ShouldProcess("WSearch", "Disable WSearch startup via sc.exe")) {
        $scOut = & sc.exe config WSearch start= disabled 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to disable WSearch via sc.exe (exit $LASTEXITCODE): $scOut"
        }
        Write-Host "[SERVICE] WSearch stopped and disabled"
    }
}

$serviceBinCmd = Resolve-NtfsIndexServiceArgs -ExePath $ntfsIndexExe
$existingWinTurboSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -eq $existingWinTurboSvc) {
    if ($PSCmdlet.ShouldProcess($ServiceName, "Create Windows service pointing to $serviceBinCmd")) {
        $createOut = & sc.exe create $ServiceName binPath= $serviceBinCmd start= auto DisplayName= "WinTurbo NTFS USN Indexer" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe create $ServiceName failed (exit $LASTEXITCODE): $createOut"
        }
        & sc.exe description $ServiceName "High-speed NTFS USN journal indexer for WinTurbo." | Out-Null
        & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
        Write-Host "[SERVICE] Created $ServiceName -> $serviceBinCmd"
    }
}
else {
    if ($PSCmdlet.ShouldProcess($ServiceName, "Update existing Windows service configuration")) {
        $cfgOut = & sc.exe config $ServiceName binPath= $serviceBinCmd start= auto DisplayName= "WinTurbo NTFS USN Indexer" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe config $ServiceName failed (exit $LASTEXITCODE): $cfgOut"
        }
        Write-Host "[SERVICE] Updated $ServiceName -> $serviceBinCmd"
    }
}

if (-not $SkipServiceStart) {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $svc -and $svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
        if ($PSCmdlet.ShouldProcess($ServiceName, "Start service $ServiceName")) {
            Start-Service -Name $ServiceName -ErrorAction Stop
            $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
            Write-Host "[SERVICE] Started $ServiceName"
        }
    }
}

# 3. Official IFEO Debugger key on taskmgr.exe (Sysinternals Process Explorer pattern)
# NEVER modifies C:\Windows\System32\taskmgr.exe or Winlogon\Shell.
$ifeoKeyPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe"
$ifeoDebuggerValue = "`"$winTelemetryExe`""
if ($PSCmdlet.ShouldProcess($ifeoKeyPath, "Set IFEO Debugger -> $ifeoDebuggerValue")) {
    if (-not (Test-Path -LiteralPath $ifeoKeyPath)) {
        New-Item -Path $ifeoKeyPath -Force | Out-Null
    }
    Set-ItemProperty -LiteralPath $ifeoKeyPath -Name "Debugger" -Value $ifeoDebuggerValue -Type String
    Write-Host "[IFEO] taskmgr.exe Debugger -> $ifeoDebuggerValue"
}

# 4. Prepend BinDir to User PATH cleanly without duplicates
if ($PSCmdlet.ShouldProcess("HKCU:\Environment\Path", "Prepend $resolvedBinDir without duplicates")) {
    $envWriteKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    if ($null -eq $envWriteKey) {
        $envWriteKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Environment", $true)
    }
    try {
        $valNames = @($envWriteKey.GetValueNames())
        $pathValName = $valNames | Where-Object { $_ -ieq "Path" } | Select-Object -First 1
        if (-not $pathValName) { $pathValName = "Path" }

        $currentRaw = ""
        $valueKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        if ($valNames -contains $pathValName) {
            $currentRaw = [string]$envWriteKey.GetValue($pathValName, "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $valueKind = $envWriteKey.GetValueKind($pathValName)
        }

        $targetNorm = Normalize-PathEntry -Entry $resolvedBinDir
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $cleanEntries = New-Object 'System.Collections.Generic.List[string]'

        [void]$seen.Add($targetNorm)
        $cleanEntries.Add($resolvedBinDir)

        foreach ($segment in ($currentRaw -split ';')) {
            $trimmed = $segment.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
            $norm = Normalize-PathEntry -Entry $trimmed
            if ($seen.Add($norm)) {
                $cleanEntries.Add($trimmed)
            }
        }

        $newRawPath = ($cleanEntries.ToArray()) -join ';'
        $envWriteKey.SetValue($pathValName, $newRawPath, $valueKind)
        Send-EnvironmentSettingChange
        Write-Host "[PATH] Prepended $resolvedBinDir to User PATH"
    }
    finally {
        $envWriteKey.Dispose()
    }
}

# 5. Disable native Clipboard History & register/start win-ui-daemon.exe
$clipboardKeyPath = "HKCU:\Software\Microsoft\Clipboard"
if ($PSCmdlet.ShouldProcess($clipboardKeyPath, "Set EnableClipboardHistory = 0")) {
    if (-not (Test-Path -LiteralPath $clipboardKeyPath)) {
        New-Item -Path $clipboardKeyPath -Force | Out-Null
    }
    Set-ItemProperty -LiteralPath $clipboardKeyPath -Name "EnableClipboardHistory" -Value 0 -Type DWord
    Write-Host "[CLIPBOARD] EnableClipboardHistory set to 0"
}

if ($PSCmdlet.ShouldProcess($TaskName, "Register logon scheduled task for $winUiDaemonExe")) {
    $currentUser = "$env:USERDOMAIN\$env:USERNAME"
    $action = New-ScheduledTaskAction -Execute $winUiDaemonExe -WorkingDirectory $resolvedBinDir
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
    $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit ([TimeSpan]::Zero)

    Register-ScheduledTask `
        -TaskName $TaskName `
        -Description "WinTurbo UI & Clipboard Overlay Daemon" `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Force | Out-Null
    Write-Host "[TASK] Registered scheduled logon task $TaskName -> $winUiDaemonExe"
}

if (-not $SkipDaemonStart) {
    $runningDaemon = Get-Process -Name "win-ui-daemon" -ErrorAction SilentlyContinue
    if (-not $runningDaemon) {
        if ($PSCmdlet.ShouldProcess($winUiDaemonExe, "Start win-ui-daemon.exe")) {
            Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 300
            $runningAfterTask = Get-Process -Name "win-ui-daemon" -ErrorAction SilentlyContinue
            if (-not $runningAfterTask) {
                Start-Process -FilePath $winUiDaemonExe -WorkingDirectory $resolvedBinDir -WindowStyle Hidden
            }
            Write-Host "[DAEMON] win-ui-daemon.exe launched"
        }
    }
    else {
        Write-Host "[DAEMON] win-ui-daemon.exe already running"
    }
}

Write-Host "[DONE] WinTurbo OS integration deployed cleanly."
