<#
.SYNOPSIS
    Deploys WinTurbo OS integration idempotently and 100% reversibly.
.DESCRIPTION
    - Backs up pre-existing registry, service, and User PATH state to C:\win-turbo\backup-state.json (once).
    - Disables WSearch and registers/starts ntfs-index.exe as Windows Service WinTurboIndex.
    - Prepends BinDir to User PATH cleanly without duplicates and broadcasts WM_SETTINGCHANGE.
    - Disables native Windows Clipboard History (EnableClipboardHistory = 0) and registers/starts win-ui-daemon.exe via win-bg.exe (zero console windows).
    - Optionally registers/starts win-scheduler, win-guard, and win-mem daemons via opt-in switches (routed through win-bg.exe).
    - Disables SysMain (Superfetch) unless -SkipSysMain, wires WinTurbo.psm1 into $PROFILE.CurrentUserAllHosts unless -SkipProfile, and creates a Desktop Revert-BetterW10 folder unless -SkipDesktopRevert.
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
    [switch]$EnableScheduler,
    [switch]$EnableGuard,
    [switch]$EnableMem,
    [switch]$EnableStartupWarm,
    [switch]$SkipSysMain,
    [switch]$SkipProfile,
    [switch]$SkipDesktopRevert,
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

function Test-HasProperty {
    param(
        [object]$InputObject,
        [string]$PropertyName
    )
    if ($null -eq $InputObject) { return $false }
    return ($null -ne $InputObject.PSObject.Properties[$PropertyName])
}

function Invoke-NativeCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [string[]]$Arguments = @()
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $rawOut = @(& $FilePath @Arguments 2>&1)
        $exitCode = $LASTEXITCODE
        $lines = New-Object 'System.Collections.Generic.List[string]'
        foreach ($item in $rawOut) {
            if ($null -ne $item) { $lines.Add($item.ToString()) }
        }
        return [ordered]@{
            ExitCode = $exitCode
            Output   = ($lines.ToArray() -join [Environment]::NewLine)
        }
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
}

function Get-ServiceBackupState {
    param(
        [string]$Name,
        [string]$DefaultStartType = "delayed-auto"
    )
    $svcRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc -and -not (Test-Path -LiteralPath $svcRegPath)) {
        return [ordered]@{
            existed          = $false
            startDword       = $null
            delayedAutostart = $null
            scStartType      = $DefaultStartType
            wasRunning       = $false
        }
    }

    $props = Get-ItemProperty -LiteralPath $svcRegPath -ErrorAction SilentlyContinue
    $startDword = if ((Test-HasProperty -InputObject $props -PropertyName "Start") -and $null -ne $props.Start) { [int]$props.Start } else { 2 }
    $delayed = if ((Test-HasProperty -InputObject $props -PropertyName "DelayedAutostart") -and $null -ne $props.DelayedAutostart) { [int]$props.DelayedAutostart } else { 0 }

    $scStartType = switch ($startDword) {
        2 { if ($delayed -eq 1) { "delayed-auto" } else { "auto" } }
        3 { "demand" }
        4 { "disabled" }
        default { $DefaultStartType }
    }

    return [ordered]@{
        existed          = $true
        startDword       = $startDword
        delayedAutostart = $delayed
        scStartType      = $scStartType
        wasRunning       = ($null -ne $svc -and $svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running)
    }
}

function Get-WSearchBackupState {
    return (Get-ServiceBackupState -Name "WSearch" -DefaultStartType "delayed-auto")
}

function Get-SysMainBackupState {
    return (Get-ServiceBackupState -Name "SysMain" -DefaultStartType "auto")
}

function Resolve-PowerShellProfilePath {
    $profVar = Get-Variable -Name "PROFILE" -ErrorAction SilentlyContinue
    if ($null -ne $profVar -and $null -ne $profVar.Value) {
        if ((Test-HasProperty -InputObject $profVar.Value -PropertyName "CurrentUserAllHosts") -and -not [string]::IsNullOrWhiteSpace([string]$profVar.Value.CurrentUserAllHosts)) {
            return [string]$profVar.Value.CurrentUserAllHosts
        }
        if ($profVar.Value -is [string] -and -not [string]::IsNullOrWhiteSpace($profVar.Value)) {
            return (Join-Path (Split-Path -Parent $profVar.Value) "profile.ps1")
        }
    }
    $docs = [Environment]::GetFolderPath("MyDocuments")
    return (Join-Path $docs "WindowsPowerShell\profile.ps1")
}

function Get-PsProfileBackupState {
    param([string]$ProfilePath)
    if (-not (Test-Path -LiteralPath $ProfilePath)) {
        return [ordered]@{
            path            = $ProfilePath
            existed         = $false
            originalContent = $null
        }
    }
    $content = [System.IO.File]::ReadAllText($ProfilePath, [System.Text.Encoding]::UTF8)
    return [ordered]@{
        path            = $ProfilePath
        existed         = $true
        originalContent = $content
    }
}

function Resolve-DesktopRevertDir {
    $specialDesktop = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::DesktopDirectory)
    $baseDesktop = if (-not [string]::IsNullOrWhiteSpace($specialDesktop)) {
        $specialDesktop
    }
    elseif (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        Join-Path $env:USERPROFILE "Desktop"
    }
    else {
        [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::Desktop)
    }
    if ([string]::IsNullOrWhiteSpace($baseDesktop) -and -not [string]::IsNullOrWhiteSpace($env:PUBLIC)) {
        $baseDesktop = Join-Path $env:PUBLIC "Desktop"
    }
    if ([string]::IsNullOrWhiteSpace($baseDesktop)) {
        throw "Unable to resolve Desktop directory for Revert-BetterW10."
    }
    return (Join-Path $baseDesktop "Revert-BetterW10")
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

function Stop-WinTurboProcessGracefully {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$ProcessName,
        [int]$TimeoutMs = 3000
    )

    $procs = @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) { return }

    if ($PSCmdlet.ShouldProcess("$ProcessName.exe", "Gracefully stop running daemon process(es) before redeployment")) {
        foreach ($p in $procs) {
            try {
                if (-not $p.HasExited) {
                    if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
                        [void]$p.CloseMainWindow()
                    }
                    else {
                        [void](Invoke-NativeCommand -FilePath "taskkill.exe" -Arguments @("/PID", $p.Id.ToString()))
                    }
                }
            }
            catch {
                # Process may have already exited
            }
        }

        $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
        foreach ($p in $procs) {
            try {
                if (-not $p.HasExited) {
                    $remaining = [int][Math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
                    if ($remaining -gt 0) {
                        [void]$p.WaitForExit($remaining)
                    }
                }
                if (-not $p.HasExited) {
                    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                }
            }
            catch {
                # Process may have already exited
            }
        }

        Start-Sleep -Milliseconds 200
        Write-Host "[REDEPLOY] Stopped $ProcessName.exe"
    }
}

function Stop-WinTurboActiveComponents {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$TargetServiceName = "WinTurboIndex"
    )

    $wtSvc = Get-Service -Name $TargetServiceName -ErrorAction SilentlyContinue
    if ($null -ne $wtSvc -and $wtSvc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        if ($PSCmdlet.ShouldProcess($TargetServiceName, "Stop Windows service $TargetServiceName before binary copy")) {
            try {
                Stop-Service -Name $TargetServiceName -Force -ErrorAction Stop
                $wtSvc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
                Write-Host "[REDEPLOY] Stopped service $TargetServiceName"
            }
            catch {
                Write-Warning "[REDEPLOY] Stop-Service $TargetServiceName failed ($($_.Exception.Message)); terminating ntfs-index.exe"
                Stop-WinTurboProcessGracefully -ProcessName "ntfs-index" -TimeoutMs 2000
            }
        }
    }

    Stop-WinTurboProcessGracefully -ProcessName "ntfs-index" -TimeoutMs 2000

    foreach ($procName in @("win-ui-daemon", "win-scheduler", "win-guard", "win-mem", "win-startup-cache", "win-bg")) {
        Stop-WinTurboProcessGracefully -ProcessName $procName -TimeoutMs 3000
    }
}

function Resolve-NtfsIndexServiceArgs {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$ExePath,
        [string]$BaseDir = "",
        [string]$ProbeExePath = ""
    )

    $effectiveBaseDir = if (-not [string]::IsNullOrWhiteSpace($BaseDir)) {
        $BaseDir
    }
    else {
        Split-Path -Parent (Split-Path -Parent $ExePath)
    }
    $cacheDir = (Join-Path $effectiveBaseDir "cache").TrimEnd('\')
    if (-not (Test-Path -LiteralPath $cacheDir)) {
        if ($PSCmdlet.ShouldProcess($cacheDir, "Create NTFS index snapshot cache directory")) {
            New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
        }
    }

    $probePath = if (-not [string]::IsNullOrWhiteSpace($ProbeExePath) -and (Test-Path -LiteralPath $ProbeExePath)) {
        $ProbeExePath
    }
    else {
        $ExePath
    }

    $snapshotArg = "--snapshot-dir `"$cacheDir`""
    if (Test-Path -LiteralPath $probePath) {
        try {
            $helpRes = Invoke-NativeCommand -FilePath $probePath -Arguments @("--help")
            $helpOut = $helpRes.Output
            if ($helpOut -match "(?m)(?:^|\s)--service(?:\s|,|$)") {
                return "`"$ExePath`" --service $snapshotArg"
            }
            if ($helpOut -match "(?m)^\s+service\b") {
                return "`"$ExePath`" service $snapshotArg"
            }
        }
        catch {
            # Fallback to plain executable path if --help is unsupported
        }
    }
    return "`"$ExePath`" $snapshotArg"
}

function Register-WinTurboDaemonTask {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$DaemonTaskName,
        [string]$Description,
        [string]$BgLauncherExe,
        [string]$LogPath,
        [string]$ExePath,
        [string]$Arguments = "",
        [string]$WorkingDirectory,
        [string]$ProcessName,
        [switch]$SkipStart
    )

    $bgArgs = "--log `"$LogPath`" -- `"$ExePath`""
    if (-not [string]::IsNullOrWhiteSpace($Arguments)) {
        $bgArgs = "$bgArgs $Arguments"
    }

    if ($PSCmdlet.ShouldProcess($DaemonTaskName, "Register logon scheduled task via win-bg.exe for $ExePath $Arguments")) {
        $logParent = Split-Path -Parent $LogPath
        if (-not [string]::IsNullOrWhiteSpace($logParent) -and -not (Test-Path -LiteralPath $logParent)) {
            New-Item -ItemType Directory -Path $logParent -Force | Out-Null
        }

        $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        if ([string]::IsNullOrWhiteSpace($currentUser)) {
            $currentUser = if (-not [string]::IsNullOrWhiteSpace($env:USERDOMAIN)) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME }
        }
        $action = New-ScheduledTaskAction -Execute $BgLauncherExe -Argument $bgArgs -WorkingDirectory $WorkingDirectory
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
        $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet `
            -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries `
            -MultipleInstances IgnoreNew `
            -ExecutionTimeLimit ([TimeSpan]::Zero)

        Register-ScheduledTask `
            -TaskName $DaemonTaskName `
            -Description $Description `
            -Action $action `
            -Trigger $trigger `
            -Principal $principal `
            -Settings $settings `
            -Force | Out-Null
        Write-Host "[TASK] Registered scheduled logon task $DaemonTaskName -> win-bg.exe $bgArgs"
    }

    if (-not $SkipStart) {
        $running = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue
        if (-not $running) {
            if ($PSCmdlet.ShouldProcess($ExePath, "Start $ProcessName daemon via win-bg.exe")) {
                Start-ScheduledTask -TaskName $DaemonTaskName -ErrorAction SilentlyContinue
                $runningAfter = $null
                $pollDeadline = [DateTime]::UtcNow.AddSeconds(5)
                while ([DateTime]::UtcNow -lt $pollDeadline) {
                    $runningAfter = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue
                    if ($runningAfter) { break }
                    Start-Sleep -Milliseconds 250
                }
                if (-not $runningAfter) {
                    $runningAfter = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue
                }
                if (-not $runningAfter) {
                    Start-Process -FilePath $BgLauncherExe -ArgumentList $bgArgs -WorkingDirectory $WorkingDirectory -WindowStyle Hidden
                }
                Write-Host "[DAEMON] $ProcessName launched (windowless via win-bg.exe)"
            }
        }
        else {
            Write-Host "[DAEMON] $ProcessName already running"
        }
    }
}

function Install-DesktopRevertKit {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$RevertDir,
        [string]$LocalRollbackScript,
        [string]$InstallRoot,
        [string]$BinDir,
        [string]$BackupPath,
        [string]$ServiceName,
        [string]$TaskName
    )

    $batPath = Join-Path $RevertDir "REVERT_BETTERW10.bat"
    $logPath = Join-Path $InstallRoot "revert.log"
    if ($PSCmdlet.ShouldProcess($batPath, "Create Desktop UAC self-elevating revert script")) {
        if (-not (Test-Path -LiteralPath $RevertDir)) {
            New-Item -ItemType Directory -Path $RevertDir -Force | Out-Null
        }

        $batContent = @"
@echo off
setlocal EnableExtensions
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges to revert BetterW10...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "WINTURBO_REVERT_SELF=%~dp0"
cd /d "%SystemRoot%\System32"
set "INSTALL_ROOT=$InstallRoot"
set "LOG_FILE=$logPath"
set "ROLLBACK_SCRIPT=$LocalRollbackScript"
set "BIN_DIR=$BinDir"
set "BACKUP_PATH=$BackupPath"
set "SERVICE_NAME=$ServiceName"
set "TASK_NAME=$TaskName"
if not exist "%INSTALL_ROOT%" mkdir "%INSTALL_ROOT%"
if not exist "%ROLLBACK_SCRIPT%" (
    echo [ERROR] Local rollback script not found: %ROLLBACK_SCRIPT%
    pause
    exit /b 1
)
echo [BetterW10] Reverting OS integration...
echo [BetterW10] Log file: %LOG_FILE%
powershell -NoProfile -ExecutionPolicy Bypass -File "%ROLLBACK_SCRIPT%" -BinDir "%BIN_DIR%" -BackupPath "%BACKUP_PATH%" -ServiceName "%SERVICE_NAME%" -TaskName "%TASK_NAME%" > "%LOG_FILE%" 2>&1
set "RC=%errorlevel%"
type "%LOG_FILE%"
echo.
if %RC% equ 0 (
    echo [DONE] BetterW10 cleanly reverted. Log saved to %LOG_FILE%
    echo [CLEANUP] Removing Desktop Revert-BetterW10 folder on exit...
    pause
    start "" /b cmd /c "ping 127.0.0.1 -n 2 >nul & rd /s /q "%WINTURBO_REVERT_SELF%""
    exit /b 0
) else (
    echo [ERROR] Rollback exited with code %RC%. See %LOG_FILE%
    pause
    exit /b %RC%
)
"@
        [System.IO.File]::WriteAllText($batPath, $batContent, [System.Text.Encoding]::ASCII)
        Write-Host "[REVERT] Created Desktop revert launcher at $batPath"
    }
}

if (-not $WhatIfPreference -and -not (Test-IsAdministrator)) {
    throw "deploy.ps1 must be run from an elevated (Administrator) PowerShell session."
}

$resolvedBinDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BinDir)
$BackupPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupPath)
$installRoot = Split-Path -Parent $resolvedBinDir
$installScriptsDir = Join-Path $installRoot "scripts"
$logsDir = Join-Path $installRoot "logs"
$backupDir = Split-Path -Parent $BackupPath
$psProfilePath = Resolve-PowerShellProfilePath
$desktopRevertDir = Resolve-DesktopRevertDir

$resolvedSource = ""
if (-not [string]::IsNullOrWhiteSpace($SourceBinDir)) {
    $resolvedSource = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SourceBinDir)
    if (-not (Test-Path -LiteralPath $resolvedSource)) {
        throw "SourceBinDir does not exist: $resolvedSource"
    }
    Stop-WinTurboActiveComponents -TargetServiceName $ServiceName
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
            "win-bg.exe",
            "win-power.exe",
            "win-startup-cache.exe",
            "win-net.exe",
            "win-io-boost.exe",
            "win-media-audit.exe",
            "win-svc-opt.exe",
            "win-task-opt.exe",
            "win-crash-guard.exe",
            "win-cache-mgr.exe"
        )) {
            $srcFile = Join-Path $resolvedSource $binName
            if (Test-Path -LiteralPath $srcFile) {
                Copy-Item -LiteralPath $srcFile -Destination (Join-Path $resolvedBinDir $binName) -Force
            }
        }
    }
}

# Stage local WinTurbo.psm1 and rollback.ps1 into $installScriptsDir for offline revert & profile import
if ($PSCmdlet.ShouldProcess($installScriptsDir, "Stage local WinTurbo.psm1 and rollback.ps1")) {
    if (-not (Test-Path -LiteralPath $installScriptsDir)) {
        New-Item -ItemType Directory -Path $installScriptsDir -Force | Out-Null
    }
    foreach ($scriptName in @("WinTurbo.psm1", "rollback.ps1")) {
        $srcScript = Join-Path $PSScriptRoot $scriptName
        if (-not (Test-Path -LiteralPath $srcScript)) {
            $srcScript = Join-Path (Split-Path -Parent $PSScriptRoot) "scripts\$scriptName"
        }
        if (Test-Path -LiteralPath $srcScript) {
            $dstScript = Join-Path $installScriptsDir $scriptName
            if (-not ([System.IO.Path]::GetFullPath($srcScript) -ieq [System.IO.Path]::GetFullPath($dstScript))) {
                Copy-Item -LiteralPath $srcScript -Destination $dstScript -Force
            }
        }
    }
}

$ntfsIndexExe    = Join-Path $resolvedBinDir "ntfs-index.exe"
$winTelemetryExe = Join-Path $resolvedBinDir "win-telemetry.exe"
$winUiDaemonExe  = Join-Path $resolvedBinDir "win-ui-daemon.exe"
$winBgExe        = Join-Path $resolvedBinDir "win-bg.exe"

$selectedOptionalDaemons = New-Object 'System.Collections.Generic.List[object]'
if ($EnableScheduler) {
    $selectedOptionalDaemons.Add([ordered]@{
        taskName    = "WinTurboScheduler"
        processName = "win-scheduler"
        exeName     = "win-scheduler.exe"
        arguments   = "daemon --throttle-bg"
        description = "WinTurbo Foreground Responsiveness & EcoQoS Scheduler Daemon"
    })
}
if ($EnableGuard) {
    $selectedOptionalDaemons.Add([ordered]@{
        taskName    = "WinTurboGuard"
        processName = "win-guard"
        exeName     = "win-guard.exe"
        arguments   = "daemon"
        description = "WinTurbo Idle Maintenance & Runaway CPU Guard Daemon"
    })
}
if ($EnableMem) {
    $selectedOptionalDaemons.Add([ordered]@{
        taskName    = "WinTurboMem"
        processName = "win-mem"
        exeName     = "win-mem.exe"
        arguments   = "watch --threshold-pct 85 --threshold-mb 512 --min-hard-faults 200 --cooldown-secs 120 --trim-idle-ws"
        description = "WinTurbo Standby List, Focus & Idle Working-Set Watch Daemon"
    })
}

$requiredExes = New-Object 'System.Collections.Generic.List[string]'
$requiredExes.Add($ntfsIndexExe)
$requiredExes.Add($winTelemetryExe)
$requiredExes.Add($winUiDaemonExe)
$requiredExes.Add($winBgExe)
foreach ($optDaemon in $selectedOptionalDaemons) {
    $requiredExes.Add((Join-Path $resolvedBinDir $optDaemon.exeName))
}
if ($EnableStartupWarm) {
    $requiredExes.Add((Join-Path $resolvedBinDir "win-startup-cache.exe"))
}

foreach ($requiredExe in $requiredExes) {
    if (-not (Test-Path -LiteralPath $requiredExe)) {
        $whatIfSourceCandidate = if ($WhatIfPreference -and -not [string]::IsNullOrWhiteSpace($resolvedSource)) {
            Join-Path $resolvedSource (Split-Path -Leaf $requiredExe)
        }
        else {
            ""
        }
        if (-not [string]::IsNullOrWhiteSpace($whatIfSourceCandidate) -and (Test-Path -LiteralPath $whatIfSourceCandidate)) {
            Write-Host "[WHATIF] Verified binary in SourceBinDir: $whatIfSourceCandidate"
        }
        else {
            throw "Required WinTurbo binary not found: $requiredExe (pass -SourceBinDir or place binaries in -BinDir)."
        }
    }
}

if ([string]::IsNullOrWhiteSpace($SourceBinDir) -and -not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    if (-not [string]::IsNullOrWhiteSpace($repoRoot)) {
        $repoTargetRelease = Join-Path $repoRoot "target\release"
        if ((Test-Path -LiteralPath $repoTargetRelease) -and ((Normalize-PathEntry -Entry $repoTargetRelease) -ine (Normalize-PathEntry -Entry $resolvedBinDir))) {
            $staleBins = New-Object 'System.Collections.Generic.List[string]'
            $releaseExes = @(Get-ChildItem -LiteralPath $repoTargetRelease -Filter "*.exe" -File -ErrorAction SilentlyContinue)
            foreach ($relExe in $releaseExes) {
                $deployedExePath = Join-Path $resolvedBinDir $relExe.Name
                if (Test-Path -LiteralPath $deployedExePath) {
                    $deployedItem = Get-Item -LiteralPath $deployedExePath -ErrorAction SilentlyContinue
                    if ($null -ne $deployedItem -and ($relExe.LastWriteTimeUtc - $deployedItem.LastWriteTimeUtc).TotalSeconds -gt 2) {
                        $staleBins.Add("$($relExe.Name) (deployed=$($deployedItem.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')), target\release=$($relExe.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))")
                    }
                }
            }
            if ($staleBins.Count -gt 0) {
                $staleSummary = ($staleBins.ToArray()) -join "; "
                Write-Warning "[STALE-BIN] $($staleBins.Count) binary(ies) in $resolvedBinDir are older than $($repoTargetRelease): $staleSummary. Re-run with -SourceBinDir `"$repoTargetRelease`" to avoid deploying stale binaries."
            }
        }
    }
}

$optionalBackupEntries = New-Object 'System.Collections.Generic.List[object]'
foreach ($optDaemon in $selectedOptionalDaemons) {
    $optionalBackupEntries.Add([ordered]@{
        taskName    = $optDaemon.taskName
        processName = $optDaemon.processName
        exeName     = $optDaemon.exeName
        arguments   = $optDaemon.arguments
    })
}

# 1. Backup current state once (idempotent: never overwrite existing pre-deploy backup)
if (-not (Test-Path -LiteralPath $BackupPath)) {
    if ($PSCmdlet.ShouldProcess($BackupPath, "Create pre-deployment backup-state.json")) {
        if (-not [string]::IsNullOrWhiteSpace($backupDir) -and -not (Test-Path -LiteralPath $backupDir)) {
            New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
        }
        $backupObj = [ordered]@{
            schemaVersion     = 2
            createdAtUtc      = [DateTime]::UtcNow.ToString("o")
            binDir            = $resolvedBinDir
            serviceName       = $ServiceName
            scheduledTaskName = $TaskName
            optionalTasks     = $optionalBackupEntries.ToArray()
            wsearch           = Get-WSearchBackupState
            sysMain           = if (-not $SkipSysMain) { Get-SysMainBackupState } else { $null }
            userPath          = Get-UserPathBackupState
            clipboard         = Get-ClipboardBackupState
            psProfile         = if (-not $SkipProfile) { Get-PsProfileBackupState -ProfilePath $psProfilePath } else { $null }
            desktopRevertDir  = if (-not $SkipDesktopRevert) { $desktopRevertDir } else { $null }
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
    if ($PSCmdlet.ShouldProcess($BackupPath, "Merge v2 metadata into existing backup-state.json")) {
        $rawExisting = [System.IO.File]::ReadAllText($BackupPath, [System.Text.Encoding]::UTF8)
        $existingBackup = $rawExisting | ConvertFrom-Json
        if ($null -eq $existingBackup) {
            throw "Existing backup-state.json at $BackupPath is empty or invalid JSON."
        }
        $changed = $false

        if ($optionalBackupEntries.Count -gt 0) {
            $mergedTasks = New-Object 'System.Collections.Generic.List[object]'
            $seenTasks = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

            if (Test-HasProperty -InputObject $existingBackup -PropertyName "optionalTasks") {
                foreach ($existingTask in @($existingBackup.optionalTasks)) {
                    if ($null -ne $existingTask -and (Test-HasProperty -InputObject $existingTask -PropertyName "taskName")) {
                        $existingTaskName = [string]$existingTask.taskName
                        if (-not [string]::IsNullOrWhiteSpace($existingTaskName) -and $seenTasks.Add($existingTaskName)) {
                            $mergedTasks.Add($existingTask)
                        }
                    }
                }
            }

            foreach ($entry in $optionalBackupEntries) {
                if ($seenTasks.Add([string]$entry.taskName)) {
                    $mergedTasks.Add($entry)
                    $changed = $true
                }
            }
            $existingBackup | Add-Member -NotePropertyName "optionalTasks" -NotePropertyValue $mergedTasks.ToArray() -Force
        }

        if (-not $SkipSysMain -and (-not (Test-HasProperty -InputObject $existingBackup -PropertyName "sysMain") -or $null -eq $existingBackup.sysMain)) {
            $existingBackup | Add-Member -NotePropertyName "sysMain" -NotePropertyValue (Get-SysMainBackupState) -Force
            $changed = $true
        }
        if (-not $SkipProfile -and (-not (Test-HasProperty -InputObject $existingBackup -PropertyName "psProfile") -or $null -eq $existingBackup.psProfile)) {
            $existingBackup | Add-Member -NotePropertyName "psProfile" -NotePropertyValue (Get-PsProfileBackupState -ProfilePath $psProfilePath) -Force
            $changed = $true
        }
        if (-not $SkipDesktopRevert -and (-not (Test-HasProperty -InputObject $existingBackup -PropertyName "desktopRevertDir") -or [string]::IsNullOrWhiteSpace([string]$existingBackup.desktopRevertDir))) {
            $existingBackup | Add-Member -NotePropertyName "desktopRevertDir" -NotePropertyValue $desktopRevertDir -Force
            $changed = $true
        }

        if ($changed) {
            $existingBackup | Add-Member -NotePropertyName "schemaVersion" -NotePropertyValue 2 -Force
            $tmpBackup = "$BackupPath.tmp"
            $json = $existingBackup | ConvertTo-Json -Depth 6
            [System.IO.File]::WriteAllText($tmpBackup, $json, [System.Text.UTF8Encoding]::new($false))
            Move-Item -LiteralPath $tmpBackup -Destination $BackupPath -Force
            Write-Host "[BACKUP] Merged v2 fields into $BackupPath (schemaVersion=2)"
        }
    }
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
        $scRes = Invoke-NativeCommand -FilePath "sc.exe" -Arguments @("config", "WSearch", "start=", "disabled")
        if ($scRes.ExitCode -ne 0) {
            throw "Failed to disable WSearch via sc.exe (exit $($scRes.ExitCode)): $($scRes.Output)"
        }
        Write-Host "[SERVICE] WSearch stopped and disabled"
    }
}

# 2b. Stop & disable SysMain (Superfetch) unless -SkipSysMain
if (-not $SkipSysMain) {
    $sysMainSvc = Get-Service -Name "SysMain" -ErrorAction SilentlyContinue
    if ($null -ne $sysMainSvc) {
        if ($sysMainSvc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            if ($PSCmdlet.ShouldProcess("SysMain", "Stop SysMain (Superfetch) service")) {
                Stop-Service -Name "SysMain" -Force -ErrorAction Stop
                $sysMainSvc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
            }
        }
        if ($PSCmdlet.ShouldProcess("SysMain", "Disable SysMain startup via sc.exe")) {
            $scRes = Invoke-NativeCommand -FilePath "sc.exe" -Arguments @("config", "SysMain", "start=", "disabled")
            if ($scRes.ExitCode -ne 0) {
                throw "Failed to disable SysMain via sc.exe (exit $($scRes.ExitCode)): $($scRes.Output)"
            }
            Write-Host "[SERVICE] SysMain stopped and disabled"
        }
    }
}

$ntfsProbeExe = if ((Test-Path -LiteralPath $ntfsIndexExe) -or [string]::IsNullOrWhiteSpace($resolvedSource)) {
    $ntfsIndexExe
}
else {
    Join-Path $resolvedSource "ntfs-index.exe"
}
$serviceBinCmd = Resolve-NtfsIndexServiceArgs -ExePath $ntfsIndexExe -BaseDir $installRoot -ProbeExePath $ntfsProbeExe
$nativePassingVar = Get-Variable -Name "PSNativeCommandArgumentPassing" -ErrorAction SilentlyContinue
$useLegacyArgPassing = ($null -eq $nativePassingVar) -or ([string]$nativePassingVar.Value -ieq "Legacy")
$scBinPathArg = if ($useLegacyArgPassing) { $serviceBinCmd.Replace('"', '\"') } else { $serviceBinCmd }
$existingWinTurboSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -eq $existingWinTurboSvc) {
    if ($PSCmdlet.ShouldProcess($ServiceName, "Create Windows service pointing to $serviceBinCmd")) {
        $createRes = Invoke-NativeCommand -FilePath "sc.exe" -Arguments @("create", $ServiceName, "binPath=", $scBinPathArg, "start=", "auto", "DisplayName=", "WinTurbo NTFS USN Indexer")
        if ($createRes.ExitCode -ne 0) {
            throw "sc.exe create $ServiceName failed (exit $($createRes.ExitCode)): $($createRes.Output)"
        }
        [void](Invoke-NativeCommand -FilePath "sc.exe" -Arguments @("description", $ServiceName, "High-speed NTFS USN journal indexer for WinTurbo."))
        [void](Invoke-NativeCommand -FilePath "sc.exe" -Arguments @("failure", $ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/30000"))
        Write-Host "[SERVICE] Created $ServiceName -> $serviceBinCmd"
    }
}
else {
    if ($PSCmdlet.ShouldProcess($ServiceName, "Update existing Windows service configuration")) {
        $cfgRes = Invoke-NativeCommand -FilePath "sc.exe" -Arguments @("config", $ServiceName, "binPath=", $scBinPathArg, "start=", "auto", "DisplayName=", "WinTurbo NTFS USN Indexer")
        if ($cfgRes.ExitCode -ne 0) {
            throw "sc.exe config $ServiceName failed (exit $($cfgRes.ExitCode)): $($cfgRes.Output)"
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
        $wtExePath = Join-Path $resolvedBinDir "wt.exe"
        $envWriteKey.SetValue("WINTURBO_WT_PATH", $wtExePath, [Microsoft.Win32.RegistryValueKind]::String)
        $env:WINTURBO_WT_PATH = $wtExePath
        Send-EnvironmentSettingChange
        Write-Host "[PATH] Prepended $resolvedBinDir to User PATH and set User WINTURBO_WT_PATH=$wtExePath"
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

Register-WinTurboDaemonTask `
    -DaemonTaskName $TaskName `
    -Description "WinTurbo UI & Clipboard Overlay Daemon" `
    -BgLauncherExe $winBgExe `
    -LogPath (Join-Path $logsDir "$TaskName.log") `
    -ExePath $winUiDaemonExe `
    -Arguments "" `
    -WorkingDirectory $resolvedBinDir `
    -ProcessName "win-ui-daemon" `
    -SkipStart:$SkipDaemonStart

# 6. Register & start optional opt-in optimization daemons (windowless via win-bg.exe)
foreach ($optDaemon in $selectedOptionalDaemons) {
    $optExePath = Join-Path $resolvedBinDir $optDaemon.exeName
    Register-WinTurboDaemonTask `
        -DaemonTaskName $optDaemon.taskName `
        -Description $optDaemon.description `
        -BgLauncherExe $winBgExe `
        -LogPath (Join-Path $logsDir "$($optDaemon.taskName).log") `
        -ExePath $optExePath `
        -Arguments $optDaemon.arguments `
        -WorkingDirectory $resolvedBinDir `
        -ProcessName $optDaemon.processName `
        -SkipStart:$SkipDaemonStart
}

# 6b. Optionally learn startup session profile and register WinTurboStartupWarm logon task
if ($EnableStartupWarm) {
    $winStartupCacheExe = Join-Path $resolvedBinDir "win-startup-cache.exe"
    $startupProfilePath = Join-Path $installRoot "session.wtprof"

    if ($PSCmdlet.ShouldProcess($startupProfilePath, "Learn startup session profile via win-startup-cache.exe")) {
        if (-not (Test-Path -LiteralPath $installRoot)) {
            New-Item -ItemType Directory -Path $installRoot -Force | Out-Null
        }
        $learnRes = Invoke-NativeCommand -FilePath $winStartupCacheExe -Arguments @("learn", "--out", $startupProfilePath, "--max-mb", "128")
        if ($learnRes.ExitCode -ne 0) {
            Write-Warning "[STARTUP-WARM] win-startup-cache learn returned exit $($learnRes.ExitCode): $($learnRes.Output)"
        }
        else {
            Write-Host "[STARTUP-WARM] Learned startup profile at $startupProfilePath"
        }
    }

    $startupProbeExe = if ((Test-Path -LiteralPath $winStartupCacheExe) -or [string]::IsNullOrWhiteSpace($resolvedSource)) {
        $winStartupCacheExe
    }
    else {
        Join-Path $resolvedSource "win-startup-cache.exe"
    }

    $warmArgs = "warm --profile `"$startupProfilePath`""
    if (Test-Path -LiteralPath $startupProbeExe) {
        try {
            $warmHelpRes = Invoke-NativeCommand -FilePath $startupProbeExe -Arguments @("warm", "--help")
            $warmHelp = $warmHelpRes.Output
            if ($warmHelpRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($warmHelp)) {
                if ($warmHelp -match '(?m)(?:^|\s)--profile(?:\s|,|=|$)') {
                    $warmArgs = "warm --profile `"$startupProfilePath`""
                }
                elseif ($warmHelp -match '(?m)(?:^|\s)--in(?:\s|,|=|$)') {
                    $warmArgs = "warm --in `"$startupProfilePath`""
                }
                elseif ($warmHelp -match '(?m)(?:^|\s)--file(?:\s|,|=|$)') {
                    $warmArgs = "warm --file `"$startupProfilePath`""
                }
                else {
                    $warmArgs = "warm `"$startupProfilePath`""
                }
            }
        }
        catch {
            $warmArgs = "warm --profile `"$startupProfilePath`""
        }
    }

    Register-WinTurboDaemonTask `
        -DaemonTaskName "WinTurboStartupWarm" `
        -Description "WinTurbo Startup Session Profile Pre-Warmer" `
        -BgLauncherExe $winBgExe `
        -LogPath (Join-Path $logsDir "WinTurboStartupWarm.log") `
        -ExePath $winStartupCacheExe `
        -Arguments $warmArgs `
        -WorkingDirectory $resolvedBinDir `
        -ProcessName "win-startup-cache" `
        -SkipStart
}

# 7. Wire WinTurbo.psm1 into $PROFILE.CurrentUserAllHosts (fenced, reversible)
if (-not $SkipProfile) {
    $localPsm1 = Join-Path $installScriptsDir "WinTurbo.psm1"
    if ((Test-Path -LiteralPath $localPsm1) -or $WhatIfPreference) {
        if ($PSCmdlet.ShouldProcess($psProfilePath, "Add WinTurbo.psm1 fenced import block to PowerShell profile")) {
            try {
                $profDir = Split-Path -Parent $psProfilePath
                if (-not [string]::IsNullOrWhiteSpace($profDir) -and -not (Test-Path -LiteralPath $profDir)) {
                    New-Item -ItemType Directory -Path $profDir -Force -ErrorAction Stop | Out-Null
                }
                if (-not [string]::IsNullOrWhiteSpace($profDir) -and -not (Test-Path -LiteralPath $profDir)) {
                    throw [System.IO.DirectoryNotFoundException]::new("Profile directory could not be created (possibly blocked by Controlled Folder Access): $profDir")
                }
                $escapedPsm1 = $localPsm1.Replace("'", "''")
                $escapedWtExe = (Join-Path $resolvedBinDir "wt.exe").Replace('`', '``').Replace('"', '`"').Replace('$', '`$')
                $fencedBlock = @(
                    "# >>> WinTurbo >>>",
                    "`$env:WINTURBO_WT_PATH = `"$escapedWtExe`"",
                    "if (Test-Path -LiteralPath '$escapedPsm1') {",
                    "    Import-Module -Name '$escapedPsm1' -DisableNameChecking -ErrorAction SilentlyContinue",
                    "    if (Get-Command Enable-WinTurboAliases -ErrorAction SilentlyContinue) { Enable-WinTurboAliases }",
                    "}",
                    "# <<< WinTurbo <<<"
                ) -join "`r`n"

                $existingProfile = if (Test-Path -LiteralPath $psProfilePath) {
                    [System.IO.File]::ReadAllText($psProfilePath, [System.Text.Encoding]::UTF8)
                }
                else {
                    ""
                }

                $pattern = '(?s)# >>> WinTurbo >>>.*?# <<< WinTurbo <<<'
                if ($existingProfile -match $pattern) {
                    $updatedProfile = [System.Text.RegularExpressions.Regex]::Replace($existingProfile, $pattern, $fencedBlock.Replace('$', '$$'))
                }
                elseif ([string]::IsNullOrWhiteSpace($existingProfile)) {
                    $updatedProfile = $fencedBlock + "`r`n"
                }
                else {
                    $trimmedEnd = $existingProfile.TrimEnd("`r", "`n")
                    $updatedProfile = $trimmedEnd + "`r`n`r`n" + $fencedBlock + "`r`n"
                }

                [System.IO.File]::WriteAllText($psProfilePath, $updatedProfile, [System.Text.UTF8Encoding]::new($false))
                Write-Host "[PROFILE] Wired WinTurbo.psm1 in $psProfilePath"
            }
            catch {
                Write-Warning "[PROFILE] Could not update $psProfilePath ($($_.Exception.Message)); continuing."
            }
        }
    }
}

# 8. Create Desktop Revert-BetterW10 launcher unless -SkipDesktopRevert
if (-not $SkipDesktopRevert) {
    $localRollbackScript = Join-Path $installScriptsDir "rollback.ps1"
    Install-DesktopRevertKit `
        -RevertDir $desktopRevertDir `
        -LocalRollbackScript $localRollbackScript `
        -InstallRoot $installRoot `
        -BinDir $resolvedBinDir `
        -BackupPath $BackupPath `
        -ServiceName $ServiceName `
        -TaskName $TaskName
}

Write-Host "[DONE] WinTurbo OS integration deployed cleanly."
