<#
.SYNOPSIS
    Instantly and idempotently rolls back WinTurbo OS integration from backup-state.json.
.DESCRIPTION
    - Stops and deletes WinTurboIndex service.
    - Restores WSearch and SysMain (if backed up) original start types and running states.
    - Removes IFEO Debugger value on taskmgr.exe (or restores original value if present).
    - Removes BinDir from User PATH cleanly and broadcasts WM_SETTINGCHANGE.
    - Gracefully stops child daemons (win-ui-daemon, win-scheduler, win-guard, win-mem) then win-bg, unregisters scheduled tasks, and restores EnableClipboardHistory.
    - Restores $PROFILE.CurrentUserAllHosts, win-power/win-explorer-fix backups, hosts entries, and removes Desktop Revert-BetterW10 folder.
    - Runs full post-rollback verification and exits non-zero if any check fails.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\rollback.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$BinDir = "C:\win-turbo\bin",
    [string]$BackupPath = "C:\win-turbo\backup-state.json",
    [string]$ServiceName = "WinTurboIndex",
    [string]$TaskName = "WinTurboUiDaemon"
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

function Stop-WinTurboProcessGracefully {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$ProcessName,
        [int]$TimeoutMs = 3000
    )

    $procs = @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) { return }

    if ($PSCmdlet.ShouldProcess("$ProcessName.exe", "Gracefully stop running daemon process(es)")) {
        foreach ($p in $procs) {
            try {
                if (-not $p.HasExited) {
                    if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
                        [void]$p.CloseMainWindow()
                    }
                    else {
                        & taskkill.exe /PID $p.Id 2>&1 | Out-Null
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
        Write-Host "[DAEMON] Stopped $ProcessName.exe"
    }
}

function Restore-WindowsServiceState {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Name,
        [object]$BackupState,
        [string]$DefaultStartType = "delayed-auto"
    )

    $targetStart = if ($BackupState -and (Test-HasProperty -InputObject $BackupState -PropertyName "scStartType") -and -not [string]::IsNullOrWhiteSpace([string]$BackupState.scStartType)) {
        [string]$BackupState.scStartType
    }
    else {
        $DefaultStartType
    }

    $shouldStart = if ($BackupState -and (Test-HasProperty -InputObject $BackupState -PropertyName "wasRunning")) {
        ($BackupState.wasRunning -eq $true) -or ($targetStart -ne "disabled")
    }
    else {
        ($targetStart -ne "disabled")
    }

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        if ($PSCmdlet.ShouldProcess($Name, "Restore $Name start=$targetStart")) {
            $cfgOut = & sc.exe config $Name start= $targetStart 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to restore $Name start type ($targetStart): $cfgOut"
            }
            if ($shouldStart -and $svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
                Start-Service -Name $Name -ErrorAction Stop
                $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
            }
            Write-Host "[SERVICE] $Name restored to start=$targetStart"
        }
    }

    return [ordered]@{
        name        = $Name
        targetStart = $targetStart
        shouldStart = $shouldStart
    }
}

function Test-ServiceRestoredState {
    param(
        [string]$Name,
        [string]$ExpectedStart,
        [bool]$ShouldBeRunning,
        [System.Collections.Generic.List[string]]$Failures
    )

    $svcAfter = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svcAfter) { return }

    $svcReg = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -ErrorAction SilentlyContinue
    $actualStart = if ((Test-HasProperty -InputObject $svcReg -PropertyName "Start") -and $null -ne $svcReg.Start) { [int]$svcReg.Start } else { -1 }
    $actualDelayed = if ((Test-HasProperty -InputObject $svcReg -PropertyName "DelayedAutostart") -and $null -ne $svcReg.DelayedAutostart) { [int]$svcReg.DelayedAutostart } else { 0 }
    $expectedOk = switch ($ExpectedStart) {
        "delayed-auto" { ($actualStart -eq 2 -and $actualDelayed -eq 1) }
        "auto"         { ($actualStart -eq 2 -and $actualDelayed -eq 0) }
        "demand"       { ($actualStart -eq 3) }
        "disabled"     { ($actualStart -eq 4) }
        default        { $true }
    }
    if (-not $expectedOk) {
        $Failures.Add("$Name startup mismatch (Start=$actualStart, Delayed=$actualDelayed, expected=$ExpectedStart)")
    }
    elseif ($ShouldBeRunning -and $svcAfter.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
        $Failures.Add("$Name is $($svcAfter.Status) instead of Running")
    }
    else {
        Write-Host "[VERIFY PASS] $Name restored ($ExpectedStart, $($svcAfter.Status))"
    }
}

function Resolve-DefaultProfilePath {
    $profVar = Get-Variable -Name "PROFILE" -ErrorAction SilentlyContinue
    if ($null -ne $profVar -and $null -ne $profVar.Value) {
        if ((Test-HasProperty -InputObject $profVar.Value -PropertyName "CurrentUserAllHosts") -and -not [string]::IsNullOrWhiteSpace([string]$profVar.Value.CurrentUserAllHosts)) {
            return [string]$profVar.Value.CurrentUserAllHosts
        }
        if ($profVar.Value -is [string] -and -not [string]::IsNullOrWhiteSpace($profVar.Value)) {
            return (Join-Path (Split-Path -Parent $profVar.Value) "profile.ps1")
        }
    }
    return (Join-Path ([Environment]::GetFolderPath("MyDocuments")) "WindowsPowerShell\profile.ps1")
}

function Restore-PowerShellProfile {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([object]$Backup)

    $profBackup = if ($Backup -and (Test-HasProperty -InputObject $Backup -PropertyName "psProfile")) { $Backup.psProfile } else { $null }
    $profilePath = if ($profBackup -and (Test-HasProperty -InputObject $profBackup -PropertyName "path") -and -not [string]::IsNullOrWhiteSpace([string]$profBackup.path)) {
        [string]$profBackup.path
    }
    else {
        Resolve-DefaultProfilePath
    }

    if (-not (Test-Path -LiteralPath $profilePath)) { return }

    $currentText = [System.IO.File]::ReadAllText($profilePath, [System.Text.Encoding]::UTF8)
    $pattern = '(?s)\r?\n*# >>> WinTurbo >>>.*?# <<< WinTurbo <<<\r?\n*'
    $hasBlock = $currentText -match '# >>> WinTurbo >>>'
    $createdByDeploy = ($null -ne $profBackup -and (Test-HasProperty -InputObject $profBackup -PropertyName "existed") -and ($profBackup.existed -eq $false))

    if (-not $hasBlock -and -not $createdByDeploy) { return }

    if ($PSCmdlet.ShouldProcess($profilePath, "Remove WinTurbo fenced block from PowerShell profile")) {
        $cleaned = [System.Text.RegularExpressions.Regex]::Replace($currentText, $pattern, "`r`n")
        $cleaned = $cleaned.Trim("`r", "`n")
        if ($createdByDeploy -and [string]::IsNullOrWhiteSpace($cleaned)) {
            Remove-Item -LiteralPath $profilePath -Force
            Write-Host "[PROFILE] Deleted deploy-created $profilePath"
        }
        else {
            $finalContent = if ([string]::IsNullOrWhiteSpace($cleaned)) { "" } else { $cleaned + "`r`n" }
            [System.IO.File]::WriteAllText($profilePath, $finalContent, [System.Text.UTF8Encoding]::new($false))
            Write-Host "[PROFILE] Removed WinTurbo block from $profilePath"
        }
    }
}

function Remove-HostsFreeboxEntry {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    if (-not (Test-Path -LiteralPath $hostsPath)) { return }

    $lines = [System.IO.File]::ReadAllLines($hostsPath, [System.Text.Encoding]::UTF8)
    $kept = New-Object 'System.Collections.Generic.List[string]'
    $removed = 0
    foreach ($line in $lines) {
        if ($line -match '#\s*win-explorer-fix-freebox') {
            $removed++
            continue
        }
        $kept.Add($line)
    }

    if ($removed -gt 0) {
        if ($PSCmdlet.ShouldProcess($hostsPath, "Strip $removed # win-explorer-fix-freebox line(s) and flush DNS")) {
            $newText = ($kept.ToArray()) -join "`r`n"
            if (-not [string]::IsNullOrEmpty($newText)) { $newText += "`r`n" }
            [System.IO.File]::WriteAllText($hostsPath, $newText, [System.Text.UTF8Encoding]::new($false))
            & ipconfig.exe /flushdns 2>&1 | Out-Null
            Write-Host "[HOSTS] Stripped $removed # win-explorer-fix-freebox entry(ies) and flushed DNS"
        }
    }
}

function Remove-DesktopRevertFolder {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([object]$Backup)

    $revertDir = if ($Backup -and (Test-HasProperty -InputObject $Backup -PropertyName "desktopRevertDir") -and -not [string]::IsNullOrWhiteSpace([string]$Backup.desktopRevertDir)) {
        [string]$Backup.desktopRevertDir
    }
    else {
        $baseDesktop = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
            Join-Path $env:USERPROFILE "Desktop"
        }
        else {
            [Environment]::GetFolderPath("Desktop")
        }
        Join-Path $baseDesktop "Revert-BetterW10"
    }

    if (-not (Test-Path -LiteralPath $revertDir)) { return }

    $selfRevertEnv = [Environment]::GetEnvironmentVariable("WINTURBO_REVERT_SELF")
    $runningFromInside = $false
    if (-not [string]::IsNullOrWhiteSpace($selfRevertEnv)) {
        $normSelf = Normalize-PathEntry -Entry $selfRevertEnv
        $normTarget = Normalize-PathEntry -Entry $revertDir
        if ($normSelf -ieq $normTarget) {
            $runningFromInside = $true
        }
    }

    if ($runningFromInside) {
        Write-Host "[REVERT] Running from $revertDir; folder self-cleanup deferred to launcher exit"
        return
    }

    if ($PSCmdlet.ShouldProcess($revertDir, "Remove Desktop Revert-BetterW10 folder")) {
        try {
            Remove-Item -LiteralPath $revertDir -Recurse -Force -ErrorAction Stop
            Write-Host "[REVERT] Removed Desktop folder $revertDir"
        }
        catch {
            Start-Process -FilePath "cmd.exe" -ArgumentList "/c `"ping 127.0.0.1 -n 3 >nul & rd /s /q `"$revertDir`"`"" -WindowStyle Hidden
            Write-Host "[REVERT] Scheduled delayed removal of $revertDir"
        }
    }
}

if (-not $WhatIfPreference -and -not (Test-IsAdministrator)) {
    throw "rollback.ps1 must be run from an elevated (Administrator) PowerShell session."
}

$backup = $null
if (Test-Path -LiteralPath $BackupPath) {
    $rawJson = [System.IO.File]::ReadAllText($BackupPath, [System.Text.Encoding]::UTF8)
    $backup = $rawJson | ConvertFrom-Json
    Write-Host "[BACKUP] Loaded state from $BackupPath"
}
else {
    Write-Host "[BACKUP] No backup-state.json at $BackupPath; using standard Windows defaults."
}

$effectiveBinDir = if ($backup -and $backup.binDir) { [string]$backup.binDir } else { [System.IO.Path]::GetFullPath($BinDir) }
$effectiveSvcName = if ($backup -and $backup.serviceName) { [string]$backup.serviceName } else { $ServiceName }
$effectiveTaskName = if ($backup -and $backup.scheduledTaskName) { [string]$backup.scheduledTaskName } else { $TaskName }

# 1. Stop & delete WinTurboIndex service
$wtSvc = Get-Service -Name $effectiveSvcName -ErrorAction SilentlyContinue
if ($null -ne $wtSvc) {
    if ($PSCmdlet.ShouldProcess($effectiveSvcName, "Stop and delete Windows service $effectiveSvcName")) {
        if ($wtSvc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            try {
                Stop-Service -Name $effectiveSvcName -Force -ErrorAction Stop
                $wtSvc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
            }
            catch {
                Get-Process -Name "ntfs-index" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 500
            }
        }
        $delOut = & sc.exe delete $effectiveSvcName 2>&1
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060) {
            throw "sc.exe delete $effectiveSvcName failed (exit $LASTEXITCODE): $delOut"
        }
        # Wait for SCM deletion to complete
        for ($i = 0; $i -lt 30; $i++) {
            if ($null -eq (Get-Service -Name $effectiveSvcName -ErrorAction SilentlyContinue)) { break }
            Start-Sleep -Milliseconds 250
        }
        Write-Host "[SERVICE] Removed $effectiveSvcName"
    }
}
else {
    Write-Host "[SERVICE] $effectiveSvcName already absent"
}

# 2. Restore WSearch & SysMain (if backed up) start types and running states
$wsearchBackupObj = if ($backup -and (Test-HasProperty -InputObject $backup -PropertyName "wsearch")) { $backup.wsearch } else { $null }
$wsearchRestoreInfo = Restore-WindowsServiceState -Name "WSearch" -BackupState $wsearchBackupObj -DefaultStartType "delayed-auto"
$targetWSearchStart = [string]$wsearchRestoreInfo.targetStart
$shouldStartWSearch = [bool]$wsearchRestoreInfo.shouldStart

$sysMainRestoreInfo = $null
if ($backup -and (Test-HasProperty -InputObject $backup -PropertyName "sysMain") -and $null -ne $backup.sysMain) {
    $sysMainExisted = if (Test-HasProperty -InputObject $backup.sysMain -PropertyName "existed") { [bool]$backup.sysMain.existed } else { $true }
    if ($sysMainExisted) {
        $sysMainRestoreInfo = Restore-WindowsServiceState -Name "SysMain" -BackupState $backup.sysMain -DefaultStartType "auto"
    }
}

# 3. Remove or restore IFEO Debugger on taskmgr.exe
$ifeoKeyPath = if ($backup -and $backup.ifeoTaskmgr -and $backup.ifeoTaskmgr.keyPath) {
    [string]$backup.ifeoTaskmgr.keyPath
}
else {
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe"
}

if (Test-Path -LiteralPath $ifeoKeyPath) {
    if ($PSCmdlet.ShouldProcess($ifeoKeyPath, "Remove or restore IFEO Debugger value")) {
        if ($backup -and $backup.ifeoTaskmgr -and $backup.ifeoTaskmgr.hadDebugger) {
            Set-ItemProperty -LiteralPath $ifeoKeyPath -Name "Debugger" -Value ([string]$backup.ifeoTaskmgr.originalDebugger) -Type String
            Write-Host "[IFEO] Restored original taskmgr.exe Debugger"
        }
        else {
            $item = Get-Item -LiteralPath $ifeoKeyPath
            if (@($item.GetValueNames()) -contains "Debugger") {
                Remove-ItemProperty -LiteralPath $ifeoKeyPath -Name "Debugger" -Force
            }
            $refreshed = Get-Item -LiteralPath $ifeoKeyPath
            $keyExisted = if ($backup -and $backup.ifeoTaskmgr) { [bool]$backup.ifeoTaskmgr.keyExisted } else { $false }
            if (-not $keyExisted -and $refreshed.ValueCount -eq 0 -and $refreshed.SubKeyCount -eq 0) {
                Remove-Item -LiteralPath $ifeoKeyPath -Force
            }
            Write-Host "[IFEO] Removed taskmgr.exe Debugger"
        }
    }
}
else {
    Write-Host "[IFEO] taskmgr.exe key already absent"
}

# 4. Remove BinDir from User PATH cleanly
if ($PSCmdlet.ShouldProcess("HKCU:\Environment\Path", "Remove $effectiveBinDir from User PATH")) {
    $envWriteKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    if ($null -ne $envWriteKey) {
        try {
            $valNames = @($envWriteKey.GetValueNames())
            $pathValName = $valNames | Where-Object { $_ -ieq "Path" } | Select-Object -First 1
            if ($pathValName) {
                $currentRaw = [string]$envWriteKey.GetValue($pathValName, "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $valueKind = $envWriteKey.GetValueKind($pathValName)
                $targetNorm = Normalize-PathEntry -Entry $effectiveBinDir
                $kept = New-Object 'System.Collections.Generic.List[string]'

                foreach ($segment in ($currentRaw -split ';')) {
                    $trimmed = $segment.Trim()
                    if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
                    if ((Normalize-PathEntry -Entry $trimmed) -ieq $targetNorm) { continue }
                    $kept.Add($trimmed)
                }

                $newRaw = ($kept.ToArray()) -join ';'
                if ($backup -and $backup.userPath -and -not $backup.userPath.hadValue -and [string]::IsNullOrEmpty($newRaw)) {
                    $envWriteKey.DeleteValue($pathValName, $false)
                }
                else {
                    $envWriteKey.SetValue($pathValName, $newRaw, $valueKind)
                }
                Send-EnvironmentSettingChange
                Write-Host "[PATH] Removed $effectiveBinDir from User PATH"
            }
        }
        finally {
            $envWriteKey.Dispose()
        }
    }
}

# 5. Gracefully stop child daemons first (allowing RAII Drop guards to restore OS state),
#    then stop win-bg.exe wrappers, unregister scheduled tasks, and restore Clipboard History.
Stop-WinTurboProcessGracefully -ProcessName "win-ui-daemon" -TimeoutMs 3000

$optionalCandidates = New-Object 'System.Collections.Generic.List[object]'
$seenOptionalTasks = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

if ($backup -and (Test-HasProperty -InputObject $backup -PropertyName "optionalTasks") -and $null -ne $backup.optionalTasks) {
    foreach ($t in @($backup.optionalTasks)) {
        if ($null -eq $t) { continue }
        $tName = if (Test-HasProperty -InputObject $t -PropertyName "taskName") { [string]$t.taskName } else { "" }
        $pName = if (Test-HasProperty -InputObject $t -PropertyName "processName") { [string]$t.processName } else { "" }
        if (-not [string]::IsNullOrWhiteSpace($tName) -and $seenOptionalTasks.Add($tName)) {
            $optionalCandidates.Add([ordered]@{
                taskName    = $tName
                processName = $pName
                recorded    = $true
            })
        }
    }
}

foreach ($knownOpt in @(
    [ordered]@{ taskName = "WinTurboScheduler"; processName = "win-scheduler" },
    [ordered]@{ taskName = "WinTurboGuard";     processName = "win-guard" },
    [ordered]@{ taskName = "WinTurboMem";       processName = "win-mem" }
)) {
    if ($seenOptionalTasks.Add($knownOpt.taskName)) {
        $optionalCandidates.Add([ordered]@{
            taskName    = $knownOpt.taskName
            processName = $knownOpt.processName
            recorded    = $false
        })
    }
}

$optionalTasksToVerify = New-Object 'System.Collections.Generic.List[object]'
foreach ($opt in $optionalCandidates) {
    $optTaskName = [string]$opt.taskName
    $optProcName = [string]$opt.processName
    $existingOptTask = Get-ScheduledTask -TaskName $optTaskName -ErrorAction SilentlyContinue
    $hasRunningProc = (-not [string]::IsNullOrWhiteSpace($optProcName)) -and ($null -ne (Get-Process -Name $optProcName -ErrorAction SilentlyContinue))

    if ($opt.recorded -or ($null -ne $existingOptTask) -or $hasRunningProc) {
        $optionalTasksToVerify.Add($opt)
        if (-not [string]::IsNullOrWhiteSpace($optProcName)) {
            Stop-WinTurboProcessGracefully -ProcessName $optProcName -TimeoutMs 3000
        }
    }
}

# Stop any remaining win-bg.exe launchers after all child daemons have exited cleanly
Stop-WinTurboProcessGracefully -ProcessName "win-bg" -TimeoutMs 2000

$existingTask = Get-ScheduledTask -TaskName $effectiveTaskName -ErrorAction SilentlyContinue
if ($null -ne $existingTask) {
    if ($PSCmdlet.ShouldProcess($effectiveTaskName, "Stop and unregister scheduled task")) {
        Stop-ScheduledTask -TaskName $effectiveTaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $effectiveTaskName -Confirm:$false
        Write-Host "[TASK] Unregistered $effectiveTaskName"
    }
}

foreach ($opt in $optionalTasksToVerify) {
    $optTaskName = [string]$opt.taskName
    $existingOptTask = Get-ScheduledTask -TaskName $optTaskName -ErrorAction SilentlyContinue
    if ($null -ne $existingOptTask) {
        if ($PSCmdlet.ShouldProcess($optTaskName, "Stop and unregister optional scheduled task")) {
            Stop-ScheduledTask -TaskName $optTaskName -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $optTaskName -Confirm:$false
            Write-Host "[TASK] Unregistered $optTaskName"
        }
    }
}

$clipKeyPath = if ($backup -and $backup.clipboard -and $backup.clipboard.keyPath) {
    [string]$backup.clipboard.keyPath
}
else {
    "HKCU:\Software\Microsoft\Clipboard"
}

if ($PSCmdlet.ShouldProcess($clipKeyPath, "Restore EnableClipboardHistory")) {
    if ($backup -and $backup.clipboard) {
        if ($backup.clipboard.hadValue) {
            if (-not (Test-Path -LiteralPath $clipKeyPath)) {
                New-Item -Path $clipKeyPath -Force | Out-Null
            }
            Set-ItemProperty -LiteralPath $clipKeyPath -Name "EnableClipboardHistory" -Value ([int]$backup.clipboard.originalValue) -Type DWord
        }
        elseif (Test-Path -LiteralPath $clipKeyPath) {
            $clipItem = Get-Item -LiteralPath $clipKeyPath
            if (@($clipItem.GetValueNames()) -contains "EnableClipboardHistory") {
                Remove-ItemProperty -LiteralPath $clipKeyPath -Name "EnableClipboardHistory" -Force
            }
            $refreshedClip = Get-Item -LiteralPath $clipKeyPath
            if (-not $backup.clipboard.keyExisted -and $refreshedClip.ValueCount -eq 0 -and $refreshedClip.SubKeyCount -eq 0) {
                Remove-Item -LiteralPath $clipKeyPath -Force
            }
        }
    }
    elseif (Test-Path -LiteralPath $clipKeyPath) {
        Set-ItemProperty -LiteralPath $clipKeyPath -Name "EnableClipboardHistory" -Value 1 -Type DWord
    }
    Write-Host "[CLIPBOARD] EnableClipboardHistory restored"
}

# 5c. Restore PowerShell profile ($PROFILE.CurrentUserAllHosts)
Restore-PowerShellProfile -Backup $backup

# 5d. Restore optional win-power / win-explorer-fix backups & clean Freebox hosts entry
$installRoot = Split-Path -Parent $effectiveBinDir
$backupsDir = Join-Path $installRoot "backups"
$powerBackupPath = Join-Path $backupsDir "power-backup.json"
$winPowerExe = Join-Path $effectiveBinDir "win-power.exe"
if ((Test-Path -LiteralPath $powerBackupPath) -and (Test-Path -LiteralPath $winPowerExe)) {
    if ($PSCmdlet.ShouldProcess($powerBackupPath, "Restore power scheme via win-power.exe")) {
        $powOut = & $winPowerExe restore --backup $powerBackupPath 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "[POWER] win-power restore returned exit ${LASTEXITCODE}: $powOut"
        }
        else {
            Write-Host "[POWER] Restored power plan from $powerBackupPath"
        }
    }
}

$explorerBackupPath = Join-Path $backupsDir "explorer-backup.json"
$winExplorerFixExe = Join-Path $effectiveBinDir "win-explorer-fix.exe"
if ((Test-Path -LiteralPath $explorerBackupPath) -and (Test-Path -LiteralPath $winExplorerFixExe)) {
    if ($PSCmdlet.ShouldProcess($explorerBackupPath, "Restore Explorer settings via win-explorer-fix.exe")) {
        $expOut = & $winExplorerFixExe restore --backup $explorerBackupPath --apply 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "[EXPLORER] win-explorer-fix restore returned exit ${LASTEXITCODE}: $expOut"
        }
        else {
            Write-Host "[EXPLORER] Restored Explorer settings from $explorerBackupPath"
        }
    }
}

$svcOptBackupPath = Join-Path $backupsDir "svc-opt-backup.json"
$winSvcOptExe = Join-Path $effectiveBinDir "win-svc-opt.exe"
if ((Test-Path -LiteralPath $svcOptBackupPath) -and (Test-Path -LiteralPath $winSvcOptExe)) {
    if ($PSCmdlet.ShouldProcess($svcOptBackupPath, "Restore services via win-svc-opt.exe")) {
        $svcOut = & $winSvcOptExe restore --backup $svcOptBackupPath --apply 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "[SVC-OPT] win-svc-opt restore returned exit ${LASTEXITCODE}: $svcOut"
        }
        else {
            Write-Host "[SVC-OPT] Restored services from $svcOptBackupPath"
        }
    }
}

$taskOptBackupPath = Join-Path $backupsDir "task-opt-backup.json"
$winTaskOptExe = Join-Path $effectiveBinDir "win-task-opt.exe"
if ((Test-Path -LiteralPath $taskOptBackupPath) -and (Test-Path -LiteralPath $winTaskOptExe)) {
    if ($PSCmdlet.ShouldProcess($taskOptBackupPath, "Restore scheduled tasks via win-task-opt.exe")) {
        $taskOut = & $winTaskOptExe restore --backup $taskOptBackupPath --apply 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "[TASK-OPT] win-task-opt restore returned exit ${LASTEXITCODE}: $taskOut"
        }
        else {
            Write-Host "[TASK-OPT] Restored scheduled tasks from $taskOptBackupPath"
        }
    }
}

$werBackupPath = Join-Path $backupsDir "wer-backup.json"
$winCrashGuardExe = Join-Path $effectiveBinDir "win-crash-guard.exe"
if ((Test-Path -LiteralPath $werBackupPath) -and (Test-Path -LiteralPath $winCrashGuardExe)) {
    if ($PSCmdlet.ShouldProcess($werBackupPath, "Restore WER LocalDumps via win-crash-guard.exe")) {
        $werOut = & $winCrashGuardExe wer-restore --backup $werBackupPath --apply 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "[CRASH-GUARD] win-crash-guard wer-restore returned exit ${LASTEXITCODE}: $werOut"
        }
        else {
            Write-Host "[CRASH-GUARD] Restored WER LocalDumps from $werBackupPath"
        }
    }
}

$pagefileBackupPath = Join-Path $backupsDir "pagefile-backup.json"
$winMemExe = Join-Path $effectiveBinDir "win-mem.exe"
if ((Test-Path -LiteralPath $pagefileBackupPath) -and (Test-Path -LiteralPath $winMemExe)) {
    if ($PSCmdlet.ShouldProcess($pagefileBackupPath, "Restore PagingFiles registry via win-mem.exe")) {
        $pfOut = & $winMemExe pagefile restore --backup $pagefileBackupPath --apply 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "[PAGEFILE] win-mem pagefile restore returned exit ${LASTEXITCODE}: $pfOut"
        }
        else {
            Write-Host "[PAGEFILE] Restored PagingFiles from $pagefileBackupPath"
        }
    }
}

$warmTask = Get-ScheduledTask -TaskName "WinTurboStartupWarm" -ErrorAction SilentlyContinue
if ($null -ne $warmTask) {
    if ($PSCmdlet.ShouldProcess("WinTurboStartupWarm", "Unregister startup warm scheduled task")) {
        Unregister-ScheduledTask -TaskName "WinTurboStartupWarm" -Confirm:$false
        Write-Host "[TASK] Unregistered WinTurboStartupWarm"
    }
}

Remove-HostsFreeboxEntry

# 5e. Clean up Desktop Revert-BetterW10 folder safely
Remove-DesktopRevertFolder -Backup $backup

# 6. Verification suite (skip assertions in -WhatIf mode)
if (-not $WhatIfPreference) {
    $failures = New-Object 'System.Collections.Generic.List[string]'

    # Check WinTurboIndex absent
    if ($null -ne (Get-Service -Name $effectiveSvcName -ErrorAction SilentlyContinue)) {
        $failures.Add("Service $effectiveSvcName still exists")
    }
    else {
        Write-Host "[VERIFY PASS] Service $effectiveSvcName absent"
    }

    # Check WSearch & SysMain states
    Test-ServiceRestoredState -Name "WSearch" -ExpectedStart $targetWSearchStart -ShouldBeRunning $shouldStartWSearch -Failures $failures
    if ($null -ne $sysMainRestoreInfo) {
        Test-ServiceRestoredState -Name "SysMain" -ExpectedStart ([string]$sysMainRestoreInfo.targetStart) -ShouldBeRunning ([bool]$sysMainRestoreInfo.shouldStart) -Failures $failures
    }

    # Check IFEO absent (unless originally present)
    $expectedDebugger = if ($backup -and $backup.ifeoTaskmgr -and $backup.ifeoTaskmgr.hadDebugger) {
        [string]$backup.ifeoTaskmgr.originalDebugger
    } else { $null }

    $actualDebugger = $null
    if (Test-Path -LiteralPath $ifeoKeyPath) {
        $ifeoItem = Get-Item -LiteralPath $ifeoKeyPath
        if (@($ifeoItem.GetValueNames()) -contains "Debugger") {
            $actualDebugger = [string]$ifeoItem.GetValue("Debugger")
        }
    }
    if ($actualDebugger -ne $expectedDebugger) {
        $failures.Add("IFEO taskmgr.exe Debugger mismatch (actual='$actualDebugger', expected='$expectedDebugger')")
    }
    else {
        Write-Host "[VERIFY PASS] IFEO taskmgr.exe Debugger clean"
    }

    # Check User PATH clean
    $envCheckKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $false)
    $pathHasBin = $false
    if ($null -ne $envCheckKey) {
        try {
            $valNames = @($envCheckKey.GetValueNames())
            $pathValName = $valNames | Where-Object { $_ -ieq "Path" } | Select-Object -First 1
            if ($pathValName) {
                $rawNow = [string]$envCheckKey.GetValue($pathValName, "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $targetNorm = Normalize-PathEntry -Entry $effectiveBinDir
                foreach ($seg in ($rawNow -split ';')) {
                    if ((Normalize-PathEntry -Entry $seg) -ieq $targetNorm) {
                        $pathHasBin = $true
                        break
                    }
                }
            }
        }
        finally {
            $envCheckKey.Dispose()
        }
    }
    if ($pathHasBin) {
        $failures.Add("User PATH still contains $effectiveBinDir")
    }
    else {
        Write-Host "[VERIFY PASS] User PATH clean"
    }

    # Check Scheduled Task & Daemon stopped
    if ($null -ne (Get-ScheduledTask -TaskName $effectiveTaskName -ErrorAction SilentlyContinue)) {
        $failures.Add("Scheduled task $effectiveTaskName still exists")
    }
    elseif (Get-Process -Name "win-ui-daemon" -ErrorAction SilentlyContinue) {
        $failures.Add("win-ui-daemon.exe is still running")
    }
    else {
        Write-Host "[VERIFY PASS] Task $effectiveTaskName absent and daemon stopped"
    }

    # Check Optional Scheduled Tasks & Daemons stopped
    foreach ($optCheck in $optionalTasksToVerify) {
        $checkTaskName = [string]$optCheck.taskName
        $checkProcName = [string]$optCheck.processName
        if ($null -ne (Get-ScheduledTask -TaskName $checkTaskName -ErrorAction SilentlyContinue)) {
            $failures.Add("Optional scheduled task $checkTaskName still exists")
        }
        elseif (-not [string]::IsNullOrWhiteSpace($checkProcName) -and (Get-Process -Name $checkProcName -ErrorAction SilentlyContinue)) {
            $failures.Add("$checkProcName.exe is still running")
        }
        else {
            Write-Host "[VERIFY PASS] Optional task $checkTaskName absent and daemon stopped"
        }
    }

    if (Get-Process -Name "win-bg" -ErrorAction SilentlyContinue) {
        $failures.Add("win-bg.exe launcher process is still running")
    }
    else {
        Write-Host "[VERIFY PASS] win-bg.exe launchers stopped"
    }

    if ($failures.Count -gt 0) {
        foreach ($f in $failures) {
            Write-Error "[VERIFY FAIL] $f"
        }
        exit 1
    }

    # Archive backup-state.json after successful verified restore so next deploy captures fresh state
    if (Test-Path -LiteralPath $BackupPath) {
        $restoredPath = Join-Path (Split-Path -Parent $BackupPath) "backup-state.last-rollback.json"
        Move-Item -LiteralPath $BackupPath -Destination $restoredPath -Force
        Write-Host "[BACKUP] Archived restored state to $restoredPath"
    }

    Write-Host "[DONE] Rollback completed and all restoration checks passed."
}
