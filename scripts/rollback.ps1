<#
.SYNOPSIS
    Instantly and idempotently rolls back WinTurbo OS integration from backup-state.json.
.DESCRIPTION
    - Stops and deletes WinTurboIndex service.
    - Restores WSearch original start type (default delayed-auto) and starts it.
    - Removes IFEO Debugger value on taskmgr.exe (or restores original value if present).
    - Removes BinDir from User PATH cleanly and broadcasts WM_SETTINGCHANGE.
    - Stops win-ui-daemon.exe, removes scheduled logon task, restores EnableClipboardHistory.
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

# 2. Restore WSearch start type & start it
$targetWSearchStart = if ($backup -and $backup.wsearch -and $backup.wsearch.scStartType) {
    [string]$backup.wsearch.scStartType
}
else {
    "delayed-auto"
}
$shouldStartWSearch = if ($backup -and $backup.wsearch) {
    ($backup.wsearch.wasRunning -eq $true) -or ($targetWSearchStart -ne "disabled")
}
else {
    $true
}

$wsearchSvc = Get-Service -Name "WSearch" -ErrorAction SilentlyContinue
if ($null -ne $wsearchSvc) {
    if ($PSCmdlet.ShouldProcess("WSearch", "Restore WSearch start=$targetWSearchStart")) {
        $cfgOut = & sc.exe config WSearch start= $targetWSearchStart 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to restore WSearch start type ($targetWSearchStart): $cfgOut"
        }
        if ($shouldStartWSearch -and $wsearchSvc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
            Start-Service -Name "WSearch" -ErrorAction Stop
            $wsearchSvc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
        }
        Write-Host "[SERVICE] WSearch restored to start=$targetWSearchStart"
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

# 5. Stop win-ui-daemon.exe, remove scheduled task, restore EnableClipboardHistory
$daemonProcs = Get-Process -Name "win-ui-daemon" -ErrorAction SilentlyContinue
if ($daemonProcs) {
    if ($PSCmdlet.ShouldProcess("win-ui-daemon.exe", "Stop running daemon process(es)")) {
        $daemonProcs | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
        Write-Host "[DAEMON] Stopped win-ui-daemon.exe"
    }
}

$existingTask = Get-ScheduledTask -TaskName $effectiveTaskName -ErrorAction SilentlyContinue
if ($null -ne $existingTask) {
    if ($PSCmdlet.ShouldProcess($effectiveTaskName, "Unregister scheduled task")) {
        Unregister-ScheduledTask -TaskName $effectiveTaskName -Confirm:$false
        Write-Host "[TASK] Unregistered $effectiveTaskName"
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

    # Check WSearch state
    $wsearchAfter = Get-Service -Name "WSearch" -ErrorAction SilentlyContinue
    if ($null -ne $wsearchAfter) {
        $wsearchReg = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\WSearch" -ErrorAction SilentlyContinue
        $actualStart = if ($null -ne $wsearchReg.Start) { [int]$wsearchReg.Start } else { -1 }
        $actualDelayed = if ($null -ne $wsearchReg.DelayedAutostart) { [int]$wsearchReg.DelayedAutostart } else { 0 }
        $expectedOk = switch ($targetWSearchStart) {
            "delayed-auto" { ($actualStart -eq 2 -and $actualDelayed -eq 1) }
            "auto"         { ($actualStart -eq 2 -and $actualDelayed -eq 0) }
            "demand"       { ($actualStart -eq 3) }
            "disabled"     { ($actualStart -eq 4) }
            default        { $true }
        }
        if (-not $expectedOk) {
            $failures.Add("WSearch startup mismatch (Start=$actualStart, Delayed=$actualDelayed, expected=$targetWSearchStart)")
        }
        elseif ($shouldStartWSearch -and $wsearchAfter.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
            $failures.Add("WSearch is $($wsearchAfter.Status) instead of Running")
        }
        else {
            Write-Host "[VERIFY PASS] WSearch restored ($targetWSearchStart, $($wsearchAfter.Status))"
        }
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
