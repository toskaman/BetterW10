<#
.SYNOPSIS
    Instantly and idempotently rolls back WinTurbo OS integration from backup-state.json.
.DESCRIPTION
    - Stops and deletes WinTurboIndex service.
    - Restores WSearch and SysMain (if backed up) original start types and running states.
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
        Write-Host "[DAEMON] Stopped $ProcessName.exe"
    }
}

function Ensure-ProcessPriorityNativeType {
    if (-not ([System.Management.Automation.PSTypeName]'WinTurbo.NativeProcPrio').Type) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace WinTurbo
{
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_POWER_THROTTLING_STATE
    {
        public uint Version;
        public uint ControlMask;
        public uint StateMask;
    }

    public static class NativeProcPrio
    {
        public const uint PROCESS_SET_INFORMATION = 0x0200;
        public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        public const uint NORMAL_PRIORITY_CLASS = 0x00000020;
        public const uint IDLE_PRIORITY_CLASS = 0x00000040;
        public const uint BELOW_NORMAL_PRIORITY_CLASS = 0x00004000;

        public const int ProcessPowerThrottling = 4;
        public const uint PROCESS_POWER_THROTTLING_CURRENT_VERSION = 1;

        public const int ProcessIoPriority = 33;
        public const int ProcessPagePriority = 39;

        public const uint IO_PRIORITY_NORMAL = 2;
        public const uint MEMORY_PRIORITY_NORMAL = 5;

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint GetPriorityClass(IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetPriorityClass(IntPtr hProcess, uint dwPriorityClass);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetProcessInformation(
            IntPtr hProcess,
            int ProcessInformationClass,
            ref PROCESS_POWER_THROTTLING_STATE ProcessInformation,
            uint ProcessInformationSize);

        [DllImport("ntdll.dll")]
        public static extern int NtSetInformationProcess(
            IntPtr ProcessHandle,
            int ProcessInformationClass,
            ref uint ProcessInformation,
            uint ProcessInformationLength);

        public static bool TryRestoreIfThrottled(uint pid)
        {
            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero)
            {
                return false;
            }

            try
            {
                uint prioClass = GetPriorityClass(hProc);
                if (prioClass != BELOW_NORMAL_PRIORITY_CLASS && prioClass != IDLE_PRIORITY_CLASS)
                {
                    return false;
                }

                bool restoredAny = false;

                if (SetPriorityClass(hProc, NORMAL_PRIORITY_CLASS))
                {
                    restoredAny = true;
                }

                PROCESS_POWER_THROTTLING_STATE throttle = new PROCESS_POWER_THROTTLING_STATE();
                throttle.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
                throttle.ControlMask = 0;
                throttle.StateMask = 0;
                if (SetProcessInformation(
                    hProc,
                    ProcessPowerThrottling,
                    ref throttle,
                    (uint)Marshal.SizeOf(typeof(PROCESS_POWER_THROTTLING_STATE))))
                {
                    restoredAny = true;
                }

                uint ioPrio = IO_PRIORITY_NORMAL;
                if (NtSetInformationProcess(hProc, ProcessIoPriority, ref ioPrio, (uint)sizeof(uint)) >= 0)
                {
                    restoredAny = true;
                }

                uint memPrio = MEMORY_PRIORITY_NORMAL;
                if (NtSetInformationProcess(hProc, ProcessPagePriority, ref memPrio, (uint)sizeof(uint)) >= 0)
                {
                    restoredAny = true;
                }

                return restoredAny;
            }
            finally
            {
                CloseHandle(hProc);
            }
        }
    }
}
'@
    }
}

function Restore-UserProcessPriorities {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$TargetBinDir
    )

    if (-not $PSCmdlet.ShouldProcess("Active user processes", "Restore Normal CPU/I/O/Memory priorities and SystemDefault EcoQoS")) {
        return
    }
    if ($WhatIfPreference) {
        return
    }

    $schedulerRan = $false
    if (-not [string]::IsNullOrWhiteSpace($TargetBinDir)) {
        $winSchedulerExe = Join-Path $TargetBinDir "win-scheduler.exe"
        if (Test-Path -LiteralPath $winSchedulerExe) {
            try {
                $schedRes = Invoke-NativeCommand -FilePath $winSchedulerExe -Arguments @("restore-procs")
                if ($schedRes.ExitCode -eq 0) {
                    $schedulerRan = $true
                }
                else {
                    Write-Warning "[PROCESSES] win-scheduler restore-procs returned exit $($schedRes.ExitCode): $($schedRes.Output)"
                }
            }
            catch {
                Write-Warning "[PROCESSES] win-scheduler restore-procs failed ($($_.Exception.Message)); falling back to PowerShell P/Invoke"
            }
        }
    }

    $fallbackRestored = 0
    try {
        Ensure-ProcessPriorityNativeType

        $excludedNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($name in @(
            "Idle",
            "System",
            "Registry",
            "Secure System",
            "Memory Compression",
            "smss",
            "csrss",
            "wininit",
            "services",
            "lsass",
            "lsaiso",
            "winlogon",
            "fontdrvhost",
            "dwm",
            "audiodg",
            "svchost",
            "spoolsv",
            "WmiPrvSE",
            "MsMpEng",
            "NisSrv",
            "SgrmBroker",
            "SecurityHealthService",
            "SecurityHealthSystray",
            "SearchIndexer",
            "SearchProtocolHost",
            "SearchFilterHost",
            "TiWorker",
            "TrustedInstaller",
            "CompatTelRunner",
            "MoUsoCoreWorker",
            "UsoClient",
            "backgroundTaskHost",
            "sihost",
            "taskhostw",
            "ctfmon",
            "dllhost"
        )) {
            [void]$excludedNames.Add($name)
        }

        $currentPid = $PID
        $procs = @([System.Diagnostics.Process]::GetProcesses())
        foreach ($proc in $procs) {
            try {
                $procId = $proc.Id
                if ($procId -le 4 -or $procId -eq $currentPid) { continue }
                if ($proc.SessionId -le 0) { continue }
                $procName = $proc.ProcessName
                if ([string]::IsNullOrWhiteSpace($procName) -or $excludedNames.Contains($procName)) { continue }

                if ([WinTurbo.NativeProcPrio]::TryRestoreIfThrottled([uint32]$procId)) {
                    $fallbackRestored++
                }
            }
            catch {
                # Process may have exited or denied metadata access (e.g. PPL/system)
            }
            finally {
                try { $proc.Dispose() } catch {}
            }
        }
    }
    catch {
        Write-Warning "[PROCESSES] PowerShell P/Invoke fallback encountered an error ($($_.Exception.Message))"
    }

    $sourceLabel = if ($schedulerRan) { "win-scheduler + PowerShell fallback ($fallbackRestored additional)" } else { "PowerShell fallback ($fallbackRestored restored)" }
    Write-Host "[PROCESSES] Restored active user process priorities ($sourceLabel)"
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

    $shouldStart = if ($targetStart -eq "disabled") {
        $false
    }
    elseif ($BackupState -and (Test-HasProperty -InputObject $BackupState -PropertyName "wasRunning")) {
        ($BackupState.wasRunning -eq $true)
    }
    else {
        ($targetStart -in @("auto", "delayed-auto"))
    }

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        if ($PSCmdlet.ShouldProcess($Name, "Restore $Name start=$targetStart")) {
            $cfgRes = Invoke-NativeCommand -FilePath "sc.exe" -Arguments @("config", $Name, "start=", $targetStart)
            if ($cfgRes.ExitCode -ne 0) {
                throw "Failed to restore $Name start type ($targetStart): $($cfgRes.Output)"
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
            [void](Invoke-NativeCommand -FilePath "ipconfig.exe" -Arguments @("/flushdns"))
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
            return
        }
        Join-Path $baseDesktop "Revert-BetterW10"
    }

    if ([string]::IsNullOrWhiteSpace($revertDir) -or -not (Test-Path -LiteralPath $revertDir)) { return }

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

$BackupPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupPath)
$resolvedDefaultBinDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BinDir)

$backup = $null
if (Test-Path -LiteralPath $BackupPath) {
    $rawJson = [System.IO.File]::ReadAllText($BackupPath, [System.Text.Encoding]::UTF8)
    $backup = $rawJson | ConvertFrom-Json
    Write-Host "[BACKUP] Loaded state from $BackupPath"
}
else {
    Write-Host "[BACKUP] No backup-state.json at $BackupPath; using standard Windows defaults."
}

$effectiveBinDir = if ($backup -and (Test-HasProperty -InputObject $backup -PropertyName "binDir") -and -not [string]::IsNullOrWhiteSpace([string]$backup.binDir)) { [string]$backup.binDir } else { $resolvedDefaultBinDir }
$effectiveSvcName = if ($backup -and (Test-HasProperty -InputObject $backup -PropertyName "serviceName") -and -not [string]::IsNullOrWhiteSpace([string]$backup.serviceName)) { [string]$backup.serviceName } else { $ServiceName }
$effectiveTaskName = if ($backup -and (Test-HasProperty -InputObject $backup -PropertyName "scheduledTaskName") -and -not [string]::IsNullOrWhiteSpace([string]$backup.scheduledTaskName)) { [string]$backup.scheduledTaskName } else { $TaskName }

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
        $delRes = Invoke-NativeCommand -FilePath "sc.exe" -Arguments @("delete", $effectiveSvcName)
        if ($delRes.ExitCode -ne 0 -and $delRes.ExitCode -ne 1060) {
            throw "sc.exe delete $effectiveSvcName failed (exit $($delRes.ExitCode)): $($delRes.Output)"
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

# 3. Optional silent legacy cleanup if an older backup-state.json contains ifeoTaskmgr
if ($backup -and (Test-HasProperty -InputObject $backup -PropertyName "ifeoTaskmgr") -and $null -ne $backup.ifeoTaskmgr) {
    $ifeoKeyPath = if ((Test-HasProperty -InputObject $backup.ifeoTaskmgr -PropertyName "keyPath") -and -not [string]::IsNullOrWhiteSpace([string]$backup.ifeoTaskmgr.keyPath)) {
        [string]$backup.ifeoTaskmgr.keyPath
    }
    else {
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe"
    }

    if (Test-Path -LiteralPath $ifeoKeyPath) {
        if ($PSCmdlet.ShouldProcess($ifeoKeyPath, "Remove or restore legacy IFEO Debugger value")) {
            $hadDebugger = (Test-HasProperty -InputObject $backup.ifeoTaskmgr -PropertyName "hadDebugger") -and ($backup.ifeoTaskmgr.hadDebugger -eq $true)
            $hasOrigDebugger = (Test-HasProperty -InputObject $backup.ifeoTaskmgr -PropertyName "originalDebugger") -and ($null -ne $backup.ifeoTaskmgr.originalDebugger)
            if ($hadDebugger -and $hasOrigDebugger) {
                Set-ItemProperty -LiteralPath $ifeoKeyPath -Name "Debugger" -Value ([string]$backup.ifeoTaskmgr.originalDebugger) -Type String
            }
            else {
                $item = Get-Item -LiteralPath $ifeoKeyPath
                if (@($item.GetValueNames()) -contains "Debugger") {
                    Remove-ItemProperty -LiteralPath $ifeoKeyPath -Name "Debugger" -Force
                }
                $refreshed = Get-Item -LiteralPath $ifeoKeyPath
                $keyExisted = (Test-HasProperty -InputObject $backup.ifeoTaskmgr -PropertyName "keyExisted") -and ($backup.ifeoTaskmgr.keyExisted -eq $true)
                if (-not $keyExisted -and $refreshed.ValueCount -eq 0 -and $refreshed.SubKeyCount -eq 0) {
                    Remove-Item -LiteralPath $ifeoKeyPath -Force
                }
            }
        }
    }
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
                $userPathHadValue = if ($backup -and (Test-HasProperty -InputObject $backup -PropertyName "userPath") -and $null -ne $backup.userPath -and (Test-HasProperty -InputObject $backup.userPath -PropertyName "hadValue")) {
                    [bool]$backup.userPath.hadValue
                }
                else {
                    $true
                }
                if ($backup -and -not $userPathHadValue -and [string]::IsNullOrEmpty($newRaw)) {
                    $envWriteKey.DeleteValue($pathValName, $false)
                }
                else {
                    $envWriteKey.SetValue($pathValName, $newRaw, $valueKind)
                }
                Write-Host "[PATH] Removed $effectiveBinDir from User PATH"
            }
            $wtPathValName = $valNames | Where-Object { $_ -ieq "WINTURBO_WT_PATH" } | Select-Object -First 1
            if ($wtPathValName) {
                $envWriteKey.DeleteValue($wtPathValName, $false)
                Remove-Item -LiteralPath "Env:\WINTURBO_WT_PATH" -ErrorAction SilentlyContinue
                Write-Host "[ENV] Removed User WINTURBO_WT_PATH"
            }
            if ($pathValName -or $wtPathValName) {
                Send-EnvironmentSettingChange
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

# Stop startup pre-warmer if running, then any remaining win-bg.exe launchers after child daemons exit cleanly
Stop-WinTurboProcessGracefully -ProcessName "win-startup-cache" -TimeoutMs 2000
Stop-WinTurboProcessGracefully -ProcessName "win-bg" -TimeoutMs 2000

# 5b. Restore active user process priorities after daemon shutdown (handles forced stop of windowless win-scheduler)
Restore-UserProcessPriorities -TargetBinDir $effectiveBinDir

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

$clipBackup = if ($backup -and (Test-HasProperty -InputObject $backup -PropertyName "clipboard")) { $backup.clipboard } else { $null }
$clipKeyPath = if ($null -ne $clipBackup -and (Test-HasProperty -InputObject $clipBackup -PropertyName "keyPath") -and -not [string]::IsNullOrWhiteSpace([string]$clipBackup.keyPath)) {
    [string]$clipBackup.keyPath
}
else {
    "HKCU:\Software\Microsoft\Clipboard"
}

if ($PSCmdlet.ShouldProcess($clipKeyPath, "Restore EnableClipboardHistory")) {
    if ($null -ne $clipBackup) {
        $clipHadValue = (Test-HasProperty -InputObject $clipBackup -PropertyName "hadValue") -and ($clipBackup.hadValue -eq $true)
        $clipHasOrig = (Test-HasProperty -InputObject $clipBackup -PropertyName "originalValue") -and ($null -ne $clipBackup.originalValue)
        if ($clipHadValue -and $clipHasOrig) {
            if (-not (Test-Path -LiteralPath $clipKeyPath)) {
                New-Item -Path $clipKeyPath -Force | Out-Null
            }
            Set-ItemProperty -LiteralPath $clipKeyPath -Name "EnableClipboardHistory" -Value ([int]$clipBackup.originalValue) -Type DWord
        }
        elseif (Test-Path -LiteralPath $clipKeyPath) {
            $clipItem = Get-Item -LiteralPath $clipKeyPath
            if (@($clipItem.GetValueNames()) -contains "EnableClipboardHistory") {
                Remove-ItemProperty -LiteralPath $clipKeyPath -Name "EnableClipboardHistory" -Force
            }
            $refreshedClip = Get-Item -LiteralPath $clipKeyPath
            $clipKeyExisted = if (Test-HasProperty -InputObject $clipBackup -PropertyName "keyExisted") { [bool]$clipBackup.keyExisted } else { $true }
            if (-not $clipKeyExisted -and $refreshedClip.ValueCount -eq 0 -and $refreshedClip.SubKeyCount -eq 0) {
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
        $powRes = Invoke-NativeCommand -FilePath $winPowerExe -Arguments @("restore", $powerBackupPath)
        if ($powRes.ExitCode -ne 0) {
            Write-Warning "[POWER] win-power restore returned exit $($powRes.ExitCode): $($powRes.Output)"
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
        $expRes = Invoke-NativeCommand -FilePath $winExplorerFixExe -Arguments @("restore", $explorerBackupPath)
        if ($expRes.ExitCode -ne 0) {
            Write-Warning "[EXPLORER] win-explorer-fix restore returned exit $($expRes.ExitCode): $($expRes.Output)"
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
        $svcRes = Invoke-NativeCommand -FilePath $winSvcOptExe -Arguments @("restore", "--backup", $svcOptBackupPath, "--apply")
        if ($svcRes.ExitCode -ne 0) {
            Write-Warning "[SVC-OPT] win-svc-opt restore returned exit $($svcRes.ExitCode): $($svcRes.Output)"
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
        $taskRes = Invoke-NativeCommand -FilePath $winTaskOptExe -Arguments @("restore", "--backup", $taskOptBackupPath, "--apply")
        if ($taskRes.ExitCode -ne 0) {
            Write-Warning "[TASK-OPT] win-task-opt restore returned exit $($taskRes.ExitCode): $($taskRes.Output)"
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
        $werRes = Invoke-NativeCommand -FilePath $winCrashGuardExe -Arguments @("wer-restore", "--backup", $werBackupPath, "--apply")
        if ($werRes.ExitCode -ne 0) {
            Write-Warning "[CRASH-GUARD] win-crash-guard wer-restore returned exit $($werRes.ExitCode): $($werRes.Output)"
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
        $pfRes = Invoke-NativeCommand -FilePath $winMemExe -Arguments @("pagefile", "restore", "--backup", $pagefileBackupPath, "--apply")
        if ($pfRes.ExitCode -ne 0) {
            Write-Warning "[PAGEFILE] win-mem pagefile restore returned exit $($pfRes.ExitCode): $($pfRes.Output)"
        }
        else {
            Write-Host "[PAGEFILE] Restored PagingFiles from $pagefileBackupPath"
        }
    }
}

$netBackupPath = Join-Path $backupsDir "net-backup.json"
$winNetExe = Join-Path $effectiveBinDir "win-net.exe"
if ((Test-Path -LiteralPath $netBackupPath) -and (Test-Path -LiteralPath $winNetExe)) {
    if ($PSCmdlet.ShouldProcess($netBackupPath, "Restore network settings via win-net.exe")) {
        $netRes = Invoke-NativeCommand -FilePath $winNetExe -Arguments @("restore", $netBackupPath)
        if ($netRes.ExitCode -ne 0) {
            Write-Warning "[NET] win-net restore returned exit $($netRes.ExitCode): $($netRes.Output)"
        }
        else {
            Write-Host "[NET] Restored network settings from $netBackupPath"
        }
    }
}

$ioBackupPath = Join-Path $backupsDir "io-boost-backup.json"
$winIoBoostExe = Join-Path $effectiveBinDir "win-io-boost.exe"
if ((Test-Path -LiteralPath $ioBackupPath) -and (Test-Path -LiteralPath $winIoBoostExe)) {
    if ($PSCmdlet.ShouldProcess($ioBackupPath, "Restore I/O boost settings via win-io-boost.exe")) {
        $ioRes = Invoke-NativeCommand -FilePath $winIoBoostExe -Arguments @("restore", $ioBackupPath)
        if ($ioRes.ExitCode -ne 0) {
            Write-Warning "[IO-BOOST] win-io-boost restore returned exit $($ioRes.ExitCode): $($ioRes.Output)"
        }
        else {
            Write-Host "[IO-BOOST] Restored I/O boost settings from $ioBackupPath"
        }
    }
}

$warmTask = Get-ScheduledTask -TaskName "WinTurboStartupWarm" -ErrorAction SilentlyContinue
if ($null -ne $warmTask) {
    if ($PSCmdlet.ShouldProcess("WinTurboStartupWarm", "Stop and unregister startup warm scheduled task")) {
        Stop-ScheduledTask -TaskName "WinTurboStartupWarm" -ErrorAction SilentlyContinue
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

    # Check User PATH clean & WINTURBO_WT_PATH absent
    $envCheckKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $false)
    $pathHasBin = $false
    $wtPathPresent = $false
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
            $wtPathValNameCheck = $valNames | Where-Object { $_ -ieq "WINTURBO_WT_PATH" } | Select-Object -First 1
            if ($wtPathValNameCheck) {
                $wtPathPresent = $true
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
    if ($wtPathPresent) {
        $failures.Add("User WINTURBO_WT_PATH environment variable still exists")
    }
    else {
        Write-Host "[VERIFY PASS] User WINTURBO_WT_PATH absent"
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

    if ($null -ne (Get-ScheduledTask -TaskName "WinTurboStartupWarm" -ErrorAction SilentlyContinue)) {
        $failures.Add("Scheduled task WinTurboStartupWarm still exists")
    }
    else {
        Write-Host "[VERIFY PASS] Task WinTurboStartupWarm absent"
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
