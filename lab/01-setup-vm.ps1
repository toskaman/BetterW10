<#
.SYNOPSIS
    Idempotent Hyper-V Windows 10 x64 deterministic benchmark VM provisioning script.

.DESCRIPTION
    Creates D:\VMs\Win10-RustLab\ with two Fixed VHDXs (Win10-OS.vhdx 60GB Fixed,
    Win10-Corpus.vhdx 20GB Fixed), provisions Windows 10 x64 offline from ISO via
    DISM /Apply-Image + UEFI bcdboot + Unattend.xml silent OOBE, configures Gen 2 VM
    (8GB static RAM, 6 vCPU, disconnected NIC, Guest Service Interface enabled),
    boots until PowerShell Direct responds, formats D: (Win10-Corpus.vhdx), enforces
    High Performance power plan, suspended Windows Update, and WER LocalDumps,
    then creates checkpoint CLEAN_BASELINE.
#>
[CmdletBinding()]
param(
    [string]$VMName = "Win10-RustLab",
    [string]$VmRoot = "D:\VMs\Win10-RustLab",
    [string]$IsoPath = "D:\PARTAGE\Win10_2004_French_x64.iso",
    [int]$ImageIndex = 0,
    [string]$AdminUser = "LabAdmin",
    [string]$AdminPassword = "WinTurboLab!2026",
    [string]$CheckpointName = "CLEAN_BASELINE",
    [int]$BootTimeoutSec = 600,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Assert-Administrator {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "01-setup-vm.ps1 must run in an elevated Administrator PowerShell session."
    }
}

function Get-FreeDriveLetters {
    param([int]$Count = 2)
    $used = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($v in (Get-Volume -ErrorAction SilentlyContinue)) {
        if ($v.DriveLetter) { [void]$used.Add([string]$v.DriveLetter) }
    }
    foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
        $ch = $d.Name.Substring(0, 1)
        if ($ch -match '^[A-Za-z]$') { [void]$used.Add($ch) }
    }
    foreach ($p in (Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) {
        if ($p.Name.Length -eq 1) { [void]$used.Add($p.Name) }
    }
    $candidates = [char[]]([int][char]'Z'..[int][char]'E') | ForEach-Object { [string]$_ } | Where-Object { -not $used.Contains($_) }
    if ($candidates.Count -lt $Count) {
        throw "Not enough free drive letters available (needed $Count, found $($candidates.Count))."
    }
    return $candidates[0..($Count - 1)]
}

function Assert-FixedVhd {
    param([string]$Path)
    $vhd = Get-VHD -Path $Path
    if ($vhd.VhdType -ne "Fixed") {
        throw "VHDX '$Path' has VhdType '$($vhd.VhdType)', expected 'Fixed'."
    }
    Write-Host "[OK] Verified Fixed VHDX: $Path ($([math]::Round($vhd.Size / 1GB, 2)) GB)" -ForegroundColor Green
}

function New-UnattendXml {
    param(
        [string]$UserName,
        [string]$Password
    )
    $escUser = [System.Security.SecurityElement]::Escape($UserName)
    $escPass = [System.Security.SecurityElement]::Escape($Password)
    return @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>WIN10-RUSTLAB</ComputerName>
      <TimeZone>Romance Standard Time</TimeZone>
    </component>
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>040c:0000040c</InputLocale>
      <SystemLocale>fr-FR</SystemLocale>
      <UILanguage>fr-FR</UILanguage>
      <UILanguageFallback>fr-FR</UILanguageFallback>
      <UserLocale>fr-FR</UserLocale>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>040c:0000040c</InputLocale>
      <SystemLocale>fr-FR</SystemLocale>
      <UILanguage>fr-FR</UILanguage>
      <UILanguageFallback>fr-FR</UILanguageFallback>
      <UserLocale>fr-FR</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <NetworkLocation>Work</NetworkLocation>
        <ProtectYourPC>3</ProtectYourPC>
        <SkipMachineOOBE>true</SkipMachineOOBE>
        <SkipUserOOBE>true</SkipUserOOBE>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Password>
              <Value>$escPass</Value>
              <PlainText>true</PlainText>
            </Password>
            <Description>Win10 Benchmark Lab Admin</Description>
            <DisplayName>$escUser</DisplayName>
            <Group>Administrators</Group>
            <Name>$escUser</Name>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Password>
          <Value>$escPass</Value>
          <PlainText>true</PlainText>
        </Password>
        <Enabled>true</Enabled>
        <LogonCount>9999</LogonCount>
        <Username>$escUser</Username>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>Create lab directories and set High Performance power plan</Description>
          <CommandLine>cmd /c mkdir C:\CrashDumps C:\win-turbo\bin 2&gt;nul &amp; powercfg /s SCHEME_MIN</CommandLine>
          <RequiresUserInput>false</RequiresUserInput>
        </SynchronousCommand>
        <SynchronousCommand wcm:action="add">
          <Order>2</Order>
          <Description>Configure WER LocalDumps full dumps</Description>
          <CommandLine>reg add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps" /v DumpFolder /t REG_EXPAND_SZ /d "C:\CrashDumps" /f &amp; reg add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps" /v DumpType /t REG_DWORD /d 2 /f &amp; reg add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps" /v DumpCount /t REG_DWORD /d 10 /f</CommandLine>
          <RequiresUserInput>false</RequiresUserInput>
        </SynchronousCommand>
        <SynchronousCommand wcm:action="add">
          <Order>3</Order>
          <Description>Suspend Windows Update services and policies</Description>
          <CommandLine>reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /t REG_DWORD /d 1 /f &amp; sc config wuauserv start= disabled &amp; net stop wuauserv 2&gt;nul &amp; echo ok &gt; C:\win-turbo\oobe-complete.flag</CommandLine>
          <RequiresUserInput>false</RequiresUserInput>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"@
}

function Invoke-OsVhdxProvision {
    param(
        [string]$OsVhdPath,
        [string]$IsoFile,
        [int]$RequestedIndex,
        [string]$UserName,
        [string]$Password
    )
    if (-not (Test-Path -LiteralPath $IsoFile)) {
        throw "Windows 10 ISO not found at '$IsoFile'."
    }

    $mountedIso = $null
    $mountedVhd = $null
    try {
        Write-Host "[ISO] Mounting $IsoFile ..." -ForegroundColor Cyan
        $mountedIso = Mount-DiskImage -ImagePath $IsoFile -PassThru
        $isoDrive = ($mountedIso | Get-Volume).DriveLetter
        if (-not $isoDrive) {
            throw "Failed to resolve drive letter for mounted ISO '$IsoFile'."
        }

        $wimPath = "${isoDrive}:\sources\install.wim"
        if (-not (Test-Path -LiteralPath $wimPath)) {
            $wimPath = "${isoDrive}:\sources\install.esd"
        }
        if (-not (Test-Path -LiteralPath $wimPath)) {
            throw "Neither install.wim nor install.esd found on ${isoDrive}:\sources\"
        }

        $images = @(Get-WindowsImage -ImagePath $wimPath)
        if ($images.Count -eq 0) {
            throw "No Windows images found inside '$wimPath'."
        }
        Write-Host "[WIM] Available image indices in $wimPath :" -ForegroundColor Cyan
        $images | Format-Table ImageIndex, ImageName, ImageSize -AutoSize | Out-String | Write-Host

        $selectedIndex = $RequestedIndex
        if ($selectedIndex -le 0) {
            $pro = $images | Where-Object { $_.ImageName -match "Professionnel|Professional|\bPro\b" } | Select-Object -First 1
            if ($pro) {
                $selectedIndex = [int]$pro.ImageIndex
            } else {
                $selectedIndex = [int]$images[0].ImageIndex
            }
        }
        Write-Host "[WIM] Using ImageIndex=$selectedIndex" -ForegroundColor Yellow

        Write-Host "[VHD] Mounting $OsVhdPath ..." -ForegroundColor Cyan
        $mountedVhd = Mount-VHD -Path $OsVhdPath -PassThru
        $disk = $mountedVhd | Get-Disk
        $diskNum = [int]$disk.Number

        if ($disk.PartitionStyle -ne "RAW") {
            Clear-Disk -Number $diskNum -RemoveData -RemoveOEM -Confirm:$false
        }
        Initialize-Disk -Number $diskNum -PartitionStyle GPT | Out-Null

        $letters = Get-FreeDriveLetters -Count 2
        $efiLetter = $letters[0]
        $osLetter = $letters[1]

        Write-Host "[DISK] Creating GPT/UEFI partitions (EFI=${efiLetter}:, OS=${osLetter}:)..." -ForegroundColor Cyan
        New-Partition -DiskNumber $diskNum -Size 260MB -GptType "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}" -DriveLetter $efiLetter | Out-Null
        Format-Volume -DriveLetter $efiLetter -FileSystem FAT32 -NewFileSystemLabel "SYSTEM" -Confirm:$false | Out-Null

        New-Partition -DiskNumber $diskNum -Size 16MB -GptType "{e3c9e316-0b5c-4db8-817d-f92df00215ae}" | Out-Null

        New-Partition -DiskNumber $diskNum -UseMaximumSize -GptType "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}" -DriveLetter $osLetter | Out-Null
        Format-Volume -DriveLetter $osLetter -FileSystem NTFS -NewFileSystemLabel "Windows" -Confirm:$false | Out-Null

        Write-Host "[DISM] Applying image index $selectedIndex to ${osLetter}:\ ..." -ForegroundColor Yellow
        & dism.exe /Apply-Image /ImageFile:"$wimPath" /Index:$selectedIndex /ApplyDir:"${osLetter}:\"
        if ($LASTEXITCODE -ne 0) {
            throw "dism /Apply-Image failed with exit code $LASTEXITCODE."
        }

        Write-Host "[BOOT] Writing UEFI boot files via bcdboot ..." -ForegroundColor Yellow
        & bcdboot.exe "${osLetter}:\Windows" /s "${efiLetter}:" /f UEFI
        if ($LASTEXITCODE -ne 0) {
            throw "bcdboot failed with exit code $LASTEXITCODE."
        }

        $pantherDir = "${osLetter}:\Windows\Panther"
        if (-not (Test-Path -LiteralPath $pantherDir)) {
            New-Item -ItemType Directory -Path $pantherDir -Force | Out-Null
        }
        $unattendPath = Join-Path $pantherDir "Unattend.xml"
        $xmlContent = New-UnattendXml -UserName $UserName -Password $Password
        [System.IO.File]::WriteAllText($unattendPath, $xmlContent, [System.Text.UTF8Encoding]::new($false))
        Write-Host "[OOBE] Injected $unattendPath" -ForegroundColor Green

        $winTurboDir = "${osLetter}:\win-turbo\bin"
        New-Item -ItemType Directory -Path $winTurboDir -Force | Out-Null
        New-Item -ItemType Directory -Path "${osLetter}:\CrashDumps" -Force | Out-Null
    }
    finally {
        if ($mountedVhd) {
            Write-Host "[VHD] Dismounting $OsVhdPath ..." -ForegroundColor Cyan
            Dismount-VHD -Path $OsVhdPath -ErrorAction SilentlyContinue
        }
        if ($mountedIso) {
            Write-Host "[ISO] Dismounting $IsoFile ..." -ForegroundColor Cyan
            Dismount-DiskImage -ImagePath $IsoFile -ErrorAction SilentlyContinue
        }
    }
}

Assert-Administrator

if (-not (Test-Path -LiteralPath $VmRoot)) {
    New-Item -ItemType Directory -Path $VmRoot -Force | Out-Null
}

$osVhdPath = Join-Path $VmRoot "Win10-OS.vhdx"
$corpusVhdPath = Join-Path $VmRoot "Win10-Corpus.vhdx"
$existingVm = Get-VM -Name $VMName -ErrorAction SilentlyContinue

if ($Force -and $existingVm) {
    Write-Host "[FORCE] Removing existing VM '$VMName' and VHDXs ..." -ForegroundColor Yellow
    if ($existingVm.State -ne "Off") {
        Stop-VM -Name $VMName -TurnOff -Force
    }
    Get-VMSnapshot -VMName $VMName -ErrorAction SilentlyContinue | Remove-VMSnapshot -IncludeAllChildSnapshots -Confirm:$false
    Remove-VM -Name $VMName -Force
    Remove-Item -LiteralPath $osVhdPath, $corpusVhdPath -Force -ErrorAction SilentlyContinue
    $existingVm = $null
}

$existingBaseline = $null
if ($existingVm) {
    $existingBaseline = Get-VMSnapshot -VMName $VMName -Name $CheckpointName -ErrorAction SilentlyContinue
}

$needOsProvision = $false
if (-not (Test-Path -LiteralPath $osVhdPath)) {
    Write-Host "[VHD] Creating Fixed 60GB OS VHDX at $osVhdPath ..." -ForegroundColor Cyan
    New-VHD -Path $osVhdPath -SizeBytes 60GB -Fixed | Out-Null
    $needOsProvision = $true
}
Assert-FixedVhd -Path $osVhdPath

if (-not (Test-Path -LiteralPath $corpusVhdPath)) {
    Write-Host "[VHD] Creating Fixed 20GB Corpus VHDX at $corpusVhdPath ..." -ForegroundColor Cyan
    New-VHD -Path $corpusVhdPath -SizeBytes 20GB -Fixed | Out-Null
}
Assert-FixedVhd -Path $corpusVhdPath

if (-not $existingVm) {
    $vhdProbe = Mount-VHD -Path $osVhdPath -ReadOnly -PassThru
    try {
        $diskProbe = $vhdProbe | Get-Disk
        $partCount = @($diskProbe | Get-Partition -ErrorAction SilentlyContinue).Count
        if ($diskProbe.PartitionStyle -ne "GPT" -or $partCount -lt 3) {
            $needOsProvision = $true
        }
    } finally {
        Dismount-VHD -Path $osVhdPath -ErrorAction SilentlyContinue
    }
}

if ($needOsProvision -and (-not $existingVm)) {
    Invoke-OsVhdxProvision -OsVhdPath $osVhdPath -IsoFile $IsoPath -RequestedIndex $ImageIndex -UserName $AdminUser -Password $AdminPassword
}

function Enable-GuestServiceInterface {
    param([string]$TargetVm)
    $gsi = Get-VMIntegrationService -VMName $TargetVm | Where-Object {
        $_.Id -match '6C09BB55-D683-4DA0-8931-C9BF705F6480' -or $_.Name -match 'Guest Service|services d.invit'
    } | Select-Object -First 1
    if ($gsi -and (-not $gsi.Enabled)) {
        Enable-VMIntegrationService -VMIntegrationService $gsi
    }
}

if (-not $existingVm) {
    Write-Host "[VM] Creating Gen 2 VM '$VMName' (8GB static RAM, 6 vCPU, disconnected NIC)..." -ForegroundColor Cyan
    New-VM -Name $VMName -Generation 2 -MemoryStartupBytes 8GB -VHDPath $osVhdPath -Path $VmRoot | Out-Null
    Set-VMMemory -VMName $VMName -DynamicMemoryEnabled $false -StartupBytes 8GB
    Set-VMProcessor -VMName $VMName -Count 6
    Set-VM -VMName $VMName -AutomaticCheckpointsEnabled $false
    Get-VMNetworkAdapter -VMName $VMName -ErrorAction SilentlyContinue | Disconnect-VMNetworkAdapter
    Add-VMHardDiskDrive -VMName $VMName -Path $corpusVhdPath
    Enable-GuestServiceInterface -TargetVm $VMName
    Set-VMFirmware -VMName $VMName -EnableSecureBoot On -SecureBootTemplate "MicrosoftWindows"
    $osDrive = Get-VMHardDiskDrive -VMName $VMName -ControllerLocation 0 -ControllerNumber 0
    if ($osDrive) {
        Set-VMFirmware -VMName $VMName -FirstBootDevice $osDrive
    }
} else {
    Write-Host "[VM] '$VMName' already exists; verifying hardware & integration services ..." -ForegroundColor Cyan
    if ($existingVm.State -eq "Off") {
        Set-VMMemory -VMName $VMName -DynamicMemoryEnabled $false -StartupBytes 8GB
        Set-VMProcessor -VMName $VMName -Count 6
        Set-VM -VMName $VMName -AutomaticCheckpointsEnabled $false
    }
    Get-VMNetworkAdapter -VMName $VMName -ErrorAction SilentlyContinue | Disconnect-VMNetworkAdapter
    Enable-GuestServiceInterface -TargetVm $VMName
}

if ($existingBaseline -and (-not $Force)) {
    Write-Host "[OK] Checkpoint '$CheckpointName' already exists on '$VMName'. Nothing to rebuild." -ForegroundColor Green
    return
}

$vm = Get-VM -Name $VMName
if ($vm.State -ne "Running") {
    Write-Host "[VM] Starting '$VMName' ..." -ForegroundColor Cyan
    Start-VM -Name $VMName
}

$secPass = ConvertTo-SecureString $AdminPassword -AsPlainText -Force
$cred = [PSCredential]::new($AdminUser, $secPass)

Write-Host "[PS-DIRECT] Waiting up to ${BootTimeoutSec}s for PowerShell Direct & OOBE completion ..." -ForegroundColor Yellow
$deadline = (Get-Date).AddSeconds($BootTimeoutSec)
$ready = $false
while ((Get-Date) -lt $deadline) {
    try {
        $probe = Invoke-Command -VMName $VMName -Credential $cred -ErrorAction Stop -ScriptBlock {
            [pscustomobject]@{
                ComputerName = $env:COMPUTERNAME
                OobeDone     = (Test-Path -LiteralPath "C:\win-turbo\oobe-complete.flag") -or (Test-Path -LiteralPath "C:\CrashDumps")
            }
        }
        if ($probe.OobeDone) {
            $ready = $true
            Write-Host "[PS-DIRECT] Connected to $($probe.ComputerName)." -ForegroundColor Green
            break
        }
    } catch {
        Start-Sleep -Seconds 5
    }
}

if (-not $ready) {
    throw "Timed out waiting for PowerShell Direct on '$VMName' after ${BootTimeoutSec}s."
}

Write-Host "[GUEST] Formatting D: (Win10-Corpus.vhdx) and enforcing deterministic OS baseline ..." -ForegroundColor Cyan
$guestResult = Invoke-Command -VMName $VMName -Credential $cred -ErrorAction Stop -ScriptBlock {
    $ErrorActionPreference = "Stop"

    # 0. Allow local lab PowerShell scripts inside isolated VM
    Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope LocalMachine -Force

    # 1. High performance power plan
    & powercfg.exe /s SCHEME_MIN
    if ($LASTEXITCODE -ne 0) {
        & powercfg.exe /s 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c
    }

    # 2. Suspend Windows Update
    $wuPolicy = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
    if (-not (Test-Path -LiteralPath $wuPolicy)) {
        New-Item -Path $wuPolicy -Force | Out-Null
    }
    New-ItemProperty -Path $wuPolicy -Name "NoAutoUpdate" -PropertyType DWord -Value 1 -Force | Out-Null
    foreach ($svc in @("wuauserv", "UsoSvc")) {
        if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
            Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
            Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
        }
    }

    # 3. WER LocalDumps (Full DumpType=2 -> C:\CrashDumps)
    New-Item -ItemType Directory -Path "C:\CrashDumps", "C:\win-turbo\bin" -Force | Out-Null
    $werPath = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps"
    if (-not (Test-Path -LiteralPath $werPath)) {
        New-Item -Path $werPath -Force | Out-Null
    }
    New-ItemProperty -Path $werPath -Name "DumpFolder" -PropertyType ExpandString -Value "C:\CrashDumps" -Force | Out-Null
    New-ItemProperty -Path $werPath -Name "DumpType" -PropertyType DWord -Value 2 -Force | Out-Null
    New-ItemProperty -Path $werPath -Name "DumpCount" -PropertyType DWord -Value 10 -Force | Out-Null

    # 4. Initialize and format Corpus disk (Disk 1 / non-OS disk) as D:
    $dVol = Get-Volume -DriveLetter D -ErrorAction SilentlyContinue
    if (-not $dVol -or $dVol.FileSystemLabel -ne "CORPUS") {
        $corpusDisk = Get-Disk | Where-Object { $_.Number -ne 0 -and $_.Size -ge 15GB -and $_.Size -le 25GB } | Select-Object -First 1
        if (-not $corpusDisk) {
            $corpusDisk = Get-Disk | Where-Object { $_.Number -ne 0 } | Select-Object -First 1
        }
        if (-not $corpusDisk) {
            throw "Corpus disk not found inside VM."
        }
        if ($corpusDisk.IsOffline) {
            Set-Disk -Number $corpusDisk.Number -IsOffline $false
        }
        if ($corpusDisk.IsReadOnly) {
            Set-Disk -Number $corpusDisk.Number -IsReadOnly $false
        }
        if ($corpusDisk.PartitionStyle -ne "RAW") {
            Clear-Disk -Number $corpusDisk.Number -RemoveData -Confirm:$false
        }
        Initialize-Disk -Number $corpusDisk.Number -PartitionStyle GPT | Out-Null
        New-Partition -DiskNumber $corpusDisk.Number -UseMaximumSize -DriveLetter D | Out-Null
        Format-Volume -DriveLetter D -FileSystem NTFS -NewFileSystemLabel "CORPUS" -Confirm:$false | Out-Null
    }

    Write-VolumeCache C
    Write-VolumeCache D

    [pscustomobject]@{
        PowerScheme = (& powercfg.exe /getactivescheme)
        CorpusDrive = (Get-Volume -DriveLetter D | Select-Object DriveLetter, FileSystem, FileSystemLabel, Size, SizeRemaining)
        DumpType    = (Get-ItemProperty -Path $werPath).DumpType
    }
}

Write-Host "[GUEST] Baseline configured:" -ForegroundColor Green
$guestResult | Format-List | Out-String | Write-Host

Write-Host "[CHECKPOINT] Creating '$CheckpointName' on '$VMName' ..." -ForegroundColor Cyan
Checkpoint-VM -Name $VMName -SnapshotName $CheckpointName
Write-Host "[OK] Setup complete. Checkpoint '$CheckpointName' ready." -ForegroundColor Green
