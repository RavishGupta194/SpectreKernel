<#
.SYNOPSIS
SpectreKernel v2.0 - Reversible Windows OS Hardening Helper

.DESCRIPTION
Inspects or applies native Windows defense-in-depth protections against BadUSB and rogue scripts:
  1. PowerShell Constrained Language Mode (__PSLockdownPolicy = 4, Machine scope)
  2. Optional Windows Run Dialog disable policy (HKCU NoRun = 1)
  3. Read-only health check for Windows Defender & Camera/Microphone privacy permissions

100% reversible via `-Disable`. Defaults to `-Status`.
#>

[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Enable,
    [switch]$Disable,
    [switch]$DisableRun
)

$ErrorActionPreference = "SilentlyContinue"
$RunPolicyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
$WebcamConsentPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"
$MicConsentPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone"

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Show-HardeningStatus {
    $psPolicyMachine = [Environment]::GetEnvironmentVariable("__PSLockdownPolicy", "Machine")
    $psPolicyProcess = [Environment]::GetEnvironmentVariable("__PSLockdownPolicy", "Process")
    $psMode = $ExecutionContext.SessionState.LanguageMode

    $noRunVal = $null
    if (Test-Path $RunPolicyPath) {
        $prop = Get-ItemProperty -Path $RunPolicyPath -Name "NoRun" -ErrorAction SilentlyContinue
        if ($null -ne $prop) { $noRunVal = $prop.NoRun }
    }

    $camVal = (Get-ItemProperty -Path $WebcamConsentPath -Name "Value" -ErrorAction SilentlyContinue).Value
    $micVal = (Get-ItemProperty -Path $MicConsentPath -Name "Value" -ErrorAction SilentlyContinue).Value

    $defenderRT = "Unknown"
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $mp = Get-MpComputerStatus
            $defenderRT = if ($mp.RealTimeProtectionEnabled) { "Enabled" } else { "Disabled" }
        } catch {
            $defenderRT = "Unavailable"
        }
    }

    Write-Host "================================================================="
    Write-Host "SpectreKernel v2.0 | Windows OS Hardening Status"
    Write-Host "================================================================="
    Write-Host ("Current PowerShell Mode       : {0}" -f $psMode)
    Write-Host ("Machine __PSLockdownPolicy    : {0}" -f ($(if ($psPolicyMachine) { "$psPolicyMachine (Constrained Language Enabled)" } else { "Unset (Full Language)" })))
    Write-Host ("Process __PSLockdownPolicy    : {0}" -f ($(if ($psPolicyProcess) { $psPolicyProcess } else { "Unset" })))
    Write-Host ("Windows Run (NoRun Policy)    : {0}" -f ($(if ($noRunVal -eq 1) { "Disabled / Hardened (NoRun=1)" } else { "Enabled (Default)" })))
    Write-Host ("Defender Real-Time Protection : {0}" -f $defenderRT)
    Write-Host ("Global Webcam Consent Policy  : {0}" -f ($(if ($camVal) { $camVal } else { "Default" })))
    Write-Host ("Global Mic Consent Policy     : {0}" -f ($(if ($micVal) { $micVal } else { "Default" })))
    Write-Host "-----------------------------------------------------------------"
    Write-Host "Usage:"
    Write-Host "  Enable  (Admin) : powershell -ExecutionPolicy Bypass -File scripts\harden_windows.ps1 -Enable"
    Write-Host "  With Run Block  : powershell -ExecutionPolicy Bypass -File scripts\harden_windows.ps1 -Enable -DisableRun"
    Write-Host "  Rollback        : powershell -ExecutionPolicy Bypass -File scripts\harden_windows.ps1 -Disable"
}

if (-not $Enable -and -not $Disable) {
    Show-HardeningStatus
    exit 0
}

if ($Enable -and $Disable) {
    Write-Error "Choose either -Enable or -Disable, not both."
    exit 1
}

if ($Enable) {
    if (-not (Test-IsAdmin)) {
        Write-Error "Administrator privileges are required to set Machine __PSLockdownPolicy. Re-run in an elevated terminal."
        exit 1
    }
    [Environment]::SetEnvironmentVariable("__PSLockdownPolicy", "4", "Machine")
    Write-Host "[+] Enabled PowerShell Constrained Language Mode (__PSLockdownPolicy=4 at Machine scope)."

    if ($DisableRun) {
        if (-not (Test-Path $RunPolicyPath)) {
            New-Item -Path $RunPolicyPath -Force | Out-Null
        }
        New-ItemProperty -Path $RunPolicyPath -Name "NoRun" -Value 1 -PropertyType DWord -Force | Out-Null
        Write-Host "[+] Disabled Windows Run dialog policy (HKCU NoRun=1)."
    }

    Write-Host "[*] New PowerShell sessions will enforce ConstrainedLanguage automatically."
    Show-HardeningStatus
    exit 0
}

if ($Disable) {
    $currentMachine = [Environment]::GetEnvironmentVariable("__PSLockdownPolicy", "Machine")
    if ($currentMachine) {
        if (-not (Test-IsAdmin)) {
            Write-Error "Administrator privileges are required to clear Machine __PSLockdownPolicy."
            exit 1
        }
        [Environment]::SetEnvironmentVariable("__PSLockdownPolicy", $null, "Machine")
        Write-Host "[+] Reverted Machine __PSLockdownPolicy."
    } else {
        Write-Host "[*] Machine __PSLockdownPolicy was already unset."
    }

    if (Test-Path $RunPolicyPath) {
        $prop = Get-ItemProperty -Path $RunPolicyPath -Name "NoRun" -ErrorAction SilentlyContinue
        if ($null -ne $prop) {
            Remove-ItemProperty -Path $RunPolicyPath -Name "NoRun" -Force
            Write-Host "[+] Restored Windows Run dialog (removed HKCU NoRun policy)."
        }
    }

    Show-HardeningStatus
    exit 0
}
