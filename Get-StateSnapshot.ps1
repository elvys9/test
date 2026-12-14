<#
.SYNOPSIS
    Read-only snapshot of every setting touched by the fault injection or by the matching autofix.

.DESCRIPTION
    Reads the targets listed by Get-FiStateTargets (registry values, services, Defender preferences,
    accounts, scheduled tasks, WMI subscriptions, SMB, listeners, ...) and saves them to JSON.
    The campaign takes one snapshot per phase:
        clean -> injected -> fixed -> rolledback
    and compares them with Compare-FiStateSnapshot (rollback is correct when rolledback == injected).

    Each target stores:
    - value : stable fields, used by comparisons
    - info  : volatile fields (signature age, PIDs, log record count), never compared
    - error : message when the target could not be read (e.g. a non-elevated session)
    - faults: fault IDs the target belongs to

    The script only reads: it loads FaultInjection.State.ps1, never FaultInjection.Common.ps1, and
    tests/FaultInjection.ReadOnly.Tests.ps1 checks both files with the AST. The only write is the
    output JSON. It needs no safety guard and can run on any machine, but run it elevated and with
    the same user as the scanner, otherwise some targets (Defender exclusions, Security log, TPM,
    BitLocker, per-user files and keys) are read as errors or from another profile.

.PARAMETER Label
    Phase name, e.g. clean, injected, fixed, rolledback.

.PARAMETER OutputPath
    Output JSON file. Default: snapshots\<Label>-<yyyyMMdd-HHmmss>.json next to this script.

.PARAMETER CampaignId
    Free identifier copied into the snapshot (set by Run-Campaign.ps1).

.PARAMETER Repetition
    Repetition number copied into the snapshot (set by Run-Campaign.ps1).

.EXAMPLE
    .\Get-StateSnapshot.ps1 -Label clean

.EXAMPLE
    .\Get-StateSnapshot.ps1 -Label injected -OutputPath Z:\campagna\rep1\injected.json -Repetition 1
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9_-]+$')]
    [string]$Label,

    [string]$OutputPath,

    [string]$CampaignId = '',

    [int]$Repetition = 0
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# $PSScriptRoot is empty inside param() defaults on Windows PowerShell 5.1
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $PSScriptRoot ("snapshots\{0}-{1}.json" -f $Label, (Get-Date -Format 'yyyyMMdd-HHmmss'))
}

. (Join-Path $PSScriptRoot 'FaultInjection.State.ps1')
. (Join-Path $script:FiRepoRoot 'src\core\Environment.ps1')

$inizio = Get-Date
$ambiente = Get-AmbienteSistema
$script:FiUseMpCache = $true
$script:FiMpCache = $null

$targets = Get-FiStateTargets
$letture = [ordered]@{}
$errori = 0

foreach ($t in $targets) {
    $voce = [ordered]@{
        kind   = $t.Kind
        faults = @($t.Faults)
        value  = $null
        info   = $null
        error  = $null
    }

    try {
        $letto = Read-FiTarget -Entry $t
        if (@($t.Volatile).Count -gt 0 -and $letto -is [System.Collections.IDictionary]) {
            $stabile = [ordered]@{}
            $volatile = [ordered]@{}
            foreach ($k in $letto.Keys) {
                if ($t.Volatile -contains $k) { $volatile[$k] = $letto[$k] } else { $stabile[$k] = $letto[$k] }
            }
            $voce.value = $stabile
            $voce.info = $volatile
        }
        else {
            $voce.value = $letto
        }
    }
    catch {
        $voce.error = $_.Exception.Message
        $errori++
    }

    $letture[$t.Target] = $voce
}

$snapshot = [ordered]@{
    schema       = 'fi-state-snapshot/1'
    label        = $Label
    campaign_id  = $CampaignId
    repetition   = $Repetition
    taken_at     = $inizio.ToString('o')
    duration_s   = [Math]::Round(((Get-Date) - $inizio).TotalSeconds, 1)
    machine      = [ordered]@{
        computer_name = $env:COMPUTERNAME
        edition       = $ambiente.Edition
        edition_id    = $ambiente.EditionId
        build         = $ambiente.Build
        language      = $ambiente.Language
        is_admin      = $ambiente.IsAdmin
        user          = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    }
    target_count = $letture.Count
    error_count  = $errori
    targets      = $letture
}

$cartella = Split-Path -Parent $OutputPath
if ($cartella) {
    [void][System.IO.Directory]::CreateDirectory($cartella)
}
[System.IO.File]::WriteAllText($OutputPath, ($snapshot | ConvertTo-Json -Depth 12), (New-Object System.Text.UTF8Encoding($false)))

if (-not $ambiente.IsAdmin) {
    Write-Warning 'Sessione non elevata: alcuni target risultano come errore di lettura. Per la campagna esegui lo snapshot come amministratore.'
}

[PSCustomObject]@{
    Label    = $Label
    Path     = $OutputPath
    Targets  = $letture.Count
    Errors   = $errori
    Seconds  = $snapshot.duration_s
}
