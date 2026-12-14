<#
.SYNOPSIS
    Write-side helpers for the fault-injection campaign (experiments/fault-injection).

.DESCRIPTION
    Dot-sourced by Inject-Faults.ps1. Loads the read-only layer (FaultInjection.State.ps1) and adds:
    - the safety guard (VM model/manufacturer + manual marker file + elevation)
    - before/after change recording and the Set-Fi*/New-Fi* writers used by the injection functions
    - ground_truth.json load/save with an idempotent merge (the first recorded "before" wins)
    Get-StateSnapshot.ps1 must NOT load this file: it only uses FaultInjection.State.ps1.
#>

Set-StrictMode -Version 2

. (Join-Path $PSScriptRoot 'FaultInjection.State.ps1')

$script:FiSchema         = 'fi-ground-truth/1'
$script:FiCurrentChanges = New-Object System.Collections.ArrayList

# ---------------------------------------------------------------------------
# Safety guard
# ---------------------------------------------------------------------------

function Test-FiSafetyGuard {
    <#
    .SYNOPSIS
        Returns whether this host may receive injected faults: it must be a VM
        (Win32_ComputerSystem Model/Manufacturer), carry the hand-made marker file
        and run elevated. Read-only.
    #>
    [CmdletBinding()]
    param()

    $motivi = @()
    $produttore = ''
    $modello = ''
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $produttore = [string]$cs.Manufacturer
        $modello    = [string]$cs.Model
    }
    catch {
        $motivi += "Impossibile leggere Win32_ComputerSystem: $($_.Exception.Message)"
    }

    $isVm = ($produttore -match $script:FiVmPattern) -or ($modello -match $script:FiVmPattern)
    if (-not $isVm) {
        $motivi += "Questo host non risulta una VM (Manufacturer='$produttore', Model='$modello'; atteso KVM, QEMU o Virtual)"
    }

    $marker = Test-Path -LiteralPath $script:FiMarkerFile -PathType Leaf
    if (-not $marker) {
        $motivi += "File di consenso assente: $script:FiMarkerFile (va creato a mano sulla VM)"
    }

    $isAdmin = $false
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { }
    if (-not $isAdmin) {
        $motivi += 'Serve una sessione PowerShell elevata (Esegui come amministratore)'
    }

    return [PSCustomObject]@{
        Passed        = ($motivi.Count -eq 0)
        IsVm          = $isVm
        Manufacturer  = $produttore
        Model         = $modello
        MarkerPresent = $marker
        IsAdmin       = $isAdmin
        Reasons       = $motivi
    }
}

# ---------------------------------------------------------------------------
# Change recording and writers
# ---------------------------------------------------------------------------

function Add-FiChange {
    <#
    .SYNOPSIS
        Appends one before/after record to the change list of the fault being injected.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Target,
        [Parameter(Mandatory = $true)][string]$Kind,
        $Before,
        $After
    )

    [void]$script:FiCurrentChanges.Add([ordered]@{
        target  = $Target
        kind    = $Kind
        before  = $Before
        after   = $After
        changed = ((ConvertTo-FiComparable $Before) -ne (ConvertTo-FiComparable $After))
    })
}

function New-FiOutcome {
    <#
    .SYNOPSIS
        Explicit outcome returned by an injection function when the result is not a plain injection
        (manual_pending, not_injectable, injected_pending_reboot, injected with a warning).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$State,
        [string]$Message = ''
    )
    return [PSCustomObject]@{ FiOutcome = $true; State = $State; Message = $Message }
}

function Set-FiRegistryValue {
    <#
    .SYNOPSIS
        Writes a registry value only when it differs from the target, recording before/after.
        Creates the key when missing (never re-creates an existing key).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$Value,
        [ValidateSet('DWord', 'QWord', 'String', 'ExpandString')][string]$Type = 'DWord'
    )

    $prima = Get-FiRegistryState -Path $Path -Name $Name
    if (-not $prima.key_exists) {
        New-Item -Path $Path -Force | Out-Null
    }

    $giaOk = $prima.value_exists -and ($prima.type -eq $Type) -and ([string]$prima.value -eq [string]$Value)
    if (-not $giaOk) {
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    }

    $dopo = Get-FiRegistryState -Path $Path -Name $Name
    Add-FiChange -Target "reg:$Path\$Name" -Kind 'registry' -Before $prima -After $dopo
}

function Remove-FiRegistryValue {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $prima = Get-FiRegistryState -Path $Path -Name $Name
    if ($prima.value_exists) {
        Remove-ItemProperty -LiteralPath $Path -Name $Name -Force
    }
    $dopo = Get-FiRegistryState -Path $Path -Name $Name
    Add-FiChange -Target "reg:$Path\$Name" -Kind 'registry' -Before $prima -After $dopo
}

function Set-FiService {
    <#
    .SYNOPSIS
        Sets a service startup type and optionally starts it, recording before/after.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [ValidateSet('Automatic', 'Manual')][string]$StartupType,
        [switch]$Start
    )

    $prima = Get-FiServiceState -Name $Name
    if (-not $prima.exists) {
        throw "Servizio '$Name' non presente su questo sistema"
    }

    $modoWmi = if ($StartupType -eq 'Automatic') { 'Auto' } else { $StartupType }
    if ($StartupType -and $prima.start_mode -ne $modoWmi) {
        Set-Service -Name $Name -StartupType $StartupType
    }
    if ($Start -and $prima.state -ne 'Running') {
        Start-Service -Name $Name
    }

    $dopo = Get-FiServiceState -Name $Name
    Add-FiChange -Target "svc:$Name" -Kind 'service' -Before $prima -After $dopo
}

function New-FiDirectory {
    param([Parameter(Mandatory = $true)][string]$Path)

    $prima = Get-FiPathState -Path $Path
    if (-not $prima.exists) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    Add-FiChange -Target "fs:$Path" -Kind 'filesystem' -Before $prima -After (Get-FiPathState -Path $Path)
}

function Set-FiFileContent {
    <#
    .SYNOPSIS
        Creates (or rewrites) a test file with the given UTF-8 content, recording before/after.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [AllowEmptyString()][string]$Content = ''
    )

    $prima = Get-FiPathState -Path $Path
    $daScrivere = (-not $prima.exists)
    if ($prima.exists -and $prima.type -eq 'file') {
        $attuale = [System.IO.File]::ReadAllText($Path)
        $daScrivere = ($attuale -ne $Content)
    }
    if ($daScrivere) {
        [System.IO.File]::WriteAllText($Path, $Content, (New-Object System.Text.UTF8Encoding($false)))
    }
    Add-FiChange -Target "fs:$Path" -Kind 'filesystem' -Before $prima -After (Get-FiPathState -Path $Path)
}

# ---------------------------------------------------------------------------
# Ground truth persistence
# ---------------------------------------------------------------------------

function Read-FiGroundTruth {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $testo = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        if (-not [string]::IsNullOrWhiteSpace($testo)) {
            $gt = ConvertTo-FiHashtable ($testo | ConvertFrom-Json)
            if ($null -eq $gt['faults']) { $gt['faults'] = [ordered]@{} }
            if ($null -eq $gt['runs']) { $gt['runs'] = @() }
            return $gt
        }
    }

    return [ordered]@{
        schema     = $script:FiSchema
        created_at = (Get-Date).ToString('o')
        updated_at = $null
        machine    = $null
        runs       = @()
        faults     = [ordered]@{}
    }
}

function Save-FiGroundTruth {
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$GroundTruth,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $GroundTruth['updated_at'] = (Get-Date).ToString('o')
    $cartella = Split-Path -Parent $Path
    if ($cartella -and -not (Test-Path -LiteralPath $cartella)) {
        New-Item -ItemType Directory -Path $cartella -Force | Out-Null
    }
    $json = $GroundTruth | ConvertTo-Json -Depth 12
    [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Merge-FiFaultRecord {
    <#
    .SYNOPSIS
        Stores a fault record in the ground truth, keeping the FIRST "before" seen for every target
        so that re-running the injector never overwrites the original (clean) value.
    #>
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$GroundTruth,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Record
    )

    $id = [string]$Record['id']
    $precedente = $null
    if ($GroundTruth['faults'].Contains($id)) {
        $precedente = $GroundTruth['faults'][$id]
    }

    if ($null -ne $precedente) {
        $primaPerTarget = [ordered]@{}
        foreach ($c in @($precedente['changes'])) {
            if ($null -ne $c) { $primaPerTarget[[string]$c['target']] = $c }
        }

        $targetCorrenti = @()
        foreach ($c in @($Record['changes'])) {
            $t = [string]$c['target']
            $targetCorrenti += $t
            if ($primaPerTarget.Contains($t)) {
                $c['before'] = $primaPerTarget[$t]['before']
                $c['changed'] = ((ConvertTo-FiComparable $c['before']) -ne (ConvertTo-FiComparable $c['after']))
            }
        }
        foreach ($t in $primaPerTarget.Keys) {
            if ($targetCorrenti -notcontains $t) {
                $Record['changes'] += $primaPerTarget[$t]
            }
        }

        if ($precedente['first_injected_at']) { $Record['first_injected_at'] = $precedente['first_injected_at'] }
        if ($null -ne $precedente['baseline_already_faulty']) { $Record['baseline_already_faulty'] = $precedente['baseline_already_faulty'] }
        $Record['runs'] = [int]$precedente['runs'] + 1
    }

    $GroundTruth['faults'][$id] = $Record
}
