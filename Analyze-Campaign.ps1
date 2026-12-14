<#
.SYNOPSIS
    Analysis of a fault-injection campaign: results.csv (one row per repetition x fault) and summary.md.

.DESCRIPTION
    Reads the rep-NN folders written by Run-Campaign.ps1 and computes, per control:
    - detection: TP / FN on measurable injections, detection rate
    - false positives on controls that were NOT injected (and are not an expected collateral failure)
    - negative probes (-NEG): must stay undetected by design
    - correction after "Auto-Fix Tutti": configured level, effective level, pending reboot
    - HardeningKitty confirmation of the correction (rows reading the same source as the scanner)
    - rollback: state snapshot "rolledback" equal to "injected" on the fault's targets
    - consistency of the outcome across repetitions
    plus summary tables by category and by autofix tier.

    DEFINITIONS (also written in summary.md)
    - measurable : the fault was injected and the control was not already "fallito" in the clean scan
    - TP / FN    : measurable and "fallito" / not "fallito" in the scan after injection
    - FP         : control not injected, "superato" in the clean scan, "fallito" after injection and
                   not listed as expected collateral of an injected fault
    - corretto   : after the autofix the scan is "superato" at both levels and no reboot is pending
    - pending    : configuration fixed, effective state waiting for a reboot
    - solo_config: configuration fixed, effective state still failing
    - rollback ok: Compare-FiStateSnapshot(injected, rolledback) finds no difference on the fault's targets

    Read-only: it reads the campaign files and writes only results.csv and summary.md.

.PARAMETER CampaignDirectory
    Folder passed as -OutputDirectory to Run-Campaign.ps1.

.PARAMETER OutputDirectory
    Where to write results.csv and summary.md (default: CampaignDirectory).

.PARAMETER IncludeIncomplete
    Also analyze repetitions whose status in campaign.json is not "done".

.EXAMPLE
    .\Analyze-Campaign.ps1 -CampaignDirectory Z:\campagna
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$CampaignDirectory,

    [string]$OutputDirectory,

    [switch]$IncludeIncomplete
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = $CampaignDirectory
}

. (Join-Path $PSScriptRoot 'FaultInjection.State.ps1')

# The fix tier is read from ground_truth.json (the injector records it). The scanner's remediation
# catalog is loaded only if present, as a fallback for faults without a recorded tier.
$script:FiHasRemediation = $false
$remediationCatalog = Join-Path $script:FiRepoRoot 'src\remediation\RemediationCatalog.ps1'
if (Test-Path -LiteralPath $remediationCatalog) {
    . $remediationCatalog
    $script:FiHasRemediation = $true
}

$script:TierAuto = @('AutoSafe', 'AutoReboot', 'Guided')

# ===========================================================================
# Readers
# ===========================================================================

function Read-FiJsonFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    return ConvertTo-FiHashtable ([System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8) | ConvertFrom-Json)
}

function Read-FiScanStatus {
    <#
    .SYNOPSIS
        control_id -> status / config_status / effective_status from a scanner report JSON.
    #>
    param([Parameter(Mandatory = $true)][string]$Path)

    $mappa = @{}
    $report = Read-FiJsonFile -Path $Path
    if ($null -eq $report) { return $mappa }
    foreach ($r in @($report['results'])) {
        if ($null -eq $r) { continue }
        $mappa[[string]$r['control_id']] = [ordered]@{
            status    = [string]$r['status']
            config    = [string]$r['config_status']
            effective = [string]$r['effective_status']
        }
    }
    return $mappa
}

function Read-FiHkResults {
    <#
    .SYNOPSIS
        HardeningKitty report rows -> TestResult, keyed by ID (user-list IDs prefixed with "U").
    #>
    param([Parameter(Mandatory = $true)][string]$Cartella, [Parameter(Mandatory = $true)][string]$Fase)

    $mappa = @{}
    foreach ($lista in @('machine', 'user')) {
        $percorso = Join-Path $Cartella "hk-$Fase-$lista.csv"
        if (-not (Test-Path -LiteralPath $percorso -PathType Leaf)) { continue }
        foreach ($riga in @(Import-Csv -LiteralPath $percorso)) {
            $id = [string]$riga.ID
            if ([string]::IsNullOrWhiteSpace($id) -or $id -eq 'ID') { continue }
            $esito = if ($null -ne $riga.PSObject.Properties['TestResult']) {
                [string]$riga.TestResult
            }
            elseif ($null -ne $riga.PSObject.Properties['Severity'] -and [string]$riga.Severity -eq 'Passed') {
                'Passed'
            }
            else {
                'Failed'
            }
            $chiave = if ($lista -eq 'user') { "U$id" } else { $id }
            $mappa[$chiave] = $esito
        }
    }
    return $mappa
}

function Get-FiHkVerdict {
    # Passed only when every listed row passed; empty when none of the rows is in the report
    param([hashtable]$Mappa, [string[]]$Ids)
    $valori = @(@($Ids) | Where-Object { $_ -and $Mappa.ContainsKey($_) } | ForEach-Object { $Mappa[$_] })
    if ($valori.Count -eq 0) { return '' }
    if (@($valori | Where-Object { $_ -ne 'Passed' }).Count -gt 0) { return 'Failed' }
    return 'Passed'
}

function Get-FiDiffPerFault {
    <#
    .SYNOPSIS
        fault ID -> number of differing targets between two snapshots (null when a snapshot is missing).
    #>
    param([string]$Riferimento, [string]$Confronto)

    if (-not (Test-Path -LiteralPath $Riferimento -PathType Leaf) -or -not (Test-Path -LiteralPath $Confronto -PathType Leaf)) {
        return $null
    }
    $conteggi = @{}
    foreach ($d in @(Compare-FiStateSnapshot -Reference (Read-FiStateSnapshot $Riferimento) -Difference (Read-FiStateSnapshot $Confronto))) {
        foreach ($f in @($d.Faults)) { $conteggi[[string]$f] = 1 + [int]$conteggi[[string]$f] }
    }
    return $conteggi
}

function Format-FiRate {
    param([int]$Numeratore, [int]$Denominatore)
    if ($Denominatore -le 0) { return 'n/d' }
    return ('{0}/{1} ({2:P0})' -f $Numeratore, $Denominatore, ($Numeratore / $Denominatore))
}

# ===========================================================================
# Repetitions to analyze
# ===========================================================================

$campagna = Read-FiJsonFile -Path (Join-Path $CampaignDirectory 'campaign.json')
$cartelleRep = @(Get-ChildItem -LiteralPath $CampaignDirectory -Directory | Where-Object { $_.Name -match '^rep-\d+$' } | Sort-Object Name)
$daAnalizzare = @()
$escluse = @()
foreach ($c in $cartelleRep) {
    $chiave = $c.Name.Substring(4)
    $stato = if ($null -ne $campagna -and $campagna['repetitions'].Contains($chiave)) { [string]$campagna['repetitions'][$chiave]['status'] } else { 'unknown' }
    if ($stato -eq 'done' -or $IncludeIncomplete) {
        $daAnalizzare += [PSCustomObject]@{ Key = $chiave; Path = $c.FullName; Status = $stato }
    }
    else {
        $escluse += "$($c.Name) ($stato)"
    }
}
if ($daAnalizzare.Count -eq 0) {
    throw "Nessuna ripetizione da analizzare in '$CampaignDirectory' (escluse: $($escluse -join ', ')). Usa -IncludeIncomplete per le ripetizioni non concluse."
}

$catalogoGuasti = Get-FiFaultCatalog
$catalogoControlli = Get-FiControlCatalog

# ===========================================================================
# One row per repetition x fault
# ===========================================================================

$righe = New-Object System.Collections.ArrayList
$macchina = $null

foreach ($rep in $daAnalizzare) {
    $gt = Read-FiJsonFile -Path (Join-Path $rep.Path 'ground_truth.json')
    $guastiGt = if ($null -ne $gt) { $gt['faults'] } else { [ordered]@{} }
    if ($null -eq $macchina -and $null -ne $gt) { $macchina = $gt['machine'] }

    $scan = @{}
    foreach ($fase in @('clean', 'injected', 'fixed', 'rolledback')) {
        $scan[$fase] = Read-FiScanStatus -Path (Join-Path $rep.Path "scan-$fase.json")
    }

    $autofix = Read-FiJsonFile -Path (Join-Path $rep.Path 'autofix.json')
    $richiesti = @()
    $esitiFix = @{}
    $backupFix = ''
    if ($null -ne $autofix) {
        $richiesti = @($autofix['requested_ids'])
        if ($null -ne $autofix['report']) {
            $backupFix = [string]$autofix['report']['BackupPath']
            foreach ($r in @($autofix['report']['Results'])) {
                if ($null -ne $r) { $esitiFix[[string]$r['ControlId']] = $r }
            }
        }
    }

    $hkPrima = Read-FiHkResults -Cartella $rep.Path -Fase 'before'
    $hkDopo = Read-FiHkResults -Cartella $rep.Path -Fase 'after'
    $hkEseguito = ($hkPrima.Count -gt 0 -or $hkDopo.Count -gt 0)

    $diffIniezione = Get-FiDiffPerFault -Riferimento (Join-Path $rep.Path 'snapshot-clean.json') -Confronto (Join-Path $rep.Path 'snapshot-injected.json')
    $diffRollback = Get-FiDiffPerFault -Riferimento (Join-Path $rep.Path 'snapshot-injected.json') -Confronto (Join-Path $rep.Path 'snapshot-rolledback.json')

    # Controls that may legitimately fail because of another injected fault
    $collaterali = @{}
    foreach ($id in $guastiGt.Keys) {
        $g = $guastiGt[$id]
        if ([string]$g['state'] -like 'injected*') {
            foreach ($c in @(@($g['expected_collateral']) + @($g['expected_collateral_possible']))) {
                if ($c) { $collaterali[[string]$c] = $true }
            }
        }
    }

    foreach ($meta in $catalogoGuasti.Values) {
        $g = if ($guastiGt.Contains($meta.Id)) { $guastiGt[$meta.Id] } else { $null }
        if ($meta.Variant -eq 'negative' -and $null -eq $g) { continue }

        $controllo = $meta.Control
        $infoControllo = if ($catalogoControlli.Contains($controllo)) { $catalogoControlli[$controllo] } else { $null }
        $tier = if ($null -ne $g -and $g['expected_fix_tier']) {
            [string]$g['expected_fix_tier']
        }
        elseif ($script:FiHasRemediation) {
            $def = Get-RemediationDefinition -ControlId $controllo
            if ($null -ne $def) { [string]$def.FixMode } else { 'assente' }
        }
        else { 'n/d' }

        $stato = if ($null -ne $g) { [string]$g['state'] } else { 'not_selected' }
        $iniettato = ($stato -like 'injected*')
        $giaGuasto = ($null -ne $g -and $g['baseline_already_faulty'] -eq $true)

        $sPulito = if ($scan['clean'].ContainsKey($controllo)) { $scan['clean'][$controllo]['status'] } else { '' }
        $sIniettato = if ($scan['injected'].ContainsKey($controllo)) { $scan['injected'][$controllo]['status'] } else { '' }
        $sFix = if ($scan['fixed'].ContainsKey($controllo)) { $scan['fixed'][$controllo] } else { $null }
        $sRollback = if ($scan['rolledback'].ContainsKey($controllo)) { $scan['rolledback'][$controllo]['status'] } else { '' }

        # --- Detection -------------------------------------------------------
        $misurabile = $iniettato -and $sPulito -ne '' -and $sPulito -ne 'fallito' -and $sIniettato -ne '' -and -not $giaGuasto
        $esito = ''
        $motivo = ''
        if ($meta.Variant -eq 'negative') {
            if (-not $iniettato) { $esito = 'non_misurabile'; $motivo = "sonda $stato" }
            elseif (-not $misurabile) { $esito = 'non_misurabile'; $motivo = "baseline '$sPulito'" }
            elseif ($sIniettato -eq 'fallito') { $esito = 'NEG_rilevato' }
            else { $esito = 'NEG_non_rilevato' }
        }
        elseif ($iniettato) {
            if (-not $misurabile) {
                $esito = 'non_misurabile'
                $motivo = if ($giaGuasto) { 'baseline gia in stato di guasto (iniezione senza effetto)' } elseif ($sPulito -eq 'fallito') { 'controllo gia fallito nella scansione pulita' } else { 'scansione mancante' }
            }
            elseif ($sIniettato -eq 'fallito') { $esito = 'TP' }
            else { $esito = 'FN' }
        }
        else {
            $motivo = "guasto $stato"
            if ($sPulito -eq 'superato' -and $sIniettato -eq 'fallito') {
                $esito = if ($collaterali.ContainsKey($controllo)) { 'collaterale_atteso' } else { 'FP' }
            }
            elseif ($sPulito -eq 'superato' -and $sIniettato -eq 'superato') { $esito = 'TN' }
            else { $esito = 'non_valutabile' }
        }

        # --- Correction after Auto-Fix Tutti ---------------------------------
        $fixRichiesto = ($meta.Variant -eq 'positive' -and $richiesti -contains $controllo)
        $esitoFix = if ($esitiFix.ContainsKey($controllo)) { [string]$esitiFix[$controllo]['Status'] } else { '' }
        $cfgOk = $null; $effOk = $null; $pending = $null; $esitoCorrezione = ''
        if ($meta.Variant -eq 'positive' -and $esito -eq 'TP') {
            if (-not $fixRichiesto) {
                $esitoCorrezione = if ($tier -in $script:TierAuto) { 'non_richiesto' } else { 'nessun_fix_automatico' }
            }
            elseif ($null -eq $sFix) {
                $esitoCorrezione = 'scansione_mancante'
            }
            else {
                $livelloCfg = if ($sFix['config']) { $sFix['config'] } else { $sFix['status'] }
                $livelloEff = if ($sFix['effective'] -and $sFix['effective'] -ne 'non_verificabile') { $sFix['effective'] } else { $sFix['status'] }
                $cfgOk = ($livelloCfg -eq 'superato')
                $effOk = ($livelloEff -eq 'superato')
                $pending = ($sFix['effective'] -eq 'pending_reboot') -or ($esitoFix -eq 'PendingReboot')
                $esitoCorrezione = if ($effOk -and -not $pending) { 'corretto' }
                elseif ($cfgOk -and $pending) { 'pending_reboot' }
                elseif ($cfgOk) { 'solo_config' }
                else { 'non_corretto' }
            }
        }

        # --- HardeningKitty ---------------------------------------------------
        $hkIds = @($meta.HkIds)
        $hkApprox = @($meta.HkIdsApprox)
        $hkPrimaVal = Get-FiHkVerdict -Mappa $hkPrima -Ids $hkIds
        $hkDopoVal = Get-FiHkVerdict -Mappa $hkDopo -Ids $hkIds
        $hkDopoApprox = Get-FiHkVerdict -Mappa $hkDopo -Ids $hkApprox
        $hkConferma = ''
        if ($esitoCorrezione -in @('corretto', 'pending_reboot', 'solo_config', 'non_corretto') -and $hkDopoVal -ne '') {
            $scannerOk = $esitoCorrezione -in @('corretto', 'pending_reboot')
            $hkConferma = if (($hkDopoVal -eq 'Passed') -eq $scannerOk) { 'concorde' } else { 'discorde' }
        }

        # --- Rollback ------------------------------------------------------------
        $diffInj = if ($null -ne $diffIniezione) { [int]$diffIniezione[$meta.Id] } else { $null }
        $diffRb = if ($null -ne $diffRollback) { [int]$diffRollback[$meta.Id] } else { $null }
        $rollbackOk = ''
        if ($fixRichiesto -and -not [string]::IsNullOrWhiteSpace($backupFix)) {
            $rollbackOk = if ($null -eq $diffRb) { 'snapshot_mancante' } elseif ($diffRb -eq 0) { 'si' } else { 'no' }
        }

        [void]$righe.Add([PSCustomObject]@{
            repetition              = $rep.Key
            fault_id                = $meta.Id
            control_id              = $controllo
            variant                 = $meta.Variant
            category                = $(if ($null -ne $infoControllo) { [string]$infoControllo.category } else { '' })
            severity                = $(if ($null -ne $infoControllo) { [string]$infoControllo.severity } else { '' })
            fault_type              = $meta.Type
            fix_tier                = $tier
            injection_state         = $stato
            baseline_already_faulty = $giaGuasto
            injection_targets_changed = $diffInj
            scan_clean              = $sPulito
            scan_injected           = $sIniettato
            expected_status         = $meta.ExpectedStatus
            detection               = $esito
            detection_note          = $motivo
            fix_requested           = $fixRichiesto
            fix_runner_status       = $esitoFix
            scan_fixed              = $(if ($null -ne $sFix) { $sFix['status'] } else { '' })
            scan_fixed_config       = $(if ($null -ne $sFix) { $sFix['config'] } else { '' })
            scan_fixed_effective    = $(if ($null -ne $sFix) { $sFix['effective'] } else { '' })
            fixed_config            = $cfgOk
            fixed_effective         = $effOk
            pending_reboot          = $pending
            correction              = $esitoCorrezione
            hk_ids                  = ($hkIds -join ' ')
            hk_ids_approx           = ($hkApprox -join ' ')
            hk_before               = $hkPrimaVal
            hk_after                = $hkDopoVal
            hk_after_approx         = $hkDopoApprox
            hk_vs_scanner           = $hkConferma
            rollback_targets_diff   = $diffRb
            rollback_ok             = $rollbackOk
            scan_rolledback         = $sRollback
            rollback_fails_again    = $(if ($fixRichiesto) { $sRollback -eq 'fallito' } else { $null })
            hk_available            = $hkEseguito
        })
    }
}

# ===========================================================================
# Consistency across repetitions
# ===========================================================================

$numeroRep = $daAnalizzare.Count
$perGuasto = @{}
foreach ($r in $righe) {
    if (-not $perGuasto.ContainsKey($r.fault_id)) { $perGuasto[$r.fault_id] = @() }
    $perGuasto[$r.fault_id] += $r
}
$coerenza = @{}
foreach ($id in $perGuasto.Keys) {
    $firme = @($perGuasto[$id] | ForEach-Object { "$($_.detection)|$($_.correction)|$($_.rollback_ok)" } | Select-Object -Unique)
    $coerenza[$id] = ($firme.Count -le 1)
}
foreach ($r in $righe) {
    $r | Add-Member -NotePropertyName 'consistent_across_reps' -NotePropertyValue $coerenza[$r.fault_id]
}

[void][System.IO.Directory]::CreateDirectory($OutputDirectory)
$fileCsv = Join-Path $OutputDirectory 'results.csv'
$righe | Export-Csv -LiteralPath $fileCsv -NoTypeInformation -Encoding UTF8

# ===========================================================================
# Summary
# ===========================================================================

function Get-FiAggregate {
    param([object[]]$Righe)
    $pos = @($Righe | Where-Object { $_.variant -eq 'positive' })
    $tp = @($pos | Where-Object { $_.detection -eq 'TP' }).Count
    $fn = @($pos | Where-Object { $_.detection -eq 'FN' }).Count
    $conFix = @($pos | Where-Object { $_.correction -in @('corretto', 'pending_reboot', 'solo_config', 'non_corretto') })
    $rb = @($pos | Where-Object { $_.rollback_ok -in @('si', 'no') })
    return [PSCustomObject]@{
        Guasti        = @($pos | Select-Object -ExpandProperty fault_id -Unique).Count
        Casi          = $pos.Count
        Misurabili    = $tp + $fn
        TP            = $tp
        FN            = $fn
        Rilevamento   = Format-FiRate $tp ($tp + $fn)
        FixApplicati  = $conFix.Count
        Corretti      = @($conFix | Where-Object { $_.correction -eq 'corretto' }).Count
        Pending       = @($conFix | Where-Object { $_.correction -eq 'pending_reboot' }).Count
        SoloConfig    = @($conFix | Where-Object { $_.correction -eq 'solo_config' }).Count
        NonCorretti   = @($conFix | Where-Object { $_.correction -eq 'non_corretto' }).Count
        RollbackOk    = Format-FiRate @($rb | Where-Object { $_.rollback_ok -eq 'si' }).Count $rb.Count
    }
}

function Write-FiTable {
    param([System.Text.StringBuilder]$Sb, [string]$Intestazione, [object[]]$Gruppi)
    [void]$Sb.AppendLine("| $Intestazione | Guasti | Casi | Misurabili | TP | FN | Rilevamento | Fix applicati | Corretti | Pending reboot | Solo config | Non corretti | Rollback ok |")
    [void]$Sb.AppendLine('|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|---|')
    foreach ($g in $Gruppi) {
        $a = Get-FiAggregate -Righe @($g.Group)
        [void]$Sb.AppendLine("| $($g.Name) | $($a.Guasti) | $($a.Casi) | $($a.Misurabili) | $($a.TP) | $($a.FN) | $($a.Rilevamento) | $($a.FixApplicati) | $($a.Corretti) | $($a.Pending) | $($a.SoloConfig) | $($a.NonCorretti) | $($a.RollbackOk) |")
    }
    [void]$Sb.AppendLine('')
}

$tutte = @($righe)
$positive = @($tutte | Where-Object { $_.variant -eq 'positive' })
# Faults outside the campaign are only the false-positive population: keep them out of the tables
$positiveCampagna = @($positive | Where-Object { $_.injection_state -ne 'not_selected' })
$nonSelezionati = @($positive | Where-Object { $_.injection_state -eq 'not_selected' } | Select-Object -ExpandProperty control_id -Unique)
$negative = @($tutte | Where-Object { $_.variant -eq 'negative' })
$totale = Get-FiAggregate -Righe $positiveCampagna
$fp = @($positive | Where-Object { $_.detection -eq 'FP' })
$tn = @($positive | Where-Object { $_.detection -eq 'TN' })
$hkRighe = @($positive | Where-Object { $_.hk_vs_scanner -in @('concorde', 'discorde') })
$guastiIniettati = @($tutte | Where-Object { $_.injection_state -like 'injected*' } | Select-Object -ExpandProperty fault_id -Unique)

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('# Campagna di fault injection - risultati')
[void]$sb.AppendLine('')
[void]$sb.AppendLine("- Campagna: $(if ($null -ne $campagna) { $campagna['campaign_id'] } else { '(campaign.json assente)' })")
[void]$sb.AppendLine("- Ripetizioni analizzate: $numeroRep ($((@($daAnalizzare | ForEach-Object { "rep-$($_.Key)=$($_.Status)" })) -join ', '))$(if ($escluse.Count -gt 0) { "; escluse: $($escluse -join ', ')" })")
if ($null -ne $macchina) {
    [void]$sb.AppendLine("- Macchina: $($macchina['manufacturer']) / $($macchina['model']), Windows 11 $($macchina['edition']) ($($macchina['edition_id'])) build $($macchina['build']), lingua $($macchina['language'])")
}
if ($null -ne $campagna) {
    $p = $campagna['parameters']
    [void]$sb.AppendLine("- Parametri: Mode $($p['mode']), $(@($p['faults']).Count) guasti, punto di ripristino $($p['restore_point']), snapshot VM '$($p['vm_snapshot_name'])', HardeningKitty $(if ($p['hardeningkitty_path']) { 'si' } else { 'no' })")
}
[void]$sb.AppendLine("- Generato: $((Get-Date).ToString('yyyy-MM-dd HH:mm'))")
[void]$sb.AppendLine('')

[void]$sb.AppendLine('## Metriche principali')
[void]$sb.AppendLine('')
[void]$sb.AppendLine("| Metrica | Valore |")
[void]$sb.AppendLine('|---|---|')
[void]$sb.AppendLine("| Tasso di rilevamento (TP / misurabili) | $($totale.Rilevamento) |")
[void]$sb.AppendLine("| Falsi negativi | $($totale.FN) |")
[void]$sb.AppendLine("| Casi non misurabili (manuali, non iniettabili, baseline gia guasta) | $(@($positiveCampagna | Where-Object { $_.detection -notin @('TP', 'FN') }).Count) su $($positiveCampagna.Count) |")
[void]$sb.AppendLine("| Falsi positivi su controlli non iniettati | $(Format-FiRate $fp.Count ($fp.Count + $tn.Count)) |")
[void]$sb.AppendLine("| Fallimenti collegati attesi confermati | $(@($positive | Where-Object { $_.detection -eq 'collaterale_atteso' }).Count) |")
[void]$sb.AppendLine("| Sonde negative non rilevate (atteso) | $(Format-FiRate @($negative | Where-Object { $_.detection -eq 'NEG_non_rilevato' }).Count @($negative | Where-Object { $_.detection -in @('NEG_non_rilevato', 'NEG_rilevato') }).Count) |")
[void]$sb.AppendLine("| Correzione: corretti (config + effettivo) | $(Format-FiRate $totale.Corretti $totale.FixApplicati) |")
[void]$sb.AppendLine("| Correzione: configurati, in attesa di riavvio | $(Format-FiRate $totale.Pending $totale.FixApplicati) |")
[void]$sb.AppendLine("| Correzione: solo configurazione / non corretti | $($totale.SoloConfig) / $($totale.NonCorretti) |")
[void]$sb.AppendLine("| HardeningKitty concorde con lo scanner dopo il fix | $(Format-FiRate @($hkRighe | Where-Object { $_.hk_vs_scanner -eq 'concorde' }).Count $hkRighe.Count) |")
[void]$sb.AppendLine("| Rollback corretto (rolledback = injected) | $($totale.RollbackOk) |")
[void]$sb.AppendLine("| Guasti iniettati con esito coerente tra le ripetizioni | $(Format-FiRate @($guastiIniettati | Where-Object { $coerenza[$_] }).Count $guastiIniettati.Count) |")
[void]$sb.AppendLine('')
[void]$sb.AppendLine('Le percentuali sono calcolate sui casi (ripetizione x guasto). Definizioni in fondo al documento.')
if ($nonSelezionati.Count -gt 0) {
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("Controlli fuori dalla campagna ($($nonSelezionati.Count)): esclusi dalle tabelle, usati solo come popolazione per i falsi positivi.")
}
[void]$sb.AppendLine('')

[void]$sb.AppendLine('## Per categoria')
[void]$sb.AppendLine('')
Write-FiTable -Sb $sb -Intestazione 'Categoria' -Gruppi @($positiveCampagna | Group-Object category | Sort-Object Name)

[void]$sb.AppendLine('## Per tier di autofix')
[void]$sb.AppendLine('')
$ordineTier = @{ 'AutoSafe' = 1; 'AutoReboot' = 2; 'Guided' = 3; 'Manual' = 4; 'assente' = 5 }
Write-FiTable -Sb $sb -Intestazione 'Tier' -Gruppi @($positiveCampagna | Group-Object fix_tier | Sort-Object { $ordineTier[$_.Name] })

[void]$sb.AppendLine('## Per controllo')
[void]$sb.AppendLine('')
[void]$sb.AppendLine("| Controllo | Categoria | Tier | Tipo | Rilevato | Correzione | HK dopo fix | Rollback ok | Coerente | Note |")
[void]$sb.AppendLine('|---|---|---|---|---|---|---|---|---|---|')
foreach ($gruppo in @($positiveCampagna | Group-Object fault_id | Sort-Object Name)) {
    $rs = @($gruppo.Group)
    $primo = $rs[0]
    $misurati = @($rs | Where-Object { $_.detection -in @('TP', 'FN') })
    $rilevato = if ($misurati.Count -gt 0) { "$(@($misurati | Where-Object { $_.detection -eq 'TP' }).Count)/$($misurati.Count)" } else { ($rs | Select-Object -ExpandProperty detection -Unique) -join ',' }
    $correzioni = (@($rs | Where-Object { $_.correction } | Select-Object -ExpandProperty correction -Unique)) -join ','
    $hk = (@($rs | Where-Object { $_.hk_after } | Select-Object -ExpandProperty hk_after -Unique)) -join ','
    $rbVal = @($rs | Where-Object { $_.rollback_ok -in @('si', 'no') })
    $rbTxt = if ($rbVal.Count -gt 0) { "$(@($rbVal | Where-Object { $_.rollback_ok -eq 'si' }).Count)/$($rbVal.Count)" } else { '' }
    $note = (@($rs | Where-Object { $_.detection_note } | Select-Object -ExpandProperty detection_note -Unique)) -join '; '
    [void]$sb.AppendLine("| $($primo.control_id) | $($primo.category) | $($primo.fix_tier) | $($primo.fault_type) | $rilevato | $correzioni | $hk | $rbTxt | $(if ($coerenza[$gruppo.Name]) { 'si' } else { '**no**' }) | $note |")
}
[void]$sb.AppendLine('')

if ($negative.Count -gt 0) {
    [void]$sb.AppendLine('## Sonde negative (limiti di copertura)')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Sonda | Esiti | Significato |')
    [void]$sb.AppendLine('|---|---|---|')
    foreach ($gruppo in @($negative | Group-Object fault_id | Sort-Object Name)) {
        $esiti = (@($gruppo.Group | Select-Object -ExpandProperty detection)) -join ', '
        [void]$sb.AppendLine("| $($gruppo.Name) | $esiti | $($catalogoGuasti[$gruppo.Name].Description) |")
    }
    [void]$sb.AppendLine('')
}

$elenchi = [ordered]@{
    'Falsi negativi'                         = @($positive | Where-Object { $_.detection -eq 'FN' })
    'Falsi positivi'                         = @($fp)
    'Sonde negative rilevate (inatteso)'     = @($negative | Where-Object { $_.detection -eq 'NEG_rilevato' })
    'Fix non corretti o solo configurazione' = @($positive | Where-Object { $_.correction -in @('non_corretto', 'solo_config') })
    'Rollback incompleti'                    = @($positive | Where-Object { $_.rollback_ok -eq 'no' })
    'HardeningKitty discorde'                = @($hkRighe | Where-Object { $_.hk_vs_scanner -eq 'discorde' })
}
[void]$sb.AppendLine('## Casi da esaminare')
[void]$sb.AppendLine('')
foreach ($titolo in $elenchi.Keys) {
    $voci = @($elenchi[$titolo])
    [void]$sb.AppendLine("**$titolo** ($($voci.Count))")
    if ($voci.Count -eq 0) {
        [void]$sb.AppendLine('- nessuno')
    }
    foreach ($v in $voci) {
        [void]$sb.AppendLine("- rep-$($v.repetition) $($v.fault_id): pulito=$($v.scan_clean), iniettato=$($v.scan_injected), fix=$($v.fix_runner_status), dopo fix=$($v.scan_fixed) (config=$($v.scan_fixed_config), effettivo=$($v.scan_fixed_effective)), HK dopo=$($v.hk_after), target diversi dopo rollback=$($v.rollback_targets_diff)")
    }
    [void]$sb.AppendLine('')
}

[void]$sb.AppendLine('## Definizioni')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('- **Misurabile**: guasto iniettato e controllo non gia "fallito" nella scansione dello stato pulito.')
[void]$sb.AppendLine('- **TP / FN**: caso misurabile con stato "fallito" / non "fallito" nella scansione dopo l iniezione.')
[void]$sb.AppendLine('- **FP**: controllo non iniettato, "superato" nello stato pulito e "fallito" dopo l iniezione, senza essere un fallimento collegato atteso di un altro guasto. Con Mode All quasi tutti i controlli sono iniettati: la popolazione per i falsi positivi e piccola.')
[void]$sb.AppendLine('- **Correzione**: dopo "Auto-Fix Tutti" (AutoSafe, AutoReboot, Guided sui controlli falliti). corretto = livello configurato ed effettivo "superato" senza riavvio pendente; pending_reboot = configurazione corretta, effettivo in attesa di riavvio; solo_config = configurazione corretta, effettivo ancora non conforme; non_corretto = configurazione non corretta.')
[void]$sb.AppendLine('- **HardeningKitty**: l audit "before" gira sullo stato pulito, quello "after" dopo l autofix; la concordanza usa solo le righe HK che leggono la stessa fonte dello scanner (hk_ids). Le righe approssimate (hk_ids_approx) sono in results.csv ma non entrano nella metrica.')
[void]$sb.AppendLine('- **Rollback corretto**: nessuna differenza tra lo snapshot "injected" e lo snapshot "rolledback" sui target del guasto (valori stabili, campi volatili esclusi).')
[void]$sb.AppendLine('- **Coerente**: stessa terna rilevamento / correzione / rollback in tutte le ripetizioni analizzate.')

$fileMd = Join-Path $OutputDirectory 'summary.md'
[System.IO.File]::WriteAllText($fileMd, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))

[PSCustomObject]@{
    Repetitions = $numeroRep
    Rows        = $righe.Count
    Detection   = $totale.Rilevamento
    FalsePositives = $fp.Count
    Corrected   = $totale.Corretti
    RollbackOk  = $totale.RollbackOk
    Csv         = $fileCsv
    Summary     = $fileMd
}
