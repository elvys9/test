<#
.SYNOPSIS
    Fault-injection campaign runner: one repetition per launch, resumable across VM snapshot restores.

.DESCRIPTION
    Each repetition runs, in order:
      1. state snapshot "clean" (+ check that the VM really is clean) + scanner scan "clean"
      2. HardeningKitty audit "before" (optional, -HardeningKittyPath)
      3. fault injection (Inject-Faults.ps1)
      4. state snapshot "injected" + scanner scan
      5. autofix with the same flow as the "Auto-Fix Tutti" button
      6. scanner scan + state snapshot "fixed" + HardeningKitty "after"
      7. rollback of the autofix backup + state snapshot "rolledback" + scanner scan

    Between repetitions the VM snapshot must be restored from the host, which kills this process.
    So the runner stops after each repetition and saves its progress in campaign.json inside
    -OutputDirectory, which must live OUTSIDE the VM disk (shared folder or network drive).
    After the restore, launch the same command again: it resumes from the next repetition.
    From the second repetition on, the "clean" snapshot is compared with the one of the first
    repetition: if the VM was not restored the runner stops before injecting anything.

    The scan and the autofix call the scanner's own functions in this process (src/ is only read):
      Invoke-Controlli -> ConvertTo-RisultatiVista -> ConvertTo-AutoFixItems -> Get-AutoFixableControlIds
      -> Invoke-SecurityRemediation (scan results as Guided evidence, restore point like the UI default)
      -> Restore-RemediationBackup on the rollback_*.json written by the autofix.

    SAFETY: same guard as Inject-Faults.ps1 (VM + C:\FAULT_INJECTION_OK.txt + elevation) and an
    explicit -Confirm. -PlanOnly prints the plan without the guard and without changing anything.

.PARAMETER OutputDirectory
    Campaign folder (campaign.json + one rep-NN folder per repetition). Must not be on the VM system
    drive unless -AllowLocalOutput is given.

.PARAMETER Repetitions
    Number of repetitions (default 3).

.PARAMETER Controls
    Faults to inject, as for Inject-Faults.ps1 (default 'All').

.PARAMETER Mode
    Passed to Inject-Faults.ps1 (default 'All').

.PARAMETER HardeningKittyPath
    Folder of a HardeningKitty checkout (with HardeningKitty.psd1/psm1 and lists\). Omit to skip the audits.

.PARAMETER VmSnapshotName
    Name of the VM snapshot to restore between repetitions (only used in the instructions).

.PARAMETER NoRestorePoint
    Do not create a System Restore point before the autofix (the UI creates one by default).

.PARAMETER SkipCleanCheck
    Skip the comparison with the clean snapshot of the first repetition.

.PARAMETER AllowLocalOutput
    Accept an -OutputDirectory on the VM system drive (it is lost when the snapshot is restored).

.PARAMETER PlanOnly
    Print the plan and the campaign progress, then exit. Read-only.

.EXAMPLE
    .\Run-Campaign.ps1 -OutputDirectory Z:\campagna -HardeningKittyPath C:\tools\HardeningKitty -PlanOnly

.EXAMPLE
    .\Run-Campaign.ps1 -OutputDirectory Z:\campagna -HardeningKittyPath C:\tools\HardeningKitty -VmSnapshotName hardened -Confirm:$false
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,

    [ValidateRange(1, 20)]
    [int]$Repetitions = 3,

    [string[]]$Controls = @('All'),

    [ValidateSet('Single', 'All')]
    [string]$Mode = 'All',

    [string]$HardeningKittyPath,

    [string]$VmSnapshotName = 'clean',

    [switch]$NoRestorePoint,

    [switch]$SkipCleanCheck,

    [switch]$AllowLocalOutput,

    [switch]$PlanOnly
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'FaultInjection.Common.ps1')

$script:FiRunnerVersion = '1.0'
$percorsoSrc       = Join-Path $script:FiRepoRoot 'src'
$percorsoCore      = Join-Path $percorsoSrc 'core'
$percorsoChecks    = Join-Path $percorsoCore 'Checks'
$percorsoRem       = Join-Path $percorsoSrc 'remediation'
$scriptIniezione   = Join-Path $PSScriptRoot 'Inject-Faults.ps1'
$scriptSnapshot    = Join-Path $PSScriptRoot 'Get-StateSnapshot.ps1'
$fileCampagna      = Join-Path $OutputDirectory 'campaign.json'
$utf8              = New-Object System.Text.UTF8Encoding($false)

# ===========================================================================
# Helpers
# ===========================================================================

function Save-FiJson {
    param([Parameter(Mandatory = $true)]$Object, [Parameter(Mandatory = $true)][string]$Path, [int]$Depth = 12)
    [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $Path))
    [System.IO.File]::WriteAllText($Path, ($Object | ConvertTo-Json -Depth $Depth), $utf8)
}

function Get-FiRepKey {
    param([int]$Numero)
    return ('{0:D2}' -f $Numero)
}

function Get-FiHkModule {
    if ([string]::IsNullOrWhiteSpace($HardeningKittyPath)) { return $null }
    foreach ($nome in @('HardeningKitty.psd1', 'HardeningKitty.psm1')) {
        $p = Join-Path $HardeningKittyPath $nome
        if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
    }
    throw "HardeningKitty non trovato in '$HardeningKittyPath' (atteso HardeningKitty.psd1 o .psm1)."
}

function Get-FiHkLists {
    if ([string]::IsNullOrWhiteSpace($HardeningKittyPath)) { return [ordered]@{} }
    $liste = [ordered]@{}
    foreach ($tipo in @('machine', 'user')) {
        $csv = Join-Path $HardeningKittyPath "lists\finding_list_0x6d69636b_$tipo.csv"
        if (-not (Test-Path -LiteralPath $csv -PathType Leaf)) {
            throw "Lista HardeningKitty mancante: $csv"
        }
        $liste[$tipo] = $csv
    }
    return $liste
}

function Test-FiOnSystemDrive {
    param([string]$Path)
    $pieno = [System.IO.Path]::GetFullPath($Path)
    return $pieno.StartsWith("$($env:SystemDrive)\", [System.StringComparison]::OrdinalIgnoreCase)
}

# ===========================================================================
# Scanner steps (call the scanner's own functions; src/ is only read)
# ===========================================================================

function Invoke-FiScan {
    <#
    .SYNOPSIS
        Full scan with the scanner's Runner; saves the report JSON and returns the raw results.
    #>
    param([Parameter(Mandatory = $true)][string]$ReportPath)

    $ambiente = Get-AmbienteSistema
    $risultati = Invoke-Controlli -Catalogo $script:Catalogo -Ambiente $ambiente -CartellaChecks $percorsoChecks
    $report = New-Report -Risultati $risultati -Ambiente $ambiente -Catalogo $script:Catalogo -VersioneTool "fault-injection-runner-$script:FiRunnerVersion"
    Export-ReportJson -Report $report -PercorsoFile $ReportPath
    return [PSCustomObject]@{ Ambiente = $ambiente; Risultati = @($risultati); Summary = $report.summary }
}

function Invoke-FiAutoFixAll {
    <#
    .SYNOPSIS
        Same selection and call as the "Auto-Fix Tutti" button: every failed control whose fix is
        AutoSafe, AutoReboot or Guided, with the latest scan results as Guided evidence.
    #>
    param(
        [Parameter(Mandatory = $true)]$Scan,
        [Parameter(Mandatory = $true)][string]$BackupDirectory,
        [Parameter(Mandatory = $true)][string]$OutputPath
    )

    $vista = @(ConvertTo-RisultatiVista -Risultati $Scan.Risultati -Catalogo $script:Catalogo -Lingua 'IT')
    $elementi = @(ConvertTo-AutoFixItems -ElementiVista $vista -Lingua 'IT' -EsitiFixPerId @{})
    $ids = @(Get-AutoFixableControlIds -AutoFixItems $elementi)

    $report = $null
    if ($ids.Count -gt 0) {
        $parametri = @{
            ControlIds      = $ids
            Catalogo        = $script:Catalogo
            Ambiente        = $Scan.Ambiente
            CartellaChecks  = $percorsoChecks
            ScanResults     = $Scan.Risultati
            BackupDirectory = $BackupDirectory
        }
        if (-not $NoRestorePoint) { $parametri['CreateRestorePoint'] = $true }
        $report = Invoke-SecurityRemediation @parametri
    }

    Save-FiJson -Path $OutputPath -Object ([ordered]@{
        requested_ids = $ids
        items         = @($elementi | ForEach-Object { [ordered]@{ control_id = $_.ControlId; fix_mode = $_.FixMode; can_auto_fix = $_.CanAutoFix; requires_reboot = $_.RequiresReboot } })
        report        = $report
    })
    return $report
}

function Invoke-FiHardeningKitty {
    <#
    .SYNOPSIS
        HardeningKitty audit with the machine and user lists, each in its own child process.
    #>
    param([Parameter(Mandatory = $true)][string]$Fase, [Parameter(Mandatory = $true)][string]$Cartella)

    $modulo = Get-FiHkModule
    $prodotti = [ordered]@{}
    foreach ($voce in (Get-FiHkLists).GetEnumerator()) {
        $report = Join-Path $Cartella "hk-$Fase-$($voce.Key).csv"
        $log = Join-Path $Cartella "hk-$Fase-$($voce.Key).log"
        $q = { param($s) "'" + ($s -replace "'", "''") + "'" }
        $comando = "Import-Module $(& $q $modulo) -Force; Invoke-HardeningKitty -Mode Audit -FileFindingList $(& $q $voce.Value) -Log -LogFile $(& $q $log) -Report -ReportFile $(& $q $report) -SkipLanguageWarning | Out-Null"
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $comando | Out-Null
        if (-not (Test-Path -LiteralPath $report -PathType Leaf)) {
            throw "HardeningKitty ($($voce.Key)) non ha prodotto il report $report (codice $LASTEXITCODE)"
        }
        $prodotti[$voce.Key] = $report
    }
    return $prodotti
}

# ===========================================================================
# Campaign state
# ===========================================================================

$guastiSelezionati = Resolve-FiFaultIds -Controls $Controls
$catalogoGuasti = Get-FiFaultCatalog
$sconosciuti = @($guastiSelezionati | Where-Object { -not $catalogoGuasti.Contains($_) })
if ($sconosciuti.Count -gt 0) {
    throw "ID di guasto sconosciuti: $($sconosciuti -join ', ')"
}
$parametriCampagna = [ordered]@{
    repetitions          = $Repetitions
    controls             = @($Controls)
    mode                 = $Mode
    faults               = @($guastiSelezionati)
    hardeningkitty_path  = $HardeningKittyPath
    vm_snapshot_name     = $VmSnapshotName
    restore_point        = (-not $NoRestorePoint)
}

$campagna = $null
if (Test-Path -LiteralPath $fileCampagna -PathType Leaf) {
    $campagna = ConvertTo-FiHashtable ([System.IO.File]::ReadAllText($fileCampagna, [System.Text.Encoding]::UTF8) | ConvertFrom-Json)
    foreach ($chiave in @('repetitions', 'mode', 'faults', 'hardeningkitty_path')) {
        $prima = ConvertTo-FiComparable $campagna['parameters'][$chiave]
        $ora = ConvertTo-FiComparable $parametriCampagna[$chiave]
        if ($prima -ne $ora) {
            throw "La campagna in '$OutputDirectory' e stata creata con $chiave=$prima, ora ricevuto $ora. Usa gli stessi parametri o un'altra -OutputDirectory."
        }
    }
}

$campagnaNuova = ($null -eq $campagna)
if ($campagnaNuova) {
    $campagna = [ordered]@{
        schema      = 'fi-campaign/1'
        campaign_id = (Get-Date -Format 'yyyyMMdd-HHmmss')
        created_at  = (Get-Date).ToString('o')
        runner      = $script:FiRunnerVersion
        parameters  = $parametriCampagna
        reference_clean_snapshot = $null
        repetitions = [ordered]@{}
    }
    for ($i = 1; $i -le $Repetitions; $i++) {
        $campagna['repetitions'][(Get-FiRepKey $i)] = [ordered]@{ status = 'pending'; started_at = $null; finished_at = $null; steps = [ordered]@{} }
    }
}

$prossima = $null
foreach ($k in $campagna['repetitions'].Keys) {
    if ($campagna['repetitions'][$k]['status'] -ne 'done') { $prossima = $k; break }
}

# ===========================================================================
# Plan only (read-only)
# ===========================================================================

$passi = $script:FiCampaignSteps

if ($PlanOnly) {
    Write-Host "Campagna: $(if ($campagnaNuova) { '(nuova)' } else { $campagna['campaign_id'] })  ->  $OutputDirectory"
    Write-Host "Guasti selezionati: $($guastiSelezionati.Count) (Mode $Mode); Defender con Tamper Protection off: $(@($guastiSelezionati | Where-Object { $catalogoGuasti[$_].RequiresTamperOff }).Count)"
    Write-Host "HardeningKitty: $(if ([string]::IsNullOrWhiteSpace($HardeningKittyPath)) { 'non indicato, audit saltati' } else { "$(Get-FiHkModule) + liste machine/user" })"
    Write-Host "Punto di ripristino prima dell'autofix: $(-not $NoRestorePoint)"
    if (Test-FiOnSystemDrive -Path $OutputDirectory) {
        Write-Warning "OutputDirectory e sul disco di sistema: verrebbe persa con il ripristino dello snapshot (serve -AllowLocalOutput)."
    }
    Write-Host "Passi per ripetizione: $($passi -join ' -> ')"
    foreach ($k in $campagna['repetitions'].Keys) {
        Write-Host ("  ripetizione {0}: {1}" -f $k, $campagna['repetitions'][$k]['status'])
    }
    Write-Host $(if ($null -ne $prossima) { "Prossima ripetizione: $prossima" } else { 'Campagna completata.' })
    return
}

# ===========================================================================
# Guard and preconditions (nothing changed yet)
# ===========================================================================

$guardia = Test-FiSafetyGuard
if (-not $guardia.Passed) {
    Write-Host 'CAMPAGNA RIFIUTATA:' -ForegroundColor Red
    $guardia.Reasons | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    throw 'Guardia di sicurezza non superata: nessuna modifica effettuata.'
}
if (-not $PSBoundParameters.ContainsKey('Confirm')) {
    throw 'Serve -Confirm esplicito: -Confirm (conferma per ripetizione) oppure -Confirm:$false. Nessuna modifica effettuata.'
}
if ((Test-FiOnSystemDrive -Path $OutputDirectory) -and -not $AllowLocalOutput) {
    throw "OutputDirectory '$OutputDirectory' e sul disco di sistema della VM: il ripristino dello snapshot cancellerebbe i risultati. Usa una cartella condivisa con l'host o -AllowLocalOutput."
}
if ($null -eq $prossima) {
    Write-Host "Campagna $($campagna['campaign_id']) gia completata: lancia Analyze-Campaign.ps1."
    return
}
[void](Get-FiHkLists)
if (-not [string]::IsNullOrWhiteSpace($HardeningKittyPath)) { [void](Get-FiHkModule) }

$ripetizione = $campagna['repetitions'][$prossima]
$cartellaRep = Join-Path $OutputDirectory "rep-$prossima"

if ($ripetizione['status'] -in @('running', 'failed', 'blocked_not_clean')) {
    # A previous attempt stopped half-way: archive it and start the repetition again.
    # The C:\fi-test check and the clean-check below refuse to go on if the VM was not restored.
    $statoPrecedente = $ripetizione['status']
    $archivio = $null
    if (Test-Path -LiteralPath $cartellaRep) {
        $archivio = "rep-$prossima.$statoPrecedente-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
        Rename-Item -LiteralPath $cartellaRep -NewName $archivio
    }
    $riferimento = [string]$campagna['reference_clean_snapshot']
    if ($riferimento -and $riferimento.StartsWith("$cartellaRep\", [System.StringComparison]::OrdinalIgnoreCase)) {
        $campagna['reference_clean_snapshot'] = $null
    }
    $campagna['repetitions'][$prossima] = [ordered]@{ status = 'pending'; started_at = $null; finished_at = $null; steps = [ordered]@{}; previous_attempt = $statoPrecedente; previous_folder = $archivio }
    $ripetizione = $campagna['repetitions'][$prossima]
    Save-FiJson -Object $campagna -Path $fileCampagna
    Write-Host "La ripetizione $prossima era rimasta '$statoPrecedente': tentativo archiviato in $archivio, riparte da capo." -ForegroundColor Yellow
}

$guastiDefender = @($guastiSelezionati | Where-Object { $catalogoGuasti[$_].RequiresTamperOff })
if ($guastiDefender.Count -gt 0) {
    $statoMp = $null
    try { $statoMp = Get-MpComputerStatus } catch { }
    if ($null -ne $statoMp -and [bool]$statoMp.IsTamperProtected) {
        throw "Tamper Protection attiva e $($guastiDefender.Count) guasti Defender selezionati: disattivala a mano (Sicurezza di Windows > Protezione da virus e minacce > Gestisci impostazioni) prima di prendere lo snapshot della VM, poi rilancia. Nessuna modifica effettuata."
    }
}

if (Test-Path -LiteralPath $script:FiTestRoot) {
    throw "Trovata la cartella ${script:FiTestRoot}: la VM contiene tracce di un'iniezione precedente. Ripristina lo snapshot '$VmSnapshotName' e rilancia. Nessuna modifica effettuata."
}

if (-not $PSCmdlet.ShouldProcess("ripetizione $prossima di $Repetitions", 'Iniezione, autofix e rollback sulla VM')) {
    return
}

# Scanner functions, loaded at script scope exactly as the UI loads them (src/ is only read)
. (Join-Path $percorsoCore 'Environment.ps1')
. (Join-Path $percorsoCore 'Catalog.ps1')
. (Join-Path $percorsoCore 'Runner.ps1')
. (Join-Path $percorsoCore 'Report.ps1')
foreach ($moduloCheck in @('Registry', 'Firewall', 'Accounts', 'Defender', 'FileSecurity', 'Network', 'SystemSecurity')) {
    . (Join-Path $percorsoChecks "$moduloCheck.ps1")
}
. (Join-Path $percorsoRem 'BackupManager.ps1')
. (Join-Path $percorsoRem 'RemediationCatalog.ps1')
. (Join-Path $percorsoRem 'FixRunner.ps1')
. (Join-Path $percorsoSrc 'ui\ViewModel.ps1')

# ===========================================================================
# Repetition
# ===========================================================================

[void][System.IO.Directory]::CreateDirectory($cartellaRep)
$ripetizione['status'] = 'running'
$ripetizione['started_at'] = (Get-Date).ToString('o')
$ripetizione['machine'] = [ordered]@{ computer_name = $env:COMPUTERNAME; manufacturer = $guardia.Manufacturer; model = $guardia.Model }
Save-FiJson -Object $campagna -Path $fileCampagna

$passo = {
    # Runs one step, records its outcome in campaign.json and rethrows when the step is critical
    param([string]$Nome, [scriptblock]$Azione, [bool]$Critico = $true)
    Write-Host ("[{0}] rep {1} - {2}" -f (Get-Date -Format 'HH:mm:ss'), $prossima, $Nome) -ForegroundColor Cyan
    $registro = [ordered]@{ status = 'running'; started_at = (Get-Date).ToString('o'); finished_at = $null; result = $null; error = $null }
    $ripetizione['steps'][$Nome] = $registro
    Save-FiJson -Object $campagna -Path $fileCampagna
    try {
        $registro['result'] = & $Azione
        $registro['status'] = 'done'
    }
    catch {
        $registro['status'] = 'failed'
        $registro['error'] = $_.Exception.Message
        Write-Host "  ERRORE: $($_.Exception.Message)" -ForegroundColor Red
        if ($Critico) { throw }
    }
    finally {
        $registro['finished_at'] = (Get-Date).ToString('o')
        Save-FiJson -Object $campagna -Path $fileCampagna
    }
}

$snapshot = {
    param([string]$Etichetta)
    $out = & $scriptSnapshot -Label $Etichetta -OutputPath (Join-Path $cartellaRep "snapshot-$Etichetta.json") -CampaignId $campagna['campaign_id'] -Repetition ([int]$prossima)
    return [ordered]@{ file = $out.Path; targets = $out.Targets; errors = $out.Errors }
}

$scansione = {
    param([string]$Etichetta)
    $scan = Invoke-FiScan -ReportPath (Join-Path $cartellaRep "scan-$Etichetta.json")
    $script:UltimaScansione = $scan
    return [ordered]@{ file = "scan-$Etichetta.json"; summary = $scan.Summary }
}

$trascrizione = $false
try {
    try {
        Start-Transcript -LiteralPath (Join-Path $cartellaRep 'transcript.txt') | Out-Null
        $trascrizione = $true
    }
    catch { }

    $script:Catalogo = Import-Catalogo -PercorsoCatalogo (Join-Path $script:FiRepoRoot 'catalog\home_profile.json')

    & $passo 'snapshot-clean' { & $snapshot 'clean' }

    & $passo 'clean-check' {
        $file = Join-Path $cartellaRep 'snapshot-clean.json'
        if ($null -eq $campagna['reference_clean_snapshot']) {
            $campagna['reference_clean_snapshot'] = $file
            return [ordered]@{ reference = $file; differences = 0; note = 'prima ripetizione: diventa il riferimento' }
        }
        if ($SkipCleanCheck) {
            return [ordered]@{ reference = $campagna['reference_clean_snapshot']; differences = $null; note = 'saltato (-SkipCleanCheck)' }
        }
        $diff = @(Compare-FiStateSnapshot -Reference (Read-FiStateSnapshot $campagna['reference_clean_snapshot']) -Difference (Read-FiStateSnapshot $file) -Faults $guastiSelezionati)
        if ($diff.Count -gt 0) {
            Save-FiJson -Path (Join-Path $cartellaRep 'clean-check-diff.json') -Object $diff
            $ripetizione['status'] = 'blocked_not_clean'
            throw "La VM non e nello stato pulito di riferimento: $($diff.Count) differenze (prime: $((@($diff | Select-Object -First 5 | ForEach-Object { $_.Target })) -join '; ')). Ripristina lo snapshot '$VmSnapshotName' e rilancia."
        }
        return [ordered]@{ reference = $campagna['reference_clean_snapshot']; differences = 0 }
    }

    # Baseline status of every control: needed to tell measurable injections and false positives apart
    & $passo 'scan-clean' { & $scansione 'clean' }

    if (-not [string]::IsNullOrWhiteSpace($HardeningKittyPath)) {
        & $passo 'hk-before' { Invoke-FiHardeningKitty -Fase 'before' -Cartella $cartellaRep } $false
    }

    & $passo 'inject' {
        $gtPath = Join-Path $cartellaRep 'ground_truth.json'
        $esiti = @(& $scriptIniezione -Controls $guastiSelezionati -Mode $Mode -GroundTruthPath $gtPath -Confirm:$false)
        $perStato = [ordered]@{}
        foreach ($e in $esiti) { $perStato[[string]$e.Stato] = 1 + [int]$perStato[[string]$e.Stato] }
        return [ordered]@{ ground_truth = $gtPath; by_state = $perStato }
    }

    & $passo 'snapshot-injected' { & $snapshot 'injected' }
    & $passo 'scan-injected' { & $scansione 'injected' }

    & $passo 'autofix' {
        $rep = Invoke-FiAutoFixAll -Scan $script:UltimaScansione -BackupDirectory (Join-Path $cartellaRep 'backups') -OutputPath (Join-Path $cartellaRep 'autofix.json')
        $script:UltimoFix = $rep
        if ($null -eq $rep) { return [ordered]@{ requested = 0; note = 'nessun controllo fallito con fix automatico' } }
        return [ordered]@{
            requested      = $rep.TotalRequested
            fixed          = $rep.FixedCount
            pending_reboot = $rep.PendingRebootCount
            blocked        = $rep.BlockedCount
            failed         = $rep.FailedCount
            skipped        = $rep.SkippedCount
            backup         = $rep.BackupPath
            restore_point  = $rep.RestorePointMessage
        }
    }

    & $passo 'scan-fixed' { & $scansione 'fixed' }
    & $passo 'snapshot-fixed' { & $snapshot 'fixed' }
    if (-not [string]::IsNullOrWhiteSpace($HardeningKittyPath)) {
        & $passo 'hk-after' { Invoke-FiHardeningKitty -Fase 'after' -Cartella $cartellaRep } $false
    }

    & $passo 'rollback' {
        $backup = if ($null -ne $script:UltimoFix) { [string]$script:UltimoFix.BackupPath } else { '' }
        if ([string]::IsNullOrWhiteSpace($backup)) {
            return [ordered]@{ note = 'nessun backup da ripristinare' }
        }
        $esito = Restore-RemediationBackup -BackupPath $backup
        Save-FiJson -Path (Join-Path $cartellaRep 'rollback.json') -Object $esito
        return [ordered]@{ backup = $backup; entries = $esito.TotalEntries; restored = $esito.RestoredCount; failed = $esito.FailedCount }
    }

    & $passo 'snapshot-rolledback' { & $snapshot 'rolledback' }
    & $passo 'scan-rolledback' { & $scansione 'rolledback' }

    $ripetizione['status'] = 'done'
}
catch {
    if ($ripetizione['status'] -eq 'running') { $ripetizione['status'] = 'failed' }
    $ripetizione['error'] = $_.Exception.Message
    Write-Host "Ripetizione $prossima interrotta: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    $ripetizione['finished_at'] = (Get-Date).ToString('o')
    Save-FiJson -Object $campagna -Path $fileCampagna
    if ($trascrizione) { try { Stop-Transcript | Out-Null } catch { } }
}

# ===========================================================================
# Stop and wait for the VM restore
# ===========================================================================

$restanti = @($campagna['repetitions'].Keys | Where-Object { $campagna['repetitions'][$_]['status'] -ne 'done' })
Write-Host ''
Write-Host ('=' * 78)
Write-Host "Ripetizione ${prossima}: $($ripetizione['status'])   (risultati in $cartellaRep)"
if ($ripetizione['status'] -in @('failed', 'blocked_not_clean')) {
    Write-Host "La ripetizione $prossima verra rifatta da capo al prossimo lancio (il tentativo viene archiviato)." -ForegroundColor Yellow
}
if ($restanti.Count -gt 0) {
    Write-Host "STOP: ripristina ora lo snapshot '$VmSnapshotName' della VM dall'host." -ForegroundColor Yellow
    Write-Host "Dopo il riavvio della VM rilancia lo stesso comando: riprende da qui ($($restanti.Count) ripetizioni da completare)." -ForegroundColor Yellow
}
else {
    Write-Host "Campagna $($campagna['campaign_id']) completata: $Repetitions ripetizioni. Prossimo passo: Analyze-Campaign.ps1." -ForegroundColor Green
}
Write-Host ('=' * 78)
