<#
.SYNOPSIS
    One-command launcher: downloads only this (injection) repository and opens the injection window.

.DESCRIPTION
    Meant to be run in an elevated PowerShell inside the test VM:

        $c=(irm https://api.github.com/repos/elvys9/test/commits/main).sha; & ([scriptblock]::Create((irm "https://raw.githubusercontent.com/elvys9/test/$c/Start-FaultCampaign.ps1"))) -Commit $c

    Default (injection only): disables the Windows controls in the VM; you then use YOUR OWN scanner,
    separately, to detect and fix them. The scanner is NOT downloaded in this mode.
    1. refuses to go on (before downloading anything) unless this is a VM and the session is elevated;
       if C:\FAULT_INJECTION_OK.txt is missing, it asks to type the computer name and creates it only
       on an exact match (Inject-Faults.ps1 still requires the file)
    2. downloads this repository at the given commit (never a branch) into C:\fi-campaign-src
    3. unblocks the files, allows scripts for this PowerShell process only, prints the versions
    4. opens Inject-UI.ps1 (the injection window)

    With -FullCampaign it instead runs the automated campaign (inject -> scan -> Auto-Fix -> rollback,
    with HardeningKitty): only then it also downloads the scanner (-ScannerCommit) and HardeningKitty,
    and opens Start-CampaignUI.ps1 (or Run-Campaign.ps1 with -NoUi).

    The code is extracted under C:\fi-campaign-src on the VM disk: the snapshot restore removes it and
    the same command downloads the same version again. The injector guard stays the only way in: this
    launcher changes nothing in Windows beyond the consent file.

.PARAMETER Commit
    Commit of the campaign repository to run (hex hash, 7-40 characters). Branch names are refused.

.PARAMETER Repo
    Campaign repository: 'owner/name' or its GitHub URL.

.PARAMETER ScannerRepo
    Scanner repository, used only when -Repo does not contain src/.

.PARAMETER ScannerCommit
    Scanner commit used in that case (default: the scanner version the campaign was written against).

.PARAMETER OutputDirectory
    Campaign results folder, shared with the host. Can also be typed in the window.

.PARAMETER VmSnapshotName
    Name of the VM snapshot to restore between repetitions.

.PARAMETER Repetitions
    Number of repetitions.

.PARAMETER HardeningKittyCommit
    HardeningKitty commit to download (default: the finding lists used in docs/campagna_fault_injection.md).

.PARAMETER FullCampaign
    Run the automated campaign (also downloads the scanner and HardeningKitty) instead of the
    injection-only window.

.PARAMETER NoHardeningKitty
    With -FullCampaign: do not download HardeningKitty (the audits are skipped).

.PARAMETER NoUi
    Run Run-Campaign.ps1 in this console instead of opening the window (requires -Confirm or -Confirm:$false).

.PARAMETER PrepareOnly
    Download and assemble only, then move into the campaign folder (to run Inject-Faults.ps1 by hand).

.PARAMETER WorkDirectory
    Where the downloaded code is extracted.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F]{7,40}$')]
    [string]$Commit,

    [string]$Repo = 'elvys9/test',

    [string]$ScannerRepo = 'elvys9/Powershell-Vulnerability-Scanner',

    [ValidatePattern('^[0-9a-fA-F]{7,40}$')]
    [string]$ScannerCommit = 'd32eeda044c9203273a4763783cb4e13b94b8e30',

    [string]$OutputDirectory = '',

    [string]$VmSnapshotName = 'hardened',

    [ValidateRange(1, 20)]
    [int]$Repetitions = 3,

    [ValidatePattern('^[0-9a-fA-F]{7,40}$')]
    [string]$HardeningKittyCommit = 'a7851b07cff5ca567e77d169575cf7c46bdea8ea',

    [switch]$NoHardeningKitty,

    [switch]$FullCampaign,

    [switch]$NoUi,

    [switch]$PrepareOnly,

    [string]$WorkDirectory = 'C:\fi-campaign-src'
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function ConvertTo-FiRepoName {
    # Accepts owner/name, https://github.com/owner/name and https://github.com/owner/name.git
    param([string]$Valore)
    $v = $Valore.Trim() -replace '^https?://github\.com/', '' -replace '\.git$', '' -replace '/$', ''
    if ($v -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
        throw "Repository non valido: '$Valore' (atteso owner/nome o https://github.com/owner/nome)"
    }
    return $v
}

function Get-FiGithubArchive {
    <#
    .SYNOPSIS
        Downloads and extracts github.com/<repo> at <ref>; returns the extracted root folder.
    #>
    param([string]$RepoName, [string]$Ref)

    $nomeLocale = ($RepoName -replace '/', '_') + "-$Ref"
    $zip = Join-Path $WorkDirectory "$nomeLocale.zip"
    $cartella = Join-Path $WorkDirectory $nomeLocale
    if (-not (Test-Path -LiteralPath $cartella)) {
        if (-not (Test-Path -LiteralPath $zip)) {
            Write-Host "  scarico $RepoName @ $Ref"
            Invoke-WebRequest -Uri "https://github.com/$RepoName/archive/$Ref.zip" -OutFile $zip -UseBasicParsing
        }
        Expand-Archive -LiteralPath $zip -DestinationPath $cartella -Force
    }
    $radici = @(Get-ChildItem -LiteralPath $cartella -Directory)
    if ($radici.Count -ne 1) {
        throw "Archivio inatteso per $RepoName @ $Ref (cartelle in ${cartella}: $($radici.Count))"
    }
    return $radici[0].FullName
}

Write-Host 'Fault injection - avvio campagna' -ForegroundColor Cyan

# --- 1. Same checks as the campaign guard, before downloading anything ------
$motivi = @()
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
if (("$($cs.Manufacturer) $($cs.Model)") -notmatch '(?i)KVM|QEMU|Virtual') {
    $motivi += "questo host non risulta una VM (Manufacturer='$($cs.Manufacturer)', Model='$($cs.Model)')"
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $motivi += 'serve PowerShell aperto come amministratore'
}
if ($motivi.Count -gt 0) {
    Write-Host 'AVVIO RIFIUTATO, non e stato scaricato ne modificato nulla:' -ForegroundColor Red
    $motivi | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    return
}

# Consent file: instead of preparing it by hand, confirm by typing the computer name (deliberate step)
$fileConsenso = 'C:\FAULT_INJECTION_OK.txt'
if (-not (Test-Path -LiteralPath $fileConsenso -PathType Leaf)) {
    Write-Host ''
    Write-Host "Manca il file di consenso $fileConsenso." -ForegroundColor Yellow
    Write-Host "Questa macchina ($env:COMPUTERNAME, $($cs.Manufacturer) $($cs.Model)) verra resa insicura di proposito" -ForegroundColor Yellow
    Write-Host 'e andra riportata allo stato iniziale ripristinando lo snapshot della VM.' -ForegroundColor Yellow
    $risposta = Read-Host "Per confermare che e una VM di test scrivi il nome del computer ($env:COMPUTERNAME)"
    if ([string]$risposta.Trim() -ne $env:COMPUTERNAME) {
        Write-Host 'AVVIO RIFIUTATO: nome non confermato, non e stato scaricato ne modificato nulla.' -ForegroundColor Red
        return
    }
    $nota = "Consenso fault injection confermato il $((Get-Date).ToString('o')) da $([Security.Principal.WindowsIdentity]::GetCurrent().Name) su $env:COMPUTERNAME ($($cs.Manufacturer) $($cs.Model))"
    [System.IO.File]::WriteAllText($fileConsenso, $nota)
    Write-Host "File di consenso creato: $fileConsenso" -ForegroundColor Green
}

# --- 2-4. Pinned downloads ---------------------------------------------------
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
[void][System.IO.Directory]::CreateDirectory($WorkDirectory)
$repoCampagna = ConvertTo-FiRepoName $Repo

Write-Host 'Scarico il codice (versione fissata):'
$radiceCampagna = Get-FiGithubArchive -RepoName $repoCampagna -Ref $Commit
$runCampaign = Get-ChildItem -LiteralPath $radiceCampagna -Recurse -Filter 'Run-Campaign.ps1' -File | Select-Object -First 1
if ($null -eq $runCampaign) {
    throw "Run-Campaign.ps1 non trovato in $repoCampagna @ $Commit"
}
$cartellaCampagna = $runCampaign.DirectoryName

# The injector is standalone: by default only this repository is downloaded. The scanner and
# HardeningKitty are fetched ONLY for the full automated campaign (-FullCampaign), which runs the
# scanner itself. In the default injection flow you use your own scanner, separately.
$versioneScanner = 'non scaricato (iniezione senza scanner)'
$percorsoHk = ''
if ($FullCampaign) {
    $radiceScanner = [System.IO.Path]::GetFullPath((Join-Path $cartellaCampagna '..\..'))
    $versioneScanner = "incluso in $repoCampagna"
    if (-not (Test-Path -LiteralPath (Join-Path $radiceScanner 'src\core\Runner.ps1'))) {
        # Campaign-only repository: put it inside the scanner tree, where the full campaign expects it
        $radiceScanner = Get-FiGithubArchive -RepoName (ConvertTo-FiRepoName $ScannerRepo) -Ref $ScannerCommit
        $destinazione = Join-Path $radiceScanner 'experiments\fault-injection'
        [void][System.IO.Directory]::CreateDirectory($destinazione)
        Copy-Item -Path (Join-Path $cartellaCampagna '*') -Destination $destinazione -Recurse -Force
        $cartellaCampagna = $destinazione
        $versioneScanner = "$ScannerRepo @ $ScannerCommit"
    }
    if (-not $NoHardeningKitty) {
        $percorsoHk = Get-FiGithubArchive -RepoName 'scipag/HardeningKitty' -Ref $HardeningKittyCommit
        if (-not (Test-Path -LiteralPath (Join-Path $percorsoHk 'HardeningKitty.psm1'))) {
            throw "HardeningKitty.psm1 non trovato in $percorsoHk"
        }
    }
}

# --- 5. Unblock and allow scripts for this process only ------------------------
Get-ChildItem -LiteralPath $WorkDirectory -Recurse -File | Unblock-File
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

$versioneHk = if ($percorsoHk) { "scipag/HardeningKitty @ $HardeningKittyCommit" } else { 'non usato' }
Write-Host 'Versioni in uso:' -ForegroundColor Cyan
Write-Host "  campagna       $repoCampagna @ $Commit"
Write-Host "  scanner        $versioneScanner"
Write-Host "  HardeningKitty $versioneHk"
Write-Host "  cartella       $cartellaCampagna"

# Launch log next to the results: documents the versions and warns when they change mid-campaign
if ($OutputDirectory) {
    try {
        [void][System.IO.Directory]::CreateDirectory($OutputDirectory)
        $registro = Join-Path $OutputDirectory 'launches.log'
        $riga = "{0}`tcampagna={1}@{2}`tscanner={3}`thardeningkitty={4}" -f (Get-Date).ToString('o'), $repoCampagna, $Commit, $versioneScanner, $versioneHk
        if (Test-Path -LiteralPath $registro -PathType Leaf) {
            $ultima = @(Get-Content -LiteralPath $registro | Where-Object { $_ })[-1]
            if ($ultima -and ($ultima -split "`t", 2)[1] -ne ($riga -split "`t", 2)[1]) {
                Write-Warning "Versioni diverse dal lancio precedente in questa campagna. Prima: $(($ultima -split "`t", 2)[1])"
                Write-Warning 'Per risultati confrontabili usa lo stesso -Commit in tutte le ripetizioni.'
            }
        }
        Add-Content -LiteralPath $registro -Value $riga -Encoding UTF8
    }
    catch {
        Write-Warning "Impossibile scrivere launches.log in '$OutputDirectory': $($_.Exception.Message)"
    }
}

# --- 6. Prepare only / default injection window / full automated campaign ------------
if ($PrepareOnly) {
    Set-Location -LiteralPath $cartellaCampagna
    Write-Host ''
    Write-Host 'Pronto. Sei nella cartella, ora puoi usare gli script, ad esempio:' -ForegroundColor Green
    Write-Host '  .\Inject-Faults.ps1 -List'
    Write-Host '  .\Inject-Faults.ps1 -Controls HOME-NET-003 -Mode Single -Confirm'
    return
}

if (-not $FullCampaign) {
    # Default: injection only. No scanner here; use your own scanner separately.
    $gt = if ($OutputDirectory) { Join-Path $OutputDirectory 'ground_truth.json' } else { Join-Path $cartellaCampagna 'ground_truth.json' }
    & (Join-Path $cartellaCampagna 'Inject-UI.ps1') -GroundTruthPath $gt
    return
}

# --- Full automated campaign (scanner + HardeningKitty already downloaded) ------------
if ($NoUi) {
    if (-not $PSBoundParameters.ContainsKey('Confirm')) {
        throw 'Con -NoUi serve -Confirm (conferma) oppure -Confirm:$false, come per Run-Campaign.ps1.'
    }
    if (-not $OutputDirectory) {
        throw 'Con -NoUi serve -OutputDirectory.'
    }
    $parametri = @{
        OutputDirectory = $OutputDirectory
        VmSnapshotName  = $VmSnapshotName
        Repetitions     = $Repetitions
        Confirm         = [bool]$PSBoundParameters['Confirm']
    }
    if ($percorsoHk) { $parametri['HardeningKittyPath'] = $percorsoHk }
    & (Join-Path $cartellaCampagna 'Run-Campaign.ps1') @parametri
    return
}

$parametriUi = @{
    VmSnapshotName     = $VmSnapshotName
    Repetitions        = $Repetitions
    HardeningKittyPath = $percorsoHk
}
if ($OutputDirectory) { $parametriUi['OutputDirectory'] = $OutputDirectory }
& (Join-Path $cartellaCampagna 'Start-CampaignUI.ps1') @parametriUi
