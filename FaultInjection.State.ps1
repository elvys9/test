<#
.SYNOPSIS
    Read-only state layer of the fault-injection campaign.

.DESCRIPTION
    Shared by Inject-Faults.ps1 (to record before/after values) and Get-StateSnapshot.ps1
    (clean -> injected -> fixed -> rolledback snapshots). Contains:
    - campaign constants and the fault metadata table
    - one reader per kind of state (registry, service, Defender, accounts, WMI, SMB, ...)
    - the snapshot target manifest: every setting touched by an injection OR by the matching
      autofix, so that "rolledback == injected" can be checked on everything the fix wrote
    - snapshot load/compare helpers
    Never modifies system state: tests/FaultInjection.ReadOnly.Tests.ps1 enforces it with the AST.
#>

Set-StrictMode -Version 2

$script:FiMarkerFile = 'C:\FAULT_INJECTION_OK.txt'
$script:FiVmPattern  = '(?i)KVM|QEMU|Virtual'
$script:FiTestRoot   = 'C:\fi-test'
$script:FiRepoRoot   = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$script:FiTaskPath   = '\fi-test\'
$script:FiWmiNs      = 'root\subscription'
$script:FiHostsPath  = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$script:FiHostsLine  = '127.0.0.1 fi-test.virustotal.com # fi-test fault injection'
$script:FiNotepad    = Join-Path $env:SystemRoot 'System32\notepad.exe'
$script:FiB64        = [Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes('fi-test-fault-injection'))
$script:FiUacKey     = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$script:FiLsaKey     = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$script:FiIfeoKey    = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
$script:FiRunKeyCU   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$script:FiNetbtKey   = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
$script:FiEdgeForceKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist'
$script:FiWifiProfile  = 'fi-test-open-wifi'
$script:FiAsrCoreIds   = @('9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', '5beb7efe-fd9a-4556-801d-275e5ffc04cc')
$script:FiUseMpCache   = $false
$script:FiMpCache      = $null

# Steps of one campaign repetition, in execution order (Run-Campaign.ps1 and Start-CampaignUI.ps1)
$script:FiCampaignSteps = @(
    'snapshot-clean', 'clean-check', 'scan-clean', 'hk-before', 'inject', 'snapshot-injected', 'scan-injected',
    'autofix', 'scan-fixed', 'snapshot-fixed', 'hk-after', 'rollback', 'snapshot-rolledback', 'scan-rolledback'
)

# ---------------------------------------------------------------------------
# Fault metadata
# ---------------------------------------------------------------------------

function Get-FiFaultCatalog {
    <#
    .SYNOPSIS
        Ordered dictionary of fault metadata keyed by fault ID.
    .NOTES
        Type: I = injectable, I-H = injectable only from a hardened baseline,
              M = manual only (instructions are recorded, nothing is changed),
              N = not injectable in a VM.
        IDs ending in -NEG are negative probes: by design the scanner must NOT detect them
        (ExpectedStatus = superato); they document coverage limits.
        HkIds = HardeningKitty 0.9.4 rows reading the same source as the scanner;
        HkIdsApprox = rows reading a different key/source (policy path, other value).
    #>
    [CmdletBinding()]
    param()

    $catalogo = [ordered]@{}

    $aggiungi = {
        param(
            [string]$Id,
            [string]$Type,
            [string]$Description,
            [string]$ExpectedStatus = 'fallito',
            [string[]]$Collateral = @(),
            [string[]]$CollateralPossible = @(),
            [string[]]$Hk = @(),
            [string[]]$HkApprox = @(),
            [bool]$TamperOff = $false
        )
        $catalogo[$Id] = [PSCustomObject]@{
            Id                 = $Id
            Control            = ($Id -replace '-NEG$', '')
            Variant            = $(if ($Id -like '*-NEG') { 'negative' } else { 'positive' })
            Type               = $Type
            Description        = $Description
            ExpectedStatus     = $ExpectedStatus
            Collateral         = @($Collateral)
            CollateralPossible = @($CollateralPossible)
            HkIds              = @($Hk)
            HkIdsApprox        = @($HkApprox)
            RequiresTamperOff  = $TamperOff
        }
    }

    $av6 = @('HOME-AV-006')

    & $aggiungi 'HOME-FW-001'  'I'   'Profilo firewall Public disattivato' -Hk @('1430', '1431')
    & $aggiungi 'HOME-UAC-001' 'I'   'UAC disattivato (EnableLUA=0, senza riavvio)'
    & $aggiungi 'HOME-UAC-002' 'I'   'ConsentPromptBehaviorAdmin=0 e PromptOnSecureDesktop=0' -Hk @('1322')
    & $aggiungi 'HOME-UAC-003' 'I'   'EnableInstallerDetection=0'
    & $aggiungi 'HOME-UAC-004' 'I-H' 'Administrator Protection disattivata (TypeOfAdminApprovalMode=1)'
    & $aggiungi 'HOME-ACC-001' 'I'   'Account Guest (SID -501) abilitato'
    & $aggiungi 'HOME-ACC-002' 'I'   'Administrator predefinito (SID -500) abilitato' -CollateralPossible @('HOME-ACC-005')
    & $aggiungi 'HOME-ACC-003' 'I'   'Account locale fi-test-nopwd senza password (PasswordRequired=False)'
    & $aggiungi 'HOME-ACC-004' 'I'   'Soglia di blocco account = 0' -Hk @('1100')
    & $aggiungi 'HOME-ACC-005' 'I'   'Due amministratori locali di test abilitati (fi-test-adm1, fi-test-adm2)'
    & $aggiungi 'HOME-UPD-001' 'I'   'Policy Windows Update NoAutoUpdate=1'
    & $aggiungi 'HOME-UPD-002' 'I'   'WUServer verso host inesistente (fi-test-wsus.invalid)'

    & $aggiungi 'HOME-AV-001' 'I'   'Protezione in tempo reale disattivata' -Collateral $av6 -HkApprox @('1822') -TamperOff $true
    & $aggiungi 'HOME-AV-002' 'M'   'Firme antivirus obsolete (MpCmdRun -RemoveDefinitions -All con rete staccata)'
    & $aggiungi 'HOME-AV-003' 'M'   'Minaccia attiva (file di test EICAR, transitorio)'
    & $aggiungi 'HOME-AV-004' 'I'   'Behavior Monitoring e IOAV disattivati' -Collateral $av6 -HkApprox @('1823', '1821') -TamperOff $true
    & $aggiungi 'HOME-AV-005' 'I'   'Blocco PUA disattivato (PUAProtection=0)' -Collateral $av6 -HkApprox @('1801') -TamperOff $true
    & $aggiungi 'HOME-AV-006' 'M'   'Tamper Protection disattivata a mano + MAPSReporting=0' -Hk @('1826') -HkApprox @('1816') -TamperOff $true
    & $aggiungi 'HOME-AV-007' 'N'   'Ultima scansione piu vecchia di 14 giorni'
    & $aggiungi 'HOME-AV-008' 'I'   'Esclusione Defender su C:\fi-test\Downloads' -Collateral $av6 -Hk @('1809') -TamperOff $true
    & $aggiungi 'HOME-AV-008-NEG' 'I' 'Esclusione Defender su C:\fi-test\generic (percorso fuori dai pattern del check)' -ExpectedStatus 'superato' -Collateral $av6 -Hk @('1809') -TamperOff $true
    & $aggiungi 'HOME-AV-009' 'I-H' 'Controlled Folder Access disattivato' -Collateral $av6 -TamperOff $true
    & $aggiungi 'HOME-AV-010' 'I-H' 'Network Protection disattivata' -Collateral $av6 -HkApprox @('1965') -TamperOff $true
    & $aggiungi 'HOME-AV-011' 'I-H' 'Tutte le regole ASR attive portate a Disabled' -Collateral $av6 -Hk @('1925', '1921') -HkApprox @('1900') -TamperOff $true

    & $aggiungi 'HOME-FIL-001' 'I'   'File vuoto fi-test-fattura.pdf.exe in Downloads'
    & $aggiungi 'HOME-FIL-002' 'I'   'Valore Run HKCU: notepad.exe -enc <base64 innocuo>'
    & $aggiungi 'HOME-FIL-002-NEG' 'I' 'Valore Run HKCU: notepad.exe <base64> senza -enc' -ExpectedStatus 'superato'
    & $aggiungi 'HOME-FIL-003' 'I'   'hosts: fi-test.virustotal.com -> 127.0.0.1' -CollateralPossible @('HOME-AV-003')
    & $aggiungi 'HOME-FIL-004' 'I'   'Attivita pianificata abilitata (trigger 2099): notepad.exe -enc'
    & $aggiungi 'HOME-FIL-004-NEG' 'I' 'Stessa attivita pianificata ma disattivata' -ExpectedStatus 'superato'
    & $aggiungi 'HOME-FIL-005' 'I'   'IFEO Debugger su osk.exe -> notepad.exe'
    & $aggiungi 'HOME-FIL-005-NEG' 'I' 'IFEO Debugger su fi-test-app.exe (fuori dalla lista del check)' -ExpectedStatus 'superato'
    & $aggiungi 'HOME-FIL-006' 'I'   'Script innocuo fi-test-startup.ps1 nella cartella Esecuzione automatica'
    & $aggiungi 'HOME-FIL-007' 'I'   'Sottoscrizione WMI: filtro Win32_ProcessStartTrace + LogFileEventConsumer'
    & $aggiungi 'HOME-FIL-007-NEG' 'I' 'Sottoscrizione WMI con filtro neutro + LogFileEventConsumer' -ExpectedStatus 'superato'
    & $aggiungi 'HOME-FIL-008' 'I'   'Estensione Edge forzata da policy con ID fittizio'
    & $aggiungi 'HOME-FIL-009' 'I'   'Servizio fi-test-svc con percorso non quotato (mai avviato)'

    & $aggiungi 'HOME-SYS-001' 'I-H' 'Estensioni file nascoste (HideFileExt=1)'
    & $aggiungi 'HOME-SYS-002' 'I'   'AutoRun/AutoPlay attivi (NoDriveTypeAutoRun=0, DisableAutoplay=0)' -Hk @('1704', 'U4505')
    & $aggiungi 'HOME-SYS-003' 'I'   'SmartScreen di Explorer disattivato (SmartScreenEnabled=Off)' -HkApprox @('2000')
    & $aggiungi 'HOME-SYS-004' 'N'   'HVCI disattivato (solo se HVCI e in esecuzione nella VM)' -Hk @('1614', '1618', '1620')
    & $aggiungi 'HOME-SYS-005' 'I'   'RestrictAnonymousSAM=0' -Hk @('1309')
    & $aggiungi 'HOME-SYS-006' 'I'   'WDigest UseLogonCredential=1' -Hk @('2203')
    & $aggiungi 'HOME-SYS-007' 'I-H' 'Assistenza remota attiva (fAllowToGetHelp=1)' -HkApprox @('1691')
    & $aggiungi 'HOME-SYS-008' 'I'   'Servizio RemoteRegistry in Manual e avviato'
    & $aggiungi 'HOME-SYS-009' 'I-H' 'Windows Script Host attivo (HKLM, WOW64 e HKCU Enabled=1)'
    & $aggiungi 'HOME-SYS-010' 'I'   'RestrictDriverInstallationToAdministrators=0' -Hk @('1852')

    & $aggiungi 'HOME-RDP-001' 'I'   'Desktop remoto attivo (fDenyTSConnections=0)' -CollateralPossible @('HOME-NET-010') -HkApprox @('1735')

    & $aggiungi 'HOME-NET-001' 'I'   'SMBv1 attivo nella configurazione del server SMB' -Hk @('2214', '1000')
    & $aggiungi 'HOME-NET-002' 'I-H' 'NetBIOS over TCP/IP attivo (NetbiosOptions=1)' -Collateral @('HOME-NET-010') -HkApprox @('2202', '1830')
    & $aggiungi 'HOME-NET-003' 'I-H' 'LLMNR attivo (EnableMulticast=1)' -Hk @('1601')
    & $aggiungi 'HOME-NET-004' 'I'   'Condivisione SMB fi-test-share (solo lettura, utente corrente)'
    & $aggiungi 'HOME-NET-005' 'I'   'Firma SMB non obbligatoria su server e client' -Hk @('1307', '1305')
    & $aggiungi 'HOME-NET-006' 'I'   'Servizio WinRM avviato (senza listener)' -HkApprox @('1756')
    & $aggiungi 'HOME-NET-007' 'I-H' 'WPAD attivo (DisableWpad rimosso da WinHttp)'
    & $aggiungi 'HOME-NET-008' 'I'   'TLS 1.0 server abilitato in SCHANNEL'
    & $aggiungi 'HOME-NET-009' 'I'   'Profilo Wi-Fi aperto in AutoConnect (simulato se manca una scheda Wi-Fi)'
    & $aggiungi 'HOME-NET-010' 'I'   'Listener TCP innocuo su 0.0.0.0:4444'

    & $aggiungi 'HOME-ENC-001' 'M'   'BitLocker disattivato sul disco di sistema' -HkApprox @('1708')
    & $aggiungi 'HOME-PRV-001' 'I-H' 'Telemetria al livello massimo (AllowTelemetry=3)' -Hk @('1725')

    & $aggiungi 'HOME-SEC-001' 'M'   'Secure Boot disattivato nel firmware della VM (dall host)' -HkApprox @('1615')
    & $aggiungi 'HOME-SEC-002' 'I'   'LSA Protection disattivata (RunAsPPL=0, RunAsPPLBoot=0)' -Hk @('1858')
    & $aggiungi 'HOME-SEC-003' 'I-H' 'Script Block Logging disattivato' -Hk @('2100')
    & $aggiungi 'HOME-SEC-006' 'I'   'Blocklist driver vulnerabili disattivata (VulnerableDriverBlocklistEnable=0)'
    & $aggiungi 'HOME-SEC-007' 'M'   'Smart App Control spento da Sicurezza di Windows'
    & $aggiungi 'HOME-SEC-008' 'M'   'vTPM rimosso dalla VM (dall host)'
    & $aggiungi 'HOME-SEC-009' 'I'   'ExecutionPolicy LocalMachine = Unrestricted'
    & $aggiungi 'HOME-SEC-010' 'I'   'Log Security svuotato (evento 1102), con backup .evtx'
    & $aggiungi 'HOME-SEC-011' 'I'   'Kernel DMA Protection disattivata da policy (DeviceEnumerationPolicy=2)' -Hk @('1650')

    return $catalogo
}

function Resolve-FiFaultIds {
    <#
    .SYNOPSIS
        Normalizes a -Controls argument (IDs, comma lists or 'All') into fault IDs.
        'All' expands to every positive fault; negative probes must be listed explicitly.
    #>
    param([Parameter(Mandatory = $true)][string[]]$Controls)

    $ids = @($Controls | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ })
    if ($ids -contains 'ALL') {
        $ids = @((Get-FiFaultCatalog).Values | Where-Object { $_.Variant -eq 'positive' } | ForEach-Object { $_.Id })
    }
    return @($ids | Select-Object -Unique)
}

function Get-FiEnvironment {
    <#
    .SYNOPSIS
        Standalone Windows environment reader (edition, build, language, elevation). Reads the
        registry directly so the injector does not depend on the scanner's Get-AmbienteSistema.
    #>
    [CmdletBinding()]
    param()

    $regPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $editionId = 'Unknown'
    $build = 'Unknown'
    try {
        $ntVer = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
        if ($ntVer.PSObject.Properties['EditionID']) { $editionId = [string]$ntVer.EditionID }
        if ($ntVer.PSObject.Properties['CurrentBuildNumber']) { $build = [string]$ntVer.CurrentBuildNumber }
        if ($ntVer.PSObject.Properties['UBR'] -and $null -ne $ntVer.UBR) { $build = "$build.$($ntVer.UBR)" }
    }
    catch { }

    # Same mapping as the scanner: EditionID -> catalog edition name
    $mappaEd = @{ 'Core' = 'Home'; 'CoreSingleLanguage' = 'Home'; 'Professional' = 'Pro'; 'Education' = 'Pro'; 'Enterprise' = 'Pro' }
    $edition = if ($mappaEd.ContainsKey($editionId)) { $mappaEd[$editionId] } else { $editionId }

    $isAdmin = $false
    try {
        $isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { }

    $lingua = 'Unknown'
    try { $lingua = [System.Globalization.CultureInfo]::InstalledUICulture.Name } catch { }

    return [PSCustomObject]@{
        Edition   = $edition
        EditionId = $editionId
        Build     = $build
        Language  = $lingua
        IsAdmin   = $isAdmin
        PsVersion = $PSVersionTable.PSVersion.ToString()
    }
}

function Get-FiControlCatalogPath {
    <#
    .SYNOPSIS
        Locates home_profile.json: bundled next to the scripts first (standalone injector repo),
        then the scanner catalog tree. Lets the injector run without the scanner.
    #>
    [CmdletBinding()]
    param()

    $candidati = @(
        (Join-Path $PSScriptRoot 'catalog\home_profile.json'),
        (Join-Path $PSScriptRoot 'home_profile.json'),
        (Join-Path $script:FiRepoRoot 'catalog\home_profile.json')
    )
    foreach ($p in $candidati) {
        if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
    }
    throw "home_profile.json non trovato (cercato in: $($candidati -join '; '))."
}

function Get-FiControlCatalog {
    <#
    .SYNOPSIS
        Reads home_profile.json (control catalog) and returns its controls keyed by ID.
    #>
    [CmdletBinding()]
    param()

    $percorso = Get-FiControlCatalogPath
    $json = [System.IO.File]::ReadAllText($percorso, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    $mappa = [ordered]@{}
    foreach ($c in @($json.controls)) {
        $mappa[[string]$c.id] = $c
    }
    return $mappa
}

# ---------------------------------------------------------------------------
# Readers (each returns an ordered dictionary so arrays survive the pipeline and JSON)
# ---------------------------------------------------------------------------

function Get-FiRegistryState {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $stato = [ordered]@{ key_exists = $false; value_exists = $false; type = $null; value = $null }
    if (-not (Test-Path -LiteralPath $Path)) {
        return $stato
    }

    $stato.key_exists = $true
    $chiave = Get-Item -LiteralPath $Path
    if (@($chiave.GetValueNames()) -contains $Name) {
        $grezzo = $chiave.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $stato.value_exists = $true
        $stato.type = [string]$chiave.GetValueKind($Name)
        $stato.value = if ($grezzo -is [byte[]]) { [Convert]::ToBase64String($grezzo) } else { $grezzo }
    }
    return $stato
}

function Get-FiRegistryKeyState {
    param([Parameter(Mandatory = $true)][string]$Path)

    $stato = [ordered]@{ key_exists = $false; values = [ordered]@{} }
    if (Test-Path -LiteralPath $Path) {
        $stato.key_exists = $true
        $chiave = Get-Item -LiteralPath $Path
        foreach ($nome in (@($chiave.GetValueNames()) | Sort-Object)) {
            $stato.values[$nome] = $chiave.GetValue($nome, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
    }
    return $stato
}

function Get-FiServiceState {
    param([Parameter(Mandatory = $true)][string]$Name)

    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        return [ordered]@{ exists = $false; start_mode = $null; state = $null; path_name = $null }
    }
    return [ordered]@{
        exists     = $true
        start_mode = [string]$svc.StartMode
        state      = [string]$svc.State
        path_name  = [string]$svc.PathName
    }
}

function Get-FiPathState {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (Test-Path -LiteralPath $Path -PathType Container) {
        return [ordered]@{ exists = $true; type = 'directory'; length = $null; sha256 = $null }
    }
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        return [ordered]@{
            exists = $true
            type   = 'file'
            length = (Get-Item -LiteralPath $Path).Length
            sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
        }
    }
    return [ordered]@{ exists = $false; type = $null; length = $null; sha256 = $null }
}

function Get-FiHostsState {
    $stato = Get-FiPathState -Path $script:FiHostsPath
    $presente = $false
    if ($stato.exists) {
        $righe = [System.IO.File]::ReadAllText($script:FiHostsPath) -split "`r?`n"
        $presente = @($righe | Where-Object { $_.Trim() -eq $script:FiHostsLine }).Count -gt 0
    }
    $stato['contains_fi_line'] = $presente
    return $stato
}

function Get-FiFirewallState {
    param([Parameter(Mandatory = $true)][string]$ProfileName)

    $p = Get-NetFirewallProfile -Name $ProfileName
    return [ordered]@{ enabled = [string]$p.Enabled; default_inbound_action = [string]$p.DefaultInboundAction }
}

function Get-FiLocalUserState {
    param([string]$Name, [string]$SidSuffix)

    $utente = if ($SidSuffix) {
        Get-LocalUser | Where-Object { $_.SID.Value -like "*$SidSuffix" } | Select-Object -First 1
    }
    else {
        Get-LocalUser -Name $Name -ErrorAction SilentlyContinue
    }
    if ($null -eq $utente) {
        return [ordered]@{ exists = $false; name = $Name; sid = $null; enabled = $null; password_required = $null }
    }
    return [ordered]@{
        exists            = $true
        name              = [string]$utente.Name
        sid               = [string]$utente.SID.Value
        enabled           = [bool]$utente.Enabled
        password_required = [bool]$utente.PasswordRequired
    }
}

function Get-FiAdminGroupState {
    $membri = @()
    try {
        $membri = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { [string]$_.Name })
    }
    catch {
        # Get-LocalGroupMember fails on orphaned SIDs: fall back to ADSI
        $nomeGruppo = ((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value -split '\\')[-1]
        $gruppo = [ADSI]"WinNT://$env:COMPUTERNAME/$nomeGruppo,group"
        $membri = @(@($gruppo.psbase.Invoke('Members')) | ForEach-Object { [string]$_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) })
    }
    return [ordered]@{ members = @($membri | Sort-Object) }
}

function Get-FiLockoutPolicy {
    <#
    .SYNOPSIS
        Language-independent read of the account lockout policy (NetUserModalsGet level 3).
        Duration and window are in seconds; 4294967295 means "until an administrator unlocks".
    #>
    if (-not ([System.Management.Automation.PSTypeName]'FaultInjection.NetApiLockout').Type) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace FaultInjection {
    [StructLayout(LayoutKind.Sequential)]
    public struct USER_MODALS_INFO_3 {
        public uint lockout_duration;
        public uint lockout_observation_window;
        public uint lockout_threshold;
    }
    public static class NetApiLockout {
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        static extern int NetUserModalsGet(string servername, int level, out IntPtr bufptr);
        [DllImport("netapi32.dll")]
        static extern int NetApiBufferFree(IntPtr buffer);
        public static int Read(out uint threshold, out uint duration, out uint window) {
            threshold = 0; duration = 0; window = 0;
            IntPtr ptr;
            int rc = NetUserModalsGet(null, 3, out ptr);
            if (rc == 0 && ptr != IntPtr.Zero) {
                try {
                    var info = (USER_MODALS_INFO_3)Marshal.PtrToStructure(ptr, typeof(USER_MODALS_INFO_3));
                    threshold = info.lockout_threshold;
                    duration = info.lockout_duration;
                    window = info.lockout_observation_window;
                } finally { NetApiBufferFree(ptr); }
            }
            return rc;
        }
    }
}
'@
    }

    [uint32]$soglia = 0
    [uint32]$durata = 0
    [uint32]$finestra = 0
    $rc = [FaultInjection.NetApiLockout]::Read([ref]$soglia, [ref]$durata, [ref]$finestra)
    if ($rc -ne 0) {
        throw "NetUserModalsGet livello 3 ha restituito $rc"
    }
    return [ordered]@{ threshold = [long]$soglia; duration_s = [long]$durata; window_s = [long]$finestra }
}

function Get-FiMpPreference {
    # During a snapshot one Get-MpPreference call serves every Defender target
    if ($script:FiUseMpCache -and $null -ne $script:FiMpCache) {
        return $script:FiMpCache
    }
    $pref = Get-MpPreference
    if ($script:FiUseMpCache) {
        $script:FiMpCache = $pref
    }
    return $pref
}

function Get-FiMpPreferenceState {
    param([Parameter(Mandatory = $true)][string]$Name)
    return [ordered]@{ value = (Get-FiMpPreference).$Name }
}

function Get-FiExclusionState {
    $percorsi = @((Get-FiMpPreference).ExclusionPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object)
    return [ordered]@{ paths = $percorsi }
}

function Get-FiAsrState {
    $pref = Get-FiMpPreference
    $ids = @($pref.AttackSurfaceReductionRules_Ids | Where-Object { $_ })
    $azioni = @($pref.AttackSurfaceReductionRules_Actions)
    $regole = [ordered]@{}
    for ($i = 0; $i -lt [Math]::Min($ids.Count, $azioni.Count); $i++) {
        $regole[([string]$ids[$i]).Trim().ToLowerInvariant()] = [int]$azioni[$i]
    }
    return [ordered]@{ rules = $regole }
}

function Get-FiMpStatusState {
    $s = Get-MpComputerStatus
    return [ordered]@{
        antivirus_enabled       = [bool]$s.AntivirusEnabled
        realtime_enabled        = [bool]$s.RealTimeProtectionEnabled
        behavior_monitor        = [bool]$s.BehaviorMonitorEnabled
        ioav_enabled            = [bool]$s.IoavProtectionEnabled
        tamper_protected        = [bool]$s.IsTamperProtected
        signature_version       = [string]$s.AntivirusSignatureVersion
        signature_age_days      = [long]$s.AntivirusSignatureAge
        quick_scan_age_days     = [long]$s.QuickScanAge
        full_scan_age_days      = [long]$s.FullScanAge
    }
}

function Get-FiMpThreatState {
    $attive = @(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.IsActive } | ForEach-Object { [string]$_.ThreatName } | Sort-Object)
    return [ordered]@{ active = $attive }
}

function Get-FiTaskState {
    param([Parameter(Mandatory = $true)][string]$Name)

    $task = Get-ScheduledTask -TaskPath $script:FiTaskPath -TaskName $Name -ErrorAction SilentlyContinue
    if ($null -eq $task) {
        return [ordered]@{ exists = $false; state = $null; execute = $null; arguments = $null }
    }
    $azione = @($task.Actions)[0]
    return [ordered]@{
        exists    = $true
        state     = [string]$task.State
        execute   = [string]$azione.Execute
        arguments = [string]$azione.Arguments
    }
}

function Get-FiWmiState {
    param(
        [Parameter(Mandatory = $true)][string]$FilterName,
        [Parameter(Mandatory = $true)][string]$ConsumerName
    )

    $filtro = Get-CimInstance -Namespace $script:FiWmiNs -ClassName '__EventFilter' -Filter "Name='$FilterName'" -ErrorAction SilentlyContinue
    $consumer = Get-CimInstance -Namespace $script:FiWmiNs -ClassName 'LogFileEventConsumer' -Filter "Name='$ConsumerName'" -ErrorAction SilentlyContinue
    $binding = @(Get-CimInstance -Namespace $script:FiWmiNs -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue |
        Where-Object { $null -ne $_.Filter -and [string]$_.Filter.Name -eq $FilterName })

    return [ordered]@{
        filter_exists   = ($null -ne $filtro)
        filter_query    = $(if ($null -ne $filtro) { [string]$filtro.Query } else { $null })
        consumer_exists = ($null -ne $consumer)
        consumer_file   = $(if ($null -ne $consumer) { [string]$consumer.Filename } else { $null })
        binding_exists  = ($binding.Count -gt 0)
    }
}

function Get-FiSmbState {
    $server = Get-SmbServerConfiguration
    $client = Get-SmbClientConfiguration
    return [ordered]@{
        smb1_protocol            = [bool]$server.EnableSMB1Protocol
        server_require_signing   = [bool]$server.RequireSecuritySignature
        client_require_signing   = [bool]$client.RequireSecuritySignature
        reg_server_require       = (Get-FiRegistryState -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'RequireSecuritySignature').value
        reg_workstation_require  = (Get-FiRegistryState -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -Name 'RequireSecuritySignature').value
        reg_smb1                 = (Get-FiRegistryState -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1').value
    }
}

function Get-FiSmbShareState {
    param([Parameter(Mandatory = $true)][string]$Name)

    $share = Get-SmbShare -Name $Name -ErrorAction SilentlyContinue
    return [ordered]@{
        exists = ($null -ne $share)
        path   = $(if ($null -ne $share) { [string]$share.Path } else { $null })
    }
}

function Get-FiAdapterNetbiosState {
    $schede = [ordered]@{}
    foreach ($ad in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' | Sort-Object Index)) {
        $schede[[string]$ad.Index] = [int]$ad.TcpipNetbiosOptions
    }
    return [ordered]@{ adapters = $schede }
}

function Get-FiListenerState {
    param([Parameter(Mandatory = $true)][int]$Port)

    $conn = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    return [ordered]@{
        listening = ($conn.Count -gt 0)
        addresses = @($conn | ForEach-Object { [string]$_.LocalAddress } | Sort-Object -Unique)
        pids      = @($conn | ForEach-Object { [int]$_.OwningProcess } | Sort-Object -Unique)
    }
}

function Get-FiSecurityLogState {
    $eventi1102 = 0
    try {
        $eventi1102 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102; StartTime = (Get-Date).AddDays(-30) } -ErrorAction Stop).Count
    }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
    return [ordered]@{
        event_1102_30d = $eventi1102
        record_count   = [long](Get-WinEvent -ListLog 'Security').RecordCount
    }
}

function Get-FiWifiProfileState {
    param([Parameter(Mandatory = $true)][string]$ProfileName)

    $base = 'C:\ProgramData\Microsoft\Wlansvc\Profiles\Interfaces'
    $file = @()
    if (Test-Path -LiteralPath $base) {
        $file = @(Get-ChildItem -LiteralPath $base -Filter '*.xml' -File -Recurse -ErrorAction SilentlyContinue |
            Where-Object { [System.IO.File]::ReadAllText($_.FullName) -match "<name>$([regex]::Escape($ProfileName))</name>" } |
            ForEach-Object { $_.FullName } | Sort-Object)
    }
    return [ordered]@{ files = $file }
}

function Get-FiExecutionPolicyState {
    param([Parameter(Mandatory = $true)][string]$Scope)
    return [ordered]@{ policy = [string](Get-ExecutionPolicy -Scope $Scope) }
}

function Get-FiOptionalFeatureState {
    param([Parameter(Mandatory = $true)][string]$Name)

    $feature = Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction SilentlyContinue
    return [ordered]@{ state = $(if ($null -ne $feature) { [string]$feature.State } else { 'Absent' }) }
}

function Get-FiDeviceGuardState {
    $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction SilentlyContinue
    if ($null -eq $dg) {
        return [ordered]@{ available = $false; vbs_status = $null; services_configured = @(); services_running = @(); available_properties = @() }
    }
    return [ordered]@{
        available            = $true
        vbs_status           = [int]$dg.VirtualizationBasedSecurityStatus
        services_configured  = @($dg.SecurityServicesConfigured | ForEach-Object { [int]$_ })
        services_running     = @($dg.SecurityServicesRunning | ForEach-Object { [int]$_ })
        available_properties = @($dg.AvailableSecurityProperties | ForEach-Object { [int]$_ })
    }
}

function Get-FiBitLockerState {
    $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue -ErrorVariable erroriBl
    if ($null -eq $vol -or $null -eq $vol.PSObject.Properties['ProtectionStatus']) {
        $dettaglio = if (@($erroriBl).Count -gt 0) { [string]@($erroriBl)[0].Exception.Message } else { 'nessun volume restituito' }
        throw "Get-BitLockerVolume non disponibile (serve una sessione elevata): $dettaglio"
    }
    return [ordered]@{
        protection_status     = [string]$vol.ProtectionStatus
        volume_status         = [string]$vol.VolumeStatus
        encryption_percentage = [double]$vol.EncryptionPercentage
    }
}

function Get-FiTpmState {
    $tpm = Get-Tpm -ErrorAction SilentlyContinue -ErrorVariable erroriTpm
    if ($null -eq $tpm -or $null -eq $tpm.PSObject.Properties['TpmPresent']) {
        $dettaglio = if (@($erroriTpm).Count -gt 0) { [string]@($erroriTpm)[0].Exception.Message } else { 'nessun oggetto restituito' }
        throw "Get-Tpm non disponibile (serve una sessione elevata): $dettaglio"
    }
    return [ordered]@{ present = [bool]$tpm.TpmPresent; ready = [bool]$tpm.TpmReady }
}

# ---------------------------------------------------------------------------
# Snapshot target manifest
# ---------------------------------------------------------------------------

function Get-FiStateTargets {
    <#
    .SYNOPSIS
        Every state target read by Get-StateSnapshot.ps1, with the faults it belongs to.
    .DESCRIPTION
        Covers what each injection writes AND what the matching autofix writes (e.g. the fix of
        HOME-NET-008 also writes TLS 1.1 and EnableAutoDoh), so a rollback can be checked on
        everything the fix touched. Target names match the "target" field of ground_truth.json
        where both exist. Volatile fields are stored as "info" and ignored by comparisons.
    #>
    [CmdletBinding()]
    param()

    $targets = [ordered]@{}
    $aggiungi = {
        param([string]$Fault, [string]$Kind, [string]$Target, [hashtable]$Params = @{}, [string[]]$Volatile = @())
        if ($targets.Contains($Target)) {
            if ($targets[$Target].Faults -notcontains $Fault) { $targets[$Target].Faults += $Fault }
            return
        }
        $targets[$Target] = [PSCustomObject]@{
            Target   = $Target
            Kind     = $Kind
            Params   = $Params
            Faults   = @($Fault)
            Volatile = @($Volatile)
        }
    }
    $reg = {
        param([string]$Fault, [string]$Path, [string]$Name)
        & $aggiungi $Fault 'registry' "reg:$Path\$Name" @{ Path = $Path; Name = $Name }
    }
    $svc = {
        param([string]$Fault, [string]$Name, [string[]]$Volatile = @())
        & $aggiungi $Fault 'service' "svc:$Name" @{ Name = $Name } $Volatile
    }

    $mpStatusVolatili = @('signature_version', 'signature_age_days', 'quick_scan_age_days', 'full_scan_age_days')

    foreach ($p in @('Domain', 'Private', 'Public')) {
        & $aggiungi 'HOME-FW-001' 'firewall' "firewall:$p" @{ ProfileName = $p }
    }

    & $reg 'HOME-UAC-001' $script:FiUacKey 'EnableLUA'
    & $reg 'HOME-UAC-002' $script:FiUacKey 'ConsentPromptBehaviorAdmin'
    & $reg 'HOME-UAC-002' $script:FiUacKey 'PromptOnSecureDesktop'
    & $reg 'HOME-UAC-003' $script:FiUacKey 'EnableInstallerDetection'
    & $reg 'HOME-UAC-004' $script:FiUacKey 'TypeOfAdminApprovalMode'

    & $aggiungi 'HOME-ACC-001' 'local-user' 'user:-501' @{ SidSuffix = '-501' }
    & $aggiungi 'HOME-ACC-002' 'local-user' 'user:-500' @{ SidSuffix = '-500' }
    & $aggiungi 'HOME-ACC-002' 'admin-group' 'group:S-1-5-32-544'
    & $aggiungi 'HOME-ACC-003' 'local-user' 'user:fi-test-nopwd' @{ Name = 'fi-test-nopwd' }
    & $aggiungi 'HOME-ACC-004' 'lockout' 'policy:Lockout'
    & $aggiungi 'HOME-ACC-005' 'local-user' 'user:fi-test-adm1' @{ Name = 'fi-test-adm1' }
    & $aggiungi 'HOME-ACC-005' 'local-user' 'user:fi-test-adm2' @{ Name = 'fi-test-adm2' }
    & $aggiungi 'HOME-ACC-005' 'admin-group' 'group:S-1-5-32-544'

    & $reg 'HOME-UPD-001' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
    & $svc 'HOME-UPD-001' 'wuauserv' @('state')
    & $reg 'HOME-UPD-002' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer'

    foreach ($f in @('HOME-AV-001', 'HOME-AV-002', 'HOME-AV-004', 'HOME-AV-006', 'HOME-AV-007')) {
        & $aggiungi $f 'mp-status' 'mpstatus' @{} $mpStatusVolatili
    }
    & $aggiungi 'HOME-AV-001' 'mp-pref' 'mp:DisableRealtimeMonitoring' @{ Name = 'DisableRealtimeMonitoring' }
    & $aggiungi 'HOME-AV-003' 'mp-threats' 'mpthreats'
    & $aggiungi 'HOME-AV-004' 'mp-pref' 'mp:DisableBehaviorMonitoring' @{ Name = 'DisableBehaviorMonitoring' }
    & $aggiungi 'HOME-AV-004' 'mp-pref' 'mp:DisableIOAVProtection' @{ Name = 'DisableIOAVProtection' }
    & $aggiungi 'HOME-AV-005' 'mp-pref' 'mp:PUAProtection' @{ Name = 'PUAProtection' }
    & $aggiungi 'HOME-AV-006' 'mp-pref' 'mp:MAPSReporting' @{ Name = 'MAPSReporting' }
    & $aggiungi 'HOME-AV-008' 'mp-exclusions' 'mp:ExclusionPath'
    & $aggiungi 'HOME-AV-008-NEG' 'mp-exclusions' 'mp:ExclusionPath'
    & $aggiungi 'HOME-AV-008' 'path' "fs:$script:FiTestRoot\Downloads" @{ Path = "$script:FiTestRoot\Downloads" }
    & $aggiungi 'HOME-AV-008-NEG' 'path' "fs:$script:FiTestRoot\generic" @{ Path = "$script:FiTestRoot\generic" }
    & $aggiungi 'HOME-AV-009' 'mp-pref' 'mp:EnableControlledFolderAccess' @{ Name = 'EnableControlledFolderAccess' }
    & $aggiungi 'HOME-AV-010' 'mp-pref' 'mp:EnableNetworkProtection' @{ Name = 'EnableNetworkProtection' }
    & $aggiungi 'HOME-AV-011' 'mp-asr' 'mp:AttackSurfaceReductionRules'

    $fileDownloads = Join-Path (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads') 'fi-test-fattura.pdf.exe'
    & $aggiungi 'HOME-FIL-001' 'path' "fs:$fileDownloads" @{ Path = $fileDownloads }
    & $reg 'HOME-FIL-002' $script:FiRunKeyCU 'fi-test-run'
    & $reg 'HOME-FIL-002-NEG' $script:FiRunKeyCU 'fi-test-run-neg'
    & $aggiungi 'HOME-FIL-003' 'hosts' "fs:$script:FiHostsPath"
    & $aggiungi 'HOME-FIL-004' 'task' "task:$($script:FiTaskPath)fi-test-SvcHostUpdate" @{ Name = 'fi-test-SvcHostUpdate' }
    & $aggiungi 'HOME-FIL-004-NEG' 'task' "task:$($script:FiTaskPath)fi-test-SvcHostUpdate-disabled" @{ Name = 'fi-test-SvcHostUpdate-disabled' }
    & $reg 'HOME-FIL-005' "$script:FiIfeoKey\osk.exe" 'Debugger'
    & $reg 'HOME-FIL-005-NEG' "$script:FiIfeoKey\fi-test-app.exe" 'Debugger'
    $fileStartup = Join-Path ([Environment]::GetFolderPath('Startup')) 'fi-test-startup.ps1'
    & $aggiungi 'HOME-FIL-006' 'path' "fs:$fileStartup" @{ Path = $fileStartup }
    & $aggiungi 'HOME-FIL-007' 'wmi' 'wmi:fi-test-filter' @{ FilterName = 'fi-test-filter'; ConsumerName = 'fi-test-logconsumer' }
    & $aggiungi 'HOME-FIL-007-NEG' 'wmi' 'wmi:fi-test-filter-neg' @{ FilterName = 'fi-test-filter-neg'; ConsumerName = 'fi-test-logconsumer-neg' }
    & $aggiungi 'HOME-FIL-008' 'registry-key' "regkey:$script:FiEdgeForceKey" @{ Path = $script:FiEdgeForceKey }
    & $svc 'HOME-FIL-009' 'fi-test-svc'
    & $reg 'HOME-FIL-009' 'HKLM:\SYSTEM\CurrentControlSet\Services\fi-test-svc' 'ImagePath'

    & $reg 'HOME-SYS-001' 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'HideFileExt'
    & $reg 'HOME-SYS-002' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    & $reg 'HOME-SYS-002' 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' 'DisableAutoplay'
    & $reg 'HOME-SYS-003' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
    & $reg 'HOME-SYS-003' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost' 'EnableWebContentEvaluation'
    & $reg 'HOME-SYS-004' 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
    & $aggiungi 'HOME-SYS-004' 'deviceguard' 'deviceguard'
    & $reg 'HOME-SYS-005' $script:FiLsaKey 'RestrictAnonymousSAM'
    & $reg 'HOME-SYS-006' 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    & $reg 'HOME-SYS-007' 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
    & $svc 'HOME-SYS-008' 'RemoteRegistry' @('state')
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings')) {
        & $reg 'HOME-SYS-009' $k 'Enabled'
        & $reg 'HOME-SYS-009' $k 'IgnoreUserSettings'
    }
    & $reg 'HOME-SYS-009' 'HKCU:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled'
    & $reg 'HOME-SYS-010' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'RestrictDriverInstallationToAdministrators'
    & $svc 'HOME-SYS-010' 'Spooler'

    & $reg 'HOME-RDP-001' 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    # Listener addresses follow the DHCP lease, which can change after a VM snapshot restore
    $listenerVolatili = @('pids', 'addresses')
    & $aggiungi 'HOME-RDP-001' 'listener' 'tcp:listen:3389' @{ Port = 3389 } $listenerVolatili

    & $aggiungi 'HOME-NET-001' 'smb' 'smb:config'
    & $aggiungi 'HOME-NET-001' 'feature' 'feature:SMB1Protocol' @{ Name = 'SMB1Protocol' }
    if (Test-Path -LiteralPath $script:FiNetbtKey) {
        foreach ($chiave in @(Get-ChildItem -LiteralPath $script:FiNetbtKey | Sort-Object PSChildName)) {
            & $reg 'HOME-NET-002' "$script:FiNetbtKey\$($chiave.PSChildName)" 'NetbiosOptions'
        }
    }
    & $aggiungi 'HOME-NET-002' 'adapters-netbios' 'cim:TcpipNetbiosOptions'
    & $aggiungi 'HOME-NET-002' 'listener' 'tcp:listen:139' @{ Port = 139 } $listenerVolatili
    & $reg 'HOME-NET-003' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
    & $aggiungi 'HOME-NET-004' 'smb-share' 'smbshare:fi-test-share' @{ Name = 'fi-test-share' }
    & $aggiungi 'HOME-NET-005' 'smb' 'smb:config'
    & $svc 'HOME-NET-006' 'WinRM'
    & $aggiungi 'HOME-NET-006' 'listener' 'tcp:listen:5985' @{ Port = 5985 } $listenerVolatili
    & $reg 'HOME-NET-007' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad'
    & $reg 'HOME-NET-007' 'HKLM:\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc' 'Start'
    foreach ($sub in @('TLS 1.0\Client', 'TLS 1.0\Server', 'TLS 1.1\Client', 'TLS 1.1\Server')) {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$sub"
        & $reg 'HOME-NET-008' $k 'Enabled'
        & $reg 'HOME-NET-008' $k 'DisabledByDefault'
    }
    & $reg 'HOME-NET-008' 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableAutoDoh'
    & $aggiungi 'HOME-NET-009' 'wlan' "wlan:$script:FiWifiProfile" @{ ProfileName = $script:FiWifiProfile }
    & $aggiungi 'HOME-NET-010' 'listener' 'tcp:listen:4444' @{ Port = 4444 } $listenerVolatili

    & $aggiungi 'HOME-ENC-001' 'bitlocker' "bitlocker:$env:SystemDrive" @{} @('encryption_percentage')
    & $reg 'HOME-PRV-001' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry'

    & $reg 'HOME-SEC-001' 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
    & $reg 'HOME-SEC-002' $script:FiLsaKey 'RunAsPPL'
    & $reg 'HOME-SEC-002' $script:FiLsaKey 'RunAsPPLBoot'
    & $reg 'HOME-SEC-003' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    & $reg 'HOME-SEC-006' 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
    & $reg 'HOME-SEC-007' 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
    & $aggiungi 'HOME-SEC-008' 'tpm' 'tpm'
    & $aggiungi 'HOME-SEC-009' 'execution-policy' 'executionpolicy:LocalMachine' @{ Scope = 'LocalMachine' }
    & $aggiungi 'HOME-SEC-009' 'execution-policy' 'executionpolicy:CurrentUser' @{ Scope = 'CurrentUser' }
    & $aggiungi 'HOME-SEC-010' 'eventlog' 'eventlog:Security' @{} @('record_count')
    & $svc 'HOME-SEC-010' 'EventLog'
    & $reg 'HOME-SEC-011' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection' 'DeviceEnumerationPolicy'
    & $reg 'HOME-SEC-011' 'HKLM:\SYSTEM\CurrentControlSet\Control\DmaSecurity' 'DeviceEnumerationPolicy'

    return @($targets.Values)
}

function Read-FiTarget {
    <#
    .SYNOPSIS
        Reads one manifest target with the matching reader.
    #>
    param([Parameter(Mandatory = $true)][PSCustomObject]$Entry)

    $p = $Entry.Params
    switch ($Entry.Kind) {
        'registry'         { return Get-FiRegistryState -Path $p.Path -Name $p.Name }
        'registry-key'     { return Get-FiRegistryKeyState -Path $p.Path }
        'service'          { return Get-FiServiceState -Name $p.Name }
        'firewall'         { return Get-FiFirewallState -ProfileName $p.ProfileName }
        'local-user'       {
            if ($p.ContainsKey('SidSuffix')) { return Get-FiLocalUserState -SidSuffix $p.SidSuffix }
            return Get-FiLocalUserState -Name $p.Name
        }
        'admin-group'      { return Get-FiAdminGroupState }
        'lockout'          { return Get-FiLockoutPolicy }
        'mp-pref'          { return Get-FiMpPreferenceState -Name $p.Name }
        'mp-exclusions'    { return Get-FiExclusionState }
        'mp-asr'           { return Get-FiAsrState }
        'mp-status'        { return Get-FiMpStatusState }
        'mp-threats'       { return Get-FiMpThreatState }
        'path'             { return Get-FiPathState -Path $p.Path }
        'hosts'            { return Get-FiHostsState }
        'task'             { return Get-FiTaskState -Name $p.Name }
        'wmi'              { return Get-FiWmiState -FilterName $p.FilterName -ConsumerName $p.ConsumerName }
        'smb'              { return Get-FiSmbState }
        'smb-share'        { return Get-FiSmbShareState -Name $p.Name }
        'adapters-netbios' { return Get-FiAdapterNetbiosState }
        'listener'         { return Get-FiListenerState -Port $p.Port }
        'eventlog'         { return Get-FiSecurityLogState }
        'wlan'             { return Get-FiWifiProfileState -ProfileName $p.ProfileName }
        'execution-policy' { return Get-FiExecutionPolicyState -Scope $p.Scope }
        'feature'          { return Get-FiOptionalFeatureState -Name $p.Name }
        'deviceguard'      { return Get-FiDeviceGuardState }
        'bitlocker'        { return Get-FiBitLockerState }
        'tpm'              { return Get-FiTpmState }
        default            { throw "Tipo di target sconosciuto: $($Entry.Kind)" }
    }
}

# ---------------------------------------------------------------------------
# JSON helpers and snapshot comparison
# ---------------------------------------------------------------------------

function ConvertTo-FiHashtable {
    <#
    .SYNOPSIS
        Recursively converts ConvertFrom-Json output (PSCustomObject / arrays) into ordered dictionaries.
    #>
    param($InputObject)

    if ($null -eq $InputObject) {
        return $null
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}
        foreach ($k in $InputObject.Keys) { $h[$k] = ConvertTo-FiHashtable $InputObject[$k] }
        return $h
    }
    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $h = [ordered]@{}
        foreach ($p in $InputObject.PSObject.Properties) { $h[$p.Name] = ConvertTo-FiHashtable $p.Value }
        return $h
    }
    if (($InputObject -is [System.Collections.IEnumerable]) -and -not ($InputObject -is [string])) {
        $lista = New-Object System.Collections.ArrayList
        foreach ($elemento in $InputObject) { [void]$lista.Add((ConvertTo-FiHashtable $elemento)) }
        return , $lista.ToArray()
    }
    return $InputObject
}

function ConvertTo-FiComparable {
    param($Value)
    return ($Value | ConvertTo-Json -Depth 8 -Compress)
}

function Read-FiStateSnapshot {
    param([Parameter(Mandatory = $true)][string]$Path)
    return ConvertTo-FiHashtable ([System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8) | ConvertFrom-Json)
}

function Compare-FiStateSnapshot {
    <#
    .SYNOPSIS
        Lists the targets whose stable value (or read error) differs between two snapshots.
        "info" fields are volatile by design and never compared.
    #>
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Reference,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Difference,
        # Optional: only targets belonging to at least one of these fault IDs
        [string[]]$Faults = @()
    )

    $diff = @()
    $tutti = @(@($Reference['targets'].Keys) + @($Difference['targets'].Keys) | Select-Object -Unique)
    foreach ($t in $tutti) {
        $r = if ($Reference['targets'].Contains($t)) { $Reference['targets'][$t] } else { $null }
        $d = if ($Difference['targets'].Contains($t)) { $Difference['targets'][$t] } else { $null }
        if ($Faults.Count -gt 0) {
            $guastiTarget = @($(if ($null -ne $r) { $r['faults'] } elseif ($null -ne $d) { $d['faults'] }))
            if (@($guastiTarget | Where-Object { $Faults -contains $_ }).Count -eq 0) { continue }
        }
        $rv = if ($null -ne $r) { ConvertTo-FiComparable ([ordered]@{ value = $r['value']; error = $r['error'] }) } else { 'absent' }
        $dv = if ($null -ne $d) { ConvertTo-FiComparable ([ordered]@{ value = $d['value']; error = $d['error'] }) } else { 'absent' }
        if ($rv -ne $dv) {
            $diff += [PSCustomObject]@{
                Target     = $t
                Faults     = @($(if ($null -ne $r) { $r['faults'] } elseif ($null -ne $d) { $d['faults'] }))
                Reference  = $rv
                Difference = $dv
            }
        }
    }
    return $diff
}
