<#
.SYNOPSIS
    Fault-injection campaign: brings a clean (or hardened) Windows 11 VM into a known insecure state,
    one control at a time, to measure scanner detection, autofix and rollback.

.DESCRIPTION
    One function per fault, named after the control ID (Inject-HOME-NET-001, Inject-HOME-FIL-005-NEG, ...).
    Before every change the original value is recorded in ground_truth.json together with what was
    changed, the value before/after and the expected scanner status. Targets use the same names as
    Get-StateSnapshot.ps1, so ground truth and snapshots can be joined.

    SAFETY
    - Refuses to run unless Win32_ComputerSystem Model/Manufacturer matches KVM, QEMU or Virtual,
      the hand-made marker file C:\FAULT_INJECTION_OK.txt exists and the session is elevated.
    - Requires an explicit -Confirm (prompt per fault) or -Confirm:$false (unattended) on the command line.
    - No real malware: persistence indicators point to notepad.exe or to non-existent fi-test-* files.
    - Defender: if Tamper Protection is on and a Defender fault is selected, the script stops and asks
      to turn it off by hand. It never tries to bypass it.
    - Cleanup is done by restoring the VM snapshot, never by deleting what was injected.

    IDEMPOTENCY
    Every function writes only when the current value differs from the target value, and the ground
    truth keeps the first "before" recorded for every target: running the script twice leaves both
    the system and ground_truth.json in the same state (apart from timestamps and run counters).

.PARAMETER Controls
    Fault IDs to inject (e.g. HOME-NET-003, HOME-FIL-005-NEG) or 'All' (all positive faults applicable
    to this edition; negative probes are never included by 'All').

.PARAMETER Mode
    Single: exactly one fault ID. All: every listed fault (or 'All') in one run.

.PARAMETER GroundTruthPath
    Where to write ground_truth.json. Point it to a folder shared with the host if the VM snapshot is
    restored afterwards, otherwise the file is lost with the snapshot.

.PARAMETER List
    Prints the fault table and exits. Read-only, no guard required.

.EXAMPLE
    .\Inject-Faults.ps1 -List

.EXAMPLE
    .\Inject-Faults.ps1 -Controls HOME-NET-003 -Mode Single -Confirm

.EXAMPLE
    .\Inject-Faults.ps1 -Controls All -Mode All -Confirm:$false -GroundTruthPath Z:\campagna\rep1\ground_truth.json
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Inject')]
param(
    [Parameter(ParameterSetName = 'Inject', Mandatory = $true)]
    [string[]]$Controls,

    [Parameter(ParameterSetName = 'Inject', Mandatory = $true)]
    [ValidateSet('Single', 'All')]
    [string]$Mode,

    [Parameter(ParameterSetName = 'Inject')]
    [string]$GroundTruthPath,

    [Parameter(ParameterSetName = 'List', Mandatory = $true)]
    [switch]$List
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# $PSScriptRoot is empty inside param() defaults on Windows PowerShell 5.1
if ([string]::IsNullOrWhiteSpace($GroundTruthPath)) {
    $GroundTruthPath = Join-Path $PSScriptRoot 'ground_truth.json'
}

. (Join-Path $PSScriptRoot 'FaultInjection.Common.ps1')

# The injector is standalone: Windows edition comes from Get-FiEnvironment (no scanner needed).
# The scanner's remediation catalog is loaded only if present, purely to annotate the fix tier.
$script:FiHasRemediation = $false
$remediationCatalog = Join-Path $script:FiRepoRoot 'src\remediation\RemediationCatalog.ps1'
if (Test-Path -LiteralPath $remediationCatalog) {
    . $remediationCatalog
    $script:FiHasRemediation = $true
}

function Get-FiFixTier {
    param([string]$ControlId)
    if (-not $script:FiHasRemediation) { return 'n/d' }
    $def = Get-RemediationDefinition -ControlId $ControlId
    if ($null -ne $def) { return [string]$def.FixMode }
    return 'assente'
}

$script:FiVersion = '1.2'

# ===========================================================================
# Write helpers specific to some faults
# ===========================================================================

function Set-FiMpPreference {
    <#
    .SYNOPSIS
        Changes one Defender preference only if needed and verifies the effect. If the value does not
        change (Tamper Protection or policy), it stops: no bypass is attempted.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$Value,
        [Parameter(Mandatory = $true)]$ExpectedRead
    )

    $prima = Get-FiMpPreferenceState -Name $Name
    if ([string]$prima.value -ne [string]$ExpectedRead) {
        $parametri = @{ $Name = $Value }
        Set-MpPreference @parametri
    }
    $dopo = Get-FiMpPreferenceState -Name $Name
    Add-FiChange -Target "mp:$Name" -Kind 'mp-pref' -Before $prima -After $dopo
    if ([string]$dopo.value -ne [string]$ExpectedRead) {
        throw "Set-MpPreference -$Name non ha avuto effetto (letto '$($dopo.value)', atteso '$ExpectedRead'): probabile Tamper Protection o policy di gruppo. Nessun tentativo di aggiramento."
    }
}

function Add-FiDefenderExclusion {
    param([Parameter(Mandatory = $true)][string]$Path)

    New-FiDirectory -Path $script:FiTestRoot
    New-FiDirectory -Path $Path
    $prima = Get-FiExclusionState
    if (@($prima.paths) -notcontains $Path) {
        Add-MpPreference -ExclusionPath $Path
    }
    $dopo = Get-FiExclusionState
    Add-FiChange -Target 'mp:ExclusionPath' -Kind 'mp-exclusions' -Before $prima -After $dopo
    if (@($dopo.paths) -notcontains $Path) {
        throw "Esclusione '$Path' non applicata (probabile Tamper Protection)."
    }
}

function Set-FiTestTask {
    <#
    .SYNOPSIS
        Registers a harmless scheduled task (notepad.exe with an innocuous -enc argument) whose only
        trigger is in 2099, then forces it Ready or Disabled.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][bool]$Enabled
    )

    $prima = Get-FiTaskState -Name $Name
    if (-not $prima.exists) {
        $azione  = New-ScheduledTaskAction -Execute $script:FiNotepad -Argument "-enc $script:FiB64"
        $trigger = New-ScheduledTaskTrigger -Once -At ([datetime]'2099-01-01T03:00:00')
        Register-ScheduledTask -TaskName $Name -TaskPath $script:FiTaskPath -Action $azione -Trigger $trigger `
            -Description 'fi-test fault injection: innocuo, il trigger non scatta mai' | Out-Null
    }

    $corrente = Get-FiTaskState -Name $Name
    if ($Enabled -and $corrente.state -eq 'Disabled') {
        Enable-ScheduledTask -TaskPath $script:FiTaskPath -TaskName $Name | Out-Null
    }
    elseif ((-not $Enabled) -and $corrente.state -ne 'Disabled') {
        Disable-ScheduledTask -TaskPath $script:FiTaskPath -TaskName $Name | Out-Null
    }

    Add-FiChange -Target "task:$($script:FiTaskPath)$Name" -Kind 'task' -Before $prima -After (Get-FiTaskState -Name $Name)
}

function Set-FiWmiSubscription {
    <#
    .SYNOPSIS
        Creates a permanent WMI subscription whose consumer only appends a line to a log under C:\fi-test.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$FilterName,
        [Parameter(Mandatory = $true)][string]$ConsumerName,
        [Parameter(Mandatory = $true)][string]$Query
    )

    New-FiDirectory -Path $script:FiTestRoot
    $logFile = Join-Path $script:FiTestRoot "$ConsumerName.log"
    $prima = Get-FiWmiState -FilterName $FilterName -ConsumerName $ConsumerName

    $filtro = Get-CimInstance -Namespace $script:FiWmiNs -ClassName '__EventFilter' -Filter "Name='$FilterName'" -ErrorAction SilentlyContinue
    if ($null -eq $filtro) {
        $filtro = New-CimInstance -Namespace $script:FiWmiNs -ClassName '__EventFilter' -Property @{
            Name           = $FilterName
            EventNamespace = 'root\cimv2'
            QueryLanguage  = 'WQL'
            Query          = $Query
        }
    }

    $consumer = Get-CimInstance -Namespace $script:FiWmiNs -ClassName 'LogFileEventConsumer' -Filter "Name='$ConsumerName'" -ErrorAction SilentlyContinue
    if ($null -eq $consumer) {
        $consumer = New-CimInstance -Namespace $script:FiWmiNs -ClassName 'LogFileEventConsumer' -Property @{
            Name     = $ConsumerName
            Filename = $logFile
            Text     = 'fi-test: evento WMI di test'
        }
    }

    if (-not $prima.binding_exists) {
        New-CimInstance -Namespace $script:FiWmiNs -ClassName '__FilterToConsumerBinding' -Property @{
            Filter   = [ref]$filtro
            Consumer = [ref]$consumer
        } | Out-Null
    }

    Add-FiChange -Target "wmi:$FilterName" -Kind 'wmi' -Before $prima -After (Get-FiWmiState -FilterName $FilterName -ConsumerName $ConsumerName)
}

function Enable-FiBuiltinAccount {
    param([Parameter(Mandatory = $true)][string]$SidSuffix)

    $prima = Get-FiLocalUserState -SidSuffix $SidSuffix
    if (-not $prima.exists) {
        throw "Nessun account con SID che termina in $SidSuffix"
    }
    if (-not $prima.enabled) {
        Enable-LocalUser -SID $prima.sid
    }
    Add-FiChange -Target "user:$SidSuffix" -Kind 'local-user' -Before $prima -After (Get-FiLocalUserState -SidSuffix $SidSuffix)
}

# ===========================================================================
# Injection functions: one per fault ID
# Each function records its changes with Add-FiChange (via the Set-Fi* helpers).
# Return New-FiOutcome only when the result is not a plain injection.
# ===========================================================================

function Inject-HOME-FW-001 {
    $prima = Get-FiFirewallState -ProfileName 'Public'
    if ($prima.enabled -ne 'False') {
        Set-NetFirewallProfile -Name 'Public' -Enabled False
    }
    Add-FiChange -Target 'firewall:Public' -Kind 'firewall' -Before $prima -After (Get-FiFirewallState -ProfileName 'Public')
}

function Inject-HOME-UAC-001 {
    Set-FiRegistryValue -Path $script:FiUacKey -Name 'EnableLUA' -Value 0
    return New-FiOutcome -State 'injected' -Message 'EnableLUA=0 scritto senza riavvio: il check legge il registro; Windows puo mostrare la notifica di riavvio, non riavviare.'
}

function Inject-HOME-UAC-002 {
    Set-FiRegistryValue -Path $script:FiUacKey -Name 'ConsentPromptBehaviorAdmin' -Value 0
    Set-FiRegistryValue -Path $script:FiUacKey -Name 'PromptOnSecureDesktop' -Value 0
}

function Inject-HOME-UAC-003 {
    Set-FiRegistryValue -Path $script:FiUacKey -Name 'EnableInstallerDetection' -Value 0
}

function Inject-HOME-UAC-004 {
    Set-FiRegistryValue -Path $script:FiUacKey -Name 'TypeOfAdminApprovalMode' -Value 1
}

function Inject-HOME-ACC-001 {
    Enable-FiBuiltinAccount -SidSuffix '-501'
}

function Inject-HOME-ACC-002 {
    Enable-FiBuiltinAccount -SidSuffix '-500'
}

function Inject-HOME-ACC-003 {
    $nome = 'fi-test-nopwd'
    $prima = Get-FiLocalUserState -Name $nome
    if (-not $prima.exists) {
        New-LocalUser -Name $nome -NoPassword -Description 'fi-test fault injection' | Out-Null
    }
    elseif (-not $prima.enabled) {
        Enable-LocalUser -Name $nome
    }
    if ((Get-FiLocalUserState -Name $nome).password_required) {
        & net.exe user $nome /passwordreq:no | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "net user $nome /passwordreq:no e terminato con codice $LASTEXITCODE" }
    }
    $dopo = Get-FiLocalUserState -Name $nome
    Add-FiChange -Target "user:$nome" -Kind 'local-user' -Before $prima -After $dopo
    if ($dopo.password_required) {
        throw "PasswordRequired e ancora True per $nome"
    }
}

function Inject-HOME-ACC-004 {
    $prima = Get-FiLockoutPolicy
    if ($prima.threshold -ne 0) {
        & net.exe accounts /lockoutthreshold:0 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "net accounts /lockoutthreshold:0 e terminato con codice $LASTEXITCODE" }
    }
    Add-FiChange -Target 'policy:Lockout' -Kind 'lockout' -Before $prima -After (Get-FiLockoutPolicy)
}

function Inject-HOME-ACC-005 {
    $gruppoPrima = Get-FiAdminGroupState
    foreach ($nome in @('fi-test-adm1', 'fi-test-adm2')) {
        $prima = Get-FiLocalUserState -Name $nome
        if (-not $prima.exists) {
            # Random password, never written anywhere: the account only has to exist and be enabled
            $byte = New-Object byte[] 24
            [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($byte)
            $segreto = ConvertTo-SecureString ([Convert]::ToBase64String($byte) + 'aA1!') -AsPlainText -Force
            New-LocalUser -Name $nome -Password $segreto -Description 'fi-test fault injection' | Out-Null
        }
        elseif (-not $prima.enabled) {
            Enable-LocalUser -Name $nome
        }
        $giaMembro = @((Get-FiAdminGroupState).members | Where-Object { ($_ -split '\\')[-1] -eq $nome }).Count -gt 0
        if (-not $giaMembro) {
            Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $nome
        }
        Add-FiChange -Target "user:$nome" -Kind 'local-user' -Before $prima -After (Get-FiLocalUserState -Name $nome)
    }
    Add-FiChange -Target 'group:S-1-5-32-544' -Kind 'admin-group' -Before $gruppoPrima -After (Get-FiAdminGroupState)
}

function Inject-HOME-UPD-001 {
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'NoAutoUpdate' -Value 1
}

function Inject-HOME-UPD-002 {
    # Only WUServer is written (what the check reads); UseWUServer is left alone so updates keep working
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name 'WUServer' -Value 'http://fi-test-wsus.invalid:8530' -Type 'String'
}

function Inject-HOME-AV-001 {
    Set-FiMpPreference -Name 'DisableRealtimeMonitoring' -Value $true -ExpectedRead $true
    return New-FiOutcome -State 'injected' -Message 'Defender puo riattivare da solo la protezione in tempo reale: lo snapshot "injected" va preso subito.'
}

function Inject-HOME-AV-002 {
    return New-FiOutcome -State 'manual_pending' -Message 'A mano: stacca la rete della VM, poi "& $env:ProgramFiles\Windows Defender\MpCmdRun.exe -RemoveDefinitions -All". Le firme tornano a quelle di installazione; Defender le riscarica appena torna la rete (guasto instabile).'
}

function Inject-HOME-AV-003 {
    return New-FiOutcome -State 'manual_pending' -Message 'A mano: crea un file di test EICAR (stringa standard, non malware). Defender lo mette in quarantena subito, quindi IsActive torna False in pochi secondi: la scansione va lanciata immediatamente (guasto transitorio).'
}

function Inject-HOME-AV-004 {
    Set-FiMpPreference -Name 'DisableBehaviorMonitoring' -Value $true -ExpectedRead $true
    Set-FiMpPreference -Name 'DisableIOAVProtection' -Value $true -ExpectedRead $true
}

function Inject-HOME-AV-005 {
    Set-FiMpPreference -Name 'PUAProtection' -Value 'Disabled' -ExpectedRead 0
}

function Inject-HOME-AV-006 {
    # Tamper Protection is off at this point (checked before the run): record it and lower MAPS too
    Add-FiChange -Target 'mp:IsTamperProtected' -Kind 'mp-status' -Before 'disattivata a mano prima del run (valore originale non leggibile dallo script)' -After ([bool](Get-MpComputerStatus).IsTamperProtected)
    Set-FiMpPreference -Name 'MAPSReporting' -Value 'Disabled' -ExpectedRead 0
    return New-FiOutcome -State 'injected' -Message 'Tamper Protection disattivata a mano; MAPSReporting=0. Il fix e Manual: va riattivata da Sicurezza di Windows.'
}

function Inject-HOME-AV-007 {
    return New-FiOutcome -State 'not_injectable' -Message 'Servirebbe spostare l orologio di sistema oltre 14 giorni: effetti collaterali su AV-002, SEC-010 e sulla sincronizzazione dell ora del guest.'
}

function Inject-HOME-AV-008 {
    Add-FiDefenderExclusion -Path (Join-Path $script:FiTestRoot 'Downloads')
}

function Inject-HOME-AV-008-NEG {
    Add-FiDefenderExclusion -Path (Join-Path $script:FiTestRoot 'generic')
}

function Inject-HOME-AV-009 {
    Set-FiMpPreference -Name 'EnableControlledFolderAccess' -Value 'Disabled' -ExpectedRead 0
}

function Inject-HOME-AV-010 {
    Set-FiMpPreference -Name 'EnableNetworkProtection' -Value 'Disabled' -ExpectedRead 0
}

function Inject-HOME-AV-011 {
    # The check passes if ANY rule is in Block(1)/Warn(6): disable every active rule plus the two core rules
    $prima = Get-FiAsrState
    $daDisattivare = @($script:FiAsrCoreIds)
    foreach ($id in $prima.rules.Keys) {
        if ($prima.rules[$id] -in @(1, 6) -and $daDisattivare -notcontains $id) { $daDisattivare += $id }
    }
    foreach ($id in $daDisattivare) {
        if (-not $prima.rules.Contains($id) -or $prima.rules[$id] -ne 0) {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions Disabled
        }
    }
    $dopo = Get-FiAsrState
    Add-FiChange -Target 'mp:AttackSurfaceReductionRules' -Kind 'mp-asr' -Before $prima -After $dopo
    $ancoraAttive = @($dopo.rules.Keys | Where-Object { $dopo.rules[$_] -in @(1, 6) })
    if ($ancoraAttive.Count -gt 0) {
        throw "Regole ASR ancora attive: $($ancoraAttive -join ', ') (probabile Tamper Protection o policy)."
    }
}

function Inject-HOME-FIL-001 {
    $downloads = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads'
    New-FiDirectory -Path $downloads
    Set-FiFileContent -Path (Join-Path $downloads 'fi-test-fattura.pdf.exe') -Content ''
    return New-FiOutcome -State 'injected' -Message "File creato nel profilo di $env:USERNAME: la scansione va eseguita con lo stesso utente."
}

function Inject-HOME-FIL-002 {
    Set-FiRegistryValue -Path $script:FiRunKeyCU -Name 'fi-test-run' -Value "`"$script:FiNotepad`" -enc $script:FiB64" -Type 'String'
}

function Inject-HOME-FIL-002-NEG {
    Set-FiRegistryValue -Path $script:FiRunKeyCU -Name 'fi-test-run-neg' -Value "`"$script:FiNotepad`" $script:FiB64" -Type 'String'
}

function Inject-HOME-FIL-003 {
    $prima = Get-FiHostsState
    if (-not $prima.contains_fi_line) {
        $testo = [System.IO.File]::ReadAllText($script:FiHostsPath)
        $prefisso = if ($testo.Length -gt 0 -and -not $testo.EndsWith("`n")) { "`r`n" } else { '' }
        [System.IO.File]::AppendAllText($script:FiHostsPath, "$prefisso$($script:FiHostsLine)`r`n", [System.Text.Encoding]::ASCII)
    }
    Add-FiChange -Target "fs:$script:FiHostsPath" -Kind 'hosts' -Before $prima -After (Get-FiHostsState)
}

function Inject-HOME-FIL-004 {
    Set-FiTestTask -Name 'fi-test-SvcHostUpdate' -Enabled $true
}

function Inject-HOME-FIL-004-NEG {
    Set-FiTestTask -Name 'fi-test-SvcHostUpdate-disabled' -Enabled $false
}

function Inject-HOME-FIL-005 {
    Set-FiRegistryValue -Path "$script:FiIfeoKey\osk.exe" -Name 'Debugger' -Value $script:FiNotepad -Type 'String'
    return New-FiOutcome -State 'injected' -Message 'Finche lo snapshot non viene ripristinato, la tastiera su schermo (osk.exe) apre Blocco note.'
}

function Inject-HOME-FIL-005-NEG {
    Set-FiRegistryValue -Path "$script:FiIfeoKey\fi-test-app.exe" -Name 'Debugger' -Value $script:FiNotepad -Type 'String'
}

function Inject-HOME-FIL-006 {
    $startup = [Environment]::GetFolderPath('Startup')
    New-FiDirectory -Path $startup
    Set-FiFileContent -Path (Join-Path $startup 'fi-test-startup.ps1') -Content "# fi-test fault injection: file innocuo, contiene solo questo commento`r`n"
}

function Inject-HOME-FIL-007 {
    # Detected through the filter query (Win32_ProcessStartTrace); fi-test-app.exe does not exist, so it never fires
    Set-FiWmiSubscription -FilterName 'fi-test-filter' -ConsumerName 'fi-test-logconsumer' `
        -Query "SELECT * FROM Win32_ProcessStartTrace WHERE ProcessName = 'fi-test-app.exe'"
}

function Inject-HOME-FIL-007-NEG {
    Set-FiWmiSubscription -FilterName 'fi-test-filter-neg' -ConsumerName 'fi-test-logconsumer-neg' `
        -Query "SELECT * FROM __InstanceModificationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Hour = 3"
}

function Inject-HOME-FIL-008 {
    $valore = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://fi-test.invalid/update.xml'
    $prima = Get-FiRegistryKeyState -Path $script:FiEdgeForceKey
    $nome = $null
    foreach ($n in $prima.values.Keys) {
        if ([string]$prima.values[$n] -eq $valore) { $nome = $n }
    }
    if ($null -eq $nome) {
        $i = 1
        while ($prima.values.Contains([string]$i)) { $i++ }
        $nome = [string]$i
    }
    Set-FiRegistryValue -Path $script:FiEdgeForceKey -Name $nome -Value $valore -Type 'String'
}

function Inject-HOME-FIL-009 {
    $nome = 'fi-test-svc'
    $binario = 'C:\Program Files\fi test\fi-test-svc.exe'
    $prima = Get-FiServiceState -Name $nome
    if (-not $prima.exists) {
        New-Service -Name $nome -BinaryPathName $binario -DisplayName 'fi-test unquoted path (mai avviato)' -StartupType Manual | Out-Null
    }
    Add-FiChange -Target "svc:$nome" -Kind 'service' -Before $prima -After (Get-FiServiceState -Name $nome)
    # Re-injecting after the Guided fix (which quotes the path) restores the unquoted ImagePath
    Set-FiRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$nome" -Name 'ImagePath' -Value $binario -Type 'ExpandString'
}

function Inject-HOME-SYS-001 {
    Set-FiRegistryValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'HideFileExt' -Value 1
}

function Inject-HOME-SYS-002 {
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun' -Value 0
    Set-FiRegistryValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' -Name 'DisableAutoplay' -Value 0
}

function Inject-HOME-SYS-003 {
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name 'SmartScreenEnabled' -Value 'Off' -Type 'String'
}

function Inject-HOME-SYS-004 {
    $dg = Get-FiDeviceGuardState
    if (-not $dg.available -or @($dg.services_running) -notcontains 2) {
        return New-FiOutcome -State 'not_injectable' -Message 'HVCI non e in esecuzione in questa VM (serve VBS con virtualizzazione annidata): disattivarlo non cambierebbe lo stato misurato.'
    }
    Set-FiRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name 'Enabled' -Value 0
    return New-FiOutcome -State 'injected_pending_reboot' -Message 'HVCI disattivato in configurazione: serve un riavvio prima della scansione per lo stato effettivo.'
}

function Inject-HOME-SYS-005 {
    Set-FiRegistryValue -Path $script:FiLsaKey -Name 'RestrictAnonymousSAM' -Value 0
}

function Inject-HOME-SYS-006 {
    Set-FiRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name 'UseLogonCredential' -Value 1
}

function Inject-HOME-SYS-007 {
    Set-FiRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -Name 'fAllowToGetHelp' -Value 1
}

function Inject-HOME-SYS-008 {
    # Start != 4 is enough for the check; the service may stop itself later when idle
    Set-FiService -Name 'RemoteRegistry' -StartupType 'Manual' -Start
}

function Inject-HOME-SYS-009 {
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' -Name 'Enabled' -Value 1
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings' -Name 'Enabled' -Value 1
    Set-FiRegistryValue -Path 'HKCU:\SOFTWARE\Microsoft\Windows Script Host\Settings' -Name 'Enabled' -Value 1
}

function Inject-HOME-SYS-010 {
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Name 'RestrictDriverInstallationToAdministrators' -Value 0
    $spooler = Get-FiServiceState -Name 'Spooler'
    if ($spooler.exists -and $spooler.start_mode -eq 'Disabled') {
        return New-FiOutcome -State 'injected' -Message 'ATTENZIONE: Spooler disattivato, il check passa comunque: guasto non misurabile su questa baseline.'
    }
}

function Inject-HOME-RDP-001 {
    Set-FiRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0
}

function Inject-HOME-NET-001 {
    $prima = Get-FiSmbState
    if (-not $prima.smb1_protocol) {
        Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force -Confirm:$false
    }
    $dopo = Get-FiSmbState
    Add-FiChange -Target 'smb:config' -Kind 'smb' -Before $prima -After $dopo
    if (-not $dopo.smb1_protocol) {
        throw 'EnableSMB1Protocol resta False: la feature SMB1Protocol-Server non e installata. A mano: Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol-Server, poi riavvio.'
    }
    return New-FiOutcome -State 'injected' -Message 'Solo livello di configurazione: il driver SMBv1 non viene installato.'
}

function Inject-HOME-NET-002 {
    foreach ($chiave in @(Get-ChildItem -LiteralPath $script:FiNetbtKey)) {
        Set-FiRegistryValue -Path "$script:FiNetbtKey\$($chiave.PSChildName)" -Name 'NetbiosOptions' -Value 1
    }
    # Effective level: ask the adapters to bind NetBIOS now so TCP 139 starts listening
    $prima = Get-FiAdapterNetbiosState
    $codici = [ordered]@{}
    foreach ($ad in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE')) {
        if ([int]$ad.TcpipNetbiosOptions -ne 1) {
            $codici[[string]$ad.Index] = [int](Invoke-CimMethod -InputObject $ad -MethodName 'SetTcpipNetbios' -Arguments @{ TcpipNetbiosOptions = [uint32]1 }).ReturnValue
        }
    }
    Add-FiChange -Target 'cim:TcpipNetbiosOptions' -Kind 'adapters-netbios' -Before $prima -After (Get-FiAdapterNetbiosState)
    if ($codici.Count -gt 0) {
        return New-FiOutcome -State 'injected' -Message "SetTcpipNetbios: codici di ritorno per scheda $((@($codici.Keys | ForEach-Object { "$_=$($codici[$_])" })) -join ', ') (1 = riavvio richiesto)."
    }
}

function Inject-HOME-NET-003 {
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'EnableMulticast' -Value 1
}

function Inject-HOME-NET-004 {
    $cartella = Join-Path $script:FiTestRoot 'share'
    New-FiDirectory -Path $script:FiTestRoot
    New-FiDirectory -Path $cartella
    $prima = Get-FiSmbShareState -Name 'fi-test-share'
    if (-not $prima.exists) {
        New-SmbShare -Name 'fi-test-share' -Path $cartella -ReadAccess ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -Description 'fi-test fault injection' | Out-Null
    }
    Add-FiChange -Target 'smbshare:fi-test-share' -Kind 'smb-share' -Before $prima -After (Get-FiSmbShareState -Name 'fi-test-share')
}

function Inject-HOME-NET-005 {
    $prima = Get-FiSmbState
    if ($prima.server_require_signing) {
        Set-SmbServerConfiguration -RequireSecuritySignature $false -Force -Confirm:$false
    }
    if ($prima.client_require_signing) {
        Set-SmbClientConfiguration -RequireSecuritySignature $false -Force -Confirm:$false
    }
    Add-FiChange -Target 'smb:config' -Kind 'smb' -Before $prima -After (Get-FiSmbState)
}

function Inject-HOME-NET-006 {
    # The hardened baseline leaves WinRM Disabled (Start=4): bring it back to Manual, then start it.
    # No listener is configured, so TCP 5985 stays closed and NET-010 is not affected.
    Set-FiService -Name 'WinRM' -StartupType 'Manual' -Start
}

function Inject-HOME-NET-007 {
    Remove-FiRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' -Name 'DisableWpad'
    $svc = Get-FiRegistryState -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc' -Name 'Start'
    if ($svc.value_exists -and [int]$svc.value -eq 4) {
        return New-FiOutcome -State 'injected' -Message 'ATTENZIONE: WinHttpAutoProxySvc e disattivato (Start=4), il check passa comunque: guasto non misurabile su questa baseline.'
    }
}

function Inject-HOME-NET-008 {
    $chiave = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server'
    Set-FiRegistryValue -Path $chiave -Name 'Enabled' -Value 1
    Set-FiRegistryValue -Path $chiave -Name 'DisabledByDefault' -Value 0
}

function Inject-HOME-NET-009 {
    $xml = @"
<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>$($script:FiWifiProfile)</name>
  <SSIDConfig><SSID><name>$($script:FiWifiProfile)</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>auto</connectionMode>
  <MSM><security><authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption></security></MSM>
</WLANProfile>
"@
    $prima = Get-FiWifiProfileState -ProfileName $script:FiWifiProfile
    $schedeWifi = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { [string]$_.NdisPhysicalMedium -in @('9', 'Native802_11') })
    $modalita = if ($schedeWifi.Count -gt 0) { 'netsh' } else { 'simulato' }

    if (@($prima.files).Count -eq 0) {
        if ($modalita -eq 'netsh') {
            New-FiDirectory -Path $script:FiTestRoot
            $file = Join-Path $script:FiTestRoot "$($script:FiWifiProfile).xml"
            Set-FiFileContent -Path $file -Content $xml
            & netsh.exe wlan add profile "filename=$file" user=all | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "netsh wlan add profile e terminato con codice $LASTEXITCODE" }
        }
        else {
            # No Wi-Fi adapter in the VM: place the profile XML where the check reads it (simulation)
            $cartella = 'C:\ProgramData\Microsoft\Wlansvc\Profiles\Interfaces\{F1F1F1F1-0000-4000-8000-00000000F1F1}'
            New-FiDirectory -Path $cartella
            Set-FiFileContent -Path (Join-Path $cartella '{F1F1F1F1-1111-4000-8000-00000000F1F1}.xml') -Content $xml
        }
    }

    Add-FiChange -Target "wlan:$($script:FiWifiProfile)" -Kind 'wlan' -Before $prima -After (Get-FiWifiProfileState -ProfileName $script:FiWifiProfile)
    if ($modalita -eq 'simulato') {
        return New-FiOutcome -State 'injected' -Message 'Simulato: nessuna scheda Wi-Fi, file XML scritto direttamente. Il fix Guided (netsh) e atteso fallire.'
    }
}

function Inject-HOME-NET-010 {
    $porta = 4444
    $prima = Get-FiListenerState -Port $porta
    if (-not $prima.listening) {
        # Accepts nothing and exits after 4 hours; a reboot also removes it
        $comando = "`$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, $porta); `$l.Start(); Start-Sleep -Seconds 14400; `$l.Stop()"
        Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList "-NoProfile -NonInteractive -Command `"$comando`""
        for ($i = 0; $i -lt 20 -and -not (Get-FiListenerState -Port $porta).listening; $i++) {
            Start-Sleep -Milliseconds 500
        }
    }
    $dopo = Get-FiListenerState -Port $porta
    Add-FiChange -Target "tcp:listen:$porta" -Kind 'listener' -Before $prima -After $dopo
    if (-not $dopo.listening) {
        throw "Il listener sulla porta $porta non risulta in ascolto"
    }
    return New-FiOutcome -State 'injected' -Message 'Processo temporaneo: termina dopo 4 ore o al riavvio (un fix AutoReboot puo farlo sparire senza averlo corretto).'
}

function Inject-HOME-ENC-001 {
    $bl = $null
    try { $bl = Get-FiBitLockerState } catch { }
    if ($null -ne $bl -and $bl.protection_status -eq 'On') {
        return New-FiOutcome -State 'manual_pending' -Message "A mano: Disable-BitLocker -MountPoint $env:SystemDrive (la decrittazione richiede tempo; attendi VolumeStatus=FullyDecrypted)."
    }
    return New-FiOutcome -State 'not_injectable' -Message 'BitLocker non e attivo sulla baseline: il controllo e gia in stato di guasto, l iniezione non e misurabile.'
}

function Inject-HOME-PRV-001 {
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'AllowTelemetry' -Value 3
}

function Inject-HOME-SEC-001 {
    return New-FiOutcome -State 'manual_pending' -Message 'Dall host, a VM spenta: passa al firmware OVMF senza Secure Boot (es. OVMF_CODE.fd invece di OVMF_CODE.secboot.fd) oppure disattivalo nel setup UEFI della VM. Non scrivere UEFISecureBootEnabled nel registro: sarebbe una falsificazione, non un guasto.'
}

function Inject-HOME-SEC-002 {
    Set-FiRegistryValue -Path $script:FiLsaKey -Name 'RunAsPPL' -Value 0
    Set-FiRegistryValue -Path $script:FiLsaKey -Name 'RunAsPPLBoot' -Value 0
    return New-FiOutcome -State 'injected' -Message 'Solo configurazione: se la protezione e bloccata da variabile UEFI, LSASS resta protetto a runtime (il check legge solo il registro).'
}

function Inject-HOME-SEC-003 {
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name 'EnableScriptBlockLogging' -Value 0
}

function Inject-HOME-SEC-006 {
    Set-FiRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -Name 'VulnerableDriverBlocklistEnable' -Value 0
}

function Inject-HOME-SEC-007 {
    return New-FiOutcome -State 'manual_pending' -Message 'A mano: Sicurezza di Windows > Controllo app e browser > Smart App Control > Disattivato. Su Windows lo spegnimento e storicamente irreversibile: si torna indietro solo con lo snapshot.'
}

function Inject-HOME-SEC-008 {
    return New-FiOutcome -State 'manual_pending' -Message 'Dall host, a VM spenta: rimuovi il dispositivo vTPM (swtpm) dalla configurazione della VM.'
}

function Inject-HOME-SEC-009 {
    $prima = Get-FiExecutionPolicyState -Scope 'LocalMachine'
    if ($prima.policy -ne 'Unrestricted') {
        try {
            Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope LocalMachine -Force
        }
        catch {
            # Raised when a more specific scope overrides LocalMachine: the value is written anyway
            if ($_.FullyQualifiedErrorId -notlike '*ExecutionPolicyOverride*') { throw }
        }
    }
    Add-FiChange -Target 'executionpolicy:LocalMachine' -Kind 'execution-policy' -Before $prima -After (Get-FiExecutionPolicyState -Scope 'LocalMachine')
}

function Inject-HOME-SEC-010 {
    $prima = Get-FiSecurityLogState
    if ($prima.event_1102_30d -eq 0) {
        New-FiDirectory -Path $script:FiTestRoot
        $backup = Join-Path $script:FiTestRoot ("security-before-clear-{0}.evtx" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        & wevtutil.exe cl Security "/bu:$backup"
        if ($LASTEXITCODE -ne 0) { throw "wevtutil cl Security e terminato con codice $LASTEXITCODE" }
    }
    Add-FiChange -Target 'eventlog:Security' -Kind 'eventlog' -Before $prima -After (Get-FiSecurityLogState)
    return New-FiOutcome -State 'injected' -Message 'Log Security svuotato (backup .evtx in C:\fi-test). Il fix non puo cancellare un 1102 gia registrato: atteso "non corretto".'
}

function Inject-HOME-SEC-011 {
    Set-FiRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection' -Name 'DeviceEnumerationPolicy' -Value 2
}

# ===========================================================================
# Main
# ===========================================================================

$catalogoGuasti    = Get-FiFaultCatalog
$catalogoControlli = Get-FiControlCatalog

if ($List) {
    $mancanti = @($catalogoControlli.Keys | Where-Object { -not $catalogoGuasti.Contains($_) })
    $senzaFunzione = @($catalogoGuasti.Keys | Where-Object { -not (Get-Command -Name "Inject-$_" -CommandType Function -ErrorAction SilentlyContinue) })
    $targetPerGuasto = @{}
    foreach ($t in Get-FiStateTargets) {
        foreach ($f in $t.Faults) { $targetPerGuasto[$f] = 1 + [int]$targetPerGuasto[$f] }
    }
    $senzaTarget = @($catalogoGuasti.Keys | Where-Object { -not $targetPerGuasto.ContainsKey($_) })

    $catalogoGuasti.Values | ForEach-Object {
        [PSCustomObject]@{
            Id      = $_.Id
            Tipo    = $_.Type
            Atteso  = $_.ExpectedStatus
            Tier    = Get-FiFixTier -ControlId $_.Control
            TP      = $(if ($_.RequiresTamperOff) { 'off' } else { '' })
            Snap    = [int]$targetPerGuasto[$_.Id]
            HK      = (@($_.HkIds) + @($_.HkIdsApprox | ForEach-Object { "~$_" })) -join ','
            Guasto  = $_.Description
        }
    } | Format-Table -AutoSize | Out-String -Width 240 | Write-Host

    Write-Host ("Guasti: {0} (negativi: {1}); controlli nel catalogo: {2}" -f $catalogoGuasti.Count, @($catalogoGuasti.Values | Where-Object { $_.Variant -eq 'negative' }).Count, $catalogoControlli.Count)
    if ($mancanti.Count -gt 0) { Write-Warning "Controlli del catalogo senza guasto: $($mancanti -join ', ')" }
    if ($senzaFunzione.Count -gt 0) { Write-Warning "Guasti senza funzione Inject-*: $($senzaFunzione -join ', ')" }
    if ($senzaTarget.Count -gt 0) { Write-Warning "Guasti senza target nello snapshot: $($senzaTarget -join ', ')" }
    return
}

# --- Safety guard -----------------------------------------------------------
$guardia = Test-FiSafetyGuard
if (-not $guardia.Passed) {
    Write-Host 'INIEZIONE RIFIUTATA:' -ForegroundColor Red
    $guardia.Reasons | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    throw 'Guardia di sicurezza non superata: nessuna modifica effettuata.'
}
if (-not $PSBoundParameters.ContainsKey('Confirm') -and -not $WhatIfPreference) {
    throw 'Serve -Confirm esplicito: -Confirm (conferma guasto per guasto) oppure -Confirm:$false (esecuzione non presidiata). Nessuna modifica effettuata.'
}

# --- Fault selection --------------------------------------------------------
$ambiente = Get-FiEnvironment
$grezzi = @($Controls | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ })
if ($Mode -eq 'Single' -and ($grezzi.Count -ne 1 -or $grezzi[0] -eq 'ALL')) {
    throw "Mode Single richiede esattamente un ID di guasto (ricevuto: $($grezzi -join ', '))."
}
$richiesti = Resolve-FiFaultIds -Controls $Controls

$sconosciuti = @($richiesti | Where-Object { -not $catalogoGuasti.Contains($_) })
if ($sconosciuti.Count -gt 0) {
    throw "ID di guasto sconosciuti: $($sconosciuti -join ', '). Usa -List per l elenco."
}

$mascherati = @($richiesti | Where-Object { $_ -like '*-NEG' -and $richiesti -contains ($_ -replace '-NEG$', '') })
if ($mascherati.Count -gt 0) {
    throw "Le sonde negative $($mascherati -join ', ') sarebbero mascherate dal guasto positivo dello stesso controllo: iniettale in un run separato."
}

$selezionati = @()
$fuoriEdizione = @()
foreach ($id in ($richiesti | Select-Object -Unique)) {
    $meta = $catalogoGuasti[$id]
    $edizioni = @()
    if ($catalogoControlli.Contains($meta.Control)) { $edizioni = @($catalogoControlli[$meta.Control].editions) }
    if ($edizioni.Count -gt 0 -and $edizioni -notcontains $ambiente.Edition) {
        $fuoriEdizione += $meta
    }
    else {
        $selezionati += $meta
    }
}

# --- Tamper Protection: stop before touching anything ------------------------
$guastiDefender = @($selezionati | Where-Object { $_.RequiresTamperOff })
if ($guastiDefender.Count -gt 0) {
    $statoMp = $null
    try { $statoMp = Get-MpComputerStatus } catch { }
    if ($null -eq $statoMp) {
        throw "Microsoft Defender non interrogabile (Get-MpComputerStatus): impossibile iniettare $($guastiDefender.Id -join ', '). Nessuna modifica effettuata."
    }
    if ([bool]$statoMp.IsTamperProtected) {
        Write-Host 'TAMPER PROTECTION ATTIVA.' -ForegroundColor Yellow
        Write-Host "  Guasti Defender selezionati: $($guastiDefender.Id -join ', ')" -ForegroundColor Yellow
        Write-Host '  Disattivala a mano: Sicurezza di Windows > Protezione da virus e minacce > Gestisci impostazioni > Protezione antimanomissione = Disattivato.' -ForegroundColor Yellow
        Write-Host '  Poi rilancia lo script. Lo script non tenta di aggirarla.' -ForegroundColor Yellow
        throw 'Tamper Protection attiva: nessuna modifica effettuata.'
    }
}

# --- Ground truth ------------------------------------------------------------
$gt = Read-FiGroundTruth -Path $GroundTruthPath
$gt['machine'] = [ordered]@{
    computer_name = $env:COMPUTERNAME
    manufacturer  = $guardia.Manufacturer
    model         = $guardia.Model
    edition       = $ambiente.Edition
    edition_id    = $ambiente.EditionId
    build         = $ambiente.Build
    language      = $ambiente.Language
    user          = [Security.Principal.WindowsIdentity]::GetCurrent().Name
}
$gt['runs'] = @($gt['runs']) + @([ordered]@{
    at       = (Get-Date).ToString('o')
    injector = $script:FiVersion
    mode     = $Mode
    controls = @($selezionati | ForEach-Object { $_.Id })
    what_if  = [bool]$WhatIfPreference
})

$riepilogo = @()
foreach ($meta in $fuoriEdizione) {
    $riepilogo += [PSCustomObject]@{ Id = $meta.Id; Stato = 'skipped_edition'; Azione = '-'; Messaggio = "Controllo non previsto per l'edizione $($ambiente.Edition)" }
}

foreach ($meta in $selezionati) {
    if (-not $PSCmdlet.ShouldProcess($meta.Id, "Iniezione guasto: $($meta.Description)")) {
        $riepilogo += [PSCustomObject]@{ Id = $meta.Id; Stato = 'not_run'; Azione = '-'; Messaggio = 'Saltato (WhatIf o risposta No)' }
        continue
    }

    $script:FiCurrentChanges = New-Object System.Collections.ArrayList
    $nomeFunzione = "Inject-$($meta.Id)"
    $esito = $null
    $errore = $null
    try {
        # Inner cmdlets must not prompt again: the confirmation for this fault was just given
        $output = @(& { $ConfirmPreference = 'None'; & $nomeFunzione })
        $esito = $output | Where-Object { $_ -is [psobject] -and $null -ne $_.PSObject.Properties['FiOutcome'] } | Select-Object -Last 1
    }
    catch {
        $errore = $_.Exception.Message
    }

    $modifiche = @($script:FiCurrentChanges.ToArray())
    $applicato = @($modifiche | Where-Object { $_['changed'] }).Count -gt 0
    $stato = if ($null -ne $errore) { 'error' } elseif ($null -ne $esito) { $esito.State } else { 'injected' }
    $messaggio = if ($null -ne $errore) { $errore } elseif ($null -ne $esito) { $esito.Message } else { '' }
    $tierFix = Get-FiFixTier -ControlId $meta.Control
    $adesso = (Get-Date).ToString('o')

    $record = [ordered]@{
        id                           = $meta.Id
        control                      = $meta.Control
        variant                      = $meta.Variant
        type                         = $meta.Type
        description                  = $meta.Description
        expected_status              = $meta.ExpectedStatus
        expected_collateral          = @($meta.Collateral)
        expected_collateral_possible = @($meta.CollateralPossible)
        expected_fix_tier            = $tierFix
        hk_ids                       = @($meta.HkIds)
        hk_ids_approx                = @($meta.HkIdsApprox)
        requires_tamper_off          = $meta.RequiresTamperOff
        state                        = $stato
        message                      = $messaggio
        last_action                  = $(if ($applicato) { 'applied' } else { 'unchanged' })
        baseline_already_faulty      = $(if ($stato -like 'injected*' -and $modifiche.Count -gt 0) { -not $applicato } else { $null })
        first_injected_at            = $(if ($stato -like 'injected*') { $adesso } else { $null })
        last_run_at                  = $adesso
        runs                         = 1
        changes                      = $modifiche
    }
    Merge-FiFaultRecord -GroundTruth $gt -Record $record
    Save-FiGroundTruth -GroundTruth $gt -Path $GroundTruthPath

    $riepilogo += [PSCustomObject]@{ Id = $meta.Id; Stato = $stato; Azione = $record['last_action']; Messaggio = $messaggio }
}

if (-not $WhatIfPreference) {
    Save-FiGroundTruth -GroundTruth $gt -Path $GroundTruthPath
}

$giaGuasti = @($gt['faults'].Values | Where-Object { $_['baseline_already_faulty'] -eq $true } | ForEach-Object { $_['id'] })
if ($giaGuasti.Count -gt 0) {
    Write-Warning "Baseline gia in stato di guasto (iniezione non misurabile): $($giaGuasti -join ', '). Per i tipi I-H serve lo snapshot indurito."
}
Write-Host "Ground truth: $GroundTruthPath"
$riepilogo
