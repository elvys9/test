<#
.SYNOPSIS
    Simple WPF window to run and follow the fault-injection campaign.

.DESCRIPTION
    Shows the safety checks (VM, marker file, elevation, Tamper Protection, output folder),
    the repetitions and the steps of the current repetition read from campaign.json, and the live
    log of the running script. The buttons run the existing scripts in a hidden PowerShell process:
    - Mostra piano          -> Run-Campaign.ps1 -PlanOnly (read-only)
    - Avvia ripetizione     -> Run-Campaign.ps1 -Confirm:$false, after a confirmation dialog
    - Analizza risultati    -> Analyze-Campaign.ps1, then opens summary.md
    - Apri cartella         -> opens the output folder
    The window contains no campaign logic: the guard and every change stay in Run-Campaign.ps1.
    Closing the window does not stop a running repetition.

.PARAMETER OutputDirectory
    Campaign folder (shared with the host). Can also be typed in the window.

.PARAMETER VmSnapshotName
    Name of the VM snapshot to restore between repetitions.

.PARAMETER HardeningKittyPath
    HardeningKitty folder; empty to skip the audits.

.PARAMETER Repetitions
    Number of repetitions of the campaign.

.PARAMETER ScreenshotPath
    Renders the window off-screen to this PNG file and exits without running anything
    (for documentation figures).

.EXAMPLE
    .\Start-CampaignUI.ps1 -OutputDirectory Z:\campagna -HardeningKittyPath C:\tools\HardeningKitty
#>

[CmdletBinding()]
param(
    [string]$OutputDirectory = '',
    [string]$VmSnapshotName = 'hardened',
    [string]$HardeningKittyPath = '',
    [ValidateRange(1, 20)]
    [int]$Repetitions = 3,

    [string]$ScreenshotPath = ''
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# WPF needs an STA thread: relaunch like the scanner does when needed
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne [System.Threading.ApartmentState]::STA) {
    $argomenti = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$($MyInvocation.MyCommand.Path)`"",
        '-VmSnapshotName', "`"$VmSnapshotName`"", '-Repetitions', $Repetitions)
    if ($OutputDirectory) { $argomenti += @('-OutputDirectory', "`"$OutputDirectory`"") }
    if ($HardeningKittyPath) { $argomenti += @('-HardeningKittyPath', "`"$HardeningKittyPath`"") }
    if ($ScreenshotPath) { $argomenti += @('-ScreenshotPath', "`"$ScreenshotPath`"") }
    Start-Process -FilePath 'powershell.exe' -ArgumentList ($argomenti -join ' ') -Wait
    return
}

. (Join-Path $PSScriptRoot 'FaultInjection.Common.ps1')
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

$script:CartellaScript = $PSScriptRoot
$script:Processo = $null
$script:Attivita = ''
$script:LogFile = $null
$script:LogPos = 0

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Fault Injection - Campagna di validazione" Width="1180" Height="780"
        MinWidth="900" MinHeight="600" WindowStartupLocation="CenterScreen"
        Background="#0B0F19" FontFamily="Segoe UI" FontSize="13" Foreground="#F1F5F9">
  <Window.Resources>
    <Style TargetType="Button">
      <Setter Property="Background" Value="#1E293B"/>
      <Setter Property="Foreground" Value="#F1F5F9"/>
      <Setter Property="BorderBrush" Value="#334155"/>
      <Setter Property="Padding" Value="14,7"/>
      <Setter Property="Margin" Value="0,0,8,0"/>
      <Setter Property="Cursor" Value="Hand"/>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Background" Value="#0F172A"/>
      <Setter Property="Foreground" Value="#F1F5F9"/>
      <Setter Property="BorderBrush" Value="#334155"/>
      <Setter Property="Padding" Value="6,4"/>
      <Setter Property="CaretBrush" Value="#F1F5F9"/>
    </Style>
    <Style TargetType="ListView">
      <Setter Property="Background" Value="#111827"/>
      <Setter Property="Foreground" Value="#F1F5F9"/>
      <Setter Property="BorderBrush" Value="#1E293B"/>
    </Style>
    <Style TargetType="GridViewColumnHeader">
      <Setter Property="Background" Value="#1E293B"/>
      <Setter Property="Foreground" Value="#94A3B8"/>
      <Setter Property="Padding" Value="8,4"/>
      <Setter Property="HorizontalContentAlignment" Value="Left"/>
    </Style>
  </Window.Resources>

  <Border Background="#0B0F19" Padding="16">
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="2*"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="1.4*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <StackPanel Grid.Row="0" Margin="0,0,0,10">
      <TextBlock Text="Campagna di fault injection" FontSize="20" FontWeight="SemiBold"/>
      <TextBlock Text="Inietta guasti noti nella VM, verifica rilevamento, Auto-Fix Tutti e rollback. Ogni modifica avviene solo dentro la VM e si annulla ripristinando lo snapshot."
                 Foreground="#94A3B8" TextWrapping="Wrap" Margin="0,2,0,0"/>
    </StackPanel>

    <WrapPanel Grid.Row="1" Margin="0,0,0,10">
      <Border x:Name="ChipVm" CornerRadius="10" Padding="10,3" Margin="0,0,6,4" BorderThickness="1"><TextBlock x:Name="TxtVm"/></Border>
      <Border x:Name="ChipMarker" CornerRadius="10" Padding="10,3" Margin="0,0,6,4" BorderThickness="1"><TextBlock x:Name="TxtMarker"/></Border>
      <Border x:Name="ChipAdmin" CornerRadius="10" Padding="10,3" Margin="0,0,6,4" BorderThickness="1"><TextBlock x:Name="TxtAdmin"/></Border>
      <Border x:Name="ChipTamper" CornerRadius="10" Padding="10,3" Margin="0,0,6,4" BorderThickness="1"><TextBlock x:Name="TxtTamper"/></Border>
      <Border x:Name="ChipOutput" CornerRadius="10" Padding="10,3" Margin="0,0,6,4" BorderThickness="1"><TextBlock x:Name="TxtOutputChip"/></Border>
    </WrapPanel>

    <Grid Grid.Row="2" Margin="0,0,0,10">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="Auto"/>
        <ColumnDefinition Width="3*"/>
        <ColumnDefinition Width="Auto"/>
        <ColumnDefinition Width="1.2*"/>
        <ColumnDefinition Width="Auto"/>
        <ColumnDefinition Width="3*"/>
      </Grid.ColumnDefinitions>
      <TextBlock Grid.Column="0" Text="Cartella risultati (condivisa con l'host)" VerticalAlignment="Center" Foreground="#94A3B8" Margin="0,0,8,0"/>
      <TextBox Grid.Column="1" x:Name="TxtOutput"/>
      <TextBlock Grid.Column="2" Text="Snapshot VM" VerticalAlignment="Center" Foreground="#94A3B8" Margin="12,0,8,0"/>
      <TextBox Grid.Column="3" x:Name="TxtSnapshot"/>
      <TextBlock Grid.Column="4" Text="HardeningKitty" VerticalAlignment="Center" Foreground="#94A3B8" Margin="12,0,8,0"/>
      <TextBox Grid.Column="5" x:Name="TxtHk"/>
    </Grid>

    <Grid Grid.Row="3">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="230"/>
        <ColumnDefinition Width="12"/>
        <ColumnDefinition Width="*"/>
      </Grid.ColumnDefinitions>
      <DockPanel Grid.Column="0">
        <TextBlock DockPanel.Dock="Top" Text="Ripetizioni" FontWeight="SemiBold" Margin="0,0,0,4"/>
        <ListView x:Name="LstRipetizioni">
          <ListView.View>
            <GridView>
              <GridViewColumn Header="Ripetizione" Width="100" DisplayMemberBinding="{Binding Ripetizione}"/>
              <GridViewColumn Header="Stato" Width="110" DisplayMemberBinding="{Binding Stato}"/>
            </GridView>
          </ListView.View>
        </ListView>
      </DockPanel>
      <DockPanel Grid.Column="2">
        <TextBlock DockPanel.Dock="Top" x:Name="TxtTitoloPassi" Text="Passi" FontWeight="SemiBold" Margin="0,0,0,4"/>
        <ListView x:Name="LstPassi">
          <ListView.View>
            <GridView>
              <GridViewColumn Header="" Width="44" DisplayMemberBinding="{Binding Icona}"/>
              <GridViewColumn Header="Passo" Width="170" DisplayMemberBinding="{Binding Passo}"/>
              <GridViewColumn Header="Cosa fa" Width="300" DisplayMemberBinding="{Binding Descrizione}"/>
              <GridViewColumn Header="Durata" Width="70" DisplayMemberBinding="{Binding Durata}"/>
              <GridViewColumn Header="Esito" Width="330" DisplayMemberBinding="{Binding Esito}"/>
            </GridView>
          </ListView.View>
        </ListView>
      </DockPanel>
    </Grid>

    <Border Grid.Row="4" x:Name="BrdAvviso" Background="#422006" BorderBrush="#F59E0B" BorderThickness="1"
            CornerRadius="6" Padding="10,6" Margin="0,10,0,0" Visibility="Collapsed">
      <TextBlock x:Name="TxtAvviso" Foreground="#FCD34D" TextWrapping="Wrap" FontWeight="SemiBold"/>
    </Border>

    <DockPanel Grid.Row="5" Margin="0,10,0,0">
      <TextBlock DockPanel.Dock="Top" Text="Log" FontWeight="SemiBold" Margin="0,0,0,4"/>
      <TextBox x:Name="TxtLog" IsReadOnly="True" FontFamily="Consolas" FontSize="12" Background="#060911"
               VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" TextWrapping="NoWrap"/>
    </DockPanel>

    <DockPanel Grid.Row="6" Margin="0,12,0,0">
      <StackPanel Orientation="Horizontal" DockPanel.Dock="Left">
        <Button x:Name="BtnPiano" Content="Mostra piano"/>
        <Button x:Name="BtnAvvia" Content="Avvia prossima ripetizione" Background="#3B82F6" BorderBrush="#3B82F6" Foreground="#FFFFFF"/>
        <Button x:Name="BtnAnalizza" Content="Analizza risultati"/>
        <Button x:Name="BtnApri" Content="Apri cartella"/>
      </StackPanel>
      <TextBlock x:Name="TxtStato" VerticalAlignment="Center" HorizontalAlignment="Right" Foreground="#94A3B8"/>
    </DockPanel>
  </Grid>
  </Border>
</Window>
'@

$finestra = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$c = @{}
foreach ($nome in @('ChipVm', 'TxtVm', 'ChipMarker', 'TxtMarker', 'ChipAdmin', 'TxtAdmin', 'ChipTamper', 'TxtTamper',
        'ChipOutput', 'TxtOutputChip', 'TxtOutput', 'TxtSnapshot', 'TxtHk', 'LstRipetizioni', 'LstPassi', 'TxtTitoloPassi',
        'BrdAvviso', 'TxtAvviso', 'TxtLog', 'BtnPiano', 'BtnAvvia', 'BtnAnalizza', 'BtnApri', 'TxtStato')) {
    $c[$nome] = $finestra.FindName($nome)
}
$c.TxtOutput.Text = $OutputDirectory
$c.TxtSnapshot.Text = $VmSnapshotName
$c.TxtHk.Text = $HardeningKittyPath

$descrizioni = @{
    'snapshot-clean'      = 'Fotografa lo stato pulito della VM'
    'clean-check'         = 'Verifica che la VM sia stata ripristinata'
    'scan-clean'          = 'Scansione dello stato pulito'
    'hk-before'           = 'Audit HardeningKitty prima'
    'inject'              = 'Inietta i guasti (Inject-Faults.ps1)'
    'snapshot-injected'   = 'Fotografa lo stato con i guasti'
    'scan-injected'       = 'Scansione: lo scanner li rileva?'
    'autofix'             = 'Auto-Fix Tutti, come il bottone'
    'scan-fixed'          = 'Scansione dopo l''autofix'
    'snapshot-fixed'      = 'Fotografa lo stato corretto'
    'hk-after'            = 'Audit HardeningKitty dopo'
    'rollback'            = 'Rollback dal backup dell''autofix'
    'snapshot-rolledback' = 'Fotografa lo stato dopo il rollback'
    'scan-rolledback'     = 'Scansione dopo il rollback'
}

# ---------------------------------------------------------------------------
# View helpers
# ---------------------------------------------------------------------------

function Set-FiChip {
    param($Bordo, $Testo, [string]$Messaggio, [ValidateSet('ok', 'ko', 'warn')][string]$Livello)
    $colori = @{ ok = @('#064E3B', '#10B981', '#6EE7B7'); ko = @('#7F1D1D', '#EF4444', '#FCA5A5'); warn = @('#422006', '#F59E0B', '#FCD34D') }
    $conv = New-Object System.Windows.Media.BrushConverter
    $Bordo.Background = $conv.ConvertFromString($colori[$Livello][0])
    $Bordo.BorderBrush = $conv.ConvertFromString($colori[$Livello][1])
    $Testo.Foreground = $conv.ConvertFromString($colori[$Livello][2])
    $Testo.Text = $Messaggio
}

function Update-FiChecks {
    $g = Test-FiSafetyGuard
    Set-FiChip $c.ChipVm $c.TxtVm $(if ($g.IsVm) { "VM: $($g.Manufacturer)" } else { "Non e una VM ($($g.Manufacturer))" }) $(if ($g.IsVm) { 'ok' } else { 'ko' })
    Set-FiChip $c.ChipMarker $c.TxtMarker $(if ($g.MarkerPresent) { 'File di consenso presente' } else { 'Manca C:\FAULT_INJECTION_OK.txt' }) $(if ($g.MarkerPresent) { 'ok' } else { 'ko' })
    Set-FiChip $c.ChipAdmin $c.TxtAdmin $(if ($g.IsAdmin) { 'Amministratore' } else { 'Non amministratore' }) $(if ($g.IsAdmin) { 'ok' } else { 'ko' })

    $tp = $null
    try { $tp = [bool](Get-MpComputerStatus).IsTamperProtected } catch { }
    if ($null -eq $tp) { Set-FiChip $c.ChipTamper $c.TxtTamper 'Tamper Protection: non leggibile' 'warn' }
    elseif ($tp) { Set-FiChip $c.ChipTamper $c.TxtTamper 'Tamper Protection attiva (i guasti Defender verranno rifiutati)' 'ko' }
    else { Set-FiChip $c.ChipTamper $c.TxtTamper 'Tamper Protection disattivata' 'ok' }

    $out = $c.TxtOutput.Text.Trim()
    if (-not $out) { Set-FiChip $c.ChipOutput $c.TxtOutputChip 'Indica la cartella dei risultati' 'ko' }
    elseif ([System.IO.Path]::GetFullPath($out).StartsWith("$($env:SystemDrive)\", [System.StringComparison]::OrdinalIgnoreCase)) {
        Set-FiChip $c.ChipOutput $c.TxtOutputChip 'Cartella sul disco della VM: verrebbe persa al ripristino' 'ko'
    }
    else { Set-FiChip $c.ChipOutput $c.TxtOutputChip 'Cartella risultati fuori dalla VM' 'ok' }
}

function Format-FiDettaglio {
    param($Passo)
    if ($null -eq $Passo) { return '' }
    if ($Passo['error']) { return "ERRORE: $($Passo['error'])" }
    $r = $Passo['result']
    if ($null -eq $r) { return '' }
    if ($r -is [System.Collections.IDictionary]) {
        $parti = foreach ($k in $r.Keys) {
            $v = $r[$k]
            if ($v -is [System.Collections.IDictionary]) { $v = (@($v.Keys | ForEach-Object { "$_=$($v[$_])" })) -join ' ' }
            if ($k -in @('file', 'backup', 'ground_truth', 'reference')) { $v = Split-Path -Leaf ([string]$v) }
            "$k=$v"
        }
        return ($parti -join ', ')
    }
    return [string]$r
}

function Update-FiCampaignView {
    $out = $c.TxtOutput.Text.Trim()
    $file = if ($out) { Join-Path $out 'campaign.json' } else { '' }
    $campagna = $null
    if ($file -and (Test-Path -LiteralPath $file -PathType Leaf)) {
        try { $campagna = Read-FiStateSnapshot -Path $file } catch { return }
    }

    $righeRep = @()
    $corrente = $null
    if ($null -ne $campagna) {
        foreach ($k in $campagna['repetitions'].Keys) {
            $rep = $campagna['repetitions'][$k]
            $righeRep += [PSCustomObject]@{ Ripetizione = "rep-$k"; Stato = [string]$rep['status'] }
            if ($null -eq $corrente -and [string]$rep['status'] -ne 'done') { $corrente = $k }
        }
        # Show the repetition that is running, or the last one that ran
        $inCorso = @($campagna['repetitions'].Keys | Where-Object { $campagna['repetitions'][$_]['status'] -eq 'running' })
        $conPassi = @($campagna['repetitions'].Keys | Where-Object { @($campagna['repetitions'][$_]['steps'].Keys).Count -gt 0 })
        if ($inCorso.Count -gt 0) { $corrente = $inCorso[0] }
        elseif ($conPassi.Count -gt 0 -and ($null -eq $corrente -or @($campagna['repetitions'][$corrente]['steps'].Keys).Count -eq 0)) { $corrente = $conPassi[-1] }
    }
    else {
        for ($i = 1; $i -le $Repetitions; $i++) { $righeRep += [PSCustomObject]@{ Ripetizione = ('rep-{0:D2}' -f $i); Stato = 'pending' } }
    }
    $c.LstRipetizioni.ItemsSource = $righeRep

    $passi = if ($null -ne $corrente) { $campagna['repetitions'][$corrente]['steps'] } else { @{} }
    $righePassi = foreach ($nome in $script:FiCampaignSteps) {
        $p = if ($passi.Contains($nome)) { $passi[$nome] } else { $null }
        $stato = if ($null -ne $p) { [string]$p['status'] } else { '' }
        $durata = ''
        if ($null -ne $p -and $p['started_at'] -and $p['finished_at']) {
            $durata = '{0:N0} s' -f ([datetime]$p['finished_at'] - [datetime]$p['started_at']).TotalSeconds
        }
        [PSCustomObject]@{
            Icona       = switch ($stato) { 'done' { '[OK]' } 'running' { '[..]' } 'failed' { '[X]' } default { '[ ]' } }
            Passo       = $nome
            Descrizione = $descrizioni[$nome]
            Durata      = $durata
            Esito       = Format-FiDettaglio $p
        }
    }
    $c.LstPassi.ItemsSource = @($righePassi)
    $c.TxtTitoloPassi.Text = if ($null -ne $corrente) { "Passi della ripetizione $corrente" } else { 'Passi' }

    # Banner: what the user has to do next
    $avviso = ''
    if ($null -eq $script:Processo -and $null -ne $campagna) {
        $stati = @($campagna['repetitions'].Values | ForEach-Object { [string]$_['status'] })
        $fatte = @($stati | Where-Object { $_ -eq 'done' }).Count
        $inCorsoAltrove = @($campagna['repetitions'].Keys | Where-Object { $campagna['repetitions'][$_]['status'] -eq 'running' })
        if ($fatte -eq $stati.Count) {
            $avviso = 'Campagna completata: premi "Analizza risultati".'
        }
        elseif ($inCorsoAltrove.Count -gt 0) {
            $avviso = "La ripetizione $($inCorsoAltrove[0]) risulta in corso ma questa finestra non sta eseguendo nulla: se non c'e un altro script attivo e stata interrotta. Ripristina lo snapshot '$($c.TxtSnapshot.Text)' dall'host e premi Avvia: verra rifatta da capo."
        }
        elseif (@($stati | Where-Object { $_ -in @('failed', 'blocked_not_clean') }).Count -gt 0) {
            $avviso = "Una ripetizione si e fermata (vedi il log). Ripristina lo snapshot '$($c.TxtSnapshot.Text)' dall'host, riapri questa finestra e premi di nuovo Avvia."
        }
        elseif ($fatte -gt 0) {
            $avviso = "Ripetizione completata ($fatte di $($stati.Count)). Ora ripristina lo snapshot '$($c.TxtSnapshot.Text)' dall'host, poi rilancia lo stesso comando nella VM e premi Avvia."
        }
    }
    $c.TxtAvviso.Text = $avviso
    $c.BrdAvviso.Visibility = if ($avviso) { 'Visible' } else { 'Collapsed' }
}

function Read-FiLogTail {
    if (-not $script:LogFile -or -not (Test-Path -LiteralPath $script:LogFile)) { return }
    $fs = New-Object System.IO.FileStream($script:LogFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        if ($fs.Length -le $script:LogPos) { return }
        [void]$fs.Seek($script:LogPos, [System.IO.SeekOrigin]::Begin)
        $lettore = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
        $nuovo = $lettore.ReadToEnd()
        $script:LogPos = $fs.Length
        if ($nuovo) {
            $c.TxtLog.AppendText($nuovo)
            $c.TxtLog.ScrollToEnd()
        }
    }
    finally { $fs.Dispose() }
}

function Set-FiBusy {
    param([bool]$Occupato, [string]$Messaggio)
    foreach ($b in @($c.BtnPiano, $c.BtnAvvia, $c.BtnAnalizza)) { $b.IsEnabled = -not $Occupato }
    foreach ($t in @($c.TxtOutput, $c.TxtSnapshot, $c.TxtHk)) { $t.IsEnabled = -not $Occupato }
    $c.TxtStato.Text = $Messaggio
}

# ---------------------------------------------------------------------------
# Child process: the existing scripts run hidden, output goes to a log file
# ---------------------------------------------------------------------------

function ConvertTo-FiQuoted {
    param([string]$Testo)
    return "'" + ($Testo -replace "'", "''") + "'"
}

function Start-FiScript {
    param([string]$Script, [string]$Argomenti, [string]$Attivita)

    $script:LogFile = Join-Path $env:TEMP ("fi-ui-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $script:LogPos = 0
    $percorso = Join-Path $script:CartellaScript $Script
    $log = ConvertTo-FiQuoted $script:LogFile
    # A terminating error (e.g. the guard refusing) leaves the pipeline: catch it so it reaches the log too
    $comando = "try { & $(ConvertTo-FiQuoted $percorso) $Argomenti *>&1 | Out-File -LiteralPath $log -Encoding UTF8 -Width 300 } " +
               "catch { ('ERRORE: ' + `$_.Exception.Message) | Out-File -LiteralPath $log -Encoding UTF8 -Width 300 -Append; exit 1 }"

    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = 'powershell.exe'
    $info.Arguments = "-NoProfile -ExecutionPolicy Bypass -Command `"$($comando -replace '"', '\"')`""
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $script:Processo = [System.Diagnostics.Process]::Start($info)
    $script:Attivita = $Attivita

    $c.TxtLog.AppendText("`r`n===== $Attivita - $(Get-Date -Format 'HH:mm:ss') =====`r`n")
    Set-FiBusy $true "$Attivita in corso..."
    $c.BrdAvviso.Visibility = 'Collapsed'
}

function Get-FiCampaignArgs {
    $a = "-OutputDirectory $(ConvertTo-FiQuoted $c.TxtOutput.Text.Trim()) -VmSnapshotName $(ConvertTo-FiQuoted $c.TxtSnapshot.Text.Trim()) -Repetitions $Repetitions"
    if ($c.TxtHk.Text.Trim()) { $a += " -HardeningKittyPath $(ConvertTo-FiQuoted $c.TxtHk.Text.Trim())" }
    return $a
}

function Test-FiOutputReady {
    if (-not $c.TxtOutput.Text.Trim()) {
        [void][System.Windows.MessageBox]::Show('Indica prima la cartella dei risultati (condivisa con l''host).', $finestra.Title, 'OK', 'Warning')
        return $false
    }
    return $true
}

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(800)
$timer.Add_Tick({
    try {
        Read-FiLogTail
        if ($null -ne $script:Processo -and $script:Processo.HasExited) {
            Read-FiLogTail
            $codice = $script:Processo.ExitCode
            $fatto = $script:Attivita
            $script:Processo = $null
            Set-FiBusy $false "$fatto terminato (codice $codice) alle $(Get-Date -Format 'HH:mm:ss')"
            Update-FiChecks
            if ($fatto -eq 'Analisi') {
                $summary = Join-Path $c.TxtOutput.Text.Trim() 'summary.md'
                if (Test-Path -LiteralPath $summary) { Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$summary`"" }
            }
        }
        Update-FiCampaignView
    }
    catch {
        $c.TxtStato.Text = "Aggiornamento vista: $($_.Exception.Message)"
    }
})

# ---------------------------------------------------------------------------
# Buttons
# ---------------------------------------------------------------------------

$c.BtnPiano.Add_Click({
    if (-not (Test-FiOutputReady)) { return }
    Start-FiScript -Script 'Run-Campaign.ps1' -Argomenti "$(Get-FiCampaignArgs) -PlanOnly" -Attivita 'Piano'
})

$c.BtnAvvia.Add_Click({
    if (-not (Test-FiOutputReady)) { return }
    Update-FiChecks
    $guasti = @(Resolve-FiFaultIds -Controls @('All')).Count
    $msg = "Avviare la prossima ripetizione?`r`n`r`n" +
           "- verranno iniettati $guasti guasti in questa VM`r`n" +
           "- poi scansione, Auto-Fix Tutti, rollback e snapshot di stato`r`n" +
           "- dura parecchi minuti: non chiudere la VM`r`n`r`n" +
           "Al termine dovrai ripristinare lo snapshot '$($c.TxtSnapshot.Text.Trim())' dall'host.`r`n" +
           "Lo script verifica comunque VM, file di consenso e privilegi prima di toccare qualcosa."
    $scelta = [System.Windows.MessageBox]::Show($msg, $finestra.Title, 'YesNo', 'Question')
    if ($scelta -ne 'Yes') { return }
    Start-FiScript -Script 'Run-Campaign.ps1' -Argomenti "$(Get-FiCampaignArgs) -Confirm:`$false" -Attivita 'Ripetizione'
})

$c.BtnAnalizza.Add_Click({
    if (-not (Test-FiOutputReady)) { return }
    Start-FiScript -Script 'Analyze-Campaign.ps1' -Argomenti "-CampaignDirectory $(ConvertTo-FiQuoted $c.TxtOutput.Text.Trim())" -Attivita 'Analisi'
})

$c.BtnApri.Add_Click({
    $out = $c.TxtOutput.Text.Trim()
    if ($out -and (Test-Path -LiteralPath $out)) { Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$out`"" }
})

$c.TxtOutput.Add_LostFocus({ Update-FiChecks; Update-FiCampaignView })

$finestra.Add_Closing({
    param($s, $e)
    if ($null -ne $script:Processo -and -not $script:Processo.HasExited) {
        $r = [System.Windows.MessageBox]::Show("$($script:Attivita) ancora in corso.`r`nSe chiudi la finestra lo script continua in background fino alla fine (non viene interrotto a meta).`r`nChiudere comunque?", $finestra.Title, 'YesNo', 'Warning')
        if ($r -ne 'Yes') { $e.Cancel = $true }
    }
})

Update-FiChecks
Update-FiCampaignView
Set-FiBusy $false 'Pronto'

if ($ScreenshotPath) {
    # Documentation mode: render off-screen, save the PNG, close; nothing is run
    $finestra.WindowStartupLocation = 'Manual'
    $finestra.Left = -10000
    $finestra.Top = -10000
    $finestra.ShowInTaskbar = $false
    $finestra.Add_ContentRendered({
        # Render the client content only: the window frame is not part of the visual tree
        $contenuto = $finestra.Content
        $bitmap = New-Object System.Windows.Media.Imaging.RenderTargetBitmap([int]$contenuto.ActualWidth, [int]$contenuto.ActualHeight, 96, 96, [System.Windows.Media.PixelFormats]::Pbgra32)
        $bitmap.Render($contenuto)
        $encoder = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
        $encoder.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
        $stream = [System.IO.File]::Create($ScreenshotPath)
        try { $encoder.Save($stream) } finally { $stream.Dispose() }
        $finestra.Close()
    })
    [void]$finestra.ShowDialog()
    return
}

$timer.Start()
[void]$finestra.ShowDialog()
$timer.Stop()
