<#
.SYNOPSIS
    Simple injection-only window: disables the 64 Windows controls in a test VM, nothing else.

.DESCRIPTION
    Standalone front-end for Inject-Faults.ps1. It does NOT include or download the scanner: you
    inject the faults here, then open your own scanner separately to detect and fix them.
    Shows the safety checks, the list of faults with their state (from ground_truth.json), and runs
    the injector in a hidden process while tailing its log. Only the injector changes the system;
    its guard (VM + C:\FAULT_INJECTION_OK.txt + elevation + -Confirm) stays the only way in.

.PARAMETER GroundTruthPath
    Where Inject-Faults.ps1 writes ground_truth.json (default: next to this script).

.EXAMPLE
    .\Inject-UI.ps1
#>

[CmdletBinding()]
param(
    [string]$GroundTruthPath = '',
    [string]$ScreenshotPath = ''
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne [System.Threading.ApartmentState]::STA) {
    $argomenti = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$($MyInvocation.MyCommand.Path)`"")
    if ($GroundTruthPath) { $argomenti += @('-GroundTruthPath', "`"$GroundTruthPath`"") }
    if ($ScreenshotPath) { $argomenti += @('-ScreenshotPath', "`"$ScreenshotPath`"") }
    Start-Process -FilePath 'powershell.exe' -ArgumentList ($argomenti -join ' ') -Wait
    return
}

. (Join-Path $PSScriptRoot 'FaultInjection.State.ps1')
. (Join-Path $PSScriptRoot 'FaultInjection.Common.ps1')
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

if ([string]::IsNullOrWhiteSpace($GroundTruthPath)) {
    $GroundTruthPath = Join-Path $PSScriptRoot 'ground_truth.json'
}
$script:CartellaScript = $PSScriptRoot
$script:Processo = $null
$script:LogFile = $null
$script:LogPos = 0

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Fault Injection - disattiva i 64 controlli (solo VM)" Width="1120" Height="760"
        MinWidth="860" MinHeight="560" WindowStartupLocation="CenterScreen"
        Background="#0B0F19" FontFamily="Segoe UI" FontSize="13" Foreground="#F1F5F9">
  <Window.Resources>
    <Style TargetType="Button">
      <Setter Property="Background" Value="#1E293B"/><Setter Property="Foreground" Value="#F1F5F9"/>
      <Setter Property="BorderBrush" Value="#334155"/><Setter Property="Padding" Value="14,7"/>
      <Setter Property="Margin" Value="0,0,8,0"/><Setter Property="Cursor" Value="Hand"/>
    </Style>
    <Style TargetType="ListView"><Setter Property="Background" Value="#111827"/><Setter Property="Foreground" Value="#F1F5F9"/><Setter Property="BorderBrush" Value="#1E293B"/></Style>
    <Style TargetType="GridViewColumnHeader"><Setter Property="Background" Value="#1E293B"/><Setter Property="Foreground" Value="#94A3B8"/><Setter Property="Padding" Value="8,4"/><Setter Property="HorizontalContentAlignment" Value="Left"/></Style>
  </Window.Resources>
  <Border Background="#0B0F19" Padding="16">
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="1*"/><RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <StackPanel Grid.Row="0" Margin="0,0,0,10">
      <TextBlock Text="Disattiva i controlli di sicurezza di Windows" FontSize="20" FontWeight="SemiBold"/>
      <TextBlock Text="Rende insicura questa VM, un controllo alla volta. Poi apri il TUO scanner per vedere se li rileva e correggerli. Per tornare indietro: ripristina lo snapshot della VM." Foreground="#94A3B8" TextWrapping="Wrap" Margin="0,2,0,0"/>
    </StackPanel>

    <WrapPanel Grid.Row="1" Margin="0,0,0,10">
      <Border x:Name="ChipVm" CornerRadius="10" Padding="10,3" Margin="0,0,6,4" BorderThickness="1"><TextBlock x:Name="TxtVm"/></Border>
      <Border x:Name="ChipMarker" CornerRadius="10" Padding="10,3" Margin="0,0,6,4" BorderThickness="1"><TextBlock x:Name="TxtMarker"/></Border>
      <Border x:Name="ChipAdmin" CornerRadius="10" Padding="10,3" Margin="0,0,6,4" BorderThickness="1"><TextBlock x:Name="TxtAdmin"/></Border>
      <Border x:Name="ChipTamper" CornerRadius="10" Padding="10,3" Margin="0,0,6,4" BorderThickness="1"><TextBlock x:Name="TxtTamper"/></Border>
      <Border x:Name="ChipStato" CornerRadius="10" Padding="10,3" Margin="0,0,6,4" BorderThickness="1" Background="#1E293B" BorderBrush="#334155"><TextBlock x:Name="TxtStatoChip"/></Border>
    </WrapPanel>

    <TextBlock Grid.Row="2" Text="Controlli (64) + sonde di controllo negativo (5)" FontWeight="SemiBold" Margin="0,0,0,4"/>
    <ListView Grid.Row="3" x:Name="LstGuasti">
      <ListView.View>
        <GridView>
          <GridViewColumn Header="" Width="40" DisplayMemberBinding="{Binding Icona}"/>
          <GridViewColumn Header="ID" Width="150" DisplayMemberBinding="{Binding Id}"/>
          <GridViewColumn Header="Categoria" Width="130" DisplayMemberBinding="{Binding Categoria}"/>
          <GridViewColumn Header="Tipo" Width="46" DisplayMemberBinding="{Binding Tipo}"/>
          <GridViewColumn Header="Guasto iniettato" Width="430" DisplayMemberBinding="{Binding Guasto}"/>
          <GridViewColumn Header="Stato" Width="150" DisplayMemberBinding="{Binding Stato}"/>
        </GridView>
      </ListView.View>
    </ListView>

    <Border Grid.Row="4" x:Name="BrdAvviso" Background="#0B2A1A" BorderBrush="#10B981" BorderThickness="1" CornerRadius="6" Padding="10,6" Margin="0,10,0,0" Visibility="Collapsed">
      <TextBlock x:Name="TxtAvviso" Foreground="#6EE7B7" TextWrapping="Wrap" FontWeight="SemiBold"/>
    </Border>

    <DockPanel Grid.Row="5" Margin="0,10,0,0">
      <TextBlock DockPanel.Dock="Top" Text="Log" FontWeight="SemiBold" Margin="0,0,0,4"/>
      <TextBox x:Name="TxtLog" IsReadOnly="True" FontFamily="Consolas" FontSize="12" Background="#060911" Foreground="#F1F5F9" VerticalScrollBarVisibility="Auto" TextWrapping="NoWrap"/>
    </DockPanel>

    <DockPanel Grid.Row="6" Margin="0,12,0,0">
      <StackPanel Orientation="Horizontal" DockPanel.Dock="Left">
        <Button x:Name="BtnTutti" Content="Inietta tutti i guasti" Background="#3B82F6" BorderBrush="#3B82F6" Foreground="#FFFFFF"/>
        <Button x:Name="BtnSingolo" Content="Inietta il guasto selezionato"/>
        <Button x:Name="BtnAggiorna" Content="Aggiorna stato"/>
      </StackPanel>
      <TextBlock x:Name="TxtStato" VerticalAlignment="Center" HorizontalAlignment="Right" Foreground="#94A3B8"/>
    </DockPanel>
  </Grid>
  </Border>
</Window>
'@

$finestra = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$c = @{}
foreach ($n in @('ChipVm','TxtVm','ChipMarker','TxtMarker','ChipAdmin','TxtAdmin','ChipTamper','TxtTamper','ChipStato','TxtStatoChip','LstGuasti','BrdAvviso','TxtAvviso','TxtLog','BtnTutti','BtnSingolo','BtnAggiorna','TxtStato')) {
    $c[$n] = $finestra.FindName($n)
}

$guasti = Get-FiFaultCatalog
$controlli = Get-FiControlCatalog

function Set-FiChip {
    param($Bordo, $Testo, [string]$Messaggio, [ValidateSet('ok','ko','warn','info')][string]$Livello)
    $col = @{ ok=@('#064E3B','#10B981','#6EE7B7'); ko=@('#7F1D1D','#EF4444','#FCA5A5'); warn=@('#422006','#F59E0B','#FCD34D'); info=@('#1E293B','#334155','#CBD5E1') }
    $conv = New-Object System.Windows.Media.BrushConverter
    $Bordo.Background = $conv.ConvertFromString($col[$Livello][0])
    $Bordo.BorderBrush = $conv.ConvertFromString($col[$Livello][1])
    $Testo.Foreground = $conv.ConvertFromString($col[$Livello][2])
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
    elseif ($tp) { Set-FiChip $c.ChipTamper $c.TxtTamper 'Tamper Protection ATTIVA (guasti Defender rifiutati)' 'ko' }
    else { Set-FiChip $c.ChipTamper $c.TxtTamper 'Tamper Protection disattivata' 'ok' }
}

function Get-FiGroundTruthStates {
    if (-not (Test-Path -LiteralPath $GroundTruthPath -PathType Leaf)) { return @{} }
    try {
        $gt = ConvertTo-FiHashtable ([System.IO.File]::ReadAllText($GroundTruthPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json)
        $m = @{}
        foreach ($id in $gt['faults'].Keys) { $m[$id] = [string]$gt['faults'][$id]['state'] }
        return $m
    }
    catch { return @{} }
}

function Update-FiList {
    $stati = Get-FiGroundTruthStates
    $righe = foreach ($m in $guasti.Values) {
        $stato = if ($stati.ContainsKey($m.Id)) { $stati[$m.Id] } else { '' }
        $icona = switch -Wildcard ($stato) { 'injected*' { '[X]' } 'manual*' { '[M]' } 'not_injectable' { '[-]' } 'error' { '[!]' } default { '[ ]' } }
        $etichetta = switch -Wildcard ($stato) {
            'injected'                { 'iniettato' }
            'injected_pending_reboot' { 'iniettato (riavvio)' }
            'manual_pending'          { 'solo a mano' }
            'not_injectable'          { 'non iniettabile' }
            'error'                   { 'errore' }
            default                   { if ($m.Type -eq 'M') { 'a mano' } elseif ($m.Type -eq 'N') { 'non iniettabile' } else { 'non iniettato' } }
        }
        [PSCustomObject]@{
            Id = $m.Id; Tipo = $m.Type; Guasto = $m.Description; Icona = $icona; Stato = $etichetta
            Categoria = $(if ($controlli.Contains($m.Control)) { [string]$controlli[$m.Control].category } else { '' })
        }
    }
    $c.LstGuasti.ItemsSource = @($righe)
    $iniettati = @($stati.Values | Where-Object { $_ -like 'injected*' }).Count
    Set-FiChip $c.ChipStato $c.TxtStatoChip "Iniettati: $iniettati" 'info'

    if ($iniettati -gt 0 -and $null -eq $script:Processo) {
        $c.TxtAvviso.Text = "$iniettati guasti iniettati. Ora apri il TUO scanner nella VM: controlla che li rilevi come falliti, poi correggili. Per ricominciare da capo ripristina lo snapshot della VM."
        $c.BrdAvviso.Visibility = 'Visible'
    }
    else { $c.BrdAvviso.Visibility = 'Collapsed' }
}

function Read-FiLogTail {
    if (-not $script:LogFile -or -not (Test-Path -LiteralPath $script:LogFile)) { return }
    $fs = New-Object System.IO.FileStream($script:LogFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        if ($fs.Length -le $script:LogPos) { return }
        [void]$fs.Seek($script:LogPos, [System.IO.SeekOrigin]::Begin)
        $r = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
        $nuovo = $r.ReadToEnd(); $script:LogPos = $fs.Length
        if ($nuovo) { $c.TxtLog.AppendText($nuovo); $c.TxtLog.ScrollToEnd() }
    }
    finally { $fs.Dispose() }
}

function Set-FiBusy {
    param([bool]$Occupato, [string]$Messaggio)
    foreach ($b in @($c.BtnTutti, $c.BtnSingolo, $c.BtnAggiorna)) { $b.IsEnabled = -not $Occupato }
    $c.TxtStato.Text = $Messaggio
}

function Start-FiInjection {
    param([string]$Argomenti, [string]$Descrizione)
    $script:LogFile = Join-Path $env:TEMP ("fi-inject-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $script:LogPos = 0
    $q = { param($s) "'" + ($s -replace "'", "''") + "'" }
    $script = & $q (Join-Path $script:CartellaScript 'Inject-Faults.ps1')
    $log = & $q $script:LogFile
    $comando = "try { & $script $Argomenti -GroundTruthPath $(& $q $GroundTruthPath) *>&1 | Out-File -LiteralPath $log -Encoding UTF8 -Width 300 } catch { ('ERRORE: ' + `$_.Exception.Message) | Out-File -LiteralPath $log -Encoding UTF8 -Width 300 -Append; exit 1 }"
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = 'powershell.exe'
    $info.Arguments = "-NoProfile -ExecutionPolicy Bypass -Command `"$($comando -replace '"', '\"')`""
    $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    $script:Processo = [System.Diagnostics.Process]::Start($info)
    $c.TxtLog.AppendText("`r`n===== $Descrizione - $(Get-Date -Format 'HH:mm:ss') =====`r`n")
    Set-FiBusy $true "$Descrizione in corso..."
    $c.BrdAvviso.Visibility = 'Collapsed'
}

$c.BtnTutti.Add_Click({
    Update-FiChecks
    $g = Test-FiSafetyGuard
    if (-not $g.Passed) { [void][System.Windows.MessageBox]::Show(("Non si puo iniettare:`r`n- " + ($g.Reasons -join "`r`n- ")), $finestra.Title, 'OK', 'Warning'); return }
    $n = @(Resolve-FiFaultIds -Controls @('All')).Count
    $r = [System.Windows.MessageBox]::Show("Iniettare tutti i $n guasti in questa VM?`r`nPoi userai il tuo scanner per rilevarli e correggerli.`r`nPer annullare tutto: ripristina lo snapshot della VM.", $finestra.Title, 'YesNo', 'Question')
    if ($r -ne 'Yes') { return }
    Start-FiInjection -Argomenti "-Controls All -Mode All -Confirm:`$false" -Descrizione 'Iniezione di tutti i guasti'
})

$c.BtnSingolo.Add_Click({
    $sel = $c.LstGuasti.SelectedItem
    if ($null -eq $sel) { [void][System.Windows.MessageBox]::Show('Seleziona prima un guasto nella lista.', $finestra.Title, 'OK', 'Information'); return }
    Update-FiChecks
    $g = Test-FiSafetyGuard
    if (-not $g.Passed) { [void][System.Windows.MessageBox]::Show(("Non si puo iniettare:`r`n- " + ($g.Reasons -join "`r`n- ")), $finestra.Title, 'OK', 'Warning'); return }
    $r = [System.Windows.MessageBox]::Show("Iniettare il guasto $($sel.Id)?`r`n$($sel.Guasto)", $finestra.Title, 'YesNo', 'Question')
    if ($r -ne 'Yes') { return }
    Start-FiInjection -Argomenti "-Controls $($sel.Id) -Mode Single -Confirm:`$false" -Descrizione "Iniezione $($sel.Id)"
})

$c.BtnAggiorna.Add_Click({ Update-FiChecks; Update-FiList })

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(700)
$timer.Add_Tick({
    try {
        Read-FiLogTail
        if ($null -ne $script:Processo -and $script:Processo.HasExited) {
            Read-FiLogTail
            $codice = $script:Processo.ExitCode
            $script:Processo = $null
            Set-FiBusy $false "Iniezione terminata (codice $codice) alle $(Get-Date -Format 'HH:mm:ss')"
            Update-FiChecks; Update-FiList
        }
    }
    catch { $c.TxtStato.Text = "Aggiornamento: $($_.Exception.Message)" }
})

$finestra.Add_Closing({
    param($s, $e)
    if ($null -ne $script:Processo -and -not $script:Processo.HasExited) {
        $r = [System.Windows.MessageBox]::Show("Un'iniezione e in corso. Se chiudi, continua in background fino alla fine. Chiudere comunque?", $finestra.Title, 'YesNo', 'Warning')
        if ($r -ne 'Yes') { $e.Cancel = $true }
    }
})

Update-FiChecks
Update-FiList
Set-FiBusy $false 'Pronto'

if ($ScreenshotPath) {
    $finestra.WindowStartupLocation = 'Manual'; $finestra.Left = -10000; $finestra.Top = -10000; $finestra.ShowInTaskbar = $false
    $finestra.Add_ContentRendered({
        $ct = $finestra.Content
        $bmp = New-Object System.Windows.Media.Imaging.RenderTargetBitmap([int]$ct.ActualWidth, [int]$ct.ActualHeight, 96, 96, [System.Windows.Media.PixelFormats]::Pbgra32)
        $bmp.Render($ct)
        $enc = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
        $enc.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($bmp))
        $st = [System.IO.File]::Create($ScreenshotPath); try { $enc.Save($st) } finally { $st.Dispose() }
        $finestra.Close()
    })
    [void]$finestra.ShowDialog()
    return
}

$timer.Start()
[void]$finestra.ShowDialog()
$timer.Stop()
