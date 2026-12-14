<#
.SYNOPSIS
    Pester 5 - the snapshot side of the fault-injection campaign must be read-only.

.DESCRIPTION
    Uses the AST (same approach as tests/ReadOnly.Tests.ps1) on FaultInjection.State.ps1,
    Get-StateSnapshot.ps1 and Analyze-Campaign.ps1:
    - no command with a modifying verb, no dynamic/remote execution, no native executables
    - neither file loads FaultInjection.Common.ps1 (where the writers live)
    It also checks the manifest: every catalog control has a fault, every fault has at least one
    snapshot target, and every target kind has a reader in Read-FiTarget.
#>

Set-StrictMode -Version 2

Describe 'Campagna fault injection: lato snapshot in sola lettura' {

    BeforeAll {
        $cartella = Split-Path -Parent $PSScriptRoot
        $fileSolaLettura = @(
            (Join-Path $cartella 'FaultInjection.State.ps1'),
            (Join-Path $cartella 'Get-StateSnapshot.ps1'),
            (Join-Path $cartella 'Analyze-Campaign.ps1')
        )

        $verbiVietati = @(
            'Set', 'New', 'Remove', 'Enable', 'Disable', 'Add', 'Clear', 'Start', 'Stop', 'Restart',
            'Install', 'Uninstall', 'Register', 'Unregister', 'Update', 'Rename', 'Move', 'Copy',
            'Suspend', 'Resume', 'Restore', 'Reset', 'Grant', 'Revoke', 'Initialize'
        )
        $comandiVietati = @('Invoke-Expression', 'iex', 'Invoke-Command', 'Invoke-CimMethod', 'Invoke-WmiMethod')

        # Allowed exceptions (in-memory only):
        # - New-Object: .NET objects (SecurityIdentifier, UTF8Encoding, ArrayList)
        # - Add-Type: compiles the NetUserModalsGet reader type in memory
        # - Set-StrictMode: interpreter configuration
        # - Add-Member: adds a property to an in-memory result row (Analyze-Campaign.ps1)
        $eccezioni = @('New-Object', 'Add-Type', 'Set-StrictMode', 'Add-Member')

        function Get-ComandiAst {
            param([string]$Percorso)
            $errori = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($Percorso, [ref]$null, [ref]$errori)
            return @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        }
    }

    It 'I file della campagna sono sintatticamente validi' {
        $erroriSintassi = @()
        foreach ($f in @(Get-ChildItem -Path (Split-Path -Parent $PSScriptRoot) -Filter '*.ps1')) {
            $errori = $null
            [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errori) | Out-Null
            foreach ($e in @($errori)) { $erroriSintassi += "$($f.Name):$($e.Extent.StartLineNumber) - $($e.Message)" }
        }
        $erroriSintassi.Count | Should -Be 0 -Because ($erroriSintassi -join "`n")
    }

    It 'State.ps1, Get-StateSnapshot.ps1 e Analyze-Campaign.ps1 non usano comandi che modificano il sistema' {
        $violazioni = @()
        foreach ($percorso in $fileSolaLettura) {
            $nomeFile = Split-Path -Leaf $percorso
            foreach ($cmd in (Get-ComandiAst -Percorso $percorso)) {
                $nome = $cmd.GetCommandName()
                if (-not $nome) { continue }
                if ($eccezioni -contains $nome) { continue }
                if ($comandiVietati -contains $nome) {
                    $violazioni += "${nomeFile}:$($cmd.Extent.StartLineNumber) - $nome (vietato)"
                    continue
                }
                if ($nome -like '*.exe') {
                    $violazioni += "${nomeFile}:$($cmd.Extent.StartLineNumber) - $nome (eseguibile nativo)"
                    continue
                }
                $parti = $nome -split '-', 2
                if ($parti.Count -ge 2 -and $verbiVietati -contains $parti[0]) {
                    $violazioni += "${nomeFile}:$($cmd.Extent.StartLineNumber) - $nome (verbo '$($parti[0])' vietato)"
                }
            }
        }
        $violazioni.Count | Should -Be 0 -Because ($violazioni -join "`n")
    }

    It 'State.ps1, Get-StateSnapshot.ps1 e Analyze-Campaign.ps1 non caricano FaultInjection.Common.ps1' {
        $riferimenti = @()
        foreach ($percorso in $fileSolaLettura) {
            # Only real dot-source / call invocations count, not mentions in comments
            $caricamenti = @(Get-ComandiAst -Percorso $percorso | Where-Object {
                $_.InvocationOperator -in @('Dot', 'Ampersand') -and $_.Extent.Text -match 'FaultInjection\.Common'
            })
            if ($caricamenti.Count -gt 0) {
                $riferimenti += (Split-Path -Leaf $percorso)
            }
        }
        $riferimenti.Count | Should -Be 0 -Because "Caricano gli scrittori: $($riferimenti -join ', ')"
    }

    Context 'Manifesto dei target' {

        BeforeAll {
            . (Join-Path (Split-Path -Parent $PSScriptRoot) 'FaultInjection.State.ps1')
            $guasti = Get-FiFaultCatalog
            $targets = @(Get-FiStateTargets)
        }

        It 'Ogni controllo del catalogo ha almeno un guasto' {
            $mancanti = @((Get-FiControlCatalog).Keys | Where-Object { -not $guasti.Contains($_) })
            $mancanti.Count | Should -Be 0 -Because "Senza guasto: $($mancanti -join ', ')"
        }

        It 'Ogni guasto ha almeno un target nello snapshot' {
            $coperti = @($targets | ForEach-Object { $_.Faults } | Select-Object -Unique)
            $senzaTarget = @($guasti.Keys | Where-Object { $coperti -notcontains $_ })
            $senzaTarget.Count | Should -Be 0 -Because "Senza target: $($senzaTarget -join ', ')"
        }

        It 'Ogni tipo di target ha un lettore in Read-FiTarget' {
            $funzione = (Get-Command -Name 'Read-FiTarget').ScriptBlock.Ast
            $switch = $funzione.Find({ param($n) $n -is [System.Management.Automation.Language.SwitchStatementAst] }, $true)
            $tipiGestiti = @($switch.Clauses | ForEach-Object { [string]$_.Item1.Value })
            $nonGestiti = @($targets | ForEach-Object { $_.Kind } | Select-Object -Unique | Where-Object { $tipiGestiti -notcontains $_ })
            $nonGestiti.Count | Should -Be 0 -Because "Tipi senza lettore: $($nonGestiti -join ', ')"
        }

        It 'I nomi dei target sono unici' {
            $doppi = @($targets | Group-Object Target | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
            $doppi.Count | Should -Be 0 -Because "Duplicati: $($doppi -join ', ')"
        }
    }
}
