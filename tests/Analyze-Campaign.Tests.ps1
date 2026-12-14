<#
.SYNOPSIS
    Pester 5 - Analyze-Campaign.ps1 on a small synthetic campaign with known answers.

.DESCRIPTION
    Two repetitions, hand-made files (ground truth, scans, autofix, snapshots, HardeningKitty CSV):
    - HOME-NET-003: rep 1 detected, fixed and rolled back; rep 2 missed  -> TP/FN, inconsistent
    - HOME-SYS-006: missed in both repetitions                           -> FN
    - HOME-SEC-002: detected, fix pending reboot, rollback incomplete,
                    HardeningKitty disagrees                              -> pending_reboot, rollback no, discorde
    - HOME-SEC-008: manual (not injected) but fails after injection       -> FP
    - HOME-NET-002: baseline already faulty                               -> non_misurabile
    - HOME-FIL-005-NEG: negative probe stays undetected                    -> NEG_non_rilevato
#>

Set-StrictMode -Version 2

Describe 'Analyze-Campaign su una campagna sintetica' {

    BeforeAll {
        $script:Analizzatore = Join-Path (Split-Path -Parent $PSScriptRoot) 'Analyze-Campaign.ps1'
        $script:Campagna = Join-Path $TestDrive 'campagna'

        function Write-Fixture {
            param([string]$Path, $Object)
            [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $Path))
            [System.IO.File]::WriteAllText($Path, ($Object | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
        }

        function New-Guasto {
            param([string]$Id, [string]$State, [bool]$GiaGuasto = $false)
            return [ordered]@{
                id = $Id; state = $State; baseline_already_faulty = $GiaGuasto
                expected_collateral = @(); expected_collateral_possible = @(); changes = @()
            }
        }

        function New-Scan {
            param([hashtable]$Stati)
            $risultati = @()
            foreach ($k in $Stati.Keys) {
                $v = $Stati[$k]
                $risultati += [ordered]@{ control_id = $k; status = $v[0]; config_status = $v[1]; effective_status = $v[2] }
            }
            return [ordered]@{ results = $risultati }
        }

        function New-Snapshot {
            param([int]$Net003, [int]$Ppl)
            return [ordered]@{
                targets = [ordered]@{
                    'reg:HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast' = [ordered]@{ kind = 'registry'; faults = @('HOME-NET-003'); value = [ordered]@{ value = $Net003 }; info = $null; error = $null }
                    'reg:HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL'                   = [ordered]@{ kind = 'registry'; faults = @('HOME-SEC-002'); value = [ordered]@{ value = $Ppl }; info = $null; error = $null }
                }
            }
        }

        Write-Fixture -Path (Join-Path $script:Campagna 'campaign.json') -Object ([ordered]@{
            campaign_id = 'test'
            parameters  = [ordered]@{ mode = 'All'; faults = @('x'); restore_point = $true; vm_snapshot_name = 'hardened'; hardeningkitty_path = 'C:\hk' }
            repetitions = [ordered]@{ '01' = [ordered]@{ status = 'done' }; '02' = [ordered]@{ status = 'done' } }
        })

        foreach ($rep in @('01', '02')) {
            $dir = Join-Path $script:Campagna "rep-$rep"
            $net003Rilevato = ($rep -eq '01')

            Write-Fixture -Path (Join-Path $dir 'ground_truth.json') -Object ([ordered]@{
                machine = [ordered]@{ manufacturer = 'QEMU'; model = 'Standard PC'; edition = 'Pro'; edition_id = 'Professional'; build = '26100.1'; language = 'it-IT' }
                faults  = [ordered]@{
                    'HOME-NET-003'     = New-Guasto 'HOME-NET-003' 'injected'
                    'HOME-SYS-006'     = New-Guasto 'HOME-SYS-006' 'injected'
                    'HOME-SEC-002'     = New-Guasto 'HOME-SEC-002' 'injected'
                    'HOME-SEC-008'     = New-Guasto 'HOME-SEC-008' 'manual_pending'
                    'HOME-NET-002'     = New-Guasto 'HOME-NET-002' 'injected' $true
                    'HOME-FIL-005-NEG' = New-Guasto 'HOME-FIL-005-NEG' 'injected'
                }
            })

            Write-Fixture -Path (Join-Path $dir 'scan-clean.json') -Object (New-Scan @{
                'HOME-NET-003' = @('superato', $null, $null); 'HOME-SYS-006' = @('superato', $null, $null)
                'HOME-SEC-002' = @('superato', $null, $null); 'HOME-SEC-008' = @('superato', $null, $null)
                'HOME-NET-002' = @('fallito', 'fallito', 'fallito'); 'HOME-FIL-005' = @('superato', $null, $null)
            })
            Write-Fixture -Path (Join-Path $dir 'scan-injected.json') -Object (New-Scan @{
                'HOME-NET-003' = @($(if ($net003Rilevato) { 'fallito' } else { 'superato' }), $null, $null); 'HOME-SYS-006' = @('superato', $null, $null)
                'HOME-SEC-002' = @('fallito', $null, $null); 'HOME-SEC-008' = @('fallito', $null, $null)
                'HOME-NET-002' = @('fallito', 'fallito', 'fallito'); 'HOME-FIL-005' = @('superato', $null, $null)
            })
            Write-Fixture -Path (Join-Path $dir 'scan-fixed.json') -Object (New-Scan @{
                'HOME-NET-003' = @('superato', $null, $null); 'HOME-SEC-002' = @('superato', $null, $null)
            })
            Write-Fixture -Path (Join-Path $dir 'scan-rolledback.json') -Object (New-Scan @{
                'HOME-NET-003' = @('fallito', $null, $null); 'HOME-SEC-002' = @('superato', $null, $null)
            })

            $richiesti = @('HOME-SEC-002')
            $esiti = @([ordered]@{ ControlId = 'HOME-SEC-002'; Status = 'PendingReboot' })
            if ($net003Rilevato) {
                $richiesti += 'HOME-NET-003'
                $esiti += [ordered]@{ ControlId = 'HOME-NET-003'; Status = 'Fixed' }
            }
            Write-Fixture -Path (Join-Path $dir 'autofix.json') -Object ([ordered]@{
                requested_ids = $richiesti
                report        = [ordered]@{ BackupPath = 'Z:\backups\rollback_x.json'; Results = $esiti }
            })

            Write-Fixture -Path (Join-Path $dir 'snapshot-clean.json') -Object (New-Snapshot -Net003 0 -Ppl 1)
            Write-Fixture -Path (Join-Path $dir 'snapshot-injected.json') -Object (New-Snapshot -Net003 1 -Ppl 0)
            Write-Fixture -Path (Join-Path $dir 'snapshot-rolledback.json') -Object (New-Snapshot -Net003 1 -Ppl 1)

            $csv = "`"ID`",`"Category`",`"Name`",`"Severity`",`"Result`",`"Recommended`",`"TestResult`",`"SeverityFinding`"`r`n" +
                   "`"1601`",`"MS`",`"LLMNR`",`"Passed`",`"0`",`"0`",`"Passed`",`"`"`r`n" +
                   "`"1858`",`"MS`",`"RunAsPPL`",`"Medium`",`"1`",`"2`",`"Failed`",`"`"`r`n"
            [System.IO.File]::WriteAllText((Join-Path $dir 'hk-after-machine.csv'), $csv)
        }

        $script:Esito = & $script:Analizzatore -CampaignDirectory $script:Campagna
        $script:Righe = @(Import-Csv -LiteralPath (Join-Path $script:Campagna 'results.csv'))

        function Get-Riga {
            param([string]$Rep, [string]$Fault)
            return @($script:Righe | Where-Object { $_.repetition -eq $Rep -and $_.fault_id -eq $Fault })[0]
        }
    }

    It 'Scrive results.csv e summary.md' {
        Test-Path -LiteralPath (Join-Path $script:Campagna 'results.csv') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:Campagna 'summary.md') | Should -BeTrue
        [System.IO.File]::ReadAllText((Join-Path $script:Campagna 'summary.md')) | Should -Match 'Tasso di rilevamento'
    }

    It 'Classifica TP e FN' {
        (Get-Riga '01' 'HOME-NET-003').detection | Should -Be 'TP'
        (Get-Riga '02' 'HOME-NET-003').detection | Should -Be 'FN'
        (Get-Riga '01' 'HOME-SYS-006').detection | Should -Be 'FN'
        (Get-Riga '01' 'HOME-SEC-002').detection | Should -Be 'TP'
    }

    It 'Calcola il tasso di rilevamento sui soli casi misurabili' {
        # TP: NET-003 rep1, SEC-002 x2; FN: NET-003 rep2, SYS-006 x2
        $script:Esito.Detection | Should -Match '^3/6 '
    }

    It 'Esclude la baseline gia guasta e segnala i falsi positivi' {
        (Get-Riga '01' 'HOME-NET-002').detection | Should -Be 'non_misurabile'
        (Get-Riga '01' 'HOME-SEC-008').detection | Should -Be 'FP'
        $script:Esito.FalsePositives | Should -Be 2
    }

    It 'Valuta la sonda negativa' {
        (Get-Riga '01' 'HOME-FIL-005-NEG').detection | Should -Be 'NEG_non_rilevato'
    }

    It 'Distingue corretto e pending reboot' {
        (Get-Riga '01' 'HOME-NET-003').correction | Should -Be 'corretto'
        (Get-Riga '01' 'HOME-SEC-002').correction | Should -Be 'pending_reboot'
    }

    It 'Verifica il rollback sugli snapshot' {
        (Get-Riga '01' 'HOME-NET-003').rollback_ok | Should -Be 'si'
        (Get-Riga '01' 'HOME-SEC-002').rollback_ok | Should -Be 'no'
        (Get-Riga '01' 'HOME-SEC-002').rollback_targets_diff | Should -Be '1'
    }

    It 'Confronta con HardeningKitty solo sulle righe con la stessa fonte' {
        (Get-Riga '01' 'HOME-NET-003').hk_vs_scanner | Should -Be 'concorde'
        (Get-Riga '01' 'HOME-SEC-002').hk_vs_scanner | Should -Be 'discorde'
    }

    It 'Rileva l incoerenza tra ripetizioni' {
        (Get-Riga '01' 'HOME-NET-003').consistent_across_reps | Should -Be 'False'
        (Get-Riga '01' 'HOME-SYS-006').consistent_across_reps | Should -Be 'True'
    }
}
