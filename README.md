# Fault Injection for the Windows 11 Security Scanner

Injects known insecure configurations into a **Windows 11 test VM**, then checks whether the
[scanner](https://github.com/elvys9/Powershell-Vulnerability-Scanner) detects them, whether
**Auto-Fix Tutti** corrects them and whether the rollback restores the previous state.

> **VM only.** These scripts weaken Windows security on purpose. They refuse to run unless the
> machine is a VM (`KVM`, `QEMU` or `Virtual`), PowerShell runs as Administrator and the consent
> file `C:\FAULT_INJECTION_OK.txt` exists. The first launch creates that file for you after you
> type the computer name of the VM. Every change is undone by **restoring the VM snapshot**.

## ▶ Start — one command

Inside the VM, open **PowerShell → Run as Administrator** and paste:

```powershell
$c=(irm https://api.github.com/repos/elvys9/test/commits/main).sha; & ([scriptblock]::Create((irm "https://raw.githubusercontent.com/elvys9/test/$c/Start-FaultCampaign.ps1"))) -Commit $c -OutputDirectory Z:\campagna
```

Replace `Z:\campagna` with a folder **shared with the host** (results must survive the snapshot
restore). The command checks the VM first, downloads this repository, the scanner and
HardeningKitty at fixed versions into `C:\fi-campaign-src`, prints the versions in use and opens
the window.

**Same version in every repetition:** the first launch prints `campagna elvys9/test @ <hash>`.
From then on use that hash instead of reading the latest one:

```powershell
$c='<hash printed by the first launch>'; & ([scriptblock]::Create((irm "https://raw.githubusercontent.com/elvys9/test/$c/Start-FaultCampaign.ps1"))) -Commit $c -OutputDirectory Z:\campagna
```

The launcher also writes `launches.log` in the results folder and warns if the version changes.

---

## Before the first launch (once)

1. Install Windows 11 in a VM (KVM/QEMU recommended).
2. Windows Security → Virus & threat protection → Manage settings → **Tamper Protection = Off**
   (needed by the Defender faults; the scripts never bypass it).
3. Launch the command once: it asks you to type the computer name of the VM and creates the consent
   file `C:\FAULT_INJECTION_OK.txt` (nothing to download or copy by hand). Do it **before** taking
   the snapshot, so the file is already there after every restore.
4. Recommended: run the scanner's **Auto-Fix Tutti** once and reboot, so that the controls start
   from "passed" (otherwise about 12 faults are not measurable).
5. Take a VM snapshot from the host, e.g. `hardened`.
6. Share a folder from the host into the VM (e.g. `Z:\`).

Always work from the **VM console** (not RDP/WinRM) with the same Windows user that runs the scanner.

---

## The window

| Button | What it does |
|---|---|
| **Mostra piano** | shows faults, steps and repetitions; changes nothing |
| **Avvia prossima ripetizione** | after confirmation: clean snapshot → scan → HardeningKitty → **inject** → scan → **Auto-Fix Tutti** → scan → HardeningKitty → **rollback** → scan |
| **Analizza risultati** | writes `results.csv` and `summary.md` in the results folder and opens the summary |
| **Apri cartella** | opens the results folder |

**After every repetition** (the yellow banner says so): restore the VM snapshot from the host,
open PowerShell as Administrator in the VM, paste the command again and press
**Avvia prossima ripetizione**. When all repetitions are done, press **Analizza risultati**.

Options to append to the command: `-VmSnapshotName <name>` (default `hardened`),
`-Repetitions <n>` (default 3), `-NoHardeningKitty`, `-NoUi -Confirm:$false` (console only).

---

## Injector only — test one fault by hand

```powershell
$c=(irm https://api.github.com/repos/elvys9/test/commits/main).sha; & ([scriptblock]::Create((irm "https://raw.githubusercontent.com/elvys9/test/$c/Start-FaultCampaign.ps1"))) -Commit $c -PrepareOnly
```

This downloads and prepares everything, then leaves you in the campaign folder. Then:

```powershell
.\Inject-Faults.ps1 -List                                          # the 69 faults, changes nothing
.\Inject-Faults.ps1 -Controls HOME-NET-003 -Mode Single -Confirm   # inject one fault (asks for confirmation)
.\Inject-Faults.ps1 -Controls All -Mode All -Confirm:$false        # inject every fault, no prompts
```

Run the scanner and check that the control is reported as failed. What was changed (value
before/after) is in `ground_truth.json` in the same folder. To undo: restore the VM snapshot.

Other scripts in the same folder:

```powershell
.\Get-StateSnapshot.ps1 -Label clean                                        # read-only state snapshot
.\Run-Campaign.ps1 -OutputDirectory Z:\campagna -PlanOnly                   # campaign plan, changes nothing
.\Run-Campaign.ps1 -OutputDirectory Z:\campagna -Confirm:$false            # one repetition; add -HardeningKittyPath <folder> for the audits
.\Analyze-Campaign.ps1 -CampaignDirectory Z:\campagna                       # results.csv + summary.md
.\Start-CampaignUI.ps1 -OutputDirectory Z:\campagna                         # the window
```

Run them from the PowerShell prompt as shown (with `powershell.exe -File`, `-Confirm:$false`
arrives as text and the script refuses to start).

---

## If something stops

| Message | What to do |
|---|---|
| `AVVIO RIFIUTATO` / `CAMPAGNA RIFIUTATA` | read the reasons: not a VM or PowerShell not run as Administrator |
| `Per confermare che e una VM di test scrivi il nome del computer` | type the name shown in brackets exactly: the launcher creates `C:\FAULT_INJECTION_OK.txt` and goes on |
| `nome non confermato` | the typed name did not match; launch again |
| `Tamper Protection attiva` | turn it off by hand, take the VM snapshot again |
| `OutputDirectory ... disco di sistema` | use a folder shared with the host |
| `tracce di un'iniezione precedente` / `non e nello stato pulito` | restore the VM snapshot and launch again |
| `Versioni diverse dal lancio precedente` | use the fixed-hash command above |
| Defender blocks the download | download the repository on the host into the shared folder and run the scripts from there |

For a problem during a repetition, keep `campaign.json` and `rep-NN\transcript.txt` from the results folder.

---

## Contents

| File | Role |
|---|---|
| `Start-FaultCampaign.ps1` | one-command launcher (pinned versions, VM check, opens the window) |
| `Start-CampaignUI.ps1` | the window |
| `Inject-Faults.ps1` | one `Inject-<ID>` function per fault, writes `ground_truth.json` |
| `Run-Campaign.ps1` | one repetition per launch, resumable after each snapshot restore |
| `Get-StateSnapshot.ps1` | read-only snapshot of the 105 settings touched by injections and fixes |
| `Analyze-Campaign.ps1` | `results.csv` + `summary.md` |
| `FaultInjection.State.ps1`, `FaultInjection.Common.ps1` | shared code (read-only layer / guard and writers) |
| `tests/` | Pester tests (read-only checks, synthetic campaign) |
| [`docs/campagna_fault_injection.md`](https://github.com/elvys9/test/blob/main/docs/campagna_fault_injection.md) | method, fault list, metrics, limits |

The scripts expect to sit in `experiments/fault-injection` inside the scanner; the launcher builds
that layout automatically (scanner pinned at commit `d32eeda`).
