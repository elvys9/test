# Fault Injection — disable the Windows controls in a test VM

Disables the 64 Windows security controls checked by the
[scanner](https://github.com/elvys9/Powershell-Vulnerability-Scanner), one at a time, in a
**Windows 11 test VM**. You then open **your own scanner** to see whether it detects them and to
fix them. This repository is **only the injection part** — it does not contain or download the
scanner.

> **VM only.** These scripts weaken Windows security on purpose. They refuse to run unless the
> machine is a VM (`KVM`, `QEMU` or `Virtual`), PowerShell runs as Administrator and the consent
> file `C:\FAULT_INJECTION_OK.txt` exists. The first launch creates that file for you after you
> type the computer name of the VM. Every change is undone by **restoring the VM snapshot**.

## ▶ Start — one command

Inside the VM, open **PowerShell → Run as Administrator** and paste:

```powershell
$c=(irm https://api.github.com/repos/elvys9/test/commits/main).sha; & ([scriptblock]::Create((irm "https://raw.githubusercontent.com/elvys9/test/$c/Start-FaultCampaign.ps1"))) -Commit $c
```

It checks the VM first, downloads **only this repository** at a fixed version into
`C:\fi-campaign-src`, and opens the injection window. Then:

1. **Inietta tutti i guasti** (or pick one and **Inietta il guasto selezionato**) — this disables
   the controls in the VM.
2. Open **your scanner** in the VM: check that it reports the injected controls as failed, then use
   its Auto-Fix to correct them.
3. To start over, **restore the VM snapshot** from the host.

The window shows every control with its state (not injected / injected / manual). Nothing is scanned
or fixed here — that is your scanner's job.

---

## Before the first launch (once)

1. Install Windows 11 in a VM (KVM/QEMU recommended).
2. Windows Security → Virus & threat protection → Manage settings → **Tamper Protection = Off**
   (needed by the Defender faults; the scripts never bypass it).
3. Run the command once: it asks you to type the computer name of the VM and creates the consent
   file `C:\FAULT_INJECTION_OK.txt` (nothing to download or copy by hand).
4. Take a VM snapshot from the host, so you can roll back to a clean state.

Always work from the **VM console** (not RDP/WinRM) with the same Windows user that runs the scanner.

---

## Without the window (commands)

Prepare the files and drop into the folder:

```powershell
$c=(irm https://api.github.com/repos/elvys9/test/commits/main).sha; & ([scriptblock]::Create((irm "https://raw.githubusercontent.com/elvys9/test/$c/Start-FaultCampaign.ps1"))) -Commit $c -PrepareOnly
```

Then:

```powershell
.\Inject-Faults.ps1 -List                                          # the 69 faults, changes nothing
.\Inject-Faults.ps1 -Controls HOME-NET-003 -Mode Single -Confirm   # inject one fault (asks to confirm)
.\Inject-Faults.ps1 -Controls All -Mode All -Confirm:$false        # inject every fault, no prompts
```

What was changed (value before/after) is written to `ground_truth.json`. To undo: restore the VM
snapshot. These scripts are standalone — they do not need the scanner.

---

## Full automated campaign (optional)

For a reproducible measurement (inject → scan → Auto-Fix → rollback, with 3 repetitions and a
`summary.md`) the launcher can run the scanner itself. **Only this mode** downloads the scanner and
HardeningKitty:

```powershell
$c=(irm https://api.github.com/repos/elvys9/test/commits/main).sha; & ([scriptblock]::Create((irm "https://raw.githubusercontent.com/elvys9/test/$c/Start-FaultCampaign.ps1"))) -Commit $c -FullCampaign -OutputDirectory Z:\campagna
```

Method and metrics: [`docs/campagna_fault_injection.md`](docs/campagna_fault_injection.md).

---

## If something stops

| Message | What to do |
|---|---|
| `AVVIO RIFIUTATO` | read the reasons: not a VM, or PowerShell not run as Administrator |
| `Per confermare che e una VM di test scrivi il nome del computer` | type the name shown in brackets exactly; it creates `C:\FAULT_INJECTION_OK.txt` and goes on |
| `Tamper Protection ATTIVA` | turn it off by hand, then inject the Defender controls |
| execution policy blocks the scripts | the launcher sets `Bypass` for its process; for the loose commands run `Set-ExecutionPolicy -Scope Process Bypass -Force` first |
| Defender blocks the download | download this repository on the host into a shared folder and run `Inject-Faults.ps1` from there |

---

## Contents

| File | Role |
|---|---|
| `Start-FaultCampaign.ps1` | one-command launcher (VM check, pinned download, opens the window) |
| `Inject-UI.ps1` | injection window (disable controls, show state) |
| `Inject-Faults.ps1` | one `Inject-<ID>` function per fault, writes `ground_truth.json` |
| `Get-StateSnapshot.ps1` | read-only snapshot of the settings touched |
| `FaultInjection.State.ps1`, `FaultInjection.Common.ps1` | shared code (read-only layer / guard and writers) |
| `home_profile.json` | the 64-control catalog (data) |
| `Run-Campaign.ps1`, `Analyze-Campaign.ps1`, `Start-CampaignUI.ps1` | the optional automated campaign |
| `tests/` | Pester tests (read-only checks, synthetic campaign) |

The injection scripts are standalone. The automated campaign reuses the scanner, which the launcher
downloads only with `-FullCampaign` (pinned at commit `d32eeda`).
