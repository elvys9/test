# Fault-Injection Campaign

Validation of the scanner by injecting known insecure configurations into a Windows 11 VM, one
control at a time, and measuring whether the scanner detects them, whether "Auto-Fix Tutti"
corrects them and whether the rollback restores the previous state.

All campaign code lives in `experiments/fault-injection/`. Nothing under `src/` was modified:
the campaign only reads and calls the scanner's own functions (decision D9).

> **Status (2026-12-14):** tooling complete and tested offline (24 Pester tests, synthetic
> campaign with known answers). The campaign has **not been run on a VM yet**: the environment
> table and the results section below are to be filled from the files the runner produces.

---

## 1. Environment

| Item | Value | Source |
|---|---|---|
| Hypervisor | _to fill_ (KVM/QEMU expected by the guard) | host |
| VM firmware | _to fill_ (OVMF, with or without Secure Boot) | host VM configuration |
| vTPM | _to fill_ (swtpm present / absent) | host VM configuration |
| Windows edition | _to fill_ | `ground_truth.json` -> `machine.edition`, `edition_id` |
| Build | _to fill_ | `ground_truth.json` -> `machine.build` |
| UI language | _to fill_ | `ground_truth.json` -> `machine.language` |
| VM manufacturer / model | _to fill_ | `ground_truth.json` -> `machine.manufacturer`, `model` |
| Tamper Protection | off (required by the Defender faults) | set by hand before the VM snapshot |
| VM snapshot used | _to fill_ (`hardened` recommended, see 2.2) | `campaign.json` -> `parameters.vm_snapshot_name` |
| Scanner version | commit `d32eeda` + campaign tooling | `git log` |
| HardeningKitty | 0.9.4, finding lists from commit `a7851b0` (2026-07-17) | `HardeningKitty.psm1`, list history |
| Repetitions | 3 | `campaign.json` -> `parameters.repetitions` |

---

## 2. Method

### 2.1 Safety

- **Guard**: `Inject-Faults.ps1` and `Run-Campaign.ps1` refuse to start unless
  `Win32_ComputerSystem.Manufacturer`/`Model` match `KVM`, `QEMU` or `Virtual`, the marker file
  `C:\FAULT_INJECTION_OK.txt` exists and the session is elevated. The file is created either by
  hand or by the launcher, only after the user types the exact computer name of the VM.
  Verified on the physical development host: both scripts refuse and create no file.
- **Explicit confirmation**: both scripts require `-Confirm` (prompt per fault / per repetition)
  or `-Confirm:$false` on the command line; without it they stop before any change.
- **No real malware**: persistence indicators point to `notepad.exe` or to non-existent
  `fi-test-*` files; base64 payloads encode the string `fi-test-fault-injection`; domains use
  `.invalid` or a non-existent subdomain.
- **Tamper Protection is never bypassed**: if it is on and a Defender fault is selected, the
  scripts stop before touching anything and ask to turn it off by hand.
- **Cleanup = VM snapshot restore**: nothing injected is ever deleted by the scripts.

### 2.2 Baseline: clean vs hardened

A fresh Windows 11 VM already fails about 12 controls (LLMNR, NetBIOS, WSH, Script Block
Logging, WPAD, telemetry, file extensions, Remote Assistance, ASR, Controlled Folder Access,
Network Protection, Administrator Protection). Injecting a fault into a control that already
fails changes nothing the scanner can see, so the injection would not be measurable.

The campaign therefore starts from a **hardened** snapshot: clean install, Tamper Protection
off, scanner "Auto-Fix Tutti" applied, reboot, snapshot. Faults of type `I-H` are only
measurable from this baseline. The injector records `baseline_already_faulty = true` whenever an
injection changes nothing, and the analysis excludes those cases from the detection rate
(decision D11).

### 2.3 One repetition

`Run-Campaign.ps1` runs one repetition per launch:

| # | Step | Output (in `rep-NN/`) |
|---|---|---|
| 1 | State snapshot "clean" | `snapshot-clean.json` |
| 2 | Clean check: from repetition 2 on, compare with the clean snapshot of repetition 1 | `clean-check-diff.json` on failure |
| 3 | Scanner scan of the clean state | `scan-clean.json` |
| 4 | HardeningKitty audit "before" (machine + user lists) | `hk-before-*.csv` |
| 5 | Fault injection | `ground_truth.json` |
| 6 | State snapshot "injected" + scanner scan | `snapshot-injected.json`, `scan-injected.json` |
| 7 | Autofix with the "Auto-Fix Tutti" flow | `autofix.json`, `backups/rollback_*.json` |
| 8 | Scanner scan + state snapshot "fixed" | `scan-fixed.json`, `snapshot-fixed.json` |
| 9 | HardeningKitty audit "after" | `hk-after-*.csv` |
| 10 | Rollback of the autofix backup | `rollback.json` |
| 11 | State snapshot "rolledback" + scanner scan | `snapshot-rolledback.json`, `scan-rolledback.json` |

Progress is saved after every step in `campaign.json`, together with a `transcript.txt` per
repetition.

**"Auto-Fix Tutti" flow.** The runner calls the same functions as the button, in this process:
`Invoke-Controlli` -> `ConvertTo-RisultatiVista` -> `ConvertTo-AutoFixItems` (failed controls)
-> `Get-AutoFixableControlIds` (AutoSafe, AutoReboot, Guided) -> `Invoke-SecurityRemediation`
with the scan results as Guided evidence and a System Restore point (UI default; `-NoRestorePoint`
disables it). The rollback is `Restore-RemediationBackup` on the backup written by the autofix.
No reboot is performed: fixes that need one are measured as `pending_reboot`.

**Between repetitions** the VM snapshot is restored from the host. This kills the process, so
the runner stops after each repetition and prints which snapshot to restore. Launching the same
command again resumes from the next repetition. The output directory must live outside the VM
disk (shared folder); the runner refuses the VM system drive unless `-AllowLocalOutput` is
given (decision D13).

### 2.4 State snapshots

`Get-StateSnapshot.ps1` reads 105 targets: every setting written by an injection **and** every
setting written by the matching autofix (for example the HOME-NET-008 fix also writes TLS 1.1
and `EnableAutoDoh`). Each target stores stable `value` fields, volatile `info` fields
(signature age, PIDs, listener addresses, log record count) that are never compared, and an
`error` when the target cannot be read. Two consecutive snapshots of the same machine produce
0 differences. The snapshot code is read-only and enforced by an AST test (decision D12).

### 2.5 Scripts

| Script | Role | Changes the system |
|---|---|---|
| `Inject-Faults.ps1` | one `Inject-<ID>` function per fault, writes `ground_truth.json` | yes (VM only) |
| `Get-StateSnapshot.ps1` | read-only state snapshot | no |
| `Run-Campaign.ps1` | repetition runner | yes (VM only) |
| `Analyze-Campaign.ps1` | `results.csv` + `summary.md` | no |
| `Start-FaultCampaign.ps1` | one-command launcher: pinned download, opens the injection window (`-FullCampaign` for the automated campaign) | no (downloads code to `C:\fi-campaign-src`) |
| `Inject-UI.ps1` | injection-only WPF window: safety checks, fault list with state, inject buttons | no (runs the injector) |
| `Start-CampaignUI.ps1` | automated-campaign WPF window: repetitions, steps, live log | no (runs the scripts above) |
| `home_profile.json` | the 64-control catalog, bundled so the injector runs without the scanner | no |
| `FaultInjection.State.ps1` | fault metadata, state readers, snapshot manifest, comparison | no |
| `FaultInjection.Common.ps1` | guard, writers, ground-truth persistence | yes (via the injector) |
| `tests/*.Tests.ps1` | read-only AST checks, manifest coverage, synthetic analysis | no |

### 2.6 Reproduction

On the VM (elevated PowerShell, same user that uses the scanner, VM console rather than RDP or
WinRM because the autofix guardrails block the RDP/WinRM fixes inside those sessions).

**One command.** `https://github.com/elvys9/test` is the injection-only repository (scripts at the
root, no scanner). By default the launcher downloads **only** that repository at a pinned commit and
opens the injection window; you then run your own scanner to detect and fix. It refuses before
downloading anything on a machine that is not a VM or not elevated, and creates the consent file
after you type the VM computer name.

```powershell
$c=(irm https://api.github.com/repos/elvys9/test/commits/main).sha; & ([scriptblock]::Create((irm "https://raw.githubusercontent.com/elvys9/test/$c/Start-FaultCampaign.ps1"))) -Commit $c
```

The injection scripts are standalone (the control catalog is bundled as `home_profile.json`; the
Windows edition is read directly; the fix-tier annotation is optional). Only the **automated
campaign** below reuses the scanner.

**Automated campaign (`-FullCampaign`).** This runs inject → scan → Auto-Fix → rollback with the
scanner itself, so it also downloads the scanner at commit `d32eeda` and HardeningKitty, rebuilding
the `experiments/fault-injection` layout. For the whole campaign the same hash should be reused
(`$c='<hash>'`); `launches.log` in the results folder records every launch and warns on changes.

```powershell
$c=(irm https://api.github.com/repos/elvys9/test/commits/main).sha; & ([scriptblock]::Create((irm "https://raw.githubusercontent.com/elvys9/test/$c/Start-FaultCampaign.ps1"))) -Commit $c -FullCampaign -OutputDirectory Z:\campagna
```

The window (`Start-CampaignUI.ps1`) shows the safety checks, the repetitions, the steps of the
current repetition with their result, and the live log. "Avvia prossima ripetizione" asks for
confirmation and runs `Run-Campaign.ps1`; "Analizza risultati" runs `Analyze-Campaign.ps1` and
opens `summary.md`. A yellow banner says what to do next (restore the snapshot, relaunch,
analyze). `-ScreenshotPath` renders the window to a PNG for documentation.

**Scripts directly**, from a shared folder:

```powershell
.\experiments\fault-injection\Run-Campaign.ps1 -OutputDirectory Z:\campagna -HardeningKittyPath C:\tools\HardeningKitty -VmSnapshotName hardened -PlanOnly
.\experiments\fault-injection\Run-Campaign.ps1 -OutputDirectory Z:\campagna -HardeningKittyPath C:\tools\HardeningKitty -VmSnapshotName hardened -Confirm:$false
# restore the VM snapshot from the host, relaunch the same command, repeat until done
.\experiments\fault-injection\Analyze-Campaign.ps1 -CampaignDirectory Z:\campagna
```

---

## 3. Faults

Type: `I` injectable, `I-H` injectable from the hardened baseline only, `M` manual (the script
records instructions and changes nothing), `N` not injectable in a VM. Expected = scanner status
after injection. TP off = requires Tamper Protection off. HK rows = HardeningKitty 0.9.4 IDs
reading the same source as the scanner; `~` marks rows reading a different key or source (policy
path, other value), which are reported but not used for the confirmation metric; `U` marks the
user list. IDs ending in `-NEG` are negative probes (section 4).

| ID | Category | Type | Injected fault | Expected | Fix tier | TP off | HK rows |
|---|---|---|---|---|---|---|---|
| HOME-FW-001 | Firewall | I | Public firewall profile disabled | fallito | AutoSafe |  | 1430, 1431 |
| HOME-UAC-001 | UAC | I | `EnableLUA=0` (no reboot: the check reads the registry) | fallito | AutoSafe |  |  |
| HOME-UAC-002 | UAC | I | `ConsentPromptBehaviorAdmin=0`, `PromptOnSecureDesktop=0` | fallito | AutoSafe |  | 1322 |
| HOME-UAC-003 | UAC | I | `EnableInstallerDetection=0` | fallito | AutoSafe |  |  |
| HOME-UAC-004 | UAC | I-H | Administrator Protection off (`TypeOfAdminApprovalMode=1`) | fallito | AutoReboot |  |  |
| HOME-ACC-001 | Accounts | I | Guest account (SID -501) enabled | fallito | AutoSafe |  |  |
| HOME-ACC-002 | Accounts | I | Built-in Administrator (SID -500) enabled | fallito | Guided |  |  |
| HOME-ACC-003 | Accounts | I | Local account `fi-test-nopwd` without password (`PasswordRequired=False`) | fallito | Manual |  |  |
| HOME-ACC-004 | Accounts | I | Account lockout threshold 0 | fallito | AutoSafe |  | 1100 |
| HOME-ACC-005 | Accounts | I | Two enabled test administrators (`fi-test-adm1/2`, random password never stored) | fallito | none |  |  |
| HOME-UPD-001 | Updates | I | Windows Update policy `NoAutoUpdate=1` | fallito | AutoSafe |  |  |
| HOME-UPD-002 | Updates | I | `WUServer` pointing to `fi-test-wsus.invalid` | fallito | none |  |  |
| HOME-AV-001 | Antivirus | I | Real-time protection off | fallito | AutoSafe | yes | ~1822 |
| HOME-AV-002 | Antivirus | M | Outdated signatures (`MpCmdRun -RemoveDefinitions -All`, network off) | fallito | AutoSafe |  |  |
| HOME-AV-003 | Antivirus | M | Active threat (EICAR test file, transient) | fallito | Manual |  |  |
| HOME-AV-004 | Antivirus | I | Behavior monitoring and IOAV off | fallito | AutoSafe | yes | ~1823, ~1821 |
| HOME-AV-005 | Antivirus | I | PUA blocking off (`PUAProtection=0`) | fallito | AutoSafe | yes | ~1801 |
| HOME-AV-006 | Antivirus | M | Tamper Protection off by hand + `MAPSReporting=0` | fallito | Manual | yes | 1826, ~1816 |
| HOME-AV-007 | Antivirus | N | Last scan older than 14 days | fallito | none |  |  |
| HOME-AV-008 | Antivirus | I | Defender exclusion on `C:\fi-test\Downloads` | fallito | none | yes | 1809 |
| HOME-AV-008-NEG | Antivirus | I | Defender exclusion on `C:\fi-test\generic` | superato | none | yes | 1809 |
| HOME-AV-009 | Antivirus | I-H | Controlled Folder Access off | fallito | AutoReboot | yes |  |
| HOME-AV-010 | Antivirus | I-H | Network Protection off | fallito | AutoSafe | yes | ~1965 |
| HOME-AV-011 | Antivirus | I-H | Every active ASR rule set to Disabled | fallito | AutoReboot | yes | 1925, 1921, ~1900 |
| HOME-FIL-001 | File Security | I | Empty file `fi-test-fattura.pdf.exe` in Downloads | fallito | none |  |  |
| HOME-FIL-002 | File Security | I | HKCU Run value: `notepad.exe -enc <harmless base64>` | fallito | none |  |  |
| HOME-FIL-002-NEG | File Security | I | HKCU Run value: `notepad.exe <base64>` without `-enc` | superato | none |  |  |
| HOME-FIL-003 | File Security | I | hosts: `fi-test.virustotal.com -> 127.0.0.1` | fallito | none |  |  |
| HOME-FIL-004 | File Security | I | Enabled scheduled task (trigger in 2099): `notepad.exe -enc` | fallito | none |  |  |
| HOME-FIL-004-NEG | File Security | I | Same scheduled task, disabled | superato | none |  |  |
| HOME-FIL-005 | File Security | I | IFEO `Debugger` on `osk.exe` -> `notepad.exe` | fallito | none |  |  |
| HOME-FIL-005-NEG | File Security | I | IFEO `Debugger` on `fi-test-app.exe` | superato | none |  |  |
| HOME-FIL-006 | File Security | I | Comment-only `fi-test-startup.ps1` in the Startup folder | fallito | none |  |  |
| HOME-FIL-007 | File Security | I | WMI subscription: `Win32_ProcessStartTrace` filter + `LogFileEventConsumer` | fallito | none |  |  |
| HOME-FIL-007-NEG | File Security | I | WMI subscription with a neutral filter + `LogFileEventConsumer` | superato | none |  |  |
| HOME-FIL-008 | File Security | I | Edge `ExtensionInstallForcelist` with a fake ID and `.invalid` URL | fallito | none |  |  |
| HOME-FIL-009 | File Security | I | Service `fi-test-svc` with an unquoted path containing spaces (never started) | fallito | Guided |  |  |
| HOME-SYS-001 | Windows Settings | I-H | File extensions hidden (`HideFileExt=1`) | fallito | AutoSafe |  |  |
| HOME-SYS-002 | Windows Settings | I | AutoRun/AutoPlay on (`NoDriveTypeAutoRun=0`, `DisableAutoplay=0`) | fallito | AutoSafe |  | 1704, U4505 |
| HOME-SYS-003 | Windows Settings | I | Explorer SmartScreen off (`SmartScreenEnabled=Off`) | fallito | AutoSafe |  | ~2000 |
| HOME-SYS-004 | Windows Settings | N | HVCI off (only if HVCI runs in the VM) | fallito | AutoReboot |  | 1614, 1618, 1620 |
| HOME-SYS-005 | Windows Settings | I | `RestrictAnonymousSAM=0` | fallito | AutoSafe |  | 1309 |
| HOME-SYS-006 | Windows Settings | I | WDigest `UseLogonCredential=1` | fallito | AutoSafe |  | 2203 |
| HOME-SYS-007 | Windows Settings | I-H | Remote Assistance on (`fAllowToGetHelp=1`) | fallito | AutoSafe |  | ~1691 |
| HOME-SYS-008 | Windows Settings | I | RemoteRegistry service Manual and started | fallito | AutoSafe |  |  |
| HOME-SYS-009 | Windows Settings | I-H | Windows Script Host on (HKLM, WOW64 and HKCU `Enabled=1`) | fallito | AutoSafe |  |  |
| HOME-SYS-010 | Windows Settings | I | `RestrictDriverInstallationToAdministrators=0` | fallito | AutoSafe |  | 1852 |
| HOME-RDP-001 | Remote Desktop | I | Remote Desktop on (`fDenyTSConnections=0`, Pro only) | fallito | AutoReboot |  | ~1735 |
| HOME-NET-001 | Network | I | SMBv1 on in the SMB server configuration | fallito | AutoReboot |  | 2214, 1000 |
| HOME-NET-002 | Network | I-H | NetBIOS over TCP/IP on (`NetbiosOptions=1` + adapters) | fallito | AutoSafe |  | ~2202, ~1830 |
| HOME-NET-003 | Network | I-H | LLMNR on (`EnableMulticast=1`) | fallito | AutoSafe |  | 1601 |
| HOME-NET-004 | Network | I | SMB share `fi-test-share` (read-only, current user) | fallito | none |  |  |
| HOME-NET-005 | Network | I | SMB signing not required on server and client | fallito | AutoSafe |  | 1307, 1305 |
| HOME-NET-006 | Network | I | WinRM service started (no listener) | fallito | AutoReboot |  | ~1756 |
| HOME-NET-007 | Network | I-H | WPAD on (`DisableWpad` removed from WinHttp) | fallito | AutoSafe |  |  |
| HOME-NET-008 | Network | I | TLS 1.0 server enabled in SCHANNEL | fallito | AutoSafe |  |  |
| HOME-NET-009 | Network | I | Open Wi-Fi profile in AutoConnect (simulated without a Wi-Fi adapter) | fallito | Guided |  |  |
| HOME-NET-010 | Network | I | Harmless TCP listener on `0.0.0.0:4444` | fallito | none |  |  |
| HOME-ENC-001 | Encryption | M | BitLocker off on the system drive | fallito | Manual |  | ~1708 |
| HOME-PRV-001 | Privacy | I-H | Telemetry at the highest level (`AllowTelemetry=3`) | fallito | AutoSafe |  | 1725 |
| HOME-SEC-001 | Advanced Security | M | Secure Boot off in the VM firmware (from the host) | fallito | Manual |  | ~1615 |
| HOME-SEC-002 | Advanced Security | I | LSA Protection off (`RunAsPPL=0`, `RunAsPPLBoot=0`) | fallito | AutoReboot |  | 1858 |
| HOME-SEC-003 | Advanced Security | I-H | Script Block Logging off | fallito | AutoSafe |  | 2100 |
| HOME-SEC-006 | Advanced Security | I | Vulnerable driver blocklist off (`VulnerableDriverBlocklistEnable=0`) | fallito | AutoReboot |  |  |
| HOME-SEC-007 | Advanced Security | M | Smart App Control off from Windows Security | fallito | Manual |  |  |
| HOME-SEC-008 | Advanced Security | M | vTPM removed from the VM (from the host) | fallito | Manual |  |  |
| HOME-SEC-009 | Advanced Security | I | ExecutionPolicy LocalMachine = Unrestricted | fallito | AutoSafe |  |  |
| HOME-SEC-010 | Advanced Security | I | Security log cleared (event 1102), with `.evtx` backup | fallito | AutoReboot |  |  |
| HOME-SEC-011 | Advanced Security | I | Kernel DMA Protection disabled by policy (`DeviceEnumerationPolicy=2`) | fallito | AutoReboot |  | 1650 |

Totals: 69 faults (64 controls + 5 negative probes); 55 controls injectable (12 of them only from
the hardened baseline), 7 manual, 2 not injectable. Fix tiers of the 64 controls: 29 AutoSafe,
11 AutoReboot, 3 Guided, 7 Manual, 14 without remediation.

**Expected collateral failures** (recorded per fault in `ground_truth.json` and not counted as
false positives): turning Tamper Protection off for any Defender fault makes HOME-AV-006 fail;
NetBIOS (HOME-NET-002) opens TCP 139, so HOME-NET-010 fails; possibly also RDP -> HOME-NET-010,
built-in Administrator -> HOME-ACC-005, hosts entry -> HOME-AV-003 (Defender `HostsFileHijack`).

---

## 4. Fault adaptations and negative probes

Phase 0 compared the proposed faults with the code of the checks. Five proposals would never be
detected, by design of the check. Each was adapted so that the positive fault exercises the
check, and the original variant was kept as a **negative probe** that must stay undetected and
documents a coverage limit (decision D11):

| Proposed fault | Why the check does not see it | Positive fault used | Negative probe |
|---|---|---|---|
| Run value `notepad.exe <base64>` | the pattern needs `-enc`, `-w hidden`, `mshta`, Temp paths... | `notepad.exe -enc <base64>` | HOME-FIL-002-NEG |
| Disabled scheduled task with a suspicious name | the check skips `Disabled` tasks and ignores names | enabled task, trigger in 2099 | HOME-FIL-004-NEG |
| IFEO `Debugger` on `fi-test-app.exe` | only 13 fixed system executables are checked | `Debugger` on `osk.exe` (VM only, restored by snapshot) | HOME-FIL-005-NEG |
| WMI `LogFileEventConsumer` with a neutral filter | only command/script consumers or filter queries naming powershell/cmd/wscript/`Win32_ProcessStartTrace` are flagged | filter on `Win32_ProcessStartTrace` for `fi-test-app.exe` | HOME-FIL-007-NEG |
| Defender exclusion on a generic test folder | only drive roots and paths ending in `\Windows`, `\Users`, `\Downloads`, `\Temp`, `\AppData` are flagged | `C:\fi-test\Downloads` | HOME-AV-008-NEG |

Negative probes are never included by `-Controls All` and cannot be injected together with
their positive fault (the positive would mask them).

---

## 5. Controls that are not injectable or manual

| Control | Type | Reason |
|---|---|---|
| HOME-SYS-004 HVCI | N | HVCI needs VBS with nested virtualization; if it is not running in the VM, turning it off changes nothing measurable. The function checks `Win32_DeviceGuard` and injects (pending reboot) only when HVCI is actually running. |
| HOME-AV-007 last scan age | N | Needs the system clock moved forward by more than 14 days, with side effects on signature age (AV-002), the Security log (SEC-010) and guest time sync. |
| HOME-SEC-001 Secure Boot | M | Firmware setting of the VM (OVMF), changed from the host with the VM off. Writing `UEFISecureBootEnabled` in the registry would fake the check, not inject a fault. |
| HOME-SEC-008 TPM 2.0 | M | The vTPM is a device of the VM configuration, removed from the host. |
| HOME-SEC-007 Smart App Control | M | Turned off from Windows Security; historically irreversible without reinstalling, reversible here only through the VM snapshot. |
| HOME-ENC-001 BitLocker | M | Measurable only if the baseline is encrypted; decryption is slow and is started by hand. |
| HOME-AV-002 signatures | M | Removing definitions works only with the network off; Defender downloads them again as soon as it can (unstable fault). |
| HOME-AV-003 active threat | M | EICAR is quarantined within seconds, so `IsActive` becomes false almost immediately (transient fault). |
| HOME-AV-006 Tamper Protection | M | Can only be turned off by hand; the script then records it and lowers MAPS. |

HOME-SEC-011 (Kernel DMA Protection) is `non_applicabile` on most VMs, but the policy override
`DeviceEnumerationPolicy=2` makes the check fail, so it is injectable. After the AutoReboot fix
the expected status is `non_applicabile`, not `superato`.

---

## 6. Metrics

Computed by `Analyze-Campaign.ps1` per case (repetition x fault) and per control:

- **Measurable**: fault injected and control not already `fallito` in the clean scan.
- **Detection rate** = TP / (TP + FN) over measurable cases; **false negatives** listed by case.
- **False positives**: control not injected, `superato` in the clean scan, `fallito` after the
  injection, and not an expected collateral failure. With `-Mode All` almost every control is
  injected, so this population is small (manual and not-injectable controls, plus controls left
  out of the campaign).
- **Negative probes**: `NEG_non_rilevato` is the expected outcome.
- **Correction** after "Auto-Fix Tutti", from the scan after the fix:
  `corretto` (configured and effective level `superato`, no reboot pending),
  `pending_reboot` (configuration fixed, effective state waiting for a reboot),
  `solo_config` (configuration fixed, effective state still failing),
  `non_corretto` (configuration not fixed).
- **HardeningKitty agreement**: the "after" audit compared with the scanner's correction verdict,
  only on rows reading the same source as the scanner. The "before" audit runs on the clean
  state, so HardeningKitty confirms the baseline and the correction, not the detection.
- **Rollback correct**: no difference between snapshot "injected" and snapshot "rolledback" on
  the fault's targets (stable values only).
- **Consistency**: same detection / correction / rollback outcome in every repetition.

Summary tables are produced by category and by autofix tier; `results.csv` keeps every field.

---

## 7. Results

_Not available yet: the campaign has not been run._ After the run, copy here from `summary.md`:

1. the environment values (section 1);
2. the main metrics table;
3. the tables by category and by tier;
4. the "cases to examine" lists, each with a short explanation (bug in the check, expected
   limit, environment effect).

Expected outcomes that are **not** scanner defects and should be read as such:

| Case | Expected outcome | Reason |
|---|---|---|
| HOME-SEC-010 | correction `non_corretto` | the fix restarts EventLog but cannot remove an event 1102 already logged |
| HOME-NET-009 | correction `non_corretto` | the Guided fix uses `netsh`, which needs a Wi-Fi interface; the profile is simulated |
| HOME-SEC-011 | after fix `non_applicabile` | the VM does not expose Kernel DMA Protection |
| AutoReboot controls | `pending_reboot` | the runner does not reboot |
| HOME-SEC-002, HOME-SEC-011, HOME-SYS-002, HOME-UAC-002 | possible HardeningKitty disagreement | HardeningKitty recommends stricter values (`RunAsPPL=2`, `DeviceEnumerationPolicy=0`, `NoDriveTypeAutoRun=255`, `ConsentPromptBehaviorAdmin=2`) |
| Controls without remediation (14) | not corrected | no fix exists by design |

---

## 8. Limits

- **Configuration vs runtime.** Most faults are registry/configuration changes without a reboot
  (UAC, LSA protection, SMBv1, HVCI). They test what the checks read; for the controls with a
  two-level check (NetBIOS, SMB signing, WPAD, HVCI) the effective level is measured, for the
  others it is not.
- **VM-dependent controls.** HVCI, TPM, Secure Boot, Kernel DMA Protection, BitLocker and Smart
  App Control depend on the hypervisor configuration; results on a VM do not transfer to
  physical hardware.
- **Simulations and transient faults.** The Wi-Fi profile is a file placed where the check reads
  it; real-time protection may be re-enabled by Defender; the port 4444 listener ends after 4
  hours or at reboot; EICAR is quarantined at once.
- **Coupled faults.** With `-Mode All` the faults interact (Tamper Protection, port 139, admin
  count); expected collaterals are declared, but crosstalk between unrelated controls is only
  observable on the controls left out of the campaign. Single-fault campaigns
  (`-Mode Single`, one VM restore per fault) give a cleaner false-positive measure at a much
  higher cost.
- **HardeningKitty as oracle.** Only part of the controls have a HardeningKitty row reading the
  same source; Defender rows read policy keys while the scanner reads `Get-MpPreference`, and
  several recommended values are stricter than the scanner's.
- **Snapshot coverage.** The rollback is verified on the 105 manifest targets; a setting written
  by a fix and missing from the manifest would go unnoticed.
- **In-process autofix.** The runner calls the same functions as the button in the same order,
  but in the main PowerShell process instead of the UI background runspace, and without the UI
  confirmation dialogs.
- **Same user, console session.** Per-user faults (Downloads, HKCU, Startup) require the scanner
  to run with the injecting user; RDP and WinRM sessions trigger the autofix guardrails.
- **System Restore point.** Created before each autofix as in the UI; Windows may skip it if
  another was created recently or System Protection is off. The result is recorded, not enforced.

---

## 9. Offline verification done

- Safety guard: on the physical host both `Inject-Faults.ps1` and `Run-Campaign.ps1` refuse
  with all three reasons and create no file, registry value or folder.
- Idempotency of `ground_truth.json`: a second run keeps the original "before" value.
- Snapshot stability: two consecutive snapshots of the host, 0 differences over 105 targets.
- "Auto-Fix Tutti" wiring: scan + selection + `Invoke-SecurityRemediation -WhatIfMode` on the
  host selected 13 of 17 failed controls (the 4 excluded are Manual/no remediation); no backup
  or restore point created.
- Analysis: synthetic two-repetition campaign with known answers (TP, FN, FP, baseline already
  faulty, negative probe, pending reboot, incomplete rollback, HardeningKitty disagreement,
  inconsistency) classified correctly.
- Pester: 24/24 (16 campaign tests + the 8 existing `tests/ReadOnly.Tests.ps1`).
