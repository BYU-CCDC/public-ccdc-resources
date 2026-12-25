# ccdc_hunt filament

`Install-Fibratus` installs the latest Fibratus, which runs its built-in rules as a service, and the `ccdc_hunt` filament for what rules can't count (beaconing, bursts, volumes). It isn't part of `Invoke-WindowsHardening`: run it by itself once a box is stable. In `Invoke-HardeningMenu` the cmdlets are under **B** → `Public/TH-IR`. The YARA and behavior rules in the [parent folder](../README.md) are deployed separately.

```
Data/Fibratus/ccdc_hunt/ccdc_hunt.py            the filament: rate, volume and periodicity detectors + response
Data/Fibratus/ccdc_hunt/ccdc_hunt_respond.ps1   evidence/response helper the filament runs for each alert
Data/Fibratus/ccdc_hunt/test_ccdc_hunt.ps1      harmless activity that trips every detector (Start-FibratusHunt -SelfTest)
Public/TH-IR/                                   Install-Fibratus, Start-FibratusHunt, Get-FibratusCase
```

## Use

| Cmdlet | What it does |
|---|---|
| `Install-Fibratus` | Installs or upgrades to the latest Fibratus (download checked against its SHA256 and signature), installs the filament and its helper, and leaves the service running. |
| `Start-FibratusHunt` | Pauses the service, runs the filament in this window until you press **Q**, then turns the service back on. Dry-run (report only) unless you add `-Respond` (experimental). `-SelfTest` also opens a window of harmless test activity; it never runs otherwise. |
| `Get-FibratusCase` | Lists the filament's evidence folders, newest first. `-Latest` or `-Name <text>` prints one case. |

**Alerts** from the rules and from hunts go to the Application event log (source `Fibratus`). The team's Splunk UF (`Install-Splunk`) and NXLog (`Install-NXLog`) already forward that log, so the alerts reach Splunk (`index=windows SourceName=Fibratus`) or Graylog (`SourceName:Fibratus`); `Install-Fibratus` reports which, and warns if the forwarder doesn't collect that log. Raw event streaming (what the old installer did) isn't used: Fibratus can't stream raw events and run its rules at the same time.

**Test on a VM** (Administrator PowerShell):

```powershell
irm https://raw.githubusercontent.com/BYU-CCDC/public-ccdc-resources/main/windows/loader.ps1 | iex
Install-Fibratus
Start-FibratusHunt -Respond -SelfTest    # PASS = the test process was killed; press Q when done
Get-FibratusCase -Latest
```

**In competition:** once a box is hardened and stable, run `Install-Fibratus`, then `Start-FibratusHunt` for a hunting window. Add `-Respond` (experimental) only after a dry-run hunt on that box looks clean.

## Before the competition

1. **Set your subnets** in `TEAM_SUBNETS` in `ccdc_hunt.py`, including the Splunk/log server. Addresses in it count as your own: `beacon` and `exfil` ignore traffic to them and `auth_burst` ignores connections from them. Until then, traffic between your own boxes counts as remote and the network detectors get noisy. On a box that already has the filament, edit `C:\Program Files\Fibratus\Filaments\ccdc_hunt.py`; the next hunt picks it up.
2. **Hunt in dry-run on a normal box.** Anything it says it *would* kill that is legitimate goes in that detector's ignore list or in `PROTECTED_PROCESSES` in `ccdc_hunt.py`.
3. **Check `auth_burst` in the lab:** run an RDP brute force and confirm one alert per source.

## How it fits together

* **The service** runs Fibratus's built-in rules continuously.
* **The filament** covers anything shaped like "N events in X seconds" or "a regular interval", which the rule language can't express.
* **Only one can run at a time:** the filament uses the same kernel trace sessions as the service. `Start-FibratusHunt` stops the service while it hunts and starts it again when you press Q.

## Filament detectors and response

| Detector | Looks for | With `-Respond` |
|---|---|---|
| beacon | connections to the same host:port at a regular interval | suspend at once, collect evidence, kill (exit code `0xCCDC`), quarantine |
| dns_volume | many unique subdomains of one domain from one process | same |
| file_burst | one process renaming or deleting many files across many folders | same |
| exfil | one process sending a large volume of bytes to remote hosts | same |
| fanout | one process connecting to many hosts on auth/admin ports | evidence only |
| recon_burst | one parent launching many distinct discovery tools quickly | evidence only |
| auth_burst | many inbound connections to an auth port from one source IP | evidence only |

Every alert gets an evidence folder, `C:\ccdc\ccdc_hunt\cases\<time>_<detector>_<pid or IP>\`, and every action is logged to `C:\ccdc\ccdc_hunt\actions.jsonl`. Read a case with `Get-FibratusCase`. The folder holds `summary.txt` (read first), `process.json`, `network.txt`, `modules.txt`, `binary.txt` + `binary.zip`, `persistence.txt` (services, tasks, Run keys, WMI consumers that start the program), `logons.txt` for auth bursts, and `undo.ps1`, which reverses every change made for that case.

Actions happen only with `-Respond`, which is experimental (`RESPONSES` in `ccdc_hunt.py`); otherwise each case notes what *would* have been done. Nothing ever blocks an IP or isolates the host.

* **Quarantine** zips the program into `C:\ccdc\ccdc_hunt\quarantine\`, deletes it, and disables any service, scheduled task or Run key that starts it. Programs under Windows or Program Files are killed but never quarantined.
* **Disable account** is off until you list detectors in `DISABLE_USER`. Fill in `PROTECTED_ACCOUNTS` with every team and scoring account first. SYSTEM, service accounts and the built-in Administrator are always skipped.
* **Safety:** the PID is re-checked to still be the same program before anything is done to it, and nothing in `PROTECTED_PROCESSES` is touched. That covers system processes, scored services such as `w3wp.exe`, `sqlservr.exe` and `dns.exe`, and the monitoring agents in `MONITORING_AGENTS` (Splunk UF, Wazuh, NXLog, ClamAV, Sysmon, Fibratus), which `beacon` and `exfil` also ignore. Add any other agent you deploy there.
* **Resume a suspended process:** `C:\ProgramData\ccdc-fibratus\ccdc_hunt_respond.ps1 -Resume -ProcessId <pid>`.

**Tuning:** thresholds are constants at the top of `ccdc_hunt.py` (`BEACON_*`, `DNS_*`, `AUTH_*`, `FANOUT_*`, `RECON_*`, `FILE_*`, `EXFIL_*`) next to each detector's ignore list. Each detector alerts at most once per `ALERT_COOLDOWN` (15 min) for the same process or source.
