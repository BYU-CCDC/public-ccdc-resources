# CCDC Windows detection package

Everything Fibratus loads on our Windows hosts, in one place:

| Folder | What it is | Files |
|---|---|---|
| `yara/elastic/` | Elastic protections-artifacts: C2 frameworks, RATs, AD/credential tools, loaders, tunnels, EDR blinding | 65 |
| `yara/signature-base/` | Neo23x0 signature-base: Cobalt Strike, Sliver, Brute Ratel, Empire, Metasploit, Mimikatz, GhostPack/.NET red team tools, PowerShell | 37 |
| `yara/yara-rules/` | yara-rules/rules picks not covered by the two above (powerkatz, kirbi, PtH, pwdump, Meterpreter, DoublePulsar, …) | 10 |
| `yara/ccdc-custom/` | Our rules for the gaps: Chisel, ligolo-ng, Havoc, Covenant, Mythic Apollo/Athena, ForgeCert, Whisker, PassTheCert, PrintSpoofer, EfsPotato, nishang, PowerShell TCP shells, powercat, PowerShell keyloggers, native keyloggers | 1 (16 rules) |
| `v3-rules/` | 29 behavior rules (Fibratus YAML): 24 from the Dec 8 gap analysis, plus 5 for DLL hijacking and keyloggers added Dec 10. See its own README | 29 |
| `ccdc_hunt/` | The `ccdc_hunt` filament (beaconing, bursts, volumes) with its evidence/response helper and self-test. `Install-Fibratus` installs it; `Start-FibratusHunt` runs it. See its own README | 4 |
| `tools/validate_yara.py` | Checks a YARA folder the way Fibratus loads it. Run it before every change | |
| `licenses/` | Elastic License 2.0, DRL 1.1, GPLv2. Internal use is fine; keep these with the rules | |

All 113 YARA files (1,248 rules) compile together in one namespace on libyara 4.2.3, the version Fibratus releases bundle.

## Deploy

1. Copy `yara\` to `C:\Program Files\Fibratus\Yara\` and `v3-rules\*.yml` to `C:\Program Files\Fibratus\Rules\ccdc\`.
2. Edit `C:\Program Files\Fibratus\Config\fibratus.yml`:

```yaml
yara:
  enabled: true
  rule:
    paths:
      - path: C:\Program Files\Fibratus\Yara
        namespace: ccdc
  scan-timeout: 30s
  # Tools whose memory holds YARA rules or AV signatures. Without this they match our rules.
  excluded-procs:
    - "*\\yara64.exe"
    - "*\\yara.exe"
    - "*\\velociraptor*.exe"
    - "*\\BLUESPAWN*.exe"
    - "*\\loki*.exe"
    - "*\\thor*.exe"
    - "*\\fibratus.exe"
  excluded-files:
    - "*\\BLUESPAWN*.exe"

filters:
  rules:
    from-paths:
      - C:\Program Files\Fibratus\Rules\*.yml
      - C:\Program Files\Fibratus\Rules\ccdc\*.yml
```

   If you run Comodo Cleanup Essentials or another AV scanner, add its exe path to `excluded-procs` as well.
3. Restart the Fibratus service and read its log. You want one `loading yara rule(s) from …` line per file and **no** `couldn't add` lines. A single bad file stops the whole YARA scanner from starting.
4. Alerts go to the Windows Event Log (on by default), so they show up in Splunk/Wazuh with the other Fibratus alerts.

## What Fibratus scans (and what it doesn't)

Read from Fibratus's source (`pkg/yara/scanner.go`):

- **Scanned:** the whole memory of every new process; any process that loads an unsigned DLL, allocates RWX memory or maps an RX/RWX section; dropped `.exe/.dll/.sys` files; alternate data streams; binary registry values.
- **Not scanned:** scripts and web files on disk (`.ps1`, `.aspx`, `.php`), and processes that were already running and do nothing above. A beacon that starts before Fibratus is installed, or that is injected with RW→RX memory changes, is not picked up. A periodic sweep would cover that.
- A YARA hit raises an alert. It doesn't kill the process.
- Speed: about 150 MB/s on a 2-core VM. Very large processes (SQL Server, Exchange, busy IIS workers) can hit the 30s `scan-timeout`, and that scan is cancelled.

## DLL hijacking and keyloggers

- **DLL hijacking (load side):** about 10 stock Fibratus rules cover it: sideloading next to a signed exe in user-writable folders, 14 known phantom DLLs, fake Windows folders, AppDomain manager hijack, copied-binary sideloading.
- **DLL hijacking, added Dec 10 in `v3-rules/`:**
  - Registry keys that make Windows load a DLL: ServiceDll, AppInit/AppCert DLLs, LSA packages and password filters, network providers (NPPSpy), the DNS `ServerLevelPluginDll` (DnsAdmins), NTDS, time and print providers, VerifierDlls, AutodialDLL.
  - DLLs written anywhere under `C:\Windows` by a non-installer.
  - Sideloading from Temp, Desktop, Downloads, `C:\Temp` and `inetpub`.
  - COM hijacks pointing at user-writable paths.
- **Keyloggers:** Fibratus can't see keyboard hooks or `GetAsyncKeyState` calls; there's no event for them. Coverage comes from:
  - The YARA rules `CCDC_Keylogger_PowerShell` and `CCDC_Keylogger_Native_KeyNames`.
  - Existing YARA rules for the keyloggers in Empire, Cobalt Strike, Apollo and the GitHub .NET keyloggers.
  - A Fibratus rule for keylogger names on a PowerShell command line.
  - The stock injection rules, since most C2 keyloggers inject into explorer or the user's session.
- **What still gets through:** a custom native keylogger without a bracketed key-name table, or one injected into a process that was already running and makes no RWX allocation. A process sweep would catch more of these.

## How it was tested (Dec 10, 2026)

- **Compiles:** every file alone and all together in one namespace on yara-python 4.2.3 (no `dotnet`/`magic` modules, same as Fibratus). No duplicate rule names. No slow-string warnings, after dropping `MalConfScan.yar`.
- **Real tool binaries, all detected:** mimikatz_x64.exe (8 rules), powerkatz x86/x64 DLLs, COFFLoader.dll, donut.exe and Donut.dll, PrintSpoofer_x64.exe (`CCDC_PE_PrintSpoofer` + Elastic FakePipe).
- **Custom rules:** every string comes from the tool's public source. Each rule fires on its own tool's source tree and on none of the other 15 tool repos. The Havoc rule's 30 API-hash constants were recomputed from API names with Demon's hash function, and the rule was checked against a synthetic byte blob. The custom rules have not been run against compiled C2 implants, except PrintSpoofer.
- **False positives, 0 hits on:**
  - 328 clean Windows PE files (Go, Rust, MSVC, Qt, PyInstaller, .NET)
  - 37 Microsoft .NET reference assemblies, including `System.Management.Automation.dll` (the PowerShell engine)
  - every file in BYU-CCDC/public-ccdc-resources, including unzipped GPO and hardening bundles (542 files)
  - the OWASP Core Rule Set v4.12.0 (ModSecurity on IIS)
  - 19,382 files from WordPress, Roundcube, OpenCart and phpMyAdmin
- **Whole-process memory (Fibratus scans a process as one blob, so strings from different DLLs can combine):** 0 hits when the clean modules were joined into one blob: a PowerShell 5.1-like process (.NET 4 framework + System.Management.Automation), the .NET 3.5 set, a Qt/pywin32 GUI process, and all 328 clean PEs (525 MB). The PowerShell keylogger and shell rules still fired when nishang Keylogger, PowerSploit Get-Keystrokes, the nishang TCP one-liner and powercat were planted as UTF-16 text in that PowerShell blob.
- **Keylogger rules:** fire on PowerSploit Get-Keystrokes, nishang Keylogger, a native C++ keylogger (GiacomoLaw/Keylogger), and the keyloggers built into Mythic Apollo, Athena and Covenant/SharpSploit.
- **Expected hits on blue-team tools:**
  - `SUSP_NET_NAME_ConfuserEx` matches `dnlib.dll`, which ships with dnSpy. Ignore it if someone on the team runs dnSpy.
  - BLUESPAWN contains its own YARA rules and will match. Keep it in `excluded-procs` / `excluded-files`.

## Changing the rules

Always run the validator before copying a changed folder to a host:

```
pip install yara-python==4.2.3
python tools\validate_yara.py yara  C:\path\to\our\tools
```

It fails on anything that would stop Fibratus from starting: compile errors, duplicate rule names, `dotnet`/`magic` imports. It also warns on slow strings. The optional second folder is scanned for false positives.

Don't add these yara-rules files next to signature-base: `TOOLKIT_THOR_HackTools`, `TOOLKIT_Redteam_Tools_by_GUID`, `TOOLKIT_Redteam_Tools_by_Name`, `MALW_Empire`. They are older copies of signature-base files, and their duplicate rule names stop Fibratus's YARA scanner.

## Accounts

YARA matches content, not users, so ccdcuser1–3, the default admin account and the scoring users make no difference to these rules. The Fibratus behavior rules in `v3-rules/` will fire on our own hardening (account creation, password resets, service changes). Keep those alerts as an audit trail. **Don't** whitelist the ccdcuser accounts: they are the accounts the red team most wants to steal.

## Sources

| Source | Commit | License |
|---|---|---|
| https://github.com/elastic/protections-artifacts (`yara/rules/`) | 7e5ed1d, Dec 9, 2026 | Elastic License 2.0 |
| https://github.com/Neo23x0/signature-base (`yara/`) | a64d708, Dec 10, 2026 | DRL 1.1 |
| https://github.com/yara-rules/rules (`malware/`) | 0f93570, Apr 12, 2022 | GPLv2 |
