# CCDC custom Fibratus rules (starter set)

29 rules aimed at hands-on-keyboard red team activity: persistence, remote execution, webshells, tampering with defenses, C2 and impact. They fill gaps in the stock Fibratus rule set (see the gap analysis in the CCDC project). These are **drafts**: the field and macro names were checked against the Fibratus docs and macro library, but the rules have not been run on a live host yet.

## 1. Validate before you trust them

On a Windows box with Fibratus installed:

```
fibratus rules validate
```

Then confirm that each rule loads (check the Fibratus log for warnings) and fires at least once in the lab. A quick lab script:

| Rule | Trigger it with |
|---|---|
| Account created / added to group | `net user ccdctest P@ssw0rd123! /add` then `net localgroup administrators ccdctest /add` |
| Scheduled task | `schtasks /create /tn ccdctest /tr calc.exe /sc once /st 23:59` |
| Service ImagePath | `sc create ccdctest binpath= "cmd.exe /c whoami"` |
| Accessibility backdoor | `reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe" /v Debugger /d cmd.exe` |
| Firewall tampering | `netsh advfirewall set allprofiles state off` (turn it back on right after) |
| Defender tampering | `powershell Add-MpPreference -ExclusionPath C:\ccdctest` |
| Log tampering | `wevtutil cl Application` (on a lab box only) |
| WDigest | `reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 1` |
| Download | `certutil -urlcache -f http://example.com/ x.txt` |
| Encoded PowerShell | `powershell -enc dwBoAG8AYQBtAGkA` |
| Webshell child | Run `whoami` from a test .aspx/.php page on the IIS/Apache lab box |
| DLL registered for loading (added Dec 10) | `reg add HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\ccdctest /v DllName /d C:\ccdctest.dll` (delete the key after) |
| DLL written to Windows dir (added Dec 10) | `copy C:\Windows\System32\version.dll C:\Windows\System32\ccdctest.dll` from an admin cmd (delete after) |
| Sideload from temp/user folder (added Dec 10) | Copy a signed exe and an unsigned DLL it imports into `C:\Windows\Temp\x\` and run the exe |
| COM hijack (added Dec 10) | `reg add "HKCU\Software\Classes\CLSID\{00000000-0000-0000-0000-00000000cc0c}\InprocServer32" /ve /d C:\Users\Public\x.dll` (delete after) |
| Keylogger command line (added Dec 10) | `powershell -c "Write-Host GetAsyncKeyState"` |
| Impacket | `wmiexec.py` / `smbexec.py` from Kali against the lab box |
| NTP/DNS from odd process | `python -c "import socket;s=socket.socket(2,2);s.sendto(b'x',('1.1.1.1',123))"` |

Clean up every test artifact afterward.

## 2. Load them

In `fibratus.yml`, add this folder next to the stock rules:

```yaml
filters:
  rules:
    enabled: true
    from-paths:
      - C:\Program Files\Fibratus\Rules\*.yml
      - C:\Program Files\Fibratus\Rules\ccdc\*.yml
  macros:
    from-paths:
      - C:\Program Files\Fibratus\Rules\Macros\*.yml
```

The Event Log alert sender is on by default. Point your Wazuh/Splunk Windows agents at that log so Fibratus alerts reach the SIEM.

## 3. Tune at the start of competition

- **Blue team noise.** The account, password-reset, service, scheduled-task, WinRM, service-stop and recon rules will fire on your own hardening work. Add `and ps.username not iin ('youradmin')`, or just treat those alerts as an audit trail.
- **Kill actions** are commented out. Enable them only on the high-fidelity rules (Impacket, webshell child, offensive tool) after testing. Never kill a process that a scored service depends on.
- **Never use the `isolate` action.** It cuts the host off the network, which takes your scored services down with it.
- **Web roots.** Edit the path list in the web-root rule to match your web/ecom server.
- **Sensor list.** Edit the tool names in the tampering rule to match what you deploy.
