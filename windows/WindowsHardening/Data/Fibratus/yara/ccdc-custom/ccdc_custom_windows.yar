/*
   CCDC custom Windows YARA rules
   Written Dec 10, 2026 for the team's Fibratus deployment (libyara 4.2.x, no dotnet/magic modules).
   Strings come from each tool's public source; see the reference in each rule.
   They have been compiled and false-positive tested, but have NOT been tested against compiled samples.
   Fibratus scans process memory as well as files, so these rules do not check for an MZ header.
*/

rule CCDC_HKTL_Chisel_Tunnel
{
    meta:
        description = "Chisel TCP/UDP tunnel over HTTP/SSH (Go). Package paths survive stripping unless the build is garbled."
        reference = "https://github.com/jpillora/chisel"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "high"
    strings:
        $pkg1 = "github.com/jpillora/chisel/share" ascii
        $pkg2 = "github.com/jpillora/chisel/client" ascii
        $pkg3 = "github.com/jpillora/chisel/server" ascii
        $proto = "chisel-v3" ascii fullword
    condition:
        any of ($pkg*) or $proto
}

rule CCDC_HKTL_LigoloNG_Agent
{
    meta:
        description = "ligolo-ng tunneling agent (Go), plus the original ligolo"
        reference = "https://github.com/nicocha30/ligolo-ng"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "high"
    strings:
        $pkg1 = "github.com/nicocha30/ligolo-ng/pkg/agent" ascii
        $pkg2 = "github.com/nicocha30/ligolo-ng/pkg/protocol" ascii
        $pkg3 = "github.com/sysdream/ligolo" ascii
        $s1 = "Made in France with love by @Nicocha30!" ascii
        $s2 = "Ligolo-ng %s / %s / %s" ascii
    condition:
        any of them
}

rule CCDC_C2_Havoc_Demon_API_Hashes
{
    meta:
        description = "Havoc Demon API hashes (djb2, seed 5381, uppercase). 62 header constants were recomputed from API names and all matched. Other loaders that use the same djb2 hashing will also match; treat any hit as malicious."
        reference = "https://github.com/HavocFramework/Havoc/blob/main/payloads/Demon/include/common/Defines.h"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $h01 = { 43 6A 45 9E }  // LdrLoadDll
        $h02 = { B6 6B E7 FC }  // LdrGetProcedureAddress
        $h03 = { EC B8 83 F7 }  // NtAllocateVirtualMemory
        $h04 = { 09 C6 02 28 }  // NtFreeVirtualMemory
        $h05 = { CD 12 A4 6A }  // NtUnmapViewOfSection
        $h06 = { 92 01 17 C3 }  // NtWriteVirtualMemory
        $h07 = { 5D E8 C0 10 }  // NtQueryVirtualMemory
        $h08 = { 99 CA 0D 35 }  // NtOpenProcessToken
        $h09 = { D8 5C C2 70 }  // NtTraceEvent
        $h10 = { 18 F7 82 4B }  // NtOpenProcess
        $h11 = { 4F DD D9 4E }  // NtTerminateProcess
        $h12 = { B1 0C 8E 96 }  // NtOpenThread
        $h13 = { 10 BF A0 FF }  // NtSetContextThread
        $h14 = { 84 F8 22 6D }  // NtGetContextThread
        $h15 = { 9D E6 D6 40 }  // NtClose
        $h16 = { 2C 6C 3A FC }  // NtContinue
        $h17 = { 3D 23 D3 28 }  // NtCreateEvent
        $h18 = { 3C 0C AC E8 }  // NtWaitForSingleObject
        $h19 = { ED 3A 98 78 }  // NtSignalAndWaitForSingleObject
        $h20 = { D0 C3 4B 5A }  // NtResumeThread
        $h21 = { E1 93 3D E4 }  // NtSuspendThread
        $h22 = { 59 D8 41 44 }  // NtDuplicateObject
        $h23 = { B0 CF 18 AF }  // NtCreateThreadEx
        $h24 = { B8 64 66 0A }  // NtQueueApcThread
        $h25 = { 28 39 C2 7B }  // NtQuerySystemInformation
        $h26 = { C2 5D DC 8C }  // NtQueryInformationProcess
        $h27 = { 88 28 E9 50 }  // NtProtectVirtualMemory
        $h28 = { 28 1E A1 5B }  // NtAlertResumeThread
        $h29 = { DF 32 8A 85 }  // NtTestAlert
        $h30 = { EC FA 77 18 }  // RtlCreateTimer
    condition:
        15 of ($h*)
}

rule CCDC_C2_Covenant_Grunt
{
    meta:
        description = "Covenant Grunt implant or stager (.NET): class names, profile fields and tasking strings"
        reference = "https://github.com/cobbr/Covenant/tree/master/Covenant/Data/Grunt"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $c1 = "GruntStager" ascii wide
        $c2 = "GruntExecutor" ascii wide
        $c3 = "GruntTaskingMessage" ascii wide
        $c4 = "GruntEncryptedMessage" ascii wide
        $c5 = "CovenantCertHash" ascii wide
        $c6 = "ProfileHttpHeaderNames" ascii wide
        $c7 = "ProfileHttpUrls" ascii wide
        $c8 = "TaskingMessenger" ascii wide
        $c9 = "MessageCrafter" ascii wide
        $u1 = "No active tasks!" ascii wide
        $u2 = "Set KillDate: " ascii wide
    condition:
        3 of them
}

rule CCDC_C2_Mythic_Apollo
{
    meta:
        description = "Mythic Apollo agent (.NET): ApolloInterop plus its component assemblies"
        reference = "https://github.com/MythicAgents/Apollo"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $core = "ApolloInterop" ascii wide
        $a1 = "ApolloSerializationBinder" ascii wide
        $a2 = "MythicMessageEventArgs" ascii wide
        $a3 = "EKECryptography" ascii wide
        $a4 = "PSKCryptography" ascii wide
        $a5 = "DInvokeResolver" ascii wide
        $a6 = "EncryptedFileStore" ascii wide
        $a7 = "ScreenshotInject" ascii wide
        $a8 = "KeylogInject" ascii wide
    condition:
        $core and 1 of ($a*)
}

rule CCDC_C2_Mythic_Athena
{
    meta:
        description = "Mythic Athena agent (.NET): core class names and Agent.* assembly names"
        reference = "https://github.com/MythicAgents/Athena"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $core1 = "AthenaCore" ascii wide fullword
        $core2 = "AthenaModule" ascii wide fullword
        $asm1 = "Agent.Profiles.Http" ascii wide
        $asm2 = "Agent.Profiles.Smb" ascii wide
        $asm3 = "Agent.Profiles.Websocket" ascii wide
        $asm4 = "Agent.Managers.Windows" ascii wide
        $asm5 = "Agent.Managers.Reflection" ascii wide
        $asm6 = "Agent.Crypto.Aes" ascii wide
        $asm7 = "Agent.Models" ascii wide fullword
    condition:
        (1 of ($core*) and 1 of ($asm*)) or 3 of ($asm*)
}

rule CCDC_HKTL_ForgeCert
{
    meta:
        description = "ForgeCert: forges AD CS certificates with a stolen CA key (golden certificate). Backup to signature-base HKTL_NET_GUID_ForgeCert, for rebuilt copies with a new GUID."
        reference = "https://github.com/GhostPack/ForgeCert"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $n = "ForgeCert" ascii wide
        $o1 = "CaCertPath" ascii wide
        $o2 = "CaCertPassword" ascii wide
        $o3 = "NewCertPath" ascii wide
        $o4 = "NewCertPassword" ascii wide
        $o5 = "CA private key as a .pfx or .p12 file" ascii wide
        $o6 = "CA Certificate Information:" ascii wide
    condition:
        $n and 3 of ($o*)
}

rule CCDC_HKTL_Whisker_ShadowCredentials
{
    meta:
        description = "Whisker: adds msDS-KeyCredentialLink values (shadow credentials) to take over AD accounts"
        reference = "https://github.com/eladshamir/Whisker"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $attr = "msDS-KeyCredentialLink" ascii wide
        $s1 = "[*] Generating KeyCredential" ascii wide
        $s2 = "[*] KeyCredential generated with DeviceID" ascii wide
        $s3 = "[*] You can now run Rubeus with the following syntax:" ascii wide
        $s4 = "Rubeus.exe asktgt /user:{0} /certificate:{1} /password:" ascii wide
        $s5 = "[*] Searching for the target account" ascii wide
    condition:
        $attr and 2 of ($s*)
}

rule CCDC_HKTL_PassTheCert
{
    meta:
        description = "PassTheCert (C#): LDAP actions authenticated with a stolen certificate (RBCD, DCSync rights, add computer, reset password)"
        reference = "https://github.com/AlmondOffSec/PassTheCert"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $n = "PassTheCert" ascii wide
        $o1 = "--add-account-to-group" ascii wide
        $o2 = "--add-computer" ascii wide
        $o3 = "--cert-path" ascii wide
        $o4 = "--cert-password" ascii wide
        $o5 = "--elevate" ascii wide
        $o6 = "--computer-password" ascii wide
    condition:
        $n and 3 of ($o*)
}

rule CCDC_PE_PrintSpoofer
{
    meta:
        description = "PrintSpoofer: SeImpersonate to SYSTEM through the print spooler named pipe, used after landing as an IIS/SQL service account"
        reference = "https://github.com/itm4n/PrintSpoofer"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $b = "PrintSpoofer v%ws (by @itm4n)" ascii wide
        $u1 = "PrintSpoofer.exe -i -c powershell.exe" ascii wide
        $u2 = "PrintSpoofer.exe -d 1 -c cmd.exe" ascii wide
        $s1 = "[+] Named pipe listening..." ascii wide
        $s2 = "[+] Found privilege: %ws" ascii wide
        $s3 = "ImpersonateNamedPipeClient(). Error: %d" ascii wide
    condition:
        $b or 1 of ($u*) or 2 of ($s*)
}

rule CCDC_PE_EfsPotato
{
    meta:
        description = "EfsPotato / SharpEfsPotato: SeImpersonate to SYSTEM through EFSRPC coercion"
        reference = "https://github.com/zcgonvh/EfsPotato"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $a = "Part of GMH's fuck Tools, Code By zcgonvh." ascii wide
        $b = "pipe -> lsarpc|efsrpc|samr|lsass|netlogon" ascii wide
        $c = "[!] binding ok (handle=" ascii wide
        $d = "EfsRpcEncryptFileSrv" ascii wide
    condition:
        $a or $b or ($c and $d)
}

rule CCDC_PS_Nishang_Shells
{
    meta:
        description = "Nishang reverse/bind shell and RAT functions in a script, a command line, or PowerShell process memory"
        reference = "https://github.com/samratashok/nishang/tree/master/Shells"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $f1 = "Invoke-PowerShellTcp" ascii wide nocase
        $f2 = "Invoke-PowerShellUdp" ascii wide nocase
        $f3 = "Invoke-PowerShellIcmp" ascii wide nocase
        $f4 = "Invoke-PowerShellWmi" ascii wide nocase
        $f5 = "Invoke-PoshRatHttp" ascii wide nocase
        $f6 = "Invoke-ConPtyShell" ascii wide nocase
        $f7 = "Invoke-PsGcat" ascii wide nocase
        $f8 = "Invoke-JSRatRundll" ascii wide nocase
        $f9 = "Invoke-JSRatRegsvr" ascii wide nocase
        $banner = "Windows PowerShell running as user " ascii wide
    condition:
        any of them
}

rule CCDC_PS_TCP_Reverse_Shell_Generic
{
    meta:
        description = "Generic PowerShell TCP reverse shell (TCPClient + GetStream + Invoke-Expression). Fibratus scans each new process, so a one-liner in the command line held in process memory matches too."
        reference = "https://github.com/samratashok/nishang/blob/master/Shells/Invoke-PowerShellTcpOneLine.ps1"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $tcp = "Net.Sockets.TCPClient" ascii wide nocase
        $stream = ".GetStream()" ascii wide nocase
        $x1 = "iex" ascii wide nocase fullword
        $x2 = "Invoke-Expression" ascii wide nocase
        // Script-only artifacts. Out-String/iex are always in PowerShell's own memory, so they can't carry the rule.
        $o1 = "'PS ' + (pwd).Path" ascii wide nocase
        $o2 = "\"PS \" + (pwd).Path" ascii wide nocase
        $o3 = ".Write($sendbyte" ascii wide nocase
        $o4 = "$sendback" ascii wide nocase
        $o5 = "$sendbyte" ascii wide nocase
    condition:
        $tcp and $stream and 1 of ($x*) and 1 of ($o*)
}

rule CCDC_PS_Powercat
{
    meta:
        description = "powercat: netcat clone in PowerShell (reverse/bind shells, relays, DNS tunnel)"
        reference = "https://github.com/besimorhino/powercat"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $f = "function powercat" ascii wide nocase
        $s1 = "function Setup_TCP" ascii wide nocase
        $s2 = "function Setup_UDP" ascii wide nocase
        $s3 = "function Setup_DNS" ascii wide nocase
        $s4 = "function Setup_CMD" ascii wide nocase
        $s5 = "function Stream1_Setup" ascii wide nocase
        $s6 = "function Stream2_Setup" ascii wide nocase
    condition:
        $f or 3 of ($s*)
}

rule CCDC_Keylogger_PowerShell
{
    meta:
        description = "PowerShell keyloggers (PowerSploit/Empire Get-Keystrokes, nishang Keylogger, Add-Type GetAsyncKeyState loops). Uses script-only syntax, so DLLs loaded in the same PowerShell process (System.Windows.Forms references GetAsyncKeyState) can't trigger it."
        reference = "https://github.com/PowerShellMafia/PowerSploit/blob/master/Exfiltration/Get-Keystrokes.ps1"
        reference2 = "https://github.com/samratashok/nishang/blob/master/Gather/Keylogger.ps1"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "critical"
    strings:
        $s1 = "::GetAsyncKeyState(" ascii wide nocase
        $s2 = "extern short GetAsyncKeyState" ascii wide nocase
        $s3 = "user32.dll GetAsyncKeyState" ascii wide nocase
        $s4 = "user32.dll SetWindowsHookEx" ascii wide nocase
        $s5 = "function Get-Keystrokes" ascii wide nocase
        $s6 = "::SetWindowsHookEx(" ascii wide nocase
        $s7 = "extern IntPtr SetWindowsHookEx" ascii wide nocase
    condition:
        any of them
}

rule CCDC_Keylogger_Native_KeyNames
{
    meta:
        description = "Native keylogger: a table of bracketed key names written to the log ([BACKSPACE], [SHIFT], ...). Process memory always contains user32 API names, so the key-name table carries the rule: 6 names, 2 of them modifiers."
        reference = "https://github.com/GiacomoLaw/Keylogger/blob/master/windows/klog_main.cpp"
        author = "CCDC team"
        date = "2026-12-10"
        severity = "high"
    strings:
        $m1 = "[BACKSPACE]" ascii wide nocase
        $m2 = "[SHIFT]" ascii wide nocase
        $m3 = "[LSHIFT]" ascii wide nocase
        $m4 = "[RSHIFT]" ascii wide nocase
        $m5 = "[CAPSLOCK]" ascii wide nocase
        $m6 = "[CAPS LOCK]" ascii wide nocase
        $m7 = "[CONTROL]" ascii wide nocase
        $m8 = "[CTRL]" ascii wide nocase
        $m9 = "[LCONTROL]" ascii wide nocase
        $m10 = "[ESCAPE]" ascii wide nocase
        $m11 = "[ESC]" ascii wide nocase
        $m12 = "[ALT]" ascii wide nocase
        $k1 = "[TAB]" ascii wide nocase
        $k2 = "[ENTER]" ascii wide nocase
        $k3 = "[DELETE]" ascii wide nocase
        $k4 = "[DEL]" ascii wide nocase
        $k5 = "[LWIN]" ascii wide nocase
        $k6 = "[RWIN]" ascii wide nocase
        $k7 = "[PG_UP]" ascii wide nocase
        $k8 = "[PG_DOWN]" ascii wide nocase
        $k9 = "[PAGEUP]" ascii wide nocase
        $k10 = "[PAGEDOWN]" ascii wide nocase
        $k11 = "[HOME]" ascii wide nocase
        $k12 = "[END]" ascii wide nocase
        $k13 = "[LEFT]" ascii wide nocase
        $k14 = "[RIGHT]" ascii wide nocase
        $k15 = "[UP]" ascii wide nocase
        $k16 = "[DOWN]" ascii wide nocase
        $a1 = "GetAsyncKeyState" ascii
        $a2 = "SetWindowsHookEx" ascii
        $a3 = "GetRawInputData" ascii
        $a4 = "GetKeyState" ascii
    condition:
        6 of ($m*, $k*) and 2 of ($m*) and 1 of ($a*)
}
