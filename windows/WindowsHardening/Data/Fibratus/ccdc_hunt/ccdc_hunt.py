"""
BYU CCDC hunt filament: rate, volume and periodicity detections that the
Fibratus rule language cannot express (it has no counters or aggregations).

Detectors:
  beacon       outbound connections to the same host:port at a regular interval
  dns_volume   many unique subdomains of one domain queried by one process
  auth_burst   many inbound connections to an auth port from one source IP
  fanout       one process connecting to many hosts on auth/admin ports
  recon_burst  one parent launching many distinct discovery tools quickly
  file_burst   one process renaming/deleting many files across many folders
  exfil        one process sending a large volume of bytes to remote hosts

The filament and the Fibratus service share kernel trace sessions, so only one
can run at a time. Start-FibratusHunt (WindowsHardening module) stops the
service, runs this filament until you press Q, and starts the service again.

Response: every alert writes an evidence folder under C:/ccdc/ccdc_hunt/cases.
Process actions (suspend, kill, quarantine, disable account) only happen in
enforce mode; otherwise the filament says what it WOULD have done (dry-run).
No IP blocking is done anywhere. See RESPONSES below.

Usage:  Start-FibratusHunt [-Respond]          (or by hand, with the service stopped:)
        fibratus run -f ccdc_hunt              (detect + evidence, dry-run)
        fibratus run -f "ccdc_hunt,enforce"    (detect + evidence + response)
Alerts go to every alert sender enabled in fibratus.yml (Eventlog by default).
"""

import ipaddress
import json
import ntpath
import os
import statistics
import subprocess
import sys
import time
from collections import defaultdict, deque
from contextlib import contextmanager

# ----------------------------------------------------------------------------
# Tunables. EDIT TEAM_SUBNETS before the competition.
# ----------------------------------------------------------------------------
# Addresses in these networks count as your own. beacon and exfil ignore traffic
# to them and auth_burst ignores connections from them, so add your internal
# subnets (including the Splunk/log server) or a log forwarder looks like a beacon.
TEAM_SUBNETS = [
    '127.0.0.0/8',
    '169.254.0.0/16',
    '224.0.0.0/4',
    # '10.120.0.0/24',   # <- add your team's internal subnets here
]

# Monitoring and log agents: never suspended or killed, and ignored by beacon and
# exfil (they send steady, large traffic to the log server by design).
MONITORING_AGENTS = {
    'splunkd.exe', 'splunk.exe', 'splunk-winevtlog.exe', 'splunk-admon.exe',
    'splunk-netmon.exe', 'splunk-perfmon.exe', 'splunk-powershell.exe',
    'splunk-regmon.exe', 'splunk-winhostinfo.exe', 'splunk-winprintmon.exe',
    'splunk-monitornohandle.exe', 'splunk-wmi.exe',
    'wazuh-agent.exe', 'ossec-agent.exe', 'nxlog.exe',
    'clamd.exe', 'freshclam.exe', 'clamscan.exe',
    'sysmon.exe', 'sysmon64.exe', 'fibratus.exe',
}

AUTH_PORTS = {21, 22, 88, 135, 139, 389, 445, 636, 1433, 3389, 5985, 5986}

BEACON_MIN_CONNECTIONS = 8        # connections needed before judging regularity
BEACON_MIN_INTERVAL = 5.0         # seconds; faster than this is normal chatter
BEACON_MAX_INTERVAL = 1800.0      # seconds
BEACON_MAX_JITTER = 0.25          # stdev / mean of intervals
BEACON_IGNORE = {
    'svchost.exe', 'msmpeng.exe', 'mssense.exe', 'chrome.exe', 'msedge.exe',
    'firefox.exe', 'onedrive.exe', 'teams.exe', 'ms-teams.exe', 'searchapp.exe',
    'fibratus.exe', 'lsass.exe', 'compattelrunner.exe', 'wuauclt.exe',
} | MONITORING_AGENTS

DNS_WINDOW = 60.0
DNS_UNIQUE_SUBDOMAINS = 60

AUTH_WINDOW = 60.0
AUTH_CONNECTIONS = 40

FANOUT_WINDOW = 60.0
FANOUT_HOSTS = 15
FANOUT_IGNORE = {'lsass.exe', 'svchost.exe', 'system', 'dfsrs.exe', 'dns.exe', 'ntfrs.exe'}

RECON_WINDOW = 120.0
RECON_DISTINCT_TOOLS = 5
RECON_TOOLS = {
    'whoami.exe', 'net.exe', 'net1.exe', 'nltest.exe', 'ipconfig.exe', 'systeminfo.exe',
    'tasklist.exe', 'quser.exe', 'qwinsta.exe', 'query.exe', 'netstat.exe', 'arp.exe',
    'route.exe', 'hostname.exe', 'dsquery.exe', 'adfind.exe', 'nslookup.exe', 'klist.exe',
    'cmdkey.exe', 'setspn.exe', 'gpresult.exe', 'netsh.exe', 'sc.exe', 'reg.exe',
    'wmic.exe', 'getmac.exe', 'nbtstat.exe', 'csvde.exe', 'ldifde.exe', 'dsget.exe',
    'fsutil.exe', 'driverquery.exe', 'ping.exe',
}

FILE_WINDOW = 30.0
FILE_OPS = 100
FILE_DIRS = 10
FILE_IGNORE = {
    'svchost.exe', 'msmpeng.exe', 'tiworker.exe', 'trustedinstaller.exe', 'msiexec.exe',
    'searchindexer.exe', 'searchprotocolhost.exe', 'chrome.exe', 'msedge.exe',
    'firefox.exe', 'onedrive.exe', 'explorer.exe', 'cleanmgr.exe', 'dismhost.exe',
    'fibratus.exe', 'mrt.exe', 'wuauclt.exe', 'compattelrunner.exe',
}

EXFIL_WINDOW = 300.0
EXFIL_BYTES = 100 * 1024 * 1024
EXFIL_IGNORE = {'svchost.exe', 'msmpeng.exe', 'onedrive.exe'} | MONITORING_AGENTS

ALERT_COOLDOWN = 900.0            # seconds before the same detector/key alerts again

# ----------------------------------------------------------------------------
# Response. Every alert records evidence. The actions below only run in enforce
# mode (`fibratus run -f "ccdc_hunt,enforce"`); otherwise they are reported as
# "dry-run: would ...". Run dry-run on a normal box first and tune.
# ----------------------------------------------------------------------------
RESPONSE_MODE = 'dry-run'          # 'dry-run' or 'enforce'; the ",enforce" argument overrides

# What to do to the process behind each detector, besides recording evidence:
#   suspend     freeze it at once (stops the damage, keeps it alive for evidence)
#   kill        terminate it once evidence is collected (it is suspended first)
#   quarantine  zip its program file into C:\ccdc\ccdc_hunt\quarantine and disable any
#               service, scheduled task or Run key that starts it. Skipped for programs
#               under Windows or Program Files (powershell.exe, cmd.exe, ...).
RESPONSES = {
    'file_burst':  {'kill', 'quarantine'},
    'exfil':       {'kill', 'quarantine'},
    'beacon':      {'kill', 'quarantine'},
    'dns_volume':  {'kill', 'quarantine'},
    'fanout':      set(),            # your own admin tools trip this: evidence only
    'recon_burst': set(),            # evidence only (records the parent shell)
    'auth_burst':  set(),            # remote attacker, no local process: evidence only
}

# Detectors that also disable the account the process runs as. Leave this empty
# until PROTECTED_ACCOUNTS lists every account your team and the scoring engine use.
DISABLE_USER = set()               # e.g. {'file_burst', 'exfil'}
PROTECTED_ACCOUNTS = {
    'administrator',
    # 'blueteam', 'scoring',       # <- lowercase account names, no domain
}

# Never suspended or killed. Includes services you are scored on: killing w3wp.exe
# takes the website down.
PROTECTED_PROCESSES = {
    'system', 'registry', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe',
    'services.exe', 'lsass.exe', 'lsaiso.exe', 'svchost.exe', 'fontdrvhost.exe',
    'dwm.exe', 'explorer.exe', 'spoolsv.exe', 'msmpeng.exe', 'nissrv.exe', 'mssense.exe',
    'vmtoolsd.exe', 'conhost.exe',
    'w3wp.exe', 'httpd.exe', 'nginx.exe', 'php-cgi.exe', 'java.exe', 'tomcat9.exe',
    'sqlservr.exe', 'mysqld.exe', 'postgres.exe', 'dns.exe', 'ntfrs.exe', 'dfsrs.exe',
    'ismserv.exe', 'certsrv.exe', 'dhcpserver.exe', 'inetinfo.exe', 'ftpsvc.exe',
} | MONITORING_AGENTS

KILL_DELAY = 20.0                  # max seconds to wait for evidence before killing
CCDC_DIR = r'C:\ccdc\ccdc_hunt'
RESPOND_SCRIPT = r'C:\ProgramData\ccdc-fibratus\ccdc_hunt_respond.ps1'
KILL_EXIT_CODE = 0xCCDC            # exit code given to processes this filament kills

# ----------------------------------------------------------------------------
# State
# ----------------------------------------------------------------------------
_team_nets = [ipaddress.ip_network(n) for n in TEAM_SUBNETS]
_last_alert = {}                   # (detector, key) -> time of last alert
_beacons = defaultdict(lambda: deque(maxlen=BEACON_MIN_CONNECTIONS + 4))  # key -> [t]
_dns = defaultdict(deque)          # (exe, domain) -> [(t, subdomain)]
_auth = defaultdict(deque)         # (remote ip, port) -> [(t, None)]
_fanout = defaultdict(deque)       # (pid, exe) -> [(t, dip)]
_recon = defaultdict(deque)        # ppid -> [(t, tool)]
_files = defaultdict(deque)        # (pid, exe) -> [(t, folder)]
_exfil = defaultdict(deque)        # (pid, exe) -> [(t, bytes)]
_WINDOWS = ((_dns, DNS_WINDOW), (_auth, AUTH_WINDOW), (_fanout, FANOUT_WINDOW),
            (_recon, RECON_WINDOW), (_files, FILE_WINDOW), (_exfil, EXFIL_WINDOW))
_enforce = RESPONSE_MODE == 'enforce'
_pending_kills = {}                # pid -> dict(exe, deadline, marker, case, detector)
_last_pending_check = 0.0


def _now():
    return time.time()


def _lower(value):
    return str(value).lower() if value is not None else ''


def _stamp(fmt='%Y-%m-%d %H:%M:%S'):
    return time.strftime(fmt)


def _is_remote(ip):
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    if addr.is_unspecified or addr.is_loopback:
        return False
    return not any(addr in net for net in _team_nets if addr.version == net.version)


def _slide(store, key, item, window, now):
    """Append (now, item) to store[key], drop entries older than window, return the deque."""
    dq = store[key]
    dq.append((now, item))
    while dq and now - dq[0][0] > window:
        dq.popleft()
    return dq


def _alert(detector, key, title, text, severity='high', pid=None, exe=None,
           remote=None, context=None):
    now = _now()
    if now - _last_alert.get((detector, key), 0) < ALERT_COOLDOWN:
        return
    _last_alert[(detector, key)] = now
    # console line so alerts are visible while `fibratus run -f ccdc_hunt` is open
    print('[CCDC-HUNT ALERT] [%s] %s | %s' % (severity.upper(), title, text), flush=True)
    emit_alert('CCDC hunt - ' + title, text, severity=severity,
               tags=['ccdc', 'ccdc-hunt', detector])
    try:
        _respond(detector, title, text, severity, pid, exe, remote, context or {})
    except Exception as e:  # a response bug must never stop detection
        print('[CCDC-HUNT RESPONSE] error: %r' % (e,), flush=True)


# ----------------------------------------------------------------------------
# Process control (Win32 through ctypes)
# ----------------------------------------------------------------------------
def _load_ctypes():
    """Import ctypes inside Fibratus's embedded Python.

    Fibratus sets the module search path to <Fibratus>\\Python\\python37.zip only, so
    _ctypes.pyd, which sits next to that zip, is not importable until its folder is on
    sys.path. Returns None if ctypes still cannot load: alerts and evidence keep working,
    process actions are skipped.
    """
    dirs = [os.path.dirname(p) for p in sys.path if p.lower().endswith('.zip')]
    dirs.append(os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'),
                             'Fibratus', 'Python'))
    for d in map(os.path.normpath, dirs):
        if os.path.isfile(os.path.join(d, '_ctypes.pyd')) and d not in sys.path:
            sys.path.append(d)
    try:
        import ctypes as mod
        k32 = mod.WinDLL('kernel32', use_last_error=True)
        k32.OpenProcess.restype = mod.c_void_p
        k32.OpenProcess.argtypes = (mod.c_uint32, mod.c_int, mod.c_uint32)
        k32.CloseHandle.argtypes = (mod.c_void_p,)
        k32.QueryFullProcessImageNameW.argtypes = (
            mod.c_void_p, mod.c_uint32, mod.c_wchar_p, mod.POINTER(mod.c_uint32))
        k32.TerminateProcess.argtypes = (mod.c_void_p, mod.c_uint32)
        ntdll = mod.WinDLL('ntdll')
        ntdll.NtSuspendProcess.argtypes = (mod.c_void_p,)
        ntdll.NtSuspendProcess.restype = mod.c_long
        return mod, k32, ntdll
    except Exception:
        return None, None, None


ctypes, _k32, _ntdll = _load_ctypes()
_QUERY, _SUSPEND, _TERMINATE = 0x1000, 0x0800, 0x0001


@contextmanager
def _handle(pid, access):
    """Open a process handle (None if the pid is gone or access is denied)."""
    h = _k32.OpenProcess(access, False, int(pid))
    try:
        yield h
    finally:
        if h:
            _k32.CloseHandle(h)


def _image_path(pid):
    with _handle(pid, _QUERY) as h:
        if not h:
            return None
        buf = ctypes.create_unicode_buffer(1024)
        size = ctypes.c_uint32(len(buf))
        return buf.value if _k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)) else None


def _suspend(pid):
    with _handle(pid, _SUSPEND) as h:
        return bool(h) and _ntdll.NtSuspendProcess(h) == 0


def _terminate(pid):
    with _handle(pid, _TERMINATE) as h:
        return bool(h) and bool(_k32.TerminateProcess(h, KILL_EXIT_CODE))


def _check_target(pid, exe):
    """Return (image_path, None) if pid may be acted on, else (None, reason)."""
    if ctypes is None:
        return None, 'ctypes did not load in the Fibratus Python'
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return None, 'no local process'
    if pid <= 4 or pid in (os.getpid(), os.getppid()):
        return None, 'pid %d is the system or Fibratus itself' % pid
    image = _image_path(pid)
    if not image:
        return None, 'pid %d already exited or cannot be opened' % pid
    name = ntpath.basename(image).lower()
    if exe and name != ntpath.basename(exe).lower():
        return None, 'pid %d now belongs to %s, not %s' % (pid, name, exe)
    if name in PROTECTED_PROCESSES:
        return None, '%s is in PROTECTED_PROCESSES' % name
    return image, None


# ----------------------------------------------------------------------------
# Response: evidence folder, suspend, delayed kill
# ----------------------------------------------------------------------------
def _append(path, line):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
    except OSError:
        pass


def _log(record):
    _append(os.path.join(CCDC_DIR, 'actions.jsonl'), json.dumps(record, default=str))


def _launch_helper(case):
    """Start the PowerShell evidence/response helper for a case, hidden and detached."""
    if not os.path.isfile(RESPOND_SCRIPT):
        return False
    ps = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'),
                      r'System32\WindowsPowerShell\v1.0\powershell.exe')
    subprocess.Popen(
        [ps, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
         '-WindowStyle', 'Hidden', '-File', RESPOND_SCRIPT, '-CaseDir', case],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=0x08000000)  # CREATE_NO_WINDOW
    return True


def _respond(detector, title, text, severity, pid, exe, remote, context):
    target = pid if pid is not None else str(remote or 'na').replace(':', '-')
    case = os.path.join(CCDC_DIR, 'cases', '%s_%s_%s' % (_stamp('%Y%m%d-%H%M%S'), detector, target))
    planned = set(RESPONSES.get(detector, ()))
    if detector in DISABLE_USER:
        planned.add('disable_user')
    done, notes, image = [], [], None

    if planned:
        image, why = _check_target(pid, exe)
        if why:
            notes.append('no process action: ' + why)
            planned = set()

    if not _enforce:
        if planned & {'suspend', 'kill'}:
            notes.append('dry-run: would suspend' + (' then kill' if 'kill' in planned else ''))
        later = sorted(planned & {'quarantine', 'disable_user'})
        if later:
            notes.append('dry-run: would ' + ' and '.join(later))
    elif planned & {'suspend', 'kill'}:
        if _suspend(pid):
            done.append('suspended')
        else:
            notes.append('suspend failed')

    alert = {
        'time': _stamp(), 'detector': detector, 'title': title, 'text': text,
        'severity': severity, 'pid': pid, 'exe': exe, 'image': image,
        'remote': str(remote) if remote is not None else None, 'context': context,
        'enforce': _enforce, 'planned': sorted(planned), 'done': done, 'notes': notes,
        'protected_accounts': sorted(PROTECTED_ACCOUNTS), 'ccdc_dir': CCDC_DIR,
    }
    launched = False
    try:
        os.makedirs(case, exist_ok=True)
        with open(os.path.join(case, 'alert.json'), 'w', encoding='utf-8') as f:
            json.dump(alert, f, indent=2, default=str)
        launched = _launch_helper(case)
        if not launched:
            notes.append('evidence helper missing: %s' % RESPOND_SCRIPT)
    except OSError as e:
        notes.append('could not write evidence folder: %s' % e)

    if _enforce and 'kill' in planned:
        # kill once the helper writes evidence.done, or after KILL_DELAY at the latest
        _pending_kills[int(pid)] = {
            'exe': ntpath.basename(image).lower(), 'case': case, 'detector': detector,
            'marker': os.path.join(case, 'evidence.done'),
            'deadline': _now() + (KILL_DELAY if launched else 0)}
        _process_pending_kills(_now())

    _log({'time': alert['time'], 'detector': detector, 'pid': pid, 'exe': exe,
          'remote': alert['remote'], 'enforce': _enforce, 'planned': alert['planned'],
          'done': done, 'notes': notes, 'case': case})
    print('[CCDC-HUNT RESPONSE] %s: %s | evidence: %s'
          % (detector, ', '.join(done + notes) or 'evidence only', case), flush=True)


def _process_pending_kills(now):
    global _last_pending_check
    _last_pending_check = now
    for pid, p in list(_pending_kills.items()):
        if now < p['deadline'] and not os.path.exists(p['marker']):
            continue
        del _pending_kills[pid]
        image = _image_path(pid)
        if not image:
            result = 'already exited'
        elif ntpath.basename(image).lower() != p['exe']:
            result = 'not killed: pid now belongs to %s' % ntpath.basename(image)
        else:
            result = 'killed' if _terminate(pid) else 'kill failed'
        line = '%s (pid %s): %s' % (p['exe'], pid, result)
        _append(os.path.join(p['case'], 'response.txt'), '%s  %s' % (_stamp('%H:%M:%S'), line))
        _log({'time': _stamp(), 'detector': p['detector'], 'pid': pid, 'exe': p['exe'],
              'kill': result, 'case': p['case']})
        print('[CCDC-HUNT RESPONSE] %s %s' % (p['detector'], line), flush=True)


# ----------------------------------------------------------------------------
# Detectors
# ----------------------------------------------------------------------------
def _on_connect(event, params, now):
    exe, pid, cmd = _lower(event.get('exe')), event.get('pid'), event.get('cmdline')
    dip, dport = params.get('dip'), params.get('dport')

    # beaconing: many connections to one host:port at a steady interval
    if exe not in BEACON_IGNORE and _is_remote(dip):
        key = (exe, str(dip), dport)
        times = _beacons[key]
        times.append(now)
        if len(times) >= BEACON_MIN_CONNECTIONS:
            intervals = [b - a for a, b in zip(times, list(times)[1:])]
            mean = statistics.mean(intervals)
            jitter = statistics.pstdev(intervals) / mean if mean else 1.0
            if BEACON_MIN_INTERVAL <= mean <= BEACON_MAX_INTERVAL and jitter <= BEACON_MAX_JITTER:
                _alert('beacon', key, 'Possible C2 beaconing',
                       '%s (pid %s) connected to %s:%s %d times every %.1fs (jitter %.0f%%). '
                       'cmdline: %s' % (exe, pid, dip, dport, len(times), mean, jitter * 100, cmd),
                       pid=pid, exe=exe,
                       context={'destination': '%s:%s' % (dip, dport),
                                'intervals_s': [round(i, 1) for i in intervals], 'cmdline': cmd})

    # fan-out: one process reaching many hosts on auth / admin ports
    if dport in AUTH_PORTS and exe not in FANOUT_IGNORE:
        key = (pid, exe)
        hosts = {d for _, d in _slide(_fanout, key, str(dip), FANOUT_WINDOW, now)}
        if len(hosts) >= FANOUT_HOSTS:
            _alert('fanout', key, 'Process connecting to many hosts on auth/admin ports',
                   '%s (pid %s) reached %d hosts on ports like %s within %ds '
                   '(scanning, spraying or lateral movement). cmdline: %s'
                   % (exe, pid, len(hosts), dport, FANOUT_WINDOW, cmd),
                   pid=pid, exe=exe,
                   context={'hosts': sorted(hosts)[:100], 'port': dport, 'cmdline': cmd})


def _on_accept(event, params, now):
    sport, dport = params.get('sport'), params.get('dport')
    if dport in AUTH_PORTS:
        remote, port = params.get('sip'), dport
    elif sport in AUTH_PORTS:
        remote, port = params.get('dip'), sport
    else:
        return
    if not _is_remote(remote):
        return
    key = (str(remote), port)
    count = len(_slide(_auth, key, None, AUTH_WINDOW, now))
    if count >= AUTH_CONNECTIONS:
        _alert('auth_burst', key, 'Inbound connection burst to authentication port',
               '%s opened %d connections to local port %s within %ds '
               '(password guessing / spraying / brute force?)' % (remote, count, port, AUTH_WINDOW),
               remote=remote, context={'remote': str(remote), 'port': port, 'connections': count})


def _on_send(event, params, now):
    exe, pid = _lower(event.get('exe')), event.get('pid')
    dest = '%s:%s' % (params.get('dip'), params.get('dport'))
    if exe in EXFIL_IGNORE or not _is_remote(params.get('dip')):
        return
    try:
        size = int(params.get('size') or 0)
    except (TypeError, ValueError):
        return
    key = (pid, exe)
    total = sum(s for _, s in _slide(_exfil, key, size, EXFIL_WINDOW, now))
    if total >= EXFIL_BYTES:
        _alert('exfil', key, 'Large outbound data transfer',
               '%s (pid %s) sent %.1f MB to remote hosts (last: %s) within %ds. cmdline: %s'
               % (exe, pid, total / 1048576.0, dest, EXFIL_WINDOW, event.get('cmdline')),
               pid=pid, exe=exe,
               context={'bytes': total, 'last_destination': dest, 'cmdline': event.get('cmdline')})


def _on_dns(event, params, now):
    name = _lower(params.get('name')).rstrip('.')
    labels = name.split('.')
    if len(labels) < 3 or name.endswith('.arpa'):
        return
    domain, sub = '.'.join(labels[-2:]), '.'.join(labels[:-2])
    exe = _lower(event.get('exe'))
    key = (exe, domain)
    unique = {s for _, s in _slide(_dns, key, sub, DNS_WINDOW, now)}
    if len(unique) >= DNS_UNIQUE_SUBDOMAINS:
        _alert('dns_volume', key, 'High volume of unique DNS subdomains',
               '%s queried %d unique subdomains of %s within %ds (DNS tunneling?). Example: %s'
               % (exe, len(unique), domain, DNS_WINDOW, name),
               pid=event.get('pid'), exe=exe,
               context={'domain': domain, 'sample': sorted(unique)[:25]})


def _on_process(event, params, now):
    child = _lower(params.get('name') or event.get('exe'))
    if child not in RECON_TOOLS:
        return
    ppid = params.get('ppid') or event.get('ppid')
    cmd = params.get('cmdline') or event.get('cmdline')
    tools = sorted({t for _, t in _slide(_recon, ppid, child, RECON_WINDOW, now)})
    if len(tools) >= RECON_DISTINCT_TOOLS:
        # the parent's name is only known when the event comes from the parent itself
        parent_exe = _lower(event.get('exe')) if str(event.get('pid')) == str(ppid) else None
        _alert('recon_burst', ppid, 'Burst of discovery commands',
               'Parent pid %s launched %d distinct discovery tools within %ds: %s. Latest: %s'
               % (ppid, len(tools), RECON_WINDOW, ', '.join(tools), cmd),
               severity='medium', pid=ppid, exe=parent_exe,
               context={'tools': tools, 'latest_cmdline': cmd})


def _on_file(event, params, now):
    exe, pid = _lower(event.get('exe')), event.get('pid')
    path = str(params.get('file_path') or '')
    if exe in FILE_IGNORE or not path:
        return
    key = (pid, exe)
    dq = _slide(_files, key, path.rsplit('\\', 1)[0].lower(), FILE_WINDOW, now)
    dirs = {d for _, d in dq}
    if len(dq) >= FILE_OPS and len(dirs) >= FILE_DIRS:
        _alert('file_burst', key, 'Mass file rename/delete (ransomware-like)',
               '%s (pid %s) renamed/deleted %d files across %d folders within %ds. '
               'Latest: %s. cmdline: %s'
               % (exe, pid, len(dq), len(dirs), FILE_WINDOW, path, event.get('cmdline')),
               severity='critical', pid=pid, exe=exe,
               context={'folders': sorted(dirs)[:50], 'latest': path,
                        'cmdline': event.get('cmdline')})


_HANDLERS = {
    'Connect': _on_connect,
    'Accept': _on_accept,
    'Send': _on_send,
    'QueryDns': _on_dns,
    'CreateProcess': _on_process,
    'RenameFile': _on_file,
    'DeleteFile': _on_file,
}


# ----------------------------------------------------------------------------
# Fibratus entry points
# ----------------------------------------------------------------------------
def on_init():
    global _enforce
    args = [str(a).lower() for a in getattr(sys, 'argv', [])[1:]]
    if 'enforce' in args:
        _enforce = True
    elif 'dry-run' in args or 'dryrun' in args:
        _enforce = False
    names = ', '.join("'%s'" % n for n in _HANDLERS)
    set_filter('evt.name in (%s)' % names)
    interval(10)
    print('[CCDC-HUNT] filament loaded; watching %s events' % '/'.join(_HANDLERS), flush=True)
    print('[CCDC-HUNT] response mode: ' + (
        'ENFORCE (suspend/kill/quarantine are live)' if _enforce
        else 'dry-run (evidence only; add ",enforce" to act)'), flush=True)
    if not os.path.isfile(RESPOND_SCRIPT):
        print('[CCDC-HUNT] WARNING: %s not found; evidence collection is off'
              % RESPOND_SCRIPT, flush=True)
    if ctypes is None:
        print('[CCDC-HUNT] WARNING: ctypes did not load from the Fibratus Python folder; '
              'alerts and evidence work, suspend/kill/quarantine are skipped', flush=True)


def on_next_event(event):
    handler = _HANDLERS.get(event.get('name'))
    if handler is None:
        return
    now = _now()
    handler(event, event.get('params') or {}, now)
    if _pending_kills and now - _last_pending_check >= 1.0:
        _process_pending_kills(now)


def on_interval():
    now = _now()
    if _pending_kills:
        _process_pending_kills(now)
    for store, window in _WINDOWS:
        for key in list(store):
            dq = store[key]
            while dq and now - dq[0][0] > window:
                dq.popleft()
            if not dq:
                del store[key]
    for key in [k for k, t in _beacons.items() if now - t[-1] > BEACON_MAX_INTERVAL * 2]:
        del _beacons[key]
    for key in [k for k, t in _last_alert.items() if now - t > ALERT_COOLDOWN]:
        del _last_alert[key]
