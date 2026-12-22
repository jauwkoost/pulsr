"""
System matters per server: updating apps, system updates, restart required, SSH attempts, Docker space,
watchtower. Plus two-factor authentication (TOTP), Caddy sites and the disk forecast.
Everything that has to happen on the server itself goes through console.run_host (helper container with nsenter).
"""
import base64
import hashlib
import hmac
import json
import os
import re
import urllib.parse
import secrets
import shlex
import threading
import time
from datetime import datetime
from urllib.parse import quote

import console as con
import discover
from lang import tr

ANSI = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Za-z0-9]|\x1b[=>]')
SEP = '\x1f'

# ---------------------------------------------------------------- scan of the server (runs on the server itself)

SCAN = r'''
export LC_ALL=C
S=$(printf '\037')
for d in "$@"; do
  if [ ! -d "$d/.git" ]; then printf 'app%s%s%snogit%s%s\n' "$S" "$d" "$S" "$S" "$([ -f "$d/pulsr-update.sh" ] || [ -f "$d/bijwerken.sh" ] && echo 1)"; continue; fi
  G="git -C $d -c safe.directory=*"
  timeout 30 $G fetch -q 2>/dev/null; fe=$?
  br=$($G rev-parse --abbrev-ref HEAD 2>/dev/null)
  behind=$($G rev-list --count 'HEAD..@{u}' 2>/dev/null)
  dirty=$($G status --porcelain -uno 2>/dev/null | wc -l)
  scr=""; [ -f "$d/pulsr-update.sh" ] && scr=1; [ -f "$d/bijwerken.sh" ] && scr=1
  loc=$($G log -1 --format="%h${S}%ct${S}%s" 2>/dev/null)
  rem=$($G log -1 --format="%h${S}%ct${S}%s" '@{u}' 2>/dev/null)
  printf 'app%s%s%sgit%s%s%s%s%s%s%s%s%s%s%s%s%s%s\n' "$S" "$d" "$S" "$S" "$scr" "$S" "$br" "$S" "$behind" "$S" "$fe" "$S" "$dirty" "$S" "$loc" "$S" "$rem"
  if [ "${behind:-0}" != 0 ] && [ -f "$d/bin/pulsr" ]; then
    for l in en nl; do
      f=CHANGELOG.md; [ $l = nl ] && f=CHANGELOG.nl.md
      printf 'chg%s%s%s%s\n' "$S" $l "$S" "$($G show "@{u}:$f" 2>/dev/null | head -c 8000 | base64 | tr -d '\n')"
    done
  fi
done
if command -v apt-get >/dev/null; then
  up=$(timeout 90 apt-get -s -o Debug::NoLocking=1 --with-new-pkgs upgrade 2>/dev/null | grep '^Inst ')
  n=$(printf '%s\n' "$up" | grep -c '^Inst ')
  sec=$(printf '%s\n' "$up" | grep -c -- '-security')
  printf 'apt%s%s%s%s%s%s\n' "$S" "$n" "$S" "$sec" "$S" "$(stat -c %Y /var/lib/apt/lists 2>/dev/null)"
  printf '%s\n' "$up" | head -80 | awk -v s="$S" '/^Inst /{sec=($0 ~ /-security/)?"1":""; print "pkg" s $2 s sec}'
fi
if [ -f /var/run/reboot-required ]; then
  printf 'reboot%s%s%s%s\n' "$S" "$(stat -c %Y /var/run/reboot-required)" "$S" "$(sort -u /var/run/reboot-required.pkgs 2>/dev/null | tr '\n' ' ')"
fi
printf 'boot%s%s\n' "$S" "$(cut -d. -f1 /proc/uptime)"
printf 'clock%s%s%s%s\n' "$S" "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" "$S" "$(timedatectl show -p NTP --value 2>/dev/null)"
printf 'lanip%s%s\n' "$S" "$(ip -4 route get 1.1.1.1 2>/dev/null | grep -o 'src [0-9.]*' | cut -d' ' -f2)"
if command -v caddy >/dev/null 2>&1 && [ -f /etc/caddy/Caddyfile ]; then
  cv=$(timeout 60 caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile 2>&1); cc=$?
  printf 'caddy%s%s%s%s\n' "$S" "$cc" "$S" "$(printf '%s\n' "$cv" | grep -iE 'error|invalid' | tail -1 | cut -c1-300)"
fi
L=$( (timeout 60 journalctl --since=-24h -o short-unix _COMM=sshd 2>/dev/null; timeout 60 journalctl --since=-24h -o short-unix _COMM=sshd-session 2>/dev/null) | grep -E 'Failed password|Invalid user|Accepted |authentication failure|maximum authentication')
if [ -z "$L" ] && [ -f /var/log/auth.log ]; then L=$(tail -200000 /var/log/auth.log | grep -E 'sshd.*(Failed password|Invalid user|Accepted )' | tail -20000); fi
if [ -n "$L" ]; then
  printf 'sshfail%s%s\n' "$S" "$(printf '%s\n' "$L" | grep -cE 'Failed password|Invalid user')"
  printf '%s\n' "$L" | grep -E 'Failed password|Invalid user' | grep -oE 'from [0-9a-fA-F.:]+' | sort | uniq -c | sort -rn | head -25 | awk -v s="$S" '{print "sship" s $3 s $1}'
  printf '%s\n' "$L" | grep 'Accepted ' | tail -8 | sed "s/^/sshok$S/"
else
  printf 'sshfail%s\n' "$S"
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --state=running,failed --plain --no-legend --no-pager 2>/dev/null | head -200 | awk -v s="$S" '{d=$5; for(i=6;i<=NF;i++) d=d " " $i; print "svc" s $1 s $4 s d}'
fi
# security: listening ports, firewall, ssh settings, fail2ban, automatic updates
ss -H -tlnp 2>/dev/null | awk -v s="$S" '{print "port" s $4 s $6}'
if command -v ufw >/dev/null 2>&1; then printf 'fw%sufw%s%s\n' "$S" "$S" "$(timeout 10 ufw status 2>/dev/null | head -1 | awk '{print $2}')"; fi
printf 'fwpol%s%s\n' "$S" "$(timeout 10 iptables -S INPUT 2>/dev/null | head -1 | awk '{print $3}')"
printf 'sshd%s%s\n' "$S" "$(timeout 10 sshd -T 2>/dev/null | grep -iE '^(passwordauthentication|permitrootlogin|kbdinteractiveauthentication|port) ' | tr '\n' ';')"
if command -v fail2ban-client >/dev/null 2>&1; then
  printf 'f2b%s%s%s%s%s%s\n' "$S" "$(systemctl is-active fail2ban 2>/dev/null)" "$S" "$(timeout 10 fail2ban-client status sshd 2>/dev/null | grep -i 'currently banned' | grep -oE '[0-9]+$')" "$S" "$(timeout 10 fail2ban-client status sshd 2>/dev/null | grep -i 'total banned' | grep -oE '[0-9]+$')"
fi
printf 'unattended%s%s%s%s\n' "$S" "$(systemctl is-enabled unattended-upgrades 2>/dev/null)" "$S" "$(grep -hs 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/10periodic | wc -l)"
if command -v tailscale >/dev/null 2>&1; then
  printf 'tailscale%s%s\n' "$S" "$(timeout 15 tailscale status --json 2>/dev/null | tr -d '\n\037' | head -c 300000)"
fi
'''


# parts of Linux itself: only shown when they failed
OWN_SERVICES = re.compile(r'^(systemd-|user@|user-runtime|getty@|serial-getty|dbus|polkit|accounts-daemon|multipathd|networkd-|ModemManager|udisks2|'
                          r'packagekit|snapd|rsyslog|unattended-upgrades|irqbalance|upower|wpa_supplicant|thermald|run-|pulsr|containerd$|qemu-guest)')


def news(b64):
    """From the changelog of the new version: everything newer than what runs here."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'VERSION')) as f:
        ours = f.read().strip()
    out = []
    for line in base64.b64decode(b64).decode('utf-8', 'ignore').splitlines():
        if re.match(r'## v?' + re.escape(ours) + r'\b', line):
            break
        if line.startswith('## ') or out and line.strip():
            out.append(line[:300])
    return out[:40]


def parse_scan(text):
    out = {'apps': {}, 'apt': None, 'pkgs': [], 'reboot': None, 'ssh': None, 'services': [], 'scanned': time.time()}
    ssh = {'failed': None, 'ips': [], 'ok': []}
    sec, ports_raw = {}, []
    for line in text.splitlines():
        f = line.rstrip('\r').split(SEP)
        k = f[0]
        if k == 'app' and len(f) >= 3:
            d = f[1]
            if f[2] == 'nogit':
                out['apps'][d] = {'git': False, 'script': len(f) > 3 and f[3] == '1'}
            elif len(f) >= 14:
                out['apps'][d] = {
                    'git': True, 'script': f[3] == '1', 'branch': f[4], 'behind': int(f[5]) if f[5].isdigit() else None,
                    'fetch_ok': f[6] == '0', 'dirty': int(f[7]) if f[7].strip().isdigit() else 0,
                    'l_hash': f[8], 'l_ts': int(f[9]) if f[9].isdigit() else None, 'l_subj': f[10],
                    'r_hash': f[11], 'r_ts': int(f[12]) if f[12].isdigit() else None, 'r_subj': f[13],
                }
        elif k == 'apt' and len(f) >= 3:
            out['apt'] = {'total': int(f[1] or 0), 'security': int(f[2] or 0),
                          'lists': int(f[3]) if len(f) > 3 and f[3].isdigit() else None}
        elif k == 'pkg' and len(f) >= 2:
            out['pkgs'].append({'name': f[1], 'security': len(f) > 2 and f[2] == '1'})
        elif k == 'reboot':
            out['reboot'] = {'since': int(f[1]) if len(f) > 1 and f[1].isdigit() else None,
                             'pkgs': (f[2].split() if len(f) > 2 else [])[:12]}
        elif k == 'chg' and len(f) >= 3:
            out.setdefault('changelog', {})[f[1]] = news(f[2])
        elif k == 'svc' and len(f) >= 4:
            n = f[1].removesuffix('.service')
            if f[2] == 'failed' or not OWN_SERVICES.match(n):
                out['services'].append({'name': n, 'failed': f[2] == 'failed', 'what': f[3][:80]})
        elif k == 'clock' and len(f) >= 3:
            out['clock'] = {'synced': f[1] == 'yes', 'ntp': f[2] == 'yes'} if f[1] else None
        elif k == 'lanip' and len(f) >= 2:
            out['lan_ip'] = f[1] or None
        elif k == 'caddy' and len(f) >= 2:
            out['caddy'] = {'name': 'Caddy', 'ok': f[1] == '0', 'error': (f[2] if len(f) > 2 else '') or None}
        elif k == 'port' and len(f) >= 2:
            ports_raw.append((f[1], f[2] if len(f) > 2 else ''))
        elif k == 'fw' and len(f) >= 3:
            sec['firewall'] = {'kind': f[1], 'active': f[2] == 'active'}
        elif k == 'fwpol' and len(f) >= 2:
            sec['policy'] = f[1] or None
        elif k == 'sshd' and len(f) >= 2:
            kv = dict(x.strip().split(' ', 1) for x in f[1].split(';') if ' ' in x.strip())
            if kv:
                sec['sshd'] = {'password': kv.get('passwordauthentication') == 'yes' or kv.get('kbdinteractiveauthentication') == 'yes',
                               'root': kv.get('permitrootlogin', ''), 'port': kv.get('port')}
        elif k == 'f2b' and len(f) >= 2:
            sec['fail2ban'] = {'active': f[1] == 'active', 'banned': int(f[2]) if len(f) > 2 and f[2].isdigit() else None,
                               'total': int(f[3]) if len(f) > 3 and f[3].isdigit() else None}
        elif k == 'unattended' and len(f) >= 2:
            sec['unattended'] = f[1] == 'enabled' and len(f) > 2 and f[2].strip() not in ('', '0')
        elif k == 'tailscale' and len(f) >= 2:
            out['tailscale'] = parse_tailscale(f[1])
        elif k == 'sshfail':
            ssh['failed'] = int(f[1]) if len(f) > 1 and f[1].strip().isdigit() else None
            out['ssh'] = ssh
        elif k == 'sship' and len(f) >= 3:
            ssh['ips'].append({'ip': f[1], 'count': int(f[2])})
        elif k == 'sshok' and len(f) >= 2:
            m = re.search(r'Accepted (\S+) for (\S+) from (\S+)', f[1])
            if m:
                ssh['ok'].append({'ts': _line_ts(f[1]), 'method': m.group(1), 'user': m.group(2), 'ip': m.group(3)})
    out['ssh'] = ssh if ssh['failed'] is not None or ssh['ok'] else out['ssh']
    sec['ports'] = parse_ports(ports_raw)
    out['security'] = sec
    return out


def port_scope(addr):
    """Where a listening address is reachable: local, tailscale, lan or all."""
    a = addr.strip('[]').split('%')[0]
    if a.startswith('127.') or a == '::1' or a.startswith('::ffff:127.'):
        return 'local'
    if a in ('0.0.0.0', '::', '*', ''):
        return 'all'
    if a.startswith('100.') and 64 <= int((a.split('.') + ['0', '0'])[1] or 0) <= 127 or a.startswith('fd7a:115c'):
        return 'tailscale'
    if a.startswith(('10.', '192.168.', '169.254.', 'fe80')) or re.match(r'172\.(1[6-9]|2\d|3[01])\.', a):
        return 'lan'
    return 'all'


def parse_ports(rows):
    """ss lines -> one line per port, the widest reach wins."""
    rank = {'local': 0, 'tailscale': 1, 'lan': 2, 'all': 3}
    ports = {}
    for addr, proc in rows:
        if ':' not in addr:
            continue
        host, _, port = addr.rpartition(':')
        if not port.isdigit():
            continue
        m = re.search(r'\(\("([^"]+)"', proc or '')
        scope = port_scope(host)
        p = ports.setdefault(int(port), {'port': int(port), 'scope': scope, 'proc': m and m.group(1)})
        if rank[scope] > rank[p['scope']]:
            p['scope'] = scope
        p['proc'] = p['proc'] or (m and m.group(1))
    return sorted(ports.values(), key=lambda p: (-rank[p['scope']], p['port']))


def parse_tailscale(raw):
    if not raw.strip():
        return {'state': 'Stopped', 'peers': []}  # installed, but the service is not running
    try:
        j = json.loads(raw)
    except ValueError:
        return {'state': 'unknown', 'peers': []}
    me = j.get('Self') or {}
    ips = me.get('TailscaleIPs') or []
    peers = [{'name': (p.get('DNSName') or p.get('HostName') or '').split('.')[0], 'online': bool(p.get('Online')), 'os': p.get('OS')}
             for p in (j.get('Peer') or {}).values()]
    return {'state': j.get('BackendState'), 'ip': next((i for i in ips if '.' in i), None),
            'name': (me.get('DNSName') or '').rstrip('.') or None, 'host': me.get('HostName'),
            'tailnet': (j.get('CurrentTailnet') or {}).get('Name'), 'login': j.get('AuthURL') or None,
            'peers': sorted(peers, key=lambda p: (not p['online'], p['name']))[:30]}


def _line_ts(line):
    m = re.match(r'(\d{9,11})\.\d+', line)
    if m:
        return int(m.group(1))
    m = re.match(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d\d:?\d\d|Z)?)', line)
    if m:
        try:
            return int(datetime.fromisoformat(m.group(1).replace('Z', '+00:00')).timestamp())
        except ValueError:
            pass
    return None


# ---------------------------------------------------------------- jobs (update, system updates, restart, clean up)

class Jobs:
    KEEP = 8

    def __init__(self, path=None):
        self.list = []
        self.lock = threading.Lock()
        self.path = path
        try:
            with open(path) as f:
                self.durations = json.load(f)
        except Exception:
            self.durations = {}

    def _remember(self, job):
        if job['status'] != 'ok' or not self.path:
            return
        key = f"{job['kind']}|{job['target']}"
        took = job['ended'] - job['started']
        old = self.durations.get(key)
        self.durations[key] = round(took if not old else 0.5 * old + 0.5 * took, 1)
        try:
            with open(self.path, 'w') as f:
                json.dump(self.durations, f)
        except OSError:
            pass

    @staticmethod
    def estimate(job):
        """Progress (0..1) and remaining seconds. apt: from the log; otherwise: from the previous duration."""
        if job['status'] != 'running':
            return (1.0 if job['status'] == 'ok' else None), 0
        el = time.time() - job['started']
        if job['kind'] == 'apt':
            p = apt_progress(job['log'])
            eta = el / p * (1 - p) if p > 0.1 else None
            return p, eta
        exp = job.get('expected')
        if exp:
            p = min(0.95, el / exp)
            return p, max(5, exp - el) if el < exp else None
        return None, None

    def running(self, kind=None, target=None):
        return any(j['status'] == 'running' and (kind is None or j['kind'] == kind) and (target is None or j['target'] == target)
                   for j in self.list)

    def start(self, kind, target, label, fn, after=None):
        if self.running(kind, target):
            raise RuntimeError(tr('This is already running'))
        job = {'id': secrets.token_hex(6), 'kind': kind, 'target': target, 'label': label, 'status': 'running',
               'started': time.time(), 'ended': None, 'code': None, 'log': '', 'progress': None, 'eta': None,
               'expected': self.durations.get(f'{kind}|{target}')}
        with self.lock:
            self.list.append(job)
            self.list[:] = self.list[-self.KEEP:]

        def out(text):
            text = ANSI.sub('', text).replace('\r\n', '\n').replace('\r', '\n')
            job['log'] = (job['log'] + text)[-60000:]

        def run():
            try:
                code = fn(out)
            except Exception as e:
                out(f'\n✗ {e}\n')
                code = -1
            job['code'] = code
            job['status'] = 'ok' if code == 0 else 'failed'
            job['ended'] = time.time()
            self._remember(job)
            out(f"\n{'✓ Done' if code == 0 else f'✗ Failed (code {code})'} after {int(job['ended'] - job['started'])} s\n")
            if after:
                try:
                    after(job)
                except Exception:
                    pass
        threading.Thread(target=run, daemon=True).start()
        return job

    def public(self):
        now = time.time()
        out = []
        for j in self.list:
            d = {k: v for k, v in j.items() if k != 'log'}
            d['progress'], d['eta'] = self.estimate(j)
            # only send the log along while it is interesting
            if j['status'] == 'running' or now - (j['ended'] or now) < 3600:
                d['log'] = j['log'][-20000:]
            out.append(d)
        return out


def deploy_script(app):
    q = shlex.quote
    files = ' '.join(f'-f {q(f)}' for f in app.get('files') or [])
    return f'''cd {q(app['dir'])} || exit 1
echo "› folder: $(pwd)"
V() {{ [ -d .git ] && git -c safe.directory='*' log -1 --abbrev=12 --format="$1: %h (%s)" 2>/dev/null; }}
V "› version before update"
for f in pulsr-update.sh bijwerken.sh; do
  if [ -f $f ]; then echo "› sh $f"; sh $f; rc=$?; V "› version after update"; exit $rc; fi
done
if [ -d .git ]; then echo "› git pull"; git -c safe.directory='*' pull --ff-only || exit 1; fi
echo "› docker compose up -d --build"
docker compose -p {q(app['project'])} {files} up -d --build; rc=$?
V "› version after update"
exit $rc
'''


VERSION_RE = re.compile(r'› version (before|after) update: ([0-9a-f]{7,40}) \((.*)\)')


def deploy_versions(log):
    """From the update log: (old version, subject), (new version, subject)."""
    old = new = None
    for m in VERSION_RE.finditer(log or ''):
        if m.group(1) == 'before':
            old = old or (m.group(2), m.group(3))
        else:
            new = (m.group(2), m.group(3))
    return old, new


def rollback_script(app, rev):
    q = shlex.quote
    if not re.fullmatch(r'[0-9a-f]{7,40}', rev or ''):
        raise RuntimeError(tr('Invalid version'))
    files = ' '.join(f'-f {q(f)}' for f in app.get('files') or [])
    return f'''cd {q(app['dir'])} || exit 1
G() {{ git -c safe.directory='*' "$@"; }}
[ -d .git ] || {{ echo "✗ This app is not in git; rolling back is not possible."; exit 1; }}
if ! G diff --quiet || ! G diff --cached --quiet; then
  echo "✗ There are local changes in $(pwd). Rolling back would discard them, so this stops here."; G status --short -uno; exit 1
fi
G cat-file -e {rev}^{{commit}} 2>/dev/null || {{ echo "✗ Version {rev} does not exist (any more) in this folder."; exit 1; }}
G log -1 --abbrev=12 --format="› now: %h (%s)"
echo "› back to {rev}"
G reset --hard {rev} || exit 1
if [ -f pulsr-update.sh ] && [ -f bin/pulsr ]; then exec bash bin/pulsr _rebuild; fi
echo "› docker compose up -d --build"
docker compose -p {q(app['project'])} {files} up -d --build
'''


# ---- disk health (SMART), in the helper container with smartctl; sleeping disks are not woken up
SMART_SCRIPT = r'''
command -v smartctl >/dev/null || { echo "@@NONE"; exit 0; }
echo "@@LSBLK"
nsenter -t 1 -m -- lsblk -rno NAME,TYPE,MOUNTPOINT 2>/dev/null
smartctl --scan-open 2>/dev/null | while read dev _d type rest; do
  case "$dev" in /dev/*) ;; *) continue ;; esac
  echo "@@DEV $dev $type"
  timeout 60 smartctl -j -n standby -a "$dev" -d "$type" 2>&1
  echo
done
echo "@@END"
'''


def parse_smart(text, previous=None):
    """List of disks and their health. None if smartctl is missing."""
    if '@@NONE' in text:
        return None
    prev = {d['dev']: d for d in previous or []}
    parts = re.split(r'^@@(LSBLK|DEV [^\n]*|END)\s*$', text, flags=re.M)
    mounts, disks = {}, []
    parent = None
    for i in range(1, len(parts) - 1, 2):
        head, body = parts[i], parts[i + 1]
        if head == 'LSBLK':
            for line in body.splitlines():
                f = line.split(' ', 2)
                if len(f) < 2:
                    continue
                name, typ, mnt = f[0], f[1], (f[2] if len(f) > 2 else '').replace('\\x20', ' ')
                if typ == 'disk':
                    parent = name
                elif parent and mnt and mnt not in ('[SWAP]',) and not mnt.startswith(('/boot', '/snap')):
                    mounts.setdefault(parent, []).append(mnt)
            continue
        if not head.startswith('DEV '):
            continue
        _, dev, typ = (head.split() + ['', ''])[:3]
        try:
            j = json.loads(body[body.index('{'):body.rindex('}') + 1])
        except ValueError:
            continue
        msgs = ' '.join(m.get('string', '') for m in (j.get('smartctl') or {}).get('messages') or [])
        base = dev.rsplit('/', 1)[-1]
        if 'STANDBY' in msgs.upper():
            d = dict(prev.get(dev) or {'dev': dev, 'model': None, 'mounts': mounts.get(base, [])})
            d['asleep'] = True
            disks.append(d)
            continue
        if not j.get('smart_support', {}).get('available', True) and 'smart_status' not in j:
            continue
        if 'smart_status' not in j and not j.get('ata_smart_attributes') and not j.get('nvme_smart_health_information_log'):
            continue  # virtual disk (VPS) or no SMART
        attrs = {a['id']: (a.get('raw') or {}).get('value') for a in (j.get('ata_smart_attributes') or {}).get('table') or []}
        nv = j.get('nvme_smart_health_information_log') or {}
        d = {
            'dev': dev, 'type': typ, 'mounts': mounts.get(base, []),
            'model': j.get('model_name') or j.get('model_family') or (j.get('device') or {}).get('name'),
            'size': (j.get('user_capacity') or {}).get('bytes'), 'passed': (j.get('smart_status') or {}).get('passed'),
            'temp': (j.get('temperature') or {}).get('current'), 'hours': (j.get('power_on_time') or {}).get('hours'),
            'realloc': attrs.get(5), 'pending': attrs.get(197), 'uncorrect': attrs.get(198),
            'wear': nv.get('percentage_used'), 'media_errors': nv.get('media_errors'), 'critical': nv.get('critical_warning'),
            'ts': time.time(), 'asleep': False,
        }
        if dev.startswith('/dev/nvme') and not d['mounts']:
            d['mounts'] = [m for k, v in mounts.items() if k.startswith(base) for m in v]
        d['level'], d['issues'] = smart_level(d)
        disks.append(d)
    return disks


def smart_level(d):
    """('bad'|'warn'|'', [reasons]) for one disk."""
    bad, warn = [], []
    if d.get('passed') is False:
        bad.append(tr('the disk itself reports that it is about to fail'))
    if d.get('pending'):
        bad.append(tr('{0} sectors waiting to be replaced (unreadable)', d['pending']))
    if d.get('uncorrect'):
        bad.append(tr('{0} sectors beyond repair', d['uncorrect']))
    if d.get('critical'):
        bad.append(tr('critical warning from the NVMe disk'))
    if d.get('media_errors'):
        bad.append(tr('{0} read errors', d['media_errors']))
    if d.get('wear') is not None and d['wear'] >= 100:
        bad.append(tr('worn out (100% of the write capacity used)'))
    elif d.get('wear') is not None and d['wear'] >= 90:
        warn.append(tr('{0}% worn', d['wear']))
    if d.get('realloc'):
        warn.append(tr('{0} sectors replaced', d['realloc']))
    if d.get('temp') is not None and d['temp'] >= 60:
        warn.append(tr('hot: {0} °C', d['temp']))
    return ('bad' if bad else 'warn' if warn else ''), bad + warn


APT_SCRIPT = '''echo "› apt-get update"
apt-get update || exit 1
echo "› apt-get upgrade"
apt-get -y --with-new-pkgs -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade || exit 1
echo "› apt-get autoremove"
apt-get -y autoremove
if [ -f /var/run/reboot-required ]; then echo "› A restart is required."; fi
'''

REBOOT_SCRIPT = 'echo "› The server restarts in a few seconds."; sleep 3; systemctl reboot'


# ---------------------------------------------------------------- Docker space and watchtower

def docker_space(sock):
    df = con.docker(sock, 'GET', '/system/df', timeout=120) or {}
    images = df.get('Images') or []
    total = sum(i.get('Size', 0) for i in images)
    shared = sum(i.get('SharedSize', 0) or 0 for i in images)
    unused = [i for i in images if not i.get('Containers')]
    reclaim = sum(i.get('Size', 0) - (i.get('SharedSize', 0) or 0) for i in unused)
    cache = df.get('BuildCache') or []
    return {
        'images': len(images), 'images_size': df.get('LayersSize') or max(0, total - shared),
        'unused': len(unused), 'reclaim': max(0, reclaim),
        'cache': sum(c.get('Size', 0) for c in cache), 'cache_reclaim': sum(c.get('Size', 0) for c in cache if not c.get('InUse')),
    }


def prune(sock, out):
    out('› Removing unused images\n')
    r = con.docker(sock, 'POST', '/images/prune?filters=' + quote(json.dumps({'dangling': ['false']})), timeout=900) or {}
    n = len(r.get('ImagesDeleted') or [])
    out(f'  {n} layers removed, {round((r.get("SpaceReclaimed") or 0) / 1e9, 2)} GB freed\n')
    out('› Cleaning the build cache\n')
    r2 = con.docker(sock, 'POST', '/build/prune?all=1', timeout=900) or {}
    out(f'  {round((r2.get("SpaceReclaimed") or 0) / 1e9, 2)} GB freed\n')
    return 0


def watchtower_events(sock, containers):
    wt = next((c for c in containers if c.get('name') == 'watchtower' or 'watchtower' in (c.get('image') or '')), None)
    if not wt:
        return None
    raw = _docker_raw(sock, f"/containers/{wt['id']}/logs?stdout=1&stderr=1&timestamps=1&tail=3000")
    text = _demux(raw)
    events, last_run = [], None
    for line in text.splitlines():
        ts = _line_ts(line[:40])
        m = re.search(r'Found new (\S+) image', line)
        if m:
            events.append({'ts': ts, 'image': m.group(1)})
        if 'Session done' in line or 'Scheduling first run' in line:
            last_run = ts
    return {'name': wt['name'], 'events': events[-10:][::-1], 'last_run': last_run, 'state': wt.get('state')}


def _docker_raw(sock, path):
    c = con._Unix(sock, 30)
    try:
        c.request('GET', path, headers={'Host': 'docker'})
        r = c.getresponse()
        return r.read() if r.status < 400 else b''
    finally:
        c.close()


def _demux(raw):
    if raw[:1] in (b'\x01', b'\x02') and len(raw) >= 8 and raw[1:4] == b'\x00\x00\x00':
        out, i = [], 0
        while i + 8 <= len(raw):
            size = int.from_bytes(raw[i + 4:i + 8], 'big')
            out.append(raw[i + 8:i + 8 + size])
            i += 8 + size
        raw = b''.join(out)
    return raw.decode('utf-8', 'replace')


# ---------------------------------------------------------------- disk forecast

def forecast(points):
    """points: [(ts, used, size)] -> days until full, or None if it does not grow."""
    if len(points) < 4 or points[-1][0] - points[0][0] < 6 * 3600:
        return None
    n = len(points)
    mx = sum(p[0] for p in points) / n
    my = sum(p[1] for p in points) / n
    num = sum((p[0] - mx) * (p[1] - my) for p in points)
    den = sum((p[0] - mx) ** 2 for p in points)
    if den <= 0 or num <= 0:
        return None
    slope = num / den  # bytes per second
    if slope * 86400 < 50e6:  # less than 50 MB a day: not worth it
        return None
    free = points[-1][2] - points[-1][1]
    return max(0, round(free / slope / 86400, 1))


# ---------------------------------------------------------------- two-factor authentication (TOTP, like Google Authenticator)

def totp_new():
    return base64.b32encode(os.urandom(20)).decode().rstrip('=')


def totp_code(secret, t=None):
    key = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
    c = int((t if t is not None else time.time()) // 30)
    h = hmac.new(key, c.to_bytes(8, 'big'), hashlib.sha1).digest()
    o = h[-1] & 15
    return f'{(int.from_bytes(h[o:o + 4], "big") & 0x7FFFFFFF) % 1000000:06d}'


def totp_ok(secret, code):
    code = re.sub(r'\D', '', str(code or ''))
    if len(code) != 6 or not secret:
        return False
    now = time.time()
    return any(hmac.compare_digest(totp_code(secret, now + d * 30), code) for d in (-1, 0, 1))


def device_label(ua):
    ua = ua or ''
    dev = ('iPhone' if 'iPhone' in ua else 'iPad' if 'iPad' in ua else 'Android' if 'Android' in ua else
           'Mac' if 'Macintosh' in ua else 'Windows' if 'Windows' in ua else 'Linux' if 'Linux' in ua else tr('Device'))
    br = ('Edge' if 'Edg/' in ua else 'Firefox' if 'Firefox' in ua else 'Chrome' if ('Chrome' in ua or 'CriOS' in ua) else
          'Safari' if 'Safari' in ua else '')
    return f'{dev} · {br}' if br else dev


# ---------------------------------------------------------------- links to apps (npm, Caddy, local network)

LOCAL_HOSTS = {'127.0.0.1', 'localhost', '0.0.0.0', 'host.docker.internal', '::1'}
NOT_WEB = {21, 22, 23, 25, 53, 110, 143, 465, 587, 993, 995, 1883, 3306, 5432, 6379, 6881, 8883, 9000, 11211, 27017, 51413}


def npm_proxies(root, containers):
    """Proxy hosts from Nginx Proxy Manager: [(domains, upstream host, port, https)]."""
    out = []
    for c in containers:
        if not ('nginx-proxy-manager' in (c.get('image') or '') or c.get('name') in ('npm', 'nginx-proxy-manager')):
            continue
        for src, dst in c.get('mounts') or []:
            if dst != '/data':
                continue
            folder = os.path.join(root, src.lstrip('/'), 'nginx', 'proxy_host')
            for f in sorted(glob_conf(folder)):
                try:
                    with open(f, encoding='utf-8', errors='replace') as fh:
                        text = fh.read()
                except OSError:
                    continue
                names = re.search(r'server_name\s+([^;]+);', text)
                server = re.search(r'set \$server\s+"?([^";\s]+)"?;', text)
                port = re.search(r'set \$port\s+(\d+);', text)
                if names and server and port:
                    doms = [d for d in names.group(1).split() if '.' in d and '*' not in d]
                    if doms:
                        out.append((doms, server.group(1), int(port.group(1)), bool(re.search(r'listen\s+443', text))))
    return out


def glob_conf(folder):
    try:
        return [os.path.join(folder, n) for n in os.listdir(folder) if n.endswith('.conf')]
    except OSError:
        return []


def caddy_proxies(root, containers):
    out = []
    for text in discover.caddyfiles(root, containers):
        out += caddy_parse(text)
    return out


def caddy_parse(text):
    """Sites from a Caddyfile: [(domains, upstream host, port, https)]. Without reverse_proxy: host '' and port 0."""
    out, depth, cur, found = [], 0, None, False
    for raw in text.splitlines():
        line = re.sub(r'(^|\s)#.*$', '', raw).strip()
        if not line:
            continue
        if depth == 0 and line.endswith('{'):
            addr = line[:-1].strip()
            hosts = []
            if addr and not addr.startswith('('):
                for a in re.split(r'[,\s]+', addr):
                    secure = not a.startswith('http://')
                    a = re.sub(r'^https?://', '', a).split('/')[0]
                    h = a.rsplit(':', 1)[0] if a.count(':') == 1 else a
                    if discover.domain(h):
                        hosts.append(h)
            cur, found = (hosts, secure if hosts else True), False
        elif cur and cur[0] and not found:
            m = re.match(r'reverse_proxy\s+(?:https?://)?(\[[^\]]+\]|[^\s:{]+):(\d+)', line)
            if m:
                out.append((cur[0], m.group(1).strip('[]'), int(m.group(2)), cur[1]))
                found = True
        depth = max(0, depth + line.count('{') - line.count('}'))
        if depth == 0:
            if cur and cur[0] and not found:
                out.append((cur[0], '', 0, cur[1]))
            cur, found = None, False
    return out


def attach_links(containers, proxies, lan_ip):
    """Give every container a 'url' (domain) and possibly a 'lan_url' (local network)."""
    local = LOCAL_HOSTS | ({lan_ip} if lan_ip else set())
    for domains, host, port, https in proxies:
        h = host.lower()
        hit = None
        for c in containers:
            if h == c['name'].lower() or h in (c.get('aliases') or []) or h in (c.get('ips') or []):
                hit = c
                break
        if not hit and port and (h in local or re.match(r'^172\.\d+\.0\.1$', h)):
            hit = next((c for c in containers if any(p['port'] == port for p in c.get('pub') or [])), None)
        if hit and not hit.get('url'):
            hit['url'] = ('https://' if https else 'http://') + domains[0]
    if lan_ip:
        for c in containers:
            web = [p['port'] for p in c.get('pub') or [] if p['port'] not in NOT_WEB and p.get('ip') in ('', '0.0.0.0', '::', None)]
            if web and not c.get('url'):
                c['lan_url'] = f'http://{lan_ip}:{web[0]}'
    return containers


# ---------------------------------------------------------------- checks inside containers

def docker_exec(sock, cid, cmd, timeout=30):
    """Run a command in a container. Returns (exit code, output)."""
    r = con.docker(sock, 'POST', f'/containers/{cid}/exec', {'Cmd': cmd, 'AttachStdout': True, 'AttachStderr': True})
    eid = r['Id']
    c = con._Unix(sock, timeout)
    try:
        c.request('POST', f'/exec/{eid}/start', body=json.dumps({'Detach': False, 'Tty': False}),
                  headers={'Host': 'docker', 'Content-Type': 'application/json'})
        raw = c.getresponse().read()
    finally:
        c.close()
    code = (con.docker(sock, 'GET', f'/exec/{eid}/json') or {}).get('ExitCode')
    return code, _demux(raw)


def proxy_checks(sock, containers):
    out = []
    for c in containers:
        if c.get('state') != 'running':
            continue
        if 'nginx-proxy-manager' in (c.get('image') or '') or c['name'] in ('npm', 'nginx-proxy-manager') or re.search(r'(^|/)nginx(:|$)', c.get('image') or ''):
            try:
                code, text = docker_exec(sock, c['id'], ['nginx', '-t'])
                err = [l for l in text.splitlines() if '[emerg]' in l or 'failed' in l]
                out.append({'name': c['name'], 'ok': code == 0, 'error': None if code == 0 else (err[0] if err else text.strip()[-200:])})
            except Exception as e:
                out.append({'name': c['name'], 'ok': None, 'error': str(e)})
    return out


def restart_policies(sock, containers):
    """Names of containers that do not come back by themselves after the server restarts."""
    missing = []
    for c in containers:
        if c.get('oneoff'):
            continue
        try:
            info = con.docker(sock, 'GET', f"/containers/{c['id']}/json", timeout=10)
        except Exception:
            continue
        pol = ((info.get('HostConfig') or {}).get('RestartPolicy') or {}).get('Name') or 'no'
        c['restart'] = pol
        if pol == 'no':
            missing.append(c['name'])
    return missing


# ---------------------------------------------------------------- progress of tasks

def apt_progress(log):
    """Estimate the progress of apt-get upgrade from the log (0..1)."""
    if '› apt-get upgrade' not in log:
        return 0.03 if '› apt-get update' in log else 0.0
    part = log.split('› apt-get upgrade', 1)[1]
    m = re.search(r'(\d+) upgraded, (\d+) newly installed', part)
    if not m:
        return 0.06
    total = int(m.group(1)) + int(m.group(2))
    if total == 0:
        return 0.95
    got = len(re.findall(r'^Get:\d+', part, re.M))
    unp = len(re.findall(r'^Unpacking ', part, re.M))
    setup = len(re.findall(r'^Setting up ', part, re.M))
    if '› apt-get autoremove' in part:
        return 0.97
    p = 0.08 + 0.27 * min(1, got / total) + 0.30 * min(1, unp / total) + 0.32 * min(1, setup / total)
    return min(0.96, p)


# ---------------------------------------------------------------- links from Homepage (gethomepage.dev)

def homepage_links(root, containers):
    """Groups of links from services.yaml and bookmarks.yaml of a Homepage container."""
    try:
        import yaml
    except ImportError:
        return None
    for c in containers:
        if not ('gethomepage' in (c.get('image') or '') or c.get('name') == 'homepage'):
            continue
        folder = next((src for src, dst in c.get('mounts') or [] if dst.rstrip('/') == '/app/config'), None)
        if not folder:
            continue
        groups = []
        for fname, kind in (('services.yaml', 'service'), ('bookmarks.yaml', 'bookmark')):
            try:
                with open(os.path.join(root, folder.lstrip('/'), fname), encoding='utf-8') as f:
                    data = yaml.safe_load(f) or []
            except (OSError, yaml.YAMLError):
                continue
            for g in data if isinstance(data, list) else []:
                if not isinstance(g, dict):
                    continue
                for gname, items in g.items():
                    out = []
                    for it in items if isinstance(items, list) else []:
                        if not isinstance(it, dict):
                            continue
                        for name, v in it.items():
                            if isinstance(v, list):  # bookmarks: name -> [ {href, abbr, icon} ]
                                v = v[0] if v and isinstance(v[0], dict) else {}
                            if not isinstance(v, dict):
                                continue
                            href = str(v.get('href') or '')
                            if not href.startswith(('http://', 'https://')) or '{{' in href:
                                continue
                            out.append({'name': str(name), 'href': href, 'description': str(v.get('description') or '')[:80],
                                        'icon': icon_url(v.get('icon')), 'abbr': str(v.get('abbr') or '')[:3]})
                    if out:
                        groups.append({'name': str(gname), 'kind': kind, 'items': out})
        return {'container': c['name'], 'groups': groups}
    return None


def icon_url(icon):
    """Homepage icon to a picture: a full url, or from the dashboard-icons collection."""
    icon = str(icon or '').strip()
    if not icon or icon.startswith(('mdi-', 'si-', 'sh-')):
        return None
    if icon.startswith(('http://', 'https://')):
        return icon
    if icon.startswith('/'):
        return None
    name, _, ext = icon.rpartition('.')
    if ext not in ('png', 'svg', 'webp'):
        name, ext = icon, 'png'
    return f'https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/{ext}/{name}.{ext}'


# ---------------------------------------------------------------- Authelia users (file)

def authelia_info(root, containers):
    """Find an Authelia container and its users file. Returns {'container', 'id', 'file', 'users'} or None."""
    try:
        import yaml
    except ImportError:
        return None
    for c in containers:
        if 'authelia/authelia' not in (c.get('image') or '') and c.get('name') != 'authelia':
            continue
        mounts = {dst.rstrip('/'): src for src, dst in c.get('mounts') or []}
        cfg_dir = mounts.get('/config')
        if not cfg_dir:
            continue
        try:
            with open(os.path.join(root, cfg_dir.lstrip('/'), 'configuration.yml'), encoding='utf-8') as f:
                cfg = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError):
            continue
        inner = (((cfg.get('authentication_backend') or {}).get('file') or {}).get('path')) or ''
        if not inner:
            continue
        # path in the container -> path on the server
        host = None
        for dst, src in sorted(mounts.items(), key=lambda kv: -len(kv[0])):
            if inner == dst or inner.startswith(dst + '/'):
                host = src.rstrip('/') + inner[len(dst):]
                break
        if not host:
            continue
        try:
            with open(os.path.join(root, host.lstrip('/')), encoding='utf-8') as f:
                db = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError):
            db = {}
        users = [{'name': str(n), 'displayname': str((u or {}).get('displayname') or ''), 'email': str((u or {}).get('email') or ''),
                  'disabled': bool((u or {}).get('disabled'))} for n, u in ((db.get('users') or {}).items())]
        return {'container': c['name'], 'id': c['id'], 'file': host, 'users': users}
    return None


USERNAME_RE = re.compile(r'^[A-Za-z0-9._-]{2,32}$')


def authelia_edit(text, user, new_name, digest):
    """Change the users file as text (layout and comments stay)."""
    import yaml
    lines = text.split('\n')
    start = next((i for i, l in enumerate(lines) if re.match(rf'^(\s+){re.escape(user)}:\s*(#.*)?$', l)), None)
    if start is None:
        raise RuntimeError(tr('User {0} not found', user))
    ind = len(lines[start]) - len(lines[start].lstrip())
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > ind):
        end += 1
    done = False
    for i in range(start + 1, end):
        m = re.match(r'^(\s+)password:\s*', lines[i])
        if m and digest:
            lines[i] = f'{m.group(1)}password: "{digest}"'
            done = True
    if digest and not done:
        raise RuntimeError(tr('No password line found for this user'))
    if new_name and new_name != user:
        lines[start] = ' ' * ind + f'{new_name}:'
    out = '\n'.join(lines)
    db = yaml.safe_load(out) or {}
    users = db.get('users') or {}
    name = new_name or user
    if name not in users or (digest and users[name].get('password') != digest):
        raise RuntimeError(tr('Checking the new file failed; nothing was changed'))
    return out


# ---------------------------------------------------------------- going back to an earlier image (Watchtower)

WT_LABEL = 'com.centurylinklabs.watchtower.enable'
PIN_LABEL = 'pulsr.pinned'


def recreate_container(docker, cid, image, labels_set=None, labels_del=(), out=print):
    """Recreate a container with another image, otherwise exactly the same (as Watchtower does).
    If starting fails, the old container comes back."""
    info = docker.req('GET', f'/containers/{cid}/json')
    name = info['Name'].lstrip('/')
    cfg = dict(info['Config'])
    hc = dict(info['HostConfig'])
    cfg['Image'] = image
    lab = dict(cfg.get('Labels') or {})
    for k in labels_del:
        lab.pop(k, None)
    lab.update(labels_set or {})
    cfg['Labels'] = lab
    if cfg.get('Hostname') == info['Id'][:12]:
        cfg.pop('Hostname', None)
    # take anonymous volumes along, so no data disappears
    named = {m.get('Target') for m in hc.get('Mounts') or []} | {b.split(':')[1] for b in hc.get('Binds') or [] if ':' in b}
    anon = [m for m in info.get('Mounts') or [] if m.get('Type') == 'volume' and m.get('Destination') not in named]
    if anon:
        hc['Mounts'] = list(hc.get('Mounts') or []) + [{'Type': 'volume', 'Source': m['Name'], 'Target': m['Destination']} for m in anon]
    mode = hc.get('NetworkMode') or ''
    nets = (info.get('NetworkSettings') or {}).get('Networks') or {}

    def ep(n):
        e = {k: n[k] for k in ('IPAMConfig', 'Links', 'DriverOpts', 'MacAddress') if n.get(k)}
        al = [a for a in n.get('Aliases') or [] if a != info['Id'][:12]]
        if al:
            e['Aliases'] = al
        return e
    body = {**cfg, 'HostConfig': hc}
    own = not (mode in ('host', 'none') or mode.startswith('container:'))
    items = list(nets.items()) if own else []
    if items:
        body['NetworkingConfig'] = {'EndpointsConfig': {items[0][0]: ep(items[0][1])}}
    old = f'{name}-pulsr-old'
    out(f'› stopping {name}\n')
    docker.req('POST', f'/containers/{cid}/stop?t=30', timeout=60)
    docker.req('POST', f'/containers/{cid}/rename?name={old}')
    new = None
    try:
        out(f'› recreating {name} with {image[:40]}\n')
        new = docker.req('POST', f'/containers/create?name={name}', body=body, timeout=60)['Id']
        for net, n in items[1:]:
            docker.req('POST', f'/networks/{net}/connect', body={'Container': new, 'EndpointConfig': ep(n)})
        docker.req('POST', f'/containers/{new}/start', timeout=60)
        time.sleep(5)
        st = docker.req('GET', f'/containers/{new}/json')['State']
        if not st.get('Running'):
            raise RuntimeError(tr('the new container does not start (exit code {0})', st.get('ExitCode')))
    except Exception as e:
        out(f'✗ {e}\n› putting the old container back\n')
        if new:
            try:
                docker.req('DELETE', f'/containers/{new}?force=1')
            except Exception:
                pass
        docker.req('POST', f'/containers/{cid}/rename?name={name}')
        docker.req('POST', f'/containers/{cid}/start', timeout=60)
        raise
    docker.req('DELETE', f'/containers/{cid}?v=0', timeout=60)
    out(f'✓ {name} is running\n')
    return new


def pull_image(docker, ref, out=print):
    """Pull an image, also by digest (repo@sha256:...)."""
    if '@' in ref:
        repo, tag = ref.split('@', 1)
    else:
        repo, _, tag = ref.rpartition(':') if ':' in ref.rsplit('/', 1)[-1] else (ref, '', 'latest')
    out(f'› pulling: {ref}\n')
    docker.req('POST', f'/images/create?fromImage={urllib.parse.quote(repo, safe="")}&tag={urllib.parse.quote(tag, safe="")}', timeout=900, raw=True)
