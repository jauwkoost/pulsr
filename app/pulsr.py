#!/usr/bin/env python3
"""
Pulsr: load, processes, Docker containers, websites and backups of all your servers on one page.

Two modes (environment variable PULSR_MODE):
  server  the dashboard itself (with the web page). Also measures the server it runs on.
  agent   runs on another server and sends its measurements to the dashboard every few seconds.
          Works from the inside out, so also behind a home router without open ports.
"""
import base64
import zlib
from datetime import datetime
import glob
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

import blocklist
import channels
import console as con
import discover
import lang as i18n
import links
import packages
import registry
import sitescan
import system as sysm
from lang import num, tr

MODE = os.environ.get('PULSR_MODE', 'server')
NAME = os.environ.get('PULSR_NAME') or socket.gethostname()
HOST_ROOT = os.environ.get('PULSR_HOST_ROOT', '/host')          # the disk of the server, mounted read-only
DOCKER_SOCK = os.environ.get('PULSR_DOCKER_SOCK', '/var/run/docker.sock')
DATA_DIR = os.environ.get('PULSR_DATA', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data'))
CONFIG_FILE = os.environ.get('PULSR_CONFIG', os.path.join(DATA_DIR, 'config.json'))
TOKEN = os.environ.get('PULSR_TOKEN', '')                       # shared secret between dashboard and agents
PUSH_URL = os.environ.get('PULSR_URL', '').rstrip('/')          # agent: address of the dashboard
LISTEN = os.environ.get('PULSR_LISTEN', '127.0.0.1:8110')
ALLOW_ACTIONS = os.environ.get('PULSR_ALLOW_ACTIONS', '1') == '1'
CONSOLE = os.environ.get('PULSR_CONSOLE', '0') == '1'                    # allow the root console on this server
PACKAGE_CHECK = os.environ.get('PULSR_PACKAGE_CHECK', '1') == '1'        # ask osv.dev about known holes in the packages of apps
INSTALL_DIR = os.environ.get('PULSR_DIR', '/opt/pulsr')
COMMIT = os.environ.get('PULSR_COMMIT', '')                    # the git version of this image
FOLLOW = os.environ.get('PULSR_FOLLOW', '1') == '1'            # agent: update along with the dashboard
DOMAIN = os.environ.get('PULSR_DOMAIN', '')
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'VERSION')) as _f:
    VERSION = _f.read().strip()
TZ = os.environ.get('PULSR_TZ') or 'Europe/Amsterdam'
INSTALL_URL = os.environ.get('PULSR_INSTALL_URL') or 'https://raw.githubusercontent.com/jauwkoost/pulsr/main/install.sh'
i18n.set_lang(os.environ.get('PULSR_LANG', 'en'))
def push_contact(value):
    """The contact that push services require ('sub'): a mailto: address or an https:// address without a path."""
    v = (value or '').strip()
    if v.startswith('mailto:') and '@' in v:
        return v
    if '@' in v and ':' not in v:
        return 'mailto:' + v
    host = urlparse(v if '://' in v else 'https://' + v).hostname if v else None
    return f'https://{host}' if host and '.' in host else 'https://github.com'


PUSH_CONTACT = push_contact(os.environ.get('PULSR_PUSH_CONTACT'))  # required by push services, not used for anything
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')

INTERVAL = float(os.environ.get('PULSR_INTERVAL', '3'))  # seconds between measurements
SAMPLE_EVERY = 30     # seconds between stored points for the charts
KEEP_DAYS = 8


def log(*a):
    print(time.strftime('%Y-%m-%d %H:%M:%S'), *a, flush=True)


def load_config():
    try:
        with open(CONFIG_FILE, encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except Exception as e:
        log('could not read config.json:', e)
        return {}


def save_config(cfg):
    tmp = CONFIG_FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    os.replace(tmp, CONFIG_FILE)


def clean_paths(data):
    """Check the backups and disks that were filled in on the dashboard. Returns the lists for config.json."""
    def path(v):
        v = str(v or '').strip()
        if not v.startswith('/') or len(v) > 300 or re.search(r'[\x00-\x1f]', v) or '..' in v.split('/'):
            raise ValueError(tr('A path has to start with /: {0}', v[:60] or '…'))
        return v
    backups = []
    for b in list(data.get('backups') or [])[:50]:
        p = path(b.get('path'))
        try:
            hours = max(1, min(8760, int(b.get('max_age_hours') or 30)))
        except (TypeError, ValueError):
            hours = 30
        backups.append({'name': str(b.get('name') or '').strip()[:60] or p, 'path': p, 'max_age_hours': hours})
    return backups, [path(d) for d in list(data.get('disks') or [])[:50]]


SECRET_RE = re.compile(r'(?i)((?:pass(?:word|wd)?|token|secret|api[_-]?key|authorization)[\w-]*["\']?\s*[=:]\s*["\']?(?:bearer\s+)?)[^\s"\',;]+')
ERROR_RE = re.compile(r"(?i)error|fatal|exception|can't|cannot|could not|failed|denied|refused|missing|invalid|no such|not found|panic")


def reason_lines(raw):
    """The last different log lines, without timestamps, colours and secrets: usually the reason a container stops."""
    out = []
    for t in raw:
        t = re.sub(r'^\d{4}-\d\d-\d\dT\S+\s?', '', t)
        t = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1f]', '', t).strip()
        t = SECRET_RE.sub(r'\1•••', re.sub(r'://[^\s/@]+@', '://•••@', t))[:300]
        if t:
            if t in out:
                out.remove(t)
            out.append(t)
    return out[-6:]


def reason_short(lines):
    return next((x for x in lines or [] if ERROR_RE.search(x)), (lines or [''])[-1])[:160]


# ---------------------------------------------------------------- server measurements

class HostStats:
    """Reads CPU, memory, disk and network from /proc. In a container without limits of its own,
    /proc/stat, /proc/meminfo and /proc/loadavg are those of the server itself."""

    def __init__(self):
        self.prev_cpu = None
        self.prev_net = None
        self.prev_proc = {}
        self.proc_at = 0
        self.procs = []
        self.readable = {}   # path -> (time, error or None)
        self.probing = set()

    # ---- which disks: '/', 'disks' in config.json, /etc/fstab and real disks that are mounted
    @staticmethod
    def disk_paths(root, cfg):
        expected = set(cfg.get('disks', []))
        paths = ['/'] + list(cfg.get('disks', []))
        skip = ('/boot', '/snap', '/var/lib/docker', '/run', '/proc', '/sys', '/dev', '/tmp')
        try:
            with open(os.path.join(root, 'etc/fstab')) as f:
                for line in f:
                    parts = line.split('#', 1)[0].split()
                    if len(parts) < 4 or parts[2] in ('swap', 'none', 'tmpfs', 'proc') or 'noauto' in parts[3].split(','):
                        continue
                    mp = parts[1].replace('\\040', ' ')
                    if mp != '/' and mp.startswith('/') and not mp.startswith(skip):
                        paths.append(mp)
                        expected.add(mp)
        except OSError:
            pass
        real = ('ext4', 'ext3', 'xfs', 'btrfs', 'ntfs3', 'ntfs', 'fuseblk', 'vfat', 'exfat', 'zfs', 'f2fs')
        try:
            with open(os.path.join(root, 'proc/1/mountinfo') if root != '/' else '/proc/1/mountinfo') as f:
                for line in f:
                    left, _, right = line.partition(' - ')
                    mp = left.split()[4].replace('\\040', ' ')
                    fs, src = (right.split() + ['', ''])[:2]
                    if fs in real and src.startswith('/dev/') and mp != '/' and not mp.startswith(skip):
                        paths.append(mp)
        except (OSError, IndexError):
            pass
        seen, out = set(), []
        for p in paths:
            if p not in seen:
                seen.add(p)
                out.append(p)
        return out, expected

    def probe(self, path):
        """Really read something from the disk, in its own thread: a broken mount can hang."""
        if path in self.probing:
            return
        self.probing.add(path)

        def run():
            try:
                os.listdir(path)
                self.readable[path] = (time.time(), None)
            except OSError as e:
                self.readable[path] = (time.time(), disk_error(e))
            finally:
                self.probing.discard(path)
        threading.Thread(target=run, daemon=True).start()

    def processes(self, root):
        """The heaviest processes (added up per program), from /proc of the server itself."""
        now = time.time()
        if now - self.proc_at < 10:
            return self.procs
        base = os.path.join(root, 'proc')
        tick, page = os.sysconf('SC_CLK_TCK'), os.sysconf('SC_PAGE_SIZE')
        cur, by = {}, {}
        for pid in os.listdir(base):
            if not pid.isdigit():
                continue
            try:
                with open(f'{base}/{pid}/stat') as f:
                    raw = f.read()
            except OSError:
                continue
            name, rest = raw[raw.index('(') + 1:raw.rindex(')')], raw[raw.rindex(')') + 2:].split()
            used, rss, start = int(rest[11]) + int(rest[12]), int(rest[21]) * page, rest[19]
            if not rss:
                continue  # kernel thread
            cur[(pid, start)] = used
            p = by.setdefault(name, {'name': name, 'n': 0, 'cpu': 0.0, 'mem': 0})
            p['n'] += 1
            p['mem'] += rss
            old = self.prev_proc.get((pid, start))
            if old is not None and self.proc_at:
                p['cpu'] += 100 * (used - old) / tick / (now - self.proc_at)
        self.prev_proc, self.proc_at = cur, now
        top = sorted(by.values(), key=lambda p: -p['cpu'])[:5] + sorted(by.values(), key=lambda p: -p['mem'])[:7]
        seen = {p['name']: {**p, 'cpu': round(p['cpu'], 1)} for p in top}
        self.procs = sorted(seen.values(), key=lambda p: (-p['mem']))
        return self.procs

    @staticmethod
    def _cpu_times():
        with open('/proc/stat') as f:
            parts = f.readline().split()[1:]
        vals = list(map(int, parts))
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        return sum(vals), idle

    @staticmethod
    def _net_bytes():
        rx = tx = 0
        try:
            with open('/proc/net/dev') as f:
                for line in f.readlines()[2:]:
                    name, data = line.split(':', 1)
                    name = name.strip()
                    if name == 'lo' or name.startswith(('veth', 'docker', 'br-', 'virbr', 'tailscale', 'wg', 'tun')):
                        continue
                    d = data.split()
                    rx += int(d[0]); tx += int(d[8])
        except Exception:
            pass
        return rx, tx

    @staticmethod
    def _meminfo():
        m = {}
        with open('/proc/meminfo') as f:
            for line in f:
                k, v = line.split(':', 1)
                m[k] = int(v.split()[0]) * 1024
        return m

    def read(self):
        now = time.time()
        total, idle = self._cpu_times()
        cpu = None
        if self.prev_cpu:
            dt, di = total - self.prev_cpu[0], idle - self.prev_cpu[1]
            cpu = round(100 * (dt - di) / dt, 1) if dt > 0 else 0.0
        self.prev_cpu = (total, idle)

        rx, tx = self._net_bytes()
        rx_rate = tx_rate = None
        if self.prev_net:
            dt = now - self.prev_net[2]
            if dt > 0:
                rx_rate = max(0, (rx - self.prev_net[0]) / dt)
                tx_rate = max(0, (tx - self.prev_net[1]) / dt)
        self.prev_net = (rx, tx, now)

        m = self._meminfo()
        mem_total = m.get('MemTotal', 0)
        mem_avail = m.get('MemAvailable', m.get('MemFree', 0))
        with open('/proc/loadavg') as f:
            load = [float(x) for x in f.read().split()[:3]]
        with open('/proc/uptime') as f:
            uptime = float(f.read().split()[0])

        disks = []
        seen = set()
        root = HOST_ROOT if os.path.isdir(HOST_ROOT) else '/'
        labels, expected = self.disk_paths(root, load_config())
        for label in labels:
            path = root if label == '/' else os.path.join(root, label.lstrip('/'))
            err = None
            try:
                os.stat(path)
                if label != '/' and not os.path.ismount(path):
                    if label in expected:
                        disks.append({'mount': label, 'error': tr('not mounted')})
                    continue
                st = os.statvfs(path)
            except OSError as e:
                disks.append({'mount': label, 'error': disk_error(e)})
                continue
            key = (st.f_blocks, st.f_bfree, st.f_files)
            if key in seen:
                continue
            seen.add(key)
            # really read now and then: a broken mount sometimes still reports free space
            last = self.readable.get(path)
            if label != '/' and (not last or time.time() - last[0] > 60):
                self.probe(path)
            if label != '/' and path in self.probing and last and time.time() - last[0] > 90:
                err = tr('does not respond')
            elif last and last[1]:
                err = last[1]
            size = st.f_blocks * st.f_frsize
            free = st.f_bavail * st.f_frsize
            d = {'mount': label, 'size': size, 'used': size - st.f_bfree * st.f_frsize, 'free': free}
            if err:
                d['error'] = err
            disks.append(d)

        try:
            procs = self.processes(root)
        except (OSError, ValueError, IndexError):
            procs = []
        hostname = NAME
        os_name = ''
        try:
            with open(os.path.join(root, 'etc/os-release')) as f:
                for line in f:
                    if line.startswith('PRETTY_NAME='):
                        os_name = line.split('=', 1)[1].strip().strip('"')
        except OSError:
            pass

        return {
            'cpu': cpu, 'cores': os.cpu_count() or 1, 'load': load,
            'mem_total': mem_total, 'mem_used': mem_total - mem_avail,
            'swap_total': m.get('SwapTotal', 0), 'swap_used': m.get('SwapTotal', 0) - m.get('SwapFree', 0),
            'disks': disks, 'rx': rx_rate, 'tx': tx_rate, 'uptime': uptime,
            'hostname': hostname, 'os': os_name, 'procs': procs,
        }


def disk_error(e):
    import errno
    return {errno.ENOTCONN: tr('connection to the disk was lost'), errno.EIO: tr('read error (I/O)'), errno.ENOENT: tr('folder does not exist'),
            errno.EACCES: tr('no access'), errno.ESTALE: tr('stale mount')}.get(e.errno, e.strerror or str(e))


# ---------------------------------------------------------------- Docker

class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=10):
        super().__init__('localhost', timeout=timeout)
        self.path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.path)
        self.sock = s


class Docker:
    def __init__(self, sock):
        self.sock = sock

    def available(self):
        return os.path.exists(self.sock)

    def req(self, method, path, timeout=10, raw=False, body=None):
        c = UnixHTTPConnection(self.sock, timeout)
        try:
            if body is not None:
                c.request(method, path, body=json.dumps(body).encode(), headers={'Host': 'docker', 'Content-Type': 'application/json'})
            else:
                c.request(method, path, headers={'Host': 'docker'})
            r = c.getresponse()
            body = r.read()
            if r.status >= 400:
                try:
                    msg = json.loads(body).get('message')
                except Exception:
                    msg = body[:200].decode('utf-8', 'replace')
                raise RuntimeError(msg or tr('Docker returned error {0}', r.status))
            if raw:
                return body
            return json.loads(body) if body else None
        finally:
            c.close()

    def _stats(self, cid):
        try:
            s = self.req('GET', f'/containers/{cid}/stats?stream=false', timeout=8)
        except Exception:
            return None
        cpu = None
        try:
            cd = s['cpu_stats']['cpu_usage']['total_usage'] - s['precpu_stats']['cpu_usage']['total_usage']
            sd = s['cpu_stats'].get('system_cpu_usage', 0) - s['precpu_stats'].get('system_cpu_usage', 0)
            n = s['cpu_stats'].get('online_cpus') or len(s['cpu_stats']['cpu_usage'].get('percpu_usage') or []) or 1
            if sd > 0 and cd >= 0:
                cpu = round(cd / sd * n * 100, 1)
        except Exception:
            pass
        ms = s.get('memory_stats') or {}
        usage = ms.get('usage') or 0
        st = ms.get('stats') or {}
        usage -= st.get('inactive_file', st.get('total_inactive_file', st.get('cache', 0))) or 0
        net_rx = sum(v.get('rx_bytes', 0) for v in (s.get('networks') or {}).values())
        net_tx = sum(v.get('tx_bytes', 0) for v in (s.get('networks') or {}).values())
        return {'cpu': cpu, 'mem': max(0, usage), 'mem_limit': ms.get('limit'), 'net_rx': net_rx, 'net_tx': net_tx}

    def containers(self, pool):
        items = self.req('GET', '/containers/json?all=1')
        running = [c['Id'] for c in items if c.get('State') == 'running']
        stats = dict(zip(running, pool.map(self._stats, running)))
        out = []
        for c in items:
            labels = c.get('Labels') or {}
            if con.LABEL in labels:
                continue  # helper container of the console
            ports = sorted({f"{p['PublicPort']}" for p in c.get('Ports') or [] if p.get('PublicPort')}, key=lambda x: int(x))
            s = stats.get(c['Id']) or {}
            status = c.get('Status') or ''
            out.append({
                'id': c['Id'][:12], 'name': (c.get('Names') or ['/?'])[0].lstrip('/'),
                'image': c.get('Image', ''), 'image_id': c.get('ImageID', ''), 'state': c.get('State', ''), 'status': status,
                'pinned': labels.get(sysm.PIN_LABEL) == '1', 'service': labels.get('com.docker.compose.service'),
                'health': 'unhealthy' if '(unhealthy)' in status else 'healthy' if '(healthy)' in status else None,
                'project': labels.get('com.docker.compose.project'), 'ports': ports,
                'workdir': labels.get('com.docker.compose.project.working_dir'),
                'config_files': [f for f in (labels.get('com.docker.compose.project.config_files') or '').split(',') if f],
                'created': c.get('Created'),
                'pub': [{'port': p['PublicPort'], 'priv': p.get('PrivatePort'), 'ip': p.get('IP', '')} for p in c.get('Ports') or []
                        if p.get('PublicPort') and p.get('Type', 'tcp') == 'tcp'],
                'ips': [n.get('IPAddress') for n in ((c.get('NetworkSettings') or {}).get('Networks') or {}).values() if n.get('IPAddress')],
                'aliases': [a for a in [labels.get('com.docker.compose.service')] if a],
                'mounts': [[m.get('Source', ''), m.get('Destination', '')] for m in c.get('Mounts') or []],
                'routes': discover.routes(labels),
                'oneoff': labels.get('com.docker.compose.oneoff') == 'True',
                'cpu': s.get('cpu'), 'mem': s.get('mem'), 'mem_limit': s.get('mem_limit'),
            })
        out.sort(key=lambda x: x['name'])
        return out

    def logs(self, cid, tail=300):
        info = self.req('GET', f'/containers/{cid}/json')
        raw = self.req('GET', f'/containers/{cid}/logs?stdout=1&stderr=1&timestamps=1&tail={int(tail)}', timeout=15, raw=True)
        if info.get('Config', {}).get('Tty'):
            text = raw.decode('utf-8', 'replace')
            return [{'s': 'out', 't': line} for line in text.splitlines()]
        lines, i = [], 0
        while i + 8 <= len(raw):
            stream, size = raw[i], int.from_bytes(raw[i + 4:i + 8], 'big')
            chunk = raw[i + 8:i + 8 + size].decode('utf-8', 'replace')
            i += 8 + size
            for line in chunk.splitlines():
                lines.append({'s': 'err' if stream == 2 else 'out', 't': line})
        return lines[-int(tail):]

    def search(self, containers, q, since, pool, limit=300):
        """Search the logs of all containers: every word has to be in the line."""
        words = [w.lower() for w in q.split() if w][:6]
        if not words:
            return []
        t0 = int(time.time() - since)

        def one(c):
            try:
                raw = self.req('GET', f"/containers/{c['id']}/logs?stdout=1&stderr=1&timestamps=1&since={t0}&tail=20000", timeout=20, raw=True)
            except Exception:
                return []
            text = []
            if raw[:1] in (b'\x00', b'\x01', b'\x02') and len(raw) >= 8:
                i = 0
                while i + 8 <= len(raw):
                    st, size = raw[i], int.from_bytes(raw[i + 4:i + 8], 'big')
                    for line in raw[i + 8:i + 8 + size].decode('utf-8', 'replace').splitlines():
                        text.append(('err' if st == 2 else 'out', line))
                    i += 8 + size
            else:
                text = [('out', line) for line in raw.decode('utf-8', 'replace').splitlines()]
            hits = []
            for st, line in text:
                low = line.lower()
                if all(w in low for w in words):
                    ts, _, msg = line.partition(' ')
                    hits.append({'c': c['name'], 'id': c['id'], 's': st, 'ts': ts[:19], 't': msg[:600]})
            return hits[-60:]
        res = [h for hs in pool.map(one, [c for c in containers if not c.get('oneoff')]) for h in hs]
        res.sort(key=lambda h: h['ts'], reverse=True)
        return res[:limit]

    def action(self, cid, action):
        if action not in ('restart', 'stop', 'start'):
            raise RuntimeError(tr('Unknown action'))
        self.req('POST', f'/containers/{cid}/{action}' + ('?t=10' if action != 'start' else ''), timeout=40)
        return True


# ---------------------------------------------------------------- backups

def backups_status(cfg):
    root = HOST_ROOT if os.path.isdir(HOST_ROOT) else '/'
    out = []
    for b in cfg.get('backups', []):
        pattern = b.get('path', '')
        full = os.path.join(root, pattern.lstrip('/'))
        files = []
        for p in glob.glob(full):
            try:
                st = os.stat(p)
            except OSError:
                continue
            size = st.st_size
            if os.path.isdir(p):
                size = 0
                for dp, _, fns in os.walk(p):
                    for fn in fns:
                        try:
                            size += os.path.getsize(os.path.join(dp, fn))
                        except OSError:
                            pass
            files.append((st.st_mtime, size, os.path.basename(p)))
        files.sort(reverse=True)
        out.append({
            'name': b.get('name') or pattern, 'path': pattern, 'max_age_h': b.get('max_age_hours', 30),
            'count': len(files), 'total': sum(f[1] for f in files),
            'last': files[0][0] if files else None, 'last_size': files[0][1] if files else None,
            'last_file': files[0][2] if files else None,
        })
    return out


# ---------------------------------------------------------------- collecting (shared by server and agent)

class Collector:
    def __init__(self):
        self.host = HostStats()
        self.docker = Docker(DOCKER_SOCK)
        self.pool = ThreadPoolExecutor(max_workers=12)
        self.containers = []
        self.docker_error = None
        self.docker_at = 0
        self.jobs = sysm.Jobs(os.path.join(DATA_DIR, 'durations.json'))
        self.proxies = []
        self.checks = []
        self.no_restart = None
        self.homepage = None
        self.authelia = None
        self.scan_data = {}
        self.space = None
        self.watchtower = None
        self.scan_error = None
        self.scan_ev = threading.Event()
        self.smart = None          # disk health; None = not known (yet) or not possible
        self.smart_error = None
        self.rb_path = os.path.join(DATA_DIR, 'rollback.json')
        try:
            with open(self.rb_path) as f:
                self.rollbacks = json.load(f)
        except Exception:
            self.rollbacks = {}
        self.img_path = os.path.join(DATA_DIR, 'images.json')
        try:
            with open(self.img_path) as f:
                self.img_track = json.load(f)
        except Exception:
            self.img_track = {}
        self.img_cache = {}
        self.probe_out = None      # (agent) result of the port test on the other server
        self.probe_at = 0
        self.why = {}              # container -> (time, last log lines)
        self.block = blocklist.Blocklist(DOCKER_SOCK, os.path.join(DATA_DIR, 'blocked.json'))
        self.avail = {}            # container -> newer version in the registry
        threading.Thread(target=self.scan_loop, daemon=True).start()
        threading.Thread(target=self.smart_loop, daemon=True).start()
        self.vulns = {}            # app -> known holes in its packages
        self.vulns_error = None
        self.vulns_ev = threading.Event()
        threading.Thread(target=self.registry_loop, daemon=True).start()
        threading.Thread(target=self.packages_loop, daemon=True).start()

    # ---- why does a container not start?
    def reasons(self):
        now = time.time()
        for c in self.containers:
            m = re.match(r'Exited \((\d+)\)', c.get('status') or '')
            bad = c.get('state') == 'restarting' or c.get('health') == 'unhealthy' or c.get('state') == 'exited' and m and m.group(1) != '0'
            if not bad:
                self.why.pop(c['name'], None)
                continue
            hit = self.why.get(c['name'])
            if not hit or now - hit[0] > 60:
                try:
                    lines = []
                    if c.get('health') == 'unhealthy':
                        h = ((self.docker.req('GET', f"/containers/{c['id']}/json").get('State') or {}).get('Health') or {}).get('Log') or []
                        lines = reason_lines((h[-1].get('Output') or '').splitlines()) if h else []
                    lines = lines or reason_lines([x['t'] for x in self.docker.logs(c['id'], 60)])
                except Exception as e:
                    lines = []
                    log('reason:', c['name'], e)
                hit = self.why[c['name']] = (now, lines)
            c['why'] = hit[1]

    # ---- is a big new version ready? (once a day)
    def registry_loop(self):
        time.sleep(120)
        while True:
            for c in list(self.containers):
                inf = self.image_info(c.get('image_id')) if c.get('image_id') else {}
                if c.get('oneoff') or registry.major(inf.get('version')) is None or c['image'].startswith('sha256:'):
                    continue
                try:
                    new = registry.latest(c['image'], inf.get('digest'))
                except Exception as e:
                    log('registry:', c['image'], str(e)[:120])
                    continue
                if new and registry.is_jump(inf['version'], new['version']):
                    self.avail[c['name']] = {'id': c['image_id'], 'from': inf['version'], 'to': new['version'], 'src': inf.get('src')}
                else:
                    self.avail.pop(c['name'], None)
                time.sleep(1)
            time.sleep(86400)

    # ---- keep track of images, to be able to go back after a Watchtower update
    def image_info(self, iid):
        if iid not in self.img_cache:
            try:
                j = self.docker.req('GET', f'/images/{iid}/json')
                lab = (j.get('Config') or {}).get('Labels') or {}
                self.img_cache[iid] = {'digest': (j.get('RepoDigests') or [None])[0],
                                       'version': lab.get('org.opencontainers.image.version') or lab.get('build_version') or lab.get('version'),
                                       'src': next((v.removesuffix('.git') for v in [lab.get('org.opencontainers.image.source') or ''] if re.match(r'https://git(hub|lab)\.com/[\w.-]+/[\w.-]+$', v)), None)}
            except Exception:
                self.img_cache[iid] = {'digest': None, 'version': None, 'src': None}
        return self.img_cache[iid]

    def track_images(self):
        changed = False
        for c in self.containers:
            iid, ref = c.get('image_id'), c.get('image')
            if not iid or not ref or c.get('oneoff') or ref.startswith('sha256:'):
                continue
            t = self.img_track.get(c['name'])
            if c.get('pinned'):
                pass  # pinned: the previous version runs on purpose
            elif not t or t.get('ref') != ref:
                inf = self.image_info(iid)
                self.img_track[c['name']] = {'ref': ref, 'id': iid, 'digest': inf['digest'], 'version': inf['version']}
                changed = True
            elif t.get('id') != iid:
                inf = self.image_info(iid)
                t['prev'] = {'id': t['id'], 'digest': t.get('digest'), 'version': t.get('version'), 'ts': time.time()}
                t.update({'id': iid, 'digest': inf['digest'], 'version': inf['version']})
                changed = True
            t = self.img_track.get(c['name']) or {}
            prev = t.get('prev') or {}
            c['img'] = {'version': t.get('version'), 'pinned': bool(c.get('pinned')),
                        'prev': {'ts': prev.get('ts'), 'version': prev.get('version')} if prev.get('digest') or prev.get('id') else None}
            if prev.get('ts', 0) > time.time() - 86400 and not c.get('pinned') and registry.is_jump(prev.get('version'), t.get('version')):
                c['jumped'] = {'from': prev['version'], 'to': t['version'], 'src': self.image_info(iid).get('src')}
            av = self.avail.get(c['name'])
            if av and av['id'] == iid and not c.get('pinned'):
                c['major'] = {k: av[k] for k in ('from', 'to', 'src')}
        if changed:
            self.save_track()

    def save_track(self):
        try:
            with open(self.img_path, 'w') as f:
                json.dump(self.img_track, f)
        except OSError as e:
            log('saving images:', e)

    def image_back(self, name, out):
        c = next((x for x in self.containers if x['name'] == name), None)
        t = self.img_track.get(name) or {}
        prev = t.get('prev')
        if not c or not prev:
            raise RuntimeError(tr('No previous version known for this container'))
        img = prev['id']
        try:
            self.docker.req('GET', f'/images/{img}/json')
            out(f"› the previous version is still on the server{(' (' + prev['version'] + ')') if prev.get('version') else ''}\n")
        except Exception:
            if not prev.get('digest'):
                raise RuntimeError(tr('The previous version has been cleaned up and cannot be downloaded again'))
            sysm.pull_image(self.docker, prev['digest'], out)
            img = prev['digest']
        orig = (self.docker.req('GET', f"/containers/{c['id']}/json")['Config'].get('Labels') or {}).get(sysm.WT_LABEL)
        t['orig_wt'] = orig
        sysm.recreate_container(self.docker, c['id'], img, {sysm.WT_LABEL: 'false', sysm.PIN_LABEL: '1'}, out=out)
        out('› Watchtower skips this container until you switch it back to the latest version\n')
        self.save_track()
        self.docker_at = 0
        return 0

    def image_latest(self, name, out):
        c = next((x for x in self.containers if x['name'] == name), None)
        t = self.img_track.get(name) or {}
        if not c or not t.get('ref'):
            raise RuntimeError(tr('Unknown container'))
        try:
            self.docker.req('GET', f"/images/{quote(t['ref'], safe='')}/json")
        except Exception:
            sysm.pull_image(self.docker, t['ref'], out)
        set_ = {sysm.WT_LABEL: t['orig_wt']} if t.get('orig_wt') else {}
        dels = [sysm.PIN_LABEL] + ([] if t.get('orig_wt') else [sysm.WT_LABEL])
        sysm.recreate_container(self.docker, c['id'], t['ref'], set_, dels, out=out)
        t.pop('prev', None)
        self.save_track()
        self.docker_at = 0
        return 0

    # ---- port test: can we reach the other server from outside?
    @staticmethod
    def probe(host, ports):
        def one(p):
            try:
                with socket.create_connection((host, p), timeout=4):
                    return p, True
            except OSError:
                return p, False
        with ThreadPoolExecutor(8) as ex:
            return dict(ex.map(one, ports))

    def run_probe(self, ports):
        """(agent) test the given ports of the server the dashboard runs on."""
        if time.time() - self.probe_at < 540:
            return
        self.probe_at = time.time()
        host = urlparse(PUSH_URL).hostname

        def go():
            try:
                ip = socket.gethostbyname(host)
                self.probe_out = {'ip': ip, 'ts': time.time(), 'ports': self.probe(ip, ports[:60])}
            except Exception as e:
                log('port test:', e)
        threading.Thread(target=go, daemon=True).start()

    # ---- disk health: every hour, sleeping disks stay asleep
    def smart_loop(self):
        time.sleep(60)
        while True:
            self.check_smart()
            time.sleep(3600)

    def check_smart(self):
        if not self.docker.available():
            return
        try:
            code, out = con.run_host(DOCKER_SOCK, sysm.SMART_SCRIPT, timeout=900, host=False)
            self.smart = sysm.parse_smart(out, self.smart)
            self.smart_error = None
        except Exception as e:
            self.smart_error = tr('Disk check failed: {0}', e)
            log(self.smart_error)

    # ---- known holes in the packages of apps, once a day
    def packages_loop(self):
        if not PACKAGE_CHECK:
            return
        self.vulns_ev.wait(180)
        while True:
            self.vulns_ev.clear()
            try:
                self.vulns = packages.check([(a['project'], a['dir']) for a in self.apps()], HOST_ROOT if os.path.isdir(HOST_ROOT) else '/')
                self.vulns_error = None
            except Exception as e:
                self.vulns_error = tr('Checking the packages failed: {0}', e)
                log(self.vulns_error)
            self.vulns_ev.wait(3600 if self.vulns_error else 86400)

    # ---- roll back after an update
    def save_rollbacks(self):
        try:
            with open(self.rb_path, 'w') as f:
                json.dump(self.rollbacks, f)
        except OSError as e:
            log('saving rollback point:', e)

    def after_deploy(self, project, job):
        old, new = sysm.deploy_versions(job.get('log'))
        if job['status'] == 'ok' and old and new and old[0] != new[0]:
            self.rollbacks[project] = {'old': old[0], 'old_subj': old[1], 'new': new[0], 'new_subj': new[1], 'ts': time.time(), 'done': False}
            self.save_rollbacks()

    # ---- apps: compose projects with their folder (usually a git repo)
    def apps(self):
        projs = {}
        for c in self.containers:
            p, wd = c.get('project'), c.get('workdir')
            if not p or not wd:
                continue
            a = projs.setdefault(p, {'project': p, 'dir': wd, 'files': [], 'containers': 0, 'running': 0})
            for f in c.get('config_files') or []:  # all compose files of the project, not only those of the first container
                if f not in a['files']:
                    a['files'].append(f)
            a['containers'] += 1
            a['running'] += c.get('state') == 'running'
        for a in projs.values():
            a['git'] = (self.scan_data.get('apps') or {}).get(a['dir'])
            a['rollback'] = self.rollbacks.get(a['project'])
            a['vulns'] = self.vulns.get(a['project'])
        return sorted(projs.values(), key=lambda a: a['project'].lower())

    # ---- every 5 minutes (or on request): git, updates, restart, SSH, Docker space, watchtower
    def scan_loop(self):
        time.sleep(15)
        while True:
            self.scan()
            self.scan_ev.wait(300)
            self.scan_ev.clear()

    def scan(self):
        if not self.docker.available():
            return
        try:
            dirs = sorted({a['dir'] for a in self.apps()})
            code, out = con.run_host(DOCKER_SOCK, sysm.SCAN, dirs, timeout=600)
            if code != 0 and sysm.SEP not in out:
                raise RuntimeError(out.strip()[-200:] or code)
            self.scan_data = sysm.parse_scan(out)
            self.scan_error = None
            self.block.apply()
        except Exception as e:
            self.scan_error = tr('System scan failed: {0}', e)
            log(self.scan_error)
        try:
            self.space = sysm.docker_space(DOCKER_SOCK)
        except Exception as e:
            log('docker space:', e)
        try:
            self.watchtower = sysm.watchtower_events(DOCKER_SOCK, self.containers)
        except Exception as e:
            log('watchtower:', e)
        root = HOST_ROOT if os.path.isdir(HOST_ROOT) else '/'
        try:
            self.proxies = (sysm.npm_proxies(root, self.containers) + sysm.caddy_proxies(root, self.containers) + discover.nginx(root)
                            + discover.apache(root) + discover.traefik(self.containers))
        except Exception as e:
            log('proxies:', e)
        try:
            self.checks = sysm.proxy_checks(DOCKER_SOCK, self.containers)
        except Exception as e:
            log('proxy check:', e)
        try:
            self.authelia = sysm.authelia_info(root, self.containers)
        except Exception as e:
            log('authelia:', e)
        try:
            self.homepage = sysm.homepage_links(root, self.containers)
        except Exception as e:
            log('homepage:', e)
        try:
            self.no_restart = sysm.restart_policies(DOCKER_SOCK, self.containers)
        except Exception as e:
            log('restart policy:', e)

    def system(self):
        d = self.scan_data
        checks = list(self.checks) + ([d['caddy']] if d.get('caddy') else [])
        return {'apt': d.get('apt'), 'pkgs': d.get('pkgs') or [], 'reboot': d.get('reboot'), 'ssh': d.get('ssh'),
                'scanned': d.get('scanned'), 'space': self.space, 'watchtower': self.watchtower, 'error': self.scan_error,
                'clock': d.get('clock'), 'proxy': checks, 'no_restart': self.no_restart, 'lan_ip': d.get('lan_ip'),
                'smart': self.smart, 'smart_error': self.smart_error, 'packages_error': self.vulns_error,
                'changelog': d.get('changelog'), 'services': d.get('services') or [], 'security': d.get('security'), 'tailscale': d.get('tailscale')}

    def linked(self):
        """Containers with their link (domain from the proxy, or address on the local network)."""
        cs = [dict(c) for c in self.containers]
        try:
            sysm.attach_links(cs, self.proxies, self.scan_data.get('lan_ip'))
        except Exception as e:
            log('links:', e)
        for c in cs:
            c.pop('mounts', None)
            c.pop('routes', None)
        return cs

    def authelia_user(self, user, new_name, password):
        """Change the username and/or password of an Authelia user, with a backup and a check."""
        root = HOST_ROOT if os.path.isdir(HOST_ROOT) else '/'
        info = sysm.authelia_info(root, self.containers)
        if not info:
            raise RuntimeError(tr('No Authelia with a users file found on this server'))
        if new_name and not sysm.USERNAME_RE.match(new_name):
            raise RuntimeError(tr('A username may only contain letters, digits, dots, hyphens and underscores (2-32 characters)'))
        if new_name and new_name != user and any(u['name'] == new_name for u in info['users']):
            raise RuntimeError(tr('User {0} already exists', new_name))
        if password and len(password) < 10:
            raise RuntimeError(tr('Choose a password of at least 10 characters'))
        if not password and (not new_name or new_name == user):
            raise RuntimeError(tr('There is nothing to change'))
        digest = None
        if password:
            code, out = sysm.docker_exec(DOCKER_SOCK, info['id'], ['authelia', 'crypto', 'hash', 'generate', 'argon2', '--password', password], timeout=60)
            m = re.search(r'Digest:\s*(\$argon2\S+)', out)
            if code != 0 or not m:
                raise RuntimeError(tr('Authelia could not hash the password: ') + out.strip()[-160:])
            digest = m.group(1)
        with open(os.path.join(root, info['file'].lstrip('/')), encoding='utf-8') as f:
            text = f.read()
        new = sysm.authelia_edit(text, user, new_name, digest)
        b64 = base64.b64encode(new.encode()).decode()
        script = 'f="$1"; cp -p "$f" "$f.bak-$(date +%Y%m%d-%H%M%S)" && printf %s "$2" | base64 -d > "$f.new" && chmod --reference="$f" "$f.new" 2>/dev/null; mv "$f.new" "$f"'
        code, out = con.run_host(DOCKER_SOCK, script, [info['file'], b64], timeout=60)
        if code != 0:
            raise RuntimeError(tr('Saving failed: ') + out.strip()[-160:])
        # restart Authelia and check it; if that fails, put the old version back
        self.docker.action(info['id'], 'restart')
        time.sleep(12)
        st = (con.docker(DOCKER_SOCK, 'GET', f"/containers/{info['id']}/json") or {}).get('State') or {}
        if not st.get('Running') or st.get('Restarting'):
            back = 'f="$1"; b=$(ls -t "$f".bak-* | head -1); cp -p "$b" "$f"'
            con.run_host(DOCKER_SOCK, back, [info['file']], timeout=60)
            self.docker.action(info['id'], 'restart')
            raise RuntimeError(tr('Authelia did not start with the new file; the old version was put back'))
        self.authelia = sysm.authelia_info(root, self.containers)  # update the list right away
        log(f'authelia: user {user} changed' + (f' (new name {new_name})' if new_name and new_name != user else '') + (' (new password)' if password else ''))
        self.docker_at = 0

    def start_job(self, kind, target):
        if kind == 'scan':
            self.scan_ev.set()
            return None
        if kind == 'packages':
            if not PACKAGE_CHECK:
                raise RuntimeError(tr('The package check is off on {0} (PULSR_PACKAGE_CHECK=0)', NAME))
            self.vulns_ev.set()
            return None
        if not ALLOW_ACTIONS:
            raise RuntimeError(tr('Actions are off on {0} (PULSR_ALLOW_ACTIONS=0)', NAME))
        rescan = lambda job: self.scan_ev.set()
        if kind == 'deploy':
            app = next((a for a in self.apps() if a['project'] == target), None)
            if not app:
                raise RuntimeError(tr('App {0} not found', target))
            script = sysm.deploy_script(app)

            def done(job):
                self.after_deploy(target, job)
                rescan(job)
            return self.jobs.start('deploy', target, target, lambda out: con.run_host(DOCKER_SOCK, script, on_output=out, timeout=3600)[0], done)
        if kind == 'follow':
            return self.jobs.start('deploy', 'pulsr', tr('Update {0}', 'Pulsr'), lambda out: con.run_host(
                DOCKER_SOCK, 'exec bash "$1/bin/pulsr" update --to "$2"', [INSTALL_DIR, target], on_output=out, timeout=3600)[0], rescan)
        if kind == 'rollback':
            app = next((a for a in self.apps() if a['project'] == target), None)
            rb = self.rollbacks.get(target)
            if not app or not rb or rb.get('done'):
                raise RuntimeError(tr('There is no earlier version to go back to'))
            if self.jobs.running('deploy', target):
                raise RuntimeError(tr('This app is being updated right now'))
            script = sysm.rollback_script(app, rb['old'])

            def back(job):
                if job['status'] == 'ok':
                    rb['done'] = True
                    rb['done_ts'] = time.time()
                    self.save_rollbacks()
                rescan(job)
            # tracked as 'deploy', so it shows up in the same progress and log
            return self.jobs.start('deploy', target, tr('Roll back {0}', target), lambda out: con.run_host(DOCKER_SOCK, script, on_output=out, timeout=3600)[0], back)
        if kind == 'smart':
            threading.Thread(target=self.check_smart, daemon=True).start()
            return None
        if kind in ('img_back', 'img_latest'):
            if not any(c['name'] == target for c in self.containers):
                raise RuntimeError(tr('Unknown container'))
            fn = self.image_back if kind == 'img_back' else self.image_latest
            label = tr('{0} back to the previous version', target) if kind == 'img_back' else tr('{0} back to the latest version', target)
            return self.jobs.start('img', target, label, lambda out: fn(target, out), lambda job: None)
        if kind == 'apt':
            return self.jobs.start('apt', NAME, tr('System updates'), lambda out: con.run_host(DOCKER_SOCK, sysm.APT_SCRIPT, on_output=out, timeout=3600)[0], rescan)
        if kind == 'reboot':
            return self.jobs.start('reboot', NAME, tr('Restart'), lambda out: con.run_host(DOCKER_SOCK, sysm.REBOOT_SCRIPT, on_output=out, timeout=60)[0])
        if kind == 'prune':
            return self.jobs.start('prune', NAME, tr('Clean up Docker'), lambda out: sysm.prune(DOCKER_SOCK, out), rescan)
        raise RuntimeError(tr('Unknown task'))

    def snapshot(self):
        cfg = load_config()
        try:
            host = self.host.read()
        except Exception as e:
            host = {'error': str(e)}
        # Docker stats take ~1-2 s per container, so less often than the server measurement
        if time.time() - self.docker_at > 12:
            self.docker_at = time.time()
            if self.docker.available():
                try:
                    self.containers = self.docker.containers(self.pool)
                    self.docker_error = None
                    self.track_images()
                    self.reasons()
                except Exception as e:
                    self.docker_error = str(e)
            else:
                self.docker_error = tr('Docker socket not connected')
        try:
            backups = backups_status(cfg)
        except Exception as e:
            backups = []
            log('backups:', e)
        return {'name': NAME, 'ts': time.time(), 'host': host, 'containers': self.linked(),
                'docker_error': self.docker_error, 'backups': backups, 'actions': ALLOW_ACTIONS, 'console': CONSOLE,
                'apps': self.apps(), 'system': self.system(), 'jobs': self.jobs.public(), 'homepage': self.homepage, 'commit': COMMIT, 'version': VERSION, 'dir': INSTALL_DIR,
                'blocked': self.block.items,
                'config': {'backups': cfg.get('backups') or [], 'disks': cfg.get('disks') or []},
                'proxies': [{'url': ('https://' if https else 'http://') + doms[0], 'domains': doms[:20]} for doms, _h, _p, https in self.proxies],
                'authelia': {'container': self.authelia['container'], 'users': self.authelia['users']} if self.authelia else None,
                'probe_out': self.probe_out}

    def run_command(self, cmd):
        kind = cmd.get('kind')
        try:
            if kind == 'logs':
                return {'id': cmd['id'], 'ok': True, 'data': self.docker.logs(cmd['container'], cmd.get('tail', 300))}
            if kind == 'logsearch':
                return {'id': cmd['id'], 'ok': True, 'data': self.docker.search(self.containers, str(cmd.get('q', ''))[:120], int(cmd.get('since', 3600)), self.pool)}
            if kind == 'authelia_user':
                if not ALLOW_ACTIONS:
                    raise RuntimeError(tr('Actions are off on {0}', NAME))
                self.authelia_user(str(cmd.get('user', '')), str(cmd.get('new_name', '') or ''), str(cmd.get('password', '') or ''))
                return {'id': cmd['id'], 'ok': True}
            if kind == 'block':
                if not ALLOW_ACTIONS:
                    raise RuntimeError(tr('Actions are off on {0}', NAME))
                own = list(cmd.get('own') or []) + (list(blocklist.addresses(urlparse(PUSH_URL).hostname)) if PUSH_URL else [])
                self.block.change(str(cmd.get('ip', '')), bool(cmd.get('on')), own)
                return {'id': cmd['id'], 'ok': True}
            if kind == 'set_config':
                if not ALLOW_ACTIONS:
                    raise RuntimeError(tr('Actions are off on {0}', NAME))
                backups, disks = clean_paths(cmd)
                save_config({**load_config(), 'backups': backups, 'disks': disks})
                return {'id': cmd['id'], 'ok': True}
            if kind == 'job':
                job = self.start_job(str(cmd.get('job')), str(cmd.get('target') or ''))
                return {'id': cmd['id'], 'ok': True, 'job': job and job['id']}
            if kind == 'action':
                if not ALLOW_ACTIONS:
                    raise RuntimeError(tr('Actions are off on this server (PULSR_ALLOW_ACTIONS=0)'))
                if cmd['action'] == 'restart_project':
                    ids = [c['id'] for c in self.containers if c.get('project') == cmd.get('project') and c.get('state') == 'running']
                    if not ids:
                        raise RuntimeError(tr('No running containers in this project'))
                    list(self.pool.map(lambda i: self.docker.action(i, 'restart'), ids))
                    self.docker_at = 0
                    return {'id': cmd['id'], 'ok': True}
                self.docker.action(cmd['container'], cmd['action'])
                self.docker_at = 0  # fetch again right away
                return {'id': cmd['id'], 'ok': True}
            if kind == 'console':
                if not CONSOLE:
                    raise RuntimeError(tr('The console is off on {0}. Run "pulsr console on" there.', NAME))
                threading.Thread(target=agent_console, args=(str(cmd['session']),), daemon=True).start()
                return {'id': cmd['id'], 'ok': True}
            raise RuntimeError(tr('Unknown request'))
        except Exception as e:
            return {'id': cmd['id'], 'ok': False, 'error': str(e)}


def agent_console(session):
    """The agent connects to the dashboard itself and attaches a shell there."""
    try:
        ws = con.ws_connect(f'{PUSH_URL}/api/console/agent?session={quote(session)}', {'Authorization': 'Bearer ' + TOKEN})
    except Exception as e:
        log('console: connecting to the dashboard failed:', e)
        return
    log('console opened from the dashboard')
    con.serve(ws, DOCKER_SOCK, log)


# ---------------------------------------------------------------- agent

def run_agent():
    if not PUSH_URL or not TOKEN:
        raise SystemExit('Set PULSR_URL and PULSR_TOKEN for the agent.')
    col = Collector()
    con.cleanup(DOCKER_SOCK)
    results = []
    ctx = ssl.create_default_context()
    log(f'agent "{NAME}" sends to {PUSH_URL}')
    fails = 0
    followed = {}
    while True:
        started = time.time()
        snap = col.snapshot()
        snap['results'] = results
        body = json.dumps(snap).encode()
        try:
            req = urllib.request.Request(PUSH_URL + '/api/push', data=body, method='POST',
                                         headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + TOKEN})
            with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
                resp = json.loads(r.read() or b'{}')
            results = []
            if fails:
                log('connected again')
            fails = 0
            i18n.set_lang(resp.get('lang') or i18n.lang())
            want = str(resp.get('commit') or '')
            # the dashboard runs another version: go to exactly that version (try at most once an hour)
            if FOLLOW and ALLOW_ACTIONS and COMMIT and want != COMMIT and followed.get(want, 0) < time.time() - 3600 and re.fullmatch(r'[0-9a-f]{40}', want):
                followed[want] = time.time()
                log(f'updating to the version of the dashboard ({want[:12]})')
                try:
                    col.start_job('follow', want)
                except Exception as e:
                    log('update:', e)
            if resp.get('probe'):
                col.run_probe([int(p) for p in resp['probe'] if str(p).isdigit()])
            cmds = resp.get('commands') or []
            if cmds:
                results = [col.run_command(c) for c in cmds]
                continue  # send the answers back right away
        except urllib.error.HTTPError as e:
            fails += 1
            if fails in (1, 10) or fails % 100 == 0:
                log('dashboard refuses:', e.code, '(is PULSR_TOKEN correct?)' if e.code == 401 else '')
        except Exception as e:
            fails += 1
            if fails in (1, 10) or fails % 100 == 0:
                log('dashboard not reachable:', e)
        time.sleep(max(0.5, INTERVAL - (time.time() - started)))


# ---------------------------------------------------------------- dashboard (server)

class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.db.executescript('''
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS samples (server TEXT, ts INTEGER, cpu REAL, mem REAL, disk REAL, load1 REAL, rx REAL, tx REAL);
                CREATE INDEX IF NOT EXISTS samples_i ON samples(server, ts);
                CREATE TABLE IF NOT EXISTS checks (url TEXT, ts INTEGER, ok INTEGER, ms INTEGER);
                CREATE INDEX IF NOT EXISTS checks_i ON checks(url, ts);
                CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, expires INTEGER);
                CREATE TABLE IF NOT EXISTS muted (key TEXT PRIMARY KEY, ts INTEGER);
                CREATE TABLE IF NOT EXISTS push_subs (endpoint TEXT PRIMARY KEY, sub TEXT, created INTEGER, label TEXT);
                CREATE TABLE IF NOT EXISTS notified (key TEXT PRIMARY KEY, owner TEXT, title TEXT, ts INTEGER);
                CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE IF NOT EXISTS disk_samples (server TEXT, mount TEXT, ts INTEGER, used REAL, size REAL);
                CREATE INDEX IF NOT EXISTS disk_samples_i ON disk_samples(server, mount, ts);
                CREATE TABLE IF NOT EXISTS auto_deploy (key TEXT PRIMARY KEY, ts INTEGER);
                CREATE TABLE IF NOT EXISTS events (ts INTEGER, server TEXT, level TEXT, kind TEXT, title TEXT, detail TEXT);
                CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
                CREATE TABLE IF NOT EXISTS servers (name TEXT PRIMARY KEY, ts REAL, snap TEXT);
                CREATE TABLE IF NOT EXISTS viewers (user TEXT PRIMARY KEY, pw TEXT, created INTEGER);
                CREATE TABLE IF NOT EXISTS links (id TEXT PRIMARY KEY, label TEXT, server TEXT, project TEXT, pw TEXT, created INTEGER, expires INTEGER, used INTEGER);
            ''')
            for table, col in (('sessions', 'created INTEGER'), ('sessions', 'last_seen INTEGER'), ('sessions', 'ip TEXT'), ('sessions', 'label TEXT'),
                               ('sessions', 'viewer TEXT'), ('push_subs', 'viewer TEXT')):
                try:
                    self.db.execute(f'ALTER TABLE {table} ADD COLUMN {col}')
                except sqlite3.OperationalError:
                    pass
            self.db.commit()

    def get(self, key):
        r = self.x('SELECT value FROM kv WHERE key = ?', (key,))
        return r[0][0] if r else None

    def put(self, key, value):
        if value is None:
            self.x('DELETE FROM kv WHERE key = ?', (key,))
        else:
            self.x('INSERT OR REPLACE INTO kv VALUES (?,?)', (key, value))

    def x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur.fetchall()


def make_hash(password):
    salt = os.urandom(16)
    return salt.hex() + ':' + hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1).hex()


NO_HASH = '00' * 16 + ':' + '00' * 64


def check_hash(stored, password):
    salt, _, want = (stored or NO_HASH).partition(':')
    got = hashlib.scrypt(str(password or '').encode()[:1000], salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()
    return hmac.compare_digest(got, want) and bool(stored)


def set_login(store, user, password):
    store.put('user', user)
    store.put('pw', make_hash(password))
    store.put('pw_default', '1' if password == 'admin' else None)


class Dashboard:
    def __init__(self):
        self.store = Store(os.path.join(DATA_DIR, 'pulsr.sqlite'))
        self.servers = {}        # name -> last snapshot
        self.saved = {}          # name -> when it was stored
        for name, ts, snap in self.store.x('SELECT name, ts, snap FROM servers'):
            try:
                self.servers[name] = {**json.loads(snap), 'received': ts}  # also know after a restart which servers there should be
            except ValueError:
                pass
        self.last_sample = {}
        self.sites = {}          # url -> last check
        self.pending = {}        # server name -> [commands]
        self.waiting = {}        # command id -> (Event, result)
        self.lock = threading.Lock()
        self.local = Collector()
        self.fails = {}          # ip -> [times]
        self.tickets = {}        # one-time access to the console
        self.started = time.time()
        self.announced = set()   # jobs for which a push notification was already sent
        self.auto = {r[0] for r in self.store.x('SELECT key FROM auto_deploy')}
        self.auto_tried = {}     # app -> commit that was already tried automatically
        self.last_disk = {}
        self.fc_cache = {}
        self.seen_sites = {r[0] for r in self.store.x('SELECT DISTINCT url FROM checks WHERE ok = 1')}
        i18n.set_lang(self.store.get('lang') or i18n.lang())
        self.sites_ev = threading.Event()
        try:
            self.scans = json.loads(self.store.get('sitescans') or '{}')   # url -> last security check
        except ValueError:
            self.scans = {}
        self.scan_want = set()   # sites to check right away
        self.scan_ev = threading.Event()
        self.uptimes = {}
        self.version = 0
        self._sj = {}            # viewer? -> (version, JSON)
        self._sj_lock = threading.Lock()
        self.agent_ws = {}       # console session -> (Event, slot) for the connection of the agent
        self.hb = {'ok': None, 'ts': None, 'error': None}
        self.probes = {}         # server -> result of the port test from outside
        self.links = links.Links(self, make_hash, check_hash)
        self.console_ok = {}     # session -> until when the console may open without a password

    def bump(self):
        self.version += 1

    def state_json(self, viewer=False):
        """The state as JSON, built at most once per version (shared by all live connections)."""
        with self._sj_lock:
            v = self.version
            if self._sj.get(viewer, (-1,))[0] != v:
                st = self.view_only(self.state()) if viewer else self.state()
                self._sj[viewer] = (v, json.dumps(st, separators=(',', ':'), default=str).encode())
            return self._sj[viewer]

    @staticmethod
    def view_only(st):
        """What a view-only account gets to see: no buttons, no log lines and no settings."""
        for s in st['servers']:
            s.update({'actions': False, 'console': False, 'authelia': None, 'config': None, 'blocked': []})
            s['jobs'] = [{**j, 'log': ''} for j in s.get('jobs') or []]
            s['containers'] = [{k: v for k, v in c.items() if k != 'why'} for c in s.get('containers') or []]
            s['apps'] = [{**a, 'vulns': None} for a in s.get('apps') or []]
        return {**st, 'sites': [{**x, 'scan': None} for x in st['sites']], 'viewer': True, 'console_ready': False}

    def event(self, server, level, kind, title, detail='', ts=None):
        """Put something on the timeline. level: ok, info, warn, bad."""
        try:
            self.store.x('INSERT INTO events VALUES (?,?,?,?,?,?)', (int(ts or time.time()), server or '', level, kind, title, detail or ''))
        except Exception as e:
            log('timeline:', e)

    def quiet_cfg(self):
        try:
            return json.loads(self.store.get('quiet') or '{}')
        except ValueError:
            return {}

    def in_quiet(self, now=None):
        q = self.quiet_cfg()
        if not q.get('on'):
            return False
        try:
            from zoneinfo import ZoneInfo
            t = datetime.fromtimestamp(now or time.time(), ZoneInfo(q.get('tz') or TZ))
        except Exception:
            t = datetime.fromtimestamp(now or time.time())
        cur = t.hour * 60 + t.minute
        a = int(q.get('from', '23:00')[:2]) * 60 + int(q.get('from', '23:00')[3:5])
        b = int(q.get('to', '07:00')[:2]) * 60 + int(q.get('to', '07:00')[3:5])
        return a <= cur < b if a < b else (cur >= a or cur < b)

    # ---- measurements
    def accept(self, snap):
        name = str(snap.get('name') or 'unknown')[:60]
        snap['received'] = time.time()
        po = snap.pop('probe_out', None)
        if po and name != NAME and isinstance(po.get('ports'), dict):
            self.probes[NAME] = {'ip': po.get('ip'), 'ts': po.get('ts'), 'by': name, 'ports': {int(k): bool(v) for k, v in po['ports'].items()}}
        for r in snap.pop('results', None) or []:
            w = self.waiting.get(r.get('id'))
            if w:
                w[1].update(r); w[0].set()
        with self.lock:
            self.servers[name] = snap
            cmds = self.pending.pop(name, [])
        now = time.time()
        if name != NAME and now - self.saved.get(name, 0) >= 60:
            self.saved[name] = now
            self.store.x('INSERT OR REPLACE INTO servers VALUES (?,?,?)', (name, now, json.dumps({**snap, 'jobs': []})))
        if now - self.last_sample.get(name, 0) >= SAMPLE_EVERY:
            self.last_sample[name] = now
            h = snap.get('host') or {}
            mem = 100 * h['mem_used'] / h['mem_total'] if h.get('mem_total') else None
            d = next((x for x in h.get('disks') or [] if x.get('mount') == '/'), {})
            disk = 100 * d['used'] / d['size'] if d.get('size') else None
            self.store.x('INSERT INTO samples VALUES (?,?,?,?,?,?,?,?)',
                         (name, int(now), h.get('cpu'), mem, disk, (h.get('load') or [None])[0], h.get('rx'), h.get('tx')))
        if now - self.last_disk.get(name, 0) >= 1800:
            self.last_disk[name] = now
            for d in (snap.get('host') or {}).get('disks') or []:
                if d.get('size') and not d.get('error'):
                    self.store.x('INSERT INTO disk_samples VALUES (?,?,?,?,?)', (name, d['mount'], int(now), d['used'], d['size']))
        try:
            self.after_snapshot(name, snap)
        except Exception as e:
            log('after measurement:', e)
        self.bump()
        return cmds

    def remove_server(self, name):
        s = self.servers.get(name)
        if not s or name == NAME:
            raise ValueError(tr('Unknown server'))
        if time.time() - s.get('received', 0) < 60:
            raise ValueError(tr('This server is still sending measurements. First run "sudo pulsr uninstall" there.'))
        with self.lock:
            self.servers.pop(name, None)
            self.pending.pop(name, None)
        for table in ('samples', 'disk_samples'):
            self.store.x(f'DELETE FROM {table} WHERE server = ?', (name,))
        self.store.x('DELETE FROM servers WHERE name = ?', (name,))
        self.store.x('DELETE FROM notified WHERE owner = ?', (name,))
        self.store.x('DELETE FROM links WHERE server = ?', (name,))
        self.store.x('DELETE FROM auto_deploy WHERE substr(key, 1, ?) = ?', (len(name) + 1, name + '|'))
        self.auto = {k for k in self.auto if not k.startswith(name + '|')}
        self.probes.pop(name, None)

    def after_snapshot(self, name, snap):
        jobs = snap.get('jobs') or []
        # a container went to a new main version: report it once
        for c in snap.get('containers') or []:
            j = c.get('jumped')
            key = f"jump:{name}/{c['name']}"
            if j and self.store.get(key) != j['to']:
                self.store.put(key, j['to'])
                title = tr('{0}: {1} went from version {2} to {3}', name, c['name'], j['from'], j['to'])
                body = tr('That is a big step. Check whether it still works and read the release notes.')
                self.event(name, 'warn', 'jump', title, body)
                threading.Thread(target=self.notifier.send, args=({'title': title, 'body': body, 'url': '/#server/' + quote(name), 'tag': key},), daemon=True).start()
        # server restarted? (the uptime became smaller)
        up = (snap.get('host') or {}).get('uptime')
        if up is not None:
            prev = self.uptimes.get(name)
            if prev is not None and up + 120 < prev:
                self.event(name, 'warn', 'boot', tr('{0} has restarted', name), ts=time.time() - up)
            self.uptimes[name] = up
        # push notification when a task is done
        for j in jobs:
            if j.get('status') in ('ok', 'failed') and (j.get('ended') or 0) > self.started and j['id'] not in self.announced:
                self.announced.add(j['id'])
                if j['kind'] in ('reboot',):
                    continue
                ok = j['status'] == 'ok'
                self.event(name, 'ok' if ok else 'bad', 'job-' + ('rollback' if j['kind'] == 'deploy' and j['label'] != j['target'] else j['kind']), tr('{0}: succeeded', j['label']) if ok else tr('{0}: failed', j['label']),
                           tr('took {0}', fmt_dur(j['ended'] - j['started'])))
                if self.in_quiet() and ok:
                    continue
                what = {'deploy': tr('{0} updated', j['label']), 'apt': tr('Updates installed'), 'prune': tr('Docker cleaned up')}.get(j['kind'], j['label'])
                last = [l for l in (j.get('log') or '').strip().splitlines() if l.strip()][-3:-1]
                title = f'{name}: {what}' if ok else tr('{0}: {1} failed', name, j['label'])
                body = tr('Succeeded.') if ok else ('\n'.join(last) or tr('See the log on the dashboard.'))
                threading.Thread(target=self.notifier.send, args=({'title': title, 'body': body, 'url': '/#server/' + quote(name), 'tag': 'job-' + j['id']},), daemon=True).start()
        # update automatically when there are new commits
        for a in snap.get('apps') or []:
            key = f"{name}|{a['project']}"
            g = a.get('git') or {}
            if key not in self.auto or not g.get('behind') or not g.get('r_hash'):
                continue
            rb = a.get('rollback') or {}
            if rb.get('done') and str(rb.get('new', '')).startswith(g['r_hash']):
                continue  # this version was rolled back: do not install it again automatically
            if self.auto_tried.get(key) == g['r_hash'] or any(j['status'] == 'running' for j in jobs):
                continue
            self.auto_tried[key] = g['r_hash']
            log(f"automatic update: {a['project']} on {name} ({g['r_hash']})")
            threading.Thread(target=self.command, args=(name, {'kind': 'job', 'job': 'deploy', 'target': a['project']}), daemon=True).start()

    def forecasts(self, name):
        hit = self.fc_cache.get(name)
        if hit and time.time() - hit[0] < 600:
            return hit[1]
        since = int(time.time() - 7 * 86400)
        rows = self.store.x('SELECT mount, ts, used, size FROM disk_samples WHERE server = ? AND ts >= ? ORDER BY ts', (name, since))
        by = {}
        for m, ts, used, size in rows:
            by.setdefault(m, []).append((ts, used, size))
        fc = {m: sysm.forecast(pts) for m, pts in by.items()}
        fc = {m: v for m, v in fc.items() if v is not None}
        self.fc_cache[name] = (time.time(), fc)
        return fc

    def site_list(self):
        """Sites from config.json, plus the domains found on the servers themselves."""
        cfg = load_config()
        sites = [s if isinstance(s, dict) else {'url': s} for s in cfg.get('sites', [])]
        if cfg.get('auto_sites', True):
            known = {urlparse(s['url']).hostname for s in sites}
            skip = set(cfg.get('ignore_sites', []))
            for name, snap in sorted(self.servers.items()):
                for p in snap.get('proxies') or []:
                    for host in p.get('domains') or []:
                        if host not in known and host not in skip:
                            known.add(host)
                            sites.append({'url': p['url'].split('://')[0] + '://' + host, 'name': host, 'auto': True})
        return sites

    def local_loop(self):
        while True:
            t = time.time()
            try:
                self.accept(self.local.snapshot())
            except Exception as e:
                log('own measurement failed:', e)
            time.sleep(max(0.5, INTERVAL - (time.time() - t)))

    def exposed(self, server):
        """Ports that really are reachable according to the test from outside, with what is behind them."""
        pr = self.probes.get(server)
        s = self.servers.get(server) or {}
        if not pr:
            return []
        sec = (s.get('system') or {}).get('security') or {}
        sshp = str((sec.get('sshd') or {}).get('port') or '22')
        what = {p['port']: p.get('proc') for p in sec.get('ports') or []}
        for c in s.get('containers') or []:
            for p in c.get('pub') or []:
                what[p['port']] = c['name']
        out = []
        for port, ok in sorted(pr.get('ports', {}).items()):
            if ok:
                w = what.get(port) or tr('unknown')
                w = {'docker-proxy': 'Docker', 'sshd': 'SSH', 'caddy': 'Caddy'}.get(w, w)
                out.append({'port': port, 'what': w, 'expected': port in (80, 443) or str(port) == sshp})
        return out

    def outside_ports(self, server):
        """Ports that could be reachable from outside (listening on all addresses or the local network)."""
        s = self.servers.get(server) or {}
        sec = ((s.get('system') or {}).get('security') or {})
        ports = {p['port'] for p in sec.get('ports') or [] if p['scope'] in ('all', 'lan')}
        for c in s.get('containers') or []:
            for p in c.get('pub') or []:
                if not str(p.get('ip', '')).startswith('127.') and p.get('ip') != '::1':
                    ports.add(p['port'])
        return sorted(ports)

    def probe_request(self, agent):
        """Every agent tests the ports of this (dashboard) server from outside."""
        if not agent or agent == NAME:
            return None
        return self.outside_ports(NAME) or None

    def probe_loop(self):
        """The dashboard tests the ports of every agent through its public address."""
        time.sleep(90)
        while True:
            for name, s in list(self.servers.items()):
                ip = s.get('remote_ip')
                if name == NAME or not ip or ip.startswith(('127.', '10.', '192.168.', '::1')):
                    continue
                ports = self.outside_ports(name)
                if ports:
                    try:
                        self.probes[name] = {'ip': ip, 'ts': time.time(), 'ports': Collector.probe(ip, ports[:60])}
                        self.bump()
                    except Exception as e:
                        log('port test:', e)
            time.sleep(600)

    def labels(self):
        try:
            return json.loads(self.store.get('labels') or '{}')
        except ValueError:
            return {}

    def ui(self):
        try:
            groups = json.loads(self.store.get('appgroups') or '{}')
        except ValueError:
            groups = {}
        return {'labels': self.labels(), 'groups': groups}

    CONSOLE_REMEMBER = {'0': 0, '1h': 3600, '12h': 12 * 3600, 'session': -1}

    def console_remember(self):
        v = self.store.get('console_remember') or '0'
        return v if v in self.CONSOLE_REMEMBER else '0'

    def grant_console(self, sess):
        """After a correct console password: remember it for this session, according to the setting."""
        secs = self.CONSOLE_REMEMBER[self.console_remember()]
        if not sess or not secs:
            return
        if secs < 0:
            row = self.store.x('SELECT expires FROM sessions WHERE token = ?', (sess,))
            until = row[0][0] if row else time.time() + 86400
        else:
            until = time.time() + secs
        self.console_ok[sess] = until

    def console_granted(self, sess):
        return bool(sess) and self.console_remember() != '0' and self.console_ok.get(sess, 0) > time.time()

    def heartbeat_url(self):
        return self.store.get('heartbeat_url') or os.environ.get('PULSR_HEARTBEAT_URL', '')

    def heartbeat_loop(self):
        """Send a signal to an external service (such as healthchecks.io) every minute. If it stops,
        that service alerts you: the dashboard or the whole server is down."""
        time.sleep(30)
        while True:
            url = self.heartbeat_url()
            me = self.servers.get(NAME) or {}
            if url and time.time() - me.get('received', 0) < 120:  # only while the dashboard itself is still measuring
                try:
                    req = urllib.request.Request(url, headers={'User-Agent': 'pulsr/1.0'})
                    with urllib.request.urlopen(req, timeout=15) as r:
                        r.read(256)
                    if self.hb.get('ok') is False:
                        log('signal to the outside works again')
                    self.hb = {'ok': True, 'ts': time.time(), 'error': None}
                except Exception as e:
                    err = str(getattr(e, 'reason', e))[:160]
                    if self.hb.get('ok') is not False:
                        log('signal to the outside failed:', err)
                    self.hb = {'ok': False, 'ts': time.time(), 'error': err}
            elif not url:
                self.hb = {'ok': None, 'ts': None, 'error': None}
            time.sleep(60)

    def cleanup_loop(self):
        while True:
            time.sleep(3600)
            cut = int(time.time() - KEEP_DAYS * 86400)
            self.store.x('DELETE FROM samples WHERE ts < ?', (cut,))
            self.store.x('DELETE FROM checks WHERE ts < ?', (cut,))
            self.store.x('DELETE FROM sessions WHERE expires < ?', (int(time.time()),))
            self.store.x('DELETE FROM events WHERE ts < ?', (int(time.time() - 60 * 86400),))

    # ---- sites
    @staticmethod
    def check_site(url):
        res = {'url': url, 'ts': time.time(), 'ok': False, 'status': None, 'ms': None, 'error': None, 'cert_days': None}
        u = urlparse(url)
        t = time.time()
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'pulsr/1.0'})
            with urllib.request.urlopen(req, timeout=12) as r:
                res['status'] = r.status
                r.read(2048)
            res['ok'] = 200 <= res['status'] < 400
        except urllib.error.HTTPError as e:
            res['status'] = e.code
            res['ok'] = e.code in (401, 403)  # protected pages are reachable
            if not res['ok']:
                res['error'] = f'HTTP {e.code}'
        except Exception as e:
            reason = str(getattr(e, 'reason', e))
            low = reason.lower()
            res['error'] = (tr('connection refused') if 'refused' in low else
                            tr('no answer within 12 seconds') if 'timed out' in low or 'timeout' in low else
                            tr('domain not found') if 'name or service' in low or 'getaddrinfo' in low or 'name resolution' in low else
                            tr('invalid certificate') if 'certificate' in low else reason[:120])
        res['ms'] = int((time.time() - t) * 1000)
        if u.scheme == 'https':
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((u.hostname, u.port or 443), timeout=8) as s:
                    with ctx.wrap_socket(s, server_hostname=u.hostname) as ss:
                        exp = ssl.cert_time_to_seconds(ss.getpeercert()['notAfter'])
                res['cert_days'] = int((exp - time.time()) // 86400)
            except Exception as e:
                if res['ok']:
                    res['error'] = tr('Certificate: ') + str(e)[:100]
        return res

    def sites_loop(self):
        pool = ThreadPoolExecutor(max_workers=8)
        while True:
            urls = [s['url'] for s in self.site_list()]
            for r in pool.map(self.check_site, urls):
                self.sites[r['url']] = r
                if r['ok']:
                    self.seen_sites.add(r['url'])
                self.bump()
                self.store.x('INSERT INTO checks VALUES (?,?,?,?)', (r['url'], int(r['ts']), 1 if r['ok'] else 0, r['ms']))
            for u in list(self.sites):
                if u not in urls:
                    del self.sites[u]
            self.sites_ev.wait(60)
            self.sites_ev.clear()

    # ---- security check of the sites, once a day
    def scan_site(self, url):
        host = urlparse(url).hostname
        own = any(host in (p.get('domains') or []) for s in list(self.servers.values()) for p in s.get('proxies') or [])
        try:
            self.scans[url] = sitescan.scan(url, own)
        except Exception as e:
            old = self.scans.get(url) or {'items': []}   # keep what we knew
            self.scans[url] = {**old, 'tried': time.time(), 'error': str(getattr(e, 'reason', e))[:150]}
        self.bump()

    def scan_loop(self):
        self.scan_ev.wait(150)
        with ThreadPoolExecutor(max_workers=3) as pool:
            while True:
                self.scan_ev.clear()
                want, self.scan_want = self.scan_want, set()
                urls = [s['url'] for s in self.site_list()]
                now, last = time.time(), lambda u: max(self.scans.get(u, {}).get(k) or 0 for k in ('ts', 'tried'))
                todo = [u for u in urls if u in want or (u in self.seen_sites and now - last(u) > 86400)]
                if todo:
                    list(pool.map(self.scan_site, todo))
                    self.scans = {u: r for u, r in self.scans.items() if u in urls}
                    self.store.put('sitescans', json.dumps(self.scans))
                self.scan_ev.wait(600)

    def scan_state(self, url):
        r = self.scans.get(url)
        return {**r, 'items': [sitescan.explain(i) for i in r['items']]} if r else None

    def sites_state(self):
        cfg_sites = self.site_list()
        out = []
        since = int(time.time() - 86400)
        for s in cfg_sites:
            url = s['url'] if isinstance(s, dict) else s
            name = s.get('name') if isinstance(s, dict) else None
            r = dict(self.sites.get(url) or {'url': url})
            r['name'] = name or urlparse(url).hostname
            r['seen'] = url in self.seen_sites
            r['scan'] = self.scan_state(url)
            r['auto'] = bool(s.get('auto')) if isinstance(s, dict) else False
            rows = self.store.x('SELECT ts, ok, ms FROM checks WHERE url = ? AND ts >= ? ORDER BY ts', (url, since))
            r['uptime'] = round(100 * sum(x[1] for x in rows) / len(rows), 2) if rows else None
            # 48 blocks of half an hour: was there an outage in that half hour?
            buckets = [None] * 48
            for ts, ok, _ in rows:
                i = min(47, int((ts - since) // 1800))
                buckets[i] = (buckets[i] if buckets[i] is not None else 1) and ok
            r['bars'] = buckets
            out.append(r)
        return out

    # ---- commands to servers
    def command(self, server, cmd, timeout=25):
        cmd['id'] = secrets.token_hex(8)
        if server == NAME:
            return self.local.run_command(cmd)
        if server not in self.servers:
            return {'ok': False, 'error': tr('Unknown server')}
        ev = threading.Event(); res = {}
        self.waiting[cmd['id']] = (ev, res)
        with self.lock:
            self.pending.setdefault(server, []).append(cmd)
        try:
            if not ev.wait(timeout):
                return {'ok': False, 'error': tr('Server does not respond')}
            return res
        finally:
            self.waiting.pop(cmd['id'], None)

    def jobs_of(self, server):
        return self.local.jobs.public() if server == NAME else (self.servers.get(server) or {}).get('jobs') or []

    def history(self, server, rng):
        span, bucket = {'1h': (3600, 30), '24h': (86400, 600), '7d': (7 * 86400, 3600)}.get(rng, (86400, 600))
        since = int(time.time() - span)
        rows = self.store.x(
            'SELECT (ts / ?) * ? AS b, AVG(cpu), AVG(mem), AVG(disk), AVG(load1), AVG(rx), AVG(tx), MAX(cpu) '
            'FROM samples WHERE server = ? AND ts >= ? GROUP BY b ORDER BY b', (bucket, bucket, server, since))
        return {'from': since, 'to': int(time.time()), 'bucket': bucket,
                'points': [[r[0]] + [None if v is None else round(v, 2) for v in r[1:]] for r in rows]}

    def state(self):
        now = time.time()
        servers = []
        for name, s in sorted(self.servers.items(), key=lambda kv: (kv[0] != NAME, kv[0].lower())):
            s = dict(s)
            s['probe'] = self.probes.get(name)
            s['exposed'] = self.exposed(name)
            s.pop('remote_ip', None)
            s['age'] = round(now - s.get('received', now), 1)
            s['local'] = name == NAME
            if name == NAME:
                s['jobs'] = self.local.jobs.public()  # live progress, do not wait for the next measurement
            s['forecast'] = self.forecasts(name)
            servers.append(s)
        muted = [r[0] for r in self.store.x('SELECT key FROM muted')]
        return {'now': now, 'servers': servers, 'sites': self.sites_state(), 'muted': muted, 'console_ready': bool(self.store.get('console_pw')), 'lang': i18n.lang(), 'commit': COMMIT, 'version': VERSION,
                'auto': sorted(self.auto), 'twofa': bool(self.store.get('totp')),
                'heartbeat': {**self.hb, 'set': bool(self.heartbeat_url())}, 'ui': self.ui()}

    # ---- console on another server, through the agent
    def console_remote(self, server, ws):
        sid = secrets.token_urlsafe(16)
        ev, slot = threading.Event(), {}
        self.agent_ws[sid] = (ev, slot)
        cid = secrets.token_hex(8)
        cev, cres = threading.Event(), {}
        self.waiting[cid] = (cev, cres)
        with self.lock:
            self.pending.setdefault(server, []).append({'id': cid, 'kind': 'console', 'session': sid})
        try:
            ws.send_json({'type': 'status', 'msg': tr('Connecting to {0}…', server)})
            deadline = time.time() + 25
            while not ev.wait(0.2):
                if cev.is_set() and not cres.get('ok'):
                    raise RuntimeError(cres.get('error') or tr('The agent refuses'))
                if time.time() > deadline:
                    raise RuntimeError(tr('{0} does not respond. Is the agent running with the console on?', server))
        except Exception as e:
            try:
                ws.send_json({'type': 'error', 'msg': str(e)})
            except Exception:
                pass
            ws.close()
            return
        finally:
            self.agent_ws.pop(sid, None)
            self.waiting.pop(cid, None)
        started = time.time()
        try:
            con.relay(ws, slot['ws'])
        finally:
            slot['done'].set()
            log(f'console closed on {server} after {int(time.time() - started)} s')

    # ---- logging in
    def check_login(self, cookie):
        tok = None
        for part in (cookie or '').split(';'):
            k, _, v = part.strip().partition('=')
            if k == 'pulsr':
                tok = v
        if not tok:
            return False
        h = hashlib.sha256(tok.encode()).hexdigest()
        rows = self.store.x('SELECT expires, last_seen FROM sessions WHERE token = ?', (h,))
        if not rows or rows[0][0] <= time.time():
            return False
        if time.time() - (rows[0][1] or 0) > 60:
            self.store.x('UPDATE sessions SET last_seen = ? WHERE token = ?', (int(time.time()), h))
        return h

    # ---- username and passwords (only stored as a hash)
    def set_login(self, user, password):
        set_login(self.store, user, password)

    def login_ok(self, user, password):
        good = check_hash(self.store.get('pw'), password)  # always calculate, so the time gives nothing away
        return good and hmac.compare_digest(str(user or '').strip().lower().encode(), (self.store.get('user') or '').lower().encode())

    def viewer_ok(self, user, password):
        rows = self.store.x('SELECT user, pw FROM viewers WHERE user = ?', (str(user or '').strip().lower(),))
        good = check_hash(rows[0][1] if rows else None, password)
        return rows[0][0] if good else None

    def viewer_of(self, session):
        rows = self.store.x('SELECT viewer FROM sessions WHERE token = ?', (session,))
        return rows[0][0] if rows else None

    def console_pw_ok(self, password):
        return check_hash(self.store.get('console_pw'), password)

    def must_change(self):
        return self.store.get('pw_default') == '1'

    def too_many(self, ip):
        now = time.time()
        f = [t for t in self.fails.get(ip, []) if now - t < 600]
        self.fails[ip] = f
        return len(f) >= 6


# ---------------------------------------------------------------- notifications

def fmt_bytes(n):
    for u in ('B', 'kB', 'MB', 'GB', 'TB'):
        if abs(n) < 1000 or u == 'TB':
            return num(f'{n:.0f}' if u == 'B' or n >= 100 else f'{n:.1f}')+ ' ' + u
        n /= 1000


def disk_level(d):
    """'bad', 'warn' or None. A large disk with hundreds of GB free is not 'almost full', even at 96%."""
    if not d.get('size'):
        return None
    pct, free = 100 * d['used'] / d['size'], d['free']
    if pct >= 98 or (pct >= 95 and free < 20e9):
        return 'bad'
    if pct >= 90 and free < 100e9:
        return 'warn'
    return None


def fmt_dur(sec):
    sec = int(max(0, sec))
    d, h, m = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60
    if d:
        return tr('1 day') if d == 1 else tr('{0} days', d)
    if h:
        return tr('{0} hr', h) + (f', {m} min' if m else '')
    return f'{m} min' if m else f'{sec} sec'


class Notifier:
    """Checks every 20 seconds whether something is wrong and notifies every subscribed device.
    A problem has to last 90 seconds first, so a short restart (by watchtower, for example)
    gives no notification. When it is solved, another notification follows."""
    CHECK = 20
    WAIT = 90      # how long a problem has to last
    CALM = 60      # how long it has to be fine again

    def __init__(self, dash):
        self.dash = dash
        self.first_seen = {}
        self.first_seen_at = {}
        self.gone_since = {}
        self.held = {}
        self.vapid = None
        self.public_key = None
        self.error = None
        try:
            from cryptography.hazmat.primitives import serialization
            from py_vapid import Vapid02
            path = os.path.join(DATA_DIR, 'vapid.pem')
            if os.path.exists(path):
                self.vapid = Vapid02.from_file(path)
            else:
                self.vapid = Vapid02()
                self.vapid.generate_keys()
                self.vapid.save_key(path)
                os.chmod(path, 0o600)
            raw = self.vapid.public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            self.public_key = base64.urlsafe_b64encode(raw).rstrip(b'=').decode()
        except Exception as e:
            self.error = tr('Push notifications not available: {0}', e)
            log(self.error)

    # ---- what is wrong?
    def problems(self):
        st = self.dash.state()
        muted = set(st.get('muted') or [])
        out, healthy = {}, set()

        def add(key, owner, title, body, url, lvl=None):
            if key not in muted:
                if not lvl:
                    lvl = 'bad' if key.startswith(('srv:', 'diskerr:', 'b:', 's:', 'proxy:', 'svc:')) else 'warn'
                out[key] = {'owner': owner, 'title': title, 'body': body, 'url': url, 'lvl': lvl}

        for s in st['servers']:
            n = s['name']
            url = '/#server/' + quote(n)
            if s['age'] > 60:
                add(f'srv:{n}', n, tr('{0} is offline', n), tr('No measurements received for {0}.', fmt_dur(s["age"])), url)
                continue
            healthy.add(n)
            h = s.get('host') or {}
            for d in h.get('disks') or []:
                if d.get('error'):
                    add(f'diskerr:{n}:{d["mount"]}', n, tr('{0}: disk {1} is not working', n, d["mount"]), tr('{0}. Containers that use it now see an empty or broken folder.', d["error"].capitalize()), url)
                    continue
                if d.get('size') and disk_level(d):
                    add(f'disk:{n}:{d["mount"]}', n, tr('{0}: disk {1} almost full', n, d["mount"]),
                        tr('{0}% full, {1} free.', round(100 * d["used"] / d["size"]), fmt_bytes(d["free"])), url)
            if h.get('mem_total') and 100 * h['mem_used'] / h['mem_total'] >= 95:
                add(f'mem:{n}', n, tr('{0}: memory almost full', n), tr('{0}% in use.', round(100 * h["mem_used"] / h["mem_total"])), url)
            if s.get('docker_error'):
                add(f'docker:{n}', n, f'{n}: Docker', s['docker_error'], url)
            sy = s.get('system') or {}
            if sy.get('clock') and not sy['clock'].get('synced'):
                add(f'clock:{n}', n, tr('{0}: clock is out of sync', n),
                    tr('The time is not being synchronised. Services such as two-factor logins may refuse to work because of it.'), url, 'warn')
            for chk in sy.get('proxy') or []:
                if chk.get('ok') is False:
                    add(f"proxy:{n}:{chk['name']}", n, tr('{0}: {1} has an error in its configuration', n, chk['name']),
                        (chk.get('error') or tr('The configuration is not valid.'))[:200], url, 'bad')
            for e in self.dash.exposed(n):
                if not e['expected']:
                    add(f"port:{n}:{e['port']}", n, tr('{0}: port {1} ({2}) is reachable from outside', n, e['port'], e['what']),
                        tr('Anyone on the internet can reach it. If that is not intended, close the port or put the app behind a proxy with a login.'), url, 'warn')
            for d in sy.get('smart') or []:
                if d.get('level') and not d.get('asleep'):
                    nm = d.get('model') or d['dev']
                    where = f" ({', '.join(d['mounts'][:2])})" if d.get('mounts') else ''
                    add(f"smart:{n}:{d['dev']}", n, tr('{0}: disk {1}{2} ', n, nm, where) + (tr('is failing') if d['level'] == 'bad' else tr('shows wear')),
                        (tr('Make a backup of it as soon as possible. ') if d['level'] == 'bad' else '') + '; '.join(d.get('issues') or [])[:200].capitalize() + '.', url, d['level'])
            for v in sy.get('services') or []:
                if v['failed']:
                    add(f"svc:{n}:{v['name']}", n, tr('{0}: service {1} has failed', n, v['name']), (v.get('what') or v['name']) + '.', url)
            rb = (s.get('system') or {}).get('reboot')
            if rb:
                add(f'reboot:{n}', n, tr('{0}: restart required', n), tr('The server has to restart after updates.'), url)
            for mount, days in (s.get('forecast') or {}).items():
                if days < 14:
                    add(f'fc:{n}:{mount}', n, tr('{0}: disk {1} is filling up', n, mount), tr('At this rate it will be full in about {0} days.', round(days)), url)
            for c in s.get('containers') or []:
                status = c.get('status') or ''
                why = None
                if c.get('state') == 'restarting':
                    why = tr('Keeps restarting.')
                elif c.get('health') == 'unhealthy':
                    why = tr('Is running, but reports a problem (unhealthy).')
                elif c.get('state') == 'exited':
                    m = re.match(r'Exited \((\d+)\)', status)
                    if m and m.group(1) != '0':
                        why = tr('Stopped with exit code {0}.', m.group(1))
                mj = c.get('major')
                if mj:
                    add(f"major:{n}/{c['name']}:{registry.major(mj['to'])}", n, tr('{0}: big new version of {1}', n, c['name']),
                        tr('{0} → {1}. Read the release notes before you update.', mj['from'], mj['to']), url, 'warn')
                if why and c.get('why'):
                    why += '\n' + reason_short(c['why'])
                if why:
                    add(f'c:{n}/{c["name"]}', n, f'{n}: {c["name"]}', why, url, 'bad' if c.get('state') == 'restarting' or c.get('health') == 'unhealthy' else 'warn')
            for a in s.get('apps') or []:
                v = a.get('vulns') or {}
                if (v.get('n') or {}).get('critical'):
                    names = ', '.join(i['name'] for i in v['items'] if i['lvl'] == 'critical')
                    add(f"pkg:{n}/{a['project']}", n, tr('{0}: critical hole in a package of {1}', n, a['project']), names[:200], url, 'warn')
            for b in s.get('backups') or []:
                if not b.get('last'):
                    add(f'b:{n}/{b["name"]}', n, tr('Backup {0}', b["name"]), tr('No backup files found.'), url)
                elif time.time() - b['last'] > b['max_age_h'] * 3600:
                    add(f'b:{n}/{b["name"]}', n, tr('Backup {0}', b["name"]), tr('The latest backup is {0} old.', fmt_dur(time.time() - b["last"])), url)
        for x in st['sites']:
            owner = 'site:' + x['url']
            if not x.get('ts'):
                continue
            healthy.add(owner)
            for i in (x.get('scan') or {}).get('items') or []:
                if i['lvl'] == 'bad':
                    add(f"scan:{x['url']}:{i['arg']}", owner, x['name'] + ': ' + i['what'], i['why'], '/#sites', 'bad')
            if not x.get('ok') and x.get('auto') and not x.get('seen'):
                continue  # found automatically and never been reachable (internal only, for example)
            if not x.get('ok'):
                add(f's:{x["url"]}', owner, tr('{0} is not reachable', x["name"]), x.get('error') or x['url'], '/#sites')
            elif x.get('cert_days') is not None and x['cert_days'] < 7:
                add(f'cert:{x["url"]}', owner, tr('{0}: certificate is expiring', x["name"]), tr('Valid for {0} more days.', x["cert_days"]), '/#sites')
        return out, healthy, muted

    # ---- sending
    def send(self, payload, only=None):
        labels = self.dash.labels()
        if labels and payload.get('title'):
            for n, l in labels.items():
                if payload['title'].startswith(n):
                    payload = {**payload, 'title': l + payload['title'][len(n):]}
                    break
        out = (0, None) if only else self.send_channels(payload)
        if not self.vapid:
            return out[0], out[1] or self.error
        from pywebpush import WebPushException, webpush
        rows = self.dash.store.x('SELECT endpoint, sub FROM push_subs' + (' WHERE endpoint = ?' if only else ''), (only,) if only else ())
        sent, err = out
        for endpoint, sub in rows:
            try:
                webpush(json.loads(sub), json.dumps(payload), vapid_private_key=self.vapid,
                        vapid_claims={'sub': PUSH_CONTACT}, ttl=6 * 3600, timeout=15, headers={'Urgency': 'high'})
                sent += 1
            except WebPushException as e:
                code = getattr(e.response, 'status_code', None)
                if code in (404, 410):
                    self.dash.store.x('DELETE FROM push_subs WHERE endpoint = ?', (endpoint,))
                    log('device unsubscribed from notifications (expired)')
                else:
                    err = tr('Sending failed: {0}', code or e)
                    log(err)
            except Exception as e:
                err = tr('Sending failed: {0}', e)
                log(err)
        return sent, err

    def channel_cfg(self):
        try:
            return json.loads(self.dash.store.get('channels') or '{}')
        except ValueError:
            return {}

    def send_channels(self, payload, kind=None):
        sent, err = 0, None
        link = f"https://{DOMAIN}{payload.get('url') or '/'}" if DOMAIN else ''
        for k, c in self.channel_cfg().items():
            if not c.get('on') or kind and k != kind:
                continue
            try:
                channels.send(k, c, payload.get('title') or 'Pulsr', payload.get('body') or '', link)
                sent += 1
            except Exception as e:
                # the address of Telegram contains the key, which does not belong in an error message
                err = tr('Sending failed: {0}', f'{k}: ' + re.sub(r'bot\d+:[\w-]+', 'bot•••', str(getattr(e, 'reason', e)))[:200])
                log(err)
        return sent, err

    def announce(self, items, fixed):
        if len(items) == 1:
            p = items[0]
            title = (tr('Solved: ') if fixed else '') + p['title']
            body = tr('Everything is fine again.') if fixed else p['body']
            url, tag = p['url'], p['key']
        else:
            title = tr('{0} alerts solved', len(items)) if fixed else tr('{0} things need attention', len(items))
            body = '\n'.join(('✓ ' if fixed else '• ') + p['title'] for p in items[:6]) + ('\n…' if len(items) > 6 else '')
            url, tag = '/', 'groep-' + str(int(time.time()))
        self.send({'title': title, 'body': body, 'url': url, 'tag': tag})

    # ---- every 20 seconds
    def tick(self):
        now = time.time()
        current, healthy, muted = self.problems()
        notified = {r[0]: {'key': r[0], 'owner': r[1], 'title': r[2], 'url': '/'} for r in
                    self.dash.store.x('SELECT key, owner, title FROM notified')}
        # the first time: what is wrong now is already on the dashboard, no notification for that
        if not self.dash.store.x("SELECT value FROM kv WHERE key = 'notify_init'"):
            for k, p in current.items():
                self.dash.store.x('INSERT OR REPLACE INTO notified VALUES (?,?,?,?)', (k, p['owner'], p['title'], int(now)))
            self.dash.store.x("INSERT OR REPLACE INTO kv VALUES ('notify_init', '1')")
            return
        new = []
        quiet = self.dash.in_quiet(now)
        for k, p in current.items():
            self.gone_since.pop(k, None)
            if k in notified:
                continue
            first = self.first_seen.setdefault(k, now)
            self.first_seen_at[k] = first
            if now - first >= self.WAIT:
                new.append({**p, 'key': k})
        for k in list(self.first_seen):
            if k not in current:
                del self.first_seen[k]
        fixed = []
        for k, p in notified.items():
            if k in current:
                continue
            if k in muted:  # ignored: forget silently
                self.dash.store.x('DELETE FROM notified WHERE key = ?', (k,))
                continue
            if p['owner'] not in healthy:
                continue  # server offline or site not checked yet: we do not know
            gone = self.gone_since.setdefault(k, now)
            if now - gone >= self.CALM:
                fixed.append(p)
        for p in new:
            self.dash.store.x('INSERT OR REPLACE INTO notified VALUES (?,?,?,?)', (p['key'], p['owner'], p['title'], int(now)))
            self.first_seen.pop(p['key'], None)
        for p in fixed:
            self.dash.store.x('DELETE FROM notified WHERE key = ?', (p['key'],))
            self.gone_since.pop(p['key'], None)
        srv = lambda p: '' if p['owner'].startswith('site:') else p['owner']
        for p in new:
            self.dash.event(srv(p), p.get('lvl', 'warn'), 'problem', p['title'], p['body'], ts=self.first_seen_at.get(p['key']))
        for p in fixed:
            self.dash.event(srv(p), 'ok', 'fixed', tr('Solved: ') + p['title'])
        # quiet hours: only serious things right away, keep the rest until the quiet hours are over
        push = [p for p in new if not quiet or p.get('lvl') == 'bad']
        for p in new:
            if p not in push:
                self.held[p['key']] = p
        for p in fixed:
            self.held.pop(p['key'], None)
        if not quiet and self.held:
            still = [p for k, p in self.held.items() if k in current]
            self.held.clear()
            if still:
                log('after the quiet hours:', ', '.join(p['title'] for p in still))
                self.announce(still, False)
        if push:
            log('notification:', ', '.join(p['title'] for p in push))
            self.announce(push, False)
        if fixed and not quiet:
            log('solved:', ', '.join(p['title'] for p in fixed))
            self.announce(fixed, True)

    # ---- weekly report, Sunday evening
    def weekly_on(self):
        return self.dash.store.get('weekly') != 'off'

    def weekly_check(self):
        if not self.weekly_on():
            return
        try:
            from zoneinfo import ZoneInfo
            t = datetime.now(ZoneInfo(self.dash.quiet_cfg().get('tz') or TZ))
        except Exception:
            t = datetime.now()
        if t.weekday() != 6 or t.hour < 19:
            return
        week = '%d-W%02d' % t.isocalendar()[:2]
        if self.dash.store.get('weekly_last') == week:
            return
        self.dash.store.put('weekly_last', week)
        self.send_weekly()

    def weekly_text(self):
        st = self.dash.state()
        since = int(time.time() - 7 * 86400)
        ev = self.dash.store.x('SELECT ts, server, level, kind, title FROM events WHERE ts >= ? ORDER BY ts', (since,))
        open_now = self.problems()[0]
        lines = []
        lines.append(tr('✓ Everything is running') if not open_now else ('⚠ ' + (tr('1 thing needs attention now') if len(open_now) == 1 else tr('{0} things need attention now', len(open_now)))))
        probs = [e for e in ev if e[3] == 'problem']
        fixed = [e for e in ev if e[3] == 'fixed']
        boots = [e for e in ev if e[3] == 'boot']
        if probs:
            worst = sorted({e[4] for e in probs if e[2] == 'bad'})[:2]
            lines.append((tr('1 outage this week, {0} solved', len(fixed)) if len(probs) == 1 else tr('{0} outages this week, {1} solved', len(probs), len(fixed))) + (tr(' (including {0})', ", ".join(worst)) if worst else ''))
        else:
            lines.append(tr('No outages this week'))
        jobs_ok = [e for e in ev if e[3].startswith('job') and e[2] == 'ok']
        apps = {e[4].split(':')[0] for e in jobs_ok if e[3] == 'job-deploy'}
        backs = [e for e in jobs_ok if e[3] == 'job-rollback']
        apt = sorted({e[1] for e in jobs_ok if e[3] == 'job-apt'})
        wt = 0
        for s in st['servers']:
            wt += sum(1 for x in ((s.get('system') or {}).get('watchtower') or {}).get('events') or [] if x.get('ts', 0) >= since)
        upd = []
        if apps:
            upd.append(f'{len(apps)} {"app" if len(apps) == 1 else "apps"}')
        if wt:
            upd.append((tr('1 image through Watchtower') if wt == 1 else tr('{0} images through Watchtower', wt)))
        if apt:
            upd.append(tr('system updates on ') + tr(' and ').join(apt))
        if upd:
            lines.append(tr('Updated: ') + ', '.join(upd))
        pend = [s['name'] for s in st['servers'] if ((s.get('system') or {}).get('apt') or {}).get('total')]
        if pend:
            lines.append(tr('Updates ready on ') + tr(' and ').join(pend))
        if backs:
            lines.append(tr('{0}× rolled an app back to the previous version', len(backs)))
        if boots:
            lines.append(tr('{0}× restarted', len(boots)))
        # disks: which one fills up first?
        soon = []
        for s in st['servers']:
            for m, days in (s.get('forecast') or {}).items():
                soon.append((days, s['name'], m))
        if soon:
            days, sn, m = min(soon)
            if days < 180:
                lines.append((tr('At this rate disk {0} on {1} is full in ~{2} days', m, sn, round(days)) if days < 60 else tr('At this rate disk {0} on {1} is full in ~{2} months', m, sn, round(days / 30))))
        full = []
        for s in st['servers']:
            for d in (s.get('host') or {}).get('disks') or []:
                if d.get('size'):
                    full.append((d['used'] / d['size'], s['name'], d['mount']))
        if full and not soon:
            p, sn, m = max(full)
            lines.append(tr('Fullest disk: {0} on {1} ({2}%)', m, sn, round(100 * p)))
        bad_disks = [d for s in st['servers'] for d in ((s.get('system') or {}).get('smart') or []) if d.get('level')]
        if bad_disks:
            lines.append('⚠ ' + (tr('1 disk with wear or errors') if len(bad_disks) == 1 else tr('{0} disks with wear or errors', len(bad_disks))))
        if st['sites']:
            rows = self.dash.store.x('SELECT url, AVG(ok) FROM checks WHERE ts >= ? GROUP BY url', (since,))
            if rows:
                avg = 100 * sum(r[1] for r in rows) / len(rows)
                worst = min(rows, key=lambda r: r[1])
                lines.append(tr('Sites {0}% reachable', num(round(avg, 1))) + (tr(' (worst: {0} {1}%)', urlparse(worst[0]).hostname, round(100 * worst[1])) if worst[1] < 0.995 else ''))
        return lines

    def send_weekly(self):
        lines = self.weekly_text()
        self.dash.event('', 'info', 'weekly', tr('Weekly report'), '\n'.join(lines))
        log('weekly report sent')
        return self.send({'title': tr('Pulsr · weekly report'), 'body': '\n'.join(lines[:6]), 'url': '/#timeline', 'tag': 'weekly'}), lines

    def loop(self):
        time.sleep(45)  # let all servers and sites come in first
        while True:
            try:
                self.tick()
            except Exception as e:
                log('notifications:', e)
            try:
                self.weekly_check()
            except Exception as e:
                log('weekly report:', e)
            time.sleep(self.CHECK)


DASH = None

# files that may be fetched without logging in (icons, app settings)
STATIC_FILES = {
    '/favicon.svg': 'image/svg+xml',
    '/manifest.webmanifest': 'application/manifest+json',
    '/icon-192.png': 'image/png',
    '/icon-512.png': 'image/png',
    '/apple-touch-icon.png': 'image/png',
    '/sw.js': 'application/javascript; charset=utf-8',
    '/vendor/xterm.js': 'application/javascript; charset=utf-8',
    '/vendor/addon-fit.js': 'application/javascript; charset=utf-8',
    '/vendor/xterm.css': 'text/css; charset=utf-8',
    '/vendor/qrcode.js': 'application/javascript; charset=utf-8',
}


# what a view-only account may request and do; everything else is refused
VIEWER_GET = {'/api/state', '/api/stream', '/api/events', '/api/history', '/api/push/key'}
VIEWER_POST = {'/api/push/subscribe', '/api/push/unsubscribe', '/api/push/test'}


class Handler(BaseHTTPRequestHandler):
    server_version = 'pulsr'
    sys_version = ''

    def log_message(self, fmt, *args):
        pass

    def ip(self):
        peer = self.client_address[0].removeprefix('::ffff:')
        # only a proxy on this server or on the own network may say who the visitor is
        if self.headers.get('X-Forwarded-For') and peer.startswith(('127.', '10.', '192.168.', '::1', '172.')):
            return self.headers['X-Forwarded-For'].split(',')[-1].strip()
        return peer

    def cookie(self, value, age):
        secure = '; Secure' if self.headers.get('X-Forwarded-Proto', '').split(',')[0].strip() == 'https' else ''
        return {'Set-Cookie': f'pulsr={value}; Path=/; Max-Age={age}; HttpOnly{secure}; SameSite=Strict'}

    def send(self, code, body, ctype='application/json; charset=utf-8', headers=None):
        if not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body, separators=(',', ':')).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n > 5_000_000:
            raise ValueError(tr('too large'))
        return json.loads(self.rfile.read(n) or b'{}')

    def authed(self):
        return DASH.check_login(self.headers.get('Cookie'))

    def viewer(self):
        return DASH.viewer_of(self.authed())

    def stream(self):
        """Live: send the state as soon as something changes (Server-Sent Events), compressed if possible."""
        gz = 'gzip' in (self.headers.get('Accept-Encoding') or '')
        self.protocol_version = 'HTTP/1.1'
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream; charset=utf-8')
        self.send_header('Cache-Control', 'no-store, no-transform')
        self.send_header('X-Accel-Buffering', 'no')
        if gz:
            self.send_header('Content-Encoding', 'gzip')
        self.end_headers()
        self.close_connection = True
        z = zlib.compressobj(6, zlib.DEFLATED, 31) if gz else None

        def out(data):
            self.wfile.write(z.compress(data) + z.flush(zlib.Z_SYNC_FLUSH) if z else data)
            self.wfile.flush()
        last_v, last_send, beat, check = None, 0, time.time(), time.time()
        viewer = bool(self.viewer())
        try:
            out(b'retry: 3000\n\n')
            while True:
                v = DASH.version
                if v != last_v and time.time() - last_send >= 1:
                    ver, js = DASH.state_json(viewer)
                    out(b'data: ' + js + b'\n\n')
                    last_v, last_send, beat = ver, time.time(), time.time()
                elif time.time() - beat > 20:
                    out(b': ping\n\n')
                    beat = time.time()
                if time.time() - check > 60:  # still logged in?
                    check = time.time()
                    if not self.authed():
                        break
                time.sleep(0.5)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def who(self):
        return f'{sysm.device_label(self.headers.get("User-Agent"))} · {self.ip()}'

    def upgrade(self):
        """Turn this request into a WebSocket."""
        key = self.headers.get('Sec-WebSocket-Key')
        if not key or 'websocket' not in (self.headers.get('Upgrade') or '').lower():
            self.send(400, {'error': tr('WebSocket expected')})
            return None
        self.protocol_version = 'HTTP/1.1'
        self.send_response(101)
        self.send_header('Upgrade', 'websocket')
        self.send_header('Connection', 'Upgrade')
        self.send_header('Sec-WebSocket-Accept', con.accept_key(key))
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        self.connection.settimeout(con.IDLE)
        return con.WS(self.connection, self.rfile)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path in ('/', '/index.html'):
            return self.send(200, i18n.page(os.path.join(STATIC, 'index.html'), i18n.lang()), 'text/html; charset=utf-8',
                             {'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data: https:; "
                                  f"connect-src 'self' wss://{self.headers.get('Host', '')} ws://{self.headers.get('Host', '')}"})
        if u.path == '/manifest.webmanifest':
            return self.send(200, i18n.page(os.path.join(STATIC, 'manifest.webmanifest'), i18n.lang()), STATIC_FILES[u.path])
        if u.path.startswith('/u/'):
            return self.send(200, i18n.page(os.path.join(STATIC, 'link.html'), i18n.lang()), 'text/html; charset=utf-8',
                             {'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'",
                              'X-Robots-Tag': 'noindex'})
        if u.path == '/api/link':
            link = DASH.links.of(self.headers.get('X-Pulsr-Ticket'), self.headers.get('X-Pulsr-Link', ''))
            return self.send(200, {'ok': True, **DASH.links.state(link)}) if link else self.send(401, {'error': tr('Enter the password again')})
        if u.path == '/healthz':
            return self.send(200, {'ok': True})
        if u.path in STATIC_FILES:
            with open(os.path.join(STATIC, u.path.lstrip('/')), 'rb') as f:
                return self.send(200, f.read(), STATIC_FILES[u.path])
        if u.path == '/api/console/agent':
            # the agent reports for a console session
            if not TOKEN or not hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + TOKEN):
                return self.send(401, {'error': tr('Invalid key')})
            entry = DASH.agent_ws.pop(q.get('session', ''), None)
            if not entry:
                return self.send(404, {'error': tr('Unknown session')})
            ws = self.upgrade()
            if not ws:
                return
            ev, slot = entry
            slot['ws'], slot['done'] = ws, threading.Event()
            ev.set()
            slot['done'].wait()
            return
        if u.path == '/api/agent/check':
            # the installer checks whether address and key are right and whether the name is free
            if not TOKEN or not hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + TOKEN):
                return self.send(401, {'error': tr('Invalid key')})
            return self.send(200, {'ok': True, 'taken': q.get('name', '') in DASH.servers, 'commit': COMMIT, 'lang': i18n.lang()})
        if u.path == '/api/me':
            me = self.authed()
            return self.send(200, {'ok': bool(me), 'configured': bool(DASH.store.get('pw')), 'must_change': bool(me) and DASH.must_change()})
        if not self.authed():
            return self.send(401, {'error': tr('Please log in first')})
        if DASH.must_change():
            return self.send(403, {'error': tr('Choose your own password first'), 'must_change': True})
        viewer = self.viewer()
        if viewer and u.path not in VIEWER_GET:
            return self.send(403, {'error': tr('This account can only look')})
        if u.path == '/api/links':
            return self.send(200, {'ok': True, 'links': DASH.links.list(), 'base': f'https://{DOMAIN}' if DOMAIN else ''})
        if u.path == '/api/channels':
            return self.send(200, {'ok': True, 'channels': channels.public(DASH.notifier.channel_cfg())})
        if u.path == '/api/add-server':
            return self.send(200, {'ok': True, 'token': TOKEN, 'install_url': INSTALL_URL, 'lang': i18n.lang(), 'console': CONSOLE})
        if u.path == '/api/state':
            return self.send(200, DASH.view_only(DASH.state()) if viewer else DASH.state())
        if u.path == '/api/stream':
            return self.stream()
        if u.path == '/api/events':
            days = min(60, max(1, int(q.get('days', '7') or 7)))
            rows = DASH.store.x('SELECT ts, server, level, kind, title, detail FROM events WHERE ts >= ? ' + ("AND kind NOT IN ('login', 'security', 'console', 'action') " if viewer else '')
                                + 'ORDER BY ts DESC LIMIT 1000',
                                (int(time.time() - days * 86400),))
            return self.send(200, {'ok': True, 'events': [dict(zip(('ts', 'server', 'level', 'kind', 'title', 'detail'), r)) for r in rows]})
        if u.path == '/api/settings':
            url = DASH.heartbeat_url()
            return self.send(200, {'ok': True, 'quiet': DASH.quiet_cfg(), 'quiet_now': DASH.in_quiet(), 'weekly': DASH.notifier.weekly_on(),
                                   'heartbeat': {**DASH.hb, 'url': (url[:40] + '…') if len(url) > 40 else url, 'from_env': bool(url) and not DASH.store.get('heartbeat_url')}})
        if u.path == '/api/security':
            me = self.authed()
            rows = DASH.store.x('SELECT token, created, last_seen, ip, label, expires, viewer FROM sessions WHERE expires > ? ORDER BY last_seen DESC',
                                (int(time.time()),))
            return self.send(200, {'ok': True, 'twofa': bool(DASH.store.get('totp')), 'console_remember': DASH.console_remember(),
                                   'console_ready': bool(DASH.store.get('console_pw')), 'user': DASH.store.get('user'),
                                   'links': DASH.links.list(), 'link_base': f'https://{DOMAIN}' if DOMAIN else '',
                                   'viewers': [r[0] for r in DASH.store.x('SELECT user FROM viewers ORDER BY user')],
                                   'sessions': [{'id': r[0][:12], 'created': r[1], 'last_seen': r[2], 'ip': r[3], 'label': (r[4] or tr('Unknown device')) + (f' ({r[6]})' if r[6] else ''),
                                                 'current': r[0] == me} for r in rows]})
        if u.path == '/api/push/key':
            n = DASH.store.x('SELECT COUNT(*) FROM push_subs')[0][0]
            return self.send(200, {'ok': True, 'key': DASH.notifier.public_key, 'error': DASH.notifier.error, 'devices': n})
        if u.path == '/api/history':
            return self.send(200, DASH.history(q.get('server', NAME), q.get('range', '24h')))
        if u.path == '/api/console/ws':
            t = DASH.tickets.pop(q.get('ticket', ''), None)
            origin = self.headers.get('Origin', '')
            if not t or t['exp'] < time.time() or (origin and urlparse(origin).netloc != self.headers.get('Host')):
                return self.send(403, {'error': tr('Invalid or expired access')})
            ws = self.upgrade()
            if not ws:
                return
            server = t['server']
            log(f'console opened on {server} by {t["ip"]}')
            DASH.event(server, 'info', 'console', tr('Console opened'), self.who())
            if server == NAME:
                if not CONSOLE:
                    ws.send_json({'type': 'error', 'msg': tr('The console is off on this server')})
                    return ws.close()
                con.serve(ws, DOCKER_SOCK, log, f' on {server}')
            else:
                DASH.console_remote(server, ws)
            return
        if u.path == '/api/logs':
            r = DASH.command(q.get('server', NAME), {'kind': 'logs', 'container': q.get('id', ''), 'tail': min(1000, int(q.get('tail', 300)))})
            return self.send(200 if r.get('ok') else 502, r)
        if u.path == '/api/logsearch':
            qq = str(q.get('q', '')).strip()[:120]
            if not qq:
                return self.send(400, {'error': tr('Enter a search term')})
            since = max(60, min(14 * 86400, int(q.get('since', 86400) or 86400)))
            r = DASH.command(q.get('server', NAME), {'kind': 'logsearch', 'q': qq, 'since': since}, timeout=60)
            return self.send(200 if r.get('ok') else 502, r)
        self.send(404, {'error': tr('Not found')})

    def do_HEAD(self):
        # for checks such as curl -I and Uptime Kuma
        self.send_response(200 if urlparse(self.path).path in ('/', '/index.html') else 404)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.end_headers()

    def do_POST(self):
        try:
            self._post()
        finally:
            if DASH:
                DASH.bump()

    def sites(self, data):
        """Add a site to the list or remove it (config.json)."""
        cfg = load_config()
        url = str(data.get('url') or '').strip()
        if '://' not in url:
            url = 'https://' + url
        u = urlparse(url)
        if u.scheme not in ('http', 'https') or not u.hostname or len(url) > 300 or re.search(r'\s', url):
            return self.send(400, {'error': tr('This does not look like a valid address')})
        cur = [s if isinstance(s, dict) else {'url': s} for s in cfg.get('sites', [])]
        skip = [h for h in cfg.get('ignore_sites', []) if h != u.hostname]
        rest = [s for s in cur if s['url'] != url]
        if data.get('remove'):
            if len(rest) == len(cur) or any(u.hostname in p['domains'] for s in DASH.servers.values() for p in s.get('proxies') or []):
                skip.append(u.hostname)  # found automatically: remember that it does not belong in the list
            cfg['sites'] = rest
        else:
            cfg['sites'] = rest + [{'name': str(data.get('name') or '').strip()[:60] or u.hostname, 'url': url}]
        cfg['ignore_sites'] = skip
        save_config(cfg)
        DASH.sites_ev.set()
        return self.send(200, {'ok': True})

    def link(self, data):
        """Someone with an update link: enter the password, look for a new version, update."""
        ip, id, what = self.ip(), str(data.get('id', ''))[:80], data.get('do')
        if blocklist.contains(DASH.local.block.items, ip):
            return self.send(403, {'error': tr('This address is blocked')})
        if what == 'open':
            keys = ['link ' + ip, 'link ' + id]  # apart from the normal login, so nobody can lock you out with a link
            if any(DASH.too_many(k) for k in keys):
                return self.send(429, {'error': tr('Too many attempts. Wait ten minutes.')})
            try:
                ticket = DASH.links.open(id, data.get('password'))
            except ValueError as e:
                return self.send(410, {'error': str(e)})
            if not ticket:
                for k in keys:
                    DASH.fails.setdefault(k, []).append(time.time())
                time.sleep(1)
                return self.send(401, {'error': tr('The password is incorrect, or this link no longer works')})
            return self.send(200, {'ok': True, 'ticket': ticket})
        link = DASH.links.of(self.headers.get('X-Pulsr-Ticket'), id)
        if not link:
            return self.send(401, {'error': tr('Enter the password again')})
        if what == 'scan':
            DASH.links.scan(link)
            return self.send(200, {'ok': True})
        if what not in ('update', 'rollback'):
            return self.send(400, {'error': tr('Invalid request')})
        try:
            r = DASH.links.update(link, undo=what == 'rollback')
        except ValueError as e:
            return self.send(409, {'error': str(e)})
        server, project = link['server'], link['project']
        log(f"update link: {link['label']}: {what} {project} on {server} from {ip}: {'started' if r.get('ok') else r.get('error')}")
        if not r.get('ok'):
            return self.send(502, {'error': tr('This could not be started. The administrator can see why.')})
        DASH.event(server, 'info', 'action', tr('Started: {0}', tr('Update {0}', project) if what == 'update' else tr('Roll back {0} to the previous version', project)), tr('update link of {0}', link['label']) + ' · ' + self.who())
        title = tr('{0}: {1} is updating {2}', server, link['label'], project) if what == 'update' else tr('{0}: {1} puts back the previous version of {2}', server, link['label'], project)
        if not DASH.in_quiet():
            threading.Thread(target=DASH.notifier.send, args=({'title': title, 'body': tr('Through an update link.'),
                                                               'url': '/#server/' + quote(server), 'tag': f"job-{r.get('job')}"},), daemon=True).start()
        return self.send(200, {'ok': True})

    def _post(self):
        u = urlparse(self.path)
        try:
            data = self.body()
        except Exception:
            return self.send(400, {'error': tr('Invalid request')})
        if u.path == '/api/push':
            auth = self.headers.get('Authorization', '')
            if not TOKEN or not hmac.compare_digest(auth, 'Bearer ' + TOKEN):
                return self.send(401, {'error': tr('Invalid key')})
            data['remote_ip'] = self.ip()
            cmds = DASH.accept(data)
            return self.send(200, {'commands': cmds, 'probe': DASH.probe_request(data.get('name')), 'commit': COMMIT, 'lang': i18n.lang()})
        if self.headers.get('X-Pulsr') != '1':
            return self.send(403, {'error': tr('Invalid request')})
        if u.path == '/api/login':
            ip = self.ip()
            if blocklist.contains(DASH.local.block.items, ip):  # also when there is a proxy in between
                return self.send(403, {'error': tr('This address is blocked')})
            if DASH.too_many(ip):
                return self.send(429, {'error': tr('Too many attempts. Wait ten minutes.')})
            admin = DASH.login_ok(data.get('user'), data.get('password'))
            viewer = None if admin else DASH.viewer_ok(data.get('user'), data.get('password'))
            if not admin and not viewer:
                DASH.fails.setdefault(ip, []).append(time.time())
                time.sleep(1)
                return self.send(401, {'error': tr('Username or password is incorrect')})
            secret = DASH.store.get('totp')
            if admin and secret and not sysm.totp_ok(secret, data.get('code')):
                if data.get('code'):
                    DASH.fails.setdefault(ip, []).append(time.time())
                    time.sleep(1)
                    return self.send(401, {'error': tr('Code is incorrect'), 'need_code': True})
                return self.send(401, {'error': tr('Enter the code from your authenticator app'), 'need_code': True})
            tok = secrets.token_urlsafe(32)
            now = int(time.time())
            DASH.store.x('INSERT INTO sessions (token, expires, created, last_seen, ip, label, viewer) VALUES (?,?,?,?,?,?,?)',
                         (hashlib.sha256(tok.encode()).hexdigest(), now + 30 * 86400, now, now, ip, sysm.device_label(self.headers.get('User-Agent')), viewer))
            log(f'logged in from {ip} ({sysm.device_label(self.headers.get("User-Agent"))})')
            DASH.event('', 'info', 'login', tr('Logged in to the dashboard'), (f'{viewer} · ' if viewer else '') + f'{sysm.device_label(self.headers.get("User-Agent"))} · {ip}')
            return self.send(200, {'ok': True, 'must_change': DASH.must_change()}, headers=self.cookie(tok, 30 * 86400))
        if u.path == '/api/link':
            return self.link(data)
        if u.path == '/api/logout':
            me = self.authed()
            if me:
                DASH.store.x('DELETE FROM sessions WHERE token = ?', (me,))
            return self.send(200, {'ok': True}, headers=self.cookie('', 0))
        if not self.authed():
            return self.send(401, {'error': tr('Please log in first')})
        viewer = self.viewer()
        if viewer and u.path not in VIEWER_POST:
            return self.send(403, {'error': tr('This account can only look')})
        if u.path == '/api/account':
            ip = self.ip()
            if DASH.too_many(ip):
                return self.send(429, {'error': tr('Too many attempts. Wait ten minutes.')})
            if not DASH.login_ok(DASH.store.get('user'), data.get('current')):
                DASH.fails.setdefault(ip, []).append(time.time())
                time.sleep(1)
                return self.send(403, {'error': tr('Your current password is incorrect')})
            user, pw = str(data.get('user') or '').strip(), str(data.get('password') or '')
            if not sysm.USERNAME_RE.match(user):
                return self.send(400, {'error': tr('A username may only contain letters, digits, dots, hyphens and underscores (2-32 characters)')})
            if DASH.store.x('SELECT 1 FROM viewers WHERE user = ?', (user.lower(),)):
                return self.send(400, {'error': tr('User {0} already exists', user)})
            if pw and len(pw) < 10 or not pw and DASH.must_change():
                return self.send(400, {'error': tr('Choose a password of at least 10 characters')})
            DASH.set_login(user, pw or str(data['current']))
            DASH.store.x('DELETE FROM sessions WHERE token != ? AND viewer IS NULL', (self.authed(),))
            DASH.event('', 'warn', 'security', tr('Username or password of the dashboard changed'), self.who())
            return self.send(200, {'ok': True})
        if DASH.must_change():
            return self.send(403, {'error': tr('Choose your own password first'), 'must_change': True})
        if u.path == '/api/sites':
            return self.sites(data)
        if u.path == '/api/sites/scan':
            urls = [s['url'] for s in DASH.site_list()]
            url = data.get('url')
            if url and url not in urls:
                return self.send(400, {'error': tr('This does not look like a valid address')})
            DASH.scan_want = DASH.scan_want | ({url} if url else set(urls) & DASH.seen_sites)
            DASH.scan_ev.set()
            return self.send(200, {'ok': True})
        if u.path == '/api/server/remove':
            try:
                DASH.remove_server(str(data.get('server', '')))
            except ValueError as e:
                return self.send(400, {'error': str(e)})
            DASH.event('', 'info', 'action', tr('Server {0} removed from the dashboard', data['server']), self.who())
            return self.send(200, {'ok': True})
        if u.path == '/api/block':
            ip, on = str(data.get('ip', '')).strip(), bool(data.get('on'))
            # never block your own address or that of one of your servers
            own = [self.ip()] + [s['remote_ip'] for s in DASH.servers.values() if s.get('remote_ip')]
            try:
                if on:
                    ip = blocklist.parse(ip, own)
            except ValueError as e:
                return self.send(400, {'error': str(e)})
            names = [n for n, s in DASH.servers.items() if time.time() - s.get('received', 0) < 60 and 'blocked' in s] if data.get('server') == '*' else [str(data.get('server', NAME))]
            errors = []
            for n in names:
                r = DASH.command(n, {'kind': 'block', 'ip': ip, 'on': on, 'own': own}, timeout=60)
                if r.get('ok'):
                    DASH.event(n, 'info', 'security', tr('{0} blocked', ip) if on else tr('{0} no longer blocked', ip), self.who())
                else:
                    errors.append(f"{n}: {r.get('error')}")
            return self.send(502 if errors else 200, {'ok': not errors, 'error': '; '.join(errors)[:400]})
        if u.path == '/api/links':
            server, project = str(data.get('server', '')), str(data.get('project', ''))
            if data.get('remove'):
                old = DASH.links.remove(str(data['remove']))
                if old:
                    DASH.event(old[1], 'warn', 'security', tr('Update link of {0} for {1} withdrawn', old[0], old[2]), self.who())
                return self.send(200, {'ok': True})
            try:
                id, pw = DASH.links.add(server, project, data.get('label'), data.get('password'), data.get('days', 30))
            except ValueError as e:
                return self.send(400, {'error': str(e)})
            DASH.event(server, 'warn', 'security', tr('Update link for {0} created', project), f"{str(data.get('label')).strip()[:40]} · {self.who()}")
            return self.send(200, {'ok': True, 'id': id, 'password': pw})
        if u.path == '/api/config':
            try:
                backups, disks = clean_paths(data)
            except (ValueError, AttributeError, TypeError) as e:
                return self.send(400, {'error': str(e) if isinstance(e, ValueError) else tr('Invalid request')})
            r = DASH.command(str(data.get('server', NAME)), {'kind': 'set_config', 'backups': backups, 'disks': disks})
            return self.send(200 if r.get('ok') else 502, r)
        if u.path == '/api/viewers':
            user, pw = str(data.get('user') or '').strip().lower(), str(data.get('password') or '')
            if data.get('remove'):
                DASH.store.x('DELETE FROM viewers WHERE user = ?', (user,))
                DASH.store.x('DELETE FROM sessions WHERE viewer = ?', (user,))
                DASH.store.x('DELETE FROM push_subs WHERE viewer = ?', (user,))
                DASH.event('', 'warn', 'security', tr('View-only account {0} removed', user), self.who())
                return self.send(200, {'ok': True})
            if not sysm.USERNAME_RE.match(user):
                return self.send(400, {'error': tr('A username may only contain letters, digits, dots, hyphens and underscores (2-32 characters)')})
            if len(pw) < 10:
                return self.send(400, {'error': tr('Choose a password of at least 10 characters')})
            if user == (DASH.store.get('user') or '').lower() or DASH.store.x('SELECT 1 FROM viewers WHERE user = ?', (user,)):
                return self.send(400, {'error': tr('User {0} already exists', user)})
            DASH.store.x('INSERT INTO viewers VALUES (?,?,?)', (user, make_hash(pw), int(time.time())))
            DASH.event('', 'warn', 'security', tr('View-only account {0} added', user), self.who())
            return self.send(200, {'ok': True})
        if u.path == '/api/channels':
            kind, cfg = str(data.get('kind', '')), DASH.notifier.channel_cfg()
            if kind not in channels.FIELDS:
                return self.send(400, {'error': tr('Invalid request')})
            try:
                cfg[kind] = channels.clean(kind, data, cfg.get(kind) or {})
            except ValueError as e:
                return self.send(400, {'error': str(e)})
            DASH.store.put('channels', json.dumps(cfg))
            if cfg[kind]['on']:  # try right away, so you see whether it works
                n, err = DASH.notifier.send_channels({'title': tr('Test notification'), 'body': tr('Pulsr can reach you here.'), 'url': '/'}, kind)
                if not n:
                    return self.send(502, {'error': err})
            return self.send(200, {'ok': True})
        if u.path == '/api/action':
            r = DASH.command(str(data.get('server', NAME)), {'kind': 'action', 'container': str(data.get('id', '')), 'action': str(data.get('action', '')),
                                                             'project': str(data.get('project', ''))}, timeout=90)
            log(f"action {data.get('action')} on {data.get('server')}/{data.get('project') or data.get('id')} by {self.ip()}: {'ok' if r.get('ok') else r.get('error')}")
            what = {'restart': tr('restarted'), 'stop': tr('stopped'), 'start': tr('started|b'), 'restart_project': tr('restarted')}.get(str(data.get('action')), str(data.get('action')))
            target = data.get('project') or next((c['name'] for c in (DASH.servers.get(str(data.get('server'))) or {}).get('containers') or [] if c['id'] == data.get('id')), data.get('id'))
            DASH.event(str(data.get('server', '')), 'info' if r.get('ok') else 'bad', 'action', f'{target} {what}' + ('' if r.get('ok') else tr(' (failed)')), self.who())
            return self.send(200 if r.get('ok') else 502, r)
        if u.path == '/api/settings':
            if data.get('lang') in i18n.NAMES:
                DASH.store.put('lang', i18n.set_lang(data['lang']))
            if 'quiet' in data:
                qd = data.get('quiet') or {}
                ok_time = lambda v: bool(re.match(r'^\d\d:\d\d$', str(v or '')))
                if not ok_time(qd.get('from')) or not ok_time(qd.get('to')):
                    return self.send(400, {'error': tr('Invalid time')})
                DASH.store.put('quiet', json.dumps({'on': bool(qd.get('on')), 'from': qd['from'], 'to': qd['to'], 'tz': str(qd.get('tz') or TZ)[:60]}))
            if 'labels' in data:
                lab = data.get('labels') or {}
                if not isinstance(lab, dict):
                    return self.send(400, {'error': tr('Invalid names')})
                clean = {str(k)[:60]: str(v).strip()[:30] for k, v in lab.items() if str(v).strip() and str(v).strip() != str(k)}
                DASH.store.put('labels', json.dumps(clean) if clean else None)
            if 'appgroups' in data:
                g = data.get('appgroups') or {}
                txt = lambda v: str(v).strip()[:40]
                try:
                    clean = {'order': [txt(x) for x in (g.get('order') or [])][:60],
                             'map': {str(k)[:200]: txt(v) for k, v in list((g.get('map') or {}).items())[:800] if txt(v)},
                             'hidden': [str(x)[:200] for x in (g.get('hidden') or [])][:800]}
                except (AttributeError, TypeError):
                    return self.send(400, {'error': tr('Invalid layout')})
                DASH.store.put('appgroups', json.dumps(clean))
            if 'weekly' in data:
                DASH.store.put('weekly', None if data['weekly'] else 'off')
            if 'heartbeat_url' in data:
                hb = str(data.get('heartbeat_url') or '').strip()
                if hb and (not re.match(r'^https://[^\s/]+\.[^\s]+$', hb) or len(hb) > 300):
                    return self.send(400, {'error': tr('This does not look like a valid https address')})
                DASH.store.put('heartbeat_url', hb or None)
                DASH.hb = {'ok': None, 'ts': None, 'error': None}
                if hb:  # try right away, so you see whether it works
                    try:
                        with urllib.request.urlopen(urllib.request.Request(hb, headers={'User-Agent': 'pulsr/1.0'}), timeout=15) as r:
                            r.read(256)
                        DASH.hb = {'ok': True, 'ts': time.time(), 'error': None}
                    except Exception as e:
                        DASH.hb = {'ok': False, 'ts': time.time(), 'error': str(getattr(e, 'reason', e))[:160]}
                DASH.event('', 'info', 'action', tr('External monitoring set up') if hb else tr('External monitoring turned off'), self.who())
            if data.get('weekly_test'):
                (sent, err), lines = DASH.notifier.send_weekly()
                return self.send(200, {'ok': True, 'sent': sent, 'error': err, 'lines': lines})
            return self.send(200, {'ok': True, 'quiet_now': DASH.in_quiet(), 'heartbeat': DASH.hb})
        if u.path == '/api/job':
            server = str(data.get('server', NAME))
            kind = str(data.get('kind', ''))
            r = DASH.command(server, {'kind': 'job', 'job': kind, 'target': str(data.get('target', ''))}, timeout=30)
            log(f"task {kind} {data.get('target', '')} on {server} by {self.ip()}: {'started' if r.get('ok') else r.get('error')}")
            if kind not in ('scan', 'smart', 'packages') and r.get('ok'):
                label = {'deploy': tr('Update {0}', data.get('target')), 'rollback': tr('Roll back {0} to the previous version', data.get('target')), 'smart': tr('Disk check'), 'apt': tr('Install system updates'), 'reboot': tr('Restart server'), 'prune': tr('Clean up Docker')}.get(kind, kind)
                DASH.event(server, 'info', 'action', tr('Started: {0}', label), self.who())
            return self.send(200 if r.get('ok') else 502, r)
        if u.path == '/api/auto':
            key = f"{data.get('server', '')}|{data.get('project', '')}"
            if data.get('on'):
                DASH.store.x('INSERT OR REPLACE INTO auto_deploy VALUES (?,?)', (key, int(time.time())))
                DASH.auto.add(key)
            else:
                DASH.store.x('DELETE FROM auto_deploy WHERE key = ?', (key,))
                DASH.auto.discard(key)
            return self.send(200, {'ok': True})
        if u.path == '/api/2fa/setup':
            if DASH.store.get('totp'):
                return self.send(400, {'error': tr('Two-factor authentication is already on')})
            secret = sysm.totp_new()
            DASH.store.put('totp_pending', secret)
            label = quote(f'Pulsr:{NAME}')
            return self.send(200, {'ok': True, 'secret': secret, 'uri': f'otpauth://totp/{label}?secret={secret}&issuer=Pulsr&algorithm=SHA1&digits=6&period=30'})
        if u.path == '/api/2fa/enable':
            secret = DASH.store.get('totp_pending')
            if not secret or not sysm.totp_ok(secret, data.get('code')):
                return self.send(400, {'error': tr('Code is incorrect. Check that the time on your phone is right and try the latest code.')})
            DASH.store.put('totp', secret)
            DASH.store.put('totp_pending', None)
            log(f'two-factor authentication turned on by {self.ip()}')
            return self.send(200, {'ok': True})
        if u.path == '/api/2fa/disable':
            secret = DASH.store.get('totp')
            if secret and not sysm.totp_ok(secret, data.get('code')):
                return self.send(400, {'error': tr('Code is incorrect')})
            DASH.store.put('totp', None)
            log(f'two-factor authentication turned off by {self.ip()}')
            return self.send(200, {'ok': True})
        if u.path == '/api/sessions/revoke':
            me = self.authed()
            which = str(data.get('id', ''))
            if which == 'others':
                DASH.store.x('DELETE FROM sessions WHERE token != ?', (me,))
            elif len(which) == 12:
                DASH.store.x('DELETE FROM sessions WHERE substr(token, 1, 12) = ? AND token != ?', (which, me))
            return self.send(200, {'ok': True})
        if u.path == '/api/authelia':
            ip = self.ip()
            if not DASH.store.get('console_pw'):
                return self.send(403, {'error': tr('Set a console password first: run "pulsr console on" on the server of the dashboard')})
            if DASH.too_many(ip):
                return self.send(429, {'error': tr('Too many attempts. Wait ten minutes.')})
            if not DASH.console_pw_ok(data.get('console_password')):
                DASH.fails.setdefault(ip, []).append(time.time())
                time.sleep(1)
                return self.send(403, {'error': tr('Console password is incorrect')})
            server, user = str(data.get('server', '')), str(data.get('user', ''))
            new_name = str(data.get('new_name', '') or '').strip()
            r = DASH.command(server, {'kind': 'authelia_user', 'user': user, 'new_name': new_name, 'password': str(data.get('password', '') or '')}, timeout=120)
            what = ', '.join(x for x in [tr('name → {0}', new_name) if new_name and new_name != user else '', tr('new password') if data.get('password') else ''] if x)
            log(f"authelia user {user} on {server} by {ip}: {'ok' if r.get('ok') else r.get('error')}")
            DASH.event(server, 'info' if r.get('ok') else 'bad', 'security', (tr('Authelia user {0} changed', user) if r.get('ok') else tr('Changing Authelia user {0} failed', user)), (what + ' · ' if what else '') + self.who())
            return self.send(200 if r.get('ok') else 502, r)
        if u.path == '/api/console/open':
            ip = self.ip()
            if not DASH.store.get('console_pw'):
                return self.send(403, {'error': tr('Set a console password first: run "pulsr console on" on the server of the dashboard')})
            if DASH.too_many(ip):
                return self.send(429, {'error': tr('Too many attempts. Wait ten minutes.')})
            sess = self.authed()
            pw = str(data.get('password', '') or '')
            if not pw and DASH.console_granted(sess):
                pass  # this device entered the password recently
            elif not pw:
                return self.send(403, {'error': tr('Console password required'), 'need_password': True})
            elif not DASH.console_pw_ok(pw):
                DASH.fails.setdefault(ip, []).append(time.time())
                time.sleep(1)
                log(f'console: wrong password from {ip}')
                return self.send(403, {'error': tr('Console password is incorrect')})
            else:
                DASH.grant_console(sess)
            server = str(data.get('server', ''))
            snap = DASH.servers.get(server)
            if not snap or not snap.get('console'):
                return self.send(403, {'error': tr('The console is off on {0}. Run "pulsr console on" there.', server)})
            if time.time() - snap.get('received', 0) > 30:
                return self.send(503, {'error': tr('{0} is offline', server)})
            for k in [k for k, v in DASH.tickets.items() if v['exp'] < time.time()]:
                DASH.tickets.pop(k, None)
            ticket = secrets.token_urlsafe(24)
            DASH.tickets[ticket] = {'server': server, 'exp': time.time() + 30, 'ip': ip}
            return self.send(200, {'ok': True, 'ticket': ticket})
        if u.path == '/api/console/remember':
            ip = self.ip()
            if not DASH.store.get('console_pw'):
                return self.send(403, {'error': tr('Set a console password first: run "pulsr console on" on the server of the dashboard')})
            if DASH.too_many(ip):
                return self.send(429, {'error': tr('Too many attempts. Wait ten minutes.')})
            if not DASH.console_pw_ok(data.get('password')):
                DASH.fails.setdefault(ip, []).append(time.time())
                time.sleep(1)
                return self.send(403, {'error': tr('Console password is incorrect')})
            mode = str(data.get('mode', '0'))
            if mode not in DASH.CONSOLE_REMEMBER:
                return self.send(400, {'error': tr('Invalid choice')})
            DASH.store.put('console_remember', None if mode == '0' else mode)
            DASH.console_ok.clear()
            DASH.grant_console(self.authed())
            txt = {'0': tr('ask every time'), '1h': tr('remember for 1 hour'), '12h': tr('remember for 12 hours'), 'session': tr('remember while logged in')}[mode]
            DASH.event('', 'warn' if mode == 'session' else 'info', 'security', tr('Console password: {0}', txt), self.who())
            return self.send(200, {'ok': True, 'mode': mode})
        if u.path == '/api/push/subscribe':
            sub = data.get('subscription') or {}
            endpoint = str(sub.get('endpoint', ''))
            if not endpoint.startswith('https://') or not (sub.get('keys') or {}).get('p256dh'):
                return self.send(400, {'error': tr('Invalid subscription')})
            DASH.store.x('INSERT OR REPLACE INTO push_subs (endpoint, sub, created, label, viewer) VALUES (?,?,?,?,?)',
                         (endpoint, json.dumps(sub), int(time.time()), str(data.get('label', ''))[:100], viewer))
            log('device subscribed to notifications:', str(data.get('label', ''))[:100])
            return self.send(200, {'ok': True})
        if u.path == '/api/push/unsubscribe':
            DASH.store.x('DELETE FROM push_subs WHERE endpoint = ?', (str(data.get('endpoint', '')),))
            return self.send(200, {'ok': True})
        if u.path == '/api/push/test':
            n, err = DASH.notifier.send({'title': tr('Test notification'), 'body': tr('Pulsr notifications work on this device.'), 'url': '/', 'tag': 'test'},
                                        only=str(data.get('endpoint', '')) or ('-' if viewer else None))
            if not n:
                return self.send(502, {'error': err or tr('This device is not subscribed')})
            return self.send(200, {'ok': True})
        if u.path == '/api/mute':
            key = str(data.get('key', ''))[:200]
            if not key:
                return self.send(400, {'error': tr('Invalid request')})
            if data.get('on'):
                DASH.store.x('INSERT OR REPLACE INTO muted VALUES (?,?)', (key, int(time.time())))
            else:
                DASH.store.x('DELETE FROM muted WHERE key = ?', (key,))
            return self.send(200, {'ok': True})
        self.send(404, {'error': tr('Not found')})


def run_server():
    global DASH
    DASH = Dashboard()
    if not DASH.store.get('pw'):
        log('no login set yet: run "pulsr password" on the server')
    DASH.notifier = Notifier(DASH)
    con.cleanup(DOCKER_SOCK)
    for fn in (DASH.local_loop, DASH.sites_loop, DASH.cleanup_loop, DASH.notifier.loop, DASH.heartbeat_loop, DASH.probe_loop, DASH.scan_loop):
        threading.Thread(target=fn, daemon=True).start()
    servers = []
    for addr in LISTEN.split(','):  # for example also the Docker network, for a proxy in a container
        host, _, port = addr.strip().rpartition(':')
        try:
            httpd = ThreadingHTTPServer((host or '0.0.0.0', int(port)), Handler)
        except OSError as e:
            log(f'cannot listen on {addr}: {e}')
            continue
        httpd.daemon_threads = True
        servers.append(httpd)
        log(f'dashboard "{NAME}" listens on {addr}')
    if not servers:
        raise SystemExit(1)
    for httpd in servers[1:]:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
    servers[0].serve_forever()


def reset_2fa():
    st = Store(os.path.join(DATA_DIR, 'pulsr.sqlite'))
    st.put('totp', None)
    st.put('totp_pending', None)
    print('Two-factor authentication is off. Log in with only your password and turn it on again.')


if __name__ == '__main__':
    import sys
    a = sys.argv[1:]
    if a == ['reset-2fa']:
        reset_2fa()
    elif a:  # for the pulsr command; passwords come in through stdin, so they are not in the process list
        st = Store(os.path.join(DATA_DIR, 'pulsr.sqlite'))
        if a[0] == 'set-login' and len(a) == 2:
            set_login(st, a[1], sys.stdin.readline().rstrip('\n'))
            st.x('DELETE FROM sessions')
        elif a[0] == 'set-console-password':
            pw = sys.stdin.readline().rstrip('\n')
            st.put('console_pw', make_hash(pw) if pw else None)
        elif a[0] == 'set-lang' and len(a) == 2 and a[1] in i18n.NAMES:
            st.put('lang', a[1])
        elif a[0] == 'db-copy' and len(a) == 2:
            dst = sqlite3.connect(a[1])
            with dst:
                st.db.backup(dst)
            dst.close()
        elif a[0] == 'set-auto' and len(a) == 2:
            if a[1] == 'on':
                st.x('INSERT OR REPLACE INTO auto_deploy VALUES (?,?)', (f'{NAME}|pulsr', int(time.time())))
            else:
                st.x('DELETE FROM auto_deploy WHERE key = ?', (f'{NAME}|pulsr',))
        else:
            raise SystemExit('unknown command')
    else:
        run_agent() if MODE == 'agent' else run_server()
