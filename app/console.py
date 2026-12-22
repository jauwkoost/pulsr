"""
Console: een root-shell op de server, in de browser.

Hoe het werkt
- Per sessie start er een kort levende hulpcontainer (zelfde image als het dashboard of de agent) met
  --privileged --pid=host. Die stapt met nsenter in de namen-ruimtes van de server zelf (PID 1),
  dus je zit echt op de server, als root, niet in een container.
- Browser <-> dashboard gaat via een WebSocket. Voor een andere server (de thuisserver) maakt de agent
  zelf een uitgaande WebSocket naar het dashboard; daar hoeft dus geen poort voor open.
- Als de verbinding wegvalt of 30 minuten niets binnenkomt, wordt de hulpcontainer gestopt (en verwijderd).
"""
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import struct
import threading
import time
from urllib.parse import quote, urlparse

from lang import tr

GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
LABEL = 'pulsr.console'
IDLE = 1800  # seconden zonder invoer voordat de sessie stopt


# ---------------------------------------------------------------- WebSocket (server en client)

def _mask(data, key):
    n = len(data)
    if not n:
        return data
    k = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(data, 'big') ^ int.from_bytes(k, 'big')).to_bytes(n, 'big')


def accept_key(key):
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()


class WS:
    TEXT, BINARY, CLOSE, PING, PONG = 1, 2, 8, 9, 10

    def __init__(self, sock, rfile=None, client=False):
        self.sock = sock
        self.rfile = rfile or sock.makefile('rb')
        self.client = client
        self.lock = threading.Lock()
        self.closed = False

    def _read(self, n):
        b = b''
        while len(b) < n:
            c = self.rfile.read(n - len(b))
            if not c:
                raise ConnectionError(tr('connection closed'))
            b += c
        return b

    def recv(self):
        """Geeft (opcode, data). Pings worden beantwoord, fragmenten samengevoegd."""
        buf, first = b'', None
        while True:
            h = self._read(2)
            fin, op, masked, ln = h[0] & 0x80, h[0] & 0x0F, h[1] & 0x80, h[1] & 0x7F
            if ln == 126:
                ln = struct.unpack('>H', self._read(2))[0]
            elif ln == 127:
                ln = struct.unpack('>Q', self._read(8))[0]
            if ln > 8_000_000:
                raise ConnectionError(tr('message too large'))
            key = self._read(4) if masked else None
            data = self._read(ln)
            if key:
                data = _mask(data, key)
            if op == self.PING:
                self.send(self.PONG, data)
                continue
            if op == self.PONG:
                continue
            if op == self.CLOSE:
                self.close()
                return self.CLOSE, data
            if op == 0:
                buf += data
            else:
                first, buf = op, data
            if fin:
                return first, buf

    def send(self, op, data):
        if isinstance(data, str):
            data = data.encode()
        ln = len(data)
        mb = 0x80 if self.client else 0
        hdr = bytes([0x80 | op])
        if ln < 126:
            hdr += bytes([mb | ln])
        elif ln < 65536:
            hdr += bytes([mb | 126]) + struct.pack('>H', ln)
        else:
            hdr += bytes([mb | 127]) + struct.pack('>Q', ln)
        if self.client:
            key = os.urandom(4)
            hdr += key
            data = _mask(data, key)
        with self.lock:
            self.sock.sendall(hdr + data)

    def send_json(self, obj):
        self.send(self.TEXT, json.dumps(obj))

    def close(self):
        if self.closed:
            return
        try:
            self.send(self.CLOSE, b'')
        except Exception:
            pass
        self.closed = True
        for fn in (lambda: self.sock.shutdown(socket.SHUT_RDWR), self.sock.close):
            try:
                fn()
            except Exception:
                pass


def ws_connect(url, headers):
    """WebSocket-client voor de agent (wss:// via de gewone https-poort)."""
    u = urlparse(url)
    port = u.port or (443 if u.scheme == 'https' else 80)
    raw = socket.create_connection((u.hostname, port), timeout=15)
    sock = ssl.create_default_context().wrap_socket(raw, server_hostname=u.hostname) if u.scheme == 'https' else raw
    key = base64.b64encode(os.urandom(16)).decode()
    path = u.path + ('?' + u.query if u.query else '')
    req = (f'GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
           f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n'
           + ''.join(f'{k}: {v}\r\n' for k, v in headers.items()) + '\r\n')
    sock.sendall(req.encode())
    f = sock.makefile('rb')
    status = f.readline()
    if b' 101 ' not in status:
        raise ConnectionError(status.decode('utf-8', 'replace').strip() or tr('no answer'))
    while f.readline() not in (b'\r\n', b'\n', b''):
        pass
    sock.settimeout(IDLE)
    return WS(sock, f, client=True)


# ---------------------------------------------------------------- Docker

# Alles wat in de console of een taak start, komt in een eigen systemd-scope op de server.
# Zo blijft iets wat je start (bijvoorbeeld een mount met ntfs-3g of een achtergrondproces)
# gewoon draaien als de hulpcontainer weer verdwijnt, net als bij SSH.
WRAP = ('S=$1; shift; '
        'if command -v systemd-run >/dev/null 2>&1 && systemd-run --scope --quiet --collect true >/dev/null 2>&1; then '
        'exec systemd-run --scope --quiet --collect /bin/sh -c "$S" sh "$@"; fi; '
        'exec /bin/sh -c "$S" sh "$@"')
NSENTER = ['nsenter', '-t', '1', '-m', '-u', '-i', '-n', '-p', '-S', '0', '-G', '0', '--', '/bin/sh', '-c', WRAP, 'wrap']


class _Unix(http.client.HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__('localhost', timeout=timeout)
        self.unix_path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.unix_path)
        self.sock = s


def docker(sock_path, method, path, body=None, timeout=30):
    c = _Unix(sock_path, timeout)
    try:
        data = json.dumps(body).encode() if body is not None else None
        c.request(method, path, body=data, headers={'Host': 'docker', 'Content-Type': 'application/json'})
        r = c.getresponse()
        raw = r.read()
        if r.status >= 400:
            try:
                msg = json.loads(raw).get('message')
            except Exception:
                msg = raw[:200].decode('utf-8', 'replace')
            raise RuntimeError(msg or tr('Docker returned error {0}', r.status))
        return json.loads(raw) if raw else None
    finally:
        c.close()


def own_image(sock_path):
    """Het image van de container waarin we zelf draaien (daarin zit nsenter)."""
    refs = []
    try:
        with open('/proc/self/mountinfo') as f:
            m = re.search(r'/containers/([0-9a-f]{64})/', f.read())
            if m:
                refs.append(m.group(1))
    except OSError:
        pass
    refs += [os.environ.get('HOSTNAME'), 'pulsr', 'pulsr-agent']
    for ref in refs:
        if not ref:
            continue
        try:
            return docker(sock_path, 'GET', f'/containers/{ref}/json')['Image']
        except Exception:
            continue
    raise RuntimeError(tr('Cannot find our own image'))


def cleanup(sock_path):
    """Overgebleven hulpcontainers opruimen (bijvoorbeeld na een herstart)."""
    try:
        flt = quote(json.dumps({'label': [LABEL]}))
        for c in docker(sock_path, 'GET', '/containers/json?all=1&filters=' + flt) or []:
            # een hulpcontainer die nog bezig is (bijvoorbeeld met het bijwerken van deze agent) laten we met rust
            if c.get('State') == 'running' and time.time() - (c.get('Created') or 0) < 3600:
                continue
            try:
                docker(sock_path, 'DELETE', f"/containers/{c['Id']}?force=1")
            except Exception:
                pass
    except Exception:
        pass


def attach(sock_path, cid, stdin):
    """Koppel aan de uitvoer (en eventueel invoer) van een container. Geeft (socket, al ontvangen bytes)."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.sendall((f'POST /containers/{cid}/attach?stream=1&stdin={1 if stdin else 0}&stdout=1&stderr=1 HTTP/1.1\r\n'
               'Host: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n').encode())
    buf = b''
    while b'\r\n\r\n' not in buf:
        c = s.recv(4096)
        if not c:
            raise RuntimeError(tr('Docker closed the connection'))
        buf += c
    head, rest = buf.split(b'\r\n\r\n', 1)
    first = head.split(b'\r\n', 1)[0]
    if b' 101 ' not in first and b' 200 ' not in first:
        s.close()
        raise RuntimeError(first.decode('utf-8', 'replace'))
    return s, rest


HOST_ENV = ['HOME=/root', 'LANG=C.UTF-8', 'LC_ALL=C.UTF-8', 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            'DEBIAN_FRONTEND=noninteractive', 'GIT_TERMINAL_PROMPT=0', 'NO_COLOR=1', 'COMPOSE_PROGRESS=plain',
            'BUILDKIT_PROGRESS=plain', 'COMPOSE_ANSI=never',
            'GIT_SSH_COMMAND=ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15']


def run_host(sock_path, script, args=(), on_output=None, timeout=3600, host=True):
    """Voer een shell-script uit op de server zelf (als root, via een hulpcontainer).
    Geeft (exitcode, uitvoer). on_output krijgt de uitvoer in stukjes, terwijl het loopt."""
    image = own_image(sock_path)
    # host=False: in de (bevoorrechte) hulpcontainer zelf, met de eigen gereedschappen (zoals smartctl)
    cmd = NSENTER + [script, *args] if host else ['sh', '-c', script, 'sh', *args]
    body = {
        'Image': image, 'Cmd': cmd, 'Tty': True, 'AttachStdout': True, 'AttachStderr': True, 'Env': HOST_ENV,
        'Labels': {LABEL: '1'}, 'HostConfig': {'Privileged': True, 'PidMode': 'host', 'NetworkMode': 'host'},
    }
    cid = docker(sock_path, 'POST', f'/containers/create?name=pulsr-run-{secrets.token_hex(4)}', body)['Id']
    chunks = []
    try:
        s, first = attach(sock_path, cid, stdin=False)
        docker(sock_path, 'POST', f'/containers/{cid}/start')
        s.settimeout(timeout)
        data = first
        try:
          try:
            while True:
                if data:
                    text = data.decode('utf-8', 'replace')
                    chunks.append(text)
                    if on_output:
                        on_output(text)
                data = s.recv(65536)
                if not data:
                    break
          except socket.timeout:
            last = [l for l in ''.join(chunks).replace('\r', '').splitlines() if l.strip()][-1:]
            raise RuntimeError(tr('took too long') + (tr(' (last output: {0})', last[0][:120]) if last else ''))
        finally:
            s.close()
        code = (docker(sock_path, 'POST', f'/containers/{cid}/wait', timeout=60) or {}).get('StatusCode', -1)
    finally:
        try:
            docker(sock_path, 'DELETE', f'/containers/{cid}?force=1', timeout=30)
        except Exception:
            pass
    return code, ''.join(chunks).replace('\r\n', '\n')


class Shell:
    """Een root-shell op de server via een hulpcontainer, met een echte terminal (tty)."""

    def __init__(self, sock_path):
        self.sock_path = sock_path
        self.id = None
        self.s = None
        self.pending = b''

    def start(self, cols=100, rows=30):
        image = own_image(self.sock_path)
        cmd = NSENTER + ['cd /root 2>/dev/null || cd /; if command -v bash >/dev/null; then exec bash -l; else exec sh -l; fi']
        body = {
            'Image': image, 'Cmd': cmd, 'Tty': True, 'OpenStdin': True, 'StdinOnce': True,
            'AttachStdin': True, 'AttachStdout': True, 'AttachStderr': True,
            'Env': ['TERM=xterm-256color', 'HOME=/root', 'LANG=C.UTF-8', 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'],
            'Labels': {LABEL: '1'},
            'HostConfig': {'Privileged': True, 'PidMode': 'host', 'NetworkMode': 'host', 'AutoRemove': True},
        }
        name = 'pulsr-console-' + secrets.token_hex(4)
        self.id = docker(self.sock_path, 'POST', f'/containers/create?name={name}', body)['Id']
        # aan de container koppelen voordat hij start, zodat er geen uitvoer verloren gaat
        self.s, self.pending = attach(self.sock_path, self.id, stdin=True)
        docker(self.sock_path, 'POST', f'/containers/{self.id}/start')
        self.resize(cols, rows)

    def read(self):
        if self.pending:
            d, self.pending = self.pending, b''
            return d
        return self.s.recv(65536)

    def write(self, data):
        self.s.sendall(data)

    def resize(self, cols, rows):
        try:
            docker(self.sock_path, 'POST', f'/containers/{self.id}/resize?h={int(rows)}&w={int(cols)}', timeout=5)
        except Exception:
            pass

    def kill(self):
        if self.s:
            try:
                self.s.close()
            except Exception:
                pass
        if self.id:
            try:
                docker(self.sock_path, 'DELETE', f'/containers/{self.id}?force=1', timeout=15)
            except Exception:
                pass
            self.id = None


def serve(ws, sock_path, log=None, label=''):
    """Koppel een WebSocket aan een nieuwe shell, tot een van beide stopt."""
    shell = Shell(sock_path)
    started = time.time()
    try:
        shell.start()
    except Exception as e:
        try:
            ws.send_json({'type': 'error', 'msg': tr('Starting the console failed: {0}', e)})
        except Exception:
            pass
        ws.close()
        shell.kill()
        return
    ws.send_json({'type': 'ready'})

    def out():
        try:
            while True:
                d = shell.read()
                if not d:
                    break
                ws.send(WS.BINARY, d)
        except Exception:
            pass
        try:
            ws.send_json({'type': 'exit'})
        except Exception:
            pass
        ws.close()

    threading.Thread(target=out, daemon=True).start()
    try:
        while True:
            op, data = ws.recv()
            if op == WS.CLOSE:
                break
            if op == WS.BINARY:
                shell.write(data)
            elif op == WS.TEXT:
                try:
                    m = json.loads(data)
                except Exception:
                    continue
                if m.get('type') == 'resize':
                    shell.resize(m.get('cols', 80), m.get('rows', 24))
                elif m.get('type') == 'input':
                    shell.write(str(m.get('data', '')).encode())
    except Exception:
        pass
    finally:
        shell.kill()
        ws.close()
        if log:
            log(f'console closed{label} after {int(time.time() - started)} s')


def relay(a, b):
    """Twee WebSockets aan elkaar knopen (browser <-> agent)."""
    def pipe(src, dst):
        try:
            while True:
                op, data = src.recv()
                if op == WS.CLOSE:
                    break
                dst.send(op, data)
        except Exception:
            pass
        src.close()
        dst.close()
    t = threading.Thread(target=pipe, args=(b, a), daemon=True)
    t.start()
    pipe(a, b)
    t.join(5)
