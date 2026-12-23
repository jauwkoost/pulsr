import ast
import base64
import http.server
import json
import os
import re
import sys
import tempfile
import threading
import unittest

APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app')
sys.path.insert(0, APP)
os.environ.setdefault('PULSR_DATA', tempfile.mkdtemp())
import blocklist  # noqa: E402
import channels  # noqa: E402
import discover  # noqa: E402
import lang  # noqa: E402
import pulsr  # noqa: E402
import registry  # noqa: E402
import system  # noqa: E402


def serve(handler):
    s = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f'127.0.0.1:{s.server_port}'


class Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, body, code=200, headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(json.dumps(body).encode())


class Languages(unittest.TestCase):
    def keys(self):
        keys = set()
        for f in os.listdir(APP):
            if f.endswith('.py'):
                with open(os.path.join(APP, f)) as fh:
                    for n in ast.walk(ast.parse(fh.read())):
                        if isinstance(n, ast.Call) and getattr(n.func, 'id', '') == 'tr' and isinstance(n.args[0], ast.Constant):
                            keys.add(n.args[0].value)

        class Spy(dict):
            def get(self, k, d=None):
                keys.add(k)
        for f in ('index.html', 'link.html', 'manifest.webmanifest'):
            with open(os.path.join(APP, 'static', f)) as fh:
                src, i = fh.read(), 0
                while (j := src.find('«', i)) >= 0:
                    _, i = lang._parse(src, j + 1, Spy())
        return keys

    def test_complete(self):
        keys = self.keys()
        for code in lang.NAMES:
            if code == 'en':
                continue
            t = lang.table(code)
            self.assertEqual(keys - set(t), set(), 'missing in ' + code)
            self.assertEqual(set(t) - keys, set(), 'no longer used in ' + code)
            for k, v in t.items():
                self.assertEqual(sorted(re.findall(r'\{\d+\}', k)), sorted(re.findall(r'\{\d+\}', v)), k)

    def test_page(self):
        for code in lang.NAMES:
            for f in ('index.html', 'link.html'):
                p = lang.page(os.path.join(APP, 'static', f), code).decode()
                self.assertNotIn('«', p)
                self.assertIn(f'<html lang="{code}">', p)


class Finding(unittest.TestCase):
    def test_nginx(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(d + '/etc/nginx/sites-available')
            os.makedirs(d + '/etc/nginx/sites-enabled')
            with open(d + '/etc/nginx/sites-available/a', 'w') as f:
                f.write('server { listen 80; server_name a.test.nl; return 301 https://$host; }\n'
                        'server { listen 443 ssl; server_name a.test.nl; location / { proxy_pass http://127.0.0.1:3000; } }')
            os.symlink('/etc/nginx/sites-available/a', d + '/etc/nginx/sites-enabled/a')
            self.assertEqual(discover.nginx(d), [(['a.test.nl'], '127.0.0.1', 3000, True)])

    def test_traefik(self):
        r = discover.routes({'traefik.http.routers.x.rule': 'Host(`b.test.nl`)', 'traefik.http.routers.x.entrypoints': 'websecure'})
        self.assertEqual(discover.traefik([{'name': 'c', 'routes': r}]), [(['b.test.nl'], 'c', 0, True)])

    def test_news_stops_at_our_version(self):
        with open(os.path.join(APP, 'VERSION')) as f:
            ours = f.read().strip()
        text = f'# Changelog\n\nintro\n\n## 99.0.0\n- new\n\n## {ours}\n- old\n'
        self.assertEqual(system.news(base64.b64encode(text.encode())), ['## 99.0.0', '- new'])


class Reasons(unittest.TestCase):
    def test_lines(self):
        raw = ['2026-12-22T12:00:00.1Z \x1b[31mFatal: db is old\x1b[0m', '2026-12-22T12:00:01.1Z password=hunter2 x', '2026-12-22T12:00:02.1Z bye',
               '2026-12-22T12:00:03.1Z postgres://u:geheim@db/x']
        out = pulsr.reason_lines(raw)
        self.assertEqual(out[0], 'Fatal: db is old')
        self.assertNotIn('hunter2', ' '.join(out))
        self.assertNotIn('geheim', ' '.join(out))
        self.assertEqual(pulsr.reason_short(out), 'Fatal: db is old')

    def test_paths(self):
        b, d = pulsr.clean_paths({'backups': [{'path': '/srv/x/*', 'max_age_hours': 'nonsense'}], 'disks': ['/mnt/a']})
        self.assertEqual((b[0]['name'], b[0]['max_age_hours'], d), ('/srv/x/*', 30, ['/mnt/a']))
        for bad in ('srv', '/srv/../etc', ''):
            with self.assertRaises(ValueError):
                pulsr.clean_paths({'disks': [bad]})


class Blocking(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(blocklist.parse(' 198.51.99.7 '), '198.51.99.7')
        self.assertEqual(blocklist.parse('8.8.8.9/24'), '8.8.8.0/24')
        self.assertEqual(blocklist.parse('2a00:1450::1'), '2a00:1450::1')
        for bad in ('x', '', '8.8.8.8; reboot', '10.0.0.1', '127.0.0.1', '192.168.1.0/24', '100.100.1.1', '0.0.0.0/0', '8.0.0.0/8', '::1'):
            with self.assertRaises(ValueError, msg=bad):
                blocklist.parse(bad)

    def test_not_yourself(self):
        with self.assertRaises(ValueError):
            blocklist.parse('8.8.8.0/24', ['8.8.8.8'])
        with self.assertRaises(ValueError):
            blocklist.parse('8.8.8.8', ['::ffff:8.8.8.8'])
        self.assertEqual(blocklist.parse('8.8.8.8', ['8.8.4.4', 'unknown']), '8.8.8.8')

    def test_contains(self):
        items = [{'ip': '8.8.8.0/24'}, {'ip': '1.1.1.1'}]
        self.assertTrue(blocklist.contains(items, '8.8.8.1') and blocklist.contains(items, '::ffff:1.1.1.1'))
        self.assertFalse(blocklist.contains(items, '9.9.9.9') or blocklist.contains(items, 'x'))


class Registry(unittest.TestCase):
    def test_versions(self):
        self.assertTrue(registry.is_jump('2.13.0', 'v3.0.1'))
        for a, b in (('2.1', '2.9'), ('2025.1', '2026.1'), ('latest', '3.0'), ('3.0', '2.0'), (None, '1.0')):
            self.assertFalse(registry.is_jump(a, b), (a, b))

    def test_split(self):
        self.assertEqual(registry.split('nginx'), ('registry-1.docker.io', 'library/nginx', 'latest'))
        self.assertEqual(registry.split('ghcr.io/a/b:2'), ('ghcr.io', 'a/b', '2'))
        self.assertEqual(registry.split('localhost:5000/a'), ('localhost:5000', 'a', 'latest'))
        self.assertIsNone(registry.split('a@sha256:1'))

    def test_latest(self):
        seen = []

        class Store(Quiet):
            def do_GET(self):
                seen.append(self.headers.get('Authorization'))
                self.reply({'config': {'Labels': {'org.opencontainers.image.version': '3.0.1'}}})
        _, store = serve(Store)

        class Reg(Quiet):
            def do_GET(self):
                me = f'127.0.0.1:{self.server.server_port}'
                if self.path.startswith('/token'):
                    return self.reply({'token': 'T'})
                if self.headers.get('Authorization') != 'Bearer T':
                    return self.reply({}, 401, [('WWW-Authenticate', f'Bearer realm="http://{me}/token",service="s",scope="repository:a/b:pull"')])
                if 'manifests/latest' in self.path:
                    return self.reply({'manifests': [{'digest': 'sha256:m', 'platform': {'os': 'linux', 'architecture': registry.ARCH}}]}, headers=[('Docker-Content-Digest', 'sha256:new')])
                if 'manifests/' in self.path:
                    return self.reply({'config': {'digest': 'sha256:c'}})
                self.reply({}, 307, [('Location', f'http://{store}/blob')])
            do_HEAD = do_GET
        _, reg = serve(Reg)
        self.assertEqual(registry.latest(reg + '/a/b', 'x@sha256:old', 'http'), {'digest': 'sha256:new', 'version': '3.0.1'})
        self.assertEqual(seen, [None], 'the login of the registry must not go to the storage server')
        self.assertIsNone(registry.latest(reg + '/a/b', 'x@sha256:new', 'http'))


class PushContact(unittest.TestCase):
    def test_valid_for_push_services(self):
        from py_vapid import _check_sub
        for v in (None, '', 'https://github.com/jauwkoost/pulsr', 'dashboard.example.nl', 'me@example.nl',
                  'mailto:me@example.nl', 'https://dashboard.example.nl/', 'nonsense'):
            self.assertTrue(_check_sub(pulsr.push_contact(v)), v)
        self.assertEqual(pulsr.push_contact('https://github.com/jauwkoost/pulsr'), 'https://github.com')
        self.assertEqual(pulsr.push_contact('me@example.nl'), 'mailto:me@example.nl')


class Channels(unittest.TestCase):
    def test_send(self):
        got = []

        class H(Quiet):
            def do_POST(self):
                got.append((self.path, json.loads(self.rfile.read(int(self.headers['Content-Length']))), self.headers.get('Authorization')))
                self.reply({'description': 'chat not found'}, 400 if got[-1][1].get('chat_id') == '0' else 200)
        _, addr = serve(H)
        channels.TELEGRAM = 'http://' + addr
        channels.send('telegram', {'token': '1:a', 'chat': '5'}, 'T', 'B', 'https://x')
        self.assertEqual(got[-1][1]['text'], 'T\nB\nhttps://x')
        with self.assertRaisesRegex(RuntimeError, 'chat not found'):
            channels.send('telegram', {'token': '1:a', 'chat': '0'}, 'T', 'B')
        channels.send('ntfy', {'url': f'http://{addr}/topic', 'token': 'k'}, 'Titel é', 'B')
        self.assertEqual((got[-1][0], got[-1][1]['topic'], got[-1][2]), ('/', 'topic', 'Bearer k'))

    def test_secrets(self):
        old = {'on': True, 'url': 'https://ntfy.sh/a', 'token': 'geheim'}
        self.assertEqual(channels.public({'ntfy': old})['ntfy']['token'], True)
        self.assertEqual(channels.clean('ntfy', {'on': True, 'url': 'https://ntfy.sh/b'}, old)['token'], 'geheim')
        self.assertEqual(channels.clean('ntfy', {'on': True, 'url': 'https://evil.example/b'}, old)['token'], '')
        with self.assertRaises(ValueError):
            channels.clean('email', {'on': True, 'host': 'h', 'from': 'a@b.nl', 'to': 'niks'}, {})


if __name__ == '__main__':
    unittest.main()
