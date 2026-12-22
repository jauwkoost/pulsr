"""Starts a real dashboard and talks to it like the browser and an agent do."""
import http.cookiejar
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app')
TOKEN = 'test-key-0123456789'


class Client:
    def __init__(self, base):
        self.base = base
        self.o = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def __call__(self, path, data=None, **headers):
        r = urllib.request.Request(self.base + path, None if data is None else json.dumps(data).encode(),
                                   {'Content-Type': 'application/json', 'X-Pulsr': '1', **{k.replace('_', '-'): v for k, v in headers.items()}})
        try:
            with self.o.open(r, timeout=30) as x:
                return x.status, json.loads(x.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        cls.base = f'http://127.0.0.1:{port}'
        cls.env = {**os.environ, 'PULSR_DATA': cls.dir.name, 'PULSR_NAME': 'main', 'PULSR_TOKEN': TOKEN, 'PULSR_LISTEN': f'127.0.0.1:{port}',
                   'PULSR_DOCKER_SOCK': '/nonexistent', 'PULSR_HOST_ROOT': '/nonexistent', 'PULSR_LANG': 'en'}
        cls.tool('set-login', 'admin', stdin='admin\n')
        cls.start()

    @classmethod
    def tool(cls, *a, stdin=''):
        subprocess.run([sys.executable, APP + '/pulsr.py', *a], input=stdin, text=True, env=cls.env, check=True)

    @classmethod
    def start(cls):
        cls.p = subprocess.Popen([sys.executable, APP + '/pulsr.py'], env=cls.env, stdout=subprocess.DEVNULL)
        for _ in range(100):
            try:
                if Client(cls.base)('/healthz')[0] == 200:
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError('did not start')

    @classmethod
    def stop(cls):
        cls.p.terminate()
        cls.p.wait()

    @classmethod
    def tearDownClass(cls):
        cls.stop()
        cls.dir.cleanup()

    def agent(self, name, **extra):
        return Client(self.base)('/api/push', {'name': name, 'host': {}, 'containers': [], 'jobs': [], **extra}, Authorization='Bearer ' + TOKEN)

    def test_everything(self):
        c = Client(self.base)
        self.assertEqual(c('/api/state')[0], 401)
        self.assertEqual(c('/api/login', {'user': 'admin', 'password': 'wrong'})[0], 401)
        self.assertTrue(c('/api/login', {'user': 'admin', 'password': 'admin'})[1]['must_change'])
        for p, d in (('/api/state', None), ('/api/add-server', None), ('/api/config', {}), ('/api/viewers', {}), ('/api/block', {})):
            self.assertEqual(c(p, d)[0], 403, p)
        self.assertEqual(c('/api/account', {'user': 'boss', 'current': 'admin', 'password': 'long-password'})[0], 200)
        self.assertEqual(c('/api/state')[0], 200)

        # agent
        self.assertEqual(Client(self.base)('/api/push', {'name': 'x'}, Authorization='Bearer nope')[0], 401)
        self.assertEqual(self.agent('second', containers=[{'name': 'a', 'id': '1', 'state': 'restarting', 'status': '', 'why': ['secret line']}])[0], 200)
        self.assertEqual([s['name'] for s in c('/api/state')[1]['servers']], ['main', 'second'])
        self.assertEqual(c('/api/server/remove', {'server': 'second'})[0], 400, 'still sending')

        # view-only account
        self.assertEqual(c('/api/viewers', {'user': 'boss', 'password': 'long-password'})[0], 400)
        self.assertEqual(c('/api/viewers', {'user': 'Guest', 'password': 'guest-password'})[0], 200)
        v = Client(self.base)
        self.assertEqual(v('/api/login', {'user': 'guest', 'password': 'guest-password'})[0], 200)
        st = v('/api/state')[1]
        self.assertTrue(st['viewer'])
        self.assertNotIn('secret line', json.dumps(st))
        self.assertFalse(any(s['actions'] or s['console'] for s in st['servers']))
        for p in ('/api/add-server', '/api/security', '/api/settings', '/api/channels', '/api/logs?server=main&id=1', '/api/logsearch?q=x', '/api/console/ws'):
            self.assertEqual(v(p)[0], 403, p)
        for p in ('/api/action', '/api/job', '/api/account', '/api/viewers', '/api/config', '/api/settings', '/api/block', '/api/mute', '/api/sites',
                  '/api/console/open', '/api/2fa/setup', '/api/channels', '/api/sessions/revoke', '/api/server/remove', '/api/auto', '/api/authelia'):
            self.assertEqual(v(p, {})[0], 403, p)
        self.assertEqual(c('/api/viewers', {'user': 'guest', 'remove': True})[0], 200)
        self.assertEqual(v('/api/state')[0], 401)

        # backups and disks
        self.assertEqual(c('/api/config', {'server': 'main', 'backups': [{'name': 'B', 'path': '/srv/*'}], 'disks': []})[0], 200)
        with open(self.dir.name + '/config.json') as f:
            self.assertEqual(json.load(f)['backups'][0]['path'], '/srv/*')
        self.assertEqual(c('/api/config', {'server': 'main', 'backups': [{'path': 'x'}]})[0], 400)

        # blocking refuses what would lock you out
        for ip in ('127.0.0.1', '10.0.0.1', 'nonsense'):
            self.assertEqual(c('/api/block', {'server': 'main', 'ip': ip, 'on': True})[0], 400, ip)

        # secrets stay on the server
        c('/api/channels', {'kind': 'telegram', 'on': False, 'token': '123:abcdefghijklmnopqrstuvwxyz', 'chat': '1'})
        self.assertNotIn('abcdefgh', json.dumps(c('/api/channels')[1]))

        # a copy of the database works, and servers are remembered after a restart
        self.tool('db-copy', self.dir.name + '/copy.sqlite')
        self.assertGreater(os.path.getsize(self.dir.name + '/copy.sqlite'), 10000)
        self.stop()
        import sqlite3
        db = sqlite3.connect(self.dir.name + '/pulsr.sqlite')
        db.execute("UPDATE servers SET ts = ts - 3600")
        db.commit()
        db.close()
        self.start()
        time.sleep(1)
        s = {x['name']: x for x in c('/api/state')[1]['servers']}
        self.assertGreater(s['second']['age'], 3000)
        self.assertEqual(c('/api/server/remove', {'server': 'main'})[0], 400)
        self.assertEqual(c('/api/server/remove', {'server': 'second'})[0], 200)
        self.assertNotIn('second', [x['name'] for x in c('/api/state')[1]['servers']])


if __name__ == '__main__':
    unittest.main()
