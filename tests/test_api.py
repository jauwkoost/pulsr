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
        for p in ('/api/add-server', '/api/security', '/api/settings', '/api/channels', '/api/logs?server=main&id=1', '/api/logsearch?q=x', '/api/console/ws', '/api/links'):
            self.assertEqual(v(p)[0], 403, p)
        for p in ('/api/action', '/api/job', '/api/account', '/api/viewers', '/api/config', '/api/settings', '/api/block', '/api/mute', '/api/sites', '/api/sites/scan',
                  '/api/console/open', '/api/2fa/setup', '/api/channels', '/api/sessions/revoke', '/api/server/remove', '/api/auto', '/api/authelia', '/api/links'):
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

    def test_update_link(self):
        c = Client(self.base)  # runs after test_everything, which chose this login
        self.assertEqual(c('/api/login', {'user': 'boss', 'password': 'long-password'})[0], 200)
        app = {'project': 'shop', 'dir': '/srv/shop', 'files': [], 'containers': 1, 'running': 1, 'git': {'git': True, 'behind': 0, 'l_hash': 'aaa', 'r_hash': 'aaa', 'r_subj': ''}}
        other = {**app, 'project': 'other', 'dir': '/srv/other'}

        def push(jobs=(), results=(), scanned=1, **git):
            return self.agent('box', actions=True, jobs=list(jobs), results=list(results), system={'scanned': scanned},
                              apps=[{**app, 'git': {**app['git'], **git}}, other, {**app, 'project': 'pulsr'}])[1]['commands']
        push()
        for bad in ({'project': 'nope'}, {'project': 'pulsr'}, {'label': ' '}, {'password': 'short'}, {'days': 5}, {'days': True}):
            self.assertEqual(c('/api/links', {'server': 'box', 'project': 'shop', 'label': 'Eve', 'days': 7, **bad})[0], 400, bad)
        _, made = c('/api/links', {'server': 'box', 'project': 'shop', 'label': 'Eve', 'days': 7})
        self.assertRegex(made['password'], r'^\w{4}-\w{4}-\w{4}$')
        self.assertNotIn(made['password'], json.dumps(c('/api/links')[1]))

        g, id = Client(self.base), made['id']
        self.assertEqual(g('/api/link', {'id': id, 'do': 'open', 'password': 'wrong-password'})[0], 401)
        self.assertEqual(g('/api/link', {'id': 'unknown', 'do': 'open', 'password': made['password']})[0], 401)
        self.assertEqual(g('/api/link', {'id': id, 'do': 'update'})[0], 401)
        t = {'X_Pulsr_Ticket': g('/api/link', {'id': id, 'do': 'open', 'password': made['password']})[1]['ticket'], 'X_Pulsr_Link': id}
        for p in ('/api/state', '/api/links', '/api/events', '/api/logs?server=box&id=1'):
            self.assertEqual(g(p, **t)[0], 401, p)
        self.assertEqual(g('/api/job', {'server': 'box', 'kind': 'deploy', 'target': 'other'}, **t)[0], 401)

        st = g('/api/link', **t)[1]
        self.assertEqual((st['name'], st['ready'], st['new']), ('shop', False, False))
        self.assertNotIn('box', json.dumps(st))
        self.assertEqual(g('/api/link', {'id': id, 'do': 'update'}, **t)[0], 409, 'nothing new')
        push(behind=2, r_hash='bbb', r_subj='New cart', rollback={})
        st = g('/api/link', **t)[1]
        self.assertEqual((st['ready'], st['changes'], st['subject']), (True, 2, 'New cart'))

        # the agent gets exactly one command, for this app only, whatever else is in the request
        import threading
        out = []
        th = threading.Thread(target=lambda: out.append(g('/api/link', {'id': id, 'do': 'update', 'server': 'main', 'project': 'other', 'target': 'other', 'kind': 'reboot'}, **t)))
        th.start()
        time.sleep(0.5)
        self.assertEqual(g('/api/link', {'id': id, 'do': 'update'}, **t)[0], 409, 'twice')
        cmds = push(behind=2, r_hash='bbb')
        self.assertEqual([(x['kind'], x['job'], x['target']) for x in cmds], [('job', 'deploy', 'shop')])
        push(results=[{'id': cmds[0]['id'], 'ok': True, 'job': 'j1'}], behind=2, r_hash='bbb')
        th.join()
        self.assertEqual(out[0][0], 200)
        self.assertTrue(g('/api/link', **t)[1]['running'], 'started, but not in the measurements yet')
        job = {'id': 'j1', 'kind': 'deploy', 'target': 'shop', 'label': 'shop', 'started': time.time(), 'ended': None, 'log': 'SECRET', 'progress': 0.4}
        push([{**job, 'status': 'running'}], behind=2, r_hash='bbb')
        st = g('/api/link', **t)[1]
        self.assertEqual((st['running'], st['progress'], st['ready']), (True, 0.4, False))
        self.assertNotIn('SECRET', json.dumps(st))
        push([{**job, 'status': 'ok', 'ended': time.time()}], behind=2, r_hash='bbb')
        st = g('/api/link', **t)[1]
        self.assertEqual((st['running'], st['result'], st['new']), (False, 'ok', False))
        push([{**job, 'status': 'failed', 'ended': time.time()}], behind=0)
        st = g('/api/link', **t)[1]
        self.assertEqual((st['result'], st['ready']), ('failed', True))
        self.assertEqual(g('/api/link', {'id': id, 'do': 'update'}, **t)[0], 409, 'too soon')
        self.assertTrue(any('Eve' in json.dumps(e) for e in c('/api/events?server=box')[1].values() if isinstance(e, list)))

        # back to the previous version: right after an update, once, and only when there is one
        self.assertIsNone(st['previous'])
        self.assertEqual(g('/api/link', {'id': id, 'do': 'rollback'}, **t)[0], 409)
        app['rollback'] = {'old': 'aaa111', 'old_subj': 'Old cart', 'new': 'bbb222', 'done': False}
        push([{**job, 'status': 'ok', 'ended': time.time()}], l_hash='zzz')
        self.assertIsNone(g('/api/link', **t)[1]['previous'], 'something else is running by now')
        push([{**job, 'status': 'ok', 'ended': time.time()}], l_hash='bbb')
        self.assertEqual(g('/api/link', **t)[1]['previous'], {'version': 'aaa111', 'subject': 'Old cart'})
        th = threading.Thread(target=lambda: out.append(g('/api/link', {'id': id, 'do': 'rollback'}, **t)))
        th.start()
        time.sleep(0.5)
        cmds = push(l_hash='bbb')
        self.assertEqual([(x['job'], x['target']) for x in cmds], [('rollback', 'shop')])
        push(results=[{'id': cmds[0]['id'], 'ok': True, 'job': 'j2'}], l_hash='bbb')
        th.join()
        self.assertEqual(out[-1][0], 200)
        st = g('/api/link', **t)[1]
        self.assertEqual((st['running'], st['undo'], st['previous']), (True, True, None))
        app['rollback']['done'] = True
        undone = [{**job, 'id': 'j2', 'label': 'Roll back shop', 'status': 'ok', 'ended': time.time()}]
        push(undone, scanned=time.time() + 1, behind=1, l_hash='aaa', r_hash='bbb')
        st = g('/api/link', **t)[1]
        self.assertEqual((st['back'], st['new'], st['ready'], st['previous']), (True, False, False, None))
        push(undone, scanned=time.time() + 1, behind=2, l_hash='aaa', r_hash='ccc')
        self.assertEqual([g('/api/link', **t)[1][k] for k in ('back', 'new', 'ready')], [False, True, True])

        # another link cannot use this ticket; a withdrawn link stops right away
        two = c('/api/links', {'server': 'box', 'project': 'other', 'label': 'Bob', 'password': 'chosen-password', 'days': 0})[1]
        self.assertEqual(g('/api/link', X_Pulsr_Ticket=t['X_Pulsr_Ticket'], X_Pulsr_Link=two['id'])[0], 401)
        c('/api/links', {'remove': id})
        self.assertEqual(g('/api/link', **t)[0], 401)
        self.assertEqual(g('/api/link', {'id': id, 'do': 'open', 'password': made['password']})[0], 401)

        # expired
        import sqlite3
        db = sqlite3.connect(self.dir.name + '/pulsr.sqlite')
        db.execute('UPDATE links SET expires = 1')
        db.commit()
        db.close()
        self.assertEqual(g('/api/link', {'id': two['id'], 'do': 'open', 'password': 'chosen-password'})[0], 410)

        # too many wrong passwords close the link, but not the normal login
        codes = [g('/api/link', {'id': two['id'], 'do': 'open', 'password': 'wrong'})[0] for _ in range(6)]
        self.assertEqual(codes[-1], 429)
        self.assertEqual(Client(self.base)('/api/login', {'user': 'boss', 'password': 'long-password'})[0], 200)


if __name__ == '__main__':
    unittest.main()
