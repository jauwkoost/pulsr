"""
Update links: someone without an account can update one app on one server, with the link and its password.

A link only leads to its own small page (static/link.html). It never shows logs, other apps or names of servers,
and the only things it can start are checking for a new version, updating that one app and putting its previous version back.
"""
import secrets
import threading
import time

from lang import tr

DAYS = (0, 1, 7, 30, 90, 365)     # 0 = no end date
LETTERS = 'abcdefghjkmnpqrstuvwxyz23456789'  # without characters that look alike
WAIT = 120                        # seconds between two updates through links
SCAN_WAIT = 20
TICKET = 3600                     # how long the page stays open without entering the password again


class Links:
    def __init__(self, dash, make_hash, check_hash):
        self.dash, self.make_hash, self.check_hash = dash, make_hash, check_hash
        self.tickets = {}         # ticket -> (link, valid until)
        self.started = {}         # (server, app) -> (when, id of the job)
        self.undoing = {}         # (server, app) -> was the last one a rollback?
        self.scans = {}           # (server, app) -> when
        self.lock = threading.Lock()

    # ---- for the administrator
    def list(self):
        rows = self.dash.store.x('SELECT id, label, server, project, created, expires, used FROM links ORDER BY created DESC')
        return [dict(zip(('id', 'label', 'server', 'project', 'created', 'expires', 'used'), r)) for r in rows]

    def add(self, server, project, label, password, days):
        label, password = str(label or '').strip()[:40], str(password or '')
        if not label:
            raise ValueError(tr('Enter who the link is for'))
        if password and len(password) < 10:
            raise ValueError(tr('Choose a password of at least 10 characters'))
        if type(days) is not int or days not in DAYS:
            raise ValueError(tr('Invalid request'))
        if project == 'pulsr' or not self.app(server, project):
            raise ValueError(tr('App {0} not found', project))
        password = password or '-'.join(''.join(secrets.choice(LETTERS) for _ in range(4)) for _ in range(3))
        id, now = secrets.token_urlsafe(16), int(time.time())
        self.dash.store.x('INSERT INTO links (id, label, server, project, pw, created, expires) VALUES (?,?,?,?,?,?,?)',
                          (id, label, server, project, self.make_hash(password), now, now + days * 86400 if days else None))
        return id, password

    def remove(self, id):
        rows = self.dash.store.x('SELECT label, server, project FROM links WHERE id = ?', (id,))
        self.dash.store.x('DELETE FROM links WHERE id = ?', (id,))
        with self.lock:
            self.tickets = {t: v for t, v in self.tickets.items() if v[0] != id}
        return rows[0] if rows else None

    # ---- for the person with the link
    def open(self, id, password):
        """Returns a ticket, or None when the link or the password is wrong."""
        rows = self.dash.store.x('SELECT pw, expires FROM links WHERE id = ?', (id,))
        if not self.check_hash(rows[0][0] if rows else None, password):  # an unknown link takes just as long
            return None
        now = time.time()
        if rows[0][1] and rows[0][1] < now:
            raise ValueError(tr('This link has expired. Ask the administrator for a new one.'))
        ticket = secrets.token_urlsafe(32)
        with self.lock:
            self.tickets = {t: v for t, v in self.tickets.items() if v[1] > now}
            self.tickets[ticket] = (id, now + TICKET)
        self.dash.store.x('UPDATE links SET used = ? WHERE id = ?', (int(now), id))
        return ticket

    def of(self, ticket, id):
        """The link that belongs to a ticket, as long as it was not withdrawn or expired."""
        t = self.tickets.get(ticket or '')
        if not t or t[0] != id or t[1] < time.time():
            return None
        rows = self.dash.store.x('SELECT label, server, project FROM links WHERE id = ? AND (expires IS NULL OR expires > ?)', (id, int(time.time())))
        return dict(zip(('label', 'server', 'project'), rows[0])) if rows else None

    def app(self, server, project):
        return next((a for a in (self.dash.servers.get(server) or {}).get('apps') or [] if a['project'] == project), None)

    def state(self, link):
        """What the page shows. The log is not part of it: that can contain secrets."""
        server, project = link['server'], link['project']
        s, a = self.dash.servers.get(server) or {}, self.app(server, project)
        g = (a or {}).get('git') or {}
        is_git = bool(g.get('git', True))  # not checked yet: assume it is
        jobs = [j for j in self.dash.jobs_of(server) if j['kind'] == 'deploy' and j['target'] == project]
        job = jobs[-1] if jobs else None
        ts, mine = self.started.get((server, project), (0, None))
        waiting = bool(mine) and not any(j['id'] == mine for j in jobs) and time.time() - ts < 60  # started, but not reported by the server yet
        running = waiting or bool(job) and job['status'] == 'running'
        undo = bool(job) and job['label'] != job['target']  # rolling back is also a 'deploy' job, with its own label
        failed = not running and bool(job) and job['status'] == 'failed' and not undo
        scanned = (s.get('system') or {}).get('scanned') or 0
        rb = (a or {}).get('rollback') or {}
        back = bool(rb.get('done') and g.get('r_hash') and str(rb.get('new', '')).startswith(g['r_hash']))
        fresh = not (job and job['status'] == 'ok' and (job.get('ended') or 0) > scanned)  # just updated: the last check is out of date
        why = None
        if time.time() - s.get('received', 0) > 60:
            why = tr('The server cannot be reached right now. Try again later.')
        elif not a or s.get('actions') is False:
            why = tr('This app cannot be updated right now. Contact the administrator.')
        new = bool(g.get('behind')) and fresh and not back
        # only when the noted previous version belongs to what runs now (the last check can be from just before the update)
        known = any(g.get('l_hash') and str(rb.get(k) or '').startswith(g['l_hash']) for k in ('new', 'old'))
        previous = {'version': str(rb['old'])[:7], 'subject': str(rb.get('old_subj') or '')[:200]} if rb.get('old') and not rb.get('done') and known and not why and not running else None
        return {'name': project, 'running': running, 'progress': job.get('progress') if job and running and not waiting else None,
                'result': job['status'] if job and not running and job['id'] == mine else None,
                'undo': self.undoing.get((server, project), False) if waiting else undo, 'back': back, 'previous': previous,
                'ready': not why and not running and not back and (new or failed or not is_git), 'new': new, 'git': is_git, 'why': why,
                'changes': g.get('behind') if new else 0, 'subject': str(g.get('r_subj') or '')[:200] if new else '',
                'version': str(g.get('l_hash') or ''), 'checked': scanned or None}

    def scan(self, link):
        key = (link['server'], link['project'])
        with self.lock:
            if time.time() - self.scans.get(key, 0) < SCAN_WAIT:
                return
            self.scans[key] = time.time()
        self.dash.command(link['server'], {'kind': 'job', 'job': 'scan', 'target': ''})

    def update(self, link, undo=False):
        key = (link['server'], link['project'])
        with self.lock:
            st, before = self.state(link), self.started.get(key)
            if st['running']:
                raise ValueError(tr('This is already running'))
            if undo and not st['previous']:
                raise ValueError(st['why'] or tr('There is no earlier version to go back to'))
            if not undo and not st['ready']:
                raise ValueError(st['why'] or tr('There is no new version yet'))
            if not undo and before and time.time() - before[0] < WAIT:  # a bad version has to be undone right away
                raise ValueError(tr('There was an update just now. Wait two minutes.'))
            self.started[key] = (time.time(), None)
            self.undoing[key] = undo
        r = self.dash.command(link['server'], {'kind': 'job', 'job': 'rollback' if undo else 'deploy', 'target': link['project']}, timeout=30)
        with self.lock:
            if r.get('ok'):
                self.started[key] = (time.time(), r.get('job'))
            elif before:
                self.started[key] = before
            else:
                self.started.pop(key, None)
        return r
