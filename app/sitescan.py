"""
Security check of your own websites, from the outside: files that should not be public, https and cookie
settings and security headers. It only fetches pages, the way a browser does; it never logs in, sends data or tries to break in.
"""
import re
import time
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

from lang import tr

AGENT = {'User-Agent': 'pulsr/1.0 (security check by the owner)', 'Accept-Encoding': 'identity'}
# path -> what the contents must look like. A page that answers 200 to every address is therefore not a finding.
FILES = {
    '/.env': rb'(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=',
    '/.git/HEAD': rb'^(ref: refs/|[0-9a-f]{40}\s*$)',
    '/docker-compose.yml': rb'(?m)^services:',
    '/.htpasswd': rb'(?m)^[^\s:<]+:(\$|\{SHA\})',
    '/.DS_Store': rb'^\x00\x00\x00\x01Bud1',
    '/config.php.bak': rb'<\?php',
    '/wp-config.php.bak': rb'<\?php',
    '/backup.sql': rb'(?i)(CREATE TABLE|INSERT INTO|SQL dump)',
    '/dump.sql': rb'(?i)(CREATE TABLE|INSERT INTO|SQL dump)',
    '/database.sql': rb'(?i)(CREATE TABLE|INSERT INTO|SQL dump)',
    '/backup.zip': rb'^PK\x03\x04',
    '/database.sqlite': rb'^SQLite format 3',
    '/phpinfo.php': rb'<title>(PHP [\d.]+[^<]*- )?phpinfo\(\)',
    '/info.php': rb'<title>(PHP [\d.]+[^<]*- )?phpinfo\(\)',
    '/server-status': rb'<title>Apache Status',
}
LEVELS = {'bad': 0, 'warn': 1, 'info': 2}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def fetch(url, limit=4096, timeout=10):
    """(status, headers, first bytes), without following redirects."""
    try:
        with OPENER.open(urllib.request.Request(url, headers=AGENT), timeout=timeout) as r:
            return r.status, r.headers, r.read(limit)
    except urllib.error.HTTPError as e:
        with e:
            return e.code, e.headers, b''


def scan(url, files=True):
    """files: also look for files that should not be public (only for sites that run on your own servers)."""
    u = urlparse(url)
    origin = f'{u.scheme}://{u.netloc}'
    items = []
    add = lambda lvl, id, arg='': items.append({'lvl': lvl, 'id': id, 'arg': str(arg)[:120]})
    page = url
    for _ in range(5):  # follow redirects, but only within the site itself
        status, head, body = fetch(page)
        to = urljoin(page, head.get('Location') or '') if 300 <= status < 400 else ''
        if not to or urlparse(to).hostname != u.hostname or urlparse(to).scheme not in ('http', 'https'):
            break
        page = to
    away = bool(to) and urlparse(to).hostname != u.hostname   # for example to a login page elsewhere
    https = urlparse(page).scheme == 'https'
    if not https and not away:
        add('warn', 'http')
    if u.scheme == 'https' and u.port in (None, 443):
        try:
            code, h, _ = fetch(f'http://{u.hostname}/', timeout=6)
            if 200 <= code < 300:
                add('warn', 'redirect')
        except OSError:
            pass  # nothing listens on port 80: fine
    for c in head.get_all('Set-Cookie') or []:
        name, attrs = c.split('=', 1)[0].strip(), c.lower()
        if https and not re.search(r';\s*secure\b', attrs):
            add('warn', 'cookie', name)
        if re.search(r'sess|sid|auth|token', name, re.I) and not re.search(r'csrf|xsrf', name, re.I) and not re.search(r';\s*httponly\b', attrs):
            add('warn', 'cookiejs', name)
    if not away and 200 <= status < 300:
        if https and not head.get('Strict-Transport-Security'):
            add('info', 'hsts')
        csp = head.get('Content-Security-Policy') or ''
        if not head.get('X-Frame-Options') and 'frame-ancestors' not in csp:
            add('info', 'frame')
        if (head.get('X-Content-Type-Options') or '').strip().lower() != 'nosniff':
            add('info', 'nosniff')
        if re.search(rb'<title>Index of /', body, re.I):
            add('warn', 'listing')
    for h in ('Server', 'X-Powered-By'):
        if re.search(r'\d+\.\d+', head.get(h) or ''):
            add('info', 'version', head[h])
    if files:
        failed = 0
        for path, looks in FILES.items():
            try:
                code, _, data = fetch(origin + path, timeout=8)
            except OSError:
                failed += 1
                if failed == 3:
                    raise
                continue
            if code == 200 and re.search(looks, data):
                add('bad', 'file', path)
    seen, out = set(), []
    for i in sorted(items, key=lambda i: LEVELS[i['lvl']]):
        if (i['id'], i['arg']) not in seen:
            seen.add((i['id'], i['arg']))
            out.append(i)
    return {'ts': time.time(), 'items': out, 'files': files}


def explain(item):
    """The finding in words: {what, why}."""
    a = item.get('arg', '')
    what, why = {
        'file': lambda: (tr('{0} can be opened by anyone', a), tr('This file can contain passwords or your source code. Block it in your web server right away and change every password that is in it.')),
        'http': lambda: (tr('No https'), tr('Everything visitors send, including passwords, can be read along the way.')),
        'redirect': lambda: (tr('http is not redirected to https'), tr('Visitors who type the address without https stay on an unprotected connection.')),
        'cookie': lambda: (tr('Cookie {0} is not marked Secure', a), tr('The browser may also send it over an unprotected connection.')),
        'cookiejs': lambda: (tr('Cookie {0} is not marked HttpOnly', a), tr('If a script gets injected into the page, it can steal the login.')),
        'listing': lambda: (tr('The list of files is public'), tr('Turn off the directory listing in your web server.')),
        'hsts': lambda: (tr('Header missing: {0}', 'Strict-Transport-Security'), tr('Makes browsers always use https for this site.')),
        'frame': lambda: (tr('Header missing: {0}', 'X-Frame-Options'), tr('Without it another website can show this one in a frame and trick visitors into clicking.')),
        'nosniff': lambda: (tr('Header missing: {0}', 'X-Content-Type-Options'), tr('Stops browsers from treating an uploaded file as a script.')),
        'version': lambda: (tr('Shows its version: {0}', a), tr('Tells attackers which known holes to try.')),
    }.get(item.get('id'), lambda: (str(item.get('id')), ''))()
    return {**item, 'what': what, 'why': why}
