"""
Finds the websites on a server by reading the configuration of the web server or proxy:
Caddy (on the server or in a container), nginx, Apache and Traefik labels. Nginx Proxy Manager is in system.py.
Every function returns [(domains, upstream host, port, https)].
"""
import glob
import os
import re

HOST_RE = re.compile(r'^(?=.{4,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$', re.I)


def domain(name):
    return bool(HOST_RE.match(name)) and not name.endswith(('.localdomain', '.localhost', '.invalid', 'example.com'))


def resolve(root, path, depth=0):
    """Path on the server -> path in the mounted root. Absolute symlinks point outside the mount otherwise."""
    full = os.path.join(root, path.lstrip('/'))
    if depth < 5 and os.path.islink(full):
        to = os.readlink(full)
        return resolve(root, to if to.startswith('/') else os.path.join(os.path.dirname(path), to), depth + 1)
    return full


def read_files(root, patterns):
    for pat in patterns:
        for p in sorted(glob.glob(os.path.join(root, pat.lstrip('/')))):
            try:
                with open(resolve(root, '/' + os.path.relpath(p, root)), encoding='utf-8', errors='replace') as f:
                    yield re.sub(r'(^|\s)#.*$', '', f.read(), flags=re.M)
            except OSError:
                continue


def blocks(text, head):
    """The contents of every { } block whose opening matches head."""
    for m in re.finditer(head + r'\s*\{', text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {'{': 1, '}': -1}.get(text[i], 0)
            i += 1
        yield text[m.end():i - 1]


def nginx(root):
    found = {}
    for text in read_files(root, ['/etc/nginx/sites-enabled/*', '/etc/nginx/conf.d/*.conf', '/etc/nginx/http.d/*.conf']):
        for b in blocks(text, r'\bserver'):
            names = [n for line in re.findall(r'\bserver_name\s+([^;]+);', b) for n in line.split() if domain(n)]
            if not names:
                continue
            up = re.search(r'proxy_pass\s+https?://(\[[^\]]+\]|[^\s:/;$]+)(?::(\d+))?', b)
            https = bool(re.search(r'\blisten\s+[^;]*(443|\bssl\b)', b))
            old = found.get(names[0])
            # the block for port 80 often only redirects; the one for 443 wins
            if not old or (https and not old[3]):
                found[names[0]] = (names, up.group(1).strip('[]') if up else '', int(up.group(2) or 80) if up else 0, https)
    return list(found.values())


def apache(root):
    found = {}
    for text in read_files(root, ['/etc/apache2/sites-enabled/*', '/etc/httpd/conf.d/*.conf']):
        for m in re.finditer(r'<VirtualHost\s+([^>]*)>(.*?)</VirtualHost>', text, re.S | re.I):
            names = [n for line in re.findall(r'^\s*Server(?:Name|Alias)\s+(.+)$', m.group(2), re.M | re.I)
                     for n in (x.split(':')[0] for x in line.split()) if domain(n)]
            if not names:
                continue
            up = re.search(r'ProxyPass\s+/\s+https?://([^\s:/]+)(?::(\d+))?', m.group(2), re.I)
            https = '443' in m.group(1) or bool(re.search(r'^\s*SSLEngine\s+on', m.group(2), re.M | re.I))
            old = found.get(names[0])
            if not old or (https and not old[3]):
                found[names[0]] = (names, up.group(1) if up else '', int(up.group(2) or 80) if up else 0, https)
    return list(found.values())


def traefik(containers):
    out = []
    for c in containers:
        for rule, https in c.get('routes') or []:
            names = [n for part in re.findall(r'Host\(([^)]*)\)', rule) for n in re.findall(r'[`"\']([^`"\']+)[`"\']', part) if domain(n)]
            if names:
                out.append((names, c['name'], 0, https))
    return out


def routes(labels):
    """Traefik rules from the labels of a container: [[rule, https]]."""
    out = []
    for k, v in labels.items():
        m = re.match(r'traefik\.http\.routers\.([^.]+)\.rule$', k)
        if m:
            r = f'traefik.http.routers.{m.group(1)}.'
            ep = labels.get(r + 'entrypoints', '')
            https = any(x.startswith(r + 'tls') for x in labels) or not ep or any(w in ep for w in ('secure', '443', 'https'))
            out.append([v, https])
    return out


def caddyfiles(root, containers):
    """Every Caddyfile on the server: the one of the system and those mounted into a Caddy container."""
    paths = ['/etc/caddy/Caddyfile']
    for c in containers:
        if not re.search(r'(^|/)caddy(:|$|@)', c.get('image') or ''):
            continue
        for src, dst in c.get('mounts') or []:
            if dst == '/etc/caddy/Caddyfile':
                paths.append(src)
            elif dst.rstrip('/') == '/etc/caddy':
                paths.append(src.rstrip('/') + '/Caddyfile')
    out = []
    for p in dict.fromkeys(paths):
        try:
            with open(resolve(root, p), encoding='utf-8') as f:
                out.append(f.read())
        except OSError:
            continue
    return out
