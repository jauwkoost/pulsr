"""
Known security holes in the packages of your apps. Reads the lock files (npm, Composer, pip) in the folder of each app
and asks osv.dev, the public database of Google, about them. Only names and versions of public packages are sent.
"""
import json
import os
import re
import time
import urllib.request
from urllib.parse import quote

API = os.environ.get('PULSR_OSV_URL') or 'https://api.osv.dev'
SKIP = {'node_modules', 'vendor', '.git', 'data', 'dist', 'build', 'venv', '.venv'}
LEVELS = {'critical': 0, 'high': 1, 'moderate': 2, 'low': 3}
_details = {}   # id -> (time, details)


def find(folder, depth=3, limit=20):
    """Lock files in the folder of an app, not those of installed packages."""
    out = []
    base = folder.rstrip('/').count('/')
    for d, dirs, files in os.walk(folder):
        dirs[:] = sorted(x for x in dirs if x not in SKIP) if d.count('/') - base < depth else []
        for f in sorted(files):
            p = os.path.join(d, f)
            if f in ('package-lock.json', 'composer.lock', 'requirements.txt') and not os.path.islink(p) and os.path.getsize(p) < 15e6:
                out.append(p)
                if len(out) >= limit:
                    return out
    return out


def read(path):
    """{(ecosystem, name, version)} of the packages that run in production and come from the public registry."""
    with open(path, encoding='utf-8', errors='replace') as f:
        text = f.read()
    kind, out = os.path.basename(path), set()
    if kind == 'requirements.txt':
        for m in re.finditer(r'(?m)^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([\w.!+-]+)', text):
            out.add(('PyPI', re.sub(r'[-_.]+', '-', m.group(1)).lower(), m.group(2)))
        return out
    data = json.loads(text)
    if kind == 'composer.lock':
        for p in data.get('packages') or []:
            if 'packagist.org' in (p.get('notification-url') or ''):
                out.add(('Packagist', p['name'], str(p['version']).lstrip('v')))
        return out
    for where, p in (data.get('packages') or {}).items():
        if 'node_modules/' in where and p.get('version') and not p.get('dev') and not p.get('link') \
                and str(p.get('resolved') or '').startswith('https://registry.npmjs.org/'):
            out.add(('npm', p.get('name') or where.rsplit('node_modules/', 1)[1], p['version']))
    return out


def ask(path, body=None, timeout=30):
    req = urllib.request.Request(API + path, None if body is None else json.dumps(body).encode(),
                                 {'Content-Type': 'application/json', 'User-Agent': 'pulsr'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def details(id):
    old = _details.get(id)
    if not old or old[0] < time.time() - 7 * 86400:
        _details[id] = old = (time.time(), ask('/v1/vulns/' + quote(id, safe='')))
    return old[1]


def numbers(v):
    return [int(x) for x in re.findall(r'\d+', re.split(r'[-+]', v)[0])]


def describe(d, eco, name, version):
    """(level, first fixed version above ours, summary) of one hole; None if it was withdrawn."""
    if d.get('withdrawn'):
        return None
    lvl = str((d.get('database_specific') or {}).get('severity') or '').lower()
    lvl = {'medium': 'moderate'}.get(lvl, lvl)
    fixes = {e['fixed'] for a in d.get('affected') or [] if (a.get('package') or {}).get('ecosystem') == eco
             and (a['package'].get('name') or '').lower() == name.lower()
             for r in a.get('ranges') or [] if r.get('type') != 'GIT' for e in r.get('events') or [] if e.get('fixed')}
    above = sorted((f for f in fixes if numbers(f) > numbers(version)), key=numbers)
    return lvl if lvl in LEVELS else 'moderate', above[0] if above else None, str(d.get('summary') or d.get('id'))[:160]


def check(apps, root='/'):
    """apps: [(project, folder)]. Returns {project: {ts, files, packages, n: {level: count}, items: [...]}}"""
    found, every = {}, set()
    for project, folder in apps:
        packs, files, bad = set(), 0, 0
        for p in find(os.path.join(root, folder.lstrip('/'))):
            try:
                packs |= read(p)
                files += 1
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                bad += 1
        if files or bad:
            found[project] = (packs, files, bad)
            every |= packs
    every, ids = sorted(every), {}
    for i in range(0, len(every), 500):
        part = every[i:i + 500]
        res = ask('/v1/querybatch', {'queries': [{'package': {'ecosystem': e, 'name': n}, 'version': v} for e, n, v in part]})['results']
        if len(res) != len(part):
            raise ValueError('unexpected answer from osv.dev')
        for pack, r in zip(part, res):
            if r.get('vulns'):
                ids[pack] = [v['id'] for v in r['vulns']]
    out = {}
    for project, (packs, files, bad) in found.items():
        items = []
        for pack in packs & set(ids):
            holes = [h for h in (describe(details(i), *pack) for i in ids[pack]) if h]
            if not holes:
                continue
            holes.sort(key=lambda h: LEVELS[h[0]])
            fixes = [h[1] for h in holes]
            items.append({'name': pack[1], 'version': pack[2], 'lvl': holes[0][0], 'holes': len(holes), 'what': holes[0][2],
                          'fix': max(fixes, key=numbers) if all(fixes) else None})
        items.sort(key=lambda i: (LEVELS[i['lvl']], i['name']))
        out[project] = {'ts': time.time(), 'files': files, 'unread': bad, 'packages': len(packs), 'items': items[:25],
                        'n': {lv: sum(i['lvl'] == lv for i in items) for lv in LEVELS}}
    return out
