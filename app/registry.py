"""
Looks up which version of an image is in the registry, to warn before a container jumps to a new major version
(from 2 to 3, for example). Only for images that carry the label org.opencontainers.image.version.
"""
import json
import platform
import re
import urllib.error
import urllib.parse
import urllib.request

ACCEPT = ', '.join(('application/vnd.oci.image.index.v1+json', 'application/vnd.docker.distribution.manifest.list.v2+json',
                    'application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json'))
ARCH = {'x86_64': 'amd64', 'aarch64': 'arm64', 'armv7l': 'arm'}.get(platform.machine(), platform.machine())


class _Redirect(urllib.request.HTTPRedirectHandler):
    """Registries redirect to a storage server; the login for the registry must not go along."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new and urllib.parse.urlparse(newurl).netloc != urllib.parse.urlparse(req.full_url).netloc:
            new.remove_header('Authorization')
        return new


_open = urllib.request.build_opener(_Redirect).open


def split(ref):
    """'lscr.io/linuxserver/sonarr:latest' -> (server, path, tag); None for a fixed digest."""
    if '@' in ref:
        return None
    first, _, rest = ref.partition('/')
    if rest and ('.' in first or ':' in first or first == 'localhost'):
        host, path = first, rest
    else:
        host, path = 'registry-1.docker.io', ref if '/' in ref else 'library/' + ref
    if host in ('docker.io', 'index.docker.io'):
        host, path = 'registry-1.docker.io', path if '/' in path else 'library/' + path
    path, _, tag = path.partition(':')
    return host, path, tag or 'latest'


def major(version):
    """The first number of a version, or None when it is not a version (a date, 'latest', a commit)."""
    m = re.match(r'v?(\d+)\.\d+', str(version or ''))
    return int(m.group(1)) if m and int(m.group(1)) < 1900 else None


def is_jump(old, new):
    a, b = major(old), major(new)
    return a is not None and b is not None and b > a


def _get(host, path, what, token, method='GET', scheme='https'):
    url = f'{scheme}://{host}/v2/{path}/{what}'
    for attempt in (0, 1):
        h = {'Accept': ACCEPT, 'User-Agent': 'pulsr'}
        if token.get('t'):
            h['Authorization'] = 'Bearer ' + token['t']
        try:
            with _open(urllib.request.Request(url, headers=h, method=method), timeout=15) as r:
                return r.headers, r.read(4_000_000)
        except urllib.error.HTTPError as e:
            auth = e.headers.get('WWW-Authenticate', '')
            if e.code != 401 or attempt or not auth.lower().startswith('bearer'):
                raise
            p = dict(re.findall(r'(\w+)="([^"]*)"', auth))
            q = urllib.parse.urlencode({k: p[k] for k in ('service', 'scope') if k in p})
            if not p.get('realm', '').startswith(scheme + '://'):
                raise
            with _open(urllib.request.Request(p['realm'] + '?' + q, headers={'User-Agent': 'pulsr'}), timeout=15) as r:
                j = json.loads(r.read(100_000))
            token['t'] = j.get('token') or j.get('access_token')


def latest(ref, local_digest=None, scheme='https'):
    """{'version', 'digest'} of the image in the registry, or None when it is the one we already have."""
    s = split(ref)
    if not s:
        return None
    host, path, tag = s
    token = {}
    digest = _get(host, path, 'manifests/' + tag, token, 'HEAD', scheme)[0].get('Docker-Content-Digest')
    if digest and local_digest and local_digest.endswith(digest):
        return None
    m = json.loads(_get(host, path, 'manifests/' + tag, token, scheme=scheme)[1])
    if m.get('manifests'):
        ours = [x for x in m['manifests'] if (x.get('platform') or {}).get('architecture') == ARCH and (x.get('platform') or {}).get('os') == 'linux']
        if not ours:
            return None
        m = json.loads(_get(host, path, 'manifests/' + ours[0]['digest'], token, scheme=scheme)[1])
    cfg = json.loads(_get(host, path, 'blobs/' + m['config']['digest'], token, scheme=scheme)[1])
    lab = (cfg.get('config') or {}).get('Labels') or {}
    return {'digest': digest, 'version': lab.get('org.opencontainers.image.version') or lab.get('build_version')}
