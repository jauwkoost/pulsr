"""
Notifications outside the app: Telegram, ntfy and email. Standard library only.
The settings live in the database of the dashboard; secrets are never sent back to the browser.
"""
import json
import re
import smtplib
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage
from urllib.parse import urlparse

from lang import tr

# kind -> {field: is it a secret?}
FIELDS = {
    'telegram': {'token': True, 'chat': False},
    'ntfy': {'url': False, 'token': True},
    'email': {'host': False, 'port': False, 'user': False, 'password': True, 'from': False, 'to': False},
}
TELEGRAM = 'https://api.telegram.org'
MAIL_RE = re.compile(r'^[^\s@<>,;]+@[^\s@<>,;]+\.[^\s@<>,;]+$')


def public(cfg):
    """The settings without the secrets: only whether they are filled in."""
    out = {}
    for kind, fields in FIELDS.items():
        c = cfg.get(kind) or {}
        out[kind] = {'on': bool(c.get('on')), **{f: (bool(c.get(f)) if secret else c.get(f, '')) for f, secret in fields.items()}}
    return out


def clean(kind, data, old):
    """Check what was filled in. An empty secret keeps the old one. Raises ValueError with a message for the user."""
    out = {'on': bool(data.get('on'))}
    for f, secret in FIELDS[kind].items():
        v = str(data.get(f) or '').strip()[:300]
        if re.search(r'[\r\n\0]', v):
            raise ValueError(tr('Invalid request'))
        out[f] = v or (old.get(f, '') if secret else '')
    if not out['on']:
        return out
    if kind == 'telegram':
        if not re.fullmatch(r'\d+:[\w-]{20,}', out['token']):
            raise ValueError(tr('This does not look like a bot token'))
        if not re.fullmatch(r'-?\d+|@\w+', out['chat']):
            raise ValueError(tr('This does not look like a chat ID'))
    elif kind == 'ntfy':
        u = urlparse(out['url'])
        if u.scheme not in ('http', 'https') or not u.hostname or not re.fullmatch(r'[\w-]{1,64}', u.path.strip('/').split('/')[-1]):
            raise ValueError(tr('Enter the full address with the topic, for example https://ntfy.sh/my-topic'))
        if old.get('token') and not str(data.get('token') or '').strip() and urlparse(old.get('url', '')).netloc != u.netloc:
            out['token'] = ''  # never send an old key to a different server
    else:
        out['port'] = out['port'] or '587'
        if not out['host'] or not out['port'].isdigit():
            raise ValueError(tr('Enter the mail server and the port'))
        if not MAIL_RE.match(out['from']) or not all(MAIL_RE.match(x.strip()) for x in out['to'].split(',')):
            raise ValueError(tr('Enter a valid sender and recipient'))
        if old.get('password') and not str(data.get('password') or '').strip() and old.get('host') != out['host']:
            out['password'] = ''
    return out


def _post(url, body, headers=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={'Content-Type': 'application/json', 'User-Agent': 'pulsr', **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read(1000)
    except urllib.error.HTTPError as e:
        try:
            j = json.loads(e.read(2000))
            msg = j.get('description') or j.get('error')
        except Exception:
            msg = None
        raise RuntimeError(msg or f'HTTP {e.code}') from None


def send(kind, c, title, body, link=''):
    if kind == 'telegram':
        _post(f"{TELEGRAM}/bot{c['token']}/sendMessage",
              {'chat_id': c['chat'], 'text': '\n'.join(x for x in (title, body, link) if x)[:4000], 'disable_web_page_preview': True})
    elif kind == 'ntfy':
        u = urlparse(c['url'])
        *base, topic = u.path.strip('/').split('/')
        msg = {'topic': topic, 'title': title, 'message': body or title}
        if link:
            msg['click'] = link
        _post(f"{u.scheme}://{u.netloc}/{'/'.join(base)}", msg, {'Authorization': 'Bearer ' + c['token']} if c.get('token') else None)
    else:
        m = EmailMessage()
        m['Subject'], m['From'], m['To'] = title.replace('\n', ' ')[:200], c['from'], c['to']
        m.set_content('\n\n'.join(x for x in (body, link) if x) or title)
        port, ctx = int(c['port']), ssl.create_default_context()
        with (smtplib.SMTP_SSL(c['host'], port, timeout=20, context=ctx) if port == 465 else smtplib.SMTP(c['host'], port, timeout=20)) as s:
            if port != 465:
                s.ehlo()
                if s.has_extn('starttls'):
                    s.starttls(context=ctx)
                elif c.get('user'):
                    raise RuntimeError(tr('This mail server offers no encryption, so the password is not sent'))
            if c.get('user'):
                s.login(c['user'], c['password'])
            s.send_message(m)
