"""
Languages. English is the source language; every other language is a file in lang/<code>.json
that maps the English text to the translation. A missing translation falls back to English.

Python:      tr('{0} is offline', name)
index.html:  «text», also with ${expressions}: «Show ${n} more» has the key "Show {0} more".
             An optional suffix after | separates two texts that are the same in English: «Restart|a».
"""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = {'en': 'English', 'nl': 'Nederlands'}
_tables = {}
_pages = {}
_lang = 'en'


def table(code):
    if code not in _tables:
        try:
            with open(os.path.join(HERE, 'lang', f'{code}.json'), encoding='utf-8') as f:
                _tables[code] = json.load(f)
        except OSError:
            _tables[code] = {}
    return _tables[code]


def set_lang(code):
    global _lang
    if code in NAMES:
        _lang = code
    return _lang


def lang():
    return _lang


def tr(text, *args):
    s = table(_lang).get(text) or text.split('|')[0]
    return re.sub(r'\{(\d+)\}', lambda m: str(args[int(m.group(1))]), s) if args else s


def num(v):
    """A number the way the language writes it (1.5 or 1,5)."""
    return str(v).replace('.', ',') if _lang == 'nl' else str(v)


def _parse(src, i, tab):
    """Translate from position i (just after «) up to the matching ». Returns (text, next position)."""
    key, parts = [], []
    while src[i] != '»':
        if src.startswith('${', i):
            depth, j, out = 1, i + 2, ['${']
            while depth:
                if src[j] == '«':
                    t, j = _parse(src, j + 1, tab)
                    out.append(t)
                    continue
                depth += {'{': 1, '}': -1}.get(src[j], 0)
                out.append(src[j])
                j += 1
            key.append('{%d}' % len(parts))
            parts.append(''.join(out))
            i = j
        else:
            key.append(src[i])
            i += 1
    k = ''.join(key)
    s = tab.get(k) or k.split('|')[0]
    return re.sub(r'\{(\d+)\}', lambda m: parts[int(m.group(1))], s), i + 1


def render(src, code):
    tab, out, i = table(code), [], 0
    while True:
        j = src.find('«', i)
        if j < 0:
            out.append(src[i:])
            return ''.join(out).replace('__LANG__', code)
        out.append(src[i:j])
        t, i = _parse(src, j + 1, tab)
        out.append(t)


def page(path, code):
    """A static text file in the given language (kept in memory until the file changes)."""
    k = (path, code, os.path.getmtime(path))
    if k not in _pages:
        with open(path, encoding='utf-8') as f:
            _pages[k] = render(f.read(), code).encode()
    return _pages[k]
