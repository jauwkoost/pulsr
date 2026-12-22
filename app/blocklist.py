"""
Blocks IP addresses in the firewall of the server itself, so they cannot reach SSH, websites or container ports.
Uses its own chain (PULSR-BLOCK) in iptables, so the rules of ufw, fail2ban and Docker stay untouched.
"""
import ipaddress
import json
import os
import socket
import time

import console as con
from lang import tr

NEVER = [ipaddress.ip_network(n) for n in ('100.64.0.0/10', 'fd7a:115c:a1e0::/48')]  # Tailscale

APPLY = r'''
v4="$1"; v6="$2"; rc=0
set_rules() { # iptables addresses
  command -v "$1" >/dev/null 2>&1 || return 1
  { echo '*filter'; echo ':PULSR-BLOCK - [0:0]'; for a in $2; do echo "-A PULSR-BLOCK -s $a -j DROP"; done; echo COMMIT; } | "$1-restore" -w 10 -n || return 1
  for c in INPUT DOCKER-USER; do
    "$1" -w 10 -n -L "$c" >/dev/null 2>&1 || continue
    first=$("$1" -w 10 -S "$c" | grep '^-A' | head -1)
    [ "$first" = "-A $c -j PULSR-BLOCK" ] && continue
    while "$1" -w 10 -D "$c" -j PULSR-BLOCK 2>/dev/null; do :; done
    "$1" -w 10 -I "$c" 1 -j PULSR-BLOCK || return 1
  done
}
set_rules iptables "$v4" || { echo "iptables failed"; rc=1; }
if [ -n "$v6" ] || ip6tables -n -L PULSR-BLOCK >/dev/null 2>&1; then set_rules ip6tables "$v6" || { echo "ip6tables failed"; rc=1; }; fi
exit $rc
'''


def parse(text, own=()):
    """An address or range as it goes into the firewall. Raises ValueError for anything that could lock you out."""
    try:
        n = ipaddress.ip_network(str(text or '').strip(), strict=False)
    except ValueError:
        raise ValueError(tr('This is not a valid IP address')) from None
    if n.version == 6 and n.network_address.ipv4_mapped:
        n = ipaddress.ip_network(n.network_address.ipv4_mapped)
    if n.prefixlen < (16 if n.version == 4 else 32):
        raise ValueError(tr('This range is too large'))
    a = n.network_address
    if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or any(n.version == x.version and n.overlaps(x) for x in NEVER):
        raise ValueError(tr('This address is on your own network and cannot be blocked'))
    for o in own:
        try:
            if ipaddress.ip_address(str(o).removeprefix('::ffff:')) in n:
                raise ValueError(tr('This is an address of yourself or one of your servers'))
        except ValueError as e:
            if 'does not appear' not in str(e):
                raise
    return str(a) if n.num_addresses == 1 else str(n)


def contains(items, ip):
    try:
        a = ipaddress.ip_address(str(ip).removeprefix('::ffff:'))
        return any(a in ipaddress.ip_network(x['ip']) for x in items)
    except ValueError:
        return False


class Blocklist:
    def __init__(self, sock, path):
        self.sock, self.path, self.error = sock, path, None
        try:
            with open(path) as f:
                self.items = json.load(f)
        except (OSError, ValueError):
            self.items = []
        self.used = bool(self.items)

    def apply(self):
        """Put the list in the firewall. Repeated regularly, because a restart or another firewall can remove it."""
        if not self.items and not self.used:
            return
        self.used = True
        v4 = ' '.join(x['ip'] for x in self.items if ':' not in x['ip'])
        v6 = ' '.join(x['ip'] for x in self.items if ':' in x['ip'])
        code, out = con.run_host(self.sock, APPLY, [v4, v6], timeout=60)
        self.error = None if code == 0 else tr('The firewall did not accept it: {0}', out.strip()[-200:])
        if self.error:
            raise RuntimeError(self.error)

    def change(self, ip, on, own=()):
        old = self.items
        ip = parse(ip, own) if on else str(ip)
        items = [x for x in old if x['ip'] != ip]
        if on:
            if len(items) >= 1000:
                raise ValueError(tr('The list is full'))
            items.append({'ip': ip, 'ts': int(time.time())})
        self.items = items
        try:
            self.apply()
        except Exception:
            self.items = old
            raise
        tmp = self.path + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(items, f)
        os.replace(tmp, self.path)


def addresses(host):
    try:
        return {x[4][0] for x in socket.getaddrinfo(host, None)}
    except OSError:
        return set()
