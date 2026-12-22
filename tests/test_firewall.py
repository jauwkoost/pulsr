"""Applies the block rules to a real firewall. Needs root, so only with PULSR_TEST_FIREWALL=1 (in GitHub Actions)."""
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app'))
import blocklist  # noqa: E402


def rules(chain):
    return subprocess.run(['iptables', '-S', chain], capture_output=True, text=True).stdout.splitlines()


@unittest.skipUnless(os.environ.get('PULSR_TEST_FIREWALL'), 'changes the firewall')
class Firewall(unittest.TestCase):
    def apply(self, v4, v6=''):
        r = subprocess.run(['sh', '-c', blocklist.APPLY, 'sh', v4, v6], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_rules(self):
        self.apply('198.51.100.7 203.0.113.0/24')
        self.assertEqual(rules('PULSR-BLOCK')[1:], ['-A PULSR-BLOCK -s 198.51.100.7/32 -j DROP', '-A PULSR-BLOCK -s 203.0.113.0/24 -j DROP'])
        subprocess.run(['iptables', '-I', 'INPUT', '1', '-p', 'tcp', '--dport', '9', '-j', 'ACCEPT'], check=True)
        self.apply('198.51.100.7')  # another rule came first: Pulsr moves back to the top, once
        self.assertEqual([x for x in rules('INPUT') if x.startswith('-A')][0], '-A INPUT -j PULSR-BLOCK')
        self.assertEqual(sum('PULSR-BLOCK' in x for x in rules('INPUT')), 1)
        self.assertEqual(len(rules('PULSR-BLOCK')), 2)
        self.apply('')
        self.assertEqual(rules('PULSR-BLOCK'), ['-N PULSR-BLOCK'])
        subprocess.run(['iptables', '-D', 'INPUT', '-p', 'tcp', '--dport', '9', '-j', 'ACCEPT'], check=True)
