"""Reject public IPv4 literals and formatted public prefixes in offline tests."""
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
# TEST-NET is deliberately classified as simulated traffic. For external-source
# classification tests only, use reserved 240/4 addresses without network I/O.
SAFE = tuple(map(IPv4Network, (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
    '172.16.0.0/12', '192.168.0.0/16', '192.0.2.0/24', '198.51.100.0/24',
    '203.0.113.0/24', '198.18.0.0/15', '224.0.0.0/4', '240.0.0.0/4',
)))
ADDRESS = re.compile(r'(?<![\d.])(?:\d{1,3}\.){2}(?:\d{1,3}|%d)\.(?:\d{1,3}|%d)(?![\d.])')


def check():
    errors = 0
    for path in [*ROOT.rglob('*_test.go'), *(ROOT/'scripts').glob('*test.py')]:
        if 'node_modules' in path.parts:
            continue
        for number,line in enumerate(path.read_text(encoding='utf8').splitlines(),1):
            for match in ADDRESS.finditer(line):
                try:
                    address = IPv4Address(match.group().replace('%d','1'))
                except ValueError:
                    continue
                # The feed policy rejects all reserved ranges. Use only the
                # same public DNS reference as dns.go for this positive case.
                if path.name == 'vuln_test.go' and line.strip() == 'if !publicIP(netip.MustParseAddr("8.8.8.8")) {':
                    continue
                if not any(address in network for network in SAFE):
                    print(f'{path.relative_to(ROOT)}:{number}: use a reserved fixture address')
                    errors += 1
    return int(errors > 0)


if __name__ == '__main__':
    sys.exit(check())
