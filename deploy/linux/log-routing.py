#!/usr/bin/env python3
"""Print a candidate rsyslog configuration for review. Does not install or reload it."""
import argparse
from pathlib import Path
import re
import sys


KEYS = ('identity', 'privilege', 'remote_access', 'persistence', 'user_exec',
        'web_write', 'service_exec', 'service_connect')
DEST = re.compile(r'^(?P<indent>\s*)[\w*.,;!=\-]+[ \t]+-?/var/log/(?:messages|kern)[ \t]*(?:#.*)?$')
TARGET = re.compile(r'/var/log/(?:messages|kern)(?=[\s";)]|$)')
MARK = '# Donghuang: omit journal duplicates at this local text destination'


def render(source):
    if MARK in source:
        raise ValueError('already contains a Donghuang destination filter')
    names = '|'.join('donghuang_' + key for key in KEYS)
    matched = 0
    out = []
    previous = ''
    just_wrapped = False
    for line in source.splitlines(keepends=True):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            out.append(line)
            continue
        if just_wrapped and (stripped.startswith('&') or stripped.startswith('else')):
            raise ValueError('linked action after destination needs administrator review')
        just_wrapped = False
        if not TARGET.search(line):
            out.append(line)
            previous = stripped
            continue
        if not DEST.fullmatch(line.rstrip('\r\n')) or previous.endswith(('\\', ' then', 'else')):
            raise ValueError('custom destination syntax needs administrator review')
        just_wrapped = True
        previous = stripped
        matched += 1
        # Check the local journal input and its transport before trusting text.
        # Companion audit rows without an explicit product key remain on disk.
        out.extend([MARK+'\n', 'if not ($inputname == "imjournal" and (\n',
                    '  ($!_TRANSPORT == "kernel" and re_match($msg, "^[ ]*DH-(PROBE|OUT) IN=")) or\n',
                    '  (($!_TRANSPORT == "audit" or $!_TRANSPORT == "kernel") and\n',
                    "   (re_match($!AUDIT_FIELD_KEY, '^("+names+")$') or\n",
                    "    re_match($msg, '^[ ]*(audit: )?type=(1300|SYSCALL) (msg=)?audit[(][^)]*[)]: .* key=\"?("+names+")\"?([ ]|$)'))))) then {\n",
                    line.rstrip('\r\n')+'\n', '}\n'])
    if not matched:
        raise ValueError('no supported messages or kern destination in this file')
    return ''.join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    args = parser.parse_args()
    try:
        data = render(args.source.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        parser.exit(1, str(error)+'\n')
    sys.stdout.write(data)


if __name__ == '__main__':
    main()
