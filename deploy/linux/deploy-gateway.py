#!/usr/bin/env python3
"""Forced SSH command for the dedicated release deployment identity."""
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def main():
    if os.geteuid() != 0:
        raise SystemExit('Deployment gateway requires root')
    match = re.fullmatch(r'donghuang-(deploy|stage) ([0-9a-f]{64})', os.environ.get('SSH_ORIGINAL_COMMAND', ''))
    if not match:
        raise SystemExit('This identity only accepts the Donghuang release upload protocol')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='donghuang-upload-', dir='/var/tmp') as directory:
        path = Path(directory) / 'release.tar.gz'
        total, digest = 0, hashlib.sha256()
        with path.open('xb') as archive:
            while True:
                data = sys.stdin.buffer.read(1 << 20)
                if not data:
                    break
                total += len(data)
                if total > 128 << 20:
                    raise SystemExit('Release upload exceeded 128 MiB')
                digest.update(data)
                archive.write(data)
        if digest.hexdigest() != match[2]:
            raise SystemExit('Upload checksum failed')
        if match[1] == 'stage':
            spec = importlib.util.spec_from_file_location('release_store', Path(__file__).with_name('release-store.py'))
            store = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(store)
            info = store.stage(path, match[2])
            print('Release staged: ' + info['version'] + '; service unchanged')
            return
        # The updater bounds each operation and readiness wait itself. An outer
        # hard timeout could SIGKILL it between restoring managed paths.
        result = subprocess.run(['/usr/local/bin/donghuang-update', '--archive', str(path), '--sha256', match[2]])
        raise SystemExit(result.returncode)


if __name__ == '__main__':
    main()
