#!/usr/bin/env python3
"""Verify downloaded stable release archives offline, without executing their contents."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / 'deploy/linux/bootstrap.sh'
MAX_ARCHIVE = 128 << 20
MAX_UNPACKED = 256 << 20
ARCHES = {'amd64': 62, 'arm64': 183}
STABLE = re.compile(r'v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})')
ROW = re.compile(r'(amd64|arm64) ([a-f0-9]{64}) ([1-9][0-9]{0,8}) ([a-f0-9]{64})')
MEMBER = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,80}')


def require(ok, error):
    if not ok:
        raise ValueError(error)


def local_file(path, maximum):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum, 'Invalid input type or size')
    stream = path.open('rb')
    if not os.path.samestat(info, os.fstat(stream.fileno())):
        stream.close()
        raise ValueError('Input changed while opening')
    return stream


def small(path, maximum):
    with local_file(path, maximum) as stream:
        data = stream.read(maximum + 1)
    require(0 < len(data) <= maximum, 'Input changed during read')
    return data


def public_key():
    keys = re.findall(rb'-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----', small(BOOTSTRAP, 64 << 10), re.S)
    require(len(keys) == 1, 'Trusted installation entry must supply one public key')
    return keys[0] + b'\n'


def verify_signature(channel, signature):
    # Both channel and signature are bounded, already-read bytes. Never accept a
    # key from the archive being verified, or a key via an environment variable.
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / 'public.pem'
        sig = Path(tmp) / 'signature.der'
        key.write_bytes(public_key())
        sig.write_bytes(signature)
        result = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(key), '-signature', str(sig)],
                                input=channel, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        require(result.returncode == 0, 'Release signature failed')


def parse_channel(body, expected):
    version = STABLE.fullmatch(expected)
    require(version and tuple(map(int, version.groups())) >= (0, 2, 0), 'Expected a stable release >= v0.2.0')
    rows = body.decode('ascii').split('\n')
    require(len(rows) == 4 and not rows[-1] and rows[0] == expected, 'Wrong version or channel layout')
    packages = {}
    for arch, row in zip(ARCHES, rows[1:3]):
        fields = ROW.fullmatch(row)
        require(fields and fields[1] == arch and int(fields[3]) <= MAX_ARCHIVE, 'Invalid architecture, digest or size')
        packages[arch] = {'sha256': fields[2], 'size': int(fields[3]), 'manifest_sha256': fields[4]}
    return packages


def inner_manifest(data):
    out = {}
    for row in data.decode('ascii').splitlines():
        match = re.fullmatch(r'([a-f0-9]{64}) [ *]([a-zA-Z0-9][a-zA-Z0-9._-]{0,80})', row)
        require(match and match[2] not in out and match[2] != 'SHA256SUMS', 'Invalid or duplicate checksum')
        out[match[2]] = match[1]
    return out


def verify_archive(path, version, arch, signed):
    prefix = 'donghuang-host-linux-' + arch + '/'
    hashes, checks, total = {}, {}, 0
    with local_file(path, MAX_ARCHIVE) as stream:
        before = os.fstat(stream.fileno())
        require(before.st_size == signed['size'], 'Archive size mismatch')
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
        require(digest.hexdigest() == signed['sha256'], 'Archive SHA-256 mismatch')
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode='r|gz') as archive:
            for entry in archive:
                name = entry.name.removeprefix(prefix)
                total += entry.size
                require(entry.name == prefix + name and MEMBER.fullmatch(name) and entry.isreg()
                        and name not in hashes and len(hashes) < 96 and entry.size >= 0 and total <= MAX_UNPACKED,
                        'Invalid archive layout')
                with archive.extractfile(entry) as member:
                    if name == 'SHA256SUMS':
                        require(entry.size <= 16384, 'Checksum list too large')
                        data = member.read()
                        checks = inner_manifest(data)
                        hashes[name] = hashlib.sha256(data).hexdigest()
                        continue
                    head = member.read(64)
                    if name == 'donghuang-host':
                        require(len(head) == 64 and head[:6] == b'\x7fELF\x02\x01'
                                and struct.unpack_from('<H', head, 18)[0] == ARCHES[arch], 'ELF architecture mismatch')
                    if name in ('VERSION', 'ARCH'):
                        expected = version if name == 'VERSION' else arch
                        require(entry.size == len(head) and head == (expected + '\n').encode('ascii'), 'Package metadata mismatch')
                    digest = hashlib.sha256(head)
                    for block in iter(lambda: member.read(1 << 20), b''):
                        digest.update(block)
                    hashes[name] = digest.hexdigest()
        after = path.lstat()
        require(os.path.samestat(before, after) and before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns,
                'Archive changed during verification')
    require(hashes.pop('SHA256SUMS', None) == signed['manifest_sha256'] and checks == hashes, 'File manifest mismatch')
    require({'ARCH', 'VERSION', 'donghuang-host', 'install.sh', 'bootstrap.sh', 'LICENSE', 'THIRD_PARTY_NOTICES'} <= hashes.keys(),
            'Missing release files')
    return hashes


def verify(directory, version, requested):
    channel = small(directory / 'CHANNEL', 4096)
    signature = small(directory / 'CHANNEL.sig', 512)
    verify_signature(channel, signature)
    expected = parse_channel(channel, version)
    result = {'version': version, 'channel_sha256': hashlib.sha256(channel).hexdigest(), 'packages': {}}
    for arch in requested:
        path = directory / ('donghuang-host-linux-' + arch + '.tar.gz')
        files = verify_archive(path, version, arch, expected[arch])
        result['packages'][arch] = {**expected[arch], 'files': len(files) + 1, 'elf_sha256': files['donghuang-host']}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='Local CHANNEL, CHANNEL.sig and Linux archives')
    parser.add_argument('--version', required=True, help='Exact expected stable version')
    parser.add_argument('--arch', choices=[*ARCHES, 'all'], default='all')
    args = parser.parse_args()
    try:
        result = verify(args.directory, args.version, ARCHES if args.arch == 'all' else [args.arch])
    except (OSError, ValueError, EOFError, tarfile.TarError, subprocess.SubprocessError) as error:
        print('Verification failed:', str(error) if type(error) is ValueError else type(error).__name__, file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
