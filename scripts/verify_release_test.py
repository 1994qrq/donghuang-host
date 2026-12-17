"""Signed fixture only. Does not fetch, install or use the release signing key."""
import hashlib
import importlib.util
import io
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location('verify', Path(__file__).with_name('verify_release.py'))
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def sha(body):
    return hashlib.sha256(body).hexdigest()


@unittest.skipUnless(shutil.which('openssl'), 'OpenSSL is needed for the signed fixture')
class ReleaseVerification(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.key = self.root / 'fixture.key'
        self.openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', self.key)
        trusted = self.root / 'trusted-entry.sh'
        trusted.write_bytes(self.openssl('ec', '-in', self.key, '-pubout'))
        self.patch = patch.object(verify, 'BOOTSTRAP', trusted)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def openssl(self, *args):
        return subprocess.run(['openssl', *args], check=True, capture_output=True, timeout=15).stdout

    def make(self, change=None):
        rows = ['v0.2.0']
        for arch, machine in verify.ARCHES.items():
            prefix = 'donghuang-host-linux-' + arch
            elf = bytearray(64)
            elf[:6] = b'\x7fELF\x02\x01'
            struct.pack_into('<H', elf, 18, machine)
            files = {'ARCH': (arch + '\n').encode(), 'VERSION': b'v0.2.0\n', 'LICENSE': b'fixture',
                     'donghuang-host': bytes(elf), 'install.sh': b'fixture', 'bootstrap.sh': b'fixture',
                     'THIRD_PARTY_NOTICES': b'fixture'}
            if arch == 'amd64' and change == 'wrong_machine':
                files['donghuang-host'] = bytes(64)
            manifest = ''.join(sha(value) + '  ' + name + '\n' for name, value in files.items()).encode()
            if arch == 'amd64' and change == 'duplicate_checksum':
                manifest += manifest.splitlines(keepends=True)[0]
            if arch == 'amd64' and change == 'changed_payload':
                files['install.sh'] = b'changed'
            files['SHA256SUMS'] = manifest
            package = self.root / (prefix + '.tar.gz')
            with tarfile.open(package, 'w:gz') as archive:
                for filename, body in files.items():
                    member = tarfile.TarInfo(prefix + '/' + filename)
                    member.size = len(body)
                    archive.addfile(member, io.BytesIO(body))
                if arch == 'amd64' and change == 'duplicate_file':
                    archive.addfile(member, io.BytesIO(body))
            rows.append(f'{arch} {sha(package.read_bytes())} {package.stat().st_size} {sha(manifest)}')
        channel = self.root / 'CHANNEL'
        channel.write_text('\n'.join(rows) + '\n', encoding='ascii', newline='\n')
        self.openssl('dgst', '-sha256', '-sign', self.key, '-out', self.root / 'CHANNEL.sig', channel)

    def test_exact_version_and_requested_architecture(self):
        self.make()
        self.assertEqual(set(verify.verify(self.root, 'v0.2.0', verify.ARCHES)['packages']), {'amd64', 'arm64'})
        (self.root / 'donghuang-host-linux-arm64.tar.gz').unlink()
        self.assertEqual(list(verify.verify(self.root, 'v0.2.0', ['amd64'])['packages']), ['amd64'])
        with self.assertRaises(FileNotFoundError):
            verify.verify(self.root, 'v0.2.0', verify.ARCHES)
        for wanted in ('v0.2.1', 'v0.1.67', 'v0.2.0-local.1'):
            with self.subTest(version=wanted), self.assertRaises(ValueError):
                verify.verify(self.root, wanted, ['amd64'])

    def test_signed_inconsistent_archive_rejected(self):
        for category in ('wrong_machine', 'duplicate_checksum', 'changed_payload', 'duplicate_file'):
            with self.subTest(category=category):
                self.make(category)
                with self.assertRaises(ValueError):
                    verify.verify(self.root, 'v0.2.0', verify.ARCHES)

    def test_signature_and_outer_hash(self):
        self.make()
        file = self.root / 'donghuang-host-linux-amd64.tar.gz'
        blob = file.read_bytes()
        file.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            verify.verify(self.root, 'v0.2.0', ['amd64'])
        channel = self.root / 'CHANNEL'
        channel.write_bytes(channel.read_bytes().replace(b'v0.2.0', b'v0.2.1'))
        with self.assertRaisesRegex(ValueError, 'signature'):
            verify.verify(self.root, 'v0.2.1', ['amd64'])


if __name__ == '__main__':
    unittest.main()
