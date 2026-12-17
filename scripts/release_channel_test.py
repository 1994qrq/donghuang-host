"""Offline release channel isolation, independent of Git and user settings."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
LINUX = ROOT / 'deploy/linux'


def load(name):
    spec = importlib.util.spec_from_file_location('release_test', LINUX / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Channel(unittest.TestCase):
    @unittest.skipUnless(shutil.which('bash'), 'Bash required')
    def test_only_public_source_baseline_can_migrate_to_signed_stable(self):
        program = '''. ./bootstrap.sh
installed_version_ok v0.1.67
installed_version_ok v0.2.0-local.1
installed_version_ok v0.2.1-local.1
installed_version_ok v12.30.456-local.1
if installed_version_ok v01.2.3-local.1 || installed_version_ok v1.2.3-local.1-local.1; then exit 94; fi
if installed_version_ok v0.2.0-local.2 || installed_version_ok v0.2.1-rc.1; then exit 91; fi
if version_ok v0.2.0-local.1; then exit 92; fi
installed=v0.2.0-local.1
if older v0.2.0 "${installed%-local.1}"; then exit 93; fi
older v0.2.0 v0.2.1
'''
        subprocess.run(['bash','-c',program],cwd=LINUX,check=True,timeout=10)

    def test_local_versions_are_installed_baselines_only(self):
        for base in ('v0.2.0','v0.2.1','v0.2.2','v12.30.456'):
            local=base+'-local.1'
            self.assertLess(self.store.installed_version(local),self.store.installed_version(base))
            with self.assertRaises(ValueError):self.store.version(local)
        self.assertGreater(self.store.installed_version('v0.2.1-local.1'),self.store.installed_version('v0.2.0'))
        for invalid in ('v0.2.1-local.2','v0.2.1-rc.1','v0.02.2-local.1','v1.2.3-local.1-local.1','v1.2.3456789-local.1','dev',None):
            with self.assertRaises(ValueError):self.store.installed_version(invalid)

    def test_local_go_minimum_and_reproducible_release_pin(self):
        for actual,local,release in [('go1.26.11',False,False),('go1.26.12',True,True),
                                     ('go1.26.13',True,False),('go1.27.0',True,False),
                                     ('go1.27rc1',False,False),('devel',False,False)]:
            for version,expected in [('v0.2.1-local.1',local),('v12.30.456-local.1',local),('v0.02.2-local.1',release),('v0.2.1',release)]:
                result=subprocess.run(['bash','scripts/check-go-version.sh','go1.26.12',actual,version],
                                      cwd=ROOT,capture_output=True,timeout=10)
                self.assertEqual(result.returncode==0,expected,(actual,version))

    def setUp(self):
        self.store = load('release-store.py')
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        self.store.ROOT = self.dir
        self.store.arch = lambda: 'amd64'
        self.store.updater = lambda: SimpleNamespace(digest=lambda p: hashlib.sha256(p.read_bytes()).hexdigest())
        self.store.PUBLIC_REPO = 'project/downloads'

    def fixture(self, repo='project/downloads', version='v0.2.1', url=None):
        body = b'test archive'
        digest = hashlib.sha256(body).hexdigest()
        (self.dir / (digest + '.tar.gz')).write_bytes(body)
        data = {'repository': repo, 'version': version, 'arch': 'amd64', 'sha256': digest,
                'release_url': url if url is not None else 'https://github.com/'+repo+'/releases/tag/'+version}
        (self.dir / 'latest.json').write_text(json.dumps(data), encoding='utf-8')
        return data

    def test_local_and_signed_cache_are_not_interchangeable(self):
        official = self.fixture()
        self.assertEqual(self.store.candidate(public=True)[0], official)
        with self.assertRaises(ValueError):
            self.store.candidate()
        local = self.fixture('local', url='')
        self.assertEqual(self.store.candidate()[0], local)
        with self.assertRaises(ValueError):
            self.store.candidate(public=True)
        self.store.PUBLIC_REPO = ''
        with self.assertRaises(ValueError):
            self.store.candidate(public=True)

    def test_previous_binding_wrong_url_and_unsupported_release_are_rejected(self):
        for changes in (dict(repo='previous/channel'),dict(url='https://example.invalid'),dict(version='v0.1.67')):
            self.fixture(**changes)
            with self.subTest(condition=changes), self.assertRaises(ValueError):
                self.store.candidate(public=True)

    def test_manifest_has_a_narrow_output_contract(self):
        expected = self.fixture()
        manifest_path = self.dir/'latest.json'
        manifest_path.write_text(json.dumps(dict(expected, extra_internal_metadata='unused')))
        self.assertEqual(self.store.candidate(public=True)[0], expected)
        for malformed in ([], None, dict(expected,sha256=None), dict(expected,version=7)):
            manifest_path.write_text(json.dumps(malformed))
            with self.assertRaises(ValueError):
                self.store.candidate(public=True)

    @unittest.skipIf(os.name=='nt', 'Linux service worker')
    def test_signed_sync_must_agree_with_the_archive_selected_for_installation(self):
        w=load('update-control.py')
        w.INSTALLED=self.dir/'VERSION'
        w.INSTALLED.write_text('v0.2.0')
        w.INSTALLED.with_name('public-channel').touch()
        w.store=self.store
        manifest=self.fixture()
        with patch.object(w,'save'), patch.object(w,'disk_check',return_value={}), \
                patch.object(w,'observers',return_value=[]), patch.object(w.subprocess,'run') as fetched:
            for version, digest, arch in [('v0.2.1','a'*64,'amd64'), ('v0.2.2',manifest['sha256'],'amd64'),
                                          ('v0.2.1',manifest['sha256'],'arm64'), ('v0.1.67',manifest['sha256'],'amd64')]:
                fetched.return_value=subprocess.CompletedProcess([],0,f'CHANNEL {version} {digest} {arch}\n')
                result=w.inspect_channel(refresh=True)
                self.assertNotIn('candidate',result)
                self.assertIn('error',result)
            fetched.return_value=subprocess.CompletedProcess([],0,f"CHANNEL v0.2.1 {manifest['sha256']} amd64\n")
            self.assertEqual(w.inspect_channel(refresh=True)['candidate'],manifest)

    @unittest.skipUnless(shutil.which('bash'), 'Bash required')
    def test_bash_python_binding_parity_and_no_network_for_unbound_source(self):
        p = self.dir/'bootstrap.sh'
        original = (LINUX / p.name).read_text(encoding='utf-8')
        for name in ('', 'a/b', 'team-name/host.releases', 'user-/a', 'a--b/c', 'org/.', 'a/b/c', 'a/name.git', 'org/x?query', 'org/x#tag', '-a/b', 'org/name%20x'):
            text,n = re.subn("(?m)^readonly RELEASE_REPOSITORY='[^']*'$", "readonly RELEASE_REPOSITORY='"+name+"'",original)
            self.assertEqual(n,1)
            p.write_bytes(text.encode())
            command = '. ./bootstrap.sh\nrelease_repository'
            result = subprocess.run(['bash','-c',command],cwd=self.dir,capture_output=True,timeout=10,
                                    env=dict(os.environ,RELEASE_REPOSITORY='untrusted/override'))
            accepted = name in ('a/b','team-name/host.releases')
            self.assertEqual(result.returncode==0,accepted, name)
            self.assertEqual(self.store.public_repository(p),name if accepted else '')
            if accepted:
                self.assertEqual(result.stdout.strip().decode(),'https://github.com/'+name)
            elif not name:
                cmd = '''. ./bootstrap.sh
read_platform() { dh_os=Linux; arch=amd64; }
fetch() { exit 97; }
trusted_command_paths() { exit 98; }
install_main --check'''
                result = subprocess.run(['bash','-c',cmd],cwd=self.dir,capture_output=True,timeout=10)
                self.assertEqual(result.returncode,1)
                self.assertIn(b'No release repository configured',result.stderr)

    @unittest.skipIf(os.name=='nt', 'Linux service worker')
    def test_unbound_install_clears_old_offer_without_fetching(self):
        w=load('update-control.py')
        w.INSTALLED=self.dir/'VERSION'
        w.INSTALLED.write_text('v0.2.0')
        w.INSTALLED.with_name('public-channel').touch()
        w.store.ROOT=self.dir
        w.store.PUBLIC_REPO=''
        self.fixture()
        with patch.object(w,'save') as save, patch.object(w.subprocess,'run') as fetch:
            channel=w.inspect_channel(refresh=True)
            self.assertNotIn('candidate',channel)
            self.assertIn('未绑定', channel['source'])
            self.assertIn('error',channel)
            self.assertEqual(channel['manifest_stamp'],w.manifest_stamp())
            save.assert_called_once_with('channel.json',channel)
            fetch.assert_not_called()


if __name__=='__main__':
    unittest.main()
