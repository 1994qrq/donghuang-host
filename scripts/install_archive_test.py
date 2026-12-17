"""Run the extracted installer archive snippet only inside temporary directories.

The original snippet is executed unchanged. Only its parent-directory path and
account lookup are routed to this test's temporary directory and current user;
openat/mkdir/fchown/fchmod/close remain actual Linux operations. No installer or
product service is run.
"""
from pathlib import Path
import ast
import errno
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
INSTALLER=ROOT/'deploy/linux/install.sh'


def archive_snippet():
    text=INSTALLER.read_text(encoding='utf-8')
    matches=re.findall(r'"\$python_bin" -I -c \'(import os,pwd\n.*?^finally: os\.close\(parent\))\'$',text,re.M|re.S)
    if len(matches)!=1 or matches[0].count('os.mkdir("repair-archive"')!=1:
        raise AssertionError('expected one unchanged archive-initialization snippet')
    return matches[0]


@unittest.skipUnless(sys.platform.startswith('linux'),'requires actual Linux dirfd/ownership semantics')
class InstallArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='dh-install-archive-');self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name);self.parent=self.base/'state';self.parent.mkdir()
        self.code=archive_snippet()

    def execute(self):
        import pwd
        real_open=os.open;descriptors=[]
        account=types.SimpleNamespace(pw_uid=os.getuid(),pw_gid=os.getgid())
        def open_in_fixture(path,flags,*args,**kwargs):
            if path=='/var/lib/donghuang-host':path=str(self.parent)
            elif path!='repair-archive' or kwargs.get('dir_fd') not in descriptors:
                raise AssertionError('snippet attempted to open outside its temporary fixture')
            fd=real_open(path,flags,*args,**kwargs);descriptors.append(fd);return fd
        try:
            with patch.object(os,'open',side_effect=open_in_fixture),patch.object(pwd,'getpwnam',return_value=account) as lookup:
                exec(compile(self.code,str(INSTALLER)+':archive-snippet','exec'),{})
                lookup.assert_called_once_with('donghuang-host')
        finally:
            for fd in descriptors:
                with self.assertRaises(OSError) as caught:os.fstat(fd)
                self.assertEqual(caught.exception.errno,errno.EBADF,'installer leaked a pinned directory descriptor')

    def assert_owned_directory(self,path):
        value=path.lstat();self.assertTrue(stat.S_ISDIR(value.st_mode))
        self.assertEqual(stat.S_IMODE(value.st_mode),0o700)
        self.assertEqual((value.st_uid,value.st_gid),(os.getuid(),os.getgid()))

    def test_new_archive_uses_real_dirfd_and_expected_owner_mode(self):
        self.execute();self.assert_owned_directory(self.parent/'repair-archive')

    def test_existing_archive_keeps_content_and_directory_identity(self):
        archive=self.parent/'repair-archive';archive.mkdir(mode=0o755)
        evidence=archive/'retained.json';evidence.write_bytes(b'{"unknown":true,"no_replay":true}\n')
        original=evidence.read_bytes();before=archive.stat()
        self.execute();self.assert_owned_directory(archive)
        self.assertEqual(evidence.read_bytes(),original)
        self.assertEqual((archive.stat().st_dev,archive.stat().st_ino),(before.st_dev,before.st_ino))

    def test_existing_file_is_refused_without_truncation_or_mode_change(self):
        path=self.parent/'repair-archive';path.write_bytes(b'UNCHANGED EVIDENCE\n');path.chmod(0o640)
        before=path.stat()
        with self.assertRaises(OSError):self.execute()
        self.assertEqual(path.read_bytes(),b'UNCHANGED EVIDENCE\n')
        self.assertEqual((path.stat().st_mode,path.stat().st_uid,path.stat().st_gid),(before.st_mode,before.st_uid,before.st_gid))

    def test_archive_symlink_is_refused_and_target_untouched(self):
        target=self.base/'unrelated';target.mkdir(mode=0o755);(target/'sentinel').write_bytes(b'unchanged')
        (self.parent/'repair-archive').symlink_to(target,target_is_directory=True)
        before=target.stat()
        with self.assertRaises(OSError):self.execute()
        self.assertEqual((target/'sentinel').read_bytes(),b'unchanged')
        self.assertEqual((target.stat().st_mode,target.stat().st_uid,target.stat().st_gid),(before.st_mode,before.st_uid,before.st_gid))
        self.assertTrue((self.parent/'repair-archive').is_symlink())

    def test_parent_symlink_is_refused_without_creating_archive(self):
        target=self.base/'real-state';target.mkdir(mode=0o755)
        self.parent.rmdir();self.parent.symlink_to(target,target_is_directory=True);before=target.stat()
        with self.assertRaises(OSError):self.execute()
        self.assertFalse((target/'repair-archive').exists())
        self.assertEqual((target.stat().st_mode,target.stat().st_uid,target.stat().st_gid),(before.st_mode,before.st_uid,before.st_gid))

    def test_three_extracted_inline_imports_ignore_untrusted_cwd(self):
        selected=[]
        for line in INSTALLER.read_text(encoding='utf-8').splitlines():
            if '"$python_bin"' not in line or not any(" -c '"+prefix in line for prefix in
                    ('import runpy,sys;','import json,pathlib,sys;','import pwd,grp,sys;')):continue
            parts=shlex.split(line);index=parts.index('-c');code=parts[index+1]
            if code.startswith(('import runpy,sys;','import json,pathlib,sys;','import pwd,grp,sys;')):
                node=ast.parse(code).body[0];self.assertIsInstance(node,ast.Import)
                selected.append((parts[1:index],ast.get_source_segment(code,node)))
        self.assertEqual(len(selected),3)
        for name in ('json','runpy','pathlib','pwd','grp'):
            (self.base/(name+'.py')).write_text("open('IMPORTED-"+name+"','w').write('harmless fixture')\n")
        for flags,imports in selected:
            with self.subTest(imports=imports):
                self.assertIn('-I',flags)
                result=subprocess.run([sys.executable,*flags,'-c',imports],cwd=self.base,capture_output=True,timeout=10)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                self.assertEqual(list(self.base.glob('IMPORTED-*')),[])


if __name__=='__main__':unittest.main()
