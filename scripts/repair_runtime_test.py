"""Run the real helper in an isolated root-owned tree, never installed paths."""
import json
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,'root Linux helper')
class RuntimePublication(unittest.TestCase):
    def test_local_identity_preserves_nss_priority_and_named_group(self):
        source=Path(__file__).resolve().parents[1]/'deploy/linux/repair_policy.py'
        spec=importlib.util.spec_from_file_location('rc10_identity_fixture',source);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        with tempfile.TemporaryDirectory(prefix='dh-rc10-identity-',dir='/var/lib') as tmp:
            root=Path(tmp)
            (root/'nsswitch.conf').write_text('passwd: files systemd\ngroup: files systemd\n')
            (root/'passwd').write_text('fixture:x:1234:5678:fixture:/nonexistent:/sbin/nologin\n')
            (root/'group').write_text('fixture:x:6789:\n')
            original_open=os.open
            def redirect(path,*args,**kwargs):
                if str(path) in ('/etc/passwd','/etc/group','/etc/nsswitch.conf'):path=root/Path(path).name
                return original_open(path,*args,**kwargs)
            with patch.object(m.os,'open',side_effect=redirect),patch.object(m.pwd,'getpwnam',side_effect=AssertionError('unnecessary NSS')),patch.object(m.grp,'getgrnam',side_effect=AssertionError('unnecessary NSS')):
                self.assertEqual(m.local_account('fixture').pw_gid,5678)
                self.assertEqual(m.local_group('fixture').gr_gid,6789)
            for config in ('passwd: sss files\n','passwd: files [SUCCESS=continue] sss\n'):
                (root/'nsswitch.conf').write_text(config)
                with patch.object(m.os,'open',side_effect=redirect),patch.object(m.pwd,'getpwnam',return_value='directory-service-identity') as lookup:
                    self.assertEqual(m.local_account('fixture'),'directory-service-identity');lookup.assert_called_once_with('fixture')

    def test_sigkill_leaves_jobs_and_only_runtime_views(self):
        source=Path(__file__).resolve().parents[1]/'deploy/linux/repair-control.py'
        with tempfile.TemporaryDirectory(prefix='dh-rc10-runtime-',dir='/var/lib') as tmp:
            root=Path(tmp);state=root/'state';spool=root/'spool';backups=root/'backups';runtime=root/'runtime'
            for path in (state,spool,backups):path.mkdir(mode=0o700)
            job=state/'jobs'/('a'*32);job.mkdir(parents=True,mode=0o700)
            receipt=job/'receipt.json';original=b'{"state":"succeeded","result_known":true,"fixture":"durable"}';receipt.write_bytes(original)
            args=[sys.executable,str(source),'--agent-user','daemon','--state',str(state),'--spool',str(spool),'--backups',str(backups),'--runtime',str(runtime),'--policy',str(root/'absent-policy')]
            for attempt in range(2):
                with (root/'output').open('wb') as log:
                    process=subprocess.Popen(args,stdout=log,stderr=log)
                    try:
                        deadline=time.monotonic()+10
                        while time.monotonic()<deadline:
                            if process.poll() is not None:self.fail((root/'output').read_text())
                            try:
                                ready=json.loads((runtime/'ready').read_bytes());view=json.loads((runtime/'autonomy-policy.json').read_bytes())
                                if ready['pid']==process.pid and view['published_at']>time.time()-10:break
                            except (OSError,ValueError):pass
                            time.sleep(.05)
                        else:self.fail('runtime publication did not become fresh')
                        self.assertEqual(ready['spool'],str(spool))
                        self.assertFalse((state/'ready').exists());self.assertFalse((state/'autonomy-policy.json').exists())
                        self.assertEqual(receipt.read_bytes(),original)
                        self.assertEqual((runtime/'ready').stat().st_mode&0o777,0o640)
                    finally:
                        if process.poll() is None:process.send_signal(signal.SIGKILL)
                        process.wait(timeout=5)
            self.assertEqual(receipt.read_bytes(),original)


if __name__=='__main__':unittest.main()
