"""Isolated harmless security regressions; never edit system exploit targets."""
import importlib.util,json,os,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]/'deploy/linux'
sys.path.insert(0,str(ROOT))
spec=importlib.util.spec_from_file_location('rc11_security_helper',ROOT/'repair-control.py')
h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)

class SecurityTests(unittest.TestCase):
    def test_system_and_home_configuration_paths_rejected(self):
        for name in ('/usr/lib/test.so','/usr/lib64/test.so','/lib64/loader','/bin/tool','/sbin/tool','/etc/crontab','/etc/cron.d/task','/etc/profile.d/test.sh','/etc/bash.bashrc','/etc/ld.so.preload','/etc/apt/sources.list','/etc/yum.repos.d/repo','/etc/pki/cert','/var/lib/dpkg/status','/root/app.py','/home/operator/.profile','/home/operator/.config/tool/settings','/var/spool/cron/root'):
            with self.subTest(path=name),self.assertRaises(ValueError):h.protected_path(Path(name))

    def test_package_file_owned_denied_and_database_failure_closed(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'config';p.write_text('{}')
            for code,out,err in ((0,b'package: config',b''),(2,b'',b'database broken')):
                with patch.object(h.repair_host,'trusted_program',return_value='/usr/bin/dpkg-query'),patch.object(h.subprocess,'run',return_value=SimpleNamespace(returncode=code,stdout=out,stderr=err)),patch.object(h.Path,'exists',return_value=True):
                    with self.assertRaises(ValueError):h.package_owned_path(p)

    def test_root_command_whitelist_denies_dispatch_and_interpreters(self):
        for argv in (['/usr/bin/awk','BEGIN {system("true")}'],['/usr/bin/sed','-e','e true'],['/usr/bin/systemd-run','/usr/bin/true'],['/usr/bin/nsenter','-t','1','-m','true'],['/usr/bin/tar','--checkpoint-action=exec=true'],['/usr/bin/python3','/safe/script.py'],['/usr/bin/systemctl','restart','x.service'],['/usr/bin/systemctl','is-active','--quiet','--','--root=x.service']):
            with self.subTest(argv=argv),self.assertRaises(ValueError):h.repair_authority.reject_inline_command({'argv':argv})
        h.repair_authority.reject_inline_command({'argv':['/usr/bin/systemctl','is-active','--quiet','--','app.service']})
        h.repair_authority.reject_inline_command({'argv':['/usr/bin/true']})

    def test_forged_console_booleans_cannot_install_host_or_root_policy(self):
        for policy in ({'version':3,'mode':'host_all_in'},{'version':2,'scopes':[{'allow_root_commands':True}]}):
            record={'policy':policy,'preview_id':'a'*32}
            record['preview_sha256']=h.repair_authority.sha(record)
            request={'preview_id':record['preview_id'],'preview_sha256':record['preview_sha256'],'confirmed':True,
                     'root_commands_confirmed':True,'host_all_in_confirmed':True,'root_terminal':True}
            with patch.object(h.repair_policy,'secure_read',return_value=record):
                with self.assertRaisesRegex(ValueError,'root 交互终端'):
                    h.repair_authority.install(h,Path('/not-used'),request)
                record['policy']={'version':2,'scopes':[]}
                with self.assertRaisesRegex(ValueError,'摘要不匹配'):
                    h.repair_authority.install(h,Path('/not-used'),request)

    def test_root_host_binding_refuses_files_before_read_or_mutation(self):
        for name in ('/usr/lib/test.so','/etc/crontab','/etc/profile.d/test.sh','/srv/app/config.json'):
            with tempfile.TemporaryDirectory() as directory,patch.object(h.repair_host,'require_admission'),patch.object(h.repair_policy,'load',return_value=({'managed_business_roots':[]},'fixture')),patch.object(h,'regular_snapshot',side_effect=AssertionError('must not read target')):
                with self.assertRaisesRegex(ValueError,'needs_owner'):
                    h.repair_host.bind_plan(h,{'changes':[{'path':name}],'workspace':'/'},{},Path(directory))

if __name__=='__main__':unittest.main()
