"""Isolated kernel responses; never writes system audit policy or starts auditd."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux audit adapter')
class AuditAvailability(unittest.TestCase):
    def setUp(self):
        self.linux = Path(__file__).resolve().parents[1] / 'deploy/linux'
        spec = importlib.util.spec_from_file_location('resource_profile', self.linux / 'resource-profile.py')
        self.units = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.units)

    def test_passive_install_and_legacy_audit_boot_dependency(self):
        m = self.units
        template = self.linux / 'donghuang-host.service'
        def wants(unit):
            return [v for line in unit.read_text().splitlines() if line.startswith('Wants=')
                    for v in line[6:].split() if v == m.AUDIT_SOCKET]
        with tempfile.TemporaryDirectory() as folder, patch.object(m.os, 'geteuid', return_value=0), \
                patch.object(m.subprocess, 'run') as query:
            m.HOST_UNIT = Path(folder) / 'host.service'
            m.install_unit(template, False)
            self.assertFalse(wants(m.HOST_UNIT))
            self.assertTrue(any(m.AUDIT_SOCKET in line.split() for line in template.read_text().splitlines()
                                if line.startswith('After=')))
            m.install_unit(template, True)
            query.assert_not_called()
            self.assertEqual(wants(m.HOST_UNIT), [m.AUDIT_SOCKET])
            for load, state, mode, keep in [('loaded','active','static',True),('loaded','active','enabled',False),
                    ('loaded','inactive','disabled',False),('loaded','failed','static',False),
                    ('masked','inactive','masked',False),('not-found','inactive','',False)]:
                with self.subTest(load=load,state=state,mode=mode):
                    old = 'Wants=systemd-journald.service ' + m.AUDIT_SOCKET + '\n'
                    m.HOST_UNIT.write_text(old)
                    info = f'LoadState={load}\nActiveState={state}\nUnitFileState={mode}\n'
                    query.return_value = subprocess.CompletedProcess([], 4 if load=='not-found' else 0, info)
                    m.install_unit(template, False)
                    m.install_unit(template, False)
                    self.assertEqual(wants(m.HOST_UNIT), [m.AUDIT_SOCKET] if keep else [])
                    self.assertEqual(m.HOST_UNIT.stat().st_mode & 0o777, 0o644)
            self.assertTrue(all(c.args[0][:3]==['systemctl','show',m.AUDIT_SOCKET] for c in query.call_args_list))

    def test_unknown_legacy_socket_and_redirect_preserve_original(self):
        m = self.units
        template = self.linux / 'donghuang-host.service'
        with tempfile.TemporaryDirectory() as folder, patch.object(m.os, 'geteuid', return_value=0), \
                patch.object(m.subprocess, 'run') as query:
            m.HOST_UNIT = Path(folder) / 'host.service'
            old = 'Wants=' + m.AUDIT_SOCKET + '\n'
            m.HOST_UNIT.write_text(old)
            query.return_value = subprocess.CompletedProcess([], 1, '')
            with self.assertRaises(subprocess.CalledProcessError):m.install_unit(template, False)
            self.assertEqual(m.HOST_UNIT.read_text(), old)
            target = m.HOST_UNIT
            m.HOST_UNIT = Path(folder) / 'link.service'
            m.HOST_UNIT.symlink_to(target)
            with self.assertRaises(RuntimeError):m.install_unit(template, True)
            self.assertEqual(target.read_text(), old)

    def test_business_owned_directories_and_identity_changes(self):
        src=Path(__file__).resolve().parents[1]/'deploy/linux/audit-refresh.py'
        spec=importlib.util.spec_from_file_location('audit_refresh',src); m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        original_trees=m.SITE_TREES
        self.addCleanup(setattr,m,'DISCOVERY_TREES',m.DISCOVERY_TREES)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);sites=root/'sites';site=sites/'app';site.mkdir(parents=True)
            m.SITE_TREES=(str(sites),)
            m.DISCOVERY_TREES=m.SITE_TREES
            if os.geteuid()==0:os.chown(sites,1001,-1);os.chown(site,1001,-1)
            wanted,rows=m.root_states([], [str(site)],set())
            self.assertEqual(wanted,{str(site)});self.assertEqual(rows[0]['state'],'pending')
            before=m.directory_identity(str(site));site.rename(sites/'old');site.mkdir()
            self.assertNotEqual(before,m.directory_identity(str(site)))
            alias=sites/'alias';alias.symlink_to(site,target_is_directory=True)
            wanted,rows=m.root_states([], [str(alias)],set())
            self.assertFalse(wanted);self.assertEqual(rows[0]['state'],'symlink')
        m.SITE_TREES=original_trees
        m.DISCOVERY_TREES=original_trees+('/usr/share/nginx/html',)
        self.assertTrue(m.allowed_root('/www/orange_backend',True))
        self.assertFalse(m.allowed_root('/www/server/panel',True))
        self.assertTrue(m.allowed_root('/www/server/nginx/html',True))
        self.assertTrue(m.allowed_root('/www/server/stop',True))
        self.assertFalse(m.allowed_root('/www/server/nginx/conf',True))
        self.assertFalse(m.allowed_root('/www/server/stop-other',True))
        self.assertFalse(m.allowed_root('/www/backup',True))
        self.assertFalse(m.allowed_root('/etc',True))

    def test_scope_and_real_rule_shape(self):
        src=Path(__file__).resolve().parents[1]/'deploy/linux/audit-refresh.py'
        spec=importlib.util.spec_from_file_location('audit_refresh',src); m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        p='/var/www/a';key='donghuang_web_write'
        for rule in [f'-w {p} -p wa -k {key}',f'-a always,exit -S all -F dir={p}/ -F perm=wa -F key={key}']:
            self.assertEqual(m.readback_roots(rule),{p})
        for rule in [f'-w {p} -p r -k {key}',f'-w {p} -p wa -k other',f'-a always,exit -S chmod -F dir={p} -F perm=wa -F key={key}',f'-a always,exit -F euid=1 -F dir={p} -F perm=wa -F key={key}']:
            self.assertFalse(m.readback_roots(rule))
        self.assertFalse(m.allowed_root('/var/www/../etc',True)); self.assertFalse(m.allowed_root('/var/www-neighbor',True));self.assertTrue(m.allowed_root('/srv/user',True)); self.assertTrue(m.allowed_root('/srv/user',False))
        self.assertTrue(m.allowed_root('/opt/site/public',True)); self.assertTrue(m.allowed_root('/home/site/public_html',True))
        self.assertTrue(m.allowed_root('/usr/share/nginx/html',True)); self.assertFalse(m.allowed_root('/srv',True)); self.assertFalse(m.allowed_root('/opt',True))

    def test_disabled_fault_and_reenable(self):
        path=Path(__file__).resolve().parents[1]/'deploy/linux/audit-refresh.py'
        spec=importlib.util.spec_from_file_location('audit_refresh',path); m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);m.RULES=d/'rules';m.CONFIG=d/'config';m.PROC=d/'proc';m.STATUS=d/'status';boot=m.PROC/'sys/kernel/random/boot_id';boot.parent.mkdir(parents=True);boot.write_text('fixture-boot')
            calls=[];mode=[0,'enabled 0\nlost 0\n']
            def kernel(args):
                calls.append(args);return subprocess.CompletedProcess(args,mode[0],mode[1] if args==['-s'] else '','')
            with patch.object(sys,'argv',['audit-refresh']),patch.object(m,'run',kernel),patch.object(m.pwd,'getpwnam',side_effect=KeyError()),patch.object(m.pwd,'getpwall',return_value=[]):
                with patch.object(Path,'iterdir',side_effect=AssertionError('unexpected process discovery')):
                    for _ in range(3):m.refresh()
                self.assertEqual(calls,[['-s']]*3);self.assertFalse(m.RULES.exists());report=json.loads(m.STATUS.read_text());self.assertEqual((report['state'],report['lost'],report['rules']),('disabled',None,0))
                for rc,response in [(1,'enabled 0\nlost 0'),(0,'lost 0'),(0,'enabled 0\nenabled 1\nlost 0')]:
                    mode[:]=rc,response;calls.clear()
                    with self.assertRaises(SystemExit):m.refresh()
                    self.assertEqual(calls,[['-s']]);self.assertEqual(json.loads(m.STATUS.read_text())['state'],'error');self.assertFalse(m.RULES.exists())
                mode[:]=0,'enabled 1\nlost 7\n';calls.clear();m.CONFIG.write_text('{"sensors":{"web_roots":[]}}');m.refresh();self.assertEqual(calls,[['-s'],['-l'],['-l'],['-s']]);report=json.loads(m.STATUS.read_text());self.assertEqual((report['state'],report['lost']),('active',7));self.assertTrue(m.RULES.exists())

if __name__=='__main__':unittest.main()
