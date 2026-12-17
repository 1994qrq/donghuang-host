"""Harmless repair samples in temporary directories; never touch a live app."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform == 'linux', 'native Linux dirfd and process-group execution')
class RepairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=Path(__file__).resolve().parents[1]/'deploy/linux/repair-control.py'
        spec=importlib.util.spec_from_file_location('repair_control',path)
        cls.helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(cls.helper)

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='dh-repair-lab-')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/'app';self.root.mkdir()
        self.file=self.root/'app.txt';self.file.write_text('old harmless sample\n')
        self.backup=Path(self.temp.name)/'backup';self.backup.mkdir()
        state=Path(self.temp.name)/'state'
        self.job=state/'jobs'/('a'*32);self.job.mkdir(parents=True)
        state_patch=patch.object(self.helper,'STATE',state);state_patch.start();self.addCleanup(state_patch.stop)
        self.plan={'title':'fix harmless lab sample','workspace':str(self.root),'backup_paths':[str(self.file)],'changes':[{'path':str(self.file),'before_sha256':hashlib.sha256(self.file.read_bytes()).hexdigest(),'content':'fixed harmless sample\n'}],'commands':[],'restart_units':[],'verify':[{'argv':['/usr/bin/true'],'cwd':str(self.root),'timeout_seconds':3}],'rollback_boundary':'Files only; no real services or databases'}

    def test_backup_patch_and_verify_real_files(self):
        facts=self.helper.inspect(self.plan,self.backup)
        receipt=self.helper.execute(self.plan,self.job,facts['inventory_hash'],self.backup)
        self.assertEqual(receipt['state'],'succeeded')
        self.assertEqual(self.file.read_text(),'fixed harmless sample\n')
        self.assertTrue(receipt['backup_verified'])
        manifest=json.loads((self.backup/self.job.name/'manifest.json').read_text())
        self.assertEqual(manifest['files'][0]['sha256'],self.plan['changes'][0]['before_sha256'])

    def test_file_changes_between_preview_and_execution_refused(self):
        facts=self.helper.inspect(self.plan,self.backup);self.file.write_text('modified after preview')
        with self.assertRaises(ValueError):self.helper.execute(self.plan,self.job,facts['inventory_hash'],self.backup)
        self.assertFalse((self.backup/self.job.name).exists())

    def test_insufficient_disk_refuses_before_write(self):
        with patch.object(self.helper.shutil,'disk_usage',return_value=shutil._ntuple_diskusage(100,99,1)):
            with self.assertRaisesRegex(ValueError,'空间不足'):self.helper.inspect(self.plan,self.backup)
        self.assertEqual(self.file.read_text(),'old harmless sample\n')

    def test_permission_failure_refuses(self):
        with patch.object(self.helper.os,'access',return_value=False),patch.object(self.helper,'package_owned_path'):
            with self.assertRaisesRegex(ValueError,'权限'):self.helper.inspect(self.plan,self.backup)

    def test_symlink_and_unbacked_target_refused(self):
        link=self.root/'link';link.symlink_to(self.file)
        self.plan['backup_paths']=[str(link)]
        with self.assertRaisesRegex(ValueError,'符号链接'):self.helper.inspect(self.plan,self.backup)
        self.plan['backup_paths']=[str(self.file)];self.plan['changes'][0]['path']=str(self.root/'unbacked')
        with self.assertRaisesRegex(ValueError,'备份范围'):self.helper.inspect(self.plan,self.backup)

    def test_command_failure_keeps_verified_backup_and_truthful_receipt(self):
        self.plan['commands']=[{'argv':['/usr/bin/false'],'cwd':str(self.root),'timeout_seconds':3}]
        facts=self.helper.inspect(self.plan,self.backup)
        r=self.helper.execute(self.plan,self.job,facts['inventory_hash'],self.backup)
        self.assertEqual(r['state'],'failed');self.assertEqual(r['phase'],'commands');self.assertFalse(r['verified']);self.assertTrue(r['backup_verified'])
        self.assertTrue((self.backup/self.job.name/'files.tar').is_file())

    def test_timeout_kills_own_process_group(self):
        Path(self.temp.name).chmod(0o755)
        self.plan['commands']=[{'argv':['/usr/bin/sleep','5'],'cwd':str(self.root),'timeout_seconds':1,'run_as':'daemon'}]
        facts=self.helper.inspect(self.plan,self.backup);r=self.helper.execute(self.plan,self.job,facts['inventory_hash'],self.backup)
        self.assertEqual(r['state'],'failed');self.assertIn('超时',r['error'])

    def test_restore_is_a_new_plan_and_preserves_pre_restore_files(self):
        facts=self.helper.inspect(self.plan,self.backup);receipt=self.helper.execute(self.plan,self.job,facts['inventory_hash'],self.backup)
        self.helper.atomic(self.job/'receipt.json',receipt)
        self.plan.update(restore_backup_id=self.job.name,changes=[],commands=[])
        second=Path(self.temp.name)/('b'*32);second.mkdir()
        facts=self.helper.inspect(self.plan,self.backup);r=self.helper.execute(self.plan,second,facts['inventory_hash'],self.backup)
        self.assertEqual(r['state'],'succeeded');self.assertEqual(self.file.read_text(),'old harmless sample\n')
        self.assertTrue((self.backup/second.name/'files.tar').is_file())

    def test_forged_approval_is_refused(self):
        raw=json.dumps(self.plan);request={'plan_json':raw,'plan_sha256':hashlib.sha256(raw.encode()).hexdigest(),'operation':'execute','confirmed_sha256':'forged','preview_id':'f'*32,'approved_until':0}
        with self.assertRaises(Exception):self.helper.process(self.job,self.backup,envelope=request)
        self.assertEqual(self.file.read_text(),'old harmless sample\n')

    def test_root_preview_approval_can_only_execute_once(self):
        state=Path(self.temp.name)/'state'
        preview_id='c'*32
        preview=state/'jobs'/preview_id;preview.mkdir(parents=True)
        raw=json.dumps(self.plan);sha=hashlib.sha256(raw.encode()).hexdigest()
        request={'plan_json':raw,'plan_sha256':sha,'operation':'inspect'}
        (preview/'request.json').write_text(json.dumps(request))
        with patch.object(self.helper,'STATE',state):
            self.helper.process(preview,self.backup,envelope=request)
            prepared=json.loads((preview/'receipt.json').read_text())
            execution=dict(request,operation='execute',preview_id=preview_id,confirmed_sha256=sha,inventory_hash=prepared['inventory_hash'],approved_until=time.time()+60)
            self.helper.process(self.job,self.backup,envelope=execution)
            self.assertEqual(json.loads((self.job/'receipt.json').read_text())['state'],'succeeded')
            self.assertTrue((preview/'consumed').is_file())
            second=state/'jobs'/('d'*32);second.mkdir()
            with self.assertRaises(FileExistsError):self.helper.process(second,self.backup,envelope=execution)

    def test_exact_edit_preserves_other_lines_and_extended_attributes(self):
        self.file.write_text('secret=local-only\nvalue=old\n')
        os.setxattr(self.file,'user.donghuang-lab',b'preserve')
        self.plan['changes']=[{'path':str(self.file),'before_sha256':hashlib.sha256(self.file.read_bytes()).hexdigest(),'edits':[{'old':'value=old','new':'value=fixed'}]}]
        facts=self.helper.inspect(self.plan,self.backup)
        r=self.helper.execute(self.plan,self.job,facts['inventory_hash'],self.backup)
        self.assertEqual(r['state'],'succeeded');self.assertIn('secret=local-only',self.file.read_text());self.assertIn('value=fixed',self.file.read_text())
        self.assertEqual(os.getxattr(self.file,'user.donghuang-lab'),b'preserve')

    def test_edits_reject_ambiguous_context_and_hidden_values(self):
        self.file.write_text('a a')
        self.plan['changes']=[{'path':str(self.file),'before_sha256':hashlib.sha256(self.file.read_bytes()).hexdigest(),'edits':[{'old':'a','new':'fixed'}]}]
        with self.assertRaisesRegex(ValueError,'唯一'):self.helper.inspect(self.plan,self.backup)
        self.plan['changes'][0]['edits']=[{'old':'a a','new':'[已隐藏]'}]
        with self.assertRaisesRegex(ValueError,'脱敏'):self.helper.inspect(self.plan,self.backup)


if __name__=='__main__':unittest.main()
