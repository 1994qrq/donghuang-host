"""Harmless native root integration tests for console-managed authorization."""
import copy
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import socket
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'isolated Linux root required')
class AuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Model an installed root-owned helper, even on CI where checkout files
        # belong to the runner. Do not relax production ownership checks.
        cls.helper_copy = tempfile.TemporaryDirectory(prefix='dh-authority-code-', dir='/var/lib')
        directory = Path(cls.helper_copy.name); directory.chmod(0o755)
        sources=Path(__file__).resolve().parents[1]/'deploy/linux'
        for path in [*sources.glob('*.py'),sources/'repair-package-rules.json']:
            destination = directory / path.name
            shutil.copyfile(path, destination); destination.chmod(0o644)
        source = directory / 'repair-control.py'
        spec = importlib.util.spec_from_file_location('authority_test_helper', source)
        cls.h = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.h)
        cls.m = cls.h.repair_authority

    @classmethod
    def tearDownClass(cls):
        cls.helper_copy.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='dh-authority-', dir='/var/lib')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name); self.base.chmod(0o755)
        self.app = self.base / 'app'; self.app.mkdir()
        self.file = self.app / 'config.json'; self.file.write_text('{"secure":false}')
        self.state = self.base / 'state'; (self.state / 'jobs').mkdir(parents=True)
        self.spool = self.base / 'agent' / 'repair-jobs'; self.spool.mkdir(parents=True)
        self.backups = self.base / 'backups'; self.backups.mkdir()
        isolation = self.base / 'isolation'; isolation.mkdir()
        for name, value in [('STATE', self.state), ('SPOOL', self.spool), ('BACKUPS', self.backups), ('SERVICE_STATE', isolation), ('AGENT_UID', None), ('AGENT_GID', None)]:
            p = patch.object(self.h, name, value); p.start(); self.addCleanup(p.stop)
        p = patch.object(self.h.repair_policy, 'POLICY', self.base / 'policy.json'); p.start(); self.addCleanup(p.stop)
        listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen(100)
        self.addCleanup(listener.close)
        self.form = {'days': 30, 'scopes': [{'id': 'app', 'label': 'Isolated test', 'workspace': str(self.app),
            'run_as': 'nobody', 'verify_as': 'daemon', 'edit_paths': [str(self.file)],
            'checks': [{'kind': 'json', 'path': str(self.file)}],
            'health_checks': [{'kind': 'tcp', 'port': listener.getsockname()[1]}]}]}
        self.counter = 0

    def job(self):
        self.counter += 1
        job = self.state / 'jobs' / ('%032x' % self.counter)
        job.mkdir()
        return job

    def preview(self, form=None):
        job = self.job()
        result = self.m.preview(self.h, job, form or self.form)
        self.h.atomic(job / 'receipt.json', result)
        return result

    def install(self, preview=None, **overrides):
        p = preview or self.preview()
        request = {'preview_id': p['preview_id'], 'preview_sha256': p['preview_sha256'], 'confirmed': True}
        request.update(overrides)
        return self.m.install(self.h, self.job(), request)

    def test_native_preview_install_execute_and_revoke_preserves_original_checker(self):
        preview = self.preview()
        self.assertTrue(all(r['passed'] for r in preview['reports'][0]['trial_results']))
        result = self.install(preview)
        policy, digest = self.h.repair_policy.load(self.h)
        self.assertEqual(policy['version'], 2)
        scope = policy['scopes'][0]
        verify = scope['validators'] + scope['health_checks']
        check_paths = [Path(arg) for cmd in verify for arg in cmd['argv'][2:]]
        for path in check_paths:
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            self.assertEqual(path.stat().st_gid, self.h.pwd.getpwnam('daemon').pw_gid)
        control = {'enabled': True, 'revision': 'run-1', 'policy_sha256': digest, 'scopes': ['app']}
        self.h.atomic(self.spool.parent / 'autonomy-control.json', control)
        job = self.job(); (self.spool / job.name).mkdir()
        plan = {'title': 'Harmless config update', 'workspace': str(self.app), 'backup_paths': [str(self.file)],
                'changes': [{'path': str(self.file), 'before_sha256': self.h.digest(self.file), 'content': '{"secure":true}'}],
                'commands': [], 'restart_units': [], 'verify': verify, 'rollback_boundary': 'file only'}
        raw = json.dumps(plan)
        request = {'operation': 'autonomous', 'plan_json': raw, 'plan_sha256': self.h.hashlib.sha256(raw.encode()).hexdigest(),
                   'policy_sha256': digest, 'control_revision': 'run-1', 'scope_id': 'app', 'case_key': 'a'*64,
                   'evidence_sha256': 'b'*64, 'evidence_at': time.time()}
        self.h.atomic(self.spool / job.name / 'request.json', request)
        self.h.process(job, self.backups, request)
        receipt = json.loads((job/'receipt.json').read_text())
        self.assertEqual(receipt['state'], 'succeeded', receipt)
        self.assertEqual(json.loads(self.file.read_text()), {'secure': True})
        self.assertTrue(receipt['backup_verified'])
        self.m.revoke(self.h, self.job().name)
        self.assertFalse(self.h.repair_policy.POLICY.exists())
        for command in verify:
            self.h.run_command(command, Path(command['cwd']), run_as='daemon')
        self.assertTrue(all(p.exists() for p in check_paths))
        with self.assertRaises(FileNotFoundError): self.h.repair_policy.Authorization(self.h, plan, request, job)

    def test_replay_and_changed_target_are_rejected(self):
        p = self.preview(); self.file.write_text('{"changed":true}')
        with self.assertRaisesRegex(ValueError, '发生变化'): self.install(p)
        p = self.preview(); self.install(p)
        with self.assertRaises((ValueError, FileExistsError)): self.install(p)

    def test_expired_preview_and_body_injection_rejected(self):
        p = self.preview()
        with patch.object(self.m.time, 'time', return_value=p['expires_at']+1):
            with self.assertRaisesRegex(ValueError, '过期'): self.install(p)
        job = self.job()
        with self.assertRaisesRegex(ValueError, '未支持字段'):
            self.m.process(self.h, job, {'id': job.name, 'operation': 'policy_install', 'form': self.form})

    def test_failure_review_is_exact_and_survives_renewal(self):
        failures = [{'job_id': 'c'*32, 'scope_id': 'app', 'state': 'failed', 'time': time.time()}]
        self.h.atomic(self.state/'autonomy-ledger.json', failures)
        p = self.preview()
        with self.assertRaisesRegex(ValueError, '逐项复核'): self.install(p)
        with self.assertRaisesRegex(ValueError, '逐项复核'): self.install(p, acknowledged_failures=['d'*32])
        self.install(p, acknowledged_failures=['c'*32])
        self.assertEqual(self.m.unacknowledged_failures(self.h), [])
        failures.append({'job_id': 'e'*32, 'scope_id': 'app', 'state': 'claimed', 'time': time.time()})
        self.h.atomic(self.state/'autonomy-ledger.json', failures)
        self.assertEqual([r['job_id'] for r in self.m.unacknowledged_failures(self.h)], ['e'*32])
        p = self.preview(); self.m.revoke(self.h, self.job().name)
        with self.assertRaisesRegex(ValueError, '发生变化'): self.install(p, acknowledged_failures=['e'*32])

    def test_ledger_change_requires_fresh_preview(self):
        p = self.preview()
        self.h.atomic(self.state/'autonomy-ledger.json', [{'job_id':'f'*32, 'state':'failed', 'time':time.time()}])
        with self.assertRaisesRegex(ValueError, '执行账本'): self.install(p)

    def test_no_aba_or_old_grant_after_revoke_and_reenroll(self):
        self.install(); old, old_sha = self.h.repair_policy.load(self.h)
        self.m.revoke(self.h, self.job().name)
        self.install(); new, new_sha = self.h.repair_policy.load(self.h)
        self.assertNotEqual(old_sha, new_sha)
        self.assertGreater(new['authority_generation'], old['authority_generation'])
        self.h.atomic(self.h.repair_policy.POLICY, old)
        with self.assertRaisesRegex(ValueError, '事务版本'): self.h.repair_policy.load(self.h)

    def test_interrupted_transaction_fails_closed_and_can_be_repreviewed(self):
        p = self.preview(); atomic = self.h.atomic
        def failure(path, value):
            if path == self.h.repair_policy.POLICY: raise OSError('simulated crash')
            return atomic(path, value)
        with patch.object(self.h, 'atomic', side_effect=failure):
            with self.assertRaises(OSError): self.install(p)
        self.assertTrue(self.m.state(self.h)['pending'])
        self.install()
        self.assertFalse(self.m.state(self.h)['pending'])
        self.h.repair_policy.load(self.h)

    def test_nonroot_verifier_no_permission_is_not_fixed_by_chmod(self):
        self.file.chmod(0o600)
        with self.assertRaisesRegex(ValueError, '未通过'): self.preview()
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)

    def test_symlink_protected_path_and_unknown_fields(self):
        cases = []
        wrong = copy.deepcopy(self.form); wrong['scopes'][0]['workspace']='/etc'; cases.append(wrong)
        wrong = copy.deepcopy(self.form); wrong['scopes'][0]['surprise']=True; cases.append(wrong)
        link = self.app/'link.json'; link.symlink_to(self.file)
        wrong = copy.deepcopy(self.form); wrong['scopes'][0]['edit_paths']=[str(link)]; cases.append(wrong)
        for form in cases:
            with self.subTest(form=form), self.assertRaises(ValueError): self.preview(form)

    def test_inline_and_dynamic_root_commands_rejected(self):
        for argv in [['/usr/bin/python3','-c','pass'], ['/usr/bin/bash','-c','true'], ['/usr/bin/env','python3'], ['/usr/bin/node','--eval=1']]:
            with self.subTest(argv=argv), self.assertRaises(ValueError): self.m.reject_inline_command({'argv':argv})

    def test_publish_processes_do_not_overwrite_new_authority(self):
        self.install()
        def publish_loop():
            for _ in range(10): self.h.repair_policy.publish(self.h)
        process = multiprocessing.get_context('fork').Process(target=publish_loop)
        process.start()
        self.m.revoke(self.h, self.job().name)
        process.join(20)
        self.assertEqual(process.exitcode, 0)
        view = json.loads((self.state/'autonomy-policy.json').read_text())
        self.assertFalse(view['available'])
        self.assertEqual(view['management']['transaction']['generation'], 2)

    def test_native_http_urls_and_check_inputs_fail_closed(self):
        checker = self.m.native_checker()
        for url in ['https://example.com', 'http://127.0.0.1/a?command=test', 'http://user@127.0.0.1', 'http://127.0.0.2/']:
            with self.subTest(url=url), self.assertRaises(ValueError): checker.health_url(url)
        checker.check({'kind':'json','path':str(self.file)})
        self.file.write_text('not-json')
        with self.assertRaises(ValueError): checker.check({'kind':'json','path':str(self.file)})

    def test_revoke_works_with_corrupt_ledger_and_state(self):
        self.install()
        (self.state/'autonomy-ledger.json').write_text('broken')
        (self.state/'authorization-state.json').write_text('broken')
        result = self.m.revoke(self.h, self.job().name)
        self.assertTrue(result['revoked'])
        self.assertTrue(self.m.state(self.h)['revoked'])
        view = json.loads((self.state/'autonomy-policy.json').read_text())
        self.assertFalse(view['available'])
        self.assertEqual(view['management']['version'], 1)

    def test_cross_scope_implicit_input_and_later_input_change_rejected(self):
        self.install(); policy, _ = self.h.repair_policy.load(self.h)
        scope = policy['scopes'][0]
        scope['pinned_inputs'][str(self.file)] = self.h.digest(self.file)
        with self.assertRaisesRegex(ValueError, '任何自主业务范围'): self.h.repair_policy.validate(self.h, policy)
        scope['pinned_inputs'].pop(str(self.file))
        pinned = self.base/'independent.json'; pinned.write_text('{}')
        scope['pinned_inputs'][str(pinned)] = self.h.digest(pinned)
        self.h.repair_policy.validate(self.h, policy)
        pinned.write_text('{"changed":true}')
        with self.assertRaisesRegex(ValueError, '摘要发生变化'): self.h.repair_policy.validate(self.h, policy)

    def test_committed_install_survives_display_cache_failure_and_reconciles(self):
        p = self.preview(); job = self.job(); atomic = self.h.atomic
        request = {'id':job.name,'operation':'policy_install','preview_id':p['preview_id'], 'preview_sha256':p['preview_sha256'],'confirmed':True}
        self.h.atomic(job/'request.json',request)
        def failure(path, value):
            if path.name == 'authorization-form.json': raise OSError('simulated display write failure')
            return atomic(path,value)
        with patch.object(self.h,'atomic',side_effect=failure): result=self.m.install(self.h,job,request)
        self.assertTrue(result['installed']);self.assertTrue(result['warning'])
        recovered=self.m.interrupted_receipt(self.h,job)
        self.assertTrue(recovered['installed']);self.assertFalse(recovered['autonomy_enabled'])

    def test_cli_enrollment_cannot_bypass_ttl_or_verifier_trials(self):
        self.install(); policy,_=self.h.repair_policy.load(self.h)
        policy['expires_at']=time.time()+31*86400
        with self.assertRaisesRegex(ValueError,'30 天'):self.m.preview(self.h,self.job(),policy=policy)
        policy['expires_at']=time.time()+86400
        self.file.chmod(0o600)
        with self.assertRaises(ValueError):self.m.preview(self.h,self.job(),policy=policy)

    def test_managed_state_loss_does_not_restore_legacy_grants(self):
        self.install(); policy,_=self.h.repair_policy.load(self.h)
        policy['version']=1
        self.h.atomic(self.h.repair_policy.POLICY,policy)
        (self.state/'authorization-state.json').unlink()
        with self.assertRaisesRegex(ValueError,'事务记录丢失'):self.h.repair_policy.load(self.h)
        self.assertTrue(self.m.revoke(self.h,self.job().name)['revoked'])

    def test_corrupt_display_form_does_not_invalidate_authority(self):
        self.install()
        (self.state/'authorization-form.json').write_text('broken')
        self.h.repair_policy.publish(self.h)
        view=json.loads((self.state/'autonomy-policy.json').read_text())
        self.assertTrue(view['available']);self.assertTrue(view['warning'])
        self.h.repair_policy.load(self.h)

    def test_committed_install_receipt_is_true_even_when_grant_later_expires(self):
        p=self.preview();job=self.job()
        request={'id':job.name,'operation':'policy_install','preview_id':p['preview_id'],'preview_sha256':p['preview_sha256'],'confirmed':True}
        self.h.atomic(job/'request.json',request);self.m.install(self.h,job,request)
        with patch.object(self.m.time,'time',return_value=p['policy']['expires_at']+1):
            receipt=self.m.interrupted_receipt(self.h,job)
        self.assertTrue(receipt['installed']);self.assertFalse(receipt['currently_effective']);self.assertIn('过期',receipt['warning'])


if __name__ == '__main__': unittest.main(verbosity=2)
