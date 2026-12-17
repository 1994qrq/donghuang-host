"""Native harmless root-helper regressions; no production targets or exploits."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'requires isolated Linux root test environment')
class AutonomyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / 'deploy/linux/repair-control.py'
        spec = importlib.util.spec_from_file_location('repair_autonomy_test_helper', path)
        cls.h = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = cls.h
        spec.loader.exec_module(cls.h)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='dh-autonomy-test-', dir='/var/lib')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.base.chmod(0o755)
        self.app = self.base/'app'; self.app.mkdir()
        self.checks = self.base/'checks'; self.checks.mkdir()
        self.file = self.app/'settings.txt'; self.file.write_text('insecure=false\n')
        self.state = self.base/'state'; (self.state/'jobs').mkdir(parents=True)
        self.spool = self.base/'agent'/'repair-jobs'; self.spool.mkdir(parents=True)
        self.backups = self.base/'backup'; self.backups.mkdir()
        self.policy_path = self.base/'policy.json'
        isolation=self.base/'isolation';isolation.mkdir()
        for name, value in [('STATE',self.state),('SPOOL',self.spool),('BACKUPS',self.backups),('SERVICE_STATE',isolation)]:
            mock=patch.object(self.h,name,value);mock.start();self.addCleanup(mock.stop)
        mock=patch.object(self.h.repair_policy,'POLICY',self.policy_path);mock.start();self.addCleanup(mock.stop)
        self.python = str(Path(sys.executable).resolve())
        self.health = {'argv':[self.python,'-I','-c',"print('healthy')"],'cwd':str(self.checks),'timeout_seconds':5,'expect_stdout':'healthy'}
        self.validator = {'argv':[self.python,'-I','-c',"from pathlib import Path; assert Path("+repr(str(self.file))+").read_text()=='insecure=true\\n'"],'cwd':str(self.checks),'timeout_seconds':5}
        self.policy = {'version':1,'revision':'test-1','expires_at':time.time()+3600,'scopes':[{'id':'lab','run_as':'nobody','verify_as':'daemon','workspace':str(self.app),'edit_paths':[str(self.file)],'validators':[self.validator],'health_checks':[self.health]}]}
        self.h.atomic(self.policy_path,self.policy)
        _,sha=self.h.repair_policy.load(self.h)
        self.control={'enabled':True,'revision':'runtime-1','policy_sha256':sha,'scopes':['lab']}
        self.h.atomic(self.spool.parent/'autonomy-control.json',self.control)
        self.plan={'title':'harmless file change','workspace':str(self.app),'backup_paths':[str(self.file)],'changes':[{'path':str(self.file),'before_sha256':self.h.digest(self.file),'content':'insecure=true\n'}],'commands':[],'restart_units':[],'verify':[self.validator,self.health],'rollback_boundary':'Only test file contents'}
        self.counter=0

    def envelope(self, plan=None, key=None):
        self.counter+=1
        identifier=f'{self.counter:032x}'
        job=self.state/'jobs'/identifier;job.mkdir()
        requestdir=self.spool/identifier;requestdir.mkdir()
        raw=json.dumps(plan or self.plan)
        _,sha=self.h.repair_policy.load(self.h)
        envelope={'id':identifier,'operation':'autonomous','plan_json':raw,'plan_sha256':hashlib.sha256(raw.encode()).hexdigest(),'policy_sha256':sha,'control_revision':'runtime-1','scope_id':'lab','case_key':key or hashlib.sha256(identifier.encode()).hexdigest(),'evidence_sha256':'e'*64,'evidence_at':time.time()}
        self.h.atomic(requestdir/'request.json',envelope)
        self.h.atomic(job/'request.json',envelope)
        return job,envelope

    def execute(self,plan=None,key=None):
        job,envelope=self.envelope(plan,key)
        self.h.process(job,self.backups,envelope)
        return json.loads((job/'receipt.json').read_text()),job

    def test_autonomous_file_execution_real_backup_and_business_check(self):
        receipt,job=self.execute()
        self.assertEqual(receipt['state'],'succeeded')
        self.assertEqual(self.file.read_text(),'insecure=true\n')
        self.assertTrue(receipt['backup_verified']);self.assertTrue(receipt['verified'])
        self.assertTrue((self.backups/job.name/'files.tar').exists())
        self.assertEqual(json.loads((self.state/'autonomy-ledger.json').read_text())[0]['state'],'succeeded')

    def test_failed_validator_restores_actual_file_and_does_not_claim_fixed(self):
        self.plan['changes'][0]['content']='invalid change\n'
        result,_=self.execute()
        self.assertEqual(result['state'],'failed');self.assertFalse(result['verified'])
        self.assertTrue(result['automatically_restored'])
        self.assertEqual(self.file.read_text(),'insecure=false\n')

    def test_revoked_between_write_and_verification_stops_more_mutation(self):
        second=self.app/'second.txt';second.write_text('second original\n')
        self.plan['backup_paths'].append(str(second))
        self.plan['changes'].append({'path':str(second),'before_sha256':self.h.digest(second),'content':'second changed\n'})
        self.policy['scopes'][0]['edit_paths'].append(str(second))
        self.h.atomic(self.policy_path,self.policy)
        _,self.control['policy_sha256']=self.h.repair_policy.load(self.h)
        self.h.atomic(self.spool.parent/'autonomy-control.json',self.control)
        original=self.h.replace_file
        def revoke(*args,**kwargs):
            original(*args,**kwargs)
            self.control['enabled']=False
            self.h.atomic(self.spool.parent/'autonomy-control.json',self.control)
        with patch.object(self.h,'replace_file',side_effect=revoke):result,_=self.execute()
        self.assertEqual(result['state'],'failed');self.assertTrue(result['automatically_restored'])
        self.assertEqual(self.file.read_text(),'insecure=false\n')
        self.assertEqual(second.read_text(),'second original\n')

    def test_plan_cannot_expand_path_commands_units_or_verification(self):
        for kind in ('path','command','unit','verify','policy','runtime'):
            with self.subTest(kind=kind):
                plan=copy.deepcopy(self.plan)
                if kind=='path':plan['backup_paths']=[str(self.app)]
                if kind=='command':plan['commands']=[{'argv':[self.python,'-c','pass'],'cwd':str(self.app),'timeout_seconds':5}]
                if kind=='unit':plan['restart_units']=['nginx.service']
                if kind=='verify':plan['verify']=[self.health]
                job,envelope=self.envelope(plan)
                if kind=='policy':envelope['policy_sha256']='0'*64
                if kind=='runtime':envelope['control_revision']='old'
                with self.assertRaises(ValueError):self.h.process(job,self.backups,envelope)
                self.assertEqual(self.file.read_text(),'insecure=false\n')

    def test_claim_prevents_replay_even_if_previous_result_unknown(self):
        job,envelope=self.envelope(key='a'*64)
        authority=self.h.repair_policy.Authorization(self.h,self.plan,envelope,job)
        authority.claim(self.h.inspect(self.plan,self.backups,True))
        job2,envelope2=self.envelope(key='a'*64)
        with self.assertRaisesRegex(ValueError,'已提交'):self.h.process(job2,self.backups,envelope2)
        self.assertEqual(self.file.read_text(),'insecure=false\n')

    def test_stale_evidence_and_budget_refuse_before_change(self):
        job,envelope=self.envelope();envelope['evidence_at']=time.time()-3601
        with self.assertRaisesRegex(ValueError,'过期'):self.h.process(job,self.backups,envelope)
        self.h.atomic(self.state/'autonomy-ledger.json',[{'case_key':str(i),'job_id':str(i),'time':time.time(),'state':'succeeded','policy_sha256':envelope['policy_sha256']} for i in range(2)])
        job,envelope=self.envelope()
        with self.assertRaisesRegex(ValueError,'频率'):self.h.process(job,self.backups,envelope)

    def test_zero_exit_without_expected_output_is_not_verified(self):
        command={**self.health,'expect_stdout':'not healthy'}
        with self.assertRaisesRegex(ValueError,'实际输出'):self.h.run_command(command,self.checks,run_as='daemon')

    def test_protected_paths_are_bidirectional_and_cover_management(self):
        for path in ('/var/lib','/var/backups','/etc','/etc/ssh/sshd_config','/etc/donghuang-repair/autonomy.json','/var/lib/donghuang-host/a'):
            with self.subTest(path=path),self.assertRaises(ValueError):self.h.protected_path(Path(path))
        self.h.protected_path(self.app)

    def test_verifier_must_be_independent_and_timeout_explicit(self):
        for kind in ('cwd','root','shared','timeout','config'):
            policy=copy.deepcopy(self.policy);scope=policy['scopes'][0]
            if kind=='cwd':scope['validators'][0]['cwd']=str(self.app)
            if kind=='root':scope['run_as']='root'
            if kind=='shared':scope['verify_as']=scope['run_as']
            if kind=='timeout':scope['validators'][0].pop('timeout_seconds')
            if kind=='config':scope['validators'][0]['argv'].append('--config='+str(self.file))
            with self.subTest(kind=kind),self.assertRaises(ValueError):self.h.repair_policy.validate(self.h,policy)

    def test_root_effect_key_ignores_changed_agent_case_and_prose(self):
        job,envelope=self.envelope()
        authority=self.h.repair_policy.Authorization(self.h,self.plan,envelope,job)
        authority.claim(self.h.inspect(self.plan,self.backups,True))
        plan=copy.deepcopy(self.plan);plan['title']='different title'
        job,envelope=self.envelope(plan)
        with self.assertRaisesRegex(ValueError,'相同实际操作'):self.h.process(job,self.backups,envelope)

    def test_manual_partial_write_can_restore_only_changed_files(self):
        second=self.app/'other.txt';second.write_text('other original\n')
        plan=copy.deepcopy(self.plan)
        plan['backup_paths'].append(str(second))
        plan['changes'].append({'path':str(second),'before_sha256':self.h.digest(second),'content':'other changed\n'})
        plan['verify']=[{**self.health,'cwd':str(self.app),'run_as':'daemon'}]
        job,_=self.envelope(plan)
        original=self.h.replace_file
        def fail_second(path,*args,**kwargs):
            if path==second:raise OSError('injected failure before rename')
            original(path,*args,**kwargs)
        facts=self.h.inspect(plan,self.backups)
        with patch.object(self.h,'replace_file',side_effect=fail_second):receipt=self.h.execute(plan,job,facts['inventory_hash'],self.backups)
        self.h.atomic(job/'receipt.json',receipt)
        self.assertEqual(receipt['state'],'failed')
        self.assertEqual(self.file.read_text(),'insecure=true\n');self.assertEqual(second.read_text(),'other original\n')
        restore={**plan,'restore_backup_id':job.name,'changes':[]}
        destination,_=self.envelope(restore)
        facts=self.h.inspect(restore,self.backups)
        result=self.h.execute(restore,destination,facts['inventory_hash'],self.backups)
        self.assertEqual(result['state'],'succeeded')
        self.assertEqual(self.file.read_text(),'insecure=false\n');self.assertEqual(second.read_text(),'other original\n')

    def test_recovery_never_overwrites_later_admin_changes(self):
        receipt,job=self.execute()
        self.file.write_text('new administrator configuration\n')
        restore={**self.plan,'restore_backup_id':job.name,'changes':[],'verify':receipt['recovery_verify']}
        with self.assertRaisesRegex(ValueError,'改变'):self.h.inspect(restore,self.backups)

    def test_success_receipt_survives_ledger_write_failure(self):
        with patch.object(self.h.repair_policy.Authorization,'finish',side_effect=OSError('test full disk')):receipt,_=self.execute()
        self.assertEqual(receipt['state'],'succeeded');self.assertTrue(receipt['verified']);self.assertIn('audit_error',receipt)

    def test_service_isolation_hold_cannot_be_overridden_by_restart(self):
        state=self.base/'isolation'
        (state/'stopped.json').write_text(json.dumps({'example.service':'held'}))
        with patch.object(self.h,'SERVICE_STATE',state),patch.object(self.h,'run_command') as command:
            with self.assertRaisesRegex(ValueError,'隔离'):self.h.restart_service('example.service',self.app,{},lambda:None)
            command.assert_not_called()

    def test_root_rules_stop_at_existing_incident_isolation(self):
        for name in ('stopped.json','disabled.json','quarantine.json'):
            with self.subTest(state=name):
                path=self.h.SERVICE_STATE/name
                path.write_text(json.dumps({'example':'held'}))
                with self.assertRaisesRegex(ValueError,'隔离'):self.h.repair_policy.no_active_isolation(self.h)
                path.write_text('{}')
                self.h.repair_policy.no_active_isolation(self.h)

    def test_root_rule_rejects_nonexistent_input_under_business_owned_parent(self):
        program=Path('/usr/bin/id').resolve()
        directory=self.base/'untrusted';directory.mkdir();os.chown(directory,65534,65534)
        scope=self.policy['scopes'][0]
        scope.update(allow_root_commands=True,command_rules=[{'argv':[str(program),str(directory/'later.pkg')],'cwd':str(self.checks),'timeout_seconds':5,'run_as':'root'}],pinned_inputs={str(program):self.h.digest(program)})
        with self.assertRaisesRegex(ValueError,'白名单'):self.h.repair_policy.validate(self.h,self.policy)

    def test_backup_permission_does_not_grant_native_file_edits(self):
        scope=self.policy['scopes'][0]
        scope['backup_paths']=scope['edit_paths'];scope['edit_paths']=[]
        scope['command_rules']=[{'argv':[self.python,'-I','-c','pass'],'cwd':str(self.checks),'timeout_seconds':5}]
        self.h.atomic(self.policy_path,self.policy)
        _,self.control['policy_sha256']=self.h.repair_policy.load(self.h)
        self.h.atomic(self.spool.parent/'autonomy-control.json',self.control)
        job,envelope=self.envelope()
        with self.assertRaisesRegex(ValueError,'授权路径'):self.h.process(job,self.backups,envelope)

    def test_exact_pinned_root_rule_executes_but_cannot_expand_arguments(self):
        program=Path('/usr/bin/id').resolve()
        command={'argv':[str(program),'-u'],'cwd':str(self.checks),'timeout_seconds':5,'expect_stdout':'0','run_as':'root'}
        scope=self.policy['scopes'][0];scope['command_rules']=[command]
        with self.assertRaisesRegex(ValueError,'allow_root_commands'):self.h.repair_policy.validate(self.h,self.policy)
        scope['allow_root_commands']=True
        with self.assertRaisesRegex(ValueError,'SHA256'):self.h.repair_policy.validate(self.h,self.policy)
        scope['pinned_inputs']={str(program):self.h.digest(program)}
        self.h.atomic(self.policy_path,self.policy)
        _,self.control['policy_sha256']=self.h.repair_policy.load(self.h)
        self.h.atomic(self.spool.parent/'autonomy-control.json',self.control)
        self.plan['commands']=[command]
        result,_=self.execute()
        self.assertEqual(result['state'],'succeeded')
        self.assertEqual(result['steps'][0]['run_as'],'root');self.assertTrue(result['steps'][0]['predicate_verified'])
        self.plan['commands'][0]['argv']=[str(program),'-un']
        job,envelope=self.envelope()
        with self.assertRaisesRegex(ValueError,'不匹配|白名单'):self.h.process(job,self.backups,envelope)

    def test_root_rule_rejects_ambiguous_and_dangling_path_arguments(self):
        program=Path('/usr/bin/id').resolve()
        command={'argv':[str(program),'-u'],'cwd':str(self.checks),'timeout_seconds':5,'run_as':'root'}
        scope=self.policy['scopes'][0]
        scope.update(allow_root_commands=True,command_rules=[command],pinned_inputs={str(program):self.h.digest(program)})
        (self.checks/'dangling').symlink_to(self.app/'not-yet-present')
        spaced=self.checks/'business dir';spaced.mkdir();spaced.chmod(0o777)
        (spaced/'input').write_text('untrusted')
        untrusted=self.checks/'untrusted';untrusted.mkdir();untrusted.chmod(0o777)
        arguments=[str(self.checks/'dangling'),str(self.checks/'dangling'/'input'),
                   'dangling','K='+str(self.file),'@'+str(self.file),'host:'+str(self.file),
                   'business dir/input','x'*201+'/input','untrusted/later.pkg']
        for arg in arguments:
            with self.subTest(arg=arg):
                command['argv']=[str(program),arg]
                with self.assertRaises(ValueError):self.h.repair_policy.validate(self.h,self.policy)
        command['argv']=[str(program),str(self.checks/'not-yet-present')]
        with self.assertRaisesRegex(ValueError,'白名单'):self.h.repair_policy.validate(self.h,self.policy)
        scope['edit_paths']=[str(self.app)]
        command['argv']=[str(program),str(self.app/'new.conf')]
        with self.assertRaisesRegex(ValueError,'白名单'):
            self.h.repair_policy.validate(self.h,self.policy)

    def test_failed_stop_with_confirmed_lifecycle_allows_recovery_preflight(self):
        module=self.h.repair_container;cid='c'*64
        from datetime import datetime,timezone
        current={'id':cid,'name':'/harmless','image':'sha256:'+'d'*64,'running':True,'started_at':'original-start','finished_at':'zero','restart':'no','swarm':None,'kubernetes':None,'protected':None,'role':None}
        fail_verify=[True]
        def docker(helper,args):
            if args[0]=='stop':
                current.update(running=False,finished_at=datetime.now(timezone.utc).isoformat().replace('+00:00','Z'))
                return cid
            if not current['running'] and fail_verify[0]:
                fail_verify[0]=False
                raise ValueError('injected post-stop snapshot timeout')
            return json.dumps(current)
        plan={'title':'stop lab','container_action':{'id':cid,'operation':'stop'},'rollback_boundary':'restore runtime only'}
        with patch.object(module,'docker',side_effect=docker),patch.object(module,'SETTLE_SECONDS',0),patch.object(self.h,'digest',return_value='x'):
            facts=self.h.inspect(plan,self.backups)
            job=self.state/'jobs'/('f'*32);job.mkdir()
            receipt=self.h.execute(plan,job,facts['inventory_hash'],self.backups)
            self.assertEqual(receipt['state'],'failed');self.assertTrue(receipt['container_recovery_check_available'])
            self.h.atomic(job/'receipt.json',receipt)
            restore={**plan,'container_action':{'id':cid,'operation':'restore','restore_job_id':job.name}}
            self.assertTrue(self.h.inspect(restore,self.backups)['allowed'])
            current['started_at']='subsequently-started-elsewhere'
            with self.assertRaises(ValueError):self.h.inspect(restore,self.backups)

    def test_container_snapshot_not_file_backup_and_recovery_checks_actual_state(self):
        cid='c'*64
        current={'id':cid,'name':'/harmless-test','image':'sha256:'+'d'*64,'running':True,'started_at':'first','finished_at':'zero','restart':'no','swarm':'','kubernetes':'','protected':'','role':''}
        def docker(helper,args):
            if args[0]=='stop':current.update(running=False,finished_at='stopped')
            if args[0]=='start':current.update(running=True,started_at='second')
            return json.dumps(current) if args[0]=='inspect' else cid
        plan={'title':'stop lab','container_action':{'id':cid,'operation':'stop'},'rollback_boundary':'restore running only'}
        module=self.h.repair_container
        with patch.object(module,'docker',side_effect=docker),patch.object(module,'SETTLE_SECONDS',0),patch.object(self.h,'digest',return_value='x'):
            facts=self.h.inspect(plan,self.backups)
            job=self.state/'jobs'/('f'*32);job.mkdir()
            receipt=self.h.execute(plan,job,facts['inventory_hash'],self.backups)
            self.h.atomic(job/'receipt.json',receipt)
            self.assertTrue(receipt['verified']);self.assertFalse(current['running'])
            self.assertEqual(receipt['effect'],'contained')
            restore={**plan,'container_action':{'id':cid,'operation':'restore','restore_job_id':job.name}}
            facts=self.h.inspect(restore,self.backups)
            current['image']='sha256:'+'b'*64
            with self.assertRaises(ValueError):self.h.execute(restore,self.state/'jobs'/('e'*32),facts['inventory_hash'],self.backups)


if __name__=='__main__':unittest.main(verbosity=2)
