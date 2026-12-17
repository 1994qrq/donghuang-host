"""Harmless native host-grant regressions; no package installation or live services."""
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform=='linux' and os.geteuid()==0,'isolated Linux root required')
class HostGrantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code=tempfile.TemporaryDirectory(prefix='dh-host-code-',dir='/var/lib')
        root=Path(cls.code.name);root.chmod(0o755)
        sources=Path(__file__).resolve().parents[1]/'deploy/linux'
        for source in [*sources.glob('*.py'),sources/'repair-package-rules.json']:
            target=root/source.name;shutil.copyfile(source,target);target.chmod(0o644)
        spec=importlib.util.spec_from_file_location('host_grant_test_helper',root/'repair-control.py')
        cls.h=importlib.util.module_from_spec(spec);spec.loader.exec_module(cls.h)

    @classmethod
    def tearDownClass(cls):cls.code.cleanup()

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='dh-host-grant-',dir='/var/lib');self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.base.chmod(0o755)
        self.state=self.base/'state';(self.state/'jobs').mkdir(parents=True)
        self.spool=self.base/'agent'/'repair-jobs';self.spool.mkdir(parents=True)
        self.backups=self.base/'backups';self.backups.mkdir()
        self.app=self.base/'app';self.app.mkdir()
        self.file=self.app/'config.json';self.file.write_text('{"secure":false}')
        for name,value in [('STATE',self.state),('SPOOL',self.spool),('BACKUPS',self.backups),('SERVICE_STATE',self.base/'service'),('AGENT_UID',None),('AGENT_GID',None)]:
            p=patch.object(self.h,name,value);p.start();self.addCleanup(p.stop)
        for module,name,value in [(self.h.repair_policy,'POLICY',self.base/'policy.json'),
                                  (self.h.repair_host,'RUN_AS','nobody'),(self.h.repair_host,'VERIFY_AS','daemon')]:
            p=patch.object(module,name,value);p.start();self.addCleanup(p.stop)
        self.counter=0

    def job(self):
        self.counter+=1;path=self.state/'jobs'/('%032x'%self.counter);path.mkdir();return path

    def terminal(self,*argv,tty=True):
        spec=importlib.util.spec_from_file_location('test_authorize',Path(self.code.name)/'repair-authorize.py')
        cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)
        output=io.StringIO()
        with patch.object(cli,'installed_helper',return_value=self.h),patch.object(sys,'argv',['authorize',*argv]), \
                patch.object(sys.stdin,'isatty',return_value=tty),patch.object(sys,'stdout',output), \
                patch.object(output,'isatty',return_value=tty),patch.object(sys,'stderr',io.StringIO()):
            cli.main()
        return output.getvalue()

    def console_preview(self):
        preview=self.h.repair_authority.preview(self.h,self.job(),form={'mode':'host_all_in','ttl_mode':'until_revoked'})
        return ['--install-preview',preview['preview_id'],'--confirm-revision',preview['policy']['revision'],'--confirm-host-all-in']

    def test_terminal_consumes_exact_preview_and_saves_recoverable_receipt(self):
        self.assertFalse(json.loads(self.terminal('--show'))['available'])
        args=self.console_preview()
        for params,tty in [(args,False),(args[:-1],True),(args[:2],True),(['--revoke','--show'],True)]:
            with self.assertRaises(SystemExit):self.terminal(*params,tty=tty)
            self.assertFalse(self.h.repair_policy.POLICY.exists())
        self.terminal(*args)
        self.assertTrue((self.state/'jobs'/args[1]/'consumed').exists())
        state=self.h.repair_authority.state(self.h)
        record=json.loads((self.state/'jobs'/state['job_id']/'receipt.json').read_bytes())
        self.assertTrue(record['installed']);self.assertFalse(record['autonomy_enabled'])
        self.assertEqual(json.loads(self.terminal('--show'))['policy_sha256'],state['policy_sha256'])
        with self.assertRaises(SystemExit):self.terminal(*args)
        self.terminal('--revoke')
        self.assertFalse(json.loads(self.terminal('--show'))['available'])

    def test_terminal_preserves_preview_staleness_and_integrity_checks(self):
        args=self.console_preview()
        self.h.atomic(self.state/'service-autonomy-ledger.json',[{'state':'succeeded','job_id':'c'*32}])
        with self.assertRaisesRegex(ValueError,'账本'):self.terminal(*args)
        self.assertFalse(self.h.repair_policy.POLICY.exists())
        args=self.console_preview()
        source=self.state/'jobs'/args[1]/'authority-preview.json'
        original=json.loads(source.read_bytes())
        with patch.object(time,'time',return_value=original['expires_at']+1),self.assertRaises(SystemExit):self.terminal(*args)
        self.h.atomic(source,dict(original,expires_at=original['expires_at']+86400))
        with self.assertRaises(SystemExit):self.terminal(*args)
        self.assertFalse(self.h.repair_policy.POLICY.exists())

    def enroll(self):
        # Model a root terminal enrolling an explicit test business root. The
        # production Go host scheduler still refuses all automatic file plans.
        policy,_=self.h.repair_host.build_policy(self.h,{'mode':'host_all_in','ttl_mode':'until_revoked'},'a'*32,self.h.repair_authority.baseline(self.h))
        policy['managed_business_roots']=[str(self.app)]
        preview=self.h.repair_authority.preview(self.h,self.job(),policy=policy)
        with patch.object(sys.stdin,'isatty',return_value=True),patch.object(sys.stdout,'isatty',return_value=True):
            result=self.h.repair_authority.install(self.h,self.job(),{'preview_id':preview['preview_id'],
                'preview_sha256':preview['preview_sha256'],'confirmed':True,'host_all_in_confirmed':True,
                'declaration_sha256':self.h.repair_host.declaration()['sha256']},root_terminal=True)
        policy,digest=self.h.repair_policy.load(self.h)
        self.control={'mode':'host_all_in','enabled':True,'revision':'control-1','policy_sha256':digest,
                      'authority_generation':policy['authority_generation'],'host_id':policy['host_id'],
                      'instance_nonce':policy['instance_nonce'],'scopes':[]}
        self.h.atomic(self.spool.parent/'autonomy-control.json',self.control)
        return policy,digest,result

    def envelope(self,files=None,content='{"secure":true}'):
        policy,digest=self.h.repair_policy.load(self.h);job=self.job();(self.spool/job.name).mkdir()
        plan={'title':'Harmless whole-host file repair','workspace':'/etc','changes':[
            {'path':str(p),'before_sha256':self.h.digest(p),'content':content} for p in (files or [self.file])],
            'backup_paths':[],'commands':[],'restart_units':[],'verify':[], 'rollback_boundary':'Only changed file contents'}
        raw=json.dumps(plan)
        request={'id':job.name,'operation':'autonomous','plan_json':raw,'plan_sha256':hashlib.sha256(raw.encode()).hexdigest(),
            'mode':'host_all_in','host_id':policy['host_id'],'authority_generation':policy['authority_generation'],
            'policy_sha256':digest,'control_revision':self.control['revision'],'scope_id':'host',
            'case_key':hashlib.sha256(job.name.encode()).hexdigest(),'evidence_sha256':'e'*64,'evidence_at':time.time()}
        self.h.atomic(self.spool/job.name/'request.json',request);self.h.atomic(job/'request.json',request)
        return job,request,plan

    def run_plan(self,files=None,content='{"secure":true}'):
        job,request,plan=self.envelope(files,content);self.h.process(job,self.backups,request)
        return json.loads((job/'receipt.json').read_text()),job

    def test_host_enrollment_no_application_commands_and_no_static_scope(self):
        with patch.object(self.h,'run_command',side_effect=AssertionError('no enrollment commands')):
            policy,digest,result=self.enroll()
        self.assertEqual(policy['version'],3);self.assertIsNone(policy['expires_at'])
        self.assertNotIn('scopes',policy);self.assertEqual(result['mode'],'host_all_in')
        self.assertFalse(result['autonomy_enabled'])

    def test_future_files_only_within_explicit_root_business_root(self):
        policy,digest,_=self.enroll()
        second=self.app/'future';second.mkdir();other=second/'new.json';other.write_text('{"new":false}')
        receipt,job=self.run_plan([self.file,other])
        self.assertEqual(receipt['state'],'succeeded',receipt)
        self.assertTrue(receipt['backup_verified']);self.assertFalse(receipt['business_health_checked'])
        self.assertFalse(receipt['baseline']['checked'])
        self.assertEqual(self.h.repair_policy.load(self.h)[1],digest)
        self.assertEqual(json.loads(other.read_text()),{'secure':True})
        binding=json.loads((job/'bound-plan.json').read_text())
        self.assertEqual(binding['effective_plan']['backup_paths'],[str(self.file),str(other)])

    def test_bad_syntax_restores_real_bytes(self):
        self.enroll();before=self.file.read_bytes()
        receipt,job=self.run_plan(content='{"invalid":')
        self.assertEqual(receipt['state'],'failed');self.assertTrue(receipt['automatically_restored'],receipt)
        self.assertEqual(self.file.read_bytes(),before)
        diagnostic=json.loads((job/'step-diagnostics.json').read_text())
        self.assertFalse(diagnostic['raw_output_retained']);self.assertTrue(diagnostic['steps'])
        self.assertTrue(receipt['steps']);self.assertIn('exit_code',receipt['steps'][0])
        self.assertTrue(receipt['steps'][0]['output_withheld'])

    def test_failure_diagnostic_never_exports_command_output(self):
        sentinel='fixture-secret-value-never-for-model'
        # Ubuntu's python3 is a symlink; the command fixture must use its real executable.
        command={'argv':[str(Path(sys.executable).resolve(strict=True)),'-I','-c','print('+repr(sentinel)+');raise SystemExit(7)'],
                 'cwd':str(self.app),'timeout_seconds':5}
        with self.assertRaises(self.h.StepFailure) as caught:self.h.run_command(command,self.app,run_as='daemon')
        failure=caught.exception
        self.assertEqual(failure.receipt['exit_code'],7)
        self.assertEqual(failure.receipt['output_prefix_sha256'],hashlib.sha256((sentinel+'\n').encode()).hexdigest())
        self.assertNotIn(sentinel,str(failure));self.assertNotIn(sentinel,json.dumps(failure.receipt))

    def test_real_missing_setpcap_refuses_host_plan_before_write(self):
        self.enroll();before=self.file.read_bytes();job,request,_=self.envelope()
        script='''import importlib.util,json,pathlib,sys
spec=importlib.util.spec_from_file_location("capability_probe",sys.argv[1]);h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
h.STATE=pathlib.Path(sys.argv[2]);h.SPOOL=pathlib.Path(sys.argv[3]);h.BACKUPS=pathlib.Path(sys.argv[4]);h.repair_policy.POLICY=pathlib.Path(sys.argv[5])
h.repair_host.RUN_AS="nobody";h.repair_host.VERIFY_AS="daemon"
job=pathlib.Path(sys.argv[6]);request=json.loads((job/"request.json").read_text())
try:h.process(job,h.BACKUPS,request)
except h.StepFailure as error:
 assert error.receipt["missing_capabilities"]==["CAP_SETPCAP"],error.receipt
 print("EXPECTED_PREWRITE_LAUNCHER_CAPABILITY_REFUSAL")
else:raise SystemExit("unexpected host mutation admission")
'''
        result=subprocess.run(['/usr/bin/setpriv','--bounding-set=-setpcap','--inh-caps=-all','--ambient-caps=-all',
            sys.executable,'-I','-c',script,str(self.h.__file__),str(self.state),str(self.spool),str(self.backups),
            str(self.base/'policy.json'),str(job)],capture_output=True,timeout=20)
        self.assertEqual(result.returncode,0,result.stderr.decode());self.assertIn(b'EXPECTED_PREWRITE',result.stdout)
        receipt=json.loads((job/'receipt.json').read_text())
        self.assertFalse(receipt['mutation_started']);self.assertTrue(receipt['result_known'])
        self.assertEqual(receipt['effect'],'not_started');self.assertTrue(receipt['steps'])
        self.assertEqual(self.file.read_bytes(),before);self.assertFalse((self.backups/job.name).exists())

    def test_manual_restore_of_host_archive_uses_bound_root_workspace(self):
        self.enroll();before=self.file.read_bytes();receipt,original=self.run_plan()
        self.assertEqual(receipt['recovery_workspace'],str(self.app))
        plan={'title':'Restore approved host repair','workspace':str(self.app),'restore_backup_id':original.name,
              'backup_paths':[],'changes':[],'commands':[],'restart_units':[],
              'verify':receipt['recovery_verify'],'rollback_boundary':'Restore files only'}
        facts=self.h.inspect(plan,self.backups)
        result=self.h.execute(plan,self.job(),facts['inventory_hash'],self.backups)
        self.assertEqual(result['state'],'succeeded',result);self.assertEqual(self.file.read_bytes(),before)

    def test_package_worker_reconcile_terminal_unknown_does_not_replay(self):
        self.enroll();import repair_packages
        job=self.job();unit='donghuang-package-'+job.name+'.service'
        self.h.atomic(job/'package-worker.json',{'unit':unit,'state':'running','unit_finished':False})
        self.h.atomic(job/'receipt.json',{'state':'running','mutation_started':True})
        self.h.atomic(self.state/'autonomy-ledger.json',[{'job_id':job.name,'state':'claimed'}])
        with patch.object(repair_packages,'unit_state',return_value={'LoadState':'not-found','ActiveState':'inactive'}):
            repair_packages.reconcile(self.h,job)
        receipt=json.loads((job/'receipt.json').read_text());record=json.loads((job/'package-worker.json').read_text())
        self.assertEqual(receipt['state'],'failed');self.assertFalse(receipt['result_known']);self.assertTrue(record['unit_finished'])
        ledger=json.loads((self.state/'autonomy-ledger.json').read_text())[0]
        self.assertTrue(ledger['mutation_started']);self.assertFalse(ledger['result_known']);self.assertEqual(ledger['effect'],'unknown')

    def test_package_worker_never_started_only_after_unit_finished(self):
        self.enroll();import repair_packages
        job=self.job();unit='donghuang-package-'+job.name+'.service'
        self.h.atomic(job/'package-worker.json',{'unit':unit,'state':'starting','unit_finished':False})
        self.h.atomic(job/'receipt.json',{'state':'running','mutation_started':False})
        self.h.atomic(self.state/'autonomy-ledger.json',[{'job_id':job.name,'state':'claimed'}])
        with patch.object(repair_packages,'unit_state',return_value={'LoadState':'loaded','ActiveState':'activating'}):
            repair_packages.reconcile(self.h,job)
        self.assertEqual(json.loads((job/'receipt.json').read_text())['state'],'running')
        with patch.object(repair_packages,'unit_state',return_value={'LoadState':'not-found','ActiveState':'inactive'}):
            repair_packages.reconcile(self.h,job)
        receipt=json.loads((job/'receipt.json').read_text());record=json.loads((job/'package-worker.json').read_text())
        self.assertEqual(receipt['effect'],'not_started');self.assertTrue(receipt['result_known']);self.assertTrue(record['unit_finished'])
        ledger=json.loads((self.state/'autonomy-ledger.json').read_text())[0]
        self.assertFalse(ledger['mutation_started']);self.assertTrue(ledger['result_known']);self.assertEqual(ledger['effect'],'not_started')

    def test_native_pure_service_restart_has_state_only_backup(self):
        if not Path('/run/systemd/system').is_dir():self.skipTest('real systemd required')
        self.enroll();unit='dh-allin-native-'+os.urandom(6).hex()+'.service'
        created=subprocess.run(['/usr/bin/systemd-run','--quiet','--unit='+unit,'--property=User=nobody',
            '--property=PrivateNetwork=yes','--property=RuntimeMaxSec=120','/usr/bin/sleep','90'],capture_output=True,timeout=15)
        if created.returncode:self.fail('isolated transient service creation failed: '+created.stderr.decode()[:200])
        self.addCleanup(lambda:subprocess.run(['/usr/bin/systemctl','stop',unit],capture_output=True,timeout=20))
        job,request,plan=self.envelope()
        plan.update(changes=[],restart_units=[unit])
        raw=json.dumps(plan);request.update(plan_json=raw,plan_sha256=hashlib.sha256(raw.encode()).hexdigest())
        self.h.atomic(job/'request.json',request);self.h.atomic(self.spool/job.name/'request.json',request)
        self.h.process(job,self.backups,request)
        receipt=json.loads((job/'receipt.json').read_text())
        self.assertEqual(receipt['state'],'succeeded',receipt)
        self.assertEqual(receipt['backup_kind'],'service_state_only');self.assertFalse(receipt['files_backed_up'])
        self.assertFalse((self.backups/job.name/'files.tar').exists())
        self.assertTrue(receipt['verified']);self.assertFalse(receipt['recovery_available'])
        # A real pause after the next state-only backup, before restart, is a
        # known non-execution rather than an unknown service effect.
        before=self.h.unit_identities([unit],Path('/'))
        next_job,next_request,next_plan=self.envelope()
        next_plan.update(changes=[],restart_units=[unit]);raw=json.dumps(next_plan)
        next_request.update(plan_json=raw,plan_sha256=hashlib.sha256(raw.encode()).hexdigest())
        self.h.atomic(next_job/'request.json',next_request);self.h.atomic(self.spool/next_job.name/'request.json',next_request)
        actual=self.h.atomic
        def pause_after_state_backup(path,value):
            actual(path,value)
            if path.name=='manifest.json' and value.get('kind')=='service_state_only':
                actual(self.spool.parent/'autonomy-control.json',dict(self.control,enabled=False))
        with patch.object(self.h,'atomic',side_effect=pause_after_state_backup):self.h.process(next_job,self.backups,next_request)
        paused=json.loads((next_job/'receipt.json').read_text())
        self.assertEqual(paused['effect'],'not_started',paused);self.assertFalse(paused['mutation_started'])
        self.assertTrue(paused['result_known']);self.assertEqual(self.h.unit_identities([unit],Path('/')),before)

    def test_binding_target_drift_never_rebinds(self):
        self.enroll();job,request,plan=self.envelope()
        authority=self.h.repair_policy.Authorization(self.h,plan,request,job)
        saved=(job/'bound-plan.json').read_bytes();self.file.write_text('{"operator":true}')
        with self.assertRaises(ValueError):self.h.inspect(authority.plan,self.backups,True,authority.binding)
        self.assertEqual((job/'bound-plan.json').read_bytes(),saved)

    def test_host_mode_and_generation_cannot_use_scoped_control(self):
        self.enroll();job,request,plan=self.envelope()
        for change in [{'mode':'scoped'},{'scopes':['old']},{'authority_generation':999},{'enabled':False}]:
            self.h.atomic(self.spool.parent/'autonomy-control.json',dict(self.control,**change))
            with self.assertRaises(ValueError):self.h.repair_policy.Authorization(self.h,plan,request,job)

    def assert_bound_repair_control_change_refuses_before_mutation(self,change):
        self.enroll();before=self.file.read_bytes();job,request,plan=self.envelope()
        authority=self.h.repair_policy.Authorization(self.h,plan,request,job)
        facts=self.h.inspect(authority.plan,self.backups,True,authority.binding)
        authority.claim(facts)
        self.assertEqual(json.loads((self.state/'autonomy-ledger.json').read_text())[0]['state'],'claimed')
        self.h.atomic(self.spool.parent/'autonomy-control.json',dict(self.control,**change))
        with self.assertRaises(ValueError):
            self.h.execute(authority.plan,job,facts['inventory_hash'],self.backups,authority)
        self.assertEqual(self.file.read_bytes(),before)
        self.assertFalse((self.backups/job.name).exists())

    def test_bound_claimed_repair_real_pause_refuses_before_mutation(self):
        self.assert_bound_repair_control_change_refuses_before_mutation({'enabled':False})

    def test_bound_claimed_repair_real_revision_change_refuses_before_mutation(self):
        self.assert_bound_repair_control_change_refuses_before_mutation({'revision':'operator-revision'})

    def test_bound_claimed_repair_real_generation_change_refuses_before_mutation(self):
        self.assert_bound_repair_control_change_refuses_before_mutation({'authority_generation':999})

    def test_active_update_blocks_new_host_job_not_completed_status(self):
        self.enroll();job,request,plan=self.envelope();status=self.base/'update-status.json'
        with patch.object(self.h.repair_host,'UPDATE_STATUS',status):
            self.h.atomic(status,{'state':'installing','kind':'apply'})
            with self.assertRaisesRegex(ValueError,'候选版本'):
                self.h.repair_policy.Authorization(self.h,plan,request,job)
            self.assertFalse((job/'bound-plan.json').exists())
            self.h.atomic(status,{'state':'succeeded','kind':'apply','finished_at':'2026-11-17T00:00:00Z'})
            authority=self.h.repair_policy.Authorization(self.h,plan,request,job)
            self.assertTrue(authority.host_mode)

    def test_direct_updater_receipt_and_live_lock_block_only_new_admission(self):
        import fcntl
        status=self.base/'direct-upgrade.json';lock_path=self.base/'updater.lock'
        with patch.object(self.h.repair_host,'UPDATER_RECEIPT',status),patch.object(self.h.repair_host,'UPDATER_LOCK',lock_path):
            self.h.atomic(status,{'state':'preparing'})
            with self.assertRaisesRegex(ValueError,'候选版本'):self.h.repair_host.require_admission(self.h)
            self.h.atomic(status,{'state':'installed'})
            self.h.repair_host.require_admission(self.h)
            with lock_path.open('w') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                with self.assertRaisesRegex(ValueError,'恢复正在执行'):self.h.repair_host.require_admission(self.h)
            self.h.repair_host.require_admission(self.h)

    def test_unsupported_file_without_baseline_never_writes(self):
        self.enroll();file=self.app/'unknown.custom';file.write_text('original')
        job,request,plan=self.envelope([file],content='changed')
        with self.assertRaises(ValueError):self.h.process(job,self.backups,request)
        self.assertEqual(file.read_text(),'original')
        self.assertFalse(json.loads((job/'receipt.json').read_text())['mutation_started'])

    def test_dynamic_root_command_not_admitted(self):
        self.enroll();job,request,plan=self.envelope()
        plan['commands']=[{'argv':['/bin/true'],'cwd':'/','timeout_seconds':1}]
        with self.assertRaisesRegex(ValueError,'自由 argv'):
            self.h.repair_policy.Authorization(self.h,plan,request,job)

    def test_host_ignores_model_true_checker_and_restores_invalid_content(self):
        self.enroll();before=self.file.read_bytes();job,request,plan=self.envelope(content='{"invalid":')
        plan['verify']=[{'argv':['/bin/true'],'cwd':'/','timeout_seconds':1}]
        raw=json.dumps(plan);request.update(plan_json=raw,plan_sha256=hashlib.sha256(raw.encode()).hexdigest())
        self.h.atomic(job/'request.json',request);self.h.atomic(self.spool/job.name/'request.json',request)
        self.h.process(job,self.backups,request)
        receipt=json.loads((job/'receipt.json').read_text())
        self.assertEqual(receipt['state'],'failed');self.assertTrue(receipt['automatically_restored'])
        self.assertEqual(self.file.read_bytes(),before)
        bound=json.loads((job/'bound-plan.json').read_text())
        self.assertNotIn('/bin/true',json.dumps(bound['effective_plan']['verify']))

    def test_root_symlink_resolution_checks_final_parent(self):
        executable=self.base/'python';executable.symlink_to(Path(sys.executable).resolve())
        self.assertEqual(self.h.repair_host.trusted_program(self.h,str(executable)),str(Path(sys.executable).resolve()))
        unsafe=self.base/'unsafe';unsafe.mkdir();unsafe.chmod(0o777)
        target=unsafe/'tool';shutil.copyfile(Path(sys.executable).resolve(),target);target.chmod(0o755)
        executable.unlink();executable.symlink_to(target)
        with self.assertRaises(ValueError):self.h.repair_host.trusted_program(self.h,str(executable))

    def test_package_simulation_rejects_new_remove_and_core(self):
        import repair_packages as packages
        valid='Inst demo [1.0-1] (1.1-1 Example:stable [amd64])\nConf demo (1.1-1 Example:stable [amd64])\n'
        self.assertEqual(packages.parse_apt_simulation(valid)[0]['target'],'1.1-1')
        for text in ['Remv demo [1.0-1]','Inst demo (1.1-1 Example [amd64])']:
            with self.assertRaises(ValueError):packages.parse_apt_simulation(text)
        binding={'manager':'apt','packages':[{'name':'demo','installed_version':'1.0-1'}]}
        with self.assertRaisesRegex(ValueError,'核心'):
            packages.validate_transaction(self.h,binding,[{'name':'systemd','target':'999'}])

    def test_dnf_epoch_and_static_admission_do_not_relax_transactions(self):
        import repair_packages as packages
        self.assertEqual(packages.package_version('dnf','0:1.2-7.al8'),'1.2-7.al8')
        self.assertNotEqual(packages.package_version('dnf','2:1.2-7.al8'),'1.2-7.al8')
        self.assertEqual(packages.package_version('apt','0:1.2-7'),'0:1.2-7')
        for value in ('0:1:1.2-7','0:','X:1.2-7'):
            with self.assertRaises(ValueError):packages.package_version('dnf',value)
        action={'operation':'upgrade','manager':'dnf','packages':[{'name':'example','installed_version':'0:1.2-1'},{'name':'kernel-tools','installed_version':'0:1.0-1'}]}
        with patch.object(packages,'manager',return_value=('dnf','/usr/bin/dnf')),patch.object(packages,'resource_budget',return_value={}),patch.object(packages,'_installed',side_effect=AssertionError('mixed plan partially processed')):
            with self.assertRaisesRegex(packages.PackagePreflightError,'kernel-tools'):
                packages.bind(self.h,{'package_action':action},{'package_rules_sha256':packages.POLICY_SHA},self.base)
            with self.assertRaisesRegex(packages.PackagePreflightError,'规则版本'):
                packages.bind(self.h,{'package_action':action},{'package_rules_sha256':'f'*64},self.base)

    def test_dnf_variables_pin_the_single_root_owned_alias(self):
        import repair_packages as packages
        standard=self.base/'dnf'/'vars';standard.mkdir(parents=True);(standard/'releasever').write_text('3')
        legacy=self.base/'yum'/'vars';legacy.parent.mkdir();legacy.symlink_to('../dnf/vars')
        alias={'path':str(legacy),'target':str(standard),'relative':'../dnf/vars'}
        with patch.dict(packages.RULES,{'dnf_vars_alias':alias}):
            bound=packages.dnf_variables_snapshot()
            self.assertEqual(bound[str(legacy)]['identity'],bound[str(standard)]['identity'])
            self.assertEqual(bound[str(standard/'releasever')]['sha256'],hashlib.sha256(b'3').hexdigest())
            self.assertNotIn(str(legacy/'releasever'),bound)
            self.assertEqual(bound,packages.dnf_variables_snapshot())
            standard.rename(standard.with_name('prior'));standard.mkdir();(standard/'releasever').write_text('3')
            self.assertNotEqual(bound,packages.dnf_variables_snapshot())
            standard.chmod(0o777)
            with self.assertRaises(packages.PackagePreflightError):packages.dnf_variables_snapshot()
            standard.chmod(0o755);os.chown(legacy,65534,65534,follow_symlinks=False)
            with self.assertRaises(packages.PackagePreflightError):packages.dnf_variables_snapshot()
            os.chown(legacy,0,0,follow_symlinks=False);legacy.unlink();middle=self.base/'other';middle.symlink_to(standard);legacy.symlink_to(middle)
            with self.assertRaises(packages.PackagePreflightError):packages.dnf_variables_snapshot()
            legacy.unlink();legacy.symlink_to('../dnf/vars');(standard/'linked').symlink_to('/etc/passwd')
            with self.assertRaises(packages.PackagePreflightError):packages.dnf_variables_snapshot()
            with self.assertRaisesRegex(ValueError,'符号链接'):self.h.checked_path(str(legacy/'releasever'))

    def test_no_candidate_needs_successful_complete_simulation(self):
        import repair_packages as packages
        output='Dependencies resolved.\nNothing to do.\nComplete!\n'
        def command(code):return packages.CommandOutput(output,'a'*64,len(output),code,False)
        with self.assertRaises(packages.PackagePreflightError) as rejected:packages.parse_dnf_simulation(command(0))
        self.assertEqual(rejected.exception.preflight_code,'package_no_candidate')
        with self.assertRaises(ValueError) as rejected:packages.parse_dnf_simulation(command(1))
        self.assertNotIsInstance(rejected.exception,packages.PackagePreflightError)

    def test_package_declared_set_must_exactly_match_simulation(self):
        import repair_packages as packages
        binding={'manager':'apt','packages':[{'name':'demo','installed_version':'1.0-1'},
                                           {'name':'demo-data','installed_version':'1.0-1'}]}
        with self.assertRaisesRegex(ValueError,'完全一致'):
            packages.validate_transaction(self.h,binding,[{'name':'demo','before':'1.0-1','target':'1.1-1'}])
        with self.assertRaises(ValueError):packages.parse_apt_simulation('The following held packages will be changed:\nInst demo [1] (2 Example [amd64])')
        for name in ('libpam0g','libapt-pkg6.0','libdnf2','librpm9','libsolv1','librepo','libsystemd0',
                     'libudev1','libaudit1','libnftables1','python3-apt','python3-dnf','python3-libdnf','python3-rpm','udev',
                     'gpgv','gpgv2','gnupg2','alinux-gpg-keys','alinux-repos','platform-python','python311',
                     'python3.11-minimal','libpython3.11-stdlib','grub2-common','grub2-tools','grub2-tools-minimal',
                     'grub2-efi-x64','grub2-pc','grubby'):
            self.assertTrue(packages.CORE.match(name),name)
        self.assertFalse(packages.CORE.match('python3-requests'))

    def test_package_bootloader_core_rejected_by_simulation_and_actual_gate(self):
        import repair_packages as packages
        for name in ('grub-pc','grub2-common','grub2-tools','grub2-tools-minimal','grub2-efi-x64','grub2-pc','grubby'):
            with self.subTest(name=name):
                binding={'manager':'dnf','policy_sha256':'a'*64,
                         'packages':[{'name':name,'installed_version':'1.0-1','target_version':'2.0-1'}]}
                transaction={'packages':[{'name':name,'before':'1.0-1','target':'2.0-1'}]}
                with self.assertRaisesRegex(ValueError,'核心'):
                    packages.validate_transaction(self.h,binding,copy.deepcopy(transaction['packages']))
                job=self.job()
                with patch.object(packages,'_locked_transaction_context',return_value=(job,binding,transaction)):
                    with self.assertRaisesRegex(ValueError,'核心'):
                        packages.verify_actual_transaction(self.h,job.name,
                            [{'name':name,'version':'2.0-1'}],[{'name':name,'version':'1.0-1'}])
                self.assertFalse((job/'package-preinstall.json').exists())

    def test_package_inventory_diff_detects_extra_install_remove_and_new_key(self):
        import repair_packages as packages
        old={'demo.amd64':{'name':'demo','arch':'amd64','status':'installed','version':'1'},
             'base.amd64':{'name':'base','arch':'amd64','status':'installed','version':'3'}}
        expected=copy.deepcopy(old);expected['demo.amd64']['version']='2'
        rows=[{'name':'demo','before':'1','target':'2'}]
        self.assertTrue(packages.inventory_diff(old,expected,rows,'dnf')[0])
        for change in ('extra','remove','key','unchanged'):
            actual=copy.deepcopy(expected)
            if change=='remove':del actual['base.amd64']
            elif change=='unchanged':actual['demo.amd64']['version']='1'
            else:actual[change]={'name':'gpg-pubkey' if change=='key' else 'extra','arch':'amd64','version':'1','status':'installed'}
            self.assertFalse(packages.inventory_diff(old,actual,rows,'dnf')[0],change)

    def test_package_actual_gate_rejects_drift_before_proof(self):
        import repair_packages as packages
        job=self.job();binding={'policy_sha256':'a'*64};transaction={'packages':[{'name':'demo','before':'1','target':'2'}]}
        with patch.object(packages,'_locked_transaction_context',return_value=(job,binding,transaction)):
            packages.verify_actual_transaction(self.h,job.name,[{'name':'demo','version':'2'}],[{'name':'demo','version':'1'}])
            proof=(job/'package-preinstall.json').read_bytes()
            for new,old in [([{'name':'demo','version':'3'}],[{'name':'demo','version':'1'}]),
                            ([{'name':'demo','version':'2'},{'name':'libpam0g','version':'2'}],[{'name':'demo','version':'1'}]),
                            ([],[])]:
                with self.assertRaises(ValueError):packages.verify_actual_transaction(self.h,job.name,new,old)
                self.assertEqual((job/'package-preinstall.json').read_bytes(),proof)

    def test_package_rpm_requires_existing_valid_signature(self):
        import repair_packages as packages
        def output(text):return packages.CommandOutput(text,hashlib.sha256(text.encode()).hexdigest(),len(text),0,False)
        with patch.object(packages,'_program',return_value='/usr/bin/rpm'):
            for text in ('package: digests OK\n','Header V4 RSA/SHA256 Signature, key ID abc: NOKEY\n'):
                with patch.object(packages,'_run',return_value=output(text)):
                    with self.assertRaises(ValueError):packages.verify_rpm_signature(self.h,self.file)
            with patch.object(packages,'_run',return_value=output('Header V4 RSA/SHA256 Signature, key ID abc: OK\n')):
                self.assertEqual(packages.verify_rpm_signature(self.h,self.file)['sha256'],self.h.digest(self.file))
        args=packages._args({'manager':'dnf','executable':'/usr/bin/dnf','packages':[{'name':'demo'}]})
        self.assertIn('--setopt=*.gpgkey=',args)

    def test_package_large_output_is_drained_without_killing_process(self):
        import repair_packages as packages
        marker=self.base/'command-completed'
        code='import os,sys; os.write(1,b"x"*(3<<20)+b"\\xff"); open(sys.argv[1],"w").write("done")'
        output=packages._run([sys.executable,'-c',code,str(marker)],15,allow_large_output=True,mutation=True,audit_path=self.base/'output.json')
        self.assertEqual(marker.read_text(),'done');self.assertTrue(output.truncated);self.assertEqual(output.size,(3<<20)+1)
        audit=json.loads((self.base/'output.json').read_text());self.assertEqual(audit['sha256'],hashlib.sha256(b'x'*(3<<20)+b'\xff').hexdigest())
        self.assertLess(len(audit['tail']),70000)
        marker.unlink()
        with self.assertRaisesRegex(ValueError,'进程已完成'):
            packages._run([sys.executable,'-c',code,str(marker)],15)
        self.assertEqual(marker.read_text(),'done')

    def test_package_lock_wait_and_install_deadline_are_bounded(self):
        import repair_packages as packages
        started=time.monotonic()
        with self.h.repair_authority.execution_lock(self.h):
            with self.assertRaisesRegex(ValueError,'等待执行事务锁超时'):
                with self.h.repair_authority.execution_lock(self.h,timeout=.15):pass
        self.assertLess(time.monotonic()-started,2)
        with self.assertRaisesRegex(ValueError,'剩余时间'):
            packages.remaining(time.monotonic()+100,packages.INSTALL_SECONDS,packages.VERIFY_SECONDS)

    def test_package_exited_parent_with_inherited_pipe_has_bounded_tail_read(self):
        import repair_packages as packages
        pidfile=self.base/'pipe-child.pid'
        script='import subprocess,sys; p=subprocess.Popen([sys.executable,"-c","import time; time.sleep(20)"]); open(sys.argv[1],"w").write(str(p.pid)); print("parent complete")'
        started=time.monotonic()
        try:
            output=packages._run([sys.executable,'-c',script,str(pidfile)],8,audit_path=self.base/'pipe-output.json')
            self.assertLess(time.monotonic()-started,4)
            self.assertIn('parent complete',output);self.assertEqual(output.returncode,0)
            self.assertFalse(output.stream_complete);self.assertFalse(output.term_sent)
        finally:
            if pidfile.exists():
                pid=int(pidfile.read_text())
                try:
                    if b'time.sleep(20)' in (Path('/proc')/str(pid)/'cmdline').read_bytes():os.kill(pid,15)
                except (FileNotFoundError,ProcessLookupError):pass

    def test_host_container_binding_uses_live_target_and_rejects_drift(self):
        self.enroll();job,request,plan=self.envelope()
        plan.update(changes=[],container_action={'operation':'stop','id':'a'*64})
        facts={'container_before':{'id':'a'*64,'image':'sha256:'+'b'*64,'name':'harmless-app'},'inventory_hash':'c'*64}
        with patch.object(self.h.repair_container,'inspect',return_value=facts):
            authority=self.h.repair_policy.Authorization(self.h,plan,request,job)
            self.assertEqual(authority.binding['target']['id'],'a'*64)
            self.h.inspect(authority.plan,self.backups,True,authority.binding)
        with patch.object(self.h.repair_container,'inspect',return_value=dict(facts,inventory_hash='d'*64)):
            with self.assertRaisesRegex(ValueError,'root绑定后发生变化'):
                self.h.inspect(authority.plan,self.backups,True,authority.binding)

    def service_fixture(self):
        policy,digest,_=self.enroll()
        source=Path(self.h.__file__).with_name('service-control.py')
        spec=importlib.util.spec_from_file_location('host_service_test_helper',source)
        service=importlib.util.module_from_spec(spec);spec.loader.exec_module(service)
        service.STATE=self.base/'service';service.STATE.mkdir()
        service.QUARANTINE=self.base/'quarantine'
        self.h.AGENT_UID=0;self.h.AGENT_GID=0
        p=patch.object(service.repair_service_autonomy,'_HELPER',self.h);p.start();self.addCleanup(p.stop)
        p=patch.object(service,'packaged',return_value=False);p.start();self.addCleanup(p.stop)
        tmp=tempfile.TemporaryDirectory(prefix='dh-host-action-');self.addCleanup(tmp.cleanup)
        file=Path(tmp.name)/'harmless.txt';file.write_text('harmless fixture')
        auth={'version':1,'mode':'host_all_in','host_id':policy['host_id'],'policy_sha256':digest,
              'authority_generation':policy['authority_generation'],'control_revision':self.control['revision'],
              'case_key':'c'*64,'evidence_sha256':'e'*64,'evidence_at':time.time()}
        request={'id':'a'*32,'origin':'autonomous','action':'quarantine','path':str(file),
                 'sha256':self.h.digest(file),'authorization':auth}
        return service,file,request

    def test_owner_only_service_action_has_durable_rejection_and_no_replay(self):
        service,file,request=self.service_fixture();states=({}, {}, {}, [], [])
        receipt=service.repair_service_autonomy.process(service,request,*states)
        self.assertEqual(receipt['state'],'failed',receipt);self.assertTrue(file.exists())
        self.assertFalse(receipt['mutation_started']);self.assertEqual(receipt['effect'],'not_started')
        self.assertFalse((self.state/'service-autonomy-ledger.json').exists())
        self.assertFalse((self.state/'autonomy-ledger.json').exists())
        with patch.object(service,'quarantine',side_effect=AssertionError('must not replay')):
            again=service.repair_service_autonomy.process(service,request,*states)
        self.assertEqual(again,receipt)

    def test_service_revocation_before_start_preserves_file(self):
        service,file,request=self.service_fixture()
        self.h.atomic(self.spool.parent/'autonomy-control.json',dict(self.control,enabled=False,revision='paused'))
        receipt=service.repair_service_autonomy.process(service,request,{}, {}, {}, [], [])
        self.assertEqual(receipt['state'],'failed');self.assertFalse(receipt['mutation_started']);self.assertTrue(file.exists())

    def test_service_interrupted_receipt_never_reexecutes(self):
        service,file,request=self.service_fixture();states=({}, {}, {}, [], [])
        service.repair_service_autonomy.process(service,request,*states)
        self.h.atomic(self.state/'service-jobs'/request['id']/'receipt.json',{'state':'running','mutation_started':True})
        # A pre-rc.11 in-flight ledger must remain unknown and must not replay.
        self.h.atomic(self.state/'service-autonomy-ledger.json',[{'job_id':request['id'],'state':'running','mutation_started':True,'result_known':False,'time':time.time()}])
        with patch.object(service,'quarantine',side_effect=AssertionError('must not replay')):
            receipt=service.repair_service_autonomy.process(service,request,*states)
        self.assertEqual(receipt['state'],'failed');self.assertFalse(receipt['result_known']);self.assertEqual(receipt['effect'],'unknown')
        ledger=json.loads((self.state/'service-autonomy-ledger.json').read_text())
        self.assertEqual(ledger[0]['state'],'failed');self.assertFalse(ledger[0]['result_known'])

    def test_service_bad_requests_archive_and_do_not_block_valid_later_request(self):
        service,file,request=self.service_fixture();module=service.repair_service_autonomy
        spool=self.base/'service-input';spool.mkdir(mode=0o700)
        malformed={'0'*32:b'{bad json','1'*32:b'[]','2'*32:json.dumps({'id':'wrong'}).encode()}
        for identifier,raw in malformed.items():(spool/(identifier+'.json')).write_bytes(raw)
        (spool/(request['id']+'.json')).write_text(json.dumps(request))
        with patch.object(module,'SPOOL',spool):results=module.drain(service,0,{}, {}, {}, [], [])
        self.assertFalse(results[request['id']]['ok'],results);self.assertTrue(file.exists())
        self.assertEqual(list(spool.iterdir()),[])
        archive=self.state/'service-spool-archive'
        self.assertEqual(len(list(archive.glob('*.source'))),4)
        for identifier in malformed:
            receipt=json.loads((self.state/'service-jobs'/identifier/'receipt.json').read_text())
            self.assertEqual(receipt['effect'],'not_started');self.assertFalse(receipt['mutation_started'])
        captured=[p.read_bytes() for p in archive.glob('*.captured')]
        for raw in malformed.values():self.assertIn(raw,captured)

    def test_service_spool_directory_swap_preserves_new_directory_request(self):
        service,file,request=self.service_fixture();module=service.repair_service_autonomy
        spool=self.base/'swap-input';spool.mkdir(mode=0o700);original=spool/(request['id']+'.json')
        original.write_text(json.dumps(request));old=self.base/'old-input'
        actual=module.process
        def swapping(*args):
            spool.rename(old);spool.mkdir(mode=0o700)
            (spool/(request['id']+'.json')).write_text('new untouched request')
            return actual(*args)
        with patch.object(module,'SPOOL',spool),patch.object(module,'process',side_effect=swapping):
            results=module.drain(service,0,{}, {}, {}, [], [])
        self.assertFalse(results[request['id']]['ok']);self.assertTrue(file.exists())
        self.assertEqual((spool/(request['id']+'.json')).read_text(),'new untouched request')
        self.assertEqual(list(old.iterdir()),[])

    def test_service_unit_rejects_option_and_glob_before_subprocess(self):
        service,_,_=self.service_fixture();module=service.repair_service_autonomy
        with patch('subprocess.run',side_effect=AssertionError('invalid name must not reach systemctl')):
            for name in ('--all','--root=/tmp/other','*.service','good.service bad.service','-x.service',''):
                with self.assertRaises(ValueError):module._unit(service,name)
                with self.assertRaises(ValueError):self.h.unit_identities([name],Path('/'))

    def test_restart_aliases_cannot_restart_same_instance_twice(self):
        output=b'Id=harmless.service\nLoadState=loaded\nActiveState=active\nInvocationID=abc\n'
        with patch.object(self.h.subprocess,'run',return_value=subprocess.CompletedProcess([],0,output)):
            with self.assertRaisesRegex(ValueError,'同一实例'):
                self.h.unit_identities(['harmless.service','harmless-alias.service'],Path('/'))

    def test_owner_only_service_rejection_does_not_claim_execution_budget(self):
        service,file,request=self.service_fixture();module=service.repair_service_autonomy
        actual=module.repair_host.require_admission;calls=[]
        def pause(helper):
            calls.append(1)
            if len(calls)==2:raise ValueError('pause after claim')
            return actual(helper)
        with patch.object(module.repair_host,'require_admission',side_effect=pause):
            receipt=module.process(service,request,{}, {}, {}, [], [])
        self.assertFalse(receipt['mutation_started']);self.assertTrue(receipt['result_known']);self.assertTrue(file.exists())
        self.assertFalse((self.state/'service-autonomy-ledger.json').exists())
        self.assertEqual(calls,[])
        self.assertEqual(self.h.repair_authority.unacknowledged_failures(self.h),[])
        resumed=module.process(service,dict(request,id='b'*32),{}, {}, {}, [], [])
        self.assertEqual(resumed['state'],'failed',resumed);self.assertTrue(file.exists())

    def test_bound_claimed_service_real_control_changes_refuse_before_mutation(self):
        service,file,request=self.service_fixture();module=service.repair_service_autonomy
        actual=self.h.atomic
        for index,change in enumerate(({'enabled':False},{'revision':'operator-revision'},{'authority_generation':999})):
            with self.subTest(change=change):
                actual(self.spool.parent/'autonomy-control.json',self.control)
                current=dict(request,id=('%032x'%(index+100)))
                def mutate_control(path,value):
                    actual(path,value)
                    if path.name=='bound-action.json':
                        # Real persisted control change after actual claim/bind;
                        # the product guard and mutation function are unchanged.
                        actual(self.spool.parent/'autonomy-control.json',dict(self.control,**change))
                with patch.object(self.h,'atomic',side_effect=mutate_control):
                    receipt=module.process(service,current,{}, {}, {}, [], [])
                self.assertEqual(receipt['state'],'failed');self.assertFalse(receipt['mutation_started'])
                self.assertTrue(receipt['result_known']);self.assertTrue(file.exists())
                self.assertFalse((self.state/'service-jobs'/current['id']/'bound-action.json').exists())


if __name__=='__main__':unittest.main()
