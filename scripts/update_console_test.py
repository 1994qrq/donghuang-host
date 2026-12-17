"""Root-helper boundaries; actual installation is covered by the Ubuntu lab."""
import datetime
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
def module(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/'deploy/linux'/name)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

@unittest.skipIf(os.name=='nt','root helper requires Linux file ownership and locks')
class UpdateConsoleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.worker=module('update-control.py');self.store=self.worker.store;self.update=self.store.updater()
        for obj,key,value in [(self.worker,'ROOT',self.root/'control'),(self.worker,'REQUEST',self.root/'data/request.json'),(self.worker,'INSTALLED',self.root/'VERSION'),(self.worker,'REPAIR',self.root/'repair'),(self.worker,'AGENT_UID',os.getuid()),(self.store,'ROOT',self.root/'releases'),(self.update,'RECEIPT',self.root/'receipt.json')]:
            p=patch.object(obj,key,value);p.start();self.addCleanup(p.stop)
        self.worker.ROOT.mkdir();self.worker.REQUEST.parent.mkdir();self.worker.INSTALLED.write_text('v0.1.8')
        for obj,key,value in [(self.store,'updater',lambda:self.update),(self.store,'arch',lambda:'amd64')]:
            p=patch.object(obj,key,value);p.start();self.addCleanup(p.stop)
        self.manifest={'version':'v0.1.9','sha256':'a'*64,'arch':'amd64'}
        self.store.ROOT.mkdir();(self.store.ROOT/'latest.json').write_text(json.dumps(self.manifest))
        self.request={'id':'b'*32,'kind':'apply','created':self.worker.now().isoformat(),'current':'v0.1.8','version':'v0.1.9','sha256':'a'*64,'confirm':True}

    def archive(self,version='v0.1.9',extra=b'binary',arch='amd64'):
        target=self.root/(version+hashlib.sha256(extra).hexdigest()[:5]+'.tar.gz')
        data={'VERSION':version.encode(),'ARCH':arch.encode(),'donghuang-host':extra,'install.sh':b'#!/bin/sh'}
        data['SHA256SUMS']=''.join(hashlib.sha256(v).hexdigest()+'  '+k+'\n' for k,v in data.items()).encode()
        with tarfile.open(target,'w:gz') as tar:
            for name,value in data.items():
                member=tarfile.TarInfo('donghuang-host-linux-'+arch+'/'+name);member.size=len(value);tar.addfile(member,io.BytesIO(value))
        return target,hashlib.sha256(target.read_bytes()).hexdigest()

    def result(self):return json.loads((self.worker.ROOT/'status.json').read_text())

    def run_job(self,request=None,observations=None,guard=None):
        def api(route,authenticated=False):
            if route.endswith('guard'): return guard or {'id':self.request['id'],'ready':True,'current':'v0.1.8'}
            if route=='health':return {'version':self.manifest['version']}
            return {'ready':True}
        def install(args,**kwargs):
            self.update.RECEIPT.write_text(json.dumps({'job_id':self.request['id'],'state':'installed','backup':'/lab/backup'}))
            return subprocess.CompletedProcess(args,0)
        with patch.object(self.worker,'disk_check',return_value={}),patch.object(self.store,'candidate',return_value=(self.manifest,self.root/'release.tar.gz')),patch.object(self.worker,'observers',return_value=observations or []),patch.object(self.worker,'api',side_effect=api),patch.object(self.worker.subprocess,'run',side_effect=install) as run:
            self.worker.execute(request or self.request)
            return run.call_count

    def test_stage_validates_arch_checksum_and_immutable_versions(self):
        (self.store.ROOT/'latest.json').unlink()  # exercise first real stage
        archive,digest=self.archive()
        manifest=self.store.stage(archive,digest)
        self.assertEqual(self.store.candidate()[0],manifest)
        archive,digest=self.archive(extra=b'changed')
        with self.assertRaisesRegex(ValueError,'相同版本'):self.store.stage(archive,digest)
        archive,digest=self.archive(version='v0.1.8')
        with self.assertRaisesRegex(ValueError,'降级'):self.store.stage(archive,digest)
        archive,digest=self.archive(version='v0.1.10',arch='arm64')
        with self.assertRaisesRegex(ValueError,'架构'):self.store.stage(archive,digest)
        with self.assertRaisesRegex(ValueError,'校验'):self.store.stage(archive,'0'*64)

    def test_staged_corruption_is_detected(self):
        (self.store.ROOT/'latest.json').unlink()
        archive,digest=self.archive();self.store.stage(archive,digest)
        (self.store.ROOT/(digest+'.tar.gz')).write_bytes(b'corrupt')
        with self.assertRaisesRegex(ValueError,'校验'):self.store.candidate()

    def test_request_rejects_symlink_fifo_and_oversize(self):
        self.worker.REQUEST.symlink_to(self.worker.INSTALLED)
        with self.assertRaises(OSError):self.worker.read_request()
        self.worker.REQUEST.unlink();os.mkfifo(self.worker.REQUEST)
        with self.assertRaises(ValueError):self.worker.read_request()
        self.worker.REQUEST.unlink();self.worker.REQUEST.write_text('x'*4097)
        with self.assertRaises(ValueError):self.worker.read_request()

    def test_confirmation_checks_and_downgrade_block_before_install(self):
        for change in [{'confirm':False},{'sha256':'0'*64},{'version':'v0.2.0'},{'current':'v0.1.7'},{'created':(self.worker.now()-datetime.timedelta(minutes=3)).isoformat()}]:
            with self.subTest(change=change):
                (self.worker.ROOT/'status.json').unlink(missing_ok=True)
                self.assertEqual(self.run_job(dict(self.request,**change)),0)
                self.assertEqual(self.result()['state'],'failed')
        (self.worker.ROOT/'status.json').unlink()
        self.manifest['version']='v0.1.7'
        self.assertEqual(self.run_job(dict(self.request,version='v0.1.7')),0)

    def test_confirmed_source_build_migration_keeps_exact_guard_identity(self):
        self.worker.INSTALLED.write_text('v0.2.0-local.1')
        self.manifest.update(version='v0.2.1')
        (self.store.ROOT/'latest.json').write_text(json.dumps(self.manifest))
        self.request.update(current='v0.2.0-local.1',version='v0.2.1')
        guard={'id':self.request['id'],'current':self.request['current'],'ready':True}
        self.assertEqual(self.run_job(guard=guard),1)
        self.assertEqual(self.result()['state'],'installed')

    def test_active_ai_guard_blocks_install(self):
        self.assertEqual(self.run_job(guard={'id':self.request['id'],'current':'v0.1.8','ready':False}),0)
        self.assertEqual(self.result()['state'],'waiting')

    def test_observation_requires_explicit_confirmation(self):
        self.assertEqual(self.run_job(observations=['donghuang-host-observe-lab.service']),0)
        self.assertIn('连续观察',self.result()['stage']);self.assertEqual(self.result()['state'],'waiting')

    def test_active_or_queued_repairs_block_install(self):
        directory=self.worker.REPAIR/'job';directory.mkdir(parents=True)
        (directory/'receipt.json').write_text('{"state":"running"}')
        self.assertEqual(self.run_job(),0)
        (directory/'receipt.json').write_text('{"state":"succeeded"}')
        (self.worker.ROOT/'status.json').unlink()
        pending=self.worker.REQUEST.parent/'repair-jobs'/'pending';pending.mkdir(parents=True);(pending/'request.json').write_text('{}')
        self.assertEqual(self.run_job(),0)

    def test_successful_receipt_is_not_replayed(self):
        self.assertEqual(self.run_job(),1)
        self.assertEqual(self.result()['state'],'installed')
        self.assertEqual(self.run_job(),0)

    def test_accepted_wait_survives_original_ttl_and_rechecks_only_on_dispatch(self):
        start=self.worker.now(); guard={'id':self.request['id'],'current':'v0.1.8','ready':False,'blockers':['已有会话']}
        with patch.object(self.store,'candidate',side_effect=AssertionError('hash while busy')),patch.object(self.worker,'disk_check',side_effect=AssertionError('walk while busy')),patch.object(self.worker,'api',return_value=guard):
            self.worker.execute(self.request);initial=(self.worker.ROOT/'status.json').stat().st_mtime_ns
            with patch.object(self.worker,'now',return_value=start+datetime.timedelta(hours=3)):self.worker.execute(None)
            self.assertEqual(self.result()['stage'],'已有会话');self.assertEqual(initial,(self.worker.ROOT/'status.json').stat().st_mtime_ns)
        # A replaced agent inbox cannot switch the target or observation grant.
        self.assertEqual(self.run_job(dict(self.request,version='v9.9.9',sha256='d'*64,interrupt_observation=True)),1)
        self.assertEqual(self.result()['version'],'v0.1.9');self.assertEqual(self.result()['state'],'installed');self.assertEqual(self.run_job(),0)

    def test_cancel_during_slow_validation_wins_at_dispatch_fence(self):
        def cancel(): self.worker.REQUEST.with_name('update-cancel.json').write_text(json.dumps({'id':self.request['id']}));return {}
        with patch.object(self.worker,'api',return_value={'id':self.request['id'],'current':'v0.1.8','ready':True}),patch.object(self.worker,'observers',return_value=[]),patch.object(self.store,'candidate',return_value=(self.manifest,self.root/'a')),patch.object(self.worker,'disk_check',side_effect=cancel),patch.object(self.worker.subprocess,'run') as run:
            self.worker.execute(self.request);self.assertEqual(self.result()['state'],'cancelled');run.assert_not_called();self.worker.execute(self.request);run.assert_not_called()

    def test_wait_expiry_and_substituted_release_never_install(self):
        guard={'id':self.request['id'],'current':'v0.1.8','ready':False}
        self.assertEqual(self.run_job(guard=guard),0);deadline=self.worker.request_time(self.result()['expires_at'])
        with patch.object(self.worker,'now',return_value=deadline):self.worker.execute(None)
        self.assertEqual(self.result()['state'],'expired');(self.worker.ROOT/'status.json').unlink()
        self.assertEqual(self.run_job(guard=guard),0);(self.store.ROOT/'latest.json').write_text(json.dumps(dict(self.manifest,sha256='d'*64)))
        self.assertEqual(self.run_job(),0);self.assertEqual(self.result()['state'],'failed')

    def test_new_observer_not_covered_by_old_user_consent(self):
        old='donghuang-host-observe-initial.service';new='donghuang-host-observe-new.service';request=dict(self.request,interrupt_observation=True,observations=[old]);self.assertEqual(self.run_job(request=request,observations=[old,new]),0);self.assertEqual(self.result()['state'],'waiting');self.assertFalse((self.worker.ROOT/'observation-interruption.json').exists());self.assertEqual(self.run_job(request=request),1)

    def test_observer_exits_between_snapshot_and_stop(self):
        unit='donghuang-host-observe-ephemeral.service';request=dict(self.request,interrupt_observation=True,observations=[unit]);calls=[]
        def native(args,**kwargs):
            calls.append(args[0]);
            if args[0]=='systemctl':raise subprocess.CalledProcessError(5,args)
            self.update.RECEIPT.write_text(json.dumps({'job_id':request['id'],'state':'installed'}));return subprocess.CompletedProcess(args,0)
        def api(route,auth=False):return {'id':request['id'],'current':'v0.1.8','ready':True,'version':'v0.1.9'}
        with patch.object(self.worker,'observers',side_effect=[[unit],[unit],[]]),patch.object(self.worker,'disk_check',return_value={}),patch.object(self.store,'candidate',return_value=(self.manifest,self.root/'a')),patch.object(self.worker,'api',side_effect=api),patch.object(self.worker.subprocess,'run',side_effect=native):self.worker.execute(request)
        self.assertEqual(self.result()['state'],'installed');self.assertEqual(calls,['systemctl','/usr/local/bin/donghuang-update'])

    def test_durable_expiry_veto_survives_backward_clock(self):
        self.assertEqual(self.run_job(guard={'id':self.request['id'],'current':'v0.1.8','ready':False}),0)
        self.worker.REQUEST.with_name('update-expired.json').write_text(json.dumps({'id':self.request['id']}))
        with patch.object(self.worker,'now',return_value=self.worker.now()-datetime.timedelta(hours=1)):
            self.assertEqual(self.run_job(),0);self.assertEqual(self.result()['state'],'expired')

    def test_interruption_never_replays_and_requires_matching_receipt(self):
        status={'id':self.request['id'],'state':'installing','version':'v0.1.9'}
        self.worker.save('status.json',status)
        self.update.RECEIPT.write_text(json.dumps({'job_id':'c'*32,'state':'installed'}))
        self.assertEqual(self.run_job(),0)
        self.assertEqual(self.result()['state'],'interrupted')
        self.worker.save('status.json',status)
        self.update.RECEIPT.write_text(json.dumps({'job_id':self.request['id'],'state':'installed','backup':'/lab/backup'}))
        self.assertEqual(self.run_job(),0)
        self.assertEqual(self.result()['state'],'installed')

    def test_backup_free_space_failure(self):
        with patch.object(self.update,'PATHS',()),patch.object(self.update,'BACKUPS',self.root/'backups'),patch.object(self.worker.shutil,'disk_usage',return_value=type('Disk',(),{'free':0})()):
            with self.assertRaisesRegex(ValueError,'空间不足'):self.worker.disk_check()

    def test_external_receipt_requires_completed_install_and_running_version(self):
        receipt={'state':'preparing','version':'v0.1.9','archive_sha256':'a'*64,'backup':'/lab/backup'}
        self.update.RECEIPT.write_text(json.dumps(receipt))
        with patch.object(self.worker,'api',return_value={'version':'v0.1.9'}) as api:
            self.worker.external_receipt();api.assert_not_called()
        receipt['state']='installed';self.update.RECEIPT.write_text(json.dumps(receipt))
        with patch.object(self.worker,'api',return_value={'version':'v0.1.8'}):self.worker.external_receipt()
        self.assertFalse((self.worker.ROOT/'last-upgrade.json').exists())
        with patch.object(self.worker,'api',return_value={'version':'v0.1.9'}):self.worker.external_receipt()
        result=json.loads((self.worker.ROOT/'last-upgrade.json').read_text())
        self.assertEqual(result['state'],'installed')
        self.assertEqual(result['source'],'deployment_pipeline_or_cli')
        with patch.object(self.worker,'api') as api:
            self.worker.external_receipt();api.assert_not_called()

if __name__=='__main__':unittest.main()
