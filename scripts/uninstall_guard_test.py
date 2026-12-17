"""Uninstall admission tests; --native-shell uses only new isolated fake roots.

The normal command is portable and never executes system commands. The explicit
Linux/root mode uses real bash/flock in systemd RootDirectory namespaces, with
all systemctl/nft/remove operations intercepted. It never uninstalls the Lab or
production installation.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
import uuid
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('uninstall_test_updater',ROOT/'deploy/linux/update.py')
updater=importlib.util.module_from_spec(spec);spec.loader.exec_module(updater)
JOB='a'*32


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.jobs=Path(self.temp.name)/'jobs';self.jobs.mkdir()
        self.controller='LoadState=loaded\nActiveState=inactive\n';self.units=''
        self.calls=[]
        def command(argv,**kwargs):
            self.calls.append(argv)
            if argv[1]=='show':return types.SimpleNamespace(returncode=0,stdout=self.controller,stderr='')
            if argv[1]=='list-units':return types.SimpleNamespace(returncode=0,stdout=self.units,stderr='')
            raise AssertionError('admission attempted a mutating command')
        self.mock=patch.object(updater.subprocess,'run',side_effect=command);self.mock.start();self.addCleanup(self.mock.stop)

    def job(self,identifier=JOB,state='failed',worker=False,**fields):
        directory=self.jobs/identifier;directory.mkdir()
        receipt=dict(state=state,**fields);(directory/'receipt.json').write_text(json.dumps(receipt),encoding='utf-8')
        if worker:
            (directory/'package-worker.json').write_text(json.dumps({'unit':'donghuang-package-'+identifier+'.service',
                'state':state,'unit_finished':True}),encoding='utf-8')
        return directory

    def check(self):return updater.uninstall_idle_check(self.jobs)

    def test_empty_and_absent_legacy_job_directories(self):
        self.assertTrue(self.check()['idle']);self.jobs.rmdir();self.assertTrue(self.check()['idle'])

    def test_real_read_only_terminal_states_are_not_active_repairs(self):
        for index,state in enumerate(('previewed','observed','succeeded')):self.job(str(index+1)*32,state)
        self.assertEqual(self.check()['retained_unknown_jobs'],[])

    def test_reconciled_unknown_preserved_not_changed_to_success(self):
        directory=self.job(worker=True,effect='unknown',result_known=False,mutation_started=True)
        original=(directory/'receipt.json').read_bytes()
        self.units='donghuang-package-'+JOB+'.service loaded inactive dead fixture\n'
        self.assertEqual(self.check()['retained_unknown_jobs'],[JOB]);self.assertEqual((directory/'receipt.json').read_bytes(),original)

    def test_legacy_failed_receipt_without_known_result_is_retained_unknown(self):
        self.job();self.assertEqual(self.check()['retained_unknown_jobs'],[JOB])

    def test_active_controller_states_refused(self):
        for state in ('active','activating','deactivating','reloading'):
            with self.subTest(state=state):
                self.controller='LoadState=loaded\nActiveState='+state+'\n'
                with self.assertRaises(RuntimeError):self.check()

    def test_active_or_stopping_unit_refused_even_with_settled_record(self):
        self.job(worker=True,effect='unknown')
        for state in ('active','activating','deactivating','reloading'):
            with self.subTest(state=state):
                self.units='donghuang-package-'+JOB+'.service loaded '+state+' stopping fixture\n'
                with self.assertRaises(RuntimeError):self.check()

    def test_inactive_orphan_and_invalid_unit_identity_refused(self):
        for unit in ('donghuang-package-'+JOB+'.service','donghuang-package-unrecognized.service'):
            self.units=unit+' loaded inactive dead fixture\n'
            with self.assertRaises(RuntimeError):self.check()

    def test_bad_or_missing_repair_receipts_refused(self):
        directory=self.jobs/JOB;directory.mkdir()
        with self.assertRaises(RuntimeError):self.check()
        for raw in (b'{',b'[]',b'\xff',b'x'*((1<<20)+1)):
            (directory/'receipt.json').write_bytes(raw)
            with self.assertRaises(RuntimeError):self.check()

    def test_active_receipt_states_refused(self):
        directory=self.job()
        for state in ('running','backed_up','queued','unknown','unexpected'):
            (directory/'receipt.json').write_text(json.dumps({'state':state}))
            with self.assertRaises(RuntimeError):self.check()

    def test_package_requires_true_reconciliation_and_terminal_receipt(self):
        directory=self.job(worker=True)
        baseline={'unit':'donghuang-package-'+JOB+'.service','state':'failed','unit_finished':True}
        for patch_value in ({'unit_finished':False},{'unit_finished':'true'},{'state':'running'},{'unit':'wrong.service'}):
            (directory/'package-worker.json').write_text(json.dumps(dict(baseline,**patch_value)))
            with self.assertRaises(RuntimeError):self.check()
        (directory/'package-worker.json').write_text(json.dumps(baseline))
        (directory/'receipt.json').write_text('{"state":"previewed"}')
        with self.assertRaises(RuntimeError):self.check()

    def test_bad_package_json_and_missing_final_receipt_refused(self):
        directory=self.job(worker=True);(directory/'package-worker.json').write_text('[]')
        with self.assertRaises(RuntimeError):self.check()
        (directory/'package-worker.json').write_text('{')
        with self.assertRaises(RuntimeError):self.check()
        (directory/'receipt.json').unlink()
        with self.assertRaises(RuntimeError):self.check()

    def symlink(self,target,path,directory=False):
        try:path.symlink_to(target,target_is_directory=directory)
        except OSError:self.skipTest('platform cannot create symlinks; native shell covers symlink admission')

    def test_symlink_job_directory_refused(self):
        target=Path(self.temp.name)/'elsewhere';target.mkdir();(target/'receipt.json').write_text('{"state":"succeeded"}')
        self.symlink(target,self.jobs/JOB,True)
        with self.assertRaises(RuntimeError):self.check()

    def test_symlink_jobs_root_refused(self):
        original=self.jobs;target=Path(self.temp.name)/'linked';self.symlink(original,target,True);self.jobs=target
        with self.assertRaises(RuntimeError):self.check()

    def test_symlink_receipt_and_worker_refused(self):
        directory=self.job(worker=True);target=Path(self.temp.name)/'external.json';target.write_text('{"state":"succeeded"}')
        for name in ('receipt.json','package-worker.json'):
            path=directory/name;original=path.read_bytes();path.unlink();self.symlink(target,path)
            with self.assertRaises(RuntimeError):self.check()
            path.unlink();path.write_bytes(original)

    def test_invalid_job_name_or_non_directory_refused(self):
        path=self.jobs/'not-a-job';path.mkdir()
        with self.assertRaises(RuntimeError):self.check()
        path.rmdir();path.write_text('not a directory')
        with self.assertRaises(RuntimeError):self.check()

    def test_ambiguous_or_missing_controller_fields_refused(self):
        for value in ('LoadState=loaded\nActiveState=active\nActiveState=inactive\n','ActiveState=inactive\n','LoadState=unexpected\nActiveState=inactive\n'):
            self.controller=value
            with self.assertRaises(RuntimeError):self.check()

    def test_systemctl_failure_refuses_without_mutation(self):
        with patch.object(updater.subprocess,'run',return_value=types.SimpleNamespace(returncode=1,stdout='',stderr='unavailable')):
            with self.assertRaises(RuntimeError):self.check()
        with patch.object(updater.subprocess,'run',side_effect=OSError('unavailable')):
            with self.assertRaises(OSError):self.check()


STUB=r'''#!/usr/bin/python3.11
from pathlib import Path
import fcntl,json,os,shutil,sys
name=Path(sys.argv[0]).name;args=sys.argv[1:];config=json.loads(Path('/scenario.json').read_text())
locks=('/var/lib/donghuang-update-control/worker.lock','/run/donghuang-update.lock','/var/lib/donghuang-repair-control/execution.lock')
held=[]
for lock in locks:
 fd=os.open(lock,os.O_RDWR)
 try:
  try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:held.append(True)
  else:held.append(False);fcntl.flock(fd,fcntl.LOCK_UN)
 finally:os.close(fd)
event={'command':name,'args':args,'all_three_locks_held':all(held)}
with Path('/events.jsonl').open('a') as stream:stream.write(json.dumps(event)+'\n')
if not all(held):raise SystemExit(91)
if name=='systemctl':
 if args[0]=='show':
  print('LoadState=loaded');print('ActiveState='+config.get('controller_state','inactive'));raise SystemExit(0)
 if args[0]=='list-units':print(config.get('package_units',''));raise SystemExit(0)
 if args[0]=='is-active':raise SystemExit(3)
 if args[0] in ('disable','stop','daemon-reload'):raise SystemExit(0)
 raise SystemExit(92)
if name=='nft':
 if args==['-j','list','tables']:print('{"nftables":[]}');raise SystemExit(0)
 raise SystemExit(93)
if name=='rm':
 allowed=('/etc/systemd/system/donghuang-','/usr/local/bin/donghuang-','/usr/local/share/donghuang-host','/etc/donghuang/','/var/lib/donghuang-host')
 for value in args:
  if value.startswith('-'):continue
  if not any(value.startswith(prefix) for prefix in allowed):raise SystemExit(94)
  path=Path(value)
  if path.is_dir() and not path.is_symlink():shutil.rmtree(path)
  else:path.unlink(missing_ok=True)
 raise SystemExit(0)
if name in ('userdel','groupdel'):raise SystemExit(0)
raise SystemExit(95)
'''


NAMESPACE_PROBE=r'''from pathlib import Path
import json,os,stat,sys
paths=('/', '/run', '/run/donghuang-update.lock', '/var', '/var/lib',
       '/var/lib/donghuang-update-control', '/var/lib/donghuang-update-control/worker.lock',
       '/var/lib/donghuang-repair-control', '/var/lib/donghuang-repair-control/execution.lock',
       '/release', '/release/update.py', '/release/uninstall.sh')
def metadata(value):
 return {'uid':value.st_uid,'gid':value.st_gid,'mode':oct(stat.S_IMODE(value.st_mode)),
         'directory':stat.S_ISDIR(value.st_mode),'symlink':stat.S_ISLNK(value.st_mode),
         'device':value.st_dev,'inode':value.st_ino}
report={'pid':os.getpid(),'uid':os.getuid(),'euid':os.geteuid(),'gid':os.getgid(),
        'cwd':os.getcwd(),'sys_executable':sys.executable,'python_realpath':os.path.realpath(sys.executable),
        'paths':{},'mounts':[]}
for name in paths:
 try:
  value=os.lstat(name);entry={'lstat':metadata(value)}
  try:entry['stat']=metadata(os.stat(name))
  except OSError as error:entry['stat_error']={'error':str(error),'errno':error.errno}
  if stat.S_ISLNK(value.st_mode):entry['link_target']=os.readlink(name)
  report['paths'][name]=entry
 except OSError as error:report['paths'][name]={'error':str(error),'errno':error.errno}
for name in ('uid_map','gid_map'):
 try:report[name]=Path('/proc/self/'+name).read_text().strip()
 except OSError as error:report[name]={'error':str(error)}
try:
 report['mount_namespace']=os.readlink('/proc/self/ns/mnt')
 for line in Path('/proc/self/mountinfo').read_text().splitlines():
  fields=line.split();mountpoint=fields[4]
  if mountpoint in paths or mountpoint in ('/usr','/test-bin','/proc','/dev') or mountpoint.startswith('/run/'):
   report['mounts'].append(line)
except OSError as error:report['mountinfo_error']=str(error)
encoded=json.dumps(report,sort_keys=True)
Path('/namespace-diagnostics.json').write_text(encoded+'\n')
print('NATIVE_NAMESPACE_DIAGNOSTICS '+encoded,flush=True)
# Keep the exact same mount/user namespace and exit status as the real script.
os.execv('/bin/bash',['/bin/bash','/release/uninstall.sh',*sys.argv[1:]])
'''


def prepare_native_fixture_permissions(base):
    # These are newly created fake-root files, not host installation paths.
    # Do not inherit a CI/sudo umask such as 0002, or dereference the deliberately
    # unsafe symlinks used by the lock/state admission scenarios.
    for directory,children,files in os.walk(base,followlinks=False):
        for path in [Path(directory)]+[Path(directory)/name for name in children+files]:
            info=path.lstat()
            if stat.S_ISLNK(info.st_mode):continue
            if not stat.S_ISDIR(info.st_mode) and not stat.S_ISREG(info.st_mode):
                raise AssertionError('Unexpected native fixture type: '+str(path))
            os.chown(path,0,0)
            path.chmod(0o755 if stat.S_ISDIR(info.st_mode) or info.st_mode&0o111 else 0o644)


def native_fixture_permission_diagnostics(base,paths):
    result={}
    for path in paths:
        name=path.relative_to(base).as_posix()
        try:info=path.lstat()
        except FileNotFoundError:result[name]={'missing':True};continue
        result[name]={'uid':info.st_uid,'gid':info.st_gid,'mode':oct(stat.S_IMODE(info.st_mode)),
                      'directory':stat.S_ISDIR(info.st_mode),'symlink':stat.S_ISLNK(info.st_mode),
                      'device':info.st_dev,'inode':info.st_ino}
    return result


def native_shell(output):
    if sys.platform!='linux' or os.geteuid()!=0:raise SystemExit('--native-shell requires an isolated Linux/root test runner')
    import fcntl
    if not Path('/run/systemd/system').is_dir():raise SystemExit('native test requires systemd')
    native_python=Path(sys.executable).resolve()
    if not native_python.is_relative_to('/usr'):
        raise SystemExit('native test must use a system Python 3.10+ under /usr')
    output=Path(output).resolve()
    if not output.is_relative_to('/var/lib') and not output.is_relative_to('/home'):
        raise SystemExit('native test output must be a new explicit /var/lib or /home directory')
    output.mkdir(parents=True,exist_ok=False,mode=0o755);os.chown(output,0,0);output.chmod(0o755)
    sources={name:(ROOT/'deploy/linux'/name).read_bytes() for name in ('update.py','uninstall.sh')}
    scenarios=('lock_controller','lock_update','lock_repair','active_controller','active_package','stopping_package',
               'orphan_package','bad_record','unreconciled_package','checker_missing','legacy_empty','legacy_lock_only',
               'symlink_lock','symlink_state','settled_unknown','settled_unknown_purge','previewed_observed','cwd_module_injection')
    reports=[]
    for index,scenario in enumerate(scenarios):
        base=output/scenario;root=base/'root';root.mkdir(parents=True);private_local=base/'usr-local';private_local.mkdir()
        mocks=base/'mocks';mocks.mkdir();release=root/'release';release.mkdir()
        for name in ('usr','etc/systemd/system','var/lib','run','test-bin'):(root/name).mkdir(parents=True,exist_ok=True)
        for name,target in (('bin','usr/bin'),('sbin','usr/sbin'),('lib','usr/lib'),('lib64','usr/lib64')):(root/name).symlink_to(target)
        for name in ('bin','share/donghuang-host'):(private_local/name).mkdir(parents=True,exist_ok=True)
        (private_local/'bin/donghuang-host').write_text('fixture binary\n')
        for name in ('donghuang-host.service','donghuang-repair-control.service','donghuang-update-control.service','donghuang-update-control.timer'):
            (root/'etc/systemd/system'/name).write_text('# inert test fixture\n')
        for name in ('systemctl','nft','rm','userdel','groupdel'):
            (mocks/name).write_text(STUB.replace('#!/usr/bin/python3.11','#!'+str(native_python),1));(mocks/name).chmod(0o755)
        # The private /usr/local hides the Lab's generic python3 alias. Map the
        # same real system interpreter into the test PATH, not a fake checker.
        (mocks/'python3').symlink_to(native_python)
        for name,data in sources.items():(release/name).write_bytes(data)
        (release/'namespace-probe.py').write_text(NAMESPACE_PROBE)
        (release/'uninstall.sh').chmod(0o755)
        (release/'SHA256SUMS').write_text(''.join(hashlib.sha256(data).hexdigest()+'  '+name+'\n' for name,data in sources.items()))
        (root/'etc/passwd').write_text('root:x:0:0:root:/root:/bin/bash\n')
        (root/'etc/group').write_text('root:x:0:\n');(root/'etc/nsswitch.conf').write_text('passwd: files\ngroup: files\n')
        lock_paths=[root/'var/lib/donghuang-update-control/worker.lock',root/'run/donghuang-update.lock',root/'var/lib/donghuang-repair-control/execution.lock']
        for path in lock_paths:path.parent.mkdir(parents=True,exist_ok=True);path.write_text('LOCK-CONTENT-MUST-NOT-TRUNCATE\n')
        jobs=root/'var/lib/donghuang-repair-control/jobs';jobs.mkdir()
        job=jobs/JOB;job.mkdir()
        receipt={'state':'failed','effect':'unknown','result_known':False,'mutation_started':True}
        (job/'receipt.json').write_text(json.dumps(receipt))
        worker={'unit':'donghuang-package-'+JOB+'.service','state':'failed','unit_finished':True}
        (job/'package-worker.json').write_text(json.dumps(worker))
        ledger=root/'var/lib/donghuang-repair-control/autonomy-ledger.json';ledger.write_text('[{"state":"failed","no_replay":true}]\n')
        config={};expected=75
        if scenario=='active_controller':config['controller_state']='active'
        if scenario in ('active_package','stopping_package'):
            config['package_units']='donghuang-package-'+JOB+'.service loaded '+('active running' if scenario=='active_package' else 'deactivating stop')+' fixture'
        if scenario=='orphan_package':
            shutil.rmtree(job);config['package_units']='donghuang-package-'+JOB+'.service loaded inactive dead fixture'
        if scenario=='bad_record':(job/'package-worker.json').write_text('{')
        if scenario=='unreconciled_package':worker['unit_finished']=False;(job/'package-worker.json').write_text(json.dumps(worker))
        if scenario=='checker_missing':(release/'update.py').unlink()
        if scenario in ('legacy_empty','legacy_lock_only'):
            (release/'update.py').unlink();shutil.rmtree(jobs);ledger.unlink()
            if scenario=='legacy_empty':lock_paths[2].unlink();lock_paths[2].parent.rmdir()
            expected=0
        if scenario=='symlink_lock':
            (root/'var/lib/lock-target').write_text('UNTOUCHED\n');lock_paths[1].unlink();lock_paths[1].symlink_to('/var/lib/lock-target')
            expected=1
        if scenario=='symlink_state':
            shutil.move(str(root/'var/lib/donghuang-repair-control'),str(root/'var/lib/retained-control'))
            (root/'var/lib/donghuang-repair-control').symlink_to('/var/lib/retained-control');expected=1
        if scenario in ('settled_unknown','settled_unknown_purge'):
            config['package_units']='donghuang-package-'+JOB+'.service loaded inactive dead fixture';expected=0
        if scenario=='previewed_observed':
            (job/'package-worker.json').unlink();(job/'receipt.json').write_text('{"state":"previewed"}')
            other=jobs/('b'*32);other.mkdir();(other/'receipt.json').write_text('{"state":"observed"}');expected=0
        if scenario=='cwd_module_injection':
            untrusted=root/'untrusted';untrusted.mkdir()
            (untrusted/'json.py').write_text("open('/cwd-json-imported','w').write('harmless isolated fixture')\nraise SystemExit(96)\n")
            expected=0
        (root/'scenario.json').write_text(json.dumps(config))
        prepare_native_fixture_permissions(base)
        diagnostic_paths=[root,root/'run',root/'var',root/'var/lib',private_local,mocks,release,
                          release/'update.py',release/'uninstall.sh',release/'SHA256SUMS']
        diagnostic_paths+=list(dict.fromkeys(path.parent for path in lock_paths))+lock_paths
        permissions=native_fixture_permission_diagnostics(base,diagnostic_paths)
        (base/'fixture-permissions.json').write_text(json.dumps(permissions,indent=2)+'\n')
        evidence={p.relative_to(root).as_posix():p.read_bytes() for p in (root/'var/lib').rglob('*.json') if p.is_file()}
        held=None
        if scenario.startswith('lock_'):
            slot={'lock_controller':0,'lock_update':1,'lock_repair':2}[scenario]
            held=os.open(lock_paths[slot],os.O_RDWR);fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
        unit='dh-uninstall-guard-'+uuid.uuid4().hex+'.service'
        command=['systemd-run','--quiet','--wait','--pipe','--unit='+unit,
            '--property=RootDirectory='+str(root),'--property=PrivateNetwork=yes','--property=PrivateDevices=yes',
            '--property=PrivateTmp=yes','--property=MountAPIVFS=yes','--property=MemoryMax=128M','--property=RuntimeMaxSec=30',
            '--property=WorkingDirectory='+('/untrusted' if scenario=='cwd_module_injection' else '/'),
            '--property=BindReadOnlyPaths=/usr '+str(mocks)+':/test-bin '+str(mocks/'systemctl')+':/usr/bin/systemctl',
            # Modern systemd overlays RootDirectory's /run with a new tmpfs.
            # Bind this private directory explicitly so held locks stay on the
            # same inodes; never bind the real host /run into this fake root.
            '--property=BindPaths='+str(private_local)+':/usr/local '+str(root/'run')+':/run',
            '--setenv=PATH=/test-bin:/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin',
            str(native_python),'-I','/release/namespace-probe.py']
        if scenario=='settled_unknown_purge':command.append('--purge')
        try:
            result=subprocess.run(command,capture_output=True,timeout=45)
        finally:
            if held is not None:os.close(held)
            subprocess.run(['systemctl','stop',unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        (base/'shell.log').write_bytes(result.stdout+result.stderr)
        namespace_path=root/'namespace-diagnostics.json'
        if not namespace_path.is_file():
            raise AssertionError(scenario+': namespace diagnostics missing '+(result.stdout+result.stderr).decode(errors='replace'))
        namespace=json.loads(namespace_path.read_text())
        for name in ('/run','/run/donghuang-update.lock'):
            before=permissions['root'+name];inside=namespace['paths'][name].get('lstat',{})
            fields=('device','inode','uid','gid','mode','directory','symlink')
            if any(inside.get(field)!=before.get(field) for field in fields):
                raise AssertionError(scenario+': private runtime inode/permissions changed: '+name+' '+
                                     json.dumps({'outside':before,'inside':namespace['paths'][name]},sort_keys=True))
        events=[json.loads(line) for line in (root/'events.jsonl').read_text().splitlines()] if (root/'events.jsonl').exists() else []
        mutations=[event for event in events if event['command']!='systemctl' or event['args'][0] not in ('show','list-units','is-active')]
        if result.returncode!=expected:
            raise AssertionError(scenario+': unexpected exit '+str(result.returncode)+' '+(result.stdout+result.stderr).decode(errors='replace')+
                                 '\nFixture ownership/modes: '+json.dumps(permissions,sort_keys=True))
        if expected:
            assert not mutations,(scenario,mutations)
            assert (private_local/'bin/donghuang-host').is_file()
        else:
            assert mutations and all(event['all_three_locks_held'] for event in events),scenario
            assert not (private_local/'bin/donghuang-host').exists()
        for relative,data in evidence.items():assert (root/relative).read_bytes()==data,(scenario,'evidence changed',relative)
        for path in lock_paths:
            if path.is_symlink() or scenario=='symlink_state' and 'repair-control' in str(path):continue
            if path.exists():
                if scenario=='legacy_empty' and path==lock_paths[2]:assert path.read_bytes()==b''
                else:assert path.read_text()=='LOCK-CONTENT-MUST-NOT-TRUNCATE\n'
                fd=os.open(path,os.O_RDWR)
                try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                finally:os.close(fd)
        if scenario=='symlink_lock':assert (root/'var/lib/lock-target').read_text()=='UNTOUCHED\n'
        if scenario=='cwd_module_injection':assert not (root/'cwd-json-imported').exists(),'untrusted cwd module ran'
        reports.append({'scenario':scenario,'passed':True,'exit':result.returncode,'mutating_stub_calls':len(mutations),
            'all_observed_commands_held_three_real_locks':all(e['all_three_locks_held'] for e in events),
            'runtime_run_and_lock_identity_verified':True,
            'durable_evidence_unchanged':True,'lock_contents_not_truncated':True})
    summary={'passed':True,'tests':reports,'count':len(reports),'source_sha256':{name:hashlib.sha256(data).hexdigest() for name,data in sources.items()},
        'real_uninstall_executed_on_host':False,'real_flock_used':True,'root_isolation':'systemd RootDirectory, read-only host /usr, private /usr/local and /etc/state; no host systemd socket; private network/devices',
        'system_mutations':'systemctl/nft/remove/user operations intercepted; only private fixture files can be removed'}
    (output/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary))


if __name__=='__main__':
    if '--native-shell' in sys.argv:
        parser=argparse.ArgumentParser();parser.add_argument('--native-shell',action='store_true');parser.add_argument('--output',required=True)
        args=parser.parse_args();native_shell(args.output)
    else:unittest.main()
