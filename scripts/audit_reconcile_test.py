"""Exercise repeated kernel readback, rollback of a missing rule, and exact scope."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux audit adapter')
class StableReadback(unittest.TestCase):
    def setUp(self):
        src=Path(__file__).resolve().parents[1]/'deploy/linux/audit-refresh.py'
        spec=importlib.util.spec_from_file_location('sensor_rules',src);self.m=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.m)
        self.m.family_supported_arch=lambda:False  # Exercise the broad-only path.

    def test_equivalent_fields_never_cover_a_different_scope(self):
        sig=self.m.rule_signature
        desired='-a always,exit -F arch=b64 -S connect -F euid=33 -F exe=/usr/bin/python3 -k donghuang_service_connect'
        real=desired.replace('-k ','-F key=');self.assertEqual(sig(desired),sig(real))
        for other in [real.replace('euid=33','euid=34'),real.replace('arch=b64','arch=b32'),real.replace(' connect ',' bind '),real.replace('/usr/bin/python3','/usr/bin/python3.11'),real.replace('key=donghuang','key=operator'),real+' -F success=1']:
            self.assertNotEqual(sig(desired),sig(other))
        watch='-w /var/www -p wa -k donghuang_web_write';native='-a always,exit -S all -F dir=/var/www/ -F perm=aw -F key=donghuang_web_write'
        self.assertEqual(sig(watch),sig(native));self.assertEqual(self.m.readback_roots(watch.replace('-k ','-F key=')),{'/var/www'})
        for bad in [native+' -F uid=1',native.replace('perm=aw','perm=rwa'),native.replace('-S all','-S chmod'),native.replace('always','never')]:self.assertNotEqual(sig(watch),sig(bad))

    def test_address_family_kernel_readback_requires_exact_family_and_filters(self):
        # Actual `auditctl -l` spellings on Noble 6.8.0-147 and Bullseye
        # 5.10.0-46/x86_64. Only the unique per-run test key is normalized.
        for uid,exe,observed in [
                (65534,'','-a always,exit -F arch=b64 -S connect -F euid=65534 -F saddr_fam={} -F key=dheval_fixture'),
                (0,' -F exe=/usr/bin/python3.12','-a always,exit -F arch=b64 -S connect -F euid=0 -F exe=/usr/bin/python3.12 -F saddr_fam={} -F key=dheval_fixture'),
                (0,' -F exe=/usr/bin/python3.9','-a always,exit -F arch=b64 -S connect -F euid=0 -F exe=/usr/bin/python3.9 -F saddr_fam={} -F key=dheval_fixture'),
                (0,' -F exe=/usr/libexec/platform-python3.6','-a always,exit -F arch=b64 -S connect -F euid=0 -F exe=/usr/libexec/platform-python3.6 -F saddr_fam={} -F key=dheval_fixture')]:
            for family in (2,10):
                candidate=f'-a always,exit -F arch=b64 -S connect -F euid={uid}{exe} -F saddr_fam={family} -k dheval_fixture'
                listed=observed.format(family);sig=self.m.rule_signature
                self.assertEqual(sig(candidate),sig(listed))
                self.assertNotEqual(sig(candidate),sig(listed.replace(f'saddr_fam={family}','saddr_fam=1')))
                self.assertNotEqual(sig(candidate),sig(listed+' -F success=1'))
                self.assertNotEqual(sig(candidate),sig(listed.replace(f' -F saddr_fam={family}','')))
                # Kernel readback may reorder fields, but may not drop one.
                self.assertEqual(sig(candidate),sig(listed.replace(f'-S connect -F euid={uid}',f'-F euid={uid} -S connect')))

    def test_repeat_is_read_only_and_missing_rule_must_be_recovered_and_verified(self):
        m=self.m;uid=type('User',(),{'pw_uid':33})();operator='-a always,exit -F arch=b64 -S connect -F euid=88 -F key=operator'
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);m.PROC=d/'proc';boot=m.PROC/'sys/kernel/random/boot_id';boot.parent.mkdir(parents=True);boot.write_text('fixture');m.CONFIG=d/'config';m.CONFIG.write_text('{"sensors":{"web_roots":[]}}');m.RULES=d/'rules';m.STATUS=d/'status';m.HINTS=d/'none'
            active={operator};added=[];reject=[]
            def kernel(args):
                rc=0;out='';err=''
                if args==['-s']:out='enabled 1\nlost 0\n'
                elif args==['-l']:out='\n'.join(active)
                elif args[0]=='-a':
                    added.append(args);line=' '.join(args).replace('-k ','-F key=')
                    if reject or line in active:rc=1;err='Rule exists'
                    else:active.add(line)
                else:self.fail('Unexpected mutation: '+str(args))
                return subprocess.CompletedProcess(args,rc,out,err)
            with patch.object(sys,'argv',['audit-refresh']),patch.object(m,'run',kernel),patch.object(m,'trusted',return_value=True),patch.object(m.pwd,'getpwnam',return_value=uid),patch.object(m.pwd,'getpwall',return_value=[]):
                m.refresh();self.assertEqual(len(added),2);added.clear();m.refresh();self.assertEqual(added,[])
                rule=next(l for l in active if 'donghuang_service_connect' in l);active.remove(rule);m.refresh();self.assertEqual(len(added),1);self.assertIn(rule,active);self.assertIn(operator,active)
                active.remove(rule);reject.append(True)
                with self.assertRaises(SystemExit):m.refresh()
                self.assertEqual(json.loads(m.STATUS.read_bytes())['state'],'error');self.assertIn(operator,active)

    def test_recording_start_follows_what_was_seen_in_this_boot(self):
        # (previous report, recording now, expected). 500 is the current uptime.
        for prior,recording,want in [
                ({'recording_from':'off'},True,500),({'state':'disabled'},True,500),
                ({'recording_from':'off'},False,'off'),({},False,'off'),
                # Contexts already handed out survive a later pause.
                ({'recording_from':'boot'},False,'boot'),({'recording_from':310.5},False,310.5),
                ({'recording_from':310.5},True,310.5),({'recording_from':'boot'},True,'boot'),
                ({'recording_from':'boot','state':'disabled'},True,'boot'),
                ({},True,'inferred'),({'state':'active'},True,'inferred'),({'state':'error'},True,'inferred')]:
            with self.subTest(prior=prior,recording=recording),patch.object(self.m,'inferred_start',return_value='inferred'):
                self.assertEqual(self.m.recording_start(prior,recording,500),want)

    def test_unseen_switch_on_is_inferred_only_from_clear_evidence(self):
        m=self.m;now=1_800_000_000
        def unit(name,at):return f'Id={name}\nActiveState={"active" if at else "inactive"}\nActiveEnterTimestampMonotonic={int(at*1e6)}\n'
        def first(at):return f'type=DAEMON_START msg=audit({now-9000+at}.093:516): op=start\ntype=X msg=audit({now}.1:9): x\n'
        for name,auditd,journald,log,rotated,cmdline,want in [
                ('receiver opened long after boot',0,5182,None,False,'quiet',5182),
                ('receiver opened at boot',0,3,None,False,'quiet','boot'),
                ('kernel asked to record from the start',0,5182,None,False,'quiet audit=1','boot'),
                ('auditd installed, receiver opened later',4000,5182,first(4000),False,'quiet',4000),
                ('auditd running since boot',7,5182,first(7),False,'quiet','boot'),
                ('log reaches back before this boot',4000,5182,first(-50000),False,'quiet','boot'),
                ('log rotated, its beginning is gone',4000,5182,first(4000),True,'quiet','boot'),
                ('auditd logs elsewhere',4000,0,None,False,'quiet','boot'),
                ('log starts with something else',4000,0,'garbage\n',False,'quiet','boot'),
                ('nobody claims it',0,0,None,False,'quiet','boot')]:
            with self.subTest(name),tempfile.TemporaryDirectory() as t:
                d=Path(t);m.PROC=d;(d/'cmdline').write_text(cmdline+'\n');m.AUDIT_LOG=d/'audit.log'
                if log:m.AUDIT_LOG.write_text(log)
                if rotated:(d/'audit.log.1').write_text('older\n')
                shown=unit('auditd.service',auditd)+'\n'+unit('systemd-journald-audit.socket',journald)
                with patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],0,shown,'')),patch.object(m.time,'time',return_value=now):
                    got=m.inferred_start(9000.0)
                self.assertEqual(got,want) if isinstance(want,str) else self.assertAlmostEqual(got,want,delta=1)

    def test_only_programs_older_than_recording_that_do_the_work_are_named(self):
        m=self.m;hz=100
        with tempfile.TemporaryDirectory() as t,patch.object(m.os,'sysconf',return_value=hz):
            m.PROC=Path(t);space=0
            def process(pid,exe,started,ppid=1,cmdline='',listen=False,unit='other.service',comm='x'):
                p=m.PROC/str(pid);(p/'fd').mkdir(parents=True);(p/'net').mkdir();(p/'ns').mkdir()
                (p/'exe').symlink_to(exe);(p/'ns/net').symlink_to('net:[%d]'%pid)
                (p/'stat').write_text('%d (%s) S %d '%(pid,comm,ppid)+' '.join(['0']*17)+' %d 0\n'%(started*hz))
                (p/'cmdline').write_bytes(cmdline.encode()+b'\0');(p/'cgroup').write_text('0::/system.slice/%s\n'%unit)
                (p/'net/tcp').write_text('sl local rem st\n 0: 0100007F:1F90 00000000:0000 %s 0:0 0:0 0 0 0 %d 1\n'%('0A' if listen else '01',pid*7))
                (p/'fd/3').symlink_to('socket:[%d]'%(pid*7));(p/'fd/4').symlink_to('/dev/null')
            process(10,'/www/server/php/74/sbin/php-fpm',50,cmdline='php-fpm: master process (/etc/php-fpm.conf)')
            process(11,'/www/server/php/74/sbin/php-fpm',50,ppid=10,comm='php-fpm) S 1 (odd')
            process(12,'/www/server/php/74/sbin/php-fpm (deleted)',99,ppid=10)
            process(13,'/www/server/php/74/sbin/php-fpm',101,ppid=10)      # started after recording began
            process(20,'/usr/sbin/httpd',50);process(21,'/usr/sbin/httpd',300,ppid=20)  # reloaded: only the parent is old
            process(30,'/usr/sbin/mysqld',50,listen=True)
            process(31,'/opt/app/server',50,listen=True);process(32,'/opt/app/batch',50)
            process(40,'/usr/sbin/sshd',50,listen=True);process(41,'/usr/bin/docker-proxy',50,listen=True)
            process(42,'/usr/bin/postgres',50,listen=True);process(43,'/usr/lib/systemd/systemd',1,listen=True)
            process(50,'/usr/bin/python3.11',50,unit='donghuang-host.service');process(51,'/usr/bin/node',50)
            (m.PROC/'60').mkdir()  # a kernel thread has no program to read
            rows=m.unrecorded_programs([p for p in m.PROC.iterdir()],100)
            for row in rows:row['pids'].sort()
            self.assertEqual(rows,[
                {'program':'php-fpm','processes':2,'pids':[11,12],'site':True},
                {'program':'mysqld','processes':1,'pids':[30],'site':False},
                {'program':'node','processes':1,'pids':[51],'site':False},
                {'program':'server','processes':1,'pids':[31],'site':False}])
            self.assertEqual(m.unrecorded_programs([p for p in m.PROC.iterdir()],1),[])

    def test_refresh_reports_the_programs_and_refuses_a_policy_that_records_nothing(self):
        m=self.m;uid=type('User',(),{'pw_uid':33})()
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);m.PROC=d/'proc';boot=m.PROC/'sys/kernel/random/boot_id';boot.parent.mkdir(parents=True);boot.write_text('fixture');(m.PROC/'uptime').write_text('900.5 1.0\n')
            m.CONFIG=d/'config';m.CONFIG.write_text('{"sensors":{"web_roots":[]}}');m.RULES=d/'rules';m.STATUS=d/'status';m.HINTS=d/'none'
            active=set();mode=['0'];seen=[]
            def kernel(args):
                if args==['-s']:out='enabled %s\nlost 0\n'%mode[0]
                elif args==['-l']:out='\n'.join(active)
                else:active.add(' '.join(args).replace('-k ','-F key='));out=''
                return subprocess.CompletedProcess(args,0,out,'')
            def report():return json.loads(m.STATUS.read_bytes())
            with patch.object(sys,'argv',['audit-refresh']),patch.object(m,'run',kernel),patch.object(m,'trusted',return_value=True),patch.object(m.pwd,'getpwnam',return_value=uid),patch.object(m.pwd,'getpwall',return_value=[]), \
                    patch.object(m,'unrecorded_programs',side_effect=lambda processes,since:seen.append(since) or [{'program':'php-fpm','processes':5}]):
                m.refresh();self.assertEqual((report()['state'],report()['recording_from']),('disabled','off'));self.assertEqual(seen,[])
                mode[0]='1';m.refresh();self.assertEqual(report()['recording_from'],900.5);self.assertEqual(report()['unrecorded'][0]['program'],'php-fpm')
                (m.PROC/'uptime').write_text('2000.0 1.0\n');m.refresh();self.assertEqual(seen,[900.5,900.5]);self.assertIn('recording_since',report())
                active.add('-a never,task')
                with self.assertRaises(SystemExit):m.refresh()
                self.assertIn('never,task',report()['detail']);self.assertEqual((report()['state'],report()['recording_from']),('error','off'))
                active.discard('-a never,task');m.refresh();self.assertEqual(report()['recording_from'],2000.0)
                # An audited boot names nobody, and unreadable evidence is said to be unreadable.
                m.STATUS.write_text(json.dumps({'boot_id':'fixture','state':'active','recording_from':'boot'}));m.refresh()
                self.assertNotIn('unrecorded',report());self.assertNotIn('recording_since',report())
                (m.PROC/'uptime').unlink();m.refresh();self.assertEqual((report()['state'],report()['unrecorded_state']),('active','unavailable'))
        self.assertFalse(m.suppresses_every_task('-a never,exit -F auid=33\n-a never,task -F uid=48'))
        self.assertTrue(m.suppresses_every_task('-a task,never'))

    def test_cgroup_exact_units_v1_v2_and_observer_not_excluded(self):
        packaged={p.name for p in (Path(__file__).resolve().parents[1]/'deploy/linux').glob('donghuang-*.service')}
        self.assertEqual(self.m.OWN_UNITS,packaged)
        with tempfile.TemporaryDirectory() as t:
            proc=Path(t)
            for hierarchy in ('0::','1:name=systemd:'):
                for unit in self.m.OWN_UNITS:
                    (proc/'cgroup').write_text('2:cpu:/other\n'+hierarchy+'/system.slice/'+unit+'\n')
                    self.assertTrue(self.m.own_process(proc))
                for path in ('/system.slice/donghuang-host-observe-rc9.service','/system.slice/donghuang-default-logrotate.service','/system.slice/donghuang-host.service/child',
                             '/user.slice/donghuang-host.service','/system.slice/not-donghuang-host.service'):
                    (proc/'cgroup').write_text(hierarchy+path+'\n');self.assertFalse(self.m.own_process(proc))
            (proc/'cgroup').write_text('3:cpu:/system.slice/donghuang-host.service\n')
            self.assertFalse(self.m.own_process(proc))

    def test_rejected_family_restores_broad_before_retiring_and_does_not_retry(self):
        m=self.m;m.family_supported_arch=lambda:True
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);m.PROC=d/'proc';boot=m.PROC/'sys/kernel/random/boot_id';boot.parent.mkdir(parents=True);boot.write_text('fixture')
            m.CONFIG=d/'config';m.CONFIG.write_text('{"sensors":{"web_roots":[]}}');m.RULES=d/'rules';m.STATUS=d/'status';m.HINTS=d/'none'
            active=set();attempts=[]
            def kernel(args):
                out='';rc=0;err='';line=' '.join(args)
                if args==['-s']:out='enabled 1\nlost 0\n'
                elif args==['-l']:out='\n'.join(active)
                elif args[0]=='-a':
                    attempts.append(line)
                    if 'saddr_fam=10' in line:rc=1;err='Invalid argument'
                    else:active.add(line)
                elif args[0]=='-d':
                    self.assertTrue(any(' -S connect -F euid=33 -k ' in x for x in active),'removed family before broad coverage')
                    active.discard('-a '+line[3:])
                else:self.fail(str(args))
                return subprocess.CompletedProcess(args,rc,out,err)
            uid=type('User',(),{'pw_uid':33})()
            with patch.object(sys,'argv',['audit-refresh']),patch.object(m,'run',kernel),patch.object(m,'trusted',return_value=True),patch.object(m.pwd,'getpwnam',return_value=uid),patch.object(m.pwd,'getpwall',return_value=[]):
                m.refresh();self.assertEqual(json.loads(m.STATUS.read_bytes())['connect_filter'],'broad_fallback')
                self.assertFalse(any('saddr_fam=' in x for x in active))
                attempts.clear();m.refresh();self.assertEqual(attempts,[])

    def test_runtime_pair_verified_before_broad_removal_and_immutable_is_read_only(self):
        m=self.m
        m.family_supported_arch=lambda:True
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            m.PROC=d/'proc';m.CONFIG=d/'config';m.RULES=d/'rules';m.STATUS=d/'status';m.HINTS=d/'none'
            boot=m.PROC/'sys/kernel/random/boot_id'
            boot.parent.mkdir(parents=True);boot.write_text('test-boot')
            m.CONFIG.write_text('{"sensors":{"web_roots":[]}}')
            active=set()
            mutations=[]
            locked=False
            read_pair=False
            def kernel(args):
                nonlocal read_pair
                if args==['-s']:
                    out=f'enabled {2 if locked else 1}\nlost 0\n'
                elif args==['-l']:
                    out='\n'.join(active).replace('-k ','-F key=')
                    read_pair='saddr_fam=2 ' in out and 'saddr_fam=10 ' in out
                else:
                    self.assertFalse(locked)
                    mutations.append(args)
                    out=''
                    if args[0]=='-a':
                        active.add(' '.join(args))
                    elif args[0]=='-d':
                        self.assertTrue(read_pair)
                        active.remove(' '.join(['-a',*args[1:]]))
                    else:self.fail(args)
                return subprocess.CompletedProcess(args,0,out,'')
            uid=type('User',(),{'pw_uid':33})()
            with patch.object(sys,'argv',['refresh']),patch.object(m,'run',kernel),patch.object(m,'trusted',return_value=True),patch.object(m.pwd,'getpwnam',return_value=uid),patch.object(m.pwd,'getpwall',return_value=[]):
                m.refresh()
                self.assertEqual(json.loads(m.STATUS.read_bytes())['connect_filter'],'ipv4_ipv6')
                self.assertEqual(sum(' -S connect ' in x for x in active),2)
                self.assertTrue(read_pair)
                mutations.clear();m.refresh();self.assertFalse(mutations)
                locked=True;m.refresh();self.assertFalse(mutations)
                active.remove(next(x for x in active if 'saddr_fam=10' in x))
                with self.assertRaises(SystemExit):m.refresh()
                self.assertFalse(mutations)
                self.assertEqual(json.loads(m.STATUS.read_bytes())['state'],'error')

    def test_nonroot_interpreter_never_leaks_into_root_scope(self):
        m=self.m
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);m.PROC=d/'proc';boot=m.PROC/'sys/kernel/random/boot_id';boot.parent.mkdir(parents=True);boot.write_text('fixture')
            m.CONFIG=d/'config';m.CONFIG.write_text('{"sensors":{"web_roots":[]}}');m.RULES=d/'rules';m.STATUS=d/'status';m.HINTS=d/'none'
            for pid,uid,exe,cgroup in [(1,0,'/usr/bin/nginx','foreign.service'),(2,33,'/usr/bin/python3.11','queue.service'),(3,0,'/usr/bin/python3.12','donghuang-repair-control.service')]:
                p=m.PROC/str(pid);p.mkdir();(p/'exe').symlink_to(exe);(p/'status').write_text(f'Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n');(p/'cgroup').write_text('0::/system.slice/'+cgroup+'\n')
            active=set()
            def kernel(args):
                if args==['-s']:out='enabled 1\nlost 0\n'
                elif args==['-l']:out='\n'.join(active)
                elif args[0]=='-a':active.add(' '.join(args));out=''
                else:self.fail(str(args))
                return subprocess.CompletedProcess(args,0,out,'')
            with patch.object(sys,'argv',['audit-refresh']),patch.object(m,'run',kernel),patch.object(m,'trusted',return_value=True),patch.object(m.pwd,'getpwnam',side_effect=KeyError()),patch.object(m.pwd,'getpwall',return_value=[]):
                m.refresh()
            rules='\n'.join(active)
            self.assertIn('euid=33 -k donghuang_service_connect',rules)
            self.assertIn('euid=0 -F exe=/usr/bin/nginx',rules)
            self.assertNotIn('exe=/usr/bin/python',rules)

if __name__=='__main__':unittest.main()
