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
