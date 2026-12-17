"""Native, harmless syntax and atomic-metadata regression tests; never production."""
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import unittest
from unittest.mock import patch

import repair_authority_test as fixtures


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'isolated Linux root required')
class NativeSyntaxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Each integration class owns a separate installed helper tree. Modules
        # imported by earlier classes may point at an already removed tree.
        cls.previous_modules={name:sys.modules.pop(name,None) for name in ('repair_authority','repair_policy','repair_container')}
        fixtures.AuthorityTests.setUpClass.__func__(cls)

    @classmethod
    def tearDownClass(cls):
        fixtures.AuthorityTests.tearDownClass.__func__(cls)
        for name,previous in cls.previous_modules.items():
            sys.modules.pop(name,None)
            if previous is not None:sys.modules[name]=previous

    setUp = fixtures.AuthorityTests.setUp
    job = fixtures.AuthorityTests.job
    preview = fixtures.AuthorityTests.preview
    install = fixtures.AuthorityTests.install

    def checker(self):
        return self.m.native_checker()

    def source(self, name, content, kind, **fields):
        target=self.app/name; target.write_text(content)
        scope=self.form['scopes'][0]
        scope['edit_paths']=[str(target)]
        scope['checks']=[dict(kind=kind,path=str(target),workspace=str(self.app),timeout_seconds=2,**fields)]
        return target

    def node(self):
        node=Path(os.environ.get('DONGHUANG_TEST_NODE','/opt/donghuang-native-test/node-v24.13.0-linux-x64/bin/node'))
        if not node.is_file():self.skipTest('isolated Node 24.13 test runtime is not installed')
        return str(node)

    def execute(self, target, content):
        return self.execute_many([(target,content)])

    def execute_many(self, changes):
        preview=self.preview()
        self.install(preview,acknowledged_failures=[x['job_id'] for x in preview.get('unresolved_failures',[])])
        policy,digest=self.h.repair_policy.load(self.h)
        scope=policy['scopes'][0]
        self.h.atomic(self.spool.parent/'autonomy-control.json',{'enabled':True,'revision':'native-1','policy_sha256':digest,'scopes':['app']})
        job=self.job();(self.spool/job.name).mkdir()
        plan={'title':'Isolated native syntax change','workspace':str(self.app),'backup_paths':[str(target) for target,_ in changes],
              'changes':[{'path':str(target),'before_sha256':self.h.digest(target),'content':content} for target,content in changes],
              'commands':[],'restart_units':[],'verify':scope['validators']+scope['health_checks'],'rollback_boundary':'file only'}
        raw=json.dumps(plan)
        request={'operation':'autonomous','plan_json':raw,'plan_sha256':hashlib.sha256(raw.encode()).hexdigest(),
                 'policy_sha256':digest,'control_revision':'native-1','scope_id':'app','case_key':hashlib.sha256(job.name.encode()).hexdigest(),
                 'evidence_sha256':'b'*64,'evidence_at':time.time()}
        self.h.atomic(self.spool/job.name/'request.json',request)
        self.h.process(job,self.backups,request)
        return json.loads((job/'receipt.json').read_text())

    def test_python_parser_is_isolated_and_does_not_execute_top_level(self):
        target=self.source('service.py',"print('MARKER'); raise SystemExit(42)\n",'python_ast')
        (self.app/'ast.py').write_text("raise SystemExit(43)\n")
        preview=self.preview()
        self.assertTrue(all(x['passed'] for x in preview['reports'][0]['trial_results']))
        check=self.form['scopes'][0]['checks'][0]
        self.checker().check(check,{str(target):hashlib.sha256(target.read_bytes()).hexdigest()})

    def test_python_bad_syntax_rolls_back_real_file(self):
        target=self.source('service.py','value = 1\n','python_ast')
        result=self.execute(target,'def broken(:\n')
        self.assertEqual(result['state'],'failed',result)
        self.assertTrue(result['automatically_restored'],result)
        self.assertEqual(target.read_text(),'value = 1\n')
        self.assertFalse(result['verified'])

    def test_python_valid_change_passes_native_buffer_bound_check(self):
        target=self.source('service.py','value = 1\n','python_ast')
        result=self.execute(target,'value = 2\n')
        self.assertEqual(result['state'],'succeeded',result)
        self.assertEqual(result['effect'],'authorized_checks_passed')
        self.assertEqual(result['files_written_sha256'][str(target)],hashlib.sha256(target.read_bytes()).hexdigest())

    def test_python_compiler_semantic_errors_cannot_pass_and_restore(self):
        self.form.update(max_per_hour=20,max_per_day=100,max_failures=10)
        target=self.source('service.py','value = 1\n','python_ast',executable=str(Path(sys.executable).resolve()))
        for invalid in ('return 1\n','break\n','def f(a,a): pass\n','nonlocal value\n','await value\n','value=1\nfrom __future__ import annotations\n'):
            with self.subTest(source=invalid):
                result=self.execute(target,invalid)
                self.assertEqual(result['state'],'failed',result)
                self.assertTrue(result['automatically_restored'],result)
                self.assertFalse(result['verified'])
                self.assertEqual(target.read_text(),'value = 1\n')

    def test_python_actual_runtime_version_is_bound_and_fallback_is_labelled(self):
        old=Path('/usr/bin/python3.6')
        if not old.is_file():self.skipTest('isolated Python 3.6 compatibility runtime absent')
        target=self.source('service.py','value = 1\n','python_ast',executable=str(old))
        preview=self.preview()
        self.assertEqual(preview['reports'][0]['syntax_runtimes'][0]['executable'],str(old.resolve()))
        self.assertEqual(preview['reports'][0]['syntax_runtimes'][0]['selection'],'explicit')
        result=self.execute(target,'value = (assigned := 42)\n')
        self.assertEqual(result['state'],'failed',result)
        self.assertTrue(result['automatically_restored'],result)
        self.form['scopes'][0]['checks'][0]['executable']=str(Path(sys.executable).resolve())
        result=self.execute(target,'value = (assigned := 42)\n')
        self.assertEqual(result['state'],'succeeded',result)
        del self.form['scopes'][0]['checks'][0]['executable']
        report=self.preview()['reports'][0]['syntax_runtimes'][0]
        self.assertEqual(report['selection'],'executor_fallback')
        self.assertEqual(report['version'],sys.version.split()[0])
        self.assertIn('未确认',report['detail'])
        self.form['scopes'][0]['checks'][0]['executable']='/does-not-exist/python'
        with self.assertRaises((ValueError,FileNotFoundError)):self.preview()

    def test_strict_json_postimages_fail_and_restore(self):
        self.form.update(max_per_hour=20,max_per_day=100,max_failures=10)
        for invalid in ('{"n":NaN}','{"n":Infinity}','{"n":-Infinity}','{"n":1,"n":2}','\ufeff{"n":1}'):
            with self.subTest(source=invalid):
                result=self.execute(self.file,invalid)
                self.assertEqual(result['state'],'failed',result)
                self.assertTrue(result['automatically_restored'],result)
                self.assertEqual(self.file.read_text(),'{"secure":false}')
        self.file.write_bytes('{"n":1}'.encode('utf-16'))
        with self.assertRaises((ValueError,UnicodeDecodeError)):
            self.checker().check({'kind':'json','path':str(self.file)})

    def test_actual_parser_buffer_must_match_execution_postimage(self):
        target=self.source('service.py','value = 1\n','python_ast')
        item=self.form['scopes'][0]['checks'][0]
        with self.assertRaisesRegex(ValueError,'postimage'):
            self.checker().check(item,{str(target):'a'*64})
        checker=self.checker()
        with patch.object(checker,'read_regular',side_effect=[b'value = 1\n',b'value = 2\n']):
            with self.assertRaisesRegex(ValueError,'changed'):
                checker.check(item,{str(target):hashlib.sha256(b'value = 1\n').hexdigest()})

    def test_native_only_scope_requires_coverage_for_every_edit_file(self):
        another=self.app/'uncovered.json';another.write_text('{}')
        self.form['scopes'][0]['edit_paths'].append(str(another))
        with self.assertRaisesRegex(ValueError,'每个修改文件'):
            self.preview()
        self.form['scopes'][0]['edit_paths']=[str(self.app)]
        with self.assertRaisesRegex(ValueError,'目录范围'):
            self.preview()

    def test_source_size_and_links_fail_closed(self):
        target=self.source('service.py','x=1\n','python_ast')
        target.write_bytes(b' '*((1<<20)+1))
        with self.assertRaisesRegex(ValueError,'1 MiB'):self.preview()
        target.unlink();target.symlink_to(self.file)
        with self.assertRaises(ValueError):self.preview()

    def test_node_cjs_and_mjs_only_parse_stdin_and_never_execute(self):
        node=self.node()
        for suffix,mode,code in [('cjs','commonjs',"process.stdout.write('MARKER'); process.exit(42);\n"),
                                 ('mjs','module',"export const x=1; process.stdout.write('MARKER'); process.exit(42);\n")]:
            with self.subTest(mode=mode):
                target=self.source('service.'+suffix,code,'node_syntax',executable=node,module_type=mode)
                check=self.form['scopes'][0]['checks'][0]
                with patch.dict(os.environ,{'NODE_OPTIONS':'--require /must-not-load-attack.js'}):
                    preview=self.preview()
                self.assertIn(node,preview['policy']['scopes'][0]['pinned_inputs'])
                self.checker().check(check,{str(target):hashlib.sha256(target.read_bytes()).hexdigest()})
                target.write_text('const = ;\n')
                with self.assertRaisesRegex(ValueError,'syntax check failed'):self.checker().check(check)

    def test_node_js_needs_explicit_type_and_type_cannot_change(self):
        node=self.node()
        target=self.source('service.js','export const x = 1;\n','node_syntax',executable=node,module_type='module')
        with self.assertRaisesRegex(ValueError,'type'):self.preview()
        package=self.app/'package.json';package.write_text('{}')
        with self.assertRaisesRegex(ValueError,'type'):self.preview()
        for invalid in ('{"type":"module","x":NaN}', '{"type":"module","type":"commonjs"}'):
            package.write_text(invalid)
            with self.assertRaises(ValueError):self.preview()
        package.write_text('{"type":"module"}')
        preview=self.preview();item=preview['reports'][0]['checks'][0]
        package.write_text('{"type":"commonjs"}')
        with self.assertRaisesRegex(ValueError,'module type changed'):self.checker().check(item)
        package.unlink();package.symlink_to(self.file)
        with self.assertRaises(OSError):self.checker().check(item)

    def test_node_modules_boundary_does_not_inherit_parent_package_type(self):
        (self.app/'package.json').write_text('{"type":"module"}')
        directory=self.app/'node_modules'/'unknown';directory.mkdir(parents=True)
        target=directory/'index.js';target.write_text('export const x=1;\n')
        with self.assertRaisesRegex(ValueError,'boundary'):
            self.checker().javascript_mode(str(target),str(self.app))

    def test_node_native_change_and_invalid_change_restore(self):
        target=self.source('service.cjs','module.exports = 1;\n','node_syntax',executable=self.node(),module_type='commonjs')
        result=self.execute(target,'const = ;\n')
        self.assertEqual(result['state'],'failed',result)
        self.assertTrue(result['automatically_restored'],result)
        self.assertEqual(target.read_text(),'module.exports = 1;\n')

    def test_node_valid_change_passes_postimage_bound_check(self):
        target=self.source('service.mjs','export const value = 1;\n','node_syntax',executable=self.node(),module_type='module')
        result=self.execute(target,'export const value = 2;\n')
        self.assertEqual(result['state'],'succeeded',result)
        self.assertEqual(result['files_written_sha256'][str(target)],hashlib.sha256(target.read_bytes()).hexdigest())

    def test_non_root_writable_node_entry_cannot_be_enrolled(self):
        executable=self.app/'node';executable.write_text('#!/bin/false\n');executable.chmod(0o777)
        self.source('service.cjs','const x=1;\n','node_syntax',executable=str(executable),module_type='commonjs')
        with self.assertRaisesRegex(ValueError,'普通账户改写'):self.preview()

    def test_snapshot_rejects_hardlinks_special_modes_and_metadata_change(self):
        before,sha,attrs=self.h.regular_snapshot(self.file)
        self.file.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'元数据'):
            self.h.replace_file(self.file,b'{}',stat.S_IMODE(before.st_mode),before.st_uid,before.st_gid,attrs,expected=before,expected_hash=sha)
        self.file.chmod(0o4755)
        with self.assertRaisesRegex(ValueError,'特殊权限'):self.h.regular_snapshot(self.file)
        self.file.chmod(0o644)
        os.link(self.file,self.app/'hardlink')
        with self.assertRaisesRegex(ValueError,'硬链接'):self.h.regular_snapshot(self.file)

    def test_intermediate_directory_symlink_never_redirects_write(self):
        before,sha,attrs=self.h.regular_snapshot(self.file)
        outside=self.base/'outside';outside.mkdir();victim=outside/self.file.name;victim.write_text('unrelated')
        saved=self.base/'old-app';self.app.rename(saved);self.app.symlink_to(outside,target_is_directory=True)
        with self.assertRaises(OSError):
            self.h.replace_file(self.file,b'{}',0o644,0,0,attrs,expected=before,expected_hash=sha)
        self.assertEqual(victim.read_text(),'unrelated')

    def test_final_link_swap_after_safe_snapshot_cannot_inherit_root_suid(self):
        outside=self.base/'root-program';outside.write_bytes(b'harmless protected fixture');outside.chmod(0o4755)
        target=self.file
        job=self.job()
        python=str(Path(sys.executable).resolve())
        plan={'title':'Harmless metadata race','workspace':str(self.app),'backup_paths':[str(target)],
              'changes':[{'path':str(target),'before_sha256':self.h.digest(target),'content':'{"safe":true}'}],
              'commands':[],'restart_units':[],'verify':[{'argv':[python,'-I','-c','print("checked")'],'cwd':str(self.base),'timeout_seconds':5}],
              'rollback_boundary':'file only'}
        facts=self.h.inspect(plan,self.backups)
        atomic=self.h.atomic;snapshot=self.h.regular_snapshot;armed=[False]
        def observe(path,value):
            atomic(path,value)
            if path==job/'receipt.json' and value.get('state')=='backed_up':armed[0]=True
        def swap(path,*args,**kwargs):
            value=snapshot(path,*args,**kwargs)
            if path==target and armed[0]:
                armed[0]=False;target.unlink();target.symlink_to(outside)
            return value
        with patch.object(self.h,'atomic',side_effect=observe),patch.object(self.h,'regular_snapshot',side_effect=swap):
            result=self.h.execute(plan,job,facts['inventory_hash'],self.backups)
        self.assertEqual(result['state'],'failed',result)
        self.assertEqual(outside.read_bytes(),b'harmless protected fixture')
        self.assertTrue(target.is_symlink())

    def test_attributes_preserved_and_privileged_attributes_rejected(self):
        os.setxattr(self.file,'user.dh-fixture',b'evidence')
        before,sha,attrs=self.h.regular_snapshot(self.file)
        self.h.replace_file(self.file,b'{}',stat.S_IMODE(before.st_mode),before.st_uid,before.st_gid,attrs,expected=before,expected_hash=sha)
        self.assertEqual(os.getxattr(self.file,'user.dh-fixture'),b'evidence')
        for name in ('security.capability','security.ima','security.evm','trusted.fixture'):
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'特权扩展属性'):
                self.h.replace_file(self.file,b'unsafe',0o644,0,0,{name:'AA=='})
        self.assertEqual(self.file.read_bytes(),b'{}')

    def test_automatic_restore_never_overwrites_digest_to_replace_race(self):
        original=self.h.replace_file
        def concurrent(path,content,*args,**kwargs):
            if hasattr(content,'read'):
                self.assertIn('expected_hash',kwargs)
                path.write_text('{"external":true}')
            return original(path,content,*args,**kwargs)
        with patch.object(self.h,'replace_file',side_effect=concurrent):
            result=self.execute(self.file,'{invalid')
        self.assertEqual(result['state'],'failed',result)
        self.assertFalse(result['automatically_restored'])
        self.assertEqual(self.file.read_text(),'{"external":true}')
        self.assertEqual(result['recovery_files'][0]['state'],'not_restored')

    def test_partial_recovery_restores_safe_file_without_overwriting_conflict(self):
        second=self.app/'second.json';second.write_text('{"original":true}')
        scope=self.form['scopes'][0]
        scope['edit_paths'].append(str(second))
        scope['checks'].append({'kind':'json','path':str(second),'timeout_seconds':2})
        original=self.h.replace_file
        def concurrent(path,content,*args,**kwargs):
            if path==second and isinstance(content,bytes):second.write_text('{"external":true}')
            return original(path,content,*args,**kwargs)
        with patch.object(self.h,'replace_file',side_effect=concurrent):
            result=self.execute_many([(self.file,'{"secure":true}'),(second,'{"changed":true}')])
        self.assertEqual(result['state'],'failed',result)
        self.assertFalse(result['automatically_restored'])
        self.assertTrue(result['recovery_partial'],result)
        states={r['path']:r['state'] for r in result['recovery_files']}
        self.assertEqual(states[str(self.file)],'restored')
        self.assertEqual(states[str(second)],'not_restored')
        self.assertEqual(self.file.read_text(),'{"secure":false}')
        self.assertEqual(second.read_text(),'{"external":true}')

    def restore_plan(self, receipt):
        return {'title':'Restore isolated file','workspace':str(self.app),'restore_backup_id':receipt['backup_id'],
                'verify':receipt['recovery_verify'],'rollback_boundary':'restore own previous change only'}

    def test_manual_restore_does_not_overwrite_later_change(self):
        receipt=self.execute(self.file,'{"secure":true}')
        self.assertEqual(receipt['state'],'succeeded',receipt)
        plan=self.restore_plan(receipt);facts=self.h.inspect(plan,self.backups);job=self.job()
        original=self.h.replace_file
        def concurrent(path,content,*args,**kwargs):
            self.assertIn('expected_hash',kwargs)
            path.write_text('{"external":true}')
            return original(path,content,*args,**kwargs)
        with patch.object(self.h,'replace_file',side_effect=concurrent):
            result=self.h.execute(plan,job,facts['inventory_hash'],self.backups)
        self.assertEqual(result['state'],'failed',result)
        self.assertEqual(self.file.read_text(),'{"external":true}')

    def test_manual_restore_checkpoints_intended_postimage_before_write(self):
        receipt=self.execute(self.file,'{"secure":true}')
        plan=self.restore_plan(receipt);facts=self.h.inspect(plan,self.backups);job=self.job()
        original=self.h.replace_file
        def crash(path,content,*args,**kwargs):
            durable=json.loads((job/'receipt.json').read_text())
            self.assertEqual(durable['files_written_sha256'][str(path)],hashlib.sha256(b'{"secure":false}').hexdigest())
            original(path,content,*args,**kwargs)
            raise KeyboardInterrupt('isolated crash immediately after replacement')
        with patch.object(self.h,'replace_file',side_effect=crash),self.assertRaises(KeyboardInterrupt):
            self.h.execute(plan,job,facts['inventory_hash'],self.backups)
        durable=json.loads((job/'receipt.json').read_text())
        self.assertEqual(durable['state'],'backed_up')
        self.assertEqual(durable['files_written_sha256'][str(self.file)],hashlib.sha256(self.file.read_bytes()).hexdigest())
        self.assertEqual(self.file.read_text(),'{"secure":false}')


if __name__=='__main__':unittest.main()
