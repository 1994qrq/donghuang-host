"""Fail-closed port/credential boundary and console/public release handoff."""
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]/'deploy/linux'
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/name);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


class AdminTests(unittest.TestCase):
    def test_snapshot_capacity_only_exports_validated_metadata(self):
        m=load('console-admin.py')
        raw=dict(encoding='gzip',state='available',logical_bytes=127132046,stored_bytes=22000000,
                 write_limit_bytes=134217728,read_limit_bytes=201326592,findings=41270,sources=286,
                 coverage=1932,item_limit=50000,near_limit=True,requires_extended_reader=False,
                 last_published_at='2026-12-14T05:48:06.420020045Z',last_checked_at='private-untrusted',
                 problem='private-untrusted',evidence='private-untrusted')
        c=m.snapshot_capacity(raw)
        self.assertNotIn('private-untrusted',json.dumps(c))
        self.assertEqual(c['last_published_at'],raw['last_published_at'])
        self.assertTrue(c['near_limit'])
        report=dict(channel_failures={'vulnerabilities':0},readiness={'ready':True},version_matches=True,vulnerability_snapshot=c)
        self.assertTrue(any('90%' in n for n in m.diagnostic_notes(report)[1]))
        self.assertIsNone(m.snapshot_capacity({'write_limit_bytes': True})['write_limit_bytes'])
        self.assertEqual(m.snapshot_capacity(None)['state'],'unknown')

    def test_first_status_waits_for_the_first_host_scan(self):
        m=load('console-admin.py')
        early,late={'ready':False,'checks':{}},{'ready':True,'checks':{}}
        with patch.object(m,'readiness',side_effect=[early,early,late]) as read,patch.object(m.time,'sleep') as rest:
            self.assertTrue(m.settled(1,30)['ready'])
            self.assertEqual((read.call_count,rest.call_count),(3,2))
        # A plain status call reports what it sees, and a service that never
        # becomes ready is still reported as such.
        with patch.object(m,'readiness',return_value=early) as read,patch.object(m.time,'sleep') as rest:
            self.assertFalse(m.settled(1,0)['ready'])
            self.assertEqual((read.call_count,rest.call_count),(1,0))
        with patch.object(m,'readiness',return_value=early),patch.object(m.time,'sleep'),\
             patch.object(m.time,'monotonic',side_effect=[0,10,31]):
            self.assertFalse(m.settled(1,30)['ready'])

    @unittest.skipIf(os.name=='nt','requires a Unix process identity')
    def test_authorization_uses_the_installed_root_only_interpreter(self):
        menu=load('console-admin.py')
        with patch.object(menu.sys,'argv',['donghuang','authorize','--show']), patch.object(menu.os,'execv') as dispatch:
            with patch.object(menu.os,'geteuid',return_value=1000),self.assertRaises(ValueError):
                menu.main()
            dispatch.assert_not_called()
            with patch.object(menu.os,'geteuid',return_value=0):menu.main()
            dispatch.assert_called_once_with(menu.sys.executable,[menu.sys.executable,'-I','-B',str(ROOT/'repair-authorize.py'),'--show'])

    def test_doctor_rejects_incomplete_readiness_and_never_exports_raw_fields(self):
        menu=load('console-admin.py')
        private='private-untrusted-marker'
        fake={
            'health':(200,dict(status='ok',service='donghuang-host',version='v0.2.0')),
            'ready':(503,dict(ready=False,checks=dict(storage=False,live=True,network=True,collector=True,behavior=True),details=dict(storage=private))),
            'config':(200,dict(config=dict(mode='observe',emergency_stop=True,secret=private))),
            'v1/resources':(200,dict(persistence=dict(files={'host_state':{'failures':2},private:{'failures':3}}),disk=dict(sample=dict(known=True,available_bytes=1200000000)))),
            'v1/autonomy/status':(200,dict(enabled=False,effective_enabled=False)),
            'v1/sensors':(200,dict(web_surfaces=[dict(watched=True,log_state='reading',config=private)],audit_health=dict(state=private,lost=private),service_logs=dict(state=private))),
        }
        def answer(port, route, key=None, body=False):
            self.assertTrue(body)
            self.assertEqual(key,None if route in ('health','ready') else private)
            return fake[route]
        with tempfile.TemporaryDirectory() as folder, patch.object(menu,'VERSION',Path(folder)/'VERSION'),patch.object(menu,'pid',return_value=117),patch.object(menu.update,'console_port',return_value=18083),patch.object(menu,'credentials',return_value=(private,'fixture')),patch.object(menu,'request',side_effect=answer):
            menu.VERSION.write_text('v0.2.0')
            with patch.object(menu.sys,'stdout',new_callable=io.StringIO) as output:
                self.assertEqual(menu.doctor(True),2)
                self.assertNotIn(private,output.getvalue())
                data=json.loads(output.getvalue())
            self.assertEqual(data['channel_failures']['host_state'],2)
            self.assertIsNone(data['channel_failures']['host_delta'])
            self.assertEqual(data['reading'],1)
            self.assertTrue(data['emergency_enabled'])
            self.assertFalse(data['autonomy_enabled'])
            self.assertIsNone(data['audit_lost'])
            self.assertTrue(any('余量' in note for note in data['notes']))
            fake['ready']=(200,dict(ready=True,checks={'storage':True}))
            self.assertFalse(menu.readiness(18083)['ready'])
            fake['v1/resources']=(401,{'error':private})
            self.assertNotIn('channel_failures',menu.diagnostic_snapshot(18083))

    def test_doctor_separates_loaded_rules_from_received_records(self):
        menu=load('console-admin.py')
        base=dict(channel_failures={},readiness={'ready':True},version_matches=True,audit_active=True,audit_lost=0,journal_lag_seconds=0)
        def advice(received):
            return [n for n in menu.diagnostic_notes(dict(base,audit_received=received))[1] if 'enable-audit' in n]
        self.assertEqual(len(advice(False)),1)
        self.assertEqual(advice(True),[])
        older=menu.unrecorded_programs({'unrecorded':[{'program':'php-fpm','processes':5},{'program':'mysqld','processes':1},{'program':'x\n伪造','processes':1},{'program':'node','processes':'3'}]})
        self.assertEqual(older,'php-fpm（5 个进程）、mysqld（1 个进程）')
        self.assertIsNone(menu.unrecorded_programs({'unrecorded':[]}));self.assertIsNone(menu.unrecorded_programs({}))
        noted=[n for n in menu.diagnostic_notes(dict(base,audit_received=True,audit_unrecorded=older))[1] if 'php-fpm' in n]
        self.assertEqual(len(noted),1);self.assertIn('重新加载',noted[0])
        # Still waiting for the first record is not a finding.
        self.assertEqual(advice(None),[])
        for state,want in (('received','received'),('missing','missing'),('private-untrusted',None),(None,None)):
            with patch.object(menu,'read_diagnostic',return_value=(200,{'audit_delivery':{'state':state}})):
                self.assertEqual(menu.audit_delivery(18083,'k'),want)

    def run_enable_audit(self, unit, yes=True, answer=None, delivery='received', tools=True, older=()):
        menu=load('console-admin.py'); calls=[]; state=dict(unit)
        def ctl(*args):
            calls.append(args)
            if args[0]=='show': return '\n'.join('%s=%s'%i for i in state.items())
            if args[0]=='restart': state['ActiveState']='active'
            return ''
        with tempfile.TemporaryDirectory() as folder, patch.object(menu,'AUDIT_RULES',Path(folder) if tools else Path(folder)/'absent'), \
             patch.object(menu.Path,'exists',return_value=True), patch.object(menu,'ctl',side_effect=ctl), \
             patch.object(menu,'mutation_guard') as guard, patch.object(menu.update,'console_port',return_value=18083), \
             patch.object(menu,'credentials',return_value=('k'*32,'fixture')), patch.object(menu,'audit_delivery',return_value=delivery), \
             patch.object(menu,'read_diagnostic',return_value=(200,{'audit_health':{'unrecorded':list(older)}})), \
             patch.object(menu.time,'sleep'), patch.object(menu.time,'monotonic',side_effect=range(0,10000,100)), \
             patch.object(menu.sys,'stdin') as stdin, patch('builtins.input',return_value=answer), patch.object(menu.sys,'stdout',new_callable=io.StringIO) as output:
            stdin.isatty.return_value=answer is not None
            try: menu.enable_audit(yes); error=None
            except ValueError as e: error=str(e)
        return [c for c in calls if c[0]!='show'], error, output.getvalue(), guard.called

    def test_enable_audit_persists_for_every_unit_kind(self):
        closed=dict(LoadState='loaded',ActiveState='inactive')
        for kind,persist in (('disabled',('enable','systemd-journald-audit.socket')),('static',('add-wants','sockets.target','systemd-journald-audit.socket'))):
            calls,error,output,guarded=self.run_enable_audit(dict(closed,UnitFileState=kind))
            self.assertIsNone(error)
            self.assertEqual(calls,[persist,('restart','systemd-journald.service','systemd-journald-audit.socket')])
            self.assertTrue(guarded)
            self.assertIn('已收到审计记录',output)
            self.assertNotIn('重新加载',output)
        _,error,output,_=self.run_enable_audit(dict(closed,UnitFileState='static'),older=[{'program':'php-fpm','processes':5}])
        self.assertIsNone(error);self.assertIn('php-fpm（5 个进程）',output);self.assertIn('东皇钟不会代为操作',output)
        # Already open: nothing on the host is touched, only delivery is checked.
        calls,error,_,_=self.run_enable_audit(dict(LoadState='loaded',ActiveState='active',UnitFileState='static'))
        self.assertEqual((calls,error),([],None))

    def test_enable_audit_changes_nothing_without_consent_or_a_usable_unit(self):
        closed=dict(LoadState='loaded',ActiveState='inactive',UnitFileState='disabled')
        for options,expect_error in ((dict(yes=False),True),(dict(yes=False,answer='no'),False),(dict(tools=False),True)):
            calls,error,_,_=self.run_enable_audit(closed,**options)
            self.assertEqual(calls,[]); self.assertEqual(error is not None,expect_error)
        for load_state in ('masked','not-found'):
            calls,error,_,_=self.run_enable_audit(dict(closed,LoadState=load_state))
            self.assertEqual(calls,[]); self.assertIsNotNone(error)

    def test_enable_audit_does_not_claim_success_before_a_record_arrives(self):
        calls,error,output,_=self.run_enable_audit(dict(LoadState='loaded',ActiveState='inactive',UnitFileState='disabled'),delivery='missing')
        self.assertTrue(calls); self.assertIn('尚未收到',error); self.assertNotIn('已收到审计记录',output)

    def test_go_timestamps_on_python_310(self):
        # Pure conversion also runs on the Windows Python 3.10 development host.
        import ast,datetime,re
        tree=ast.parse((ROOT/'update-control.py').read_text(encoding='utf-8'))
        f=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='request_time')
        scope={'datetime':datetime,'re':re};exec(compile(ast.Module(body=[f],type_ignores=[]),'update-control.py','exec'),scope)
        parse=scope['request_time'];prefix='2026-11-19T12:05:12'
        for n in range(10):
            frac='7'*n; result=parse(prefix+('.'+frac if n else '')+'Z');self.assertEqual(result.microsecond,int(frac.ljust(6,'0')[:6]))
        self.assertEqual(parse(prefix+'.12+04:00').utcoffset().total_seconds(),14400)
        for bad in (prefix,prefix+'.Z',prefix+'.'+'7'*10+'Z',None):
            with self.assertRaises(ValueError):parse(bad)

    def test_managed_port_only_and_strict_format(self):
        u=load('update.py')
        with tempfile.TemporaryDirectory() as d, patch.object(u,'PORT_FILE',Path(d)/'port'):
            self.assertEqual(u.console_port(),18083)
            u.PORT_FILE.write_bytes(u.port_config(28182).encode());self.assertEqual(u.console_port(),28182)
            for bad in ['65536','80','０８０８０']:
                u.PORT_FILE.write_bytes(u.port_config(28182).replace('28182',bad).encode());
                with self.assertRaises((UnicodeError,ValueError)):u.console_port()
            u.PORT_FILE.write_bytes((u.port_config(28182)+'[Service]\nEnvironment=EXTRA=1\n').encode())
            with self.assertRaises(ValueError):u.console_port()

    @unittest.skipUnless(sys.platform=='linux','the kernel decides who may share an address')
    def test_a_port_is_free_right_after_its_service_is_gone(self):
        m=load('console-admin.py')
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.bind(('127.0.0.1',0)); listener.listen(); port=listener.getsockname()[1]
            with patch.object(m.update,'port_config'):
                with self.assertRaisesRegex(ValueError,str(port)): m.check_port(port)
            with socket.create_connection(('127.0.0.1',port)) as client:
                listener.accept()[0].close(); self.assertEqual(client.recv(1),b'')
        with socket.socket() as plain:
            with self.assertRaises(OSError): plain.bind(('127.0.0.1',port))
        with patch.object(m.update,'port_config'): m.check_port(port)

    def test_no_credential_on_unverified_peer_or_redirected_output(self):
        menu=load('console-admin.py')
        with patch.object(menu,'pid',return_value=123),patch.object(menu.http.client,'HTTPConnection') as client,patch.object(menu,'connected_owner',side_effect=ValueError('mismatch')):
            with self.assertRaises(ValueError):menu.request(18083,'config','a'*32)
            client.return_value.request.assert_not_called();client.return_value.close.assert_called_once()
        with patch.object(menu.sys.stdout,'isatty',return_value=False),patch.object(menu,'credentials') as credentials:
            with self.assertRaises(ValueError):menu.show_key()
            credentials.assert_not_called()

    @unittest.skipIf(os.name=='nt','Linux service worker imports grp/pwd')
    def test_public_check_current_version_does_not_stage_or_restart(self):
        w=load('update-control.py'); from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d,patch.object(w,'INSTALLED',Path(d)/'VERSION'),patch.object(w,'save') as save,patch.object(w.store,'arch',return_value='amd64'),patch.object(w.store,'candidate') as candidate,patch.object(w.store,'PUBLIC_REPO','fixture/releases'):
            w.INSTALLED.write_text('v0.2.0');w.INSTALLED.with_name('public-channel').touch()
            with patch.object(w.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout='CHANNEL v0.2.0 '+'a'*64+' amd64\n')) as call:
                self.assertEqual(w.inspect_channel(refresh=True)['candidate']['version'],'v0.2.0');self.assertIn('--sync-channel',call.call_args.args[0]);candidate.assert_not_called()
            with patch.object(w.subprocess,'run',return_value=SimpleNamespace(returncode=1,stderr='invalid signature')):
                self.assertIn('error',w.inspect_channel(refresh=True));candidate.assert_not_called()


if __name__=='__main__':unittest.main()
