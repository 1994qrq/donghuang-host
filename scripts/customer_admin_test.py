"""Fail-closed port/credential boundary and console/public release handoff."""
import importlib.util
import io
import json
import os
from pathlib import Path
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
