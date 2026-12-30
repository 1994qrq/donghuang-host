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
            self.assertTrue(any('磁盘剩余空间不足' in note for note in data['notes']))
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
        # Good to know, nothing to do: it goes away with the next restart.
        _,act,know=menu.diagnostic_notes(dict(base,audit_received=True,audit_unrecorded=older))
        self.assertFalse(any('php-fpm' in n for n in act));self.assertEqual(sum('php-fpm' in n for n in know),1)
        # Still waiting for the first record is not a finding.
        self.assertEqual(advice(None),[])
        for state,want in (('received','received'),('missing','missing'),('private-untrusted',None),(None,None)):
            with patch.object(menu,'read_diagnostic',return_value=(200,{'audit_delivery':{'state':state}})):
                self.assertEqual(menu.audit_delivery(18083,'k'),want)

    def healthy_report(self, **changes):
        capacity=dict(state='available',logical_bytes=1,stored_bytes=1,write_limit_bytes=2,read_limit_bytes=2,item_limit=1)
        return dict(dict(schema=1,installed='v0.2.6',readiness={'ready':True,'checks':{}},version_matches=True,channel_failures={'host_state':0},
            data_free_bytes=9*10**9,free_inodes=9,audit_received=True,audit_active=True,audit_lost=0,journal_lag_seconds=0,audit_unrecorded=None,
            kernel_events=True,file_integrity=True,service_logs=True,sites=4,reading=2,sites_local=2,sites_unread=0,sites_partial=0,site_gaps=0,
            vulnerability_snapshot=capacity,mode='observe',autonomy_enabled=False,autonomy_effective=False,emergency_enabled=False),**changes)

    def test_a_healthy_server_has_nothing_to_do(self):
        menu=load('console-admin.py')
        self.assertEqual(menu.diagnostic_notes(self.healthy_report()),(0,[],[]))
        # Sites only this server can reach are not missing logs.
        with patch.object(menu,'diagnostic_snapshot',return_value=self.healthy_report()),patch.object(menu.update,'console_port',return_value=18083),patch.object(menu.sys,'stdout',new_callable=io.StringIO) as output:
            self.assertEqual(menu.doctor(False),0)
        text=output.getvalue()
        self.assertIn('没有需要你处理的事',text);self.assertIn('2 个只在本机用',text);self.assertNotIn('✗',text)
        for wrong,word in ((dict(sites_unread=1),'访问日志'),(dict(audit_received=False),'enable-audit'),(dict(audit_active=None),'enable-audit'),
                           (dict(data_free_bytes=10**9),'磁盘'),(dict(kernel_events=False),'程序启动'),(dict(channel_failures={'host_state':1}),'写进磁盘')):
            code,act,_=menu.diagnostic_notes(self.healthy_report(**wrong))
            self.assertEqual((code,len(act)),(1,1),wrong);self.assertIn(word,act[0])
        # Told, but not counted as work or as a failure.
        for note,word in ((dict(audit_lost=3),'丢过 3 条'),(dict(emergency_enabled=True),'紧急停服'),(dict(service_logs=False),'没有找到'),(dict(sites=0,reading=0,sites_local=0),'没有发现网站')):
            code,act,know=menu.diagnostic_notes(self.healthy_report(**note))
            self.assertEqual((code,act),(0,[]),note);self.assertTrue(any(word in n for n in know),note)

    def test_site_names_stay_out_of_the_shareable_report(self):
        menu=load('console-admin.py')
        sites=[dict(names=['private.example'],watched=False,log_state='disabled'),dict(names=['b'],watched=True,log_state='shared'),dict(names=['c'],watched=False,log_state='local')]
        answers={'health':(200,dict(status='ok',service='donghuang-host',version='v0.2.6')),'v1/resources':(200,{}),'v1/sensors':(200,{'web_surfaces':sites,'web_surface_gaps':[]})}
        with tempfile.TemporaryDirectory() as folder,patch.object(menu,'VERSION',Path(folder)/'VERSION'),patch.object(menu,'pid',return_value=1),patch.object(menu,'credentials',return_value=('k','f')),\
             patch.object(menu.update,'console_port',return_value=18083),patch.object(menu,'read_diagnostic',side_effect=lambda port,route,key=None:answers.get(route,(None,{}))):
            menu.VERSION.write_text('v0.2.6')
            named=menu.diagnostic_snapshot(18083,names=True)
            self.assertEqual((named['sites'],named['sites_local'],named['sites_unread'],named['unread']),(3,1,1,[('private.example','disabled')]))
            with patch.object(menu.sys,'stdout',new_callable=io.StringIO) as output:menu.doctor(True)
            self.assertNotIn('private.example',output.getvalue())

    def run_enable_audit(self, unit, delivery='received', tools=True, installs=False, older=(), reloaded=()):
        menu=load('console-admin.py'); calls=[]; state=dict(unit)
        def ctl(*args):
            calls.append(args)
            if args[0]=='show': return '\n'.join('%s=%s'%i for i in state.items())
            if args[0]=='restart': state['ActiveState']='active'
            return ''
        with tempfile.TemporaryDirectory() as folder, patch.object(menu,'AUDIT_RULES',Path(folder)/'rules'), patch.object(menu,'OPENED_AUDIT',Path(folder)/'opened-audit'), \
             patch.object(menu.Path,'exists',return_value=True), patch.object(menu,'ctl',side_effect=ctl), patch.object(menu,'quiet'), \
             patch.object(menu,'atomic',side_effect=lambda path,data,mode:path.write_bytes(data)), \
             patch.object(menu,'install_audit_tools',side_effect=lambda:menu.AUDIT_RULES.mkdir() if installs else None) as install, \
             patch.object(menu,'mutation_guard') as guard, patch.object(menu.update,'console_port',return_value=18083), patch.object(menu,'reload_web',return_value=list(reloaded)), \
             patch.object(menu,'credentials',return_value=('k'*32,'fixture')), patch.object(menu,'audit_delivery',return_value=delivery), \
             patch.object(menu,'read_diagnostic',return_value=(200,{'audit_health':{'unrecorded':list(older)}})), \
             patch.object(menu.time,'sleep'), patch.object(menu.time,'monotonic',side_effect=range(0,10000,100)), \
             patch.object(menu.sys,'stdout',new_callable=io.StringIO) as output:
            if tools: menu.AUDIT_RULES.mkdir()
            try: menu.enable_audit(); error=None
            except ValueError as e: error=str(e)
            marked=os.path.lexists(menu.OPENED_AUDIT)
        self.assertEqual(install.called,not tools)
        return [c for c in calls if c[0]!='show'], error, output.getvalue(), guard.called, marked

    def test_enable_audit_persists_for_every_unit_kind(self):
        closed=dict(LoadState='loaded',ActiveState='inactive')
        for kind,persist in (('disabled',('enable','systemd-journald-audit.socket')),('static',('add-wants','sockets.target','systemd-journald-audit.socket'))):
            calls,error,output,guarded,marked=self.run_enable_audit(dict(closed,UnitFileState=kind),reloaded=['Nginx','PHP'])
            self.assertIsNone(error)
            self.assertEqual(calls,[persist,('restart','systemd-journald.service','systemd-journald-audit.socket')])
            self.assertTrue(guarded and marked)
            self.assertIn('已经收到审计记录',output);self.assertIn('Nginx、PHP',output)
        _,error,output,_,_=self.run_enable_audit(dict(closed,UnitFileState='static'),older=[{'program':'mysqld','processes':1}])
        self.assertIsNone(error);self.assertIn('mysqld（1 个进程）',output)
        # Open before this product came: nothing is changed or claimed as ours.
        calls,error,_,_,marked=self.run_enable_audit(dict(LoadState='loaded',ActiveState='active',UnitFileState='static'))
        self.assertEqual((calls,error,marked),([],None,False))

    def test_enable_audit_brings_the_missing_tools_or_changes_nothing(self):
        closed=dict(LoadState='loaded',ActiveState='inactive',UnitFileState='disabled')
        calls,error,_,_,_=self.run_enable_audit(closed,tools=False,installs=True)
        self.assertIsNone(error);self.assertEqual(len(calls),2)
        calls,error,_,_,marked=self.run_enable_audit(closed,tools=False)
        self.assertEqual((calls,marked),([],False));self.assertIn('没有装上',error)
        for load_state in ('masked','not-found'):
            calls,error,_,_,marked=self.run_enable_audit(dict(closed,LoadState=load_state))
            self.assertEqual((calls,marked),([],False)); self.assertIsNotNone(error)

    def test_enable_audit_does_not_claim_success_before_a_record_arrives(self):
        calls,error,output,_,_=self.run_enable_audit(dict(LoadState='loaded',ActiveState='inactive',UnitFileState='disabled'),delivery='missing')
        self.assertTrue(calls); self.assertIn('还没收到',error); self.assertNotIn('已经收到审计记录',output)

    def test_console_settings_open_nothing_unless_they_are_complete(self):
        menu=load('console-admin.py')
        with tempfile.TemporaryDirectory() as folder,patch.object(menu,'CONSOLE',Path(folder)/'console.json'),patch.object(menu,'owner',return_value=menu.SimpleNamespace(pw_gid=0)),\
             patch.object(menu,'atomic',side_effect=lambda path,data,mode,who=None:path.write_bytes(data)):
            self.assertEqual(menu.console_settings(),{'remote':False,'entrance':''})
            menu.first_console(True);first=menu.console_settings()
            self.assertTrue(first['remote']);self.assertRegex(first['entrance'],r'^[A-Za-z0-9]{8}$')
            # A second installation over kept settings must not open what was closed.
            menu.save_console(False,'kept_path');menu.first_console(True)
            self.assertEqual(menu.console_settings(),{'remote':False,'entrance':'kept_path'})
            for bad in ('','[]','{"remote":true}','{"remote":true,"entrance":"a/b"}','{"remote":true,"entrance":"short"}','{"remote":"true","entrance":"longenough"}','x'*5000):
                menu.CONSOLE.write_text(bad);self.assertFalse(menu.console_settings()['remote'],bad)
        self.assertEqual(len({menu.new_entrance() for _ in range(200)}),200)

    def test_only_a_rule_added_here_is_taken_back(self):
        menu=load('console-admin.py')
        def run(active, answers):
            calls=[]
            def quiet(*args, timeout=60):
                calls.append(args[1:]);name=Path(args[0]).name
                if name=='systemctl':return menu.SimpleNamespace(returncode=0 if active=='firewalld' else 3,stdout='')
                code,out=answers.get((name,args[1]),(0,''));return menu.SimpleNamespace(returncode=code,stdout=out)
            with patch.object(menu,'quiet',side_effect=quiet):
                opened=menu.open_firewall(18083);mark=menu.OPENED_PORT.read_text() if menu.OPENED_PORT.exists() else ''
                menu.close_firewall()
            self.assertFalse(menu.OPENED_PORT.exists());return opened,mark,calls
        with tempfile.TemporaryDirectory() as folder,patch.object(menu,'OPENED_PORT',Path(folder)/'opened-port'),patch.object(menu,'atomic',side_effect=lambda path,data,mode:path.write_bytes(data)):
            opened,mark,calls=run('firewalld',{('firewall-cmd','--query-port=18083/tcp'):(1,'')})
            self.assertEqual((opened,mark),('firewalld','firewalld 18083\n'))
            self.assertIn(('--permanent','--add-port=18083/tcp'),calls);self.assertIn(('--permanent','--remove-port=18083/tcp'),calls)
            opened,mark,calls=run('firewalld',{})
            self.assertEqual((opened,mark),(None,''));self.assertFalse(any('-port=18083' in a and 'query' not in a for c in calls for a in c))
            opened,mark,calls=run('ufw',{('ufw','status'):(0,'Status: active\n\n22/tcp  ALLOW  Anywhere\n')})
            self.assertEqual((opened,mark),('ufw','ufw 18083\n'));self.assertIn(('--force','delete','allow','18083/tcp'),calls)
            opened,mark,_=run('ufw',{('ufw','status'):(0,'Status: active\n\n18083/tcp  ALLOW  Anywhere\n')});self.assertEqual((opened,mark),(None,''))
            opened,mark,_=run('none',{('ufw','status'):(1,'')});self.assertEqual((opened,mark),(None,''))

    def test_login_tells_the_whole_way_in(self):
        menu=load('console-admin.py')
        def show(remote):
            with patch.object(menu,'console_settings',return_value={'remote':remote,'entrance':'aB3dE6gH'}),patch.object(menu,'public_address',return_value='203.0.113.9'),\
                 patch.object(menu,'inside_address',return_value='192.168.0.5'),patch.object(menu,'show_key') as key,patch.object(menu.sys,'stdout',new_callable=io.StringIO) as output:
                menu.login(18083)
            key.assert_not_called();return output.getvalue()  # not a terminal: no token
        text=show(True)
        for part in ('https://203.0.113.9:18083/aB3dE6gH','https://192.168.0.5:18083/aB3dE6gH','安全组','TCP 端口 18083'):self.assertIn(part,text)
        text=show(False);self.assertIn('ssh ',text);self.assertIn('web on',text);self.assertNotIn('aB3dE6gH',text)

    @unittest.skipUnless(sys.platform=='linux','reads /proc')
    def test_web_reload_only_when_older_workers_are_reported(self):
        menu=load('console-admin.py')
        with tempfile.TemporaryDirectory() as folder,patch.object(menu,'SENSORS',Path(folder)/'s.json'),patch.object(menu,'quiet'),patch.object(menu.time,'sleep'),patch.object(menu.os,'kill') as kill,\
             patch.object(menu,'web_masters',return_value=[(11,'Nginx',None,1,{}),(12,'PHP',['/bin/false'],12,{}),(13,'PHP',['/bin/true'],12,{})]) as masters:
            for text in ('','{}','{"unrecorded":[{"program":"mysqld"}]}'):
                menu.SENSORS.write_text(text);self.assertEqual(menu.reload_web(),[])
            masters.assert_not_called()
            menu.SENSORS.write_text('{"unrecorded":[{"program":"php-fpm"}]}')
            # A pool whose configuration does not pass is left running as it is.
            self.assertEqual(menu.reload_web(),['Nginx','PHP']);self.assertEqual([c.args[0] for c in kill.call_args_list],[11,13])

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
            with patch.object(w,'sync_channel',return_value=(0,'CHANNEL v0.2.0 '+'a'*64+' amd64\n')):
                self.assertEqual(w.inspect_channel(refresh=True)['candidate']['version'],'v0.2.0');candidate.assert_not_called()
            with patch.object(w,'sync_channel',return_value=(1,'invalid signature')):
                self.assertIn('error',w.inspect_channel(refresh=True));candidate.assert_not_called()
            seen=[]
            with patch.object(w.subprocess,'Popen') as popen:
                popen.return_value.stdout=iter(['系统：fixture。正在从 GitHub 查最新版本…\n','  45%  12.3 / 23.6 MB   1.8 MB/s   还要 9 秒\n','下载完成。\n','CHANNEL v0.2.0 '+'a'*64+' amd64\n'])
                popen.return_value.wait.return_value=0
                self.assertEqual(w.inspect_channel(refresh=True,progress=seen.append)['candidate']['version'],'v0.2.0');self.assertIn('--sync-channel',popen.call_args.args[0])
            self.assertEqual(seen,['正在从 GitHub 获取签名清单','正在下载安装包 45%（12.3 / 23.6 MB，1.8 MB/s）'])


if __name__=='__main__':unittest.main()
