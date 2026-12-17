"""Opt-in isolated Linux VM acceptance: python3 audit_kernel_smoke.py HOSTAGENT_TEST_BINARY.

Runs as root. Installs one temporary kernel watch on a private directory only;
uses private adapter configuration, rules ownership file and report. Never
restarts auditd or the installed agent. No request is sent to a website.
"""
import datetime
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch


def main(test_binary):
    if os.geteuid() != 0:
        raise SystemExit('Requires root in an isolated audit-enabled VM')
    src = Path(__file__).resolve().parents[1] / 'deploy/linux/audit-refresh.py'
    spec = importlib.util.spec_from_file_location('adapter', src)
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    with tempfile.TemporaryDirectory(prefix='dh-web-audit-', dir='/srv') as tmp:
        root = Path(tmp)
        site, sibling = root/'sites/a', root/'sites/b'
        site.mkdir(parents=True); sibling.mkdir(); (root/'run').mkdir()
        # A legitimate deployment user owns the site and its parent. The helper
        # must still load the bounded real directory, without chmod/chown fixes.
        os.chown(root/'sites',1001,-1);os.chown(site,1001,-1)
        adapter.RULES, adapter.CONFIG, adapter.HINTS = root/'rules', root/'config', root/'hints'
        adapter.STATUS = root/'run/donghuang-sensors.json'
        adapter.PROC = root/'proc'; boot_file = adapter.PROC/'sys/kernel/random/boot_id'
        boot_file.parent.mkdir(parents=True); boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip(); boot_file.write_text(boot)
        (adapter.PROC/'self').mkdir(); (adapter.PROC/'self/mountinfo').write_bytes(Path('/proc/self/mountinfo').read_bytes())
        adapter.SITE_TREES = (str(root/'sites'),)
        agent_uid = adapter.pwd.getpwnam('donghuang-host').pw_uid
        adapter.CONFIG.write_text(json.dumps({'sensors': {'web_roots': []}}))
        adapter.HINTS.write_text(json.dumps({'boot':boot.replace('-',''), 'at':datetime.datetime.now(datetime.timezone.utc).isoformat(), 'roots':[str(site)]}))
        os.chown(adapter.HINTS, agent_uid, -1); adapter.HINTS.chmod(0o600)
        account=adapter.pwd.getpwnam
        def only_service(name):
            if name=='donghuang-host': return account(name)
            raise KeyError(name)
        args=patch.object(sys, 'argv', ['audit-refresh']); users=patch.object(adapter.pwd, 'getpwall', return_value=[])
        try:
            for generation in range(2):
                if generation:
                    site.rename(root/'sites/retired-a');site.mkdir();os.chown(site,1001,-1)
                with args, users, patch.object(adapter.pwd, 'getpwnam', side_effect=only_service): adapter.refresh()
                report=json.loads(adapter.STATUS.read_text());assert report['web_roots']==[str(site)] and report['web_readback'] and report['discovery_state']=='fresh', 'test watch failed kernel read-back'
                # A unique filename prevents the first generation's journal
                # records from making a broken rebind appear successful.
                marker=site/f'dh-comment-only-{generation}.py'; start=int(time.time())-1
                marker.write_text('# harmless audit marker\n');marker.chmod(0o600)
                for _ in range(20):
                    data=subprocess.check_output(['journalctl','--no-pager','-o','json','--since','@'+str(start),'_TRANSPORT=audit'])
                    rows=[json.loads(line) for line in data.splitlines()]
                    ids={r.get('_AUDIT_ID') for r in rows if str(marker) in str(r.get('MESSAGE','')) or str(marker) in str(r.get('_AUDIT_FIELD_NAME',''))} - {None}
                    records=[r for r in rows if r.get('_AUDIT_ID') in ids and r.get('_BOOT_ID')==boot.replace('-','') and r.get('_AUDIT_TYPE_NAME') in ('CWD','PATH','SYSCALL')]
                    if any(r.get('_AUDIT_TYPE_NAME')=='SYSCALL' for r in records):break
                    time.sleep(0.25)
                else:raise RuntimeError('Private marker did not appear in the kernel journal')
                (root/'records').write_text('\n'.join(json.dumps(r) for r in records))
                subprocess.run([test_binary,'-test.v','-test.run=^TestNativeKernelMarkerThroughSensorAPI$'],check=True,env={**os.environ,'DONGHUANG_KERNEL_SMOKE':tmp,'DONGHUANG_KERNEL_MARKER':marker.name})
        finally:
            listed=adapter.run(['-l']); assert listed.returncode==0
            if str(site) in adapter.readback_roots(listed.stdout):
                result=adapter.run(['-W',str(site),'-p','wa','-k','donghuang_web_write']); assert result.returncode==0, 'could not remove the test watch'
            listed=adapter.run(['-l']); assert listed.returncode==0 and str(site) not in adapter.readback_roots(listed.stdout), 'test watch remained'
        print('PASS: business-owned directory and same-path replacement -> kernel watch -> harmless write -> product event -> per-site API; temporary watch removed')


if __name__=='__main__': main(str(Path(sys.argv[1]).resolve()))
