"""Verify archive boundaries and upgrade failure handling without changing a host."""
import hashlib
import gzip
import json
import importlib.util
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('donghuang_update', ROOT / 'deploy/linux/update.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class UpgradeArchiveTests(unittest.TestCase):
    @unittest.skipUnless(os.name=='posix','Linux subprocess file descriptor hand-off')
    def test_history_subprocess_receives_whole_plain_and_compressed_files(self):
        import subprocess
        import sys
        real_run=subprocess.run
        with tempfile.TemporaryDirectory() as d:
            history=Path(d)/'snapshot.json'
            source=b'{"version":1,"findings":['+b'{},'*39999+b'{}]}'
            # Read from the actual inherited descriptor in a separate process.
            # Reading the parent's buffered object can mask a nonzero offset.
            def child(command,**kwargs):
                body='import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'
                actual=real_run([sys.executable,'-I','-c',body],**kwargs)
                self.assertEqual(actual.returncode,0)
                self.assertEqual(actual.stdout.strip(),hashlib.sha256(expected).hexdigest())
                return actual
            with patch.object(MODULE.subprocess,'run',side_effect=child):
                for expected in (b'{"version":1}',source,gzip.compress(source)):
                    history.write_bytes(expected)
                    MODULE.check_snapshot_file(history,48<<20,40000,accepts_gzip=True)

    @unittest.skipUnless(os.name=='posix','Linux snapshot ownership, fsync and no-follow')
    def test_vulnerability_history_rollback_expands_exactly_after_stop(self):
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);share=root/'share';share.mkdir()
            rows=[{'path':'/usr/local/share/donghuang-host','slot':'share'}]
            history=root/'snapshot.json'
            source=b'{"version":1,"future":[null,{},[]],"findings":['+b'{"summary":"'+b'x'*250000+b'"}], "coverage":[], "sources":[]}'
            history.write_bytes(gzip.compress(source));history.chmod(0o600)
            before=history.read_bytes(); owner=history.stat().st_uid
            seen=[]
            def inspect(command,**kwargs):
                seen.append(kwargs['stdin'].read())
                self.assertEqual(command[-2:],[str(len(seen[-1])),'40000'])
                return CompletedProcess(command,0,b'',b'')
            with patch.object(MODULE,'VULNERABILITY_HISTORY',history),patch.object(MODULE.subprocess,'run',side_effect=inspect):
                self.assertEqual(MODULE.check_retained_history(root,rows),[])
                self.assertEqual(history.read_bytes(),before)
                (share/'snapshot-codec-gzip').write_bytes(b'1\n')
                (share/'snapshot-read-limit').write_text('4096')
                with self.assertRaisesRegex(ValueError,'展开后的漏洞历史'):
                    MODULE.check_retained_history(root,rows)
                (share/'snapshot-read-limit').unlink()
                self.assertEqual(MODULE.check_retained_history(root,rows,convert=True),[])
                self.assertEqual(history.read_bytes(),before)
                (share/'snapshot-codec-gzip').unlink()
                receipt=MODULE.check_retained_history(root,rows,convert=True)
            self.assertEqual([before,before,source],seen)
            self.assertEqual(history.read_bytes(),source)
            self.assertEqual(receipt[0]['sha256'],hashlib.sha256(source).hexdigest())
            self.assertEqual(history.stat().st_uid,owner)
            self.assertEqual(history.stat().st_mode&0o777,0o600)

    @unittest.skipUnless(os.name=='posix','Linux update and rollback preflight')
    def test_history_gzip_rejection_keeps_service_and_original(self):
        import zlib
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);history=root/'snapshot.json';(root/'snapshot-read-limit').write_text('4096')
            stream=gzip.compress(b'{"version":1,"findings":[]}')
            for label,bad in [('crc',stream[:-8]+bytes([stream[-8]^1])+stream[-7:]),('truncated',stream[:-1]),
                              ('trailing',stream+b'x'),('another-member',stream+stream),('oversize',gzip.compress(b' '*4097))]:
                with self.subTest(label=label),patch.object(MODULE,'VULNERABILITY_HISTORY',history),patch.object(MODULE,'quiesce') as stop,patch.object(MODULE.subprocess,'run') as run:
                    history.write_bytes(bad)
                    with self.assertRaises((ValueError,zlib.error)):
                        MODULE.install_candidate(root,root/'backup',{'state':'preparing'})
                    stop.assert_not_called();run.assert_not_called();self.assertEqual(history.read_bytes(),bad)
            history.write_bytes(stream)
            (root/'snapshot-codec-gzip').write_text('2\n')
            with patch.object(MODULE,'VULNERABILITY_HISTORY',history),patch.object(MODULE,'quiesce') as stop:
                with self.assertRaisesRegex(ValueError,'编码声明'):MODULE.install_candidate(root,root/'backup',{})
                stop.assert_not_called()

    @unittest.skipUnless(os.name=='posix','Linux durable directory receipts')
    def test_manual_rollback_distinguishes_refusal_interruption_and_recovery(self):
        for phase,expected in [('refusal','installed'),('interrupted','rolling_back'),('readiness','rollback_failed'),('success','rolled_back')]:
            with self.subTest(phase=phase),tempfile.TemporaryDirectory() as folder,patch.object(MODULE,'RECEIPT',Path(folder)/'receipt.json'):
                before=dict(state='installed',backup='local',rollback_error='previous attempt')
                MODULE.save_receipt(before)
                def restore(directory,*,keep_state,before_replace):
                    self.assertTrue(keep_state)
                    if phase=='refusal':raise ValueError('history limit')
                    before_replace([{'path':'fixture'}])
                    pending=json.loads(MODULE.RECEIPT.read_bytes())
                    self.assertEqual(pending['state'],'rolling_back')
                    self.assertNotIn('rollback_error',pending)
                    if phase=='interrupted':raise KeyboardInterrupt()
                    if phase=='readiness':raise RuntimeError('network not ready')
                with patch.object(MODULE,'restore',side_effect=restore):
                    if phase=='success':MODULE.manual_rollback(Path(folder),before)
                    else:
                        with self.assertRaises({'refusal':ValueError,'interrupted':KeyboardInterrupt,'readiness':RuntimeError}[phase]):
                            MODULE.manual_rollback(Path(folder),before)
                saved=json.loads(MODULE.RECEIPT.read_bytes())
                self.assertEqual(saved['state'],expected)
                self.assertEqual(saved['backup'],'local')
                if phase in ('refusal','readiness'):self.assertIn('rollback_error',saved)
                if phase!='refusal':self.assertEqual(saved['state_conversion'],[{'path':'fixture'}])

    @unittest.skipUnless(os.name=='posix','Linux installer process groups')
    def test_timed_out_installer_leaves_no_delayed_child_writer(self):
        import subprocess,time
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'marker'
            script=Path(folder)/'install.sh'
            script.write_text('echo started > "$1"\n(sleep 1; echo unexpected >> "$1") &\nwait\n')
            with patch.object(MODULE,'INSTALL_TIMEOUT',0.5),self.assertRaises(subprocess.TimeoutExpired):
                MODULE.run('bash',str(script),str(target),installer=True)
            time.sleep(0.8)
            self.assertEqual(target.read_text(),'started\n')

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        history = patch.object(MODULE, "VULNERABILITY_HISTORY", Path(tmp.name) / "snapshot.json")
        history.start()
        self.addCleanup(history.stop)
        share = patch.object(MODULE, 'INSTALLED_SHARE', Path(tmp.name) / 'installed')
        share.start()
        self.addCleanup(share.stop)

    def test_install_older_candidate_removes_only_obsolete_capability(self):
        with tempfile.TemporaryDirectory() as folder:
            candidate=Path(folder)
            MODULE.INSTALLED_SHARE.mkdir()
            marker=MODULE.INSTALLED_SHARE/'snapshot-codec-gzip'
            marker.write_bytes(b'1\n')
            retained=MODULE.INSTALLED_SHARE/'state-delta-port-sweeps'
            retained.write_bytes(b'1\n')
            (candidate/retained.name).write_bytes(b'1\n')
            with patch.object(MODULE,'snapshot'),patch.object(MODULE,'quiesce'),patch.object(MODULE,'run'),patch.object(MODULE,'save_receipt'),patch.object(MODULE,'ready',return_value=True):
                MODULE.install_candidate(candidate,candidate/'backup',{'state':'preparing'})
            self.assertFalse(marker.exists())
            self.assertEqual(retained.read_bytes(),b'1\n')

    def archive(self, target, malicious=None, corrupt=False):
        data = {'donghuang-host': b'binary', 'install.sh': b'#!/bin/sh\n', 'VERSION': b'v0.1.0\n', 'ARCH': b'amd64\n'}
        sums = ''.join(hashlib.sha256(v).hexdigest() + '  ' + k + '\n' for k, v in data.items())
        data['SHA256SUMS'] = sums.encode()
        if corrupt:
            data['donghuang-host'] = b'changed'
        with tarfile.open(target, 'w:gz') as tar:
            for name, value in data.items():
                member = tarfile.TarInfo('donghuang-host-linux-amd64/' + name)
                member.size = len(value)
                tar.addfile(member, io.BytesIO(value))
            if malicious:
                tar.addfile(malicious, io.BytesIO(b''))

    def test_valid_package(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.archive(root / 'release.tar.gz')
            package = MODULE.unpack(root / 'release.tar.gz', root / 'out')
            self.assertEqual((package / 'VERSION').read_text().strip(), 'v0.1.0')

    def test_rejects_traversal_symlink_duplicate_and_invalid_platform(self):
        bad = []
        bad.append(tarfile.TarInfo('../escape'))
        bad.append(tarfile.TarInfo('/etc/evil'))
        bad.append(tarfile.TarInfo('donghuang-host-linux-amd64/donghuang-host'))
        link = tarfile.TarInfo('donghuang-host-linux-amd64/link')
        link.type, link.linkname = tarfile.SYMTYPE, '/etc/shadow'
        bad.append(link)
        # Invalid platform is rejected before writing anything.
        bad.append(tarfile.TarInfo('arbitrary/install.sh'))
        for member in bad:
            with self.subTest(member=member.name), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                self.archive(root / 'release.tar.gz', member)
                with self.assertRaises(ValueError):
                    MODULE.unpack(root / 'release.tar.gz', root / 'out')
                self.assertFalse((root / 'out').exists())

    def test_checksum_change_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.archive(root / 'release.tar.gz', corrupt=True)
            with self.assertRaisesRegex(ValueError, 'checksum'):
                MODULE.unpack(root / 'release.tar.gz', root / 'out')

    def test_upgrade_checks_existing_history_with_candidate_before_install(self):
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            package = root / 'candidate'
            package.mkdir()
            history = root / 'snapshot.json'
            evidence = b'{"version":1,"findings":[{}],"sources":[{}],"coverage":[{}]}'
            history.write_bytes(evidence)
            generations = root / 'generations'
            generations.mkdir()
            (generations / 'previous.json').write_bytes(evidence)
            phases = []
            phase = ['running']
            def check(command, **kwargs):
                # Old installed releases do not implement storage check-history.
                if command[0] == '/usr/local/bin/donghuang-host':
                    return CompletedProcess(command, 2, '', 'unknown storage command')
                self.assertEqual(command, [str(package / 'donghuang-host'), 'storage',
                                          'check-history', str(len(evidence)), '40000'])
                self.assertEqual(kwargs['stdin'].read(), evidence)
                phases.append(phase[0])
                return CompletedProcess(command, 0, '', '')
            def stop():
                phase[0] = 'stopped'
            def install(*args, **kwargs):
                self.assertEqual(phases, ['running', 'running', 'stopped', 'stopped'])
                self.assertEqual(args, ('bash', str(package / 'install.sh')))
            receipt = {'state': 'preparing'}
            with patch.object(MODULE, 'VULNERABILITY_HISTORY', history), \
                 patch.object(MODULE.subprocess, 'run', side_effect=check), \
                 patch.object(MODULE, 'quiesce', side_effect=stop), \
                 patch.object(MODULE, 'snapshot'), patch.object(MODULE, 'save_receipt'), \
                 patch.object(MODULE, 'run', side_effect=install), \
                 patch.object(MODULE, 'ready', return_value=True):
                MODULE.install_candidate(package, root / 'backup', receipt)
            self.assertEqual(receipt['state'], 'installed')

    def test_rollback_rejects_changed_manifest_before_stopping_host(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / 'manifest.json').write_text('[{"path":"/etc/shadow","slot":"0","exists":true}]')
            with patch.object(MODULE, 'quiesce') as stop:
                with self.assertRaisesRegex(ValueError, 'manifest'):
                    MODULE.restore(root)
                stop.assert_not_called()

    def test_retained_scan_checked_again_before_binary_replacement(self):
        import json
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); history=root/'snapshot.json'; history.write_bytes(b'{}')
            rows=[{'path':p,'exists':True,'slot':str(i)} for i,p in enumerate(MODULE.PATHS_V063)];(root/'manifest.json').write_text(json.dumps(rows))
            share=root/next(row['slot'] for row in rows if row['path']=='/usr/local/share/donghuang-host');share.mkdir()
            def grow(*,recovery):
                self.assertFalse(recovery)
                with history.open('r+b') as f:f.truncate((48<<20)+1)
            with patch.object(MODULE,'VULNERABILITY_HISTORY',history),patch.object(MODULE,'quiesce',side_effect=grow) as stopped,patch.object(MODULE.subprocess,'run',return_value=SimpleNamespace(returncode=0)),patch.object(MODULE,'run') as ctl,patch.object(MODULE,'ready',return_value=True):
                with self.assertRaisesRegex(ValueError,'48 MiB'):MODULE.restore(root,keep_state=True)
                stopped.assert_called_once();self.assertEqual(ctl.call_count,1);self.assertIn('donghuang-host.service',ctl.call_args.args);self.assertEqual(ctl.call_args.args[:2],('systemctl','start'))
                stopped.reset_mock();ctl.reset_mock()
                with self.assertRaisesRegex(ValueError,'48 MiB'):MODULE.restore(root,keep_state=True)
                stopped.assert_not_called();ctl.assert_not_called()
                (share/'snapshot-read-limit').write_text(str(96<<20));MODULE.check_retained_history(root,rows)
                (share/'snapshot-read-limit').write_text('unknown');
                with self.assertRaisesRegex(ValueError,'声明无效'):MODULE.check_retained_history(root,rows)

    def test_failed_readiness_restores_upgrade_snapshot(self):
        receipt = {'state': 'preparing'}
        with patch.object(MODULE, 'quiesce'), patch.object(MODULE, 'snapshot'), patch.object(MODULE, 'run'), patch.object(MODULE, 'ready', return_value=False), patch.object(MODULE, 'save_receipt'), patch.object(MODULE, 'restore') as restore:
            with self.assertRaisesRegex(RuntimeError, 'readiness'):
                MODULE.install_candidate(Path('/candidate'), Path('/backup'), receipt)
            restore.assert_called_once_with(Path('/backup'))
            self.assertEqual(receipt['state'], 'automatically_rolled_back')
            self.assertIn('Candidate readiness failed', receipt['error'])
            self.assertGreaterEqual(receipt['readiness_wait_seconds'], 0)

    def test_snapshot_failure_restarts_original_without_installing(self):
        with patch.object(MODULE, 'quiesce'), patch.object(MODULE, 'snapshot', side_effect=OSError('full disk')), patch.object(MODULE, 'restore') as restore, patch.object(MODULE, 'run') as run:
            with self.assertRaises(OSError):
                MODULE.install_candidate(Path('/candidate'), Path('/backup'), {'state': 'preparing'})
            restore.assert_not_called()
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[:2], ('systemctl', 'start'))

    def test_failed_rollback_is_recorded_as_failed(self):
        receipt = {'state': 'preparing'}
        with patch.object(MODULE, 'quiesce'), patch.object(MODULE, 'snapshot'), patch.object(MODULE, 'run'), patch.object(MODULE, 'ready', return_value=False), patch.object(MODULE, 'save_receipt'), patch.object(MODULE, 'restore', side_effect=RuntimeError('network not ready')):
            with self.assertRaisesRegex(RuntimeError, 'rollback readiness'):
                MODULE.install_candidate(Path('/candidate'), Path('/backup'), receipt)
            self.assertEqual(receipt['state'], 'rollback_failed')
            self.assertIn('Candidate readiness failed', receipt['error'])
            self.assertEqual(receipt['rollback_error'], 'network not ready')

    def test_original_error_is_bounded_and_preserved_after_successful_rollback(self):
        import copy
        failure = RuntimeError('candidate failure: ' + 'x' * 800)
        receipt = {'state': 'preparing'};saved = []
        with patch.object(MODULE, 'quiesce'), patch.object(MODULE, 'snapshot'), patch.object(MODULE, 'run', side_effect=failure), patch.object(MODULE, 'save_receipt', side_effect=lambda value: saved.append(copy.deepcopy(value))), patch.object(MODULE, 'restore'):
            with self.assertRaises(RuntimeError) as caught:
                MODULE.install_candidate(Path('/candidate'), Path('/backup'), receipt)
        self.assertIs(caught.exception, failure)
        self.assertEqual(saved[-1]['state'], 'automatically_rolled_back')
        self.assertEqual(saved[-1]['error'], str(failure)[:500])

    def test_candidate_wait_elapsed_is_saved_with_readiness_failure(self):
        receipt = {'state': 'preparing'}
        def failed_ready(**kwargs):
            failed_ready.last_error = 'HTTP 503: behavior baseline saving'
            return False
        with patch.object(MODULE, 'quiesce'), patch.object(MODULE, 'snapshot'), patch.object(MODULE, 'run'), patch.object(MODULE, 'ready', failed_ready), patch.object(MODULE, 'save_receipt'), patch.object(MODULE, 'restore'), patch.object(MODULE.time, 'monotonic', side_effect=[20,96,100,700]):
            with self.assertRaisesRegex(RuntimeError, 'behavior baseline saving'):
                MODULE.install_candidate(Path('/candidate'), Path('/backup'), receipt)
        self.assertEqual(receipt['installer_seconds'], 76)
        self.assertEqual(receipt['readiness_wait_seconds'], 600)
        self.assertIn('HTTP 503: behavior baseline saving', receipt['error'])


@unittest.skipIf(os.name == 'nt', 'atomic state downgrade requires Linux fsync/chown')
class StateDowngradeTests(unittest.TestCase):
    def fixture(self, root):
        share = root / 'share'
        share.mkdir()
        rows = [{'path': '/usr/local/share/donghuang-host', 'slot': 'share', 'exists': True}]
        files = ((root / 'host-state.json', 4096), (root / 'autonomy-state.json', 4096))
        raw = b'{"version":1,"events":[{"id":"e","summary":"lossless"}],"cursor":"j1"}'
        for path, _ in files:
            path.write_bytes(gzip.compress(raw))
            path.chmod(0o600)
        return share, rows, files, raw

    def test_old_target_gets_exact_plain_bytes_and_same_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _, rows, files, raw = self.fixture(root)
            with patch.object(MODULE, 'STATE_FILES', files):
                receipt = MODULE.downgrade_state(root, rows)
            self.assertEqual(len(receipt), 2)
            for path, _ in files:
                self.assertEqual(path.read_bytes(), raw)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(root.glob('.state-downgrade-*')), [])

    def test_capable_target_keeps_compressed_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            share, rows, files, _ = self.fixture(root)
            (share / 'state-codec-gzip').write_bytes(b'1\n')
            before = [p.read_bytes() for p, _ in files]
            with patch.object(MODULE, 'STATE_FILES', files):
                self.assertEqual(MODULE.downgrade_state(root, rows), [])
            self.assertEqual(before, [p.read_bytes() for p, _ in files])

    def test_invalid_crc_json_and_overflow_publish_neither_file(self):
        bad_crc = bytearray(gzip.compress(b'{}'))
        bad_crc[-8] ^= 1
        for bad in (bytes(bad_crc), gzip.compress(b'{'), gzip.compress(b'['+b' '*5000+b']')):
            with self.subTest(kind=bad[:10]), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                _, rows, files, _ = self.fixture(root)
                files[1][0].write_bytes(bad)
                before = [p.read_bytes() for p, _ in files]
                with patch.object(MODULE, 'STATE_FILES', files):
                    with self.assertRaises((OSError, ValueError, EOFError)):
                        MODULE.downgrade_state(root, rows)
                self.assertEqual(before, [p.read_bytes() for p, _ in files])
                self.assertEqual(list(root.glob('.state-downgrade-*')), [])

    def test_conversion_failure_recovers_current_services_before_any_copy(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            rows = [{'path': p, 'slot': str(i), 'exists': False} for i, p in enumerate(MODULE.PATHS)]
            (root / 'manifest.json').write_text(json.dumps(rows))
            with patch.object(MODULE, 'check_retained_history'), patch.object(MODULE, 'quiesce') as stop, \
                 patch.object(MODULE, 'UPDATE_WATCH', str(root / 'absent.path')), \
                 patch.object(MODULE.subprocess, 'run', return_value=SimpleNamespace(returncode=0)), \
                 patch.object(MODULE, 'downgrade_state', side_effect=ValueError('bad gzip CRC')), \
                 patch.object(MODULE, 'run') as ctl, patch.object(MODULE, 'ready', return_value=True):
                with self.assertRaisesRegex(ValueError, 'CRC'):
                    MODULE.restore(root, keep_state=True)
                stop.assert_called_once()
                self.assertEqual(ctl.call_count, 1)
                self.assertEqual(ctl.call_args.args[:2], ('systemctl', 'start'))
                self.assertIn('donghuang-host.service', ctl.call_args.args)

    def test_codec_one_converts_inventory_but_preserves_supported_states(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            share, rows, files, raw = self.fixture(root)
            (share / 'state-codec-gzip').write_bytes(b'1\n')
            inventory = root / 'inventory.json'
            inventory.write_bytes(gzip.compress(raw))
            before = [p.read_bytes() for p, _ in files]
            with patch.object(MODULE, 'STATE_FILES', files + ((inventory, 4096),)):
                receipt = MODULE.downgrade_state(root, rows)
            self.assertEqual(inventory.read_bytes(), raw)
            self.assertEqual(before, [p.read_bytes() for p, _ in files])
            self.assertEqual([r['path'] for r in receipt], [str(inventory)])

    def test_codec_two_with_independent_delta_capability_preserves_files(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            share, rows, files, raw = self.fixture(root)
            (share / 'state-codec-gzip').write_bytes(b'2\n')
            (share / 'state-delta-port-sweeps').write_bytes(b'1\n')
            (share / 'state-delta-sensor-gzip').write_bytes(b'1\n')
            (share / 'state-delta-event-batches').write_bytes(b'1\n')
            inventory = root / 'inventory.json'
            inventory.write_bytes(gzip.compress(raw))
            delta = root / 'host-state.delta.ndjson'
            delta.write_bytes(b'capability fixture\n')
            before = [p.read_bytes() for p, _ in files] + [inventory.read_bytes(), delta.read_bytes()]
            with patch.object(MODULE, 'STATE_FILES', files + ((inventory, 4096),)):
                self.assertEqual(MODULE.downgrade_state(root, rows), [])
            self.assertEqual(before, [p.read_bytes() for p, _ in files] + [inventory.read_bytes(), delta.read_bytes()])

    def test_delta_compactor_runs_only_after_all_payloads_validate(self):
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _, rows, files, raw = self.fixture(root)
            inventory = root / 'inventory.json'
            inventory.write_bytes(gzip.compress(b'{'))
            delta = root / 'host-state.delta.ndjson'
            delta.write_bytes(b'framed fixture\n')
            before = [p.read_bytes() for p, _ in files] + [inventory.read_bytes(), delta.read_bytes()]
            with patch.object(MODULE, 'STATE_FILES', files + ((inventory, 4096),)), \
                 patch.object(MODULE.subprocess, 'run', return_value=CompletedProcess([], 0, raw, b'')) as native:
                with self.assertRaises(ValueError):
                    MODULE.downgrade_state(root, rows)
            self.assertEqual(native.call_count, 1)
            self.assertIn('export-host-state', native.call_args.args[0])
            self.assertEqual(before, [p.read_bytes() for p, _ in files] + [inventory.read_bytes(), delta.read_bytes()])
            self.assertEqual(list(root.glob('.state-downgrade-*')), [])

    def test_delta_materialized_before_old_reader_and_permissions_retained(self):
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _, rows, files, raw = self.fixture(root)
            inventory = root / 'inventory.json'
            inventory.write_bytes(gzip.compress(raw))
            delta = root / 'host-state.delta.ndjson'
            delta.write_bytes(b'framed fixture\n')
            merged = b'{"version":1,"events":[{"id":"e"},{"id":"delta-e"}],"cursor":"j2"}'
            def native(command, **kwargs):
                if 'export-host-state' in command:
                    return CompletedProcess(command, 0, merged, b'')
                self.assertIn('compact-host-state', command)
                files[0][0].write_bytes(merged)
                delta.unlink()
                return CompletedProcess(command, 0, b'', b'')
            with patch.object(MODULE, 'STATE_FILES', files + ((inventory, 4096),)), patch.object(MODULE.subprocess, 'run', side_effect=native):
                receipt = MODULE.downgrade_state(root, rows)
            self.assertEqual(files[0][0].read_bytes(), merged)
            self.assertEqual(files[1][0].read_bytes(), raw)
            self.assertEqual(inventory.read_bytes(), raw)
            self.assertFalse(delta.exists())
            self.assertEqual(files[0][0].stat().st_mode & 0o777, 0o600)
            self.assertEqual(len(receipt), 3)

    def test_watch_cursor_materialized_for_codec_two_and_removed_after_publish(self):
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            share, rows, files, raw = self.fixture(root)
            (share / 'state-codec-gzip').write_bytes(b'2\n')
            cursor = root / 'autonomy-watch-cursor.json'
            cursor.write_bytes(b'synthetic native-export fixture')
            original_host = files[0][0].read_bytes()
            original_auto = files[1][0].read_bytes()
            merged = b'{"unknown_observation_cursor":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","cases":[]}'
            def native(command, **kwargs):
                self.assertIn('export-autonomy-state', command)
                self.assertEqual(command[-1], str(files[1][0]))
                self.assertTrue(cursor.exists())
                self.assertEqual(files[1][0].read_bytes(), original_auto)
                return CompletedProcess(command, 0, merged, b'')
            with patch.object(MODULE, 'STATE_FILES', files), patch.object(MODULE.subprocess, 'run', side_effect=native):
                receipt = MODULE.downgrade_state(root, rows)
            self.assertEqual(files[0][0].read_bytes(), original_host)
            self.assertEqual(files[1][0].read_bytes(), merged)
            self.assertFalse(cursor.exists())
            self.assertEqual(files[1][0].stat().st_mode & 0o777, 0o600)
            self.assertEqual([r['path'] for r in receipt], [str(files[1][0])])

    def test_watch_cursor_export_failure_preserves_all_files_and_sidecar(self):
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _, rows, files, _ = self.fixture(root)
            cursor = root / 'autonomy-watch-cursor.json'
            cursor.write_bytes(b'synthetic invalid-binding fixture')
            before = [p.read_bytes() for p, _ in files] + [cursor.read_bytes()]
            with patch.object(MODULE, 'STATE_FILES', files), patch.object(MODULE.subprocess, 'run', return_value=CompletedProcess([], 1, b'', b'base mismatch')):
                with self.assertRaisesRegex(ValueError, 'sidecar export failed'):
                    MODULE.downgrade_state(root, rows)
            self.assertEqual(before, [p.read_bytes() for p, _ in files] + [cursor.read_bytes()])
            self.assertEqual(list(root.glob('.state-downgrade-*')), [])

    def test_codec_three_keeps_both_supported_sidecars(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            share, rows, files, _ = self.fixture(root)
            (share / 'state-codec-gzip').write_bytes(b'3\n')
            cursor = root / 'autonomy-watch-cursor.json'
            cursor.write_bytes(b'compatible synthetic sidecar')
            before = [p.read_bytes() for p, _ in files] + [cursor.read_bytes()]
            with patch.object(MODULE, 'STATE_FILES', files):
                self.assertEqual(MODULE.downgrade_state(root, rows), [])
            self.assertEqual(before, [p.read_bytes() for p, _ in files] + [cursor.read_bytes()])

    def test_codec_three_downgrades_compressed_chat_array(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            share,rows,files,_=self.fixture(root)
            (share/'state-codec-gzip').write_bytes(b'3\n')
            chat=root/'conversations.json'
            raw=b'[{"id":"synthetic","messages":[{"role":"assistant","text":"lossless <>&"}]}]'
            chat.write_bytes(gzip.compress(raw));chat.chmod(0o600)
            before=[p.read_bytes() for p,_ in files]
            with patch.object(MODULE,'STATE_FILES',files+((chat,16<<20),)):
                receipt=MODULE.downgrade_state(root,rows)
            self.assertEqual(before,[p.read_bytes() for p,_ in files])
            self.assertEqual(chat.read_bytes(),raw)
            self.assertEqual(chat.stat().st_mode&0o777,0o600)
            self.assertEqual([r['path'] for r in receipt],[str(chat)])

    def test_autonomy_delta_compacts_only_after_chat_crc_validates(self):
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            _,rows,files,_=self.fixture(root)
            delta=root/'autonomy-state.delta.ndjson';delta.write_bytes(b'framed synthetic fixture\n')
            cursor=root/'autonomy-watch-cursor.json';cursor.write_bytes(b'bound cursor fixture')
            chat=root/'conversations.json';bad=bytearray(gzip.compress(b'[]'));bad[-8]^=1;chat.write_bytes(bad)
            before=[p.read_bytes() for p,_ in files]+[delta.read_bytes(),cursor.read_bytes(),chat.read_bytes()]
            merged=b'{"cases":[],"status":"merged","unknown_observation_cursor":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
            with patch.object(MODULE,'STATE_FILES',files+((chat,16<<20),)),patch.object(MODULE.subprocess,'run',return_value=CompletedProcess([],0,merged,b'')) as native:
                with self.assertRaises((OSError,ValueError,EOFError)):
                    MODULE.downgrade_state(root,rows)
            self.assertEqual(native.call_count,1)
            self.assertIn('export-autonomy-state',native.call_args.args[0])
            self.assertEqual(before,[p.read_bytes() for p,_ in files]+[delta.read_bytes(),cursor.read_bytes(),chat.read_bytes()])

    def test_autonomy_delta_and_chat_merged_before_real_old_reader(self):
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            _,rows,files,_=self.fixture(root)
            delta=root/'autonomy-state.delta.ndjson';delta.write_bytes(b'framed fixture\n')
            cursor=root/'autonomy-watch-cursor.json';cursor.write_bytes(b'cursor fixture')
            chat=root/'conversations.json';chat_raw=b'[{"id":"retained"}]';chat.write_bytes(gzip.compress(chat_raw))
            merged=b'{"cases":[{"id":"delta-case"}],"unknown_observation_cursor":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
            def native(command,**kwargs):
                if 'export-autonomy-state' in command:return CompletedProcess(command,0,merged,b'')
                self.assertIn('compact-autonomy-state',command)
                files[1][0].write_bytes(merged);delta.unlink();cursor.unlink()
                return CompletedProcess(command,0,b'',b'')
            with patch.object(MODULE,'STATE_FILES',files+((chat,16<<20),)),patch.object(MODULE.subprocess,'run',side_effect=native):
                receipt=MODULE.downgrade_state(root,rows)
            self.assertEqual(files[1][0].read_bytes(),merged)
            self.assertEqual(chat.read_bytes(),chat_raw)
            self.assertFalse(delta.exists());self.assertFalse(cursor.exists())
            self.assertEqual(len(receipt),3)

    def test_codec_four_keeps_all_encoded_states_and_sidecars(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            share,rows,files,_=self.fixture(root)
            (share/'state-codec-gzip').write_bytes(b'4\n')
            delta=root/'autonomy-state.delta.ndjson';delta.write_bytes(b'compatible fixture\n')
            chat=root/'conversations.json';chat.write_bytes(gzip.compress(b'[]'))
            before=[p.read_bytes() for p,_ in files]+[delta.read_bytes(),chat.read_bytes()]
            with patch.object(MODULE,'STATE_FILES',files+((chat,16<<20),)):
                self.assertEqual(MODULE.downgrade_state(root,rows),[])
            self.assertEqual(before,[p.read_bytes() for p,_ in files]+[delta.read_bytes(),chat.read_bytes()])

    def test_port_sweep_capability_is_independent_of_codec_four(self):
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);share,rows,files,_=self.fixture(root)
            (share/'state-codec-gzip').write_bytes(b'4\n')
            delta=files[0][0].with_suffix('.delta.ndjson');delta.write_bytes(b'new bounded entry delta\n')
            auto=root/'autonomy-state.delta.ndjson';auto.write_bytes(b'compatible autonomy delta\n')
            cursor=root/'autonomy-watch-cursor.json';cursor.write_bytes(b'compatible cursor')
            before=[p.read_bytes() for p,_ in files[1:]]+[auto.read_bytes(),cursor.read_bytes()]
            merged=b'{"version":1,"sensors":{"port_sweeps":{"fixture":{"last_seen":"retained"}}}}'
            def native(command,**kwargs):
                if 'export-host-state' in command:return CompletedProcess(command,0,merged,b'')
                self.assertIn('compact-host-state',command)
                files[0][0].write_bytes(merged);delta.unlink()
                return CompletedProcess(command,0,b'',b'')
            with patch.object(MODULE,'STATE_FILES',files),patch.object(MODULE.subprocess,'run',side_effect=native) as calls:
                receipt=MODULE.downgrade_state(root,rows)
            self.assertEqual(calls.call_count,2);self.assertEqual(len(receipt),1)
            self.assertEqual(files[0][0].read_bytes(),merged);self.assertFalse(delta.exists())
            self.assertEqual(before,[p.read_bytes() for p,_ in files[1:]]+[auto.read_bytes(),cursor.read_bytes()])
            (share/'state-delta-port-sweeps').write_bytes(b'1\n');delta.write_bytes(b'new delta retained\n')
            # rc.10 and rc.11 read port sweeps but cannot decode packed sensors.
            with patch.object(MODULE,'STATE_FILES',files),patch.object(MODULE.subprocess,'run',side_effect=native) as calls:
                self.assertEqual(len(MODULE.downgrade_state(root,rows)),1)
                self.assertEqual(calls.call_count,2)
                self.assertFalse(delta.exists())
            delta.write_bytes(b'packed sensor fixture\n')
            marker=share/'state-delta-sensor-gzip'
            marker.write_bytes(b'2\n')
            with patch.object(MODULE,'STATE_FILES',files),patch.object(MODULE.subprocess,'run') as calls:
                with self.assertRaisesRegex(ValueError,'sensor delta capability'):MODULE.downgrade_state(root,rows)
                calls.assert_not_called()
            marker.write_bytes(b'1\n')
            with patch.object(MODULE,'STATE_FILES',files),patch.object(MODULE.subprocess,'run',side_effect=native) as calls:
                self.assertEqual(len(MODULE.downgrade_state(root,rows)),1)
                self.assertEqual(calls.call_count,2)
            delta.write_bytes(b'packed sensor fixture\n')
            (share / 'state-delta-event-batches').write_bytes(b'1\n')
            with patch.object(MODULE,'STATE_FILES',files),patch.object(MODULE.subprocess,'run') as calls:
                self.assertEqual(MODULE.downgrade_state(root,rows),[]);calls.assert_not_called()
                self.assertEqual(delta.read_bytes(),b'packed sensor fixture\n')
            # Every frame carries a hash of the whole state as the newer program
            # writes it, so an older one that knows the format still refuses it.
            with patch.object(MODULE,'STATE_FILES',files),patch.object(MODULE.subprocess,'run',side_effect=native) as calls:
                self.assertEqual(len(MODULE.downgrade_state(root,rows,older=True)),1)
                self.assertEqual(calls.call_count,2);self.assertFalse(delta.exists())
            self.assertEqual(files[0][0].read_bytes(),merged)
            # Nothing pending, nothing to merge.
            with patch.object(MODULE,'STATE_FILES',files),patch.object(MODULE.subprocess,'run') as calls:
                self.assertEqual(MODULE.downgrade_state(root,rows,older=True),[]);calls.assert_not_called()

    def test_going_back_to_an_older_release_is_recognised(self):
        with tempfile.TemporaryDirectory() as d:
            share,package=Path(d)/'share',Path(d)/'package'
            share.mkdir();package.mkdir()
            with patch.object(MODULE,'INSTALLED_SHARE',share):
                (package/'VERSION').write_text('v0.2.3\n')
                self.assertFalse(MODULE.older_release(package))  # a repair without an installed version
                for have,want,older in (('v0.2.4','v0.2.3',True),('v0.2.4','v0.2.4',False),('v0.2.4','v0.3.0',False),
                                        ('v0.2.10','v0.2.9',True),('v0.2.4','v0.2.4-rc.1',True),('v0.2.4-rc.1','v0.2.4',False),
                                        ('local','v0.2.3',False),('v0.2.4','local',False)):
                    (share/'VERSION').write_text(have+'\n');(package/'VERSION').write_text(want+'\n')
                    self.assertEqual(MODULE.older_release(package),older,(have,want))

    def test_rollback_asks_for_the_merge(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/'manifest.json').write_text(json.dumps([{'path':p,'slot':str(i),'exists':False} for i,p in enumerate(MODULE.PATHS)]))
            with patch.object(MODULE,'check_retained_history',return_value=[]),patch.object(MODULE,'quiesce'), \
                 patch.object(MODULE,'UPDATE_WATCH',str(root/'absent')), \
                 patch.object(MODULE.subprocess,'run',return_value=type('R',(),{'returncode':1})()), \
                 patch.object(MODULE,'downgrade_state',side_effect=ValueError('stop here')) as merge:
                with self.assertRaisesRegex(ValueError,'stop here'):MODULE.restore(root,keep_state=True)
            self.assertTrue(merge.call_args.kwargs['older'])


@unittest.skipIf(os.name == 'nt', 'root helper imports native Unix account and lock APIs')
class PackageOwnershipTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('service_control', ROOT / 'deploy/linux/service-control.py')
        cls.helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.helper)

    def test_rpm_database_errors_do_not_mean_unowned(self):
        from subprocess import CompletedProcess
        with patch.object(self.helper.os.path, 'exists', return_value=True), patch.object(self.helper.Path, 'exists', return_value=False):
            with patch.object(self.helper.subprocess, 'run', return_value=CompletedProcess([], 1, '', 'error: rpmdb damaged')):
                with self.assertRaises(self.helper.Refused):
                    self.helper.packaged('/tmp/subject')
            with patch.object(self.helper.subprocess, 'run', return_value=CompletedProcess([], 1, 'file /tmp/subject is not owned by any package\n', '')):
                self.assertFalse(self.helper.packaged('/tmp/subject'))


if __name__ == '__main__':
    unittest.main()
