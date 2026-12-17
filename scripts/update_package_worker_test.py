"""Updater must not interrupt a package child when its parent has restarted."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('package_worker_updater', ROOT/'deploy/linux/update.py')
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class PackageWorkerUpdateBoundary(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.jobs = Path(self.directory.name)
        self.job_id = 'a' * 32
        self.path = self.jobs/self.job_id/'package-worker.json'
        self.path.parent.mkdir()

    def write(self, state='running', finished=False, **extra):
        value = {'unit': 'donghuang-package-'+self.job_id+'.service', 'state': state,
                 'unit_finished': finished, **extra}
        self.path.write_text(json.dumps(value), encoding='utf-8')

    def test_active_child_blocks_even_after_parent_recorded_result(self):
        for state in ('starting', 'running', 'succeeded', 'failed'):
            with self.subTest(state=state):
                self.write(state)
                observed = subprocess.CompletedProcess([], 0, 'LoadState=loaded\nActiveState=active\n', '')
                with patch.object(updater.subprocess, 'run', return_value=observed) as run:
                    with self.assertRaisesRegex(RuntimeError, 'still running'):
                        updater.package_workers_idle(self.jobs)
                    self.assertEqual(run.call_args.args[0][2], 'donghuang-package-'+self.job_id+'.service')

    def test_exited_child_requires_helper_reconciliation(self):
        self.write('unknown')
        observed = subprocess.CompletedProcess([], 0, 'LoadState=not-found\nActiveState=inactive\n', '')
        with patch.object(updater.subprocess, 'run', return_value=observed):
            with self.assertRaisesRegex(RuntimeError, 'not reconciled'):
                updater.package_workers_idle(self.jobs)
        self.assertEqual(json.loads(self.path.read_text())['state'], 'unknown')

    def test_reconciled_unknown_effect_does_not_permanently_block_upgrade(self):
        self.write('failed', True, result_known=False, effect='unknown')
        with patch.object(updater.subprocess, 'run') as run:
            updater.package_workers_idle(self.jobs)
            run.assert_not_called()
        self.assertIs(json.loads(self.path.read_text())['result_known'], False)

    def test_completed_jobs_require_no_historical_systemctl_fanout(self):
        self.write('succeeded', True)
        with patch.object(updater.subprocess, 'run') as run:
            updater.package_workers_idle(self.jobs)
            run.assert_not_called()

    def test_invalid_identity_and_query_failure_block(self):
        self.write(unit='ssh.service')
        with patch.object(updater.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'identity'):
                updater.package_workers_idle(self.jobs)
            run.assert_not_called()
        self.write()
        with patch.object(updater.subprocess, 'run', side_effect=subprocess.TimeoutExpired('systemctl', 10)):
            with self.assertRaisesRegex(RuntimeError, 'cannot be confirmed'):
                updater.package_workers_idle(self.jobs)

    @unittest.skipIf(os.name == 'nt', 'native advisory file lock requires Linux')
    def test_second_worker_check_refusal_releases_execution_lock(self):
        lock = MagicMock()
        # Point every filesystem probe at this empty isolated test directory.
        with patch.object(updater, 'Path', return_value=self.jobs), \
                patch.object(updater, 'open', return_value=lock, create=True), \
                patch('fcntl.flock'), \
                patch.object(updater, 'package_workers_idle', side_effect=[None, RuntimeError('worker active')]), \
                patch.object(updater, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'worker active'):
                updater.quiesce()
        lock.close.assert_called_once()
        run.assert_not_called()

    @unittest.skipIf(os.name == 'nt', 'native advisory file lock requires Linux')
    def test_recovery_rechecks_workers_after_waiting_for_startup_lock(self):
        lock=MagicMock()
        with patch.object(updater,'Path',return_value=self.jobs), patch.object(updater,'open',return_value=lock,create=True), \
                patch('fcntl.flock',side_effect=[BlockingIOError(),None]), patch.object(updater.time,'sleep'), \
                patch.object(updater,'package_workers_idle',side_effect=[None,RuntimeError('worker still active')]), patch.object(updater,'run') as ctl:
            with self.assertRaisesRegex(RuntimeError,'worker still active'):updater.quiesce(recovery=True)
            ctl.assert_not_called()
            lock.close.assert_called_once()

    @unittest.skipIf(os.name == 'nt', 'native advisory file lock requires Linux')
    def test_busy_lock_never_stops_units_even_after_recovery_deadline(self):
        for recovery in (False,True):
            lock=MagicMock()
            with patch.object(updater,'Path',return_value=self.jobs), patch.object(updater,'open',return_value=lock,create=True), \
                    patch('fcntl.flock',side_effect=BlockingIOError),patch.object(updater.time,'monotonic',side_effect=[0,0,16]), \
                    patch.object(updater.time,'sleep') as waiting,patch.object(updater,'package_workers_idle'),patch.object(updater,'run') as ctl:
                with self.assertRaisesRegex(RuntimeError,'lock is busy'):updater.quiesce(recovery=recovery)
                self.assertEqual(waiting.called,recovery)
                ctl.assert_not_called()
                lock.close.assert_called_once()


if __name__ == '__main__':
    unittest.main()
