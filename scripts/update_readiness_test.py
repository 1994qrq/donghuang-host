"""Bounded upgrade readiness; fake-clock tests plus isolated Linux slow HTTP.

No installed services, production endpoints, package installation or model calls.
"""
from contextlib import contextmanager, ExitStack
import http.client
import importlib.util
import io
import json
from pathlib import Path
import signal
import subprocess
import sys
import types
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

SOURCE = Path(__file__).resolve().parents[1] / 'deploy/linux/update.py'
SPEC = importlib.util.spec_from_file_location('updater_readiness_test', SOURCE)
MODULE = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(MODULE)


class Clock:
    def __init__(self): self.value = 0.; self.sleeps = []
    def now(self): return self.value
    def sleep(self, seconds):
        assert seconds > 0
        self.sleeps.append(seconds); self.value += seconds


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock(); self.calls = []; self.alarms = []; self.alarm_enter_advance = 0; self.alarm_exit_advance = 0
        self.handler = lambda path: self.response({'ready': False})
        @contextmanager
        def alarm(seconds):
            self.alarms.append(seconds)
            self.clock.value += self.alarm_enter_advance
            yield
            self.clock.value += self.alarm_exit_advance
        def opening(url, timeout):
            self.assertGreater(timeout, 0)
            self.calls.append((self.clock.value, url.rsplit('/', 1)[-1], timeout))
            return self.handler(url.rsplit('/', 1)[-1])
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(MODULE.time, 'monotonic', self.clock.now))
        self.stack.enter_context(patch.object(MODULE.time, 'sleep', self.clock.sleep))
        self.stack.enter_context(patch.object(MODULE, 'readiness_alarm', alarm))
        self.stack.enter_context(patch.object(MODULE.urllib.request, 'build_opener', return_value=types.SimpleNamespace(open=opening)))

    def response(self, value, delay=0, raw=False):
        clock = self.clock
        class Response(io.BytesIO):
            def read(inner, size=-1):
                self.assertEqual(size, MODULE.READINESS_BODY_LIMIT + 1)
                clock.value += delay
                return super().read(size)
        return Response(value if raw else json.dumps(value).encode())

    def test_cold_start_after_old_cap_can_become_ready_before_600_seconds(self):
        def reply(path):
            if path == 'health': return self.response({'version': 'v0.1.45'})
            return self.response({'ready': self.clock.value >= 190, 'checks': {'behavior': self.clock.value >= 190}})
        self.handler = reply
        self.assertEqual(MODULE.READINESS_SECONDS, 600)
        self.assertTrue(MODULE.ready(expected_version='v0.1.45'))
        self.assertEqual(self.clock.value, 190)
        self.assertEqual(self.calls[-1][1], 'health')
        self.assertTrue(all(start < 600 and timeout <= 4 for start, _, timeout in self.calls))

    def test_early_success_returns_without_poll_sleep(self):
        self.handler = lambda path: self.response({'ready': True} if path == 'ready' else {'version': 'v0.1.45'}, delay=.1)
        self.assertTrue(MODULE.ready(expected_version='v0.1.45'))
        self.assertAlmostEqual(self.clock.value, .2)
        self.assertEqual(self.clock.sleeps, [])

    def test_false_until_cap_never_retries_after_cap(self):
        self.handler = lambda _: self.response({'ready': False, 'checks': {'behavior': True, 'live': True}})
        self.assertFalse(MODULE.ready())
        self.assertEqual(self.clock.value, 600)
        self.assertEqual(len(self.calls), 300)
        self.assertTrue(all(start < 600 for start, _, _ in self.calls))
        self.assertIn('deadline exceeded', MODULE.ready.last_error)

    def test_request_and_sleep_use_only_remaining_budget(self):
        self.handler = lambda _: self.response({'ready': False}, delay=.4)
        self.assertFalse(MODULE.ready(seconds=1.5))
        self.assertEqual(self.alarms, [1.5])
        self.assertEqual(self.calls, [(0, 'ready', 1.5)])
        self.assertEqual(self.clock.sleeps, [1.1])
        self.assertEqual(self.clock.value, 1.5)

    def test_late_ready_never_starts_version_request(self):
        self.handler = lambda _: self.response({'ready': True}, delay=.5)
        self.assertFalse(MODULE.ready(seconds=.5, expected_version='v0.1.45'))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.clock.sleeps, [])

    def test_deadline_reached_during_timer_setup_starts_no_http(self):
        self.alarm_enter_advance = .5
        self.assertFalse(MODULE.ready(seconds=.5))
        self.assertEqual(self.calls, [])

    def test_health_request_timeout_uses_remaining_budget(self):
        self.handler = lambda path: self.response({'ready': True} if path == 'ready' else {'version': 'new'}, delay=.4 if path == 'ready' else 0)
        self.assertTrue(MODULE.ready(seconds=.5, expected_version='new'))
        self.assertAlmostEqual(self.calls[1][2], .1)

    def test_late_matching_version_is_not_success(self):
        self.handler = lambda path: self.response({'ready': True} if path == 'ready' else {'version': 'v0.1.45'}, delay=0 if path == 'ready' else .5)
        self.assertFalse(MODULE.ready(seconds=.5, expected_version='v0.1.45'))
        self.assertEqual(len(self.calls), 2)
        self.assertIn('after readiness deadline', MODULE.ready.last_error)

    def test_deadline_is_checked_after_alarm_cleanup(self):
        self.handler = lambda _: self.response({'ready': True})
        self.alarm_exit_advance = .5
        self.assertFalse(MODULE.ready(seconds=.5))
        self.assertEqual(len(self.calls), 1)

    def test_version_mismatch_is_paced_and_not_ready(self):
        self.handler = lambda path: self.response({'ready': True} if path == 'ready' else {'version': 'old'})
        self.assertFalse(MODULE.ready(seconds=5, expected_version='new'))
        self.assertEqual(self.clock.value, 5)
        self.assertEqual(self.clock.sleeps, [2, 2, 1])
        self.assertIn('does not match new', MODULE.ready.last_error)

    def test_ready_must_be_boolean_true_and_supplied_checks_cannot_contradict(self):
        for response in ({'ready': 1}, {'ready': 'true'}, {'ready': False, 'checks': {'live': True}},
                         {'ready': True, 'checks': {'behavior': False}}, {'ready': True, 'checks': []},
                         {'ready': True, 'checks': None}, {'ready': True, 'checks': {}}):
            with self.subTest(response=response):
                self.handler = lambda _, value=response: self.response(value)
                self.assertFalse(MODULE.ready(seconds=.1))

    def test_nonobject_ready_and_bad_json_retry_until_later_success(self):
        for bad in (b'[]', b'null', b'"ready"', b'{bad', b'[' * 2000 + b']' * 2000):
            with self.subTest(bad=bad):
                queue = [self.response(bad, raw=True), self.response({'ready': True})]
                self.handler = lambda _: queue.pop(0)
                self.assertTrue(MODULE.ready(seconds=3))
                self.assertEqual(queue, [])

    def test_nonobject_health_is_retried(self):
        queue = [self.response({'ready': True}), self.response([]), self.response({'ready': True}), self.response({'version': 'new'})]
        self.handler = lambda _: queue.pop(0)
        self.assertTrue(MODULE.ready(seconds=3, expected_version='new'))
        self.assertEqual(self.clock.sleeps, [2])

    def test_incomplete_read_is_retryable_instead_of_immediate_rollback(self):
        first = True
        def reply(_):
            nonlocal first
            if first:
                first = False
                raise http.client.IncompleteRead(b'{', 20)
            return self.response({'ready': True})
        self.handler = reply
        self.assertTrue(MODULE.ready(seconds=3))
        self.assertEqual(self.clock.sleeps, [2])

    def test_response_body_is_bounded_and_response_closed(self):
        large = self.response(b' ' * (MODULE.READINESS_BODY_LIMIT + 2), raw=True)
        queue = [large, self.response({'ready': True})]
        self.handler = lambda _: queue.pop(0)
        self.assertTrue(MODULE.ready(seconds=3))
        self.assertTrue(large.closed)

    def test_failed_readiness_retains_http503_reason_and_closes_body(self):
        errors = []
        def reply(_):
            error = HTTPError('http://127.0.0.1/api/ready', 503, 'not ready', {}, io.BytesIO(b'{"ready":false,"behavior":"baseline saving"}'))
            errors.append(error)
            raise error
        self.handler = reply
        self.assertFalse(MODULE.ready(seconds=3))
        self.assertIn('503', MODULE.ready.last_error)
        self.assertIn('baseline saving', MODULE.ready.last_error)
        self.assertTrue(all(error.fp.closed for error in errors))

    def test_invalid_or_unbounded_budget_cannot_start_http(self):
        for seconds in (0, -1, 601, float('nan'), float('inf'), True, '600'):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                MODULE.ready(seconds=seconds)
        self.assertEqual(self.calls, [])


SLOW_HTTP_CHILD = r'''
import importlib.util,json,signal,socketserver,sys,threading,time,urllib.request
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('bounded_ready',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
phase=sys.argv[2]
class Server(socketserver.ThreadingTCPServer):allow_reuse_address=True;daemon_threads=True
class Handler(socketserver.BaseRequestHandler):
 def handle(self):
  try:
   self.request.recv(8192)
   if phase=='headers':data=b'HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{"ready":true}'
   else:
    body=b'{"ready":false,"behavior":"slow harmless fixture"}'
    status=b'503 Service Unavailable' if phase=='error_body' else b'200 OK'
    self.request.sendall(b'HTTP/1.1 '+status+b'\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n')
    data=body
   for byte in data:self.request.sendall(bytes([byte]));time.sleep(.04)
  except OSError:pass
server=Server(('127.0.0.1',0),Handler)
worker=threading.Thread(target=server.serve_forever,kwargs={'poll_interval':.02},daemon=True);worker.start()
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
class LocalOpener:
 def open(self,url,timeout):return opener.open('http://127.0.0.1:'+str(server.server_address[1])+'/fixture',timeout=timeout)
previous=signal.getsignal(signal.SIGALRM)
def sentinel(signum,frame):raise AssertionError('old alarm unexpectedly fired')
signal.signal(signal.SIGALRM,sentinel)
try:
 started=time.monotonic()
 with patch.object(m.urllib.request,'build_opener',return_value=LocalOpener()):result=m.ready(seconds=.25)
 elapsed=time.monotonic()-started
 assert result is False,(phase,result)
 assert .15<=elapsed<1,(phase,elapsed)
 assert 'wall-clock deadline' in m.ready.last_error,m.ready.last_error
 assert signal.getsignal(signal.SIGALRM) is sentinel
 assert signal.getitimer(signal.ITIMER_REAL)==(0.,0.)
 signal.setitimer(signal.ITIMER_REAL,5)
 try:
  with m.readiness_alarm(.1):raise AssertionError('active timer was overwritten')
 except RuntimeError as error:assert 'active process timer' in str(error)
 assert signal.getsignal(signal.SIGALRM) is sentinel
 assert signal.getitimer(signal.ITIMER_REAL)[0]>4
 signal.setitimer(signal.ITIMER_REAL,0)
 old_mask=signal.pthread_sigmask(signal.SIG_BLOCK,[signal.SIGALRM])
 try:
  try:
   with m.readiness_alarm(.1):raise AssertionError('blocked SIGALRM was accepted')
  except RuntimeError as error:assert 'SIGALRM is blocked' in str(error)
  assert signal.SIGALRM in signal.pthread_sigmask(signal.SIG_BLOCK,[])
  assert signal.getsignal(signal.SIGALRM) is sentinel
 finally:signal.pthread_sigmask(signal.SIG_SETMASK,old_mask)
 print(json.dumps({'phase':phase,'elapsed_seconds':elapsed,'result':result,'last_error':m.ready.last_error,'handler_restored':True,'prior_timer_preserved':True,'blocked_alarm_refused_without_unblocking':True}))
finally:
 signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,previous);server.shutdown();server.server_close()
'''


@unittest.skipUnless(sys.platform == 'linux' and hasattr(signal, 'setitimer'), 'actual Linux signal deadline required')
class ReadinessWallClockTests(unittest.TestCase):
    def test_slow_headers_body_and_http_error_body_are_bounded(self):
        for phase in ('headers', 'body', 'error_body'):
            with self.subTest(phase=phase):
                result = subprocess.run([sys.executable, '-I', '-c', SLOW_HTTP_CHILD, str(SOURCE), phase], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report['result']); self.assertTrue(report['handler_restored'])
                self.assertTrue(report['prior_timer_preserved'])
                self.assertTrue(report['blocked_alarm_refused_without_unblocking'])
                print('NATIVE_READINESS_DEADLINE '+result.stdout.strip(), flush=True)


if __name__ == '__main__': unittest.main()
