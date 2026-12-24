#!/usr/bin/env python3
"""Apply a downloaded release, retaining a private snapshot and health rollback.

No GitHub credential is needed on the protected server. Downloads are performed
by the operator's authenticated gh CLI or the repository's deployment workflow.
"""
import argparse
from contextlib import contextmanager
import datetime
import hashlib
import gzip
import http.client
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request
import urllib.error
import uuid
import zlib

BACKUPS = Path('/var/backups/donghuang/releases')
INSTALLED_SHARE = Path('/usr/local/share/donghuang-host')
# Each release snapshot is a copy of the whole program (~190 MiB). Nothing
# used to remove them, so a host that updates often filled its disk, and a
# full disk stops the agent from starting at all. Apply both a count and byte
# budget while retaining at least two rollback points.
BACKUPS_KEPT = 5
BACKUPS_MAX_BYTES = 512 << 20
BACKUPS_MIN_KEPT = 2
SNAPSHOT_NAME = re.compile(r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}')
RECEIPT = Path('/var/lib/donghuang-updater/last-upgrade.json')
READINESS_SECONDS = 600
READINESS_BODY_LIMIT = 64 << 10
PATHS_V018 = (
    '/usr/local/bin/donghuang-host',
    '/usr/local/bin/donghuang-host.previous',
    '/usr/local/bin/donghuang-update',
    '/usr/local/bin/donghuang-deploy-gateway',
    '/usr/local/share/donghuang-host',
    '/etc/donghuang',
    '/var/lib/donghuang-host',
    '/var/lib/donghuang-service-control',
    '/var/lib/donghuang-quarantine',
    '/var/lib/donghuang-repair-control',
    '/etc/systemd/system/donghuang-host.service',
    '/etc/systemd/system/donghuang-host.service.d',
    '/etc/systemd/system/donghuang-audit-refresh.service',
    '/etc/systemd/system/donghuang-audit-refresh.timer',
    '/etc/systemd/system/donghuang-service-control.service',
    '/etc/systemd/system/donghuang-service-control.path',
    '/etc/systemd/system/donghuang-repair-control.service',
    '/etc/audit/rules.d/99-donghuang-host.rules',
)
PATHS_V057 = PATHS_V018 + (
    '/etc/systemd/system/donghuang-update-control.service',
    '/etc/systemd/system/donghuang-update-control.timer',
)
PATHS_V060 = PATHS_V057 + ('/usr/local/bin/donghuang',)
PATHS_V063 = PATHS_V060 + ('/usr/bin/donghuang',)
UPDATE_WATCH = '/etc/systemd/system/donghuang-update-control.path'
PATHS = PATHS_V063 + (UPDATE_WATCH,)
VULNERABILITY_HISTORY = Path('/var/lib/donghuang-host/vulnerabilities/snapshot.json')
UPDATE_CONTROL_STATUS = Path('/var/lib/donghuang-update-control/status.json')
STATE_FILES = ((Path('/var/lib/donghuang-host/host-state.json'), 32 << 20),
               (Path('/var/lib/donghuang-host/autonomy-state.json'), 4 << 20),
               (Path('/var/lib/donghuang-host/inventory.json'), 16 << 20),
               (Path('/var/lib/donghuang-host/conversations.json'), 16 << 20))

# The unit drop-in is root-owned, survives installation and is included in
# existing systemd-directory snapshots. Only our exact format is editable.
PORT_FILE = Path('/etc/systemd/system/donghuang-host.service.d/20-donghuang-console.conf')
DEFAULT_PORT = 18083
START = '/usr/local/bin/donghuang-host --config /etc/donghuang/host.json --data /var/lib/donghuang-host --listen 127.0.0.1:'


def port_config(port):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError('控制台端口应为 1024 至 65535 的整数')
    return '# Managed by donghuang console\n[Service]\nExecStart=\nExecStart=' + START + str(port) + '\n'


def console_port():
    if PORT_FILE.is_symlink():
        raise ValueError('控制台配置是外部符号链接，请先人工核对')
    try:
        with PORT_FILE.open('rb') as f:
            text = f.read(1024).decode('ascii')
    except FileNotFoundError:
        return DEFAULT_PORT
    m = re.search(r':([1-9][0-9]{3,4})\n\Z', text)
    if not m or text != port_config(int(m[1])):
        raise ValueError('控制台端口配置已由外部修改，请先人工核对')
    return int(m[1])


def service_pid():
    value = subprocess.check_output(['/usr/bin/systemctl','show','-p','MainPID','--value','donghuang-host.service'],text=True,timeout=4).strip()
    if not value.isdecimal() or int(value)<2: raise ValueError('东皇钟主服务尚未运行')
    return int(value)


def connected_owner(sock, service_pid):
    # Go explicitly listens on 127.0.0.1 (tcp4). Verify the connected peer,
    # including accept() scheduling, before sending secrets or trusting health.
    peer = '0100007F:%04X' % sock.getpeername()[1]
    local = '0100007F:%04X' % sock.getsockname()[1]
    folder = Path('/proc') / str(service_pid) / 'fd'
    until = time.monotonic() + 2
    while time.monotonic() < until:
        with open('/proc/net/tcp', encoding='ascii') as table:
            inode = next((a[9] for line in table if len(a := line.split()) > 9 and a[1:4] == [peer, local, '01']), None)
        if inode and inode != '0':
            for fd in folder.iterdir():
                try:
                    if os.readlink(fd) == 'socket:[' + inode + ']': return
                except FileNotFoundError: continue
        time.sleep(.03)
    raise ValueError('连接不属于东皇钟主服务，未发送密钥或采信响应')


class ServiceHTTP(urllib.request.HTTPHandler):
    class Connection(http.client.HTTPConnection):
        def connect(self):
            if self.host!='127.0.0.1' or self.port!=console_port(): raise ValueError('只允许已配置的本机控制台')
            target=service_pid()
            super().connect()
            try: connected_owner(self.sock,target)
            except BaseException:
                self.close(); raise
    def http_open(self,req): return self.do_open(self.Connection,req)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args): return None


def console_opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), ServiceHTTP(), NoRedirect())


INSTALL_TIMEOUT = 600


def run(*args, check=True, installer=False):
    if not installer:
        return subprocess.run(args, check=check, timeout=180)
    # Installation includes several daemon reloads and service startups. On
    # slower machines these can exceed the deadline for a single systemctl.
    # Never leave a child copying files while the snapshot is being restored.
    with subprocess.Popen(args, start_new_session=True) as proc:
        try:
            code = proc.wait(timeout=INSTALL_TIMEOUT)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise
    result = subprocess.CompletedProcess(args, code)
    if check:
        result.check_returncode()
    return result


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def unpack(archive, target):
    """Reject traversal, links, duplicates, devices and decompression bombs."""
    with tarfile.open(archive, 'r:gz') as tar:
        members = tar.getmembers()
        if not members or len(members) > 100:
            raise ValueError('Invalid archive member count')
        seen, total, roots = set(), 0, set()
        for m in members:
            p = PurePosixPath(m.name)
            if (not m.isfile() or p.is_absolute() or len(p.parts) != 2
                    or any(v in ('', '.', '..') for v in p.parts)
                    or '\\' in m.name or '\x00' in m.name or m.name in seen
                    or not re.fullmatch(r'donghuang-host-linux-(amd64|arm64)', p.parts[0])):
                raise ValueError('Unsafe release archive member')
            roots.add(p.parts[0])
            seen.add(m.name)
            total += m.size
            if total > 256 << 20 or m.size < 0:
                raise ValueError('Release archive exceeded 256 MiB')
        if len(roots) != 1:
            raise ValueError('Mixed release architectures')
        for m in members:
            destination = target / m.name
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tar.extractfile(m) as src, destination.open('xb') as out:
                shutil.copyfileobj(src, out)
            destination.chmod(0o755 if m.name.endswith(('/install.sh', '/donghuang-host')) else 0o644)
    package = target / roots.pop()
    expected = {}
    for line in (package / 'SHA256SUMS').read_text().splitlines():
        value, name = line.split(maxsplit=1)
        name = name.lstrip('*')
        if not re.fullmatch(r'[0-9a-f]{64}', value) or '/' in name or '\\' in name or name in expected:
            raise ValueError('Invalid package checksum entry')
        expected[name] = value
    for p in package.iterdir():
        if p.name != 'SHA256SUMS' and expected.get(p.name) != digest(p):
            raise ValueError('Package checksum failed: ' + p.name)
    for name, value in expected.items():
        if not (package / name).is_file() or digest(package / name) != value:
            raise ValueError('Missing or invalid package file: ' + name)
    if not {'donghuang-host', 'install.sh', 'VERSION', 'ARCH'} <= expected.keys():
        raise ValueError('Release metadata missing')
    return package


@contextmanager
def readiness_alarm(seconds):
    # The Linux CLI calls readiness only on its main thread. Socket timeouts
    # alone cannot bound slow-drip headers/bodies, including HTTP error bodies.
    if not hasattr(signal, 'setitimer') or threading.current_thread() is not threading.main_thread():
        raise RuntimeError('Readiness requires a Linux main-thread deadline timer')
    if signal.SIGALRM in signal.pthread_sigmask(signal.SIG_BLOCK, []):
        raise RuntimeError('Readiness cannot run while SIGALRM is blocked')
    if any(signal.getitimer(signal.ITIMER_REAL)):
        raise RuntimeError('Readiness cannot replace an active process timer')
    armed = False

    def expired(signum, frame):
        if armed:
            raise TimeoutError('Readiness HTTP attempt exceeded its wall-clock deadline')

    previous = signal.signal(signal.SIGALRM, expired)
    try:
        armed = True
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
    finally:
        armed = False
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def readiness_json(response):
    body = response.read(READINESS_BODY_LIMIT + 1)
    if len(body) > READINESS_BODY_LIMIT:
        raise ValueError('Readiness response exceeds 64 KiB')
    value = json.loads(body)
    if not isinstance(value, dict):
        raise ValueError('Readiness response is not a JSON object')
    return value


def ready(seconds=READINESS_SECONDS, expected_version=None):
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or not 0 < seconds <= READINESS_SECONDS:
        raise ValueError('Readiness budget must be positive and at most 600 seconds')
    ready.last_error = 'No readiness response received'
    deadline = time.monotonic() + seconds
    opener = console_opener()
    base = 'http://127.0.0.1:%d/api/' % console_port()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        healthy = False
        try:
            with readiness_alarm(min(10, remaining)):
                try:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    with opener.open(base + 'ready', timeout=min(4, remaining)) as response:
                        result = readiness_json(response)
                    ready.last_error = json.dumps(result, ensure_ascii=False)[:350]
                    checks = result.get('checks')
                    checks_ok = 'checks' not in result or isinstance(checks, dict) and bool(checks) and all(value is True for value in checks.values())
                    remaining = deadline - time.monotonic()
                    if remaining > 0 and result.get('ready') is True and checks_ok:
                        if not expected_version:
                            healthy = True
                        else:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                break
                            with opener.open(base + 'health', timeout=min(4, remaining)) as health:
                                version = readiness_json(health).get('version')
                            healthy = version == expected_version
                            if not healthy:
                                ready.last_error = 'Running version does not match ' + expected_version
                except urllib.error.HTTPError as error:
                    with error:
                        ready.last_error = ('HTTP ' + str(error.code) + ': ' + error.read(512).decode('utf-8', 'replace'))[:350]
        except (OSError, ValueError, RecursionError, http.client.HTTPException, subprocess.SubprocessError) as error:
            healthy = False
            ready.last_error = (type(error).__name__ + ': ' + str(error))[:350]
        if healthy:
            if time.monotonic() < deadline:
                return True
            ready.last_error = 'Healthy response arrived after readiness deadline'
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(2, remaining))
    ready.last_error = ('Readiness deadline exceeded after ' + str(seconds) + 's; last response: ' + ready.last_error)[:500]
    return False


class PackageWorkerBusy(RuntimeError):
    """A valid active native worker or an outstanding final reconciliation."""

def package_workers_idle(jobs=None):
    """A package worker can outlive the parent repair helper; never replace it.

    The parent/reconciler, not the child worker, certifies unit_finished. Keep
    unknown business outcomes distinct from a process that is still running.
    """
    jobs = Path(jobs) if jobs is not None else Path('/var/lib/donghuang-repair-control/jobs')
    for path in jobs.glob('*/package-worker.json'):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
            raise RuntimeError('Invalid package worker receipt; inspect it before upgrading')
        try:
            worker = json.loads(path.read_text())
        except (OSError, ValueError) as error:
            raise RuntimeError('Cannot read package worker receipt; inspect it before upgrading') from error
        job_id = path.parent.name
        unit = 'donghuang-package-' + job_id + '.service'
        if (not re.fullmatch('[a-f0-9]{32}', job_id) or not isinstance(worker, dict)
                or worker.get('unit') != unit):
            raise RuntimeError('Package worker identity is invalid; cannot upgrade')
        if worker.get('state') in ('succeeded', 'failed') and worker.get('unit_finished') is True:
            continue
        try:
            observed = subprocess.run(
                ['/usr/bin/systemctl', 'show', unit, '--no-pager', '--property=LoadState,ActiveState'],
                capture_output=True, text=True, timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise RuntimeError('Package worker state cannot be confirmed; cannot upgrade') from error
        fields = dict(line.split('=', 1) for line in observed.stdout.splitlines() if '=' in line)
        if observed.returncode or not fields.get('LoadState') or not fields.get('ActiveState'):
            raise RuntimeError('Package worker state cannot be confirmed; cannot upgrade')
        if fields['ActiveState'] not in ('inactive', 'failed'):
            raise PackageWorkerBusy('A package worker is still running; wait before upgrading the agent')
        # Do not convert an incomplete repair into success in the updater. The
        # existing helper must persist its final/unknown-outcome reconciliation.
        raise PackageWorkerBusy('Package worker exited but its receipt is not reconciled; inspect the repair record before upgrading')


def uninstall_idle_check(jobs=None):
    """Read-only removal admission; the calling shell holds lifecycle locks."""
    import stat

    def read_receipt(path, maximum):
        try:
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
                raise ValueError('not a bounded regular file')
            descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
            with os.fdopen(descriptor, 'rb') as source:
                opened = os.fstat(source.fileno())
                if (not stat.S_ISREG(opened.st_mode) or opened.st_size > maximum
                        or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)):
                    raise ValueError('receipt identity changed')
                raw = source.read(maximum + 1)
            if len(raw) > maximum:
                raise ValueError('receipt exceeds budget')
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError('receipt is not an object')
            return value
        except (OSError, ValueError) as error:
            raise RuntimeError('Invalid or unreadable durable repair record; refusing removal') from error

    def show_fields(output):
        values = {}
        for line in output.splitlines():
            if not line:
                continue
            if '=' not in line:
                raise RuntimeError('Unrecognized controller state; refusing removal')
            name, value = line.split('=', 1)
            if name in values:
                raise RuntimeError('Ambiguous controller state; refusing removal')
            values[name] = value
        return values

    jobs = Path(jobs) if jobs is not None else Path('/var/lib/donghuang-repair-control/jobs')
    if UPDATE_CONTROL_STATUS.exists() and read_receipt(UPDATE_CONTROL_STATUS,32768).get('state') in ('waiting','installing'):
        raise RuntimeError('An upgrade is queued or installing; cancel the waiting job or allow installation to finish before removal')
    if jobs.is_symlink() or (jobs.exists() and not jobs.is_dir()):
        raise RuntimeError('Repair job directory is invalid; refusing removal')
    receipts = {}
    if jobs.exists():
        for directory in jobs.iterdir():
            if (directory.is_symlink() or not directory.is_dir()
                    or not re.fullmatch('[a-f0-9]{32}', directory.name)):
                raise RuntimeError('Invalid repair job directory; refusing removal')
            receipt = read_receipt(directory / 'receipt.json', 1 << 20)
            if receipt.get('state') not in ('succeeded', 'failed', 'previewed', 'observed'):
                raise RuntimeError('A repair is active or unreconciled; keep the repair helper running before removal')
            worker_path = directory / 'package-worker.json'
            if worker_path.exists() or worker_path.is_symlink():
                worker = read_receipt(worker_path, 65536)
                if (worker.get('unit') != 'donghuang-package-' + directory.name + '.service'
                        or worker.get('state') not in ('succeeded', 'failed')
                        or worker.get('unit_finished') is not True
                        or receipt.get('state') not in ('succeeded', 'failed')):
                    raise RuntimeError('Package worker lacks reconciled terminal records; refusing removal')
            receipts[directory.name] = {key: receipt.get(key) for key in ('state', 'effect', 'result_known')}
    package_workers_idle(jobs)
    control = subprocess.run(
        ['/usr/bin/systemctl', 'show', 'donghuang-update-control.service', '--no-pager', '--property=LoadState,ActiveState'],
        capture_output=True, text=True, timeout=10,
    )
    fields = show_fields(control.stdout)
    if (control.returncode or fields.get('LoadState') not in ('loaded', 'not-found', 'masked')
            or fields.get('ActiveState') not in ('inactive', 'failed')):
        raise RuntimeError('Update controller is active or cannot be confirmed idle; refusing removal')
    units = subprocess.run(
        ['/usr/bin/systemctl', 'list-units', '--all', '--no-legend', '--plain', '--no-pager', 'donghuang-package-*.service'],
        capture_output=True, text=True, timeout=10,
    )
    if units.returncode:
        raise RuntimeError('Cannot inspect package units; refusing removal')
    for line in units.stdout.splitlines():
        if not line.strip():
            continue
        values = line.split()
        if len(values) < 4 or not re.fullmatch(r'donghuang-package-[a-f0-9]{32}[.]service', values[0]):
            raise RuntimeError('Unrecognized package unit; refusing removal')
        if values[2] not in ('inactive', 'failed'):
            raise RuntimeError('A package unit is still active or stopping; refusing removal')
        job_id = values[0][len('donghuang-package-'):-len('.service')]
        if not (jobs / job_id / 'package-worker.json').is_file():
            raise RuntimeError('Package unit has no reconciled durable record; refusing removal')
    unknown = [identifier for identifier, receipt in receipts.items()
               if receipt.get('effect') == 'unknown' or receipt.get('result_known') is False
               or (receipt.get('state') == 'failed' and receipt.get('result_known') is not True)]
    return {'idle': True, 'retained_unknown_jobs': sorted(unknown), 'evidence_directory': str(jobs)}


def quiesce(*, recovery=False):
    # Stop request producers before the helper and snapshot only stable state.
    package_workers_idle()
    repair_lock=None
    if Path('/var/lib/donghuang-repair-control').is_dir():
        import fcntl
        repair_lock=open('/var/lib/donghuang-repair-control/execution.lock','a')
        try:
            # Startup reconciliation briefly owns the same lock as a repair.
            # Only rollback of a failed install waits; never force it open.
            deadline = time.monotonic() + (15 if recovery else 0)
            while True:
                try:
                    fcntl.flock(repair_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError('The repair lock is busy; cannot interrupt a possible repair job') from None
                    time.sleep(0.25)
        except BaseException:
            repair_lock.close()
            raise
    try:
        package_workers_idle()
        for receipt in Path('/var/lib/donghuang-repair-control/jobs').glob('*/receipt.json'):
            if json.loads(receipt.read_text()).get('state') in ('running','backed_up'):
                raise RuntimeError('A repair job is active; finish or recover it before upgrading the agent')
        if Path('/etc/systemd/system/donghuang-repair-control.service').exists():
            run('systemctl','stop','donghuang-repair-control.service')
    finally:
        if repair_lock:repair_lock.close()
    run('systemctl', 'stop', 'donghuang-host.service')
    run('systemctl', 'stop', 'donghuang-service-control.path', 'donghuang-audit-refresh.timer')
    run('systemctl', 'stop', 'donghuang-service-control.service', 'donghuang-audit-refresh.service')


def snapshot(directory):
    directory.mkdir(mode=0o700, parents=True)
    manifest = []
    for i, name in enumerate(PATHS):
        p = Path(name)
        if p.is_symlink():
            raise ValueError('Refusing managed path symlink: ' + name)
        manifest.append({'path': name, 'exists': p.exists(), 'slot': str(i)})
        if p.exists():
            run('cp', '-a', '--', str(p), str(directory / str(i)))
    (directory / 'manifest.json').write_text(json.dumps(manifest, indent=2))
    prune_snapshots()


def prune_snapshots(keep=BACKUPS_KEPT):
    """Remove old release snapshots, newest first, keeping `keep` of them.

    Only directories whose name is one this updater wrote are touched, and the
    newest are always kept so the last good release stays rollable-back.
    """
    try:
        entries = [p for p in BACKUPS.iterdir() if p.is_dir() and not p.is_symlink() and SNAPSHOT_NAME.fullmatch(p.name)]
    except FileNotFoundError:
        return
    entries = sorted(entries, key=lambda p: p.name)
    def bytes_used(directory):
        total = 0
        for root, dirs, files in os.walk(directory, followlinks=False):
            for filename in files:
                try:
                    info = (Path(root) / filename).lstat()
                    if stat.S_ISREG(info.st_mode): total += info.st_size
                except OSError:
                    return BACKUPS_MAX_BYTES + 1
        return total
    sizes = {p: bytes_used(p) for p in entries}
    total = sum(sizes.values())
    # Always keep the newest two rollback points even if they alone exceed
    # budget. Never clean repair/quarantine backups or arbitrary directories.
    while len(entries) > BACKUPS_MIN_KEPT and (len(entries) > keep or total > BACKUPS_MAX_BYTES):
        old = entries.pop(0)
        shutil.rmtree(old)
        total -= sizes[old]


def reader_limit(marker, fallback):
    try:
        info = marker.lstat()
    except FileNotFoundError:
        return fallback
    if not stat.S_ISREG(info.st_mode) or info.st_size > 16:
        raise ValueError('目标版本的历史读取能力声明无效')
    value = marker.read_text(encoding='ascii').strip()
    if not re.fullmatch(r'[1-9][0-9]{0,9}', value):
        raise ValueError('目标版本的历史读取能力声明无效')
    return int(value)


def snapshot_gzip_reader(marker):
    capability = marker.with_name('snapshot-codec-gzip')
    try:
        info = capability.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_size != 2 or capability.read_bytes() != b'1\n':
        raise ValueError('目标版本的漏洞快照编码声明无效')
    return True


def expand_history(stream, byte_limit, target=None):
    """One bounded gzip member. Check CRC, ISIZE and trailing data before a switch."""
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    digest = hashlib.sha256()
    size = 0
    while True:
        raw = decoder.unconsumed_tail or stream.read(64 << 10)
        if not raw:
            break
        if decoder.eof:
            raise ValueError('漏洞快照压缩流之后有额外数据')
        block = decoder.decompress(raw, min(128 << 10, byte_limit - size + 1))
        size += len(block)
        if size > byte_limit:
            raise ValueError(f'展开后的漏洞历史超过目标版本的 {byte_limit // (1 << 20)} MiB 上限，未切换程序')
        if target is not None:
            target.write(block)
        digest.update(block)
    if not decoder.eof or decoder.unused_data or size < 2:
        raise ValueError('漏洞快照压缩流不完整或含额外数据')
    return size, digest.hexdigest()


def check_snapshot_file(path, byte_limit, item_limit, reader_bin='/usr/local/bin/donghuang-host', *, accepts_gzip=False, convert=False):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    # The history reader inherits the kernel file offset, not Python's
    # buffered cursor. In particular a two-byte sniff must not hide a page
    # of a valid plain JSON file from the child process.
    with os.fdopen(fd, 'rb', buffering=0) as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('当前漏洞历史不是普通文件，未切换程序')
        encoded = os.pread(fd, 2, 0) == b'\x1f\x8b'
        if not encoded and info.st_size > byte_limit:
            raise ValueError(f'目标版本只能读取 {byte_limit//(1<<20)} MiB；当前漏洞历史有 {info.st_size} 字节')
        if encoded and info.st_size > (192 << 20):
            raise ValueError('压缩漏洞快照文件超限')
        if encoded:
            # Even when applying an old archive the installed reader understands
            # gzip. Do not pass compressed bytes to the old candidate. Validate
            # expanded size/CRC here, then stream a normal v1 file after stop.
            size, digest = expand_history(stream, min(byte_limit,192 << 20))
            if not accepts_gzip and shutil.disk_usage(path.parent).free < size + (16 << 20):
                raise ValueError('恢复旧版 JSON 所需的临时磁盘空间不足')
            stream.seek(0)
            if not accepts_gzip and convert:
                return restore_plain_history(path, stream, info, size, digest, item_limit, reader_bin)
            if not accepts_gzip:
                reader_bin = '/usr/local/bin/donghuang-host'
        # Use the verified candidate for upgrades and the installed reader for
        # rollback. Never execute a backup binary or a path supplied by the JSON.
        result = subprocess.run([str(reader_bin), 'storage', 'check-history',
                                 str(info.st_size), str(item_limit)], stdin=stream,
                                capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise ValueError('目标版本无法读取保留的漏洞证据：' + result.stderr.strip()[:384])
        after = path.lstat()
        if not os.path.samestat(info, after) or (info.st_size, info.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError('预检期间漏洞历史发生变化，请重新检查')


def restore_plain_history(path, source, info, size, digest, item_limit, reader_bin):
    if info.st_nlink != 1 or info.st_mode & 0o7022:
        raise ValueError('漏洞历史权限或链接数异常，未替换')
    fd, name = tempfile.mkstemp(prefix='.history-plain-', dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, 'w+b') as dest:
            if expand_history(source, size, dest) != (size, digest):
                raise ValueError('漏洞历史展开摘要不一致')
            dest.flush()
            os.fsync(dest.fileno())
            dest.seek(0)
            verified = hashlib.sha256()
            while block := dest.read(128 << 10):
                verified.update(block)
            if verified.hexdigest() != digest:
                raise ValueError('已暂存漏洞证据回读摘要不一致')
            dest.seek(0)
            checked = subprocess.run([str(reader_bin), 'storage', 'check-history', str(size), str(item_limit)],
                                     stdin=dest, capture_output=True, timeout=120)
            if checked.returncode:
                raise ValueError('旧版无法读取展开的漏洞历史，保留当前证据')
            after = path.lstat()
            if not os.path.samestat(after, info) or (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (info.st_size, info.st_mtime_ns, info.st_ctime_ns):
                raise ValueError('停服核对期间漏洞历史发生变化，未替换')
            if not os.path.samestat(tmp.lstat(), os.fstat(dest.fileno())):
                raise ValueError('漏洞历史暂存文件发生变化')
            os.fchown(dest.fileno(), info.st_uid, info.st_gid)
            os.fchmod(dest.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(dest.fileno())
            os.replace(tmp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return {'path':str(path), 'logical_bytes':size, 'sha256':digest, 'codec':'vulnerability-v1-json'}
    finally:
        tmp.unlink(missing_ok=True)


def check_history_reader(marker, reader_bin='/usr/local/bin/donghuang-host', *, convert=False):
    byte_limit = reader_limit(marker, 48 << 20)
    item_limit = reader_limit(marker.with_name('snapshot-item-limit'), 40000)
    supported = snapshot_gzip_reader(marker)
    converted = []
    def verify(path):
        result = check_snapshot_file(path, byte_limit, item_limit, reader_bin, accepts_gzip=supported, convert=convert)
        if result:
            converted.append(result)
    history = VULNERABILITY_HISTORY
    try:
        history.lstat()
    except FileNotFoundError:
        pass
    else:
        verify(history)
    generations = history.parent / 'generations'
    try:
        info = generations.lstat()
    except FileNotFoundError:
        return converted
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError('漏洞历史代次目录无效')
    for path in generations.iterdir():
        if path.suffix == '.json':
            verify(path)
    return converted


def check_retained_history(directory, manifest, *, convert=False):
    share=next(m for m in manifest if m['path']=='/usr/local/share/donghuang-host')
    return check_history_reader(directory/share['slot']/'snapshot-read-limit', convert=convert)


def release_order(text):
    """Orders release names; None for a name that is not one."""
    match = re.fullmatch(r'v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(-.{1,64})?', text.strip())
    return (*map(int, match.group(1, 2, 3)), match[4] is None) if match else None


def older_release(package):
    try:
        have = release_order((INSTALLED_SHARE / 'VERSION').read_text())
    except OSError:
        return False
    want = release_order((package / 'VERSION').read_text())
    return have is not None and want is not None and want < have


def downgrade_state(directory, manifest, older=False):
    """Called only after quiesce, while the dual-reader binary is installed.

    Stage and validate ALL selected files before publishing any conversion. A partial
    rename failure is safe for the current dual-reader, and prevents installing
    the old binary. The original bytes, JSON fields and ownership are retained.
    """
    share = next(m for m in manifest if m['path'] == '/usr/local/share/donghuang-host')
    marker = directory / share['slot'] / 'state-codec-gzip'
    codec = 0
    if marker.exists() or marker.is_symlink():
        info = marker.lstat()
        content = marker.read_bytes() if stat.S_ISREG(info.st_mode) and info.st_size == 2 else b''
        if content not in (b'1\n', b'2\n', b'3\n', b'4\n'):
            raise ValueError('Invalid target state codec capability')
        codec = int(content[:1])
    delta_marker = marker.with_name('state-delta-port-sweeps')
    delta_v2 = False
    if delta_marker.exists() or delta_marker.is_symlink():
        info = delta_marker.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size != 2 or delta_marker.read_bytes() != b'1\n':
            raise ValueError('Invalid target port-sweep delta capability')
        delta_v2 = True
    sensor_marker = marker.with_name('state-delta-sensor-gzip')
    delta_v3 = False
    if sensor_marker.exists() or sensor_marker.is_symlink():
        info = sensor_marker.lstat()
        if not delta_v2 or not stat.S_ISREG(info.st_mode) or info.st_size != 2 or sensor_marker.read_bytes() != b'1\n':
            raise ValueError('Invalid target compressed sensor delta capability')
        delta_v3 = True
    # A reader of normal snapshots (including gzip) and port deltas may still
    # reject v3. Native validation/compaction must run before replacing it.
    batch_marker = marker.with_name('state-delta-event-batches')
    delta_v4 = False
    if batch_marker.exists() or batch_marker.is_symlink():
        info = batch_marker.lstat()
        if not delta_v3 or not stat.S_ISREG(info.st_mode) or info.st_size != 2 or batch_marker.read_bytes()!=b'1\n':
            raise ValueError('Invalid target observation batch delta capability')
        delta_v4 = True
    # A capability marker names a frame format. Each frame is also bound to a hash
    # of the whole state, so an older program that knows the format still refuses
    # frames from one that records more. Going back always merges them.
    merge_host_delta = older or codec < 2 or not delta_v4
    if codec == 4 and not merge_host_delta:
        return []
    staged, converted = [], []
    host = STATE_FILES[0][0]
    autonomy = STATE_FILES[1][0]
    auto_delta = autonomy.with_name(autonomy.stem + '.delta.ndjson')
    has_auto_delta = auto_delta.exists() or auto_delta.is_symlink()
    if has_auto_delta:
        info = auto_delta.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 2 << 20:
            raise ValueError('Invalid or oversized autonomy delta')
    watch_cursor = autonomy.with_name('autonomy-watch-cursor.json')
    has_watch_cursor = watch_cursor.exists() or watch_cursor.is_symlink()
    if has_watch_cursor:
        info = watch_cursor.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
            raise ValueError('Invalid or oversized autonomy watch cursor')
    delta = host.with_name(host.stem + '.delta.ndjson')
    has_delta = delta.exists() or delta.is_symlink()
    if has_delta:
        info = delta.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1 << 20:
            raise ValueError('Invalid or oversized host-state delta')
    try:
        for path, limit in STATE_FILES:
            needs_delta_merge = path == host and has_delta and merge_host_delta
            needs_cursor_merge = path == autonomy and codec < 4 and (has_auto_delta or has_watch_cursor and codec < 3)
            is_chat = path.name == 'conversations.json'
            if codec == 4 and not needs_delta_merge:
                continue
            if codec in (2, 3) and not needs_delta_merge and not needs_cursor_merge and not is_chat:
                continue
            if codec == 1 and path.name not in ('inventory.json', 'conversations.json') and not needs_delta_merge and not needs_cursor_merge:
                continue
            try:
                info = path.lstat()
            except FileNotFoundError:
                if needs_delta_merge or needs_cursor_merge:
                    raise ValueError('Sidecar exists without state snapshot')
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit + (64 << 10):
                raise ValueError('Invalid or oversized state file: ' + str(path))
            if needs_delta_merge or needs_cursor_merge:
                # The installed trusted reader owns the delta protocol; Python
                # never approximates Go hashing, typed patches, or replay rules.
                command = 'export-host-state' if needs_delta_merge else 'export-autonomy-state'
                result = subprocess.run(['/usr/local/bin/donghuang-host', 'storage', command, '--input', str(path)],
                                        capture_output=True, timeout=120)
                if result.returncode:
                    raise ValueError('State sidecar export failed: ' + result.stderr.decode('utf-8', 'replace')[-400:])
                payload = result.stdout
            else:
                with path.open('rb') as source:
                    magic = source.read(2)
                    source.seek(0)
                    if magic != b'\x1f\x8b':
                        continue
                    with gzip.GzipFile(fileobj=source, mode='rb') as decoded:
                        payload = decoded.read(limit + 1)  # EOF validates CRC/trailer
            if len(payload) > limit:
                raise ValueError('Decoded state exceeds logical limit: ' + str(path))
            value = json.loads(payload.decode('utf-8'), parse_constant=lambda v: (_ for _ in ()).throw(ValueError('Invalid JSON constant')))
            if not isinstance(value, list if is_chat else dict):
                raise ValueError('State JSON has invalid top-level type: ' + str(path))
            fd, temporary = tempfile.mkstemp(prefix='.state-downgrade-', dir=path.parent)
            temp = Path(temporary)
            staged.append((temp, path))
            with os.fdopen(fd, 'wb') as out:
                os.fchmod(out.fileno(), stat.S_IMODE(info.st_mode))
                os.fchown(out.fileno(), info.st_uid, info.st_gid)
                out.write(payload)
                out.flush()
                os.fsync(out.fileno())
            converted.append({'path': str(path), 'logical_bytes': len(payload),
                              'sha256': hashlib.sha256(payload).hexdigest()})
        if has_delta and merge_host_delta:
            # All three staged payloads are valid first. The native compactor
            # uses a synced replacement witness so even a failure after its
            # snapshot rename can restart the current service without loss.
            result = subprocess.run(['/usr/local/bin/donghuang-host', 'storage', 'compact-host-state', '--input', str(host)],
                                    capture_output=True, timeout=120)
            if result.returncode:
                raise ValueError('Host delta compaction failed: ' + result.stderr.decode('utf-8', 'replace')[-400:])
            expected = next(row['sha256'] for row in converted if row['path'] == str(host))
            if hashlib.sha256(host.read_bytes()).hexdigest() != expected or delta.exists() or delta.is_symlink():
                raise ValueError('Host delta compaction result differs from staged export')
        if has_auto_delta and codec < 4:
            result = subprocess.run(['/usr/local/bin/donghuang-host', 'storage', 'compact-autonomy-state', '--input', str(autonomy)],
                                    capture_output=True, timeout=120)
            if result.returncode:
                raise ValueError('Autonomy delta compaction failed: ' + result.stderr.decode('utf-8', 'replace')[-400:])
            expected = next(row['sha256'] for row in converted if row['path'] == str(autonomy))
            if hashlib.sha256(autonomy.read_bytes()).hexdigest() != expected or auto_delta.exists() or auto_delta.is_symlink():
                raise ValueError('Autonomy delta compaction differs from staged export')
        for temp, path in staged:
            os.replace(temp, path)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        if has_watch_cursor and (codec < 3 or has_auto_delta and codec < 4):
            watch_cursor.unlink(missing_ok=True)
            fd = os.open(watch_cursor.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        return converted
    finally:
        for temp, _ in staged:
            temp.unlink(missing_ok=True)


def restore(directory, keep_state=False, before_replace=None):
    restore.state_conversion = []
    manifest = json.loads((directory / 'manifest.json').read_text())
    legacy=[p for p in PATHS_V018 if p not in ('/var/lib/donghuang-repair-control','/etc/systemd/system/donghuang-repair-control.service')]
    if [m['path'] for m in manifest] not in (list(PATHS),list(PATHS_V063),list(PATHS_V060),list(PATHS_V057),list(PATHS_V018),legacy) or [m['slot'] for m in manifest] != [str(i) for i in range(len(manifest))]:
        raise ValueError('Invalid rollback manifest')
    watch=Path(UPDATE_WATCH)
    if watch.exists() or watch.is_symlink():
        own=Path('/usr/local/share/donghuang-host')/watch.name
        if watch.is_symlink() or not watch.is_file() or not own.is_file() or watch.stat().st_size!=own.stat().st_size or watch.read_bytes()!=own.read_bytes():
            raise ValueError('更新监视器同名文件与已安装文件不同；未停止服务或覆盖文件，请先核对该文件')
    if keep_state:
        check_retained_history(directory,manifest)
        running=[u for u in ('donghuang-service-control.path','donghuang-audit-refresh.timer','donghuang-repair-control.service','donghuang-host.service')
                 if subprocess.run(['systemctl','is-active','--quiet',u],timeout=10).returncode==0]
    quiesce(recovery=not keep_state)
    if keep_state:
        try:
            history_conversion = check_retained_history(directory,manifest,convert=True)
            restore.state_conversion = downgrade_state(directory, manifest, older=True) + history_conversion
            if before_replace is not None:
                before_replace(restore.state_conversion)
        except Exception as error:
            if running:
                try:
                    run('systemctl','start',*running)
                    if 'donghuang-host.service' in running and not ready():raise RuntimeError('当前服务未就绪')
                except Exception as recovery:raise RuntimeError('已拒绝回滚并保留现有程序和证据，但当前服务未确认恢复；请检查 systemctl status donghuang-host') from recovery
            raise
    suffix = '.failed-' + uuid.uuid4().hex[:10]
    old_paths = {m['path'] for m in manifest}
    if not any(m['path']==UPDATE_WATCH and m['exists'] for m in manifest) and Path(UPDATE_WATCH).exists():
        run('systemctl','disable','--now','donghuang-update-control.path')
        if UPDATE_WATCH not in old_paths:
            watch=Path(UPDATE_WATCH);watch.rename(watch.with_name('.'+watch.name+suffix))
    # Never stop this running worker; disabling its timer is safe on rollback
    # to a pre-console release. Its evidence lives outside the restored state.
    if not any(m['path'] == '/etc/systemd/system/donghuang-update-control.timer' and m['exists'] for m in manifest):
        run('systemctl','disable','--now','donghuang-update-control.timer',check=False)
        for name in PATHS_V057[len(PATHS_V018):]:
            extra = Path(name)
            if name not in old_paths and extra.exists(): extra.rename(extra.with_name('.'+extra.name+suffix))
    cli = Path('/usr/local/bin/donghuang')
    if str(cli) not in old_paths and cli.is_file() and not cli.is_symlink() and b'# Donghuang local administrator menu' in cli.read_bytes()[:128]:
        cli.rename(cli.with_name('.'+cli.name+suffix))
    shim = Path('/usr/bin/donghuang')
    if str(shim) not in old_paths and not shim.is_symlink() and shim.is_file() and (info:=shim.stat()).st_size<160 and info.st_uid==0 and info.st_nlink==1 and info.st_mode&0o7777==0o755 and shim.read_bytes()==b'#!/bin/sh\n# Donghuang system command\nexec /usr/local/bin/donghuang "$@"\n':
        shim.rename(shim.with_name('.'+shim.name+suffix))
    if [m['path'] for m in manifest]==legacy:
        extra=Path('/etc/systemd/system/donghuang-repair-control.service')
        if extra.exists():
            run('systemctl','disable',extra.name,check=False)
            extra.rename(extra.with_name('.'+extra.name+suffix))
    for m in manifest:
        # Execution receipts/claims are monotonic evidence. Rolling them back
        # could replay an already executed autonomous action from old agent state.
        if m['path'] == '/var/lib/donghuang-repair-control' and Path(m['path']).exists():
            continue
        if keep_state and (m['path'].startswith('/var/lib/') or m['path'] == '/etc/donghuang'):
            continue
        p = Path(m['path'])
        if p.is_symlink():
            raise ValueError('Managed rollback path became a symlink')
        # Keep the failed candidate alongside its original path for diagnosis;
        # rename stays on the same filesystem, including separately mounted /var.
        if p.exists():
            p.rename(p.with_name('.' + p.name + suffix))
        if m['exists']:
            run('cp', '-a', '--', str(directory / m['slot']), str(p))
    run('systemctl', 'daemon-reload')
    if Path(UPDATE_WATCH).is_file():run('systemctl','start','donghuang-update-control.path')
    run('systemctl', 'start', 'donghuang-service-control.path', 'donghuang-audit-refresh.timer')
    run('systemctl', 'start', 'donghuang-audit-refresh.service', check=False)
    if Path('/etc/systemd/system/donghuang-repair-control.service').exists():run('systemctl','start','donghuang-repair-control.service')
    run('systemctl', 'restart', 'donghuang-host.service')
    if not ready():
        raise RuntimeError('Rollback restored files but readiness failed: ' + str(getattr(ready, 'last_error', 'inspect service journal')))


def save_receipt(data):
    RECEIPT.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=RECEIPT.parent,prefix='.receipt-')
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as out:
            json.dump(data,out,indent=2)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary,RECEIPT)
        parent=os.open(RECEIPT.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(parent)
        finally: os.close(parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def manual_rollback(directory, receipt):
    # Earlier refusals keep the installed version's rollback point usable.
    # Once replacement starts, a crash or failed health check must never leave
    # an old successful install as the only durable result.
    def replacing(conversion):
        pending=dict(receipt,state='rolling_back',state_conversion=conversion)
        pending.pop('rollback_error',None)
        save_receipt(pending)
        receipt.update(pending)
        receipt.pop('rollback_error',None)
    try:
        restore(directory,keep_state=True,before_replace=replacing)
    except Exception as failure:
        if receipt['state']=='rolling_back':
            receipt['state']='rollback_failed'
        receipt['rollback_error']=str(failure)[:500]
        save_receipt(receipt)
        raise
    receipt['state']='rolled_back'
    save_receipt(receipt)


def install_candidate(package, directory, receipt):
    check_history_reader(package/'snapshot-read-limit', reader_bin=package/'donghuang-host')
    quiesce()
    try:
        history_conversion = check_history_reader(package/'snapshot-read-limit', reader_bin=package/'donghuang-host', convert=True)
        snapshot(directory)
    except Exception:
        units = ['donghuang-service-control.path', 'donghuang-audit-refresh.timer', 'donghuang-host.service']
        if Path('/etc/systemd/system/donghuang-repair-control.service').exists():
            units.append('donghuang-repair-control.service')
        run('systemctl', 'start', *units, check=False)
        raise
    try:
        save_receipt(receipt)
        # History-reader capable packages advertise this marker. Very old
        # archives already fail the reader precheck and use explicit rollback.
        marker = package / 'state-codec-gzip'
        if marker.exists() or marker.is_symlink():
            receipt['state_conversion'] = downgrade_state(package, [{'path': '/usr/local/share/donghuang-host', 'slot': '.'}], older=older_release(package)) + history_conversion
        # Audit input was configured at first installation; upgrades do not
        # restart shared journald or expand that operator policy.
        started = time.monotonic()
        try:
            run('bash', str(package / 'install.sh'), installer=True)
        finally:
            receipt['installer_seconds'] = round(max(0, time.monotonic() - started), 3)
        # Older installers copy files but do not remove unknown capability
        # markers. Never let a later rollback snapshot advertise a stale reader.
        for capability in ('state-delta-port-sweeps', 'state-delta-sensor-gzip','state-delta-event-batches','snapshot-codec-gzip'):
            if not (package / capability).exists():
                (INSTALLED_SHARE / capability).unlink(missing_ok=True)
        readiness_started = time.monotonic()
        try:
            candidate_ready = ready(expected_version=receipt.get('version'))
        finally:
            receipt['readiness_wait_seconds'] = round(max(0, time.monotonic() - readiness_started), 3)
        if not candidate_ready:
            raise RuntimeError('Candidate readiness failed: ' + str(getattr(ready, 'last_error', 'inspect service journal')))
    except Exception as failure:
        receipt['error'] = str(failure)[:500]
        try:
            restore(directory)
        except Exception as recovery:
            receipt['state'] = 'rollback_failed'
            receipt['rollback_error'] = str(recovery)[:500]
            save_receipt(receipt)
            raise RuntimeError('Upgrade failed and rollback readiness could not be confirmed; inspect ' + str(RECEIPT)) from recovery
        receipt['state'] = 'automatically_rolled_back'
        save_receipt(receipt)
        raise
    receipt['state'] = 'installed'
    save_receipt(receipt)


def main():
    import fcntl
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--sha256')
    parser.add_argument('--rollback', action='store_true')
    parser.add_argument('--job-id', default='')
    parser.add_argument('--uninstall-idle-check', action='store_true')
    args = parser.parse_args()
    if args.job_id and not re.fullmatch('[0-9a-f]{32}',args.job_id): parser.error('Invalid console job identity')
    if os.geteuid() != 0:
        parser.error('Run donghuang-update as root')
    if args.uninstall_idle_check:
        if args.archive or args.sha256 or args.rollback or args.job_id:
            parser.error('--uninstall-idle-check cannot be combined with update operations')
        print(json.dumps(uninstall_idle_check()))
        return
    os.umask(0o077)
    with open('/run/donghuang-update.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.rollback:
            receipt = json.loads(RECEIPT.read_text())
            directory = Path(receipt['backup'])
            if directory.parent != BACKUPS or not re.fullmatch(r'[0-9TZ-]+-[0-9a-f]{8}', directory.name):
                raise ValueError('Invalid backup directory')
            if receipt.get('state') != 'installed':
                raise ValueError('No installed upgrade is awaiting rollback')
            manual_rollback(directory,receipt)
            print('Rolled back; readiness passed. Snapshot: ' + str(directory))
            return
        if not args.archive or not args.sha256 or not re.fullmatch(r'[0-9a-f]{64}', args.sha256):
            parser.error('--archive and --sha256 are required')
        if args.archive.stat().st_size > 128 << 20 or digest(args.archive) != args.sha256:
            raise ValueError('Release archive checksum or size failed')
        if not Path('/usr/local/bin/donghuang-host').is_file() and not (Path('/usr/local/share/donghuang-host/VERSION').is_file() and Path('/etc/systemd/system/donghuang-host.service').is_file() and Path('/etc/donghuang/host.json').is_file()):
            parser.error('First installation: extract the release and run install.sh')
        with tempfile.TemporaryDirectory(prefix='donghuang-update-') as temp:
            package = unpack(args.archive, Path(temp))
            candidate = (package / 'VERSION').read_text().strip()
            config = Path('/etc/donghuang/host.json')
            run(str(package / 'donghuang-host'), '--config', str(config), '--print-network-rules')
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
            directory = BACKUPS / stamp
            receipt = {'version': candidate, 'archive_sha256': args.sha256, 'backup': str(directory), 'state': 'preparing', 'job_id':args.job_id}
            install_candidate(package, directory, receipt)
            print('Installed ' + candidate + '; readiness passed. Snapshot: ' + str(directory))


if __name__ == '__main__':
    main()
