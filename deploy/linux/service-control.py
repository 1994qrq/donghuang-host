#!/usr/bin/python3
"""Root-only helper that carries out the few changes the console may ask for.

The host agent runs unprivileged and cannot manage units, move files or end
processes. It leaves a request file; this helper re-checks the request against
its own rules and, only then, acts. A compromised agent therefore cannot stop
the units an operator needs to log in and investigate, cannot start arbitrary
units, cannot touch system files or the files of installed packages, cannot
delete anything (a quarantined file is moved, never removed), and cannot do
more than a bounded number of these things per hour.

Actions: stop / start a service; quarantine / restore a file; kill a process;
disable / enable an autostart unit that was added after installation.
"""
import datetime
import errno
import fcntl
import fnmatch
import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import types
sys.path.insert(0, str(Path(__file__).resolve().parent))
import repair_service_autonomy

SPOOL = Path('/var/lib/donghuang-host/service-requests')
STATE = Path('/var/lib/donghuang-service-control')
QUARANTINE = Path('/var/lib/donghuang-quarantine')
STATUS = Path('/run/donghuang-service-control.json')
SYSTEMCTL = '/usr/bin/systemctl'
DPKG_QUERY = '/usr/bin/dpkg-query'
RPM = '/usr/bin/rpm'
UNIT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,120}\.service$')
AUTOSTART = re.compile(r'^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,120}\.(service|timer)$')
REQUEST_ID = re.compile(r'^[0-9a-f]{32}$')
SHA256 = re.compile(r'^[0-9a-f]{64}$')
ACTIONS = ['stop', 'start', 'quarantine', 'restore', 'kill', 'disable', 'enable']
MAX_STOPS_PER_HOUR = 6
MAX_REMEDIES_PER_HOUR = 30
MAX_QUARANTINED = 200
MAX_QUARANTINE_BYTES = 512 << 20
# Same list as internal/hostagent/service_control.go.
PROTECTED = [
    'donghuang-*.service',
    'ssh.service', 'sshd.service', 'ssh@*.service', 'sshd@*.service',
    'donghuang-host*.service', 'donghuang-audit-*.service', 'donghuang-service-*.service', 'systemd-*.service', 'dbus*.service', 'polkit.service',
    'getty@*.service', 'serial-getty@*.service', 'user@*.service', 'user-runtime-dir@*.service',
    'NetworkManager*.service', 'network.service', 'networking.service', 'networkd-dispatcher.service', 'wpa_supplicant*.service',
    'auditd.service', 'rsyslog.service', 'cron.service', 'crond.service', 'atd.service',
    'nftables.service', 'ufw.service', 'firewalld.service', 'iptables*.service',
    'docker.service', 'containerd.service', 'snapd*.service', 'cloud-*.service',
    'multipathd.service', 'lvm2-*.service', 'udev*.service', 'apparmor.service', 'kmod*.service',
    'emergency.service', 'rescue.service', 'plymouth*.service', 'open-vm-tools.service', 'vgauth.service',
]
# Same rules as internal/hostagent/remedy.go: trees whose files keep the
# system, its packages, its data or its evidence, and the few places inside
# /etc where an intruder's autostart entry can sit.
KEEP_TREES = ('/usr/', '/bin/', '/sbin/', '/lib/', '/lib32/', '/lib64/', '/libx32/', '/boot/', '/proc/', '/sys/', '/dev/', '/run/', '/snap/', '/var/lib/', '/var/log/', '/var/cache/')
ETC_ALLOWED = ('/etc/cron.d/', '/etc/cron.hourly/', '/etc/cron.daily/', '/etc/cron.weekly/', '/etc/cron.monthly/', '/etc/systemd/system/')


class Refused(Exception):
    pass


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def atomic(path, data, mode):
    tmp = path.with_name(path.name + '.next')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'w') as out:
        json.dump(data, out, ensure_ascii=False)
        out.flush()
        os.fsync(out.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def load(path, default):
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError):
        return default
    return value if isinstance(value, type(default)) else default


def show(unit, prop):
    result = subprocess.run([SYSTEMCTL, 'show', unit, '-p', prop, '--value'], capture_output=True, text=True, timeout=15)
    return result.stdout.strip()


def protected(unit):
    names = [unit, unit.rsplit('.', 1)[0] + '.service']
    return any(fnmatch.fnmatchcase(name, pattern) for name in names for pattern in PROTECTED)


def packaged(path):
    """True when an installed package ships this path."""
    if os.path.exists(RPM) and not Path('/var/lib/dpkg/status').exists():
        command = [RPM, '-qf', '--', path]
    elif os.path.exists(DPKG_QUERY):
        command = [DPKG_QUERY, '-S', path]
    else:
        raise Refused('没有可核对文件归属的软件包数据库，拒绝改变文件或自启项')
    result = subprocess.run(command, capture_output=True, text=True, timeout=30, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    if result.returncode == 0:
        return True
    not_owned = (' is not owned by any package' in result.stdout if command[0] == RPM
                 else 'no path found matching pattern' in result.stderr)
    if result.returncode != 1 or not not_owned:
        raise Refused('软件包归属查询失败，拒绝改变文件或自启项')
    return False


def read_request(path, owner):
    """Requests come from a directory the agent can write, so trust nothing."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_size > 32768 or info.st_mode & 0o022:
            raise ValueError('unexpected request file')
        request = json.loads(os.read(fd, 32769).decode())
        if not isinstance(request, dict):
            raise ValueError('unexpected request file')
        return request
    finally:
        os.close(fd)


# ── services ────────────────────────────────────────────────

def decide_service(request, stopped, recent):
    action, unit = request.get('action'), request.get('unit')
    if not isinstance(unit, str) or not UNIT.match(unit):
        raise Refused('请求格式无效')
    if protected(unit):
        raise Refused('关键服务不允许停止')
    if action == 'start':
        if unit not in stopped:
            raise Refused('只能恢复由东皇钟停止的服务')
        return
    if show(unit, 'LoadState') != 'loaded':
        raise Refused('系统里没有这个服务')
    if show(unit, 'ActiveState') not in ('active', 'activating', 'reloading'):
        raise Refused('这个服务当前没有在运行')
    if len(recent) >= MAX_STOPS_PER_HOUR:
        raise Refused('一小时内停止的服务过多，已拒绝')


def apply_service(action, unit):
    """Order the change and wait briefly. The agent answers an HTTP request, so
    a slow unit is reported as under way rather than held open; systemd finishes
    the job and enforces the unit's own stop timeout."""
    run = subprocess.run([SYSTEMCTL, action, '--no-block', unit], capture_output=True, text=True, timeout=15)
    if run.returncode != 0:
        raise Refused((run.stderr.strip() or 'systemctl 执行失败')[:200])
    wanted = ('inactive', 'failed') if action == 'stop' else ('active',)
    for _ in range(25):
        state = show(unit, 'ActiveState')
        if state in wanted:
            return ''
        if action == 'start' and state == 'failed':
            raise Refused('服务启动失败，请查看 journalctl -u ' + unit)
        time.sleep(0.2)
    return '已下达指令，服务仍在' + ('停止' if action == 'stop' else '启动') + '中'


# ── files ───────────────────────────────────────────────────

def absolute(path):
    if not isinstance(path, str) or not path.startswith('/') or len(path) > 512 or '\x00' in path or os.path.normpath(path) != path or path == '/':
        raise Refused('文件路径无效')
    return path


def refuse_tree(path):
    """Mirrors quarantineRefusal in internal/hostagent/remedy.go."""
    if '/donghuang-update-' in path:
        raise Refused('这是东皇钟更新时解压出来的临时文件，更新结束会自动删除，不是可疑程序')
    # Shared memory is a favourite place to drop and run a file.
    if any(path.startswith(tree) for tree in KEEP_TREES) and not path.startswith('/dev/shm/'):
        raise Refused('系统、软件包或数据目录里的文件不能隔离')
    if path.startswith('/etc/'):
        inside = next((tree for tree in ETC_ALLOWED if path.startswith(tree)), None)
        if inside is None or '/' in path[len(inside):]:
            raise Refused('/etc 里只能隔离定时任务和后加的 systemd 单元文件')
        if inside == '/etc/systemd/system/' and not AUTOSTART.match(path[len(inside):]):
            raise Refused('/etc 里只能隔离定时任务和后加的 systemd 单元文件')
    if os.path.basename(path) == 'authorized_keys' or '/.ssh/' in path:
        raise Refused('登录密钥文件不能整个隔离，否则会把人锁在外面')
    if path.startswith(str(QUARANTINE)) or path.startswith('/etc/donghuang') or path.startswith('/usr/local/share/donghuang-host') or path == '/usr/local/bin/donghuang-host':
        raise Refused('东皇钟自己的文件不能隔离')


def open_parent(path):
    """Opens the directory holding path without following a link in any
    element, so the name is acted on where it really is."""
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.split('/')[1:-1]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except OSError:
        os.close(fd)
        raise Refused('路径里有符号链接，或者目录不存在')


def digest_of(fd):
    h = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        block = os.read(fd, 1 << 20)
        if not block:
            return h.hexdigest()
        h.update(block)


def copy_fd(src, dst):
    os.lseek(src, 0, os.SEEK_SET)
    while True:
        block = os.read(src, 1 << 20)
        if not block:
            break
        os.write(dst, block)
    os.fsync(dst)


def quarantine(request, request_id, held):
    path = absolute(request.get('path'))
    wanted = request.get('sha256')
    if not isinstance(wanted, str) or not SHA256.match(wanted):
        raise Refused('请求格式无效')
    refuse_tree(path)
    if len(held) >= MAX_QUARANTINED:
        raise Refused('隔离区已满，请先恢复或清理')
    name = os.path.basename(path)
    parent = open_parent(path)
    try:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        except OSError:
            raise Refused('文件不存在，或者是符号链接')
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise Refused('只能隔离普通文件')
            if info.st_size > MAX_QUARANTINE_BYTES:
                raise Refused('文件太大，无法隔离')
            if not hmac.compare_digest(digest_of(fd), wanted):
                raise Refused('文件内容在预览之后变了，请重新预览')
            if packaged(path):
                raise Refused('这个文件属于已安装的软件包，不能隔离')
            QUARANTINE.mkdir(mode=0o700, exist_ok=True)
            os.chmod(QUARANTINE, 0o700)
            box = QUARANTINE / request_id
            box.mkdir(mode=0o700)
            kept = box / 'file'
            try:
                os.rename(name, kept, src_dir_fd=parent)
                moved = os.stat(kept, follow_symlinks=False)
                if (moved.st_dev, moved.st_ino) != (info.st_dev, info.st_ino):
                    # The name was swapped after it was checked: put it back.
                    os.rename(kept, name, dst_dir_fd=parent)
                    shutil.rmtree(box, ignore_errors=True)
                    raise Refused('文件在隔离过程中被替换，已放弃')
            except OSError as error:
                if error.errno != errno.EXDEV:
                    raise
                out = os.open(kept, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                try:
                    copy_fd(fd, out)
                finally:
                    os.close(out)
                # Remove the name only if it is still the file that was copied.
                there = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if (there.st_dev, there.st_ino) != (info.st_dev, info.st_ino):
                    shutil.rmtree(box, ignore_errors=True)
                    raise Refused('文件在隔离过程中被替换，已放弃')
                os.unlink(name, dir_fd=parent)
            os.chown(kept, 0, 0)
            os.chmod(kept, 0)
            meta = {'path': path, 'uid': info.st_uid, 'gid': info.st_gid, 'mode': stat.S_IMODE(info.st_mode), 'mtime': info.st_mtime, 'sha256': wanted, 'size': info.st_size, 'time': now().isoformat()}
            atomic(box / 'meta.json', meta, 0o600)
            held[request_id] = meta
            return ''
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def restore(request, held):
    box_id = request.get('quarantine_id')
    if not isinstance(box_id, str) or not REQUEST_ID.match(box_id) or box_id not in held:
        raise Refused('隔离区里没有这个文件')
    meta = held[box_id]
    path = absolute(meta.get('path'))
    box = QUARANTINE / box_id
    kept = box / 'file'
    name = os.path.basename(path)
    parent = open_parent(path)
    try:
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
            raise Refused('原来的位置已经有同名文件，没有覆盖')
        except FileNotFoundError:
            pass
        src = os.open(kept, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if not hmac.compare_digest(digest_of(src), str(meta.get('sha256'))):
                raise Refused('隔离区里的文件与记录不符，没有恢复')
            out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            try:
                copy_fd(src, out)
                os.fchown(out, int(meta['uid']), int(meta['gid']))
                os.fchmod(out, int(meta['mode']) & 0o7777)
            finally:
                os.close(out)
            os.utime(name, (float(meta['mtime']), float(meta['mtime'])), dir_fd=parent, follow_symlinks=False)
        finally:
            os.close(src)
    finally:
        os.close(parent)
    shutil.rmtree(box, ignore_errors=True)
    held.pop(box_id, None)
    return ''


# ── processes ───────────────────────────────────────────────

def unit_of(pid):
    try:
        text = Path('/proc/%d/cgroup' % pid).read_text()
    except OSError:
        return ''
    for part in reversed(text.strip().split('/')):
        if part.endswith('.service') or part.endswith('.scope'):
            return part
    return ''


def kill(request):
    pid, ticks, exe = request.get('pid'), request.get('start_ticks'), request.get('exe')
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1 or not isinstance(ticks, str) or not isinstance(exe, str) or not exe.startswith('/'):
        raise Refused('请求格式无效')
    if pid in (os.getpid(), os.getppid()):
        raise Refused('不能结束处置助手自己')
    try:
        handle = os.pidfd_open(pid)
    except (OSError, AttributeError):
        raise Refused('这个进程已经不在运行')
    try:
        try:
            fields = Path('/proc/%d/stat' % pid).read_text().rsplit(')', 1)[1].split()
            running = os.readlink('/proc/%d/exe' % pid)
        except (OSError, IndexError):
            raise Refused('这个进程已经不在运行，或者是内核线程')
        # PIDs are reused; the start time and the program pin down the one that was previewed.
        if len(fields) < 20 or fields[19] != ticks or running != exe:
            raise Refused('这个进程已经不是预览时的那个')
        unit = unit_of(pid)
        if unit == 'init.scope' or unit.endswith('.service') and protected(unit):
            raise Refused('这个进程属于关键服务，不能结束')
        signal.pidfd_send_signal(handle, signal.SIGKILL)
    finally:
        os.close(handle)
    return ''


# ── autostart ───────────────────────────────────────────────

def disable(request, disabled):
    unit = request.get('unit')
    if not isinstance(unit, str) or not AUTOSTART.match(unit):
        raise Refused('请求格式无效')
    if protected(unit):
        raise Refused('关键服务不允许禁用')
    if show(unit, 'LoadState') != 'loaded':
        raise Refused('系统里没有这个自启项')
    fragment = show(unit, 'FragmentPath')
    # Only what was added after installation: an intruder's persistence lives
    # in /etc/systemd/system and belongs to no package.
    if not fragment.startswith('/etc/systemd/system/') or os.path.realpath(fragment) != fragment or packaged(fragment):
        raise Refused('这是随软件包安装的服务，不是后加的自启项')
    active = show(unit, 'ActiveState') in ('active', 'activating', 'reloading')
    run = subprocess.run([SYSTEMCTL, 'disable', '--now', unit], capture_output=True, text=True, timeout=60)
    if run.returncode != 0:
        raise Refused((run.stderr.strip() or 'systemctl 执行失败')[:200])
    disabled[unit] = {'time': now().isoformat(), 'was_active': active}
    return ''


def enable(request, disabled):
    unit = request.get('unit')
    if not isinstance(unit, str) or not AUTOSTART.match(unit) or unit not in disabled:
        raise Refused('只能恢复由东皇钟禁用的自启项')
    args = [SYSTEMCTL, 'enable', unit]
    if disabled[unit].get('was_active'):
        args.insert(2, '--now')
    run = subprocess.run(args, capture_output=True, text=True, timeout=60)
    if run.returncode != 0:
        raise Refused((run.stderr.strip() or 'systemctl 执行失败')[:200])
    disabled.pop(unit, None)
    return ''


def recent(times):
    return [t for t in times if (now() - datetime.datetime.fromisoformat(t)).total_seconds() < 3600]


def main():
    if os.geteuid() != 0:
        raise SystemExit('Run service-control as root.')
    STATE.mkdir(mode=0o700, exist_ok=True)
    os.chmod(STATE, 0o700)
    lock = os.open(STATE / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX)
    stopped = load(STATE / 'stopped.json', {})
    held = load(STATE / 'quarantine.json', {})
    disabled = load(STATE / 'disabled.json', {})
    stops = recent(load(STATE / 'history.json', []))
    remedies = recent(load(STATE / 'remedies.json', []))
    status = load(STATUS, {})
    results = status.get('results', {}) if isinstance(status.get('results'), dict) else {}
    try:
        owner = pwd.getpwnam('donghuang-host').pw_uid
    except KeyError:
        owner = -1
    if owner >= 0 and SPOOL.is_dir() and not SPOOL.is_symlink():
        for name in sorted(os.listdir(SPOOL))[:32]:
            path = SPOOL / name
            if not name.endswith('.json'):
                continue
            request_id = name[:-5]
            ok, detail = True, ''
            try:
                request = read_request(path, owner)
                if not REQUEST_ID.match(request_id) or request.get('id') != request_id:
                    raise ValueError('request id mismatch')
                if request.get('origin')=='autonomous' or 'authorization' in request:
                    raise ValueError('自主动作不能使用旧人工spool')
                action = request.get('action')
                if action in ('stop', 'start'):
                    decide_service(request, stopped, stops)
                    detail = apply_service(action, request['unit'])
                    if action == 'stop':
                        stopped[request['unit']] = now().isoformat()
                        stops.append(now().isoformat())
                    else:
                        stopped.pop(request['unit'], None)
                elif action in ('restore', 'enable'):
                    detail = restore(request, held) if action == 'restore' else enable(request, disabled)
                elif action in ('quarantine', 'kill', 'disable'):
                    if len(remedies) >= MAX_REMEDIES_PER_HOUR:
                        raise Refused('一小时内的处置次数过多，已拒绝')
                    if action == 'quarantine':
                        detail = quarantine(request, request_id, held)
                    elif action == 'kill':
                        detail = kill(request)
                    else:
                        detail = disable(request, disabled)
                    remedies.append(now().isoformat())
                else:
                    raise Refused('请求格式无效')
            except Refused as refusal:
                ok, detail = False, str(refusal)[:200]
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                ok, detail = False, str(error)[:200]
            results[request_id] = {'ok': ok, 'detail': detail, 'time': now().isoformat()}
            try:
                os.unlink(path)
            except OSError:
                pass
    autonomous_marker={}
    if owner>=0:
        try:
            results.update(repair_service_autonomy.drain(types.SimpleNamespace(**globals()),owner,stopped,held,disabled,stops,remedies))
            autonomous_marker=repair_service_autonomy.marker()
        except Exception as error:
            autonomous_marker={'autonomous_authorization_version':0,'autonomous_error':str(error)[:300]}
    results = dict(sorted(results.items(), key=lambda item: item[1].get('time', ''))[-50:])
    atomic(STATE / 'stopped.json', stopped, 0o600)
    atomic(STATE / 'quarantine.json', held, 0o600)
    atomic(STATE / 'disabled.json', disabled, 0o600)
    atomic(STATE / 'history.json', stops, 0o600)
    atomic(STATE / 'remedies.json', remedies, 0o600)
    atomic(STATUS, {'version': 3, 'actions': ACTIONS, 'updated': now().isoformat(), 'stopped': sorted(stopped), 'quarantined': len(held), 'disabled': sorted(disabled), 'results': results, **autonomous_marker}, 0o644)


if __name__ == '__main__':
    if sys.argv[1:] == ['--remove']:
        STATUS.unlink(missing_ok=True)
    else:
        main()
