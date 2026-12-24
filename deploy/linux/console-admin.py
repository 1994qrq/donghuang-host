#!/usr/bin/env python3
"""Local, root-only administration. Never accept a management key via argv."""
import argparse
from contextlib import ExitStack
import getpass
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
UNIT = 'donghuang-host.service'
AUDIT_SOCKET = 'systemd-journald-audit.socket'
AUDIT_RULES = Path('/etc/audit/rules.d')
TOKEN = Path('/var/lib/donghuang-host/admin.token')
VERSION = HERE / 'VERSION'
spec = importlib.util.spec_from_file_location('donghuang_update', HERE / 'update.py')
update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update)


def ctl(*args):
    return subprocess.check_output(['/usr/bin/systemctl', *args], text=True, timeout=60).strip()


def pid():
    return update.service_pid()


def owner():
    import pwd
    return pwd.getpwnam('donghuang-host')


def valid_key(raw):
    if not re.fullmatch(rb'[!-~]{32,512}', raw):
        raise ValueError('管理密钥应为 32 至 512 个可打印的非空格 ASCII 字符')
    return raw.decode('ascii')


def credentials():
    # Check the effective source, not potentially stale unit-file settings.
    env = (Path('/proc') / str(pid()) / 'environ').read_bytes().split(b'\0')
    for entry in env:
        name, _, value = entry.partition(b'=')
        if name == b'DONGHUANG_HOST_TOKEN' and value.strip():
            return valid_key(value.strip()), '环境变量'
    if TOKEN.parent.is_symlink():
        raise ValueError('管理令牌目录是符号链接，未访问')
    fd = os.open(TOKEN, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner().pw_uid or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 514:
            raise ValueError('管理令牌的文件身份、权限或长度异常，未读取')
        return valid_key(f.read(515).strip()), '本机密钥文件'


connected_owner = update.connected_owner


def request(port, route, key=None, body=False):
    target = pid()
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=4)
    try:
        conn.connect()
        connected_owner(conn.sock, target)
        conn.request('GET', '/api/' + route, headers={'Authorization': 'Bearer ' + key} if key else {})
        res = conn.getresponse()
        if body and (res.status == 200 or route == 'ready' and res.status == 503):
            limit = 2 << 20 if route == 'v1/sensors' else 65536
            data = res.read(limit+1)
            if len(data) > limit:
                raise ValueError('控制台响应超出上限')
            return res.status, json.loads(data)
        return res.status, {}
    finally:
        conn.close()


def healthy(port, wait=0):
    end = time.monotonic() + wait
    while True:
        try:
            _, data = request(port, 'health', body=True)
            if data.get('service') == 'donghuang-host' and data.get('version') == VERSION.read_text().strip():
                return
        except (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError):
            pass
        if time.monotonic() >= end:
            raise ValueError('未能确认运行版本和控制台健康；请运行 sudo donghuang logs；启动失败另查 sudo journalctl -u donghuang-host -n 30')
        time.sleep(1)


def atomic(path, data, mode, identity=None):
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError('拒绝修改符号链接')
    fd, tmp = tempfile.mkstemp(prefix='.donghuang-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), mode)
            if identity:
                os.fchown(f.fileno(), identity.pw_uid, identity.pw_gid)
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
        parent = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try: os.fsync(parent)
        finally: os.close(parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def mutation_guard(stack):
    import fcntl
    for name in ['/var/lib/donghuang-update-control/worker.lock', '/run/donghuang-update.lock', '/var/lib/donghuang-repair-control/execution.lock']:
        p = Path(name)
        p.parent.mkdir(mode=0o700, exist_ok=True)
        parent = p.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid or parent.st_mode & 0o022:
            raise ValueError('处置锁的父目录不可信')
        fd = os.open(p, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        stack.callback(os.close, fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o022:
            raise ValueError('处置锁的身份不匹配')
        try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: raise ValueError('正在升级或执行处置，请稍后重试') from None
    if ctl('list-units', '--state=active', '--no-legend', '--plain', 'donghuang-host-observe-*.service'):
        raise ValueError('有连续观察任务在运行；未重启服务')
    update.package_workers_idle()
    jobs = Path('/var/lib/donghuang-repair-control/jobs')
    if any(json.loads(f.read_bytes()).get('state') in ('running', 'backed_up') for f in jobs.glob('*/receipt.json')):
        raise ValueError('业务修复尚未结束；未重启服务')


def terminal():
    if not sys.stdout.isatty():
        raise ValueError('为避免密钥进入日志，请登录服务器后在终端运行 sudo donghuang key')


def show_key():
    terminal()
    key, source = credentials()
    if request(update.console_port(), 'config', key)[0] != 200:
        raise ValueError('当前凭据未通过登录验证；未显示')
    print('管理密钥（' + source + '）：' + key)


def rotate(custom=False):
    terminal()
    if not sys.stdin.isatty(): raise ValueError('请从交互终端更换密钥')
    if input('将短暂重启主服务，旧密钥会失效。输入 YES 继续：').strip() != 'YES':
        print('已取消。'); return
    new = secrets.token_hex(32)
    if custom:
        new = valid_key(getpass.getpass('输入新密钥（不回显）：').encode('utf-8'))
        if new != getpass.getpass('再次输入：'): raise ValueError('两次输入不一致')
    with ExitStack() as stack:
        mutation_guard(stack)
        port = update.console_port()
        old, source = credentials()
        if source != '本机密钥文件': raise ValueError('密钥由 DONGHUANG_HOST_TOKEN 管理；请在原环境配置中更换并重启，未修改文件')
        if old == new: raise ValueError('新旧密钥相同，未修改')
        if request(port, 'config', old)[0] != 200: raise ValueError('磁盘上的旧密钥未通过登录验证，未修改')
        def activate(value):
            atomic(TOKEN, value.encode(), 0o600, owner()); ctl('restart', UNIT); healthy(port, 150)
            if request(port, 'config', value)[0] != 200: raise ValueError('新启动的服务未接受预期密钥')
        try:
            activate(new)
            if request(port, 'config', old)[0] != 401: raise ValueError('旧密钥仍可用或拒绝原因未确认')
        except (Exception, KeyboardInterrupt) as err:
            try: activate(old)
            except Exception: raise ValueError('更换失败，旧密钥恢复未能验证；请检查服务日志') from None
            raise ValueError('更换失败，已恢复并验证旧密钥') from err
        print('新密钥已生效，旧密钥已拒绝。\n管理密钥：' + new)


def check_port(port):
    update.port_config(port)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        # As the service itself binds: closed connections of a removed install
        # hold the address for a minute, a program that listens does not share it.
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try: probe.bind(('127.0.0.1', port))
        except OSError: raise ValueError('端口 %d 已被占用或不可绑定，未修改。可用 sudo ss -ltnp 查看占用者。' % port) from None


def change_port(new, proxy_reviewed):
    with ExitStack() as stack:
        mutation_guard(stack)
        old = update.console_port(); healthy(old)
        if old == new: print('已经使用该端口。'); return
        check_port(new)
        current = (Path('/proc') / str(pid()) / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
        if current != (update.START + str(old)).encode().split(): raise ValueError('启动命令已由管理员自定义，请在原 systemd 配置中修改端口')
        drop = update.PORT_FILE
        extras = ctl('show', '-p', 'DropInPaths', '--value', UNIT).split()
        if any(p != str(drop) and re.search(r'^\s*ExecStart\s*=', Path(p).read_text(), re.M) for p in extras):
            raise ValueError('已有自定义 ExecStart 配置，未覆盖')
        possible_proxy = any(Path(p).exists() for p in ('/etc/nginx','/etc/apache2','/etc/httpd','/etc/caddy','/etc/haproxy','/www/server/nginx'))
        if possible_proxy and not proxy_reviewed:
            raise ValueError('检测到可能的反向代理。请安排同步修改上游地址和 Host 为 127.0.0.1:%d 后，执行 sudo donghuang port %d --proxy-reviewed。' % (new,new))
        before = drop.read_bytes() if drop.exists() else None
        drop.parent.mkdir(mode=0o755, exist_ok=True)
        def restart(port): ctl('daemon-reload'); ctl('restart', UNIT); healthy(port, 150)
        try:
            atomic(drop, update.port_config(new).encode(), 0o644); restart(new)
        except (Exception, KeyboardInterrupt) as err:
            try:
                if before is None: drop.unlink(missing_ok=True)
                else: atomic(drop, before, 0o644)
                restart(old)
            except Exception: raise ValueError('端口切换失败且旧端口恢复未能验证；请检查主服务日志') from None
            raise ValueError('新端口未生效，已恢复并验证旧端口 %d' % old) from err
        print('端口 %d 已生效。远程访问请重建 SSH 隧道。' % new)
        access(new)


def unrecorded_programs(audit):
    """One line naming programs older than the kernel's first recording, or None."""
    rows = audit.get('unrecorded')
    if not isinstance(rows, list): return None
    return '、'.join('%s（%d 个进程）' % (row['program'], row['processes']) for row in rows[:32]
        if isinstance(row, dict) and re.fullmatch(r'[A-Za-z0-9_.+:@-]{1,64}', str(row.get('program')))
        and type(row.get('processes')) is int) or None


UNRECORDED = ('下列程序在内核审计打开之前就已运行，内核不会记录它们写文件和对外连接：%s。'
    '请在方便时重新加载或重启它们，或重启服务器；东皇钟不会代为操作。')


def audit_delivery(port, key):
    _, sensors = read_diagnostic(port, 'v1/sensors', key)
    state = diagnostic_object(sensors.get('audit_delivery')).get('state')
    return state if state in ('received','waiting','missing','unknown') else None


def audit_socket():
    rows = ctl('show', AUDIT_SOCKET, '-p', 'LoadState,ActiveState,UnitFileState').splitlines()
    return dict(row.split('=', 1) for row in rows if '=' in row)


def enable_audit(assume_yes=False):
    """Let journald receive audit records. This is a host-wide setting, so say so first."""
    if not AUDIT_RULES.is_dir() or not Path('/usr/sbin/auditctl').exists():
        raise ValueError('未安装审计工具。请先安装（Debian / Ubuntu：sudo apt install auditd；RHEL 系：sudo dnf install audit），再重新运行官网安装命令加 --repair，然后执行本命令')
    socket_state = audit_socket()
    if socket_state.get('LoadState') != 'loaded':
        raise ValueError('系统没有可用的 journald 审计接收单元，或管理员已屏蔽；未修改')
    if socket_state.get('ActiveState') != 'active':
        print('这会让系统日志（journald）接收内核审计记录，对整台主机生效：')
        print('· 会重启 systemd-journald，正在运行的服务不会停止。')
        print('· 日志写入量会增加；审计记录可能包含命令的完整参数，请勿在命令行里写密码。')
        print('· 恢复原状：sudo systemctl disable --now %s，再重启 systemd-journald。' % AUDIT_SOCKET)
        if not assume_yes:
            if not sys.stdin.isatty(): raise ValueError('请在终端运行，或确认上述影响后加 --yes')
            if input('输入 YES 继续：').strip() != 'YES':
                print('已取消，未修改。'); return
        with ExitStack() as stack:
            mutation_guard(stack)
            if socket_state.get('UnitFileState') == 'static':
                # A static unit has nothing to enable; without this link the
                # input would close again at the next boot.
                ctl('add-wants', 'sockets.target', AUDIT_SOCKET)
            else:
                ctl('enable', AUDIT_SOCKET)
            # systemd refuses to start the socket while journald runs without it.
            ctl('restart', 'systemd-journald.service', AUDIT_SOCKET)
        if audit_socket().get('ActiveState') != 'active':
            raise ValueError('审计接收未能启动。请查看 systemctl status ' + AUDIT_SOCKET)
        print('审计接收已打开，正在确认东皇钟收到记录（最多约两分钟）…')
    port = update.console_port(); key, _ = credentials()
    deadline = time.monotonic() + 130
    while (state := audit_delivery(port, key)) != 'received' and time.monotonic() < deadline: time.sleep(5)
    if state != 'received':
        raise ValueError('审计接收已打开，但东皇钟尚未收到记录。请稍后用 sudo donghuang doctor 复核')
    print('东皇钟已收到审计记录。')
    _, sensors = read_diagnostic(port, 'v1/sensors', key)
    older = unrecorded_programs(diagnostic_object(sensors.get('audit_health')))
    if older: print(UNRECORDED % older)


def access(port):
    user = os.environ.get('SUDO_USER') or 'root'
    if not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.-]{0,31}', user): user = 'root'
    host, ssh_port = '服务器公网IP或域名', ''
    fields = os.environ.get('SSH_CONNECTION', '').split()
    if len(fields) == 4:
        try:
            address = ipaddress.ip_address(fields[2]); number = int(fields[3]); assert 0 < number < 65536
            if address.is_global: host = str(address)
            if number != 22: ssh_port = '-p %d ' % number
        except (ValueError, AssertionError): pass
    print('1. 在自己的电脑上执行（按实际 SSH 登录信息替换地址和用户名），保持窗口打开：\n   ssh %s-N -L %d:127.0.0.1:%d %s@%s' % (ssh_port,port,port,user,host))
    print('2. 在自己的浏览器打开 http://127.0.0.1:%d ，输入管理密钥。' % port)
    print('3. 在首页核对采集状态和处置权限；如需 AI，进入「AI 模型」核对外发设置。首次安装默认观察。')


def read_diagnostic(port, route, key=None):
    try:
        code, data = request(port, route, key, body=True)
        if (code == 200 or route == 'ready' and code == 503) and isinstance(data, dict):
            return code, data
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError, http.client.HTTPException):
        pass
    return None, {}


def diagnostic_object(value):
    return value if isinstance(value, dict) else {}


def diagnostic_number(value):
    return value if type(value) is int and 0 <= value < 2**64 else None


def diagnostic_flag(value):
    return value if type(value) is bool else None


def snapshot_capacity(raw):
    src = diagnostic_object(raw)
    states = ('available','not_scanned','write_failed','unreadable')
    result = {'state':src.get('state') if src.get('state') in states else 'unknown'}
    for field in ('stored_bytes','logical_bytes','read_limit_bytes','write_limit_bytes','item_limit','findings','coverage','sources'):
        result[field] = diagnostic_number(src.get(field))
    for field in ('near_limit','requires_extended_reader'):
        result[field] = diagnostic_flag(src.get(field))
    for field in ('last_published_at','last_checked_at'):
        value=src.get(field)
        result[field] = value if isinstance(value,str) and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)',value) else None
    result['encoding'] = src.get('encoding') if src.get('encoding') in ('json','gzip') else None
    result['problem'] = src.get('problem') if src.get('problem') in ('capacity','publish','history_read','history_stat','history_changed','directory','sync','items') else None
    return result


def readiness(port):
    code, response = read_diagnostic(port, 'ready')
    raw = diagnostic_object(response.get('checks'))
    checks = {name: diagnostic_flag(raw.get(name)) for name in ('live','collector','network','storage','behavior')}
    return {'ready': code == 200 and response.get('ready') is True and all(checks.values()), 'checks': checks}


def settled(port, wait):
    # A new service answers the console a second or two before its first host
    # scan ends. That gap is not a failed check.
    end = time.monotonic() + wait
    while True:
        result = readiness(port)
        if result['ready'] or time.monotonic() >= end:
            return result
        time.sleep(1)


def diagnostic_snapshot(port):
    report = {'schema': 1, 'readiness': readiness(port)}
    health_code, health = read_diagnostic(port, 'health')
    version = VERSION.read_text().strip()
    report['installed'] = version if re.fullmatch(r'v[0-9]{1,6}(?:\.[0-9]{1,6}){2}(?:-(?:rc|local|beta)\.[0-9]{1,6})?', version) else None
    report['version_matches'] = health_code == 200 and health.get('service') == 'donghuang-host' and health.get('status') == 'ok' and health.get('version') == version
    try:
        identity = pid()
        key, _ = credentials()
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        return report
    if not report['version_matches']:
        return report
    code, resources = read_diagnostic(port, 'v1/resources', key)
    if code != 200:
        return report
    disk = diagnostic_object(diagnostic_object(resources.get('disk')).get('sample'))
    persistence = diagnostic_object(resources.get('persistence'))
    report['vulnerability_snapshot'] = snapshot_capacity(persistence.get('vulnerability_snapshot'))
    files = diagnostic_object(persistence.get('files'))
    ledger = diagnostic_object(persistence.get('ledger'))
    channels = ('host_state','host_delta','autonomy','autonomy_delta','autonomy_cursor','autonomy_archive','conversations','inventory','vulnerabilities','vulnerability_feeds','other_config')
    report['data_free_bytes'] = diagnostic_number(disk.get('available_bytes')) if disk.get('known') is True else None
    report['free_inodes'] = diagnostic_number(disk.get('free_inodes')) if disk.get('known') is True else None
    report['channel_failures'] = {name:diagnostic_number(diagnostic_object(files.get(name)).get('failures')) for name in channels}
    report['process_write_bytes'] = diagnostic_number(ledger.get('process_write_bytes_since_agent_start')) if ledger.get('process_io_available') is True else None
    _, autonomy = read_diagnostic(port, 'v1/autonomy/status', key)
    report['autonomy_enabled'] = diagnostic_flag(autonomy.get('enabled')) if not autonomy.get('error') else None
    report['autonomy_effective'] = diagnostic_flag(autonomy.get('effective_enabled')) if not autonomy.get('error') else None
    _, current = read_diagnostic(port, 'config', key)
    config = diagnostic_object(current.get('config'))
    if config.get('mode') in ('observe','enforce'):
        report['mode'] = config['mode']
        report['emergency_enabled'] = diagnostic_flag(config.get('emergency_stop', False))
    _, sensors = read_diagnostic(port, 'v1/sensors', key)
    audit = diagnostic_object(sensors.get('audit_health'))
    report['audit_lost'] = diagnostic_number(audit.get('lost'))
    report['audit_active'] = audit.get('state') == 'active' if audit.get('state') else None
    report['audit_received'] = {'received':True,'missing':False}.get(diagnostic_object(sensors.get('audit_delivery')).get('state'))
    report['audit_unrecorded'] = unrecorded_programs(audit)
    report['journal_lag_seconds'] = diagnostic_number(sensors.get('journal_lag_seconds'))
    for plane in ('file_integrity','kernel_events','service_logs'):
        source = diagnostic_object(sensors.get(plane))
        report[plane] = source.get('state') == 'active' if source.get('state') else None
    sites = sensors.get('web_surfaces')
    if isinstance(sites,list) and all(isinstance(site,dict) for site in sites):
        report['sites'] = len(sites)
        report['reading'] = sum(site.get('watched') is True and site.get('log_state') == 'reading' for site in sites)
    gaps = sensors.get('web_surface_gaps')
    report['site_gaps'] = len(gaps) if isinstance(gaps,list) else None
    if pid() != identity:
        return {'schema':1, 'service_changed':True, 'readiness':{'ready':False,'checks':{}}}
    return report


def diagnostic_notes(report):
    notes = []
    if not report.get('version_matches') or not report['readiness']['ready']:
        notes.append('核心检查未通过或无法核对。请核对服务状态、版本与运行日志。')
    if 'channel_failures' not in report:
        notes.append('未获得完整诊断。检查服务、管理密钥来源与本机连接。')
        return 2, notes
    if any(value is None for value in report['channel_failures'].values()):
        notes.append('有文件通道未返回计数，请核对服务版本和模块状态。')
    if any(report['channel_failures'].values()):
        notes.append('本次运行曾有写入失败。先核对磁盘和最近成功回执，勿重复提交未知结果的操作。')
    capacity=report.get('vulnerability_snapshot') or {}
    if capacity.get('state') in ('unreadable','write_failed'):
        notes.append('漏洞快照读取或保存失败。保留现有证据，核对上次成功时间和本轮错误后再复扫。')
    elif capacity.get('state') == 'not_scanned':
        notes.append('暂无已发布的漏洞快照。请核对是否开启扫描及首轮进度。')
    elif capacity.get('state') != 'available' or not all(capacity.get(k) for k in ('logical_bytes','stored_bytes','write_limit_bytes','read_limit_bytes','item_limit')):
        notes.append('漏洞快照容量数据不完整，请核对采集与服务版本。')
    if capacity.get('near_limit'):
        notes.append('漏洞证据展开大小或记录数已达写入预算的 90%。请先导出证据，核对容量和回滚版本的读取限制。')
    if capacity.get('requires_extended_reader'):
        notes.append('当前证据展开后超过 128 MiB。回滚前需要支持此容量的读取器。')
    if report.get('data_free_bytes') is None or report['data_free_bytes'] < 2000000000 or report.get('free_inodes') == 0:
        notes.append('数据分区余量偏低或不可读。升级前核对空间、文件节点与备份需求。')
    if report.get('audit_active') is not True or report.get('audit_lost') != 0 or report.get('journal_lag_seconds') is None or report['journal_lag_seconds'] >= 30:
        notes.append('请核对审计规则、累计丢失和日志延迟；无告警不等于没有活动。')
    if report.get('audit_received') is False:
        notes.append('审计规则已加载，但东皇钟没有收到审计记录：网站脚本写入等检测目前没有数据来源。运行 sudo donghuang enable-audit 打开系统日志的审计接收。')
    if report.get('audit_unrecorded'):
        notes.append(UNRECORDED % report['audit_unrecorded'])
    if not all(report.get(field) for field in ('kernel_events','file_integrity','service_logs')):
        notes.append('有采集渠道未确认，可能没有对应服务。请对照实际业务核对覆盖。')
    if not report.get('sites') or report.get('sites') != report.get('reading') or report.get('site_gaps') != 0:
        notes.append('未确认全部站点日志。若有 Web 业务，请在设置中检查站点与日志的映射。')
    if report.get('emergency_enabled'):
        notes.append('紧急停服单独开启，暂停自主运行不会关闭它。请确认业务授权。')
    if report.get('mode') is None or report.get('autonomy_enabled') is None or report.get('emergency_enabled') is None:
        notes.append('未核实全部处置权限，请在控制台重新读取。')
    if report.get('autonomy_enabled') and not report.get('autonomy_effective'):
        notes.append('自主开关已开，生效状态仍受限。请查看授权和执行器回执。')
    if not report['readiness']['ready'] or not report.get('version_matches'):
        return 2, notes
    return (1 if notes else 0), notes


def doctor(machine):
    try:
        report = diagnostic_snapshot(update.console_port())
    except (ValueError, TypeError, OSError, RuntimeError, subprocess.SubprocessError, http.client.HTTPException):
        report = {'schema':1, 'readiness':{'ready':False, 'checks':{}}}
    code, notes = diagnostic_notes(report)
    report.update(exit_code=code, notes=notes)
    if machine:
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
        return code
    def flag(value):
        return '是' if value is True else '否' if value is False else '待核实'
    def count(key):
        value = report.get(key)
        return str(value) if value is not None else '待核实'
    print('东皇钟 · 本机诊断 ·', report.get('installed') or '版本待核实')
    print('运行版本一致：%s；核心检查就绪：%s' % (flag(report.get('version_matches')), flag(report['readiness']['ready'])))
    labels = {'live':'实时运行','collector':'日志采集','storage':'状态存储','network':'网络检查','behavior':'行为监测'}
    print(' · '.join(labels[key]+'：'+flag(value) for key,value in report['readiness']['checks'].items()))
    if 'channel_failures' in report:
        mode = {'observe':'观察','enforce':'已开启'}.get(report.get('mode'),'待核实')
        print('规则封禁：%s；自主处置开关：%s；自主授权生效：%s；独立紧急停服：%s' % (mode,flag(report.get('autonomy_enabled')),flag(report.get('autonomy_effective')),flag(report.get('emergency_enabled'))))
        print('进程跟踪：%s；文件监控：%s；服务日志：%s；站点日志在读：%s/%s' % (flag(report['kernel_events']),flag(report['file_integrity']),flag(report['service_logs']),count('reading'),count('sites')))
        print('审计规则已加载：%s；审计记录已送达：%s；审计累计丢失：%s；最近日志延迟（秒）：%s' % (flag(report['audit_active']),flag(report['audit_received']),count('audit_lost'),count('journal_lag_seconds')))
        print('数据分区可用（字节）：%s；进程启动以来写入（字节）：%s' % (count('data_free_bytes'),count('process_write_bytes')))
        snap = report.get('vulnerability_snapshot') or {}
        if snap.get('logical_bytes') and snap.get('write_limit_bytes') and snap.get('stored_bytes') and snap.get('read_limit_bytes'):
            print('漏洞快照 · 展开 %.2f / %.2f MiB · 占盘 %.2f MiB · 读取上限 %.2f MiB' % tuple(snap[k]/1048576 for k in ('logical_bytes','write_limit_bytes','stored_bytes','read_limit_bytes')))
            print('发现 %s · 覆盖 %s · 来源 %s · 每类上限 %s' % tuple(snap.get(k) if snap.get(k) is not None else '未知' for k in ('findings','coverage','sources','item_limit')))
            print('最近保存 %s · 最近核对 %s' % (snap.get('last_published_at') or '待核实', snap.get('last_checked_at') or '待核实'))
        failed = [name for name,value in report['channel_failures'].items() if value]
        print('曾写入失败的已知通道：' + ('、'.join(failed) or '未发现'))
    for note in notes:print('· '+note)
    print('仅表示本次诊断结果；不验证公网可达性、业务安全或入侵与否。')
    return code


def status(first=False):
    port = update.console_port(); healthy(port, 150 if first else 0)
    ready = settled(port, 30 if first else 0)
    state = '核心检查已就绪' if ready['ready'] else '核心检查未通过或不可读；请运行 sudo donghuang doctor'
    print('东皇钟 %s · 控制台可连接 · %s · 127.0.0.1:%d' % (VERSION.read_text().strip(), state, port)); access(port)
    if first and sys.stdout.isatty(): show_key()
    else: print('在服务器的交互终端查看完整管理密钥：sudo donghuang key')
    print('日后管理、重置密钥、改端口或查看升级方式：sudo donghuang')


def show_logs():
    path = Path('/var/lib/donghuang-host/diagnostics/agent.log')
    if path.is_symlink() or not path.is_file():
        print('运行日志尚未生成；启动情况请用 sudo journalctl -u donghuang-host -n 30 查看。')
        return
    with path.open('rb') as stream:
        stream.seek(0, 2)
        size = stream.tell()
        stream.seek(max(0, size - (128 << 10)))
        lines = stream.read(128 << 10).decode('utf-8', 'replace').splitlines()[-100:]
    print('最近最多 100 行运行日志；完整安全证据请在控制台查看。')
    for line in lines:
        print(''.join(c for c in line if c == '\t' or c.isprintable()))


def main():
    parser = argparse.ArgumentParser(description='东皇钟本机管理', epilog='授权管理：donghuang authorize --help（须由本机 root 操作）')
    if sys.argv[1:2] == ['authorize']:
        if os.geteuid() != 0:
            raise ValueError('授权管理须由本机 root 执行')
        # Use the exact interpreter chosen by the installer, even on RPM
        # systems whose /usr/bin/python3 is too old for these helpers.
        return os.execv(sys.executable, [sys.executable, '-I', '-B', str(HERE / 'repair-authorize.py'), *sys.argv[2:]])
    parser.add_argument('command', nargs='?', choices=['status','key','reset-key','set-key','port','update','welcome','logs','doctor','enable-audit'])
    parser.add_argument('--json', action='store_true', help='仅用于 doctor：输出不含日志正文和主机标识的固定字段')
    parser.add_argument('--yes', action='store_true', help='仅用于 enable-audit：已了解影响，不再询问')
    parser.add_argument('number', nargs='?', type=int); parser.add_argument('--proxy-reviewed', action='store_true')
    args = parser.parse_args()
    if os.geteuid() != 0: raise ValueError('请使用 sudo donghuang')
    cmd = args.command
    if args.json and cmd != 'doctor':parser.error('--json 仅用于 doctor')
    if args.yes and cmd != 'enable-audit':parser.error('--yes 仅用于 enable-audit')
    if cmd is None and not sys.stdin.isatty(): cmd = 'status'
    if cmd is None:
        print('东皇钟 · 本机管理\n1  查看访问地址与管理密钥\n2  生成新的随机密钥\n3  自定义管理密钥\n4  修改控制台端口\n5  查看运行状态和版本\n6  检查并安装官方稳定版\n7  查看近期运行日志\n8  只读诊断采集、权限和磁盘\n0  退出')
        cmd = {'1':'login','2':'reset-key','3':'set-key','4':'port','5':'status','6':'update','7':'logs','8':'doctor','0':'exit'}.get(input('请选择：').strip())
        if cmd is None: raise ValueError('无此选项')
    if cmd == 'exit': return
    if cmd != 'port' and (args.number is not None or args.proxy_reviewed): parser.error('该参数仅适用于 port')
    if cmd in ('status','welcome','login'):
        status(first=cmd == 'welcome')
        if cmd == 'login': show_key()
    elif cmd == 'key': show_key()
    elif cmd in ('set-key','reset-key'): rotate(cmd == 'set-key')
    elif cmd == 'port': change_port(args.number if args.number is not None else int(input('新端口（1024–65535）：')), args.proxy_reviewed)
    elif cmd == 'update': os.execl('/bin/bash','bash',str(HERE / 'bootstrap.sh'))
    elif cmd == 'logs': show_logs()
    elif cmd == 'enable-audit': enable_audit(args.yes)
    elif cmd == 'doctor': raise SystemExit(doctor(args.json))


if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, RuntimeError, EOFError, subprocess.SubprocessError, http.client.HTTPException) as e:
        sys.exit('东皇钟：' + str(e))
