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
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
UNIT = 'donghuang-host.service'
AUDIT_SOCKET = 'systemd-journald-audit.socket'
AUDIT_RULES = Path('/etc/audit/rules.d')
TOKEN = Path('/var/lib/donghuang-host/admin.token')
VERSION = HERE / 'VERSION'
# Whether the console is open to other machines, and the entrance to it.
CONSOLE = Path('/etc/donghuang/console.json')
ENTRANCE = re.compile(r'[A-Za-z0-9_-]{6,32}')
# What this product opened on the host by itself. Uninstalling closes only that.
OPENED_AUDIT = HERE / 'opened-audit'
OPENED_PORT = HERE / 'opened-port'
SENSORS = Path('/run/donghuang-sensors.json')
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
        raise ValueError('令牌要 32 到 512 位，只能用英文字母、数字和符号，不能有空格')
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
            raise ValueError('东皇钟没有正常运行。原因请看 sudo donghuang logs；完全没启动就看 sudo journalctl -u donghuang-host -n 30')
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


def console_settings():
    """Same reading as the service: anything unusable means this machine only."""
    try:
        info = CONSOLE.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096: raise ValueError
        value = json.loads(CONSOLE.read_bytes())
        entrance = value.get('entrance')
        if value.get('remote') is True and isinstance(entrance, str) and ENTRANCE.fullmatch(entrance):
            return {'remote': True, 'entrance': entrance}
        return {'remote': False, 'entrance': entrance if isinstance(entrance, str) and ENTRANCE.fullmatch(entrance) else ''}
    except (OSError, ValueError, AttributeError):
        return {'remote': False, 'entrance': ''}


def new_entrance():
    # Easy to read aloud and to type on a phone: no 0/O, 1/l/I.
    return ''.join(secrets.choice('abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(8))


def save_console(remote, entrance):
    atomic(CONSOLE, (json.dumps({'remote': remote, 'entrance': entrance}) + '\n').encode(), 0o640,
           SimpleNamespace(pw_uid=0, pw_gid=owner().pw_gid))


def first_console(remote):
    """A new installation. Settings kept by an earlier one stay as they are."""
    if not os.path.lexists(CONSOLE): save_console(remote, new_entrance())


def quiet(*args, timeout=60):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, env={**os.environ, 'LC_ALL': 'C'})
    except (OSError, subprocess.SubprocessError):
        return subprocess.CompletedProcess(args, 1, '', '')


def close_firewall():
    """Take back only the port this product opened."""
    try:
        if OPENED_PORT.is_symlink(): return
        kind, _, port = OPENED_PORT.read_text().strip().partition(' ')
    except OSError:
        return
    if re.fullmatch(r'[1-9][0-9]{3,4}', port):
        if kind == 'firewalld':
            quiet('/usr/bin/firewall-cmd', '--permanent', '--remove-port=%s/tcp' % port); quiet('/usr/bin/firewall-cmd', '--remove-port=%s/tcp' % port)
        elif kind == 'ufw':
            quiet('/usr/sbin/ufw', '--force', 'delete', 'allow', port + '/tcp')
    OPENED_PORT.unlink(missing_ok=True)


def open_firewall(port):
    """Let the port through the firewall that runs on this server, if any.

    Returns its name when a rule was added. The cloud provider's own firewall
    is out of reach from here; the owner has to open the port there."""
    close_firewall()
    rule = '%d/tcp' % port
    if quiet('/usr/bin/systemctl', 'is-active', 'firewalld').returncode == 0:
        if quiet('/usr/bin/firewall-cmd', '--query-port=' + rule).returncode == 0: return None
        if quiet('/usr/bin/firewall-cmd', '--add-port=' + rule).returncode: return None
        quiet('/usr/bin/firewall-cmd', '--permanent', '--add-port=' + rule)
        atomic(OPENED_PORT, ('firewalld %d\n' % port).encode(), 0o644); return 'firewalld'
    status = quiet('/usr/sbin/ufw', 'status')
    if status.returncode == 0 and 'Status: active' in status.stdout:
        if re.search(r'(?m)^%s\s+ALLOW' % re.escape(rule), status.stdout): return None
        if quiet('/usr/sbin/ufw', 'allow', rule).returncode: return None
        atomic(OPENED_PORT, ('ufw %d\n' % port).encode(), 0o644); return 'ufw'
    return None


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
        raise ValueError('有连续观察任务在运行，没有改动')
    update.package_workers_idle()
    jobs = Path('/var/lib/donghuang-repair-control/jobs')
    if any(json.loads(f.read_bytes()).get('state') in ('running', 'backed_up') for f in jobs.glob('*/receipt.json')):
        raise ValueError('有修复任务还没结束，没有改动')


def terminal():
    if not sys.stdout.isatty():
        raise ValueError('令牌只在终端里显示，免得留在日志里。请登录服务器后运行 sudo donghuang')


def show_key():
    terminal()
    key, _ = credentials()
    if request(update.console_port(), 'config', key)[0] != 200:
        raise ValueError('这个令牌登录不了，没有显示。请看 sudo donghuang logs')
    print(key)


def rotate(custom=False):
    terminal()
    if not sys.stdin.isatty(): raise ValueError('请从交互终端更换密钥')
    new = secrets.token_hex(32)
    if custom:
        new = valid_key(getpass.getpass('输入新令牌，32 位以上，输入时不显示：').encode('utf-8'))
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
        print('令牌已经换好，旧的不能再用，打开着的控制台要重新登录。新令牌：\n' + new)


def check_port(port):
    update.port_config(port)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        # As the service itself binds: closed connections of a removed install
        # hold the address for a minute, a program that listens does not share it.
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try: probe.bind(('0.0.0.0', port))
        except OSError: raise ValueError('端口 %d 已经被别的程序占用，请换一个。想知道是谁在用：sudo ss -ltnp' % port) from None


def proxy_naming(port):
    """A web server configuration that sends visitors to this port, or None."""
    left = 4000
    for top in ('/etc/nginx','/etc/apache2','/etc/httpd','/etc/caddy','/etc/haproxy','/www/server/nginx/conf','/www/server/panel/vhost'):
        for folder, _, names in os.walk(top):
            for name in names:
                path = Path(folder, name); left -= 1
                if left < 0: return None
                try:
                    if path.stat().st_size < 1 << 20 and re.search(rb'(?:127\.0\.0\.1|localhost):%d\b' % port, path.read_bytes()): return path
                except OSError: continue
    return None


def restart_console(port):
    ctl('daemon-reload'); ctl('restart', UNIT); healthy(port, 150)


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
        proxy = None if proxy_reviewed else proxy_naming(old)
        if proxy:
            raise ValueError('%s 把访问转到了现在的端口 %d。改端口后要把那里也改成 %d，确认能改就运行 sudo donghuang port %d --proxy-reviewed' % (proxy,old,new,new))
        before = drop.read_bytes() if drop.exists() else None
        drop.parent.mkdir(mode=0o755, exist_ok=True)
        try:
            atomic(drop, update.port_config(new).encode(), 0o644); restart_console(new)
        except (Exception, KeyboardInterrupt) as err:
            try:
                if before is None: drop.unlink(missing_ok=True)
                else: atomic(drop, before, 0o644)
                restart_console(old)
            except Exception: raise ValueError('端口切换失败且旧端口恢复未能验证；请检查主服务日志') from None
            raise ValueError('新端口未生效，已恢复并验证旧端口 %d' % old) from err
        if console_settings()['remote']: open_firewall(new)
        print('端口已经改成 %d。' % new)
        if console_settings()['remote']: print('别忘了在云服务器的安全组（或防火墙）里放行 TCP %d，原来的 %d 可以关掉。' % (new, old))
        addresses(new)


def set_web(remote):
    """Open the console to other machines, or close it again."""
    with ExitStack() as stack:
        mutation_guard(stack)
        port = update.console_port(); healthy(port); now = console_settings()
        entrance = now['entrance'] or new_entrance()
        if now['remote'] != remote:
            before = CONSOLE.read_bytes() if CONSOLE.exists() else None
            save_console(remote, entrance)
            try: restart_console(port)
            except (Exception, KeyboardInterrupt) as err:
                if before is None: CONSOLE.unlink(missing_ok=True)
                else: save_console(now['remote'], now['entrance'])
                restart_console(port)
                raise ValueError('没有改成，已经恢复原样。原因请看 sudo donghuang logs') from err
        if not remote:
            close_firewall()
            print('公网访问已经关掉，现在只能从这台服务器自己或 SSH 转发打开。安全组里放行的 %d 端口也可以关掉。' % port); tunnel(port); return
        opened = open_firewall(port)
        if opened: print('已在服务器的防火墙（%s）放行 %d 端口。' % (opened, port))
        login(port)


def set_entrance(value):
    settings = console_settings()
    if value is None: value = new_entrance()
    if not ENTRANCE.fullmatch(value): raise ValueError('安全入口用 6 到 32 个字母、数字、下划线或横线')
    with ExitStack() as stack:
        mutation_guard(stack)
        port = update.console_port(); healthy(port)
        save_console(settings['remote'], value); restart_console(port)
    print('安全入口已经换好，旧地址打不开了。')
    if settings['remote']: addresses(port)
    else: print('现在没有打开公网访问，打开后才会用到它：sudo donghuang web on')


def unrecorded_programs(audit):
    """One line naming programs older than the kernel's first recording, or None."""
    rows = audit.get('unrecorded')
    if not isinstance(rows, list): return None
    return '、'.join('%s（%d 个进程）' % (row['program'], row['processes']) for row in rows[:32]
        if isinstance(row, dict) and re.fullmatch(r'[A-Za-z0-9_.+:@-]{1,64}', str(row.get('program')))
        and type(row.get('processes')) is int) or None


UNRECORDED = ('这些程序在系统审计打开之前就在运行，它们写文件和对外连接暂时看不到：%s。'
    '不用现在处理，下次重启它们或重启服务器以后就看得到了。')
WEB_PROGRAM = re.compile(r'nginx|httpd|apache2|php-fpm[0-9.]*')


def web_masters():
    """Main processes of web servers and PHP pools that belong to this host itself."""
    own = os.stat('/proc/self/ns/pid').st_ino; rows = []
    for folder in Path('/proc').iterdir():
        if not folder.name.isdigit(): continue
        try:
            words = (folder / 'cmdline').read_bytes().split(b'\0'); title = words[0].decode()
            name = os.path.basename(os.readlink(folder / 'exe'))
            if not WEB_PROGRAM.fullmatch(name) or (folder / 'ns/pid').stat().st_ino != own or folder.stat().st_uid != 0: continue
            path = Path(os.readlink(folder / 'exe')); info = path.stat(); running = (folder / 'exe').stat()
            # The program on disk must be the one running, and only root's to change.
            if (info.st_dev, info.st_ino) != (running.st_dev, running.st_ino) or info.st_uid != 0 or info.st_mode & 0o022: continue
            environment = dict(row.split('=', 1) for row in (folder / 'environ').read_bytes().decode().split('\0') if '=' in row)
            if name == 'nginx' and title.startswith('nginx: master process'):
                rows.append((int(folder.name), 'Nginx', None, signal.SIGHUP, environment))
            elif name.startswith('php-fpm') and (found := re.fullmatch(r'php-fpm: master process \((/[^()]+)\)\s*', title)):
                rows.append((int(folder.name), 'PHP', [str(path), '-t', '-y', found[1]], signal.SIGUSR2, environment))
            elif name in ('httpd', 'apache2'):
                parent = (folder / 'stat').read_text().rsplit(')', 1)[1].split()[1]
                if os.path.basename(os.readlink('/proc/%s/exe' % parent)) == name: continue
                named = [word.decode() for index, word in enumerate(words[1:], 1) if word in (b'-f', b'-d') or words[index-1] in (b'-f', b'-d')]
                rows.append((int(folder.name), 'Apache', [str(path), *named, '-t'], signal.SIGUSR1, environment))
        except (OSError, ValueError, IndexError):
            continue
    return rows


def reload_web():
    """Workers started before auditing was on are never recorded. A reload gives
    the sites new ones without stopping them, as saving a site setting does."""
    try: older = {row['program'] for row in json.loads(SENSORS.read_text()).get('unrecorded') or []}
    except (OSError, ValueError, TypeError, KeyError): return []
    if not any(WEB_PROGRAM.fullmatch(name) for name in older): return []
    done = []
    for number, label, check, sign, environment in web_masters():
        # A pool that cannot read its configuration would not come back.
        if check and subprocess.run(check, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30).returncode: continue
        try: os.kill(number, sign)
        except OSError: continue
        if label not in done: done.append(label)
    if done:
        time.sleep(3); quiet('/usr/bin/systemctl', 'start', 'donghuang-audit-refresh.service')
    return done


def audit_delivery(port, key):
    _, sensors = read_diagnostic(port, 'v1/sensors', key)
    state = diagnostic_object(sensors.get('audit_delivery')).get('state')
    return state if state in ('received','waiting','missing','unknown') else None


def audit_socket():
    rows = ctl('show', AUDIT_SOCKET, '-p', 'LoadState,ActiveState,UnitFileState').splitlines()
    return dict(row.split('=', 1) for row in rows if '=' in row)


def install_audit_tools():
    """For a server that was set up before the installer brought these along."""
    code = '. "$1"; read_platform; mapfile -t missing < <(audit_package); packages "${missing[@]}"'
    subprocess.run(['/bin/bash', '-c', code, 'bash', str(HERE / 'bootstrap.sh')], check=False, timeout=900)
    rules, own = AUDIT_RULES / '99-donghuang-host.rules', HERE / '99-donghuang-host.rules'
    if AUDIT_RULES.is_dir() and own.is_file() and not os.path.lexists(rules): atomic(rules, own.read_bytes(), 0o640)
    quiet('/usr/sbin/augenrules', '--load')
    quiet('/usr/bin/systemctl', 'enable', '--now', 'donghuang-audit-refresh.timer')


def enable_audit():
    """Let journald receive audit records. Whoever types the command wants this."""
    if not AUDIT_RULES.is_dir() or not Path('/usr/sbin/auditctl').exists():
        install_audit_tools()
        if not AUDIT_RULES.is_dir() or not Path('/usr/sbin/auditctl').exists():
            raise ValueError('系统审计工具没有装上，原因看上面几行。装好后再运行一次本命令')
    socket_state = audit_socket()
    if socket_state.get('LoadState') != 'loaded':
        raise ValueError('这个系统没有可用的审计接收单元（%s），或者被管理员停用了。没有改动' % AUDIT_SOCKET)
    if socket_state.get('ActiveState') != 'active':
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
            atomic(OPENED_AUDIT, b'', 0o644)
        if audit_socket().get('ActiveState') != 'active':
            raise ValueError('审计接收没有启动起来。请看 systemctl status ' + AUDIT_SOCKET)
        quiet('/usr/bin/systemctl', 'start', 'donghuang-audit-refresh.service')
        print('系统审计已打开。系统日志会变多一些，命令的参数也会记进去，所以不要把密码写在命令里。')
    reloaded = reload_web()
    if reloaded: print('已让 %s 重新加载一次，网站没有停。' % '、'.join(reloaded))
    port = update.console_port(); key, _ = credentials()
    print('正在等第一条记录，最多两分钟…')
    deadline = time.monotonic() + 130
    while (state := audit_delivery(port, key)) != 'received' and time.monotonic() < deadline: time.sleep(5)
    if state != 'received':
        raise ValueError('审计已打开，但东皇钟还没收到记录。过几分钟再运行 sudo donghuang doctor 看看')
    print('东皇钟已经收到审计记录。')
    _, sensors = read_diagnostic(port, 'v1/sensors', key)
    older = unrecorded_programs(diagnostic_object(sensors.get('audit_health')))
    if older: print(UNRECORDED % older)


def ssh_target():
    """Address and port of the SSH session in use, as far as it can be told."""
    fields = os.environ.get('SSH_CONNECTION', '').split()
    try:
        if len(fields) == 4 and 0 < int(fields[3]) < 65536: return ipaddress.ip_address(fields[2]), int(fields[3])
    except ValueError: pass
    return None, 22


def public_address():
    """The IPv4 address this server is reached at from outside, or None."""
    here, _ = ssh_target()
    if here and here.version == 4 and here.is_global: return str(here)
    # Behind a cloud provider's NAT the server itself does not know. This page
    # tells every visitor the address they come from; nothing is sent to it.
    seen = quiet('/usr/bin/curl', '--disable', '--silent', '--ipv4', '--proto', '=https', '--max-time', '6', '--max-filesize', '4096', 'https://safe.anyroute.top/cdn-cgi/trace', timeout=10)
    found = re.search(r'(?m)^ip=([0-9.]{7,15})$', seen.stdout or '')
    try: return found[1] if found and ipaddress.IPv4Address(found[1]).is_global else None
    except ValueError: return None


def inside_address():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            # Nothing is sent: this only asks which address would be used.
            probe.connect(('192.0.2.1', 9)); return probe.getsockname()[0]
    except OSError: return None


def addresses(port):
    entrance = console_settings()['entrance']
    outside, inside = public_address(), inside_address()
    print('  公网：https://%s:%d/%s' % (outside or '服务器公网IP', port, entrance))
    if inside and inside != outside: print('  内网：https://%s:%d/%s' % (inside, port, entrance))


def tunnel(port):
    user = os.environ.get('SUDO_USER') or 'root'
    if not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.-]{0,31}', user): user = 'root'
    here, number = ssh_target()
    host = str(here) if here and here.is_global else '服务器公网IP'
    print('在自己电脑上运行下面这行，窗口留着别关：\n   ssh %s-N -L %d:127.0.0.1:%d %s@%s' % ('' if number == 22 else '-p %d ' % number, port, port, user, host))
    print('再用电脑上的浏览器打开 http://127.0.0.1:%d' % port)


def login(port):
    """Everything needed to get in, like the panel command people already know."""
    settings = console_settings()
    if settings['remote']:
        print('\n打开控制台：')
        print(' 1. 先去云服务器的控制台，在「安全组」（有的叫「防火墙」）里放行 TCP 端口 %d' % port)
        print(' 2. 用浏览器打开（最后那一段是安全入口，少了它只会看到 404）：')
        addresses(port)
        print('    浏览器会提示证书不受信任：证书是这台服务器自己做的，点「高级」再点「继续」就行')
        print(' 3. 填管理令牌：', end='')
    else:
        print('\n打开控制台：现在只能从这台服务器自己或 SSH 转发打开。'); tunnel(port)
        print('不想用 SSH，想直接用浏览器打开 IP 地址：sudo donghuang web on')
        print('管理令牌：', end='')
    if sys.stdout.isatty(): show_key()
    else: print('在服务器终端里运行 sudo donghuang 查看')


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


def diagnostic_list(value):
    return value if isinstance(value, list) else []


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


def diagnostic_snapshot(port, names=False):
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
        # Reached only from this server, so there is no outside visitor to miss.
        report['sites_local'] = sum(site.get('log_state') == 'local' for site in sites)
        report['sites_partial'] = sum(site.get('log_state') == 'partial' for site in sites)
        unread = [site for site in sites if site.get('watched') is not True and site.get('log_state') != 'local']
        report['sites_unread'] = len(unread)
        if names:
            report['unread'] = [(str((diagnostic_list(site.get('names')) or ['没有名字的网站'])[0])[:80], site.get('log_state')) for site in unread]
    gaps = sensors.get('web_surface_gaps')
    report['site_gaps'] = len(gaps) if isinstance(gaps,list) else None
    if pid() != identity:
        return {'schema':1, 'service_changed':True, 'readiness':{'ready':False,'checks':{}}}
    return report


def diagnostic_notes(report):
    """Exit code, what the owner has to do, and what is only good to know."""
    act, know = [], []
    ready = report['readiness']['ready'] and report.get('version_matches')
    if not ready:
        act.append('东皇钟没有正常运行，或者刚启动还没看完一遍。等一分钟再查；还不行就看 sudo donghuang logs')
    if 'channel_failures' not in report:
        act.append('有些情况没有读到，下面不完整。请看 sudo donghuang logs')
        return 2, act, know
    failures = report['channel_failures']
    if any(failures.values()):
        act.append('有记录没能写进磁盘，先看看磁盘是不是满了')
    if any(value is None for value in failures.values()):
        know.append('有文件通道没有返回写入计数')
    free = report.get('data_free_bytes')
    if free is None or free < 2000000000 or report.get('free_inodes') == 0:
        act.append('磁盘剩余空间不足 2 GB，或者读不到。空间满了，新的记录就存不下来')
    if report.get('audit_received') is False or report.get('audit_active') is not True:
        act.append('系统审计没有接上，网站被写后门、被执行命令现在看不到。运行 sudo donghuang enable-audit 接上')
    if report.get('audit_lost'):
        know.append('系统忙的时候丢过 %d 条审计记录（开机以来的总数）' % report['audit_lost'])
    elif report.get('audit_active') is True and report.get('audit_lost') is None:
        know.append('没有读到审计记录丢没丢')
    lag = report.get('journal_lag_seconds')
    if lag is None or lag >= 30:
        know.append('系统日志读得慢了 %s，服务器忙的时候会这样' % ('多少不清楚' if lag is None else '%d 秒' % lag))
    if report.get('audit_unrecorded'):
        know.append(UNRECORDED % report['audit_unrecorded'])
    for field, label in (('kernel_events','程序启动'),('file_integrity','系统文件变化')):
        if not report.get(field): act.append('没有在看%s，原因请看 sudo donghuang logs' % label)
    if not report.get('service_logs'):
        know.append('没有找到数据库、邮件这类服务的日志。没装这些服务就不用管')
    sites = report.get('sites')
    if sites is None or report.get('site_gaps') is None:
        act.append('网站的情况没有读到，请到控制台「资产漏洞」里看')
    else:
        if report.get('sites_unread'): act.append('有 %d 个网站的访问日志没有读到，这些网站被扫描时看不到。请在网站设置里打开访问日志' % report['sites_unread'])
        if report.get('sites_partial'): know.append('有 %d 个网站只记了一部分访问，没记的那部分看不到' % report['sites_partial'])
        if not sites: know.append('没有发现网站。服务器上有网站的话，请到控制台「资产漏洞」里看')
        if report['site_gaps']: know.append('有 %d 处网站配置没有完全看懂，请到控制台「资产漏洞」里看' % report['site_gaps'])
    capacity = report.get('vulnerability_snapshot') or {}
    if capacity.get('state') in ('unreadable','write_failed'):
        act.append('漏洞扫描的结果没能保存或读取，请到控制台「资产漏洞」里重新扫一次')
    elif capacity.get('state') == 'not_scanned':
        know.append('漏洞还没扫完第一遍，过一会儿就有结果')
    elif capacity.get('state') != 'available' or not all(capacity.get(k) for k in ('logical_bytes','stored_bytes','write_limit_bytes','read_limit_bytes','item_limit')):
        know.append('漏洞扫描结果的大小没有读全')
    if capacity.get('near_limit'):
        act.append('漏洞记录已经用到上限的 90%，请先在控制台导出一份')
    if capacity.get('requires_extended_reader'):
        know.append('漏洞记录超过 128 MiB，退回旧版本前要确认旧版本读得了')
    if report.get('mode') is None or report.get('autonomy_enabled') is None or report.get('emergency_enabled') is None:
        know.append('封禁和自主处置的开关没有读全，请到控制台「设置」里看')
    if report.get('emergency_enabled'):
        know.append('紧急停服是开着的：确认服务器被攻破、情况严重时，会自动停掉出问题的服务')
    if report.get('autonomy_enabled') and not report.get('autonomy_effective'):
        act.append('自主处置打开了但没有生效，请到控制台「设置」里看原因')
    if not ready: return 2, act, know
    return (1 if act else 0), act, know


def size(value):
    if value is None: return '没有读到'
    return '%.1f GB' % (value / 1e9) if value >= 1e9 else '%d MB' % (value / 1e6)


def doctor(machine):
    try:
        report = diagnostic_snapshot(update.console_port(), names=not machine)
    except (ValueError, TypeError, OSError, RuntimeError, subprocess.SubprocessError, http.client.HTTPException):
        report = {'schema':1, 'readiness':{'ready':False, 'checks':{}}}
    code, act, know = diagnostic_notes(report)
    if machine:
        report.update(exit_code=code, notes=act, information=know)
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
        return code
    def line(good, text): print(' %s %s' % ({True:'✓',False:'✗'}.get(good, '?'), text))
    print('东皇钟 %s · 运行情况' % (report.get('installed') or ''))
    line(bool(report['readiness']['ready'] and report.get('version_matches')), '主程序')
    if 'channel_failures' in report:
        line(report['kernel_events'], '看着新启动的程序')
        line(report['file_integrity'], '看着系统文件有没有被改')
        received = report.get('audit_received')
        line(received if report.get('audit_active') is True else False, '系统审计：' + {True:'正在收记录',False:'没有收到记录'}.get(received, '刚打开，还在等第一条记录'))
        sites, local, rest = (report.get(key) for key in ('sites', 'sites_local', 'sites_unread'))
        if sites is None: line(None, '网站：没有读到')
        elif not sites: line(None, '网站：没有发现')
        else:
            parts = [text % count for text, count in (('%d 个在读访问日志',sites-local-rest),('%d 个只在本机用，不用看',local),('%d 个没有读到',rest)) if count]
            line(not rest, '网站：发现 %d 个，%s' % (sites, '，'.join(parts)))
            for name, state in report.get('unread', [])[:12]:
                print('     没有读到：%s（%s）' % (''.join(c for c in name if c.isprintable()), {'disabled':'访问日志关着'}.get(state, '没找到正在写的日志')))
        line(report.get('data_free_bytes') is not None and report['data_free_bytes'] >= 2000000000, '磁盘剩余：' + size(report.get('data_free_bytes')))
        mode = {'observe':'只提醒，不封','enforce':'自动封禁攻击者的地址'}.get(report.get('mode'), '没有读到')
        ai = {True:'开着',False:'关着'}.get(report.get('autonomy_enabled'), '没有读到')
        print('   发现攻击时：%s；AI 自主处置：%s。在控制台「设置」里改' % (mode, ai))
    if act:
        print('\n有 %d 件事需要你处理：' % len(act))
        for number, note in enumerate(act, 1): print(' %d. %s' % (number, note))
    else: print('\n没有需要你处理的事。')
    if know:
        print('\n顺便说一下，不用处理：')
        for note in know: print(' · ' + note)
    return code


def status():
    port = update.console_port(); healthy(port)
    ready = readiness(port)['ready']
    print('东皇钟 %s 正在运行，端口 %d，%s' % (VERSION.read_text().strip(), port,
        '一切正常。' if ready else '但有检查没有通过，请运行 sudo donghuang doctor'))
    if console_settings()['remote']: print('可以从公网打开，要用安全入口。')
    else: print('只能从这台服务器自己或 SSH 转发打开。想直接用 IP 地址打开：sudo donghuang web on')
    print('登录地址、令牌、换端口、升级，都在这里：sudo donghuang')


def welcome():
    """The end of a first installation: finish the job, then say how to get in."""
    port = update.console_port()
    print('正在启动，第一次要先把这台服务器看一遍，一般一分钟以内…', flush=True)
    healthy(port, 150); ready = settled(port, 60)['ready']
    done = []
    if OPENED_AUDIT.exists(): done.append('打开了系统审计。网站被写后门、被执行命令，靠它才看得到')
    if audit_socket().get('ActiveState') == 'active':
        reloaded = reload_web()
        if reloaded: done.append('让 %s 重新加载了一次，网站没有停' % '、'.join(reloaded))
    if console_settings()['remote']:
        opened = open_firewall(port)
        if opened: done.append('在服务器自己的防火墙（%s）里放行了 %d 端口' % (opened, port))
    print('\n东皇钟 %s 装好了%s' % (VERSION.read_text().strip(), '。' if ready else '，但还有检查没通过，过一分钟运行 sudo donghuang doctor 看看。'))
    if done:
        print('安装时替你做了这些：')
        for text in done: print(' · ' + text)
    print('现在发现攻击只提醒，不封任何人。想自动封，登录后在「设置」里打开。')
    login(port)
    print('\n忘了地址或令牌、换端口、升级、卸载前检查，都运行这一个命令：sudo donghuang')


def show_logs():
    path = Path('/var/lib/donghuang-host/diagnostics/agent.log')
    if path.is_symlink() or not path.is_file():
        print('还没有运行日志。启动时的情况：sudo journalctl -u donghuang-host -n 30')
        return
    with path.open('rb') as stream:
        stream.seek(0, 2)
        size = stream.tell()
        stream.seek(max(0, size - (128 << 10)))
        lines = stream.read(128 << 10).decode('utf-8', 'replace').splitlines()[-100:]
    print('最近 100 行运行日志：')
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
    parser.add_argument('command', nargs='?', choices=['login','status','doctor','key','reset-key','set-key','entrance','port','web','enable-audit','update','logs','welcome'],
        help='不写就打开菜单。login 登录地址和令牌；doctor 检查运行情况；web on|off 公网访问；entrance 换安全入口；port 换端口；reset-key 换令牌')
    parser.add_argument('value', nargs='?', help='port 的端口、web 的 on 或 off、entrance 的新入口')
    parser.add_argument('--json', action='store_true', help='仅用于 doctor：输出不含日志正文和主机标识的固定字段')
    parser.add_argument('--yes', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--proxy-reviewed', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.geteuid() != 0: raise ValueError('请在前面加上 sudo 再运行：sudo donghuang')
    cmd, value = args.command, args.value
    if args.json and cmd != 'doctor':parser.error('--json 仅用于 doctor')
    if args.yes and cmd != 'enable-audit':parser.error('--yes 仅用于 enable-audit')
    if value is not None and cmd not in ('port','web','entrance'): parser.error('多余的参数：' + value)
    if args.proxy_reviewed and cmd != 'port': parser.error('--proxy-reviewed 仅用于 port')
    if cmd is None and not sys.stdin.isatty(): cmd = 'status'
    if cmd is None:
        settings = console_settings()
        print('东皇钟 %s\n 1  查看登录地址和令牌\n 2  检查运行情况\n 3  换安全入口\n 4  换令牌（随机）\n 5  换令牌（自己设）\n 6  换端口\n 7  %s公网访问\n 8  升级到最新版\n 9  看运行日志\n 0  退出' % (VERSION.read_text().strip(), '关闭' if settings['remote'] else '打开'))
        cmd = {'1':'login','2':'doctor','3':'entrance','4':'reset-key','5':'set-key','6':'port','7':'web','8':'update','9':'logs','0':'exit'}.get(input('输入数字：').strip())
        if cmd is None: raise ValueError('没有这一项')
        if cmd == 'web': value = 'off' if settings['remote'] else 'on'
        if cmd == 'entrance': value = input('新的安全入口，直接回车就随机生成一个：').strip().strip('/') or None
    if cmd == 'exit': return
    if cmd == 'login':
        port = update.console_port(); healthy(port); login(port)
    elif cmd == 'status': status()
    elif cmd == 'welcome': welcome()
    elif cmd == 'key': show_key()
    elif cmd in ('set-key','reset-key'): rotate(cmd == 'set-key')
    elif cmd == 'port':
        value = value or input('新端口（1024–65535）：').strip()
        if not re.fullmatch(r'[1-9][0-9]{3,4}', value): raise ValueError('端口要写 1024 到 65535 之间的数字')
        change_port(int(value), args.proxy_reviewed)
    elif cmd == 'web':
        if value not in ('on','off'): raise ValueError('打开公网访问：sudo donghuang web on；关闭：sudo donghuang web off')
        set_web(value == 'on')
    elif cmd == 'entrance': set_entrance(value.strip('/') if value else None)
    elif cmd == 'update': os.execl('/bin/bash','bash',str(HERE / 'bootstrap.sh'))
    elif cmd == 'logs': show_logs()
    elif cmd == 'enable-audit': enable_audit()
    elif cmd == 'doctor': raise SystemExit(doctor(args.json))


if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, RuntimeError, EOFError, subprocess.SubprocessError, http.client.HTTPException) as e:
        sys.exit('东皇钟：' + str(e))
