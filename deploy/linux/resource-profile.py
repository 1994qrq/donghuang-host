#!/usr/bin/env python3
"""Install the host unit and its memory profile without taking over shared audit input."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

MARKER = "# Managed by Donghuang host installer; local overrides take precedence.\n"
DROPIN = Path("/etc/systemd/system/donghuang-host.service.d/10-donghuang-resources.conf")
HOST_UNIT = Path("/etc/systemd/system/donghuang-host.service")
AUDIT_SOCKET = 'systemd-journald-audit.socket'


def wants_audit(previous, requested):
    if requested:
        return True
    # A disabled input must stay disabled. Some EL systems have a static
    # socket with no sockets.target link: keep a working older installation's
    # boot dependency there. Leave ordinary enabled units to the OS.
    if not any(line.startswith('Wants=') and AUDIT_SOCKET in line[6:].split()
               for line in previous.splitlines()):
        return False
    result = subprocess.run(
        ['systemctl', 'show', AUDIT_SOCKET, '--no-pager', '-p', 'LoadState,ActiveState,UnitFileState'],
        capture_output=True, text=True, timeout=15)
    properties = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    if properties.get('LoadState') in ('not-found', 'masked'):
        return False
    result.check_returncode()
    if not properties.get('LoadState') or not properties.get('ActiveState'):
        raise RuntimeError('无法核实原有 journal 审计接收状态')
    return (properties.get('LoadState') == 'loaded' and properties.get('ActiveState') == 'active'
            and properties.get('UnitFileState') == 'static')


def install_unit(template, requested):
    if os.geteuid() != 0:
        raise RuntimeError('服务单元必须由 root 安装')
    if HOST_UNIT.is_symlink() or (HOST_UNIT.exists() and not HOST_UNIT.is_file()):
        raise RuntimeError('请核对已有主服务单元的文件类型')
    previous = HOST_UNIT.read_text(encoding='utf8') if HOST_UNIT.exists() else ''
    body = template.read_text(encoding='utf8')
    if body.count('[Unit]\n') != 1:
        raise RuntimeError('主服务单元模板有误')
    if wants_audit(previous, requested):
        body = body.replace('[Unit]\n', '[Unit]\nWants=' + AUDIT_SOCKET + '\n', 1)
    fd, tmp = tempfile.mkstemp(prefix='.donghuang-host-', dir=HOST_UNIT.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf8') as stream:
            stream.write(body)
            os.fchmod(stream.fileno(), 0o644)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, HOST_UNIT)
    finally:
        Path(tmp).unlink(missing_ok=True)


def profile(total_bytes):
    if total_bytes < 2 << 30:
        maximum = 256 << 20
    elif total_bytes < 4 << 30:
        maximum = 512 << 20
    elif total_bytes < 8 << 30:
        maximum = 1 << 30
    else:
        maximum = min(4 << 30, max(2 << 30, total_bytes * 30 // 100))
    high = maximum * 7 // 8
    go_limit = maximum * 3 // 4
    return maximum, high, go_limit


def total_memory():
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            value = int(line.split()[1]) * 1024
            if value > 0:
                return value
    raise RuntimeError("无法读取主机总内存")


def render(maximum, high, go_limit):
    def mib(value):
        return value // (1 << 20)
    return (MARKER + "[Service]\n"
            f"MemoryHigh={mib(high)}M\n"
            f"MemoryMax={mib(maximum)}M\n"
            f"Environment=GOMEMLIMIT={mib(go_limit)}MiB\n")


def install():
    if os.geteuid() != 0:
        raise RuntimeError("资源配置器必须由 root 运行")
    DROPIN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if DROPIN.exists() and not DROPIN.read_text().startswith(MARKER):
        print("保留未标记的管理员资源覆盖文件：" + str(DROPIN))
        return
    maximum, high, go_limit = profile(total_memory())
    fd, temporary = tempfile.mkstemp(prefix=".donghuang-resources-", dir=str(DROPIN.parent), text=True)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(render(maximum, high, go_limit))
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, DROPIN)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    print(f"资源预算：MemoryMax={maximum // (1 << 20)}MiB MemoryHigh={high // (1 << 20)}MiB GOMEMLIMIT={go_limit // (1 << 20)}MiB")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--install", action="store_true")
    group.add_argument("--install-unit", nargs=2, metavar=('UNIT', 'REQUEST_AUDIT'))
    args = parser.parse_args()
    if args.install_unit:
        template, requested = args.install_unit
        if requested not in ('true', 'false'):
            parser.error('REQUEST_AUDIT must be true or false')
        install_unit(Path(template), requested == 'true')
    elif args.install:
        install()
    else:
        print(render(*profile(total_memory())), end="")
