"""Run Donghuang's built-in replay with synthetic records and disposable state."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


def sample(path):
    # TEST-NET addresses, fictitious users. No SSH server or client is involved.
    end = time.time_ns() // 1_000
    records = [f'Failed password for demo from 203.0.113.24 port {40000+i} ssh2' for i in range(9)]
    records.append('Accepted publickey for demo from 203.0.113.24 port 40100 ssh2')
    records.append('Accepted publickey for operator from 192.0.2.7 port 40200 ssh2')
    with path.open('x', encoding='utf-8') as log:
        for i, message in enumerate(records):
            item = {'__CURSOR': f'demo-{i}', '__REALTIME_TIMESTAMP': str(end - (len(records)-i)*2_000_000),
                    '_UID': '0', '_COMM': 'sshd', '_SYSTEMD_UNIT': 'ssh.service', 'MESSAGE': message}
            print(json.dumps(item), file=log)


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, help='a trusted Linux build; default: build from this checkout')
    parser.add_argument('--port', type=int, default=18883, help='loopback port, default: 18883')
    args = parser.parse_args()
    if not sys.platform.startswith('linux') or os.geteuid() == 0:
        parser.error('Use an unprivileged Linux account. 请在 Linux 上使用普通用户运行。')
    if not 1024 <= args.port <= 65535:
        parser.error('Choose a port from 1024 to 65535.')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='donghuang-demo-') as folder:
        root = Path(folder).resolve()
        if args.binary is None:
            binary = root/'donghuang'
            source = Path(__file__).resolve().parents[1]
            subprocess.run(['go', 'build', '-trimpath', '-o', binary, './cmd/donghuang'], cwd=source, check=True,
                           env=dict(os.environ, CGO_ENABLED='0', GOWORK='off', GOTOOLCHAIN='local', GOPROXY='off'))
        else:
            binary = args.binary.resolve(strict=True)
        state = root/'state'
        state.mkdir(mode=0o700)
        config = root/'host.json'
        config.write_text(json.dumps({'mode': 'observe', 'vulnerabilities': {'enabled': False, 'online': False}}))
        sample(root/'events.jsonl')
        address = f'127.0.0.1:{args.port}'
        # Do not inherit credentials, proxy settings or an installed agent's environment.
        env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'LANG': 'C.UTF-8', 'TMPDIR': str(root)}
        command = [binary, '--replay', root/'events.jsonl', '--config', config, '--data', state,
                   '--root', root, '--listen', address]
        with subprocess.Popen(command, cwd=root, env=env, start_new_session=True,
                              stderr=subprocess.PIPE, text=True, encoding='utf-8', errors='replace') as child:
            def stop(*_):
                raise KeyboardInterrupt
            signal.signal(signal.SIGTERM, stop)
            signal.signal(signal.SIGHUP, stop)
            try:
                print('Replay only / 仅离线回放 · Ctrl+C to exit / 退出', flush=True)
                for line in child.stderr:
                    if 'http://' + address in line and str(state/'admin.token') in line:
                        print('Open / 打开: http://' + address, flush=True)
                        print('Temporary token file / 临时令牌文件:', state/'admin.token', flush=True)
                    else:
                        print(line, end='', file=sys.stderr, flush=True)
                return child.wait()
            except KeyboardInterrupt:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                return 0


if __name__ == '__main__':
    raise SystemExit(run())
