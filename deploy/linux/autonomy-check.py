#!/usr/bin/env python3
"""Bounded, deterministic checks selected by an administrator.

Executed as the independent verification account, never as the AI or root.
Inputs are immutable root-owned manifests; no response/file contents are printed.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import selectors
import socket
import stat
import subprocess
import sys
import time
import urllib.parse
import urllib.request

MAX_DOCUMENT = 4 << 20
MAX_RESPONSE = 64 << 10
MAX_SOURCE = 1 << 20
SYNTAX_KINDS = ('json', 'toml', 'python_ast', 'node_syntax', 'php_lint')
UNIT = re.compile(r'[A-Za-z0-9_.@:-]{1,180}\.service')


def read_regular(value, limit, protected=False):
    path = Path(value)
    if not path.is_absolute() or '..' in path.parts or '\x00' in str(path):
        raise ValueError('check path must be absolute without parent traversal')
    # O_PATH needs traversal, not directory-list permission. Shared parents are
    # intentionally 0711; only each verifier's own scope directory is readable.
    fd = os.open('/', os.O_PATH | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            nxt = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
            if protected:
                info = os.fstat(fd)
                if info.st_uid != 0 or info.st_mode & 0o022:
                    raise ValueError('check manifest directory is not root protected')
        leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    finally:
        os.close(fd)
    with os.fdopen(leaf, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('check input is not a bounded regular file')
        if protected and (info.st_uid != 0 or info.st_mode & 0o022):
            raise ValueError('check manifest is not root protected')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError('check input exceeds read budget')
        after=os.fstat(stream.fileno())
        if (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError('check input changed during read')
        return data


def expected_hashes():
    value=os.environ.get('DONGHUANG_VERIFY_FILE_HASHES')
    if value is None:return {}
    if len(value)>64<<10:raise ValueError('verification context exceeds budget')
    parsed=json.loads(value)
    if not isinstance(parsed,dict) or len(parsed)>100 or any(not isinstance(k,str) or not k.startswith('/') or not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v) for k,v in parsed.items()):
        raise ValueError('invalid execution verification context')
    return parsed


def strict_package(data):
    def unique(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError('ambiguous duplicate package key')
            result[key]=value
        return result
    def invalid_constant(value):
        raise ValueError('non-JSON package constant')
    text=data.decode('utf-8')
    if text.startswith('\ufeff'):raise ValueError('UTF-8 BOM is not accepted by the strict JSON check')
    return json.loads(text,object_pairs_hook=unique,parse_constant=invalid_constant)


def javascript_mode(path, workspace):
    path,workspace=Path(path),Path(workspace)
    if not workspace.is_absolute() or workspace not in path.parents:
        raise ValueError('syntax target is outside workspace')
    if path.suffix=='.mjs':return 'module'
    if path.suffix=='.cjs':return 'commonjs'
    if path.suffix!='.js':raise ValueError('unsupported JavaScript file extension')
    current=path.parent
    while True:
        if current.name=='node_modules':
            raise ValueError('JavaScript package type is outside the node_modules boundary')
        try:
            package=strict_package(read_regular(str(current/'package.json'),MAX_SOURCE))
        except FileNotFoundError:
            package=None
        if package is not None:
            if not isinstance(package,dict) or package.get('type') not in ('module','commonjs'):
                raise ValueError('JavaScript requires an explicit nearest package type')
            return package['type']
        if current==workspace:break
        current=current.parent
    raise ValueError('JavaScript package type was not confirmed inside workspace')


def syntax_limits(node, timeout):
    # V8 reserves a large inaccessible address cage. Bound writable data/heap
    # independently instead of pretending a tiny RLIMIT_AS can start Node.
    resource.setrlimit(resource.RLIMIT_AS, ((2<<40) if node else (256<<20),)*2)
    resource.setrlimit(resource.RLIMIT_DATA, ((192<<20) if node else (128<<20),)*2)
    resource.setrlimit(resource.RLIMIT_CPU, (timeout+1,timeout+1))
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0,0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64,64))
    resource.setrlimit(resource.RLIMIT_NPROC, (64,64))


def syntax_run(argv, data, timeout, node=False, expected_output=None):
    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent'}
    # Stay in the outer verifier's process group so its timeout also kills us.
    process=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                             cwd='/',env=env,preexec_fn=lambda:syntax_limits(node,timeout))
    deadline=time.monotonic()+timeout
    sent=0
    output=bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            os.set_blocking(process.stdin.fileno(),False)
            os.set_blocking(process.stdout.fileno(),False)
            selector.register(process.stdin,selectors.EVENT_WRITE)
            selector.register(process.stdout,selectors.EVENT_READ)
            while selector.get_map():
                if time.monotonic()>deadline:raise ValueError('syntax check exceeded time budget')
                for key,_ in selector.select(min(.05,max(0,deadline-time.monotonic()))):
                    if key.fileobj is process.stdin:
                        if sent==len(data):
                            selector.unregister(process.stdin);process.stdin.close()
                            continue
                        try:sent+=os.write(process.stdin.fileno(),data[sent:sent+8192])
                        except BlockingIOError:continue
                        except BrokenPipeError:
                            selector.unregister(process.stdin);process.stdin.close()
                    else:
                        chunk=os.read(process.stdout.fileno(),4096)
                        if chunk:
                            if expected_output is None:raise ValueError('syntax parser unexpectedly produced output')
                            output.extend(chunk)
                            if len(output)>4096:raise ValueError('syntax parser output exceeds budget')
                        else:selector.unregister(process.stdout)
            if process.wait(timeout=max(.01,deadline-time.monotonic()))!=0 or sent!=len(data):
                raise ValueError('syntax check failed')
            if expected_output is not None and not re.fullmatch(expected_output,bytes(output).strip()):
                raise ValueError('syntax parser did not confirm the checked input')
    finally:
        if process.poll() is None:process.kill()
        process.wait()
        process.stdin.close();process.stdout.close()


def source_syntax(item, data, timeout):
    if item['kind']=='php_lint':
        executable=item.get('executable')
        if not isinstance(executable,str) or not executable.startswith('/'):
            raise ValueError('missing pinned PHP executable')
        syntax_run([executable,'-n','-l'],data,timeout,expected_output=rb'No syntax errors detected in (?:Standard input code|-)')
        return
    if item['kind']=='python_ast':
        executable=item.get('executable',sys.executable)
        if not isinstance(executable,str) or not executable.startswith('/'):
            raise ValueError('missing pinned Python executable')
        syntax_run([executable,'-I','-S','-c','import sys; compile(sys.stdin.buffer.read(),"<donghuang-check>","exec",dont_inherit=True)'],data,timeout)
        return
    mode=javascript_mode(item['path'],item['workspace'])
    if mode!=item.get('module_type'):raise ValueError('JavaScript module type changed since authorization')
    executable=item.get('executable')
    if not isinstance(executable,str) or not executable.startswith('/'):
        raise ValueError('missing pinned Node executable')
    syntax_run([executable,'--max-old-space-size=32','--max-semi-space-size=1','--jitless',
                '--check','--input-type='+mode],data,timeout,True)
    if javascript_mode(item['path'],item['workspace'])!=mode:
        raise ValueError('JavaScript module type changed during verification')


def local_address(value):
    if value not in ('127.0.0.1', '::1') or not ipaddress.ip_address(value).is_loopback:
        raise ValueError('only explicit local loopback targets are supported')
    return value


def health_url(value):
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError('invalid health URL')
    url = urllib.parse.urlsplit(value)
    local_address(url.hostname)
    if url.scheme not in ('http', 'https') or url.username is not None or url.password is not None or url.query or url.fragment:
        raise ValueError('health URL must be local HTTP(S), without credentials, query or fragment')
    if any(c in urllib.parse.unquote(url.path) for c in ('\r', '\n', '\x00', '\\')):
        raise ValueError('invalid health URL path')
    port = url.port or (443 if url.scheme == 'https' else 80)
    if not 1 <= port <= 65535:
        raise ValueError('invalid health port')
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('health redirects are not followed')


def check(item, hashes=None):
    kind = item.get('kind')
    timeout = item.get('timeout_seconds', 5)
    if type(timeout) is not int or not 1 <= timeout <= 10:
        raise ValueError('invalid check timeout')
    if kind in SYNTAX_KINDS:
        data = read_regular(item['path'], MAX_SOURCE if kind in ('python_ast','node_syntax') else MAX_DOCUMENT)
        before=hashlib.sha256(data).hexdigest()
        expected=(hashes or {}).get(item['path'])
        if expected is not None and before!=expected:
            raise ValueError('checked buffer is not the execution postimage')
        if kind == 'json':
            strict_package(data)
        elif kind == 'toml':
            try:
                import tomllib
            except ImportError:
                raise ValueError('TOML checks require a Python runtime with tomllib')
            tomllib.loads(data.decode('utf-8'))
        else:source_syntax(item,data,timeout)
        if hashlib.sha256(read_regular(item['path'],MAX_SOURCE if kind in ('python_ast','node_syntax') else MAX_DOCUMENT)).hexdigest()!=before:
            raise ValueError('syntax target changed during verification')
    elif kind in ('nginx_config','apache_config'):
        executable=item.get('executable')
        if not isinstance(executable,str) or not executable.startswith('/'):
            raise ValueError('missing pinned configuration checker')
        data=read_regular(item['path'],MAX_DOCUMENT)
        before=hashlib.sha256(data).hexdigest()
        argv=[executable,'-t','-q','-c',item['path']] if kind=='nginx_config' else [executable,'-t','-f',item['path']]
        result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                              timeout=timeout,cwd='/',env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent'})
        if result.returncode:raise ValueError('installed server configuration check failed')
        if hashlib.sha256(read_regular(item['path'],MAX_DOCUMENT)).hexdigest()!=before:
            raise ValueError('server configuration changed during verification')
    elif kind == 'tcp':
        address = local_address(item.get('address', '127.0.0.1'))
        port = item.get('port')
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('invalid health port')
        with socket.create_connection((address, port), timeout=timeout):
            pass
    elif kind == 'http':
        url = health_url(item.get('url'))
        expected = item.get('status', 200)
        contains = item.get('contains', '')
        if type(expected) is not int or not 200 <= expected <= 299 or not isinstance(contains, str) or len(contains.encode()) > 256:
            raise ValueError('invalid HTTP health criterion')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        request = urllib.request.Request(url, headers={'User-Agent': 'Donghuang-Authorized-Health-Check'}, method='GET')
        with opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_RESPONSE + 1)
            if response.status != expected or len(body) > MAX_RESPONSE or contains.encode() not in body:
                raise ValueError('HTTP health criterion not satisfied')
    elif kind == 'systemd':
        unit = item.get('unit', '')
        if not UNIT.fullmatch(unit):
            raise ValueError('invalid health service')
        result = subprocess.run(['/usr/bin/systemctl', 'is-active', '--', unit], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
        if result.returncode or result.stdout.strip() != b'active':
            raise ValueError('configured service is not active')
    else:
        raise ValueError('unsupported check type')


def main():
    parser = argparse.ArgumentParser(description='Run administrator-selected deterministic checks')
    parser.add_argument('manifest')
    args = parser.parse_args()
    config = json.loads(read_regular(args.manifest, 256 << 10, True))
    if config.get('version') != 1 or not isinstance(config.get('checks'), list) or not 1 <= len(config['checks']) <= 32:
        raise ValueError('invalid check manifest')
    hashes=expected_hashes()
    syntax_paths={item.get('path') for item in config['checks'] if item.get('kind') in SYNTAX_KINDS}
    if syntax_paths and any(p not in syntax_paths for p in hashes):
        raise ValueError('execution postimage lacks a matching syntax check')
    for item in config['checks']:
        check(item,hashes)
    print('DONGHUANG_CHECK_OK')


if __name__ == '__main__':
    try:
        main()
    except PermissionError:
        print('permission denied while reading an administrator-selected check target', file=sys.stderr)
        sys.exit(3)
    except Exception as error:
        # Do not print parser exceptions, URLs, filenames or response bodies:
        # they may contain application data. The root receipt names the check.
        print('authorized check failed: ' + type(error).__name__, file=sys.stderr)
        sys.exit(2)
