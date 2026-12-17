#!/usr/bin/env python3
"""Root-owned release channel populated only by the forced SSH identity."""
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import tempfile

ROOT = Path('/var/lib/donghuang-releases')
VERSION = re.compile(r'v(0|[1-9][0-9]{0,5})[.](0|[1-9][0-9]{0,5})[.](0|[1-9][0-9]{0,5})')
HASH = re.compile(r'[0-9a-f]{64}')
LOCAL_REPO = 'local'


def public_repository(entry):
    """The installed bootstrap is the only source of the signed channel ID."""
    if entry.is_symlink() or not entry.is_file() or entry.stat().st_size > 64 << 10:
        return ''
    declarations = re.findall(rb"(?m)^readonly RELEASE_REPOSITORY='([^']*)'$", entry.read_bytes())
    if len(declarations) != 1:
        return ''
    value = declarations[0]
    if not re.fullmatch(rb'[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}', value):
        return ''
    owner = value.split(b'/')[0]
    if owner.endswith(b'-') or b'--' in owner or value.endswith(b'.git'):
        return ''
    return value.decode('ascii')


PUBLIC_REPO = public_repository(Path(__file__).with_name('bootstrap.sh'))


def repository(public):
    if public and not PUBLIC_REPO:
        raise ValueError('此构建未绑定签名下载仓，请核实安装入口或使用本地包')
    return PUBLIC_REPO if public else LOCAL_REPO


def release_url(repo, tag):
    version(tag)
    if repo == LOCAL_REPO:
        return ''
    if not PUBLIC_REPO or repo != PUBLIC_REPO:
        raise ValueError('发布频道不匹配，请重新核实下载来源')
    return 'https://github.com/' + repo + '/releases/tag/' + tag

def updater():
    spec = importlib.util.spec_from_file_location('donghuang_updater', Path(__file__).with_name('update.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def version(value):
    match = VERSION.fullmatch(value) if isinstance(value, str) else None
    if not match or len(value) > 50:
        raise ValueError('仅接受正式版本 v主版本.次版本.修订号')
    return tuple(map(int, match.groups()))

def installed_version(value):
    # Source builds can be migrated, but must never be offered as an update.
    suffix = '-local.1'
    local = isinstance(value,str) and value.endswith(suffix)
    return (*version(value[:-len(suffix)] if local else value), 0 if local else 1)


def arch():
    value = {'x86_64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(platform.machine())
    if not value:
        raise ValueError('不支持的处理器架构')
    return value

def atomic(path, value, gid=None):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix='.next-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as out:
            json.dump(value, out, ensure_ascii=False)
            out.flush()
            os.fsync(out.fileno())
            if gid is not None:
                os.fchown(out.fileno(), 0, gid)
                os.fchmod(out.fileno(), 0o640)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)

def stage(archive, expected, public=False):
    import fcntl
    repo = repository(public)
    if not HASH.fullmatch(expected):
        raise ValueError('更新包校验和格式无效')
    ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (ROOT / 'stage.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        update = updater()
        if archive.stat().st_size > 128 << 20 or update.digest(archive) != expected:
            raise ValueError('更新包校验失败')
        if shutil.disk_usage(ROOT).free < archive.stat().st_size + (320 << 20):
            raise ValueError('没有足够空间暂存并校验更新包')
        with tempfile.TemporaryDirectory(prefix='.verify-', dir=ROOT) as tmp:
            package = update.unpack(archive, Path(tmp))
            candidate = (package / 'VERSION').read_text().strip()
            version(candidate)
            if public and (version(candidate) < (0, 2, 0) or public_repository(package/'bootstrap.sh') != repo):
                raise ValueError('签名包的版本或下载仓与本机发布频道不匹配')
            if (package / 'ARCH').read_text().strip() != arch():
                raise ValueError('更新包架构不匹配')
        manifest_path = ROOT / 'latest.json'
        if manifest_path.exists():
            old = json.loads(manifest_path.read_text())
            if version(candidate) < version(old['version']):
                raise ValueError('拒绝把发布频道降级到旧版本')
            if candidate == old['version'] and expected != old['sha256']:
                raise ValueError('相同版本对应不同内容；请发布新版本号')
        destination = ROOT / (expected + '.tar.gz')
        if not destination.exists():
            temporary = ROOT / (expected + '.next')
            with archive.open('rb') as src, temporary.open('wb') as dst:
                shutil.copyfileobj(src, dst)
                dst.flush(); os.fsync(dst.fileno())
            os.replace(temporary, destination)
        if update.digest(destination) != expected:
            raise ValueError('本机暂存包已损坏')
        manifest = {'version': candidate, 'sha256': expected, 'arch': arch(),
                    'repository': repo, 'synced_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    'release_url': release_url(repo, candidate)}
        atomic(manifest_path, manifest)
        return manifest

def candidate(public=False):
    manifest = json.loads((ROOT / 'latest.json').read_text())
    if not isinstance(manifest, dict) or not isinstance(manifest.get('sha256'), str) or not isinstance(manifest.get('version'), str):
        raise ValueError('发布频道元数据无效')
    version(manifest.get('version'))
    value = manifest.get('sha256', '')
    repo = repository(public)
    if not HASH.fullmatch(value) or manifest.get('arch') != arch() or manifest.get('repository') != repo:
        raise ValueError('发布频道元数据不匹配')
    if manifest.get('release_url') != release_url(repo, manifest['version']) or (public and version(manifest['version']) < (0, 2, 0)):
        raise ValueError('发布记录与当前下载仓或最低版本不匹配')
    archive = ROOT / (value + '.tar.gz')
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size > 128 << 20:
        raise ValueError('本机更新包不存在或格式异常')
    if updater().digest(archive) != value:
        raise ValueError('本机更新包校验失败')
    # Only expose the metadata the current console understands. Older records
    # may contain unrelated pipeline data; never copy it to the agent view.
    return {key: manifest[key] for key in ('version','sha256','arch','repository','release_url','synced_at') if key in manifest}, archive
