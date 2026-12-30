#!/usr/bin/env python3
"""One timer invocation, one bounded console request, no arbitrary execution."""
import datetime
from contextlib import contextmanager
import fcntl
import grp
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path('/var/lib/donghuang-update-control')
REQUEST = Path('/var/lib/donghuang-host/update-request.json')
TOKEN = Path('/var/lib/donghuang-host/admin.token')
INSTALLED = Path('/usr/local/share/donghuang-host/VERSION')
REPAIR = Path('/var/lib/donghuang-repair-control/jobs')
GID = None
AGENT_UID = None
spec = importlib.util.spec_from_file_location('release_store', Path(__file__).with_name('release-store.py'))
store = importlib.util.module_from_spec(spec)
spec.loader.exec_module(store)

def now():
    return datetime.datetime.now(datetime.timezone.utc)

def request_time(value):
    # Go time.Time emits RFC3339Nano with 0–9 fractional digits. Python 3.10
    # accepts only 3 or 6; normalize precision without widening the age guard.
    match=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)',value,re.ASCII) if isinstance(value,str) else None
    if not match:raise ValueError('更新确认时间格式无效')
    fraction=(match[2] or '').ljust(6,'0')[:6]
    return datetime.datetime.fromisoformat(match[1]+'.'+fraction+('+00:00' if match[3]=='Z' else match[3]))

def save(name, data):
    store.atomic(ROOT / name, data, GID)
    if name == 'status.json' and data.get('kind') == 'apply' and data.get('state') != 'waiting':
        store.atomic(ROOT / 'last-upgrade.json', data, GID)

def load(path):
    try: return json.loads(path.read_text())
    except FileNotFoundError: return {}

def api(route, authenticated=False):
    if authenticated:
        import runpy
        menu = runpy.run_path(str(Path(__file__).with_name('console-admin.py')))
        key, _ = menu['credentials']()
        status, value = menu['request'](store.updater().console_port(), route, key, body=True)
        if status != 200: raise ValueError('更新助手未能通过管理认证')
        return value
    request = urllib.request.Request('http://127.0.0.1:%d/api/' % store.updater().console_port() + route)
    opener = store.updater().console_opener()
    with opener.open(request, timeout=5) as response:
        return json.loads(response.read(32769))

def read_agent_file(path):
    try: fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError: return None
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != AGENT_UID or info.st_size > 4096:
            raise ValueError('更新请求文件身份或大小无效')
        return json.loads(f.read(4097))

def read_request():
    request = read_agent_file(REQUEST)
    if request is None: return None
    if not isinstance(request, dict) or set(request) - {'id','kind','created','current','version','sha256','confirm','interrupt_observation','observations'}:
        raise ValueError('更新请求字段无效')
    if not re.fullmatch('[0-9a-f]{32}', request.get('id','')) or request.get('kind') not in ('check','apply'):
        raise ValueError('更新请求身份无效')
    return request

def observers():
    result = subprocess.run(['systemctl','list-units','--type=service','--state=active','--no-legend','--plain','--no-pager'], capture_output=True, text=True, timeout=10, check=True)
    return [line.split()[0] for line in result.stdout.splitlines() if line.split() and re.fullmatch('donghuang-host-observe-[A-Za-z0-9_-]+[.]service',line.split()[0])]

def file_bytes(path):
    if path.is_symlink(): return 0
    if path.is_file(): return path.stat().st_size
    total = 0
    if path.is_dir():
        for directory, _, names in os.walk(path, followlinks=False):
            for name in names:
                p = Path(directory) / name
                if not p.is_symlink() and p.is_file(): total += p.stat().st_size + 4096
    return total

def disk_check():
    update = store.updater()
    size = sum(file_bytes(Path(p)) for p in update.PATHS)
    backup = update.BACKUPS
    backup.mkdir(parents=True, exist_ok=True, mode=0o700)
    required = size + max(size // 4, 128 << 20)
    devices = {}
    for path, amount in [(backup, required), (Path('/usr/local'), 300 << 20), (Path('/tmp'), 300 << 20)]:
        device = path.stat().st_dev
        previous = devices.get(device, (path, 0))
        devices[device] = (path, previous[1] + amount)
    for path, amount in devices.values():
        if shutil.disk_usage(path).free < amount:
            raise ValueError('备份或安装文件系统空间不足：需要至少 %d 字节，可用 %d 字节' % (amount,shutil.disk_usage(path).free))
    return {'backup_bytes': size, 'required_free_bytes': required, 'available_bytes': shutil.disk_usage(backup).free}

def manifest_stamp():
    try:
        info=(store.ROOT/'latest.json').lstat()
        return [info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns]
    except FileNotFoundError:
        return None


def sync_channel(progress=None):
    # Stream the installer's download line so the job says how far it is.
    proc = subprocess.Popen(['/bin/bash', str(INSTALLED.with_name('bootstrap.sh')), '--sync-channel'],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    lines, deadline = [], time.monotonic() + 3600
    def reader():
        for line in proc.stdout:
            lines.append(line)
            if progress:
                text = line.strip()
                m = re.match(r'^(\d+)%\s+([\d.]+) / ([\d.]+) MB\s+(\S+ \S+)(.*)$', text)
                try:
                    if m: progress('正在下载安装包 {0}%（{1} / {2} MB，{3}）'.format(m[1], m[2], m[3], m[4]))
                    elif text.startswith('系统：'): progress('正在从 GitHub 获取签名清单')
                except OSError: pass
    import threading
    t = threading.Thread(target=reader, daemon=True); t.start()
    while t.is_alive():
        t.join(0.25)
        if time.monotonic() > deadline: proc.kill(); raise subprocess.TimeoutExpired('bootstrap', 3600)
    return proc.wait(), ''.join(lines)

def inspect_channel(refresh=False, progress=None):
    public = INSTALLED.with_name('public-channel').is_file()
    source = '本地安装包'
    if public:
        source = 'GitHub 签名发行' if store.PUBLIC_REPO else '签名发行未绑定，已停止在线检查'
    channel = {'checked_at': now().isoformat(), 'source': source,
               'binding': store.PUBLIC_REPO if public else store.LOCAL_REPO,
               'manifest_stamp': manifest_stamp()}
    try:
        repo = store.repository(public)
        if public and refresh:
            code, output = sync_channel(progress)
            if code: raise ValueError('公开发行频道检查失败：' + (output.strip()[-220:] or '请检查网络后重试'))
            parts = output.splitlines()[-1].split() if output else []
            if len(parts)!=4 or parts[0]!='CHANNEL' or not store.HASH.fullmatch(parts[2]) or parts[3]!=store.arch(): raise ValueError('签名检查结果不完整')
            if store.version(parts[1]) < (0,2,0):raise ValueError('版本低于公开发行下限')
            if parts[1]==INSTALLED.read_text().strip():
                channel['candidate']={'version':parts[1],'sha256':parts[2],'arch':parts[3],'repository':repo,'release_url':store.release_url(repo,parts[1])}
                save('channel.json',channel); return channel
        candidate, _ = store.candidate(public=public)
        if public and refresh and (candidate['version'], candidate['sha256']) != (parts[1], parts[2]):
            raise ValueError('签名清单与当前暂存包不一致，请重新检查')
        channel.update(candidate=candidate, disk=disk_check(), observations=observers())
    except FileNotFoundError:
        channel['error'] = '尚未取得签名包，请检查更新' if public else '没有本地暂存包。自建版本请先核对来源和摘要，再使用本机更新器。'
    except (ValueError, OSError, subprocess.SubprocessError) as err:
        channel['error'] = str(err)[:350]
    save('channel.json', channel)
    return channel

class WaitingForWork(Exception):
    pass

def repair_idle():
    updater = store.updater()
    try: updater.package_workers_idle(REPAIR)
    except updater.PackageWorkerBusy as exc: raise WaitingForWork('正在等待软件包维护作业结束并保存回执') from exc
    for request in (REQUEST.parent/'repair-jobs').glob('*/request.json'):
        if not (REPAIR/request.parent.name/'receipt.json').is_file():
            raise WaitingForWork('已有修复作业在排队，结束后自动升级')
    for receipt in REPAIR.glob('*/receipt.json'):
        if load(receipt).get('state') in ('running','backed_up'):
            raise WaitingForWork('业务修复正在执行，结束后自动升级')

def reconcile(status,exitcode=None):
    # Never replay an install after an interruption. Its independently written
    # updater receipt must identify this job, and the actual process must agree.
    if status.get('phase')=='ending_observation':
        with decision_lock():
            status.update(state='waiting',phase='draining',wait_observers_naturally=True,stage='观察交接曾中断，未调用安装程序，等待观察自然结束')
            save('status.json',status)
        return
    try:receipt = load(store.updater().RECEIPT)
    except (OSError,ValueError):receipt={}
    if not isinstance(receipt,dict):receipt={}
    if receipt.get('job_id') == status['id'] and receipt.get('state') == 'installed':
        try:
            if exitcode in (None,0) and api('health').get('version') == status.get('version') and api('ready').get('ready'):
                status.update(state='installed', stage='升级成功，运行版本与健康检查均已确认', backup=receipt.get('backup'))
            else: status.update(state='interrupted', error='安装回执存在，但实际运行状态不一致，请检查服务后重新核验')
        except Exception: status.update(state='interrupted', error='升级助手中断，无法确认运行状态；未自动重试安装')
    elif receipt.get('job_id') == status['id'] and receipt.get('state') in ('automatically_rolled_back','rollback_failed'):
        status.update(state=receipt['state'], backup=receipt.get('backup'), error='升级失败，请查看已保留的安装回执')
    elif receipt.get('job_id')==status['id'] and receipt.get('state')=='failed':status.update(state='failed',backup=receipt.get('backup'),error='升级执行失败，请查看安装回执；未自动重试')
    else: status.update(state='interrupted', error='升级助手或主机中断，结果尚未确认；未自动重试安装')
    status['finished_at'] = now().isoformat()
    save('status.json', status)

def external_receipt():
    # Initial bootstrap and operator CLI installs use the same verified updater,
    # but have no console job. Expose their actual completion without inventing
    # a console submission or trusting VERSION instead of the running process.
    path = store.updater().RECEIPT
    receipt = load(path)
    if receipt.get('job_id') or receipt.get('state') != 'installed': return
    checksum = receipt.get('archive_sha256', '')
    if not store.HASH.fullmatch(checksum): return
    finished = datetime.datetime.fromtimestamp(path.stat().st_mtime, datetime.timezone.utc).isoformat()
    previous = load(ROOT/'last-upgrade.json')
    if previous.get('finished_at', '') >= finished: return
    try:
        if api('health').get('version') != receipt.get('version'): return
    except (OSError, ValueError): return
    save('last-upgrade.json', {'id':'external-'+checksum[:16], 'kind':'apply', 'state':'installed',
         'source':'deployment_pipeline_or_cli', 'version':receipt['version'], 'sha256':checksum,
         'finished_at':finished, 'backup':receipt.get('backup'),
         'stage':'发布流水线或命令行安装完成，运行版本已核对'})

@contextmanager
def decision_lock():
    # Root owns the parent. The Go agent takes the same inode only to request
    # cancellation. No model calls, scans, or backups run while it is held.
    fd=os.open(ROOT/'decision.lock',os.O_RDONLY|os.O_CREAT|os.O_NOFOLLOW,0o640)
    try:
        st=os.fstat(fd)
        if GID is not None and st.st_gid!=GID: os.fchown(fd,0,GID)
        if stat.S_IMODE(st.st_mode)!=0o640: os.fchmod(fd,0o640)
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally: os.close(fd)

def terminal(status,state,detail,error=None):
    status.update(state=state,stage=detail,finished_at=now().isoformat())
    if error: status['error']=str(error)[:350]
    save('status.json',status)

def stop_waiting(status):
    # Caller holds decision_lock. Only this worker publishes terminal state.
    cancel=read_agent_file(REQUEST.with_name('update-cancel.json'))
    if cancel is not None:
        if not isinstance(cancel,dict) or set(cancel)!={'id'} or not re.fullmatch('[0-9a-f]{32}',str(cancel.get('id',''))):
            raise ValueError('取消意向无法核对，未开始安装')
        if cancel['id']==status['id']:
            terminal(status,'cancelled','已取消排队，没有开始安装');return True
    veto=read_agent_file(REQUEST.with_name('update-expired.json'))
    if veto is not None and (not isinstance(veto,dict) or set(veto)!={'id'} or not re.fullmatch('[0-9a-f]{32}',str(veto.get('id','')))):raise ValueError('预约到期记录无效，未开始安装')
    if (veto or {}).get('id')==status['id'] or now()>=request_time(status['expires_at']):
        terminal(status,'expired','等待已满 24 小时，没有开始安装；可在合适时重新预约');return True
    return False

def same_target(status):
    # Metadata only while busy; verify complete archive before dispatch.
    m=load(store.ROOT/'latest.json')
    if m.get('version')!=status['version'] or m.get('sha256')!=status['sha256']:
        raise ValueError('已确认的发布包被撤下或已改变，未替换为其他版本')
    if INSTALLED.read_text().strip()!=status['current']: raise ValueError('磁盘版本与原确认不一致，未安装')

def advance_waiting(status):
    try:
        with decision_lock():
            if stop_waiting(status): return
        same_target(status)
        try:guard=api('v1/updates/guard',True)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:raise WaitingForWork('正在等待主服务恢复，尚未确认可以升级') from exc
        if guard.get('id')!=status['id'] or guard.get('current')!=status['current']:raise ValueError('运行版本或任务编号已变化，未安装')
        if guard.get('ready') is not True:
            labels=guard.get('blockers') or [];reason='；'.join(x[:64] for x in labels[:4] if isinstance(x,str))
            raise WaitingForWork(reason or '正在等待已开始的主机任务结束')
        def observation_units():
            units=observers()
            if units and (status.get('wait_observers_naturally') or not status.get('interrupt_observation') or not set(units).issubset(status.get('observations',[]))):
                raise WaitingForWork('连续观察尚未结束，结束后自动升级')
            return units
        observation_units();repair_idle()
        candidate,archive=store.candidate(public=INSTALLED.with_name('public-channel').is_file())
        if candidate['version']!=status['version'] or candidate['sha256']!=status['sha256']:raise ValueError('已确认的发布包摘要或版本不一致，未安装')
        disk_check()
        units=observation_units()
        with (store.ROOT/'stage.lock').open('a') as channel_lock:
            fcntl.flock(channel_lock,fcntl.LOCK_SH)
            with decision_lock():
                if stop_waiting(status):return
                same_target(status)
                # Dispatch fence. After this write neither a crash nor another
                # timer tick can replay the install or report it as cancelled.
                status.update(state='installing',phase='ending_observation' if units else 'dispatch',stage='正在结束已获准的观察' if units else '正在备份、安装并检查健康；控制台将短暂重连')
                save('status.json',status)
        if units:
            save('observation-interruption.json',{'job_id':status['id'],'units':units,'time':now().isoformat(),'reason':'管理员确认升级并结束这些观察，原证据保留'})
            try:subprocess.run(['systemctl','stop',*units],check=True,timeout=30)
            except (OSError,subprocess.SubprocessError):pass  # a transient unit may already have exited
            # Re-read before dispatch: a failed stop is harmless only if the
            # observation actually ended. Never stop a newly appeared unit.
            with (store.ROOT/'stage.lock').open('a') as channel_lock:
                fcntl.flock(channel_lock,fcntl.LOCK_SH)
                with decision_lock():
                    if stop_waiting(status):return
                    same_target(status)
                    if observers():
                        status.update(state='waiting',phase='draining',wait_observers_naturally=True,stage='仍有连续观察在运行，等待自然结束后自动升级');save('status.json',status);return
                    status.update(phase='dispatch',stage='正在备份、安装并检查健康；控制台将短暂重连');save('status.json',status)
        with (ROOT/'last-install.log').open('w') as log:
            result=subprocess.run(['/usr/local/bin/donghuang-update','--archive',str(archive),'--sha256',status['sha256'],'--job-id',status['id']],stdout=log,stderr=subprocess.STDOUT)
        reconcile(status,result.returncode)
    except WaitingForWork as reason:
        with decision_lock():
            if stop_waiting(status):return
            if status.get('stage')!=str(reason):status['stage']=str(reason);save('status.json',status)
    except Exception as err:
        if status['state']=='installing':reconcile(status);return
        with decision_lock():
            # A cancellation accepted during slow preflight wins before dispatch.
            try:
                if stop_waiting(status):return
            except (OSError,ValueError):pass
            terminal(status,'failed','未开始安装',err)

def execute(request):
    previous=load(ROOT/'status.json')
    if previous.get('state')=='waiting':advance_waiting(previous);return
    if previous.get('state')=='installing':reconcile(previous);return
    if not request:return
    if previous.get('id')==request['id']:
        if previous.get('state')=='checking':terminal(previous,'interrupted','检查被中断，未自动重放')
        return
    status={'id':request['id'],'kind':request['kind'],'started_at':now().isoformat()}
    try:
        age=(now()-request_time(request['created'])).total_seconds()
        if not 0<=age<120:raise ValueError('更新确认未及时受理，未开始安装')
        if request['kind']=='check':
            status.update(state='checking',stage='校验发布频道与升级条件');save('status.json',status)
            last=[time.monotonic(), status.get('stage')]
            def progress(stage):
                if stage==last[1] or time.monotonic()-last[0]<2: return
                last[0]=time.monotonic(); last[1]=stage; status['stage']=stage; save('status.json',status)
            channel=inspect_channel(refresh=True, progress=progress)
            if channel.get('error'):raise ValueError(channel['error'])
            terminal(status,'checked','已检查本机同步的发布频道');return
        units=request.get('observations',[])
        if (request.get('confirm') is not True or not store.HASH.fullmatch(str(request.get('sha256','')))
                or (*store.version(request.get('version')),1)<=store.installed_version(request.get('current'))):raise ValueError('确认无效或目标不是更新版本')
        if (not isinstance(units,list) or len(units)>16 or any(not isinstance(u,str) or not re.fullmatch(r'donghuang-host-observe-[\w-]+\.service',u,re.ASCII) for u in units)
                or not isinstance(request.get('interrupt_observation',False),bool) or bool(units)!=request.get('interrupt_observation',False)):
            raise ValueError('确认的连续观察清单无效，未安装')
        status.update(request,state='waiting',expires_at=(now()+datetime.timedelta(hours=24)).isoformat(),stage='已排队，正在核对现有任务')
        same_target(status)
        with decision_lock():save('status.json',status)
    except Exception as err:
        terminal(status,'failed','预检未通过，未开始安装',err);return
    advance_waiting(status)

def finish_watch_install():
    """Complete the legacy handover only after the updater published success."""
    pending=INSTALLED.with_name('pending-update-watch')
    status_path=ROOT/'watch-status.json'
    if not pending.exists():
        status_path.unlink(missing_ok=True)
        return
    version=pending.read_text().strip()
    prior=load(status_path)
    if prior.get('version')==version and now().timestamp()<prior.get('retry_after_unix',0):return
    try:
        if install_pending_watch(pending,version):status_path.unlink(missing_ok=True)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        # This optional watcher has its own receipt. The already-processed job
        # and its errors remain unchanged; the independent timer stays enabled.
        retry=now()+datetime.timedelta(minutes=5)
        save('watch-status.json',{'state':'degraded','version':version,'detail':str(exc)[:240],
             'retry_after':retry.isoformat(),'retry_after_unix':retry.timestamp()})

def install_pending_watch(pending,version):
    import fcntl
    with open('/run/donghuang-update.lock','a') as guard:
        try:fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return
        receipt=load(store.updater().RECEIPT)
        if receipt.get('state')!='installed' or receipt.get('version')!=version or version!=INSTALLED.read_text().strip():return
        name='donghuang-update-control.path'; unit=Path('/etc/systemd/system')/name
        source=INSTALLED.with_name(name).read_bytes()
        with tempfile.NamedTemporaryFile(dir=unit.parent) as tmp:
            tmp.write(source);tmp.flush();os.fchmod(tmp.fileno(),0o644)
            try:os.link(tmp.name,unit)
            except FileExistsError:
                info=unit.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or info.st_size!=len(source) or unit.read_bytes()!=source:raise ValueError('同名更新监视器不是本次安装的程序，未覆盖')
        for args in (['daemon-reload'],['enable','--now',name]):subprocess.run(['/usr/bin/systemctl',*args],timeout=25,check=True)
        manifest=INSTALLED.with_name('installed-files.sha256');previous=manifest.read_bytes()
        line=hashlib.sha256(source).hexdigest().encode()+b'  etc/systemd/system/donghuang-update-control.path\n'
        if line not in previous.splitlines(keepends=True):
            with tempfile.NamedTemporaryFile(dir=manifest.parent,delete=False) as tmp:
                staging=Path(tmp.name)
                try:tmp.write(previous+line);tmp.flush();os.fsync(tmp.fileno());os.replace(staging,manifest)
                finally:staging.unlink(missing_ok=True)
        pending.unlink()
        return True


def main():
    import fcntl
    global GID, AGENT_UID
    if os.geteuid() != 0: raise SystemExit('Run as root')
    os.umask(0o077)
    # The installer creates a local service account. Read it without waking
    # NSS/SSSD on every idle timer activation; remote identities retain NSS.
    identity_spec=importlib.util.spec_from_file_location('update_local_identity',Path(__file__).with_name('repair_policy.py'))
    identity=importlib.util.module_from_spec(identity_spec);identity_spec.loader.exec_module(identity)
    account=identity.local_account('donghuang-host')
    GID = identity.local_group('donghuang-host').gr_gid
    AGENT_UID = account.pw_uid
    ROOT.mkdir(parents=True,exist_ok=True,mode=0o750)
    os.chown(ROOT,0,GID); os.chmod(ROOT,0o750)
    with (ROOT/'worker.lock').open('a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: return
        began=time.monotonic()
        with decision_lock():pass  # publish cancellation capability before heartbeat
        save('ready.json',{'time':now().isoformat(),'request_path':str(REQUEST),'queue_protocol':1})
        active=load(ROOT/'status.json')
        execute(None if active.get('state') in ('waiting','installing') else read_request())
        status = load(ROOT/'status.json')
        if status.get('state') in ('checking','installing'): reconcile(status)
        # Notice a newly synchronized package without making the user click.
        channel = load(ROOT/'channel.json')
        # Do not display a cached link or offer a job from a former channel.
        # Invalid legacy manifests must not cause a rewrite every timer tick.
        public = INSTALLED.with_name('public-channel').is_file()
        binding = store.PUBLIC_REPO if public else store.LOCAL_REPO
        changed = channel.get('binding') != binding
        staged = not public and channel.get('manifest_stamp') != manifest_stamp()
        if status.get('state')!='waiting' and (changed or staged):inspect_channel()
        external_receipt()
        finish_watch_install()
        if time.monotonic()-began >= 2:
            save('ready.json',{'time':now().isoformat(),'request_path':str(REQUEST),'queue_protocol':1})

if __name__ == '__main__': main()
