"""Typed installed-package upgrades in a bounded, independent root worker.

No caller-controlled argv, repository changes, downgrade, erase or generic rollback.
The worker is a sibling systemd unit; it does not enlarge repair-control's cgroup.
"""
import argparse
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import selectors
import signal
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import repair_host
import repair_policy

STATE = Path('/var/lib/donghuang-repair-control')
_rules_bytes = Path(__file__).with_name('repair-package-rules.json').read_bytes()
POLICY_SHA = hashlib.sha256(_rules_bytes).hexdigest()
RULES = json.loads(_rules_bytes.decode('utf-8'))
NAME = re.compile(RULES['name'])
VERSION = re.compile(RULES['version_pattern'])
CORE = re.compile(RULES['protected'])
MAX_PACKAGES = RULES['max_packages']
ENV = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C','HOME':'/root',
       'DEBIAN_FRONTEND':'noninteractive','NEEDRESTART_MODE':'l','APT_LISTCHANGES_FRONTEND':'none'}
WORKER_SECONDS = 2400
TIMEOUT = WORKER_SECONDS+180
INSTALL_SECONDS = 900
VERIFY_SECONDS = 180
OUTPUT_LIMIT = 2 << 20
OUTPUT_TAIL = 64 << 10


class CommandOutput(str):
    def __new__(cls, text, digest, size, returncode, truncated, stream_complete=True, term_sent=False, kill_sent=False):
        value=str.__new__(cls,text)
        value.sha256,value.size,value.returncode,value.truncated=digest,size,returncode,truncated
        value.stream_complete,value.term_sent,value.kill_sent=stream_complete,term_sent,kill_sent
        return value

    def audit(self):
        return {'sha256':self.sha256,'bytes':self.size,'returncode':self.returncode,
                'truncated':self.truncated,'tail':str(self)[-OUTPUT_TAIL:],'stream_complete':self.stream_complete,
                'sha256_scope':'captured_stream','term_sent':self.term_sent,'kill_sent':self.kill_sent}


def _run(argv, timeout=60, allowed=(0,), allow_large_output=False, mutation=False, audit_path=None):
    # Always drain output. A verbose maintainer script must not cause dpkg to be
    # killed or fill the disk. Keep a bounded tail and hash the complete stream.
    process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                             env=ENV,cwd='/',start_new_session=True)
    deadline=time.monotonic()+timeout;terminated=False;forced=False;size=0;digest=hashlib.sha256();data=bytearray()
    exited_at=None;stream_complete=True
    selector=selectors.DefaultSelector();selector.register(process.stdout,selectors.EVENT_READ)
    try:
        while selector.get_map() or process.poll() is None:
            now=time.monotonic()
            if process.poll() is not None:
                if exited_at is None:exited_at=now
                elif now-exited_at>=2:
                    stream_complete=not bool(selector.get_map());break
            if now>=deadline and not terminated and process.poll() is None:
                os.killpg(process.pid,signal.SIGTERM)
                terminated=True;deadline=now+(120 if mutation else 5)
            elif terminated and now>=deadline:
                # Last-resort deadline; receipt remains unknown after mutation.
                if process.poll() is None:os.killpg(process.pid,signal.SIGKILL);forced=True
                break
            for key,_ in selector.select(.1):
                chunk=os.read(key.fileobj.fileno(),65536)
                if not chunk:selector.unregister(key.fileobj);continue
                size+=len(chunk);digest.update(chunk);data.extend(chunk)
                if len(data)>OUTPUT_LIMIT:del data[:-OUTPUT_LIMIT]
        process.wait(timeout=5)
        output=CommandOutput(bytes(data).decode('utf-8',errors='replace'),digest.hexdigest(),size,process.returncode,size>OUTPUT_LIMIT,
                             stream_complete,terminated,forced)
        if audit_path is not None:
            # Private root job directory; no secrets returned in the UI receipt.
            descriptor=os.open(audit_path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            with os.fdopen(descriptor,'w',encoding='utf-8') as stream:
                json.dump(output.audit(),stream,ensure_ascii=False);stream.flush();os.fsync(stream.fileno())
        if terminated:raise ValueError('包管理器达到时限，已请求停止'+('并在宽限期后终止' if forced else '')+'；需核对实际状态')
        if process.returncode not in allowed:raise ValueError('包管理器未完成，退出码 '+str(process.returncode))
        if size>OUTPUT_LIMIT and not allow_large_output:raise ValueError('包管理器结构化输出超过预算；进程已完成，未因输出量中断')
        return output
    finally:
        selector.close();process.stdout.close()
        if process.poll() is None:
            os.killpg(process.pid,signal.SIGTERM)
            try:process.wait(timeout=120 if mutation else 5)
            except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);process.wait()


def remaining(deadline, seconds, reserve=0):
    available=deadline-time.monotonic()-reserve
    if available<seconds:raise ValueError('包维护剩余时间不足以安全完成下一阶段，尚未开始该阶段')
    return seconds


def _program(helper,path):
    return repair_host.trusted_program(helper,path)


def manager(helper,wanted='auto'):
    if wanted not in ('auto','apt','dnf'):raise ValueError('仅支持现有apt/dnf系统源的已安装包升级')
    if wanted in ('auto','apt') and Path('/var/lib/dpkg/status').is_file():
        return 'apt',_program(helper,'/usr/bin/apt-get')
    if wanted in ('auto','dnf') and Path('/usr/bin/dnf').exists():
        executable=_program(helper,'/usr/bin/dnf')
        if Path(executable).name=='dnf5':raise ValueError('当前类型化执行器只支持DNF4，DNF5尚无已验证事务闸门')
        return 'dnf',executable
    raise ValueError('当前系统没有可用的apt/dnf包维护执行器')


def memory_available():
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('MemAvailable:'):return int(line.split()[1])*1024
    raise ValueError('无法读取宿主机可用内存')


def resource_budget(kind):
    # Conservative admission figures, not a claim about the transaction's peak.
    memory=(512 if kind=='apt' else 768)<<20
    available=memory_available()
    if available<memory+(256<<20):raise ValueError('当前可用内存不足以为包工作进程保留%dMiB及256MiB宿主余量'%(memory>>20))
    if not Path('/run/systemd/system').is_dir():raise ValueError('包升级需要systemd独立短命工作单元')
    return {'memory_max_bytes':memory,'memory_admission_available_bytes':available,'memory_reserve_bytes':256<<20,
            'runtime_max_seconds':TIMEOUT,'cpu_quota_percent':100,'tasks_max':128,
            'admission_is_peak_guarantee':False}


def capability(helper):
    try:
        kind,_=manager(helper);resource_budget(kind)
        _program(helper,'/usr/bin/systemd-run')
        return {'available':True,'package_rules_sha256':POLICY_SHA,'manager':kind,'max_packages':MAX_PACKAGES,'reason':'受保护核心包只支持人工维护；其他包须通过签名、事务模拟及资源检查'}
    except Exception as error:return {'available':False,'reason':str(error)[:300]}


class PackagePreflightError(ValueError):
    def __init__(self,code,message):
        super().__init__(message)
        self.preflight_code=code
        self.package_rules_sha256=POLICY_SHA


def package_version(kind,value):
    if not isinstance(value,str) or not VERSION.fullmatch(value):raise ValueError('包版本格式无效')
    if kind=='dnf' and ':' in value:
        epoch,version=value.split(':',1)
        if not re.fullmatch('[0-9]+',epoch) or ':' in version or not VERSION.fullmatch(version):raise ValueError('RPM epoch 或版本格式无效')
        if epoch=='0':return version
    return value


def _installed(helper,kind,name):
    if not isinstance(name,str) or not NAME.fullmatch(name):raise ValueError('包名无效，不接受模式/路径/选项')
    if kind=='apt':
        exe=_program(helper,'/usr/bin/dpkg-query')
        out=_run([exe,'-W','-f=${db:Status-Status}\t${Version}\n','--',name])
        rows=out.strip().splitlines()
        if len(rows)!=1 or not rows[0].startswith('installed\t'):raise ValueError('只允许升级当前已经安装的命名包')
        return rows[0].split('\t',1)[1]
    exe=_program(helper,'/usr/bin/rpm')
    out=_run([exe,'-q','--qf','%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n','--',name])
    rows=out.strip().splitlines()
    if len(rows)!=1:raise ValueError('包存在多个架构/版本，必须使用无歧义包名')
    return package_version(kind,rows[0])


def installed_inventory(helper,kind):
    if kind=='apt':
        text=_run([_program(helper,'/usr/bin/dpkg-query'),'-W','-f=${Package}:${Architecture}\t${db:Status-Status}\t${Version}\n'])
    else:
        text=_run([_program(helper,'/usr/bin/rpm'),'-qa','--qf','%{NAME}.%{ARCH}\t%{NAME}\t%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'])
    entries=[]
    for line in text.splitlines():
        fields=line.split('\t')
        if kind=='apt':
            if len(fields)!=3 or ':' not in fields[0]:raise ValueError('无法完整读取dpkg包清单')
            key,status,version=fields;name,arch=key.rsplit(':',1)
        else:
            if len(fields)!=4:raise ValueError('无法完整读取RPM包清单')
            key,name,arch,version=fields;status='installed'
            version=package_version(kind,version)
        if len(entries)>=16384:raise ValueError('包清单超过完整比较预算')
        entries.append((key,{'name':name,'arch':arch,'version':version,'status':status}))
    counts={}
    for key,value in entries:counts[key]=counts.get(key,0)+1
    result={}
    for key,value in entries:
        # Normal RPM hosts retain several old kernels and signing keys. Preserve
        # them all without treating an unrelated multi-version package as empty.
        if kind=='dnf' and (counts[key]>1 or value['name']=='gpg-pubkey'):key+=':'+value['version']
        if key in result:raise ValueError('包清单含完全重复项，无法完整比较')
        result[key]=value
    if not result:raise ValueError('本机已安装包清单为空，拒绝不完整比较')
    return result


def inventory_diff(before,after,rows,kind):
    expected={}
    for row in rows:
        matched=[(key,value) for key,value in before.items()
                 if row['name'] in (value['name'],value['name']+':'+value['arch']) and value['status']=='installed']
        if len(matched)!=1:raise ValueError('已声明包在完整清单中架构不明确')
        key,value=matched[0]
        expected[key]=dict(value,version=row['target'])
    changed={key for key in before.keys()|after.keys() if before.get(key)!=after.get(key)}
    differences=[{'key':key,'before':before.get(key),'after':after.get(key)} for key in sorted(changed)]
    valid=changed==set(expected) and all(after.get(key)==value for key,value in expected.items())
    return valid,differences


def rpm_keys(inventory):
    return {key:value for key,value in inventory.items() if value['name']=='gpg-pubkey'}


def verify_rpm_signature(helper,path):
    output=_run([_program(helper,'/usr/bin/rpm'),'--checksig','--verbose',str(path)])
    lines=[line.strip() for line in output.splitlines() if re.search(r'\bsignature\b',line,re.I)]
    if not lines or any(not line.endswith(': OK') for line in lines) or re.search(r'\b(?:NOKEY|NOT OK|BAD|NOTTRUSTED)\b',output,re.I):
        raise ValueError('已下载RPM没有可由现有RPM密钥确认的有效签名，拒绝引入新公钥')
    return {'sha256':helper.digest(path),'signature_output_sha256':output.sha256}


def _config_paths(helper,kind,name):
    if kind=='apt':
        out=_run([_program(helper,'/usr/bin/dpkg-query'),'-W','-f=${Conffiles}\n','--',name])
        paths=[line.strip().split()[0] for line in out.splitlines() if line.strip().startswith('/')]
    else:paths=_run([_program(helper,'/usr/bin/rpm'),'-qc','--',name]).splitlines()
    result=[]
    for value in paths:
        if not value.startswith('/'):continue
        p=helper.checked_path(value)
        # Updating repository/keyring/management configuration is never a package-maintenance shortcut.
        helper.protected_path(p)
        if value.startswith(('/etc/apt/','/etc/yum.repos.d/','/etc/dnf/','/etc/pki/rpm-gpg/','/usr/share/keyrings/')):
            raise ValueError('包事务涉及源或签名密钥配置，不支持自主修改')
        if not p.exists():continue
        info,digest,attrs=helper.regular_snapshot(p)
        result.append({'path':value,'identity':list(helper.file_identity(info)),'sha256':digest,'bytes':info.st_size,
                       'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid,'xattrs':attrs})
    return result


def _source_hashes(helper,kind):
    paths=[Path('/etc/apt/sources.list'),Path('/etc/apt/apt.conf'),Path('/etc/apt/trusted.gpg'),Path('/etc/apt/preferences')]
    directories=[Path('/etc/apt/sources.list.d'),Path('/etc/apt/apt.conf.d'),Path('/etc/apt/trusted.gpg.d'),Path('/usr/share/keyrings'),Path('/etc/apt/preferences.d')]
    variables={}
    if kind=='dnf':
        paths=[Path('/etc/dnf/dnf.conf')];directories=[Path('/etc/yum.repos.d'),Path('/etc/dnf/plugins'),Path('/etc/pki/rpm-gpg')]
        variables=dnf_variables_snapshot()
    for directory in directories:
        if directory.exists():
            helper.checked_path(str(directory))
            entries=list(directory.iterdir())
            if len(entries)>256:raise ValueError('包源配置枚举超过预算')
            paths.extend(p for p in entries if p.is_file() or p.is_symlink())
    result={}
    for path in paths:
        if not path.exists():continue
        resolved=Path(repair_host.trusted_program(helper,str(path),executable=False));info=resolved.lstat()
        if info.st_uid!=0 or info.st_mode&0o022 or not stat.S_ISREG(info.st_mode) or info.st_size>8<<20:
            raise ValueError('包源/密钥配置不是可信root文件')
        if kind=='apt' and (str(path)=='/etc/apt/sources.list' or str(path).startswith('/etc/apt/sources.list.d/')):
            content=resolved.read_text(encoding='utf-8')
            content='\n'.join(line for line in content.splitlines() if not line.lstrip().startswith('#'))
            if re.search(r'\btrusted\s*=\s*yes\b',content,re.I) or re.search(r'^\s*Trusted\s*:\s*yes\s*$',content,re.I|re.M):
                raise ValueError('已有APT源跳过签名校验（trusted=yes），不能用于自主包维护')
        result[str(path)]={'resolved':str(resolved),'sha256':helper.digest(resolved)}
    if not result:raise ValueError('无法锁定已有系统源配置')
    result.update(variables)
    return result


def dnf_variables_snapshot():
    alias=RULES['dnf_vars_alias']; legacy=Path(alias['path']); standard=Path(alias['target'])
    result={};flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    def identity(info):return [info.st_dev,info.st_ino]
    def owned(info):
        if info.st_uid!=0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode&0o022):raise ValueError('属主不是 root 或可被普通账户改写')
    def directory(stack,path):
        descriptor=os.open('/',flags);stack.callback(os.close,descriptor);owned(os.fstat(descriptor))
        for part in path.parts[1:]:
            descriptor=os.open(part,flags,dir_fd=descriptor);stack.callback(os.close,descriptor);owned(os.fstat(descriptor))
        return descriptor
    try:
        for source in (standard,legacy):
            with ExitStack() as stack:
                try:
                    parent=directory(stack,source.parent)
                    node=os.open(source.name,os.O_PATH|os.O_NOFOLLOW,dir_fd=parent);stack.callback(os.close,node)
                except FileNotFoundError:continue
                info=os.fstat(node);owned(info);resolved=source
                if stat.S_ISLNK(info.st_mode):
                    if source!=legacy or os.readlink('',dir_fd=node) not in (str(standard),alias['relative']):raise ValueError('不是发行版预期的目录别名')
                    resolved=standard
                descriptor=directory(stack,resolved);actual=os.fstat(descriptor)
                if resolved==source and identity(actual)!=identity(info):raise ValueError('目录在读取期间变化')
                result[str(source)]={'resolved':str(resolved),'identity':identity(actual),'entry_identity':identity(info)}
                read_members=resolved==source
                if not read_members and result.get(str(standard),{}).get('identity')!=identity(actual):raise ValueError('别名目的目录与已读取目录不一致')
                names=sorted(os.listdir(descriptor)) if read_members else []
                if len(names)>256:raise ValueError('变量目录超过 256 项')
                total=0
                for name in names:
                    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=descriptor)
                    with ExitStack() as child:
                        child.callback(os.close,fd)
                        before=os.fstat(fd);owned(before)
                        if not stat.S_ISREG(before.st_mode) or before.st_size>8<<20:raise ValueError('变量不是有界的普通文件')
                        total+=before.st_size
                        if total>16<<20:raise ValueError('变量内容超过读取预算')
                        stream=child.enter_context(open(fd,'rb',closefd=False))
                        content=stream.read(before.st_size+1);after=os.fstat(fd)
                        if len(content)!=before.st_size or before.st_ctime_ns!=after.st_ctime_ns or identity(after)!=identity(os.stat(name,dir_fd=descriptor,follow_symlinks=False)):raise ValueError('变量在读取期间变化')
                        result[str(source/name)]={'resolved':str(resolved/name),'identity':identity(after),'sha256':hashlib.sha256(content).hexdigest()}
                if identity(os.stat(source.name,dir_fd=parent,follow_symlinks=False))!=identity(info) or identity(os.fstat(directory(stack,resolved)))!=identity(actual) or (read_members and sorted(os.listdir(descriptor))!=names):
                    raise ValueError('目录绑定在读取期间变化')
    except (OSError,ValueError) as error:
        raise PackagePreflightError('dnf_source_identity','DNF 变量目录的可信身份无法确认：'+str(error)) from error
    return result


def bind(helper,plan,request,job):
    if any(plan.get(k) for k in ('changes','commands','container_action','restart_units','restore_backup_id')):
        raise ValueError('类型化包升级必须独立提交，不混入文件、命令、容器或重启')
    action=plan['package_action']
    if set(action)-{'operation','manager','packages'} or action.get('operation')!='upgrade':raise ValueError('仅支持类型化升级动作')
    packages=action.get('packages')
    if request.get('package_rules_sha256')!=POLICY_SHA:raise PackagePreflightError('package_policy_changed','包维护规则版本变化，请刷新调查后再提交')
    if not isinstance(packages,list) or not 1<=len(packages)<=MAX_PACKAGES:raise PackagePreflightError('package_count','一次维护须指定1～%d个已安装包'%MAX_PACKAGES)
    kind,exe=manager(helper,action.get('manager','auto'));budget=resource_budget(kind)
    names=set();rows=[];configs={};metadata_bytes=0
    for package in packages:
        if not isinstance(package,dict) or set(package)-{'name','installed_version','target_version'}:raise ValueError('包对象含不支持字段')
        name=package.get('name','')
        if not isinstance(name,str) or not NAME.fullmatch(name):raise PackagePreflightError('package_name','包名无效，不接受路径、模式或命令选项')
        if name in names:raise PackagePreflightError('package_duplicate','同一计划重复指定包：'+name)
        if CORE.match(name.lower()):raise PackagePreflightError('package_protected','受保护的系统包不能自主升级，请安排维护窗口人工升级：'+name)
        names.add(name)
    for package in packages:
        name=package['name'];version=_installed(helper,kind,name)
        try:
            observed=package_version(kind,package.get('installed_version'))
            target=package_version(kind,package['target_version']) if 'target_version' in package else None
        except ValueError as error:raise PackagePreflightError('package_version_format','调查版本或目标版本格式无效：'+name) from error
        if observed!=version:raise PackagePreflightError('package_version_changed','包的当前安装版本与调查证据不一致，请重新采集：'+name)
        row=dict(package,installed_version=version)
        if target is not None:row['target_version']=target
        rows.append(row)
        for item in _config_paths(helper,kind,name):
            metadata_bytes+=len(repair_policy.canonical(item))
            if metadata_bytes>1<<20 or len(configs)>=1000:raise ValueError('包配置绑定元数据超过预算')
            configs[item['path']]=item
    if len(configs)>1000 or sum(v['bytes'] for v in configs.values())>helper.MAX_BYTES:raise ValueError('包配置备份超过预算')
    binding={'version':1,'kind':'package','plan_sha256':request['plan_sha256'],'policy_sha256':request['policy_sha256'],
             'authority_generation':request['authority_generation'],'control_revision':request['control_revision'],
             'manager':kind,'package_rules_sha256':POLICY_SHA,'executable':exe,'executable_sha256':helper.digest(Path(exe)),
             'packages':rows,'configs':list(configs.values()),'source_hashes':_source_hashes(helper,kind),
             'rpm_keys':rpm_keys(installed_inventory(helper,kind)) if kind=='dnf' else {},
             'budget':budget,'bound_at':time.time(),'effective_plan':dict(plan,package_action=dict(action,manager=kind,packages=rows))}
    helper.atomic(job/'bound-plan.json',binding)
    return binding['effective_plan'],{'id':'host','run_as':repair_host.RUN_AS,'verify_as':repair_host.VERIFY_AS,'pinned_inputs':{}},binding


def inspect(helper,plan,binding):
    if binding.get('kind')!='package':raise ValueError('包动作缺少root事务绑定')
    if _source_hashes(helper,binding['manager'])!=binding['source_hashes']:raise ValueError('系统源配置在绑定后发生变化')
    if binding['manager']=='dnf' and rpm_keys(installed_inventory(helper,'dnf'))!=binding['rpm_keys']:raise ValueError('RPM信任密钥在绑定后发生变化')
    if helper.digest(Path(binding['executable']))!=binding['executable_sha256']:raise ValueError('包管理器在绑定后发生变化')
    for row in binding['packages']:
        if _installed(helper,binding['manager'],row['name'])!=row['installed_version']:raise ValueError('安装包在绑定后发生变化')
    for row in binding['configs']:
        info,digest,_=helper.regular_snapshot(Path(row['path']),expected_hash=row['sha256'])
        if list(helper.file_identity(info))!=row['identity']:raise ValueError('包配置在绑定后发生变化')
    size=sum(x['bytes'] for x in binding['configs'])
    ancestor=helper.BACKUPS
    while not ancestor.exists():ancestor=ancestor.parent
    available=shutil.disk_usage(ancestor).free
    if available<size+(512<<20):raise ValueError('包配置备份与下载没有足够磁盘余量')
    cache=Path('/var/cache/apt' if binding['manager']=='apt' else '/var/cache/dnf')
    while not cache.exists():cache=cache.parent
    cache_available=shutil.disk_usage(cache).free
    if cache_available<512<<20:raise ValueError('包下载缓存所在文件系统不足512MiB余量')
    if binding['manager']=='apt':
        audit=_run([_program(helper,'/usr/bin/dpkg'),'--audit'])
        if audit.strip():raise ValueError('dpkg存在未配置或异常包，须先解决已有事务状态')
    return {'allowed':True,'inventory_hash':hashlib.sha256(repair_policy.canonical(binding)).hexdigest(),
            'backup_bytes':size,'available_bytes':available,'cache_available_bytes':cache_available,
            'files':{},'backup_kind':'package_versions_and_configuration'}


def parse_apt_simulation(text):
    rows=[]
    for line in text.splitlines():
        if line.startswith(('Remv ','Purg ')) or 'will be REMOVED' in line or 'will be DOWNGRADED' in line or 'held packages will be changed' in line.lower():
            raise ValueError('模拟包含卸载或降级')
        if line.startswith('Inst '):
            match=re.fullmatch(r'Inst (\S+) \[([^\]]+)\] \((\S+) .+\)',line)
            if not match:raise ValueError('模拟包含新安装或无法解析的包变更')
            rows.append({'name':match.group(1),'before':match.group(2),'target':match.group(3)})
    if not rows:
        if getattr(text,'returncode',None)==0 and text.stream_complete and not text.truncated and re.search(r'^0 upgraded, 0 newly installed, 0 to remove and [0-9]+ not upgraded\.$',text,re.M):
            raise PackagePreflightError('package_no_candidate','当前软件源模拟没有要升级的包，未执行安装；漏洞是否已修复仍需复扫')
        raise ValueError('模拟没有可确认的升级变更')
    return rows


def parse_dnf_simulation(text):
    rows=[];section=None
    for line in text.splitlines():
        stripped=line.strip()
        if stripped.startswith(('Installing','Removing','Downgrading','Reinstalling','Replacing','Obsoleting')):
            raise ValueError('DNF模拟包含新安装、卸载、降级或替换')
        if stripped in ('Upgrading:','Upgrading dependencies:'):section='upgrade';continue
        if stripped.startswith('Transaction Summary'):section=None
        if section and stripped and not set(stripped)<={'='}:
            parts=stripped.split()
            if len(parts)<5 or not NAME.fullmatch(parts[0]) or not VERSION.fullmatch(parts[2]):
                raise ValueError('DNF模拟变更表无法完整解析')
            rows.append({'name':parts[0],'target':parts[2]})
    if not rows:
        if getattr(text,'returncode',None)==0 and text.stream_complete and not text.truncated and 'Nothing to do.' in text.splitlines() and 'Complete!' in text.splitlines():
            raise PackagePreflightError('package_no_candidate','当前软件源模拟没有要升级的包，未执行安装；漏洞是否已修复仍需复扫')
        raise ValueError('DNF没有可确认的升级模拟')
    return rows


def validate_transaction(helper,binding,rows):
    declared={p['name']:p for p in binding['packages']}
    if len(rows)!=len({r['name'] for r in rows}):raise ValueError('模拟变更包名重复/架构不明确')
    if any(CORE.match(r['name'].lower()) for r in rows):raise PackagePreflightError('package_protected','模拟包含管理核心包，需在维护窗口人工升级')
    resolved={r['name'] for r in rows}
    if resolved!=set(declared):
        raise PackagePreflightError('package_transaction_scope','模拟变更集合必须与声明集合完全一致；额外涉及：'+(', '.join(sorted(resolved-set(declared))[:8]) or '无')+'；没有升级：'+(', '.join(sorted(set(declared)-resolved)[:8]) or '无'))
    for row in rows:
        name=row['name']
        if name not in declared or CORE.match(name.lower()):raise ValueError('模拟实际变更集超出声明包或包含管理核心包：'+name)
        before=_installed(helper,binding['manager'],name)
        if before!=declared[name]['installed_version']:raise ValueError('模拟期间安装版本变化')
        row['target']=package_version(binding['manager'],row['target'])
        target=declared[name].get('target_version')
        if target:target=package_version(binding['manager'],target)
        if not VERSION.fullmatch(row['target']) or not VERSION.fullmatch(before):raise ValueError('包版本格式不受支持')
        if target and row['target']!=target:raise ValueError('模拟候选不匹配指定目标版本')
        if binding['manager']=='apt':
            _run([_program(helper,'/usr/bin/dpkg'),'--compare-versions',before,'lt',row['target']])
            if row.get('before')!=before:raise ValueError('APT模拟前版本不匹配')
        else:
            compared=False
            code='import rpm,sys\ndef evr(v):\n e,sep,r=v.partition(":"); e,r=(e,r) if sep else ("0",v); a,b,c=r.rpartition("-"); return (e,a if b else r,c if b else "")\nprint("upgrade" if rpm.labelCompare(evr(sys.argv[1]),evr(sys.argv[2]))<0 else "not_upgrade")'
            for candidate in ['/usr/libexec/platform-python','/usr/bin/python3']:
                try:
                    executable=_program(helper,candidate)
                    comparison=_run([executable,'-I','-c',code,before,row['target']],15).strip()
                except (ValueError,OSError):pass
                else:
                    if comparison!='upgrade':raise ValueError('本机RPM比较确认候选不是严格升级')
                    compared=True;break
            if not compared:raise ValueError('无法用本机RPM版本比较确认升级，拒绝降级/未知版本')
        row['before']=before
    return rows


def _args(binding,rows=None):
    if binding['manager']=='apt':
        packages=[r['name']+'='+r['target'] for r in rows] if rows else [r['name']+('='+r['target_version'] if r.get('target_version') else '') for r in binding['packages']]
        return [binding['executable'],'-o','Dpkg::Options::=--force-confold','-o','APT::Get::AllowUnauthenticated=false',
                '-o','Acquire::AllowInsecureRepositories=false','-o','Acquire::AllowDowngradeToInsecureRepositories=false',
                '--no-remove','--no-install-recommends','--only-upgrade','install','--',*packages]
    packages=[r['name']+'-'+r['target'] for r in rows] if rows else [r['name'] for r in binding['packages']]
    # Empty key URLs prevent dnf -y from importing a new key. Existing RPMDB keys
    # still verify packages; pre_transaction independently rechecks the key set.
    return [binding['executable'],'--setopt=install_weak_deps=False','--setopt=*.skip_if_unavailable=False','--setopt=gpgcheck=1','--setopt=*.gpgcheck=1',
            '--setopt=localpkg_gpgcheck=1','--setopt=*.gpgkey=','upgrade',*packages]


def _load_helper():
    source=Path(__file__).with_name('repair-control.py')
    spec=importlib.util.spec_from_file_location('donghuang_package_repair_helper',source)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    import pwd
    account=pwd.getpwnam('donghuang-host');module.AGENT_UID,module.AGENT_GID=account.pw_uid,account.pw_gid
    return module


def _locked_transaction_context(helper,identifier):
    if not re.fullmatch('[a-f0-9]{32}',identifier):raise ValueError('事务作业ID无效')
    job=helper.STATE/'jobs'/identifier
    request=repair_policy.secure_read(job/'request.json',limit=2<<20)
    repair_host.validate_envelope(helper,request)
    binding=repair_policy.secure_read(job/'bound-plan.json',limit=4<<20)
    record=repair_policy.secure_read(job/'package-worker.json',limit=32768)
    if hashlib.sha256(repair_policy.canonical(binding)).hexdigest()!=record['binding_sha256']:
        raise ValueError('实际安装前root绑定计划变化')
    if _source_hashes(helper,binding['manager'])!=binding['source_hashes']:
        raise ValueError('实际安装前系统源或签名密钥发生变化')
    transaction=repair_policy.secure_read(job/'package-transaction.json',limit=1<<20)
    before=repair_policy.secure_read(job/'package-before.json',limit=4<<20)
    current=installed_inventory(helper,binding['manager'])
    if current!=before:raise ValueError('实际安装前完整已安装包清单变化，拒绝漂移事务')
    if binding['manager']=='dnf' and rpm_keys(current)!=binding['rpm_keys']:raise ValueError('实际安装前RPM信任密钥变化')
    return job,binding,transaction


def verify_actual_transaction(helper,identifier,incoming,outgoing):
    """Called inside the package manager transaction gate, before unpack/RPM."""
    job,binding,transaction=_locked_transaction_context(helper,identifier)
    expected={row['name']:row for row in transaction['packages']}
    if len(incoming)!=len(expected) or len(outgoing)!=len(expected):
        raise ValueError('实际包事务的入/出集合发生变化')
    def index(rows):
        result={}
        for row in rows:
            name=row['name'];version=row['version']
            if name in result or name not in expected or CORE.match(name.lower()):
                raise ValueError('实际包事务包含重复、额外或管理核心包')
            result[name]=package_version(binding.get('manager'),version)
        return result
    new,old=index(incoming),index(outgoing)
    for name,row in expected.items():
        if new.get(name)!=row['target'] or old.get(name)!=row['before']:
            raise ValueError('实际包事务的前后版本偏离锁定模拟')
    proof={'incoming':incoming,'outgoing':outgoing,'transaction_sha256':hashlib.sha256(repair_policy.canonical(transaction)).hexdigest(),
           'checked_at':time.time(),'policy_sha256':binding['policy_sha256'],'before_package_mutation':True}
    helper.atomic(job/'package-preinstall.json',proof)


def apt_preinstall(helper,identifier,stream):
    raw=stream.read((256<<10)+1)
    if len(raw)>256<<10:raise ValueError('APT实际事务输入超过预算')
    paths=raw.decode('utf-8').splitlines()
    job,binding,transaction=_locked_transaction_context(helper,identifier)
    if binding['manager']!='apt' or not paths or len(paths)>MAX_PACKAGES:raise ValueError('APT实际事务格式不受支持')
    incoming=[];outgoing=[]
    for value in paths:
        path=helper.checked_path(value)
        if path.suffix!='.deb' or not path.is_file():raise ValueError('APT实际事务成员不是已下载deb')
        text=_run([_program(helper,'/usr/bin/dpkg-deb'),'--field',str(path),'Package','Version','Architecture'])
        data=dict(line.split(': ',1) for line in text.splitlines() if ': ' in line)
        name=data.get('Package','');version=data.get('Version','');arch=data.get('Architecture','')
        if not NAME.fullmatch(name) or not VERSION.fullmatch(version) or not re.fullmatch('[A-Za-z0-9_-]+',arch):raise ValueError('deb实际控制字段无效')
        # Debian explicitly qualified names must remain qualified in the contract.
        declared=[r['name'] for r in transaction['packages'] if r['name'] in (name,name+':'+arch)]
        if len(declared)!=1:raise ValueError('实际deb不在锁定事务中或架构不明确')
        name=declared[0]
        incoming.append({'name':name,'version':version,'arch':arch})
        outgoing.append({'name':name,'version':_installed(helper,'apt',name),'arch':arch})
    verify_actual_transaction(helper,identifier,incoming,outgoing)


def dnf_pre_transaction(base,identifier):
    helper=_load_helper()
    # The CLI options clear all gpgkey URLs. Verify actual package signatures
    # again with the existing keyring at the RPM transaction boundary.
    signatures=[]
    for package in base.transaction.install_set:
        path=helper.checked_path(package.localPkg())
        signatures.append(dict(name=package.name,**verify_rpm_signature(helper,path)))
    incoming=[{'name':p.name,'version':p.evr,'arch':p.arch} for p in base.transaction.install_set]
    outgoing=[{'name':p.name,'version':p.evr,'arch':p.arch} for p in base.transaction.remove_set]
    if {(r['name'],r['arch']) for r in incoming}!={(r['name'],r['arch']) for r in outgoing}:
        raise ValueError('DNF实际事务含新安装、移除或架构替换')
    verify_actual_transaction(helper,identifier,incoming,outgoing)
    helper.atomic(helper.STATE/'jobs'/identifier/'package-signatures.json',{'packages':signatures,'verified_with_existing_keys':True})


def dnf_python(helper):
    for path in ('/usr/libexec/platform-python','/usr/bin/python3'):
        try:
            executable=_program(helper,path)
            _run([executable,'-I','-c','import dnf; assert hasattr(dnf.Base,"do_transaction")'],15)
            return executable
        except (ValueError,OSError):pass
    raise ValueError('没有已验证的DNF4 Python执行环境')


def dnf_transaction(helper,identifier):
    """Mandatory fixed driver, never an optionally imported CLI plugin.

    Import/initialization errors exit this process before do_transaction. The
    installed DNF4 plugin dispatcher only propagates dnf.exceptions.Error, so
    convert every guard exception to that type and append this guard last.
    """
    import dnf
    import dnf.exceptions
    import dnf.repo
    import dnf.rpm
    job,binding,transaction=_locked_transaction_context(helper,identifier)
    if binding['manager']!='dnf':raise ValueError('DNF固定驱动不接受其他包管理器')
    with dnf.Base() as base:
        base.conf.read()
        if base.conf.installroot!='/':raise ValueError('DNF配置指向其他安装根，不能按本机包证据执行')
        for value in list(base.conf.pluginpath)+list(base.conf.pluginconfpath):
            path=helper.checked_path(value)
            for item in (path,*path.parents):
                info=item.stat()
                if info.st_uid!=0 or info.st_mode&0o022:raise ValueError('DNF插件搜索路径可被普通账户改写')
        base.conf.substitutions.update_from_etc(base.conf.installroot,varsdir=base.conf.varsdir)
        if base.conf.releasever is None:
            # The public property removes a missing releasever. Writing None
            # into the substitution map fails the installed libdnf C++ API.
            base.conf.releasever=dnf.rpm.detect_releasever(base.conf.installroot)
        base.conf.cacheonly=True;base.conf.assumeyes=False
        base.conf.gpgcheck=True;base.conf.localpkg_gpgcheck=True;base.conf.install_weak_deps=False
        base.init_plugins();base.pre_configure_plugins();base.read_all_repos();base.configure_plugins()
        for repo in base.repos.iter_enabled():
            repo.gpgcheck=True;repo.gpgkey=[];repo.skip_if_unavailable=False
            repo._repo.setSyncStrategy(dnf.repo.SYNC_ONLY_CACHE)
        base.fill_sack(load_system_repo=True)
        for row in transaction['packages']:base.upgrade(row['name']+'-'+row['target'])
        base.resolve(allow_erasing=False)
        # Cache-only download_packages validates real local artifacts and cannot
        # fetch replacement RPMs after the previously bounded download stage.
        base.download_packages(list(base.transaction.install_set))
        # Define only after init_plugins: installed DNF4 discovers *all* Plugin
        # subclasses, even classes not imported via its optional plugin loader.
        class RequiredGuard(dnf.Plugin):
            name='donghuang_required_transaction_guard'
            def pre_transaction(self):
                try:dnf_pre_transaction(self.base,identifier)
                except Exception as error:
                    raise dnf.exceptions.Error('Donghuang transaction rejected: '+str(error))
        required=RequiredGuard(base,None)
        base._plugins.plugins.append(required)
        if not base._plugins.plugins or base._plugins.plugins[-1] is not required:
            raise ValueError('必需DNF事务闸门未安装，未提交RPM事务')
        helper.atomic(job/'package-driver.json',{'kind':'mandatory_dnf_base_driver','guard_registered':True,
            'optional_plugin_loader':False,'repository_gpgcheck_forced':True,'automatic_key_import':False,
            'python':str(Path(sys.executable).resolve()),'checked_at':time.time()})
        # The callback runs under DNF's own persistdir lock before its RPM
        # transaction; that does not exclude direct rpm/PackageKit writers.
        # Missing proof and full inventory drift are also checked afterwards.
        base.do_transaction()


def install_gate_args(helper,job,binding,args):
    if binding['manager']=='apt':
        import shlex
        command=' '.join(shlex.quote(x) for x in [_program(helper,str(Path(sys.executable).resolve())),
            '-I',str(Path(__file__).resolve()),'--apt-preinstall',job.name])
        return [args[0],'-o','DPkg::Pre-Install-Pkgs::='+command,*args[1:]]
    raise ValueError('DNF必须使用固定事务驱动，不使用可选CLI插件')


def _backup(helper,job,binding):
    directory=helper.BACKUPS/job.name;directory.mkdir(parents=True,mode=0o700,exist_ok=False)
    archive=directory/'files.tar'
    with tarfile.open(archive,'w') as tar:
        for row in binding['configs']:
            path=Path(row['path']);info,digest,_=helper.regular_snapshot(path,expected_hash=row['sha256'])
            if list(helper.file_identity(info))!=row['identity']:raise ValueError('备份前包配置变化')
            parent,name=helper.parent_fd(path)
            try:fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
            finally:os.close(parent)
            with os.fdopen(fd,'rb') as source:
                member=tarfile.TarInfo(str(path.relative_to('/')));member.size=info.st_size;member.mode=row['mode'];member.uid=row['uid'];member.gid=row['gid']
                tar.addfile(member,source)
    with tarfile.open(archive) as tar:
        for row in binding['configs']:
            stream=tar.extractfile(str(Path(row['path']).relative_to('/')))
            digest=hashlib.sha256()
            for chunk in iter(lambda:stream.read(1<<20),b''):digest.update(chunk)
            if digest.hexdigest()!=row['sha256']:raise ValueError('包配置备份校验失败')
    archive.chmod(0o600)
    with archive.open('rb') as stream:os.fsync(stream.fileno())
    manifest={'workspace':'/','kind':'package_versions_and_configuration','files':binding['configs'],'packages':binding['packages'],
              'archive_sha256':helper.digest(archive),'full_package_rollback':False}
    helper.atomic(directory/'manifest.json',manifest)
    return manifest


def unit_state(helper,unit):
    if not re.fullmatch(r'donghuang-package-[a-f0-9]{32}\.service',unit):raise ValueError('包worker单元名无效')
    out=_run([_program(helper,'/usr/bin/systemctl'),'show',unit,'--no-pager','--property=LoadState,ActiveState,SubState,Result,ExecMainStatus'],allowed=(0,1))
    result=dict(line.split('=',1) for line in out.splitlines() if '=' in line)
    if not result.get('ActiveState') or not result.get('LoadState'):raise ValueError('无法核对包worker实际状态')
    return result


def service_observation(helper):
    try:
        executable=_program(helper,'/usr/bin/systemctl')
        text=_run([executable,'list-units','--type=service','--all','--plain','--no-pager','--no-legend'],20)
        units=[line.split()[0] for line in text.splitlines() if line.strip()]
        if len(units)>512 or any(not helper.UNIT.fullmatch(unit) for unit in units):
            return {'available':False,'reason':'service enumeration exceeds bounded observation'}
        if not units:return {'available':True,'units':{}}
        output=_run([executable,'show','--no-pager','--property=Id,ActiveState,InvocationID,ExecMainStartTimestampMonotonic','--',*units],20)
        values={}
        for block in output.strip().split('\n\n'):
            row=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
            if row.get('Id'):values[row['Id']]=row
        return {'available':True,'units':values}
    except Exception as error:return {'available':False,'reason':str(error)[:200]}


def service_effects(before,after):
    if not before.get('available') or not after.get('available'):
        return {'available':False,'health_checked':False,'reason':'完整服务状态对照不可得'}
    old,new=before['units'],after['units']
    changes=[{'unit':unit,'before':old.get(unit),'after':new.get(unit)}
             for unit in sorted(old.keys()|new.keys()) if old.get(unit)!=new.get(unit)]
    return {'available':True,'health_checked':False,'changed_count':len(changes),'changes':changes[:32],
            'changes_truncated':len(changes)>32,'scope':'systemd_loaded_service_invocations'}


def execute(helper,plan,job,expected,authorization):
    if not authorization or not authorization.host_mode:raise ValueError('包工作进程需要整机授权')
    repair_host.require_admission(helper)
    authorization.guard()
    if inspect(helper,plan,authorization.binding)['inventory_hash']!=expected:raise ValueError('包绑定发生变化')
    record_path=job/'package-worker.json'
    if record_path.exists():raise ValueError('包工作进程已提交，不重放')
    budget=resource_budget(authorization.binding['manager'])
    unit='donghuang-package-'+job.name+'.service'
    if unit_state(helper,unit)['LoadState']!='not-found':raise ValueError('同名包工作单元已经存在，不重复提交')
    script=Path(__file__).resolve();helper.checked_path(str(script))
    if script.stat().st_uid!=0 or script.stat().st_mode&0o022:raise ValueError('包worker入口非root独占')
    python=_program(helper,str(Path(sys.executable).resolve()))
    record={'version':1,'unit':unit,'state':'starting','unit_finished':False,'result_known':False,
            'binding_sha256':authorization.binding_sha,'script_sha256':helper.digest(script),'budget':budget,'created_at':time.time()}
    helper.atomic(record_path,record)
    receipt={'state':'running','phase':'package_worker','worker_unit':unit,'mutation_started':False,
             'verified':False,'package_rollback_available':False,'detail':'已提交独立包工作进程，等待模拟、备份和实际版本核验'}
    helper.atomic(job/'receipt.json',receipt)
    argv=[_program(helper,'/usr/bin/systemd-run'),'--quiet','--unit='+unit,'--property=Type=simple',
          '--property=User=root','--property=MemoryMax='+str(budget['memory_max_bytes']),
          '--property=MemoryAccounting=yes','--property=CPUQuota=100%','--property=TasksMax=128',
          '--property=RuntimeMaxSec='+str(TIMEOUT),'--property=TimeoutStopSec=120','--property=KillMode=control-group',
          '--property=UMask=0077',python,'-I',str(script),'--worker',job.name]
    try:_run(argv,30)
    except Exception as error:
        receipt['detail']='工作进程提交结果需核对：'+str(error)
    return receipt


def reconcile(helper,job):
    record=repair_policy.secure_read(job/'package-worker.json',limit=32768)
    if record.get('unit_finished') and record.get('state') in ('succeeded','failed'):return
    current=unit_state(helper,record['unit'])
    if current['ActiveState'] in ('active','activating','deactivating','reloading'):return
    try:receipt=repair_policy.secure_read(job/'receipt.json',limit=1<<20)
    except Exception:receipt={}
    never_started=False
    if receipt.get('state') not in ('succeeded','failed'):
        never_started=(not (job/'package-worker-started').exists() and not receipt.get('mutation_started')
                       and record.get('state')=='starting')
        receipt.update(state='failed',phase='worker_interrupted',result_known=never_started,verified=False,
                       effect='not_started' if never_started else 'unknown',
                       detail='包工作单元已退出且未开始安装' if never_started else '包工作单元已退出但没有完整终态；实际包状态未知，不重放',
                       package_rollback_available=False)
    receipt['worker_outcome']={'observed_unit':current,'exit_result_available':current.get('LoadState')!='not-found'}
    helper.atomic(job/'receipt.json',receipt)
    record.update(state=receipt['state'],result_known=receipt.get('result_known',False),unit_finished=True,
                  mutation_started=receipt.get('mutation_started',not never_started),
                  effect=receipt.get('effect','unknown'),observed_unit=current,finished_at=time.time())
    helper.atomic(job/'package-worker.json',record)
    import repair_authority
    ledger=repair_authority.ledger(helper)
    for item in ledger:
        if item.get('job_id')==job.name:item.update(state=receipt['state'],verified=receipt.get('verified',False),
            result_known=receipt.get('result_known',False),mutation_started=record['mutation_started'],
            effect=receipt.get('effect','unknown'),finished=time.time())
    helper.atomic(helper.STATE/'autonomy-ledger.json',ledger)


def worker(helper,identifier):
    import repair_authority
    job=helper.STATE/'jobs'/identifier
    deadline=time.monotonic()+WORKER_SECONDS
    try:
        with repair_authority.execution_lock(helper,timeout=60):
            _worker_locked(helper,identifier,deadline)
    except Exception as error:
        # No replay on lock timeout or bootstrap failure. Only reconcile updates
        # the shared ledger later, under the root execution lock.
        record=repair_policy.secure_read(job/'package-worker.json',limit=32768)
        if record.get('state') in ('succeeded','failed'):return
        started=(job/'package-worker-started').exists()
        receipt={'state':'failed','phase':'package_worker_start','result_known':not started,'verified':False,
                 'mutation_started':started,'effect':'unknown' if started else 'not_started','detail':str(error)[:500],
                 'package_rollback_available':False}
        helper.atomic(job/'receipt.json',receipt)
        record.update(state='failed',result_known=not started,mutation_started=started,effect=receipt['effect'],unit_finished=False,finished_at=time.time())
        helper.atomic(job/'package-worker.json',record)


def _worker_locked(helper,identifier,deadline):
        import repair_authority
        job=helper.STATE/'jobs'/identifier
        request=repair_policy.secure_read(job/'request.json',limit=2<<20)
        binding=repair_policy.secure_read(job/'bound-plan.json',limit=4<<20)
        record=repair_policy.secure_read(job/'package-worker.json',limit=32768)
        if record.get('state')!='starting' or (job/'package-worker-started').exists():raise ValueError('包worker已开始，不重放')
        if hashlib.sha256(repair_policy.canonical(binding)).hexdigest()!=record['binding_sha256'] or helper.digest(Path(__file__).resolve())!=record['script_sha256']:
            raise ValueError('包worker代码或绑定计划发生变化')
        fd=os.open(job/'package-worker-started',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        os.fsync(fd);os.close(fd);helper.sync_directory(job)
        receipt={'state':'running','phase':'package_preflight','worker_unit':record['unit'],'mutation_started':False,
                 'verified':False,'result_known':False,'origin':'autonomous','policy_sha256':request['policy_sha256'],
                 'case_key':request['case_key'],'package_rollback_available':False}
        def save(phase):
            receipt['phase']=phase;helper.atomic(job/'receipt.json',receipt)
            record.update(state='running',phase=phase,unit_finished=False);helper.atomic(job/'package-worker.json',record)
        def guard():
            remaining(deadline,1)
            repair_host.validate_envelope(helper,request)
        try:
            repair_host.require_admission(helper)
            guard();inspect(helper,binding['effective_plan'],binding);save('package_simulation')
            args=_args(binding)
            timeout=remaining(deadline,120)
            simulation=_run([args[0],'-s',*args[1:]],timeout,audit_path=job/'simulation-output.json') if binding['manager']=='apt' else _run([args[0],'--assumeno',*args[1:]],timeout,allowed=(0,1),audit_path=job/'simulation-output.json')
            rows=parse_apt_simulation(simulation) if binding['manager']=='apt' else parse_dnf_simulation(simulation)
            rows=validate_transaction(helper,binding,rows)
            transaction={'packages':rows,'simulation_sha256':hashlib.sha256(simulation.encode()).hexdigest(),
                         'source_hashes':binding['source_hashes'],'bound_at':time.time()}
            helper.atomic(job/'package-transaction.json',transaction)
            save('package_download');guard()
            args=_args(binding,rows)
            timeout=remaining(deadline,600,INSTALL_SECONDS+VERIFY_SECONDS+120)
            _run([args[0],'-y','--download-only',*args[1:]],timeout,allow_large_output=True,audit_path=job/'download-output.json') if binding['manager']=='apt' else _run([args[0],'-y','--downloadonly',*args[1:]],timeout,allow_large_output=True,audit_path=job/'download-output.json')
            guard();inspect(helper,binding['effective_plan'],binding)
            # Resolve exactly the same pinned transaction again before mutation.
            timeout=remaining(deadline,120,INSTALL_SECONDS+VERIFY_SECONDS)
            simulation2=_run([args[0],'-s',*args[1:]],timeout,audit_path=job/'simulation2-output.json') if binding['manager']=='apt' else _run([args[0],'--assumeno','--cacheonly',*args[1:]],timeout,allowed=(0,1),audit_path=job/'simulation2-output.json')
            rows2=validate_transaction(helper,binding,parse_apt_simulation(simulation2) if binding['manager']=='apt' else parse_dnf_simulation(simulation2))
            if rows2!=rows:raise ValueError('下载后实际解算事务改变，未执行安装')
            save('package_backup');manifest=_backup(helper,job,binding)
            receipt.update(backup_id=job.name,backup_verified=True,backup_kind='package_versions_and_configuration',
                           backup_files=len(manifest['files']))
            guard();inspect(helper,binding['effective_plan'],binding)
            before=installed_inventory(helper,binding['manager']);helper.atomic(job/'package-before.json',before)
            services_before=service_observation(helper)
            helper.atomic(job/'package-services-before.json',services_before)
            guarded=install_gate_args(helper,job,binding,args) if binding['manager']=='apt' else [
                dnf_python(helper),'-I',str(Path(__file__).resolve()),'--dnf-transaction',identifier]
            timeout=remaining(deadline,INSTALL_SECONDS,VERIFY_SECONDS)
            guard();receipt['mutation_started']=True;save('package_install')
            output=_run([guarded[0],'-y','--no-download',*guarded[1:]],timeout,allow_large_output=True,mutation=True,audit_path=job/'install-output.json') if binding['manager']=='apt' else _run(guarded,timeout,allow_large_output=True,mutation=True,audit_path=job/'install-output.json')
            proof=repair_policy.secure_read(job/'package-preinstall.json',limit=1<<20)
            if proof.get('transaction_sha256')!=hashlib.sha256(repair_policy.canonical(transaction)).hexdigest():
                raise ValueError('缺少实际安装集合闸门的独立回执')
            if _source_hashes(helper,binding['manager'])!=binding['source_hashes']:raise ValueError('升级后源/密钥配置发生变化，需核验实际状态')
            actual=installed_inventory(helper,binding['manager'])
            helper.atomic(job/'package-after.json',actual)
            valid,differences=inventory_diff(before,actual,rows,binding['manager'])
            helper.atomic(job/'package-diff.json',{'exact_declared_changes':valid,'differences':differences})
            receipt.update(package_diff_count=len(differences),package_diff= differences[:16],package_diff_truncated=len(differences)>16)
            if not valid:
                receipt.update(effect='out_of_plan_change')
                raise ValueError('完整包清单的实际差异超出声明变更或未完成全部升级')
            after=[]
            for row in rows:
                installed=_installed(helper,binding['manager'],row['name'])
                if installed!=row['target']:raise ValueError('实际安装后版本与绑定候选不匹配')
                after.append({'name':row['name'],'before':row['before'],'after':installed})
            receipt.update(state='succeeded',phase='package_verified',result_known=True,verified=True,effect='installed_versions_verified',
                           packages=after,output_sha256=output.sha256,output_bytes=output.size,
                           detail='已核对实际安装版本；仍需运行态和原漏洞复测。NEEDRESTART_MODE=l不禁止所有维护脚本自行重启服务。',
                           maintainer_script_service_effects='not_globally_prevented',running_processes_retested=False,
                           verification_scope='installed_package_versions',vulnerability_retest='pending',business_health='not_checked')
        except Exception as error:
            receipt.update(state='failed',verified=False,result_known=not receipt['mutation_started'],
                           effect=receipt.get('effect') or ('unknown' if receipt['mutation_started'] else 'not_started'),detail=str(error)[:500])
            if not receipt['mutation_started'] and isinstance(error,PackagePreflightError):
                receipt.update(preflight_code=error.preflight_code,package_rules_sha256=POLICY_SHA)
            if receipt['mutation_started'] and 'before' in locals() and not (job/'package-after.json').exists():
                try:
                    remaining(deadline,30)
                    actual=installed_inventory(helper,binding['manager'])
                    valid,differences=inventory_diff(before,actual,rows,binding['manager'])
                    helper.atomic(job/'package-after.json',actual)
                    helper.atomic(job/'package-diff.json',{'exact_declared_changes':valid,'differences':differences,'after_failure':True})
                    receipt.update(package_diff_count=len(differences),package_diff=differences[:16],package_diff_truncated=len(differences)>16)
                except Exception as observation:
                    receipt['post_failure_observation_error']=str(observation)[:200]
        if receipt['mutation_started'] and 'services_before' in locals():
            receipt['service_observation']=service_effects(services_before,service_observation(helper))
        if (job/'install-output.json').exists():
            logged=repair_policy.secure_read(job/'install-output.json',limit=1<<20)
            receipt['manager_outcome']={key:logged.get(key) for key in ('returncode','term_sent','kill_sent','stream_complete','bytes')}
        helper.atomic(job/'receipt.json',receipt)
        record.update(state=receipt['state'],result_known=receipt['result_known'],mutation_started=receipt['mutation_started'],
                      effect=receipt.get('effect','unknown'),unit_finished=False,finished_at=time.time())
        helper.atomic(job/'package-worker.json',record)
        ledger=repair_authority.ledger(helper)
        for item in ledger:
            if item.get('job_id')==identifier:item.update(state=receipt['state'],verified=receipt['verified'],
                result_known=receipt['result_known'],mutation_started=receipt['mutation_started'],
                effect=receipt.get('effect','unknown'),finished=time.time())
        helper.atomic(helper.STATE/'autonomy-ledger.json',ledger)


def main():
    if os.geteuid()!=0:raise SystemExit('Package worker requires root.')
    parser=argparse.ArgumentParser();group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--worker');group.add_argument('--apt-preinstall');group.add_argument('--dnf-transaction');args=parser.parse_args()
    identifier=args.worker or args.apt_preinstall or args.dnf_transaction
    if not re.fullmatch('[a-f0-9]{32}',identifier):raise SystemExit('Invalid job ID.')
    module=_load_helper()
    if args.worker:worker(module,args.worker)
    elif args.apt_preinstall:apt_preinstall(module,args.apt_preinstall,sys.stdin.buffer)
    else:dnf_transaction(module,args.dnf_transaction)


if __name__=='__main__':main()
