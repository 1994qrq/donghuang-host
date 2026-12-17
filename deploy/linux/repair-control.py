#!/usr/bin/env python3
"""Execute one administrator-approved immutable repair plan, with durable backups.

This is a root helper, not a model tool. Only the authenticated agent can enqueue
plans. Arbitrary commands are shown in full and require per-plan confirmation.
"""
import argparse
import base64
import hashlib
import json
import os
import pwd
from pathlib import Path
import re
import shutil
import selectors
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import threading
import fcntl
import types
sys.path.insert(0, str(Path(__file__).resolve().parent))
import repair_container
import repair_policy
import repair_authority
import repair_host

SPOOL = Path('/var/lib/donghuang-host/repair-jobs')
BACKUPS = Path('/var/backups/donghuang/repairs')
STATE = Path('/var/lib/donghuang-repair-control')
RUNTIME = None  # Tests/custom --state keep their isolated publication directory.
SERVICE_STATE = Path('/var/lib/donghuang-service-control')
ID = re.compile(r'^[a-f0-9]{32}$')
HASH = re.compile(r'^[a-f0-9]{64}$')
UNIT = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,120}\.service$')
MAX_BYTES = 8 << 30
MAX_FILES = 100000
AGENT_GID = None
AGENT_UID = None


def helper_api():
    # Also supports importlib test harnesses that do not register the module.
    return types.SimpleNamespace(**globals())


def atomic(path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(prefix='.'+path.name+'.', dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            if AGENT_GID is not None and path.name in ('receipt.json','ready','autonomy-policy.json','restored','files-restored.json'):
                os.fchown(f.fileno(), 0, AGENT_GID)
                os.fchmod(f.fileno(), 0o640)
            json.dump(value, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        sync_directory(path.parent)
    finally:
        try: tmp.unlink()
        except FileNotFoundError: pass


def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def digest(path):
    h = hashlib.sha256()
    parent, name = parent_fd(path)
    try: fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
    finally: os.close(parent)
    with os.fdopen(fd,'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError('目标不是普通文件')
        for part in iter(lambda: f.read(1 << 20), b''):
            h.update(part)
    return h.hexdigest()


def parent_fd(path):
    path=Path(path)
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=nxt
        return fd,path.name
    except Exception:
        os.close(fd);raise


def safe_attributes(attributes):
    # Unknown security metadata must never be silently dropped or copied onto
    # model-authored content. Preserve normal ACLs/SELinux and user attributes.
    if any(not (key.startswith('user.') or key in ('system.posix_acl_access',
               'system.posix_acl_default', 'security.selinux')) for key in attributes):
        raise ValueError('文件含不能安全继承的特权扩展属性，请人工处理')
    return attributes


def fd_xattrs(fd):
    result={}
    names=os.listxattr(fd)
    if len(names)>64:raise ValueError('文件扩展属性超过备份预算')
    for key in names:
        value=os.getxattr(fd,key)
        if len(value)>65536:raise ValueError('文件扩展属性过大')
        result[key]=base64.b64encode(value).decode()
    return safe_attributes(result)


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def safe_regular(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('修复目标必须是没有其他硬链接的普通文件')
    if info.st_mode & 0o7000:
        raise ValueError('修复目标含特殊权限位，请人工处理')


def snapshot_fd(fd, expected=None, expected_hash=None):
    before=os.fstat(fd)
    safe_regular(before)
    if expected is not None and file_identity(before)!=file_identity(expected):
        raise ValueError('文件身份或元数据在预检后发生变化')
    attributes=fd_xattrs(fd)
    h=hashlib.sha256()
    os.lseek(fd,0,os.SEEK_SET)
    remaining=before.st_size+1
    while remaining:
        part=os.read(fd,min(remaining,1<<20))
        if not part:break
        h.update(part);remaining-=len(part)
    if remaining==0:raise ValueError('文件在读取时增长')
    if file_identity(os.fstat(fd))!=file_identity(before):
        raise ValueError('文件在读取时发生变化')
    if expected_hash is not None and h.hexdigest()!=expected_hash:
        raise ValueError('文件内容在预检后发生变化')
    os.lseek(fd,0,os.SEEK_SET)
    return before,h.hexdigest(),attributes


def regular_snapshot(path, expected=None, expected_hash=None):
    parent,name=parent_fd(path)
    try:fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
    finally:os.close(parent)
    try:return snapshot_fd(fd,expected,expected_hash)
    finally:os.close(fd)


def xattrs(path):
    return regular_snapshot(path)[2]


def replace_file(path, content, mode, uid, gid, attributes=None, expected=None, expected_hash=None):
    if mode & 0o7000:raise ValueError('不能把特殊权限位赋予修复内容')
    attributes=safe_attributes(attributes or {})
    parent,name=parent_fd(path)
    tmp='.donghuang-repair-'+os.urandom(12).hex()
    try:
        current_fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        try:before,sha,_=snapshot_fd(current_fd,expected,expected_hash)
        finally:os.close(current_fd)
        fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=parent)
        with os.fdopen(fd,'wb') as f:
            if hasattr(content,'read'):shutil.copyfileobj(content,f,1<<20)
            else:f.write(content)
            os.fchown(f.fileno(),uid,gid);os.fchmod(f.fileno(),mode & 0o777)
            for key in fd_xattrs(f.fileno()):
                if key not in attributes:
                    if key=='security.selinux':raise ValueError('无法保留原文件的 SELinux 标签语义')
                    os.removexattr(f.fileno(),key)
            for key,value in attributes.items():os.setxattr(f.fileno(),key,base64.b64decode(value,validate=True))
            f.flush();os.fsync(f.fileno())
            created=os.fstat(f.fileno())
            if created.st_nlink!=1 or (stat.S_IMODE(created.st_mode),created.st_uid,created.st_gid)!=(mode,uid,gid):
                raise ValueError('文件权限或ACL无法按原值保留')
        current_fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        try:snapshot_fd(current_fd,before,sha)
        finally:os.close(current_fd)
        staged=os.stat(tmp,dir_fd=parent,follow_symlinks=False)
        if staged.st_nlink!=1 or file_identity(staged)!=file_identity(created):
            raise ValueError('原子替换前临时文件身份发生变化')
        os.replace(tmp,name,src_dir_fd=parent,dst_dir_fd=parent)
        current_fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        try:
            installed=os.fstat(current_fd)
            if (installed.st_dev,installed.st_ino)!=(created.st_dev,created.st_ino):
                raise ValueError('原子写入后文件身份发生变化')
        finally:os.close(current_fd)
        os.fsync(parent)
    finally:
        try:os.unlink(tmp,dir_fd=parent)
        except FileNotFoundError:pass
        os.close(parent)


def checked_path(value):
    p = Path(value)
    if not p.is_absolute() or str(p) != value or '..' in p.parts:
        raise ValueError('目标必须是规范的绝对路径')
    for parent in [p, *p.parents]:
        if parent.is_symlink():
            raise ValueError('目标路径包含符号链接')
    return p


def inside(p, root):
    return p == root or root in p.parents


def protected_path(path, check_package=True):
    protected = ['/etc/donghuang', '/etc/donghuang-repair', '/var/lib/donghuang-host',
                 '/var/lib/donghuang-repair-control', '/var/backups/donghuang',
                 '/var/lib/donghuang-service-control','/var/lib/donghuang-quarantine','/var/lib/donghuang-updater',
                 '/usr/local/bin/donghuang-host','/usr/local/bin/donghuang-update','/usr/local/bin/donghuang-deploy-gateway',
                 '/usr/local/share/donghuang-host', '/etc/ssh', '/etc/systemd',
                 '/etc/sudoers', '/etc/sudoers.d', '/etc/pam.d', '/etc/passwd',
                 '/etc/shadow', '/etc/group', '/etc/gshadow', '/root/.ssh',
                 '/proc', '/sys', '/dev', '/run', '/boot', str(STATE)+'-checks',
                 '/usr','/bin','/sbin','/lib','/lib32','/lib64','/libx32','/root',
                 '/etc/crontab','/etc/anacrontab','/var/spool/cron','/etc/environment',
                 '/etc/security','/etc/modprobe.d','/etc/udev','/etc/init.d',
                 '/etc/apt','/etc/dnf','/etc/pki','/etc/ca-certificates',
                 '/var/lib/dpkg','/var/lib/rpm','/var/lib/apt']
    if any(inside(path, Path(p)) or inside(Path(p), path) for p in protected):
        raise ValueError('目标包含管理、防护、凭据或备份目录，不能作为业务修复范围')
    parts=path.parts
    if len(parts)>2 and parts[1]=='etc' and parts[2].startswith(('cron.','profile','bash','ld.so','rc','yum')):
        raise ValueError('系统启动、调度、动态加载或软件源配置禁止业务修复')
    if len(parts)>3 and parts[1]=='home' and any(p.startswith('.') for p in parts[3:]):
        raise ValueError('用户目录中的点文件和配置禁止业务修复')
    if check_package and path.is_file():package_owned_path(path)


def package_owned_path(path):
    """Read-only package ownership, fail closed on unavailable/failed databases."""
    # No shell, options or glob expansion. A database miss is distinct from an
    # unavailable verifier; root changes must never treat an error as a miss.
    managers=[('/usr/bin/dpkg-query',['-S','--',str(path)]),('/usr/bin/rpm',['-qf','--',str(path)])]
    for executable,args in managers:
        if not Path(executable).exists():continue
        import repair_host
        program=repair_host.trusted_program(helper_api(),executable)
        result=subprocess.run([program,*args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              timeout=10,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        if result.returncode==0:raise ValueError('文件属于已安装软件包，须使用类型化软件包维护而非改写文件')
        diagnostic=result.stderr.decode('utf-8','replace')+result.stdout.decode('utf-8','replace')
        miss=('no path found matching pattern' in diagnostic if executable.endswith('dpkg-query') else 'is not owned by any package' in diagnostic)
        if result.returncode==1 and miss:return
        raise ValueError('软件包归属核验失败，拒绝文件改写')
    raise ValueError('无法核验软件包归属，拒绝文件改写')


def files_under(path):
    paths = [path]
    result = []
    count = 0
    while paths:
        p = paths.pop()
        st = p.lstat()
        count += 1
        if count > MAX_FILES:
            raise ValueError('备份目录超过 100000 个条目预算')
        if stat.S_ISREG(st.st_mode):
            if st.st_nlink!=1:raise ValueError('备份目标含硬链接，需先明确恢复方式')
            result.append((p, st))
        elif stat.S_ISDIR(st.st_mode):
            paths.extend(p.iterdir())
        else:
            raise ValueError('备份目标含链接、设备或特殊文件，需先调整备份范围')
    return result


def command_valid(c, root):
    argv = c.get('argv', [])
    if not isinstance(argv, list) or not 1 <= len(argv) <= 100 or any(not isinstance(a, str) or '\x00' in a or len(a) > 8192 for a in argv):
        raise ValueError('命令参数格式无效')
    exe = checked_path(argv[0])
    if not exe.is_file() or not os.access(exe, os.X_OK):
        raise ValueError('命令不可执行或没有权限：' + str(exe))
    executable_info=exe.stat()
    if executable_info.st_uid!=0 or executable_info.st_mode & 0o022:raise ValueError('命令入口必须由 root 拥有且不能被普通用户改写；业务脚本使用已确认的解释器入口')
    for parent in exe.parents:
        info=parent.stat()
        if info.st_uid!=0 or info.st_mode & 0o022:raise ValueError('命令入口的父目录不能由业务账户替换或改写')
    cwd = checked_path(c.get('cwd', str(root)))
    if not cwd.is_dir() or not inside(cwd, root):
        raise ValueError('命令工作目录不在授权目录内')
    timeout = c.get('timeout_seconds', 300)
    if type(timeout) is not int or not 1 <= timeout <= 1800:
        raise ValueError('单步超时须为 1～1800 秒')
    if 'expect_stdout' in c and (not isinstance(c['expect_stdout'], str) or len(c['expect_stdout'].encode()) > 65536):
        raise ValueError('预期输出须为不超过 64 KiB 的文本')


def replacement(change):
    if 'content' in change and change.get('content') is not None:
        if change.get('edits'):raise ValueError('完整内容与定点修改不能混用')
        value=change['content']
    else:
        edits=change.get('edits',[])
        if not isinstance(edits,list) or not 1<=len(edits)<=100:raise ValueError('变更需要完整内容或 1～100 个精确替换')
        path=checked_path(change['path'])
        parent,name=parent_fd(path)
        try:fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        finally:os.close(parent)
        with os.fdopen(fd,'rb') as f:
            info=os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size>1<<20:raise ValueError('文本修改目标不是普通文件或超过 1 MiB')
            raw=f.read((1<<20)+1)
        if hashlib.sha256(raw).hexdigest()!=change['before_sha256']:raise ValueError('定点修改前文件内容变化')
        value=raw.decode('utf-8')
        for edit in edits:
            old,new=edit.get('old'),edit.get('new')
            if not isinstance(old,str) or not old or not isinstance(new,str) or '[已隐藏]' in old or '[已隐藏]' in new or value.count(old)!=1:raise ValueError('定点修改原文不是唯一命中或包含脱敏占位符')
            value=value.replace(old,new,1)
    if not isinstance(value,str) or len(value.encode())>1<<20:raise ValueError('文件更新内容超过 1 MiB 或格式无效')
    if '[已隐藏]' in value:raise ValueError('文件更新含脱敏占位符，不能覆盖原文件')
    return value.encode()


def unit_identities(units,root):
    result=[];seen=set()
    for unit in units:
        if not isinstance(unit,str) or not UNIT.fullmatch(unit) or unit.startswith('-'):raise ValueError('重启服务名格式无效')
        command_valid({'argv':['/usr/bin/systemctl'],'cwd':str(root),'timeout_seconds':10},root)
        run=subprocess.run(['/usr/bin/systemctl','show','--no-pager','--property=Id,LoadState,ActiveState,MainPID,InvocationID,ExecMainStartTimestampMonotonic','--',unit],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'})
        if run.returncode or len(run.stdout)>16384:raise ValueError('无法核对服务的真实身份和当前实例')
        pairs=[line.split('=',1) for line in run.stdout.decode().splitlines() if '=' in line]
        if len(pairs)!=len({p[0] for p in pairs}):raise ValueError('服务身份响应包含多个对象')
        info=dict(pairs)
        if info.get('LoadState')!='loaded' or not UNIT.fullmatch(info.get('Id','')) or info.get('Id','').startswith(('-','donghuang','ssh','systemd','dbus')):
            raise ValueError('服务未加载，或别名指向管理/防护关键服务')
        if info.get('Id') in seen:raise ValueError('多个服务名指向同一实例，不重复重启别名')
        seen.add(info.get('Id'))
        result.append(info)
    return result


def inspect(plan, backup_root=BACKUPS, authorized=False, host_binding=None):
    if host_binding and (plan.get('container_action') is not None or plan.get('restart_units') or host_binding.get('kind') in ('container','service_restart')):
        raise ValueError('needs_owner: 重启服务或处置容器需要管理员逐次确认')
    if plan.get('package_action'):
        if not host_binding:raise ValueError('包动作需要root整机绑定')
        import repair_packages
        return repair_packages.inspect(helper_api(),plan,host_binding)
    if plan.get('container_action'):
        facts=repair_container.inspect(helper_api(), plan)
        if host_binding and (host_binding.get('kind')!='container' or facts['inventory_hash']!=host_binding.get('inventory_hash')):
            raise ValueError('整机容器目标在root绑定后发生变化，不重新绑定')
        return facts
    root = checked_path(plan.get('workspace', ''))
    restore=plan.get('restore_backup_id','')
    host_restore=False
    if ID.fullmatch(restore) and (STATE/'jobs'/restore/'bound-plan.json').exists():
        original_binding=repair_policy.secure_read(STATE/'jobs'/restore/'bound-plan.json',limit=4<<20)
        original_receipt=repair_policy.secure_read(STATE/'jobs'/restore/'receipt.json',limit=1<<20)
        host_restore=(original_binding.get('kind')=='files' and original_binding.get('effective_plan',{}).get('workspace')==str(root) and original_receipt.get('mode')==repair_host.MODE and
            original_receipt.get('bound_plan_sha256')==hashlib.sha256(repair_policy.canonical(original_binding)).hexdigest())
    if not root.is_dir() or (not host_binding and not host_restore and (len(root.parts) < 3 or root.parts[1] in ('proc', 'sys', 'dev', 'run', 'boot'))):
        raise ValueError('请选择具体的业务或软件安装目录')
    if not host_binding and not host_restore:protected_path(root)
    if not plan.get('title') or not plan.get('rollback_boundary'):
        raise ValueError('计划需要说明修复目标和恢复边界')
    recovery_health=False
    if restore:
        if not ID.fullmatch(restore) or plan.get('changes') or plan.get('commands'):
            raise ValueError('恢复计划只恢复备份文件及原作业服务；命令副作用须另行计划')
        if (STATE/'jobs'/restore/'files-restored.json').exists():
            raise ValueError('此作业的文件恢复已经成功，不重复恢复；后续变化需新计划')
        archive=backup_root/restore/'files.tar'
        manifest=json.loads((backup_root/restore/'manifest.json').read_text())
        if manifest['workspace']!=str(root) or digest(archive)!=manifest['archive_sha256']:
            raise ValueError('恢复备份身份或校验和不匹配')
        plan=dict(plan)
        receipt=json.loads((STATE/'jobs'/restore/'receipt.json').read_text())
        if receipt.get('recovery_verify'):
            if [repair_policy.command_key(c) for c in plan.get('verify') or []]!=[repair_policy.command_key(c) for c in receipt['recovery_verify']]:
                raise ValueError('恢复计划必须保留原作业的独立业务检查及检查账户')
            recovery_health=True
        postimages=receipt.get('files_written_sha256',{})
        if not postimages or receipt.get('automatically_restored'):
            raise ValueError('原作业没有可核验的修改后指纹，或已经恢复；不能提供通用撤销')
        originals={m['path']:m['sha256'] for m in manifest['files']}
        if any(p not in originals or digest(checked_path(p)) not in (sha,originals[p]) for p,sha in postimages.items()):
            raise ValueError('文件在原修复后又被改变，不能用旧备份覆盖当前状态')
        if plan.get('restart_units'):
            original_request=json.loads((STATE/'jobs'/restore/'request.json').read_text())
            original_plan=json.loads(original_request['plan_json'])
            if original_plan.get('commands') or plan['restart_units']!=original_plan.get('restart_units'):
                raise ValueError('恢复重启必须与无外部命令的原作业服务完全一致')
        plan['backup_paths']=[m['path'] for m in manifest['files'] if m['path'] in postimages]
    targets = (plan.get('backup_paths') or [])
    if not isinstance(targets, list) or not 1 <= len(targets) <= (100 if host_binding or host_restore else 32):
        raise ValueError('必须指定 1～32 个备份目标')
    files = {}
    for value in targets:
        path = checked_path(value)
        protected_path(path)
        if not inside(path, root):
            raise ValueError('备份目标不在本次授权目录内')
        for p, st in files_under(path):
            files[str(p)] = st
    size = sum(s.st_size for s in files.values())
    if not files:raise ValueError('备份范围没有普通文件，不能把空备份当作恢复保障')
    if size > MAX_BYTES or len(files) > MAX_FILES:
        raise ValueError('备份超过 8 GiB / 100000 文件预算')
    changes = (plan.get('changes') or [])
    if len(changes) > 100:
        raise ValueError('文件变更超过 100 项')
    for change in changes:
        p = checked_path(change['path'])
        protected_path(p)
        if str(p) not in files or not inside(p, root):
            raise ValueError('变更文件必须已经包含在备份范围内')
        if not HASH.fullmatch(change.get('before_sha256', '')) or digest(p) != change['before_sha256']:
            raise ValueError('文件已变化，请重新生成计划：' + str(p))
        replacement(change)
        if not os.access(p, os.R_OK | os.W_OK) or not os.access(p.parent, os.W_OK):
            raise ValueError('没有读取、写入或替换目标文件的权限')
    if changes and not plan.get('commands') and not plan.get('restart_units') and all(hashlib.sha256(replacement(c)).hexdigest()==c['before_sha256'] for c in changes):
        raise ValueError('文件已满足此计划目标，不重复写入相同内容')
    commands = (plan.get('commands') or [])
    verify = (plan.get('verify') or [])
    if not verify and not host_restore or len(commands) > 20 or len(verify) > (110 if host_binding else 20):
        raise ValueError('需要 1～20 个验证步骤，执行步骤最多 20 个')
    for c in commands + verify:
        # The workspace bounds backed-up files, not a command sandbox. Manual
        # argv/cwd are explicitly confirmed; autonomous ones exactly match the
        # separate root-owned rule. The UI shows both directories.
        command_valid(c, Path(c.get('cwd',str(root))))
    units = (plan.get('restart_units') or [])
    if len(units) > 10 or any(not UNIT.fullmatch(u) or u.startswith(('donghuang', 'ssh', 'systemd', 'dbus')) for u in units):
        raise ValueError('重启单元无效或属于管理与防护关键服务')
    if units:command_valid({'argv':['/usr/bin/systemctl'],'cwd':str(root),'timeout_seconds':120},root)
    if not changes and not commands and not units and not restore:
        raise ValueError('计划没有实际修复步骤')
    ancestor = backup_root
    while not ancestor.exists():
        ancestor = ancestor.parent
    checked_path(str(ancestor))
    free = shutil.disk_usage(ancestor).free
    change_bytes = sum(len(replacement(c)) for c in changes)
    required = size + max(size // 5, 64 << 20) + len(files)*4096 + change_bytes * 2 + (8 << 20)
    if free < required:
        raise ValueError('备份文件系统剩余空间不足：需要 %d，可用 %d' % (required, free))
    if not os.access(ancestor, os.W_OK):
        raise ValueError('没有备份目录写入权限')
    if shutil.disk_usage(root).free < change_bytes*2+(64<<20):
        raise ValueError('目标文件系统剩余空间不足，不能保证原子替换')
    if restore and shutil.disk_usage(root).free < (backup_root/restore/'files.tar').stat().st_size+(64<<20):raise ValueError('目标文件系统没有足够空间恢复备份')
    identities=[]
    for name,expected in sorted(files.items()):
        info,sha,attributes=regular_snapshot(Path(name),expected)
        identities.append((name,*file_identity(info),sha,attributes))
    commands_identity=[(c['argv'][0],digest(Path(c['argv'][0]))) for c in commands+verify]
    if units:commands_identity.append(('/usr/bin/systemctl',digest(Path('/usr/bin/systemctl'))))
    services=unit_identities(units,root)
    fingerprint = hashlib.sha256(json.dumps([identities,commands_identity,services],sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'allowed': True, 'run_uid': os.geteuid(), 'backup_bytes': size, 'required_free_bytes': required, 'available_bytes': free, 'file_count': len(files), 'inventory_hash': fingerprint, 'files': files, 'executable_hashes':dict(commands_identity),'unit_states':services,'recovery_health':recovery_health}


class StepFailure(ValueError):
    def __init__(self,message,receipt):
        super().__init__(message)
        self.receipt=receipt


def verifier_launch_preflight(run_as):
    account=pwd.getpwnam(run_as)
    if account.pw_uid==0:return
    # Metadata only: do not run a business command during authority/plan checks.
    caps={line.split(':',1)[0]:line.split(':',1)[1].strip()
          for line in Path('/proc/self/status').read_text().splitlines() if ':' in line}
    effective=int(caps.get('CapEff','0'),16)
    required={0:'CAP_CHOWN',6:'CAP_SETGID',7:'CAP_SETUID',8:'CAP_SETPCAP'}
    missing=[name for bit,name in required.items() if not effective&(1<<bit)]
    if missing:
        raise StepFailure('独立验证器启动条件不满足，root助手缺少 '+', '.join(missing)+'；尚未写入业务文件',
                          {'error_code':'validator_launcher_capabilities','missing_capabilities':missing,
                           'output_withheld':True,'run_as':run_as,'mutation_started':False,'launch_attempted':False})


def run_command(c, root, expected_hashes=None, run_as=None, allow_root=False, verification_hashes=None, *, typed_restart_unit=None):
    # Output never goes into the model context or console: commands may print
    # credentials. Keep only status and a hash; private raw output is bounded.
    command_valid(c, root)
    if expected_hashes is not None and expected_hashes.get(c['argv'][0])!=digest(Path(c['argv'][0])):raise ValueError('命令入口在预检后发生变化')
    argv = c['argv']
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/root'}
    if verification_hashes is not None:
        # Internal execution context, never accepted from an AI command or
        # authorization form. Native checkers bind their actual input buffer.
        env['DONGHUANG_VERIFY_FILE_HASHES']=json.dumps(verification_hashes,separators=(',',':'))
    run_as = run_as or c.get('run_as')
    if typed_restart_unit is not None:
        # Only restart_service passes this separate Python parameter, never a
        # JSON field. Retain the existing typed, identity-bound service path.
        if not UNIT.fullmatch(typed_restart_unit) or c['argv'] not in (
            ['/usr/bin/systemctl','--no-block','restart',typed_restart_unit],
            ['/usr/bin/systemctl','restart',typed_restart_unit]):raise ValueError('类型化服务重启参数不匹配')
    elif not run_as or pwd.getpwnam(run_as).pw_uid==0:
        repair_authority.reject_inline_command(c)
    home = None
    if run_as:
        account = pwd.getpwnam(run_as)
        if account.pw_uid == 0 and not allow_root: raise ValueError('此步骤没有固定 root 命令授权')
        if account.pw_uid != 0:
            verifier_launch_preflight(run_as)
            command_valid({'argv':['/usr/bin/setpriv'],'cwd':str(root),'timeout_seconds':30},root)
            argv = ['/usr/bin/setpriv','--reuid='+str(account.pw_uid),'--regid='+str(account.pw_gid),'--clear-groups','--no-new-privs','--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all',*argv]
        home = tempfile.TemporaryDirectory(prefix='dh-verify-home-')
        os.chown(home.name,account.pw_uid,account.pw_gid)
        env.update(HOME=home.name,PYTHONNOUSERSITE='1')
    with selectors.DefaultSelector() as selector:
        process = subprocess.Popen(argv, cwd=c.get('cwd', str(root)), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, env=env)
        os.set_blocking(process.stdout.fileno(),False)
        selector.register(process.stdout,selectors.EVENT_READ)
        deadline=time.monotonic()+c.get('timeout_seconds',300)
        h=hashlib.sha256();captured=0; output=bytearray(); output_bytes=0; exited_at=None; inherited_output=False; diagnostic=bytearray()
        try:
            while selector.get_map():
                if time.monotonic()>deadline:raise subprocess.TimeoutExpired(c['argv'][0],c.get('timeout_seconds',300))
                if process.poll() is not None:
                    if exited_at is None: exited_at=time.monotonic()
                    if time.monotonic()-exited_at>2:
                        inherited_output=True
                        break
                for key,_ in selector.select(0.1):
                    chunk=os.read(key.fileobj.fileno(),65536)
                    if not chunk:selector.unregister(key.fileobj)
                    else:
                        diagnostic.extend(chunk)
                        if len(diagnostic)>8192:del diagnostic[:-8192]
                        output_bytes += len(chunk)
                        if 'expect_stdout' in c and len(output) <= 65536: output.extend(chunk[:65537-len(output)])
                        if captured < 1<<20:
                            bounded=chunk[:(1<<20)-captured];h.update(bounded);captured+=len(bounded)
            code=process.wait(timeout=max(0.1,deadline-time.monotonic()))
        except BaseException as error:
            import signal
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            process.wait()
            if isinstance(error,subprocess.TimeoutExpired):raise StepFailure('步骤超时，已终止该步骤的进程组',
                {'exit_code':process.returncode,'error_code':'timeout','output_prefix_sha256':h.hexdigest(),
                 'output_bytes':output_bytes,'output_withheld':True,'run_as':run_as or 'root','process_group_terminated':True}) from error
            raise
        finally:
            process.stdout.close()
            if run_as:
                import signal
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            if home is not None:home.cleanup()
        receipt = {'exit_code': code, 'output_prefix_sha256': h.hexdigest(), 'output_bytes':output_bytes,
                   'hashed_prefix_bytes':captured,'output_withheld': True, 'run_as': run_as or 'root', 'inherited_output_closed': inherited_output}
        if code != 0:
            text=bytes(diagnostic).lower()
            categories=[(b'apply bounding set','验证器降权所需能力不足'),(b'error while loading shared libraries','运行时动态库不可用'),(b'permission denied','权限不足'),(b'no space left','磁盘空间不足'),(b'no such file','路径不存在'),(b'connection refused','服务连接失败'),(b'syntaxerror','脚本语法错误'),(b'syntax error','配置或脚本语法错误'),(b'assertionerror','检查条件不满足')]
            category=next((label for needle,label in categories if needle in text),'未满足执行条件')
            receipt.update(error_code='nonzero_exit',category=category)
            raise StepFailure('步骤执行失败（'+category+'），退出码 ' + str(code),receipt)
        if run_as and inherited_output:
            raise StepFailure('步骤主进程退出后仍有后台输出，已清理其进程组，不能确认完整执行',dict(receipt,error_code='inherited_output'))
        if 'expect_stdout' in c:
            if inherited_output or output_bytes > 65536 or output.decode('utf-8', errors='strict').strip() != c['expect_stdout'].strip():
                raise StepFailure('命令退出成功，但实际输出未满足预期；验证失败',dict(receipt,error_code='output_predicate'))
            receipt['predicate_verified'] = True
        return receipt


def restart_service(unit, root, hashes, guard, asynchronous=True):
    # Coordinate the short systemd submission with the existing isolation
    # helper. Never resurrect a service held/disabled by incident response.
    if not UNIT.fullmatch(unit) or unit.startswith(('donghuang','ssh','systemd','dbus')):raise ValueError('不可重启管理或防护服务')
    lock=None
    try:
        if SERVICE_STATE.exists():
            checked_path(str(SERVICE_STATE))
            fd=os.open(SERVICE_STATE/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
            lock=os.fdopen(fd,'a')
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise ValueError('处置中心正在操作服务，未抢占或重复启动')
            for name in ('stopped.json','disabled.json'):
                path=SERVICE_STATE/name
                if path.exists() and unit in json.loads(path.read_text()):
                    raise ValueError('服务处于安全隔离/禁用状态，须先在原处置记录恢复：'+unit)
        guard()
        argv=['/usr/bin/systemctl',*(['--no-block'] if asynchronous else []),'restart',unit]
        return run_command({'argv':argv,'cwd':str(root),'timeout_seconds':30 if asynchronous else 120},root,hashes,typed_restart_unit=unit)
    finally:
        if lock:lock.close()


def execute(plan, job_dir, expected_inventory, backup_root=BACKUPS, authorization=None):
    guard = authorization.guard if authorization else lambda: None
    binding=authorization.binding if authorization and authorization.host_mode else None
    if authorization and authorization.host_mode and (plan.get('container_action') is not None or plan.get('restart_units') or not binding or binding.get('kind') in ('container','service_restart')):
        raise ValueError('needs_owner: 重启服务或处置容器需要管理员逐次确认')
    if plan.get('package_action'):
        import repair_packages
        return repair_packages.execute(helper_api(),plan,job_dir,expected_inventory,authorization)
    if plan.get('container_action'):
        return repair_container.execute(helper_api(), plan, job_dir, expected_inventory, guard)
    facts = inspect(plan, backup_root, authorization is not None, binding)
    if facts['inventory_hash'] != expected_inventory:
        raise ValueError('备份目标在预览后发生变化，请重新确认')
    root = Path(plan['workspace'])
    written_hashes = {}
    restored_hashes = None
    failed_steps=[]
    native_paths=set(authorization.scope.get('native_syntax_paths',[])) if authorization else set()
    if authorization and authorization.scope.get('native_syntax_only') and any(c['path'] not in native_paths for c in plan.get('changes',[])):
        raise ValueError('快捷授权的每个变更文件必须有对应的独立语法检查')
    if authorization and authorization.scope.get('native_syntax_only') and plan.get('restore_backup_id') and any(p not in native_paths for p in facts['files']):
        raise ValueError('快捷授权的每个恢复文件必须有对应的独立语法检查')
    def verify_postimages():
        for name,expected in (restored_hashes if restored_hashes is not None else written_hashes).items():
            regular_snapshot(Path(name),expected_hash=expected)
    def command(c, verifier=False):
        if verifier:verify_postimages()
        if verifier and authorization and authorization.scope.get('native_syntax_only') and any(p not in native_paths for p in written_hashes):
            raise ValueError('快捷验证缺少本次写入文件的完整哈希绑定')
        if verifier and authorization:
            # Complete read-only verification under the job's captured grant,
            # even when new forward mutations have been disabled meanwhile.
            for value,expected in authorization.scope.get('pinned_inputs',{}).items():
                if digest(checked_path(value))!=expected:raise ValueError('独立检查器在作业中发生变化')
        privileged=bool(c.get('run_as')=='root' and (authorization is None or not verifier))
        identity=('root' if privileged else authorization.scope['verify_as' if verifier else 'run_as']) if authorization else None
        if privileged and authorization:
            repair_policy.no_active_isolation(helper_api())
            for value,expected in authorization.scope.get('pinned_inputs',{}).items():
                if digest(checked_path(value))!=expected:raise ValueError('固定 root 程序或输入在启动前改变')
        verification_hashes={p:sha for p,sha in (restored_hashes if restored_hashes is not None else written_hashes).items() if p in native_paths} if verifier else None
        if verifier and authorization and authorization.host_mode:
            verification_hashes=repair_host.prepare_snapshots(helper_api(),c,authorization.scope)
        try:result=run_command(c, Path(c.get('cwd',str(root))), facts['executable_hashes'], identity, privileged,verification_hashes)
        except StepFailure as error:
            # Only bounded statuses, known categories and output hashes are
            # durable/public. Never copy command stdout/stderr into model data.
            record=dict(error.receipt,role='validation' if verifier else 'command',time=time.time(),
                        executable_sha256=facts['executable_hashes'].get(c['argv'][0]))
            failed_steps.append(record)
            if len(failed_steps)>32:del failed_steps[:-32]
            atomic(job_dir/'step-diagnostics.json',{'version':1,'steps':failed_steps,'raw_output_retained':False})
            raise
        if verifier:verify_postimages()
        if privileged and authorization:
            try:repair_policy.no_active_isolation(helper_api())
            except Exception as error:raise ValueError('root 命令执行期间出现隔离状态变化，需核对实际效果：'+str(error))
        return result
    def health(checks=None):
        # Read-only administrator-defined checks may need service warm-up.
        last_error = None
        deadline = time.monotonic()+60
        for attempt in range(6):
            try:
                result=[]
                for unit in plan.get('restart_units') or []:
                    run_command({'argv':['/usr/bin/systemctl','is-active',unit],'cwd':str(root),'timeout_seconds':5,'expect_stdout':'active'},root,facts['executable_hashes'])
                for c in (checks if checks is not None else authorization.scope.get('health_checks', [])):
                    remaining=int(deadline-time.monotonic())
                    if remaining<1:raise ValueError('业务健康检查达到 60 秒总预算')
                    bounded=dict(c);bounded['timeout_seconds']=min(c.get('timeout_seconds',30),remaining)
                    result.append(command(bounded,True))
                return result
            except Exception as error:
                last_error=error
                if attempt==5 or time.monotonic()+2>=deadline:break
                time.sleep(min(5,max(0,deadline-time.monotonic())))
        raise last_error
    guard()
    if authorization:verifier_launch_preflight(authorization.scope['verify_as'])
    baseline={'checked':False}
    if authorization:
        # Record the baseline; a broken application is precisely something the
        # authorized repair may need to fix. Post-repair checks remain mandatory.
        if authorization.scope.get('health_checks'):
            try:
                for c in authorization.scope.get('health_checks',[]):command(c,True)
                baseline={'checked':True,'healthy':True}
            except Exception as error:baseline={'checked':True,'healthy':False,'error':str(error)}
        else:baseline={'checked':False,'reason':'没有业务健康对照；仅核对本次独立内容检查'}
        for unit in plan.get('restart_units') or []:
            run_command({'argv': ['/usr/bin/systemctl', 'is-active', unit], 'cwd': str(root), 'timeout_seconds': 30, 'expect_stdout': 'active'}, root, facts['executable_hashes'])
    backup = backup_root / job_dir.name
    backup.mkdir(parents=True, mode=0o700, exist_ok=False)
    sync_directory(backup_root)
    manifest = []
    attributes_bytes=0
    archive = backup / 'files.tar'
    with tarfile.open(archive, 'w') as tar:
        for name, before in sorted(facts['files'].items()):
            p = checked_path(name)
            parent,name=parent_fd(p)
            try:fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
            finally:os.close(parent)
            with os.fdopen(fd,'rb') as source:
                current,sha,attrs=snapshot_fd(source.fileno(),before)
                info=tarfile.TarInfo(str(p.relative_to(root)));info.size=current.st_size;info.mode=stat.S_IMODE(current.st_mode);info.uid=current.st_uid;info.gid=current.st_gid
                tar.addfile(info,source)
                snapshot_fd(source.fileno(),current,sha)
            regular_snapshot(p,current,sha)
            manifest.append({'path': str(p), 'sha256': sha, 'mode': stat.S_IMODE(before.st_mode), 'uid': before.st_uid, 'gid': before.st_gid,'xattrs':attrs,'mtime_ns':before.st_mtime_ns})
            attributes_bytes+=len(json.dumps(attrs))
            if attributes_bytes>16<<20:raise ValueError('扩展属性备份超过 16 MiB 预算')
    # Check the archived bytes, not merely the original files.
    with tarfile.open(archive) as tar:
        by_path = {str(Path(m['path']).relative_to(root)): m for m in manifest}
        for member in tar:
            f = tar.extractfile(member)
            h = hashlib.sha256()
            for part in iter(lambda: f.read(1 << 20), b''):
                h.update(part)
            if h.hexdigest() != by_path[member.name]['sha256']:
                raise ValueError('备份校验失败，未执行修复')
    archive.chmod(0o600)
    with archive.open('rb') as f:
        os.fsync(f.fileno())
    atomic(backup / 'manifest.json', {'workspace': str(root), 'files': manifest, 'archive_sha256': digest(archive)})
    atomic(job_dir / 'receipt.json', {'state': 'backed_up', 'backup_id': job_dir.name, 'backup_verified': True})
    written = []
    commands_started = False
    restarted = []
    receipts = []
    phase = 'files'
    restore_files_complete=False
    def checkpoint():
        receipt={'state':'backed_up','phase':phase,'backup_id':job_dir.name,'backup_verified':True,'files_written_sha256':dict(written_hashes),'commands_started':commands_started,'restarted_units':list(restarted),'verified':False}
        if authorization:receipt['recovery_verify']=[dict(c,run_as=authorization.scope['verify_as']) for c in authorization.scope['health_checks']]
        atomic(job_dir/'receipt.json',receipt)
    try:
        if plan.get('restore_backup_id'):
            old=backup_root/plan['restore_backup_id']
            original=json.loads((old/'manifest.json').read_text())
            if digest(old/'files.tar')!=original['archive_sha256']:raise ValueError('恢复备份已改变')
            with tarfile.open(old/'files.tar') as tar:
                for m in original['files']:
                    if m['path'] not in facts['files']:continue
                    p=checked_path(m['path'])
                    protected_path(p)
                    if not inside(p,root):raise ValueError('备份恢复路径越界')
                    member=tar.getmember(str(p.relative_to(root)))
                    if not member.isfile() or member.size>MAX_BYTES:raise ValueError('备份成员无效')
                    stream=tar.extractfile(member)
                    h=hashlib.sha256()
                    for part in iter(lambda:stream.read(1<<20),b''):h.update(part)
                    if h.hexdigest()!=m['sha256']:raise ValueError('恢复文件校验失败')
                    postimages=json.loads((STATE/'jobs'/plan['restore_backup_id']/'receipt.json').read_text()).get('files_written_sha256',{})
                    current=digest(p)
                    if current==m['sha256']:continue
                    if current!=postimages.get(str(p)):raise ValueError('恢复写入前目标又发生变化')
                    restore_identity,_,_=regular_snapshot(p,facts['files'][str(p)],current)
                    written.append(str(p))
                    written_hashes[str(p)]=m['sha256']
                    checkpoint()
                    with tar.extractfile(member) as content:replace_file(p,content,m['mode'],m['uid'],m['gid'],m.get('xattrs',{}),expected=restore_identity,expected_hash=current)
                    if digest(p)!=m['sha256']:raise ValueError('恢复后文件内容校验失败')
            restore_files_complete=True
        # All checks complete before the first write. Recheck each target too.
        for change in (plan.get('changes') or []):
            guard()
            p = checked_path(change['path'])
            before,_,attrs=regular_snapshot(p,facts['files'][str(p)],change['before_sha256'])
            content = replacement(change)
            # Record the intended postimage before rename/fsync so an fsync
            # failure cannot hide a write that already happened.
            written.append(str(p))
            written_hashes[str(p)] = hashlib.sha256(content).hexdigest()
            checkpoint()
            replace_file(p,content,stat.S_IMODE(before.st_mode),before.st_uid,before.st_gid,attrs,
                         expected=before,expected_hash=change['before_sha256'])
            if digest(p)!=written_hashes[str(p)]:raise ValueError('写入后文件校验失败')
        phase = 'commands'
        for c in (plan.get('commands') or []):
            guard()
            commands_started = True
            checkpoint()
            receipts.append(command(c))
        if authorization:
            phase = 'validate'
            for c in authorization.scope.get('validators', []):
                receipts.append(command(c,True))
        phase = 'restart'
        for unit in (plan.get('restart_units') or []):
            guard()
            restarted.append(unit)
            checkpoint()
            receipts.append(restart_service(unit,root,facts['executable_hashes'],guard,authorization is not None))
        phase = 'verify'
        if authorization: receipts.extend(health())
        elif facts.get('recovery_health'): receipts.extend(health(plan['verify']))
        else:
            for c in plan['verify']: receipts.append(command(c))
        verify_postimages()
        result = {'state': 'succeeded', 'backup_id': job_dir.name, 'backup_verified': True, 'steps': receipts, 'verified': True, 'files_written_sha256': written_hashes, 'baseline':baseline, 'effect': 'authorized_checks_passed', 'note': '仅确认计划内验证器和业务检查通过；不因条目消失、服务停止或退出码为零宣称漏洞已彻底修复。'}
        if authorization:
            result['recovery_verify']=[dict(c,run_as=authorization.scope['verify_as']) for c in authorization.scope['health_checks']]
            if authorization.host_mode:
                result.update(mode=repair_host.MODE,bound_plan_sha256=authorization.binding_sha,
                              recovery_workspace='/',
                              verification_coverage=authorization.scope.get('verification_coverage',[]),
                              business_health_checked=bool(authorization.scope.get('health_checks')))
        return result
    except Exception as e:
        # Commands, services and migrations can have external effects. Preserve
        # the backup and actual state for an explicitly approved recovery plan.
        result = {'state': 'failed', 'phase': phase, 'backup_id': job_dir.name, 'backup_verified': True, 'files_written': written[:100], 'files_written_count':len(written), 'files_written_sha256': written_hashes, 'steps': receipts+failed_steps, 'baseline':baseline, 'verified': False, 'error': str(e), 'recovery': '备份已保留；需预览并确认恢复，命令/数据库/重启的副作用不承诺自动回滚'}
        if restore_files_complete:result['files_restored']=True
        if authorization:
            result['recovery_verify']=[dict(c,run_as=authorization.scope['verify_as']) for c in authorization.scope['health_checks']]
        if authorization and written and not commands_started and not plan.get('restore_backup_id'):
            recovery_files=[]
            try:
                originals={m['path']:m['sha256'] for m in manifest}
                if digest(archive) != json.loads((backup/'manifest.json').read_text())['archive_sha256']:
                    raise ValueError('恢复备份校验失败')
                with tarfile.open(archive) as tar:
                    for entry in manifest:
                        if entry['path'] not in written_hashes: continue
                        record={'path':entry['path'],'state':'not_restored'}
                        try:
                            p = checked_path(entry['path']); protected_path(p)
                            current=digest(p)
                            restore_identity,_,restore_attrs=regular_snapshot(p,expected_hash=current)
                            if (stat.S_IMODE(restore_identity.st_mode),restore_identity.st_uid,restore_identity.st_gid,restore_attrs)!=(entry['mode'],entry['uid'],entry['gid'],entry.get('xattrs',{})):
                                raise ValueError('文件权限或扩展属性已被其他操作改变，保留当前元数据')
                            if current==entry['sha256']:
                                record['state']='already_original'
                            elif current != written_hashes[str(p)]:
                                raise ValueError('文件已被其他操作改变，保留该文件当前内容')
                            else:
                                with tar.extractfile(str(p.relative_to(root))) as content:
                                    replace_file(p, content, entry['mode'], entry['uid'], entry['gid'], entry.get('xattrs', {}),expected=restore_identity,expected_hash=current)
                                if digest(p) != entry['sha256']: raise ValueError('恢复后文件校验失败')
                                record['state']='restored'
                        except Exception as error:
                            record['error']=str(error)[:500]
                        recovery_files.append(record)
                        result['recovery_files']=list(recovery_files)
                        result['automatically_restored']=False
                        result['files_restored']=False
                        result['recovery']='正在逐文件核对恢复；冲突文件保留当前内容，不影响其他安全文件恢复。'
                        atomic(job_dir/'receipt.json',result)
                result['recovery_files']=recovery_files
                if any(item['state']=='not_restored' for item in recovery_files):
                    result['recovery_partial']=any(item['state'] in ('restored','already_original') for item in recovery_files)
                    raise ValueError('部分文件存在冲突或无法恢复；已逐项保存结果')
                result['files_restored']=True
                restored_hashes={p:originals[p] for p in written_hashes}
                for unit in restarted:
                    # Compensation is limited to this job's own restarted
                    # units. Incident-response holds are still checked.
                    restart_service(unit,root,facts['executable_hashes'],lambda:None)
                if restarted: health()
                result.update(automatically_restored=True, recovery='修复失败；本次修改的文件已恢复。'+('原运行服务及业务检查通过。' if restarted else '本作业未重启服务。')+'原问题仍未确认修复。')
            except Exception as recovery_error:
                result.update(automatically_restored=False, recovery_error=str(recovery_error), recovery='自动恢复未完成，已停止；保留备份和实际执行记录，需人工核对。')
        return result


def process(job, backup_root=BACKUPS, envelope=None):
    if envelope is None: envelope = json.loads((job / 'request.json').read_text())
    if envelope.get('operation') in repair_authority.KNOWN_POLICY_OPERATIONS:
        result = repair_authority.process(helper_api(), job, envelope)
        result['operation'] = envelope['operation']
        atomic(job / 'receipt.json', result)
        return
    raw = envelope['plan_json']
    plan_hash = hashlib.sha256(raw.encode()).hexdigest()
    if plan_hash != envelope['plan_sha256'] or not HASH.fullmatch(plan_hash):
        raise ValueError('计划内容校验失败')
    plan = json.loads(raw)
    action = envelope['operation']
    if action == 'container_state':
        result={'state':'observed','container':repair_container.snapshot(helper_api(),(plan.get('container_action') or {}).get('id')),'observed_at':time.time(),'read_only':True}
    elif action == 'inspect':
        result = inspect(plan, backup_root)
        result.pop('files', None)
        result.update(state='previewed', plan_sha256=plan_hash, prepared_at=time.time())
    elif action == 'execute':
        preview_id=envelope.get('preview_id','')
        if not ID.fullmatch(preview_id):raise ValueError('缺少 root 预检回执')
        previous=STATE/'jobs'/preview_id
        prepared=json.loads((previous/'receipt.json').read_text())
        request=json.loads((previous/'request.json').read_text())
        if prepared.get('state')!='previewed' or prepared.get('plan_sha256')!=plan_hash or request.get('plan_sha256')!=plan_hash or prepared.get('inventory_hash')!=envelope.get('inventory_hash') or time.time()-prepared.get('prepared_at',0)>900:raise ValueError('预检已过期、目标或计划已变化')
        if envelope.get('confirmed_sha256') != plan_hash or time.time() > envelope.get('approved_until', 0):
            raise ValueError('管理员授权已过期或计划已改变')
        fd=os.open(previous/'consumed',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        try:os.fsync(fd)
        finally:os.close(fd)
        sync_directory(previous)
        result = execute(plan, job, envelope['inventory_hash'], backup_root)
    elif action == 'autonomous':
        try:
            authority = repair_policy.Authorization(helper_api(), plan, envelope, job)
            plan=authority.plan
            facts = inspect(plan, backup_root, True, authority.binding if authority.host_mode else None)
            authority.claim(facts)
        except Exception as error:
            rejected={'state':'failed','phase':'preflight','mutation_started':False,'result_known':True,
                      'effect':'not_started','verified':False,'error':str(error)}
            if getattr(error,'preflight_code',None):
                rejected.update(preflight_code=error.preflight_code,package_rules_sha256=error.package_rules_sha256)
            if isinstance(error,StepFailure):
                rejected['steps']=[error.receipt]
                atomic(job/'step-diagnostics.json',{'version':1,'steps':rejected['steps'],'raw_output_retained':False})
            atomic(job/'receipt.json',rejected)
            raise
        try:
            result = execute(plan, job, facts['inventory_hash'], backup_root, authority)
        except Exception as error:
            result = {'state': 'failed', 'error': str(error), 'verified': False}
            if isinstance(error,StepFailure):
                result['steps']=[error.receipt]
                atomic(job/'step-diagnostics.json',{'version':1,'steps':result['steps'],'raw_output_retained':False})
                if error.receipt.get('mutation_started') is False and error.receipt.get('launch_attempted') is False:
                    result.update(mutation_started=False,result_known=True,effect='not_started')
        result.update(origin='autonomous', scope_id=envelope.get('scope_id','host'), case_key=envelope['case_key'], policy_sha256=envelope['policy_sha256'])
        if authority.host_mode:
            result.update(mode=repair_host.MODE,host_id=authority.policy['host_id'],
                          authority_generation=authority.policy['authority_generation'],bound_plan_sha256=authority.binding_sha)
            if authority.binding.get('kind')=='files':result['recovery_workspace']=authority.scope['workspace']
        atomic(job / 'receipt.json', result)
        try: authority.finish(result)
        except Exception as error:
            result['audit_error']='执行结果已保留，但账本终态写入失败：'+str(error)
    else:
        raise ValueError('未知修复操作')
    atomic(job / 'receipt.json', result)
    if result.get('state')=='succeeded' and plan.get('restore_backup_id'):
        try:atomic(STATE/'jobs'/plan['restore_backup_id']/'files-restored.json',{'job_id':job.name,'completed_at':time.time()})
        except Exception as error:
            result['audit_error']='恢复已通过，但原作业恢复标记写入失败：'+str(error)
            atomic(job/'receipt.json',result)


def main():
    global AGENT_GID, AGENT_UID, STATE, SPOOL, BACKUPS, RUNTIME
    if os.geteuid() != 0: raise SystemExit('repair helper requires root')
    parser=argparse.ArgumentParser()
    parser.add_argument('--agent-user',default='donghuang-host')
    parser.add_argument('--state',default=str(STATE))
    parser.add_argument('--runtime',default=None)
    parser.add_argument('--spool',default=str(SPOOL))
    parser.add_argument('--backups',default=str(BACKUPS))
    parser.add_argument('--policy',default=str(repair_policy.POLICY))
    args=parser.parse_args()
    STATE,SPOOL,BACKUPS=Path(args.state),Path(args.spool),Path(args.backups)
    RUNTIME=Path(args.runtime) if args.runtime else (Path('/run/donghuang-repair-control') if STATE == Path('/var/lib/donghuang-repair-control') else STATE)
    repair_policy.POLICY=Path(args.policy)
    for path in (STATE,RUNTIME,SPOOL,BACKUPS,repair_policy.POLICY):checked_path(str(path))
    account=pwd.getpwnam(args.agent_user)
    owner,AGENT_GID = account.pw_uid,account.pw_gid
    AGENT_UID=owner
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    (STATE/'jobs').mkdir(mode=0o700,exist_ok=True)
    for directory in (STATE,STATE/'jobs'):
        os.chown(directory,0,AGENT_GID);os.chmod(directory,0o750)
    RUNTIME.mkdir(parents=True,exist_ok=True,mode=0o750)
    os.chown(RUNTIME,0,AGENT_GID);os.chmod(RUNTIME,0o750)
    BACKUPS.mkdir(parents=True, exist_ok=True, mode=0o700)
    with repair_authority.execution_lock(helper_api()):
        for directory in (STATE/'jobs').iterdir():
            if not directory.is_dir() or not ID.fullmatch(directory.name): continue
            if (directory/'package-worker.json').exists():
                import repair_packages
                try:repair_packages.reconcile(helper_api(),directory)
                except Exception:pass  # Unqueryable worker remains busy and is never replayed.
                continue
            path = directory/'receipt.json'
            try: result=json.loads(path.read_text())
            except Exception:
                atomic(path, {'state':'failed', 'phase':'interrupted', 'verified':False, 'error':'执行器接收记录中断或回执损坏；实际状态未知，不自动重放'})
                continue
            if result.get('state') not in ('running','backed_up'):continue
            try:
                authority_receipt = repair_authority.interrupted_receipt(helper_api(), directory)
                if authority_receipt:
                    atomic(path, authority_receipt)
                    continue
            except Exception:
                pass  # Fall through to truthful unknown/interrupted receipt.
            job_id=path.parent.name
            verified=False
            try:
                manifest=json.loads((BACKUPS/job_id/'manifest.json').read_text())
                verified=digest(BACKUPS/job_id/'files.tar')==manifest['archive_sha256']
            except Exception:pass
            result.update(state='failed',phase='interrupted',verified=False,error='执行器曾中断；实际业务状态需核验，不自动重复命令',backup_verified=verified)
            if verified:result['backup_id']=job_id
            atomic(path,result)
    def heartbeat():
        while True:
            try:
                atomic(RUNTIME/'ready',{'pid':os.getpid(),'at':time.time(),'spool':str(SPOOL)})
                repair_policy.publish(helper_api())
            except Exception as error:
                # An expired heartbeat disables new submissions. Retry without
                # killing a job whose confirmed steps may already be running.
                print('repair heartbeat failed: '+type(error).__name__,file=sys.stderr,flush=True)
            time.sleep(5)
    threading.Thread(target=heartbeat,daemon=True).start()
    while True:
        # Package workers are independent units. Reconcile their durable records
        # under the repair lock; never resubmit a starting/running job.
        pending=[p for p in (STATE/'jobs').iterdir() if p.is_dir() and ID.fullmatch(p.name) and (p/'package-worker.json').is_file()]
        if pending:
            import repair_packages
            with repair_authority.execution_lock(helper_api()):
                for directory in pending:
                    try:repair_packages.reconcile(helper_api(),directory)
                    except Exception:pass
        for job in SPOOL.iterdir():
            if not ID.fullmatch(job.name) or job.is_symlink() or not job.is_dir(): continue
            request = job / 'request.json'
            result = STATE/'jobs'/job.name
            if not request.is_file() or result.exists(): continue
            st = request.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_size > 2 << 20 or st.st_uid != owner or st.st_mode & 0o022: continue
            try:
                parent,name=parent_fd(request)
                try:fd = os.open(name, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
                finally:os.close(parent)
                with os.fdopen(fd,'rb') as f:
                    opened=os.fstat(f.fileno())
                    if not stat.S_ISREG(opened.st_mode) or opened.st_uid!=owner or opened.st_mode & 0o022 or opened.st_size>2<<20: continue
                    raw=f.read((2<<20)+1)
                if len(raw)>2<<20: continue
                envelope=json.loads(raw)
                result.mkdir(mode=0o700)
                os.chown(result,0,AGENT_GID);os.chmod(result,0o750)
                sync_directory(result.parent)
                atomic(result/'request.json',envelope)
                atomic(result / 'receipt.json', {'state':'running'})
                with repair_authority.execution_lock(helper_api()):
                    process(result, envelope=envelope)
            except Exception as e:
                if result.is_dir():
                    try:existing=json.loads((result/'receipt.json').read_text())
                    except Exception:existing={}
                    if existing.get('state') not in ('succeeded','failed','previewed','observed'):
                        existing.update(state='failed',error=str(e)[:500],verified=False)
                        atomic(result/'receipt.json',existing)
        time.sleep(1)


if __name__ == '__main__': main()
