"""Root-owned authority ceiling for unattended repairs.

The authenticated control plane is trusted, as in manual repair. The model is
not: its plans cannot expand this policy. Working directories are not sandboxes.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import pwd
import grp
import fcntl
import threading
from contextlib import contextmanager

POLICY = Path('/etc/donghuang-repair/autonomy.json')
PUBLISH_LOCK = threading.Lock()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def secure_read(path, owner=0, limit=262144):
    for parent in [path, *path.parents]:
        info = parent.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != owner and parent == path or info.st_mode & 0o022:
            raise ValueError('授权文件或父目录可被非属主改写，拒绝自动执行')
        if parent != path and info.st_uid != 0 and owner == 0:
            raise ValueError('root 授权目录属主无效')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022 or info.st_size > limit:
            raise ValueError('授权文件类型、属主、权限或大小无效')
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError('授权文件超过预算')
    return json.loads(raw)


def command_key(command):
    return canonical({k: command.get(k) for k in ('argv', 'cwd', 'expect_stdout', 'timeout_seconds', 'run_as')})


def no_active_isolation(helper):
    """Opaque root programs cannot override an outstanding containment grant."""
    directory=helper.SERVICE_STATE
    if directory.exists():
        helper.checked_path(str(directory))
        fd=os.open(directory/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'a') as lock:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise ValueError('安全处置正在执行，暂停自主 root 命令')
            for name in ('stopped.json','disabled.json','quarantine.json'):
                path=directory/name
                if path.exists():
                    if path.stat().st_size>4<<20:raise ValueError('隔离状态超过读取预算，不能执行 root 命令')
                    if json.loads(path.read_text()):
                        raise ValueError('存在尚未解除的服务/文件隔离；自主 root 命令暂停，不能覆盖处置中心的决定')
    for path in (helper.STATE/'jobs').glob('*/receipt.json'):
        if path.stat().st_size>1<<20:raise ValueError('容器处置回执超过读取预算')
        receipt=json.loads(path.read_text())
        if not (receipt.get('container_before') or {}).get('running') or not receipt.get('operation_started_at'):continue
        if not (receipt.get('container_restore_available') or receipt.get('container_recovery_check_available')):continue
        marker=path.parent/'restored'
        if marker.exists():
            restored=json.loads(marker.read_text()).get('job_id','')
            if not helper.ID.fullmatch(restored):raise ValueError('容器恢复引用无效')
            after=helper.STATE/'jobs'/restored/'receipt.json'
            if after.exists() and json.loads(after.read_text()).get('state')=='succeeded':continue
        import repair_container
        identifier=receipt['container_before'].get('id')
        if repair_container.exists(helper,identifier):
            raise ValueError('存在尚未确认恢复的容器隔离；自主 root 命令暂停')


def check_missing_path_parent(helper,candidate):
    # A not-yet-created input/output must not have an attacker-writable parent.
    helper.checked_path(str(candidate))  # Includes dangling links at every level.
    if '..' in candidate.parts:raise ValueError('固定 root 参数不能包含父目录跳转')
    ancestor=candidate.parent
    while not os.path.lexists(str(ancestor)):ancestor=ancestor.parent
    helper.checked_path(str(ancestor))
    for parent in [ancestor,*ancestor.parents]:
        info=parent.stat()
        if info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError('尚不存在的 root 路径参数必须位于 root 独占写入的目录中')


def validate(helper, policy):
    if policy.get('version') == 3:
        import repair_host
        return repair_host.validate_policy(helper, policy)
    if policy.get('version') not in (1, 2) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', policy.get('revision', '')):
        raise ValueError('授权需要受支持的 version 和唯一 revision')
    if policy.get('version') == 2 and (type(policy.get('authority_generation')) is not int or policy['authority_generation'] < 1 or not re.fullmatch(r'[a-f0-9]{32}', policy.get('instance_nonce', ''))):
        raise ValueError('控制台授权缺少持久版本或独立实例标识')
    if type(policy.get('expires_at')) not in (int, float) or policy['expires_at'] <= time.time():
        raise ValueError('root 授权未设置有效期或已经过期')
    scopes = policy.get('scopes', [])
    if not isinstance(scopes, list) or not 1 <= len(scopes) <= 32:
        raise ValueError('授权需要 1～32 个明确业务范围')
    names = set()
    mutable_paths=[helper.checked_path(p) for s in scopes for p in s.get('edit_paths',[])]
    for scope in scopes:
        sid = scope.get('id', '')
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', sid) or sid in names:
            raise ValueError('授权范围 ID 无效或重复')
        names.add(sid)
        if policy.get('version') == 2:
            # Every declared input, including files implicitly read by fixed
            # programs, must remain immutable across ALL repair scopes.
            for value, expected in scope.get('pinned_inputs', {}).items():
                path = helper.checked_path(value)
                if any(helper.inside(path, p) or helper.inside(p, path) for p in mutable_paths):
                    raise ValueError('锁定输入不能被任何自主业务范围改写')
                for parent in (path, *path.parents):
                    info = parent.lstat()
                    if info.st_uid != 0 or info.st_mode & 0o022:
                        raise ValueError('锁定输入及父目录必须由 root 独占管理')
                if not path.is_file() or helper.digest(path) != expected:
                    raise ValueError('锁定输入摘要发生变化，需要重新授权')
        root = helper.checked_path(scope.get('workspace', ''))
        helper.protected_path(root,check_package=False)
        if not root.is_dir() or len(root.parts) < 3:
            raise ValueError('授权须指向具体业务目录')
        paths = scope.get('edit_paths', [])
        backup_paths=scope.get('backup_paths',paths)
        if not isinstance(paths, list) or len(paths) > 32:
            raise ValueError('文件授权最多 32 个路径')
        if not isinstance(backup_paths,list) or len(backup_paths)>32:
            raise ValueError('备份授权最多 32 个路径')
        for value in paths+backup_paths:
            path = helper.checked_path(value)
            # Ownership is checked at enrollment and immediately before actual
            # writes/restores. Publishing the 5s live view must not spawn package
            # manager processes for every authorized file while idle.
            helper.protected_path(path,check_package=False)
            if not helper.inside(path, root):
                raise ValueError('文件授权路径不在业务范围内')
        for key in ('validators', 'health_checks', 'command_rules'):
            rules = scope.get(key, [])
            if not isinstance(rules, list) or len(rules) > 20:
                raise ValueError('验证或命令规则格式无效')
            for command in rules:
                if type(command.get('timeout_seconds')) is not int:
                    raise ValueError('所有授权命令必须明确填写 timeout_seconds')
                cwd = helper.checked_path(command.get('cwd', ''))
                helper.command_valid(command, cwd)
                privileged=key=='command_rules' and command.get('run_as')=='root'
                if privileged and scope.get('allow_root_commands') is not True:
                    raise ValueError('固定 root 命令需要明确的 allow_root_commands 授权')
                if privileged:
                    import repair_authority
                    repair_authority.reject_inline_command(command)
                    exe=Path(command['argv'][0])
                    if scope.get('pinned_inputs',{}).get(str(exe))!=helper.digest(exe):
                        raise ValueError('root 命令入口必须在 pinned_inputs 中锁定真实 SHA256')
                    if any(helper.inside(exe,p) or helper.inside(p,exe) for p in mutable_paths):
                        raise ValueError('root 命令入口不能由任何自主范围改写')
                if key != 'command_rules' or privileged:
                    # Verifiers are administrator-authored, immutable code, not
                    # scripts/config in the app which the model is repairing.
                    if any(helper.inside(cwd, p) or helper.inside(p, cwd) for p in mutable_paths):
                        raise ValueError('验证器工作目录必须独立于可修改业务路径')
                    for directory in [cwd, *cwd.parents]:
                        st = directory.stat()
                        if st.st_uid != 0 or st.st_mode & 0o022:
                            raise ValueError('验证器工作目录必须由 root 拥有且其他账户不可写')
                    for arg in command['argv'][1:]:
                        if privileged and arg.startswith('--') and '=' in arg:
                            raise ValueError('root 命令的选项值须分开传入，不能内联配置路径')
                        if privileged and arg.startswith('-') and not arg.startswith('--') and len(arg)>2:
                            raise ValueError('root 命令仅接受分开的短选项和值，不能隐含未锁定的输入路径')
                        if arg.startswith('-') and '/' in arg:
                            raise ValueError('验证器路径参数须单独传入，不能用 --option=path 绕过指纹绑定')
                        if privileged and not arg.startswith('-'):
                            if len(arg)>200 or any(c.isspace() for c in arg):
                                raise ValueError('固定 root 参数不能含空白或超过 200 字符，请使用独立、明确的输入')
                            if '/' in arg and not arg.startswith('/') and not re.fullmatch(r'[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*',arg):
                                raise ValueError('固定 root 路径参数不能使用赋值、响应文件或远程地址等复合语法')
                        if not arg.startswith('/') and (len(arg)>200 or any(c.isspace() for c in arg) or arg.startswith('-')): continue
                        candidate = Path(arg) if arg.startswith('/') else cwd / arg
                        if privileged:helper.checked_path(str(candidate))
                        if any(helper.inside(candidate,p) or helper.inside(p,candidate) for p in mutable_paths):
                            raise ValueError('不能把可修改业务文件当作验证器程序或直接参数；请配置独立检查器读取业务状态')
                        if not candidate.exists():
                            if privileged and (arg.startswith('/') or '/' in arg):check_missing_path_parent(helper,candidate)
                            continue
                        candidate = helper.checked_path(str(candidate))
                        st = candidate.stat()
                        for parent in candidate.parents:
                            info=parent.stat()
                            if info.st_uid!=0 or info.st_mode & 0o022:
                                raise ValueError('已锁定输入文件的父目录必须由 root 独占写入')
                        if not candidate.is_file() or st.st_uid != 0 or st.st_mode & 0o022 or scope.get('pinned_inputs',{}).get(str(candidate)) != helper.digest(candidate):
                            raise ValueError('验证器引用文件必须由 root 拥有、不可改写，并在 pinned_inputs 中绑定 SHA256')
                    if key == 'health_checks' and command.get('timeout_seconds',300) > 30:
                        raise ValueError('单个业务健康检查超时不能超过 30 秒')
        if (paths or scope.get('command_rules') or scope.get('restart_units')) and (not scope.get('validators') or not scope.get('health_checks')):
            raise ValueError('文件/命令/重启授权必须配置独立的验证器和正常业务检查')
        if len(scope.get('validators',[])) + len(scope.get('health_checks',[])) > 20:
            raise ValueError('验证器和业务检查合计不能超过 20 条')
        if (scope.get('command_rules') or scope.get('restart_units')) and not backup_paths:
            raise ValueError('命令或重启授权必须指定可备份的业务路径')
        if paths or scope.get('command_rules') or scope.get('restart_units'):
            agent_uid=helper.AGENT_UID
            if agent_uid is None:
                try:agent_uid=pwd.getpwnam('donghuang-host').pw_uid
                except KeyError:pass
            try: account = local_account(scope.get('run_as',''))
            except KeyError: raise ValueError('请为自主命令指定已有的非 root 业务账户 run_as')
            if account.pw_uid in (0,agent_uid):
                raise ValueError('自主命令不能使用 root 或防护 agent 账户；特权文件写入、指定重启和容器动作由执行器负责')
            try: verifier=local_account(scope.get('verify_as',''))
            except KeyError: raise ValueError('请指定独立非 root 验证账户 verify_as')
            if verifier.pw_uid in (0,agent_uid,account.pw_uid):
                raise ValueError('验证账户须独立于 root、防护 agent 和业务命令账户')
        for unit in scope.get('restart_units', []):
            if not helper.UNIT.fullmatch(unit) or unit.startswith(('donghuang', 'ssh', 'systemd', 'dbus')):
                raise ValueError('不能授权重启管理或防护关键服务')
        containers = scope.get('containers', [])
        if not isinstance(containers, list) or len(containers) > 32:
            raise ValueError('容器授权格式无效')
        for item in containers:
            if not re.fullmatch(r'[a-f0-9]{64}', item.get('id', '')) or not re.fullmatch(r'sha256:[a-f0-9]{64}', item.get('image', '')):
                raise ValueError('容器授权必须绑定完整容器 ID 和镜像摘要')
        if not paths and not containers and not scope.get('command_rules') and not scope.get('restart_units'):
            raise ValueError('授权没有任何可执行能力')
    for name, default, maximum in [('max_per_hour', 2, 20), ('max_per_day', 6, 100), ('max_failures', 2, 10), ('max_backup_bytes', 2 << 30, 8 << 30), ('retained_backup_bytes', 8 << 30, 64 << 30)]:
        value = policy.get(name, default)
        if type(value) is not int or not 1 <= value <= maximum:
            raise ValueError('自主运行预算无效：' + name)
    return policy


def files_first(database):
    # Honor NSS ordering. A directory service placed ahead of files, or a
    # custom action on files, must retain libc's original resolution semantics.
    try:
        fd=os.open('/etc/nsswitch.conf',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'r') as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or info.st_size>65536:return False
            rows=[]
            for line in stream:
                key,sep,value=line.split('#',1)[0].partition(':')
                if sep and key.strip()==database:rows.append(value.split())
            return len(rows)==1 and bool(rows[0]) and rows[0][0]=='files' and (len(rows[0])==1 or not rows[0][1].startswith('['))
    except OSError:return False


def local_group(name):
    if not files_first('group'):return grp.getgrnam(name)
    fd=os.open('/etc/group',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'r') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or info.st_size>4<<20:
            raise ValueError('本地组数据库不可信')
        found=[]
        for line in stream:
            row=line.rstrip('\n').split(':')
            if row[0]!=name:continue
            if len(row)!=4:raise ValueError('本地组记录无效')
            row[2],row[3]=int(row[2]),row[3].split(',') if row[3] else [];found.append(grp.struct_group(row))
        if len(found)>1:raise ValueError('本地组身份重复')
        if found:return found[0]
    return grp.getgrnam(name)


def local_account(name):
    """Re-read local identities without NSS socket traffic; never cache authority.

    A non-local account still uses NSS, preserving directory-service support.
    Unsafe/malformed local databases fail closed rather than bypass validation.
    """
    if not files_first('passwd'):return pwd.getpwnam(name)
    fd=os.open('/etc/passwd',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'r') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or info.st_size>4<<20:
            raise ValueError('本地账户数据库不可信')
        found=[]
        for line in stream:
            row=line.rstrip('\n').split(':')
            if row[0]!=name:continue
            if len(row)!=7:raise ValueError('本地账户记录无效')
            row[2],row[3]=int(row[2]),int(row[3]);found.append(pwd.struct_passwd(row))
        if len(found)>1:raise ValueError('本地账户身份重复')
        if found:return found[0]
    return pwd.getpwnam(name)


def load(helper):
    policy = validate(helper, secure_read(POLICY))
    import repair_authority
    repair_authority.guard_policy(helper, policy)
    return policy, hashlib.sha256(canonical(policy)).hexdigest()


@contextmanager
def publication_lock(helper):
    with PUBLISH_LOCK:
        helper.STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
        helper.checked_path(str(helper.STATE))
        info = helper.STATE.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('授权状态目录须由 root 独占写入')
        fd = os.open(helper.STATE / 'authorization-publish.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as lock:
            info = os.fstat(lock.fileno())
            if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode):
                raise ValueError('授权发布锁不可信')
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield


def publish_locked(helper):
    import repair_authority
    try:
        policy, sha = load(helper)
        view = {'available': True, 'policy_sha256': sha, 'policy': policy}
    except FileNotFoundError:
        view={'available':False,'error':'尚未安装 root 自主授权，请先配置具体业务范围'}
    except Exception as error:
        view = {'available': False, 'error': str(error)[:300]}
    view['published_at'] = time.time()
    try:
        view['management'] = repair_authority.capabilities(helper)
    except Exception as error:
        view.update(available=False, management={'version': 1, 'error': str(error)[:200]}, error='授权管理记录异常：' + str(error)[:200])
    try:
        saved = repair_authority.read_optional(helper.STATE / 'authorization-form.json', {})
        if view.get('available') and saved.get('policy_sha256') == view['policy_sha256']:
            view['form'] = saved.get('form')
    except Exception:
        view['warning'] = '授权仍按已确认策略生效，但编辑表单缓存损坏；修改时需重新填写范围，不能据空白表单误判现有权限。'
    helper.atomic((getattr(helper, 'RUNTIME', None) or helper.STATE) / 'autonomy-policy.json', view)


def publish(helper):
    with publication_lock(helper):
        publish_locked(helper)


class Authorization:
    def __init__(self, helper, plan, envelope, job):
        self.helper, self.plan, self.envelope, self.job = helper, plan, envelope, job
        self.scope = None
        self.host_mode = False
        self.binding = None
        self.guard()
        if self.host_mode:
            import repair_host
            self.plan,self.scope,self.binding=repair_host.bind_plan(helper,plan,envelope,job)
            self.binding_sha=hashlib.sha256(canonical(self.binding)).hexdigest()

    def guard(self):
        h, request = self.helper, self.envelope
        policy, sha = load(h)
        if sha != request.get('policy_sha256'):
            raise ValueError('root 授权已变化，当前自主计划失效')
        owner = h.AGENT_UID if h.AGENT_UID is not None else (h.SPOOL / self.job.name / 'request.json').stat().st_uid
        if policy.get('version') == 3:
            import repair_host
            repair_host.validate_envelope(h, request, owner=owner)
            self.policy,self.host_mode=policy,True
            if self.binding is not None:
                current=secure_read(self.job/'bound-plan.json',limit=4<<20)
                if hashlib.sha256(canonical(current)).hexdigest()!=self.binding_sha:
                    raise ValueError('root绑定计划发生变化，不重新绑定')
            return
        control = secure_read(h.SPOOL.parent / 'autonomy-control.json', owner)
        if not control.get('enabled') or control.get('revision') != request.get('control_revision') or control.get('policy_sha256') != sha:
            raise ValueError('自主运行已停止或授权版本变化，不再启动新步骤')
        sid = request.get('scope_id')
        if sid not in control.get('scopes', []):
            raise ValueError('业务范围未开启自主运行')
        scope = next((s for s in policy['scopes'] if s['id'] == sid), None)
        if not scope:
            raise ValueError('业务范围不在 root 授权内')
        plan = self.plan
        if plan.get('restore_backup_id'):
            raise ValueError('历史恢复必须由管理员确认，不能由模型自行申请')
        if plan.get('container_action'):
            action = plan['container_action']
            if action.get('operation') != 'stop':
                raise ValueError('自主模式仅授权容器停止；恢复运行须人工确认')
            import repair_container
            current = repair_container.snapshot(h, action.get('id'))
            if not any(c['id'] == current['id'] and c['image'] == current['image'] for c in scope.get('containers', [])):
                raise ValueError('容器和镜像未在 root 授权中')
            label = ((current.get('name') or '') + ' ' + (current.get('role') or '')+' '+(current.get('image_ref') or '')).lower()
            if any(word in label for word in ('donghuang', 'backup', 'database', 'mysql', 'mariadb', 'postgres', 'mongodb', 'redis','sshd','openssh','management')):
                raise ValueError('自主模式不能停止管理、备份或数据库容器')
        else:
            root = Path(scope['workspace'])
            if plan.get('workspace') != str(root):
                raise ValueError('计划目录不在已开启的业务授权范围内')
            for value,allowed_paths in [(v,scope.get('backup_paths',scope.get('edit_paths',[]))) for v in plan.get('backup_paths') or []]+[(c['path'],scope.get('edit_paths',[])) for c in plan.get('changes') or []]:
                path = h.checked_path(value)
                h.protected_path(path)
                if not any(h.inside(path, Path(allowed)) for allowed in allowed_paths):
                    raise ValueError('计划文件不在 root 授权路径中：' + value)
            for command in plan.get('commands') or []:
                if command_key(command) not in [command_key(c) for c in scope.get('command_rules', [])]:
                    raise ValueError('模型命令不匹配任何 root 预授权命令；不执行任意 argv')
            if any(unit not in scope.get('restart_units', []) for unit in plan.get('restart_units') or []):
                raise ValueError('计划重启服务未被逐个授权')
            required = scope.get('validators', []) + scope.get('health_checks', [])
            if not required or [command_key(c) for c in plan.get('verify') or []] != [command_key(c) for c in required]:
                raise ValueError('自主计划必须使用 root 授权的完整验证器及业务检查')
        self.policy, self.scope = policy, scope
        if any(c.get('run_as')=='root' for c in self.plan.get('commands') or []):no_active_isolation(h)

    def claim(self, facts):
        self.guard()
        h, request, policy = self.helper, self.envelope, self.policy
        key = request.get('case_key', '')
        if not h.HASH.fullmatch(key) or not h.HASH.fullmatch(request.get('evidence_sha256', '')):
            raise ValueError('缺少案件和证据摘要，不接受无证据自主作业')
        if not 0 <= time.time() - request.get('evidence_at', 0) <= 3600:
            raise ValueError('自主作业证据已过期，需重新核查')
        path = h.STATE / 'autonomy-ledger.json'
        import repair_authority
        ledger = repair_authority.ledger(h)
        if not isinstance(ledger, list) or len(ledger) >= 10000:
            raise ValueError('自主审计账本已达预算，需管理员归档；不覆盖未知作业')
        structured=bool(self.plan.get('container_action') or not self.plan.get('commands'))
        if any(item['case_key'] == key and (not structured or item.get('state')=='claimed') for item in ledger):
            raise ValueError('该案件已提交过执行；不因重启或重试重复处置')
        effects={'scope':request.get('scope_id','host'),'policy':request['policy_sha256'],'container':self.plan.get('container_action'),'package':self.plan.get('package_action'),'files':sorted((c['path'],c['before_sha256'],hashlib.sha256(h.replacement(c)).hexdigest()) for c in self.plan.get('changes') or []),'commands':[json.loads(command_key(c)) for c in self.plan.get('commands') or []],'units':sorted(self.plan.get('restart_units') or [])}
        if structured:effects['observed_target']=facts['inventory_hash']
        effect_key=hashlib.sha256(canonical(effects)).hexdigest()
        if any(item.get('effect_key')==effect_key for item in ledger):
            raise ValueError('相同实际操作已提交过，改写标题、说明或案件编号不能重复执行')
        now = time.time()
        for seconds, field, default in [(3600, 'max_per_hour', 2), (86400, 'max_per_day', 6)]:
            if sum(1 for item in ledger if now - item['time'] < seconds) >= policy.get(field, default):
                raise ValueError('自主处置达到执行频率预算：' + field)
        failures = len(repair_authority.unacknowledged_failures(h))
        if failures >= policy.get('max_failures', 2):
            raise ValueError('未复核失败或状态未知，自动处置已熔断；请在控制台复核记录后重新授权')
        if facts.get('backup_bytes', 0) > policy.get('max_backup_bytes', 2 << 30):
            raise ValueError('本次备份超过 root 授权预算')
        total = sum(p.stat().st_size for p in h.BACKUPS.glob('*/files.tar'))
        if total + facts.get('backup_bytes', 0) > policy.get('retained_backup_bytes', 8 << 30):
            raise ValueError('备份保留空间达到授权上限；不自动删除仍可恢复的备份')
        ledger.append({'case_key': key, 'effect_key':effect_key, 'job_id': self.job.name, 'time': now, 'scope_id': request.get('scope_id','host'), 'policy_sha256': request['policy_sha256'], 'evidence_sha256': request['evidence_sha256'], 'state': 'claimed'})
        h.atomic(path, ledger)

    def finish(self, result):
        path = self.helper.STATE / 'autonomy-ledger.json'
        import repair_authority
        ledger = repair_authority.ledger(self.helper)
        for item in ledger:
            if item['job_id'] == self.job.name:
                item.update(state=result['state'], verified=result.get('verified', False), finished=time.time())
                item.update({key:result[key] for key in ('result_known','mutation_started','effect') if key in result})
        self.helper.atomic(path, ledger)
