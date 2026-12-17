"""Root-owned standing host grants and per-job bindings, never model authority."""
import hashlib
import fcntl
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import time

import repair_policy

MODE = 'host_all_in'
RUN_AS = 'donghuang-repair'
VERIFY_AS = 'donghuang-verify'
MACHINE_ID = Path('/etc/machine-id')
DECLARATION_VERSION = 'host-all-in-v3'
DECLARATION = ('授权东皇钟持续调查本机当前及新增业务；自主文件改写、撤销防护、恢复或重启服务、停止或恢复容器、隔离文件与结束进程均须管理员逐次确认。'
               '自主路径可依据原生新增证据短时封禁攻击来源，以及执行通过官方源、已安装版本和事务核验的类型化包升级。'
               '整机授权仅由 root 交互终端安装；控制台令牌和模型输出不能授予新 root 命令权限。'
               '已有明确授权的紧急停服通道保持独立入侵证据和严重风险门槛。'
               '备份与恢复以实际回执为准，不承诺进程会话、软件包降级或外部状态可恢复。'
               '暂停或撤销阻止新步骤，已开始步骤继续核验、记录或补偿；网络授权视图存在有限传播窗口。')


def declaration():
    return {'version': DECLARATION_VERSION, 'sha256': hashlib.sha256(DECLARATION.encode()).hexdigest(), 'text': DECLARATION}


def host_id():
    raw = MACHINE_ID.read_bytes().strip()
    if not re.fullmatch(b'[a-fA-F0-9]{32}', raw):
        raise ValueError('本机 machine-id 缺失或无效，不能建立整机长期授权')
    return hashlib.sha256(b'donghuang-host-grant-v1\0' + raw.lower()).hexdigest()


def is_host(policy):
    return policy.get('version') == 3 and policy.get('mode') == MODE


def trusted_program(helper, value, mutable=(), executable=True):
    """Resolve only root-controlled symlinks; bind and execute the final file."""
    if not isinstance(value, str) or not value.startswith('/') or '\x00' in value or '..' in Path(value).parts:
        raise ValueError('程序须为规范的绝对路径')
    pending = list(Path(value).parts[1:]); current = Path('/'); links = 0
    while pending:
        part = pending.pop(0); current = current / part
        info = current.lstat()
        if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
            raise ValueError('程序或解析链路可被普通账户改写')
        if stat.S_ISLNK(info.st_mode):
            links += 1
            if links > 40: raise ValueError('程序软链接解析超过预算')
            target = os.readlink(current)
            resolved = Path(os.path.normpath(str(Path(target) if target.startswith('/') else current.parent / target)))
            pending = list(resolved.parts[1:]) + pending; current = Path('/')
    helper.checked_path(str(current))
    info = current.stat()
    if not stat.S_ISREG(info.st_mode) or executable and not os.access(current, os.X_OK):
        raise ValueError('可信程序不存在或不可执行')
    if any(helper.inside(current, Path(p)) or helper.inside(Path(p), current) for p in mutable):
        raise ValueError('本次修改对象不能充当独立检查器')
    return str(current)


def build_policy(helper, form, preview_id, base):
    import repair_authority as authority
    authority.fields(form, ('mode','ttl_mode','days','max_per_hour','max_per_day','max_failures',
                           'max_backup_bytes','retained_backup_bytes'), '整机授权表单')
    ttl = form.get('ttl_mode', 'until_revoked')
    if ttl not in ('until_revoked', 'days'): raise ValueError('整机授权有效期模式无效')
    if ttl == 'until_revoked' and 'days' in form: raise ValueError('直到撤销的授权不接受天数')
    expires = None if ttl == 'until_revoked' else int(time.time()) + authority.integer(form.get('days'),1,30,'授权天数') * 86400
    policy = {'version':3,'mode':MODE,'ttl_mode':ttl,'expires_at':expires,'revision':'console-'+preview_id,
              'instance_nonce':secrets.token_hex(16),'authority_generation':base['generation']+1,
              'host_id':host_id(),'include_future_assets':True,'declaration_version':DECLARATION_VERSION,
              'declaration_sha256':declaration()['sha256']}
    for name,default,maximum in [('max_per_hour',2,20),('max_per_day',6,100),('max_failures',2,10),
                                 ('max_backup_bytes',2<<30,8<<30),('retained_backup_bytes',8<<30,64<<30)]:
        policy[name] = authority.integer(form.get(name,default),1,maximum,name)
    validate_policy(helper,policy)
    for name in (RUN_AS,VERIFY_AS): authority.verifier_account(helper,name)
    if pwd.getpwnam(RUN_AS).pw_uid == pwd.getpwnam(VERIFY_AS).pw_uid:
        raise ValueError('执行和验证账户必须独立')
    # Enrollment checks only authority infrastructure, never application state.
    for path in (helper.STATE, helper.BACKUPS):
        p = path
        while not p.exists(): p = p.parent
        helper.checked_path(str(p))
        if p.stat().st_uid != 0 or p.stat().st_mode & 0o022:
            raise ValueError('执行状态及备份位置须由 root 独占管理')
    return policy,[{'scope_id':'host','dynamic_assets':True,'business_commands_executed':False,
                    'detail':'覆盖当前及未来本机业务；每个作业由 root 根据真实计划绑定目标、备份与检查。'}]


def validate_policy(helper, policy):
    if not is_host(policy) or policy.get('scopes') not in (None,[]): raise ValueError('整机授权不能混入静态业务范围')
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}',policy.get('revision','')): raise ValueError('授权 revision 无效')
    if type(policy.get('authority_generation')) is not int or policy['authority_generation'] < 1:
        raise ValueError('整机授权代次无效')
    if not re.fullmatch('[a-f0-9]{32}',policy.get('instance_nonce','')): raise ValueError('整机授权实例标识无效')
    if policy.get('host_id') != host_id() or policy.get('include_future_assets') is not True:
        raise ValueError('整机授权不属于当前主机或未声明动态资产范围')
    current=policy.get('declaration_version')==DECLARATION_VERSION and policy.get('declaration_sha256')==declaration()['sha256']
    if not current:
        raise ValueError('整机授权声明已失效，请由 root 在交互终端重新核对并授权')
    if policy.get('ttl_mode') == 'until_revoked':
        if policy.get('expires_at') is not None: raise ValueError('直到撤销模式不接受截止时间')
    elif policy.get('ttl_mode') != 'days' or type(policy.get('expires_at')) not in (int,float) or policy['expires_at'] <= time.time():
        raise ValueError('整机授权有效期已过或无效')
    elif policy['expires_at']>time.time()+30*86400+60:
        raise ValueError('按天整机授权最多30天；持续授权请选择直到撤销')
    for name,default,maximum in [('max_per_hour',2,20),('max_per_day',6,100),('max_failures',2,10),
                                 ('max_backup_bytes',2<<30,8<<30),('retained_backup_bytes',8<<30,64<<30)]:
        if type(policy.get(name,default)) is not int or not 1 <= policy.get(name,default) <= maximum:
            raise ValueError('整机授权预算无效：'+name)
    if 'managed_business_roots' in policy:
        raise ValueError('整机授权不能登记文件修改范围，请单独配置业务范围授权')
    return policy


UPDATE_STATUS=Path('/var/lib/donghuang-update-control/status.json')
UPDATER_RECEIPT=Path('/var/lib/donghuang-updater/last-upgrade.json')
UPDATER_LOCK=Path('/run/donghuang-update.lock')


def require_admission(helper):
    for path,states in ((UPDATE_STATUS,('installing',)),(UPDATER_RECEIPT,('preparing','installing','rolling_back'))):
        try:status=repair_policy.secure_read(path,limit=256<<10)
        except FileNotFoundError:continue
        if status.get('state') in states:
            raise ValueError('程序升级正在安装或检查候选版本，暂不启动新的自主变更')
    # Direct CLI upgrades and explicit rollback may still have an old terminal
    # receipt before quiesce. The updater holds this root lock for that window.
    try:descriptor=os.open(UPDATER_LOCK,os.O_RDONLY|os.O_NOFOLLOW)
    except FileNotFoundError:return
    with os.fdopen(descriptor,'r') as lock:
        info=os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError('程序升级锁权限不可信')
        try:fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('程序升级或恢复正在执行，暂不启动新的自主变更')


def validate_envelope(helper, request, control_path=None, owner=None):
    policy, digest = repair_policy.load(helper)
    if not is_host(policy) or request.get('mode') != MODE: raise ValueError('自主动作需要当前整机授权')
    if request.get('policy_sha256') != digest or request.get('host_id') != policy['host_id'] or request.get('authority_generation') != policy['authority_generation']:
        raise ValueError('整机授权摘要、主机或代次已经变化')
    if owner is None: owner = helper.AGENT_UID
    control = repair_policy.secure_read(control_path or helper.SPOOL.parent/'autonomy-control.json', owner)
    if control.get('mode') != MODE or control.get('scopes') not in (None,[]) or not control.get('enabled'):
        raise ValueError('整机自主运行已暂停或控制模式不匹配')
    if control.get('revision') != request.get('control_revision') or control.get('policy_sha256') != digest or control.get('authority_generation') != policy['authority_generation']:
        raise ValueError('自主控制代次已经变化，不启动新步骤')
    if control.get('host_id')!=policy['host_id'] or control.get('instance_nonce')!=policy['instance_nonce']:
        raise ValueError('自主控制主机或授权实例不匹配')
    if not helper.HASH.fullmatch(request.get('case_key','')) or not helper.HASH.fullmatch(request.get('evidence_sha256','')):
        raise ValueError('自主作业缺少案件与证据摘要')
    observed=request.get('evidence_at')
    if type(observed) not in (int,float) or not 0 <= time.time()-observed <= 3600:
        raise ValueError('自主作业证据已过期')
    return policy, digest


def fingerprints(helper, policy):
    return hashlib.sha256(repair_policy.canonical({'host_id':host_id(),'declaration':declaration()['sha256'],
        'accounts':[(n,pwd.getpwnam(n).pw_uid,pwd.getpwnam(n).pw_gid) for n in (RUN_AS,VERIFY_AS)]})).hexdigest()


def capabilities(helper):
    import repair_packages
    package = repair_packages.capability(helper)
    specs = [('file_repair','文件修复','文件前后镜像匹配时可恢复'),
             ('service_restart','业务服务重启','不能还原重启前的进程、会话或数据'),
             ('container_stop','停止本地容器','同容器和镜像可恢复运行，不能恢复内存和数据'),
             ('block','封禁来源','可撤销本程序规则，不能恢复已丢连接'),('release','解除来源封禁','恢复访问条件'),
             ('restrict_port','限制端口来源','可撤销或到期恢复'),('release_port','解除端口限制','恢复访问条件'),
             ('limit_rate','限制新连接速率','可撤销或到期恢复'),('stop_service','停止服务','可尝试恢复运行，不恢复会话'),
             ('start_service','恢复服务','仅恢复本程序停止的服务'),('quarantine_file','隔离文件','核对原路径及哈希后恢复'),
             ('restore_file','恢复隔离文件','不覆盖后续新增文件'),('kill_process','结束进程','不能恢复进程运行态'),
             ('disable_unit','禁用后加自启','可恢复本程序禁用项'),('enable_unit','恢复自启','不恢复原进程会话')]
    rows = [{'id':key,'label':label,'available':True,'reason':'执行时仍需核对当前目标与资源',
             'recovery':recovery,'executor':'go_agent' if key in ('block','release','restrict_port','release_port','limit_rate') else 'root_helper'}
            for key,label,recovery in specs]
    rows.insert(1,dict(id='package_upgrade',label='已安装包维护升级',executor='root_helper',recovery='保留配置及版本证据，不承诺降级',**package))
    for row in rows:
        if row['id'] in ('container_stop','service_restart','file_repair','release','release_port','start_service','enable_unit','restore_file','quarantine_file','kill_process','restrict_port','limit_rate','stop_service','disable_unit'):
            row.update(available=False,executor="none",requires_owner=True,reason='自主路径仅提出建议；此动作须由管理员逐次确认，整机授权不能代替确认')
    for key,label in [('virtual_patch','整机虚拟补丁'),('egress_isolation','按服务断外连'),('database_migration','数据库迁移'),('orchestrator_update','编排器更新')]:
        rows.append({'id':key,'label':label,'available':False,'reason':'当前没有已接通的执行器','recovery':'不可用','executor':'unavailable'})
    return rows


def require_package_plan(plan, binding=None):
    """A host grant is never a file, command, service or container grant."""
    action = plan.get('package_action')
    if not isinstance(action,dict) or action.get('operation') != 'upgrade' or any(
            plan.get(field) for field in ('changes','backup_paths','restore_backup_id','commands',
                                          'restart_units','verify','container_action','workspace')):
        raise ValueError('needs_owner: 整机自主修复仅允许独立的已安装包升级；其他操作须管理员确认')
    if binding is not None and (not isinstance(binding,dict) or binding.get('kind') != 'package'
                                or binding.get('effective_plan') != plan):
        raise ValueError('整机软件包绑定不匹配，拒绝执行')


def bind_plan(helper, plan, request, job):
    """Require the native package transaction before any target inspection."""
    require_admission(helper)
    if (job/'bound-plan.json').exists():
        raise ValueError('作业已经绑定，不重新绑定或重放')
    require_package_plan(plan)
    import repair_packages
    return repair_packages.bind(helper,plan,request,job)
