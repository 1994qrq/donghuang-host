"""Root-owned standing host grants and per-job bindings, never model authority."""
import hashlib
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import sys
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
    roots=policy.get('managed_business_roots',[])
    if not isinstance(roots,list) or len(roots)>32:raise ValueError('root 登记业务根目录格式无效')
    for value in roots:
        root=helper.checked_path(value);helper.protected_path(root)
        if not root.is_dir() or len(root.parts)<3:raise ValueError('root 登记须为具体业务根目录')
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


def observed_executables():
    result=[];deadline=time.monotonic()+2
    for index,path in enumerate(Path('/proc').iterdir()):
        if index>8192 or time.monotonic()>deadline:raise ValueError('运行时身份采集达到预算，请缩小本次修复目标')
        if not path.name.isdigit():continue
        try:value=os.readlink(path/'exe')
        except OSError:continue
        if value not in result and not value.endswith(' (deleted)'):result.append(value)
    return result


def _runtime(helper, suffix, mutable, units, observed=()):
    # Prefer kernel-observed executables from the explicitly affected units.
    candidates=[]
    for unit in units:
        try:
            pid=int(unit.get('MainPID','0'))
            if pid>1: candidates.append(os.readlink('/proc/%d/exe'%pid))
        except (OSError,ValueError): pass
    fallback={'python_ast':['/usr/bin/python3'], 'node_syntax':['/usr/bin/node','/usr/local/bin/node'],
              'php_lint':['/usr/bin/php','/usr/local/bin/php'], 'nginx_config':['/usr/sbin/nginx'],
              'apache_config':['/usr/sbin/apache2','/usr/sbin/httpd']}
    if suffix=='php_lint':
        for candidate in list(candidates):
            p=Path(candidate)
            if 'php-fpm' in p.name: candidates.insert(0,str(p.parent.parent/'bin/php'))
    preferred=list(candidates)
    if not candidates:candidates.extend(observed)
    if suffix=='php_lint':
        for candidate in list(candidates):
            p=Path(candidate)
            if 'php-fpm' in p.name:candidates.insert(0,str(p.parent.parent/'bin/php'))
    found=[]
    for candidate in candidates:
        name=Path(candidate).name.lower()
        matches={'python_ast':name.startswith('python'), 'node_syntax':name in ('node','nodejs'),
                 'php_lint':bool(re.fullmatch(r'php(?:\d+(?:\.\d+)*)?',name)),
                 'nginx_config':name=='nginx','apache_config':name in ('apache2','httpd')}
        if not matches.get(suffix): continue
        try:
            real=trusted_program(helper,candidate,mutable)
            if real not in found:found.append(real)
        except (OSError,ValueError):pass
    if len(found)==1:return found[0], 'observed_service' if preferred else 'observed_host_runtime'
    if len(found)>1:raise ValueError('多个运行时版本尚不能与本次文件唯一对应，请用当前服务证据细化计划')
    for candidate in fallback.get(suffix,[]):
        try:return trusted_program(helper,candidate,mutable),'trusted_installed_fallback'
        except (OSError,ValueError):pass
    raise ValueError('缺少可信的 '+suffix+' 检查程序')


def _kind(path):
    suffix=path.suffix.lower()
    if suffix=='.json':return 'json'
    if suffix=='.toml':return 'toml'
    if suffix=='.py':return 'python_ast'
    if suffix in ('.js','.mjs','.cjs'):return 'node_syntax'
    if suffix in ('.php','.phtml'):return 'php_lint'
    if path.name=='nginx.conf':return 'nginx_config'
    if path.name in ('apache2.conf','httpd.conf'):return 'apache_config'
    return ''


def bind_plan(helper, plan, request, job):
    """One root-only binding. Caller never regenerates it after targets change."""
    import repair_authority as authority
    require_admission(helper)
    if (job/'bound-plan.json').exists(): raise ValueError('作业已经绑定，不重新绑定或重放')
    # Reject mixed plans before any target inspection or package dispatch.
    if plan.get('restart_units') or plan.get('container_action') is not None:
        raise ValueError('needs_owner: 整机自主模式禁止重启服务、停止或恢复容器，须管理员逐次确认')
    workspace=Path('/')
    if plan.get('changes'):
        # A host grant has no root-enrolled business workspace. File repair is
        # available through a separately enrolled scoped policy, never through
        # a dynamic workspace='/' plan or an agent-authored path declaration.
        policy,_=repair_policy.load(helper)
        roots=[helper.checked_path(v) for v in policy.get('managed_business_roots',[])]
        matching=[root for root in roots if all(helper.inside(helper.checked_path(c['path']),root) for c in plan['changes'])]
        if not matching:raise ValueError('整机自主模式没有匹配的受管业务根目录，拒绝自动文件修改；须由 root 显式登记业务范围')
        workspace=max(matching,key=lambda p:len(p.parts));helper.protected_path(workspace)
    if plan.get('commands'): raise ValueError('整机模式不执行自由 argv；请使用文件、服务或类型化包动作')
    if plan.get('package_action'):
        import repair_packages
        return repair_packages.bind(helper,plan,request,job)
    if plan.get('restore_backup_id'):raise ValueError('历史文件恢复须使用原回执确认；本次失败补偿由执行器完成')
    helper.verifier_launch_preflight(VERIFY_AS)
    changes=plan.get('changes') or []
    if not isinstance(changes,list) or not 1<=len(changes)<=100:raise ValueError('整机计划需要明确变更文件')
    mutable=[]; identities=[];attributes_bytes=0
    for change in changes:
        path=helper.checked_path(change['path']);helper.protected_path(path)
        if str(path) in mutable:raise ValueError('同一文件不能在一个计划重复修改')
        before,sha,attrs=helper.regular_snapshot(path,expected_hash=change.get('before_sha256'))
        attributes_bytes+=len(repair_policy.canonical(attrs))
        if attributes_bytes>1<<20:raise ValueError('本次文件元数据绑定超过1MiB，请拆分计划')
        if not helper.HASH.fullmatch(change.get('before_sha256','')):raise ValueError('变更缺少原文件哈希')
        helper.replacement(change)
        mutable.append(str(path));identities.append({'path':str(path),'identity':list(helper.file_identity(before)),'sha256':sha,'xattrs':attrs})
    states=[]
    observed=observed_executables() if any(_kind(Path(p)) in ('python_ast','node_syntax','php_lint','nginx_config','apache_config') for p in mutable) else []
    health=[{'kind':'systemd','unit':s['Id'],'timeout_seconds':5} for s in states if s.get('ActiveState')=='active']
    pins={}; validators=[]; health_commands=[]; snapshots={}; coverage=[]
    # Small independent checker groups keep each subprocess within the existing timeout.
    for index,path_value in enumerate(mutable):
        path=Path(path_value);kind=_kind(path)
        if not kind:coverage.append({'path':path_value,'content_check':False,'reason':'无内置内容检查，使用业务基线'});continue
        check={'kind':kind,'path':path_value,'timeout_seconds':5}
        if kind in ('python_ast','node_syntax','php_lint','nginx_config','apache_config'):
            executable,selection=_runtime(helper,kind,mutable,states,observed)
            check['executable']=executable;pins[executable]=helper.digest(Path(executable))
            check['runtime_selection']=selection
        if kind=='toml' and authority.importlib.util.find_spec('tomllib') is None:
            raise ValueError('执行器 Python 不支持 TOML 检查')
        snapshot_kind=kind not in ('nginx_config','apache_config')
        local_scope={'id':'host-'+str(index),'verify_as':VERIFY_AS}
        if snapshot_kind:
            directory=authority.checks_root(helper)/job.name/local_scope['id']
            suffix=path.suffix
            if kind=='node_syntax':
                # Resolve module meaning from the original tree before taking a snapshot.
                workspace=path.parent
                mode=authority.native_checker().javascript_mode(path_value,str(workspace))
                suffix='.mjs' if mode=='module' else '.cjs'
                check.update(module_type=mode,workspace=str(directory))
            snapshot=str(directory/('input'+suffix));check['path']=snapshot
            snapshots[snapshot]=path_value
        commands,_=authority.add_builtin_commands(helper,job.name,local_scope,[check],[],pins)
        if snapshot_kind:
            commands[0]['host_snapshot_sources']={check['path']:path_value}
        validators.extend(commands)
        coverage.append({'path':path_value,'content_check':True,'kind':kind,'runtime_selection':check.get('runtime_selection')})
    if not validators and not health:raise ValueError('没有独立内容检查或可核对的业务基线，当前文件类型尚不能自主修复')
    for index,item in enumerate(health):
        _,commands=authority.add_builtin_commands(helper,job.name,{'id':'health-'+str(index),'verify_as':VERIFY_AS},[],[item],pins)
        health_commands.extend(commands)
    # This is root-generated execution data, not a widened model plan.
    effective=dict(plan,workspace=str(workspace),backup_paths=mutable,commands=[],verify=validators+health_commands)
    scope={'id':'host','workspace':str(workspace),'edit_paths':mutable,'backup_paths':mutable,'run_as':RUN_AS,'verify_as':VERIFY_AS,
           'validators':validators,'health_checks':health_commands,'pinned_inputs':pins,'native_syntax_paths':mutable,
           'native_syntax_only':False,'snapshot_sources':snapshots,'verification_coverage':coverage}
    binding={'version':1,'kind':'files','plan_sha256':request['plan_sha256'],'policy_sha256':request['policy_sha256'],
             'authority_generation':request['authority_generation'],'control_revision':request['control_revision'],
             'files':identities,'unit_states':states,'effective_plan':effective,'scope':scope,
             'verification_coverage':coverage,'bound_at':time.time()}
    if len(repair_policy.canonical(binding))>4<<20:raise ValueError('root绑定计划超过4MiB，请拆分计划')
    helper.atomic(job/'bound-plan.json',binding)
    return effective,scope,binding


def prepare_snapshots(helper, command, scope):
    """Root reads exact postimages; verifier only gets a private immutable copy."""
    import repair_authority as authority
    account=pwd.getpwnam(scope['verify_as']);hashes={}
    for snapshot,original in command.get('host_snapshot_sources',{}).items():
        if scope.get('snapshot_sources',{}).get(snapshot)!=original:raise ValueError('检查快照映射不属于root绑定')
        info,sha,_=helper.regular_snapshot(Path(original))
        if info.st_size>1<<20:raise ValueError('检查输入超过1MiB')
        parent,name=helper.parent_fd(Path(original))
        try:fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        finally:os.close(parent)
        with os.fdopen(fd,'rb') as stream:data=stream.read((1<<20)+1)
        if hashlib.sha256(data).hexdigest()!=sha:raise ValueError('检查快照读取期间原文件变化')
        p=helper.checked_path(snapshot)
        if p.exists():
            st=p.lstat()
            if st.st_uid!=0 or st.st_mode&0o022 or not stat.S_ISREG(st.st_mode):raise ValueError('检查快照被替换')
            p.unlink()
        authority.immutable_file(helper,p,data,account.pw_gid)
        hashes[snapshot]=sha
    return hashes
