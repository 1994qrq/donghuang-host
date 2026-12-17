"""Administrator-only enrollment transactions for autonomous repair authority.

The authenticated control plane is trusted. Model plans never enter this API.
All drafts, generations and confirmations are owned and validated by root.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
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
import repair_host

PREVIEW_SECONDS = 900
MANAGEMENT_VERSION = 1
SCOPE_ID = re.compile(r'[A-Za-z0-9_.-]{1,80}')
KNOWN_POLICY_OPERATIONS = {'policy_capabilities', 'policy_preview', 'policy_install', 'policy_revoke'}


def sha(value):
    return hashlib.sha256(repair_policy.canonical(value)).hexdigest()


def fields(value, allowed, label):
    if not isinstance(value, dict) or set(value) - set(allowed):
        raise ValueError(label + '格式无效或包含未支持字段')


def integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(label + '超出允许范围')
    return value


def read_optional(path, default, limit=256 << 10):
    try:
        return repair_policy.secure_read(path, limit=limit)
    except FileNotFoundError:
        return default


def state(helper):
    try:
        result = repair_policy.secure_read(helper.STATE / 'authorization-state.json')
    except FileNotFoundError:
        if os.path.lexists(helper.STATE / 'authorization-managed'):
            raise ValueError('已管理授权的事务记录丢失；停止新自主动作，请先撤销并重新预览')
        result = {'generation': 0}
    if not isinstance(result, dict) or type(result.get('generation')) is not int or result['generation'] < 0:
        raise ValueError('授权事务记录损坏，不能确认当前授权版本')
    return result


def guard_policy(helper, policy):
    current = state(helper)
    if current.get('pending'):
        raise ValueError('授权变更曾中断或尚未完成，请在控制台核对后重新预览')
    if policy.get('version') in (2, 3):
        if policy.get('authority_generation') != current['generation'] or current.get('policy_sha256') != sha(policy):
            raise ValueError('授权文件与 root 事务版本不一致，已停止新自主动作')
    elif current['generation']:
        raise ValueError('旧授权不能覆盖已建立的控制台授权，请重新预览安装')


def baseline(helper):
    current = state(helper)
    path = repair_policy.POLICY
    if not path.exists():
        return {'generation': current['generation'], 'pending': bool(current.get('pending')), 'file_sha256': '', 'exists': False}
    # Fixed root-owned policy path only. Invalid JSON is still revocable; never
    # accept an arbitrary caller-supplied path as a root hashing service.
    helper.checked_path(str(path))
    for item in (path, *path.parents):
        info = item.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError('授权文件属主或目录权限异常，拒绝覆盖')
    if not path.is_file() or path.stat().st_size > 256 << 10:
        raise ValueError('当前授权文件不是受限的普通文件')
    return {'generation': current['generation'], 'pending': bool(current.get('pending')), 'file_sha256': helper.digest(path), 'exists': True}


def mark_managed(helper):
    path = helper.STATE / 'authorization-managed'
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('授权管理标记不可信')
        return
    try: os.fsync(fd)
    finally: os.close(fd)
    helper.sync_directory(helper.STATE)


def validate_enrollment(policy):
    if repair_host.is_host(policy):
        return
    root_commands = any(s.get('allow_root_commands') for s in policy['scopes'])
    if policy['expires_at'] - time.time() > (7 if root_commands else 30) * 86400:
        raise ValueError('新授权最多 30 天；含固定 root 命令最多 7 天')
    budget = 0
    for scope in policy['scopes']:
        for command in scope.get('command_rules', []):
            if command.get('run_as') not in (None, '', 'root', scope.get('run_as')):
                raise ValueError('命令执行账户与范围不一致')
            if command.get('run_as') == 'root': reject_inline_command(command)
        for command in scope.get('validators', []) + scope.get('health_checks', []):
            budget += integer(command.get('timeout_seconds'), 1, 30, '独立校验超时')
    if budget > 180:
        raise ValueError('全部独立检查的累计超时预算不能超过 180 秒，请缩小授权范围或超时')


def ledger(helper):
    result = read_optional(helper.STATE / 'autonomy-ledger.json', [], 16 << 20)
    if not isinstance(result, list) or len(result) > 10000 or any(not isinstance(item, dict) for item in result):
        raise ValueError('自主执行账本损坏或超过预算')
    return result


def acknowledgments(helper):
    value = read_optional(helper.STATE / 'autonomy-acks.json', {'jobs': []}, 2 << 20)
    jobs = value.get('jobs') if isinstance(value, dict) else None
    if not isinstance(jobs, list) or len(jobs) > 10000 or any(not isinstance(x, str) or not helper.ID.fullmatch(x) for x in jobs):
        raise ValueError('失败复核记录损坏，不能重置自主执行熔断')
    return set(jobs)


def unacknowledged_failures(helper):
    known = acknowledgments(helper)
    result = []
    service=read_optional(helper.STATE/'service-autonomy-ledger.json',[],8<<20)
    if not isinstance(service,list) or any(not isinstance(item,dict) for item in service):
        raise ValueError('自主服务账本损坏')
    for entry in ledger(helper)+service:
        if entry.get('state') == 'succeeded' or entry.get('job_id') in known or (entry.get('result_known') is True and entry.get('mutation_started') is False):
            continue
        job_id = entry.get('job_id', '')
        if not helper.ID.fullmatch(job_id):
            raise ValueError('失败记录缺少可核对的作业身份')
        result.append({k: entry.get(k) for k in ('job_id', 'scope_id', 'state', 'time')})
    return sorted(result, key=lambda x: x['job_id'])


@contextmanager
def execution_lock(helper, timeout=None):
    helper.STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    helper.checked_path(str(helper.STATE))
    info = helper.STATE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError('执行状态目录须由 root 独占写入')
    fd = os.open(helper.STATE / 'execution.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a') as lock:
        info = os.fstat(lock.fileno())
        if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode):
            raise ValueError('执行事务锁不可信')
        if timeout is None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        else:
            deadline=time.monotonic()+timeout
            while True:
                try:
                    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic()>=deadline:raise ValueError('等待执行事务锁超时，尚未开始变更')
                    time.sleep(.1)
        yield


def checks_root(helper):
    # Independent managed directory: do not loosen an existing private policy
    # or state directory merely to let the verifier traverse it.
    return Path(str(helper.STATE) + '-checks')


def owned_directory(helper, path, mode, group=0):
    helper.checked_path(str(path))
    if path.exists():
        info = path.stat()
        if not path.is_dir() or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('授权检查目录不是 root 独占管理')
        if stat.S_IMODE(info.st_mode) != mode or info.st_gid != group:
            raise ValueError('授权检查目录权限与验证账户不一致')
    else:
        path.mkdir(mode=mode)
        os.chown(path, 0, group)
        os.chmod(path, mode)
        helper.sync_directory(path.parent)


def immutable_file(helper, path, contents, group):
    helper.checked_path(str(path))
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(contents)
        os.fchown(stream.fileno(), 0, group)
        os.fchmod(stream.fileno(), 0o640)
        stream.flush()
        os.fsync(stream.fileno())
    helper.sync_directory(path.parent)


def verifier_account(helper, name):
    try:
        account = pwd.getpwnam(name)
    except KeyError:
        raise ValueError('独立验证账户不存在，请检查安装器是否完成升级')
    if account.pw_uid == 0 or account.pw_uid == helper.AGENT_UID:
        raise ValueError('独立验证账户不能为 root 或防护账户')
    return account


def native_checker():
    path = Path(__file__).with_name('autonomy-check.py')
    spec = importlib.util.spec_from_file_location('donghuang_authorization_checker', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reject_inline_command(command):
    argv=command['argv']
    if argv in (['/usr/bin/true'],['/usr/bin/false']):return
    if argv in (['/usr/bin/id','-u'],['/usr/bin/id','-g']):return
    # Read-only systemd queries only; no pager, unit pattern, option injection,
    # executable/script argument, restart, transient unit or child command.
    if (len(argv)==5 and argv[0]=='/usr/bin/systemctl' and argv[1] in ('is-active','is-enabled')
        and argv[2:4]==['--quiet','--'] and re.fullmatch(r'[A-Za-z0-9_.@:-]+\.service',argv[4])
        and not argv[4].startswith('-')):return
    raise ValueError('root 固定命令不在严格白名单内；不接受解释器、通用工具或可派生子命令的入口')


def strings(value, maximum, label):
    if not isinstance(value, list) or len(value) > maximum or any(not isinstance(v, str) or not v or len(v) > 4096 or '\x00' in v for v in value):
        raise ValueError(label + '格式或数量无效')
    if len(value) != len(set(value)):
        raise ValueError(label + '不能重复')
    return value


def selected_path(helper, value, root=None):
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError('请选择实际的绝对业务路径')
    path = helper.checked_path(value)
    helper.protected_path(path)
    if not path.exists() or not (path.is_file() or path.is_dir()):
        raise ValueError('业务目标不存在或不是文件/目录')
    if root is not None and not helper.inside(path, root):
        raise ValueError('目标不在所选业务目录内')
    return path


def root_program(helper, value):
    real = helper.checked_path(repair_host.trusted_program(helper, value))
    if not real.is_file() or not os.access(real, os.X_OK):
        raise ValueError('程序不存在或不可执行')
    return str(real)


def normalize_command(helper, raw, pins, explicit_inputs, verifier=False):
    fields(raw, ('argv', 'cwd', 'timeout_seconds', 'expect_stdout', 'run_as'), '固定命令')
    argv = raw.get('argv')
    if not isinstance(argv, list) or not 1 <= len(argv) <= 100 or any(not isinstance(v, str) or not v or len(v) > 8192 or '\x00' in v for v in argv):
        raise ValueError('请逐项填写固定命令参数')
    cwd = selected_path(helper, raw.get('cwd'))
    if not cwd.is_dir():
        raise ValueError('命令工作目录不存在')
    command = dict(raw, argv=[root_program(helper, argv[0]), *argv[1:]], cwd=str(cwd))
    integer(command.get('timeout_seconds'), 1, 30 if verifier else 1800, '命令超时')
    if verifier and command.get('run_as'):
        raise ValueError('验证账户由范围统一指定，不能在验证命令内覆盖')
    if 'expect_stdout' in command and (not isinstance(command['expect_stdout'], str) or not command['expect_stdout'] or len(command['expect_stdout']) > 1024):
        raise ValueError('预期检查输出格式无效')
    helper.command_valid(command, cwd)
    pins[command['argv'][0]] = helper.digest(Path(command['argv'][0]))
    if command.get('run_as') == 'root':
        reject_inline_command(command)
    for arg in command['argv'][1:]:
        if arg.startswith('/'):
            candidate = helper.checked_path(arg)
            helper.protected_path(candidate)
            if not candidate.exists():
                raise ValueError('控制台固定命令不接受尚未存在、未锁定的路径参数')
        elif arg and not arg.startswith('-') and '/' in arg:
            candidate = helper.checked_path(str(cwd / arg))
            helper.protected_path(candidate)
            if not candidate.exists():
                raise ValueError('固定命令的相对路径输入不存在')
        else:
            candidate = cwd / arg
        if candidate.exists():
            if str(candidate) not in explicit_inputs:
                raise ValueError('命令引用了文件，请先在“锁定输入文件”中明确选择：' + str(candidate))
    return command


def normalize_check(helper, item, root, syntax=False, pins=None):
    fields(item, ('kind', 'path', 'address', 'port', 'url', 'status', 'contains', 'unit', 'timeout_seconds',
                  'workspace', 'executable', 'module_type'), '内置检查')
    check = dict(item)
    kind = check.get('kind')
    check['timeout_seconds'] = integer(check.get('timeout_seconds', 5), 1, 10, '检查超时')
    if syntax:
        if kind not in ('json', 'toml', 'python_ast', 'node_syntax'):
            raise ValueError('内置文件校验支持 JSON/TOML/Python/JavaScript；其他格式请选择独立校验器')
        path = selected_path(helper, check.get('path'), root)
        if not path.is_file():
            raise ValueError('语法检查须选择具体文件')
        if kind == 'toml' and importlib.util.find_spec('tomllib') is None:
            raise ValueError('当前执行器 Python 不提供 TOML 标准库，请选择已有独立检查器')
        check['path'] = str(path)
        if kind in ('json','toml') and ('executable' in item or 'module_type' in item):
            raise ValueError('JSON/TOML 检查不能指定解释器或模块类型')
        if kind in ('python_ast','node_syntax'):
            if path.stat().st_size>1<<20:
                raise ValueError('原生源码语法校验上限为 1 MiB；此文件未校验')
            if item.get('workspace',str(root))!=str(root):
                raise ValueError('语法检查业务目录必须与授权范围一致')
            check['workspace']=str(root)
            if kind=='python_ast' and path.suffix!='.py':
                raise ValueError('Python AST 校验只接受 .py 源文件')
            if kind=='python_ast':
                if 'module_type' in item:raise ValueError('Python 检查不接受 JavaScript 模块类型')
                executable=root_program(helper,item['executable'] if 'executable' in item else str(Path(sys.executable).resolve()))
                helper.command_valid({'argv':[executable],'cwd':str(root),'timeout_seconds':5},root)
                check['executable']=executable
                check['runtime_selection']='explicit' if 'executable' in item else 'executor_fallback'
                if pins is None:raise ValueError('Python 检查器缺少授权指纹上下文')
                pins[executable]=helper.digest(Path(executable))
            if kind=='node_syntax':
                executable=root_program(helper,item.get('executable'))
                helper.command_valid({'argv':[executable],'cwd':str(root),'timeout_seconds':5},root)
                check['executable']=executable
                mode=native_checker().javascript_mode(str(path),str(root))
                if item.get('module_type')!=mode:
                    raise ValueError('JavaScript 模块类型缺失或与当前 package.json 不一致')
                check['module_type']=mode
                if pins is None:raise ValueError('Node 检查器缺少授权指纹上下文')
                pins[executable]=helper.digest(Path(executable))
    elif kind == 'tcp':
        native_checker().local_address(check.get('address', '127.0.0.1'))
        check['address'] = check.get('address', '127.0.0.1')
        integer(check.get('port'), 1, 65535, '本机健康端口')
    elif kind == 'http':
        native_checker().health_url(check.get('url'))
        check['status'] = integer(check.get('status', 200), 200, 299, '健康状态码')
        if not isinstance(check.get('contains', ''), str) or len(check.get('contains', '').encode()) > 256:
            raise ValueError('健康响应片段不能超过 256 字节')
    elif kind == 'systemd':
        if not isinstance(check.get('unit'), str) or not helper.UNIT.fullmatch(check['unit']):
            raise ValueError('健康检查服务名无效')
    else:
        raise ValueError('请明确选择本机 TCP、HTTP 或 systemd 健康检查')
    return check


def add_builtin_commands(helper, preview_id, scope, checks, health, pins):
    if not checks and not health:
        return [], []
    account = verifier_account(helper, scope['verify_as'])
    base = checks_root(helper)
    owned_directory(helper, base, 0o711)
    owned_directory(helper, base / preview_id, 0o711)
    directory = base / preview_id / scope['id']
    owned_directory(helper, directory, 0o750, account.pw_gid)
    source = Path(__file__).with_name('autonomy-check.py')
    helper.checked_path(str(source))
    if source.stat().st_uid != 0 or source.stat().st_mode & 0o022:
        raise ValueError('安装的内置检查器权限不可信')
    checker = directory / 'check.py'
    immutable_file(helper, checker, source.read_bytes(), account.pw_gid)
    pins[str(checker)] = helper.digest(checker)
    executable = str(Path(sys.executable).resolve())
    pins[executable] = helper.digest(Path(executable))
    result = []
    for name, items in (('validators', checks), ('health', health)):
        if not items:
            result.append([])
            continue
        manifest = directory / (name + '.json')
        immutable_file(helper, manifest, repair_policy.canonical({'version': 1, 'checks': items}), account.pw_gid)
        pins[str(manifest)] = helper.digest(manifest)
        budget = max(5, sum(x['timeout_seconds'] for x in items) + 2)
        if budget > 30:
            raise ValueError('一组内置检查的总超时不能超过 28 秒，请减少检查项或超时')
        result.append([{'argv': [executable, '-I', str(checker), str(manifest)], 'cwd': str(directory),
                        'timeout_seconds': budget, 'expect_stdout': 'DONGHUANG_CHECK_OK'}])
    return result[0], result[1]


def container_allowed(value):
    label = ' '.join(str(value.get(k) or '') for k in ('name', 'role', 'image_ref')).lower()
    return not any(word in label for word in ('donghuang', 'backup', 'database', 'mysql', 'mariadb', 'postgres', 'mongodb', 'redis', 'sshd', 'openssh', 'management'))


def build_policy(helper, form, preview_id, base):
    if isinstance(form, dict) and form.get('mode') == repair_host.MODE:
        return repair_host.build_policy(helper, form, preview_id, base)
    fields(form, ('scopes', 'days', 'max_per_hour', 'max_per_day', 'max_failures', 'max_backup_bytes', 'retained_backup_bytes'), '授权表单')
    scopes = form.get('scopes')
    if not isinstance(scopes, list) or not 1 <= len(scopes) <= 32:
        raise ValueError('请选择 1～32 个明确业务范围')
    days = integer(form.get('days', 30), 1, 30, '授权天数')
    policy = {'version': 2, 'revision': 'console-' + preview_id, 'instance_nonce': secrets.token_hex(16),
              'authority_generation': base['generation'] + 1, 'expires_at': int(time.time()) + days * 86400,
              'scopes': []}
    for name, default, maximum in [('max_per_hour', 2, 20), ('max_per_day', 6, 100), ('max_failures', 2, 10),
                                    ('max_backup_bytes', 2 << 30, 8 << 30), ('retained_backup_bytes', 8 << 30, 64 << 30)]:
        policy[name] = integer(form.get(name, default), 1, maximum, name)
    seen = set()
    reports = []
    for index, draft in enumerate(scopes):
        fields(draft, ('id', 'label', 'workspace', 'edit_paths', 'backup_paths', 'restart_units', 'run_as', 'verify_as',
                       'allow_root_commands', 'command_rules', 'validator_commands', 'health_commands', 'pinned_inputs',
                       'checks', 'health_checks', 'container_ids'), '授权范围')
        sid = draft.get('id') or 'scope-' + str(index + 1)
        if not isinstance(sid, str) or not SCOPE_ID.fullmatch(sid) or sid in ('.', '..') or sid in seen:
            raise ValueError('业务范围标识无效或重复')
        seen.add(sid)
        root = selected_path(helper, draft.get('workspace'))
        if not root.is_dir() or len(root.parts) < 3:
            raise ValueError('请选择具体业务目录，不能授权整个文件系统')
        label = draft.get('label', sid)
        if not isinstance(label, str) or not 1 <= len(label) <= 80:
            raise ValueError('业务范围名称长度无效')
        edit = [str(selected_path(helper, p, root)) for p in strings(draft.get('edit_paths', []), 32, '修改路径')]
        backup = [str(selected_path(helper, p, root)) for p in strings(draft.get('backup_paths', edit), 32, '备份路径')]
        scope = {'id': sid, 'label': label, 'workspace': str(root), 'edit_paths': edit, 'backup_paths': backup,
                 'restart_units': strings(draft.get('restart_units', []), 10, '重启服务'),
                 'run_as': draft.get('run_as') or 'donghuang-repair', 'verify_as': draft.get('verify_as') or 'donghuang-verify',
                 'allow_root_commands': draft.get('allow_root_commands') is True, 'pinned_inputs': {}}
        pins = scope['pinned_inputs']
        explicit = strings(draft.get('pinned_inputs', []), 64, '锁定输入文件')
        for value in explicit:
            path = selected_path(helper, value)
            if not path.is_file() or any(helper.inside(path, Path(p)) or helper.inside(Path(p), path) for p in edit + backup):
                raise ValueError('锁定输入必须是独立于可修改及备份业务目标的文件')
            for item in (path, *path.parents):
                info = item.stat()
                if info.st_uid != 0 or info.st_mode & 0o022:
                    raise ValueError('锁定输入须由 root 独占管理')
            verifier = verifier_account(helper, scope['verify_as'])
            info = path.stat()
            if not (info.st_mode & 0o004 or info.st_gid == verifier.pw_gid and info.st_mode & 0o040):
                raise ValueError('锁定输入必须可被独立验证账户读取；不导出 root 私密文件摘要')
            pins[str(path)] = helper.digest(path)
        for field, source, verifier in [('command_rules', 'command_rules', False), ('validators', 'validator_commands', True), ('health_checks', 'health_commands', True)]:
            commands = draft.get(source, [])
            if not isinstance(commands, list) or len(commands) > 20:
                raise ValueError('每类固定命令最多 20 条')
            scope[field] = [normalize_command(helper, c, pins, explicit, verifier) for c in commands]
        if any(c.get('run_as') == 'root' for c in scope['command_rules']):
            if not scope['allow_root_commands'] or days > 7:
                raise ValueError('固定 root 命令须明确授权，且有效期最多 7 天')
        for field in ('checks', 'health_checks'):
            if not isinstance(draft.get(field, []), list) or len(draft.get(field, [])) > 16:
                raise ValueError('内置检查数量无效')
        checks = [normalize_check(helper, c, root, True, pins) for c in draft.get('checks', [])]
        health = [normalize_check(helper, c, root) for c in draft.get('health_checks', [])]
        scope['native_syntax_paths']=sorted({c['path'] for c in checks})
        scope['native_syntax_only']=bool(checks) and not scope['validators']
        if scope['native_syntax_only'] and any(p not in scope['native_syntax_paths'] or not Path(p).is_file() for p in edit):
            raise ValueError('内置语法授权须逐个选择文件并为每个修改文件配置检查；目录范围请使用独立校验器')
        validators, health_commands = add_builtin_commands(helper, preview_id, scope, checks, health, pins)
        scope['validators'] = validators + scope['validators']
        scope['health_checks'] = health_commands + scope['health_checks']
        scope['containers'] = []
        import repair_container
        for identifier in strings(draft.get('container_ids', []), 32, '容器'):
            current = repair_container.snapshot(helper, identifier)
            if not container_allowed(current):
                raise ValueError('不能自主停止管理、防护、备份或数据库容器')
            scope['containers'].append({'id': current['id'], 'image': current['image']})
        policy['scopes'].append(scope)
        reports.append({'scope_id': sid, 'label': label, 'checks': checks, 'health_checks': health,
                        'file_mutations_use_root_executor': bool(edit or scope['restart_units']),
                        'verification_account': scope['verify_as'], 'command_account': scope['run_as'],
                        'syntax_runtimes': [{'kind': c['kind'], 'executable': c['executable'],
                                             'selection': c.get('runtime_selection','explicit'),
                                             'version': sys.version.split()[0] if c['executable']==str(Path(sys.executable).resolve()) else None,
                                             'detail': ('按执行器 Python 语法校验，未确认与业务运行时一致' if c.get('runtime_selection')=='executor_fallback' else '使用所选、指纹锁定的解释器编译；版本见对应运行资产')}
                                            for c in checks if c['kind'] in ('python_ast','node_syntax')]})
    repair_policy.validate(helper, policy)
    validate_enrollment(policy)
    if len(repair_policy.canonical(policy)) > 256 << 10:
        raise ValueError('生成的授权超过 256 KiB，请减少范围或命令')
    for scope in policy['scopes']:
        for command in scope['command_rules']:
            if command.get('run_as') not in (None, '', 'root', scope['run_as']):
                raise ValueError('命令账户必须与范围账户一致，或明确选择 root')
    # Only run administrator-selected verification under the independent UID.
    # Mutation command_rules are inspected and pinned, never trial-executed.
    for scope, report in zip(policy['scopes'], reports):
        results = []
        for category in ('validators', 'health_checks'):
            for command in scope[category]:
                try:
                    result = helper.run_command(command, Path(command['cwd']), run_as=scope['verify_as'])
                except Exception as error:
                    raise ValueError('范围“%s”的%s未通过；请核对验证账户权限及业务当前状态：%s' %
                                     (scope['label'], '业务检查' if category == 'health_checks' else '配置校验', str(error)[:300])) from error
                results.append({'category': category, 'passed': True, 'run_as': result.get('run_as')})
        report['trial_results'] = results
    return policy, reports


def fingerprints(helper, policy):
    """Bind selected objects, not every changing log under a directory grant."""
    if repair_host.is_host(policy):
        return repair_host.fingerprints(helper, policy)
    targets = {}
    units = []
    containers = []
    for scope in policy['scopes']:
        for name in ('workspace',):
            targets[scope[name]] = None
        for path in scope.get('edit_paths', []) + scope.get('backup_paths', []):
            targets[path] = None
        for path in scope.get('pinned_inputs', {}):
            targets[path] = None
        for command in scope.get('command_rules', []) + scope.get('validators', []) + scope.get('health_checks', []):
            targets[command['cwd']] = None
            targets[command['argv'][0]] = None
        if scope.get('restart_units'):
            units.append(helper.unit_identities(scope['restart_units'], Path(scope['workspace'])))
        import repair_container
        for item in scope.get('containers', []):
            current = repair_container.snapshot(helper, item['id'])
            containers.append({k: current.get(k) for k in ('id', 'image', 'name', 'role', 'image_ref', 'running')})
    for value in targets:
        path = helper.checked_path(value)
        info = path.stat()
        item = {k: getattr(info, k) for k in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid')}
        if path.is_file():
            item.update(size=info.st_size, mtime=info.st_mtime_ns, sha256=helper.digest(path))
        elif not path.is_dir():
            raise ValueError('授权目标不再是普通文件或目录')
        targets[value] = item
    return sha({'targets': targets, 'units': units, 'containers': containers})


def capabilities(helper):
    accounts = {}
    for name in ('donghuang-repair', 'donghuang-verify'):
        try:
            value = repair_policy.local_account(name)
            accounts[name] = value.pw_uid != 0 and value.pw_uid != helper.AGENT_UID
        except KeyError:
            accounts[name] = False
    return {'version': MANAGEMENT_VERSION, 'accounts': accounts, 'toml': importlib.util.find_spec('tomllib') is not None,
            'supported_modes': ['scoped', repair_host.MODE], 'capabilities': repair_host.capabilities(helper),
            'declaration': repair_host.declaration(),
            'native_checks': ['json', 'python_ast', 'node_syntax', 'tcp', 'http', 'systemd'] + (['toml'] if importlib.util.find_spec('tomllib') is not None else []),
            'syntax_runtime': {'python': sys.version.split()[0], 'node': '每个范围使用指纹锁定的已发现 Node 程序'},
            'max_days': 30, 'root_max_days': 7,
            'unresolved_failures': unacknowledged_failures(helper), 'transaction': state(helper)}


def preview(helper, job, form=None, policy=None):
    base = baseline(helper)
    reports = []
    if policy is None:
        policy, reports = build_policy(helper, form, job.name, base)
    else:
        policy = dict(policy, version=3 if repair_host.is_host(policy) else 2, instance_nonce=secrets.token_hex(16), authority_generation=base['generation'] + 1)
        repair_policy.validate(helper, policy)
        # CLI may import an existing structured grant, but enrollment has the
        # same TTL, identity, command and real-check gates as the GUI.
        validate_enrollment(policy)
        for scope in policy.get('scopes', []):
            for command in scope.get('command_rules', []):
                if command.get('run_as') not in (None, '', 'root', scope.get('run_as')):
                    raise ValueError('命令执行账户与范围不一致')
                if command.get('run_as') == 'root': reject_inline_command(command)
            for command in scope.get('validators', []) + scope.get('health_checks', []):
                helper.run_command(command, Path(command['cwd']), run_as=scope['verify_as'])
    failures = unacknowledged_failures(helper)
    record = {'policy': policy, 'base': base, 'targets': fingerprints(helper, policy),
              'ledger_sha256': sha(ledger(helper)), 'service_ledger_sha256':sha(read_optional(helper.STATE/'service-autonomy-ledger.json',[],8<<20)), 'failures': failures,
              'expires_at': int(time.time()) + PREVIEW_SECONDS, 'preview_id': job.name,
              'form': form, 'reports': reports}
    record['preview_sha256'] = sha(record)
    helper.atomic(job / 'authority-preview.json', record)
    return {'state': 'previewed', 'preview_id': job.name, 'preview_sha256': record['preview_sha256'],
            'expires_at': record['expires_at'], 'policy': policy, 'reports': reports, 'unresolved_failures': failures,
            **({'declaration': repair_host.declaration()} if repair_host.is_host(policy) else {}),
            'recovery_boundary': '撤销授权仅停止后续自主动作，不撤销已完成修复。文件备份按原验证器恢复；命令、软件升级和外部状态不承诺自动回滚。'}


def transaction(helper, policy, acknowledged, job_id, form=None):
    # Caller owns execution.lock. Publisher owns a DIFFERENT lock, consistently
    # taken second; it cannot publish stale policy after this mutation finishes.
    with repair_policy.publication_lock(helper):
        current = state(helper)
        generation = current['generation'] + 1
        if policy is not None:
            if policy.get('authority_generation') != generation:
                raise ValueError('授权事务版本已经变化，请重新预览')
            repair_policy.validate(helper, policy)
        directory = repair_policy.POLICY.parent
        if not directory.exists():
            directory.mkdir(parents=True, mode=0o700)
        for path in (directory, *directory.parents):
            info = path.lstat()
            if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
                raise ValueError('授权目录必须由 root 独占管理')
        pending = {'generation': generation, 'pending': True, 'job_id': job_id, 'at': time.time()}
        mark_managed(helper)
        helper.atomic(helper.STATE / 'authorization-state.json', pending)
        # Persist acknowledgments only for the exact reviewed ledger. Keeping
        # them if a later write fails is intentional: review itself occurred.
        known = acknowledgments(helper) | set(acknowledged)
        helper.atomic(helper.STATE / 'autonomy-acks.json', {'jobs': sorted(known)})
        if policy is None:
            try: repair_policy.POLICY.unlink()
            except FileNotFoundError: pass
            helper.sync_directory(directory)
        else:
            helper.atomic(repair_policy.POLICY, policy)
        helper.atomic(helper.STATE / 'authorization-state.json', {
            'generation': generation, 'policy_sha256': sha(policy) if policy else '',
            'job_id': job_id, 'at': time.time(), 'pending': False})
        # Form is convenience data, never authority. Commit and root guard above
        # are already durable even if publishing this display cache fails.
        warning = ''
        try:
            helper.atomic(helper.STATE / 'authorization-form.json', {'policy_sha256': sha(policy) if policy else '', 'form': form})
            repair_policy.publish_locked(helper)
        except Exception:
            warning = '授权事务已保存，但显示缓存刷新失败；等待执行器重试，当前不要重复安装。'
        return warning


def install(helper, job, request, *, root_terminal=False):
    identifier = request.get('preview_id', '')
    if not helper.ID.fullmatch(identifier):
        raise ValueError('请选择有效的 root 授权预览')
    previous = helper.STATE / 'jobs' / identifier
    record = repair_policy.secure_read(previous / 'authority-preview.json', limit=2 << 20)
    if (not isinstance(record, dict) or record.get('preview_id') != identifier or
            record.get('preview_sha256') != sha({k:v for k,v in record.items() if k != 'preview_sha256'})):
        raise ValueError('授权预览身份或摘要不匹配，请重新预览')
    privileged=repair_host.is_host(record['policy']) or any(s.get('allow_root_commands') for s in record['policy'].get('scopes',[]))
    if privileged and not (root_terminal and os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError('整机授权和 root 命令授权只能在 root 交互终端通过 donghuang authorize 安装；控制台确认标志不构成 root 授权')
    if request.get('preview_sha256') != record.get('preview_sha256') or time.time() > record['expires_at']:
        raise ValueError('授权预览已过期或内容已变化，请重新预览')
    if request.get('confirmed') is not True:
        raise ValueError('请明确确认授权范围和恢复边界')
    if record['base'] != baseline(helper) or record['ledger_sha256'] != sha(ledger(helper)):
        raise ValueError('授权或执行账本发生变化，请重新预览并复核')
    if record.get('service_ledger_sha256',sha([]))!=sha(read_optional(helper.STATE/'service-autonomy-ledger.json',[],8<<20)):
        raise ValueError('自主服务执行账本发生变化，请重新预览并复核')
    policy = record['policy']
    repair_policy.validate(helper, policy)
    if record['targets'] != fingerprints(helper, policy):
        raise ValueError('业务目标、程序或服务在预览后发生变化，请重新预览')
    expected = sorted(item['job_id'] for item in record['failures'])
    supplied = strings(request.get('acknowledged_failures', []), 10000, '失败复核编号')
    if sorted(supplied) != expected:
        raise ValueError('请逐项复核预览中的失败或中断记录，再重新确认')
    if any(s.get('allow_root_commands') for s in policy.get('scopes', [])) and request.get('root_commands_confirmed') is not True:
        raise ValueError('包含固定 root 命令，必须单独确认其权限和不可逆影响')
    if repair_host.is_host(policy):
        if request.get('host_all_in_confirmed') is not True or request.get('declaration_sha256') != policy['declaration_sha256']:
            raise ValueError('整机授权需要明确确认本次原文声明及其摘要')
        if request.get('activate_after_install') and (not isinstance(request.get('control_revision'), str) or not request['control_revision']):
            raise ValueError('安装后开启必须绑定暂停后持久化的控制 revision')
        helper.atomic(job / 'activation-intent.json', {'activate_after_install': request.get('activate_after_install') is True,
            'control_revision': request.get('control_revision', ''), 'preview_sha256': record['preview_sha256'],
            'job_id': job.name, 'policy_sha256': sha(policy)})
    fd = os.open(previous / 'consumed', os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try: os.fsync(fd)
    finally: os.close(fd)
    helper.sync_directory(previous)
    warning = transaction(helper, policy, supplied, job.name, record.get('form'))
    return {'state': 'succeeded', 'installed': True, 'policy_sha256': sha(policy), 'revision': policy['revision'],
            'scopes': [s['id'] for s in policy.get('scopes', [])], 'autonomy_enabled': False, 'warning': warning,
            **({k: policy[k] for k in ('mode','host_id','instance_nonce','authority_generation')} if repair_host.is_host(policy) else {}),
            **({'activate_after_install': request.get('activate_after_install') is True,
                'control_revision': request.get('control_revision', '')} if repair_host.is_host(policy) else {}),
            'detail': '授权已安装；自主运行尚未开启。请在控制台继续确认开启。'}


def revoke(helper, job_id):
    # Revocation must still work when a failure ledger / acknowledgment / policy
    # is corrupt. First durably invalidate all grants, then best-effort unlink.
    with repair_policy.publication_lock(helper):
        try: generation = state(helper)['generation'] + 1
        except Exception:
            # Microseconds stay exact in JavaScript numbers in the product's
            # supported lifetime; confirmations still bind opaque SHA tickets.
            generation = time.time_ns() // 1000
            try:
                old = repair_policy.secure_read(repair_policy.POLICY)
                generation = max(generation, int(old.get('authority_generation', 0)) + 1)
            except Exception: pass
        mark_managed(helper)
        helper.atomic(helper.STATE / 'authorization-state.json', {
            'generation': generation, 'policy_sha256': '', 'job_id': job_id,
            'pending': False, 'revoked': True, 'at': time.time()})
        warning = ''
        try:
            repair_policy.POLICY.unlink(missing_ok=True)
            helper.sync_directory(repair_policy.POLICY.parent)
        except OSError:
            warning = '授权已失效；旧策略文件暂未删除，但不会恢复生效。'
        try: repair_policy.publish_locked(helper)
        except Exception: warning += '授权显示缓存未刷新，等待执行器重试。'
    return {'state': 'succeeded', 'revoked': True, 'detail': '授权已撤销；原备份、独立检查器及执行记录保留。', 'warning': warning}


def interrupted_receipt(helper, job):
    """Only durable committed authority state may turn an interrupted job green."""
    request = repair_policy.secure_read(job / 'request.json', limit=2 << 20)
    if request.get('operation') not in KNOWN_POLICY_OPERATIONS:
        return None
    current = state(helper)
    if not current.get('pending') and current.get('job_id') == job.name:
        if request['operation'] == 'policy_revoke' and current.get('revoked'):
            return {'state': 'succeeded', 'revoked': True, 'reconciled_after_restart': True,
                    'detail': '已按 root 持久事务确认授权撤销；未重放任何操作。'}
        if request['operation'] == 'policy_install':
            result = {'state': 'succeeded', 'installed': True, 'policy_sha256': current['policy_sha256'],
                      'autonomy_enabled': False, 'reconciled_after_restart': True,
                      'detail': '授权已持久安装；请核对当前有效性后在控制台开启运行。'}
            try:
                policy, _ = repair_policy.load(helper)
                result['scopes'] = [s['id'] for s in policy.get('scopes', [])]
                if repair_host.is_host(policy):
                    result.update({k: policy[k] for k in ('mode','host_id','instance_nonce','authority_generation')})
                    intent=read_optional(job/'activation-intent.json', {})
                    if intent.get('policy_sha256')==current['policy_sha256']:
                        result.update(activate_after_install=intent.get('activate_after_install') is True,control_revision=intent.get('control_revision',''))
                result['currently_effective'] = True
            except Exception as error:
                result.update(currently_effective=False, warning='原安装已完成，但授权当前不生效：' + str(error)[:300])
            return result
    return {'state': 'failed', 'phase': 'interrupted', 'error': '授权作业曾中断；未自动重放，请重新预览或撤销。'}


def process(helper, job, request):
    action = request.get('operation')
    common = {'id', 'created', 'operation'}
    allowed = {'policy_capabilities': set(), 'policy_preview': {'form'}, 'policy_install': {
        'preview_id', 'preview_sha256', 'confirmed', 'root_commands_confirmed', 'acknowledged_failures',
        'host_all_in_confirmed','declaration_sha256','activate_after_install','control_revision'},
        'policy_revoke': {'confirmed'}}
    fields(request, common | allowed[action], '管理员授权请求')
    if request.get('id') != job.name:
        raise ValueError('授权作业身份不一致')
    if action == 'policy_capabilities':
        return dict(state='observed', **capabilities(helper))
    if action == 'policy_preview':
        return preview(helper, job, request.get('form'))
    if action == 'policy_install':
        return install(helper, job, request)
    if request.get('confirmed') is not True:
        raise ValueError('撤销授权需要管理员确认')
    return revoke(helper, job.name)
