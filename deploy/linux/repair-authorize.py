#!/usr/bin/env python3
"""Install/revoke the root ceiling; enabling the console alone cannot grant it."""
import argparse
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import sys
import pwd
import secrets
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import repair_policy
import repair_authority


def installed_helper():
    spec = importlib.util.spec_from_file_location('donghuang_repair', Path(__file__).with_name('repair-control.py'))
    helper = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = helper
    spec.loader.exec_module(helper)
    account = pwd.getpwnam('donghuang-host')
    helper.AGENT_UID, helper.AGENT_GID = account.pw_uid, account.pw_gid
    runtime = Path('/run/donghuang-repair-control')
    if runtime.is_dir():
        helper.checked_path(str(runtime))
        info = runtime.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('运行目录必须由 root 独占写入')
        helper.RUNTIME = runtime
    return helper


@contextmanager
def installation_job(helper):
    job = helper.STATE / 'jobs' / secrets.token_hex(16)
    job.mkdir(parents=True, mode=0o700)
    helper.atomic(job/'request.json', {'operation':'policy_install', 'id':job.name})
    helper.atomic(job/'receipt.json', {'state':'running', 'phase':'authorization'})
    try:
        yield job
    except Exception:
        confirmed = repair_authority.interrupted_receipt(helper, job)
        helper.atomic(job/'receipt.json', confirmed or {'state':'failed', 'phase':'authorization', 'verified':False})
        raise


def main():
    parser = argparse.ArgumentParser(prog='donghuang authorize', description='东皇钟自主修复授权（需要 root）', allow_abbrev=False)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument('--install', help='本机管理员编写的 JSON 授权文件（绝对路径）')
    operation.add_argument('--install-preview', help='root 执行器已保存的预览 ID；只从 root 私有预览读取')
    parser.add_argument('--confirm-revision', help='明确确认此次授权修订号')
    operation.add_argument('--revoke', action='store_true', help='撤销 root 授权；运行中的命令不保证即时中断')
    operation.add_argument('--show', action='store_true', help='只读查看当前授权和摘要；未安装时返回 available=false')
    parser.add_argument('--ack-failure', action='append', default=[], help='已人工复核的失败/中断作业 ID，可重复')
    parser.add_argument('--confirm-root-commands', action='store_true', help='单独确认固定 root 命令及恢复限制')
    parser.add_argument('--confirm-host-all-in', action='store_true', help='在 root 交互终端确认整机授权声明')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('请使用 sudo/root 执行一次性授权')
    if (args.show or args.revoke) and (args.confirm_revision or args.ack_failure or args.confirm_root_commands or args.confirm_host_all_in):
        parser.error('确认参数只适用于安装授权')
    helper = installed_helper()
    if args.revoke:
        with repair_authority.execution_lock(helper):
            result = repair_authority.revoke(helper, secrets.token_hex(16))
        if result.get('warning'): print(result['warning'])
        print('root 自主授权已撤销；不会再启动新的自主执行步骤。')
        return
    if args.show:
        try:
            repair_policy.POLICY.lstat()
        except FileNotFoundError:
            print(json.dumps({'available':False,'policy':None,'policy_sha256':''}))
            return
        policy, sha = repair_policy.load(helper)
        print(json.dumps({'available':True,'policy': policy, 'policy_sha256': sha}, ensure_ascii=False, indent=2))
        return
    if args.install_preview is not None and not helper.ID.fullmatch(args.install_preview):parser.error('无效预览 ID')
    if args.install is not None and not Path(args.install).is_absolute():parser.error('请指定 root 所有的授权文件绝对路径')
    source = helper.STATE/'jobs'/args.install_preview/'authority-preview.json' if args.install_preview else Path(args.install)
    if not source.is_file():
        parser.error('授权文件不存在：' + str(source) + '。特权授权须在 root 交互终端核对 root 所有的授权文件。')
    if source.stat().st_size > (2<<20 if args.install_preview else 262144):
        parser.error('授权文件超过 256 KiB；请缩小明确授权范围')
    value=repair_policy.secure_read(source,limit=2<<20 if args.install_preview else 262144)
    if not isinstance(value,dict):parser.error('授权或预览须为 JSON 对象')
    record = None
    if args.install_preview:
        if (value.get('preview_id') != args.install_preview or
                value.get('preview_sha256') != repair_authority.sha({k:v for k,v in value.items() if k != 'preview_sha256'})):
            parser.error('授权预览身份或摘要不匹配，请重新生成')
        if (source.parent/'consumed').exists():parser.error('授权预览已使用，请重新生成')
        if time.time()>value['expires_at']:parser.error('授权预览已过期，请重新生成')
        record = value
        value=value['policy']
    if not isinstance(value,dict):parser.error('授权文件须为 JSON 对象')
    policy = repair_policy.validate(helper, value)
    import repair_host
    if repair_host.is_host(policy):
        if record and policy.get('declaration_sha256') != repair_host.declaration()['sha256']:
            parser.error('整机授权声明已更新，请重新生成预览')
        policy=dict(policy,declaration_version=repair_host.DECLARATION_VERSION,declaration_sha256=repair_host.declaration()['sha256'])
        print(repair_host.DECLARATION,flush=True)
    root_commands=any(s.get('allow_root_commands') for s in policy.get('scopes',[]))
    privileged=repair_host.is_host(policy) or root_commands
    if privileged and not (sys.stdin.isatty() and sys.stdout.isatty()):
        parser.error('特权授权必须从 root 交互终端安装，不接受控制台、管道或后台任务代签')
    # Display BEFORE writing, including exact command rules and recovery limits.
    print(json.dumps(policy, ensure_ascii=False, indent=2), flush=True)
    if record and record['failures']:
        print(json.dumps({'unresolved_failures': record['failures']}, ensure_ascii=False, indent=2))
    required = ['--confirm-revision 修订号']
    if root_commands: required.append('--confirm-root-commands')
    if repair_host.is_host(policy): required.append('--confirm-host-all-in')
    if (args.confirm_revision != policy['revision'] or (root_commands and not args.confirm_root_commands) or
            (repair_host.is_host(policy) and not args.confirm_host_all_in)):
        parser.error('尚未写入：核对完整范围、失败记录与恢复边界。如同意，重复原命令并补充 ' + ' '.join(required))
    with repair_authority.execution_lock(helper), installation_job(helper) as job:
        # A console preview is a single-use snapshot. Never mint a new preview
        # over newer targets, grants or failures on the operator's behalf.
        if record is None:
            record = repair_authority.preview(helper, job, policy=policy)
            if record['unresolved_failures']:
                print(json.dumps({'unresolved_failures': record['unresolved_failures']}, ensure_ascii=False, indent=2))
        result = repair_authority.install(helper, job, {'preview_id': record['preview_id'], 'preview_sha256': record['preview_sha256'],
            'confirmed': True, 'acknowledged_failures': args.ack_failure, 'root_commands_confirmed': args.confirm_root_commands,
            'host_all_in_confirmed':args.confirm_host_all_in,'declaration_sha256':repair_host.declaration()['sha256']},root_terminal=True)
        helper.atomic(job/'receipt.json', result)
    if result.get('warning'): print(result['warning'])
    print('root 授权上限已安装。请回到控制台重新读取授权，核对生效范围，再决定是否开启自主运行。')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, RuntimeError, OSError, KeyError, TypeError) as error:
        sys.exit('授权操作未能确认，请核对当前授权和执行回执：' + ''.join(c for c in str(error) if c.isprintable())[:300])
