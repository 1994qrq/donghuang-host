"""Native local-Docker containment. Never loads a user's Docker context."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import tempfile
from datetime import datetime, timezone

DOCKER = '/usr/bin/docker'
SOCKET = '/var/run/docker.sock'
SETTLE_SECONDS = 10


def docker_time(value):
    if not isinstance(value,str) or not value.endswith('Z'):return 0
    whole,_,fraction=value[:-1].partition('.')
    try:return datetime.strptime(whole,'%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc).timestamp()+(float('0.'+fraction) if fraction else 0)
    except (ValueError,OverflowError):return 0


def failed_stop_recoverable(receipt,current):
    before=receipt.get('container_before') or {}
    started=receipt.get('operation_started_at',0)
    return bool(receipt.get('state')=='failed' and started and before.get('running') is True and current.get('running') is False and all(current.get(k)==before.get(k) for k in ('id','image','started_at')) and docker_time(current.get('finished_at'))>=started)


def docker(helper, args):
    exe = Path(DOCKER)
    helper.command_valid({'argv': [DOCKER], 'cwd': '/var/lib', 'timeout_seconds': 90}, Path('/var/lib'))
    socket = Path(SOCKET).stat()
    if not stat.S_ISSOCK(socket.st_mode) or socket.st_uid != 0:
        raise ValueError('本地 Docker socket 不可用或属主不可信')
    # Docker inspect is formatted on the daemon side so secrets/Env never leave
    # the daemon. Output is bounded even if the daemon is malfunctioning.
    with tempfile.TemporaryDirectory(prefix='docker-',dir=helper.STATE) as config, tempfile.TemporaryFile() as output:
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'HOME': config, 'DOCKER_CONFIG': config}
        proc = subprocess.Popen([str(exe), '--host', 'unix://' + SOCKET, *args], stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL, env=env, start_new_session=True)
        try:
            deadline = time.monotonic() + (90 if args[0] in ('start','stop') else 10)
            while proc.poll() is None:
                if time.monotonic() > deadline or os.fstat(output.fileno()).st_size > 65536:
                    raise ValueError('Docker 操作超时或输出超过预算，需核验实际容器状态')
                time.sleep(0.1)
            if proc.returncode:
                raise ValueError('本地 Docker 操作失败，退出码 ' + str(proc.returncode))
            output.seek(0)
            raw = output.read(65537)
            if len(raw) > 65536:
                raise ValueError('Docker 状态超过读取预算')
            return raw.decode('utf-8').strip()
        finally:
            if proc.poll() is None:
                import signal
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()


def exists(helper,identifier):
    if not re.fullmatch('[a-f0-9]{64}',identifier or ''):raise ValueError('容器处置引用无效')
    found=docker(helper,['ps','--all','--quiet','--no-trunc','--filter','id='+identifier]).splitlines()
    if any(value!=identifier for value in found):raise ValueError('容器存在性查询结果不一致')
    return bool(found)


def snapshot(helper, identifier):
    if not re.fullmatch('[a-f0-9]{64}', identifier or ''):
        raise ValueError('容器动作须使用完整的 64 位本地容器 ID')
    # Deliberately select only needed metadata; not Config.Env or full inspect.
    template = '{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Image}},"image_ref":{{json .Config.Image}},"running":{{json .State.Running}},"started_at":{{json .State.StartedAt}},"finished_at":{{json .State.FinishedAt}},"restart":{{json .HostConfig.RestartPolicy.Name}},"swarm":{{json (index .Config.Labels "com.docker.swarm.service.id")}},"kubernetes":{{json (index .Config.Labels "io.kubernetes.pod.name")}},"protected":{{json (index .Config.Labels "donghuang.protected")}},"role":{{json (index .Config.Labels "donghuang.role")}}}'
    result = json.loads(docker(helper, ['inspect', '--type', 'container', '--format', template, identifier]))
    if result.get('id') != identifier or not isinstance(result.get('running'), bool):
        raise ValueError('Docker 返回的容器身份或运行状态无效')
    if result.get('swarm') or result.get('kubernetes'):
        raise ValueError('编排器管理的容器需要编排层处置，不能承诺 docker stop 持续生效')
    if result.get('protected') == 'true' or 'donghuang' in result.get('name', '').lower():
        raise ValueError('不能停止受保护容器或防护控制面')
    return result


def inspect(helper, plan):
    action = plan['container_action']
    if any(plan.get(k) for k in ('commands', 'changes', 'backup_paths', 'restart_units', 'verify', 'restore_backup_id')):
        raise ValueError('容器动作必须独立提交，不能混入文件或通用命令')
    if action.get('operation') not in ('stop', 'restore') or not plan.get('title') or not plan.get('rollback_boundary'):
        raise ValueError('容器动作或恢复边界无效')
    before = snapshot(helper, action.get('id'))
    if action['operation'] == 'stop':
        if not before['running']:
            raise ValueError('容器已经停止；不重复处置')
    else:
        original = action.get('restore_job_id', '')
        if not helper.ID.fullmatch(original):
            raise ValueError('恢复需要原停止作业回执')
        receipt = json.loads((helper.STATE / 'jobs' / original / 'receipt.json').read_text())
        original_after=receipt.get('container_after') or {}
        succeeded=receipt.get('state')=='succeeded' and receipt.get('container_restore_available') and all(original_after.get(k)==before.get(k) for k in ('id','image','running','started_at','finished_at'))
        original_before=receipt.get('container_before') or {}
        already_running=before['running'] and original_before.get('running') is True and all(before.get(k)==original_before.get(k) for k in ('id','image'))
        if not succeeded and not failed_stop_recoverable(receipt,before) and not already_running:
            raise ValueError('容器状态已变化或原停止未确认成功，不能恢复运行')
        marker = helper.STATE / 'jobs' / original / 'restored'
        if marker.exists():
            try:
                previous = json.loads(marker.read_text())['job_id']
                if not helper.ID.fullmatch(previous): raise ValueError('无效恢复作业')
                prior = json.loads((helper.STATE/'jobs'/previous/'receipt.json').read_text())
                if prior.get('state') != 'failed': raise ValueError('恢复未终止或已成功')
            except Exception:
                raise ValueError('原停止作业已提交恢复且状态不允许重试，请查看恢复回执')
    fingerprint = hashlib.sha256(json.dumps([before, helper.digest(Path(DOCKER))], sort_keys=True).encode()).hexdigest()
    return {'allowed': True, 'run_uid': os.geteuid(), 'files': {}, 'inventory_hash': fingerprint, 'container_before': before, 'container_already_running':action['operation']=='restore' and before['running'], 'backup_kind': 'container_state', 'recovery': '仅在同一容器和镜像仍处于本作业停止后的状态时，可人工确认恢复运行；若同一实例已经运行，只核对并确认恢复记录，不重复启动。不恢复内存、连接或丢失的数据。'}


def execute(helper, plan, job, expected, guard):
    facts = inspect(helper, plan)
    if facts['inventory_hash'] != expected:
        raise ValueError('容器状态在预检后发生变化')
    guard()
    action = plan['container_action']
    before = facts['container_before']
    restoring = action['operation'] == 'restore'
    if restoring:
        marker = helper.STATE / 'jobs' / action['restore_job_id'] / 'restored'
        # Global execution lock + inspect's failed-receipt/postimage checks
        # allow retry after a known no-effect failure, never after uncertainty.
        helper.atomic(marker, {'job_id':job.name})
    started_at=time.time()
    stage='start_requested' if restoring else 'stop_requested'
    helper.atomic(job / 'receipt.json', {'state': 'running', 'phase': stage, 'container_before': before, 'operation_started_at':started_at, 'container_recovery_check_available':not restoring, 'recovery': facts['recovery']})
    try:
        if not (restoring and before['running']):docker(helper, ['start' if restoring else 'stop', before['id']])
        stage='verify_runtime'
        after = snapshot(helper, before['id'])
        if after['running'] != restoring or after['image'] != before['image']:
            raise ValueError('容器实际状态未达到预期，不能以命令退出码代替验证')
        time.sleep(SETTLE_SECONDS)
        after = snapshot(helper, before['id'])
        if after['running'] != restoring or after['image'] != before['image']:
            raise ValueError('容器状态复查失败，可能被外部管理程序重新启动')
        already=restoring and before['running']
        return {'state': 'succeeded', 'verified': True, 'effect': 'runtime_observed' if already else 'runtime_restored' if restoring else 'contained', 'container_before': before, 'container_after': after, 'operation_started_at':started_at, 'container_restore_available': not restoring, 'container_already_running':already, 'recovery': facts['recovery'], 'note': '容器在本次操作前已经运行；仅核对并确认恢复记录，未重新启动。' if already else '停止仅为遏制措施，不表示漏洞已修复；Docker 重启策略或外部部署可能重新拉起容器。'}
    except Exception as error:
        result={'state': 'failed', 'phase':stage, 'verified': False, 'container_before': before, 'operation_started_at':started_at, 'error': str(error), 'container_recovery_check_available':not restoring, 'recovery': '不自动重放。若停止已生效，可先通过恢复预检重新核对同一容器、镜像和生命周期，再由管理员确认恢复运行。'}
        try:
            result['container_after']=snapshot(helper,before['id'])
            result['container_recovery_check_available']=not restoring and failed_stop_recoverable(result,result['container_after'])
        except Exception:pass
        return result
