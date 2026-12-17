"""Durable autonomous service requests, serialized only by service-control's lock.

This module never takes repair execution.lock and never writes autonomy-ledger.json.
The independent records live in the repair state tree, which upgrades never roll back.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import stat
import time
import uuid

import repair_policy
import repair_host

SPOOL = Path('/var/lib/donghuang-host/service-autonomy-requests')
_HELPER = None


def helper():
    global _HELPER
    if _HELPER is None:
        source=Path(__file__).with_name('repair-control.py')
        spec=importlib.util.spec_from_file_location('donghuang_service_repair_helper',source)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        account=pwd.getpwnam('donghuang-host')
        module.AGENT_UID,module.AGENT_GID=account.pw_uid,account.pw_gid
        _HELPER=module
    return _HELPER


def marker():
    h=helper()
    return {'autonomous_authorization_version':1,'autonomous_spool':str(SPOOL),
            'durable_receipts_path':str(h.STATE/'service-jobs')}


def _directory(h,path):
    h.checked_path(str(path))
    if not path.exists():path.mkdir(mode=0o750)
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
        raise ValueError('自主服务回执目录不可信')
    os.chown(path,0,h.AGENT_GID);os.chmod(path,0o750)


def _ledger(h):
    try:items=repair_policy.secure_read(h.STATE/'service-autonomy-ledger.json',limit=8<<20)
    except FileNotFoundError:return []
    if not isinstance(items,list) or len(items)>=10000 or any(not isinstance(i,dict) for i in items):
        raise ValueError('自主服务账本损坏或已满，不覆盖未知作业')
    return items


def _known_unstarted(item):
    return item.get('state')=='failed' and item.get('result_known') is True and item.get('mutation_started') is False


def _unit(service,unit):
    import subprocess
    if not isinstance(unit,str) or not service.AUTOSTART.fullmatch(unit):raise ValueError('服务名格式无效，不接受选项或通配符')
    h=helper();exe=repair_host.trusted_program(h,service.SYSTEMCTL)
    result=subprocess.run([exe,'show','--no-pager','--property=Id,LoadState,ActiveState,InvocationID,MainPID,ExecMainStartTimestampMonotonic,FragmentPath,UnitFileState','--',unit],
                          stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,
                          env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'})
    if result.returncode or len(result.stdout)>65536:raise ValueError('无法核对当前服务身份')
    pairs=[line.split('=',1) for line in result.stdout.decode().splitlines() if '=' in line]
    if len(pairs)!=len({item[0] for item in pairs}):raise ValueError('服务身份响应包含多个对象')
    found=dict(pairs)
    if found.get('LoadState')!='loaded' or not service.AUTOSTART.fullmatch(found.get('Id','')) or service.protected(found.get('Id','')):
        raise ValueError('服务不存在或别名指向管理/防护服务')
    return found


def _observe(service,request):
    action=request['action']
    if action in ('stop','start','disable','enable'):
        pattern=service.UNIT if action in ('stop','start') else service.AUTOSTART
        if not isinstance(request.get('unit'),str) or not pattern.fullmatch(request['unit']):raise ValueError('服务动作目标格式无效')
        return _unit(service,request.get('unit',''))
    if action=='kill':
        pid=request.get('pid')
        if type(pid) is not int or pid<=1:raise ValueError('进程ID无效')
        root=Path('/proc')/str(pid)
        fields=(root/'stat').read_text().rsplit(')',1)[1].split()
        return {'pid':pid,'start_ticks':fields[19],'exe':os.readlink(root/'exe')}
    if action=='quarantine':
        h=helper();path=h.checked_path(request.get('path',''))
        h.protected_path(path)
        before,digest,_=h.regular_snapshot(path)
        return {'path':str(path),'sha256':digest,'identity':list(h.file_identity(before))}
    if action=='restore':
        identifier=request.get('quarantine_id','')
        if not service.REQUEST_ID.fullmatch(identifier):raise ValueError('隔离记录标识无效')
        meta=repair_policy.secure_read(service.QUARANTINE/identifier/'meta.json')
        return {'quarantine_id':identifier,'path':meta['path'],'sha256':meta['sha256']}
    raise ValueError('自主服务动作不受支持')


def _verify(service,request,before,stopped,held,disabled):
    action=request['action']
    if action in ('stop','start','disable','enable'):
        after=_unit(service,request['unit'])
        if after['Id']!=before['Id']:raise ValueError('动作后服务身份变化')
        if action in ('stop','disable') and after.get('ActiveState') not in ('inactive','failed'):
            return False,after
        if action=='start' and after.get('ActiveState')!='active':return False,after
        if action=='disable' and after.get('UnitFileState') not in ('disabled','static','masked'):
            return False,after
        if action=='enable' and after.get('UnitFileState') not in ('enabled','enabled-runtime','static'):
            return False,after
        return True,after
    if action=='kill':
        try:after=_observe(service,request)
        except (FileNotFoundError,ProcessLookupError):return True,{'original_process_present':False}
        try:
            fields=(Path('/proc')/str(request['pid'])/'stat').read_text().rsplit(')',1)[1].split()
            if fields[0]=='Z':return True,{'original_process_running':False,'zombie':True}
        except (OSError,IndexError):pass
        return after!=before,{'original_process_present':after==before}
    if action=='quarantine':
        identifier=request['id']
        valid=identifier in held and not Path(request['path']).exists() and helper().digest(service.QUARANTINE/identifier/'file')==before['sha256']
        return valid,{'quarantine_id':identifier,'recorded':identifier in held}
    if action=='restore':
        _,digest,_=helper().regular_snapshot(Path(before['path']),expected_hash=before['sha256'])
        return request['quarantine_id'] not in held and digest==before['sha256'],{'restored':request['quarantine_id'] not in held}
    return False,{}


def process(service,request,stopped,held,disabled,stops,remedies):
    if not isinstance(request,dict):raise ValueError('自主服务请求必须是对象')
    h=helper();identifier=request.get('id','')
    if not h.ID.fullmatch(identifier):raise ValueError('自主服务作业ID无效')
    root=h.STATE/'service-jobs';_directory(h,root)
    job=root/identifier
    raw_hash=hashlib.sha256(repair_policy.canonical(request)).hexdigest()
    if job.exists():
        old=repair_policy.secure_read(job/'request.json',limit=32768)
        if hashlib.sha256(repair_policy.canonical(old)).hexdigest()!=raw_hash:
            raise ValueError('相同自主作业ID对应不同请求，拒绝重放')
        try:receipt=repair_policy.secure_read(job/'receipt.json',limit=1<<20)
        except Exception:receipt={'id':identifier,'action':request.get('action'),'mutation_started':True}
        if receipt.get('state') in ('running','queued',None):
            receipt.update(state='failed',result_known=False,verified=False,effect='unknown',phase='interrupted',
                           detail='原作业曾中断，实际效果未知；保留记录，不重复执行')
            h.atomic(job/'receipt.json',receipt)
            ledger=_ledger(h)
            for item in ledger:
                if item.get('job_id')==identifier:
                    item.update(state='failed',result_known=False,verified=False,mutation_started=receipt.get('mutation_started',True),finished=time.time())
            h.atomic(h.STATE/'service-autonomy-ledger.json',ledger)
        return receipt
    _directory(h,job);h.atomic(job/'request.json',request)
    action=request.get('action')
    receipt={'id':identifier,'action':action,'state':'queued','origin':'autonomous','mutation_started':False,
             'verified':False,'result_known':True,'time':time.time(),'request_sha256':raw_hash}
    h.atomic(job/'receipt.json',receipt)
    entry=None;ledger=None
    try:
        if request.get('origin')!='autonomous' or not isinstance(request.get('authorization'),dict):
            raise ValueError('独立自主spool必须包含自主授权信封')
        auth=request['authorization']
        if auth.get('version')!=1:raise ValueError('自主服务授权信封版本不支持')
        if action in ('start','enable','restore','quarantine','kill','stop','disable'):
            raise ValueError('此业务或恢复动作必须由管理员确认；整机自主授权不能替代逐次确认')
        repair_host.require_admission(h)
        policy,_=repair_host.validate_envelope(h,auth)
        if action not in service.ACTIONS:raise ValueError('执行器不支持此服务动作')
        before=_observe(service,request)
        if action=='kill' and (before['start_ticks']!=request.get('start_ticks') or before['exe']!=request.get('exe')):
            raise ValueError('进程身份不匹配当前证据')
        if action=='quarantine' and before['sha256']!=request.get('sha256'):
            raise ValueError('文件哈希不匹配当前证据')
        if action in ('stop','start','disable','enable') and before['Id']!=request.get('unit'):
            request=dict(request,unit=before['Id'])
        effect=hashlib.sha256(repair_policy.canonical({'action':action,'target':before,
            'policy_sha256':auth['policy_sha256'],'arguments':{k:v for k,v in request.items() if k not in ('id','time','authorization','origin')}})).hexdigest()
        ledger=_ledger(h)
        executions=[v for v in ledger if not _known_unstarted(v)]
        if any(v.get('effect_key')==effect or v.get('case_key')==auth['case_key'] for v in executions):
            raise ValueError('相同自主服务操作已有记录，不因重试或新ID重复执行')
        now=time.time()
        for seconds,key,default in [(3600,'max_per_hour',2),(86400,'max_per_day',6)]:
            if sum(now-v.get('time',0)<seconds for v in executions)>=policy.get(key,default):
                raise ValueError('自主服务动作达到额外执行预算')
        import repair_authority
        acknowledged=repair_authority.acknowledgments(h)
        if sum(v.get('state')!='succeeded' and v.get('job_id') not in acknowledged for v in executions)>=policy.get('max_failures',2):
            raise ValueError('自主服务失败/未知记录尚未复核，停止新动作')
        entry={'job_id':identifier,'case_key':auth['case_key'],'effect_key':effect,'time':now,'state':'claimed',
               'mutation_started':False,'result_known':False}
        ledger.append(entry);h.atomic(h.STATE/'service-autonomy-ledger.json',ledger)
        receipt.update({k:auth[k] for k in ('policy_sha256','authority_generation','control_revision','case_key')})
        receipt.update(target_before=before,phase='target_bound')
        h.atomic(job/'bound-action.json',{'request_sha256':raw_hash,'target':before,'authorization':auth})
        # Holding service lock, recheck authority and exact identity immediately
        # before recording the start of this one bounded operation.
        repair_host.validate_envelope(h,auth)
        repair_host.require_admission(h)
        if _observe(service,request)!=before:raise ValueError('动作目标在绑定后发生变化')
        receipt.update(state='running',phase='executing',mutation_started=True)
        h.atomic(job/'receipt.json',receipt)
        entry.update(mutation_started=True);h.atomic(h.STATE/'service-autonomy-ledger.json',ledger)
        if action in ('stop','start'):
            service.decide_service(request,stopped,stops)
            detail=service.apply_service(action,request['unit'])
            if action=='stop':stopped[request['unit']]=service.now().isoformat();stops.append(service.now().isoformat())
            else:stopped.pop(request['unit'],None)
        else:
            if len(remedies)>=service.MAX_REMEDIES_PER_HOUR:raise ValueError('服务处置频率已达额外上限')
            if action=='quarantine':detail=service.quarantine(request,identifier,held)
            elif action=='restore':detail=service.restore(request,held)
            elif action=='kill':detail=service.kill(request)
            elif action=='disable':detail=service.disable(request,disabled)
            elif action=='enable':detail=service.enable(request,disabled)
            remedies.append(service.now().isoformat())
        for name,value in [('stopped.json',stopped),('quarantine.json',held),('disabled.json',disabled),('history.json',stops),('remedies.json',remedies)]:
            service.atomic(service.STATE/name,value,0o600)
        verified,after=_verify(service,request,before,stopped,held,disabled)
        receipt.update(state='succeeded' if verified else 'failed',result_known=verified,verified=verified,
                       phase='verified' if verified else 'effect_unknown',target_after=after,
                       detail=detail or ('目标实际状态已核对' if verified else '指令已发出，但最终状态尚未确认；不重放'),
                       effect='observed' if verified else 'unknown',
                       recovery={'kind':action,'available':verified and action in ('stop','quarantine','disable'),
                                 'detail':'仅按当前身份及原回执恢复运行/文件；不能恢复进程内存、连接或外部数据'})
    except Exception as error:
        receipt.update(state='failed',verified=False,result_known=not receipt['mutation_started'],
                       effect='unknown' if receipt['mutation_started'] else 'not_started',detail=str(error)[:500])
    h.atomic(job/'receipt.json',receipt)
    if entry is not None:
        entry.update(state=receipt['state'],verified=receipt['verified'],result_known=receipt['result_known'],
                     mutation_started=receipt['mutation_started'],finished=time.time())
        h.atomic(h.STATE/'service-autonomy-ledger.json',ledger)
    return receipt


def _rejected_receipt(h,identifier,record):
    if not h.ID.fullmatch(identifier):return
    root=h.STATE/'service-jobs';_directory(h,root);job=root/identifier
    if not job.exists():
        _directory(h,job)
        h.atomic(job/'request.json',{'invalid_request':True,'captured_sha256':record.get('raw_sha256')})
        h.atomic(job/'receipt.json',{'id':identifier,'state':'failed','phase':'invalid_request','origin':'autonomous',
            'mutation_started':False,'result_known':True,'verified':False,'effect':'not_started',
            'detail':record.get('error','无效自主请求'),'request_invalid':True})
    else:
        # Preserve any existing terminal receipt. An interrupted job stays
        # unknown, never gets reclassified as a harmless new validation error.
        try:receipt=repair_policy.secure_read(job/'receipt.json',limit=1<<20)
        except Exception:receipt={'id':identifier,'mutation_started':True}
        if receipt.get('state') not in ('succeeded','failed'):
            receipt.update(state='failed',result_known=False,verified=False,effect='unknown',phase='interrupted',
                           detail='已有作业回执不完整，保留原记录并拒绝重放：'+record.get('error','')[:300])
            h.atomic(job/'receipt.json',receipt)


def drain(service,owner,stopped,held,disabled,stops,remedies):
    try:directory=os.open(SPOOL,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    except FileNotFoundError:return {}
    try:
        info=os.fstat(directory)
        if info.st_uid!=owner or info.st_mode&0o077:raise ValueError('自主服务spool属主或权限无效')
        h=helper();archive=h.STATE/'service-spool-archive';_directory(h,archive)
        archive_fd=os.open(archive,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            results={};seen_path=h.STATE/'service-spool-retained.json'
            try:seen=repair_policy.secure_read(seen_path,limit=4<<20)
            except FileNotFoundError:seen={}
            if not isinstance(seen,dict) or len(seen)>10000:raise ValueError('自主服务保留队列索引无效或已满')
            if len(os.listdir(archive_fd))>=30000:raise ValueError('自主服务原始请求归档已满，请先审查归档；不覆盖旧证据')
            names=sorted(name for name in os.listdir(directory) if name.endswith('.json'))
            attempted=0
            for name in names[:10000]:
                if attempted>=32:break
                try:entry_info=os.stat(name,dir_fd=directory,follow_symlinks=False)
                except FileNotFoundError:continue
                if seen.get(name)==list(h.file_identity(entry_info)):continue
                attempted+=1
                identifier=name[:-5];raw=b'';source_info=None;receipt=None
                archived=uuid.uuid4().hex;record={'name':name,'received_at':time.time(),'raw_complete':False}
                try:
                    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
                    with os.fdopen(fd,'rb') as source:
                        source_info=os.fstat(source.fileno())
                        record['source_identity']=list(h.file_identity(source_info))
                        if not stat.S_ISREG(source_info.st_mode):raise ValueError('请求不是普通文件')
                        raw=source.read(32769);after=os.fstat(source.fileno())
                        record.update(raw_sha256=hashlib.sha256(raw).hexdigest(),raw_complete=len(raw)==source_info.st_size,
                                      source_bytes=source_info.st_size)
                        if h.file_identity(source_info)!=h.file_identity(after):raise ValueError('读取期间请求发生变化')
                        if source_info.st_uid!=owner or source_info.st_mode&0o022 or source_info.st_size>32768:raise ValueError('请求属主、权限或长度无效')
                    request=json.loads(raw.decode('utf-8'))
                    if not isinstance(request,dict):raise ValueError('请求必须是JSON对象')
                    if not service.REQUEST_ID.fullmatch(identifier) or request.get('id')!=identifier:raise ValueError('请求文件名与作业ID不匹配')
                    receipt=process(service,request,stopped,held,disabled,stops,remedies)
                    record.update(accepted=True,job_id=identifier,receipt_state=receipt['state'])
                except Exception as error:
                    record.update(accepted=False,error=str(error)[:500])
                    receipt={'state':'failed','detail':str(error)[:500]}
                    try:_rejected_receipt(h,identifier,record)
                    except Exception as persistence:record['failure_receipt_error']=str(persistence)[:200]
                # Archive before removing from the queue. Rename moves the exact
                # current entry through the pinned directory FDs; if the owner
                # replaced it meanwhile, preserve that entry too, never unlink
                # an unseen replacement or follow a swapped parent directory.
                h.atomic(archive/(archived+'.json'),record)
                if raw:
                    fd=os.open(archived+'.captured',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=archive_fd)
                    with os.fdopen(fd,'wb') as saved:saved.write(raw);saved.flush();os.fsync(saved.fileno())
                try:
                    os.rename(name,archived+'.source',src_dir_fd=directory,dst_dir_fd=archive_fd)
                    moved=os.stat(archived+'.source',dir_fd=archive_fd,follow_symlinks=False)
                    record['source_replaced_after_read']=source_info is None or (moved.st_dev,moved.st_ino)!=(source_info.st_dev,source_info.st_ino)
                    record['source_retained']=True
                    # The complete moved entry is kept even for oversize inputs;
                    # captured bytes above are independently root-owned evidence.
                    if stat.S_ISREG(moved.st_mode):os.chown(archived+'.source',0,0,dir_fd=archive_fd,follow_symlinks=False)
                    os.fsync(directory);os.fsync(archive_fd)
                except FileNotFoundError:record['source_retained']=False
                except OSError as error:
                    record.update(source_retained=False,original_retained_in_spool=True,archive_error=str(error)[:200])
                    # Cross-device spool mounts cannot be renamed into root
                    # evidence storage. Keep the original in place and remember
                    # its exact identity so it cannot starve later requests.
                    try:seen[name]=list(h.file_identity(os.stat(name,dir_fd=directory,follow_symlinks=False)))
                    except FileNotFoundError:seen.pop(name,None)
                else:seen.pop(name,None)
                h.atomic(archive/(archived+'.json'),record)
                results[identifier]={'ok':receipt['state']=='succeeded','detail':receipt.get('detail',''),
                                     'time':service.now().isoformat(),'archive_id':archived}
            h.atomic(seen_path,seen)
            return results
        finally:os.close(archive_fd)
    finally:os.close(directory)
