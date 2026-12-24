#!/usr/bin/python3
"""Root-only bounded audit rule adapter. Never executes discovered services.

Reconciles only exact rules recorded in our root-owned file; no audit -D or
global policy reload. Publishes auditctl's real lost counter for the agent.
"""
import datetime
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import stat
import subprocess
import sys
import time

RULES = Path('/etc/audit/rules.d/98-donghuang-sensors.rules')
MARKER = '# Donghuang host sensors v1'
STATUS = Path('/run/donghuang-sensors.json')
PROC = Path('/proc')
CONFIG = Path('/etc/donghuang/host.json')
# Exact installed units only. Observer/transient/operator units are not exempt.
OWN_UNITS = frozenset(('donghuang-host.service', 'donghuang-repair-control.service',
    'donghuang-audit-refresh.service', 'donghuang-service-control.service',
    'donghuang-update-control.service'))
def family_supported_arch():
    # These are the 64-bit ABIs for which we generate native connect rules.
    return os.uname().machine in ('x86_64','aarch64')

def own_process(proc):
    try:
        for line in (proc/'cgroup').read_text().splitlines():
            parts=line.split(':',2)
            if len(parts)!=3 or not (parts[:2]==['0',''] or 'name=systemd' in parts[1].split(',')):continue
            path=parts[2].split('/')
            if len(path)==3 and path[:2]==['','system.slice'] and path[2] in OWN_UNITS:return True
    except OSError:pass
    return False
HINTS = Path('/var/lib/donghuang-host/web-root-candidates.json')
AUDIT_LOG = Path('/var/log/audit/audit.log')
# Service programs whose commands and outgoing connections get their own rules.
SERVICE_EXE = re.compile(r'(nginx|apache2|httpd|php-fpm[0-9.]*|node|nodejs|python[0-9.]*)')
# Programs that run the site's own code inside the web server's processes.
SITE_EXE = re.compile(r'(apache2|httpd|php-fpm[0-9.]*)')
# These hold a listening socket but leave the work to a new child, or only pass
# bytes on, so their own age hides nothing.
HANDS_OVER = frozenset(('systemd', 'sshd', 'docker-proxy', 'postgres', 'postmaster'))
SITE_TREES = ('/var/www', '/www/wwwroot', '/www/dk_project/wwwroot', '/www/server/phpmyadmin', '/www/server/nginx/html', '/www/server/stop')
# These are discovery prefixes, not blanket watches. A concrete directory below
# /srv, /opt, or /home is accepted only when a running service names it. The
# identity and kernel read-back checks below still decide whether it is usable.
DISCOVERY_TREES = SITE_TREES + ('/usr/share/nginx/html',)
DISCOVERY_PREFIXES = ('/srv', '/opt', '/home')
SENSITIVE_COMPONENTS = {'etc', 'proc', 'sys', 'dev', 'run', 'bin', 'sbin', 'lib', 'lib64', '.ssh', '.gnupg', 'secrets', 'credentials'}
SITE_PATH = re.compile(r'/(?:[A-Za-z0-9_.+\-]+/)*[A-Za-z0-9_.+\-]+\Z')

def below(p, root):
    return p == root or p.startswith(root + '/')

def allowed_root(p, automatic):
    if not isinstance(p,str) or len(p)>1024 or not SITE_PATH.fullmatch(p) or os.path.normpath(p)!=p: return False
    if any(below(p,t) for t in DISCOVERY_TREES):return True
    if automatic:
        for prefix in DISCOVERY_PREFIXES:
            if p.startswith(prefix + '/'):
                parts=Path(p).parts
                # Do not allow a whole top-level tree or an obvious system/data
                # directory merely because a service supplied a path string.
                if len(parts) < 3 or any(part in SENSITIVE_COMPONENTS for part in parts[2:]):
                    return False
                return True
    # Panel applications also live directly under /www. Infrastructure,
    # backups, the panel itself and hidden paths do not become automatic scope.
    parts=Path(p).parts
    if len(parts)>=3 and parts[1]=='www' and not parts[2].startswith('.') and parts[2] not in ('server','backup','backup_all','Recycle_bin','wwwlogs'):
        return True
    return not automatic and any(p.startswith(t+'/') for t in ('/srv','/home','/opt'))

def directory_identity(p):
    """Resolve every component as a directory without following symlinks.

    Site/deployment users may own parents; ownership does not grant execution
    here. The bounded path, inode identity and kernel read-back define scope.
    """
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    fd=os.open('/',flags);chain=[]
    try:
        for part in Path(p).parts[1:]:
            nxt=os.open(part,flags,dir_fd=fd)
            os.close(fd);fd=nxt
            s=os.fstat(fd);chain.append([s.st_dev,s.st_ino])
        s=os.fstat(fd)
        return {'chain':chain,'uid':s.st_uid}
    finally:os.close(fd)

def discovered_roots(boot):
    """The service account proposes directories, never auditctl arguments."""
    try:
        fd=os.open(HINTS,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=pwd.getpwnam('donghuang-host').pw_uid or st.st_nlink!=1 or st.st_mode&0o022 or st.st_size>65536: return [],'invalid'
            data=json.loads(f.read(65537))
        stamp=datetime.datetime.fromisoformat(data['at'].replace('Z','+00:00')).timestamp()
        if data['boot']!=boot.replace('-','') or not -60<=time.time()-stamp<=180: return [],'stale'
        roots=data['roots']
        if not isinstance(roots,list) or len(roots)>64 or any(not isinstance(p,str) or len(p)>1024 for p in roots):return [],'invalid'
        return roots,'fresh'
    except FileNotFoundError:return [],'unavailable'
    except (ValueError,TypeError,KeyError,OSError,AttributeError):return [],'invalid'

def root_states(manual, hints, old):
    rows=[];wanted=set()
    def add(p, origin):
        auto=origin!='configured'; state='pending'
        if not allowed_root(p,auto): state='out_of_scope'
        elif os.path.realpath(p)!=p: state='symlink'
        elif not Path(p).is_dir(): state='missing'
        identity=None
        if state=='pending':
            try:identity=directory_identity(p);wanted.add(p)
            except OSError:state='identity_unavailable'
        row={'path':p,'origin':origin,'state':state}
        if identity is not None:row.update(owner_uid=identity['uid'],identity=identity['chain'][-1])
        rows.append(row)
    for p in sorted(set(manual)):add(p,'configured')
    if hints is None:
        # Keep only existing, scoped rules across a short restart/discovery gap.
        hints=[]
        for line in old:
            args=shlex.split(line)
            if len(args)==6 and args[0]=='-w' and args[2:]==['-p','wa','-k','donghuang_web_write'] and allowed_root(args[1],True):hints.append(args[1])
    for p in sorted(set(hints)-set(manual)):
        # A single vhost cannot grant a watch over every sibling in its panel.
        # Watch its physical site directory when the public root is a child;
        # this includes conventional same-site storage behind public symlinks.
        tree=next((t for t in SITE_TREES if allowed_root(p,True) and below(p,t)),None)
        if tree and p != tree and Path(p).name=='public' and str(Path(p).parent.parent)==tree and os.path.realpath(p)==p and Path(p).is_dir():
            p=str(Path(p).parent)
        if not any(row['path']==p for row in rows):add(p,'discovered')
    return wanted,rows

def readback_roots(text):
    found=set()
    for line in text.splitlines():
        try:args=shlex.split(line)
        except ValueError:continue
        fields={args[i]:args[i+1] for i in range(len(args)-1) if args[i] in ('-w','-p','-k')}
        if len(args)==6 and args[:1]==['-w'] and args[2]=='-p' and set(args[3])>=set('wa') and args[4:] in (['-k','donghuang_web_write'],['-F','key=donghuang_web_write']):found.add(args[1].rstrip('/'));continue
        filters=[args[i+1] for i in range(len(args)-1) if args[i]=='-F']; d=dict(x.split('=',1) for x in filters if '=' in x)
        if len(args)%2 or any(k not in ('-a','-F','-S','-k') for k in args[::2]):continue
        if any(args[i+1]!='all' for i in range(0,len(args),2) if args[i]=='-S'):continue
        if ('always,exit' in args or 'exit,always' in args) and (fields.get('-k')=='donghuang_web_write' or d.get('key')=='donghuang_web_write') and set(d.get('perm',''))>=set('wa') and d.get('dir') and len(filters)==len(d) and set(d)<= {'dir','perm','key'}:found.add(d['dir'].rstrip('/'))
    return found

def rule_signature(line):
    """Compare auditctl's spellings without dropping uid, exe, permission or key constraints."""
    try:args=shlex.split(line)
    except ValueError:return None
    if len(args)%2 or not args:return None
    pairs=[('-F','key='+v) if k=='-k' else (k,v) for k,v in zip(args[::2],args[1::2])]
    # Some kernels print a directory watch as a syscall rule. Only the exact
    # all-syscalls directory/permission/key tuple can equal our Web watch.
    if pairs[0][0]=='-a' and pairs[0][1] in ('always,exit','exit,always'):
        filters=[v for k,v in pairs[1:] if k=='-F'];calls=[v for k,v in pairs[1:] if k=='-S']
        if len(filters)==3 and len(filters)+len(calls)==len(pairs)-1 and calls in ([],['all']):
            d=dict(f.split('=',1) for f in filters if '=' in f)
            if set(d)=={'dir','perm','key'} and d['key']=='donghuang_web_write' and sorted(d['perm'])==['a','w']:
                return (('-w',d['dir'].rstrip('/')),('-p','wa'),('-F','key=donghuang_web_write'))
    # Audit may reorder filter fields and syscall names in its readback. Keep
    # every constraint (and duplicates); only normalize commutative ordering.
    if pairs[0][0]=='-a' and pairs[0][1] in ('always,exit','exit,always'):
        normalized=[]
        for key,value in pairs[1:]:
            if key=='-S':value=','.join(sorted(value.split(',')))
            normalized.append((key,value))
        return (('-a','always,exit'),*sorted(normalized))
    return tuple(pairs)

def mount_boundaries(roots):
    mounts=set()
    with (PROC/'self/mountinfo').open() as f:
        for line in f:
            parts=line.split();p=parts[4].replace('\\040',' ') if len(parts)>4 else ''
            if any(p.startswith(r+'/') for r in roots):mounts.add(p)
            if len(mounts)>128:raise ValueError('Web 根目录下挂载点过多，未确认跨挂载覆盖')
    return sorted(mounts)

def trusted(path):
    s = path.lstat()
    return stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022

def atomic(path, content, mode=0o640):
    tmp = path.with_name(path.name + '.next')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'w') as out:
        out.write(content)
        out.flush()
        os.fsync(out.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)

def run(args):
    return subprocess.run(['/usr/sbin/auditctl', *args], capture_output=True, text=True, timeout=15)

def kernel_status():
    status = run(['-s'])
    # Missing fields, duplicate fields and permission errors are not evidence
    # that audit is disabled. Only the kernel's explicit answer can say that.
    values = {}
    for line in status.stdout.splitlines():
        fields = line.split()
        if fields and fields[0] in ('enabled', 'lost'):
            if len(fields) != 2 or fields[0] in values or not re.fullmatch(r'[0-9]{1,20}', fields[1]):
                raise RuntimeError('无法核对内核审计状态；请检查 auditctl -s 及读取权限')
            values[fields[0]] = fields[1]
    if status.returncode or values.get('enabled') not in ('0','1','2') or 'lost' not in values:
        raise RuntimeError('无法核对内核审计状态；请检查 auditctl -s 及读取权限')
    return int(values['enabled']), int(values['lost'])

def prior_report(boot):
    """The last report of this boot. /run is emptied at boot, but check anyway."""
    try:
        prior=json.loads(STATUS.read_text()) if trusted(STATUS) and STATUS.stat().st_size<=65536 else {}
        return prior if isinstance(prior,dict) and boot and prior.get('boot_id')==boot else {}
    except (OSError,ValueError):return {}

def uptime():
    return float((PROC/'uptime').read_text().split()[0])

def suppresses_every_task(listed):
    """Some distributions ship this rule. While it is loaded no new process is audited."""
    return any(line.split() in (['-a','never,task'],['-a','task,never']) for line in listed.splitlines())

def inferred_start(up):
    """When auditing was switched on, if that was well after boot and still on record.

    Used once, by a helper that did not see it happen. Anything ambiguous counts
    as recorded since boot: a wrong claim here would send the owner to restart
    services for nothing.
    """
    if 'audit=1' in (PROC/'cmdline').read_text().split():return 'boot'
    shown=subprocess.run(['systemctl','show','auditd.service','systemd-journald-audit.socket','-p','Id,ActiveState,ActiveEnterTimestampMonotonic'],capture_output=True,text=True,timeout=10)
    if shown.returncode:return 'boot'
    marks=[]
    for block in shown.stdout.split('\n\n'):
        unit=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
        if unit.get('ActiveState')=='active':marks.append((unit['Id'],int(unit['ActiveEnterTimestampMonotonic'])/1e6))
    if AUDIT_LOG.exists():
        # Only a log that was never rotated still begins with the first record.
        if AUDIT_LOG.with_name(AUDIT_LOG.name+'.1').exists():return 'boot'
        with AUDIT_LOG.open(errors='replace') as f:first=re.search(r'msg=audit\((\d+)',f.readline(4096))
        if not first:return 'boot'
        marks.append(('log',int(first[1])-(time.time()-up)))
    elif any(name=='auditd.service' for name,_ in marks):return 'boot'
    start=min((at for _,at in marks),default=0)
    return start if start>120 else 'boot'

def recording_start(prior, recording, up):
    """'off', 'boot', or the seconds after boot at which recording began.

    Linux gives a process its audit context when it is forked, and only once
    auditing has been switched on. A process older than that is never recorded,
    however complete the rules are, until it is started again.
    """
    known=prior.get('recording_from')
    if isinstance(known,(int,float)) or known=='boot':return known
    if not recording:return 'off'
    if known=='off' or prior.get('state')=='disabled':return up
    return inferred_start(up)

def listens(proc, seen):
    """Whether the process itself holds a listening TCP socket."""
    space=os.readlink(proc/'ns/net')
    if space not in seen:
        seen[space]=set()
        for name in ('tcp','tcp6'):
            try:
                with (proc/'net'/name).open() as f:
                    rows=(line.split() for line in f)
                    seen[space].update('socket:[%s]'%row[9] for row in rows if len(row)>9 and row[3]=='0A')
            except OSError:continue
    if not seen[space]:return False
    with os.scandir(proc/'fd') as fds:
        for count,fd in enumerate(fds):
            if count>=4096:break
            try:
                if os.readlink(fd.path) in seen[space]:return True
            except OSError:continue
    return False

def unrecorded_programs(processes, since):
    """Services older than the first recording, by program. Read-only."""
    ticks=os.sysconf('SC_CLK_TCK');old=[];parents=set();seen={};rows={}
    for proc in processes:
        try:
            name=Path((proc/'exe').readlink().as_posix().removesuffix(' (deleted)')).name
            text=(proc/'stat').read_text();fields=text[text.rindex(')')+2:].split()
        except (OSError,ValueError):continue
        parents.add((fields[1],name))
        if int(fields[19])/ticks<since:old.append((proc,name))
    for proc,name in old:
        try:
            if name in HANDS_OVER or own_process(proc):continue
            if not SERVICE_EXE.fullmatch(name) and not listens(proc,seen):continue
            # A pool's master only starts workers; the workers are judged themselves.
            if b': master process' in (proc/'cmdline').read_bytes()[:256]:continue
            if name in ('apache2','httpd') and (proc.name,name) in parents:continue
        except OSError:continue
        row=rows.setdefault(name,{'program':name[:64],'processes':0,'pids':[],'site':bool(SITE_EXE.fullmatch(name))})
        row['processes']+=1
        if len(row['pids'])<8:row['pids'].append(int(proc.name))
    return sorted(rows.values(),key=lambda r:(not r['site'],r['program']))[:32]

def publish_report(report):
    report['updated'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    atomic(STATUS, json.dumps(report)+'\n', 0o644)

def main():
    if os.geteuid() != 0:
        raise SystemExit('Run audit-refresh as root.')
    with os.fdopen(os.open('/run/donghuang-audit.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), 'rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        refresh()

def refresh():
    report = {'state':'error', 'detail':'', 'lost':None, 'rules':0, 'uids':[], 'web_roots':[], 'boot_id':(PROC/'sys/kernel/random/boot_id').read_text().strip()}
    try:
        if RULES.exists() and (not trusted(RULES) or not RULES.read_text().startswith(MARKER+'\n')):
            raise RuntimeError('Refusing unowned audit rules file')
        if sys.argv[1:] == ['--remove']:
            if RULES.exists():
                for line in RULES.read_text().splitlines()[1:]:
                    if not line.startswith(('-a ', '-w ')) or ' -k donghuang_' not in line:
                        raise RuntimeError('Unexpected owned audit rule')
                    args = shlex.split(line)
                    args[0] = '-W' if args[0] == '-w' else '-d'
                    result = run(args)
                    if result.returncode and 'No such file' not in result.stderr:
                        raise RuntimeError('Cannot remove owned sensor audit rule: '+result.stderr[:240])
                RULES.unlink()
            STATUS.unlink(missing_ok=True)
            return
        if sys.argv[1:]:
            raise RuntimeError('Usage: audit-refresh.py [--remove]')
        prior=prior_report(report['boot_id'])
        if 'recording_from' in prior:report['recording_from']=prior['recording_from']
        audit_mode, _ = kernel_status()
        if audit_mode == 0:
            report['recording_from']=recording_start(prior,False,0)
            report.update(state='disabled', detail='内核审计未启用。部分短时进程和文件变更可能缺少审计证据；如需此覆盖，请由管理员核对系统审计策略。')
            publish_report(report)
            return
        uids, executables = set(), set()
        try:
            uids.add(pwd.getpwnam('www-data').pw_uid)
        except KeyError:
            pass
        processes = [p for p in PROC.iterdir() if p.name.isdigit()]
        if len(processes) > 8192:
            raise RuntimeError('Process discovery budget exceeded')
        for proc in processes:
            try:
                if own_process(proc):continue
                exe = (proc/'exe').readlink().as_posix()
                if not SERVICE_EXE.fullmatch(Path(exe).name):
                    continue
                if not re.fullmatch(r'/[A-Za-z0-9_./+\-]+', exe) or not trusted(Path(exe)):
                    continue
                uidline = next(line for line in (proc/'status').read_text().splitlines() if line.startswith('Uid:'))
                uid=int(uidline.split()[2])
                uids.add(uid)
                if uid==0:executables.add(exe)
            except (OSError, StopIteration):
                continue
        if len(uids) > 32 or len(executables) > 64:
            raise RuntimeError('Service audit scope budget exceeded')
        rules = set()
        for uid in sorted(uids - {0}):
            rules.add(f'-a always,exit -F arch=b64 -S execve,execveat -F euid={uid} -k donghuang_service_exec')
            rules.add(f'-a always,exit -F arch=b64 -S connect -F euid={uid} -k donghuang_service_connect')
        # Root services: shell exec only, and connect constrained by executable.
        if 0 in uids:
            for shell in {Path(p).resolve().as_posix() for p in ['/bin/sh','/bin/bash','/bin/dash'] if Path(p).is_file()}:
                rules.add(f'-a always,exit -F arch=b64 -S execve,execveat -F euid=0 -F exe={shell} -k donghuang_service_exec')
            for exe in executables:
                rules.add(f'-a always,exit -F arch=b64 -S connect -F euid=0 -F exe={exe} -k donghuang_service_connect')
        kernel_release=os.uname().release
        family=family_supported_arch() and any(' -k donghuang_service_connect' in line for line in rules)
        report['kernel_release']=kernel_release
        if prior.get('kernel_release')==kernel_release and prior.get('connect_filter_rejected'):
            family=False;report['connect_filter_rejected']=True
        report['connect_filter']='ipv4_ipv6' if family else 'broad_fallback'
        report['connect_filter_detail']='按当前内核装载并回读 IPv4 / IPv6 规则' if family else '使用宽规则，可能包含 Unix socket；请核对系统日志写入'
        if family:
            rules={line.replace(' -k donghuang_service_connect',f' -F saddr_fam={fam} -k donghuang_service_connect')
                   for line in rules for fam in ((2,10) if ' -k donghuang_service_connect' in line else (None,))}
        config_path = CONFIG
        if config_path.stat().st_size > 1<<20:
            raise RuntimeError('Config too large')
        config = json.loads(config_path.read_text())
        roots = config.get('sensors', {}).get('web_roots', ['/var/www'])
        if not isinstance(roots, list) or len(roots) > 16:
            raise RuntimeError('Invalid Web roots')
        if any(not allowed_root(p,False) for p in roots):raise RuntimeError('Unsafe Web root')
        old = set(RULES.read_text().splitlines()[1:]) if RULES.exists() else set()
        hints,discovery=discovered_roots(report['boot_id']);report['discovery_state']=discovery
        wanted,rows=root_states(roots,hints if discovery=='fresh' else None,old)
        report['web_coverage']=rows
        identities={p:directory_identity(p) for p in wanted}
        identity_file=RULES.with_name(RULES.name+'.identity.json')
        prior_identities={}
        if identity_file.exists():
            if not trusted(identity_file) or identity_file.is_symlink() or identity_file.stat().st_size>65536:raise RuntimeError('Unsafe audit identity state')
            prior_identities=json.loads(identity_file.read_text())
        for root in wanted:rules.add(f'-w {root} -p wa -k donghuang_web_write')
        for user in pwd.getpwall()[:4096]:
            directory = Path(user.pw_dir) / '.ssh'
            if directory.is_dir() and not directory.is_symlink() and re.fullmatch(r'/(home/[A-Za-z0-9_.\-]+|root)/\.ssh', str(directory)):
                rules.add(f'-w {directory} -p wa -k donghuang_remote_access')
        if any(not line.startswith(('-a ', '-w ')) or ' -k donghuang_' not in line for line in old):
            raise RuntimeError('Unexpected prior audit rule')
        active = run(['-l'])
        if active.returncode:
            raise RuntimeError('Cannot read kernel audit rules')
        if suppresses_every_task(active.stdout):
            report['recording_from']='off'
            raise RuntimeError('系统审计策略含有 -a never,task，内核不会记录任何新进程的操作。请管理员核对 /etc/audit/rules.d 后移除该规则')
        active_rules={rule_signature(line) for line in active.stdout.splitlines()}
        family_rules={line for line in rules if ' -F saddr_fam=' in line}
        broad={re.sub(r' -F saddr_fam=(?:2|10)(?= )','',line) for line in family_rules}
        if audit_mode == 2:
            # A locked kernel must never be probed or modified.
            if family and any(rule_signature(line) not in active_rules for line in family_rules):
                rules=(rules-family_rules)|broad
                report.update(connect_filter='broad_fallback',connect_filter_detail='审计已锁定，仅核对现有宽规则')
            if any(rule_signature(line) not in active_rules for line in rules) or old-rules or any(prior_identities.get(p)!=v for p,v in identities.items()):
                raise RuntimeError('内核审计已锁定，当前覆盖不完整，未尝试修改规则')
        # Trial only the actual requested rules, never an unrelated uid or
        # network connection. Keep existing coverage until both families are
        # read back with every qualifier intact. Persist intent across crashes.
        if family and audit_mode == 1:
            missing={line for line in family_rules if rule_signature(line) not in active_rules}
            if missing:
                add_broad={line for line in broad if rule_signature(line) not in active_rules and
                           not all(rule_signature(line.replace(' -k ',f' -F saddr_fam={af} -k ')) in active_rules for af in (2,10))}
                if add_broad:
                    atomic(RULES,MARKER+'\n'+'\n'.join(sorted(old|add_broad))+'\n')
                    for line in sorted(add_broad):
                        added=run(shlex.split(line))
                        if added.returncode and 'exists' not in added.stderr.lower():
                            raise RuntimeError('不能建立连接审计基线')
                    observed=run(['-l'])
                    active_rules={rule_signature(line) for line in observed.stdout.splitlines()}
                    if observed.returncode or any(rule_signature(line) not in active_rules for line in add_broad):
                        raise RuntimeError('无法回读连接审计基线')
                    old |= add_broad
        # Persist ownership intent before mutations, including partial failure.
        if (rules - old) or not RULES.exists():
            atomic(RULES, MARKER+'\n'+'\n'.join(sorted(old | rules))+'\n')
        # A boot may have restored rules from disk; exact duplicates are benign.
        family_rejected=False
        for line in sorted(rules):
            args = shlex.split(line)
            if family_rejected and line in family_rules:
                continue
            if rule_signature(line) in active_rules:
                # A replaced directory can keep the same pathname. Rebind only
                # our own existing watch when its complete directory chain changed.
                if args[0]!='-w' or args[1] not in identities or prior_identities.get(args[1])==identities[args[1]]:continue
                if line not in old:raise RuntimeError('Refusing to replace a watch without recorded ownership')
                if audit_mode == 2:raise RuntimeError('内核审计已锁定，不能更新目录监视')
                removed=run(['-W',*args[1:]])
                if removed.returncode and 'No such file' not in removed.stderr:raise RuntimeError('Cannot rebind changed Web directory')
            if args[0]=='-w' and args[1] in identities and directory_identity(args[1])!=identities[args[1]]:raise RuntimeError('Web directory changed before audit registration')
            result = run(args)
            if result.returncode and 'Rule exists' not in result.stderr and 'File exists' not in result.stderr:
                if ' -F saddr_fam=' in line:
                    family_rejected=True
                    continue
                raise RuntimeError('Kernel rejected scoped audit rule: ' + result.stderr[:240])
        if family and audit_mode == 1 and family_rules:
            check=run(['-l'])
            if check.returncode:raise RuntimeError('Cannot verify address-family audit rules')
            loaded={rule_signature(line) for line in check.stdout.splitlines()}
            family_rejected=family_rejected or any(rule_signature(line) not in loaded for line in rules if ' -F saddr_fam=' in line)
            if family_rejected:
                report['connect_filter_rejected']=True
                attempted=set(rules)
                rules={re.sub(r' -F saddr_fam=(?:2|10)(?= )','',line) for line in rules}
                atomic(RULES,MARKER+'\n'+'\n'.join(sorted(old|attempted|rules))+'\n')
                # Broad coverage must be installed before removing either half.
                for line in sorted(rules):
                    if rule_signature(line) in loaded:continue
                    result=run(shlex.split(line))
                    if result.returncode and 'Rule exists' not in result.stderr and 'File exists' not in result.stderr:
                        raise RuntimeError('Cannot restore broad audit coverage: '+result.stderr[:240])
                old |= attempted
                report.update(connect_filter='broad_fallback',connect_filter_rejected=True,
                              connect_filter_detail='内核装载或回读未通过，已恢复完整连接审计；本启动周期不重复探测')
        current_signatures=active_rules | {rule_signature(line) for line in rules}
        if family_rejected or any(' -F saddr_fam=' in line for line in old-rules):
            current=run(['-l'])
            if current.returncode:raise RuntimeError('Cannot read rules before retiring owned scope')
            current_signatures={rule_signature(line) for line in current.stdout.splitlines()}
            if any(rule_signature(line) not in current_signatures for line in rules if ' -k donghuang_service_connect' in line):
                raise RuntimeError('宽规则回读不完整，保留原有连接审计')
        for line in sorted(old - rules):
            if rule_signature(line) not in current_signatures:continue
            args = shlex.split(line)
            args[0] = '-W' if args[0] == '-w' else '-d'
            result = run(args)
            if result.returncode and 'No such file' not in result.stderr:
                raise RuntimeError('Cannot remove retired owned audit rule: ' + result.stderr[:240])
        if old - rules:
            atomic(RULES, MARKER+'\n'+'\n'.join(sorted(rules))+'\n')
        observed=run(['-l'])
        if observed.returncode:raise RuntimeError('无法读回本轮内核审计规则')
        installed_rules={rule_signature(line) for line in observed.stdout.splitlines()}
        if any(rule_signature(line) not in installed_rules for line in rules if line.startswith('-a ')):
            raise RuntimeError('有限定条件的进程或连接审计规则未完整读回，不能视为已覆盖')
        installed=wanted & readback_roots(observed.stdout)
        for p in list(installed):
            try:stable=directory_identity(p)==identities[p]
            except OSError:stable=False
            if not stable:
                if audit_mode == 2:raise RuntimeError('内核审计已锁定，监视目录身份已变化')
                removed=run(['-W',p,'-p','wa','-k','donghuang_web_write'])
                if removed.returncode:raise RuntimeError('Changed Web directory watch could not be withdrawn')
                installed.remove(p)
                for row in rows:
                    if row['path']==p:row['state']='identity_changed'
        verified_identities={p:identities[p] for p in installed}
        if verified_identities!=prior_identities or not identity_file.exists():
            atomic(identity_file,json.dumps(verified_identities)+'\n',0o600)
        report['web_mount_boundaries']=mount_boundaries(installed) if installed else []
        report['web_roots']=sorted(installed);report['web_readback']=True
        for row in rows:
            if row['state']=='pending':row['state']='kernel_verified' if row['path'] in installed else 'not_loaded'
        if wanted-installed:raise RuntimeError('有网站目录规则未在内核读回，不能视为已覆盖')
        enabled, lost = kernel_status()
        if not enabled:
            raise RuntimeError('规则核对期间内核审计状态发生变化，等待下轮确认')
        try:
            up=uptime();begin=recording_start(prior,True,up);report['recording_from']=begin
            if begin!='boot':
                report['recording_since']=datetime.datetime.fromtimestamp(time.time()-up+begin,datetime.timezone.utc).isoformat()
                report['unrecorded']=unrecorded_programs(processes,begin)
        except (OSError,ValueError,KeyError,IndexError,subprocess.SubprocessError):
            # Unknown is reported as unknown; the rules above are still proven.
            report['unrecorded_state']='unavailable'
        report.update(state='active', detail='已核对内核审计状态和限定范围的规则；'+report['connect_filter_detail'], lost=lost, rules=len(rules), uids=sorted(uids))
    except Exception as error:
        report.pop('connect_filter',None)
        report.pop('connect_filter_detail',None)
        report['detail'] = str(error)[:500]
    publish_report(report)
    if report['state'] != 'active':
        raise SystemExit(report['detail'])

if __name__ == '__main__':
    main()
