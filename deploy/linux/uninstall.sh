#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if [ "$(id -u)" -ne 0 ]; then echo 'Run this uninstaller as root.' >&2; exit 1; fi
purge=false
if [ "${1:-}" = "--purge" ]; then purge=true; elif [ "${1:-}" != "" ]; then echo 'Usage: uninstall.sh [--purge]' >&2; exit 2; fi
for dependency in systemctl nft python3 flock; do command -v "$dependency" >/dev/null 2>&1 || { echo "Missing dependency: $dependency" >&2; exit 1; }; done
python_bin=''
for candidate in python3.14 python3.13 python3.12 python3.11 python3.10 python3; do
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -I -B -S -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    python_bin="$(command -v "$candidate")"
    break
  fi
done
if [ -z "$python_bin" ]; then echo 'Python 3.10+ is required for safe helper removal.' >&2; exit 1; fi
umask 077
package_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
had_repair_state="$("$python_bin" -I - <<'PY'
from pathlib import Path
path=Path('/var/lib/donghuang-repair-control')
if path.is_symlink() or (path.exists() and not path.is_dir()):
    print('yes')
elif path.exists():
    # A failed legacy admission can have created only this bookkeeping lock.
    # That must not permanently prevent a later truly empty legacy removal.
    print('yes' if any(item.name != 'execution.lock' for item in path.iterdir()) else 'no')
else:
    print('no')
PY
)"
# These directories and lock files are control-plane bookkeeping only. Never
# stop a service or delete a file before obtaining all three lifecycle locks.
"$python_bin" -I - <<'PY'
import os, stat
from pathlib import Path
for name in ('/run', '/var/lib'):
    info=os.lstat(name)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise SystemExit('Untrusted lifecycle lock parent: '+name)
for name in ('/var/lib/donghuang-update-control', '/var/lib/donghuang-repair-control'):
    path=Path(name)
    try: info=path.lstat()
    except FileNotFoundError:
        path.mkdir(mode=0o700)
        info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise SystemExit('Untrusted lifecycle state directory: '+name)
for name in ('/var/lib/donghuang-update-control/worker.lock', '/run/donghuang-update.lock', '/var/lib/donghuang-repair-control/execution.lock'):
    try: info=os.lstat(name)
    except FileNotFoundError: continue
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise SystemExit('Untrusted lifecycle lock: '+name)
PY
# Same flock(2) order as update-control -> updater -> repair. Append, never
# truncate, and retain descriptors in this shell throughout removal.
exec 7>>/var/lib/donghuang-update-control/worker.lock
flock -n 7 || { echo 'Update controller is busy; no services were stopped.' >&2; exit 75; }
exec 8>>/run/donghuang-update.lock
flock -n 8 || { echo 'An update is active; no services were stopped.' >&2; exit 75; }
exec 9>>/var/lib/donghuang-repair-control/execution.lock
flock -n 9 || { echo 'A repair is executing; no services were stopped.' >&2; exit 75; }
checker="$("$python_bin" -I - "$package_dir" <<'PY'
import hashlib, os, stat, sys
from pathlib import Path
def trusted(path, installed=False):
    try:
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022: return False
        for parent in path.parents:
            value=parent.lstat()
            if not stat.S_ISDIR(value.st_mode) or value.st_uid != 0: return False
            if value.st_mode & 0o022 and (installed or not value.st_mode & stat.S_ISVTX): return False
        return info.st_size <= 1 << 20
    except OSError: return False
def matches(manifest, key, data):
    entries=[parts[0] for line in manifest.read_text().splitlines() if len(parts:=line.split())==2 and parts[1].removeprefix('*')==key]
    return entries==[hashlib.sha256(data).hexdigest()]
installed=Path('/usr/local/share/donghuang-host/update.py')
manifest=installed.with_name('installed-files.sha256')
if manifest.exists() or manifest.is_symlink():
    if not trusted(manifest, True) or not trusted(installed, True) or not matches(manifest,str(installed.relative_to('/')),installed.read_bytes()):
        print('已安装的更新检查器或摘要清单未通过校验，未停止服务；请先使用已验证发行包修复安装。',file=sys.stderr)
        raise SystemExit(75)
    if b'--uninstall-idle-check' in installed.read_bytes():
        print(installed);raise SystemExit(0)
# Old installations may predate the installed manifest or its idle check.
directory=Path(sys.argv[1]);candidate=directory/'update.py';manifest=directory/'SHA256SUMS';script=directory/'uninstall.sh'
if all(trusted(p) for p in (candidate,manifest,script)):
    data=candidate.read_bytes()
    if b'--uninstall-idle-check' in data and matches(manifest,'update.py',data) and matches(manifest,'uninstall.sh',script.read_bytes()):
        print(candidate);raise SystemExit(0)
legacy=Path('/usr/local/bin/donghuang-update')
if trusted(legacy, True):
    data=legacy.read_bytes()
    if b'python' in data.split(b'\n',1)[0] and b'--uninstall-idle-check' in data: print(legacy)
PY
)"
if [ -n "$checker" ]; then
  if ! "$python_bin" -I "$checker" --uninstall-idle-check; then
    echo 'Removal refused before stopping services. Keep the repair helper running to reconcile jobs, then retry. Root receipts remain in /var/lib/donghuang-repair-control/jobs.' >&2
    exit 75
  fi
elif [ "$had_repair_state" = yes ]; then
  echo 'No trusted compatible idle checker is available. Use the complete verified release package; no services were stopped.' >&2
  exit 75
else
  # A pre-repair legacy installation has no job state. Confirm the reserved
  # worker namespace and both controllers are idle before allowing removal.
  "$python_bin" -I - <<'PY'
import subprocess
result=subprocess.run(['/usr/bin/systemctl','list-units','--all','--no-legend','--plain','--no-pager','donghuang-package-*.service'],capture_output=True,text=True,timeout=10)
if result.returncode or result.stdout.strip(): raise SystemExit('Package unit state cannot be confirmed empty; refusing removal')
for unit in ('donghuang-update-control.service','donghuang-repair-control.service'):
    result=subprocess.run(['/usr/bin/systemctl','show',unit,'--no-pager','--property=LoadState,ActiveState'],capture_output=True,text=True,timeout=10)
    fields=dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
    if result.returncode or not fields.get('LoadState') or fields.get('ActiveState') not in ('inactive','failed'):
        raise SystemExit('Legacy controller is active or cannot be confirmed idle; refusing removal')
PY
fi
# Never disable or remove an operator's different unit after a deferred handoff.
watch=/etc/systemd/system/donghuang-update-control.path
if [[ -e $watch || -L $watch ]] && { [[ -L $watch || ! -f $watch ]] || ! cmp -s "$watch" /usr/local/share/donghuang-host/donghuang-update-control.path; }; then
  echo '更新监视器同名文件已由其他程序管理，未停止服务或更改文件。请先核对该文件。' >&2; exit 75
fi
# Removal begins here; admission failures above do not disable or stop units.
if [ -f /etc/systemd/system/donghuang-update-control.path ]; then systemctl disable --now donghuang-update-control.path; fi
if [ -f /etc/systemd/system/donghuang-update-control.timer ]; then systemctl disable --now donghuang-update-control.timer; fi
if [ -f /etc/systemd/system/donghuang-update-control.service ]; then systemctl stop donghuang-update-control.service; fi
if [ -f /etc/systemd/system/donghuang-host.service ]; then
  systemctl disable --now donghuang-host.service
fi
if systemctl is-active --quiet donghuang-host.service; then echo 'Service still running; refusing removal.' >&2; exit 1; fi
if [ -f /etc/systemd/system/donghuang-host.service.d/10-donghuang-resources.conf ] && head -n 1 /etc/systemd/system/donghuang-host.service.d/10-donghuang-resources.conf | grep -q '^# Managed by Donghuang host installer;'; then
  rm -f /etc/systemd/system/donghuang-host.service.d/10-donghuang-resources.conf
  rmdir /etc/systemd/system/donghuang-host.service.d 2>/dev/null || true
fi
if [ -f /etc/systemd/system/donghuang-repair-control.service ]; then systemctl disable --now donghuang-repair-control.service; fi
if [ -f /etc/systemd/system/donghuang-service-control.path ]; then systemctl disable --now donghuang-service-control.path; fi
if [ -f /etc/systemd/system/donghuang-service-control.service ]; then systemctl disable donghuang-service-control.service; fi
if [ -f /usr/local/share/donghuang-host/service-control.py ]; then "$python_bin" /usr/local/share/donghuang-host/service-control.py --remove; fi
if [ -f /etc/systemd/system/donghuang-audit-refresh.timer ]; then systemctl disable --now donghuang-audit-refresh.timer; fi
if [ -f /etc/systemd/system/donghuang-audit-refresh.service ]; then systemctl stop donghuang-audit-refresh.service; fi
if [ -f /usr/local/share/donghuang-host/audit-refresh.py ]; then "$python_bin" /usr/local/share/donghuang-host/audit-refresh.py --remove; fi
if [ -f /usr/local/share/donghuang-host/syslog-copies.py ]; then "$python_bin" -I /usr/local/share/donghuang-host/syslog-copies.py --remove; fi
# Distinguish a missing table from permission / netlink failures.
tables_json="$(nft -j list tables)"
has_table="$(TABLES_JSON="$tables_json" "$python_bin" -I - <<'PY'
import json, os
tables=json.loads(os.environ['TABLES_JSON']).get('nftables',[])
print('yes' if any(item.get('table',{}).get('family')=='inet' and item.get('table',{}).get('name')=='donghuang_host' for item in tables) else 'no')
PY
)"
if [ "$has_table" = yes ]; then
  table_json="$(nft -j list table inet donghuang_host)"
  if ! TABLE_JSON="$table_json" "$python_bin" -I - <<'PY'
import json, os, sys, subprocess
data=json.loads(os.environ['TABLE_JSON'])
tables=[item['table'] for item in data.get('nftables',[]) if item.get('table',{}).get('family')=='inet' and item.get('table',{}).get('name')=='donghuang_host']
owned=any(item.get('comment')=='Donghuang host agent v1' for item in tables)
if not owned and len(tables)==1 and not tables[0].get('comment'):
    result=subprocess.run(['nft','list','table','inet','donghuang_host'],capture_output=True,text=True,check=True,timeout=10)
    lines=[line.strip() for line in result.stdout.strip().splitlines() if line.strip()]
    owned=len(lines)>=3 and lines[0]=='table inet donghuang_host {' and lines[1].removesuffix(';')=='comment "Donghuang host agent v1"' and lines[-1]=='}'
sys.exit(0 if owned else 1)
PY
  then
    echo 'Refusing to delete an unowned inet donghuang_host table.' >&2
    exit 1
  fi
  nft delete table inet donghuang_host
fi
if [ -f /etc/audit/rules.d/99-donghuang-host.rules ]; then
  if [ -L /etc/audit/rules.d/99-donghuang-host.rules ] || ! head -n 1 /etc/audit/rules.d/99-donghuang-host.rules | grep -q '^# Donghuang host agent v1:'; then
    echo 'Refusing to remove an audit file without verified ownership.' >&2; exit 1
  fi
  # Remove exact rules, never reload or clear the operator's entire audit policy.
  command -v auditctl >/dev/null 2>&1 || { echo 'auditctl required to confirm owned rule removal.' >&2; exit 1; }
  "$python_bin" -I - <<'PY'
from pathlib import Path
import shlex, subprocess
path=Path('/etc/audit/rules.d/99-donghuang-host.rules')
def normalized(args):
    result=[];i=0
    while i<len(args):
        if args[i]=='-F' and i+1<len(args) and args[i+1].startswith('key='):
            result.extend(['-k',args[i+1][4:]]);i+=2;continue
        if args[i]=='-p' and i+1<len(args):
            result.extend(['-p',''.join(sorted(args[i+1]))]);i+=2;continue
        result.append(args[i].replace('auid!=-1','auid!=4294967295'));i+=1
    return tuple(result)
listed=subprocess.run(['/usr/sbin/auditctl','-l'],capture_output=True,text=True,check=True)
active={normalized(shlex.split(line)) for line in listed.stdout.splitlines() if line.startswith('-')}
for line in path.read_text().splitlines():
    args=shlex.split(line,comments=True)
    if not args: continue
    if args[0] not in ('-w','-a') or '-k' not in args or not args[args.index('-k')+1].startswith('donghuang_'):
        raise SystemExit('Audit file has unexpected content; retain for operator review.')
    if normalized(args) not in active: continue
    args[0]='-W' if args[0]=='-w' else '-d'
    result=subprocess.run(['/usr/sbin/auditctl',*args],capture_output=True,text=True)
    if result.returncode:
        raise SystemExit('Could not confirm exact audit rule removal; retain configuration and inspect auditctl output: '+result.stderr)
remaining=subprocess.run(['/usr/sbin/auditctl','-l'],capture_output=True,text=True,check=True)
if any('donghuang_' in line for line in remaining.stdout.splitlines()):
    raise SystemExit('Owned-key audit rules remain with changed syntax; retain file for operator review.')
PY
  rm -f /etc/audit/rules.d/99-donghuang-host.rules
  if command -v augenrules >/dev/null 2>&1; then augenrules; fi
fi
rm -f /etc/systemd/system/donghuang-host.service /usr/local/bin/donghuang-host /usr/local/bin/donghuang-host.previous
rm -f /etc/systemd/system/donghuang-audit-refresh.service /etc/systemd/system/donghuang-audit-refresh.timer
rm -f /etc/systemd/system/donghuang-service-control.service /etc/systemd/system/donghuang-service-control.path /usr/local/share/donghuang-host/service-control.py
rm -f /etc/systemd/system/donghuang-repair-control.service
rm -f /etc/systemd/system/donghuang-update-control.service /etc/systemd/system/donghuang-update-control.timer /etc/systemd/system/donghuang-update-control.path
rm -f /usr/local/bin/donghuang-update /usr/local/bin/donghuang-deploy-gateway
if [ -f /usr/local/bin/donghuang ] && [ ! -L /usr/local/bin/donghuang ] && grep -Fxq '# Donghuang local administrator menu' /usr/local/bin/donghuang; then rm -f /usr/local/bin/donghuang; fi
if [ -f /usr/bin/donghuang ] && [ ! -L /usr/bin/donghuang ] && [ "$(stat -c '%u:%a:%h' /usr/bin/donghuang)" = 0:755:1 ] && cmp -s /usr/bin/donghuang <(printf '#!/bin/sh\n# Donghuang system command\nexec /usr/local/bin/donghuang "$@"\n'); then rm -f /usr/bin/donghuang; fi
if [ "$purge" = true ] && [ -f /etc/systemd/system/donghuang-host.service.d/20-donghuang-console.conf ] && [ ! -L /etc/systemd/system/donghuang-host.service.d/20-donghuang-console.conf ] && head -n 1 /etc/systemd/system/donghuang-host.service.d/20-donghuang-console.conf | grep -Fxq '# Managed by donghuang console'; then
  rm -f /etc/systemd/system/donghuang-host.service.d/20-donghuang-console.conf
  rmdir /etc/systemd/system/donghuang-host.service.d 2>/dev/null || true
fi
# Close again what the installation opened, and nothing that was open before.
if [ -f /usr/local/share/donghuang-host/opened-port ] && [ -f /usr/local/share/donghuang-host/console-admin.py ]; then
  "$python_bin" -I -c 'import runpy; runpy.run_path("/usr/local/share/donghuang-host/console-admin.py")["close_firewall"]()' || echo 'The console port is still open in the local firewall; close it there.' >&2
fi
if [ -f /usr/local/share/donghuang-host/opened-audit ]; then
  systemctl --quiet disable --now systemd-journald-audit.socket 2>/dev/null || true
  rm -f /etc/systemd/system/sockets.target.wants/systemd-journald-audit.socket
  systemctl restart systemd-journald.service
fi
rm -rf /usr/local/share/donghuang-host
systemctl daemon-reload
if [ -d /var/lib/donghuang-quarantine ] && [ -n "$(ls -A /var/lib/donghuang-quarantine 2>/dev/null)" ]; then
  echo 'Quarantined files remain in /var/lib/donghuang-quarantine; each meta.json names the original path. Remove that directory once they are not needed.'
fi
if [ "$purge" = true ]; then
  rm -f /etc/donghuang/host.json /etc/donghuang/host.json.bak /etc/donghuang/console.json
  rmdir /etc/donghuang 2>/dev/null || true
  rm -rf /var/lib/donghuang-host
  userdel donghuang-host 2>/dev/null || true
  groupdel donghuang-host 2>/dev/null || true
  echo 'Service, owned nftables table, configuration and local evidence removed.'
else
  echo 'Service and owned nftables table removed. Configuration and evidence remain in /etc/donghuang and /var/lib/donghuang-host.'
  echo 'Use uninstall.sh --purge only after preserving any required evidence.'
fi
echo 'Root repair receipts and any unknown outcomes are retained in /var/lib/donghuang-repair-control/jobs.'
