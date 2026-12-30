#!/usr/bin/env bash
set -euo pipefail
# A first installation opens the audit input by itself: without it nobody sees a
# website start a shell. An upgrade leaves the choice made on this host alone.
enable_journal_audit=false; no_audit=false; remote=True
if [ "${1:-}" = "--enable-journal-audit" ]; then
  echo '审计可能记录命令参数；宽规则还会记录 Unix 套接字连接，可能显著增加日志写入。请核对日志容量。 / Audit may log command arguments. Broad fallback includes Unix socket connections and can significantly increase journal writes. Check retention and disk space.' >&2
  enable_journal_audit=true
  shift
fi
port=''; bad=false
while (($#)); do case "$1" in
  --port) if [ "$#" -ge 2 ]; then port=$2; shift 2; else bad=true; break; fi;;
  --no-audit) no_audit=true; shift;;
  --local-only) remote=False; shift;;
  *) bad=true; break;;
esac; done
if $bad || { $no_audit && $enable_journal_audit; }; then echo 'Usage: install.sh [--enable-journal-audit] [--port PORT] [--no-audit] [--local-only]' >&2; exit 2; fi
if [ "$(id -u)" -ne 0 ]; then
  echo 'Run this installer as root (sudo bash install.sh).' >&2
  exit 1
fi
package_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
first=true
if [ -e /usr/local/bin/donghuang-host ] || [ -f /usr/local/share/donghuang-host/VERSION ]; then first=false; fi
if [ -L /usr/local/bin/donghuang ] || { [ -e /usr/local/bin/donghuang ] && ! grep -Fxq '# Donghuang local administrator menu' /usr/local/bin/donghuang; }; then echo '已有同名 donghuang 程序，未覆盖。' >&2; exit 1; fi
system_menu=/usr/bin/donghuang
menu_link() { printf '#!/bin/sh\n# Donghuang system command\nexec /usr/local/bin/donghuang "$@"\n'; }
if [ -L "$system_menu" ] || { [ -e "$system_menu" ] && { [ ! -f "$system_menu" ] || ! cmp -s "$system_menu" <(menu_link); }; }; then echo '/usr/bin/donghuang 已由其他程序管理，未覆盖。' >&2; exit 1; fi
if [ "$first" = false ] && [ -n "$port" ]; then echo '已有安装请使用 sudo donghuang port 修改端口。' >&2; exit 1; fi
# Existing operator-owned files must be checked before installing anything.
if [ -L /etc/audit/rules.d/99-donghuang-host.rules ]; then echo 'Refusing audit rule symlink.' >&2; exit 1; fi
if [ -f /etc/audit/rules.d/99-donghuang-host.rules ] && ! head -n 1 /etc/audit/rules.d/99-donghuang-host.rules | grep -q '^# Donghuang host agent v1:'; then
  echo 'Refusing to overwrite an audit rule file without the Donghuang marker.' >&2; exit 1
fi
(cd "$package_dir" && sha256sum --quiet -c SHA256SUMS)
. "$package_dir/bootstrap.sh"
read_platform
reason=$(platform_reason); [[ -z $reason ]] || fail "$reason"
trusted_command_paths
python_bin=$(python_runtime) || fail '系统路径中需要 Python 3.10+；可并行安装 python3.11，无需替换系统 Python。'
for dependency in systemctl journalctl nft useradd getent python3; do
  if ! command -v "$dependency" >/dev/null 2>&1; then echo "Missing dependency: $dependency (install nftables if needed)." >&2; exit 1; fi
done
if [ "$enable_journal_audit" = true ]; then
  if [ ! -d /etc/audit/rules.d ] || ! command -v augenrules >/dev/null 2>&1; then
    echo 'Install auditd before enabling journal audit integration.' >&2; exit 1
  fi
  if [ "$(systemctl show systemd-journald-audit.socket -p LoadState --value)" != loaded ]; then
    echo 'The journal audit socket is absent or masked; inspect the operator policy first.' >&2; exit 1
  fi
fi
audit_socket=systemd-journald-audit.socket
if $first && ! $no_audit && [ -d /etc/audit/rules.d ] && command -v augenrules >/dev/null 2>&1 && [ "$(systemctl show "$audit_socket" -p LoadState --value)" = loaded ]; then
  enable_journal_audit=true
fi
if [ ! -f "$package_dir/donghuang-host" ]; then echo 'Missing packaged binary.' >&2; exit 1; fi
if [ ! -r "$package_dir/ARCH" ] || [ "$(cat "$package_dir/ARCH")" != "$arch" ]; then echo 'Package CPU architecture does not match this server.' >&2; exit 1; fi
for dir in /usr/local/bin /usr/local/share; do [ -d "$dir" ] || install -d -m 0755 -o root -g root "$dir"; done
if [ "$first" = true ]; then
  port=$("$python_bin" -I - "$package_dir/console-admin.py" "$port" <<'PY'
import runpy,sys
c=runpy.run_path(sys.argv[1]); old=c['update'].console_port(); new=int(sys.argv[2]) if sys.argv[2] else old
if c['update'].PORT_FILE.exists() and new!=old:sys.exit('已有端口配置，请使用原端口安装或先人工核对')
if new!=c['update'].DEFAULT_PORT:
    from pathlib import Path
    expected='ExecStart='+c['update'].START+str(c['update'].DEFAULT_PORT)
    starts=[s for s in Path(sys.argv[1]).with_name('donghuang-host.service').read_text().splitlines() if s.startswith('ExecStart=')]
    if starts!=[expected]:sys.exit('无法安全替换自定义启动命令中的端口')
c['check_port'](new);print(new)
PY
)
fi
candidate_config="$package_dir/host.json"
if [ -e /etc/donghuang/host.json ]; then candidate_config=/etc/donghuang/host.json; fi
"$package_dir/donghuang-host" --config "$candidate_config" --print-network-rules >/dev/null
[[ $("$package_dir/donghuang-host" --snapshot-item-limit) = "$(cat "$package_dir/snapshot-item-limit")" ]] || fail '候选程序的漏洞记录条数声明与程序不一致'
snapshot_read_limit=$("$package_dir/donghuang-host" --snapshot-read-limit)
[[ $(cat "$package_dir/snapshot-codec-gzip") = 1 ]] || fail '漏洞快照压缩能力标记缺失或错误'
[[ $snapshot_read_limit =~ ^[1-9][0-9]{1,9}$ && $snapshot_read_limit = "$(cat "$package_dir/snapshot-read-limit")" ]] || fail '无法核对候选程序的漏洞历史读取能力'
watch_unit=/etc/systemd/system/donghuang-update-control.path
watch_share=/usr/local/share/donghuang-host/donghuang-update-control.path
if [[ -L $watch_unit ]] || { [[ -e $watch_unit ]] && ! grep -Fxq '# Donghuang managed console update watcher' "$watch_unit"; }; then fail '更新监视器的同名 unit 已被其他程序占用'; fi
# Old updaters cannot remove a new /etc unit if candidate readiness fails.
# Leave its definition inside the backed-up share until that upgrade commits.
defer_watch=false
if ! $first && [[ ! -e $watch_unit && -f /var/lib/donghuang-updater/last-upgrade.json ]]; then
  defer_watch=$("$python_bin" -I -c 'import json,sys; r=json.load(open("/var/lib/donghuang-updater/last-upgrade.json")); print("true" if r.get("state")=="preparing" and r.get("version")==sys.argv[1] else "false")' "$(cat "$package_dir/VERSION")")
  if $defer_watch && flock -n /run/donghuang-update.lock true; then defer_watch=false; fi
fi
# Direct installs must honor the same repair boundary as the updater. Keep the
# execution lock until installation finishes, so an approved job cannot start
# between the active-job check and replacement of its executor.
if [ -d /var/lib/donghuang-repair-control ]; then
  command -v flock >/dev/null 2>&1 || { echo 'Missing dependency: flock.' >&2; exit 1; }
  exec 9>/var/lib/donghuang-repair-control/execution.lock
  flock -n 9 || { echo 'A repair is executing; finish it before installing.' >&2; exit 1; }
  "$python_bin" -I -c 'import runpy,sys; runpy.run_path(sys.argv[1])["package_workers_idle"]()' "$package_dir/update.py"
  "$python_bin" -I -c 'import json,pathlib,sys; active=any(json.loads(p.read_text()).get("state") in ("running","backed_up") for p in pathlib.Path("/var/lib/donghuang-repair-control/jobs").glob("*/receipt.json")); sys.exit("A repair is active; finish or recover it before installing." if active else 0)'
  if [ -f /etc/systemd/system/donghuang-repair-control.service ]; then
    systemctl stop donghuang-repair-control.service
  fi
fi
if ! getent passwd donghuang-host >/dev/null; then
  useradd --system --user-group --home-dir /var/lib/donghuang-host --shell /usr/sbin/nologin donghuang-host
fi
for account in donghuang-repair donghuang-verify; do
  if ! getent passwd "$account" >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"
  fi
  "$python_bin" -I -c 'import pwd,grp,sys; p=pwd.getpwnam(sys.argv[1]); agent=pwd.getpwnam("donghuang-host"); groups={g.gr_gid for g in grp.getgrall() if p.pw_name in g.gr_mem}|{p.pw_gid}; sys.exit("Unsafe existing repair identity" if p.pw_uid in (0,agent.pw_uid) or agent.pw_gid in groups or p.pw_dir!="/nonexistent" or not p.pw_shell.endswith("/nologin") else 0)' "$account"
done
install -d -m 0770 -o root -g donghuang-host /etc/donghuang
if [ ! -e /etc/donghuang/host.json ]; then
  install -m 0660 -o root -g donghuang-host "$package_dir/host.json" /etc/donghuang/host.json
fi
chown root:donghuang-host /etc/donghuang/host.json
chmod 0660 /etc/donghuang/host.json
if [ -e /etc/donghuang/host.json.bak ]; then chown root:donghuang-host /etc/donghuang/host.json.bak; chmod 0660 /etc/donghuang/host.json.bak; fi
"$python_bin" -I "$package_dir/resource-profile.py" --install-unit "$package_dir/donghuang-host.service" "$enable_journal_audit"
if [ -f /usr/local/bin/donghuang-host ]; then install -m 0755 /usr/local/bin/donghuang-host /usr/local/bin/donghuang-host.previous; fi
install -m 0755 "$package_dir/donghuang-host" /usr/local/bin/donghuang-host.next
mv -f /usr/local/bin/donghuang-host.next /usr/local/bin/donghuang-host
install -d -m 0755 /usr/local/share/donghuang-host
install -m 0644 "$package_dir/console-admin.py" "$package_dir/bootstrap.sh" "$package_dir/SHA256SUMS" "$package_dir/THIRD-PARTY.txt" /usr/local/share/donghuang-host/
for notice in LICENSE COMMERCIAL-LICENSE.md THIRD_PARTY_NOTICES LICENSES.md OFL-Cinzel.txt OFL-JetBrainsMono.txt OFL-MaShanZheng.txt OFL-NotoSerifCJK.txt; do
    install -m 0644 "$package_dir/$notice" /usr/local/share/donghuang-host/
done
menu_tmp="$(mktemp /usr/local/bin/.donghuang-menu.XXXXXXXX)"
printf '#!/bin/sh\n# Donghuang local administrator menu\nexec %s -I /usr/local/share/donghuang-host/console-admin.py "$@"\n' "$python_bin" > "$menu_tmp"
chmod 0755 "$menu_tmp" && mv -fT "$menu_tmp" /usr/local/bin/donghuang
# RPM sudo secure_path commonly omits /usr/local/bin. Provide a tiny owned
# dispatcher on the standard system PATH without changing sudoers or PATH.
if [ ! -e "$system_menu" ]; then
  shim_tmp=$(mktemp /usr/bin/.donghuang-menu.XXXXXXXX)
  menu_link > "$shim_tmp"; chmod 0755 "$shim_tmp"
  if ! ln -T "$shim_tmp" "$system_menu"; then rm -f "$shim_tmp"; echo '系统命令位置在安装过程中被占用，未覆盖。' >&2; exit 1; fi
  rm -f "$shim_tmp"
fi
if [ "$first" = true ]; then
  "$python_bin" -I - "$package_dir/console-admin.py" "$port" "$remote" <<'PY'
import runpy,sys
c=runpy.run_path(sys.argv[1]);u=c['update']; port=int(sys.argv[2]);p=u.PORT_FILE
if port!=u.DEFAULT_PORT and not p.exists():
    p.parent.mkdir(mode=0o755,exist_ok=True);c['atomic'](p,u.port_config(port).encode(),0o644)
c['first_console'](sys.argv[3]=='True')
PY
fi
install -m 0644 "$package_dir/README.md" /usr/local/share/donghuang-host/README.md
install -m 0644 "$package_dir/snapshot-item-limit" /usr/local/share/donghuang-host/snapshot-item-limit
install -m 0644 "$package_dir/snapshot-read-limit" /usr/local/share/donghuang-host/snapshot-read-limit
install -m 0644 "$package_dir/snapshot-codec-gzip" /usr/local/share/donghuang-host/snapshot-codec-gzip
install -m 0644 "$package_dir/state-codec-gzip" /usr/local/share/donghuang-host/state-codec-gzip
install -m 0644 "$package_dir/state-delta-port-sweeps" /usr/local/share/donghuang-host/state-delta-port-sweeps
install -m 0644 "$package_dir/state-delta-sensor-gzip" /usr/local/share/donghuang-host/state-delta-sensor-gzip
install -m 0644 "$package_dir/state-delta-event-batches" /usr/local/share/donghuang-host/state-delta-event-batches
install -m 0644 "$package_dir/audit-refresh.py" /usr/local/share/donghuang-host/audit-refresh.py
# Kept for a server that gets its audit tools later.
install -m 0644 "$package_dir/99-donghuang-host.rules" /usr/local/share/donghuang-host/99-donghuang-host.rules
install -m 0644 "$package_dir/syslog-copies.py" /usr/local/share/donghuang-host/syslog-copies.py
install -m 0644 "$package_dir/donghuang-audit-refresh.service" /etc/systemd/system/donghuang-audit-refresh.service
install -m 0644 "$package_dir/donghuang-audit-refresh.timer" /etc/systemd/system/donghuang-audit-refresh.timer
install -m 0644 "$package_dir/service-control.py" /usr/local/share/donghuang-host/service-control.py
install -m 0644 "$package_dir/repair-control.py" /usr/local/share/donghuang-host/repair-control.py
install -m 0644 "$package_dir/repair_policy.py" "$package_dir/repair_container.py" "$package_dir/repair-authorize.py" "$package_dir/repair_authority.py" "$package_dir/repair_host.py" "$package_dir/repair_packages.py" "$package_dir/repair_service_autonomy.py" "$package_dir/autonomy-check.py" /usr/local/share/donghuang-host/
install -m 0644 "$package_dir/donghuang-repair-control.service" /etc/systemd/system/donghuang-repair-control.service
install -m 0644 "$package_dir/repair-package-rules.json" /usr/local/share/donghuang-host/
install -m 0644 "$package_dir/release-store.py" "$package_dir/update-control.py" /usr/local/share/donghuang-host/
install -m 0755 "$package_dir/resource-profile.py" /usr/local/share/donghuang-host/resource-profile.py
install -m 0644 "$package_dir/donghuang-update-control.service" "$package_dir/donghuang-update-control.timer" /etc/systemd/system/
install -m 0644 "$package_dir/donghuang-update-control.path" "$watch_share"
if $defer_watch; then install -m 0644 "$package_dir/VERSION" /usr/local/share/donghuang-host/pending-update-watch; else install -m 0644 "$watch_share" "$watch_unit"; fi
install -d -o donghuang-host -g donghuang-host -m 0700 /var/lib/donghuang-host/repair-jobs
# Initialize this evidence source at install time, never to hide a runtime loss.
# Pin the directory while setting ownership; the agent owns its parent.
"$python_bin" -I -c 'import os,pwd
account=pwd.getpwnam("donghuang-host")
parent=os.open("/var/lib/donghuang-host",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    try: os.mkdir("repair-archive",0o700,dir_fd=parent)
    except FileExistsError: pass
    archive=os.open("repair-archive",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
    try: os.fchown(archive,account.pw_uid,account.pw_gid); os.fchmod(archive,0o700)
    finally: os.close(archive)
finally: os.close(parent)'
install -d -o donghuang-host -g donghuang-host -m 0700 /var/lib/donghuang-host/service-autonomy-requests
install -m 0644 "$package_dir/donghuang-service-control.service" /etc/systemd/system/donghuang-service-control.service
install -m 0644 "$package_dir/donghuang-service-control.path" /etc/systemd/system/donghuang-service-control.path
for unit in donghuang-audit-refresh.service donghuang-service-control.service donghuang-repair-control.service donghuang-update-control.service; do
  sed -i "s|ExecStart=/usr/bin/python3 |ExecStart=$python_bin |" "/etc/systemd/system/$unit"
done
if [ -f "$package_dir/update.py" ]; then
  install -m 0755 "$package_dir/update.py" /usr/local/share/donghuang-host/update.py
  printf '#!/bin/sh\nexec %s /usr/local/share/donghuang-host/update.py "$@"\n' "$python_bin" >/usr/local/bin/donghuang-update
  chmod 0755 /usr/local/bin/donghuang-update
fi
if [ -f "$package_dir/deploy-gateway.py" ]; then
  install -m 0644 "$package_dir/deploy-gateway.py" /usr/local/share/donghuang-host/deploy-gateway.py
  printf '#!/bin/sh\nexec %s /usr/local/share/donghuang-host/deploy-gateway.py "$@"\n' "$python_bin" >/usr/local/bin/donghuang-deploy-gateway
  chmod 0755 /usr/local/bin/donghuang-deploy-gateway
fi
if [ -f "$package_dir/VERSION" ]; then
  install -m 0644 "$package_dir/VERSION" /usr/local/share/donghuang-host/VERSION
fi
if [ -d /etc/audit/rules.d ] && command -v augenrules >/dev/null 2>&1; then
  install -m 0640 -o root -g root "$package_dir/99-donghuang-host.rules" /etc/audit/rules.d/99-donghuang-host.rules
  if ! augenrules --load >/dev/null; then
    echo 'Warning: audit rules were installed but the running kernel rejected reload; inspect auditctl output.' >&2
  fi
else
  echo '没有系统审计工具，网站被写后门、被执行命令现在看不到。运行 sudo donghuang enable-audit 装上并接好。 / The audit tools are missing, so web shells and commands started by a website go unseen. sudo donghuang enable-audit installs and connects them.' >&2
fi
if [ "$enable_journal_audit" = true ]; then
  if ! systemctl is-active --quiet "$audit_socket"; then
    # A static unit has nothing to enable; it needs a link to open at boot.
    if [ "$(systemctl show "$audit_socket" -p UnitFileState --value)" = static ]; then
      systemctl --quiet add-wants sockets.target "$audit_socket"
    else
      systemctl --quiet enable "$audit_socket"
    fi
    # systemd refuses to start the socket while journald runs without it.
    systemctl restart systemd-journald.service "$audit_socket"
    systemctl is-active --quiet "$audit_socket"
    # Uninstalling closes only what was opened here.
    install -m 0644 /dev/null /usr/local/share/donghuang-host/opened-audit
  fi
elif ! systemctl is-active --quiet systemd-journald-audit.socket; then
  if [ -d /etc/audit/rules.d ]; then echo '系统审计没有接上，网站被写后门、被执行命令现在看不到。运行 sudo donghuang enable-audit 接上。 / System auditing is not connected, so web shells and commands started by a website go unseen. sudo donghuang enable-audit connects it.' >&2; fi
fi
systemctl daemon-reload
"$python_bin" -I /usr/local/share/donghuang-host/resource-profile.py --install
systemctl daemon-reload
if command -v auditctl >/dev/null 2>&1; then
  systemctl enable --now donghuang-audit-refresh.timer
  systemctl start donghuang-audit-refresh.service || echo 'Audit sensor adapter needs attention; inspect /run/donghuang-sensors.json.' >&2
  # The text logs need no second copy of these records. Never fatal: a host that
  # keeps its copies is still protected.
  "$python_bin" -I /usr/local/share/donghuang-host/syslog-copies.py --install || echo 'rsyslog was left as it was; see /etc/rsyslog.d/10-donghuang.conf.' >&2
fi
# The stop helper only acts on requests the agent files; it stops nothing by itself.
systemctl enable --now donghuang-service-control.path
systemctl enable donghuang-service-control.service
systemctl start donghuang-service-control.service || echo 'Service stop helper needs attention; stopping services from the console is unavailable.' >&2
systemctl enable donghuang-host.service
systemctl enable --now donghuang-repair-control.service
systemctl restart donghuang-host.service
# Do not restart the active worker: it must finish this upgrade's receipt.
systemctl enable --now donghuang-update-control.timer
if ! $defer_watch; then systemctl enable --now donghuang-update-control.path; fi
# Exclude operator configuration, tokens, port and resource drop-ins. Capture
# installed helper/unit hashes (including distro-specific interpreter paths).
sums_tmp=$(mktemp /usr/local/share/donghuang-host/.installed-files.XXXXXXXX)
(cd / && sha256sum usr/bin/donghuang usr/local/bin/donghuang{,-host,-update,-deploy-gateway} usr/local/share/donghuang-host/{*.py,bootstrap.sh,VERSION,README.md,99-donghuang-host.rules,repair-package-rules.json,snapshot-read-limit,snapshot-item-limit,snapshot-codec-gzip,state-codec-gzip,state-delta-port-sweeps,state-delta-sensor-gzip,state-delta-event-batches,donghuang-update-control.path} etc/systemd/system/donghuang-{host.service,audit-refresh.service,audit-refresh.timer,repair-control.service,service-control.service,service-control.path,update-control.service,update-control.timer}) > "$sums_tmp"
if ! $defer_watch; then (cd / && sha256sum etc/systemd/system/donghuang-update-control.path) >> "$sums_tmp"; fi
mv -fT "$sums_tmp" /usr/local/share/donghuang-host/installed-files.sha256
if [ "$first" = true ]; then /usr/local/bin/donghuang welcome; else echo '程序文件已经装好。登录地址和运行情况：sudo donghuang'; fi
