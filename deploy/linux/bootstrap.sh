#!/usr/bin/env bash
# Public customer installer. The signing key is deliberately part of this
# reviewed bootstrap; a release can never supply or replace its own trust key.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# Bound in the reviewed source tree, never inherited from the environment.
# A local build with no binding supports --doctor and offline installation.
readonly RELEASE_REPOSITORY='1994qrq/donghuang-releases'
fail() { echo "东皇钟：$*" >&2; exit 1; }
release_repository() {
  local LC_ALL=C owner=${RELEASE_REPOSITORY%%/*}
  [[ $RELEASE_REPOSITORY =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$ && $owner != *- && $owner != *--* && $RELEASE_REPOSITORY != *.git ]] || return 1
  printf '%s\n' "https://github.com/$RELEASE_REPOSITORY"
}
trusted_command_paths() {
  local path mode
  for path in /usr /usr/bin /usr/local /usr/local/bin /usr/local/share /usr/local/share/donghuang-host; do
    if [ -L "$path" ]; then fail "管理命令目录是符号链接：$path"; fi
    [ -e "$path" ] || continue
    mode=$(stat -c '%a' -- "$path")
    [ -d "$path" ] && [ "$(stat -c '%u' -- "$path")" = 0 ] && (( (8#$mode & 022) == 0 )) || fail "管理命令目录必须由 root 所有且不可由其他用户写入：$path"
  done
  for path in /usr/bin/donghuang /usr/local/bin/donghuang; do
    [ ! -L "$path" ] || fail "其他程序的同名链接，未覆盖：$path"
    [ -e "$path" ] || continue
    [ -f "$path" ] && [ "$(stat -c '%u:%a:%h' -- "$path")" = 0:755:1 ] || fail "同名命令所有者、权限或链接数异常，未覆盖：$path"
  done
}
version_ok() { [[ $1 =~ ^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$ ]]; }
installed_version_ok() {
  # The first public source installer used this exact local build ID. Accept it
  # only as an installed baseline, never as a requested or signed release.
  version_ok "${1%-local.1}"
}
older() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ]; }
transfer() { curl --disable --fail --location --proto '=https' --proto-redir '=https' --connect-timeout 12 "$@"; }
fetch() { transfer --silent --show-error --max-time 60 --retry 2 --max-filesize "$3" -o "$2" "$1"; }
# Whatever takes long keeps one line moving, so nobody wonders whether it hangs.
watcher=''
stop_watcher() {
  if [[ -z $watcher ]]; then return 0; fi
  kill "$watcher" 2>/dev/null || true; wait "$watcher" 2>/dev/null || true; watcher=''
  if [[ -t 2 ]]; then printf '\r\033[K' >&2; fi
}
watch_time() {
  local text=$1 start=$SECONDS
  if [[ ! -t 2 ]]; then echo "  $text…" >&2; return 0; fi
  while kill -0 $$ 2>/dev/null; do printf '\r  %s，已用 %d 秒\033[K' "$text" "$((SECONDS-start))" >&2; sleep 1; done
}
quietly() {
  # text, command and its arguments. The output is only worth reading if it failed.
  local text=$1 log rc=0; shift
  log=$(mktemp) || return 1
  watch_time "$text" & watcher=$!
  "$@" >"$log" 2>&1 </dev/null || rc=$?
  stop_watcher
  if ((rc)); then tail -n 15 -- "$log" >&2; else echo "  $text，好了。" >&2; fi
  rm -f -- "$log"; return "$rc"
}
progress_line() {
  # done, total, bytes a second: "  45%  12.3 / 27.1 MB   1.8 MB/s   还要 9 秒"
  awk -v d="$1" -v t="$2" -v r="$3" 'BEGIN{
    speed=r>=1048576 ? sprintf("%.1f MB/s",r/1048576) : sprintf("%d KB/s",r/1024)
    left=r>0 ? int((t-d)/r+0.999) : 0
    wait=d>=t ? "" : r<=0 ? "等待数据…" : left<60 ? "还要 " left " 秒" : "还要 " int(left/60) " 分 " left%60 " 秒"
    printf "%3d%%  %.1f / %.1f MB   %s   %s",100*d/t,d/1048576,t/1048576,speed,wait}'
}
watch_download() {
  # One line that keeps changing in a terminal, a line now and then in a log.
  local file=$1 size=$2 now rate tick=0 every=10 text
  local -a seen=()
  if [[ -t 2 ]]; then every=1; fi
  seen=("$(stat -c %s -- "$file" 2>/dev/null || echo 0)")
  while kill -0 $$ 2>/dev/null; do
    sleep 1; tick=$((tick+1))
    now=$(stat -c %s -- "$file" 2>/dev/null || echo 0)
    # Speed over the last five seconds: steady enough to read, quick to change.
    seen+=("$now"); if ((${#seen[@]} > 6)); then seen=("${seen[@]:1}"); fi
    rate=$(( (now-seen[0])/(${#seen[@]}-1) )); if ((rate < 0)); then rate=0; fi
    if ((tick % every)); then continue; fi
    text=$(progress_line "$now" "$size" "$rate")
    if [[ -t 2 ]]; then printf '\r  %s\033[K' "$text" >&2; else echo "  $text" >&2; fi
  done
}
download() {
  # Carry on after a dropped connection instead of starting over. There is no
  # time limit: only a transfer that stands still is given up.
  local url=$1 file=$2 size=$3 have=0 before rc tries=0
  while :; do
    before=$have; rc=0
    watch_download "$file" "$size" & watcher=$!
    transfer --silent --speed-limit 1024 --speed-time 30 --max-filesize "$size" --continue-at - -o "$file" "$url" || rc=$?
    stop_watcher
    have=0; if [[ -f $file ]]; then have=$(stat -c %s -- "$file"); fi
    if ((have == size)); then echo '  下载完成。' >&2; return 0; fi
    # 0 or too long: not our file. 22: this address does not have it.
    if ((rc == 0 || have > size)); then rm -f -- "$file"; return 1; fi
    if ((rc == 22)); then return 1; fi
    # 33: this server cannot continue a download.
    if ((rc == 33)); then rm -f -- "$file"; have=0; fi
    if ((have > before)); then tries=0; else tries=$((tries+1)); fi
    if ((tries >= 5)); then return 1; fi
    echo "  连接断了，从 $((have*100/size))% 接着下载…" >&2; sleep 2
  done
}
port_busy() {
  local hex; hex=$(printf '%04X' "$1")
  local -a tables=(/proc/net/tcp); if [[ -r /proc/net/tcp6 ]]; then tables+=(/proc/net/tcp6); fi
  awk -v p=":$hex" '$4=="0A" && $2~(p"$"){busy=1} END{exit !busy}' "${tables[@]}"
}
python_runtime() {
  local py
  for py in python3.14 python3.13 python3.12 python3.11 python3.10 python3; do
    if type -P "$py" >/dev/null && "$py" -I -B -S -c 'import sys; sys.exit(sys.version_info < (3,10))' 2>/dev/null; then type -P "$py"; return 0; fi
  done
  return 1
}
read_platform() {
  local ID='' VERSION_ID='' PRETTY_NAME='' value
  if [[ -r /etc/os-release ]]; then . /etc/os-release; fi
  dh_id=$ID; dh_release=$VERSION_ID; dh_name=${PRETTY_NAME:-${ID:-未知发行版}}
  dh_os=$(uname -s); dh_cpu=$(uname -m); family=''; arch=''
  case "$dh_id" in ubuntu|debian) family=deb;; alinux|anolis|rocky|almalinux|rhel|centos|fedora) family=rpm;; esac
  case "$dh_cpu" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; esac
  dh_systemd=''; dh_init='未检测到以 systemd 为 PID 1 的 Linux 系统'
  if [[ -d /run/systemd/system && -r /proc/1/comm && $(</proc/1/comm) = systemd ]]; then
    # Ask the running manager. The systemctl client may already be newer than PID 1.
    dh_init='无法读取运行中的 systemd 版本（请确认系统总线可访问）'
    if value=$(LC_ALL=C /usr/bin/systemctl --system --no-pager show --property=Version 2>/dev/null) && [[ $value =~ ^Version=v?([0-9]{1,4})([^0-9].*)?$ ]]; then
      dh_systemd=${BASH_REMATCH[1]}; dh_init="systemd $dh_systemd"
    fi
  fi
}
platform_reason() {
  local major=${dh_release%%.*}
  if [[ $dh_os != Linux || -z $family || -z $arch ]]; then
    echo "当前不支持 $dh_os / $dh_name / $dh_cpu；需要支持的 Linux systemd 主机和 x86_64 或 ARM64 架构。"; return
  fi
  case "$dh_id:$major" in centos:7|rhel:7|centos:6|rhel:6)
    echo "$dh_name / $dh_cpu（$dh_init）不在支持范围。主服务使用 StateDirectory=，需要 systemd 235 或更新版本；安装 dnf 或切换 Conda 不能解决。请在 Rocky Linux 9 或 Ubuntu 24.04 等受支持系统上安装。"; return;; esac
  if [[ $major =~ ^[0-9]{1,3}$ ]] && { { [[ $dh_id = ubuntu ]] && ((10#$major < 22)); } || { [[ $dh_id = debian ]] && ((10#$major < 12)); }; }; then
    echo "$dh_name 不在支持范围；需要 Ubuntu 22.04 或 Debian 12 及以上版本。"; return
  fi
  if [[ -z $dh_systemd ]]; then echo "$dh_name：$dh_init。"; return; fi
  if ((10#$dh_systemd < 235)); then
    echo "$dh_name / $dh_cpu 的 $dh_init 不支持本产品所需的 StateDirectory=（至少 systemd 235）。请使用受支持的系统；不建议单独更换系统的 systemd。"
  fi
}
package_manager() {
  local tool
  # Only use distribution commands; a Conda environment is not a system package manager.
  local PATH=/usr/sbin:/usr/bin:/sbin:/bin
  case "$family" in
    deb) type -P apt-get;;
    rpm) for tool in dnf yum; do if type -P "$tool"; then return 0; fi; done; return 1;;
    *) return 1;;
  esac
}
runtime_packages() {
  type -P nft >/dev/null || echo nftables
  type -P python3 >/dev/null || echo python3
  if ! python_runtime >/dev/null && { [[ $family = rpm ]] || type -P python3 >/dev/null; }; then echo python3.11; fi
  return 0
}
audit_package() {
  if type -P auditctl >/dev/null; then return 0; fi
  case "$family" in deb) echo auditd;; rpm) echo audit;; esac
}
rpm_repair_note() {
  echo 'RPM 软件包自动修复另需通过 DNF4 执行器检查；yum 只用于安装依赖。'
}
diagnose_host() {
  local reason mgr py cmd; local -a missing=() manual=()
  read_platform; reason=$(platform_reason); mgr=$(package_manager) || mgr=''
  echo "系统：$dh_name（ID=${dh_id:-未知} VERSION_ID=${dh_release:-未知}） / $dh_cpu"
  echo "服务管理器：$dh_init；安装依赖用的包管理器：${mgr:-未找到}"
  if [[ -n $reason ]]; then echo "不兼容：$reason"; return 2; fi
  py=$(python_runtime) || py=''
  echo "系统路径中的 Python 3.10+：${py:-未找到}；nft：$(type -P nft || echo 未找到)"
  mapfile -t missing < <(runtime_packages)
  type -P openssl >/dev/null || missing+=(openssl)
  for cmd in systemctl journalctl flock useradd getent curl; do type -P "$cmd" >/dev/null || manual+=("$cmd"); done
  if ((${#missing[@]})); then echo "安装依赖缺项：${missing[*]}"; fi
  if ((${#manual[@]})); then echo "缺少基础系统命令：${manual[*]}"; fi
  if [[ $family = rpm ]]; then rpm_repair_note; fi
  if ((${#manual[@]})); then echo '请先通过发行版补齐基础命令后重试。'; return 3; fi
  if ((${#missing[@]})); then
    if [[ -n $mgr ]]; then echo "安装时将通过 $mgr 从已配置的软件源尝试补齐；诊断未访问软件源。"; else echo '没有可用包管理器；请通过发行版预装上列依赖后重试。'; fi
    return 3
  fi
  echo '平台和基础依赖检查通过。安装时仍会检查磁盘、目录权限、端口与发行包签名。'
}
manager_for_dependencies() {
  package_manager && return 0
  local names=apt-get; if [[ $family = rpm ]]; then names='dnf 或 yum'; fi
  fail "$dh_name 缺少依赖：$*；未找到可用的 $names。请通过发行版预装这些依赖后重试。"
}
packages() {
  [ "$#" -gt 0 ] || return 0
  local mgr; mgr=$(manager_for_dependencies "$@") || return 1
  local text="正在从系统软件源安装 $*" frontend=(env DEBIAN_FRONTEND=noninteractive "$mgr" -y)
  case "${mgr##*/}" in
    apt-get) quietly '正在更新软件源列表' "${frontend[@]}" update && quietly "$text" "${frontend[@]}" --no-install-recommends --no-remove install "$@";;
    dnf) quietly "$text" "$mgr" -y --setopt=install_weak_deps=False install "$@";;
    yum) quietly "$text" "$mgr" -y install "$@";;
  esac || fail "系统软件源没能装上：$*。原因看上面几行；安装器不会更换软件源，也不会替换系统 Python。"
}
install_main() {
  local repo requested=latest port=18083 chosen=false repair=false check=false sync=false audit=true remote=true
  local share=/usr/local/share/donghuang-host binary=/usr/local/bin/donghuang-host cli=/usr/local/bin/donghuang
  local family arch dh_os dh_id dh_name dh_release dh_cpu dh_systemd dh_init reason
  if [[ $# = 1 && $1 = --doctor ]]; then diagnose_host; return; fi
  while (($#)); do case "$1" in
    --version) [ "$#" -ge 2 ] && version_ok "$2" || fail '--version 需要 v主.次.修订'; requested=$2; shift 2;;
    --port) [ "$#" -ge 2 ] && [[ $2 =~ ^[1-9][0-9]{3,4}$ ]] && (( 10#$2 >= 1024 && 10#$2 <= 65535 )) || fail '--port 需要 1024–65535'; port=$2; chosen=true; shift 2;;
    --repair) repair=true; shift;; --check) check=true; shift;; --no-audit) audit=false; shift;; --local-only) remote=false; shift;; --sync-channel) sync=true; shift;;
    --doctor) fail '--doctor 请单独使用：bash donghuang-install.sh --doctor';;
    --help|-h) cat <<'HELP'
东皇钟安装器。不带选项直接运行就行，已经装过的会升级。
  --port 端口        控制台用哪个端口（默认 18083，被占用会自动往后找）
  --local-only       不开公网访问，只能在本机或通过 SSH 转发打开控制台
  --no-audit         不打开系统审计（网站被写后门、被执行命令就看不到了）
  --version vX.Y.Z   装指定的版本
  --check            只看有没有新版本，不安装
  --repair           把当前版本的程序文件重装一遍，设置和令牌不变
  --doctor           只检查这台服务器能不能装，不联网、不改动
HELP
      return;;
    *) fail "未知选项：$1";; esac; done
  read_platform
  if ! $check; then reason=$(platform_reason); [[ -z $reason ]] || fail "$reason"; fi
  [[ $dh_os = Linux && -n $arch ]] || fail '仅提供 Linux x86_64 和 ARM64 安装包'
  repo=$(release_repository) || fail '此构建未绑定签名下载仓。请按部署文档使用已核实的本地包。No release repository configured; use a verified local archive.'
  [ "$(id -u)" = 0 ] || fail '请使用 sudo bash 运行安装器；已是 root 时可省略 sudo'
  trusted_command_paths
  local installed='' actual workroot=/var/tmp
  if [ -e "$binary" ] || [ -e "$share/VERSION" ]; then
    [ ! -L "$binary" ] && [ -f "$share/VERSION" ] || fail '已有安装不完整，请先核对版本文件及程序路径'
    installed=$(cat "$share/VERSION"); installed_version_ok "$installed" || fail '原版本标记异常，未覆盖'
    $chosen && fail '已有安装请使用 sudo donghuang port 修改端口'
  fi
  if [ -L /usr/bin/donghuang ] || { [ -e /usr/bin/donghuang ] && { [ ! -f /usr/bin/donghuang ] || ! cmp -s /usr/bin/donghuang <(printf '#!/bin/sh\n# Donghuang system command\nexec /usr/local/bin/donghuang "$@"\n'); }; }; then fail '/usr/bin/donghuang 已由其他程序使用，未覆盖'; fi
  if command -v donghuang >/dev/null || [ -e "$cli" ] || [ -L "$cli" ]; then
    [ "$(command -v donghuang || true)" = "$cli" ] && [ ! -L "$cli" ] && grep -Fxq '# Donghuang local administrator menu' "$cli" || fail 'donghuang 命令已由其他程序使用，未覆盖'
  fi
  [ -d "$workroot" ] && [ ! -L "$workroot" ] || fail '缺少 /var/tmp 安装临时目录'
  local p need free
  for p in "$workroot" /usr/local /var/lib; do
    case "$p" in /var/tmp) need=196608;; /usr/local) need=98304;; *) need=65536;; esac
    free=$(df -Pk "$p" | awk 'END{print $4}'); [[ $free =~ ^[0-9]+$ ]] && ((free>=need)) || fail "$p 可用空间不足（至少需要 $((need/1024)) MiB）"
  done
  if [ -z "$installed" ] && ! $check; then
    if port_busy "$port"; then
      $chosen && fail "端口 $port 已经被别的程序占用，请换一个。"
      local wanted=$port
      while port_busy "$port"; do port=$((port+1)); ((port < wanted+50)) || fail "从 $wanted 往后的 50 个端口都被占用了，请用 --port 指定一个空闲端口。"; done
      echo "端口 $wanted 已经被别的程序占用，改用 $port。"
    fi
  fi
  command -v curl >/dev/null || fail '需要 curl；请先用系统包管理器安装 curl 和 ca-certificates'
  command -v flock >/dev/null || fail '缺少 util-linux 提供的 flock'
  umask 077
  exec 8>>/run/donghuang-bootstrap.lock; flock -n 8 || fail '已有安装程序正在运行'
  local work channel line1 line2 line3 v version name hash size manifest_hash
  work=$(mktemp -d "$workroot/donghuang-install.XXXXXXXX")
  # Only remove this mktemp directory. Preserve the path after the function returns.
  trap "stop_watcher; rm -rf -- '$work'" EXIT
  channel="$repo/releases/latest/download"
  if [ "$requested" != latest ]; then channel="$repo/releases/download/$requested"; fi
  echo "系统：$dh_name / $arch。正在从 GitHub 查最新版本…"
  fetch "$channel/CHANNEL" "$work/CHANNEL" 4096 && fetch "$channel/CHANNEL.sig" "$work/CHANNEL.sig" 512 || fail '连不上 GitHub。请确认服务器能访问 github.com，过一会儿再运行一次同一条命令。'
  cat > "$work/key.pem" <<'KEY'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEx71CEPmswZcpeT6X7WvMvme+RWWp
H44e3KarePPVTkmcBuDfDA4TlptXFuWg/IQ/6rFihRLwEYkY1a9QhxJuWg==
-----END PUBLIC KEY-----
KEY
  if ! command -v openssl >/dev/null; then if $check || $sync; then fail '签名检查需要系统 openssl；未安装依赖'; fi; packages openssl; fi
  openssl dgst -sha256 -verify "$work/key.pem" -signature "$work/CHANNEL.sig" "$work/CHANNEL" >/dev/null || fail '发布签名无效，未安装'
  [ "$(wc -l < "$work/CHANNEL")" -eq 3 ] || fail '发布清单格式错误'
  mapfile -t lines < "$work/CHANNEL"; version=${lines[0]}; version_ok "$version" && ! older "$version" v0.2.0 || fail '版本低于公开发行下限'
  [ "$requested" = latest ] || [ "$requested" = "$version" ] || fail '固定版本与签名不符'
  [ -z "$installed" ] || ! older "$version" "${installed%-local.1}" || fail '不允许自动降级，请使用本机备份恢复流程'
  for v in 1 2; do
    read -r name hash size manifest_hash extra <<< "${lines[v]}"
    [[ $name = "$([ "$v" = 1 ] && echo amd64 || echo arm64)" && $hash =~ ^[0-9a-f]{64}$ && $manifest_hash =~ ^[0-9a-f]{64}$ && $size =~ ^[1-9][0-9]{0,8}$ && -z ${extra:-} ]] && ((size <= 134217728)) || fail '签名清单字段无效'
    if [ "$name" = "$arch" ]; then actual=$hash; archive_size=$size; sums=$manifest_hash; fi
  done
  echo "最新正式版：$version；这台服务器：${installed:-还没装}。"
  $check && return 0
  if $sync; then
    [ -n "$installed" ] || fail '需要先安装主服务'
    if [ "$installed" = "$version" ]; then echo "CHANNEL $version $actual $arch"; return 0; fi
  fi
  if [ "$installed" = "$version" ] && ! $repair; then
    [ -x "$cli" ] && [ -f "$share/installed-files.sha256" ] && [ -f "$share/SHA256SUMS" ] && printf '%s  %s\n' "$sums" "$share/SHA256SUMS" | sha256sum -c --status && (cd / && sha256sum -c --status "$share/installed-files.sha256") && "$cli" status || fail '同版安装不完整或服务异常。可用 --repair 通过备份流程重装程序；不会重置业务配置或密钥。'
    # Checked against the signed list just now, so the console may follow it too,
    # even if this copy was first installed from a package brought by hand.
    install -m 0644 /dev/null "$share/public-channel"
    echo '已是此版本，本次没有重启或重装。'; return 0
  fi
  local archive="donghuang-host-linux-$arch.tar.gz" py; local -a missing=()
  # Give a useful answer before downloading a host archive that cannot be used.
  # Do not mutate the package database until the downloaded archive is verified.
  if ! $sync; then
    mapfile -t missing < <(runtime_packages)
    if ((${#missing[@]})); then manager_for_dependencies "${missing[@]}" >/dev/null; fi
  fi
  echo "正在下载安装包，共 $(( (archive_size+524288)/1048576 )) MB："
  download "$repo/releases/download/$version/$archive" "$work/$archive" "$archive_size" || fail '安装包没有下载完，服务器没有改动。过一会儿再运行一次同一条命令；GitHub 一直很慢的话，看安装说明里的「服务器不能上网」。'
  printf '%s  %s\n' "$actual" "$work/$archive" | sha256sum -c --status || fail '安装包和签名清单对不上，没有安装。请再运行一次同一条命令。'
  if $sync; then
    py=$(python_runtime) || fail '已安装的 Python 解释器不可用'
    "$py" -I - "$share/release-store.py" "$work/$archive" "$actual" <<'PY'
import sys,runpy,pathlib
s=runpy.run_path(sys.argv[1]);s['stage'](pathlib.Path(sys.argv[2]),sys.argv[3],public=True)
PY
    echo "CHANNEL $version $actual $arch"; return 0
  fi
  packages "${missing[@]}"
  if [ -z "$installed" ] && $audit; then
    mapfile -t missing < <(audit_package)
    # Worth having, never worth a failed installation.
    if ((${#missing[@]})) && ! (packages "${missing[@]}"); then echo '审计工具没有装上，先继续安装。' >&2; fi
  fi
  py=$(python_runtime) || fail '系统软件源未提供 Python 3.10+；请并行安装受支持的 Python 后重试，无需替换系统 Python'
  "$py" -I - "$work" "$archive" "$arch" "$version" "$RELEASE_REPOSITORY" <<'PY'
import os, pathlib, re, sys, tarfile, shutil
root=pathlib.Path(sys.argv[1]); prefix='donghuang-host-linux-'+sys.argv[3]; dest=root/prefix; dest.mkdir(mode=0o700); total=0; seen=set()
with tarfile.open(root/sys.argv[2], 'r|gz') as tar:
    for m in tar:
        name=m.name.removeprefix(prefix+'/'); total+=m.size
        if m.name!=prefix+'/'+name or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,80}',name) or name in seen or not m.isreg() or len(seen)>=96 or m.size<0 or total>256<<20: sys.exit('发行包包含非法成员')
        seen.add(name)
        with tar.extractfile(m) as src,(dest/name).open('xb') as out:shutil.copyfileobj(src,out)
        (dest/name).chmod(0o700 if name in ('install.sh','donghuang-host') else 0o600)
if (dest/'VERSION').read_text().strip()!=sys.argv[4] or (dest/'ARCH').read_text().strip()!=sys.argv[3]: sys.exit('发行包版本或架构不符')
binding=re.findall(r"(?m)^readonly RELEASE_REPOSITORY='([^']*)'$",(dest/'bootstrap.sh').read_text())
if binding != [sys.argv[5]]:sys.exit('发行包下载仓与已核实的安装入口不一致')
rows=(dest/'SHA256SUMS').read_text().splitlines(); names=[]
for row in rows:
    m=re.fullmatch(r'[0-9a-f]{64} [ *]([a-zA-Z0-9][a-zA-Z0-9._-]{0,80})',row)
    if not m:sys.exit('无效逐文件清单')
    names.append(m[1])
if len(names)!=len(set(names)) or set(names)!=seen-{'SHA256SUMS'}:sys.exit('发行包文件清单不一致')
PY
  local pkg="$work/donghuang-host-linux-$arch"
  printf '%s  %s\n' "$sums" "$pkg/SHA256SUMS" | sha256sum -c --status && (cd "$pkg" && sha256sum -c --status SHA256SUMS) || fail '包内文件验签失败'
  if [ -n "$installed" ]; then
    "$py" -I - "$pkg" <<'PY'
import runpy,sys,pathlib
c=runpy.run_path(str(pathlib.Path(sys.argv[1])/'update-control.py')); c['repair_idle'](); c['disk_check']()
if c['observers']():sys.exit('有连续观察任务，未升级')
PY
    "$py" -I "$pkg/update.py" --archive "$work/$archive" --sha256 "$actual"
    "$cli" status
  else
    local -a options=(--port "$port"); if ! $audit; then options+=(--no-audit); fi; if ! $remote; then options+=(--local-only); fi
    bash "$pkg/install.sh" "${options[@]}"
  fi
  # The reviewed entry may also be used to migrate an existing local install.
  # Publish this marker only after the signed package was installed successfully.
  install -m 0644 /dev/null "$share/public-channel"
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then install_main "$@"; fi
