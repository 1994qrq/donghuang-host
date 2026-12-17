#!/usr/bin/env bash
# Fresh installation from a verified Git checkout. Build as the invoking user.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
fail() { printf '%s\n' "$*" >&2; exit 1; }
if [[ $# -eq 1 && $1 == --doctor ]]; then
  exec bash ./deploy/linux/bootstrap.sh --doctor
fi
[[ $# -eq 0 ]] || fail 'Usage: bash scripts/install-from-source.sh [--doctor]'
[[ -d .git && -f go.mod ]] || fail 'Use a clean Git clone. 请在干净的 Git 克隆目录执行。'
for tool in git go python3 sha256sum; do
  command -v "$tool" >/dev/null || fail "Missing dependency / 缺少依赖: $tool"
done
if (( EUID != 0 )); then
  command -v sudo >/dev/null || fail 'sudo is required for installation. 安装阶段需要 sudo。'
fi
if [[ -e /usr/local/bin/donghuang-host || -e /usr/local/share/donghuang-host/VERSION ]]; then
  fail 'Already installed. Use the updater. 已有安装，请使用更新器。'
fi
[[ -z $(git status --porcelain) ]] || fail 'Use a clean checkout. 请使用干净的源码目录。'
export GOWORK=off GOTOOLCHAIN=local
unset DONGHUANG_GO
required="go$(awk '$1 == "go" {print $2; exit}' go.mod)"
[[ $(go env GOVERSION) == "$required" ]] || fail "Required Go version / 所需 Go 版本: $required"
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) fail 'Unsupported CPU architecture. 不支持该 CPU 架构。' ;;
esac
bash ./deploy/linux/bootstrap.sh --doctor
go mod download
go mod verify
export DONGHUANG_VERSION=v0.2.0-local.1
bash scripts/build-host-linux.sh "$arch"
package="dist/donghuang-host-linux-$arch"
[[ -x $package/donghuang-host && -f $package/install.sh ]] || fail 'Build incomplete. 构建未完成。'
(cd -- "$package" && sha256sum --quiet -c SHA256SUMS)
printf '%s\n' 'Installing the local build in observe mode. 将以观察模式安装本地构建。'
# An explicit port also makes the installer refuse an existing deployment.
if (( EUID == 0 )); then
  exec /bin/bash "$package/install.sh" --port 18083
fi
exec sudo -- /bin/bash "$package/install.sh" --port 18083
