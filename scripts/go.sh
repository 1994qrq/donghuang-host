#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -n "${DONGHUANG_GO:-}" ]; then
  go_bin="$DONGHUANG_GO"
elif [ -x .toolchain/go/bin/go.exe ]; then
  export GOROOT="$(cd .toolchain/go && pwd -W)"
  go_bin="$GOROOT/bin/go.exe"
elif [ -x .toolchain/go/bin/go ]; then
  export GOROOT="$(cd .toolchain/go && pwd)"
  go_bin="$GOROOT/bin/go"
else
  go_bin="$(command -v go)"
fi
export GOSUMDB="${GOSUMDB:-sum.golang.org}"
export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"
exec "$go_bin" "$@"
