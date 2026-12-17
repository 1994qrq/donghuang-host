#!/usr/bin/env bash
# Source builds support newer stable toolchains. Release builds must reproduce
# the reviewed toolchain, regardless of caller environment or command flags.
set -eu
python3 -I - "$@" <<'PY'
import re, sys

required, actual, version = sys.argv[1:]
def parse(value):
    match = re.fullmatch(r"go(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", value)
    if not match:
        sys.exit("Expected a stable Go toolchain: " + value)
    return tuple(map(int, match.groups()))

local = re.fullmatch(r"v(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}-local\.1", version) is not None
if parse(actual) < parse(required) or (not local and actual != required):
    sys.exit(f"Go toolchain mismatch: expected {'at least ' if local else ''}{required}, got {actual}")
PY
