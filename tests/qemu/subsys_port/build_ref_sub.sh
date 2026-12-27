#!/bin/bash
# Build the live reference differential harness on the native WSL filesystem.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
B=${EMU_BUILD:-$HOME/pb/emu_build}
mkdir -p "$B"
cd "$HERE"
aarch64-linux-gnu-gcc -O2 -std=gnu11 -static -ffixed-x18 -Wall -Wextra \
    -Wno-unused-parameter -Wno-unused-function -Wno-misleading-indentation \
    -I"$ROOT/src" -I"$HERE" -o "$B/ref_sub" "$HERE/ref_sub.c"
echo "BUILD_RC=$?"
