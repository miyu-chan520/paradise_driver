#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Instrument a lifted file with per-address prints and run one harness mode.
# usage: emu_trace.sh <lifted.c> <harness-mode> <word> [tail-lines]
set -e
B=$HOME/pb/emu_build
H=$QROOT
L=$1
MODE=$2
W=$3
TAIL=${4:-25}
INC=$(basename "$L")
cd "$B"
python3 - "$L" <<'PY'
import re, sys
src = open(sys.argv[1]).read().splitlines()
out = []
for ln in src:
    out.append(ln)
    m = re.match(r'^\t/\* ([0-9a-f]+) \*/$', ln)
    if m:
        out.append('\tfprintf(stderr, "A %s\\n", "%s");' % (m.group(1), m.group(1)))
open('lift_dbg.c', 'w').write('\n'.join(out) + '\n')
PY
cp "$H/emu_test/ref_run.c" ref_dbg.c
sed -i "s|#include \"$INC\"|#include \"lift_dbg.c\"|" ref_dbg.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_dbg ref_dbg.c
qemu-aarch64-static ./ref_dbg "$H/ref/5.10.ko" "$MODE" "$W" 2>&1 | grep '^A ' | tail -"$TAIL"
