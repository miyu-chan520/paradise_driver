#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# One-off: trace w8 at 22448 for a specific word.
set -e
cd $HOME/pb/emu_build
python3 - <<'PY'
src = open('simd_port.c').read()
old = 'L_22448:\n'
new = ('L_22448:\n\tif ((u32)x0 == 0xf2e05668u)\n'
       '\t\tprintf("TRACE 22448: w8=%llx w13=%llx w10=%llx x9=%llx\\n",\n'
       '\t\t       (unsigned long long)x8, (unsigned long long)x13,\n'
       '\t\t       (unsigned long long)x10, (unsigned long long)x9);\n')
assert old in src
open('simd_port_dbg.c', 'w').write(src.replace(old, new, 1))
PY
cp $QROOT/emu_test/ref_run.c .
sed -i 's|#include "simd_port.c"|#include "simd_port_dbg.c"|' ref_run.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_dbg ref_run.c
qemu-aarch64-static ./ref_dbg $QROOT/ref/5.10.ko sdiff 20000 2>&1 | grep -E 'TRACE|f2e05668' | head
