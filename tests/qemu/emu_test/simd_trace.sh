#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Trace which lifted blocks run for one word: inject a print after every
# label into a build-dir copy of simd_port.c, then run sred on the word.
set -e
cd $HOME/pb/emu_build
W=${1:-00a00000}
python3 - "$W" <<'PY'
import re, sys
w = int(sys.argv[1], 16)
src = open('simd_port.c').read().splitlines()
out = []
n = 0
for line in src:
    m = re.match(r'^L_([0-9a-f]+):', line)
    out.append(line)
    if m:
        out.append('\tif ((u32)x0 == %uu) printf("T %s\\n");' % (w, m.group(1)))
        n += 1
open('simd_port_dbg.c', 'w').write('\n'.join(out) + '\n')
print('labels instrumented:', n)
PY
cp $QROOT/emu_test/ref_run.c .
sed -i 's|#include "simd_port.c"|#include "simd_port_dbg.c"|' ref_run.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_dbg ref_run.c
qemu-aarch64-static ./ref_dbg $QROOT/ref/5.10.ko sred "$W" | tr '\n' ' ' | sed 's/T /\nT /g'
