#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# One-off: print the stxp operands in the lifted code for c83f39e1.
set -e
B=$HOME/pb/emu_build2
H=$QROOT
cd "$B"
python3 - <<'PY'
import re
src = open('$QROOT/emu_test/emulate_insn_port.c').read().splitlines()
out = []
for i, ln in enumerate(src):
    out.append(ln)
    m = re.match(r'^\t/\* ([0-9a-f]+) \*/$', ln)
    if m:
        out.append('\tfprintf(stderr, "A %s x12=%%llx ctx15=%%llx\\n", (unsigned long long)x12, x19 > 0x10000 ? (unsigned long long)*(u64 *)(x19 + 0x78) : 0ULL);' % m.group(1))
open('lift_dbg.c', 'w').write('\n'.join(out) + '\n')
PY
cp "$H/emu_test/ref_run.c" ref_dbg.c
sed -i 's|#include "emulate_insn_port.c"|#include "lift_dbg.c"|' ref_dbg.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_dbg ref_dbg.c
qemu-aarch64-static ./ref_dbg "$H/ref/5.10.ko" e2 c83f39e1 2>&1 | grep -E '^A ' | awk '{ if ($4 != last) { print; last = $4 } }' | head -20
