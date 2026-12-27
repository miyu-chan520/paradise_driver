#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# One-off: mark entry/exit around the lifted call at d9c8.
set -e
B=$HOME/pb/emu_build
H=$QROOT
cd "$B"
python3 - <<'PY'
src = open('$QROOT/emu_test/emulate_insn_port.c').read()
old = '\tx0 = (u64)(u32)my_decode_insn((u32)x0, (void *)(uintptr_t)x1);'
assert old in src
new = ('\tfprintf(stderr, "BEFORE x0=%llx x1=%llx\\n", (unsigned long long)x0, (unsigned long long)x1);\n'
       + old +
       '\n\tfprintf(stderr, "AFTER x0=%llx\\n", (unsigned long long)x0);')
open('lift_dbg.c', 'w').write(src.replace(old, new, 1))
PY
cp "$H/emu_test/ref_run.c" ref_dbg.c
sed -i 's|#include "emulate_insn_port.c"|#include "lift_dbg.c"|' ref_dbg.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_dbg ref_dbg.c
qemu-aarch64-static ./ref_dbg "$H/ref/5.10.ko" e1 d2800020 2>&1 | tail -5
