#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Fault-injection sweep for the lifted simd: each mutation of the known-good
# lifted C must produce mismatches against the reference.
set -e
B=$HOME/pb/emu_build
H=$QROOT
KO=$H/ref/5.10.ko
cd "$B"
cp "$H/emu_test/ref_run.c" .
i=0
while IFS='|' read -r old new; do
    [ -z "$old" ] && continue
    cp "$H/emu_test/simd_port.c" .
    python3 - "$old" "$new" <<'PY'
import sys
o, n = sys.argv[1], sys.argv[2]
src = open('simd_port.c').read()
assert o in src, 'mutation target missing: %r' % o
open('simd_port.c', 'w').write(src.replace(o, n, 1))
PY
    aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_run ref_run.c
    out=$(qemu-aarch64-static ./ref_run "$KO" sdiff 20000 | tail -1)
    echo "mutation $i [$old -> $new]: $out"
    i=$((i + 1))
done <<'LIST'
if ((!gZ)) goto L_21dcc;|if (gZ) goto L_21dcc;
st8m(x1 + 62, (u32)x12);|st8m(x1 + 62, (u32)x8);
f_cmp((u32)((u32)x8), (u32)((u32)x9));|f_cmp((u32)((u32)x8), (u32)(0x0ULL));
f_cmp((u32)((u32)x10), (u32)(0x67ULL));|f_cmp((u32)((u32)x10), (u32)(0x68ULL));
x11 = (u32)((((u32)x0 >> 16) & 0x1f));|x11 = (u32)((((u32)x0 >> 15) & 0x1f));
LIST
cp "$H/emu_test/simd_port.c" .
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_run ref_run.c
echo "restored"
