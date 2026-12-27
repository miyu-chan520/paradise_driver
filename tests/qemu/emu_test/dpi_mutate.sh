#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Fault-injection for the dpi differential: each mutation must be caught.
# Mutation format: old@@new
set -e
cd $HOME/pb/emu_build
cp $QROOT/emu_test/ref_run.c ref_run.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -Wall -Wextra -static -ffixed-x18 -o ref_run ref_run.c
KO=$QROOT/ref/5.10.ko
muts=(
  'dec8_set(d, 27, (u8)w10)@@dec8_set(d, 29, (u8)w10)'
  'w9 = (w9 & ~3u) | ((w20 >> 29) & 3)@@w9 = (w9 & ~3u) | ((w20 >> 30) & 3)'
  'w8 = F_NE ? w8 + 1 : w8@@w8 = F_NE ? w8 : w8 + 1'
  'w0 = F_NE ? 0 : w8@@w0 = F_NE ? w8 : 0'
  'return rr == 0 ? 3 : 0@@return rr == 0 ? 0 : 3'
  'x8 = (u64)((s64)x9 >> ((u32)x8 & 63))@@x8 = (u64)((s64)x9 >> ((u32)x8 & 31))'
  'w8 = w12 ^ (w11 >> 22)@@w8 = w12 ^ (w11 >> 21)'
)
for m in "${muts[@]}"; do
  cp ref_run.c mut.c
  python3 - "$m" <<'PY'
import sys
old, new = sys.argv[1].split('@@')
src = open('mut.c').read()
assert old in src, 'not found: ' + old
open('mut.c', 'w').write(src.replace(old, new, 1))
PY
  aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_mut mut.c
  printf '%-60s ' "${m%%@@*}"
  qemu-aarch64-static ./ref_mut "$KO" pdiff 100000 | tail -1
done
