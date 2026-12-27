#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Fault-injection for the dpr differential: each mutation must be caught.
# Mutation format: old@@new (old is context-qualified so it is unique)
set -e
cd $HOME/pb/emu_build
cp $QROOT/emu_test/ref_run.c ref_run.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -Wall -Wextra -static -ffixed-x18 -o ref_run ref_run.c
KO=$QROOT/ref/5.10.ko
muts=(
  'w8 = 0x40;
	dec8_set(d, 31, 0x40);@@w8 = 0x40;
	dec8_set(d, 31, 0x41);'
  'w10 = (w0 >> 10) & 0x1f;
	w8 = F_NE ? w8 + 1 : w8;@@w10 = (w0 >> 10) & 0x1f;
	w8 = F_NE ? w8 : w8 + 1;'
  'case 0x11: w9 = 0x25; goto L20bc4;@@case 0x11: w9 = 0x26; goto L20bc4;'
  'w0 = F_NE ? w9 : 1@@w0 = F_NE ? 1 : w9'
  'w8 = w8 | w9;@@w8 = w8 ^ w9;'
  'x9 = 0x20 | ((u64)0x30 << 32);@@x9 = 0x20 | ((u64)0x31 << 32);'
  'w8 = (gN == gV) ? w14 : w13;@@w8 = (gN == gV) ? w13 : w14;'
  'w10 = (w0 >> 16) & 0x1f;
	w9 = F_NE ? w9 + 1 : w9;@@w10 = (w0 >> 16) & 0x1f;
	w9 = F_NE ? w9 : w9 + 1;'
)
for m in "${muts[@]}"; do
  cp ref_run.c mut.c
  python3 - "$m" <<'PY'
import sys
old, new = sys.argv[1].split('@@')
src = open('mut.c').read()
assert src.count(old) == 1, 'not unique (%d): %s' % (src.count(old), old)
open('mut.c', 'w').write(src.replace(old, new, 1))
PY
  aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_mut mut.c
  printf '%-44s ' "$(echo "${m%%@@*}" | head -1)"
  qemu-aarch64-static ./ref_mut "$KO" ddiff 100000 | tail -1
done
