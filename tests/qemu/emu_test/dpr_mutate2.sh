#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Remaining fault-injection entries for dpr (6 already caught).
set -e
cd $HOME/pb/emu_build
cp $QROOT/emu_test/ref_run.c ref_run.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -Wall -Wextra -static -ffixed-x18 -o ref_run ref_run.c
KO=$QROOT/ref/5.10.ko
muts=(
  'dec32_set(d, 12, 0x1d);
	w8 = (gN == gV) ? w14 : w13;@@dec32_set(d, 12, 0x1d);
	w8 = (gN == gV) ? w13 : w14;'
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
