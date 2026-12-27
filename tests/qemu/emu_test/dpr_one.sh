#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Inspect one dpr word on the clean and on a mutated build.
set -e
cd $HOME/pb/emu_build
cp $QROOT/emu_test/ref_run.c ref_run.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -Wall -Wextra -static -ffixed-x18 -o ref_run ref_run.c
KO=$QROOT/ref/5.10.ko
echo '--- clean:'
qemu-aarch64-static ./ref_run "$KO" done 0xdac10000
cp ref_run.c mut.c
python3 - <<'PY'
src = open('mut.c').read()
old, new = 'w0 = F_NE ? w9 : 1', 'w0 = F_NE ? 1 : w9'
assert old in src
open('mut.c', 'w').write(src.replace(old, new, 1))
PY
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_mut mut.c
echo '--- mutated w0 = F_NE ? 1 : w9:'
qemu-aarch64-static ./ref_mut "$KO" done 0xdac10000
