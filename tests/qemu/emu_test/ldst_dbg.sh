#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Why does the hi csel never take its other arm? Count the branch outcomes.
cd $HOME/pb/emu_build
cp $QROOT/emu_test/ref_run.c dbg.c
python3 - <<'PY'
src = open('dbg.c').read()
old = "\tw12 = F_HI ? w13 : w12;\n"
new = ("\t{ static unsigned long hit, tot, h10[4];\n"
       "\t  tot++;\n"
       "\t  h10[(u32)w10 & 3]++;\n"
       "\t  if (F_HI) hit++;\n"
       "\t  if ((tot % 2000) == 0)\n"
       "\t\t  printf(\"21960: tot=%lu hi=%lu w10=[%lu %lu %lu %lu]\\n\",\n"
       "\t\t tot, hit, h10[0], h10[1], h10[2], h10[3]); }\n"
       "\tw12 = F_HI ? w13 : w12;\n")
assert old in src
open('dbg.c', 'w').write(src.replace(old, new))
PY
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_dbg dbg.c
qemu-aarch64-static ./ref_dbg $QROOT/ref/5.10.ko ldiff 100000 | head -6
