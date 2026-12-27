#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Fault-injection for the ldst differential: each mutation must be caught.
set -e
cd $HOME/pb/emu_build
cp $QROOT/emu_test/ref_run.c .
aarch64-linux-gnu-gcc -O2 -std=gnu11 -Wall -Wextra -static -ffixed-x18 -o ref_run ref_run.c
KO=$QROOT/ref/5.10.ko
muts=(
  'w13 = w10 + (1 << 12)|w13 = w10 + (2 << 12)'
  'dec32_set(d, 12, 0x28)|dec32_set(d, 12, 0x29)'
  'dec8_set(d, 46, (u8)w8)|dec8_set(d, 46, (u8)w9)'
  'w12 = F_HI ? w13 : w12|w12 = F_HI ? w12 : w13'
  'w15 = 0x420|w15 = 0x430'
  'w8 = F_EQ ? w8 + 1 : w8|w8 = F_EQ ? w8 : w8 + 1'
  'w16 = F_HI ? w3 : w16|w16 = F_HI ? w16 : w3'
)
for m in "${muts[@]}"; do
  cp ref_run.c mut.c
  sed -i "s/${m%%|*}/${m##*|}/" mut.c
  aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_mut mut.c
  printf '%-58s ' "${m%%|*}"
  qemu-aarch64-static ./ref_mut "$KO" ldiff 100000 | tail -1
done
echo '--- clean, 1M:'
qemu-aarch64-static ./ref_run "$KO" ldiff 1000000 | tail -1
