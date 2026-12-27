#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Check one mutation: show the edited line, run, report.
cd $HOME/pb/emu_build
cp $QROOT/emu_test/ref_run.c mut.c
sed -i 's/w12 = F_HI ? w13 : w12/w12 = F_HI ? w12 : w13/' mut.c
grep -n 'F_HI ?' mut.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_mut mut.c
qemu-aarch64-static ./ref_mut $QROOT/ref/5.10.ko ldiff 100000 | tail -1
# and a blunter mutation of the same path
cp $QROOT/emu_test/ref_run.c mut.c
sed -i 's/w12 = F_HI ? w13 : w12/w12 = 0/' mut.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_mut mut.c
qemu-aarch64-static ./ref_mut $QROOT/ref/5.10.ko ldiff 100000 | tail -1
