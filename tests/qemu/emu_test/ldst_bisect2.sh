#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Narrow the crash inside 900000..1000000.
cd $HOME/pb/emu_build
KO=$QROOT/ref/5.10.ko
lo=900000
step=10000
for s in $(seq $lo $step 990000); do
	out=$(qemu-aarch64-static ./ref_run "$KO" ldiff $step $s 2>&1 | tail -1)
	echo "start=$s: $out"
done
