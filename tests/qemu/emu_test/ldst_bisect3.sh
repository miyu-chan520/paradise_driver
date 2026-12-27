#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Does the full-range crash reproduce?
cd $HOME/pb/emu_build
KO=$QROOT/ref/5.10.ko
for k in 1 2 3; do
	qemu-aarch64-static ./ref_run "$KO" ldiff 1000000 > full.log 2>&1
	echo "run $k exit=$? : $(tail -1 full.log)"
done
# same range, one process per 250k quarter
for s in 0 250000 500000 750000; do
	qemu-aarch64-static ./ref_run "$KO" ldiff 250000 $s > q.log 2>&1
	echo "quarter $s exit=$? : $(tail -1 q.log)"
done
