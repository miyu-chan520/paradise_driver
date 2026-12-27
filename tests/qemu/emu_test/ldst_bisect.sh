#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Find the crashing case index by chunked runs.
cd $HOME/pb/emu_build
KO=$QROOT/ref/5.10.ko
for s in $(seq 0 100000 900000); do
	out=$(qemu-aarch64-static ./ref_run "$KO" ldiff 100000 $s 2>&1 | tail -1)
	echo "start=$s: $out"
done
