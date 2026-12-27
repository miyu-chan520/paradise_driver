#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Is the parallel crash flaky or tied to a worker?
cd $HOME/pb/emu_build
KO=$QROOT/ref/5.10.ko
for k in 1 2 3; do
	rm -f w*.log
	seq 0 15 | xargs -P 16 -I@ bash -c \
		'qemu-aarch64-static ./ref_run '"$KO"' ldiff 62500 $(( @ * 62500 )) > w@.log 2>&1'
	echo "run $k: $(grep -l 'signal 11' w*.log 2>/dev/null | tr '\n' ' ') $(awk '/mismatches/ {s+=$(NF-1)} END {print "mismatch_sum="s}' w*.log)"
done
