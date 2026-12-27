#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Run e2 on a list of words and print the last line of each result.
cd $HOME/pb/emu_build2 || exit 2
KO=$QROOT/ref/5.10.ko
for w in "$@"; do
	printf '%s ' "$w"
	qemu-aarch64-static ./ref_run "$KO" e2 "$w" 2>/dev/null | tail -1
done
