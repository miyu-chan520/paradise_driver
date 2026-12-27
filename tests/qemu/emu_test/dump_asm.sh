#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# dump the compiler output around the T3R asm blocks
set -e
HERE=$QROOT/emu_test
cd "$HERE"
bash extract_emu.sh >/dev/null
aarch64-linux-gnu-gcc -O2 -std=gnu11 -S -o /tmp/harness.s harness.c
for pat in 'add x3, x1, x2' 'orr x7, x1, x2, lsl #2' 'lsl x9, x1, #5' 'sbfiz x11, x1, #7, #19'; do
	echo "=== $pat ==="
	grep -n -B8 -A3 "$pat" /tmp/harness.s | head -30
done
