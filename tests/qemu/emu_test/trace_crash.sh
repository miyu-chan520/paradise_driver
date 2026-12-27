#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# catch the guest pc where the harness dies, without gdb
set -e
HERE=$QROOT/emu_test
cd "$HERE"
bash extract_emu.sh >/dev/null
aarch64-linux-gnu-gcc -O2 -std=gnu11 -g -static -o /tmp/emu_dbg harness.c bitfield_sweep.o
set +e
qemu-aarch64-static -d in_asm -D /tmp/qemu_trace /tmp/emu_dbg > /tmp/emu_dbg.out 2>&1
echo "exit=$?"
tail -40 /tmp/qemu_trace
echo '--- last stdout ---'
tail -5 /tmp/emu_dbg.out
