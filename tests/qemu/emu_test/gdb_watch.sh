#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Find who writes a byte of the emulator register file: watchpoint under the
# qemu gdbstub and backtrace the writer.
# usage: gdb_watch.sh <word>
B=${EMU_BUILD:-$HOME/pb/emu_build2}
H=$QROOT
cd "$B"
ADDR=$(aarch64-linux-gnu-nm ./ref_run | awk '/ g_emu_regs$/{print $1}')
WATCH=$(printf '0x%x' $((16#$ADDR + 31)))
qemu-aarch64-static -g 1234 ./ref_run "$H/ref/5.10.ko" e2 "$1" &
QPID=$!
sleep 1
timeout 240 gdb-multiarch -q -batch ./ref_run \
    -ex "target remote :1234" \
    -ex "handle SIGSEGV nostop noprint pass" \
    -ex "handle SIGILL nostop noprint pass" \
    -ex "handle SIGBUS nostop noprint pass" \
    -ex "handle SIGTRAP nostop noprint pass" \
    -ex "watch *(unsigned char*)$WATCH" \
    -ex "continue" \
    -ex "bt" \
    -ex "info registers pc x0 x1 x8 x9 x10 x22" 2>&1 | tail -25
kill $QPID 2>/dev/null
