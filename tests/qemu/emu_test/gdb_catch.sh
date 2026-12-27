#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Catch the SIGILL in ref_dbg under the qemu gdbstub and print a backtrace.
# usage: gdb_catch.sh <mode> <word>
B=${EMU_BUILD:-$HOME/pb/emu_build}
H=$QROOT
cd "$B"
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_run ref_run.c
EMU_NO_CATCH=1 qemu-aarch64-static -g 1234 ./ref_run "$H/ref/5.10.ko" "$1" "$2" &
QPID=$!
sleep 1
timeout 90 gdb-multiarch -q -batch ./ref_run \
    -ex "target remote :1234" \
    -ex "handle SIGILL stop print" \
    -ex "continue" \
    -ex "bt" \
    -ex "info registers pc x0 x1 x30 sp" 2>&1 | tail -30
kill $QPID 2>/dev/null
