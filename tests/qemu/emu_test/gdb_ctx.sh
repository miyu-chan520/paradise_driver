#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Inspect the reference's context register at one instruction (ko base is
# fixed at 0x10000000 in this harness).
# usage: gdb_ctx.sh <file-addr> <reg> <word>
B=${EMU_BUILD:-$HOME/pb/emu_build2}
H=$QROOT
A=$1
R=$2
W=$3
cd "$B"
qemu-aarch64-static -g 1234 ./ref_run "$H/ref/5.10.ko" e2 "$W" &
QPID=$!
sleep 1
timeout 180 gdb-multiarch -q -batch ./ref_run \
    -ex "target remote :1234" \
    -ex "handle SIGSEGV nostop noprint pass" \
    -ex "handle SIGILL nostop noprint pass" \
    -ex "handle SIGBUS nostop noprint pass" \
    -ex "handle SIGTRAP nostop noprint pass" \
    -ex "break *0x1000$A" \
    -ex "continue" \
    -ex "info registers x12 x19 $R" \
    -ex 'x/2gx $x19' 2>&1 | tail -12
kill $QPID 2>/dev/null
