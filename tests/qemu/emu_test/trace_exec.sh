#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# last guest translation blocks executed before the crash
set -e
HERE=$QROOT/emu_test
cd "$HERE"
set +e
qemu-aarch64-static -d exec -D /tmp/qemu_exec /tmp/emu_dbg > /dev/null 2>&1
echo "exit=$?"
tail -25 /tmp/qemu_exec
