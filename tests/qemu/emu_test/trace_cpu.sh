#!/bin/bash
# last guest cpu state before the crash
set -e
set +e
qemu-aarch64-static -d cpu -D /tmp/qemu_cpu /tmp/emu_dbg > /dev/null 2>&1
echo "exit=$?"
tail -45 /tmp/qemu_cpu
