#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# -fanalyzer over the full harness TU, with a completion marker.
cd $HOME/pb/emu_build2 || exit 2
timeout 1200 aarch64-linux-gnu-gcc -O0 -fanalyzer -std=gnu11 -static -ffixed-x18 \
	-c ref_run.c -o /dev/null 2> analyzer.log
echo "analyzer rc=$?"
grep -c 'Wanalyzer' analyzer.log
