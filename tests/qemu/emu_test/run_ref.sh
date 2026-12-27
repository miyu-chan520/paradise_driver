#!/bin/bash
# Build ref_run on the native WSL filesystem and run it there.
#
#   run_ref.sh mdiff|bdiff|diff [total]   split the corpus over all cores
#   run_ref.sh bone <hexword>             single-word branch diff
#   run_ref.sh <hexword> ...             decode dump
#
# WORKERS=n overrides the core count.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
B=${EMU_BUILD:-$HOME/pb/emu_build}
mkdir -p "$B"
cp "$HERE/ref_run.c" "$HERE/simd_port.c" "$HERE/ldst_lift.c" "$HERE/emulate_insn_port.c" "$HERE/fp_simd_blob.h" "$B/"
aarch64-linux-gnu-gcc -O2 -std=gnu11 -Wall -Wextra -static -ffixed-x18 \
	-o "$B/ref_run" "$B/ref_run.c"
KO=$HERE/../ref/5.10.ko
MODE=${1:-diff}

case "$MODE" in
mdiff|bdiff|diff|ldiff|pdiff|ddiff|sdiff|llift|ediff)
	N=${2:-1000000}
	W=${WORKERS:-$(nproc)}
	CH=$(( (N + W - 1) / W ))
	rm -f "$B"/w*.log
	seq 0 $((W - 1)) | xargs -P "$W" -I@ bash -c '
		qemu-aarch64-static "$1" "$2" "$3" "$4" $(( @ * $4 )) \
			> "$5/w@.log" 2>&1
	' _ "$B/ref_run" "$KO" "$MODE" "$CH" "$B" || true
	# qemu-aarch64-static occasionally dies of SIGSEGV under parallel
	# load without the guest seeing a fault (no case index, never
	# reproduces in serial).  Retry a worker that gave no verdict
	# once, serially: a real fault reproduces with its CRASH line.
	for k in $(seq 0 $((W - 1))); do
		if ! grep -q 'mismatches' "$B/w$k.log" 2>/dev/null; then
			printf 'retry worker %d: ' "$k"
			qemu-aarch64-static "$B/ref_run" "$KO" "$MODE" "$CH" \
				$((k * CH)) > "$B/w$k.log" 2>&1 || true
			tail -1 "$B/w$k.log"
		fi
	done
	grep -hE 'TIMEOUT|CRASH|^DIFF|^MDIFF|^BDIFF' "$B"/w*.log | head -20 || true
	grep -ho '[0-9][0-9]* mismatches' "$B"/w*.log | awk '{ s += $1 }
	     END { printf "workers=%d cases=%d total_mismatches=%d\n", NR, NR*'"$CH"', s }'
	;;
*)
	exec qemu-aarch64-static "$B/ref_run" "$KO" "$@"
	;;
esac
