#!/bin/bash
# Pull the marked emulator regions out of p3.c and p8.c into emu_extract.h.
# The markers are the source of truth: the harness always tests the code that
# actually ships in the driver, never a copy.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
DRIVER_SRC=$(cd "$HERE/../../../src" && pwd)
SRC=$DRIVER_SRC/p3.c
P8=$DRIVER_SRC/p8.c
OUT=${OUT:-$HERE}
mkdir -p "$OUT"
if [ "$OUT" != "$HERE" ]; then
	cp "$HERE/fp_simd_blob.h" "$OUT/fp_simd_blob.h"
fi
OUTFILE=$OUT/emu_extract.h
{
	echo '/* generated from p3.c + p8.c by extract_emu.sh - do not edit */'
	awk '/@EMU-FP-BEGIN@/{f=1;next} /@EMU-FP-END@/{f=0} f' "$SRC"
	echo
	awk '/@EMU-IO-BEGIN@/{f=1;next} /@EMU-IO-END@/{f=0} f' "$SRC"
	echo
	awk '/@EMU-CORE-BEGIN@/{f=1;next} /@EMU-CORE-END@/{f=0} f' "$SRC"
	echo
	cat "$DRIVER_SRC/decoder_core.c"
	echo
	awk '/@EMU-HELPERS-BEGIN@/{f=1;next} /@EMU-HELPERS-END@/{f=0} f' "$P8"
	echo
	echo '#include "fp_simd_blob.h"'
	cat "$HERE/simd_port.c"
	cat "$HERE/ldst_lift.c"
	cat "$HERE/emulate_insn_port.c"
	echo
	awk '/@EMU-BIND-BEGIN@/{f=1;next} /@EMU-BIND-END@/{f=0} f' "$P8"
	echo
	awk '/@EMU-BP-BEGIN@/{f=1;next} /@EMU-BP-END@/{f=0} f' "$P8"
} > "$OUTFILE"
echo "-> $OUTFILE ($(wc -l < "$OUTFILE") lines)"
