#!/bin/bash
# Rebuild paradise.ko against the target kernel tree.
#
#   K=/path/to/kernel-tree [O=/path/to/build-output] scripts/rebuild.sh
#
# Environment:
#   K       target kernel source tree (required)
#   O       kernel build output dir (auto-detected from $K/out/* when unset)
#   STAGE   staging directory for module sources (default $HOME/pb)
#   WRAPDIR compiler/linker wrapper dir (default $HOME/pbwrap)
#   JOBS    parallel make jobs (default nproc)
#
# Steps:
#   1. scripts/gen_kernel_offsets.py "$K" -> src/generated_target_config.h
#   2. concatenate src/p1.c..p8.c into "$STAGE/paradise.c" and stage the
#      shared headers/cores + generated config + Makefile
#   3. kbuild modules with the wrapper CC/LD; writes "$STAGE/build.log"
#   4. report module hash, error count and driver-source warning count
set -euo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC="$HERE/src"
STAGE=${STAGE:-$HOME/pb}
WRAPDIR=${WRAPDIR:-$HOME/pbwrap}
JOBS=${JOBS:-$(nproc)}

if [ -z "${K:-}" ]; then
	echo "usage: K=/path/to/kernel-tree [O=build-dir] scripts/rebuild.sh" >&2
	exit 2
fi
[ -d "$K" ] || { echo "rebuild: no kernel tree: $K" >&2; exit 2; }

# 1. generate the target header (auto-detects the build output under $K/out)
gen_args=("$K")
[ -n "${O:-}" ] && gen_args+=(--build-dir "$O")
gen_out=$(mktemp)
python3 "$HERE/scripts/gen_kernel_offsets.py" "${gen_args[@]}" | tee "$gen_out"
O=$(sed -n 's/^build output  : //p' "$gen_out" | head -n 1)
rm -f "$gen_out"
[ -n "$O" ] && [ -d "$O" ] || { echo "rebuild: could not resolve kernel build output dir" >&2; exit 2; }

# 2. stage sources + generated header + Makefile
mkdir -p "$STAGE"
cat "$SRC/p1.c" "$SRC/p2.c" "$SRC/p3.c" "$SRC/p4.c" \
    "$SRC/p5.c" "$SRC/p6.c" "$SRC/p7.c" "$SRC/p8.c" > "$STAGE/paradise.c"
cp "$SRC/decoder_core.c" "$SRC/simd_port.c" "$SRC/ldst_lift.c" \
   "$SRC/emulate_insn_port.c" "$SRC/fp_simd_blob.h" \
   "$SRC/touch_core.h" "$SRC/hide_core.h" "$SRC/records_core.h" \
   "$SRC/touch_fallback.h" "$SRC/generated_target_config.h" \
   "$SRC/Makefile" "$STAGE/"

# 3. install the compiler/linker wrappers under WRAPDIR
mkdir -p "$WRAPDIR"
install -m 755 "$HERE/scripts/ccwrap.sh" "$WRAPDIR/ccwrap"
install -m 755 "$HERE/scripts/ldwrap.sh" "$WRAPDIR/ldwrap"
CC=${CC:-$WRAPDIR/ccwrap}
LD=${LD:-$WRAPDIR/ldwrap}

set +e
make -C "$K" O="$O" ARCH=arm64 \
	CC="$CC" LD="$LD" \
	CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}" \
	CROSS_COMPILE_ARM32="${CROSS_COMPILE_ARM32:-aarch64-linux-gnu-}" \
	M="$STAGE" -j"$JOBS" modules > "$STAGE/build.log" 2>&1
rc=$?
set -e

drv_errors=$(grep -cE "^$STAGE/[^:]+:[0-9]+:[0-9]+: error:" "$STAGE/build.log" || true)
drv_warnings=$(grep -cE "^$STAGE/[^:]+:[0-9]+:[0-9]+: warning:" "$STAGE/build.log" || true)
if [ "$rc" -ne 0 ]; then
	echo "BUILD FAILED (rc=$rc) driver_errors=$drv_errors driver_warnings=$drv_warnings" >&2
	grep -E "^$STAGE/[^:]+:[0-9]+:[0-9]+: (error|warning):" "$STAGE/build.log" | head -30 >&2 || true
	tail -30 "$STAGE/build.log" >&2
	exit "$rc"
fi
echo "BUILD OK driver_errors=$drv_errors driver_warnings=$drv_warnings"
echo "module : $STAGE/paradise.ko"
sha256sum "$STAGE/paradise.ko"
if [ "$drv_warnings" -ne 0 ]; then
	grep -E "^$STAGE/[^:]+:[0-9]+:[0-9]+: warning:" "$STAGE/build.log" | head -20
fi
