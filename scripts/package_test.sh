#!/bin/bash
# Build the experimental flasher only: build/paradise_4.9_test.ko.sh, which
# loads the module with hwbp_raw=1.  All outputs go under build/ (ignored).
#
#   scripts/package_test.sh
#
# Environment:
#   SRC_KO    raw module to package (default ${STAGE:-$HOME/pb}/paradise.ko)
#   BUILD_DIR output dir (default <repo>/build)
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD_DIR:-$HERE/build}
STAGE=${STAGE:-$HOME/pb}
SRC=${SRC_KO:-$STAGE/paradise.ko}
mkdir -p "$BUILD"
[ -f "$SRC" ] || { echo "no module: $SRC (run scripts/rebuild.sh first)" >&2; exit 3; }
cp "$SRC" "$BUILD/paradise.test.ko.raw"

python3 - "$BUILD/paradise.test.ko.raw" "$BUILD/paradise.test.ko" <<'PY'
import sys, struct
src, dst = sys.argv[1], sys.argv[2]
d = bytearray(open(src,'rb').read())
e_shoff = struct.unpack_from('<Q', d, 0x28)[0]
es = struct.unpack_from('<H', d, 0x3a)[0]
en = struct.unpack_from('<H', d, 0x3c)[0]
si = struct.unpack_from('<H', d, 0x3e)[0]
sh = [struct.unpack_from('<IIQQQQIIQQ', d, e_shoff+i*es) for i in range(en)]
so = sh[si][4]
def nm(x):
    e = d.index(b'\0', so+x); return d[so+x:e].decode()
done = 0
for v in sh:
    if nm(v[0]) != '__versions': continue
    off, size = v[4], v[5]
    for k in range(size//64):
        eo = off + k*64
        name = bytes(d[eo+8:eo+64]).split(b'\0')[0].decode(errors='replace')
        if name:
            d[eo+8] = 0; done += 1
open(dst,'wb').write(d)
print("modversions entries blanked:", done)
PY

KO="$BUILD/paradise.test.ko"
OUT="$BUILD/paradise_4.9_test.ko.sh"
ver=$(aarch64-linux-gnu-readelf -p .modinfo "$KO" | grep -o 'vermagic=.*' | sed 's/vermagic=//')
{
  printf '#!/bin/sh\n'
  printf '# Paradise 4.9 raw-hwbp backend - self-extracting module for %s\n' "$ver"
  cat <<'HEADER'
# target: exynos9810 / SM-N960N, Linux 4.9.337
# run:  su -c "sh ./paradise_4.9_test.ko.sh"
# Embedded .ko - run: sh ./SCRIPT.sh (no separate .ko file needed)
set -e
TMP=$(mktemp)
trap "rm -f \"$TMP\"" EXIT INT TERM
base64 -d <<'__EMBEDDED_KO_B64__' > "$TMP"
HEADER
  base64 -w 76 "$KO"
  cat <<'FOOTER'
__EMBEDDED_KO_B64__
COLOR_GREEN=$(printf '\033[0;32m')
COLOR_RED=$(printf '\033[0;31m')
RESET_SEQ=$(printf '\033[0m')
set +e
ERROR_MSG=$(insmod "$TMP" 2>&1)
INSMOD_STATUS=$?
set -e
if [ $INSMOD_STATUS -eq 0 ]; then
    echo "${COLOR_GREEN}内核模块加载成功${RESET_SEQ}"
    dmesg | tail -50 | grep -i paradise || true
else
    echo "${COLOR_RED}驱动加载失败${RESET_SEQ}"
    echo "$ERROR_MSG"
    dmesg | tail -50 | grep -i paradise || true
    exit 1
fi
FOOTER
} > "$OUT"
chmod +x "$OUT"
sha256sum "$BUILD/paradise.test.ko.raw" "$KO" "$OUT"
