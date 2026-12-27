#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Capture the reference's executed path for one simd word via qemu exec logging.
# Usage: simd_path.sh <word-hex>
# Prints one line per executed TB inside arm64_decode_simd as "<file-addr> +<size>".
set -e
W=${1:-00a00000}
B=$HOME/pb/emu_build
KO=$QROOT/ref/5.10.ko
cd "$B"
for i in 1 2 3 4 5; do
    if qemu-aarch64-static -d exec -D exec.log ./ref_run "$KO" s1 "$W" >/dev/null 2>&1; then
        echo "exec log ok (attempt $i)"
        break
    fi
    echo "qemu crashed under logging (attempt $i)"
done
python3 - <<'PY'
import re
FUNC = 0x21d54
tbs = []
for line in open('$HOME/pb/emu_build/exec.log'):
    m = re.search(r'\[([0-9a-f]+)/([0-9a-f]+)/', line)
    if m:
        tbs.append((int(m.group(2), 16), int(m.group(1), 16)))
ko = [(pc, sz) for pc, sz in tbs if 0x10000000 <= pc < 0x20000000]
if not ko:
    print('no .ko TBs found')
    raise SystemExit(1)
entry = ko[0][0]
for pc, sz in ko:
    print('%06x +%04x' % (FUNC + (pc - entry), sz))
PY
