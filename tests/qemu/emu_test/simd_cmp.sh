#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Compare the reference's executed instruction order with the lifted C for one
# simd word.  The reference path comes from qemu exec logging; the lifted path
# from prints injected at every address comment in the lifted file.
# Usage: simd_cmp.sh <word-hex> [disassembly-file]
set -e
W=${1:-00a00000}
DIS=${2:-$QROOT/ref/dis_arm64_decode_simd.txt}
B=$HOME/pb/emu_build
H=$QROOT
KO=$H/ref/5.10.ko
cd "$B"

# 1. reference path: one reference call under qemu exec logging
for i in 1 2 3 4 5 6 7 8 9 10; do
    qemu-aarch64-static -d exec -D exec.log ./ref_run "$KO" s1 "$W" >/dev/null 2>&1 && break
    echo "qemu crashed under logging (attempt $i)"
done

# 2. lifted path: print at every address comment, run one lifted call
cp "$H/emu_test/simd_port.c" .
python3 - <<'PY'
import re
out = []
for ln in open('simd_port.c').read().splitlines():
    out.append(ln)
    m = re.match(r'^\t/\* ([0-9a-f]+) \*/$', ln)
    if m:
        out.append('\tprintf("A %s\\n", "%s");' % (m.group(1), m.group(1)))
open('simd_port_dbg.c', 'w').write('\n'.join(out) + '\n')
PY
cp "$H/emu_test/ref_run.c" ref_dbg.c
sed -i 's|#include "simd_port.c"|#include "simd_port_dbg.c"|' ref_dbg.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_dbg ref_dbg.c
qemu-aarch64-static ./ref_dbg "$KO" m1 "$W" | grep '^A ' | cut -c3- > lifted.path

# 3. reconstruct the reference's executed instruction order and compare
python3 - "$DIS" <<'PY'
import re, sys
dis = sys.argv[1]
ins = {}
for line in open(dis):
    m = re.match(r'\s*([0-9a-f]+):\t[0-9a-f]+ \t(\S+)(.*)$', line)
    if m:
        ins[int(m.group(1), 16)] = (m.group(2), m.group(3).strip())
tbs = []
for line in open('$HOME/pb/emu_build/exec.log'):
    m = re.search(r'\[([0-9a-f]+)/([0-9a-f]+)/', line)
    if m:
        tbs.append(int(m.group(2), 16))
ko = [t for t in tbs if 0x10000000 <= t < 0x20000000]   # the .ko mapping
if not ko:
    raise SystemExit('no .ko TBs in exec.log')
base = ko[0] - 0x21d54          # first .ko TB is the function entry
lo, hi = base + 0x21d54, base + 0x23f34
tbs = [t - base for t in ko if lo <= t < hi]
order = []
for t in tbs:
    a = t
    while a in ins:
        order.append(a)
        mn = ins[a][0]
        if mn in ('b', 'bl', 'br', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz') or mn.startswith('b.'):
            break
        a += 4
open('$HOME/pb/emu_build/ref.path', 'w').write('\n'.join('%x' % x for x in order) + '\n')
ref = ['%x' % x for x in order]
my = [l.strip() for l in open('$HOME/pb/emu_build/lifted.path') if l.strip()]
n = min(len(ref), len(my))
for i in range(n):
    if ref[i] != my[i]:
        print('first divergence at index %d' % i)
        print('ref:', ' '.join(ref[max(0, i - 8):i + 8]))
        print('my :', ' '.join(my[max(0, i - 8):i + 8]))
        sys.exit(0)
print('common prefix (%d) all equal; ref len %d, my len %d' % (n, len(ref), len(my)))
print('ref tail:', ' '.join(ref[n:n + 12]))
print('my  tail:', ' '.join(my[n:n + 12]))
PY
