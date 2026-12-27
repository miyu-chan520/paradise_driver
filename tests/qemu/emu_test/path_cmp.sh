#!/bin/bash
HERE=$(cd "$(dirname "$0")" && pwd); QROOT=$(cd "$HERE/.." && pwd)
# Compare the reference's executed instruction order (qemu exec log) with the
# lifted C's executed order (prints injected at address comments) for one word.
# usage: path_cmp.sh <dis-file> <func-start-hex> <func-size-hex> <lifted.c> <mode> <word>
set -e
DIS=$1
FUNC=$2
SIZE=$3
L=$4
MODE=$5
W=$6
B=${EMU_BUILD:-$HOME/pb/emu_build_pc}
H=$QROOT
KO=$H/ref/5.10.ko
mkdir -p "$B"
cd "$B"

# lifted path: print at every address comment, run one harness call
python3 - "$L" <<'PY'
import re, sys
out = []
for ln in open(sys.argv[1]).read().splitlines():
    out.append(ln)
    m = re.match(r'^\t/\* ([0-9a-f]+) \*/$', ln)
    if m:
        out.append('\tfprintf(stderr, "A %s\\n", "%s");' % (m.group(1), m.group(1)))
open('lift_dbg.c', 'w').write('\n'.join(out) + '\n')
PY
cp "$H/emu_test/ref_run.c" ref_dbg.c
cp "$H/emu_test/simd_port.c" "$H/emu_test/ldst_lift.c" "$H/emu_test/emulate_insn_port.c" .
sed -i "s|#include \"$(basename "$L")\"|#include \"lift_dbg.c\"|" ref_dbg.c
aarch64-linux-gnu-gcc -O2 -std=gnu11 -w -static -ffixed-x18 -o ref_dbg ref_dbg.c

# reference path: one call under qemu exec logging (the lifted prints also
# land in the trace, but the .ko window isolates the reference TBs)
qemu-aarch64-static -d exec -D exec.log ./ref_dbg "$KO" "$MODE" "$W" \
	>/dev/null 2>lifted.trace || true
for i in 1 2 3 4 5 6 7 8; do
	if grep -q '\[[0-9a-f]*/1[0-9a-f]*/' exec.log 2>/dev/null; then
		break
	fi
	qemu-aarch64-static -d exec -D exec.log ./ref_dbg "$KO" "$MODE" "$W" \
		>/dev/null 2>lifted.trace || true
done
grep '^A ' lifted.trace | cut -c3- > lifted.path

python3 - "$DIS" "$FUNC" "$SIZE" <<'PY'
import re, sys
dis, func, size = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16)
ins = {}
for line in open(dis):
    m = re.match(r'\s*([0-9a-f]+):\t[0-9a-f]+ \t(\S+)(.*)$', line)
    if m:
        ins[int(m.group(1), 16)] = (m.group(2), m.group(3).strip())
tbs = []
for line in open('$HOME/pb/emu_build_pc/exec.log'):
    m = re.search(r'\[([0-9a-f]+)/([0-9a-f]+)/', line)
    if m:
        tbs.append(int(m.group(2), 16))
ko = [t for t in tbs if 0x10000000 <= t < 0x20000000]
if not ko:
    raise SystemExit('no .ko TBs in exec.log')
base = ko[0] - func
tbs = [t - base for t in ko if base + func <= t < base + func + size]
order = []
for t in tbs:
    a = t
    while a in ins:
        order.append(a)
        mn = ins[a][0]
        if mn in ('b', 'bl', 'br', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz') or mn.startswith('b.'):
            break
        a += 4
ref = ['%x' % x for x in order]
my = [l.strip() for l in open('$HOME/pb/emu_build_pc/lifted.path') if l.strip()]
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
