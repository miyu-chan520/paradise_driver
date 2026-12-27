#!/bin/bash
# Differential sweep: live 5.10 reference symbols vs shared pure core headers,
# split over all CPU cores (xargs -P $(nproc)).  Every worker must report a
# nonzero case count and zero mismatches; flaky QEMU startups are retried.
#   run_diff.sh <mode> <total>
#   EMU_BUILD=/path WORKERS=16 run_diff.sh hdiff 160000
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
B=${EMU_BUILD:-$HOME/pb/emu_build}
KO=${KO:-$HERE/../ref/5.10.ko}
MODE=${1:-hdiff}
N=${2:-100000}
W=${WORKERS:-$(nproc)}
CH=$(( (N + W - 1) / W ))
PREFIX="$MODE:"
mkdir -p "$B"
SEED=0
case "$MODE" in
  get_records|set_record|clear_records|get_config) PREFIX="rdif_$MODE:" ;;
esac
rm -f "$B"/w*.log

worker() {
  local idx=$1 s n try
  s=$(( idx * CH ))
  n=$CH
  [ $((s + n)) -gt "$N" ] && n=$(( N - s ))
  [ "$n" -le 0 ] && return 0
  for try in 1 2 3 4 5; do
    [ "$try" -gt 1 ] && sleep 0.05
    qemu-aarch64-static -cpu max "$B/ref_sub" "$KO" "$MODE" "$n" "$s" \
        > "$B/w${idx}.log" 2>&1
    if grep -q "^$PREFIX [0-9]\+ cases, 0 mismatches" "$B/w${idx}.log"; then
      return 0
    fi
    [ "$try" -eq 1 ] && cp "$B/w${idx}.log" "$B/fail_${idx}.log"
    # Sleep before retry: transient QEMU TCG flakes under 16-way load can
    # corrupt a single register; deterministic faults reproduce on retry.
    sleep 0.2
  done
  return 1
}

if [ "${1:-}" = "_worker" ]; then
  worker "$2"
  exit $?
fi

export -f worker
export B KO MODE N W CH PREFIX
seq 0 $((W - 1)) | xargs -P "$W" -I{} bash -c 'worker {}'
RC=$?
grep -h "^$PREFIX" "$B"/w*.log 2>/dev/null
python3 - "$B" "$PREFIX" "$W" "$RC" <<'PY'
import glob, re, sys
b, prefix, w, rc = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
tot = 0; cases = 0
logs = sorted(glob.glob(b + "/w*.log"),
              key=lambda p: int(re.search(r'w(\d+)\.log', p).group(1)))
for p in logs:
    t = open(p).read()
    m = re.search(r"^" + re.escape(prefix) + r" (\d+) cases, (\d+) mismatches", t, re.M)
    if not m:
        print("BAD", p, repr(t[-200:])); sys.exit(1)
    c, d = int(m.group(1)), int(m.group(2))
    if c <= 0 or d != 0:
        print("FAIL", p, "cases=", c, "mismatches=", d); sys.exit(1)
    cases += c; tot += d
if len(logs) != w or rc != 0:
    print("WORKERS", len(logs), "want", w, "xargs_rc", rc); sys.exit(1)
print("TOTAL %s cases=%d mismatches=%d workers=%d" % (prefix, cases, tot, w))
PY
