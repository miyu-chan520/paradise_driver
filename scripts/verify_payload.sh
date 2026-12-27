#!/bin/bash
# Verify the flasher's embedded payload decodes byte-identically to the .ko.
# usage: scripts/verify_payload.sh <flasher.sh> <module.ko>
set -euo pipefail
if [ "$#" -ne 2 ]; then
	echo "usage: $0 <flasher.sh> <module.ko>" >&2
	exit 2
fi
sh=$1
ko=$2
tmp=$(mktemp "${TMPDIR:-/tmp}/payload_check.XXXXXX.ko")
trap 'rm -f "$tmp"' EXIT
awk '/base64 -d <<.__EMBEDDED_KO_B64__/{f=1; next} f && /^__EMBEDDED_KO_B64__$/{f=0} f' "$sh" | base64 -d > "$tmp"
a=$(sha256sum "$tmp" | cut -d' ' -f1)
b=$(sha256sum "$ko" | cut -d' ' -f1)
if [ "$a" = "$b" ]; then
	echo "BYTE_IDENTICAL $a"
else
	echo "MISMATCH embedded=$a module=$b"
	exit 1
fi
