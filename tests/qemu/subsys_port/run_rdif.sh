#!/bin/bash
# Compatibility wrapper for record-engine differential modes.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
exec "$HERE/run_diff.sh" "${1:-get_records}" "${2:-100000}"
