#!/bin/bash
# Native-execution differential gate for the shipped decoder + emulator.
#
# The emulator moved out of p3.c into p8.c (table-driven port) when the
# reference lifter was regenerated; ref_run.c is extracted from the shipped
# p8.c/decoder_core.c sources and diffs every case against ref/5.10.ko while
# executing the same instruction natively.  run_ref.sh is therefore the gate
# for the code that actually ships.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
exec bash "$HERE/run_ref.sh" "$@"
