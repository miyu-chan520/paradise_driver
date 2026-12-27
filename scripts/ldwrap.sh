#!/bin/bash
args=(); skip=0
for a in "$@"; do
  if [ $skip -eq 1 ]; then skip=0; continue; fi
  case "$a" in
    -mllvm) skip=1; continue ;;
    -m) skip=1; continue ;;          # vendor LTO passes "-m llvm"
    -plugin) skip=1; continue ;;     # binutils LTO plugin, not used here
    --thinlto-cache-dir=*) continue ;;
    -plugin-opt=*|--lto-*|-flto*) continue ;;
  esac
  args+=("$a")
done
exec aarch64-linux-gnu-ld "${args[@]}"
