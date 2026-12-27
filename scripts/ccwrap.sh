#!/bin/bash
args=(); skip=0
for a in "$@"; do
  if [ $skip -eq 1 ]; then skip=0; continue; fi
  case "$a" in
    -mllvm) skip=1; continue ;;
    -mfloat-abi=hard|-fsplit-lto-unit|-fno-addrsig|-fmerge-all-constants) continue ;;
    --cuda-path=*|-aggressive-ext-opt|-slp-vectorize-hor-store|-adce-remove-loops) continue ;;
    -scalar-evolution-use-expensive-range-sharpening|-allow-unroll-and-jam) continue ;;
    -Wno-unknown-warning-option|-Wno-unused-command-line-argument) continue ;;
    -flto=thin|-flto=*|-flto|-fcolor-diagnostics|-fno-color-diagnostics) continue ;;
    -mcpu=exynos-m3) args+=("-mcpu=cortex-a73"); continue ;;
    -mtune=exynos-m3) args+=("-mtune=cortex-a73"); continue ;;
  esac
  args+=("$a")
done
exec aarch64-linux-gnu-gcc "${args[@]}"
