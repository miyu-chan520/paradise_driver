# paradise-4.9

Kernel driver source and verification harness for the **Paradise** ARM64
driver: a kernel read/write, hide, touch proxy, hardware/PTE breakpoint,
IPI and UDP-capture module for Samsung Exynos 9810 (`SM-N960N`) on Linux
**4.9.337**, with the shared logic differentially verified against the
original **5.10** reference module.

The driver is assembled from eight source slices (`src/p1.c`..`src/p8.c`)
into a single translation unit (`paradise.c`) at build time. Target-kernel
differences (symbol names, page-table levels, syscall ABI, missing
vendor headers, kernel APIs) are selected by a generated header produced
from the target kernel tree. No C source edits are required per kernel.

## Repository layout

```
README.md
.gitignore
src/
  p1.c .. p8.c            driver source slices (concatenated in order)
  paradise.c              assembled single-TU source = cat p1.c .. p8.c
  decoder_core.c          generated instruction-decoder core (from extract_core.py)
  emulate_insn_port.c     lifted instruction emulator
  ldst_lift.c             lifted load/store decoder
  ldst_port.c             copy of the lifted load/store decoder
  simd_port.c             lifted SIMD/FP decoder
  fp_simd_blob.h          FP/SIMD data tables
  touch_core.h            shared pure touch state machine / read proxy core
  hide_core.h             shared pure hide-decision core
  records_core.h          shared pure breakpoint-record core
  touch_fallback.h        generic input_dev touch path (kernels without sec_ts.h)
  Makefile                kbuild module makefile
scripts/
  gen_kernel_offsets.py   inspect target kernel tree -> src/generated_target_config.h
  rebuild.sh              generate config, stage sources, build module
  package_test.sh         strip __versions -> build/paradise_4.9_test.ko.sh
  verify_payload.sh       compare flasher payload against build/paradise.test.ko
  extract_core.py         extract decoder core from the verified harness
  ccwrap.sh / ldwrap.sh   compiler/linker wrappers for vendor clang/LTO flags
tests/
  client/                 pcheck_all.c, ptest_all.c device probes
  qemu/emu_test/          decoder/emulator differential harness (ref_run.c)
  qemu/subsys_port/       kernel-subsystem differential harness (ref_sub.c)
  qemu/ref/5.10.ko        original 5.10 reference module (test oracle)
  qemu/ref/paradise.ko    original release module (reference)
  qemu/ref/lift.py        mechanical asm -> C lifter used to produce the port
docs/
  RUNBOOK.md, AUDIT.md, API.md, TOUCH_PORT.md, dec_port/NOTES.md
```

`src/generated_target_config.h` and `build/` are generated artifacts and are
ignored by git.

## Architecture

- **Single-TU driver.** `scripts/rebuild.sh` concatenates `src/p1.c` through
  `src/p8.c` into `$STAGE/paradise.c`. The slices are laid out at fixed global
  line numbers; new portability branches are kept behind generated `PARADISE_*`
  macros and `#line` resets so the 4.9 code path compiles byte-identically to
  the reference 4.9 build (same source positions in DWARF info).
- **Generated target config.** `scripts/gen_kernel_offsets.py` reads the
  target tree's `.config`, `include/generated/autoconf.h`, `System.map`, driver
  headers (`sec_ts.h` when present) and compiles a small `offsetof()` probe
  module through the target's own kbuild. It emits:
  - page-table geometry/flags: `VA_BITS`, `PGTABLE_LEVELS`, `KPROBES`, `PAN`,
    `CFI_CLANG`, `SHADOW_CALL_STACK`, `MODVERSIONS`, `SVE`, `PAC`, `BTI`,
    `UAO`, `CLANG_LTO`;
  - ABI selections: `SYSCALL_WRAPPER` (`__arm64_sys_read` vs `sys_read`),
    `REBOOT_WRAPPER` (`__arm64_sys_reboot` vs `sys_reboot`), GUP argument
    style, `mmap_lock` vs `mmap_sem`, 2-arg `access_ok`, `synchronize_sched`
    vs `synchronize_rcu`, kprobe-based `kallsyms_lookup_name` fallback,
    netfilter hook API, `call_single_data`, `thread.uw.tp_value`,
    `mm_trace_rss_stat` signature, `sched/mm.h`, `local_dbg_save/restore`
    debug mask;
  - `PARADISE_HAVE_SEC_TS` / `PARADISE_SEC_TS_HEADER` and generic touch
    fallback via `touch_fallback.h` when no vendor `sec_ts.h` exists;
  - selected symbol names as same-length `P_*` string macros (so source
    columns and the 4.9 reference layout stay unchanged);
  - `offsetof()` constants for `task_struct`, `cpu_context`, `input_dev`, and
    optional `sec_ts_data` fields.
- **Kernel compatibility shims.** The generated macros select branches in
  `p2.c` (kprobe lookup, `mmap_lock` aliases, `synchronize_rcu`, netfilter
  wrapper, `call_single_data` alias, `tp_value` alias, GUP macro), `p3.c`
  (syscall wrapper signature and generic touch path), `p4.c` (rss-stat
  signature), `p7.c` (2-arg `access_ok`, reboot wrapper, PAC implementation on
  `CONFIG_ARM64_PTR_AUTH` kernels, `-ENOSYS` on 4.9/A73). On a 4.9 target all
  compat branches compile out and the original code is used.
- **5.10 reference parity.** `p8.c` carries the table-driven decoder and
  lifted emulator; `touch_core.h`, `hide_core.h` and `records_core.h` are
  shared verbatim between the driver and the differential harness that loads
  the tracked `tests/qemu/ref/5.10.ko` oracle under QEMU.

## 8-subsystem parity matrix

All differential gates run the live 5.10 reference module (`tests/qemu/ref/5.10.ko`)
under `qemu-aarch64-static -cpu max`, split over 16 workers, and compare
against the exact shared core / lifted code shipped in this tree.

| # | Subsystem | 5.10 reference | 4.9 implementation | Differential gate (16 workers) |
|---|-----------|----------------|--------------------|--------------------------------|
| 1 | filldir64 hide decision | `filldir64_hook_work` | `hide_core.h` included by `p2.c` | `hdiff`: 160,000 cases, 0 mismatches |
| 2 | Process + KGSL hiding / `should_hide` / `do_hide_process` | `hide_task_*`, `hide_kgsl_*`, `should_hide`, `do_hide_process` | `hide_core.h` included by `p2.c` | `hide`: 160,000 cases, 0 mismatches |
| 3 | Touch state machine (init/event/status/release/destroy/exit) | `do_touch_init`, `do_touch_event`, `touch_release_all`, `do_touch_get_status`, `paradise_touch_exit`, `touch_stop_read_workfn` | `touch_core.h` included by `p3.c` | `tdiff`, `tinit`, `tstatus`, `texit`: 160,000 each, 0 mismatches |
| 4 | Touch read pre-handler | `touch_read_pre_handler` | `touch_core.h` + `p3.c` insn hook | `tpre`: 160,000 cases, 0 mismatches |
| 5 | evdev read proxy / translator | `touch_read_proxy` | `touch_core.h` + `p3.c` cloned fops | `tproxy`: 160,000 cases, 0 mismatches |
| 6 | Breakpoint record engine (hwbp/PTE/clonebp) | `do_hwbp_get_records`, `do_hwbp_set_record`, `do_hwbp_clear_records`, `do_hwbp_get_config` | `records_core.h` included by `p5.c` | `get_records`, `set_record`, `clear_records`, `get_config`: 160,000 each, 0 mismatches |
| 7 | Instruction decoder stack | `arm64_decode_insn`, `_branch`, `_bit_masks`, `_ldst`, `_data_processing_immediate`, `_data_processing_register`, `_simd` | `p8.c` + `decoder_core.c` | `emu_test` `mdiff`/`bdiff`/`diff`/`sdiff`/`ldiff`/`pdiff`/`ddiff`: 1,000,000 words each, 0 mismatches |
| 8 | Instruction emulator + lifted LDST/SIMD | `my_emulate_insn`, lifted LDST/SIMD bodies | `p8.c` + `emulate_insn_port.c`, `ldst_lift.c`, `simd_port.c` | `ediff`: 100,000 cases, 0 mismatches; `llift`/`sdiff`: 1,000,000, 0 mismatches |

Subsystems 1–6: **12 modes × 160,000 = 1,920,000 cases, 0 mismatches**.
Decoder/emulator gates: **1M-word/multi-mode sweeps, 0 mismatches**.
The 45-command ioctl ABI (`p7.c`) and structure-size asserts (`p1.c`) match
the client header/library; the 4.9 on-device verification remains the
operator's step.

## Step-by-step build and verification

### 1. WSL2 / Ubuntu environment

On Windows, use WSL2 with Ubuntu 22.04. Create `%UserProfile%\.wslconfig`:

```ini
[wsl2]
memory=16GB
processors=16
swap=8GB
```

Install packages inside WSL:

```sh
sudo apt update
sudo apt install -y build-essential bc bison flex libssl-dev libelf-dev \
  python3 git rsync cpio device-tree-compiler \
  gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu qemu-user-static
```

Verify the cross compiler:

```sh
aarch64-linux-gnu-gcc --version
qemu-aarch64-static --version
```

### 2. Prepare the target kernel tree

For the SM-N960N / Exynos 9810 target, use the 4.9.337 kernel tree
(`exynos9810-kernel-3.2.2-susfs2`) with its out-of-tree build output
(`out/N960N-enforcing-ksu-ext4`). The tree must contain:

- `System.map`
- `.config`
- `include/generated/autoconf.h`
- `arch/arm64/include/` headers
- vendor `drivers/input/touchscreen/sec_ts/sec_ts.h` (optional; without it
  the generator selects the generic `input_dev` touch fallback)

If the tree has not been configured/built, run its normal `make` (or at
least `make ... modules_prepare`) so the generated headers, `System.map`
and `.config` exist.

For a 5.10 cross-check, a vanilla tree works:

```sh
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O=$O defconfig
# enable MODULES, MODVERSIONS, KPROBES, KALLSYMS, KALLSYMS_ALL,
# DEBUG_INFO, ARM64_PTR_AUTH, ARM64_PAN, ARM64_SVE
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O=$O -j16 vmlinux
```

### 3. Generate the target configuration

```sh
K=/path/to/exynos9810-kernel
O=$K/out/N960N-enforcing-ksu-ext4

python3 scripts/gen_kernel_offsets.py "$K"
# or explicitly:
python3 scripts/gen_kernel_offsets.py "$K" --build-dir "$O"
```

This writes `src/generated_target_config.h` with symbols, ABI switches,
struct offsets and compatibility flags for the selected tree. If `O` is
omitted the script auto-detects `$K/out/*`; `O=...` in the environment is
also honored. Do not hand-edit the generated header.

### 4. Build the module

```sh
K=/path/to/exynos9810-kernel O=$K/out/N960N-enforcing-ksu-ext4 scripts/rebuild.sh
```

`rebuild.sh` regenerates the config, concatenates `src/p1.c`..`p8.c` into
`$STAGE/paradise.c` (default `$STAGE=$HOME/pb`), stages headers/cores and
`Makefile`, installs `scripts/ccwrap.sh` / `ldwrap.sh` into
`$WRAPDIR` (default `$HOME/pbwrap`), runs kbuild and reports driver errors
and driver-source warnings. The exact 4.9 reference module was built with
the staging path `/home/bo/pb`; use `STAGE=/home/bo/pb` if reproducing the
reference hashes on another user account.

Expected 4.9 raw module:

```
a9e4c0662b98fdd47537e495dba316b1c429fdc0bf83a05a77a2f9d6db7de2b3  /home/bo/pb/paradise.ko
```

The build must report `BUILD OK driver_errors=0 driver_warnings=0`. Warnings
originating from target kernel headers are counted separately and are not
driver warnings.

### 5. Package and verify the test flasher

```sh
scripts/package_test.sh
scripts/verify_payload.sh build/paradise_4.9_test.ko.sh build/paradise.test.ko
```

`package_test.sh` copies `$STAGE/paradise.ko` to
`build/paradise.test.ko.raw`, blanks the `__versions` entries into
`build/paradise.test.ko` (the device's `struct module` CRC differs), and
embeds it as `build/paradise_4.9_test.ko.sh`. All outputs stay under
`build/` (ignored by git).

Expected payload verification for the 4.9 build:

```
BYTE_IDENTICAL fbe617d7944b850c0a71f926bf718367a63f9fd6d07647883f572fcade2dc737
```

### 6. QEMU 16-core differential verification

The harnesses need `qemu-aarch64-static` and an AArch64 cross gcc. Use a
native WSL directory for build/log output (`EMU_BUILD`, default
`$HOME/pb/emu_build`).

Subsystems (shared cores vs live 5.10 reference symbols):

```sh
bash tests/qemu/subsys_port/build_ref_sub.sh

WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh hdiff       160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh hide        160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh tdiff       160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh tinit       160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh tstatus     160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh texit       160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh tpre        160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh tproxy      160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh get_records 160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh set_record  160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh clear_records 160000
WORKERS=16 bash tests/qemu/subsys_port/run_diff.sh get_config  160000
```

Each must print `TOTAL <mode> cases=160000 mismatches=0 workers=16`.
`run_rdif.sh <mode> <total>` is a compatibility wrapper.

Decoder / emulator:

```sh
WORKERS=16 bash tests/qemu/emu_test/run_ref.sh mdiff 1000000
WORKERS=16 bash tests/qemu/emu_test/run_ref.sh bdiff 1000000
WORKERS=16 bash tests/qemu/emu_test/run_ref.sh diff  1000000
WORKERS=16 bash tests/qemu/emu_test/run_ref.sh sdiff 1000000
WORKERS=16 bash tests/qemu/emu_test/run_ref.sh ldiff 1000000
WORKERS=16 bash tests/qemu/emu_test/run_ref.sh pdiff 1000000
WORKERS=16 bash tests/qemu/emu_test/run_ref.sh ddiff 1000000
WORKERS=16 bash tests/qemu/emu_test/run_ref.sh llift 1000000
WORKERS=16 bash tests/qemu/emu_test/run_ref.sh ediff 100000
```

`run_ref.sh` prints per-worker logs and a final `workers=16 cases=... total_mismatches=0`.
The tracked reference blobs are:

```
tests/qemu/ref/5.10.ko     202c98dacc1450a5f3938d7006fa3e3d78ac42478494e0b0e0f4d8c121c90a3a
tests/qemu/ref/paradise.ko 0dc520f9c9fadce499f5b3c4e4e1a5ff1fe6704ab13fca1e20438a2c52e32802
```

### 7. Device test (operator, after build)

The earlier device baseline is documented in `docs/AUDIT.md` and
`docs/RUNBOOK.md`. This release tree does not reflash or retest a device;
when testing on an attached SM-N960N:

```sh
adb push build/paradise_4.9_test.ko.sh /data/local/tmp/
adb shell su -c "sh /data/local/tmp/paradise_4.9_test.ko.sh"
```

Success is `内核模块加载成功` plus `[paradise] ready` in dmesg. The module
removes itself from the module list at load, so **reboot before loading a
second copy**; do not stack probes in one boot. Build and push the client
probes in `tests/client/` (`pcheck_all`, `ptest_all`) with the AArch64
cross compiler and run them under `su` as described in `docs/RUNBOOK.md`.

## Compatibility summary

| Target property | 4.9.337 exynos9810 (reference) | 5.10 vanilla cross-check |
|---|---|---|
| `sys_read` hook | `sys_read(unsigned int, char __user *, size_t)` | `__arm64_sys_read(const struct pt_regs *)` |
| `sys_reboot` hook | `sys_reboot(u64,u64,u64,u64)` | `__arm64_sys_reboot(const struct pt_regs *)` |
| `kallsyms_lookup_name` | exported | kprobe-based lookup fallback |
| Page-table walk | 3 levels, VA_BITS=39 | generic 4-level walk, VA_BITS=48 |
| `mm->mmap_sem` | `mmap_sem` | `mmap_lock` alias |
| `access_ok` | `(type, addr, size)` | 2-arg `(addr, size)` |
| Netfilter hook | `nf_register_hook` | `nf_register_net_hook(&init_net, ...)` |
| `call_single_data` | `struct call_single_data` | `struct __call_single_data` alias |
| `thread.tp_value` | direct field | `thread.uw.tp_value` alias |
| `mm_trace_rss_stat` | `(member, count, delta)` | `(mm, member, count)` |
| Touch layout | vendor `sec_ts.h` | generic `input_dev` fallback (`touch_fallback.h`) |
| PAC ioctls | `-ENOSYS` (Cortex-A73, ARMv8.0) | APGA/APIA/APGAKEY helpers under `CONFIG_ARM64_PTR_AUTH` |
| `local_dbg_save/restore` | arm64 irqflags | compat macro: same `mrs daif` / `msr daifset,#8` inline asm on 5.10 |

Build outputs and packaged flashers belong under `build/`; do not commit
generated `.ko`, `.o`, `.mod.c`, `Module.symvers`, `modules.order`, or
`*.ko.sh` files.
