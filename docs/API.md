# paradise 4.9 — port notes

Target: **Linux 4.9.337, aarch64, exynos9810 (SM-N960N)**
Vermagic built against: `4.9.337-DS-ACK-V3.2.2-susfs2-N960N-EXT4-KSU SMP preempt mod_unload modversions aarch64`

## ABI ground truth

Two independent sources, cross-checked field by field:

1. `paradise_api.h` — the shipped client header (709 lines, `static_assert`s on
   every struct, `PARADISE_API_BINARY_NAME` symbol map for `libparadise_api.a`).
2. `libparadise_api.a` — disassembled with `objdump -dr`; every ioctl call site
   and every request buffer staged on the caller's stack was read back to the
   offset.

They agree. The port reproduces `paradise_api.h` exactly: request sizes, field
offsets, return-code semantics, and the opaque symbol names the library exports
(`p_f71738232233861b` = `get_pid`, `p_668648ae6071fb0a` = `read`,
`p_53cce3880e2ac65b` = `write`, … 45 of them).

`abi_checks()` in `p1.c` asserts the same invariants the client header does
(`sizeof(paradise_bp_record) == 848`, `offsetof(q) == 336`,
`sizeof(paradise_udp_packet) == 2088`, …, 18 checks), so a header drift on
either side fails at build time instead of on the device.

## Bootstrap (supercall)

```
syscall(142, 0x7a3b9c4d, 0x2f8e1d6b, 0, &fd);   /* nr 142 = reboot */
```

- `a0`/`a1` are compared as `u32` against the two magics; anything else is
  forwarded untouched to the real `sys_reboot` (so a wrong magic returns
  `-EINVAL`, it does not reboot).
- `a3` must be a valid `int __user *`; the driver installs the anon-inode fd and
  `put_user(fd, a3)`.
- The returned fd is an anon inode named `"[eventpoll]"`, so it blends into
  `/proc/<pid>/fd`.

`sys_reboot` is patched in place with a 4-word absolute island (`ldr x16,#8 ;
br x16 ; .quad hook`) and the displaced instructions are replayed from a
`module_alloc()` island. `aarch64_insn_patch_text()` handles RO text and
`stop_machine()`. The installer refuses to patch if any displaced word is
PC-relative — verified for `sys_reboot`, `filldir64`, `do_page_fault`,
`do_debug_exception` and `input_event+8` on this exact `vmlinux`.

## ioctl map (type `'W'` = 0x57, IPI family type `'I'` = 0x49)

| cmd | request | size | reply |
|-|-|-|-|
| `0xc0285709` | `{i32 pid; u32 pad; u64 addr; u64 buf; u64 size; u64 pa}` | 0x28 | `pa` = first resolved PA |
| `0xc028570c` | `{i32 pid; u32 pad; u64 buf; u64 addr; u64 size; u64 pa}` | 0x28 | — |
| `0xc008570d` | `{i32 pid; i32 alive}` | 8 | `alive` @4; **ioctl returns 0** even for a dead pid |
| `0xc104570b` | `{i32 pid @0; char name[256] @4}` | 0x104 | `pid` |
| `0xc120570a` | `{i32 pid; char name[256]; u64 base; u64 size; u32 name_len; u32 pad}` | 0x120 | `base`, `size` |
| `0xc0185713` | `{u64 bitmap; u64 size; u64 count}` | 0x18 | bitmap covers pid 0..65535, `size >= 8192` |
| `0xc0105715` | `{u32 enable; u32 mode; u32 x_bits; u32 y_bits}` | 0x10 | `mode` 0 → 3 (GYRO|UNCAL) |
| `0x8008571e` | `{i32 x_max; i32 y_max}` | 8 | panel raw `absinfo` maxima |
| `0x4018571f` | `{u32 cmd; u32 pad; u32 x; u32 y; u32 mask; u32 pad2}` | 0x18 | cmd 2/3/4 = down/move/up |
| `0xc0105738` | `{i32 pid; u32 pad; u64 out}` | 0x10 | main-thread ELF base |
| `0xc0105739` | `{i32 tid; u32 pad; u64 out}` | 0x10 | `tp_value` |
| `0xc020573a` | `{i32 tid; u32 pad; u64 lo; u64 hi; u32 algo; u32 pad}` | 0x20 | **`-ENOSYS`** |
| `0xc020573b` | same | 0x20 | **`-ENOSYS`** |
| `0xc008573c` | `{i32 tid; i32 target_tid}` | 8 | **`-ENOSYS`** |
| `0xc1985728` | `bp_config` | 0x198 | hwbp set |
| `0xc0045729` | ignored (arg not read) | 4 | hwbp remove |
| `0xc198572a` | `bp_config` | 0x198 | hwbp config out |
| `0xc018572b` | `{u32 pi; u32 si; u32 cap; u32 count; u64 records}` | 0x18 | records |
| `0xc360572c` | `{u32 pi; u32 ri; u8 pad[8]; bp_record}` | 0x360 | set record |
| `0xc004572d` | `{i32 point_index}` (`-1` = all) | 4 | clear records |
| `0xc1985746` | `bp_config` | 0x198 | ptebp set |
| `0xc0045747` | — | 0 | ptebp remove |
| `0xc1985748` | `bp_config` | 0x198 | ptebp config out |
| `0xc0185749` | records req | 0x18 | ptebp records |
| `0xc360574a` | setrec req | 0x360 | ptebp set record |
| `0xc004574b` | `{i32 point_index}` | 4 | ptebp clear |
| `0xc020574c` | `{u64 after; u64 newest; u32 cap; u32 count; u64 samples}` | 0x20 | coord ring |
| `0xc1985750` | `bp_config` | 0x198 | clonebp set |
| `0xc0045751` | — | 0 | clonebp remove |
| `0xc1985752` | `bp_config` | 0x198 | clonebp config out |
| `0xc0185753` | records req | 0x18 | clonebp records |
| `0xc3605754` | setrec req | 0x360 | clonebp set record |
| `0xc0045755` | `{i32 point_index}` | 4 | clonebp clear |
| `0xc1204901` | `{i32 tid; u32 pad; ipi_regs}` | 0x120 | GP snapshot |
| `0xc3404906` | `{i32 tid; u32 pad; ipi_fp_regs}` | 0x340 | GP + FP snapshot |
| `0xc0284902` | `{u32 tid; u32 op; u32 reg; u32 pad; u64 value; u64 pc; u32 ok; u32 pad2}` | 0x28 | op 1 = reg (0..30), op 2 = pc |
| `0x40104903` | `{u32 tid; u32 interval_us; u32 jitter_pct; u32 max_samples}` | 0x10 | start sampler |
| `0x00004904` | — | 0 | stop sampler |
| `0xc0184905` | `{u64 out; u32 capacity; u32 fetched; u32 dropped; u32 pad}` | 0x18 | fetch |
| `0x80484907` | `ipi_sampler_stats` | 0x48 | stats |

Port extras / 5.10 reference words (not in the original client ABI):
`0xc008570e` hide pid `{s32 pid; s32 remove}` → `do_hide_process`
(8-slot task + KGSL tables, reference `hide_core.h` semantics),
`0xc2045716` hide path `{char path[512]; s32 hide; s32 pad}`,
`0x4008571e` → `do_touch_init` (8-byte `{s32 x; s32 y}`, requires both ≥ 2),
`0x4010571f` → `do_touch_event` (16-byte `{u32 slot; s32 x; s32 y; u32 mask}`),
`0x00005720` → `touch_release_all` + clear screen axes,
`0x80885721` → `do_touch_get_status` (0x88-byte reference status snapshot).

### `bp_config` (408 bytes)

```
i32 tgid @0; u32 point_count @4; u64 num_brps @8; u64 num_wrps @16;
bp_point points[16] @24   /* stride 24: {u64 address; u32 type; u32 length;
                             u32 scope; u32 reserved} */
```

`type` 1..4 = READ / WRITE / READ_WRITE / EXECUTE; hwbp `length` 1..8;
ptebp and clonebp require `type == 4`, `length == 4`. ptebp `reserved` carries
one `PARADISE_PTEBP_POINT_COORD_*` bit.

### `bp_record` (848 bytes, 16-aligned)

```
u8 mask[18] @0; u8 pad0[6]; u64 hit_count @24; u64 pc @32; u64 lr @40;
u64 sp @48; u64 orig_x0 @56; i32 syscallno @64; u32 syscallno_padding @68;
u64 pstate @72; u64 x[30] @80..319; u32 fpsr @320; u32 fpcr @324;
u8 pad1[8] @328; u8 q[32][16] @336..847
```

Mask is 2 bits per register: `mask[reg >> 2]`, shift `((reg & 3) * 2)`.
Register numbering: 0 PC, 1 HIT_COUNT, 2 LR, 3 SP, 4 ORIG_X0, 5 SYSCALLNO,
6 PSTATE, 7..36 X0..X29, 37 FPSR, 38 FPCR, 39..70 Q0..Q31.

## Mechanisms, 4.9-specific

### Memory read / write

Page-table walk over the target's `mm->pgd` with **3 levels**
(`CONFIG_PGTABLE_LEVELS=3`, `VA_BITS=39`, `PGDIR_SHIFT=30`, `PMD_SHIFT=21`).
2 MB PMD blocks are resolved as a direct physical address for read/write;
`walk_ptep()` (the ptebp path) rejects block mappings because there is no PTE
to flip there. Non-resident pages fall through to `access_process_vm`, which
faults them in. Copies go through the linear alias with
`__arch_copy_to_user` / `__arch_copy_from_user` after `dc civac`.

### Hardware breakpoints

`register_user_hw_breakpoint()` with `PERF_TYPE_BREAKPOINT`, task-scoped per
`scope`, plus **`attr.sample_period = 1`**: 4.9's `perf_bp_event()` forwards to
`perf_swevent_event()`, which returns immediately when
`!is_sampling_event(event)` — with the default period of 0 the overflow handler
never runs and every hit is silently dropped. The config reply's
`num_brps`/`num_wrps` is decoded from `id_aa64dfr0_el1` at call time. Slot
records live in module memory; the first hit on a PC allocates the record and
increments `hit_count`, later hits merge into it and preserve the client's mask.

The **release** is the driver's job, not perf's. `breakpoint_handler()` /
`watchpoint_handler()` arm the single-step only when
`is_default_overflow_handler(bp)` is true; a custom overflow handler leaves
`step = 0`, the watched instruction is retried forever and the target never
advances (the record fills with hundreds of thousands of hits at one PC). The
overflow callback therefore performs the kernel's own sequence: clear the
enable bit of every **EL0** `DBGBCR`/`DBGWCR` slot this task owns
(`toggle_bp_registers(reg, DBG_ACTIVE_EL0, 0)` is static and absent from
kallsyms, so the registers are read-modify-written directly, same privilege
filter, same `isb`), set `debug_info.bps_disabled` / `wps_disabled`, then
`user_enable_single_step()`. Disabling the registers **before** the step is
what makes the step retire: with the watchpoint still enabled the stepped
access re-triggers instead of completing. `single_step_handler()` →
`reinstall_suspended_bps()` then re-enables the registers, clears the step and
returns 0, so no SIGTRAP is delivered.

### ptebp — page-table execute breakpoints

1. Install: set `PTE_UXN` on the target PTE (`walk_ptep`, so only 4 KB pages),
   then `flush_tlb_all()` — an ASID-scoped shootdown (`aside1is`) leaves a live
   line alone when the target is already running the page on another CPU, and a
   stale line is indistinguishable from "the arm did nothing".
2. First fetch from EL0 faults with EC `0x20`; the `do_page_fault` replacement
   matches at **page granularity** (the prefetcher decides which instruction in
   the stream reports the abort, so an exact-PC match both misses and livelocks
   the task on a present PTE), clears `PTE_UXN`, captures the record, calls
   `user_enable_single_step()` and returns **0** (handled) — no SIGSEGV.
3. `do_debug_exception` swallows the software-step completion. The ESR EC for
   "Software Step from a lower Exception level" is **`0x32`** — `0x36` does not
   exist, and matching the wrong constant was what let `single_step_handler()`
   run and `force_sig_info(SIGTRAP)` kill a task with no SIGTRAP handler. The
   hook now does what `reinstall_suspended_bps()` would do — re-enable the EL0
   debug registers, clear `bps_disabled`/`wps_disabled` and `suspended_step`,
   `user_disable_single_step()` — then re-arms every ptebp point of the process
   and returns handled.
4. Optional `reserved` bits 0..4 select a coordinate extractor. Each hit pushes
   a 48-byte sample into a 2048-entry ring with a monotonically increasing
   global `sequence`; `0xc020574c` drains samples with
   `sequence > after_sequence` and reports the newest sequence for the next
   call.

`force_capture` is set for coordinate points so X0..X29 and Q0..Q31 are
snapshotted on every hit regardless of the client's mask (the extractors read
them directly).

### clonebp — cloned-page execute breakpoints

The page holding the target instruction is cloned, `brk #0` (`0xd4200000`) is
patched at the point, and the PTE is repointed at the clone keeping its
attribute bits, followed by `flush_tlb_all()`. A missing level-3 entry is
resolved before that: the page is faulted in against the target's own `mm`
with `get_user_pages_remote()` and the walk is retried, so a page the target
has not touched yet is not mistaken for an unmapped one. A stale `PTE_UXN` left by a
ptebp arm is cleared first — the clone inherits the attribute bits, and a clone
that is non-executable faults before the injected `brk` can run. The `brk`
raises EC `0x3c`; the `do_debug_exception` replacement matches PC + scope,
records the hit, advances `regs->pc += 4` and returns handled. `bp_remove` puts
the original PTE back only if it still points at our clone — a remap that moved
on is left alone.

### IPI register / FP capture

`ipi_read_regs`: `smp_call_function_single(task_cpu(t), fn, &st, 1)`. The IPI
callback runs on the target CPU; if `current != task` it reports not-running,
otherwise it snapshots `task_pt_regs(current)` and requires user mode.

`ipi_read_fp_regs`: FP/SIMD is captured **inside the same IPI callback** by
direct inline asm (`stp qN, qN+1`), not by `kernel_neon_begin_partial()` — an
IRQ-context NEON section spills to the per-CPU hardirq buffer, which is not
addressable from a module. On an EL0 context no kernel NEON section is live, so
the registers hold the thread's user values; `fp_source = 1` (HARDWARE).
`-EOPNOTSUPP` when the target was not running in user mode at IPI time or the
system advertises SVE (`cpu_has_sve()`), matching the header's contract.

`ipi_sample_start` arms an hrtimer with interval (default 8333 µs, 100..1e6)
and jitter (0..50 %, applied as ±span/2 around the interval), snapshots into a
vring of `max_samples` (1..4096), counts attempts / valid / not_running /
invalid / send_errors / coalesced / overwritten, and stops automatically when
the target task exits. Fetch reports `fetched` and the accumulated `dropped`
(cumulative overwritten, reset on report).

Writes (`op 1` = GPR 0..30, `op 2` = PC, 4-byte aligned) go through the same
IPI path and set `ok` only when the write landed on a user-mode context.

### UDP capture

`nf_register_hook` on `NF_INET_LOCAL_IN`, IPv4 only. **LOCAL_IN runs before
`ip_local_deliver_finish()`**, so `skb->transport_header` is not positioned yet:
the UDP header is read with `skb_header_pointer()` at
`skb_network_offset() + iph->ihl * 4`, and the payload length is bounded by
`iph->tot_len` **and** by `skb->len` so a truncated skb cannot be over-read.
`skb_copy_bits()` handles nonlinear skbs.

Filtering: optional exact destination port after `bind`, and by `sk->sk_uid`
only when the target's UID is non-zero (`st->uid && sk && uid != st->uid`), so
a root target captures everything in its namespace.

Ring entries are 2088-byte packets (`payload @40`, max 2048 bytes); a packet
longer than `max_payload` is truncated and gets `flags bit0`
(`PARADISE_UDP_F_TRUNC`). `bind` resolves `target_fd` in the target process,
records `out_generation`/`out_cutover_ns`, and clears the queue on a change of
socket while keeping it on a repeat bind of the same socket. `read` returns up
to `max_count` (1..32) packets with `captured`, `overflow`, `generation`,
`cutover_ns`, and `out_flags` (bit0 running, bit1 exact-bound).

### gyro

`input_event` is detoured at **+8** — the first four instructions at +0 are
replayable but the island cannot reproduce the PC-relative `b.hi` at +4, so the
hook enters after the early `type > EV_MAX` guard and reproduces it itself.

The sensorhub on this device (Broadcom SSP + STMicroelectronics LSM6DSL)
publishes the gyro as the **input** node `interrupt_gyro_sensor`, reporting
`EV_REL` `REL_RX`/`REL_RY`/`REL_RZ`; `gyro_sensor` is an IIO node and never
appears in `input_dev_list`. Offsets are therefore added to
`REL_RX`/`REL_RY` (and, for a panel-style node, `ABS_RX`/`ABS_RY` and
`ABS_X`/`ABS_Y`), gated by `PARADISE_GYRO_MASK_*`; `mode` 0 → 3. The device is
found by a **case-insensitive substring** match on `module param
gyro_dev_name` (default `"gyro"`); if no name matches, a second pass picks the
node by capability — `EV_REL` plus `REL_RX`/`REL_RY`, preferring one that also
publishes `REL_RZ` — so a vendor rename cannot disable the surface. On failure
the driver dumps every `input_dev_list` entry with its `ev`/`rel`/`key` bits,
which is the only listing that settles the name question on a given build. The
hook is installed lazily on the first gyro ioctl so a late-probing device still
works, returning `-ENODEV` / `-ENOTSUPP` when absent.

### touch

Shipped client ABI (`0x8008571e` `w_touch_init`, `0x4018571f` 24-byte
`w_touch_req`) is unchanged. In addition, `touch_core.h` carries the exact
5.10 reference state machine: `0x4008571e` `do_touch_init`, `0x4010571f`
`do_touch_event` (`{u32 slot; s32 x; s32 y; u32 mask}`), `0x00005720`
`touch_release_all` + clear axes, `0x80885721` `do_touch_get_status`
(0x88-byte status). The read path is a register-preserving `insn_hook` on 4.9's
`sys_read(unsigned int fd, char __user *buf, size_t count)` (replacing the
reference's kprobe on 4.17+ `__arm64_sys_read(const struct pt_regs *)`,
absent on 4.9) plus a cloned `file_operations.read` evdev translator
(`touch_read_proxy`). The status
snapshot and capability gate read live `sec_ts_data` via `input_get_drvdata`
and `absinfo`, mapped onto the verified 5.10 capability-bit positions. See
`TOUCH_PORT.md`.

### hide

The 8-slot task table (`.bss+0x70..0x8c`) and 8-slot KGSL table
(`.bss+0x90..0xac`) plus `should_hide`, `filldir64_hook_work`,
`hide_task_install/remove/is_hidden/cleanup`, `hide_kgsl_install/remove/cleanup`
and `do_hide_process` come from shared pure core `hide_core.h` (verified
160k cases / 0 mismatches against live 5.10 symbols). `filldir64` is the 4.9
listing hook; `hide_path` keeps the 4.9 tmpfs mount + basename fallback.

### PAC

`PACGA`/`PACIA`/`bind_pacga` return `-ENOSYS`: Cortex-A73 is ARMv8.0, no
pointer authentication exists. The library treats that as `false`.

## modversions

`module_layout` is a real exported function, so its CRC is genksyms over
`struct module`. This tree emits `0x5ca6d758`, but the kernel on the device was
built from a tree/config whose `struct module` differs, so `insmod` aborts with
`disagrees about version of symbol module_layout` (`Exec format error`).

`check_version()` falls through to
`pr_warn_once("… no symbol version for …"); return 1;` when a symbol has **no**
matching `__versions` entry. `fix.sh --all` blanks the name of all **71**
entries, converting every hard CRC check into that accept-once branch;
`--strict` blanks only `module_layout`. Because the device's `struct module`
already disagrees, the other struct-backed CRCs are suspect too — `--all` is
the safe default.

## Module hiding

`list_del(&THIS_MODULE->list)` at init (disable with `hide_module_on_load=0`).
A hidden module cannot be found by `rmmod` — reboot to unload.

## Build

```sh
K=/path/to/exynos9810-kernel-3.2.2-susfs2 \
O=$K/out/N960N-enforcing-ksu-ext4 \
scripts/rebuild.sh
```

`rebuild.sh` runs `scripts/gen_kernel_offsets.py "$K"` to write
`src/generated_target_config.h`, concatenates `p1.c`…`p8.c` → `paradise.c` in
the staging dir (`$STAGE`, default `$HOME/pb`), installs the flag-stripping
wrappers `scripts/ccwrap.sh` / `ldwrap.sh` into `$WRAPDIR` (default
`$HOME/pbwrap`; they drop `-mllvm`, `-flto=thin`, `-plugin LLVMgold.so` and
map `-mcpu=exynos-m3` → `cortex-a73`), and builds with kbuild against the
target's `out/N960N-enforcing-ksu-ext4`. Vermagic comes out identical; struct
layouts come from the same headers. See `../README.md` for the full workflow
and expected hashes.

`ptest_all.c` is a separate userspace probe:
`aarch64-linux-gnu-gcc -O2 -static -o ptest_all ptest_all.c`.

## Verification status

- Builds clean: `paradise.ko` 950128 B, 83 `__versions` entries, modpost silent,
  vermagic `4.9.337-DS-ACK-V3.2.2-susfs2-N960N-EXT4-KSU SMP preempt mod_unload
  modversions aarch64`.
- `.sh` payloads round-trip byte-identical to the `.ko` they embed (checked by
  decoding the heredoc, not by trusting the emitter).
- Hook-target prologues verified against this `vmlinux` (no PC-relative word in
  the displaced 4 instructions).
- Test binary reports PASS/FAIL/SKIP for every command in the header, including
  end-to-end ptebp / clonebp / IPI / UDP-loopback probes, and now reports the
  trigger child's loop `progress n/8` so "no record" can be told apart from
  "the target never ran the instruction" or "it is spinning in a fault loop".

### On-device bring-up (probe run 1)

Loaded and answered 32 PASS / 4 FAIL / 2 SKIP. Everything below the breakpoint
layer was live: rw + PA resolution, `is_process_alive`, `get_pid`, module base,
`list_processes`, elf0/tpidr, touch `absinfo`, IPI regs + FP (`source =
hardware`), `write_reg`/`write_pc`, 150 IPI samples, UDP local capture with an
18-byte payload intact.

Three real faults, all now addressed in code:

- **hwbp captured nothing** — `attr.sample_period` was 0, and `perf_swevent_event()`
  drops the event before the overflow handler runs (see above). Fixed.
- **ptebp never trapped** — arm now flushes with `VMALLE1IS` instead of an
  ASID-scoped shootdown, and the fault handler matches per page instead of per
  word. Diagnostic prints (below) pin down the remaining cases on the next run.
- **clonebp answered `-EFAULT`** — a stale `PTE_UXN` from the ptebp test made
  the clone non-executable; it is cleared before the clone is built. A failed
  walk now dumps the three level entries it read.

### On-device bring-up (probe run 2)

30 PASS / 3 FAIL / 2 SKIP, no regression anywhere below the breakpoint layer
(bootstrap, rw + PA, list, IPI regs/FP/write/150 samples, UDP 18-byte payload,
touch `absinfo`). hwbp finally **recorded** — one merged record, 566 424 hits at
`0x401bb4` — but the child never advanced; ptebp armed and then died on signal
5; clonebp still answered `-EFAULT`; gyro still `-ENODEV`. All four root-caused:

- **hwbp fault loop** — records proved the overflow handler ran, so the missing
  half was the release: the kernel arms no step for a custom overflow handler.
  The callback now disables the EL0 debug registers and arms the step itself
  (see "Hardware breakpoints"). The 566 424 hits at one PC are the signature.
- **ptebp SIGTRAP** — the step-completion branch matched EC `0x36`, which is not
  an ESR class on this core; the real class is `0x32`, so the original handler
  ran and `send_user_sigtrap(TRAP_TRACE)` killed the child. Constant fixed, and
  the branch now performs the reinstall work rather than only clearing the step.
- **gyro `-ENODEV`** — the name did not match on this build. A capability pass
  (`EV_REL` + `REL_RX`/`REL_RY`, `REL_RZ` preferred) now backs the name lookup,
  and a failure dumps every input node with its bits.
- **clonebp `-EFAULT`** — only one path returns it (`walk_ptep` -> NULL). The
  request, the resolved `mm`, the PTE value and the three walk levels are now
  printed, so the next run names the level instead of the symptom.

### On-device bring-up (probe run 3, round 36)

Operator-reported with the round-36 build: `pcheck_all` 214 pass, no panic, no
reboot. Fail/skip counts and the `touch_status` line were not captured in the
report; anything that prints `FAIL` there should come back with the output.
This run also carries the exhaustive emulator fixes (see RUNBOOK §8) and the
sec_ts status producer.

### Bring-up diagnostics (what to grep in `dmesg`)

| line | meaning |
|---|---|
| `route: l3-translation=… l3-permission=… hooked-pgf=… hooked-dbg=…` | the symbols the abort dispatch table actually calls, next to the hooked ones (`%pS` names) |
| `ptebp armed <va>: pte now … (UXN set|NOT SET)` | whether the arm write landed in the live table |
| `pte bp hit pc=… fault=…` | a ptebp trap matched |
| `EL0 IA tgid=… addr=… esr=… pc=…: no page match` | an EL0 instruction abort reached the hook but no armed page owned it |
| `EL0 BRK tgid=… pc=…` / `EL0 step tgid=… pc=…` | clonebp `brk` and single-step completion reached the debug hook |
| `walk <tag> … L0/L1/L2 …` | a failed page walk: the exact entry that stopped it |
| `clonebp set tgid=… caller=… mm=… addr=…` | the clonebp request as the driver sees it (target mm and VA) |
| `clonebp pte … = … (pa …)` | the live PTE the clone is built from |
| `input[i] '…' ev=… rel=… key=…` | every registered input node, printed when the gyro lookup fails |
| `hwbp: point @… -> N event(s)` | per-point `register_user_hw_breakpoint` result |
