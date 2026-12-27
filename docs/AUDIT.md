# On-device panic audit — 4.9 kernel-space ABI vs 5.10 reference

Target: `paradise_4.9_test.ko.sh` `9fe53051be7184a02ce2ddd417a835a09c383e7829fc4654d55b186f05181762`
Kernel: Linux 4.9.337 aarch64 (`$K`, `$O` = `out/N960N-enforcing-ksu-ext4`)

## Root cause 1 — 216 KiB kernel heap overwrite in `records_core.h`

The 5.10 reference's `do_hwbp_clear_records` clears a `0x35000`-byte record
array embedded at `point+0x50` (point stride `0x35030`, `used` at `point+0x40`).
The 4.9 port stores records in a separate `vzalloc(848 * 256)` = `0x35000`
buffer at `struct pbp_point.recs`, and `struct pbp_point` is ~`0x50` bytes.
`rc_do_clear_records()` still executed:

```c
rc_zero((u8 *)pv.point + RC_REC_OFFSET, 0x35000);
*(u32 *)((u8 *)pv.point + 0x40) = 0;
```

with `pv.point = &s->pt[i]` for **all 16 points** on every `P_HWBP_CLEAR` /
`P_PTE_CLEAR` / `P_CLONE_CLEAR`, overwriting ~216 KiB past the ~1.3 KiB
`struct pbp_set` and into adjacent slab memory — an instant kernel panic on
the first clear command (even with no breakpoints armed).

Fix: `struct rc_ops` gained `clear_point(ctx, pv)`. `records_core.h` now calls
the adapter; `ref_sub.c` reproduces the exact 5.10 `point+0x50` write (0
differential mismatches), while `p5.c:rc_clear_point()` zeroes `p->recs`
(`0x35000`) and resets `p->used`.

## Root cause 2 — 5.10 syscall ABI on a 4.9 `sys_read` hook

4.9 source (`fs/read_write.c:579`, `include/linux/syscalls.h:585`,
`System.map`: `ffffff8008262980 T sys_read`) defines:

```c
SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)
```

There is no `__arm64_sys_read(const struct pt_regs *)` wrapper (4.17+).
`p3.c` looked up `"__arm64_sys_read"` and installed `touch_read_hook_fn(struct pt_regs *regs)`,
which dereferenced `regs->regs[0]` — i.e. the fd integer treated as a
`pt_regs *` — and called `orig(regs)` after clobbering x0..x18 in C. Even
when the symbol exists (backported kernel), that is an immediate data abort on
the next `read()`; on the stock 4.9 tree the lookup returns NULL and touch
init fails with `-ENOENT`.

Fix: `tc_register_hook` resolves `sys_read`; a naked assembly entry
`paradise_read_hook_entry` saves x0..x18 + x30 (176-byte aligned frame), calls
`touch_read_pre_handler_c(unsigned int fd, char __user *, size_t)`, restores
the exact register file and branches to `g_read_hook.tramp` (which replays the
4 non-PC-relative prologue words of `sys_read` verified from `vmlinux`).
The C pre-handler short-circuits unless the hook is active, `fd >= 0` and
`current_uid() == 1000`.

## Root cause 3 — `mutex_lock()` handed the wrong object by two core adapters

- `p5.c`: `rc_lock/rc_unlock` passed `ops->ctx` (`struct pbp_set *`) straight
  to `mutex_lock()`, so the first `P_HWBP_RECS` / `P_PTE_RECS` /
  `P_CLONE_RECS` locked `s->pt[0].cfg.address` as if it were a `struct mutex`,
  corrupting point 0 and panicking. Fixed to `mutex_lock(&s->lock)`.
- `p2.c`: `g_hc_ops.ctx` is NULL, but `hc_lock` passed `ops->ctx` to
  `mutex_lock()` → NULL dereference on the first `P_HIDE_PROC`. Fixed with
  dedicated per-table callbacks binding `&g_hide_task_lock`,
  `&g_hide_kgsl_lock`, `&g_hide_inline_lock`.

## Root cause 4 — unresolved / unsupported relocations on the device loader

- `__visible void touch_read_pre_handler_c(...)` keeps the exact global
  symbol referenced by `paradise_read_hook_entry`'s asm `bl`; as `static`,
  LTO internalized it and left `U touch_read_pre_handler_c` in the `.ko`.
- The device's 4.9.218 module loader rejects `R_AARCH64_ADR_PREL_PG_HI21`
  (RELA 275) / `R_AARCH64_ADD_ABS_LO12_NC` (277). The hook's `adrp` was
  replaced by an `R_AARCH64_ABS64` (257) literal load, so `.rela.text`
  contains only 257 and 283 — every undefined symbol resolves in System.map.

## Additional 4.9 kernel-space faults fixed

| Fault | Location | Fix |
|---|---|---|
| `input_event(NULL, ...)` when `st->touch_dev != g_touch_dev` | `p3.c:tc_input_event` | guard `g_touch_dev`, always pass the resolved device |
| `copy_from_user()` pointed at a kernel-stack event | `p3.c:touch_inject_raw` | `g_tc_ops_k` with `tc_copy_kernel` memcpy hook |
| 5.10 `struct evdev` offset `priv+48+32` dereferenced on 4.9 | `touch_core.h:tc_touch_read_proxy` | injected `tc_ops.dev_from_file`: 5.10 offset only in `ref_sub.c`, `g_touch_dev` in `p3.c` |
| `INIT_WORK` + op addresses re-run on every `P_TOUCH_INIT` | `p3.c:touch_init` | moved to `touch_early_init()` at module init (`p7.c`) |
| `d_path()` called on an fd with NULL dentry/mnt | `p3.c:tc_pre_fget` | check `fd < 0`, `f_path.dentry && f_path.mnt` |

## uaccess / offset audit

- `p7.c`, `p1.c`, `p5.c`, `p2.c`, `hide_core.h`, `records_core.h`,
  `touch_core.h`: every `__user` argument is copied with `copy_from_user` /
  `copy_to_user` / `get_user` / `put_user` / `__arch_copy_*` (extable-covered).
  No direct `__user` dereference in the new integration.
- `p2.c` uses only 4.9 header fields (`current->pid`, `p->pid`, `t->comm`,
  `mm->mmap_sem`, `mm->arg_start/end`, `vma->vm_file->f_path.dentry->d_name.name`).
- `p3.c` `sec_ts_data` fields verified against
  `drivers/input/touchscreen/sec_ts/sec_ts.h` in `$K` (`power_status`,
  `input_closed`, `touch_count`, `input_dev`, `SEC_TS_STATE_POWER_ON`).
- `CONFIG_ARM64_PAN` / `CONFIG_ARM64_SW_TTBR0_PAN` are unset in this 4.9
  config (`CONFIG_HARDENED_USERCOPY=y` is set); the panic was a slab
  overwrite plus syscall ABI mismatch, not a PAN fault.

## Verification

- `gcc -fanalyzer` (exact kernel flags, `-std=gnu89`): 0 errors, 0 driver warnings.
- `make -j$(nproc)` with `-Wall -Wextra`: 0 errors, 0 driver warnings
  (6 kernel-header warnings only).
- Live 5.10 differential (`ref/5.10.ko` under `qemu-aarch64-static -cpu max`,
  16 workers): 12 modes × 160,000 cases = 1,920,000 cases, 0 mismatches.
- Decoder/emulator gate (`emu_test/run.sh`): 1,000,000 cases, 16 workers, 0.

## Release build artifacts (SHA-256)

Reproduced from this tree with `scripts/rebuild.sh` (4.9.337 exynos9810 tree,
`STAGE=/home/bo/pb`) and `scripts/package_test.sh`:

- `build/paradise.test.ko.raw` (= `/home/bo/pb/paradise.ko`) `a9e4c0662b98fdd47537e495dba316b1c429fdc0bf83a05a77a2f9d6db7de2b3`
- `build/paradise.test.ko` `fbe617d7944b850c0a71f926bf718367a63f9fd6d07647883f572fcade2dc737` (`BYTE_IDENTICAL`)
- `build/paradise_4.9_test.ko.sh` `d19ecf877034dc79ecf5764f049b149698c76a2e8aca19c816988e91044afe08`
- release reference untouched: `paradise.ko` `0dc520f9c9fadce499f5b3c4e4e1a5ff1fe6704ab13fca1e20438a2c52e32802`,
  `paradise_4.9.ko.sh` `5826b255132a8334409614c9f2488ae1ef5c415e4c03887db11acdf691417d68`

Intermediate bring-up artifacts recorded during this audit:
`paradise_4.9_test.ko.sh` `25b3deb7271cb8ea0608ab9e1206596672c897b2b2fb52c8221c752deb976373`,
`paradise.test.ko` `e164d01b40d85b684a86ebcf5c4220792f03785a9a437f5d1f231d449224085e`,
`paradise.ko` `b716b88c7ea418f12a29cdd85fbe37e53f49613189b13101137e0caa6fed2b64`,
`pcheck_all` `a62cf8b129ca3d7fcadd8ea28751f15dec4737ac161e95aa053ca3fc1bb58b57`,
`ptest_all` `dd0f4f7da133f891968dcddbce6dfd7ec20986340b1f40d5455dd67f645c00dc`.
