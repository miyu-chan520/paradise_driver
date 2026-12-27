# Touch proxy port — 5.10 reference → 4.9 sec_ts

Status: complete. The reference state machine, status producer, read-path
pre-handler and evdev read proxy are implemented in shared pure core
`touch_core.h`, compiled verbatim into both the 4.9 driver (`p3.c`) and the
live reference differential harness (`subsys_port/ref_sub.c`). All 8 touch
modes pass 160,000 cases × 16 workers with 0 mismatches against the live
5.10 symbols. On-device verification is the remaining step (device not
attached to this bench).

## Reference facts (5.10 driver, verified from disassembly/relocs)

- `g_touch_status` lives at `.bss+0x298`, size `0x88`. `do_touch_get_status`
  (0x25908) is a mutex-protected `memcpy` of it into a stack buffer followed by
  `copy_to_user`; it returns 0 on success, `-EINVAL` for a NULL arg.
- Producers: `touch_read_pre_handler` (0x24610) writes the buffer.
  `do_touch_event` (0x25474) only **reads** it: `+0x00` is the "active" gate
  (event injection answers `-EAGAIN` while it is 0) and `+0x58..+0x64` are the
  raw x/y range used to scale injected coordinates.
- `touch_release_all` (0x25a30) does **not** touch the status buffer (an
  earlier note said it zeroed it; the relocations show it only owns
  `g_touch_slots`, `g_touch_current_slot` and `g_touch_input_dev`).
  `paradise_touch_exit` (0x25b8c) zeroes all `0x88` bytes under the mutex.
- The pre-handler is the `pre_handler` of a kprobe the proxy installs on
  `__arm64_sys_read` (`g_touch_read_kprobe`, `.bss+0x210`, 136 B =
  `sizeof(struct kprobe)`; the string at `.rodata+0x8d2` is
  `__arm64_sys_read`). It gates on the fd resolving to a `/dev/input/` device,
  `current_cred()->uid == 1000`, and then on vendor-driver state.
- `touch_read_proxy` (0x24ab0) is the cloned `file_operations.read`; it keeps
  the original at `g_touch_orig_read` (`.bss+0x440`) and the cloned fops at
  `g_touch_proxy_fops` (`.bss+0x320`).

## g_touch_status field map (0x88 bytes)

Offsets are relative to `g_touch_status`; every one is from an annotated
store in the reference (relocation + register trace), not a guess.

| offset | width | reference value / source |
|---|---|---|
| +0x00 | u32 | `1` — set on a successful read-path snapshot |
| +0x04 | u32 | `1000` — constant (`str x9 = 1 \| 0x3e8 << 32`) |
| +0x08 | char[64] | `d_path()` of the reader's fd, e.g. `/dev/input/eventN` |
| +0x48 | char[16] | comm of the reading process (`current->comm`, task+0x790 in that kernel) |
| +0x58 | s32 | raw x min — 8-byte pair load from the vendor struct |
| +0x5c | s32 | raw x max |
| +0x60 | s32 | raw y min |
| +0x64 | s32 | raw y max |
| +0x68 | u32 | capability byte 0 (vendor bits, see below) |
| +0x6c | u32 | capability byte 1 |
| +0x70 | u32 | capability byte 4 |
| +0x74 | u32 | state: 0 ok, 2 name/path reject, 3 path reject, 4 caps reject, 5 busy |
| +0x78 | u32 | never referenced |
| +0x7c | u32 | reject counter for state 2 |
| +0x80 | u32 | reject counter for state 3 |
| +0x84 | u32 | reject counter for state 4 |

## Vendor fields the 5.10 proxy reads

`[ts+40]` bit 3 and bit 1; `[ts+88]` bits 10 and 5; `[ts+152]` bits
47, 48, 53, 54, 57, 58; `[ts+344]` (pointer; when NULL the raw range fields
are zeroed, when non-NULL ints at `+1276`/`+1280` and `+1300`/`+1304` are the
x and y range pairs).

The capability bytes stored at `+0x68/+0x6c/+0x70` are bits 47, 57 of
`[ts+152]` and bit 10 of `[ts+88]`. The gate that must pass first is
`[ts+40]` bit 3, `[ts+152]` bits 47, 53, 54, 57, and (`[ts+88]` bit 10 or
bit 5); `[ts+40]` bit 1 gates as `reject reason=btn_touch`. The two ratelimited
reject messages are `reason=caps` and `reason=btn_touch`, so the bits are
vendor capability/state flags. **Their exact names are not recoverable from
the reference binary** (the 5.10 sec_ts source is not on disk, and the 4.9 /
y771 headers are a different generation), so the 4.9 port substitutes the
driver state those checks gate on rather than inventing a bit identity.

An earlier note listed `[ts+0x790]` as a vendor name string. It is
`current->comm`: the pointer comes from `mrs x21, sp_el0` and the pre-handler
also reads `[x21+0x780] -> uid` for its uid==1000 gate and prints both as
`uid=%u comm=%s`.

## 4.9 mapping (implemented)

`touch_core.h` binds directly onto the reference layout at `.bss+0x100`
(`struct tc_state`, exact offsets checked by the differential harness). The
4.9 driver provides `tc_ops`/`tc_pre_ops`: mutexes, `copy_from_user`/
`copy_to_user`, `input_event`, register-preserving asm `insn_hook` on 4.9
`sys_read(unsigned int fd, char __user *, size_t)` (replacing
the reference's kprobe, since `CONFIG_KPROBES` is unset), workqueue and
cloned `file_operations.read`. The read-path view converts live `sec_ts_data`
power/input/touch state into the verified reference capability-bit gate
positions and fills raw axes from `absinfo[ABS_MT_POSITION_X/Y]`.

Offsets come from the vendor header itself: `p1.c` includes `sec_ts.h` from
`$(srctree)/drivers/input/touchscreen/sec_ts`, so the layout is the source
tree's, never mirrored by hand. `ref/build_ts_off.sh` derives the printed
values from a throwaway module built against the same `out/` tree
(`power_status @0x344`, `input_closed @0x324`, `touch_count @0x330`,
`coord[] @0x48` with `sizeof(struct sec_ts_coordinate) == 0x20`,
`input_dev @0x28`, `plat_data @0x40`).

The sec_ts_data pointer is reached without any offset: the vendor driver
calls `input_set_drvdata(dev, ts)` (`sec_ts.c:2156`), so
`input_get_drvdata(touch input_dev)` is `ts`, checked against
`ts->input_dev == dev`.

| status | 5.10 reference producer (shared core) | 4.9 kernel-object source |
|---|---|---|
| +0x00 | `1` on proxy install | `input_get_drvdata(g_touch_dev)` and `ts->input_dev == dev` |
| +0x04 | `1000` | constant |
| +0x08 | `d_path()` of the reader's fd | `d_path(&file->f_path, ...)` |
| +0x48 | `current->comm` of reader | `current->comm` |
| +0x58 / +0x5c | raw x min/max | `absinfo[ABS_MT_POSITION_X]` |
| +0x60 / +0x64 | raw y min/max | `absinfo[ABS_MT_POSITION_Y]` |
| +0x68 | caps bit 47 | `1` (bit 47 always set by 4.9 caps adapter) |
| +0x6c | caps bit 57 | `1` (bit 57 always set by 4.9 caps adapter) |
| +0x70 | caps bit 10 | `ts->touch_count > 0` |
| +0x74 | state 0 ok, 2 name, 3 path, 4 caps, 5 busy | same |
| +0x7c / +0x80 / +0x84 | reject counters | same |

The shared core is the exact reference decoder for `do_touch_init` (0x241b4),
`do_touch_event` (0x25474), `touch_release_all` (0x25a30),
`do_touch_destroy` (0x259d8), `do_touch_get_status` (0x25908),
`paradise_touch_exit` (0x25b8c), `touch_stop_read_workfn` (0x245c8),
`touch_read_pre_handler` (0x24610) and `touch_read_proxy` (0x24ab0).

Wire ABI: keep shipped `P_TOUCH_INIT 0x8008571e` / `P_TOUCH 0x4018571f`
(24-byte `w_touch_req`). Reference words are `0x4008571e` → `do_touch_init`,
`0x4010571f` → `do_touch_event` (16-byte `{u32 slot; s32 x; s32 y; u32 mask}`),
`0x00005720` → `touch_release_all` + clear screen axes,
`0x80885721` → `do_touch_get_status` (`0x88` bytes).

## Hook target on 4.9 (located, not used by this build)

`sec_ts_read_event()` in `drivers/input/touchscreen/sec_ts/sec_ts.c:913`
(fed by `sec_ts_irq_thread()`), reporting through `ts->input_dev` with
`ABS_MT_POSITION_X/Y`, `ABS_MT_PRESSURE`, `ABS_MT_TOUCH_MAJOR/MINOR`,
`BTN_TOUCH`. It is `static`, but function symbols are in kallsyms, so it is
resolvable by name and hookable with the branch-island method. Its state
source is `struct sec_ts_data` (`coord[]`, `touch_count`, `touched[]`,
`power_status`). Kept as the option if a live per-event feed is ever needed;
the status snapshot does not require it.

## Next steps

1. On device: run `pcheck_all` and confirm the `touch_status` line
   (`active=1`, `rate=1000`, `path=/dev/input/eventN`, `comm=pcheck_all`,
   `raw=[0,max_x]x[0,max_y]`, `state=0`, reject counters 0).
2. With a finger on the panel, re-run and confirm `live` follows
   `touch_count` and `powered/open` stay 1.
3. If a live per-event feed is ever needed, bind `sec_ts_read_event` with the
   branch-island hook and extend the same buffer.
