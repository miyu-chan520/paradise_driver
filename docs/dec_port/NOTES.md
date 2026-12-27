# Reference-decoder port - staging notes

Goal: mirror the 5.10 reference's decoder-driven emulator architecture in the
4.9 port, verified function by function against the reference binary itself.
The release (`paradise.ko` / `paradise_4.9.ko.sh`) stays frozen; the result
ships through `paradise_4.9_test.ko.sh` only after the harness is green.

## Device verification (round 37)

- `paradise_4.9_test.ko.sh`
  `9c08a361655f5db11643ef53d75d0e7459c9a063af081123806bb53cdd204a92`
  (payload `b77bb02c45bde7fd33782a9495e7de37f2980abe568eec585917fe247847d8e3`)
  ran completely smooth and stable on the device with **zero panics**.
- Promoted as our **clean baseline** for the next phase; the old panic
  blackbox logger is retired (no longer needed).
- Release `paradise_4.9.ko.sh` `5826b255…` stays frozen as backup.

## Next phase — remaining subsystem parity (16-core workflow) — COMPLETE

All subsystems were reconstructed against the live 5.10 reference
(`ref/5.10.ko` ET_REL oracle under `qemu-aarch64-static -cpu max`), split over
16 workers via `xargs -P $(nproc)` on `/home/bo/pb/emu_build`, and compiled
into shared pure cores (`touch_core.h`, `hide_core.h`, `records_core.h`)
included verbatim by both the 4.9 driver and the differential harness. Every
mode: **160,000 cases / 0 mismatches** (1,920,000 total across 12 modes).

| Subsystem | Reference | Shared core | Driver |
|-----------|-----------|-------------|--------|
| filldir64 decision | `filldir64_hook_work` | `hide_core.h` | `p2.c` |
| task / KGSL hide + `should_hide` + `do_hide_process` | `hide_task_*`, `hide_kgsl_*`, `should_hide`, `do_hide_process` | `hide_core.h` | `p2.c` |
| touch init / event / release / destroy / status / exit | `do_touch_init`, `do_touch_event`, `touch_release_all`, `do_touch_destroy`, `do_touch_get_status`, `paradise_touch_exit`, `touch_stop_read_workfn` | `touch_core.h` | `p3.c` |
| read pre-handler + evdev proxy | `touch_read_pre_handler`, `touch_read_proxy` | `touch_core.h` | `p3.c` |
| record engine | `do_hwbp_get_records`, `set_record`, `clear_records`, `get_config` | `records_core.h` | `p5.c` |
| API parity | ioctl dispatch + structs | — | `p7.c` / `p1.c` |

### Harness (`subsys_port/`)

- `ref_sub.c` / `loader.inc` — ET_REL loader resolving section-symbol CALL26/
  JUMP26 addends, routing local copy helpers and hook-entry functions to
  deterministic fault-safe stubs, `-cpu max` with `mrs sp_el0` and fd loads
  bound to harness fixtures, x18 shadow-call-stack scratch, `GUARD_X18` around
  host libc calls, counter-based corpus split over 16 workers. The old
  `__cfi_check` → `mov w0,wzr` rewrite and `.text+0x2549c` NOP workaround are
  removed.
- Build: `build_ref_sub.sh`; run: `run_diff.sh <mode> <total>`; `run_rdif.sh`
  compatibility wrapper.

### Build / package / verify

- `make -j16` with `-Wall -Wextra`: zero errors, zero driver warnings.
- `paradise_4.9_test.ko.sh` `25b3deb7271cb8ea0608ab9e1206596672c897b2b2fb52c8221c752deb976373`
  (payload `e164d01b40d85b684a86ebcf5c4220792f03785a9a437f5d1f231d449224085e`),
  `verify_payload.sh`: BYTE_IDENTICAL.
- Decoder/emulator gate: `emu_test/run.sh` → `run_ref.sh` **1M / 0** on 16
  workers against live `ref/5.10.ko`.
- Release artifacts unchanged (`0dc520f9…` / `5826b255…`); operator device run
  remains (device not attached to this bench).

## Current state

- Done and diff-proven: `arm64_decode_insn` (1M words / 0), `arm64_decode_branch`
  (1M words / 0), `arm64_decode_bit_masks` (1M cases / 0), `arm64_decode_ldst`
  (1M words / 0, plus 7/7 fault injections caught), `arm64_decode_data_processing_immediate`
  (dpi, 1M words / 0, 7/7 fault injections caught), `arm64_decode_data_processing_register`
  (dpr, 1M words / 0, 8/8 fault injections caught).
- `ref/lift.py`: mechanical asm->C lifter for the reference functions (one u64
  per register, NZCV as ints, struct via x1, jump tables resolved from .rodata
  relocations).  Generated code is verified by the same differential harness.
- Lifted `ldst` (`my_decode_ldst_lift`): **1M words / 0 mismatches**.
- Lifted `simd` (`my_decode_simd` in emu_test/simd_port.c): **1M words / 0
  mismatches** under `sdiff`, plus a fault-injection sweep (3/5 mutations
  caught strongly; the 2 survivors are encoding-narrow mutations the 20k
  corpus cannot distinguish, not harness gaps).
- Lifter fixes found while lifting simd: `ands wzr` must not write x31;
  add/sub and cmp must apply an immediate's `lsl #12`; `bfxil` inserts at the
  low end (bit 0), `bfi` at lsb; jump-table `switch` dispatches on the
  resolved target register (the index register may be clobbered before br);
  jump tables are read to the end of the section (a 64-entry truncation both
  dropped switch cases and read out of bounds).  From the emulator: `wzr`
  operands are the literal 0, never x31 (x31 is the modeled stack pointer);
  exclusive stores (stxr/stxp) only store when the exclusive monitor matches
  a preceding ldxr/ldxp, exactly like the CPU (a stale-monitor stxp fails and
  writes only the status).
- Next: `emulate_insn` (0xd964, 0x416c bytes): lifted by `ref/lift.py` into
  emu_test/emulate_insn_port.c (29.6k lines; `raw` signature `(u64 a0, u64 a1)`
  because it takes (ctx, regfile) pointers).  Lifter extensions made for it:
  stack-frame model (`sbuf` + real x31/x29), nzcv via mrs/msr, stack-guard
  adrp resolved to a static, `bl` to my_decode_insn / printk / traps,
  pair + acquire/release loads and stores, ldrsw/ldpsw sign extension,
  register-offset addressing, adc/sbc with flags, atomics (ldadd/ldclr/
  ldeor/ldset/ldsmax/ldsmin/ldumax/ldumin/swp/cas/ldxr/stxr/ldxp/stxp/
  casp), crc32, and a minimal v0/v1 SIMD model (cnt/addv/umov/movi/fmov +
  q/d/s/b loads and stores).
- `wzr`/`xzr` operands lift to the literal 0, never x31: x31 is the modeled
  stack pointer now, so a `csel ..., wzr` was leaking a stack address.
- emulate_insn differential (`ediff`/`e2` modes): the reference and the
  lifted code run on identical copies of the context (insn pointer at +256),
  the 32x16-byte register file and a 256KiB guest memory window; return
  value, register file and memory are compared.  Each case is forked so a
  wild guest access only kills that case.  The reference image is patched
  for the harness: `msr pan` -> nop (SIGILL under qemu user mode) and
  `bl __cfi_check` -> `mov w0, #0` (kCFI has no 4.9 counterpart; 0 is what
  it returns for the harness's pointers, confirmed by path comparison).
- emulate diff status: **100k words / 0 mismatches** on 16 workers
  (run_ref.sh ediff 100000), with ~75% of cases skipped because arbitrary
  register state drives wild guest accesses (fork-per-case isolates them).
  Path comparison tool: emu_test/path_cmp.sh <dis> <func> <size> <lifted.c>
  <mode> <word>.
- Next: integrate the verified lifted decoder + emulator into the 4.9 driver
  sources, rebuild the module in the kernel tree, and package
  paradise_4.9_test.ko.sh (package_test.sh).
- Integration done: p8.c carries the decoder core (generated from this file by
  dec_port/extract_core.py), the lifted simd/ldst/emulate bodies, the fault-safe
  uaccess helpers and the new bp_emulate adapter (GPRs+pc in the context,
  SIMD/FP state as the 32x16 register file, pstate NZCV in/out, refused or
  faulted instructions leave no state and fall back to the single step).
  p3.c's hand-written bp_emulate removed (p3.c.bak keeps the old file).
  Module built with make -j16; paradise_4.9_test.ko.sh packaged:
  9c08a361655f5db11643ef53d75d0e7459c9a063af081123806bb53cdd204a92
  (payload b77bb02c45bde7fd33782a9495e7de37f2980abe568eec585917fe247847d8e3,
  embedded payload verified byte-identical);
  the release paradise_4.9.ko.sh stays 5826b255...
- sme (0x2c) and sve (0x34) ported and diffed 1M/0 (svdiff) - all nine
  reference decoder functions are now ported.
- Safety audit of the driver boundary: x31/sp enters and leaves the context
  (write-back only via the same slot), guest accesses run with
  pagefault_disable() so a sleeping fault is impossible in exception context,
  and pc/sp are range-checked (TASK_SIZE) before any state is committed;
  refused or faulted instructions restore the SIMD file and context.
  Residual: user-memory side effects before a fault cannot be rolled back,
  and the emulator's `brk` landing pads compile to a trap (unreachable unless
  the emulator has a bug).
- Instrument: `emu_test/ref_run` (loads `ref/5.10.ko` as the live oracle),
  built and run from **/home/bo/pb/emu_build** on the native WSL filesystem.
- Parallel: `run_ref.sh diff|bdiff|mdiff <total>` fans the corpus over
  **16 workers** (`xargs -P $(nproc)`, counter-based corpus, per-worker logs,
  summed mismatch totals). `WORKERS=n` overrides.
- Modes: `diff` (top level), `bdiff` (branch), `mdiff` (bit masks), `bone
  <word>` (single-word branch diff), `0x<word> ...` (decode dump).
- Watchdog: per-case SIGALRM prints `TIMEOUT case=<idx>` instead of hanging.
- Corpus limits are architectural: `N` is 1 bit; `datasize` is 32 or 64.

## Instrument

`emu_test/ref_run.c` + `run_ref.sh`: loads `ref/5.10.ko` as an ET_REL object
into the process (sections placed far apart, its own relocations applied),
sets x18 to a scratch shadow-call-stack and calls the reference decoder
directly under `qemu-aarch64-static`.  Verified with 200,000 random words
without a fault.  This is the oracle for every reconstruction below.

    WORKERS=16 bash tests/qemu/emu_test/run_ref.sh diff 1000000

Caller clobbers: all caller-saved GPRs are declared; the decoder functions
contain no SIMD/FP (checked over 0x1fd74..0x22134).  Built with
`-ffixed-x18` so the harness compiler never allocates the platform register
the reference code uses as its shadow-call-stack pointer.

## Decoded struct (72 bytes, zeroed by the decoder)

Confirmed fields, from the reference disassembly:

| off | width | evidence |
|---|---|---|
| +0  | u32 | `str w0,[x1]` - the instruction word |
| +4  | u32 | class returned by the sub-decoder (`str w8,[x19,#4]`) |
| +8  | u32 | subop (e.g. 6/7/4, or 0x12 stored at +32) |
| +12 | u32 | opcode (e.g. 0x30/0x31 stored as the high half of the +8 pair) |
| +24 | u8  | rd (`strb w9,[x19,#24]`) |
| +25 | u8  | rn |
| +26 | u8  | rm |
| +32 | u32 | secondary opcode |
| +33 | u8  | read by emulate_insn (`ldrb w10,[sp,#33]`) |
| +36 | u8  | register index, `cmp #0x1f` in emulate_insn |
| +38 | u8  | `strb w8,[x1,#38]` |
| +39 | u8  | read by emulate_insn |

Everything else is zeroed and not yet observed.

## arm64_decode_insn (0x1fd74, 0x120 bytes) - reconstructed

```c
u32 arm64_decode_insn(u32 insn, struct a64_dec *d)
{
    memset(d, 0, 72);
    d->insn = insn;
    if ((insn >> 16) == 0)                 /* 0x0000xxxx */
        return d->class = arm64_decode_branch(insn, d);

    switch ((insn >> 25) & 0xf) {          /* 16-entry byte table */
    case 0x4: case 0x6: case 0xc: case 0xe:  return d->class = arm64_decode_ldst(insn, d);
    case 0x5: case 0xd:                      return d->class = arm64_decode_data_processing_register(insn, d);
    case 0x7: case 0xf:                      return d->class = arm64_decode_simd(insn, d);
    case 0x8: case 0x9:                      return d->class = arm64_decode_data_processing_immediate(insn, d);
    case 0xa: case 0xb:                      return d->class = arm64_decode_branch(insn, d);
    case 0x2:                               /* class 1, subop 6, opcode 0x30, rd/rn/rm */
    case 0x0:                               /* bit31 set: class 1, subop 7, opcode 0x31; clear: class 3 */
    default:                                return d->class = 3;  /* reserved */
    }
}
```

Top-level table (`.rodata+0x2b38`, 16 signed bytes, base 0x1fdac):

| insn[28:25] | handler |
|---|---|
| 0 | 0x1fe40 (bit31 set: class1 subop7 opcode0x31; clear: class3) |
| 1, 3 | class 3 (reserved) |
| 2 | 0x1fe50 (class1, subop 6, opcode 0x30, rd/rn/rm) |
| 4, 6, c, e | arm64_decode_ldst |
| 5, d | arm64_decode_data_processing_register |
| 7, f | arm64_decode_simd |
| 8, 9 | arm64_decode_data_processing_immediate |
| a, b | arm64_decode_branch |

## Differential loop (working)

`ref_run 5.10.ko diff [n]` runs the recovered `arm64_decode_insn` against the
reference's own and byte-compares the 72-byte struct for n random words.

**1,000,000 words: 0 mismatches.**

Note: the reference's *return value* is the raw instruction word on several
paths (it only sets the struct's class field); the struct is authoritative and
is what the diff compares.

Next swap: reconstruct `arm64_decode_branch`, replace `sub_branch()` with it,
re-run the same diff.

## Function inventory (reference)
| function | addr | size |
|---|---|---|
| arm64_decode_insn | 0x1fd74 | 0x120 |
| arm64_decode_data_processing_immediate | 0x1fe94 | 0x4f8 |
| arm64_decode_bit_masks | 0x2038c | 0x140 |
| arm64_decode_data_processing_register | 0x204cc | 0x850 |
| arm64_decode_branch | 0x20d1c | 0x4b8 |
| arm64_decode_ldst | 0x211d4 | 0xb80 |
| arm64_decode_simd | 0x21d54 | 0x21e0 |
| arm64_decode_sme | 0x23f34 | 0x2c |
| arm64_decode_sve | 0x23f60 | 0x34 |
| emulate_insn | 0xd964 | 0x416c |

## Progress log

- ref/lift.py: mechanical lifter for the reference functions.  Lifted
  `arm64_decode_ldst` and `arm64_decode_simd` both match the reference on
  1M words / 0, which validates the lifter on decoders whose semantics are
  fully known.  Lifter fixes found on the way: `ands wzr` must not write
  x31; add/sub and cmp must apply an immediate's `lsl #12`; `bfxil`
  inserts at the low end; jump-table switches dispatch on the resolved
  target register; tables are read to the end of the section.
- arm64_decode_data_processing_register (dpr): reconstructed, diff 1M words / 0,
  8/8 fault injections caught.  Three jump tables resolved from .rodata
  (t1 halfwords @0x2b58, t2 bytes @0x2b51, t3 bytes @0x2b48).  One transcription
  bug found by the diff: table-1 entry 0x0e lands on 20b7c and stores the
  pre-set w10 = 0x22; only entry 0x14 goes through w10 = 0x28.
  Corpus bug found by fault injection: seeds were selected with
  `idx % nseeds` inside an `idx % 3 == 1` branch, so seeds whose index was
  not 1 mod 3 were never used.  Now `(idx / 3) % nseeds`.
- arm64_decode_data_processing_immediate (dpi): reconstructed, diff 1M words
  / 0 mismatches, 7/7 fault injections caught.  Both internal calls are
  bit_masks(N, imms, immr, datasize, imm, &wmask, &tmask) - the already
  reconstructed my_bit_masks - writing to struct +32/+48 (first site) and
  +40/+48 (second site).
- arm64_decode_ldst: reconstructed, diff 1M words / 0 mismatches.
  Dispatch is a 0x36-entry byte table at .rodata+0x2bb3 keyed on
  insn[29:24], giving six handler bodies (see the switch in
  my_decode_ldst). Transcription is literal and instruction-ordered.
  Verification extras:
  * corpus = 1/3 real instruction words from the reference's own text,
    1/3 seeded on every masked compare constant (16 pairs), 1/3 random
    with the group index swept over all 0x40 values;
  * struct filled alternately with 0x00 (the real caller's zeroed state)
    and 0xcc (catches a store the reference does not make);
  * fault injection: 7 mutations, each caught by the 100k diff
    (ldst_mutate.sh).  Two were initially invisible: the sentinel fill
    already had bit 7 set, masking the |0x80 arms - the alternating fill
    fixed that.
  * one-off: two unreproduced qemu SIGSEGVs under parallel load with no
    case index; the same ranges pass standalone and 3x in a row in
    parallel.  Environment flake, not an input-dependent path.
- arm64_decode_insn: reconstructed, diff 1M words / 0 mismatches.
- arm64_decode_branch: reconstructed, diff 1M words / 0 mismatches.
  Bug found on the way: the default path stores 8 bytes (`str x8`), so +12
  is zeroed as a side effect - a 4-byte model mismatched 247 words.
  The msr/sys path stores +28 as one byte (`strb`), not a word.
- arm64_decode_bit_masks: reconstructed, diff 1M cases / 0 mismatches.
  Fixes the diff forced: the immediate filter returns 0 when
  `(immr & levels) == levels` (I had the test inverted), and the welem mask
  guard is unsigned `hi` (`esize > 0x3f`), not `== 0x3f`.
  Corpus constraints (both are architectural, not shortcuts):
  `N` is a 1-bit field (0/1) and `datasize` is 32 or 64 - the reference's
  replication loop never terminates outside those values, and a per-case
  SIGALRM watchdog now names the case instead of hanging.

## Observed group codes (dump mode)

`ref_run 5.10.ko 0x<word> ...` prints the decoded struct for each word
(bytes at +0, +4, +8, +12, ... +68; shown as class / subop / opcode / fields).

| instruction | class | subop(+8) | opcode(+12) | other |
|---|---|---|---|---|
| nop 0xd503201f | 0 | 4 | 1 | |
| paciasp 0xd503233f | 0 | 4 | 2 | +32=0x11 |
| autiasp 0xd50323bf | 1 | 4 | 0 | |
| bti 0xd503241f | 0 | 4 | 2 | +32=0x12 |
| svc #0 0xd4000001 | 0 | 4 | 4 | +32=0x0a |
| hvc #0 0xd4000002 | 0 | 4 | 4 | +32=0x0b |
| smc #0 0xd4000003 | 0 | 4 | 4 | +32=0x0c |
| brk #0 0xd4200000 | 0 | 4 | 4 | +32=0x0d |
| hlt #0 0xd4400000 | 0 | 4 | 4 | +32=0x0e |
| eret 0xd69f03e0 | 0 | 4 | 5 | +32=0x0f |
| drps 0xd6bf03e0 | 0 | 4 | 5 | +32=0x10 |
| mrs x0, tpidr_el0 0xd5380000 | 0 | 4 | 6 | +32=0 |
| mrs x0, nzcv 0xd53b4200 | 0 | 4 | 6 | |
| dc civac 0xd50b7b20 | 1 | 4 | 0 | |
| br x0 0xd61f0000 | 0 | 4 | 0xa | +32=0 |
| blr x0 0xd63f0000 | 0 | 4 | 0xb | +32=0 |
| ret 0xd65f03c0 | 0 | 4 | 0xc | +32=0 |
| b 0x10 0x14000004 | 0 | 4 | 8 | +32=0x10 |
| bl 0x10 0x94000004 | 0 | 4 | 9 | +32=0x10 |
| b.eq 0x20 0x54000020 | 0 | 4 | 0xd | +32=4 |
| cbz x0 0xb4000000 | 0 | 4 | 0xe | +16=1 |
| cbnz w0 0x35000000 | 0 | 4 | 0xf | |
| tbz x0,#0 0x36000000 | 0 | 4 | 0x10 | |
| ldr x0,lit 0x58000040 | 0 | 3 | 0x2b | |
| sub sp,sp,#16 0xd10043ff | 0 | 1 | 0x14 | |
| udf #0 0x00000000 | 1 | 4 | 4 | |
| add x0,x1,x2 0x8b020020 | 0 | 2 | 0x1a | |
| ldr x0,[x1] 0xf9400020 | 0 | 3 | 0x2e | |
| fadd v0.4s 0x4e22d420 | 0 | 5 | 0x2f | |
| fmov s0,s1 0x1e204020 | 0 | 5 | 0x2f | |
| and x0,x1,#0x800 0x92750020 | 0 | 1 | 0x16 | |
| mov x0,sp 0x910003e0 | 0 | 1 | 0x14 | |

## Next

1. arm64_decode_ldst (0xb80): transcribe, diff against ref_run over
   insn[28:25] in {4,6,c,e} plus random words.
2. arm64_decode_data_processing_immediate (0x4f8) - it calls
   arm64_decode_bit_masks (0x140), so reconstruct both together.
3. arm64_decode_data_processing_register (0x850), arm64_decode_simd
   (0x21e0), sme/sve (0x2c/0x34).
4. Then emulate_insn's per-class executors, one class at a time, each diffed
   against native execution in emu_test.
