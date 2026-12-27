#!/usr/bin/env python3
"""Discover target-kernel symbols, config flags, page-table geometry and struct
offsets, then emit src/generated_target_config.h for the paradise driver.

Usage:
    ./scripts/gen_kernel_offsets.py /path/to/linux-tree [--build-dir DIR]
                                    [--out FILE] [--no-probe]

The script understands both in-tree build output ($K/.config, $K/System.map,
$K/include/generated/autoconf.h) and the common out-of-tree layout where a
built kernel lives under $K/out/<variant>/ (auto-detected, or pass --build-dir
or set O=...).

Struct offsets are obtained with a throwaway module built through the target
tree's own kbuild using offsetof(), so padding, config-dependent fields and
compiler/ABI choices are exactly those the target kernel was built with.
"""
import argparse
import glob
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "scripts")

# Symbol literals present in the driver source.  The macro name is
# "P_" + UPPER(name): every macro is exactly as long as the quoted literal it
# replaces, which keeps source columns (and therefore DWARF line tables) stable.
SYMBOLS = [
    "__sync_icache_dcache",
    "aarch64_insn_patch_text",
    "access_process_vm",
    "anon_vma_prepare",
    "cpu_switch_to",
    "disable_debug_monitors",
    "do_debug_exception",
    "do_mount",
    "do_page_fault",
    "enable_debug_monitors",
    "filldir64",
    "input_dev_list",
    "input_event",
    "lru_cache_add_active_or_unevictable",
    "mm_trace_rss_stat",
    "module_alloc",
    "modules",
    "page_add_anon_rmap",
    "page_add_file_rmap",
    "page_add_new_anon_rmap",
    "page_remove_rmap",
    "path_umount",
    "put_files_struct",
    "socket_file_ops",
    "sys_read",
    "sys_reboot",
    "user_disable_single_step",
    "user_enable_single_step",
]


def macro_name(symbol):
    return "P_" + re.sub(r"[^A-Za-z0-9]", "_", symbol).upper()


def die(msg):
    sys.stderr.write("gen_kernel_offsets: error: %s\n" % msg)
    sys.exit(1)


def find_build_dir(kdir, explicit):
    cands = []
    if explicit:
        cands.append(explicit)
    if os.environ.get("O"):
        cands.append(os.environ["O"])
    cands.append(kdir)
    for pattern in ("out/*", "out/*/*", "build/*"):
        cands.extend(sorted(glob.glob(os.path.join(kdir, pattern))))
    best = None
    best_score = -1
    seen = set()
    for cand in cands:
        cand = os.path.abspath(cand)
        if cand in seen or not os.path.isdir(cand):
            continue
        seen.add(cand)
        score = 0
        for rel, weight in ((".config", 2), ("System.map", 4),
                            ("include/generated/autoconf.h", 3),
                            ("vmlinux", 1)):
            if os.path.exists(os.path.join(cand, rel)):
                score += weight
        if score > best_score:
            best_score = score
            best = cand
    if best is None or best_score <= 0:
        die("no configured kernel build found under %s (run make modules_prepare, "
            "or pass --build-dir / set O=)" % kdir)
    return best


def parse_dotconfig(path):
    values = {}
    if not os.path.exists(path):
        return values
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        m = re.match(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$", line)
        if m:
            v = m.group(2).strip()
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                v = v[1:-1]
            values[m.group(1)] = v
            continue
        m = re.match(r"^# (CONFIG_[A-Za-z0-9_]+) is not set$", line)
        if m:
            values[m.group(1)] = None
    return values


def parse_autoconf(path):
    values = {}
    if not os.path.exists(path):
        return values
    for line in open(path, errors="replace"):
        m = re.match(r"^#define (CONFIG_[A-Za-z0-9_]+)\s+(.+?)\s*$", line)
        if not m:
            continue
        v = m.group(2).strip()
        if v.startswith("(") and v.endswith(")"):
            v = v[1:-1].strip()
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1]
        values[m.group(1)] = v
    return values


class Config:
    def __init__(self, dotconfig, autoconf):
        self.dot = dotconfig
        self.auto = autoconf

    def raw(self, name):
        if name in self.dot:
            return self.dot[name]
        return self.auto.get(name)

    def boolean(self, name):
        v = self.raw(name)
        return v is not None and str(v).lower() in ("y", "1", "yes", "true")

    def integer(self, name, default=None):
        v = self.raw(name)
        if v is None:
            return default
        try:
            return int(str(v), 0)
        except ValueError:
            return default


def kernel_version(kdir):
    vals = {"VERSION": 0, "PATCHLEVEL": 0, "SUBLEVEL": 0, "EXTRAVERSION": ""}
    mk = os.path.join(kdir, "Makefile")
    if os.path.exists(mk):
        for line in open(mk, errors="replace"):
            m = re.match(r"^(VERSION|PATCHLEVEL|SUBLEVEL|EXTRAVERSION)\s*=\s*(.*?)\s*$", line)
            if m:
                key, val = m.group(1), m.group(2)
                if key != "EXTRAVERSION":
                    try:
                        vals[key] = int(val)
                    except ValueError:
                        pass
                else:
                    vals[key] = val
    return vals


def parse_system_map(path):
    syms = {}
    ordered = []
    if not os.path.exists(path):
        return syms, ordered
    for line in open(path, errors="replace"):
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        typ = parts[1]
        name = parts[2]
        ordered.append((name, addr, typ))
        # prefer text symbols over weak/absolute duplicates
        if name not in syms or typ in ("T", "t", "W", "w"):
            syms[name] = (addr, typ)
    return syms, ordered


def parse_module_symvers(path):
    exported = {}
    if not os.path.exists(path):
        return exported
    for line in open(path, errors="replace"):
        parts = line.split()
        if len(parts) >= 4:
            exported[parts[1]] = parts[3]
    return exported


def build_probe(kdir, kout, sec_header, fields, compiler):
    """Compile a tiny kbuild module and return {field_name: offset}."""
    tmp = tempfile.mkdtemp(prefix="paradise_probe_")
    try:
        with open(os.path.join(tmp, "Makefile"), "w") as f:
            f.write("obj-m += probe.o\n")
            if sec_header:
                f.write("ccflags-y += -I%s\n" % os.path.dirname(sec_header))
        lines = [
            "#include <linux/module.h>",
            "#include <linux/kernel.h>",
            "#include <linux/sched.h>",
            "#include <linux/mm.h>",
            "#include <linux/input.h>",
        ]
        if sec_header:
            lines.append('#include "sec_ts.h"')
        lines.append("__attribute__((used)) const unsigned long long paradise_probe_offsets[] = {")
        exprs = []
        for name, expr in fields:
            lines.append("\t(unsigned long long)(%s)," % expr)
            exprs.append(name)
        lines.append("};")
        with open(os.path.join(tmp, "probe.c"), "w") as f:
            f.write("\n".join(lines) + "\n")

        env = os.environ.copy()
        cmd = ["make", "-C", kdir, "O=" + kout, "M=" + tmp, "ARCH=arm64"]
        cmd += compiler["args"]
        cmd += ["modules"]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, env=env)
        if proc.returncode != 0:
            tail = "\n".join(proc.stdout.splitlines()[-25:])
            raise RuntimeError("probe build failed:\n%s" % tail)

        obj = os.path.join(tmp, "probe.o")
        data = open(obj, "rb").read()
        e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
        e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
        e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
        e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
        sh = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
              for i in range(e_shnum)]
        strtab_sh = sh[e_shstrndx]
        shstr = data[strtab_sh[4]:strtab_sh[4] + strtab_sh[5]]

        def sh_name(idx):
            start = sh[idx][0]
            end = shstr.index(b"\0", start)
            return shstr[start:end].decode()

        symtab = None
        for i, sec in enumerate(sh):
            if sh_name(i) == ".symtab":
                symtab = (sec[4], sec[5], sec[6])
        if not symtab:
            raise RuntimeError("probe.o has no .symtab")
        sym_off, sym_size, sym_strndx = symtab
        sym_str = sh[sym_strndx][4]
        for off in range(sym_off, sym_off + sym_size, 24):
            st_name, st_info, st_other, st_shndx, st_value, st_size = \
                struct.unpack_from("<IBBHQQ", data, off)
            if not st_name:
                continue
            end = data.index(b"\0", sym_str + st_name)
            name = data[sym_str + st_name:end].decode()
            if name != "paradise_probe_offsets":
                continue
            sec = sh[st_shndx]
            file_off = sec[4] + (st_value - sec[3])
            vals = struct.unpack_from("<%dQ" % (st_size // 8), data, file_off)
            return dict(zip(exprs, vals))
        raise RuntimeError("probe symbol not found in probe.o")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def compiler_for(cfg):
    """Pick the compiler command tail for kbuild and for the probe."""
    use_clang = (cfg.boolean("CONFIG_CFI_CLANG") or
                 cfg.boolean("CONFIG_CC_IS_CLANG"))
    clang = shutil.which("clang")
    if use_clang and clang:
        return {"kind": "clang", "args": ["LLVM=1"]}
    ccwrap = os.path.join(SCRIPTS, "ccwrap.sh")
    ldwrap = os.path.join(SCRIPTS, "ldwrap.sh")
    return {"kind": "gcc", "args": [
        "CC=" + ccwrap, "LD=" + ldwrap,
        "CROSS_COMPILE=aarch64-linux-gnu-",
        "CROSS_COMPILE_ARM32=aarch64-linux-gnu-",
    ]}


def parse_gup_style(kdir):
    """Classify get_user_pages_remote() prototype in include/linux/mm.h."""
    path = os.path.join(kdir, "include", "linux", "mm.h")
    if not os.path.exists(path):
        return 0
    txt = open(path, errors="replace").read()
    m = re.search(r"long\s+get_user_pages_remote\s*\((.*?)\)\s*;", txt, re.S)
    if not m:
        return 0
    params = [re.sub(r"\s+", " ", p).strip() for p in m.group(1).split(",")]
    params = [p for p in params if p]
    n = len(params)
    has_task = params and "task_struct" in params[0]
    has_force = any(re.search(r"\bforce\b", p) for p in params)
    has_locked = any(re.search(r"\blocked\b", p) for p in params)
    if has_task:
        if has_force:
            return 4      # 4.4..: (tsk, mm, start, nr, write, force, pages, vmas)
        if has_locked:
            return 1      # (tsk, mm, start, nr, gup_flags, pages, vmas, locked)
        if n == 7:
            return 0      # 4.9: (tsk, mm, start, nr, gup_flags, pages, vmas)
        return 1
    if has_locked or n == 7:
        return 2          # 5.8+: (mm, start, nr, gup_flags, pages, vmas, locked)
    return 3              # (mm, start, nr, gup_flags, pages, vmas)


def detect_compat(kdir, ver_tuple):
    """Header-based compatibility switches for the driver source."""
    def hdr(*parts):
        p = os.path.join(kdir, *parts)
        if os.path.exists(p):
            return open(p, errors="replace").read()
        return ""

    nf = hdr("include", "linux", "netfilter.h")
    if re.search(r"\bnf_register_hook\s*\(", nf):
        compat_nf = 0
    elif re.search(r"\bnf_register_net_hook\s*\(", nf):
        compat_nf = 1
    else:
        compat_nf = 1 if ver_tuple >= (4, 13, 0) else 0

    smp = hdr("include", "linux", "smp.h") + hdr("include", "linux", "smp_types.h")
    if re.search(r"\bstruct\s+call_single_data\s*\{", smp):
        compat_csd = 0
    elif "__call_single_data" in smp:
        compat_csd = 1
    else:
        compat_csd = 1 if ver_tuple >= (5, 0, 0) else 0

    proc = hdr("arch", "arm64", "include", "asm", "processor.h")
    compat_uw = 1 if (re.search(r"\bthread\.uw\.tp_value\b", proc) or
                      re.search(r"\}\s*uw\s*;", proc)) else 0

    mmh = hdr("include", "linux", "mm.h")
    m = re.search(r"\bmm_trace_rss_stat\s*\(([^)]*)\)", mmh)
    if m:
        compat_rss = 1 if "mm_struct" in m.group(1) else 0
    else:
        compat_rss = 1 if ver_tuple >= (5, 10, 0) else 0

    compat_sched_mm = 1 if os.path.exists(
        os.path.join(kdir, "include", "linux", "sched", "mm.h")) else 0

    irqflags = hdr("arch", "arm64", "include", "asm", "irqflags.h")
    compat_daif = 0 if re.search(r"\blocal_dbg_save\b", irqflags) else 1

    return compat_nf, compat_csd, compat_uw, compat_rss, compat_sched_mm, compat_daif


def c_quote(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("kernel_tree")
    ap.add_argument("--build-dir", "-O", default=None)
    ap.add_argument("--out", default=os.path.join(REPO, "src", "generated_target_config.h"))
    ap.add_argument("--no-probe", action="store_true",
                    help="skip struct offset probe (emits zero offsets; for inspection only)")
    args = ap.parse_args()

    kdir = os.path.abspath(args.kernel_tree)
    if not os.path.isdir(kdir):
        die("kernel tree not found: %s" % kdir)
    kout = find_build_dir(kdir, args.build_dir)
    dot = parse_dotconfig(os.path.join(kout, ".config"))
    if not dot:
        dot = parse_dotconfig(os.path.join(kdir, ".config"))
    ac = parse_autoconf(os.path.join(kout, "include/generated/autoconf.h"))
    if not ac:
        ac = parse_autoconf(os.path.join(kdir, "include/generated/autoconf.h"))
    cfg = Config(dot, ac)
    kver = kernel_version(kdir)
    ver_tuple = (kver["VERSION"], kver["PATCHLEVEL"], kver["SUBLEVEL"])

    syms, _ = parse_system_map(os.path.join(kout, "System.map"))
    if not syms:
        syms, _ = parse_system_map(os.path.join(kdir, "System.map"))
    exported = parse_module_symvers(os.path.join(kout, "Module.symvers"))
    if not exported:
        exported = parse_module_symvers(os.path.join(kdir, "Module.symvers"))

    # ---- page table / CPU config -------------------------------------
    va_bits = cfg.integer("CONFIG_ARM64_VA_BITS")
    if va_bits is None:
        for bits in (39, 48, 52):
            if cfg.boolean("CONFIG_ARM64_VA_BITS_%d" % bits):
                va_bits = bits
                break
    pgtable_levels = cfg.integer("CONFIG_PGTABLE_LEVELS")
    if pgtable_levels is None:
        pgtable_levels = 4 if (va_bits or 39) >= 48 else 3
    if va_bits is None:
        va_bits = 48 if pgtable_levels >= 4 else 39
    page_shift = cfg.integer("CONFIG_ARM64_PAGE_SHIFT")
    if page_shift is None:
        if cfg.boolean("CONFIG_ARM64_64K_PAGES"):
            page_shift = 16
        elif cfg.boolean("CONFIG_ARM64_16K_PAGES"):
            page_shift = 14
        else:
            page_shift = 12
    if pgtable_levels not in (3, 4):
        die("unsupported CONFIG_PGTABLE_LEVELS=%d (driver supports 3 or 4)"
            % pgtable_levels)

    have_kprobes = cfg.boolean("CONFIG_KPROBES")
    have_pan = cfg.boolean("CONFIG_ARM64_PAN")
    have_cfi = cfg.boolean("CONFIG_CFI_CLANG")
    have_scs = cfg.boolean("CONFIG_SHADOW_CALL_STACK")
    have_modversions = cfg.boolean("CONFIG_MODVERSIONS")
    have_sve = cfg.boolean("CONFIG_ARM64_SVE")
    have_pac = cfg.boolean("CONFIG_ARM64_PTR_AUTH") or cfg.boolean("CONFIG_ARM64_PTR_AUTH_KERNEL")
    have_lto = cfg.boolean("CONFIG_LTO_CLANG")
    have_bti = cfg.boolean("CONFIG_ARM64_BTI")
    have_uao = cfg.boolean("CONFIG_ARM64_UAO")

    # ---- symbol resolution ------------------------------------------
    selected = {name: name for name in SYMBOLS}
    notes = []

    def pick(name, candidates):
        for cand in candidates:
            if cand in syms:
                if cand != name:
                    selected[name] = cand
                    notes.append("%s -> %s" % (name, cand))
                return cand
        notes.append("%s not in System.map (keeping name %s)" % (name, name))
        return name

    sys_read_sym = pick("sys_read", ["__arm64_sys_read", "sys_read"])
    syscall_wrapper = 1 if sys_read_sym == "__arm64_sys_read" else 0
    pick("lru_cache_add_active_or_unevictable",
         ["lru_cache_add_active_or_unevictable",
          "lru_cache_add_inactive_or_unevictable"])
    pick("anon_vma_prepare", ["anon_vma_prepare", "__anon_vma_prepare"])
    sys_reboot_sym = pick("sys_reboot", ["sys_reboot", "__arm64_sys_reboot"])
    # The direct arm64 sys_reboot existed through 4.16; from 4.17 the native
    # syscall entry is the pt_regs wrapper.
    if sys_reboot_sym == "__arm64_sys_reboot":
        reboot_wrapper = 1
    else:
        # If only the wrapper exists with a different name, prefer it.
        if "sys_reboot" not in syms and "__arm64_sys_reboot" in syms:
            selected["sys_reboot"] = "__arm64_sys_reboot"
            sys_reboot_sym = "__arm64_sys_reboot"
            reboot_wrapper = 1
        else:
            reboot_wrapper = 0
    # pick() already preferred __arm64_sys_read; for reboot prefer direct first
    # unless the direct symbol is absent.
    pick("do_debug_exception", ["do_debug_exception"])
    pick("do_page_fault", ["do_page_fault"])
    pick("cpu_switch_to", ["cpu_switch_to", "__cpu_switch_to"])
    pick("filldir64", ["filldir64"])
    pick("input_event", ["input_event"])
    pick("input_dev_list", ["input_dev_list"])
    pick("modules", ["modules"])
    pick("socket_file_ops", ["socket_file_ops"])
    for name in SYMBOLS:
        if name not in ("sys_read", "sys_reboot", "do_debug_exception",
                        "do_page_fault", "cpu_switch_to", "filldir64",
                        "input_event", "input_dev_list", "modules",
                        "socket_file_ops",
                        "lru_cache_add_active_or_unevictable",
                        "anon_vma_prepare"):
            pick(name, [name])

    el0_ia = syms.get("el0_ia")
    el0_da = syms.get("el0_da")

    kallsyms_exported = "kallsyms_lookup_name" in exported
    if not exported:
        # Older kernels (<=5.6) exported it; if Module.symvers is missing use version.
        kallsyms_exported = ver_tuple < (5, 7, 0)
    kallsyms_on_each_exported = "kallsyms_on_each_symbol" in exported

    # ---- compat shim detection --------------------------------------
    gup_style = parse_gup_style(kdir)
    mmap_lock = False
    mmtypes = os.path.join(kdir, "include", "linux", "mm_types.h")
    if os.path.exists(mmtypes):
        txt = open(mmtypes, errors="replace").read()
        if re.search(r"\bmmap_lock\s*;", txt) and not re.search(r"\bmmap_sem\s*;", txt):
            mmap_lock = True
    else:
        mmap_lock = ver_tuple >= (5, 8, 0)
    access_ok_2arg = ver_tuple >= (5, 0, 0)
    sync_sched_ok = "synchronize_sched" in syms or ver_tuple < (5, 1, 0)
    need_lookup_fallback = not kallsyms_exported
    (compat_nf, compat_csd, compat_uw, compat_rss,
     compat_sched_mm, compat_daif) = detect_compat(kdir, ver_tuple)
    use_compat = (gup_style != 0 or mmap_lock or access_ok_2arg or
                  not sync_sched_ok or need_lookup_fallback or
                  compat_nf or compat_csd or compat_uw or compat_rss or
                  compat_sched_mm or compat_daif)

    # ---- touchscreen header -----------------------------------------
    sec_header = None
    touch_root = os.path.join(kdir, "drivers", "input", "touchscreen")
    preferred = [
        os.path.join(touch_root, "sec_ts", "sec_ts.h"),
        os.path.join(touch_root, "sec_ts.h"),
    ]
    for cand in preferred:
        if os.path.exists(cand):
            sec_header = cand
            break
    if sec_header is None and os.path.isdir(touch_root):
        hits = sorted(glob.glob(os.path.join(touch_root, "**", "sec_ts.h"),
                                recursive=True))
        if hits:
            sec_header = hits[0]
    have_sec_ts = 1 if sec_header else 0
    if sec_header:
        std_rel = os.path.join("drivers", "input", "touchscreen", "sec_ts", "sec_ts.h")
        actual_rel = os.path.relpath(sec_header, kdir)
        if os.path.normpath(actual_rel) == os.path.normpath(std_rel):
            sec_header_macro = c_quote("sec_ts.h")
        else:
            sec_header_macro = c_quote(os.path.abspath(sec_header))
    else:
        sec_header_macro = c_quote("touch_fallback.h")

    # ---- struct offsets probe ---------------------------------------
    base_fields = [
        ("TASK_THREAD_CPU_CONTEXT", "offsetof(struct task_struct, thread.cpu_context)"),
        ("TASK_PID", "offsetof(struct task_struct, pid)"),
        ("TASK_TGID", "offsetof(struct task_struct, tgid)"),
        ("TASK_COMM", "offsetof(struct task_struct, comm)"),
        ("TASK_FILES", "offsetof(struct task_struct, files)"),
        ("TASK_MM", "offsetof(struct task_struct, mm)"),
        ("INPUT_DEV_EVBIT", "offsetof(struct input_dev, evbit)"),
        ("INPUT_DEV_KEYBIT", "offsetof(struct input_dev, keybit)"),
        ("INPUT_DEV_ABSBIT", "offsetof(struct input_dev, absbit)"),
        ("INPUT_DEV_ABSINFO", "offsetof(struct input_dev, absinfo)"),
    ]
    sec_fields = [
        ("SEC_TS_INPUT_DEV", "offsetof(struct sec_ts_data, input_dev)"),
        ("SEC_TS_POWER_STATUS", "offsetof(struct sec_ts_data, power_status)"),
        ("SEC_TS_INPUT_CLOSED", "offsetof(struct sec_ts_data, input_closed)"),
        ("SEC_TS_TOUCH_COUNT", "offsetof(struct sec_ts_data, touch_count)"),
        ("SEC_TS_COORD", "offsetof(struct sec_ts_data, coord)"),
        ("SEC_TS_PLAT_DATA", "offsetof(struct sec_ts_data, plat_data)"),
        ("SEC_TS_STRUCT_SIZE", "sizeof(struct sec_ts_data)"),
        ("SEC_TS_COORD_SIZE", "sizeof(struct sec_ts_coordinate)"),
    ]
    offsets = {}
    probe_error = None
    if not args.no_probe:
        compiler = compiler_for(cfg)
        try:
            fields = base_fields + (sec_fields if have_sec_ts else [])
            offsets = build_probe(kdir, kout, sec_header, fields, compiler)
        except Exception as e:
            if compiler["kind"] == "clang":
                # Retry with the GCC flag-filtering wrappers.
                fallback = {"kind": "gcc", "args": [
                    "CC=" + os.path.join(SCRIPTS, "ccwrap.sh"),
                    "LD=" + os.path.join(SCRIPTS, "ldwrap.sh"),
                    "CROSS_COMPILE=aarch64-linux-gnu-",
                    "CROSS_COMPILE_ARM32=aarch64-linux-gnu-",
                ]}
                try:
                    fields = base_fields + (sec_fields if have_sec_ts else [])
                    offsets = build_probe(kdir, kout, sec_header, fields, fallback)
                except Exception as e2:
                    probe_error = str(e2)
            else:
                # If the vendor header has a field name this script does not
                # know, keep the core offsets and explicitly disable sec_ts.
                if have_sec_ts:
                    try:
                        offsets = build_probe(kdir, kout, None, base_fields, compiler)
                        have_sec_ts = 0
                        sec_header_macro = c_quote("touch_fallback.h")
                        sec_header = None
                        notes.append("sec_ts probe failed; falling back to generic input_dev touch")
                    except Exception as e2:
                        probe_error = str(e2)
                else:
                    probe_error = str(e)
        if probe_error:
            die("struct offset probe failed:\n%s" % probe_error)

    def off(name, default=0):
        return int(offsets.get(name, default))

    legacy_input_layout = 1 if (off("INPUT_DEV_EVBIT") == 40 and
                                off("INPUT_DEV_KEYBIT") + 5 * 8 == 88 and
                                off("INPUT_DEV_ABSBIT") == 152) else 0

    # ---- emit header -------------------------------------------------
    out = []
    out.append("/* generated_target_config.h - generated by scripts/gen_kernel_offsets.py")
    out.append(" * target kernel: %d.%d.%d%s" % (kver["VERSION"], kver["PATCHLEVEL"],
                                                   kver["SUBLEVEL"], kver["EXTRAVERSION"]))
    out.append(" * kernel tree:   %s" % kdir)
    out.append(" * build output:  %s" % kout)
    out.append(" * Do not edit by hand; re-run the generator for each target kernel. */")
    out.append("#ifndef PARADISE_GENERATED_TARGET_CONFIG_H")
    out.append("#define PARADISE_GENERATED_TARGET_CONFIG_H")
    out.append("")
    out.append("#define PARADISE_KERNEL_VERSION_MAJOR %d" % kver["VERSION"])
    out.append("#define PARADISE_KERNEL_VERSION_MINOR %d" % kver["PATCHLEVEL"])
    out.append("#define PARADISE_KERNEL_VERSION_PATCH %d" % kver["SUBLEVEL"])
    out.append("")
    out.append("/* page-table and CPU configuration */")
    out.append("#define PARADISE_VA_BITS %d" % va_bits)
    out.append("#define PARADISE_PGTABLE_LEVELS %d" % pgtable_levels)
    out.append("#define PARADISE_PAGE_SHIFT %d" % page_shift)
    out.append("#define PARADISE_HAVE_KPROBES %d" % (1 if have_kprobes else 0))
    out.append("#define PARADISE_HAVE_PAN %d" % (1 if have_pan else 0))
    out.append("#define PARADISE_HAVE_CFI_CLANG %d" % (1 if have_cfi else 0))
    out.append("#define PARADISE_HAVE_SHADOW_CALL_STACK %d" % (1 if have_scs else 0))
    out.append("#define PARADISE_HAVE_MODVERSIONS %d" % (1 if have_modversions else 0))
    out.append("#define PARADISE_HAVE_SVE %d" % (1 if have_sve else 0))
    out.append("#define PARADISE_HAVE_PAC %d" % (1 if have_pac else 0))
    out.append("#define PARADISE_HAVE_BTI %d" % (1 if have_bti else 0))
    out.append("#define PARADISE_HAVE_UAO %d" % (1 if have_uao else 0))
    out.append("#define PARADISE_HAVE_LTO_CLANG %d" % (1 if have_lto else 0))
    out.append("")
    out.append("/* detected structural / ABI properties */")
    out.append("#define PARADISE_SYSCALL_WRAPPER %d" % syscall_wrapper)
    out.append("#define PARADISE_REBOOT_WRAPPER %d" % reboot_wrapper)
    out.append("#define PARADISE_KALLSYMS_EXPORTED %d" % (1 if kallsyms_exported else 0))
    out.append("#define PARADISE_KALLSYMS_ON_EACH_EXPORTED %d" % (1 if kallsyms_on_each_exported else 0))
    out.append("#define PARADISE_USE_COMPAT_SHIMS %d" % (1 if use_compat else 0))
    out.append("#define PARADISE_COMPAT_MMAP_LOCK %d" % (1 if mmap_lock else 0))
    out.append("#define PARADISE_COMPAT_ACCESS_OK_2ARG %d" % (1 if access_ok_2arg else 0))
    out.append("#define PARADISE_COMPAT_SYNC_SCHED_RCU %d" % (0 if sync_sched_ok else 1))
    out.append("#define PARADISE_COMPAT_GUP_STYLE %d" % gup_style)
    out.append("#define PARADISE_NEED_LOOKUP_FALLBACK %d" % (1 if need_lookup_fallback else 0))
    out.append("#define PARADISE_COMPAT_NF_NET_HOOK %d" % compat_nf)
    out.append("#define PARADISE_COMPAT_CALL_SINGLE_DATA %d" % compat_csd)
    out.append("#define PARADISE_COMPAT_THREAD_UW %d" % compat_uw)
    out.append("#define PARADISE_COMPAT_MM_TRACE_RSS_STAT_MM %d" % compat_rss)
    out.append("#define PARADISE_COMPAT_SCHED_MM_H %d" % compat_sched_mm)
    out.append("#define PARADISE_COMPAT_LOCAL_DAIF %d" % compat_daif)
    out.append("#define PARADISE_HAVE_SEC_TS %d" % have_sec_ts)
    out.append("#define PARADISE_SEC_TS_HEADER %s" % sec_header_macro)
    out.append("#define PARADISE_LEGACY_INPUT_DEV_LAYOUT %d" % legacy_input_layout)
    out.append("")
    out.append("/* selected kernel symbols (names) */")
    for name in SYMBOLS:
        out.append("#define %s %s" % (macro_name(name), c_quote(selected[name])))
    out.append("")
    out.append("/* link-time addresses from System.map (informational; KASLR applies at runtime) */")
    for name in ("sys_read", "sys_reboot", "do_debug_exception", "do_page_fault",
                 "cpu_switch_to", "el0_ia", "el0_da", "filldir64",
                 "input_event", "input_dev_list", "modules", "socket_file_ops"):
        sname = selected.get(name, name)
        addr = syms.get(sname, (0, ""))[0]
        out.append("#define PARADISE_ADDR_%s 0x%xULL" %
                   (re.sub(r"[^A-Za-z0-9]", "_", name).upper(), addr))
    out.append("#define PARADISE_HAS_EL0_IA %d" % (1 if el0_ia else 0))
    out.append("#define PARADISE_HAS_EL0_DA %d" % (1 if el0_da else 0))
    out.append("")
    out.append("/* struct offsets measured with offsetof() against the target headers */")
    for name, _ in base_fields + sec_fields:
        out.append("#define PARADISE_OFF_%s 0x%xULL" % (name, off(name)))
    out.append("")
    out.append("#endif /* PARADISE_GENERATED_TARGET_CONFIG_H */")

    out_path = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w") as f:
        f.write("\n".join(out) + "\n")

    print("target kernel : %d.%d.%d%s" % (kver["VERSION"], kver["PATCHLEVEL"],
                                          kver["SUBLEVEL"], kver["EXTRAVERSION"]))
    print("kernel tree   : %s" % kdir)
    print("build output  : %s" % kout)
    print("config        : VA_BITS=%d PGTABLE_LEVELS=%d PAGE_SHIFT=%d "
          "KPROBES=%d PAN=%d CFI=%d SCS=%d MODVERSIONS=%d SVE=%d PAC=%d CLANG_LTO=%d"
          % (va_bits, pgtable_levels, page_shift, have_kprobes, have_pan,
             have_cfi, have_scs, have_modversions, have_sve, have_pac, have_lto))
    print("symbols       : sys_read=%s sys_reboot=%s do_page_fault=%s "
          "do_debug_exception=%s cpu_switch_to=%s filldir64=%s"
          % (selected["sys_read"], selected["sys_reboot"],
             selected["do_page_fault"], selected["do_debug_exception"],
             selected["cpu_switch_to"], selected["filldir64"]))
    print("addresses     : sys_read=0x%x sys_reboot=0x%x do_page_fault=0x%x "
          "do_debug_exception=0x%x cpu_switch_to=0x%x el0_ia=0x%x el0_da=0x%x"
          % (syms.get(sys_read_sym, (0, ""))[0],
             syms.get(sys_reboot_sym, (0, ""))[0],
             syms.get(selected["do_page_fault"], (0, ""))[0],
             syms.get(selected["do_debug_exception"], (0, ""))[0],
             syms.get(selected["cpu_switch_to"], (0, ""))[0],
             el0_ia[0] if el0_ia else 0, el0_da[0] if el0_da else 0))
    print("touch         : HAVE_SEC_TS=%d header=%s" % (have_sec_ts, sec_header_macro))
    print("offsets       : task.thread.cpu_context=0x%x input_dev evbit=0x%x keybit=0x%x "
          "absbit=0x%x absinfo=0x%x"
          % (off("TASK_THREAD_CPU_CONTEXT"), off("INPUT_DEV_EVBIT"),
             off("INPUT_DEV_KEYBIT"), off("INPUT_DEV_ABSBIT"), off("INPUT_DEV_ABSINFO")))
    if have_sec_ts:
        print("sec_ts        : input_dev@0x%x power_status@0x%x input_closed@0x%x "
              "touch_count@0x%x coord@0x%x plat_data@0x%x sizeof=0x%x coord_size=0x%x"
              % (off("SEC_TS_INPUT_DEV"), off("SEC_TS_POWER_STATUS"),
                 off("SEC_TS_INPUT_CLOSED"), off("SEC_TS_TOUCH_COUNT"),
                 off("SEC_TS_COORD"), off("SEC_TS_PLAT_DATA"),
                 off("SEC_TS_STRUCT_SIZE"), off("SEC_TS_COORD_SIZE")))
    print("abi           : syscall_wrapper=%d reboot_wrapper=%d kallsyms_exported=%d "
          "gup_style=%d mmap_lock=%d access_ok_2arg=%d compat_shims=%d"
          % (syscall_wrapper, reboot_wrapper, 1 if kallsyms_exported else 0,
             gup_style, 1 if mmap_lock else 0, 1 if access_ok_2arg else 0,
             1 if use_compat else 0))
    print("wrote         : %s" % out_path)


if __name__ == "__main__":
    main()
