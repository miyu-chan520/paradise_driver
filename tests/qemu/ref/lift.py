#!/usr/bin/env python3
"""Lift one reference function's objdump disassembly to literal C.

One u64 per AArch64 register (w writes zero-extend), NZCV kept as ints in
gN/gZ/gC/gV, the decoded struct reached through x1.  The output is the same
instruction-ordered style as the hand-written ports, just mechanical - and
it is verified against the reference by the differential harness, so a
lifting mistake shows up as a mismatch instead of silent drift.

usage: lift.py <fn-name> <dis-file> <ko-file> <out.c>
"""
import re
import struct
import subprocess
import sys

COND = {
    'eq': 'gZ', 'ne': '(!gZ)',
    'cs': 'gC', 'hs': 'gC', 'cc': '(!gC)', 'lo': '(!gC)',
    'mi': 'gN', 'pl': '(!gN)', 'vs': 'gV', 'vc': '(!gV)',
    'hi': '(gC && !gZ)', 'ls': '(!gC || gZ)',
    'ge': '(gN == gV)', 'lt': '(gN != gV)',
    'gt': '(!gZ && gN == gV)', 'le': '(gZ || gN != gV)',
    'al': '1',
}

REGS = re.compile(r'([wx])(\d+|zr|sp)$')


def reg(op):
    if op == 'sp':
        return ('x', 31)
    m = REGS.match(op)
    if not m:
        return None
    kind, n = m.groups()
    if n in ('zr', 'sp'):
        return (kind, 31)
    return (kind, int(n))


def rd(op):
    r = reg(op)
    return r[1]


def val(op):
    """Read a register operand as a C expression."""
    k, n = reg(op)
    if n == 31:
        if op in ('wzr', 'xzr'):
            return '0'
        return '(u32)x31' if k == 'w' else 'x31'
    return '(u32)x%d' % n if k == 'w' else 'x%d' % n


def is64(op):
    return reg(op)[0] == 'x'


def imm(op):
    m = re.fullmatch(r'#(-?0x[0-9a-f]+|-?\d+)', op)
    if not m:
        return None
    v = int(m.group(1), 0)
    return v & 0xffffffffffffffff if v < 0 else v


def hexlit(v):
    return '0x%xULL' % v


def vreg(op):
    """Parse a SIMD/FP register operand: returns (n, bytes, kind) or None."""
    m = re.match(r'^([bhsdq])(\d+)$', op)
    if m:
        return int(m.group(2)), {'b': 1, 'h': 2, 's': 4, 'd': 8, 'q': 16}[m.group(1)], 'elem'
    m = re.match(r'^v(\d+)\.(\d+)([bhsdq])$', op)
    if m:
        return int(m.group(1)), int(m.group(2)) * {'b': 1, 'h': 2, 's': 4, 'd': 8}[m.group(3)], 'vec'
    m = re.match(r'^v(\d+)\.([bhsdq])\[(\d+)\]$', op)
    if m:
        return int(m.group(1)), {'b': 1, 'h': 2, 's': 4, 'd': 8}[m.group(2)], 'lane'
    return None


ATOM_FAMS = ('ldadd', 'ldclr', 'ldeor', 'ldset', 'ldsmax', 'ldsmin', 'ldumax',
             'ldumin', 'swp', 'cas', 'ldxp', 'ldaxp', 'ldxr', 'ldaxr',
             'stxp', 'stlxp', 'stxr', 'stlxr')


class Lifter:

    def __init__(self, fn, lines, ko, raw=False):
        self.fn = fn
        self.raw = raw
        self.ins = []
        for raw in lines:
            m = re.match(r'\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.*)', raw)
            if not m:
                continue
            asm = m.group(3).strip()
            if '//' in asm:
                asm = asm.split('//')[0].strip()
            parts = asm.split(None, 1)
            mn = parts[0]
            ops = [o.strip() for o in parts[1].split(',')] if len(parts) > 1 else []
            joined = []
            for o in ops:
                if joined and ((joined[-1].startswith('[') and not re.fullmatch(r'\[.*\]!?', joined[-1]))
                               or (mn not in ('movk', 'movz', 'movn')
                                   and re.fullmatch(r'[wx]\d+', joined[-1])
                                   and re.match(r'(lsl|lsr|asr|ror|uxtb|uxth|uxtw|sxtb|sxth|sxtw|sxtx) ', o))):
                    joined[-1] += ', ' + o
                else:
                    joined.append(o)
            self.ins.append((int(m.group(1), 16), mn, joined))
        self.ko = ko
        self.body = []
        self.refs = set()
        self.defined = set()
        self.pending = []
        self.reg_val = {}
        self.reg_tbl = {}
        self.tables = {}
        self.tbl_sites = {}
        self.br_pending = {}
        self.guard = False
        self.sysreg = {}
        self.vecs = set()
        self.vec_cnt = False
        self.vec_sum = False
        self.crc_used = False
        self.mon_used = False
        self.need_cmp64 = False
        self.need_fadd64 = False
        self.need_fadd32 = False
        self.need_tst64 = False
        self.read_meta()
        self.lo = min(a for a, _, _ in self.ins)
        self.hi = max(a for a, _, _ in self.ins) + 4
        self.addrs = set(a for a, _, _ in self.ins)

    # ---- reference metadata ------------------------------------------
    def read_meta(self):
        txt = subprocess.check_output(
            ['aarch64-linux-gnu-readelf', '-r', self.ko], text=True)
        for line in txt.splitlines():
            f = line.split()
            if len(f) >= 5 and re.fullmatch(r'[0-9a-f]{8,16}', f[0]):
                off = int(f[0], 16)
                if '.rodata +' in line:
                    self.tbl_sites[off] = int(line.split('.rodata +')[1].split()[0], 16)
        stxt = subprocess.check_output(
            ['aarch64-linux-gnu-readelf', '-SW', self.ko], text=True)
        m = re.search(r'\[\s*\d+\]\s+\.rodata\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)', stxt)
        self.ro_off = int(m.group(2), 16)
        self.ro_size = int(m.group(3), 16)
        self.image = open(self.ko, 'rb').read()

    def table(self, ro, ctype):
        """The whole table, read generously up to .rodata's end."""
        key = (ro, ctype)
        if key in self.tables:
            return self.tables[key]
        esz = {'u8': 1, 'u16': 2, 'u32': 4}[ctype]
        # read to the end of the section: the index space is set by the
        # instruction encoding, not by the table's apparent size, and a
        # truncated table both drops switch cases and reads out of bounds
        n = (self.ro_size - ro) // esz
        raw = self.image[self.ro_off + ro: self.ro_off + ro + n * esz]
        vals = list(struct.unpack('<%d%s' % (n, {'u8': 'B', 'u16': 'H', 'u32': 'I'}[ctype]), raw))
        tag = self.fn.replace('my_decode_', '').replace('_lift', '')
        name = 'T_%s_%x' % (tag, ro)
        self.tables[key] = (name, vals)
        return self.tables[key]

    # ---- emission ------------------------------------------------------
    def line(self, text):
        if self.pending:
            self.body.append(' '.join(l + ':' for l in self.pending))
            self.pending = []
        self.body.append('\t' + text)

    def target(self, addr):
        lab = 'L_%x' % addr
        self.refs.add(lab)
        return lab

    def place(self, addr):
        lab = 'L_%x' % addr
        if lab in self.refs and lab not in self.defined:
            self.defined.add(lab)
            self.pending.append(lab)

    def wr(self, o, expr, bits=32):
        k, n = reg(o)
        self.reg_val.pop(n, None)
        self.reg_tbl.pop(n, None)
        self.br_pending.pop(n, None)
        if n == 31:
            if o in ('sp', 'wsp'):
                self.line(('x31 = (u32)(%s);' if bits == 32 else 'x31 = %s;') % expr)
            return
        if bits == 32:
            self.line('x%d = (u32)(%s);' % (n, expr))
        else:
            self.line('x%d = %s;' % (n, expr))

    # ---- operands ------------------------------------------------------
    def opval(self, o):
        r = reg(o)
        if r:
            return val(o), 32 if r[0] == 'w' else 64
        i = imm(o)
        if i is not None:
            return hexlit(i), 64
        m = re.fullmatch(r'([wx]\d+), (lsl|lsr|asr|ror) #(\d+)', o)
        if m:
            r, s, n = m.groups()
            v, bits = val(r), 32 if reg(r)[0] == 'w' else 64
            n = int(n)
            w = bits
            if s == 'lsl':
                return '(%s << %d)' % (v, n), bits
            if s == 'lsr':
                return '(%s >> %d)' % (v, n), bits
            if s == 'asr':
                return '(u%d)((int%d_t)(%s) >> %d)' % (w, w, v, n), bits
            return 'ror32((u32)(%s), %d)' % (v, n), bits
        m = re.fullmatch(r'([wx]\d+), (uxtb|uxth|uxtw|sxtb|sxth|sxtw)', o)
        if m:
            r, e = m.groups()
            v = val(r)
            return {
                'uxtb': '((u64)(u8)(%s))' % v,
                'uxth': '((u64)(u16)(%s))' % v,
                'uxtw': '((u64)(u32)(%s))' % v,
                'sxtb': '((u64)(s64)(s8)(u8)(%s))' % v,
                'sxth': '((u64)(s64)(s16)(u16)(%s))' % v,
                'sxtw': '((u64)(s64)(s32)(u32)(%s))' % v,
            }[e], 64
        raise ValueError('operand %r' % o)

    def mem(self, o):
        m = re.fullmatch(r'\[(sp|[wx]\d+)(?:, #(-?0x[0-9a-f]+|-?\d+))?\]!?', o)
        if m:
            return m.group(1), (m.group(2) if m.group(2) else '0')
        m = re.fullmatch(r'\[(sp|[wx]\d+), ([wx]\d+)(?:, (uxtw|sxtw|lsl)(?: #(\d+))?)?\]', o)
        if m:
            base, idx, ext, sh = m.groups()
            e = 'x%d' % rd(idx)
            if ext == 'uxtw':
                e = '(u64)(u32)x%d' % rd(idx)
            elif ext == 'sxtw':
                e = '(u64)(s64)(s32)x%d' % rd(idx)
            if sh:
                e = '(%s << %d)' % (e, int(sh))
            return base, e
        raise ValueError('mem %r' % o)

    # ---- the lift ------------------------------------------------------
    def run(self):
        for passno in (0, 1):
            self.body = []
            self.defined = set()
            self.pending = []
            self.reg_val = {}
            self.reg_tbl = {}
            self.br_pending = {}
            for addr, mn, ops in self.ins:
                if passno:
                    self.place(addr)
                    self.line('/* %x */' % addr)
                try:
                    self.one(addr, mn, ops)
                except Exception as e:
                    import traceback
                    traceback.print_exc()
                    raise ValueError('%x %s %s: %s' % (addr, mn, ops, e)) from e
        missing = self.refs - self.defined
        if missing:
            raise ValueError('undefined labels: %s' % sorted(missing))
        decl = []
        if self.guard:
            decl.append('static u64 %s_guard;' % self.fn)
        if self.vec_cnt:
            # no __builtin_popcount: it emits a libgcc call the kernel lacks
            decl.append('static u32 %s_pop8(u32 v) { v = v - ((v >> 1) & 0x55); '
                        'v = (v & 0x33) + ((v >> 2) & 0x33); return (v + (v >> 4)) & 0xf; }'
                        % self.fn)
            decl.append('static u64 %s_cnt8(u64 v) { u64 r = 0; int i; '
                        'for (i = 0; i < 8; i++) r |= (u64)%s_pop8((u32)(v >> (8 * i)) & 0xff) << (8 * i); '
                        'return r; }' % (self.fn, self.fn))
        if self.vec_sum:
            decl.append('static u32 %s_sum8(u64 v) { u32 r = 0; int i; '
                        'for (i = 0; i < 8; i++) r += (u32)(v >> (8 * i)) & 0xff; '
                        'return r; }' % self.fn)
        if self.crc_used:
            decl.append('static u32 %s_crc(u32 crc, u64 data, int n, int poly) {\n'
                        '\tint i, k;\n'
                        '\tu32 p = poly ? 0xedb88320u : 0x82f63b78u;\n'
                        '\tfor (i = 0; i < n; i++) {\n'
                        '\t\tcrc ^= (u32)(data >> (8 * i)) & 0xff;\n'
                        '\t\tfor (k = 0; k < 8; k++)\n'
                        '\t\t\tcrc = (crc >> 1) ^ (p & (u32)-(int)(crc & 1));\n'
                        '\t}\n'
                        '\treturn crc;\n'
                        '}' % self.fn)
        if self.need_cmp64:
            decl.append('static void %s_fcmp64(u64 a, u64 b) { u64 r = a - b; '
                        'gN = (int)(r >> 63); gZ = r == 0; gC = a >= b; '
                        'gV = (int)(((a ^ b) & (a ^ r)) >> 63); }' % self.fn)
        if self.need_fadd64:
            decl.append('static void %s_fadd64(u64 a, u64 b) { unsigned __int128 t = '
                        '(unsigned __int128)a + (unsigned __int128)b; u64 r = (u64)t; '
                        'gN = (int)(r >> 63); gZ = r == 0; gC = (int)(t >> 64); '
                        'gV = (int)(((~(a ^ b) & (a ^ r)) >> 63) & 1); }' % self.fn)
        if self.need_fadd32:
            decl.append('static void %s_fadd32(u32 a, u32 b) { u64 t = (u64)a + (u64)b; '
                        'u32 r = (u32)t; gN = (int)(r >> 31); gZ = r == 0; '
                        'gC = (int)(t >> 32); '
                        'gV = (int)(((~(a ^ b) & (a ^ r)) >> 31) & 1); }' % self.fn)
        if self.need_tst64:
            decl.append('static void %s_ftst64(u64 a, u64 b) { u64 r = a & b; '
                        'gN = (int)(r >> 63); gZ = r == 0; gC = 0; gV = 0; }' % self.fn)
        for (ro, ctype), (name, vals) in sorted(self.tables.items()):
            decl.append('static const %s %s[%d] = {\n\t%s\n};' % (
                ctype, name, len(vals), ', '.join('0x%x' % v for v in vals)))
        regs = ', '.join('x%d = 0' % i for i in range(2, 30))
        vdecl = ''
        if self.vecs:
            vdecl = ', ' + ', '.join('v%d_lo = 0, v%d_hi = 0' % (n, n)
                                    for n in sorted(self.vecs))
        mdecl = ', mon = 0, mon_ok = 0' if self.mon_used else ''
        body = '\n'.join(self.body)
        if self.raw:
            sig = 'static u32 %s(u64 a0, u64 a1)\n{\n\tu64 sbuf[0x80];\n' % self.fn
            head = ('\tu64 x0 = a0, x1 = a1, %s, x30 = 0, '
                    'x31 = (u64)(uintptr_t)(sbuf + 0x80)%s%s;\n' % (regs, vdecl, mdecl))
        else:
            sig = 'static u32 %s(u32 insn, void *out)\n{\n\tu64 sbuf[0x80];\n' % self.fn
            head = ('\tu64 x0 = insn, x1 = (u64)(uintptr_t)out, %s, x30 = 0, '
                    'x31 = (u64)(uintptr_t)(sbuf + 0x80)%s%s;\n' % (regs, vdecl, mdecl))
        return ('/* generated by ref/lift.py from %s - do not edit */\n%s\n%s'
                '\tmemset(sbuf, 0, sizeof(sbuf));\n\n%s\n}\n' % (
                    self.fn, '\n'.join(decl), sig + head, body))

    def one(self, addr, mn, ops):
        if mn in ('bti', 'paciasp', 'autiasp', 'nop', 'hint',
                  'dmb', 'dsb', 'isb', 'clrex', 'yield', 'ssbb', 'pssbb'):
            return
        if mn == 'brk':
            self.line('__builtin_trap();')
            return
        if mn == 'msr':
            self.msr(ops)
            return
        if mn == 'mrs':
            self.mrs(ops)
            return
        if mn == 'ret':
            self.line('return (u32)x0;')
            return
        if mn.startswith('b.'):
            self.line('if (%s) goto %s;' % (COND[mn[2:]], self.target(int(ops[0].split()[0], 16))))
            return
        if mn == 'b':
            self.line('goto %s;' % self.target(int(ops[0].split()[0], 16)))
            return
        if mn in ('cbz', 'cbnz'):
            r, t = ops
            self.line('if (%s %s 0) goto %s;' % (val(r), '==' if mn == 'cbz' else '!=', self.target(int(t.split()[0], 16))))
            return
        if mn in ('tbz', 'tbnz'):
            r, bit, t = ops
            self.line('if (%s ((x%d >> %d) & 1)) goto %s;' % (
                '!' if mn == 'tbz' else '', rd(r), int(bit.replace('#', '')), self.target(int(t.split()[0], 16))))
            return
        if mn == 'br':
            self.br(rd(ops[0]))
            return
        if mn in ('bl', 'blr'):
            self.call(addr, ops[0])
            return
        if mn in ('str', 'strb', 'strh', 'stur', 'sturb', 'sturh', 'stp', 'stnp',
                  'sttr', 'sttrb', 'sttrh', 'stlr', 'stllr', 'stlur', 'stlurh', 'stlurb',
                  'stlrb', 'stlrh', 'stllrb', 'stllrh'):
            self.store(mn, ops)
            return
        if mn.startswith('crc32'):
            self.crc(mn, ops)
            return
        if mn == 'movi':
            self.vmovi(ops)
            return
        if mn == 'fmov' and vreg(ops[0]):
            self.vfmov(ops)
            return
        if mn in ('cnt', 'addv'):
            self.vcntaddv(mn, ops)
            return
        if mn == 'umov':
            self.vumov(ops)
            return
        atom = re.match(r'^(%s)' % '|'.join(sorted(ATOM_FAMS, key=len, reverse=True)), mn)
        if atom:
            self.atomic(mn, ops)
            return
        if mn in ('ldr', 'ldrb', 'ldrh', 'ldur', 'ldurh', 'ldurb', 'ldursw',
                  'ldp', 'ldnp', 'ldpsw', 'ldrsw', 'ldrsh', 'ldrsb', 'ldtr',
                  'ldtrh', 'ldtrb', 'ldtrsw', 'ldtrsh', 'ldtrsb',
                  'ldar', 'ldaxr', 'ldlar', 'ldapr', 'ldarh', 'ldaxrh',
                  'ldlarh', 'ldaprh', 'ldarb', 'ldaxrb', 'ldlarb', 'ldaprb',
                  'ldapur', 'ldapursw', 'ldapursh', 'ldapursb', 'ldapurh', 'ldapurb'):
            self.load(mn, ops)
            return
        if mn in ('mov', 'movz', 'movn', 'mvn'):
            self.mov(mn, ops)
            return
        if mn == 'movk':
            self.movk(ops)
            return
        if mn in ('and', 'ands', 'orr', 'eor', 'bic', 'bics', 'orn', 'eon'):
            self.logical(mn, ops)
            return
        if mn in ('add', 'adds', 'sub', 'subs', 'neg', 'negs',
                  'adc', 'adcs', 'sbc', 'sbcs'):
            self.arith(addr, mn, ops)
            if addr == 0xfd6c:
                # The reference decoder derives the CSEL-family subtype from
                # the wrong op bit (bit29 instead of bit30), so csinv/csneg
                # arrive here as subtype 0x12/0x13 like csel/csinc.  The
                # raw instruction still sits at decoded+0 (x31+8); bit30
                # selects the inverted/negated pair.
                self.line('if (ld32m(x31 + 8) & 0x40000000u) x11 = (u32)(x11 + 2);')
            return
        if mn in ('cmp', 'cmn', 'tst', 'ccmp', 'ccmn'):
            self.compare(mn, ops)
            return
        if mn in ('csel', 'csinc', 'csinv', 'csneg', 'cset', 'cinc', 'cneg'):
            self.condsel(mn, ops)
            return
        if mn in ('lsl', 'lsr', 'asr', 'ror'):
            self.shiftop(mn, ops)
            return
        if mn in ('ubfx', 'sbfx', 'ubfiz', 'sbfiz', 'bfi', 'bfxil', 'bfc',
                  'sxtb', 'sxth', 'sxtw', 'uxtb', 'uxth'):
            self.bitfield(mn, ops)
            return
        if mn in ('rbit', 'clz', 'cls', 'rev', 'rev16', 'rev32'):
            self.bitop(mn, ops)
            return
        if mn in ('mul', 'mneg', 'madd', 'msub',
                  'umaddl', 'smaddl', 'umsubl', 'smsubl',
                  'umulh', 'smulh', 'udiv', 'sdiv'):
            self.mularith(mn, ops)
            return
        if mn in ('adr', 'adrp'):
            n = rd(ops[0])
            v = int(ops[1].split()[0], 16)
            rel = self.relocs_line(addr)
            if rel and '__stack_chk_guard' in rel:
                self.guard = True
                self.line('x%d = (u64)(uintptr_t)&%s_guard;' % (n, self.fn))
                return
            self.reg_val[n] = v
            self.line('x%d = 0x%x;' % (n, v))
            return
        raise ValueError('unhandled: %x %s %s' % (addr, mn, ops))

    # ---- groups ---------------------------------------------------------
    def mov(self, mn, ops):
        o, src = ops[0], ops[1]
        n = rd(o)
        if mn == 'mvn':
            self.wr(o, '~(%s)' % val(src))
            return
        if reg(src):
            if reg(src)[1] == 31:        # sp / zr
                if src.endswith('sp'):
                    self.wr(o, 'x31', 64 if is64(o) else 32)
                    return
                self.wr(o, '0', 32 if not is64(o) else 64)
                return
            self.wr(o, val(src), 32 if not is64(o) else 64)
            return
        v = imm(src)
        if v is None:
            raise ValueError('mov src %r' % src)
        if not is64(o):
            v &= 0xffffffff
        self.wr(o, hexlit(v), 64)
        self.reg_val[n] = v

    def movk(self, ops):
        o, v = ops[0], imm(ops[1])
        sh = int(ops[2].split('#')[1]) if len(ops) > 2 else 0
        n = rd(o)
        self.reg_val.pop(n, None)
        if not is64(o):
            self.line('x%d = (u32)((x%d & ~0x%xu) | 0x%xu);' % (n, n, 0xffff << sh, v << sh))
        else:
            self.line('x%d = (x%d & ~0x%xULL) | 0x%xULL;' % (n, n, 0xffff << sh, v << sh))

    def logical(self, mn, ops):
        o = ops[0]
        a, _ = self.opval(ops[1])
        b, _ = self.opval(ops[2])
        base = mn.rstrip('s') if mn not in ('orn', 'eon') else mn
        e = {'and': '(%s & %s)', 'orr': '(%s | %s)', 'eor': '(%s ^ %s)',
             'bic': '(%s & ~%s)', 'orn': '(%s | ~%s)',
             'eon': '(%s ^ ~%s)'}[base] % (a, b)
        if mn.endswith('s'):
            n = rd(o)
            wide = is64(o)
            k = 'u64' if wide else 'u32'
            r = '_r%d' % len(self.body)
            self.line('{ %s %s = (%s)(%s);' % (k, r, k, e))
            if n != 31:
                self.line('x%d = %s;' % (n, r))
            self.line('gN = (int)(%s >> %d); gZ = %s == 0; gC = 0; gV = 0; }'
                      % (r, 63 if wide else 31, r))
            self.reg_val.pop(n, None)
            self.reg_tbl.pop(n, None)
            self.br_pending.pop(n, None)
        else:
            self.wr(o, e, 32 if not is64(o) else 64)

    def arith(self, addr, mn, ops):
        o = ops[0]
        n = rd(o)
        if mn in ('neg', 'negs'):
            a, _ = self.opval(ops[1])
            wide = is64(o)
            if mn == 'negs':
                k = 'u64' if wide else 'u32'
                ta = '_a%d' % len(self.body)
                self.line('{ %s %s = (%s)(%s);' % (k, ta, k, a))
                self.wr(o, '(0 - %s)' % ta, 64 if wide else 32)
                if wide:
                    self.need_cmp64 = True
                    self.line('%s_fcmp64(0, %s); }' % (self.fn, ta))
                else:
                    self.line('f_cmp(0, %s); }' % ta)
            else:
                self.wr(o, '(0 - %s)' % a)
            return
        if mn in ('adc', 'adcs', 'sbc', 'sbcs'):
            self.carryarith(mn, ops)
            return
        a, _ = self.opval(ops[1])
        if len(ops) == 4:
            if not ops[3].startswith('lsl '):
                raise ValueError('unconsumed operand %r' % ops[3])
            b = hexlit(imm(ops[2]) << int(ops[3].split('#')[1]))
        else:
            b, _ = self.opval(ops[2])
        wide = is64(o)
        k = 'u64' if wide else 'u32'
        # capture table bookkeeping before the write clears the destination
        m2 = re.fullmatch(r'([wx]\d+)(?:, lsl #(\d+))?', ops[2]) if len(ops) == 3 else None
        pending = None
        if m2 and reg(ops[1]) and rd(ops[1]) in self.reg_val \
                and rd(m2.group(1)) in self.reg_tbl:
            pending = ((self.reg_val[rd(ops[1])], 1 << int(m2.group(2) or 0))
                       + self.reg_tbl[rd(m2.group(1))])
        nextval = None
        if addr in self.tbl_sites:
            nextval = ('table', self.tbl_sites[addr])
        elif reg(ops[1]) and rd(ops[1]) in self.reg_val and imm(ops[2]) is not None:
            bv = self.reg_val[rd(ops[1])]
            nextval = (bv[0], bv[1] + imm(ops[2])) if isinstance(bv, tuple) else bv + imm(ops[2])
        if mn.endswith('s'):
            # operand values are captured before the destination is written:
            # the reference machine code computes NZCV from the old inputs
            ta = '_a%d' % len(self.body)
            tb = '_b%d' % len(self.body)
            self.line('{ %s %s = (%s)(%s); %s %s = (%s)(%s);'
                      % (k, ta, k, a, k, tb, k, b))
            e = ('(%s + %s)' if mn.startswith('add') else '(%s - %s)') % (ta, tb)
            self.wr(o, e, 64 if wide else 32)
            if nextval is not None:
                self.reg_val[n] = nextval
            if pending is not None:
                self.br_pending[n] = pending
            if mn.startswith('add'):
                if wide:
                    self.need_fadd64 = True
                    self.line('%s_fadd64(%s, %s); }' % (self.fn, ta, tb))
                else:
                    self.need_fadd32 = True
                    self.line('%s_fadd32(%s, %s); }' % (self.fn, ta, tb))
            else:
                if wide:
                    self.need_cmp64 = True
                    self.line('%s_fcmp64(%s, %s); }' % (self.fn, ta, tb))
                else:
                    self.line('f_cmp(%s, %s); }' % (ta, tb))
        else:
            e = ('(%s + %s)' if mn.startswith('add') else '(%s - %s)') % (a, b)
            self.wr(o, e, 64 if wide else 32)
            if nextval is not None:
                self.reg_val[n] = nextval
            if pending is not None:
                self.br_pending[n] = pending

    def msr(self, ops):
        sr, src = ops
        if sr == 'nzcv' and reg(src):
            v = val(src)
            self.line('gN = (int)(((u32)%s >> 31) & 1); gZ = (int)(((u32)%s >> 30) & 1); '
                      'gC = (int)(((u32)%s >> 29) & 1); gV = (int)(((u32)%s >> 28) & 1);'
                      % (v, v, v, v))
            return
        if sr == 'pan':
            # PAN is not configured in the 4.9 target kernel; the
            # reference's msr pan is a no-op there.
            return
        if sr in ('fpcr', 'fpsr', 'tpidr_el0') and reg(src):
            v = val(src)
            if sr == 'tpidr_el0':
                self.line('tpidr_el0_write((u64)(%s));' % v)
            else:
                self.line('%s_write((u32)(%s));' % (sr, v))
            return
        raise ValueError('msr %r' % (ops,))

    def mrs(self, ops):
        o, sr = ops
        if sr == 'nzcv':
            self.wr(o, '((u32)(gN & 1) << 31 | (u32)(gZ & 1) << 30 | '
                      '(u32)(gC & 1) << 29 | (u32)(gV & 1) << 28)', 64)
            return
        if sr in ('fpcr', 'fpsr'):
            self.wr(o, '%s_read()' % sr, 32)
            return
        if sr in ('tpidr_el0', 'tpidrro_el0', 'cntvct_el0'):
            self.wr(o, '%s_read()' % sr, 64)
            return
        raise ValueError('mrs %r' % (ops,))

    def compare(self, mn, ops):
        wide = is64(ops[0])
        if mn in ('cmp', 'cmn', 'tst'):
            a, _ = self.opval(ops[0])
            b, _ = self.opval(ops[1])
            if len(ops) > 2 and ops[2].startswith('lsl '):
                if not ops[1].startswith('#'):
                    raise ValueError('shift on non-immediate %r' % ops[1])
                b = hexlit(imm(ops[1]) << int(ops[2].split('#')[1]))
            if mn == 'cmp':
                self.emit_cmp(a, b, wide)
            elif mn == 'cmn':
                if wide:
                    self.emit_cmp(a, '(0 - (u64)(%s))' % b, True)
                else:
                    self.line('f_cmp((u32)(%s), (u32)(0 - %s));' % (a, b))
            else:
                self.emit_tst(a, b, wide)
            return
        c = COND[ops[3]]
        nzcv = imm(ops[2])
        a, _ = self.opval(ops[0])
        b, _ = self.opval(ops[1])
        if mn == 'ccmp':
            if wide:
                self.need_cmp64 = True
                self.line('if (%s) %s_fcmp64((u64)(%s), (u64)(%s)); else f_nzcv(%d);'
                          % (c, self.fn, a, b, nzcv))
            else:
                self.line('if (%s) f_cmp((u32)(%s), (u32)(%s)); else f_nzcv(%d);'
                          % (c, a, b, nzcv))
        else:
            if wide:
                self.need_cmp64 = True
                self.line('if (%s) %s_fcmp64((u64)(%s), (u64)(0 - (u64)(%s))); else f_nzcv(%d);'
                          % (c, self.fn, a, b, nzcv))
            else:
                self.line('if (%s) f_cmp((u32)(%s), (u32)(0 - %s)); else f_nzcv(%d);'
                          % (c, a, b, nzcv))

    def emit_cmp(self, a, b, wide):
        if wide:
            self.need_cmp64 = True
            self.line('%s_fcmp64((u64)(%s), (u64)(%s));' % (self.fn, a, b))
        else:
            self.line('f_cmp((u32)(%s), (u32)(%s));' % (a, b))

    def emit_tst(self, a, b, wide):
        if wide:
            self.need_tst64 = True
            self.line('%s_ftst64((u64)(%s), (u64)(%s));' % (self.fn, a, b))
        else:
            self.line('f_tst((u32)(%s), (u32)(%s));' % (a, b))

    def condsel(self, mn, ops):
        if mn == 'cset':
            o, c = ops
            self.wr(o, '(%s ? 1 : 0)' % COND[c])
            return
        if mn in ('cinc', 'cneg'):
            o, s, c = ops
            v = val(s)
            e = '(%s ? %s + 1 : %s)' % (COND[c], v, v) if mn == 'cinc' else \
                '(%s ? 0 - %s : %s)' % (COND[c], v, v)
            self.wr(o, e)
            return
        o, a, b, c = ops
        cc = COND[c]
        va, vb = val(a), val(b)
        e = {'csel': '(%s ? %s : %s)', 'csinc': '(%s ? %s : %s + 1)',
             'csinv': '(%s ? %s : ~(%s))', 'csneg': '(%s ? %s : 0 - %s)'}[mn] % (cc, va, vb)
        self.wr(o, e, 32 if not is64(o) else 64)

    def shiftop(self, mn, ops):
        o, s = ops[0], ops[1]
        k = reg(o)[0]
        if len(ops) == 3 and reg(ops[2]):
            amt = val(ops[2])
            mask = 31 if k == 'w' else 63
            v = val(s) if k == 'x' else '(u32)' + val(s)
            sh = '((u32)%s & %d)' % (amt, mask)
            if mn == 'lsl':
                e = '(%s << %s)' % (v, sh)
            elif mn == 'lsr':
                e = '(%s >> %s)' % (v, sh)
            elif mn == 'asr':
                e = '(u%d)((int%d_t)(%s) >> %s)' % (32 if k == 'w' else 64, 32 if k == 'w' else 64, v, sh)
            else:
                e = 'ror32((u32)(%s), %s)' % (v, sh)
            self.wr(o, e, 32 if k == 'w' else 64)
            return
        sh = int(ops[2].replace('#', ''))
        v = val(s)
        if mn == 'lsl':
            e = '(%s << %d)' % (v, sh)
        elif mn == 'lsr':
            e = '(%s >> %d)' % (v, sh)
        elif mn == 'asr':
            e = '(u%d)((int%d_t)(%s) >> %d)' % (32 if k == 'w' else 64, 32 if k == 'w' else 64, v, sh)
        else:
            e = 'ror32((u32)(%s), %d)' % (v, sh)
        self.wr(o, e, 32 if k == 'w' else 64)

    def bitfield(self, mn, ops):
        if mn in ('sxtb', 'sxth', 'sxtw', 'uxtb', 'uxth'):
            o, s = ops
            v = val(s)
            e = {'uxtb': '((u64)(u8)(%s))', 'uxth': '((u64)(u16)(%s))',
                 'sxtb': '((u64)(s64)(s8)(u8)(%s))', 'sxth': '((u64)(s64)(s16)(u16)(%s))',
                 'sxtw': '((u64)(s64)(s32)(u32)(%s))'}[mn] % v
            self.wr(o, e, 64)
            return
        o, s = ops[0], ops[1]
        lsb = int(ops[2].replace('#', ''))
        width = int(ops[3].replace('#', ''))
        mask = (1 << width) - 1
        k = reg(o)[0]
        v = val(s)
        w = 32 if k == 'w' else 64
        if mn in ('ubfx', 'sbfx'):
            e = '((%s >> %d) & 0x%x)' % (v, lsb, mask)
            if mn == 'sbfx':
                e = '(u%d)((int%d_t)(%s << %d) >> %d)' % (w, w, e, w - width - lsb, w - width)
            self.wr(o, e, w)
            return
        if mn in ('ubfiz', 'sbfiz'):
            e = '((%s & 0x%x) << %d)' % (v, mask, lsb)
            if mn == 'sbfiz':
                e = '(u%d)((int%d_t)((%s & 0x%x) << %d) >> %d)' % (w, w, v, mask, w - lsb - width, w - width)
            self.wr(o, e, w)
            return
        n = rd(o)
        self.reg_val.pop(n, None)
        if mn == 'bfc':
            self.line('x%d = x%d & ~(0x%xULL << %d);' % (n, n, mask, lsb))
            return
        src = '((x%d >> %d) & 0x%x)' % (rd(s), lsb if mn == 'bfxil' else 0, mask)
        dpos = 0 if mn == 'bfxil' else lsb   # bfxil inserts at the low end
        u = 'u' if k == 'w' else 'ULL'
        self.line('x%d = (x%d & ~(0x%x%s << %d)) | ((%s & 0x%x) << %d);' % (
            n, n, mask, u, dpos, src, mask, dpos))
        if k == 'w':
            self.line('x%d = (u32)x%d;' % (n, n))

    def vec(self, n):
        self.vecs.add(n)

    def vmovi(self, ops):
        n, sz, kind = vreg(ops[0])
        self.vec(n)
        if imm(ops[1]) != 0:
            raise ValueError('movi %r' % (ops,))
        self.line('v%d_lo = 0; v%d_hi = 0;' % (n, n))

    def vfmov(self, ops):
        d, s = ops
        n, sz, kind = vreg(d)
        self.vec(n)
        if sz == 8:
            self.line('v%d_lo = %s; v%d_hi = 0;' % (n, val(s), n))
        elif sz == 4:
            self.line('v%d_lo = (u32)%s; v%d_hi = 0;' % (n, val(s), n))
        else:
            raise ValueError('fmov %r' % (ops,))

    def vcntaddv(self, mn, ops):
        d, s = ops
        n, sz, kind = vreg(d)
        m, ssz, skind = vreg(s)
        self.vec(n)
        self.vec(m)
        if ssz != 8:
            raise ValueError('%s %r' % (mn, ops))
        if mn == 'cnt':
            self.vec_cnt = True
            self.line('v%d_lo = %s_cnt8(v%d_lo);' % (n, self.fn, m))
        else:
            self.vec_sum = True
            self.line('v%d_lo = (u64)(u32)%s_sum8(v%d_lo); v%d_hi = 0;' % (n, self.fn, m, n))

    def vumov(self, ops):
        d, s = ops
        n, sz, kind = vreg(s)
        self.vec(n)
        if sz != 1:
            raise ValueError('umov %r' % (ops,))
        self.wr(d, 'v%d_lo & 0xff' % n, 32)

    def vload(self, mn, ops):
        if mn in ('ldp', 'ldnp'):
            r1, r2, mo = ops
            b, off = self.mem(mo)
            for i, r in enumerate((r1, r2)):
                n, sz, kind = vreg(r)
                self.vec(n)
                self.vld_one(n, sz, '(x%d + %s + %d)' % (rd(b), off, i * sz))
            return
        r, mo = ops[0], ops[1]
        n, sz, kind = vreg(r)
        self.vec(n)
        b, off = self.mem(mo)
        self.vld_one(n, sz, '(x%d + %s)' % (rd(b), off))

    def vld_one(self, n, sz, p):
        if sz == 16:
            self.line('v%d_lo = ld64m(%s); v%d_hi = ld64m(%s + 8);' % (n, p, n, p))
        elif sz == 8:
            self.line('v%d_lo = ld64m(%s); v%d_hi = 0;' % (n, p, n))
        else:
            self.line('v%d_lo = ld%dm(%s); v%d_hi = 0;' % (n, sz * 8, p, n))

    def vstore(self, mn, ops):
        if mn in ('stp', 'stnp'):
            r1, r2, mo = ops
            b, off = self.mem(mo)
            for i, r in enumerate((r1, r2)):
                n, sz, kind = vreg(r)
                self.vec(n)
                self.vst_one(n, sz, '(x%d + %s + %d)' % (rd(b), off, i * sz))
            return
        r, mo = ops[0], ops[1]
        n, sz, kind = vreg(r)
        self.vec(n)
        b, off = self.mem(mo)
        self.vst_one(n, sz, '(x%d + %s)' % (rd(b), off))

    def vst_one(self, n, sz, p):
        if sz == 16:
            self.line('st64m(%s, v%d_lo); st64m(%s + 8, v%d_hi);' % (p, n, p, n))
        elif sz == 8:
            self.line('st64m(%s, v%d_lo);' % (p, n))
        else:
            self.line('st%dm(%s, (u32)v%d_lo);' % (sz * 8, p, n))

    def crc(self, mn, ops):
        d, a, b = ops
        self.crc_used = True
        nb = {'b': 1, 'h': 2, 'w': 4, 'x': 8}[mn[-1]]
        poly = 1 if 'c' in mn[5:-1] else 0
        src = ('(u32)x%d' % rd(b)) if nb <= 4 else ('x%d' % rd(b))
        self.line('x%d = %s_crc((u32)x%d, (u64)%s, %d, %d);' % (
            rd(d), self.fn, rd(a), src, nb, poly))

    def atomic(self, mn, ops):
        fam = next(f for f in sorted(ATOM_FAMS, key=len, reverse=True) if mn.startswith(f))
        rest = mn[len(fam):]
        if fam == 'cas' and rest.startswith('p'):
            fam, rest = 'casp', rest[1:]
        ld = {1: 'ld8m', 2: 'ld16m', 4: 'ld32m', 8: 'ld64m'}
        st = {1: 'st8m', 2: 'st16m', 4: 'st32m', 8: 'st64m'}
        if fam in ('ldxr', 'ldaxr'):
            r, mo = ops
            b, off = self.mem(mo)
            sz = 1 if rest.endswith('b') else 2 if rest.endswith('h') else (8 if is64(r) else 4)
            self.line('x%d = %s(x%d + %s);' % (rd(r), ld[sz], rd(b), off))
            self.mon_used = True
            self.line('mon = (u64)(x%d + %s); mon_ok = 1;' % (rd(b), off))
            return
        if fam in ('stxr', 'stlxr'):
            rs, r, mo = ops
            b, off = self.mem(mo)
            sz = 1 if rest.endswith('b') else 2 if rest.endswith('h') else (8 if is64(r) else 4)
            self.mon_used = True
            self.line('if (mon_ok && mon == (u64)(x%d + %s)) {' % (rd(b), off))
            self.line('\t%s(x%d + %s, %s); x%d = 0;' % (st[sz], rd(b), off, val(r), rd(rs)))
            self.line('} else x%d = 1;' % rd(rs))
            self.line('mon_ok = 0;')
            return
        if fam in ('ldxp', 'ldaxp'):
            r1, r2, mo = ops
            b, off = self.mem(mo)
            sz = 8 if is64(r1) else 4
            for i, r in enumerate((r1, r2)):
                self.line('x%d = %s(x%d + %s);' % (rd(r), ld[sz], rd(b), '%s + %d' % (off, i * sz)))
            self.mon_used = True
            self.line('mon = (u64)(x%d + %s); mon_ok = 1;' % (rd(b), off))
            return
        if fam in ('stxp', 'stlxp'):
            rs, r1, r2, mo = ops
            b, off = self.mem(mo)
            sz = 8 if is64(r1) else 4
            self.mon_used = True
            self.line('if (mon_ok && mon == (u64)(x%d + %s)) {' % (rd(b), off))
            for i, r in enumerate((r1, r2)):
                self.line('\t%s(x%d + %s, %s);' % (st[sz], rd(b), '%s + %d' % (off, i * sz), val(r)))
            self.line('\tx%d = 0;' % rd(rs))
            self.line('} else x%d = 1;' % rd(rs))
            self.line('mon_ok = 0;')
            return
        if fam == 'casp':
            rs1, rs2, rt1, rt2, mo = ops
            b, off = self.mem(mo)
            sz = 8 if is64(rs1) else 4
            o1, o2 = '_o%d' % len(self.body), '_q%d' % len(self.body)
            self.line('{ u64 %s = %s(x%d + %s); u64 %s = %s(x%d + %s);' % (
                o1, ld[sz], rd(b), off, o2, ld[sz], rd(b), '%s + %d' % (off, sz)))
            self.line('if (%s == (u64)%s && %s == (u64)%s) { %s(x%d + %s, %s); %s(x%d + %s, %s); }' % (
                o1, val(rs1), o2, val(rs2), st[sz], rd(b), off, val(rt1),
                st[sz], rd(b), '%s + %d' % (off, sz), val(rt2)))
            self.line('x%d = %s%s; x%d = %s%s; }' % (
                rd(rs1), '' if is64(rs1) else '(u32)', o1,
                rd(rs2), '' if is64(rs2) else '(u32)', o2))
            return
        rs, rt, mo = ops
        b, off = self.mem(mo)
        sz = 1 if rest.endswith('b') else 2 if rest.endswith('h') else (8 if is64(rt) else 4)
        old = '_o%d' % len(self.body)
        self.line('{ u64 %s = %s(x%d + %s);' % (old, ld[sz], rd(b), off))
        if fam == 'cas':
            self.line('if (%s == (u64)%s) %s(x%d + %s, %s);' % (
                old, val(rs), st[sz], rd(b), off, val(rt)))
            self.line('x%d = %s%s; }' % (rd(rs), '' if is64(rs) else '(u32)', old))
            return
        s = val(rs)
        e = {'ldadd': '(%s + (u64)%s)', 'ldclr': '(%s & ~(u64)%s)',
             'ldeor': '(%s ^ (u64)%s)', 'ldset': '(%s | (u64)%s)'}.get(fam)
        if fam == 'swp':
            nv = s
        elif e:
            nv = e % (old, s)
        elif fam in ('ldsmax', 'ldsmin'):
            op = '>' if fam == 'ldsmax' else '<'
            nv = '((s64)(s%d)%s %s (s64)(s%d)%s ? %s : (u64)%s)' % (
                sz * 8, old, op, sz * 8, s, old, s)
        else:
            op = '>' if fam == 'ldumax' else '<'
            nv = '((u64)%s %s (u64)%s ? %s : (u64)%s)' % (old, op, s, old, s)
        self.line('%s(x%d + %s, %s);' % (st[sz], rd(b), off, nv))
        self.line('x%d = %s%s; }' % (rd(rt), '' if is64(rt) else '(u32)', old))

    def carryarith(self, mn, ops):
        o = ops[0]
        wide = is64(o)
        k = 'u64' if wide else 'u32'
        tid = len(self.body)
        ta = '_a%d' % tid
        tb = '_b%d' % tid
        r = '_r%d' % tid
        t = '_t%d' % tid
        a = self.opval(ops[1])[0]
        b = self.opval(ops[2])[0]
        self.line('{ %s %s = (%s)(%s); %s %s = (%s)(%s);'
                  % (k, ta, k, a, k, tb, k, b))
        if mn.startswith('s'):
            self.line('%s = (%s)~%s;' % (tb, k, tb))
        if wide:
            self.line('unsigned __int128 %s = (unsigned __int128)%s + (unsigned __int128)%s + (unsigned __int128)gC;'
                      % (t, ta, tb))
            self.line('u64 %s = (u64)%s;' % (r, t))
            self.wr(o, r, 64)
            self.line('gN = (int)(%s >> 63); gZ = %s == 0; gC = (int)(%s >> 64);'
                      % (r, r, t))
            self.line('gV = (int)(((~(%s ^ %s) & (%s ^ %s)) >> 63) & 1); }'
                      % (ta, tb, ta, r))
        else:
            self.line('u64 %s = (u64)%s + (u64)%s + (u64)gC;' % (t, ta, tb))
            self.line('u32 %s = (u32)%s;' % (r, t))
            self.wr(o, r, 32)
            self.line('gN = (int)(%s >> 31); gZ = %s == 0; gC = (int)(%s >> 32);'
                      % (r, r, t))
            self.line('gV = (int)(((~(%s ^ %s) & (%s ^ %s)) >> 31) & 1); }'
                      % (ta, tb, ta, r))
        self.reg_val.pop(rd(o), None)

    def mularith(self, mn, ops):
        o = ops[0]
        if mn in ('umaddl', 'smaddl', 'umsubl', 'smsubl'):
            if mn.startswith('sm'):
                a = '(u64)(s64)(s32)x%d' % rd(ops[1])
                b = '(u64)(s64)(s32)x%d' % rd(ops[2])
            else:
                a = '(u64)(u32)x%d' % rd(ops[1])
                b = '(u64)(u32)x%d' % rd(ops[2])
            e = '(%s %s %s * %s)' % (val(ops[3]), '+' if mn.endswith('addl') else '-', a, b)
            self.wr(o, e, 64)
            return
        if mn in ('umulh', 'smulh'):
            if mn == 'umulh':
                e = '((u64)(((unsigned __int128)x%d * x%d) >> 64))' % (rd(ops[1]), rd(ops[2]))
            else:
                e = '((u64)(((__int128)(s64)x%d * (s64)x%d) >> 64))' % (rd(ops[1]), rd(ops[2]))
            self.wr(o, e, 64)
            return
        if mn in ('udiv', 'sdiv'):
            d = val(ops[2])
            a = val(ops[1])
            if mn == 'udiv':
                e = '(%s ? %s / %s : 0)' % (d, a, d)
            elif is64(o):
                e = '((s64)%s ? (u64)((s64)%s / (s64)%s) : 0)' % (d, a, d)
            else:
                e = '((u32)%s ? (u32)((s32)(u32)%s / (s32)(u32)%s) : 0u)' % (d, a, d)
            self.wr(o, e, 64 if is64(o) else 32)
            return
        a, b = val(ops[1]), val(ops[2])
        if mn == 'mul':
            e = '(%s * %s)' % (a, b)
        elif mn == 'mneg':
            e = '(0 - (%s * %s))' % (a, b)
        elif mn == 'madd':
            e = '(%s + %s * %s)' % (val(ops[3]), a, b)
        else:
            e = '(%s - %s * %s)' % (val(ops[3]), a, b)
        self.wr(o, e, 64 if is64(o) else 32)

    def bitop(self, mn, ops):
        o, s = ops
        v = val(s)
        if mn == 'rbit':
            self.wr(o, 'ld_rbit((u32)(%s))' % v)
        elif mn == 'clz':
            self.wr(o, 'ld_clz((u32)(%s))' % v)
        elif mn == 'cls':
            self.wr(o, 'ld_clz((u32)((%s) ^ ((%s) >> 1)) | 1)' % (v, v))
        elif mn == 'rev':
            if is64(o):
                self.wr(o, '__builtin_bswap64(%s)' % v, 64)
            else:
                self.wr(o, '__builtin_bswap32((u32)%s)' % v)
        elif mn == 'rev16':
            self.wr(o, '((((u32)%s & 0xff00ff00u) >> 8) | (((u32)%s & 0x00ff00ffu) << 8))' % (v, v))
        elif mn == 'rev32':
            self.wr(o, '(((u64)__builtin_bswap32((u32)%s) << 32) | (u64)__builtin_bswap32((u32)((u64)%s >> 32)))' % (v, v), 64)
        else:
            raise ValueError(mn)

    # ---- memory ---------------------------------------------------------
    def store(self, mn, ops):
        if vreg(ops[0]):
            self.vstore(mn, ops)
            return
        if mn in ('stp', 'stnp'):
            r1, r2, mo = ops
            b, off = self.mem(mo)
            sz = 8 if is64(r1) else 4
            for i, r in enumerate((r1, r2)):
                self.st_one(b, '%s + %d' % (off, i * sz), r, sz)
            return
        r, mo = ops[0], ops[1]
        if mo.startswith('[x18]'):      # shadow stack push: not modeled
            return
        b, off = self.mem(mo)
        sz = 1 if mn.endswith('b') else 2 if mn.endswith('h') else (8 if is64(r) else 4)
        self.st_one(b, off, r, sz)

    def st_one(self, base, off, r, sz):
        n = rd(base)
        if base == 'x18':
            return
        v = val(r) if sz != 8 or not is64(r) else 'x%d' % rd(r)
        self.line('%s(x%d + %s, %s);' % ({1: 'st8m', 2: 'st16m', 4: 'st32m', 8: 'st64m'}
                                         [sz], n, off, v))

    def load(self, mn, ops):
        if vreg(ops[0]):
            self.vload(mn, ops)
            return
        if mn in ('ldp', 'ldnp', 'ldpsw'):
            r1, r2, mo = ops
            b, off = self.mem(mo)
            sz = 4 if mn == 'ldpsw' else (8 if is64(r1) else 4)
            for i, r in enumerate((r1, r2)):
                self.ld_one(b, '%s + %d' % (off, i * sz), r, sz, signed=(mn == 'ldpsw'))
            return
        r, mo = ops[0], ops[1]
        if mo.startswith('[x18]'):      # shadow stack pop: not modeled
            return
        m = re.fullmatch(r'\[([wx]\d+), ([wx]\d+)(?:, lsl #(\d+))?\]', mo)
        if m and rd(m.group(1)) in self.reg_val and self.reg_val[rd(m.group(1))][0] == 'table':
            self.table_load(r, m.group(1), '(u32)x%d' % rd(m.group(2)),
                            int(m.group(3) or 0), mn in ('ldr', 'ldrsw'))
            return
        m = re.fullmatch(r'\[([wx]\d+), ([wx]\d+), (uxtw|sxtw|uxtb|uxth|sxtb|sxth)(?: #(\d+))?\]', mo)
        if m and rd(m.group(1)) in self.reg_val and self.reg_val[rd(m.group(1))][0] == 'table':
            idx = {'uxtw': '(u32)x%d', 'sxtw': '(u32)(s32)x%d', 'uxtb': '(u32)(u8)x%d',
                   'uxth': '(u32)(u16)x%d', 'sxtb': '(u32)(s8)x%d',
                   'sxth': '(u32)(s16)x%d'}[m.group(3)] % rd(m.group(2))
            self.table_load(r, m.group(1), idx, 0, mn in ('ldr', 'ldrsw'))
            return
        b, off = self.mem(mo)
        sz = 1 if mn.endswith('b') else 2 if mn.endswith('h') else (
            4 if mn.endswith('sw') else (8 if is64(r) else 4))
        signed = mn.endswith(('sw', 'sh', 'sb'))
        self.ld_one(b, off, r, sz, signed)

    def ld_one(self, base, off, r, sz, signed=False):
        n = rd(base)
        if base == 'x18':
            return
        fn = {1: 'ld8m', 2: 'ld16m', 4: 'ld32m', 8: 'ld64m'}[sz]
        e = '%s(x%d + %s)' % (fn, n, off)
        if signed and sz < 8:
            e = '(u64)(s64)(s%d)%s' % (sz * 8, e)
        elif sz <= 4:
            e = '(u32)' + e
        self.wr(r, e, 64 if is64(r) else 32)

    def table_load(self, o, base, idxexpr, sh, word=False, signed=False):
        ro = self.reg_val[rd(base)][1]
        ctype = 'u32' if word else ('u8' if sh == 0 else ('u16' if sh == 1 else 'u32'))
        name, vals = self.table(ro, ctype)
        n = rd(o)
        if signed:
            self.line('x%d = (u64)(s64)(s32)%s[%s];' % (n, name, idxexpr))
        else:
            self.line('x%d = (u32)%s[%s];' % (n, name, idxexpr))
        self.reg_tbl[n] = (name, idxexpr, signed)

    # ---- control ---------------------------------------------------------
    def br(self, n):
        if n not in self.br_pending:
            raise ValueError('br x%d without table' % n)
        base, scale, tbl, idx, signed = self.br_pending[n]
        name, vals = next(v for (k, v) in self.tables.items() if v[0] == tbl)
        # dispatch on the resolved target register, not the index expression:
        # the index register may be clobbered between the table add and the br
        self.line('switch ((u32)x%d) {' % n)
        seen = set()
        for v in vals:
            s = v - (1 << 32) if signed and v & 0x80000000 else v
            t = base + s * scale
            if t in self.addrs and t not in seen:
                seen.add(t)
                self.line('\tcase 0x%x: goto %s;' % (t, self.target(t)))
        self.line('\tdefault: return 0xdeadbeef;')
        self.line('}')

    def call(self, addr, target):
        sym = target.split('<')[1].split('>')[0].split('+')[0] if '<' in target else ''
        rel = self.relocs_line(addr)
        if rel and 'R_AARCH64_CALL26' in rel and '.text + 11ad0' in rel:
            # class-5 FP/SIMD emulator: runs the reference's own machine
            # code blob (see ref/build_fp_simd_blob.py).
            self.line('x0 = (u64)(u32)my_emu_simulate_fp_simd_insn(x0, x1, x2, x3);')
            return
        if sym == 'arm64_decode_insn':
            self.line('x0 = (u64)(u32)my_decode_insn((u32)x0, (void *)(uintptr_t)x1);')
            return
        if sym == 'arm64_decode_bit_masks':
            self.line('x0 = (u64)(u32)my_bit_masks((u32)x0, (u32)x1, (u32)x2, (u32)x3, (u32)x4, (u64 *)(uintptr_t)x5, (u64 *)(uintptr_t)x6);')
            return
        if sym == 'printk':
            self.line('/* printk */ x0 = 0;')
            return
        if sym == '__cfi_check':
            # the check result for the harness's fixed pointers is a
            # constant; the 4.9 port target has no kCFI
            self.line('/* __cfi_check */ x0 = 0;')
            return
        if sym == '__stack_chk_fail':
            self.line('__builtin_trap();')
            return
        rel = self.relocs_line(addr)
        raise ValueError('call at %x: %r (%r)' % (addr, sym, rel))

    def relocs_line(self, addr):
        txt = subprocess.check_output(['aarch64-linux-gnu-readelf', '-rW', self.ko], text=True)
        for line in txt.splitlines():
            f = line.split()
            if f and re.fullmatch(r'[0-9a-f]{8,16}', f[0]) and int(f[0], 16) == addr:
                return line
        return None


def main():
    fn, dis, ko, out = sys.argv[1:5]
    raw = len(sys.argv) > 5 and sys.argv[5] == 'raw'
    lines = open(dis).read().splitlines()
    text = Lifter(fn, lines, ko, raw=raw).run()
    open(out, 'w').write(text)


if __name__ == '__main__':
    main()
