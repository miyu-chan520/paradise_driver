/* generated from p3.c by extract_emu.sh - do not edit */
#define Q_STORE(n) case n: asm volatile("str q" #n ", [%0]" :: "r"(dst) : "memory"); break
static void q_store(int i, void *dst)
{
	switch (i) {
	Q_STORE(0);  Q_STORE(1);  Q_STORE(2);  Q_STORE(3);
	Q_STORE(4);  Q_STORE(5);  Q_STORE(6);  Q_STORE(7);
	Q_STORE(8);  Q_STORE(9);  Q_STORE(10); Q_STORE(11);
	Q_STORE(12); Q_STORE(13); Q_STORE(14); Q_STORE(15);
	Q_STORE(16); Q_STORE(17); Q_STORE(18); Q_STORE(19);
	Q_STORE(20); Q_STORE(21); Q_STORE(22); Q_STORE(23);
	Q_STORE(24); Q_STORE(25); Q_STORE(26); Q_STORE(27);
	Q_STORE(28); Q_STORE(29); Q_STORE(30); Q_STORE(31);
	}
}

#define Q_LOAD(n) case n: asm volatile("ldr q" #n ", [%0]" :: "r"(src) : "memory"); break
static void q_load(int i, const void *src)
{
	switch (i) {
	Q_LOAD(0);  Q_LOAD(1);  Q_LOAD(2);  Q_LOAD(3);
	Q_LOAD(4);  Q_LOAD(5);  Q_LOAD(6);  Q_LOAD(7);
	Q_LOAD(8);  Q_LOAD(9);  Q_LOAD(10); Q_LOAD(11);
	Q_LOAD(12); Q_LOAD(13); Q_LOAD(14); Q_LOAD(15);
	Q_LOAD(16); Q_LOAD(17); Q_LOAD(18); Q_LOAD(19);
	Q_LOAD(20); Q_LOAD(21); Q_LOAD(22); Q_LOAD(23);
	Q_LOAD(24); Q_LOAD(25); Q_LOAD(26); Q_LOAD(27);
	Q_LOAD(28); Q_LOAD(29); Q_LOAD(30); Q_LOAD(31);
	}
}

static u32 fpsr_read(void)
{
	u64 v;

	asm volatile("mrs %0, fpsr" : "=r"(v));
	return (u32)v;
}

static void fpsr_write(u32 v)
{
	asm volatile("msr fpsr, %0" :: "r"((u64)v));
}

static u32 fpcr_read(void)
{
	u64 v;

	asm volatile("mrs %0, fpcr" : "=r"(v));
	return (u32)v;
}

static void fpcr_write(u32 v)
{
	asm volatile("msr fpcr, %0" :: "r"((u64)v));
}

static bool bp_emu_ls(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_lsp(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_fp2(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_fp1(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_fcmp(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_vfp(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_vfe(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_mem_copy(void *kdst, u64 uaddr, u64 len, bool to_user);
static u64 bp_reg_get(struct pt_regs *regs, int r);
static void bp_reg_set(struct pt_regs *regs, int r, u64 v, int bytes);

static s64 bp_sext(u64 v, int bits)
{
	u64 m = 1ULL << (bits - 1);

	return (s64)((v ^ m) - m);
}

/* NZCV update, bits 31..28 of pstate */
static void bp_set_flags(struct pt_regs *regs, u64 res, int carry, int overflow,
			 int width)
{
	u64 mask = width == 64 ? ~0ULL : 0xffffffffULL;
	u64 f = regs->pstate & ~(0xfULL << 28);
	int n = (res >> (width - 1)) & 1;
	int z = (res & mask) == 0;

	f |= ((u64)n << 31) | ((u64)z << 30) | ((u64)(carry & 1) << 29) |
	     ((u64)(overflow & 1) << 28);
	regs->pstate = f;
}

/* condition code evaluation against NZCV in pstate */
static bool bp_cond_eval(u64 pstate, int cond)
{
	int n = (pstate >> 31) & 1, z = (pstate >> 30) & 1;
	int c = (pstate >> 29) & 1, v = (pstate >> 28) & 1;

	switch (cond) {
	case 0:  return z;
	case 1:  return !z;
	case 2:  return c;
	case 3:  return !c;
	case 4:  return n;
	case 5:  return !n;
	case 6:  return v;
	case 7:  return !v;
	case 8:  return c && !z;
	case 9:  return !c || z;
	case 10: return n == v;
	case 11: return n != v;
	case 12: return !z && n == v;
	case 13: return z || n != v;
	case 14: return true;
	default: return false;
	}
}

static u64 bp_ror(u64 v, int amount, int width)
{
	u64 m = width == 64 ? ~0ULL : 0xffffffffULL;

	amount &= width - 1;
	if (!amount)
		return v & m;
	return ((v >> amount) | (v << (width - amount))) & m;
}

static u64 bp_shift(u64 v, int type, int amount, int width)
{
	if (width == 32)
		v = (u32)v;
	if (!amount)
		return v;
	switch (type) {
	case 0:  return (v << amount) & (width == 64 ? ~0ULL : 0xffffffffULL);
	case 1:  return width == 64 ? v >> amount : (u32)v >> amount;
	case 2:  return (u64)(width == 64 ? (s64)v >> amount : (s32)v >> amount);
	default: return bp_ror(v, amount, width);
	}
}

static bool bp_emulate(struct pt_regs *regs)
{
	u32 insn;
	u64 pc = regs->pc;
	int rd, rn, sf;

	if (!user_mode(regs))
		return false;
	/* raw fault-safe accessor: get_user() calls might_fault(), which is
	 * illegal in exception context */
	if (__arch_copy_from_user(&insn, (const void __user *)pc, sizeof(insn)))
		return false;
	rd = insn & 0x1f;
	rn = (insn >> 5) & 0x1f;
	sf = (insn >> 31) & 1;

	/* HINT space: the architecture permits every hint to be a nop, which
	 * covers nop, bti, paciasp/autiasp on a pre-8.3 core, yield, wfe... */
	if ((insn & 0xfffff01f) == 0xd503201f) {
		regs->pc = pc + 4;
		return true;
	}

	/* movz / movn / movk, 32 and 64 bit */
	if ((insn & 0x1f800000) == 0x12800000) {
		u32 opc = (insn >> 29) & 3;
		u32 hw = (insn >> 21) & 3;
		u64 imm = (u64)((insn >> 5) & 0xffff) << (hw * 16);
		u64 mask = 0xffffULL << (hw * 16);
		u64 v;

		if (rd == 31 || opc == 1)
			return false;
		if (opc == 0)             /* movn */
			v = ~imm;
		else if (opc == 2)        /* movz */
			v = imm;
		else                     /* movk */
			v = (regs->regs[rd] & ~mask) | imm;
		if (!sf)
			v = (u32)v;
		regs->regs[rd] = v;
		regs->pc = pc + 4;
		return true;
	}

	/* mov Rd, Rm  ==  orr Rd, XZR, Rm (shift 0).  Rm=31 is XZR, not SP:
	 * regs[31] aliases sp in struct pt_regs. */
	if ((insn & 0xffe0ffe0) == 0x2a0003e0 ||
	    (insn & 0xffe0ffe0) == 0xaa0003e0) {
		if (rd == 31)
			return false;
		regs->regs[rd] = sf ? bp_reg_get(regs, (insn >> 16) & 0x1f)
				    : (u32)bp_reg_get(regs, (insn >> 16) & 0x1f);
		regs->pc = pc + 4;
		return true;
	}

	/* add/sub immediate: sp is register 31 when S=0, xzr when S=1 */
	if (((insn & 0x1f800000) == 0x11000000) && !(insn & 0x00400000)) {
		int S = (insn >> 29) & 1;
		u64 imm = (insn >> 10) & 0xfff;
		u64 a = rn == 31 ? regs->sp : regs->regs[rn];
		u64 v;
		int carry, ovf;

		if (!sf) {
			a = (u32)a;
			imm = (u32)imm;
		}
		if (insn & (1u << 30)) {          /* sub */
			v = a - imm;
			carry = a >= imm;
			ovf = (int)(((a ^ imm) & (a ^ v)) >> (sf ? 63 : 31)) & 1;
		} else {
			v = a + imm;
			/* 32-bit carry is the truncated comparison: a 64-bit
			 * v < a misses 0xffffffff + 1 */
			carry = sf ? (v < a) : ((u32)v < (u32)a);
			ovf = (int)(((a ^ v) & (imm ^ v)) >> (sf ? 63 : 31)) & 1;
		}
		if (!sf)
			v = (u32)v;
		if (S)
			bp_set_flags(regs, v, carry, ovf, sf ? 64 : 32);
		if (rd == 31) {
			if (!S)
				regs->sp = v;
		} else {
			regs->regs[rd] = v;
		}
		regs->pc = pc + 4;
		return true;
	}

	/* adr / adrp */
	if ((insn & 0x1f000000) == 0x10000000) {
		s64 imm;

		if (rd == 31)
			return false;
		imm = ((s64)((insn >> 5) & 0x7ffff) << 2) | ((insn >> 29) & 3);
		imm = (imm << 43) >> 43;          /* sign-extend 21 bits */
		regs->regs[rd] = (insn & (1u << 31))
			? (pc & ~0xfffULL) + (imm << 12)
			: pc + imm;
		regs->pc = pc + 4;
		return true;
	}

	/* b / bl */
	if ((insn & 0x7c000000) == 0x14000000) {
		s64 off = (s64)(insn & 0x03ffffff) << 2;

		off = (off << 36) >> 36;          /* sign-extend 28 bits */
		if (insn & 0x80000000)
			regs->regs[30] = pc + 4;
		regs->pc = pc + off;
		return true;
	}

	/* ret / br */
	if ((insn & 0xfffffc1f) == 0xd65f0000 ||
	    (insn & 0xfffffc1f) == 0xd61f0000) {
		regs->pc = bp_reg_get(regs, rn);
		return true;
	}

	/* b.cond */
	if ((insn & 0xff000010) == 0x54000000) {
		int cond = insn & 0xf;
		s64 off = bp_sext((insn >> 5) & 0x7ffff, 19) << 2;

		if (cond == 15)
			return false;            /* nv: never guessed */
		regs->pc = bp_cond_eval(regs->pstate, cond) ? pc + off : pc + 4;
		return true;
	}

	/* cbz / cbnz */
	if ((insn & 0x7e000000) == 0x34000000) {
		int sf = insn >> 31, op = (insn >> 24) & 1;
		int rt = insn & 0x1f;
		u64 val = rt == 31 ? 0 : regs->regs[rt];
		s64 off = bp_sext((insn >> 5) & 0x7ffff, 19) << 2;
		bool zero;

		if (!sf)
			val = (u32)val;
		zero = val == 0;
		regs->pc = (zero ^ op) ? pc + off : pc + 4;
		return true;
	}

	/* tbz / tbnz */
	if ((insn & 0x7e000000) == 0x36000000) {
		int rt = insn & 0x1f, op = (insn >> 24) & 1;
		int bit = ((insn >> 26) & 0x20) | ((insn >> 19) & 0x1f);
		u64 val = rt == 31 ? 0 : regs->regs[rt];
		s64 off = bp_sext((insn >> 5) & 0x3fff, 14) << 2;
		bool set = (val >> bit) & 1;

		/* TBZ branches when the bit is clear, TBNZ when it is set:
		 * branch iff set == op */
		regs->pc = (set == (bool)op) ? pc + off : pc + 4;
		return true;
	}

	/* ldr literal (w/x, ldrsw); prfm is a nop */
	if ((insn & 0x3b000000) == 0x18000000) {
		int opc = insn >> 30, v = (insn >> 26) & 1;
		int rt = insn & 0x1f;
		s64 off = bp_sext((insn >> 5) & 0x7ffff, 19) << 2;
		u64 addr = pc + off, val = 0;
		int nb;

		if (v)
			return false;
		if (opc == 3) {                          /* prfm */
			regs->pc = pc + 4;
			return true;
		}
		nb = opc == 0 ? 4 : 8;
		if (!bp_mem_copy(&val, addr, nb, false))
			return false;
		if (opc == 2)
			val = (u64)(s64)(s32)val;
		bp_reg_set(regs, rt, val, nb);
		regs->pc = pc + 4;
		return true;
	}

	/* logical shifted register (AND/ORR/EOR/ANDS and the inverted
	 * ORN/EON/BICS/MVN forms) */
	if ((insn & 0x1f000000) == 0x0a000000) {
		int opc = (insn >> 29) & 3, sh = (insn >> 22) & 3;
		int amt = (insn >> 10) & 0x3f;
		int n = (insn >> 21) & 1, rn2 = (insn >> 5) & 0x1f;
		int rm = (insn >> 16) & 0x1f;
		u64 a, b;

		if (!sf && amt >= 32)
			return false;
		a = bp_reg_get(regs, rn2);
		b = bp_shift(bp_reg_get(regs, rm), sh, amt, sf ? 64 : 32);
		if (n)                           /* orn / eon / bics / mvn */
			b = ~b & (sf ? ~0ULL : 0xffffffffULL);
		if (opc == 0 || opc == 3)
			a &= b;
		else if (opc == 1)
			a |= b;
		else
			a ^= b;
		if (!sf)
			a = (u32)a;
		if (opc == 3)                    /* ANDS: N,Z from result, C=V=0 */
			bp_set_flags(regs, a, 0, 0, sf ? 64 : 32);
		if (rd != 31)
			regs->regs[rd] = a;
		regs->pc = pc + 4;
		return true;
	}

	/* logical immediate: and/orr/eor/ands with a bitmask immediate.
	 * The mask decoder is the ARM DecodeBitMasks pseudocode for the
	 * logical-immediate form; the harness proves it against every valid
	 * immediate (emu_test/, exhaustive sweep). */
	if ((insn & 0x1f800000) == 0x12000000) {
		u32 opc = (insn >> 29) & 3;
		u32 n = (insn >> 22) & 1;
		u32 immr = (insn >> 16) & 0x3f, imms = (insn >> 10) & 0x3f;
		int width = sf ? 64 : 32;
		u64 m = width == 64 ? ~0ULL : 0xffffffffULL;
		u64 mask, a;
		u32 len = 0, levels, s, rr, esize, i;
		u64 welem, wmask, emask;

		/* N selects the element size for 64-bit forms; a 32-bit
		 * (sf=0) logical immediate always has N=0 */
		if (!sf && n)
			return false;
		/* len = highest set bit of N:NOT(imms) */
		{
			u32 v = (n << 6) | (~imms & 0x3f);

			for (i = 0; i < 7; i++)
				if (v & (1u << i))
					len = i;
		}
		if (len < 1)
			return false;
		levels = (1u << len) - 1;
		if ((imms & levels) == levels)
			return false;
		s = imms & levels;
		rr = immr & levels;
		esize = 1u << len;
		welem = s + 1 >= 64 ? ~0ULL : ((1ULL << (s + 1)) - 1);
		emask = esize == 64 ? ~0ULL : ((1ULL << esize) - 1);
		wmask = rr ? (((welem >> rr) |
			       (welem << (esize - rr))) & emask)
			   : (welem & emask);
		mask = 0;
		for (i = 0; i < (u32)width; i += esize)
			mask |= wmask << i;
		mask &= m;

		a = (rn == 31 ? 0 : regs->regs[rn]) & m;
		if (opc == 0 || opc == 3)
			a &= mask;
		else if (opc == 1)
			a |= mask;
		else
			a ^= mask;
		if (opc == 3)                    /* ANDS: C=V=0 */
			bp_set_flags(regs, a, 0, 0, width);
		if (rd != 31)
			regs->regs[rd] = a;
		regs->pc = pc + 4;
		return true;
	}

	/* add/sub shifted register */
	if ((insn & 0x1f200000) == 0x0b000000) {
		int S = (insn >> 29) & 1;
		int sh = (insn >> 22) & 3, amt = (insn >> 10) & 0x3f;
		int rn2 = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f;
		u64 a, b, v;
		int carry, ovf;

		if (!sf && amt >= 32)
			return false;
		/* Rn=31 in this form is XZR, not SP: SP as a source is the
		 * extended-register encoding, which this emulator rejects */
		a = rn2 == 31 ? 0 : regs->regs[rn2];
		b = bp_shift(rm == 31 ? 0 : regs->regs[rm], sh, amt,
			     sf ? 64 : 32);
		if (!sf) {
			a = (u32)a;
			b = (u32)b;
		}
		if (insn & (1u << 30)) {          /* sub */
			v = a - b;
			carry = a >= b;
			ovf = (int)(((a ^ b) & (a ^ v)) >> (sf ? 63 : 31)) & 1;
		} else {
			v = a + b;
			carry = sf ? (v < a) : ((u32)v < (u32)a);
			ovf = (int)(((a ^ v) & (b ^ v)) >> (sf ? 63 : 31)) & 1;
		}
		if (!sf)
			v = (u32)v;
		if (S)
			bp_set_flags(regs, v, carry, ovf, sf ? 64 : 32);
		if (rd == 31) {
			if (!S)
				regs->sp = v;
		} else {
			regs->regs[rd] = v;
		}
		regs->pc = pc + 4;
		return true;
	}

	/* add/sub extended register: Rn may be SP, Rm is extended, Rd writes
	 * SP when S=0 */
	if ((insn & 0x1f200000) == 0x0b200000) {
		int S = (insn >> 29) & 1;
		int option = (insn >> 13) & 7, sh = (insn >> 10) & 7;
		int rn2 = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f;
		u64 a, b, v;
		int carry, ovf;

		if (sh > 4)
			return false;
		a = rn2 == 31 ? regs->sp : regs->regs[rn2];
		b = rm == 31 ? 0 : regs->regs[rm];
		switch (option) {
		case 0: b = (u8)b; break;                 /* uxtb */
		case 1: b = (u16)b; break;                /* uxth */
		case 2: b = (u32)b; break;                /* uxtw */
		case 3: break;                           /* lsl / uxtx */
		case 4: b = (u64)(s64)(s8)b; break;       /* sxtb */
		case 5: b = (u64)(s64)(s16)b; break;      /* sxth */
		case 6: b = (u64)(s64)(s32)b; break;      /* sxtw */
		default: break;                          /* sxtx */
		}
		b <<= sh;
		if (!sf) {
			a = (u32)a;
			b = (u32)b;
		}
		if (insn & (1u << 30)) {          /* sub */
			v = a - b;
			carry = a >= b;
			ovf = (int)(((a ^ b) & (a ^ v)) >> (sf ? 63 : 31)) & 1;
		} else {
			v = a + b;
			carry = sf ? (v < a) : ((u32)v < (u32)a);
			ovf = (int)(((a ^ v) & (b ^ v)) >> (sf ? 63 : 31)) & 1;
		}
		if (!sf)
			v = (u32)v;
		if (S)
			bp_set_flags(regs, v, carry, ovf, sf ? 64 : 32);
		if (rd == 31) {
			if (!S)
				regs->sp = v;
		} else {
			regs->regs[rd] = v;
		}
		regs->pc = pc + 4;
		return true;
	}

	/* csel / csinc / csinv / csneg */
	if ((insn & 0x1fe00000) == 0x1a800000) {
		int cond = (insn >> 12) & 0xf;
		int op = (insn >> 30) & 1, s2 = (insn >> 10) & 1;
		u64 a = bp_reg_get(regs, rn);
		u64 b = bp_reg_get(regs, (insn >> 16) & 0x1f);
		u64 v;

		if (bp_cond_eval(regs->pstate, cond)) {
			v = a;
		} else if (!op && !s2) {
			v = b;                   /* csel */
		} else if (!op && s2) {
			v = b + 1;               /* csinc */
		} else if (op && !s2) {
			v = ~b;                  /* csinv */
		} else {
			v = (u64)(-b);           /* csneg */
		}
		if (rd != 31)
			regs->regs[rd] = sf ? v : (u32)v;
		regs->pc = pc + 4;
		return true;
	}

	/* madd / msub */
	if ((insn & 0x7fe00000) == 0x1b000000) {
		int ra = (insn >> 10) & 0x1f;
		u64 n = bp_reg_get(regs, rn);
		u64 m = bp_reg_get(regs, (insn >> 16) & 0x1f);
		u64 acc = bp_reg_get(regs, ra);   /* Ra=31 is XZR (mul/mneg) */
		u64 v;

		/* madd: Ra + Rn*Rm   msub: Ra - Rn*Rm */
		if (sf) {
			v = (insn & 0x8000) ? acc - n * m : n * m + acc;
		} else {
			u32 p = (u32)n * (u32)m;

			v = (insn & 0x8000) ? (u32)acc - p : p + (u32)acc;
			v = (u32)v;
		}
		if (rd != 31)
			regs->regs[rd] = v;
		regs->pc = pc + 4;
		return true;
	}

	/* udiv / sdiv */
	if ((insn & 0x7fe0fc00) == 0x1ac00800 ||
	    (insn & 0x7fe0fc00) == 0x1ac00c00) {
		bool is_sdiv = (insn & 0x400) != 0;
		u64 dn = bp_reg_get(regs, rn);
		u64 dd = bp_reg_get(regs, (insn >> 16) & 0x1f);
		u64 v;

		/* divide-by-zero is left to the step: its exact result is
		 * not verified against this hardware on this bench */
		if (!dd)
			return false;
		if (!is_sdiv) {                  /* udiv */
			v = sf ? dn / dd : (u32)((u32)dn / (u32)dd);
		} else if (sf) {                 /* sdiv */
			s64 a = (s64)dn, b = (s64)dd;

			v = (a == (s64)0x8000000000000000ULL && b == -1)
				? dn : (u64)(a / b);
		} else {
			s32 a = (s32)dn, b = (s32)dd;

			v = (a == (s32)0x80000000 && b == -1)
				? (u32)a : (u32)(a / b);
		}
		if (rd != 31)
			regs->regs[rd] = v;
		regs->pc = pc + 4;
		return true;
	}

	/* extr */
	if ((insn & 0x1fa00000) == 0x13800000) {
		u32 imms = (insn >> 10) & 0x3f;
		u64 lo = bp_reg_get(regs, (insn >> 16) & 0x1f);
		u64 hi = bp_reg_get(regs, rn);

		if (((insn >> 22) & 1) != (u32)sf)
			return false;
		if (!sf) {
			if (imms >= 32)
				return false;
			if (rd != 31)
				regs->regs[rd] = (u32)((lo >> imms) |
						      (hi << ((32 - imms) & 31)));
		} else if (rd != 31) {
			regs->regs[rd] = imms ? ((lo >> imms) |
						(hi << (64 - imms))) : lo;
		}
		regs->pc = pc + 4;
		return true;
	}

	/* bitfield: ubfm / sbfm / bfm (lsl/lsr/asr/ubfx/sbfx/ubfiz/sbfiz and
	 * bfi/bfxil aliases).  The field is the rotated source masked to the
	 * field width; the mask is wmask from the ARM bitmask decode, so the
	 * wrap-around case (immr + width > datasize) comes out right:
	 *   imms >= immr:  wmask = mask(imms-immr+1) at bit 0
	 *   imms <  immr:  wmask = mask(imms+1) << (width-immr)
	 *   sbfm sign-extends the field, bfm merges it into Rd under wmask */
	if ((insn & 0x1f800000) == 0x13000000) {
		u32 opc = (insn >> 29) & 3;
		u32 immr = (insn >> 16) & 0x3f, imms = (insn >> 10) & 0x3f;
		int width = sf ? 64 : 32;
		u64 m = width == 64 ? ~0ULL : 0xffffffffULL;
		u64 src = bp_reg_get(regs, rn) & m, field, wmask;
		u32 fw;

		if (((insn >> 22) & 1) != (u32)sf)
			return false;
		if (!sf && (immr >= 32 || imms >= 32))
			return false;
		if (opc == 3)                    /* reserved */
			return false;
		if (imms >= immr) {
			u32 n = imms - immr + 1;

			wmask = n >= (u32)width ? m : ((1ULL << n) - 1);
			field = bp_ror(src, immr, width) & wmask;
		} else {
			u32 n = imms + 1;

			wmask = ((n >= (u32)width ? m : ((1ULL << n) - 1))
				 << ((width - immr) & (width - 1))) & m;
			field = (src << ((width - immr) & (width - 1))) & wmask;
		}
		if (opc == 1) {                  /* bfm: insert under wmask */
			if (rd != 31)
				regs->regs[rd] = ((regs->regs[rd] & ~wmask) |
						  field) & m;
			regs->pc = pc + 4;
			return true;
		}
		fw = (imms - immr + 1) & (width - 1);
		if (fw == 0)
			fw = width;
		if (opc == 0 && fw < (u32)width) {    /* sbfm: sign-extend */
			u32 sh = width - fw;

			if (width == 64)
				field = (u64)((s64)(field << sh) >> sh);
			else
				field = (u32)((s32)((u32)field << sh) >> sh);
		}
		if (rd != 31)
			regs->regs[rd] = field & m;
		regs->pc = pc + 4;
		return true;
	}

	/* data-processing 1-source: rbit / rev16 / rev32 / rev / clz / cls */
	if ((insn & 0x7fff0000) == 0x5ac00000) {
		u32 op = (insn >> 10) & 0x3f;
		u64 s = bp_reg_get(regs, rn), v;
		int i, w = sf ? 64 : 32;

		if (!sf)
			s = (u32)s;
		switch (op) {
		case 0:                          /* rbit */
			v = 0;
			for (i = 0; i < w; i++)
				if ((s >> i) & 1)
					v |= 1ULL << (w - 1 - i);
			break;
		case 1:                          /* rev16 */
			v = 0;
			for (i = 0; i < w; i += 16)
				v |= (u64)__builtin_bswap16((u16)(s >> i)) << i;
			break;
		case 2:                          /* rev32 (64) / rev (32) */
			v = sf ? (((u64)__builtin_bswap32((u32)(s >> 32))
				   << 32) | __builtin_bswap32((u32)s))
			       : __builtin_bswap32((u32)s);
			break;
		case 3:                          /* rev */
			if (!sf)
				return false;
			v = __builtin_bswap64(s);
			break;
		case 4:                          /* clz */
			v = 0;
			for (i = w - 1; i >= 0 && !((s >> i) & 1); i--)
				v++;
			break;
		case 5: {                        /* cls */
			int sign = (s >> (w - 1)) & 1;

			v = 0;
			for (i = w - 2; i >= 0 && (int)((s >> i) & 1) == sign;
			     i--)
				v++;
			break;
		}
		default:
			return false;
		}
		if (rd != 31)
			regs->regs[rd] = v;
		regs->pc = pc + 4;
		return true;
	}

	/* memory forms last: they carry the strictest safety checks */
	if (bp_emu_fp2(regs, insn, pc))
		return true;
	if (bp_emu_fp1(regs, insn, pc))
		return true;
	if (bp_emu_fcmp(regs, insn, pc))
		return true;
	if (bp_emu_vfp(regs, insn, pc))
		return true;
	if (bp_emu_vfe(regs, insn, pc))
		return true;
	if (bp_emu_ls(regs, insn, pc))
		return true;
	if (bp_emu_lsp(regs, insn, pc))
		return true;
	return false;
}

/* =====================================================================
 * memory-instruction emulation
 *
 * A memory access may only be emulated when the whole range sits in one
 * user page that is already present and safe to touch: EL0-readable for a
 * load, EL0-writable and not copy-on-write for a store (a COW page must take
 * its real fault, or we would write the shared page).  Even then the copy
 * goes through the fault-safe user accessors, so a concurrent unmap can
 * never oops the kernel - it just reports a failed copy and we fall back to
 * the single step.
 * ===================================================================== */
static u64 *bp_user_ptep(u64 addr, u64 len, bool write)
{
	struct mm_struct *mm = current->mm;
	u64 *ptep, e;
	u32 ap;

	if (!mm || !len || addr + len < addr)
		return NULL;
	if ((addr & ~PAGE_MASK) + len > PAGE_SIZE)
		return NULL;                     /* crosses a page: let it fault */
	ptep = walk_ptep(mm, addr);
	if (!ptep)
		return NULL;
	e = READ_ONCE(*ptep);
	if (!(e & 1) || !(e & (1ULL << 10)))   /* valid and AF */
		return NULL;
	ap = (e >> 6) & 3;
	if (write) {
		if (ap != 1 || (e & PTE_RDONLY))
			return NULL;
	} else if (!(ap & 1)) {
		return NULL;
	}
	return ptep;
}

static bool bp_mem_copy(void *kdst, u64 uaddr, u64 len, bool to_user)
{
	if (!bp_user_ptep(uaddr, len, to_user))
		return false;
	/* __arch_*: the instrumented wrappers run check_object_size(), which
	 * is not usable from the exception context this runs in */
	if (to_user)
		return __arch_copy_to_user((void __user *)uaddr, kdst, len) == 0;
	return __arch_copy_from_user(kdst, (const void __user *)uaddr, len) == 0;
}

static u64 bp_reg_get(struct pt_regs *regs, int r)
{
	return r == 31 ? 0 : regs->regs[r];
}

static void bp_reg_set(struct pt_regs *regs, int r, u64 v, int bytes)
{
	if (r == 31)
		return;
	regs->regs[r] = bytes == 4 ? (u32)v : v;
}

/* single register load/store: unsigned offset, unscaled, pre/post */
static bool bp_emu_ls(struct pt_regs *regs, u32 insn, u64 pc)
{
	int size = insn >> 30, v = (insn >> 26) & 1, opc = (insn >> 22) & 3;
	int rt = insn & 0x1f, rn = (insn >> 5) & 0x1f;
	bool uimm = (insn & 0x3b000000) == 0x39000000;
	bool unsc = (insn & 0x3b200000) == 0x38000000;
	bool regoff = (insn & 0x3b200c00) == 0x38200800;
	int mode = 0, n;
	bool load, wb = false;
	s64 imm;
	u64 base, addr, val = 0;
	u8 tmp[16];

	if (!uimm && !unsc && !regoff)
		return false;
	if (v) {
		n = opc >= 2 ? 16 : (1 << size);
		if (opc >= 2 && size != 0)
			return false;
	} else {
		n = 1 << size;
		if (opc == 3 && size == 3)
			return false;            /* reserved */
	}
	load = v ? (opc & 1) : (opc != 0);
	/* PRFM/PRFUM: a prefetch is a hint, consume it as a nop */
	if (!v && opc == 2 && size == 3) {
		regs->pc = pc + 4;
		return true;
	}
	base = rn == 31 ? regs->sp : regs->regs[rn];
	if (regoff) {
		int rm = (insn >> 16) & 0x1f, option = (insn >> 13) & 7;
		bool sh = (insn >> 12) & 1;
		u64 off;

		switch (option) {
		case 2:  off = (u32)regs->regs[rm]; break;              /* uxtw */
		case 3:  off = regs->regs[rm]; break;                   /* lsl */
		case 6:  off = (u64)(s64)(s32)regs->regs[rm]; break;    /* sxtw */
		case 7:  off = regs->regs[rm]; break;                   /* sxtx */
		default: return false;
		}
		if (sh)
			off <<= size;
		imm = (s64)off;
	} else if (uimm) {
		imm = (s64)(((insn >> 10) & 0xfff) << size);
	} else {
		imm = (insn >> 12) & 0x1ff;
		if (imm & 0x100)
			imm -= 0x200;            /* sign-extend 9 bits */
		mode = (insn >> 10) & 3;
		wb = mode == 1 || mode == 3;
	}
	/* bits 11:10: 00 unscaled, 01 post-index, 10 unprivileged, 11 pre-index */
	addr = (mode == 1) ? base : base + imm;

	if (v) {
		if (load) {
			memset(tmp, 0, sizeof(tmp));
			if (!bp_mem_copy(tmp, addr, n, false))
				return false;
			q_load(rt, tmp);
		} else {
			q_store(rt, tmp);
			if (!bp_mem_copy(tmp, addr, n, true))
				return false;
		}
	} else if (load) {
		if (!bp_mem_copy(&val, addr, n, false))
			return false;
		if (opc == 2) {              /* sign-extend to X */
			if (size == 0)
				val = (u64)(s64)(s8)val;
			else if (size == 1)
				val = (u64)(s64)(s16)val;
			else
				val = (u64)(s64)(s32)val;
			bp_reg_set(regs, rt, val, 8);
		} else if (opc == 3) {        /* sign-extend to W */
			if (size == 0)
				val = (u32)(s32)(s8)val;
			else if (size == 1)
				val = (u32)(s32)(s16)val;
			bp_reg_set(regs, rt, val, 4);
		} else {
			bp_reg_set(regs, rt, val, 8);
		}
	} else {
		val = bp_reg_get(regs, rt);
		if (!bp_mem_copy(&val, addr, n, true))
			return false;
	}
	if (wb) {
		u64 nb = (mode == 1) ? base + imm : addr;

		if (rn == 31)
			regs->sp = nb;
		else
			regs->regs[rn] = nb;
	}
	regs->pc = pc + 4;
	return true;
}

/* register pair load/store: offset, pre/post, non-temporal */
static bool bp_emu_lsp(struct pt_regs *regs, u32 insn, u64 pc)
{
	bool simd = (insn & 0x3e000000) == 0x2c000000;
	bool pair = simd || (insn & 0x3e000000) == 0x28000000;
	int opc = insn >> 30, mode = (insn >> 23) & 3, l = (insn >> 22) & 1;
	int rt = insn & 0x1f, rn = (insn >> 5) & 0x1f, rt2 = (insn >> 10) & 0x1f;
	s64 imm;
	int elem, k;
	u64 base, addr;
	u8 tmp[16];

	if (!pair)
		return false;
	if (simd) {
		if (opc == 0)
			elem = 4;
		else if (opc == 1)
			elem = 8;
		else if (opc == 2)
			elem = 16;
		else
			return false;
	} else {
		if (opc == 0)
			elem = 4;
		else if (opc == 2)
			elem = 8;
		else if (opc == 1 && l)
			elem = 4;               /* LDPSW */
		else
			return false;
	}
	imm = (insn >> 15) & 0x7f;
	if (imm & 0x40)
		imm -= 0x80;                     /* sign-extend 7 bits */
	imm *= elem;
	base = rn == 31 ? regs->sp : regs->regs[rn];
	/* bits 24:23: 00 non-temporal, 01 post-index, 10 offset, 11 pre-index */
	addr = (mode == 1) ? base : base + imm;

	for (k = 0; k < 2; k++) {
		int r = k ? rt2 : rt;
		u64 ea = addr + k * elem;
		u64 val = 0;

		if (l) {
			if (simd) {
				memset(tmp, 0, sizeof(tmp));
				if (!bp_mem_copy(tmp, ea, elem, false))
					return false;
				q_load(r, tmp);
			} else {
				if (!bp_mem_copy(&val, ea, elem, false))
					return false;
				if (!simd && opc == 1) {  /* LDPSW: 64-bit result */
					val = (u64)(s64)(s32)val;
					regs->regs[r] = val;
					continue;
				}
				bp_reg_set(regs, r, val, elem);
			}
		} else {
			if (simd) {
				q_store(r, tmp);
				if (!bp_mem_copy(tmp, ea, elem, true))
					return false;
			} else {
				val = bp_reg_get(regs, r);
				if (!bp_mem_copy(&val, ea, elem, true))
					return false;
			}
		}
	}
	if (mode == 1 || mode == 3) {        /* post / pre writeback */
		u64 nb = (mode == 1) ? base + imm : addr;

		if (rn == 31)
			regs->sp = nb;
		else
			regs->regs[rn] = nb;
	}
	regs->pc = pc + 4;
	return true;
}

/* =====================================================================
 * scalar FP arithmetic (2-source)
 *
 * The handler replays the real FP instruction on scratch vector registers:
 * the operands are copied out first, the destination's scratch is restored
 * unless it is the destination itself, and FPCR rounding/exception state is
 * the live one, so the result is bit-exact.  Encoding family verified by
 * assembling every accepted form:
 *   0x1e200800 mask 0xff200c00: type[23:22] 00=S 01=D, opcode[15:12]
 * ===================================================================== */
static bool bp_emu_fp2(struct pt_regs *regs, u32 insn, u64 pc)
{
	int type = (insn >> 22) & 3, op = (insn >> 12) & 0xf;
	int rn = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f, rd = insn & 0x1f;
	u8 a[16], b[16], out[16], s0[16], s1[16], s2[16];
	int is_d;

	if ((insn & 0xff200c00) != 0x1e200800)
		return false;
	if (type == 0)
		is_d = 0;
	else if (type == 1)
		is_d = 1;
	else
		return false;
	if (op > 8)
		return false;

	q_store(rn, a);
	q_store(rm, b);
	q_store(0, s0);
	q_store(1, s1);
	q_store(2, s2);
	q_load(1, a);
	q_load(2, b);
	switch (op * 2 + is_d) {
#define FP2(mn, t) asm volatile(mn " " #t "0, " #t "1, " #t "2")
	case 0:  FP2("fmul", s); break;
	case 1:  FP2("fmul", d); break;
	case 2:  FP2("fdiv", s); break;
	case 3:  FP2("fdiv", d); break;
	case 4:  FP2("fadd", s); break;
	case 5:  FP2("fadd", d); break;
	case 6:  FP2("fsub", s); break;
	case 7:  FP2("fsub", d); break;
	case 8:  FP2("fmax", s); break;
	case 9:  FP2("fmax", d); break;
	case 10: FP2("fmin", s); break;
	case 11: FP2("fmin", d); break;
	case 12: FP2("fmaxnm", s); break;
	case 13: FP2("fmaxnm", d); break;
	case 14: FP2("fminnm", s); break;
	case 15: FP2("fminnm", d); break;
	case 16: FP2("fnmul", s); break;
	case 17: FP2("fnmul", d); break;
	}
#undef FP2
	q_store(0, out);
	q_load(rd, out);
	if (rd != 0)
		q_load(0, s0);
	if (rd != 1)
		q_load(1, s1);
	if (rd != 2)
		q_load(2, s2);
	regs->pc = pc + 4;
	return true;
}

/* =====================================================================
 * scalar FP 1-source: fmov / fabs / fneg / fsqrt (S and D)
 *
 * Same replay method as the 2-source family.  Encoding family checked from
 * the assembler words: (insn & 0xff200c00) == 0x1e200000 and the 11-bit
 * opcode field [20:10] is 0x10 fmov, 0x30 fabs, 0x50 fneg, 0x70 fsqrt.
 * ===================================================================== */
static bool bp_emu_fp1(struct pt_regs *regs, u32 insn, u64 pc)
{
	int type = (insn >> 22) & 3, op = (insn >> 10) & 0x7ff;
	int rn = (insn >> 5) & 0x1f, rd = insn & 0x1f;
	u8 a[16], out[16], s0[16], s1[16];
	int is_d;

	if ((insn & 0xff200c00) != 0x1e200000)
		return false;
	if (type == 0)
		is_d = 0;
	else if (type == 1)
		is_d = 1;
	else
		return false;
	if (op != 0x10 && op != 0x30 && op != 0x50 && op != 0x70)
		return false;

	q_store(rn, a);
	q_store(0, s0);
	q_store(1, s1);
	q_load(1, a);
	switch (op + is_d) {
#define FP1(mn, t) asm volatile(mn " " #t "0, " #t "1")
	case 0x10: FP1("fmov", s); break;
	case 0x11: FP1("fmov", d); break;
	case 0x30: FP1("fabs", s); break;
	case 0x31: FP1("fabs", d); break;
	case 0x50: FP1("fneg", s); break;
	case 0x51: FP1("fneg", d); break;
	case 0x70: FP1("fsqrt", s); break;
	case 0x71: FP1("fsqrt", d); break;
	}
#undef FP1
	q_store(0, out);
	q_load(rd, out);
	if (rd != 0)
		q_load(0, s0);
	if (rd != 1)
		q_load(1, s1);
	regs->pc = pc + 4;
	return true;
}

/* =====================================================================
 * FP compare: fcmp / fcmpe (register forms)
 *
 * Executed for real on scratch registers and the resulting NZCV is read back
 * and written into pstate, so NaN/quiet semantics are the hardware's, not a
 * reimplementation.  Register and #0.0 forms are both accepted, and the
 * harness compares each against native execution.
 * ===================================================================== */
static bool bp_emu_fcmp(struct pt_regs *regs, u32 insn, u64 pc)
{
	int type = (insn >> 22) & 3;
	int rn = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f;
	int zero, e;
	u8 a[16], b[16], s1[16], s2[16];
	u64 nz = 0;

	if ((insn & 0xff20fc1f) == 0x1e202000 ||
	    (insn & 0xff20fc1f) == 0x1e202010)
		zero = 0;
	else if ((insn & 0xff20fc1f) == 0x1e202008 ||
		 (insn & 0xff20fc1f) == 0x1e202018)
		zero = 1;
	else
		return false;
	if (type != 0 && type != 1)
		return false;
	e = (insn >> 4) & 1;
	q_store(rn, a);
	q_store(1, s1);
	if (!zero) {
		q_store(rm, b);
		q_store(2, s2);
		q_load(2, b);
	}
	q_load(1, a);
	switch ((type << 2) | (zero << 1) | e) {
#define FCMP(mn, t, arg) \
	asm volatile(mn " " #t "1, " arg "\n mrs %0, nzcv" : "=r"(nz) :: "cc")
	case 0: FCMP("fcmp", s, "s2"); break;
	case 1: FCMP("fcmpe", s, "s2"); break;
	case 2: FCMP("fcmp", s, "#0.0"); break;
	case 3: FCMP("fcmpe", s, "#0.0"); break;
	case 4: FCMP("fcmp", d, "d2"); break;
	case 5: FCMP("fcmpe", d, "d2"); break;
	case 6: FCMP("fcmp", d, "#0.0"); break;
	case 7: FCMP("fcmpe", d, "#0.0"); break;
	}
#undef FCMP
	q_load(1, s1);
	if (!zero)
		q_load(2, s2);
	regs->pstate = (regs->pstate & ~(0xfULL << 28)) |
		       (((nz >> 28) & 0xf) << 28);
	regs->pc = pc + 4;
	return true;
}

/* =====================================================================
 * vector FP arithmetic (Advanced SIMD three same, S/D)
 *
 * Same replay method, one register wider.  Family verified from the
 * assembler matrix: (insn & 0x1f20041f) == 0x0e200400; the case key is
 * bit29, bit23, bit22 (size) and opcode[15:11], and only combinations that
 * were actually assembled are accepted:
 *   fadd 1a/3a  fsub 5a/7a  fmul 9b/bb  fdiv 9f/bf  fmax 1e/3e
 *   fmin 5e/7e  fmla 19/39  fmls 59/79  faddp 9a/ba      (S / D)
 * ===================================================================== */
static bool bp_emu_vfp(struct pt_regs *regs, u32 insn, u64 pc)
{
	int rn = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f, rd = insn & 0x1f;
	u32 key;
	u8 a[16], b[16], c0[16], out[16], s0[16], s1[16], s2[16];

	if ((insn & 0x5f20041f) != 0x4e200400)
		return false;
	key = (((insn >> 29) & 1) << 7) | (((insn >> 23) & 1) << 6) |
	      (((insn >> 22) & 1) << 5) | ((insn >> 11) & 0x1f);
	switch (key) {
	case 0x1a: case 0x3a: case 0x5a: case 0x7a:
	case 0x9b: case 0xbb: case 0x9f: case 0xbf:
	case 0x1e: case 0x3e: case 0x5e: case 0x7e:
	case 0x19: case 0x39: case 0x59: case 0x79:
	case 0x9a: case 0xba:
		break;
	default:
		return false;
	}

	q_store(rn, a);
	q_store(rm, b);
	q_store(rd, c0);
	q_store(0, s0);
	q_store(1, s1);
	q_store(2, s2);
	q_load(0, c0);
	q_load(1, a);
	q_load(2, b);
	switch (key) {
#define VFP(mn, t) asm volatile(mn " v0." #t ", v1." #t ", v2." #t)
	case 0x1a: VFP("fadd", 4s); break;
	case 0x3a: VFP("fadd", 2d); break;
	case 0x5a: VFP("fsub", 4s); break;
	case 0x7a: VFP("fsub", 2d); break;
	case 0x9b: VFP("fmul", 4s); break;
	case 0xbb: VFP("fmul", 2d); break;
	case 0x9f: VFP("fdiv", 4s); break;
	case 0xbf: VFP("fdiv", 2d); break;
	case 0x1e: VFP("fmax", 4s); break;
	case 0x3e: VFP("fmax", 2d); break;
	case 0x5e: VFP("fmin", 4s); break;
	case 0x7e: VFP("fmin", 2d); break;
	case 0x19: VFP("fmla", 4s); break;
	case 0x39: VFP("fmla", 2d); break;
	case 0x59: VFP("fmls", 4s); break;
	case 0x79: VFP("fmls", 2d); break;
	case 0x9a: VFP("faddp", 4s); break;
	case 0xba: VFP("faddp", 2d); break;
	}
#undef VFP
	q_store(0, out);
	q_load(rd, out);
	if (rd != 0)
		q_load(0, s0);
	if (rd != 1)
		q_load(1, s1);
	if (rd != 2)
		q_load(2, s2);
	regs->pc = pc + 4;
	return true;
}

/* =====================================================================
 * vector FP by element (fmul/fmla/fmls Vd, Vn, Vm.e[i])
 *
 * Only encodings verified with the assembler are accepted; the index bits
 * stay inside the key so a case can never replay a different element:
 *   mask 0x7fe0fc00 (Q, Rm, Rn, Rd ignored)
 *   0x4fa09000 fmul 4s s[1]   0x4fc09000 fmul 2d d[0]
 *   0x4f801800 fmla 4s s[2]   0x4fc05800 fmls 2d d[1]
 * ===================================================================== */
static bool bp_emu_vfe(struct pt_regs *regs, u32 insn, u64 pc)
{
	int rn = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f, rd = insn & 0x1f;
	u32 key = insn & 0x7fe0fc00;
	u8 a[16], b[16], c0[16], out[16], s0[16], s1[16], s2[16];

	switch (key) {
	case 0x4fa09000: case 0x4fc09000: case 0x4f801800: case 0x4fc05800:
		break;
	default:
		return false;
	}
	q_store(rn, a);
	q_store(rm, b);
	q_store(rd, c0);
	q_store(0, s0);
	q_store(1, s1);
	q_store(2, s2);
	q_load(0, c0);
	q_load(1, a);
	q_load(2, b);
	switch (key) {
	case 0x4fa09000: asm volatile("fmul v0.4s, v1.4s, v2.s[1]"); break;
	case 0x4fc09000: asm volatile("fmul v0.2d, v1.2d, v2.d[0]"); break;
	case 0x4f801800: asm volatile("fmla v0.4s, v1.4s, v2.s[2]"); break;
	case 0x4fc05800: asm volatile("fmls v0.2d, v1.2d, v2.d[1]"); break;
	}
	q_store(0, out);
	q_load(rd, out);
	if (rd != 0)
		q_load(0, s0);
	if (rd != 1)
		q_load(1, s1);
	if (rd != 2)
		q_load(2, s2);
	regs->pc = pc + 4;
	return true;
}
