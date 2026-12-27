/* harness.c - differential test of the driver's trapped-instruction emulator.
 *
 * The emulator source is extracted verbatim from p3.c (extract_emu.sh), so a
 * change in the driver is a change in what this tests.  Each case executes
 * the same instruction word natively (the instruction is written in the asm
 * block; the harness reads the word back out of its own text) and through
 * bp_emulate(), then compares every architecturally visible result.
 *
 * built and run by run.sh under qemu-aarch64-static.
 */
#include "emu_shim.h"
#include "emu_extract.h"
#include "bitfield_words.h"
#include "logic_words.h"

struct fake_current g_fake_current;
struct mm_struct g_fake_mm;
u64 g_arena_base;
u64 g_arena_len;
u64 g_fake_pte;

static int g_pass, g_fail;

static const u64 SENT_SP = 0x2222333344445555ULL;
static const u64 SENT_PSTATE_HI = 0x00a50000ULL;   /* no NZCV bits set */

static u64 sentinel(int i)
{
	return 0x1111000000000000ULL + (u64)i * 0x0101010101010101ULL;
}

static void fail(const char *name, const char *why, u64 got, u64 want)
{
	g_fail++;
	printf("FAIL %-42s %-28s got=0x%llx want=0x%llx\n", name, why,
	       (unsigned long long)got, (unsigned long long)want);
}

static void pass(const char *name)
{
	g_pass++;
	(void)name;
}

#define NZCV_MASK (0xfULL << 28)
#define NZCV(p)   ((p) & NZCV_MASK)

struct gcase {
	const char *name;
	u32 word;
	u64 pc;
	int rd;                 /* -1: no register write */
	u64 x[3];               /* initial x0..x2, others are sentinels */
	u64 sp, pstate;
	u64 want_rd, want_flags, want_sp;
};

static void gpr_check(const struct gcase *c)
{
	struct pt_regs r;
	u64 init[31];
	u64 base_pstate = SENT_PSTATE_HI | NZCV(c->pstate);
	int i;

	for (i = 0; i < 31; i++)
		init[i] = sentinel(i);
	for (i = 0; i < 3; i++)
		init[i] = c->x[i];
	memset(&r, 0, sizeof(r));
	for (i = 0; i < 31; i++)
		r.regs[i] = init[i];
	r.sp = c->sp;
	r.pstate = base_pstate;
	r.pc = c->pc;

	if (!bp_emulate(&r)) {
		fail(c->name, "emulator rejected", c->word, 0);
		return;
	}
	if (r.pc != c->pc + 4) {
		fail(c->name, "pc", r.pc, c->pc + 4);
		return;
	}
	if (c->rd >= 0 && r.regs[c->rd] != c->want_rd) {
		fail(c->name, "rd", r.regs[c->rd], c->want_rd);
		return;
	}
	if (NZCV(r.pstate) != NZCV(c->want_flags)) {
		fail(c->name, "nzcv", NZCV(r.pstate), NZCV(c->want_flags));
		return;
	}
	if ((r.pstate & ~NZCV_MASK) != (base_pstate & ~NZCV_MASK)) {
		fail(c->name, "pstate outside NZCV", r.pstate & ~NZCV_MASK,
		     base_pstate & ~NZCV_MASK);
		return;
	}
	if (r.sp != c->want_sp) {
		fail(c->name, "sp", r.sp, c->want_sp);
		return;
	}
	for (i = 0; i < 31; i++) {
		if (i == c->rd)
			continue;
		if (r.regs[i] != init[i]) {
			fail(c->name, "unexpected register write", i,
			     r.regs[i]);
			return;
		}
	}
	pass(c->name);
}

/* --- native oracle: three source registers, rd = x0 --------------------- */
#define N3(INSN, X0, X1, X2, F)						\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x0, %[x0v]\n\t"					\
		"mov x1, %[x1v]\n\t"					\
		"mov x2, %[x2v]\n\t"					\
		"msr nzcv, %[fv]\n\t"					\
		"1: " INSN "\n\t"					\
		"mov %[out], x0\n\t"					\
		"mrs %[of], nzcv\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [out] "=&r"(o_),	\
		  [of] "=&r"(of_)					\
		: [x0v] "r"(X0), [x1v] "r"(X1), [x2v] "r"(X2),		\
		  [fv] "r"(F)						\
		: "x0", "x1", "x2", "cc", "memory")

#define T3(INSN, X0, X1, X2, F) do {					\
	u32 w_; u64 pc_, o_, of_;					\
	N3(INSN, X0, X1, X2, F);						\
	struct gcase c_ = { INSN, w_, pc_, 0, { X0, X1, X2 }, SENT_SP,	\
			    F, o_, of_, SENT_SP };			\
	gpr_check(&c_);							\
} while (0)

/* --- native oracle: rd = x0 but no register sources (mrs of flags only) */
#define T3_F(INSN, X1, X2, F) do {					\
	u32 w_; u64 pc_, of_;						\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x1, %[x1v]\n\t"					\
		"mov x2, %[x2v]\n\t"					\
		"msr nzcv, %[fv]\n\t"					\
		"1: " INSN "\n\t"					\
		"mrs %[of], nzcv\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [of] "=&r"(of_)	\
		: [x1v] "r"(X1), [x2v] "r"(X2), [fv] "r"(F)		\
		: "x0", "x1", "x2", "cc", "memory");			\
	struct gcase c_ = { INSN, w_, pc_, -1, { 0, X1, X2 }, SENT_SP,	\
			    F, 0, of_, SENT_SP };			\
	gpr_check(&c_);							\
} while (0)

/* --- native oracle: rn = sp, destination is x0 ------------------------- */
#define T3_SP(INSN, SPV, X2, F) do {					\
	u32 w_; u64 pc_, o_, of_;					\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x3, sp\n\t"						\
		"mov x4, %[spv]\n\t"					\
		"mov sp, x4\n\t"						\
		"mov x2, %[x2v]\n\t"					\
		"msr nzcv, %[fv]\n\t"					\
		"1: " INSN "\n\t"					\
		"mov %[out], x0\n\t"					\
		"mrs %[of], nzcv\n\t"					\
		"mov sp, x3\n\t"						\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [out] "=&r"(o_),	\
		  [of] "=&r"(of_)					\
		: [spv] "r"(SPV), [x2v] "r"(X2), [fv] "r"(F)		\
		: "x0", "x2", "x3", "x4", "cc", "memory");		\
	struct gcase c_ = { INSN, w_, pc_, 0, { 0, 0, X2 }, SPV,		\
			    F, o_, of_, SPV };				\
	gpr_check(&c_);							\
} while (0)

/* --- native oracle: destination is sp --------------------------------- */
#define T3_SPW(INSN, SPV, X1, X2, F) do {				\
	u32 w_; u64 pc_, of_, osp_;					\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x3, sp\n\t"						\
		"mov x4, %[spv]\n\t"					\
		"mov sp, x4\n\t"						\
		"mov x1, %[x1v]\n\t"					\
		"mov x2, %[x2v]\n\t"					\
		"msr nzcv, %[fv]\n\t"					\
		"1: " INSN "\n\t"					\
		"mrs %[of], nzcv\n\t"					\
		"mov %[osp], sp\n\t"					\
		"mov sp, x3\n\t"						\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [of] "=&r"(of_),	\
		  [osp] "=&r"(osp_)					\
		: [spv] "r"(SPV), [x1v] "r"(X1), [x2v] "r"(X2),		\
		  [fv] "r"(F)						\
		: "x1", "x2", "x3", "x4", "cc", "memory");		\
	struct gcase c_ = { INSN, w_, pc_, -1, { 0, X1, X2 }, SPV,	\
			    F, 0, of_, osp_ };				\
	gpr_check(&c_);							\
} while (0)

/* --- native oracle: branch, target pc captured ------------------------ */
struct bcase {
	const char *name;
	u32 word;
	u64 pc;
	u64 x1;
	u64 pstate;
	u64 want_pc;
	u64 want_lr;
};

static void br_check(const struct bcase *c)
{
	struct pt_regs r;
	u64 init[31];
	int i;

	for (i = 0; i < 31; i++)
		init[i] = sentinel(i);
	init[1] = c->x1;
	init[2] = c->x1;
	memset(&r, 0, sizeof(r));
	for (i = 0; i < 31; i++)
		r.regs[i] = init[i];
	r.sp = SENT_SP;
	r.pstate = SENT_PSTATE_HI | NZCV(c->pstate);
	r.pc = c->pc;
	if (!bp_emulate(&r)) {
		fail(c->name, "emulator rejected", c->word, 0);
		return;
	}
	if (r.pc != c->want_pc) {
		fail(c->name, "pc", r.pc, c->want_pc);
		return;
	}
	if (r.regs[30] != (c->want_lr ? c->want_lr : sentinel(30))) {
		fail(c->name, "lr", r.regs[30], c->want_lr);
		return;
	}
	if (r.sp != SENT_SP) {
		fail(c->name, "sp", r.sp, SENT_SP);
		return;
	}
	pass(c->name);
}

/* unconditional branch: taken target is label 3 */
#define TB(INSN, X1, F) do {						\
	u32 w_; u64 pc_, t_;						\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x1, %[x1v]\n\t"					\
		"msr nzcv, %[fv]\n\t"					\
		"1: " INSN "\n\t"					\
		"2: b 4f\n\t"						\
		"3: adr %[t], 3b\n\t"					\
		"4:\n\t"						\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [t] "=&r"(t_)		\
		: [x1v] "r"(X1), [fv] "r"(F)				\
		: "x1", "x30", "cc", "memory");				\
	struct bcase c_ = { INSN, w_, pc_, X1, F, t_, 0 };		\
	br_check(&c_);							\
} while (0)

/* conditional branch: taken target is label 3, fall-through is label 2 */
#define TBC(INSN, X1, F) do {						\
	u32 w_; u64 pc_, t_;						\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x1, %[x1v]\n\t"					\
		"msr nzcv, %[fv]\n\t"					\
		"1: " INSN "\n\t"					\
		"2: adr %[t], 2b\n\t"					\
		"b 4f\n\t"						\
		"3: adr %[t], 3b\n\t"					\
		"4:\n\t"						\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [t] "=&r"(t_)		\
		: [x1v] "r"(X1), [fv] "r"(F)				\
		: "x1", "cc", "memory");					\
	struct bcase c_ = { INSN, w_, pc_, X1, F, t_, 0 };		\
	br_check(&c_);							\
} while (0)

/* bl: the link register is the address after the branch */
#define TBL(INSN, F) do {						\
	u32 w_; u64 pc_, t_, lr_;					\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"msr nzcv, %[fv]\n\t"					\
		"1: " INSN "\n\t"					\
		"2: b 4f\n\t"						\
		"3: mov %[lr], x30\n\t"					\
		"adr %[t], 3b\n\t"					\
		"4:\n\t"						\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [t] "=&r"(t_),		\
		  [lr] "=&r"(lr_)					\
		: [fv] "r"(F)						\
		: "x30", "cc", "memory");				\
	struct bcase c_ = { INSN, w_, pc_, 0, F, t_, lr_ };		\
	br_check(&c_);							\
} while (0)

/* ret / br: target address carried in x2 */
#define TBR(INSN, F) do {						\
	u32 w_; u64 pc_, t_, tgt_;					\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"2: adr x2, 3f\n\t"					\
		"adr %[tgt], 3f\n\t"					\
		"msr nzcv, %[fv]\n\t"					\
		"1: " INSN "\n\t"					\
		"b 4f\n\t"						\
		"3: adr %[t], 3b\n\t"					\
		"4:\n\t"						\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [t] "=&r"(t_),		\
		  [tgt] "=&r"(tgt_)					\
		: [fv] "r"(F)						\
		: "x2", "cc", "memory");					\
	struct bcase c_ = { INSN, w_, pc_, tgt_, F, t_, 0 };		\
	br_check(&c_);							\
} while (0)

/* --- native oracle: explicit destination register --------------------- */
#define T3R(INSN, RDN, RDI, X0, X1, X2, F) do {				\
	u32 w_; u64 pc_, o_, of_;					\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x0, %[x0v]\n\t"					\
		"mov x1, %[x1v]\n\t"					\
		"mov x2, %[x2v]\n\t"					\
		"msr nzcv, %[fv]\n\t"					\
		"1: " INSN "\n\t"					\
		"mov %[out], " #RDN "\n\t"				\
		"mrs %[of], nzcv\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [out] "=&r"(o_),	\
		  [of] "=&r"(of_)					\
		: [x0v] "r"(X0), [x1v] "r"(X1), [x2v] "r"(X2),		\
		  [fv] "r"(F)						\
		: "x0", "x1", "x2", #RDN, "cc", "memory");		\
	struct gcase c_ = { INSN, w_, pc_, RDI, { X0, X1, X2 }, SENT_SP,	\
			    F, o_, of_, SENT_SP };			\
	gpr_check(&c_);							\
} while (0)

/* --- native oracle: literal load ------------------------------------- */
static void check_rd0(const char *name, u32 word, u64 pc, u64 want_rd)
{
	struct pt_regs r;
	u64 base = g_arena_base, len = g_arena_len;
	int i;

	/* the literal pool lives in the harness text: let the shim see that
	 * page as present for the duration of the check */
	g_arena_base = pc & PAGE_MASK;
	g_arena_len = 0x40000;
	g_fake_pte = 1 | (1ULL << 10) | (1ULL << 6);
	memset(&r, 0, sizeof(r));
	for (i = 0; i < 31; i++)
		r.regs[i] = sentinel(i);
	r.regs[0] = 0x55;
	r.sp = SENT_SP;
	r.pstate = SENT_PSTATE_HI;
	r.pc = pc;
	(void)word;
	if (!bp_emulate(&r)) {
		fail(name, "emulator rejected", word, 0);
		goto out;
	}
	if (r.pc != pc + 4) {
		fail(name, "pc", r.pc, pc + 4);
		goto out;
	}
	if (r.regs[0] != want_rd) {
		fail(name, "rd", r.regs[0], want_rd);
		goto out;
	}
	for (i = 1; i < 31; i++) {
		if (r.regs[i] != sentinel(i)) {
			fail(name, "unexpected register write", i, r.regs[i]);
			goto out;
		}
	}
	pass(name);
out:
	g_arena_base = base;
	g_arena_len = len;
}

#define TLL(INSN) do {							\
	u32 w_; u64 pc_, o_;						\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x0, #0x55\n\t"					\
		"1: " INSN "\n\t"					\
		"mov %[out], x0\n\t"					\
		"b 6f\n\t"						\
		"5: .quad 0x123456789abcdef0\n\t"			\
		".word 0xfedcba98\n\t"					\
		"6:\n\t"						\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [out] "=&r"(o_)	\
		:							\
		: "x0", "memory");					\
	check_rd0(INSN, w_, pc_, o_);					\
} while (0)

/* pc-only check for control transfers that cannot be executed natively */
static void check_pc_only(const char *name, u32 word, u64 pc, u64 want_pc)
{
	struct pt_regs r;
	int i;

	memset(&r, 0, sizeof(r));
	for (i = 0; i < 31; i++)
		r.regs[i] = sentinel(i);
	r.sp = SENT_SP;
	r.pstate = SENT_PSTATE_HI;
	r.pc = pc;
	if (!bp_emulate(&r)) {
		fail(name, "emulator rejected", word, 0);
		return;
	}
	if (r.pc != want_pc) {
		fail(name, "pc", r.pc, want_pc);
		return;
	}
	pass(name);
}

#define TPC(INSN, WANT) do {						\
	u32 w_; u64 pc_;						\
	asm volatile(							\
		"b 2f\n\t"						\
		"1: " INSN "\n\t"					\
		"2: adr %[pc], 1b\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_)				\
		:							\
		: "memory");						\
	check_pc_only(INSN, w_, pc_, WANT);				\
} while (0)

/* =====================================================================
 * memory shapes
 * ===================================================================== */
static u8 arena[2 * PAGE_SIZE] __attribute__((aligned(PAGE_SIZE)));
static u8 qin[32][16] __attribute__((aligned(16)));
static u8 qout[32][16] __attribute__((aligned(16)));

static u64 pattern(int i)
{
	u64 v = 0x9e3779b97f4a7c15ULL * (u64)(i + 1);

	return v ^ 0xd1b54a32d192ed03ULL;
}

static void arena_fill(void)
{
	int i;

	for (i = 0; i < (int)sizeof(arena); i += 8)
		*(u64 *)(arena + i) = pattern(i / 8);
	for (i = 0; i < 32; i++) {
		int j;

		for (j = 0; j < 16; j++)
			qin[i][j] = (u8)(pattern(i * 16 + j) >> 8);
	}
}

struct mcase {
	const char *name;
	u32 word;
	u64 pc;
	u64 addr;
	u64 x0, x2;
	int rd, rd2;
	u64 want_rd, want_rd2, want_x1, want_mem;
};

static void mem_check(const struct mcase *c)
{
	struct pt_regs r;
	u64 init[31];
	int i;

	arena_fill();
	memset(&r, 0, sizeof(r));
	for (i = 0; i < 31; i++)
		init[i] = sentinel(i);
	init[0] = c->x0;
	init[1] = c->addr;
	init[2] = c->x2;
	for (i = 0; i < 31; i++)
		r.regs[i] = init[i];
	r.sp = SENT_SP;
	r.pstate = SENT_PSTATE_HI;
	r.pc = c->pc;
	if (!bp_emulate(&r)) {
		fail(c->name, "emulator rejected", c->word, 0);
		return;
	}
	if (r.pc != c->pc + 4) {
		fail(c->name, "pc", r.pc, c->pc + 4);
		return;
	}
	if (c->rd >= 0 && r.regs[c->rd] != c->want_rd) {
		fail(c->name, "rd", r.regs[c->rd], c->want_rd);
		return;
	}
	if (c->rd2 >= 0 && r.regs[c->rd2] != c->want_rd2) {
		fail(c->name, "rd2", r.regs[c->rd2], c->want_rd2);
		return;
	}
	if (r.regs[1] != c->want_x1) {
		fail(c->name, "base", r.regs[1], c->want_x1);
		return;
	}
	if (*(u64 *)c->addr != c->want_mem) {
		fail(c->name, "memory", *(u64 *)c->addr, c->want_mem);
		return;
	}
	for (i = 0; i < 31; i++) {
		if (i == c->rd || i == c->rd2 || i == 1)
			continue;
		if (r.regs[i] != init[i]) {
			fail(c->name, "unexpected register write", i,
			     r.regs[i]);
			return;
		}
	}
	pass(c->name);
}

#define NM(INSN, ADDR, XV) do {						\
	u32 w_; u64 pc_, o_, ox1_;					\
	arena_fill();							\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x1, %[addr]\n\t"					\
		"mov x2, %[xv]\n\t"					\
		"1: " INSN "\n\t"					\
		"mov %[out], x0\n\t"					\
		"mov %[ox1], x1\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [out] "=&r"(o_),	\
		  [ox1] "=&r"(ox1_)					\
		: [addr] "r"(ADDR), [xv] "r"(XV)				\
		: "x0", "x1", "x2", "memory");				\
	struct mcase c_ = { INSN, w_, pc_, ADDR, 0, XV, 0, -1, o_, 0, ox1_,	\
			    *(u64 *)(ADDR) };				\
	mem_check(&c_);							\
} while (0)
#define NMS(INSN, ADDR, XV) do {						\
	u32 w_; u64 pc_, o_, ox1_;					\
	arena_fill();							\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x1, %[addr]\n\t"					\
		"mov x2, %[xv]\n\t"					\
		"1: " INSN "\n\t"					\
		"mov %[out], x0\n\t"					\
		"mov %[ox1], x1\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [out] "=&r"(o_),	\
		  [ox1] "=&r"(ox1_)					\
		: [addr] "r"(ADDR), [xv] "r"(XV)				\
		: "x0", "x1", "x2", "memory");				\
	struct mcase c_ = { INSN, w_, pc_, ADDR, 0, XV, -1, -1, 0, 0,	\
			    ox1_, *(u64 *)(ADDR) };			\
	mem_check(&c_);							\
} while (0)

#define NMP(INSN, ADDR, XV) do {						\
	u32 w_; u64 pc_, o_, o2_, ox1_;					\
	arena_fill();							\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x1, %[addr]\n\t"					\
		"mov x0, %[xv]\n\t"					\
		"mov x2, %[xv]\n\t"					\
		"1: " INSN "\n\t"					\
		"mov %[out], x0\n\t"					\
		"mov %[out2], x2\n\t"					\
		"mov %[ox1], x1\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [out] "=&r"(o_),	\
		  [out2] "=&r"(o2_), [ox1] "=&r"(ox1_)			\
		: [addr] "r"(ADDR), [xv] "r"(XV)				\
		: "x0", "x1", "x2", "memory");				\
	struct mcase c_ = { INSN, w_, pc_, ADDR, XV, XV, 0, 2, o_, o2_,	\
			    ox1_, *(u64 *)(ADDR) };			\
	mem_check(&c_);							\
} while (0)

/* SIMD memory: q0 (and q1 for pairs) are compared against the native run */
static void simd_mem_check(const char *name, u32 word, u64 pc, u64 addr,
			   const u8 nat_q0[16], const u8 nat_q1[16],
			   u64 want_mem)
{
	struct pt_regs r;
	u64 init[31];
	u8 emu[16];
	int i;

	arena_fill();
	memset(&r, 0, sizeof(r));
	for (i = 0; i < 31; i++)
		init[i] = sentinel(i);
	init[0] = 0;
	init[1] = addr;
	for (i = 0; i < 31; i++)
		r.regs[i] = init[i];
	r.sp = SENT_SP;
	r.pstate = SENT_PSTATE_HI;
	r.pc = pc;
	for (i = 0; i < 32; i++)
		q_load(i, qin[i]);
	if (!bp_emulate(&r)) {
		fail(name, "emulator rejected", word, 0);
		return;
	}
	if (r.pc != pc + 4) {
		fail(name, "pc", r.pc, pc + 4);
		return;
	}
	if (r.regs[1] != addr) {
		fail(name, "base", r.regs[1], addr);
		return;
	}
	q_store(0, emu);
	if (memcmp(emu, nat_q0, 16)) {
		fail(name, "q0", *(u64 *)emu, *(u64 *)nat_q0);
		return;
	}
	if (nat_q1) {
		q_store(1, emu);
		if (memcmp(emu, nat_q1, 16)) {
			fail(name, "q1", *(u64 *)emu, *(u64 *)nat_q1);
			return;
		}
	}
	if (*(u64 *)addr != want_mem) {
		fail(name, "memory", *(u64 *)addr, want_mem);
		return;
	}
	pass(name);
}

#define NSIMD(INSN, ADDR, PRE) do {					\
	u32 w_; u64 pc_;						\
	u8 n0[16];							\
	arena_fill();							\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x1, %[addr]\n\t"					\
		PRE							\
		"1: " INSN "\n\t"					\
		"str q0, [%[q0o]]\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_)				\
		: [addr] "r"(ADDR), [q0o] "r"(n0), [qi] "r"(qin[0])	\
		: "x1", "v0", "v1", "memory");				\
	simd_mem_check(INSN, w_, pc_, ADDR, n0, NULL, *(u64 *)(ADDR));	\
} while (0)

#define NSIMDP(INSN, ADDR, PRE) do {					\
	u32 w_; u64 pc_;						\
	u8 n0[16], n1[16];						\
	arena_fill();							\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"mov x1, %[addr]\n\t"					\
		PRE							\
		"1: " INSN "\n\t"					\
		"str q0, [%[q0o]]\n\t"					\
		"str q1, [%[q1o]]\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_)				\
		: [addr] "r"(ADDR), [q0o] "r"(n0), [q1o] "r"(n1),	\
		  [qi] "r"(qin[0])					\
		: "x1", "v0", "v1", "memory");				\
	simd_mem_check(INSN, w_, pc_, ADDR, n0, n1, *(u64 *)(ADDR));	\
} while (0)

/* =====================================================================
 * FP / SIMD register shapes: q0..q3 are compared, q1/q2 carry inputs
 * ===================================================================== */
struct qcase {
	const char *name;
	u32 word;
	u64 pc;
	int rd;
};

static void q_run(const struct qcase *c, const u8 nat[16])
{
	struct pt_regs r;
	u8 out[4][16];
	int i, j;

	arena_fill();
	memset(&r, 0, sizeof(r));
	for (i = 0; i < 31; i++)
		r.regs[i] = sentinel(i);
	r.sp = SENT_SP;
	r.pstate = SENT_PSTATE_HI;
	r.pc = c->pc;
	for (i = 0; i < 32; i++)
		q_load(i, qin[i]);
	if (!bp_emulate(&r)) {
		fail(c->name, "emulator rejected", c->word, 0);
		return;
	}
	if (r.pc != c->pc + 4) {
		fail(c->name, "pc", r.pc, c->pc + 4);
		return;
	}
	for (i = 0; i < 4; i++)
		q_store(i, out[i]);
	if (memcmp(out[0], nat, 16)) {
		fail(c->name, "q0", *(u64 *)out[0], *(u64 *)nat);
		return;
	}
	for (i = 1; i < 4; i++) {
		for (j = 0; j < 16; j++) {
			if (out[i][j] != qin[i][j]) {
				fail(c->name, "clobbered q", i, out[i][j]);
				return;
			}
		}
	}
	pass(c->name);
}

/* native FP op with fixed q0/q1/q2 (or q0/q1) operands; the emulator run
 * compares the destination register against the native one */
#define NQ3(INSN)							\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"ldr q1, [%[q1i]]\n\t"					\
		"ldr q2, [%[q2i]]\n\t"					\
		"ldr q0, [%[q0i]]\n\t"					\
		"1: " INSN "\n\t"					\
		"str q0, [%[q0o]]\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_)				\
		: [q0i] "r"(qin[0]), [q1i] "r"(qin[1]),			\
		  [q2i] "r"(qin[2]), [q0o] "r"(qout[0])			\
		: "v0", "v1", "v2", "cc", "memory")

#define NQ2(INSN)							\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"ldr q1, [%[q1i]]\n\t"					\
		"ldr q0, [%[q0i]]\n\t"					\
		"1: " INSN "\n\t"					\
		"str q0, [%[q0o]]\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_)				\
		: [q0i] "r"(qin[0]), [q1i] "r"(qin[1]),			\
		  [q0o] "r"(qout[0])					\
		: "v0", "v1", "memory")

#define TQ3(INSN) do {							\
	u32 w_; u64 pc_;						\
	NQ3(INSN);							\
	struct qcase c_ = { INSN, w_, pc_, 0 };				\
	q_run(&c_, qout[0]);						\
} while (0)

#define TQ2(INSN) do {							\
	u32 w_; u64 pc_;						\
	NQ2(INSN);							\
	struct qcase c_ = { INSN, w_, pc_, 0 };				\
	q_run(&c_, qout[0]);						\
} while (0)

/* fcmp: NZCV compared, no register result */
#define TFC(INSN) do {							\
	u32 w_; u64 pc_, nf_;						\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		"ldr q1, [%[q1i]]\n\t"					\
		"ldr q2, [%[q2i]]\n\t"					\
		"1: " INSN "\n\t"					\
		"mrs %[nf], nzcv\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_), [nf] "=&r"(nf_)	\
		: [q1i] "r"(qin[1]), [q2i] "r"(qin[2])			\
		: "v1", "v2", "cc", "memory");				\
	struct pt_regs r_;						\
	int i_;								\
	arena_fill();							\
	memset(&r_, 0, sizeof(r_));					\
	for (i_ = 0; i_ < 31; i_++)					\
		r_.regs[i_] = sentinel(i_);				\
	r_.sp = SENT_SP;							\
	r_.pstate = SENT_PSTATE_HI;					\
	r_.pc = pc_;							\
	for (i_ = 0; i_ < 32; i_++)					\
		q_load(i_, qin[i_]);					\
	if (!bp_emulate(&r_))						\
		fail(INSN, "emulator rejected", w_, 0);			\
	else if (NZCV(r_.pstate) != NZCV(nf_))				\
		fail(INSN, "nzcv", NZCV(r_.pstate), NZCV(nf_));		\
	else if (r_.pc != pc_ + 4)					\
		fail(INSN, "pc", r_.pc, pc_ + 4);			\
	else								\
		pass(INSN);						\
} while (0)

/* =====================================================================
 * negative shape: the emulator must refuse (the caller then single-steps)
 * ===================================================================== */
static void neg_check(const char *name, u32 word, u64 pc, u64 x1, u64 x2)
{
	struct pt_regs r;
	u64 init[31];
	int i;

	memset(&r, 0, sizeof(r));
	for (i = 0; i < 31; i++) {
		init[i] = sentinel(i);
		r.regs[i] = init[i];
	}
	r.regs[1] = x1;
	r.regs[2] = x2;
	r.sp = SENT_SP;
	r.pstate = SENT_PSTATE_HI;
	r.pc = pc;
	if (bp_emulate(&r)) {
		fail(name, "emulator accepted what must fall back", word, 0);
		return;
	}
	for (i = 0; i < 31; i++) {
		if (r.regs[i] != init[i] && i != 1 && i != 2) {
			fail(name, "register changed on a refused insn", i,
			     r.regs[i]);
			return;
		}
	}
	if (r.pc != pc || r.sp != SENT_SP) {
		fail(name, "state changed on a refused insn", r.pc, pc);
		return;
	}
	pass(name);
}

#define TNEGV(INSN, X1, X2) do {						\
	u32 w_; u64 pc_;						\
	asm volatile(							\
		"b 2f\n\t"						\
		"1: " INSN "\n\t"					\
		"2: adr %[pc], 1b\n\t"					\
		"ldr %[w], [%[pc]]\n\t"					\
		: [w] "=&r"(w_), [pc] "=&r"(pc_)				\
		:							\
		: "memory");						\
	neg_check(INSN, w_, pc_, X1, X2);				\
} while (0)

#define TNEG(INSN) TNEGV(INSN, sentinel(1), sentinel(2))

/* permission surface of bp_user_ptep(): the page must be present, AF, and
 * for a store EL0-writable and not copy-on-write */
static void perm_check(const char *name, u32 word, u64 pc, u64 addr, u64 pte,
		       bool expect_ok)
{
	struct pt_regs r;
	u64 init[31];
	u64 old = g_fake_pte;
	int i;
	bool ok;

	(void)word;

	g_fake_pte = pte;
	memset(&r, 0, sizeof(r));
	for (i = 0; i < 31; i++) {
		init[i] = sentinel(i);
		r.regs[i] = init[i];
	}
	r.regs[1] = addr;
	r.sp = SENT_SP;
	r.pstate = SENT_PSTATE_HI;
	r.pc = pc;
	ok = bp_emulate(&r);
	g_fake_pte = old;
	if (ok != expect_ok)
		fail(name, expect_ok ? "should be emulated" : "should be refused",
		     ok, expect_ok);
	else
		pass(name);
}

#define NPERM(INSN, ADDR, PTE, EXPECT) do {				\
	u32 w_; u64 pc_;						\
	arena_fill();							\
	asm volatile(							\
		"adr %[pc], 1f\n\t"					\
		"b 2f\n\t"						\
		"1: " INSN "\n\t"					\
		"2: ldr %[w], [%[pc]]\n\t"				\
		: [w] "=&r"(w_), [pc] "=&r"(pc_)				\
		:							\
		: "memory");						\
	perm_check(INSN, w_, pc_, ADDR, PTE, EXPECT);			\
} while (0)

/* =====================================================================
 * exhaustive bitfield sweep (bitfield_sweep.S, generated)
 * ===================================================================== */
extern void bf_sweep_ub(u64 in, u64 *out);
extern void bf_sweep_sb(u64 in, u64 *out);
extern void bf_sweep_bf(u64 in, u64 *out);
extern void bf_sweep_ubw(u64 in, u64 *out);
extern void bf_sweep_sbw(u64 in, u64 *out);
extern void bf_sweep_bfw(u64 in, u64 *out);

static u8 insn_page[PAGE_SIZE] __attribute__((aligned(PAGE_SIZE)));
static u64 sweep_out[4096];

static int sweep(const char *tag, void (*fn)(u64, u64 *), const u32 *words,
		 int n, u64 in, int width)
{
	u64 mask = width == 64 ? ~0ULL : 0xffffffffULL;
	int i, bad = 0;

	fn(in, sweep_out);
	for (i = 0; i < n; i++) {
		struct pt_regs r;
		int j;

		*(u32 *)insn_page = words[i];
		memset(&r, 0, sizeof(r));
		for (j = 0; j < 31; j++)
			r.regs[j] = sentinel(j);
		r.regs[3] = in;
		r.regs[4] = in;
		r.sp = SENT_SP;
		r.pstate = SENT_PSTATE_HI;
		r.pc = (u64)insn_page;
		if (!bp_emulate(&r) || r.regs[4] != (sweep_out[i] & mask) ||
		    r.regs[3] != in || r.pc != (u64)insn_page + 4) {
			if (bad < 4)
				printf("FAIL %s[%d] immr=%d imms=%d word=%08x "
				       "emu=%llx nat=%llx\n", tag, i,
				       width == 64 ? i / 64 : i / 32,
				       width == 64 ? i % 64 : i % 32,
				       words[i],
				       (unsigned long long)r.regs[4],
				       (unsigned long long)(sweep_out[i] & mask));
			bad++;
		}
	}
	if (bad) {
		g_fail++;
		printf("FAIL %s sweep: %d/%d mismatches\n", tag, bad, n);
	} else {
		g_pass++;
		printf("pass %s sweep: %d/%d\n", tag, n, n);
	}
	return bad;
}

/* logical-immediate sweep: result and NZCV per instruction */
extern void lg_sweep(u64 in, u64 *out, u64 flags);
extern void lg_sweep_w(u64 in, u64 *out, u64 flags);
static u64 logic_out[22000 * 2];

static void sweep_logic(const char *tag, void (*fn)(u64, u64 *, u64),
			const u32 *words, int n, u64 in, u64 flags, int width)
{
	u64 mask = width == 64 ? ~0ULL : 0xffffffffULL;
	int i, bad = 0;

	fn(in, logic_out, flags);
	for (i = 0; i < n; i++) {
		struct pt_regs r;
		int j;

		*(u32 *)insn_page = words[i];
		memset(&r, 0, sizeof(r));
		for (j = 0; j < 31; j++)
			r.regs[j] = sentinel(j);
		r.regs[3] = in;
		r.regs[4] = in;
		r.sp = SENT_SP;
		r.pstate = SENT_PSTATE_HI | flags;
		r.pc = (u64)insn_page;
		if (!bp_emulate(&r) || r.regs[4] != (logic_out[2 * i] & mask) ||
		    NZCV(r.pstate) != NZCV(logic_out[2 * i + 1]) ||
		    r.pc != (u64)insn_page + 4) {
			if (bad < 4)
				printf("FAIL %s[%d] word=%08x emu=%llx nzcv=%llx "
				       "nat=%llx nzcv=%llx\n", tag, i, words[i],
				       (unsigned long long)r.regs[4],
				       (unsigned long long)NZCV(r.pstate),
				       (unsigned long long)(logic_out[2 * i] & mask),
				       (unsigned long long)NZCV(logic_out[2 * i + 1]));
			bad++;
		}
	}
	if (bad) {
		g_fail++;
		printf("FAIL %s sweep: %d/%d mismatches\n", tag, bad, n);
	} else {
		g_pass++;
		printf("pass %s sweep: %d/%d\n", tag, n, n);
	}
}

static void logic_sweep(void)
{
	printf("\n== logical-immediate sweep (every valid bitmask) ==\n");
	sweep_logic("logimm.x", lg_sweep, lg_sweep_words,
		    (int)(sizeof(lg_sweep_words) / sizeof(lg_sweep_words[0])),
		    0x0123456789abcdefULL, 0x60000000ULL, 64);
	sweep_logic("logimm.w", lg_sweep_w, lg_sweep_w_words,
		    (int)(sizeof(lg_sweep_w_words) / sizeof(lg_sweep_w_words[0])),
		    0x89abcdef01234567ULL, 0x60000000ULL, 32);
}

static void bitfield_sweep(void)
{
	const u64 ins[] = { 0xfedcba9876543210ULL, 0x8000000000000001ULL,
			    0x0f0f0f0f12345678ULL };
	int i;

	printf("\n== bitfield sweep (every immr/imms) ==\n");
	for (i = 0; i < 3; i++) {
		sweep("ubfm.x", bf_sweep_ub, ub_words, 4096, ins[i], 64);
		sweep("sbfm.x", bf_sweep_sb, sb_words, 4096, ins[i], 64);
		sweep("bfm.x", bf_sweep_bf, bf_words, 4096, ins[i], 64);
		sweep("ubfm.w", bf_sweep_ubw, ubw_words, 1024, ins[i], 32);
		sweep("sbfm.w", bf_sweep_sbw, sbw_words, 1024, ins[i], 32);
		sweep("bfm.w", bf_sweep_bfw, bfw_words, 1024, ins[i], 32);
	}
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	const u64 F0 = 0;
	const u64 FZ = 0x40000000ULL;          /* Z */
	const u64 FN = 0x80000000ULL;          /* N */
	const u64 FC = 0x20000000ULL;          /* C */
	const u64 FV = 0x10000000ULL;          /* V */
	const u64 AZ = 0x0f0e0d0c0b0a0908ULL;
	const u64 BZ = 0xf1f2f3f4f5f6f7f8ULL;

	printf("emulator differential harness\n");

	g_fake_current.mm = &g_fake_mm;
	strncpy(g_fake_current.comm, "emu_test",
		sizeof(g_fake_current.comm) - 1);
	g_arena_base = (u64)arena;
	g_arena_len = sizeof(arena);
	g_fake_pte = 1 | (1ULL << 10) | (1ULL << 6);   /* present, AF, AP=01 RW */

	printf("\n== add/sub immediate ==\n");
	T3("add x0, x1, #0x123", 0, 0, 0, F0);
	T3("add x0, x1, #0x123", 0, 0x1000, 0, F0);
	T3("add w0, w1, #0x123", 0, 0xffffffff, 0, F0);
	T3("sub x0, x1, #0x123", 0, 0x1000, 0, F0);
	T3("sub w0, w1, #0x123", 0, 0, 0, F0);
	T3("adds x0, x1, #1", 0, ~0ULL, 0, F0);
	T3("subs x0, x1, #1", 0, 0, 0, F0);
	T3("adds w0, w1, #1", 0, 0xffffffff, 0, F0);
	T3("subs w0, w1, #1", 0, 0, 0, F0);
	T3_F("cmp x1, #0x10", 0x10, 0, F0);
	T3_F("cmp x1, #0x10", 0x0f, 0, F0);
	T3_F("cmn w1, #0x10", 0xfffffff0, 0, F0);
	T3_SP("add x0, sp, #0x20", 0x12345000, 0, F0);
	T3_SPW("sub sp, sp, #0x10", 0x12345000, 0, 0, F0);
	T3_SPW("add sp, sp, #0x20", 0x12345000, 0, 0, F0);

	printf("\n== add/sub shifted register ==\n");
	T3("add x0, x1, x2", AZ, BZ, 0, F0);
	T3("add x0, x1, x2, lsl #12", AZ, BZ, 0, F0);
	T3("add x0, x1, x2, lsr #7", AZ, BZ, 0, F0);
	T3("add x0, x1, x2, asr #9", AZ, BZ, 0, F0);
	T3("add x0, x1, x2, lsl #63", 1, 1, 0, F0);
	T3("sub x0, x1, x2", AZ, BZ, 0, F0);
	T3("sub w0, w1, w2, lsl #3", 0x12345678, 0x9abcdef0, 0, F0);
	T3("adds x0, x1, x2", AZ, BZ, 0, F0);
	T3("adds x0, x1, x2", ~0ULL, 1, 0, F0);
	T3("subs x0, x1, x2", 0, 1, 0, F0);
	T3("subs w0, w1, w2, lsl #4", 0x10, 0x1, 0, F0);
	T3("adds w0, w1, w2", 0x7fffffff, 1, 0, F0);
	T3("subs x0, x1, x2", 0x8000000000000000ULL, 1, 0, F0);
	T3("adds x0, x1, x2", 0x8000000000000000ULL, 0x8000000000000000ULL, 0, F0);
	T3_F("cmp x1, x2, lsl #2", 5, 1, F0);
	T3_F("cmp x1, x2", 1, 5, F0);
	T3_F("cmn w1, w2", 0x7fffffff, 1, F0);
	T3_SP("add x0, sp, #0x20", 0x100020003ULL, 0, F0);

	printf("\n== add/sub extended register ==\n");
	T3("add x0, x1, x2, uxtb #1", AZ, BZ, 0, F0);
	T3("add x0, x1, w2, sxtw #3", AZ, BZ, 0, F0);
	T3("add x0, x1, x2, lsl #4", AZ, BZ, 0, F0);
	T3("sub x0, x1, x2, uxth", AZ, BZ, 0, F0);
	T3("adds x0, x1, x2, sxtb", AZ, BZ, 0, F0);
	T3("adds w0, w1, w2, uxtb #2", AZ, BZ, 0, F0);
	T3("add x0, x1, x2, sxtx #2", AZ, BZ, 0, F0);
	T3("subs x0, x1, x2, sxth #1", 0, 1, 0, F0);
	T3_SP("add x0, sp, x2, lsl #2", 0x100020003ULL, 0x123, F0);
	T3_SPW("add sp, x1, x2", 0x12345000, AZ, BZ, F0);
	T3_SPW("sub sp, x1, w2, uxtb", 0x12345000, AZ, 0xff, F0);

	printf("\n== logical shifted register ==\n");
	T3("and x0, x1, x2", AZ, BZ, 0, F0);
	T3("orr x0, x1, x2, lsl #8", AZ, BZ, 0, F0);
	T3("eor x0, x1, x2, lsr #13", AZ, BZ, 0, F0);
	T3("ands x0, x1, x2", AZ, BZ, 0, F0);
	T3("ands w0, w1, w2, asr #3", 0xf0f0f0f0, 0x80000000, 0, F0);
	T3("and w0, w1, w2, ror #7", 0xdeadbeef, 0x12345678, 0, F0);
	T3_F("tst x1, x2, lsl #4", 0x80, 0x8, F0);

	printf("\n== movz / movn / movk / mov ==\n");
	T3("movz x0, #0x1234", 0, 0, 0, F0);
	T3("movz x0, #0x1234, lsl #16", 0, 0, 0, F0);
	T3("movn w0, #0x1234", 0, 0, 0, F0);
	T3("movn x0, #0x1234, lsl #32", 0, 0, 0, F0);
	T3("movk w0, #0xabcd, lsl #16", 0x11223344, 0, 0, F0);
	T3("movk x0, #0xabcd, lsl #48", 0x1122334455667788ULL, 0, 0, F0);
	T3("mov x0, x2", 0, 0, BZ, F0);
	T3("mov w0, w2", 0, 0, 0xffffffffffffffffULL, F0);
	T3R("add x3, x1, x2", x3, 3, 0, AZ, BZ, F0);
	T3R("orr x7, x1, x2, lsl #2", x7, 7, 0, AZ, BZ, F0);
	T3R("lsl x9, x1, #5", x9, 9, 0, AZ, 0, F0);
	T3R("sbfiz x11, x1, #7, #19", x11, 11, 0, AZ, 0, F0);

	printf("\n== csel family ==\n");
	T3("csel x0, x1, x2, eq", AZ, BZ, 0, FZ);
	T3("csel x0, x1, x2, ne", AZ, BZ, 0, FZ);
	T3("csel x0, x1, x2, eq", AZ, BZ, 0, F0);
	T3("csinc x0, x1, x2, ne", AZ, BZ, 0, FZ);
	T3("csinv x0, x1, x2, cs", AZ, BZ, 0, FC);
	T3("csneg w0, w1, w2, mi", 0x80000000, 1, 0, FN);
	T3("csinv w0, w1, w2, al", 0x1234, 0x5678, 0, F0);

	printf("\n== madd / msub / extr ==\n");
	T3("madd x0, x1, x2, x0", 7, 3, 5, F0);
	T3("msub x0, x1, x2, x0", 7, 3, 5, F0);
	T3("madd w0, w1, w2, w0", 0xffffffff, 3, 5, F0);
	T3("msub w0, w1, w2, w0", 0xffffffff, 3, 5, F0);
	T3("extr x0, x1, x2, #13", AZ, BZ, 0, F0);
	T3("extr w0, w1, w2, #7", AZ, BZ, 0, F0);
	T3("extr x0, x1, x2, #0", AZ, BZ, 0, F0);

	printf("\n== aliases with xzr operands ==\n");
	T3("mul x0, x1, x2", AZ, BZ, 0, F0);
	T3("mneg x0, x1, x2", AZ, BZ, 0, F0);
	T3("mul w0, w1, w2", 0xffffffff, 3, 0, F0);
	T3("cset x0, eq", 0, 0, 0, FZ);
	T3("cset x0, eq", 0, 0, 0, F0);
	T3("cset w0, ne", 0, 0, 0, F0);
	T3("csetm x0, ne", 0, 0, 0, F0);
	T3("cinv x0, x1, eq", AZ, 0, 0, FZ);
	T3("cneg x0, x1, mi", AZ, 0, 0, FN);
	T3("mov x0, xzr", 0, 0, 0, F0);
	T3("mov w0, wzr", 0, 0, 0, F0);
	T3("mvn x0, x1", AZ, 0, 0, F0);
	T3("mvn w0, w1", AZ, 0, 0, F0);
	T3("orn x0, x1, x2", AZ, BZ, 0, F0);
	T3("eon x0, x1, x2, lsl #3", AZ, BZ, 0, F0);
	T3("bics x0, x1, x2, asr #5", AZ, BZ, 0, F0);
	T3("extr x0, x1, xzr, #7", AZ, 0, 0, F0);
	T3("extr x0, xzr, x1, #7", AZ, 0, 0, F0);
	T3("bfi x0, xzr, #8, #16", AZ, 0, 0, F0);

	printf("\n== dp 1-source: rbit/rev/clz/cls ==\n");
	T3("rbit x0, x1", AZ, 0, 0, F0);
	T3("rbit w0, w1", AZ, 0, 0, F0);
	T3("rev x0, x1", AZ, 0, 0, F0);
	T3("rev w0, w1", AZ, 0, 0, F0);
	T3("rev16 x0, x1", AZ, 0, 0, F0);
	T3("rev16 w0, w1", AZ, 0, 0, F0);
	T3("rev32 x0, x1", AZ, 0, 0, F0);
	T3("clz x0, x1", 0, 0, 0, F0);
	T3("clz x0, x1", AZ, 0, 0, F0);
	T3("clz w0, w1", 0x80000000, 0, 0, F0);
	T3("cls x0, x1", AZ, 0, 0, F0);
	T3("cls x0, x1", 0, 0, 0, F0);
	T3("cls w0, w1", 0x80000000, 0, 0, F0);

	printf("\n== udiv / sdiv ==\n");
	/* T3(INSN, x0, x1, x2, flags): the dividend is x1, the divisor x2 */
	T3("udiv x0, x1, x2", 0, 100, 7, F0);
	T3("udiv w0, w1, w2", 0, 100, 7, F0);
	T3("udiv w0, w1, w2", 0, 0xffffffff, 2, F0);
	T3("sdiv x0, x1, x2", 0, (u64)-100, 7, F0);
	T3("sdiv x0, x1, x2", 0, (u64)-100, (u64)-7, F0);
	T3("sdiv x0, x1, x2", 0, 0x8000000000000000ULL, (u64)-1, F0);
	T3("sdiv w0, w1, w2", 0, 0x80000000, (u64)-1, F0);
	T3("sdiv w0, w1, w2", 0, (u64)-7, 2, F0);
	/* divide-by-zero is deliberately left to the step */
	TNEGV("udiv x0, x1, x2", 100, 0);
	TNEGV("sdiv x0, x1, x2", (u64)-100, 0);

	printf("\n== bitfield ==\n");
	T3("ubfm x0, x1, #8, #23", AZ, 0, 0, F0);
	T3("ubfm x0, x1, #40, #15", AZ, 0, 0, F0);
	T3("sbfm x0, x1, #4, #11", AZ, 0, 0, F0);
	T3("sbfm x0, x1, #60, #3", AZ, 0, 0, F0);
	T3("bfm x0, x1, #8, #15", AZ, 0, 0, F0);
	T3("bfm x0, x1, #60, #3", AZ, 0, 0, F0);
	T3("ubfm w0, w1, #4, #11", AZ, 0, 0, F0);
	T3("sbfm w0, w1, #28, #3", AZ, 0, 0, F0);
	T3("bfm w0, w1, #4, #11", AZ, 0, 0, F0);
	T3("lsl x0, x1, #13", AZ, 0, 0, F0);
	T3("lsr x0, x1, #13", AZ, 0, 0, F0);
	T3("asr x0, x1, #13", AZ, 0, 0, F0);
	T3("ubfx x0, x1, #7, #19", AZ, 0, 0, F0);
	T3("sbfx w0, w1, #3, #9", AZ, 0, 0, F0);
	T3("ubfiz x0, x1, #7, #19", AZ, 0, 0, F0);
	T3("bfi x0, x1, #8, #16", AZ, 0, 0, F0);
	T3("bfxil x0, x1, #8, #16", AZ, 0, 0, F0);
	/* wrap-around fields: immr + width > register width */
	T3("ubfm x0, x1, #60, #63", AZ, 0, 0, F0);
	T3("ubfm x0, x1, #56, #7", AZ, 0, 0, F0);
	T3("ubfm x0, x1, #40, #47", AZ, 0, 0, F0);
	T3("ubfm w0, w1, #28, #31", AZ, 0, 0, F0);
	T3("ubfm w0, w1, #20, #27", AZ, 0, 0, F0);
	T3("sbfm x0, x1, #60, #63", AZ, 0, 0, F0);
	T3("sbfm x0, x1, #56, #7", AZ, 0, 0, F0);
	T3("bfm x0, x1, #56, #7", AZ, 0, 0, F0);
	T3("bfi x0, x1, #60, #4", AZ, 0, 0, F0);

	printf("\n== memory: single GPR ==\n");
	NM("ldr x0, [x1]", (u64)arena + 0x40, 0);
	NM("ldr w0, [x1]", (u64)arena + 0x40, 0);
	NM("ldrb w0, [x1]", (u64)arena + 0x41, 0);
	NM("ldrsb x0, [x1]", (u64)arena + 0x41, 0);
	NM("ldrsb w0, [x1]", (u64)arena + 0x41, 0);
	NM("ldrh w0, [x1]", (u64)arena + 0x42, 0);
	NM("ldrsh x0, [x1]", (u64)arena + 0x42, 0);
	NM("ldrsh w0, [x1]", (u64)arena + 0x42, 0);
	NM("ldrsw x0, [x1]", (u64)arena + 0x44, 0);
	NMS("str x2, [x1]", (u64)arena + 0x48, 0x1122334455667788ULL);
	NMS("str w2, [x1]", (u64)arena + 0x48, 0x1122334455667788ULL);
	NMS("strb w2, [x1]", (u64)arena + 0x48, 0x1122334455667788ULL);
	NMS("strh w2, [x1]", (u64)arena + 0x48, 0x1122334455667788ULL);
	NM("ldr x0, [x1, #0x30]", (u64)arena + 0x40, 0);
	NMS("str x2, [x1, #0x30]", (u64)arena + 0x40, 0xaabb);
	NM("ldur x0, [x1, #-8]", (u64)arena + 0x40, 0);
	NMS("stur x2, [x1, #-8]", (u64)arena + 0x40, 0xaabb);
	NM("ldr x0, [x1, #8]!", (u64)arena + 0x40, 0);
	NM("ldr x0, [x1], #8", (u64)arena + 0x40, 0);
	NMS("str x2, [x1, #-8]!", (u64)arena + 0x40, 0xaabb);
	NMS("str x2, [x1], #-8", (u64)arena + 0x40, 0xaabb);
	NM("ldr x0, [x1, x2]", (u64)arena + 0x40, 8);
	NM("ldr x0, [x1, w2, uxtw]", (u64)arena + 0x40, 8);
	NM("ldr x0, [x1, w2, sxtw]", (u64)arena + 0x40, 8);
	NM("ldr x0, [x1, x2, lsl #3]", (u64)arena + 0x40, 2);
	NM("ldr x0, [x1, w2, sxtw #3]", (u64)arena + 0x40, 2);
	NM("ldtr x0, [x1]", (u64)arena + 0x40, 0);
	NM("ldtrh w0, [x1]", (u64)arena + 0x42, 0);
	NMS("sttr x2, [x1]", (u64)arena + 0x48, 0x1122334455667788ULL);

	printf("\n== memory: pairs ==\n");
	NMP("ldp x0, x2, [x1]", (u64)arena + 0x40, 0);
	NMP("stp x0, x2, [x1]", (u64)arena + 0x40, 0x1234);
	NMP("ldp w0, w2, [x1]", (u64)arena + 0x40, 0);
	NMP("stp w0, w2, [x1]", (u64)arena + 0x40, 0x1234);
	NMP("ldpsw x0, x2, [x1]", (u64)arena + 0x40, 0);
	NMP("ldp x0, x2, [x1, #16]", (u64)arena + 0x40, 0);
	NMP("ldp x0, x2, [x1], #16", (u64)arena + 0x40, 0);
	NMP("stp x0, x2, [x1, #-16]!", (u64)arena + 0x40, 0x1234);

	printf("\n== memory: SIMD ==\n");
	NSIMD("ldr q0, [x1]", (u64)arena + 0x40, "");
	NSIMD("str q0, [x1]", (u64)arena + 0x40, "ldr q0, [%[qi]]\n\t");
	NSIMD("ldr d0, [x1]", (u64)arena + 0x40, "");
	NSIMD("str d0, [x1]", (u64)arena + 0x40, "ldr q0, [%[qi]]\n\t");
	NSIMD("ldr s0, [x1]", (u64)arena + 0x40, "");
	NSIMD("str s0, [x1]", (u64)arena + 0x40, "ldr q0, [%[qi]]\n\t");
	NSIMDP("ldp q0, q1, [x1]", (u64)arena + 0x40, "");
	NSIMDP("stp q0, q1, [x1]", (u64)arena + 0x40,
	       "ldr q0, [%[qi]]\n\tldr q1, [%[qi], #16]\n\t");
	NSIMDP("ldp d0, d1, [x1]", (u64)arena + 0x40, "");

	printf("\n== memory permissions (bp_user_ptep) ==\n");
	NPERM("ldr x0, [x1]", (u64)arena + 0x40,
	      1 | (1ULL << 10) | (3ULL << 6) | PTE_RDONLY, true);
	NPERM("str x2, [x1]", (u64)arena + 0x40,
	      1 | (1ULL << 10) | (3ULL << 6) | PTE_RDONLY, false);
	NPERM("str x2, [x1]", (u64)arena + 0x40,
	      1 | (1ULL << 10) | (2ULL << 6), false);
	NPERM("ldr x0, [x1]", (u64)arena + 0x40,
	      1 | (1ULL << 10) | (2ULL << 6), false);
	NPERM("ldr x0, [x1]", (u64)arena + 0x40, 1, false);

	printf("\n== FP scalar 2-source ==\n");
	TQ3("fmul s0, s1, s2");
	TQ3("fmul d0, d1, d2");
	TQ3("fdiv s0, s1, s2");
	TQ3("fdiv d0, d1, d2");
	TQ3("fadd s0, s1, s2");
	TQ3("fadd d0, d1, d2");
	TQ3("fsub s0, s1, s2");
	TQ3("fsub d0, d1, d2");
	TQ3("fmax s0, s1, s2");
	TQ3("fmax d0, d1, d2");
	TQ3("fmin s0, s1, s2");
	TQ3("fmin d0, d1, d2");
	TQ3("fmaxnm s0, s1, s2");
	TQ3("fmaxnm d0, d1, d2");
	TQ3("fminnm s0, s1, s2");
	TQ3("fminnm d0, d1, d2");
	TQ3("fnmul s0, s1, s2");
	TQ3("fnmul d0, d1, d2");

	printf("\n== FP scalar 1-source ==\n");
	TQ2("fmov s0, s1");
	TQ2("fmov d0, d1");
	TQ2("fabs s0, s1");
	TQ2("fabs d0, d1");
	TQ2("fneg s0, s1");
	TQ2("fneg d0, d1");
	TQ2("fsqrt s0, s1");
	TQ2("fsqrt d0, d1");

	printf("\n== FP compare ==\n");
	TFC("fcmp s1, s2");
	TFC("fcmpe s1, s2");
	TFC("fcmp d1, d2");
	TFC("fcmpe d1, d2");
	TFC("fcmp s1, #0.0");
	TFC("fcmpe s1, #0.0");
	TFC("fcmp d1, #0.0");
	TFC("fcmpe d1, #0.0");

	printf("\n== vector 3-same ==\n");
	TQ3("fadd v0.4s, v1.4s, v2.4s");
	TQ3("fsub v0.2d, v1.2d, v2.2d");
	TQ3("fmul v0.4s, v1.4s, v2.4s");
	TQ3("fmax v0.2d, v1.2d, v2.2d");
	TQ3("fmin v0.4s, v1.4s, v2.4s");
	TQ3("fmla v0.4s, v1.4s, v2.4s");
	TQ3("fmls v0.2d, v1.2d, v2.2d");

	printf("\n== vector by element ==\n");
	TQ3("fmul v0.4s, v1.4s, v2.s[1]");
	TQ3("fmul v0.2d, v1.2d, v2.d[0]");
	TQ3("fmla v0.4s, v1.4s, v2.s[2]");
	TQ3("fmls v0.2d, v1.2d, v2.d[1]");

	printf("\n== refused classes (must fall back) ==\n");
	TNEG("ldxr x0, [x1]");
	TNEG("stxr w3, x0, [x1]");
	TNEG("ldaxr x0, [x1]");
	TNEG("stlxr w3, x0, [x1]");
	TNEG("ldxp x0, x2, [x1]");
	TNEG("mrs x0, tpidr_el0");
	TNEG("msr tpidr_el0, x1");
	TNEG("dc civac, x1");
	TNEG("ic ialluis");
	TNEG("sys #0, c7, c5, #0");
	/* removed from the negative list once emulated: udiv/sdiv */
	/* accepted-family but unimplemented vector forms stay on the step */
	TNEG("fadd v0.2s, v1.2s, v2.2s");
	TNEG("fmaxnm v0.4s, v1.4s, v2.4s");
	TNEG("fminnm v0.2d, v1.2d, v2.2d");

	printf("\n== literal loads ==\n");
	TLL("ldr x0, 5f");
	TLL("ldr w0, 5f");
	TLL("ldrsw x0, 5f");
	TLL("prfm pldl1keep, 5f");

	printf("\n== branches ==\n");
	TB("b 3f", 0, F0);
	TBL("bl 3f", F0);
	TBC("b.eq 3f", 0, FZ);
	TBC("b.eq 3f", 0, F0);
	TBC("b.ne 3f", 0, F0);
	TBC("b.lt 3f", 0, FN);
	TBC("b.gt 3f", 0, F0);
	TBC("b.hi 3f", 0, FC);
	TBC("b.vs 3f", 0, FV);
	TBC("b.le 3f", 0, FZ);
	TBC("cbz x1, 3f", 0, F0);
	TBC("cbz x1, 3f", 5, F0);
	TBC("cbnz w1, 3f", 0, F0);
	TBC("cbnz w1, 3f", 0x100000000ULL, F0);
	TBC("tbz x1, #40, 3f", 1ULL << 40, F0);
	TBC("tbz x1, #40, 3f", 1ULL << 41, F0);
	TBC("tbnz w1, #3, 3f", 8, F0);
	TBC("tbnz w1, #3, 3f", 4, F0);
	TBR("ret x2", F0);
	TBR("br x2", F0);
	TPC("br xzr", 0);
	TPC("ret xzr", 0);

	bitfield_sweep();
	logic_sweep();

	printf("\npass=%d fail=%d\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
