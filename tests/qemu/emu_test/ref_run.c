/* ref_run.c - load the 5.10 reference module's decoder functions into this
 * process and call them, so a reconstruction can be diffed against the
 * original decoder byte for byte.
 *
 * The module is an ET_REL object: sections are placed at private addresses,
 * its own relocations are applied, and the functions are entered through a
 * wrapper that sets x18 (the shadow call stack pointer in that kernel build)
 * to a scratch stack.  Only the decoder range is exercised - it references
 * nothing outside the module image except tables in .rodata.
 *
 * built and run by run_ref.sh under qemu-aarch64-static.
 */
#include <elf.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAXSEC 256
#define SEC_GAP 0x100000UL

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;

static uint8_t *g_img;
static uint64_t g_base[MAXSEC];
static Elf64_Shdr *g_sh;
static int g_nsh;
static Elf64_Sym *g_sym;
static int g_nsym;
static const char *g_str;
static const char *g_symstr;
static int g_shstrndx;

static void *sec_ptr(int idx)
{
	return (void *)(g_img + (g_base[idx] - g_base[0]));
}

static void die(const char *msg)
{
	perror(msg);
	exit(2);
}

static void *read_file(const char *path, size_t *len)
{
	int fd = open(path, O_RDONLY);
	void *p;
	off_t sz;

	if (fd < 0)
		die(path);
	sz = lseek(fd, 0, SEEK_END);
	lseek(fd, 0, SEEK_SET);
	p = malloc(sz);
	if (!p || read(fd, p, sz) != sz)
		die("read");
	close(fd);
	*len = sz;
	return p;
}

static const char *sec_name(int i)
{
	return g_str + g_sh[i].sh_name;
}

static int find_sym(const char *name)
{
	int i;

	for (i = 1; i < g_nsym; i++)
		if (g_sym[i].st_name &&
		    !strcmp(g_symstr + g_sym[i].st_name, name))
			return i;
	return -1;
}

static uint64_t sym_addr(int i)
{
	Elf64_Sym *s = &g_sym[i];

	if (s->st_shndx == SHN_UNDEF)
		return 0;               /* external: never entered in this range */
	return g_base[s->st_shndx] + s->st_value;
}

static int load(const char *path)
{
	Elf64_Ehdr *eh;
	size_t len;
	uint8_t *file = read_file(path, &len);
	int i, j;
	uint64_t top = 0x10000000;

	eh = (Elf64_Ehdr *)file;
	if (memcmp(eh->e_ident, ELFMAG, 4) || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh->e_machine != EM_AARCH64)
		die("not an aarch64 ELF");
	g_sh = (Elf64_Shdr *)(file + eh->e_shoff);
	g_nsh = eh->e_shnum;
	g_shstrndx = eh->e_shstrndx;
	g_str = (const char *)(file + g_sh[g_shstrndx].sh_offset);

	/* place every allocatable section far apart, then map and copy */
	for (i = 0; i < g_nsh; i++) {
		if (!(g_sh[i].sh_flags & SHF_ALLOC))
			continue;
		g_base[i] = top;
		top += (g_sh[i].sh_size + SEC_GAP - 1) & ~(SEC_GAP - 1);
	}
	g_base[0] = 0x10000000;
	g_img = mmap((void *)0x10000000, top - 0x10000000 + SEC_GAP,
		     PROT_READ | PROT_WRITE | PROT_EXEC,
		     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (g_img == MAP_FAILED)
		die("mmap image");
	memset(g_img, 0, top - 0x10000000 + SEC_GAP);
	for (i = 0; i < g_nsh; i++) {
		if (!(g_sh[i].sh_flags & SHF_ALLOC))
			continue;
		if (g_sh[i].sh_type != SHT_NOBITS)
			memcpy(sec_ptr(i), file + g_sh[i].sh_offset,
			       g_sh[i].sh_size);
	}

	/* symbol table */
	for (i = 0; i < g_nsh; i++)
		if (g_sh[i].sh_type == SHT_SYMTAB)
			break;
	g_sym = (Elf64_Sym *)(file + g_sh[i].sh_offset);
	g_nsym = g_sh[i].sh_size / sizeof(Elf64_Sym);
	g_symstr = (const char *)(file + g_sh[g_sh[i].sh_link].sh_offset);

	/* apply relocations */
	for (i = 0; i < g_nsh; i++) {
		Elf64_Rela *ra;
		int n;

		if (g_sh[i].sh_type != SHT_RELA)
			continue;
		ra = (Elf64_Rela *)(file + g_sh[i].sh_offset);
		n = g_sh[i].sh_size / sizeof(Elf64_Rela);
		for (j = 0; j < n; j++) {
			uint32_t type = ELF64_R_TYPE(ra[j].r_info);
			int si = ELF64_R_SYM(ra[j].r_info);
			uint64_t P = g_base[g_sh[i].sh_info] + ra[j].r_offset;
			uint64_t S = sym_addr(si);
			uint64_t A = ra[j].r_addend;
			uint32_t *w = (uint32_t *)P;
			int64_t d = (int64_t)(S + A - P);

			switch (type) {
			case R_AARCH64_NONE:
				break;
			case R_AARCH64_CALL26:
			case R_AARCH64_JUMP26:
				*w = (*w & 0xfc000000) | ((uint32_t)(d >> 2) & 0x03ffffff);
				break;
			case R_AARCH64_ADR_PREL_PG_HI21: {
				uint64_t imm = ((S + A) & ~0xfffULL) -
					       (P & ~0xfffULL);

				*w = (*w & 0x9f00001f) |
				     (((imm >> 12) & 3) << 29) |
				     (((imm >> 14) & 0x7ffff) << 5);
				break;
			}
			case R_AARCH64_ADD_ABS_LO12_NC:
				*w = (*w & 0xffc003ff) | (((S + A) & 0xfff) << 10);
				break;
			case R_AARCH64_LDST8_ABS_LO12_NC:
				*w = (*w & 0xffc003ff) | ((((S + A) & 0xfff) >> 0) << 10);
				break;
			case R_AARCH64_LDST16_ABS_LO12_NC:
				*w = (*w & 0xffc003ff) | ((((S + A) & 0xfff) >> 1) << 10);
				break;
			case R_AARCH64_LDST32_ABS_LO12_NC:
				*w = (*w & 0xffc003ff) | ((((S + A) & 0xfff) >> 2) << 10);
				break;
			case R_AARCH64_LDST64_ABS_LO12_NC:
				*w = (*w & 0xffc003ff) | ((((S + A) & 0xfff) >> 3) << 10);
				break;
			case R_AARCH64_LDST128_ABS_LO12_NC:
				*w = (*w & 0xffc003ff) | ((((S + A) & 0xfff) >> 4) << 10);
				break;
			case R_AARCH64_PREL32:
				*(int32_t *)P = (int32_t)d;
				break;
			case R_AARCH64_PREL64:
				*(int64_t *)P = d;
				break;
			case R_AARCH64_ABS64:
				*(uint64_t *)P = S + A;
				break;
			case R_AARCH64_ABS32:
				*(uint32_t *)P = (uint32_t)(S + A);
				break;
			default:
				fprintf(stderr, "reloc type %u at %s+0x%llx not applied\n",
					type, sec_name(g_sh[i].sh_info),
					(unsigned long long)ra[j].r_offset);
			}
		}
	}
	return 0;
}

/* shadow call stack scratch: the reference functions push/pop x30 through
 * x18, so it must point at valid memory for the duration of the call */
static uint64_t g_scs[4096] __attribute__((aligned(16)));
static void *g_scs_top = &g_scs[4000];

static uint64_t call_dec(uint64_t (*fn)(uint32_t, void *), uint32_t insn,
			 void *out){
	register uint64_t a0 asm("x0") = insn;
	register uint64_t a1 asm("x1") = (uint64_t)out;

	asm volatile(
		"mov x19, x18\n\t"
		"ldr x18, %[scs]\n\t"
		"blr %[fn]\n\t"
		"mov x18, x19\n\t"
		: "+r"(a0), "+r"(a1)
		: [fn] "r"(fn), [scs] "m"(g_scs_top)
		: "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
		  "x11", "x12", "x13", "x14", "x15", "x16", "x17",
		  "x19", "x30", "cc", "memory");
	return a0;
}

/* two full-width arguments (emulate_insn takes pointers in x0/x1) */
static uint64_t call_dec2(uint64_t (*fn)(uint64_t, uint64_t), uint64_t v0,
			  uint64_t v1){
	register uint64_t a0 asm("x0") = v0;
	register uint64_t a1 asm("x1") = v1;

	asm volatile(
		"mov x19, x18\n\t"
		"ldr x18, %[scs]\n\t"
		"blr %[fn]\n\t"
		"mov x18, x19\n\t"
		: "+r"(a0), "+r"(a1)
		: [fn] "r"(fn), [scs] "m"(g_scs_top)
		: "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
		  "x11", "x12", "x13", "x14", "x15", "x16", "x17",
		  "x19", "x30", "cc", "memory");
	return a0;
}

/* counter-based corpus: word i is a pure function of (seed, i), so the range
 * can be split across processes and every worker sees the same stream */
static uint32_t word_at(uint64_t seed, uint64_t i)
{
	uint64_t z = seed + 0x9e3779b97f4a7c15ULL * (i + 1);

	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return (uint32_t)(z ^ (z >> 31));
}

static volatile uint32_t g_case_idx;

static void timeout_report(int sig)
{
	static const char hexd[] = "0123456789abcdef";
	char buf[27];
	uint32_t w = g_case_idx;
	int i;

	(void)sig;
	memcpy(buf, "TIMEOUT case=00000000\n", 22);
	for (i = 0; i < 8; i++)
		buf[13 + i] = hexd[(w >> (28 - 4 * i)) & 0xf];
	if (write(2, buf, 22) != 22)
		_exit(5);
	_exit(5);
}

/* =====================================================================
 * reconstruction side
 *
 * my_decode_insn is the recovered arm64_decode_insn.  Sub-decoder calls go
 * to the reference's own functions until each one has been reconstructed
 * and swapped in - every swap is verified by the same diff.
 * ===================================================================== */
static volatile uint32_t g_crash_word;

static void crash_report(int sig)
{
	static const char hexd[] = "0123456789abcdef";
	char buf[27];
	uint32_t w = g_crash_word;
	int i;

	memcpy(buf, "CRASH sig=00 word=00000000\n", 27);
	buf[10] = '0' + sig / 10;
	buf[11] = '0' + sig % 10;
	for (i = 0; i < 8; i++)
		buf[18 + i] = hexd[(w >> (28 - 4 * i)) & 0xf];
	if (write(2, buf, 27) != 27)
		_exit(4);
	_exit(3);
}

struct dec {
	u8 b[72];
};

static void dec32_set(struct dec *d, int off, u32 v)
{
	memcpy(d->b + off, &v, 4);
}

static void dec8_set(struct dec *d, int off, u8 v)
{
	d->b[off] = v;
}

static void dec16_set(struct dec *d, int off, u16 v)
{
	memcpy(d->b + off, &v, 2);
}

static void dec64_set(struct dec *d, int off, u64 v)
{
	memcpy(d->b + off, &v, 8);
}

static u32 ror32(u32 v, int r)
{
	r &= 31;
	return r ? (v >> r) | (v << (32 - r)) : v;
}

typedef u32 (*dec_fn)(u32, void *);

static dec_fn ref_insn, ref_branch, ref_dpi, ref_dpr, ref_simd, ref_ldst;

static u32 sub_branch(u32 insn, struct dec *d)
{
	u32 c = call_dec((void *)ref_branch, insn, d);

	dec32_set(d, 4, c);
	return c;
}

static u32 sub_dpi(u32 insn, struct dec *d)
{
	u32 c = call_dec((void *)ref_dpi, insn, d);

	dec32_set(d, 4, c);
	return c;
}

static u32 sub_dpr(u32 insn, struct dec *d)
{
	u32 c = call_dec((void *)ref_dpr, insn, d);

	dec32_set(d, 4, c);
	return c;
}

static u32 sub_simd(u32 insn, struct dec *d)
{
	u32 c = call_dec((void *)ref_simd, insn, d);

	dec32_set(d, 4, c);
	return c;
}

static u32 sub_ldst(u32 insn, struct dec *d)
{
	u32 c = call_dec((void *)ref_ldst, insn, d);

	dec32_set(d, 4, c);
	return c;
}

/* recovered from 0x1fd74 (see dec_port/NOTES.md) */
static u32 my_decode_insn(u32 insn, void *out)
{
	struct dec *d = out;

	memset(d, 0, sizeof(*d));
	dec32_set(d, 0, insn);
	if ((insn >> 16) == 0)               /* 0x0000xxxx */
		return sub_branch(insn, d);

	switch ((insn >> 25) & 0xf) {
	case 0x4: case 0x6: case 0xc: case 0xe:
		return sub_ldst(insn, d);
	case 0x5: case 0xd:
		return sub_dpr(insn, d);
	case 0x7: case 0xf:
		return sub_simd(insn, d);
	case 0x8: case 0x9:
		return sub_dpi(insn, d);
	case 0xa: case 0xb:
		return sub_branch(insn, d);
	case 0x0:
		if (insn & 0x80000000u) {
			dec32_set(d, 8, 7);
			dec32_set(d, 12, 0x31);
			dec32_set(d, 4, 1);
			return 1;
		}
		dec32_set(d, 4, 3);
		return 3;
	case 0x2: {
		u32 x8 = 6, x12 = 0x30;

		dec32_set(d, 8, x8);
		dec32_set(d, 12, x12);
		dec8_set(d, 24, insn & 0x1f);
		dec8_set(d, 25, (insn >> 5) & 0x1f);
		dec8_set(d, 26, (insn >> 16) & 0x1f);
		dec32_set(d, 4, 1);
		return 1;
	}
	default:
		dec32_set(d, 4, 3);
		return 3;
	}
}

/* recovered from 0x20d1c (see dec_port/NOTES.md) */
static u32 my_decode_branch(u32 insn, void *out)
{
	struct dec *d = out;

	if ((insn >> 16) == 0) {             /* 0x0000xxxx */
		dec16_set(d, 36, (u16)insn);
		dec32_set(d, 8, 4);
		dec32_set(d, 12, 4);
		return 1;
	}

	/* hint space */
	if ((insn & 0xfffff01f) == 0xd503201f) {
		u32 idx = (insn >> 5) & 0x7f;

		dec32_set(d, 8, 4);
		if (idx > 0x26) {
			dec32_set(d, 12, 0);
			return 1;
		}
		switch (idx) {
		case 0:
			dec32_set(d, 12, 1);
			return 0;
		case 1:
			dec32_set(d, 12, 2);
			dec32_set(d, 32, 1);
			return 0;
		case 2:
			dec32_set(d, 12, 2);
			dec32_set(d, 32, 2);
			return 0;
		case 3:
			dec32_set(d, 12, 2);
			dec32_set(d, 32, 3);
			return 0;
		case 4:
			dec32_set(d, 12, 2);
			dec32_set(d, 32, 4);
			return 0;
		case 5:
			dec32_set(d, 12, 2);
			dec32_set(d, 32, 5);
			return 0;
		case 0x19:
			dec32_set(d, 12, 2);
			dec32_set(d, 32, 0x11);
			return 0;
		default:
			dec32_set(d, 12, 0);
			return 1;
		}
	}

	/* system instruction space: op0 == 00 */
	{
		u32 t = ror32((insn & 0xfffff0ff) + 0x2afccfa1u, 5);

		if (t <= 4 && t != 1) {
			u32 op1 = (insn >> 8) & 0xf;
			u32 op2ll = insn & 0xff;

			dec32_set(d, 8, 4);
			dec32_set(d, 12, 3);
			dec8_set(d, 38, op1);
			if (op2ll == 0xbf) {
				dec32_set(d, 32, 8);
				return 0;
			}
			if (op2ll == 0x9f) {
				dec32_set(d, 32, 7);
				return 0;
			}
			if (op2ll == 0x5f) {
				dec32_set(d, 32, 6);
				return 0;
			}
			if (op1 == 0xf) {
				dec32_set(d, 32, 9);
				return 0;
			}
			return 3;
		}
	}

	/* exception generation */
	{
		u32 k = insn & 0xffe0001f;
		u32 exc = 0;

		if ((s32)k > (s32)0xd4000002) {
			if (k == 0xd4000003)
				exc = 0xc;
			else if (k == 0xd4200000)
				exc = 0xd;
			else if (k == 0xd4400000)
				exc = 0xe;
			else
				goto eret_check;
		} else if (k == 0xd4000001) {
			exc = 0xa;
		} else if (k == 0xd4000002) {
			exc = 0xb;
		} else {
			goto eret_check;
		}
		dec32_set(d, 32, exc);
		dec32_set(d, 8, 4);
		dec32_set(d, 12, 4);
		dec16_set(d, 36, (u16)(insn >> 5));
		return 0;
	}

eret_check:
	dec32_set(d, 32, 0);
	if ((insn & 0xffdfffff) == 0xd69f03e0) {   /* eret / drps */
		dec32_set(d, 8, 4);
		dec32_set(d, 12, 5);
		dec32_set(d, 32, insn == 0xd69f03e0 ? 0xf : 0x10);
		return 0;
	}
	{
		u32 top = insn & 0xfff00000;

		if (top == 0xd5300000 || top == 0xd5100000) {
			/* msr/mrs or sys */
			dec32_set(d, 8, 4);
			dec32_set(d, 12, top == 0xd5300000 ? 6 : 7);
			dec8_set(d, 28, insn & 0x1f);
			dec8_set(d, 39, (insn >> 19) & 3);
			dec8_set(d, 40, (insn >> 16) & 7);
			dec8_set(d, 41, (insn >> 12) & 0xf);
			dec8_set(d, 42, (insn >> 8) & 0xf);
			dec8_set(d, 43, (insn >> 5) & 7);
			return 0;
		}
	}

	/* b / bl */
	if (((insn | 0x80000000u) >> 26) == 0x25) {
		u32 w8 = (((insn & 0x3ffffffu) << 2) ^ 0x08000000u) -
			 0x08000000u;

		dec32_set(d, 8, 4);
		dec32_set(d, 12, (insn & 0x80000000u) ? 9 : 8);
		dec64_set(d, 32, (u64)(s64)(s32)w8);
		return 0;
	}

	{
		u32 m1 = insn & 0xffdffc1f;
		u32 m2 = insn & 0xfffffc1f;

		if (m1 == 0xd61f0000 || m2 == 0xd65f0000) {
			/* br / blr / ret */
			dec32_set(d, 8, 4);
			dec8_set(d, 25, (insn >> 5) & 0x1f);
			if (m2 == 0xd63f0000)
				dec32_set(d, 12, 0xb);     /* blr */
			else if (m2 == 0xd61f0000)
				dec32_set(d, 12, 0xa);     /* br */
			else
				dec32_set(d, 12, 0xc);     /* ret */
			return 0;
		}
	}

	if ((insn & 0xff000010) == 0x54000000) {    /* b.cond */
		u32 w8 = ((insn >> 3) & 0x1ffffc) ^ 0x100000;

		dec32_set(d, 8, 4);
		dec32_set(d, 12, 0xd);
		dec8_set(d, 40, insn & 0xf);
		dec64_set(d, 32, (u64)(s64)(s32)(w8 - 0x100000));
		return 0;
	}

	if ((insn & 0x7e000000) == 0x36000000) {    /* tbz / tbnz */
		u32 w8 = ((insn >> 3) & 0xfffc) ^ 0x8000;

		dec8_set(d, 28, insn & 0x1f);
		dec32_set(d, 8, 4);
		dec32_set(d, 12, (insn & 0x1000000) ? 0x11 : 0x10);
		dec8_set(d, 41, ((insn >> 26) & 0x20) |
			       ((insn >> 19) & 0x1f));
		dec64_set(d, 32, (u64)(s64)(s32)(w8 - 0x8000));
		return 0;
	}

	if ((insn & 0x7e000000) == 0x34000000) {    /* cbz / cbnz */
		u32 w8 = ((insn >> 3) & 0x1ffffc) ^ 0x100000;

		dec32_set(d, 20, insn >> 31);
		dec8_set(d, 28, insn & 0x1f);
		dec32_set(d, 8, 4);
		dec32_set(d, 12, (insn & 0x1000000) ? 0xf : 0xe);
		dec8_set(d, 31, (insn & 0x80000000u) ? 0x40 : 0x20);
		dec64_set(d, 32, (u64)(s64)(s32)(w8 - 0x100000));
		return 0;
	}

	dec64_set(d, 8, 4);   /* str x8: +8 = 4 and +12 = 0 */
	return 1;
}

static void bdiff_corpus(int n, int start)
{
	u8 a[72], b[72];
	int i, bad = 0;

	alarm(120);
	signal(SIGSEGV, crash_report);
	signal(SIGILL, crash_report);
	signal(SIGALRM, timeout_report);
	for (i = 0; i < n; i++) {
		uint64_t idx = (uint64_t)(start + i);
		uint32_t r = word_at(0x1234abcd, idx * 2);
		uint32_t w;
		u32 ca, cb;

		/* one third branch-domain words, one third 0x0000xxxx,
		 * one third fully random */
		if ((r & 3) == 0)
			w = r & 0xffffu;                 /* 0x0000xxxx */
		else if ((r & 3) == 1)
			w = ((r & 2) ? 0xa0000000u : 0xb0000000u) |
			    (r & 0x01ffffffu);           /* branch domain */
		else
			w = word_at(0x1234abcd, idx * 2 + 1);
		g_case_idx = (u32)idx;
		memset(a, 0xcc, sizeof(a));
		memset(b, 0xcc, sizeof(b));
		ca = call_dec((void *)ref_branch, w, a);
		cb = my_decode_branch(w, b);
		if (ca != cb || memcmp(a, b, sizeof(a))) {
			if (bad < 12) {
				int k, off = 0;

				for (k = 0; k < 72; k++)
					if (a[k] != b[k]) {
						off = k;
						break;
					}
				printf("BDIFF %08x ref=%u my=%u off=%d ref=%02x my=%02x\n",
				       w, ca, cb, off, a[off], b[off]);
				if (bad == 0) {
					printf("  ref:");
					for (k = 0; k < 72; k++)
						printf(" %02x", a[k]);
					printf("\n  my :");
					for (k = 0; k < 72; k++)
						printf(" %02x", b[k]);
					printf("\n");
				}
			}
			bad++;
		}
	}
	printf("bdiff: %d words, %d mismatches\n", n, bad);
}

/* 7-argument call into the reference image (x0..x6) */
static uint64_t call7(uint64_t (*fn)(uint32_t, uint32_t, uint32_t, uint32_t,
				     uint32_t, void *, void *),
		      uint32_t a, uint32_t b, uint32_t c, uint32_t d,
		      uint32_t e, void *f, void *g)
{
	register uint64_t x0 asm("x0") = a;
	register uint64_t x1 asm("x1") = b;
	register uint64_t x2 asm("x2") = c;
	register uint64_t x3 asm("x3") = d;
	register uint64_t x4 asm("x4") = e;
	register uint64_t x5 asm("x5") = (uint64_t)f;
	register uint64_t x6 asm("x6") = (uint64_t)g;

	asm volatile(
		"mov x19, x18\n\t"
		"ldr x18, %[scs]\n\t"
		"blr %[fn]\n\t"
		"mov x18, x19\n\t"
		: "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4),
		  "+r"(x5), "+r"(x6)
		: [fn] "r"(fn), [scs] "m"(g_scs_top)
		: "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
		  "x15", "x16", "x17", "x19", "x30", "cc", "memory");
	return x0;
}

typedef uint64_t (*bm_fn)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
			  void *, void *);
static bm_fn ref_bit_masks;
/* recovered from 0x2038c: DecodeBitMasks(datasize, immediate, N, imms, immr)
 * -> wmask, tmask.  Every shift is masked to the hardware's LSLV semantics. */
/* recovered from 0x23f34 (0x2c bytes) */
static u32 my_decode_sme(u32 insn, void *out)
{
	struct dec *d = out;

	if (!(insn & 0x80000000u))
		return 3;
	dec64_set(d, 8, 0x3100000007ULL);
	return 1;
}

/* recovered from 0x23f60 (0x34 bytes) */
static u32 my_decode_sve(u32 insn, void *out)
{
	struct dec *d = out;

	dec64_set(d, 8, 0x3000000006ULL);
	dec8_set(d, 24, insn & 0x1f);
	dec8_set(d, 25, (insn >> 5) & 0x1f);
	dec8_set(d, 26, (insn >> 16) & 0x1f);
	return 1;
}

static int my_bit_masks(u32 p0, u32 p1, u32 p2, u32 p3, u32 p4,
			u64 *out_w, u64 *out_t)
{
	u32 w8, w9, w10, w11, w12, w13, w14, w16;
	u64 x0, x9, x11, x12, x13, x14, x15, x17;

	w8 = p0 & 0xff;
	w9 = p2 & 0x3f;
	w9 = (w9 & ~(0xffu << 6)) | ((w8 & 0xff) << 6);    /* bfi */
	w8 = w9 ^ 0x3f;
	if (!w8)
		return 0;
	w8 = 31 - (u32)__builtin_clz(w8);
	if (!w8)
		return 0;
	w9 = p3 & 0xff;
	if (w9 == 0x20 && w8 == 6)
		return 0;
	w8 = 1u << w8;                                    /* esize */
	w10 = w8 + 0xff;
	w9 = w10 & p2;                                    /* R */
	if (p4) {
		w11 = w9 & 0xff;
		if (w11 == (w10 & 0xff))   /* b.ne skips the return */
			return 0;
	}
	w11 = w10 & p1;                                   /* S */
	w13 = w9 & 0xff;
	w9 = w9 + 1;
	x15 = ~0ULL;
	w16 = w11 & 0xff;
	w11 = w9 & 0xff;
	w14 = w8 & 0xff;
	w12 = w8 & 0xfe;
	x9 = x15 << (w9 & 63);
	x0 = (w11 > 0x3f) ? x15 : ~x9;
	x17 = x15 << (w12 & 63);
	w11 = w13 - w16;
	x9 = (w14 > 0x3f) ? x15 : ~x17;
	w13 = w16 / w14;
	w13 = w16 - w13 * w14;
	x15 = x0 & x9;
	if (w13) {
		w12 = (w12 - w13) & 0xff;
		x14 = x15 >> (w13 & 63);
		x12 = x15 << (w12 & 63);
		x12 |= x14;
		x15 = x12 & x9;
	}
	w12 = 0;
	x13 = 0;
	w14 = w11 & w10;
	x11 = x15 & x9;
	w10 = p3 & 0xff;
	do {
		x15 = x11 << (w12 & 63);
		w12 = (w12 + w8) & 0xff;
		x13 |= x15;
	} while (w12 < w10);
	*out_w = x13;
	w13 = w14 + 1;
	x14 = ~0ULL;
	w12 = 0;
	x13 = x14 << (w13 & 63);
	x11 = 0;
	if ((w13 & 0xff) > 0x3f)
		x13 = x14;
	else
		x13 = ~x13;
	x9 = x13 & x9;
	do {
		x13 = x9 << (w12 & 63);
		w12 = (w12 + w8) & 0xff;
		x11 |= x13;
	} while (w12 < w10);
	*out_t = x11;
	return 1;
}

static void bitmask_diff(int n, int start)
{
	int i, bad = 0;

	alarm(120);
	signal(SIGALRM, timeout_report);
	for (i = 0; i < n; i++) {
		uint64_t idx = (uint64_t)(start + i);
		/* N is a 1-bit field: only 0/1 can appear in an encoding.
		 * Larger values make the reference's element size exceed the
		 * register and its replication loop never terminate. */
		u32 a = word_at(0xabcdef01, idx * 5 + 0) & 1;
		u32 b = word_at(0xabcdef01, idx * 5 + 1) & 0x3f;
		u32 c = word_at(0xabcdef01, idx * 5 + 2) & 0x3f;
		u32 r = word_at(0xabcdef01, idx * 5 + 3);
		/* only the architectural values: the reference's replication
		 * loop never terminates for datasize values that are not
		 * multiples of the element size (e.g. esize=2, datasize=255) */
		u32 d = (r & 1) ? 32 : 64;
		u32 e = (r >> 8) & 1;
		u64 wa = 0x1111, ta = 0x1111, wb = 0x1111, tb = 0x1111;
		u32 ra, rb;

		g_case_idx = (u32)idx;
		alarm(30);      /* one case at a time: a hang names its case */
		if (getenv("MDIFF_DEBUG"))
			printf("case %llu: N=%u imms=%u immr=%u ds=%u imm=%u\n",
			       (unsigned long long)idx, a, b, c, d, e);
		ra = (u32)call7((void *)ref_bit_masks, a, b, c, d, e, &wa, &ta);
		rb = (u32)my_bit_masks(a, b, c, d, e, &wb, &tb);
		alarm(0);
		if (ra != rb || wa != wb || ta != tb) {
			if (bad < 10)
				printf("MDIFF N=%u imms=%u immr=%u ds=%u imm=%u "
				       "ref=%u/%llx/%llx my=%u/%llx/%llx\n",
				       a, b, c, d, e, ra,
				       (unsigned long long)wa,
				       (unsigned long long)ta, rb,
				       (unsigned long long)wb,
				       (unsigned long long)tb);
			bad++;
		}
	}
	printf("bitmask diff: %d words, %d mismatches\n", n, bad);
}

static void diff_corpus(int n, int start)
{
	u8 a[72], b[72];
	int i, bad = 0;

	alarm(120);
	signal(SIGSEGV, crash_report);
	signal(SIGILL, crash_report);
	signal(SIGALRM, timeout_report);
	for (i = 0; i < n; i++) {
		uint64_t idx = (uint64_t)(start + i);
		uint32_t w = word_at(0xdeadbeef, idx);

		g_case_idx = (u32)idx;
		memset(a, 0xcc, sizeof(a));
		memset(b, 0xcc, sizeof(b));
		call_dec((void *)ref_insn, w, a);
		my_decode_insn(w, b);
		/* the reference's return value is the raw insn on several
		 * paths (only the struct's class field is authoritative), so
		 * the struct is what is compared */
		if (memcmp(a, b, sizeof(a))) {
			if (bad < 10)
				printf("DIFF %08x ref_class=%u my_class=%u\n",
				       w, *(uint32_t *)(a + 4),
				       *(uint32_t *)(b + 4));
			bad++;
		}
	}
	printf("diff: %d words, %d mismatches\n", n, bad);
}

/* =====================================================================
 * arm64_decode_ldst port (reference 0x211d4, 0xb80 bytes)
 *
 * Literal instruction-ordered translation of the reference.  The dispatch
 * table at .rodata+0x2bb3 (0x36 entries keyed on insn[29:24]) resolves to
 * six handler bodies; each handler is transcribed in place, sharing one
 * register file of locals exactly as the reference shares its registers.
 * ===================================================================== */
static int gN, gZ, gC, gV;

static void f_cmp(u32 a, u32 b)
{
	u32 r = a - b;

	gN = (int)(r >> 31);
	gZ = r == 0;
	gC = a >= b;
	gV = (int)(((a ^ b) & (a ^ r)) >> 31);
}

static void f_tst(u32 a, u32 b)
{
	u32 r = a & b;

	gN = (int)(r >> 31);
	gZ = r == 0;
	gC = 0;
	gV = 0;
}

static void f_nzcv(u32 v)
{
	gN = (int)((v >> 3) & 1);
	gZ = (int)((v >> 2) & 1);
	gC = (int)((v >> 1) & 1);
	gV = (int)(v & 1);
}

#define F_EQ (gZ)
#define F_NE (!gZ)
#define F_HI (gC && !gZ)
#define F_CC (!gC)
#define F_LE (gZ || (gN != gV))

static u32 ld_rbit(u32 v)
{
	u32 r = 0;
	int i;

	for (i = 0; i < 32; i++) {
		r = (r << 1) | (v & 1);
		v >>= 1;
	}
	return r;
}

static u32 ld_clz(u32 v)
{
	return v ? (u32)__builtin_clz(v) : 32;
}

static u32 ld_load32(struct dec *d, int off)
{
	u32 v;

	memcpy(&v, d->b + off, 4);
	return v;
}

/* byte-granular memory helpers for the lifted decoders: they model the
 * reference's str/strb/ldr/... against the caller's struct exactly */
static u64 ld64m(u64 a) { u64 v; memcpy(&v, (void *)(uintptr_t)a, 8); return v; }
static u32 ld32m(u64 a) { u32 v; memcpy(&v, (void *)(uintptr_t)a, 4); return v; }
static u16 ld16m(u64 a) { u16 v; memcpy(&v, (void *)(uintptr_t)a, 2); return v; }
static u8 ld8m(u64 a) { return *(u8 *)(uintptr_t)a; }
static void st64m(u64 a, u64 v) { memcpy((void *)(uintptr_t)a, &v, 8); }
static void st32m(u64 a, u32 v) { memcpy((void *)(uintptr_t)a, &v, 4); }
static void st16m(u64 a, u16 v) { memcpy((void *)(uintptr_t)a, &v, 2); }
static void st8m(u64 a, u8 v) { *(u8 *)(uintptr_t)a = v; }

static u32 my_decode_ldst(u32 insn, void *out)
{
	struct dec *d = out;
	u64 w0 = insn, w2 = 0, w3 = 0, w8 = 0, w9 = 0, w10 = 0, w11 = 0,
	    w12 = 0, w13 = 0, w14 = 0, w15 = 0, w16 = 0, w17 = 0, x10 = 0;

	/* top-level dispatch: bits 29:24 index a 0x36-entry byte table of
	 * 4-byte-scaled offsets from 0x21204 */
	w8 = (w0 >> 24) & 0x3f;
	w9 = (u32)(w8 - 8);
	if (w9 > 0x35) {
		w8 = 3;
		goto L2152c;
	}
	switch ((u32)w9) {
	case 0x00: goto L21568;
	case 0x01: case 0x04: case 0x05: goto L212ec;
	case 0x10: case 0x14: goto L21300;
	case 0x11: case 0x15: goto L2138c;
	case 0x20: case 0x21: case 0x24: case 0x25: goto L21204;
	case 0x30: case 0x31: case 0x34: case 0x35: goto L212c8;
	default: w8 = 3; goto L2152c;
	}

L21204:
	x10 = 3 | ((u64)0x2d << 32);
	w14 = (w0 >> 16) & 0x1f;
	f_tst((u32)w0, 0x4000000);
	w15 = 0x420;
	dec64_set(d, 8, x10);
	w10 = 0x400;
	dec8_set(d, 30, (u8)w14);
	dec8_set(d, 26, (u8)w14);
	w14 = 0x10;
	w15 = F_EQ ? w10 : w15;
	f_tst((u32)w0, 0x400000);
	w10 = 8;
	w8 = w0 >> 30;
	w10 = F_NE ? w10 : w14;
	w9 = (w0 >> 23) & 3;
	w11 = w0 & 0x1f;
	w13 = (w0 >> 5) & 0x1f;
	w12 = (w0 >> 10) & 0x1f;
	w10 = w15 | w10;
	f_cmp((u32)w8, 3);
	dec8_set(d, 28, (u8)w11);
	dec8_set(d, 25, (u8)w13);
	dec8_set(d, 29, (u8)w12);
	dec32_set(d, 20, (u32)w10);
	if (w15 & 0x20)
		goto L21410;
	if (F_EQ)
		goto L2152c;
	f_cmp((u32)w8, 1);
	if (F_NE)
		goto L21280;
	if (w9 == 0)
		goto L21528;
L21280:
	f_cmp((u32)w8, 1);
	if (F_NE)
		goto L2128c;
	if (!(w0 & 0x400000))
		goto L2199c;
L2128c:
	f_cmp((u32)w8, 2);
	w14 = 4;
	w15 = 8;
	w16 = 0x40;
	w17 = 0x20;
	w14 = F_EQ ? w15 : w14;
	f_cmp((u32)w8, 0);
	w15 = F_EQ ? w17 : w16;
	f_cmp((u32)w8, 1);
	dec8_set(d, 44, (u8)w14);
	dec8_set(d, 31, (u8)w15);
	if (F_NE)
		goto L21428;
	w10 |= 0x80;
	dec32_set(d, 20, (u32)w10);
	goto L21428;

L21410:
	if (F_EQ)			/* flags still from cmp w8, 3 */
		goto L2152c;
	w14 = 4;
	w14 = w14 << (w8 & 31);
	w8 = w14 << 3;
	dec8_set(d, 44, (u8)w14);
	dec8_set(d, 31, (u8)w8);

L21428:
	f_cmp((u32)w13, 0x1f);
	w15 = w0 & 0x800000;
	if (F_EQ)
		goto L21450;
	if (w15 == 0)
		goto L21450;
	if (w10 & 0x20)
		goto L21450;
	f_cmp((u32)w13, (u32)w11);
	w8 = 2;
	if (F_EQ)
		goto L2152c;
	f_cmp((u32)w13, (u32)w12);
	if (F_EQ)
		goto L2152c;
L21450:
	w8 = 2;
	if (!(w0 & 0x400000))
		goto L21460;
	f_cmp((u32)w11, (u32)w12);
	if (F_EQ)
		goto L2152c;
L21460:
	w11 = (w0 >> 15) & 0x7f;
	f_cmp((u32)w9, 3);
	w13 = 5;
	w11 = w11 ^ 0x40;
	w12 = w14 & 0xff;
	w14 = 6;
	w8 = F_EQ ? w13 : w8;
	f_cmp((u32)w9, 1);
	w11 -= 0x40;
	w8 = F_EQ ? w14 : w8;
	w11 *= w12;
	dec64_set(d, 32, w11);
	dec32_set(d, 40, (u32)w8);
	if (w9 == 0)
		goto L219a4;
	if (w15 != 0)
		goto L219a4;
L2149c:
	w8 = 0;
	goto L2152c;

L219a4:
	w11 = w10 | 0x8000;
	f_cmp((u32)w9, 0);
	w9 = F_EQ ? w11 : w10;
	w8 = 0;
	w9 |= w15 >> 17;
	dec32_set(d, 20, (u32)w9);
	goto L2152c;

L212c8:
	w8 = 3;
	dec32_set(d, 8, 3);
	w8 = (w0 >> 10) & 3;
	if (w0 & 0x1000000)
		goto L214a4;
	if (w0 & 0x200000)
		goto L2161c;
	w12 = 1;
	w11 = 1;
	goto L214ac;

L214a4:
	w12 = 0;
	w11 = 0;

L214ac:
	w17 = w0 >> 30;
	f_tst((u32)w0, 0x4000000);
	w9 = (w0 >> 10) & 0x1f;
	w14 = (w0 >> 22) & 3;
	w15 = (w0 >> 16) & 0x1f;
	dec8_set(d, 29, (u8)w9);
	w9 = F_EQ ? 1 : 0;
	f_cmp((u32)w17, 3);
	dec8_set(d, 30, (u8)w15);
	dec8_set(d, 26, (u8)w15);
	w15 = F_EQ ? 1 : 0;
	f_cmp((u32)w14, 2);
	w9 &= w15;
	w15 = F_EQ ? 1 : 0;
	w16 = ld_load32(d, 20);
	w10 = 0x2e;
	w13 = 0x2a;
	w15 = w9 & w15;		/* ands */
	gN = (int)(((u32)w15) >> 31);
	gZ = ((u32)w15) == 0;
	gC = 0;
	gV = 0;
	w10 = F_NE ? w13 : w10;
	w9 = w0 & 0x1f;
	dec32_set(d, 12, (u32)w10);
	w10 = (w0 >> 5) & 0x1f;
	dec8_set(d, 28, (u8)w9);
	dec8_set(d, 25, (u8)w10);
	if (w0 & 0x4000000) {
		w16 |= 0x20;
		dec32_set(d, 20, (u32)w16);
	}
	/* 21518: fallthrough */
	if (w17 == 0)
		goto L2153c;
	f_cmp((u32)w14, 2);
	if (F_CC)
		goto L2153c;
	if (!(w16 & 0x20))
		goto L2153c;
L21528:
	w8 = 3;
L2152c:
	return (u32)w8;

L2153c:
	if (!(w16 & 0x20))
		goto L21644;
	f_tst((u32)w0, 0x800000);
	w13 = 1;
	if (F_NE)
		f_cmp((u32)w17, 0);
	else
		f_nzcv(0);
	w13 = w13 << (w17 & 31);
	w2 = 0x10;
	w13 = F_NE ? w13 : w2;
	dec8_set(d, 44, (u8)w13);
	if (w0 & 0x400000)
		goto L21654;
	w2 = 0x10;
	goto L21658;

L21644:
	w13 = 1;
	w13 = w13 << (w17 & 31);
	dec8_set(d, 44, (u8)w13);
	if (w14 == 0)
		goto L21560;
L21654:
	w2 = 8;
	goto L21658;
L21560:
	w2 = 0x10;
L21658:
	f_tst((u32)w16, 0x20);
	w16 |= w2;
	if (F_EQ)
		f_cmp((u32)w14, 1);
	else
		f_nzcv(0);
	w3 = w16 | 0x80;
	w2 = 0xffffff67;
	w16 = F_HI ? w3 : w16;
	w2 = w16 & w2;
	f_tst((u32)w15, 1);
	w16 = F_NE ? w2 : w16;
	dec32_set(d, 20, (u32)w16);
	if (w16 & 0x20)
		goto L216b4;
	f_cmp((u32)w14, 2);
	w2 = 0x20;
	if (F_NE)
		f_cmp((u32)w17, 3);
	else
		f_nzcv(4);
	w17 = 0x40;
	w17 = F_EQ ? w17 : w2;
	dec8_set(d, 31, (u8)w17);
	if (!(w0 & 0x80000000u))
		goto L216a8;
	f_cmp((u32)w14, 3);
	if (F_EQ)
		goto L21528;
L216a8:
	f_cmp((u32)w8, 2);
	w14 = F_EQ ? 1 : 0;
	goto L216cc;

L216b4:
	f_cmp((u32)w8, 2);
	w14 = F_EQ ? 1 : 0;
	w17 = w13 << 3;
	w2 = w14 & w12;
	dec8_set(d, 31, (u8)w17);
	if (w2 & 1)
		goto L21528;
L216cc:
	if (w8 == 0)
		goto L216d8;
	w12 = w15 & w12;
	if (w12 & 1)
		goto L21528;
L216d8:
	f_cmp((u32)w11, 2);
	if (F_EQ)
		goto L21abc;
	if (w11 != 0)
		goto L21b08;
	w8 = 3;
	w11 = (w0 >> 10) & 0xfff;
	w12 = w13 & 0xff;
	dec32_set(d, 40, (u32)w8);
	w8 = (u32)(w11 * w12);
	dec64_set(d, 32, w8);
	goto L21b58;

L2161c:
	f_cmp((u32)w8, 2);
	if (F_NE)
		goto L2173c;
	w12 = 0;
	w11 = 2;
	goto L214ac;

L2173c:
	if (w0 & 0x4000000)
		goto L21528;
	if (w8 == 0)
		goto L21b78;
	w8 = w0 >> 30;
	f_cmp((u32)w8, 3);
	if (F_CC)
		goto L21528;
L21750:
	w8 = w0 & 0x1f;
	w9 = (w0 >> 5) & 0x1f;
	w10 = (w0 >> 10) & 0x1f;
	w11 = (w0 >> 16) & 0x1f;
	dec32_set(d, 12, 0);
	dec8_set(d, 28, (u8)w8);
	dec8_set(d, 25, (u8)w9);
	dec8_set(d, 29, (u8)w10);
	dec8_set(d, 30, (u8)w11);
	dec8_set(d, 26, (u8)w11);
	w8 = 1;
	goto L2152c;

L212ec:
	w8 = 3;
	dec64_set(d, 8, 3);
	w8 = 1;
	goto L2152c;

L21300:
	w8 = w0 >> 30;
	f_tst((u32)w0, 0x4000000);
	w10 = F_EQ ? 1 : 0;
	f_cmp((u32)w8, 3);
	w11 = F_EQ ? 1 : 0;
	f_tst((u32)w10, (u32)w11);
	w11 = w0 & 0x1f;
	dec8_set(d, 28, (u8)w11);
	w11 = (w0 >> 5) & 0x1f;
	w10 = 0x2b;
	dec8_set(d, 25, (u8)w11);
	w11 = (w0 >> 10) & 0x1f;
	w9 = 3;
	dec8_set(d, 29, (u8)w11);
	w11 = 8;
	w10 = F_NE ? w10 + 1 : w10;
	dec32_set(d, 8, (u32)w9);
	dec32_set(d, 12, (u32)w10);
	w9 = (w0 >> 16) & 0x1f;
	w10 = F_NE ? 0 : w11;
	dec8_set(d, 30, (u8)w9);
	dec32_set(d, 20, (u32)w10);
	dec8_set(d, 26, (u8)w9);
	if (w0 & 0x4000000) {
		w10 |= 0x20;
		dec32_set(d, 20, (u32)w10);
	}
	w9 = w10 & 0x20;
	if (w10 & 0x20)
		goto L21630;
	if (w8 == 0)
		goto L21734;
	f_cmp((u32)w8, 1);
	if (F_EQ)
		goto L2163c;
	f_cmp((u32)w8, 2);
	w11 = F_EQ ? 1 : 0;
	w11 = w11 << 2;
	goto L21858;

L21630:
	if (w8 == 0)
		goto L21734;
	f_cmp((u32)w8, 1);
	if (F_NE)
		goto L2184c;
L2163c:
	w11 = 8;
	goto L21858;

L21734:
	w11 = 4;
	goto L21858;

L2184c:
	f_cmp((u32)w8, 2);
	w11 = F_EQ ? 1 : 0;
	w11 = w11 << 4;

L21858:
	w12 = 1;
	w13 = w0 >> 3;
	dec32_set(d, 40, 1);
	w12 = w13 & 0x1ffffc;
	w12 = w12 ^ 0x100000;
	w12 -= 0x100000;
	f_cmp((u32)w8, 2);
	dec8_set(d, 44, (u8)w11);
	dec64_set(d, 32, w12);
	if (F_NE)
		goto L2188c;
	if (w9 != 0)
		goto L2188c;
	w10 |= 0x80;
	dec32_set(d, 20, (u32)w10);
L2188c:
	f_cmp((u32)w8, 0);
	w8 = 0x40;
	w10 = 0x20;
	w8 = F_EQ ? w10 : w8;
	f_cmp((u32)w11, 0);
	if (F_EQ)
		f_cmp((u32)w9, 0);
	else
		f_nzcv(4);
	w9 = 3;
	w0 = F_NE ? w9 : 0;
	dec8_set(d, 31, (u8)w8);
	return (u32)w0;

L2138c:
	w8 = 0xbf20fc00;
	w10 = 0x19208fff;
	w8 = w0 & w8;
	w9 = 3;
	f_cmp((u32)w8, (u32)w10);
	dec64_set(d, 8, 3);
	if (F_LE)
		goto L21700;
	w9 = 0x19209000;
	f_cmp((u32)w8, (u32)w9);
	if (F_EQ)
		goto L213e4;
	w9 = 0x1920a000;
	f_cmp((u32)w8, (u32)w9);
	if (F_EQ)
		goto L213e4;
	w9 = 0x1920b000;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L218b8;
L213e4:
	w9 = w0 & 0x1f;
	f_cmp((u32)w9, 0x1f);
	w8 = 3;
	if (F_EQ)
		goto L2152c;
	w10 = (w0 >> 16) & 0x1f;
	f_cmp((u32)w10, 0x1f);
	if (F_EQ)
		goto L2152c;
	f_cmp((u32)w9, (u32)w10);
	w8 = 1;
	w8 = F_EQ ? w8 + 1 : w8;
	goto L2152c;

L21700:
	w9 = 0x19200800;
	f_cmp((u32)w8, (u32)w9);
	if (F_EQ)
		goto L2199c;
	w9 = 0x19200c00;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L218b8;
	f_tst((u32)w0, 0x10001);
	w8 = 3;
	w0 = F_NE ? w8 : 1;
	return (u32)w0;

L218b8:
	w8 = 0x3f200c00;
	w8 = w0 & w8;
	w9 = 0x19000000;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L2199c;
	w9 = w0 >> 30;
	f_cmp((u32)w9, 3);
	w10 = (w0 >> 22) & 3;
	if (F_NE)
		goto L218e8;
	f_cmp((u32)w10, 1);
	if (F_HI)
		goto L21528;
L218e8:
	f_cmp((u32)w9, 2);
	if (F_NE)
		goto L218f8;
	f_cmp((u32)w10, 3);
	if (F_EQ)
		goto L21528;
L218f8:
	f_cmp((u32)w10, 0);
	w12 = 8;
	w13 = 0x10;
	w12 = F_EQ ? w13 : w12;
	w13 = 0x28;
	dec32_set(d, 12, 0x28);
	w13 = w0 & 0x1f;
	dec8_set(d, 28, (u8)w13);
	w13 = (w0 >> 5) & 0x1f;
	dec8_set(d, 25, (u8)w13);
	w13 = (w0 >> 10) & 0x1f;
	dec8_set(d, 29, (u8)w13);
	w13 = ld_load32(d, 20);
	w14 = (w0 >> 16) & 0x1f;
	w11 = (w0 >> 12) & 0x1ff;
	dec8_set(d, 30, (u8)w14);
	dec8_set(d, 26, (u8)w14);
	w14 = 4;
	w12 = w13 | w12;
	dec32_set(d, 40, 4);
	w14 = 1;
	w11 = w11 ^ 0x100;
	f_cmp((u32)w10, 1);
	w13 = w12 | 0x80;
	w14 = w14 << (w9 & 31);
	w11 -= 0x100;
	w12 = F_HI ? w13 : w12;
	dec8_set(d, 44, (u8)w14);
	w14 = 0x100;
	dec64_set(d, 32, w11);
	w11 = 0x200;
	f_tst((u32)w12, 8);
	w11 = F_EQ ? w11 : w14;
	f_cmp((u32)w10, 2);
	w13 = 0x20;
	w14 = 0x40;
	if (F_NE)
		f_cmp((u32)w9, 3);
	else
		f_nzcv(4);
	w9 = w11 | w12;
	dec32_set(d, 20, (u32)w9);
	w9 = F_EQ ? w14 : w13;
	goto L21c64;

L2199c:
	w8 = 1;
	goto L2152c;

L21568:
	w8 = 0x00207c00;
	w9 = w8 | 0x800000;
	w9 = w0 & w9;
	w10 = 3;
	f_cmp((u32)w9, (u32)w8);
	dec32_set(d, 8, 3);
	if (F_EQ)
		goto L21780;
	w8 = 0x00a07c00;
	f_cmp((u32)w9, (u32)w8);
	if (F_NE)
		goto L21810;
	f_tst((u32)w0, 0x400000);
	w10 = 0x118;
	w11 = 0x18;
	w9 = 0x25;
	w10 = F_EQ ? w11 : w10;
	w11 = (w0 >> 5) & 0x1f;
	dec32_set(d, 12, 0x25);
	w9 = w0 & 0x1f;
	dec8_set(d, 25, (u8)w11);
	w11 = (w0 >> 16) & 0x1f;
	dec8_set(d, 28, (u8)w9);
	w9 = (w0 >> 10) & 0x1f;
	dec8_set(d, 30, (u8)w11);
	dec8_set(d, 26, (u8)w11);
	w11 = 2;
	dec8_set(d, 29, (u8)w9);
	w9 = w0 >> 30;
	dec32_set(d, 40, 2);
	w11 = 1;
	w8 = 0;
	w11 = w11 << (w9 & 31);
	f_cmp((u32)w9, 3);
	w9 = w0 >> 6;

L215f8:
	w9 &= 0x200;
	w9 |= w10;
	w10 = 0x20;
	dec8_set(d, 44, (u8)w11);
	w11 = 0x40;
	w10 = F_EQ ? w11 : w10;
	dec32_set(d, 20, (u32)w9);
	dec8_set(d, 31, (u8)w10);
	goto L2152c;

L21780:
	w9 = 0x81a17c01;
	w9 = w0 & w9;
	f_cmp((u32)w9, (u32)w8);
	if (F_NE)
		goto L21528;
	f_tst((u32)w0, 0x400000);
	w10 = 0x518;
	w9 = 0x418;
	dec32_set(d, 12, 0x26);
	w9 = F_EQ ? w9 : w10;
	w10 = w0 & 0x1f;
	dec8_set(d, 28, (u8)w10);
	w10 = (w0 >> 5) & 0x1f;
	dec8_set(d, 25, (u8)w10);
	w10 = (w0 >> 10) & 0x1f;
	dec8_set(d, 29, (u8)w10);
	w10 = (w0 >> 16) & 0x1f;
	dec8_set(d, 30, (u8)w10);
	dec8_set(d, 26, (u8)w10);
	w10 = w0 >> 6;
	w11 = w0 >> 30;
	f_cmp((u32)w11, 0);
	w11 = 2;
	w10 &= 0x200;
	dec32_set(d, 40, 2);
	w11 = 8;
	w9 = w10 | w9;
	w10 = 4;
	w10 = F_EQ ? w10 : w11;
	dec32_set(d, 20, (u32)w9);
	w9 = w10 << 3;
	w8 = 0;
	dec8_set(d, 44, (u8)w10);
	dec8_set(d, 31, (u8)w9);
	goto L2152c;

L21810:
	w11 = (w0 >> 22) & 1;
	w10 = (w0 >> 21) & 1;
	w9 = (w0 >> 16) & 0x1f;
	if (w0 & 0x800000)
		goto L219c0;
	if (!(w0 & 0x80000000u)) {
		if (w10 != 0)
			goto L21528;
	}
	w8 = (u32)~w0;
	f_tst((u32)w8, 0x7c00);
	if (!F_EQ) {
		if (w10 == 0)
			goto L21528;
	}
	if (w11 != 0) {
		f_cmp((u32)w9, 0x1f);
		if (F_NE)
			goto L21528;
	}
	w12 = w0 >> 10;
	goto L219d8;

L219c0:
	w8 = 3;
	if (w10 != 0)
		goto L2152c;
	w12 = w0 >> 10;
	w13 = w9 & w12;
	f_cmp((u32)w13, 0x1f);
	if (F_NE)
		goto L2152c;

L219d8:
	w8 = w0 >> 15;
	f_cmp((u32)w11, 0);
	w13 = 0x10;
	w14 = 8;
	w15 = w0 >> 30;
	w2 = F_NE ? w14 : w13;
	f_tst((u32)w11, (u32)w8);
	w8 = 1;
	w17 = w0 & 0x800000;
	w8 = w8 << (w15 & 31);
	w2 = (w2 & ~(1u << 10)) | ((w10 & 1) << 10);
	dec8_set(d, 44, (u8)w8);
	w8 = w2 | (w17 >> 11);
	w17 = w8 | 0x100;
	w13 = 0x27;
	w3 = w0 & 0x8000;
	w17 = F_EQ ? w8 : w17;
	f_cmp((u32)w11, 0);
	w16 = w0 >> 21;
	dec32_set(d, 12, 0x27);
	w14 = w0 & 0x1f;
	w13 = (w0 >> 5) & 0x1f;
	if (F_EQ)
		f_cmp((u32)w3, 0);
	else
		f_nzcv(4);
	w0 = w17 | 0x200;
	w17 = F_EQ ? w17 : w0;
	w0 = 0x20;
	f_cmp((u32)w15, 3);
	w15 = 0x40;
	w12 &= 0x1f;
	w8 = 2;
	w15 = F_EQ ? w15 : w0;
	f_tst((u32)w11, (u32)w16);
	dec8_set(d, 30, (u8)w9);
	dec8_set(d, 26, (u8)w9);
	dec8_set(d, 28, (u8)w14);
	dec8_set(d, 25, (u8)w13);
	dec8_set(d, 29, (u8)w12);
	dec32_set(d, 40, 2);
	dec32_set(d, 20, (u32)w17);
	dec8_set(d, 31, (u8)w15);
	if (F_EQ)
		goto L21a84;
	f_cmp((u32)w14, (u32)w12);
	if (F_EQ)
		goto L2152c;
L21a84:
	if (w11 != 0)
		goto L2149c;
	f_cmp((u32)w9, 0x1f);
	if (F_EQ)
		goto L2149c;
	f_cmp((u32)w9, (u32)w14);
	if (F_EQ)
		goto L21ab4;
	if (w10 == 0)
		goto L21aa4;
	f_cmp((u32)w9, (u32)w12);
	if (F_EQ)
		goto L21ab4;
L21aa4:
	f_cmp((u32)w13, 0x1f);
	if (F_EQ)
		goto L2149c;
	f_cmp((u32)w9, (u32)w13);
	if (F_NE)
		goto L2149c;
L21ab4:
	w8 = 2;
	goto L2152c;

L21abc:
	w8 = 7;
	w11 = (w0 >> 13) & 7;
	dec32_set(d, 40, 7);
	f_cmp((u32)w11, 7);
	w8 = 3;
	dec8_set(d, 45, (u8)w11);
	if (F_HI)
		goto L2152c;
	w12 = 1;
	w11 = w12 << (w11 & 31);
	w12 = 0xcc;
	f_tst((u32)w11, (u32)w12);
	if (F_EQ)
		goto L2152c;
	w11 = w13 & 0xff;
	w11 = ld_rbit((u32)w11);
	w8 = (u32)(w0 << 19);
	w11 = ld_clz((u32)w11);
	w8 = w11 & (u32)((int32_t)w8 >> 31);
	dec8_set(d, 46, (u8)w8);
	goto L21b58;

L21b08:
	f_cmp((u32)w8, 3);
	w11 = 4;
	w11 = F_EQ ? w11 + 1 : w11;
	f_cmp((u32)w8, 1);
	w8 = 6;
	w8 = F_EQ ? w8 : w11;
	w11 = (w0 >> 12) & 0x1ff;
	w11 = w11 ^ 0x100;
	w11 -= 0x100;
	dec64_set(d, 32, w11);
	w11 = w16 | 0x10000;
	f_cmp((u32)w14, 0);
	dec32_set(d, 40, (u32)w8);
	w8 = F_NE ? w11 : w16;
	w11 = w0 & 0x400;	/* ands */
	gN = (int)(((u32)w11) >> 31);
	gZ = ((u32)w11) == 0;
	gC = 0;
	gV = 0;
	w12 = F_EQ ? 1 : 0;
	w12 = w12 & ~w14;
	w16 = w8 | ((u32)w11 >> 4);
	if (w12 & 1)
		goto L21b58;
	dec32_set(d, 20, (u32)w16);

L21b58:
	w8 = w16 & 0x60;
	f_cmp((u32)w8, 0x40);
	if (F_EQ)
		f_cmp((u32)w10, 0x1f);
	else
		f_nzcv(4);
	if (F_NE)
		f_cmp((u32)w10, (u32)w9);
	else
		f_nzcv(0);
	w8 = 2;
	w0 = F_EQ ? w8 : 0;
	return (u32)w0;

L21b78:
	w9 = (w0 >> 12) & 0xf;
	f_cmp((u32)w9, 8);
	if (F_HI)
		goto L21be8;
	w10 = 0x24;
	w9 = w9 + 0x3b;
	f_tst((u32)w0, 0x800000);
	w11 = 0x118;
	w12 = 0x18;
	dec32_set(d, 12, (u32)w10);
	dec32_set(d, 16, (u32)w9);
	w10 = F_EQ ? w12 : w11;
	w11 = (w0 >> 5) & 0x1f;
	w9 = w0 & 0x1f;
	dec8_set(d, 25, (u8)w11);
	w11 = (w0 >> 16) & 0x1f;
	dec8_set(d, 28, (u8)w9);
	w9 = (w0 >> 10) & 0x1f;
	dec8_set(d, 30, (u8)w11);
	dec8_set(d, 26, (u8)w11);
	w11 = 2;
	dec8_set(d, 29, (u8)w9);
	w9 = w0 >> 30;
	dec32_set(d, 40, 2);
	w11 = 1;
	w8 = 0;
	w11 = w11 << (w9 & 31);
	f_cmp((u32)w9, 3);
	w9 = w0 >> 13;
	goto L215f8;

L21be8:
	w8 = 0x38209000;
	w10 = w0 & 0x3ffffc00;
	w11 = w8 + (0x9f3 << 12);
	f_cmp((u32)w10, (u32)w11);
	if (F_NE)
		goto L21c70;
	f_cmp((u32)w9, 0xc);
	if (F_NE)
		goto L21c70;
	dec32_set(d, 12, 0x29);
	dec32_set(d, 20, 0x108);
	w9 = w0 & 0x1f;
	dec8_set(d, 28, (u8)w9);
	w9 = (w0 >> 5) & 0x1f;
	dec8_set(d, 25, (u8)w9);
	w9 = (w0 >> 10) & 0x1f;
	dec8_set(d, 29, (u8)w9);
	w9 = (w0 >> 16) & 0x1f;
	dec8_set(d, 30, (u8)w9);
	dec8_set(d, 26, (u8)w9);
	w9 = 2;
	w10 = w0 >> 30;
	dec32_set(d, 40, 2);
	w9 = 1;
	w9 = w9 << (w10 & 31);
	f_cmp((u32)w10, 3);
	w10 = 0x20;
	dec8_set(d, 44, (u8)w9);
	w9 = 0x40;
	w9 = F_EQ ? w9 : w10;

L21c64:
	w8 = 0;
	dec8_set(d, 31, (u8)w9);
	goto L2152c;

L21c70:
	w10 = 0xbf20fc00;
	w10 = w0 & w10;
	f_cmp((u32)w10, (u32)w8);
	if (F_NE)
		goto L21c8c;
	f_cmp((u32)w9, 9);
	if (F_EQ)
		goto L21cb4;
L21c8c:
	w11 = w8 + (1 << 12);
	f_cmp((u32)w10, (u32)w11);
	if (F_NE)
		goto L21ca0;
	f_cmp((u32)w9, 0xa);
	if (F_EQ)
		goto L21cb4;
L21ca0:
	w8 = w8 + (2 << 12);
	f_cmp((u32)w10, (u32)w8);
	if (F_NE)
		goto L21cc0;
	f_cmp((u32)w9, 0xb);
	if (F_NE)
		goto L21cc0;
L21cb4:
	dec32_set(d, 12, 0);
	w8 = 1;
	goto L2152c;

L21cc0:
	w10 = 0xf820a000;
	w8 = w0 & 0xfffffc00;
	w11 = w10 + (0x1ef << 12);
	f_cmp((u32)w8, (u32)w11);
	if (F_NE)
		goto L21cf8;
	f_cmp((u32)w9, 9);
	if (F_NE)
		goto L21cf8;
L21ce0:
	w8 = (u32)~w0;
	f_tst((u32)w8, 0x18);
	w8 = 3;
	if (F_EQ)
		goto L2152c;
	if (!(w0 & 1))
		goto L21750;
	goto L2152c;

L21cf8:
	w12 = 0xffe0fc00;
	f_cmp((u32)w9, 0xb);
	w12 = w0 & w12;
	w11 = F_EQ ? 1 : 0;
	f_cmp((u32)w9, 0xa);
	w12 = w0 & w12;
	w13 = w10 + (1 << 12);
	w14 = F_EQ ? 1 : 0;
	f_cmp((u32)w12, (u32)w10);
	w15 = F_EQ ? 1 : 0;
	f_cmp((u32)w12, (u32)w13);
	w14 = w15 & w14;
	w12 = F_EQ ? 1 : 0;
	if (w14 & 1)
		goto L21ce0;
	w11 = w12 & w11;
	if (w11 & 1)
		goto L21ce0;
	w10 = w10 + (0x1f3 << 12);
	f_cmp((u32)w8, (u32)w10);
	w8 = 3;
	if (F_NE)
		goto L2152c;
	f_cmp((u32)w9, 0xd);
	if (F_EQ)
		goto L21ce0;
	goto L2152c;
}

static void ldst_diff_fn(int n, int start, u32 (*mine)(u32, void *))
{
	/* every masked compare in the decoder: seed words that satisfy the
	 * compare so its path is reached with random remaining bits */
	static const struct {
		u32 mask, val;
	} seed[] = {
		{ 0xbf20fc00, 0x19208fff }, { 0xbf20fc00, 0x19209000 },
		{ 0xbf20fc00, 0x1920a000 }, { 0xbf20fc00, 0x1920b000 },
		{ 0xbf20fc00, 0x19200800 }, { 0xbf20fc00, 0x19200c00 },
		{ 0x3f200c00, 0x19000000 },
		{ 0x80207c00, 0x00207c00 }, { 0x81a17c01, 0x00207c00 },
		{ 0x3ffffc00, 0x38bfc000 },
		{ 0xbf20fc00, 0x38209000 }, { 0xbf20fc00, 0x3820a000 },
		{ 0xbf20fc00, 0x3820b000 },
		{ 0xfffffc00, 0xf83f9000 },
		{ 0xffe0fc00, 0xf820a000 }, { 0xffe0fc00, 0xf820b000 },
	};
	u8 a[72], b[72];
	u64 base = (u64)(uintptr_t)ref_ldst - 0x1000;
	int i, bad = 0;

	alarm(120);
	signal(SIGSEGV, crash_report);
	signal(SIGILL, crash_report);
	signal(SIGALRM, timeout_report);
	for (i = 0; i < n; i++) {
		u64 idx = (u64)(start + i);
		u32 w, ra, rb;

		if ((idx % 3) == 0) {
			/* real instruction words from the reference's own code */
			memcpy(&w, (void *)(base + ((idx * 4) % 0x4000)), 4);
		} else if ((idx % 3) == 1) {
			u32 k = (u32)((idx / 3) % (sizeof(seed) / sizeof(seed[0])));

			w = seed[k].val |
			    (word_at(0x9e3779b9, idx) & ~seed[k].mask);
		} else {
			w = word_at(0x51d57a3b, idx);
			/* sweep every group index through the dispatch */
			w = (w & ~0x3f000000u) | ((u32)(idx % 0x40) << 24);
		}
		g_case_idx = (u32)idx;
		/* the real caller hands in a zeroed struct; 0xcc also runs to
		 * catch a store that the reference does not make */
		memset(a, (idx & 1) ? 0x00 : 0xcc, sizeof(a));
		memset(b, (idx & 1) ? 0x00 : 0xcc, sizeof(b));
		ra = call_dec((void *)ref_ldst, w, a);
		rb = mine(w, b);
		if (memcmp(a, b, sizeof(a)) || ra != rb) {
			if (bad < 10)
				printf("LDIFF %08x ref=%u my=%u\n", w, ra, rb);
			bad++;
		}
	}
	printf("ldst diff: %d words, %d mismatches\n", n, bad);
}

static void ldst_diff(int n, int start)
{
	ldst_diff_fn(n, start, my_decode_ldst);
}

/* =====================================================================
 * arm64_decode_data_processing_immediate port (reference 0x1fe94, 0x4f8)
 *
 * Literal instruction-ordered translation.  Both internal calls are
 * arm64_decode_bit_masks(0x2038c) - already reconstructed as my_bit_masks -
 * called as (N, imms, immr, datasize, immediate, &wmask, &tmask).
 * ===================================================================== */
static u32 my_decode_dpi(u32 insn, void *out)
{
	struct dec *d = out;
	u64 w0 = 0, w1 = 0, w2 = 0, w3 = 0, w4 = 0, w8 = 0, w9 = 0, w10 = 0,
	    w11 = 0, w12 = 0, w20 = insn, x8 = 0, x9 = 0;

	w9 = w20 & 0x1f000000;
	w10 = 0x10000000;
	w8 = 1;
	f_cmp((u32)w9, (u32)w10);
	dec32_set(d, 8, 1);
	if (!F_NE) {
		dec32_set(d, 20, 1);
		w8 = w20 & 0x1f;
		dec8_set(d, 24, (u8)w8);
		w8 = 0x40;
		w9 = w20 >> 3;
		f_cmp((u32)w20, 0);
		dec8_set(d, 31, 0x40);
		w8 = 0x12;
		w9 = w9 & 0x1ffffc;
		w8 = (gN != gV) ? w8 + 1 : w8;		/* cinc lt */
		w9 = (w9 & ~3u) | ((w20 >> 29) & 3);	/* bfxil */
		w10 = 0x1f;
		dec32_set(d, 12, (u32)w8);
		w8 = 0x2b;
		x9 = w9 << 43;
		x8 = (gN == gV) ? w8 : w10;		/* csel ge */
		x8 = (u64)((s64)x9 >> ((u32)x8 & 63));	/* asr x8, x9, x8 */
		dec64_set(d, 32, x8);
		return 0;
	}

	w8 = w20 & 0x1f800000;
	w9 = 0x11000000;
	f_cmp((u32)w8, (u32)w9);
	if (!F_NE) {
		w10 = w20 & 0x1f;
		dec8_set(d, 24, (u8)w10);
		w10 = (w20 >> 5) & 0x1f;
		f_tst((u32)w20, 0x40000000);
		w9 = 1;
		dec8_set(d, 25, (u8)w10);
		w10 = (w20 >> 10) & 0x1f;
		w8 = 0x14;
		dec8_set(d, 27, (u8)w10);
		w10 = (w20 >> 16) & 0x1f;
		w9 = F_NE ? w9 + 1 : w9;		/* cinc ne */
		dec8_set(d, 26, (u8)w10);
		w10 = 0x40;
		dec32_set(d, 12, 0x14);
		dec32_set(d, 16, (u32)w9);
		w8 = 0x20;
		f_cmp((u32)w20, 0);
		w8 = (gN == gV) ? w8 : w10;	/* csel ge */
		dec8_set(d, 31, (u8)w8);
		if (w20 & 0x80000000u) {
			w8 = ld_load32(d, 20) | 1;
			dec32_set(d, 20, (u32)w8);
		}
		w9 = (w20 & 0x400000) ? 0xffffffffu : 0;	/* sbfx #22,#1 */
		w8 = (w20 >> 10) & 0xfff;
		w9 = w9 & 0xc;
		dec64_set(d, 32, w8);
		dec8_set(d, 57, (u8)w9);
		if (w20 & 0x400000) {
			x8 = w8 << 12;
			dec64_set(d, 32, x8);
			if (!(w20 & 0x20000000u))
				goto L1ff9c;
		} else if (!(w20 & 0x20000000u)) {
			goto L1ff9c;
		}
		w8 = ld_load32(d, 20) | 2;
		dec32_set(d, 20, (u32)w8);
		if (!(w20 & 0x40000000u))
			return 0;
		goto L20044;
L1ff9c:
		if (!(w20 & 0x40000000u))
			return 0;
L20044:
		w8 = ld_load32(d, 20) | 4;
		dec32_set(d, 20, (u32)w8);
		return 0;
	}

	w9 = w20 & 0x7ff00000;
	w10 = 0x11c00000;
	f_cmp((u32)w9, (u32)w10);
	if (!F_NE) {
		w8 = 0x15;
		w9 = w20 & 0x1f;
		dec32_set(d, 12, 0x15);
		w8 = (w20 >> 5) & 0x1f;
		dec8_set(d, 24, (u8)w9);
		w9 = (w20 >> 10) & 0x1f;
		dec8_set(d, 25, (u8)w8);
		w8 = (w20 >> 16) & 0x1f;
		f_cmp((u32)w20, 0);
		dec8_set(d, 27, (u8)w9);
		w9 = 0x40;
		dec8_set(d, 26, (u8)w8);
		w8 = 0x20;
		w8 = (gN == gV) ? w8 : w9;	/* csel ge */
		dec8_set(d, 31, (u8)w8);
		if (w20 & 0x80000000u) {
			w8 = ld_load32(d, 20) | 1;
			dec32_set(d, 20, (u32)w8);
		}
		w9 = (w20 >> 10) & 0xff;
		w8 = (w20 >> 18) & 3;
		dec64_set(d, 32, w9);
		if (w8 == 0)
			goto L20190;
		f_cmp((u32)w8, 1);
		if (F_NE)
			goto L20198;
		w8 = 0x10;
		goto L201a8;
L20190:
		w8 = 0xe;
		goto L201a8;
L20198:
		f_cmp((u32)w8, 2);
		w8 = 0x11;
		w9 = 0xf;
		w8 = F_EQ ? w9 : w8;
L201a8:
		dec32_set(d, 16, (u32)w8);
		return 0;
	}

	w9 = 0x12000000;
	f_cmp((u32)w8, (u32)w9);
	if (!F_NE) {
		w9 = w20 & 0x1f;
		w10 = (w20 >> 5) & 0x1f;
		dec8_set(d, 24, (u8)w9);
		w9 = (w20 >> 10) & 0x1f;
		dec8_set(d, 25, (u8)w10);
		w10 = (w20 >> 16) & 0x1f;
		f_cmp((u32)w20, 0);
		dec8_set(d, 27, (u8)w9);
		w9 = 0x40;
		dec8_set(d, 26, (u8)w10);
		w10 = 0x20;
		w3 = (gN == gV) ? w10 : w9;	/* csel ge: datasize */
		w9 = (w20 >> 29) & 3;
		w2 = (w20 >> 10) & 0x3f;		/* immr */
		w9 = w9 + 3;
		dec32_set(d, 12, 0x16);
		dec32_set(d, 16, (u32)w9);
		dec8_set(d, 31, (u8)w3);
		if (w20 & 0x80000000u) {
			w8 = ld_load32(d, 20) | 1;
			dec32_set(d, 20, (u32)w8);
		}
		w0 = (w20 >> 22) & 1;		/* N */
		w1 = (w20 >> 16) & 0x3f;		/* imms */
		w4 = 1;
		dec8_set(d, 58, (u8)w0);
		dec8_set(d, 59, (u8)w1);
		{
			u64 ow, ot;
			u32 rr;

			memcpy(&ow, d->b + 32, 8);
			memcpy(&ot, d->b + 48, 8);
			rr = my_bit_masks((u32)w0, (u32)w1, (u32)w2,
					  (u32)w3, (u32)w4, &ow, &ot);
			dec64_set(d, 32, ow);
			dec64_set(d, 48, ot);
			if (rr == 0)
				return 3;
		}
		w8 = (u32)~w20;
		f_tst((u32)w8, 0x60000000);
		if (F_NE)
			return 0;
		w8 = ld_load32(d, 20) | 2;
		dec32_set(d, 20, (u32)w8);
		return 0;
	}

	w9 = w20 & 0x7f800000;
	w10 = 0x13000000;
	f_cmp((u32)w9, (u32)w10);
	if (F_EQ)
		goto L20124;
	w10 = 0x53000000;
	f_cmp((u32)w9, (u32)w10);
	if (F_EQ)
		goto L20124;
	w10 = 0x33000000;
	f_cmp((u32)w9, (u32)w10);
	if (F_NE)
		goto L201bc;
L20124:
	w8 = 0x17;
	w9 = w20 & 0x1f;
	dec32_set(d, 12, 0x17);
	w8 = (w20 >> 5) & 0x1f;
	dec8_set(d, 24, (u8)w9);
	w9 = (w20 >> 10) & 0x1f;
	dec8_set(d, 25, (u8)w8);
	w8 = (w20 >> 16) & 0x1f;
	f_cmp((u32)w20, 0);
	dec8_set(d, 27, (u8)w9);
	w9 = 0x40;
	dec8_set(d, 26, (u8)w8);
	w8 = 0x20;
	w3 = (gN == gV) ? w8 : w9;	/* csel ge */
	dec8_set(d, 31, (u8)w3);
	if (w20 & 0x80000000u) {
		w8 = ld_load32(d, 20) | 1;
		dec32_set(d, 20, (u32)w8);
	}
	w0 = (w20 >> 29) & 3;
	if (w0 == 0)
		goto L20258;
	f_cmp((u32)w0, 3);
	if (F_EQ)
		return (u32)w0;
	f_cmp((u32)w0, 1);
	w8 = 8;
	w8 = F_NE ? w8 + 1 : w8;		/* cinc ne */
	goto L2025c;
L20258:
	w8 = 7;
L2025c:
	f_cmp((u32)w20, 0);
	dec32_set(d, 16, (u32)w8);
	w8 = (gN == gV) ? 1 : 0;		/* cset ge */
	w9 = w20 & 0x400000;
	w0 = (w20 >> 22) & 1;
	w1 = (w20 >> 16) & 0x3f;
	f_cmp((u32)w8, (u32)(w9 >> 22));
	dec8_set(d, 58, (u8)w0);
	dec8_set(d, 59, (u8)w1);
	if (F_EQ)
		return 3;
	if (!(w20 & 0x80000000u)) {
		w8 = w20 >> 10;
		w9 = w20 >> 16;
		w8 = w9 | w8;
		if (w8 & 0x20)
			return 3;
	}
	w2 = (w20 >> 10) & 0x3f;
	{
		u64 ow, ot;
		u32 rr;

		memcpy(&ow, d->b + 40, 8);
		memcpy(&ot, d->b + 48, 8);
		rr = my_bit_masks((u32)w0, (u32)w1, (u32)w2,
				  (u32)w3, 0, &ow, &ot);
		dec64_set(d, 40, ow);
		dec64_set(d, 48, ot);
		return rr == 0 ? 3 : 0;
	}

L201bc:
	w9 = 0x7fa00000;
	w9 = w20 & w9;
	w10 = 0x13800000;
	f_cmp((u32)w9, (u32)w10);
	if (F_NE)
		goto L202d4;
	x8 = 0x18 | ((u64)0xa << 32);
	w9 = w20 & 0x1f;
	dec64_set(d, 12, x8);
	w8 = (w20 >> 5) & 0x1f;
	dec8_set(d, 24, (u8)w9);
	w9 = (w20 >> 10) & 0x1f;
	dec8_set(d, 25, (u8)w8);
	w8 = (w20 >> 16) & 0x1f;
	f_cmp((u32)w20, 0);
	dec8_set(d, 27, (u8)w9);
	w9 = 0x40;
	dec8_set(d, 26, (u8)w8);
	w8 = 0x20;
	w8 = (gN == gV) ? w8 : w9;	/* csel ge */
	dec8_set(d, 31, (u8)w8);
	if (w20 & 0x80000000u) {
		w9 = ld_load32(d, 20) | 1;
		dec32_set(d, 20, (u32)w9);
	}
	f_cmp((u32)w20, 0);
	w10 = (w20 >> 10) & 0x3f;
	w9 = (w20 >> 22) & 1;
	w11 = w20 & 0x400000;
	w12 = (gN == gV) ? 1 : 0;	/* cset ge */
	f_cmp((u32)w10, (u32)w8);
	dec8_set(d, 58, (u8)w9);
	w8 = w12 ^ (w11 >> 22);
	w9 = F_CC ? 1 : 0;		/* cset cc */
	f_tst((u32)w8, (u32)w9);
	w8 = 3;
	dec8_set(d, 57, (u8)w10);
	w0 = F_NE ? 0 : w8;		/* csel w0, wzr, w8, ne */
	return (u32)w0;

L202d4:
	w9 = 0x12800000;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L20350;
	w8 = 0x19;
	w9 = w20 & 0x1f;
	dec32_set(d, 12, 0x19);
	w8 = (w20 >> 5) & 0x1f;
	dec8_set(d, 24, (u8)w9);
	w9 = (w20 >> 10) & 0x1f;
	dec8_set(d, 25, (u8)w8);
	w8 = (w20 >> 16) & 0x1f;
	f_cmp((u32)w20, 0);
	dec8_set(d, 27, (u8)w9);
	w9 = 0x40;
	dec8_set(d, 26, (u8)w8);
	w8 = 0x20;
	w8 = (gN == gV) ? w8 : w9;	/* csel ge */
	dec8_set(d, 31, (u8)w8);
	if (w20 & 0x80000000u) {
		w8 = ld_load32(d, 20) | 1;
		dec32_set(d, 20, (u32)w8);
	}
	w8 = (w20 >> 29) & 3;
	w0 = 3;
	if (w8 == 0)
		goto L2035c;
	f_cmp((u32)w8, 1);
	if (F_EQ)
		return (u32)w0;
	f_cmp((u32)w8, 2);
	w8 = 0xc;
	w8 = F_NE ? w8 + 1 : w8;		/* cinc ne */
	goto L20360;
L2035c:
	w8 = 0xb;
L20360:
	w9 = (w20 >> 17) & 0x30;
	w10 = 0xffffffff;
	f_cmp((u32)w9, 0x1f);
	dec32_set(d, 16, (u32)w8);
	w8 = (w20 >> 5) & 0xffff;
	if (F_HI)
		f_cmp((u32)w20, (u32)w10);
	else
		f_nzcv(4);
	dec64_set(d, 32, w8);
	dec8_set(d, 57, (u8)w9);
	if (!(gZ == 0 && gN == gV))	/* csel w0, w0, wzr, gt */
		w0 = 0;
	return (u32)w0;

L20350:
	w0 = 1;
	dec32_set(d, 12, 0);
	return (u32)w0;
}

static void dpi_diff(int n, int start)
{
	/* every masked compare in dpi: words that satisfy it, other bits free */
	static const struct {
		u32 mask, val;
	} seed[] = {
		{ 0x1f000000, 0x10000000 }, { 0x1f800000, 0x11000000 },
		{ 0x7ff00000, 0x11c00000 }, { 0x7ff00000, 0x12000000 },
		{ 0x7f800000, 0x13000000 }, { 0x7f800000, 0x53000000 },
		{ 0x7f800000, 0x33000000 }, { 0x7fa00000, 0x13800000 },
		{ 0x1f800000, 0x12800000 },
	};
	u8 a[72], b[72];
	u64 base = (u64)(uintptr_t)ref_dpi - 0x1000;
	int i, bad = 0;

	alarm(120);
	signal(SIGSEGV, crash_report);
	signal(SIGILL, crash_report);
	signal(SIGALRM, timeout_report);
	for (i = 0; i < n; i++) {
		u64 idx = (u64)(start + i);
		u32 w, ra, rb;

		if ((idx % 3) == 0) {
			memcpy(&w, (void *)(base + ((idx * 4) % 0x2000)), 4);
		} else if ((idx % 3) == 1) {
			u32 k = (u32)((idx / 3) % (sizeof(seed) / sizeof(seed[0])));

			w = seed[k].val |
			    (word_at(0x6b8b4567, idx) & ~seed[k].mask);
		} else {
			w = word_at(0xd1b54a32, idx);
		}
		g_case_idx = (u32)idx;
		memset(a, (idx & 1) ? 0x00 : 0xcc, sizeof(a));
		memset(b, (idx & 1) ? 0x00 : 0xcc, sizeof(b));
		ra = call_dec((void *)ref_dpi, w, a);
		rb = my_decode_dpi(w, b);
		if (memcmp(a, b, sizeof(a)) || ra != rb) {
			if (bad < 10)
				printf("PDIFF %08x ref=%u my=%u\n", w, ra, rb);
			bad++;
		}
	}
	printf("dpi diff: %d words, %d mismatches\n", n, bad);
}

/* =====================================================================
 * arm64_decode_data_processing_register port (reference 0x204cc, 0x850)
 *
 * Literal instruction-ordered translation.  Three jump tables, resolved
 * from .rodata via the adrp/add relocations:
 *   t1 .rodata+0x2b58 (halfwords, base 0x20758, idx insn[15:10]-2, 26)
 *   t2 .rodata+0x2b51 (bytes,     base 0x207fc, idx insn[21:19],   7)
 *   t3 .rodata+0x2b48 (bytes,     base 0x20c70, idx insn[15:10],   9)
 * ===================================================================== */
static u32 my_decode_dpr(u32 insn, void *out)
{
	struct dec *d = out;
	u64 w0 = insn, w8 = 0, w9 = 0, w10 = 0, w11 = 0, w12 = 0, w13 = 0,
	    w14 = 0, x9 = 0;

	w9 = w0 & 0x1f200000;
	w10 = 0x0b000000;
	w8 = 2;
	f_cmp((u32)w9, (u32)w10);
	dec32_set(d, 8, 2);
	if (F_EQ)
		goto L205a8;
	w8 = w0 & 0x1fe00000;
	w9 = 0x0b200000;
	f_cmp((u32)w8, (u32)w9);
	if (F_EQ)
		goto L205a8;
	w8 = w0 & 0x1f000000;
	w9 = 0x0a000000;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L20624;

	/* add/sub shifted register */
	w9 = w0 & 0x1f;
	w10 = (w0 >> 5) & 0x1f;
	dec8_set(d, 24, (u8)w9);
	w9 = (w0 >> 10) & 0x1f;
	dec8_set(d, 25, (u8)w10);
	w10 = (w0 >> 16) & 0x1f;
	f_cmp((u32)w0, 0);
	dec8_set(d, 27, (u8)w9);
	w9 = 0x40;
	dec8_set(d, 26, (u8)w10);
	w10 = 0x20;
	w9 = (gN == gV) ? w10 : w9;
	w10 = (w0 >> 29) & 3;
	w8 = 0x1c;
	w10 = w10 + 3;
	dec32_set(d, 12, 0x1c);
	dec32_set(d, 16, (u32)w10);
	dec8_set(d, 31, (u8)w9);
	if (w0 & 0x80000000u) {
		w8 = ld_load32(d, 20) | 1;
		dec32_set(d, 20, (u32)w8);
	}
	w8 = (w0 >> 22) & 3;
	w9 = (w0 >> 10) & 0x3f;
	dec8_set(d, 56, (u8)w8);
	dec8_set(d, 57, (u8)w9);
	if (w0 & 0x8000) {
		if (!(w0 & 0x80000000u))
			goto L206a4;
	}
	if (w0 & 0x200000) {
		w8 = ld_load32(d, 20) | 0x800;
		dec32_set(d, 20, (u32)w8);
	}
	w8 = (u32)~w0;
	f_tst((u32)w8, 0x60000000);
	if (F_NE)
		goto L206c0;
L20594:
	w9 = ld_load32(d, 20);
	w8 = 0;
	w9 |= 2;
	dec32_set(d, 20, (u32)w9);
	goto L208e0;

L205a8:
	w10 = w0 & 0x1f;
	f_tst((u32)w0, 0x200000);
	w8 = 0x1a;
	dec8_set(d, 24, (u8)w10);
	w10 = (w0 >> 5) & 0x1f;
	w9 = 1;
	dec8_set(d, 25, (u8)w10);
	w10 = (w0 >> 10) & 0x1f;
	w8 = F_NE ? w8 + 1 : w8;
	f_tst((u32)w0, 0x40000000);
	dec8_set(d, 27, (u8)w10);
	w10 = (w0 >> 16) & 0x1f;
	w9 = F_NE ? w9 + 1 : w9;
	dec8_set(d, 26, (u8)w10);
	w10 = 0x40;
	dec32_set(d, 12, (u32)w8);
	dec32_set(d, 16, (u32)w9);
	w8 = 0x20;
	f_cmp((u32)w0, 0);
	w8 = (gN == gV) ? w8 : w10;
	dec8_set(d, 31, (u8)w8);
	if (w0 & 0x80000000u)
		goto L2067c;
	if (w0 & 0x200000)
		goto L2068c;
L20600:
	w8 = (w0 >> 22) & 3;
	w9 = (w0 >> 10) & 0x3f;
	f_cmp((u32)w8, 3);
	dec8_set(d, 56, (u8)w8);
	dec8_set(d, 57, (u8)w9);
	if (F_EQ)
		goto L208e0;
	if (!(w0 & 0x8000))
		goto L206ac;
	if (!(w0 & 0x80000000u))
		goto L206a4;
	goto L206ac;
L2067c:
	w8 = ld_load32(d, 20) | 1;
	dec32_set(d, 20, (u32)w8);
	if (!(w0 & 0x200000))
		goto L20600;
L2068c:
	w9 = (w0 >> 10) & 7;
	w8 = (w0 >> 13) & 7;
	f_cmp((u32)w9, 4);
	dec8_set(d, 58, (u8)w8);
	dec8_set(d, 57, (u8)w9);
	if (F_CC || F_EQ)		/* b.ls */
		goto L206ac;
L206a4:
	w8 = 3;
	goto L208e0;

L206ac:
	if (w0 & 0x20000000u) {
L206b0:
		w8 = ld_load32(d, 20) | 2;
		dec32_set(d, 20, (u32)w8);
	}
L206bc:
	if (w0 & 0x40000000u)
		goto L20764;
L206c0:
	w8 = 0;
	goto L208e0;
L20764:
	w9 = ld_load32(d, 20);
	w8 = 0;
	w9 |= 4;
	dec32_set(d, 20, (u32)w9);
	goto L208e0;

L20624:
	w8 = w0 & 0x3fe00000;
	w9 = 0x1a800000;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L206c8;

	/* logical shifted register */
	w8 = 0x1d;
	f_cmp((u32)w0, 0);
	w13 = 0x40;
	w14 = 0x20;
	w9 = w0 & 0x1f;
	w10 = (w0 >> 5) & 0x1f;
	w11 = (w0 >> 10) & 0x1f;
	w12 = (w0 >> 16) & 0x1f;
	dec32_set(d, 12, 0x1d);
	w8 = (gN == gV) ? w14 : w13;
	dec8_set(d, 24, (u8)w9);
	dec8_set(d, 25, (u8)w10);
	dec8_set(d, 27, (u8)w11);
	dec8_set(d, 26, (u8)w12);
	dec8_set(d, 31, (u8)w8);
	if (w0 & 0x80000000u) {
		w8 = ld_load32(d, 20) | 1;
		dec32_set(d, 20, (u32)w8);
	}
	if (w0 & 0x800)		/* tbnz w0, #11 */
		goto L206a4;
	/* 20820 */
	w8 = w0 >> 28;
	w8 = w8 & 2;
	w9 = (w0 >> 12) & 0xf;
	w8 = (w8 & ~1u) | ((w0 >> 10) & 1);	/* bfxil #10,#1 */
	dec8_set(d, 60, (u8)w9);
	if (w8 == 0)
		goto L208c4;
	f_cmp((u32)w8, 1);
	if (F_NE)
		goto L208cc;
	w9 = 0x13;
	goto L208d8;
L208c4:
	w9 = 0x12;
	goto L208d8;
L208cc:
	f_cmp((u32)w8, 2);
	w8 = 0x14;
	w9 = F_NE ? w8 + 1 : w8;		/* cinc ne */
L208d8:
	w8 = 0;
	dec32_set(d, 16, (u32)w9);

L208e0:
	return (u32)w8;

L206c8:
	w8 = w0 & 0x7fe00000;
	w9 = 0x1ac00000;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L20778;

	/* conditional select + table 1 */
	w8 = 0x1e;
	f_cmp((u32)w0, 0);
	w13 = 0x40;
	w14 = 0x20;
	w9 = w0 & 0x1f;
	w10 = (w0 >> 5) & 0x1f;
	w11 = (w0 >> 10) & 0x1f;
	w12 = (w0 >> 16) & 0x1f;
	dec32_set(d, 12, 0x1e);
	w8 = (gN == gV) ? w14 : w13;
	dec8_set(d, 24, (u8)w9);
	dec8_set(d, 25, (u8)w10);
	dec8_set(d, 27, (u8)w11);
	dec8_set(d, 26, (u8)w12);
	dec8_set(d, 31, (u8)w8);
	if (w0 & 0x80000000u) {
		w8 = ld_load32(d, 20) | 1;
		dec32_set(d, 20, (u32)w8);
	}
	w8 = (w0 >> 10) & 0x3f;
	w9 = w8 - 2;
	f_cmp((u32)w9, 0x19);
	w8 = 1;
	if (F_HI)
		goto L208e0;
	{
		u32 t1 = (u32)w9;

		w10 = 0x22;
		w9 = 0x1c;
		switch (t1) {
		case 0x00: goto L20bc4;
		case 0x01: goto L20758;
		case 0x02: case 0x03: case 0x04: case 0x05: goto L208e0;
		case 0x06: w9 = 0x1e; goto L20bc4;
		case 0x07: w9 = 0x1f; goto L20bc4;
		case 0x08: w9 = 0x20; goto L20bc4;
		case 0x09: w9 = 0x21; goto L20bc4;
		case 0x0a: case 0x0b: case 0x0c: case 0x0d: goto L208e0;
		case 0x0e: goto L20b7c;
		case 0x0f: w10 = 0x23; goto L20b7c;
		case 0x10: w10 = 0x24; goto L20b7c;
		case 0x11: w9 = 0x25; goto L20bc4;
		case 0x12: w10 = 0x26; goto L20b7c;
		case 0x13: w10 = 0x27; goto L20b7c;
		case 0x14: w10 = 0x28; goto L20b7c;
		case 0x15: w9 = 0x29; goto L20bc4;
		case 0x16: w9 = 0x0e; goto L20bc4;
		case 0x17: w9 = 0x10; goto L20bc4;
		case 0x18: w9 = 0x0f; goto L20bc4;
		case 0x19: w9 = 0x11; goto L20bc4;
		}
	}
L20758:
	w9 = 0x1d;
	goto L20bc4;

L20778:
	w8 = w0 & 0x7f000000;
	w9 = 0x1b000000;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L20848;

	/* data-processing 2 source + table 2 */
	w8 = w0 & 0x1f;
	f_cmp((u32)w0, 0);
	w13 = 0x40;
	w14 = 0x20;
	w9 = (w0 >> 21) & 7;
	w11 = (w0 >> 5) & 0x1f;
	w10 = (w0 >> 10) & 0x1f;
	w12 = (w0 >> 16) & 0x1f;
	dec8_set(d, 24, (u8)w8);
	w8 = (gN == gV) ? w14 : w13;
	dec8_set(d, 25, (u8)w11);
	dec8_set(d, 27, (u8)w10);
	dec8_set(d, 26, (u8)w12);
	dec8_set(d, 31, (u8)w8);
	if (w0 & 0x80000000u) {
		w8 = ld_load32(d, 20) | 1;
		dec32_set(d, 20, (u32)w8);
	}
	f_cmp((u32)w9, 6);
	w8 = 3;
	if (F_HI)
		goto L208e0;
	{
		u32 t2 = (u32)w9;

		w9 = (w0 >> 15) & 1;
		switch (t2) {
		case 0: goto L207fc;
		case 1: goto L20a0c;
		case 2: goto L20a24;
		case 3: goto L20a48;
		case 4: goto L208e0;
		case 5: goto L20a60;
		case 6: goto L20a80;
		}
	}

L207fc:
	w8 = 0;
	w10 = 0x1f;
	w11 = 0x2a;
	goto L20a74;
L20a0c:
	if (!(w0 & 0x80000000u))
		goto L206a4;
	w8 = 0;
	w10 = 0x1f;
	w11 = 0x2c;
	goto L20a74;
L20a24:
	f_cmp((u32)w10, 0x1f);
	w8 = 3;
	if (F_NE)
		goto L208e0;
	if (!(w0 & 0x80000000u))
		goto L208e0;
	if (w9 != 0)
		goto L208e0;
	x9 = 0x20 | ((u64)0x30 << 32);
	goto L20aa0;
L20a48:
	f_cmp((u32)w0, 0);
	w8 = 3;
	w0 = (gN == gV) ? 3 : 1;		/* csinc w0, w8, wzr, ge */
	return (u32)w0;
L20a60:
	if (!(w0 & 0x80000000u))
		goto L206a4;
	w8 = 0;
	w10 = 0x1f;
	w11 = 0x2e;
	goto L20a74;
L20a80:
	f_cmp((u32)w10, 0x1f);
	w8 = 3;
	if (F_NE)
		goto L208e0;
	if (!(w0 & 0x80000000u))
		goto L208e0;
	if (w9 != 0)
		goto L208e0;
	x9 = 0x20 | ((u64)0x31 << 32);
L20aa0:
	w8 = 0;
	dec64_set(d, 12, x9);
	goto L208e0;
L20a74:
	w9 = w9 | w11;
	dec32_set(d, 12, (u32)w10);
	dec32_set(d, 16, (u32)w9);
	goto L208e0;

L20848:
	w8 = w0 & 0x1fe0fc00;
	w9 = 0x1a000000;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L208f0;

	/* data-processing 3 source */
	w8 = 0x21;
	f_cmp((u32)w0, 0);
	w13 = 0x40;
	w14 = 0x20;
	w9 = w0 & 0x1f;
	w10 = (w0 >> 5) & 0x1f;
	w11 = (w0 >> 10) & 0x1f;
	w12 = (w0 >> 16) & 0x1f;
	dec32_set(d, 12, 0x21);
	w8 = (gN == gV) ? w14 : w13;
	dec8_set(d, 24, (u8)w9);
	dec8_set(d, 25, (u8)w10);
	dec8_set(d, 27, (u8)w11);
	dec8_set(d, 26, (u8)w12);
	dec8_set(d, 31, (u8)w8);
	if (w0 & 0x80000000u) {
		w8 = ld_load32(d, 20) | 1;
		dec32_set(d, 20, (u32)w8);
	}
	w8 = (w0 >> 29) & 3;
	if (w8 == 0)
		goto L209ec;
	f_cmp((u32)w8, 1);
	if (F_NE)
		goto L209f4;
	w8 = 0x17;
	goto L20a00;
L209ec:
	w8 = 0x16;
	goto L20a00;
L209f4:
	f_cmp((u32)w8, 2);
	w8 = 0x18;
	w8 = F_NE ? w8 + 1 : w8;		/* cinc ne */
L20a00:
	dec32_set(d, 16, (u32)w8);
	if (!(w0 & 0x20000000u))
		goto L206bc;
	goto L206b0;

L208f0:
	w8 = w0 & 0x3fe00410;
	w9 = 0x3a400000;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L2098c;

	/* data-processing 1 source */
	w9 = 0x22;
	f_cmp((u32)w0, 0);
	w13 = 0x40;
	w14 = 0x20;
	w10 = w0 & 0x1f;
	w11 = (w0 >> 5) & 0x1f;
	w12 = (w0 >> 10) & 0x1f;
	w8 = (w0 >> 16) & 0x1f;
	dec32_set(d, 12, 0x22);
	w9 = (gN == gV) ? w14 : w13;
	dec8_set(d, 24, (u8)w10);
	dec8_set(d, 25, (u8)w11);
	dec8_set(d, 27, (u8)w12);
	dec8_set(d, 26, (u8)w8);
	dec8_set(d, 31, (u8)w9);
	if (w0 & 0x80000000u) {
		w9 = ld_load32(d, 20) | 1;
		dec32_set(d, 20, (u32)w9);
	}
	f_tst((u32)w0, 0x40000000);
	w9 = 0x1a;
	w10 = (w0 >> 12) & 0xf;
	w11 = w0 & 0xf;
	w9 = F_EQ ? w9 + 1 : w9;		/* cinc eq */
	dec8_set(d, 60, (u8)w10);
	dec32_set(d, 16, (u32)w9);
	dec8_set(d, 61, (u8)w11);
	if (!(w0 & 0x800))		/* tbz w0, #11 */
		goto L20594;
	w9 = ld_load32(d, 20);
	w8 = w8;
	dec64_set(d, 32, w8);
	w9 |= 0x2000;
	goto L20598;
L20598:
	w8 = 0;
	w9 |= 2;
	dec32_set(d, 20, (u32)w9);
	goto L208e0;

L2098c:
	w8 = 0x00036b04;
	f_cmp((u32)w8, (u32)(w0 >> 14));
	if (F_NE)
		goto L20aac;
	w8 = w0 & 0x1f;
	dec8_set(d, 24, (u8)w8);
	w8 = (w0 >> 10) & 0x1f;
	dec8_set(d, 27, (u8)w8);
	w8 = (w0 >> 16) & 0x1f;
	dec8_set(d, 26, (u8)w8);
	w8 = 0x40;
	dec8_set(d, 31, 0x40);
	w8 = ld_load32(d, 20);
	w9 = (w0 >> 5) & 0x1f;
	w10 = w0 & 0x2000;
	f_cmp((u32)w9, 0x1f);
	dec8_set(d, 25, (u8)w9);
	w9 = 3;
	if (F_NE)
		f_cmp((u32)w10, 0);
	else
		f_nzcv(4);
	w8 |= 1;
	w0 = F_NE ? w9 : 1;		/* csinc w0, w9, wzr, ne */
	dec32_set(d, 20, (u32)w8);
	return (u32)w0;

L20aac:
	w9 = 0x06d60a3f;
	w8 = w0 | 0x400;
	f_cmp((u32)w9, (u32)(w8 >> 5));
	if (F_NE)
		goto L20be8;
	w8 = w0 & 0x1f;
	f_cmp((u32)w0, 0);
	w12 = 0x40;
	w13 = 0x20;
	w9 = (w0 >> 5) & 0x1f;
	w10 = (w0 >> 10) & 0x1f;
	w11 = (w0 >> 16) & 0x1f;
	dec8_set(d, 24, (u8)w8);
	w8 = (gN == gV) ? w13 : w12;
	dec8_set(d, 25, (u8)w9);
	dec8_set(d, 27, (u8)w10);
	dec8_set(d, 26, (u8)w11);
	dec8_set(d, 31, (u8)w8);
	if (!(w0 & 0x80000000u))
		goto L20c84;
	w8 = ld_load32(d, 20) | 1;
	dec32_set(d, 20, (u32)w8);
	goto L20c84;
L20c84:
	w8 = 1;
	goto L208e0;

L20be8:
	w8 = w0 & 0x7fff0000;
	w9 = 0x5ac00000;
	f_cmp((u32)w8, (u32)w9);
	if (F_NE)
		goto L20c80;

	/* data-processing 1 source variant + table 3 */
	w8 = 0x23;
	f_cmp((u32)w0, 0);
	w13 = 0x40;
	w14 = 0x20;
	w9 = w0 & 0x1f;
	w10 = (w0 >> 5) & 0x1f;
	w11 = (w0 >> 10) & 0x1f;
	w12 = (w0 >> 16) & 0x1f;
	dec32_set(d, 12, 0x23);
	w8 = (gN == gV) ? w14 : w13;
	dec8_set(d, 24, (u8)w9);
	dec8_set(d, 25, (u8)w10);
	dec8_set(d, 27, (u8)w11);
	dec8_set(d, 26, (u8)w12);
	dec8_set(d, 31, (u8)w8);
	if (w0 & 0x80000000u) {
		w8 = ld_load32(d, 20) | 1;
		dec32_set(d, 20, (u32)w8);
	}
	w9 = (w0 >> 10) & 0x3f;
	f_cmp((u32)w9, 8);
	w8 = 1;
	if (F_HI)
		goto L208e0;
	{
		u32 t3 = (u32)w9;

		w9 = 0x32;
		switch (t3) {
		case 0: goto L20cf8;
		case 1: goto L20c70;
		case 2: goto L20c8c;
		case 3: goto L20c9c;
		case 4: goto L20cac;
		case 5: goto L20cbc;
		case 6: goto L20ccc;
		case 7: goto L20cdc;
		case 8: goto L20cec;
		}
	}

L20c70:
	w8 = 1;
	w9 = 0x33;
	goto L20cf8;
L20c8c:
	w8 = 1;
	w9 = 0x34;
	goto L20cf8;
L20c9c:
	w8 = 0;
	w9 = 0x35;
	goto L20cf8;
L20cac:
	w8 = 1;
	w9 = 0x36;
	goto L20cf8;
L20cbc:
	w8 = 1;
	w9 = 0x37;
	goto L20cf8;
L20ccc:
	w8 = 1;
	w9 = 0x38;
	goto L20cf8;
L20cdc:
	w8 = 1;
	w9 = 0x39;
	goto L20cf8;
L20cec:
	w8 = 1;
	w9 = 0x3a;
L20cf8:
	f_cmp((u32)w0, 0);
	dec32_set(d, 16, (u32)w9);
	w9 = (gN != gV) ? 1 : 0;		/* cset lt */
	w8 = w8 | w9;
	f_cmp((u32)w8, 0);
	w8 = 3;
	w8 = F_NE ? 0 : w8;		/* csel w8, wzr, w8, ne */
	goto L208e0;

L20c80:
	dec32_set(d, 12, 0);
	w8 = 1;
	goto L208e0;

L20bc4:
	w8 = w0 & 0xec00;
	w10 = 0x4c00;
	f_cmp((u32)w8, (u32)w10);
	dec32_set(d, 16, (u32)w9);
	if (F_NE)
		goto L206c0;
	if (!(w0 & 0x80000000u))
		goto L206a4;
	goto L206c0;

L20b7c:
	dec32_set(d, 16, (u32)w10);
	if (!(w0 & 0x80000000u))
		goto L206c0;
	goto L206a4;
}

static void dpr_diff(int n, int start)
{
	static const struct {
		u32 mask, val;
	} seed[] = {
		{ 0x1f200000, 0x0b000000 }, { 0x1fe00000, 0x0b200000 },
		{ 0x1f000000, 0x0a000000 }, { 0x3fe00000, 0x1a800000 },
		{ 0x7fe00000, 0x1ac00000 }, { 0x7f000000, 0x1b000000 },
		{ 0x1fe0fc00, 0x1a000000 }, { 0x3fe00410, 0x3a400000 },
		{ 0xffffc000, 0xdac10000 }, { 0xfffffbff, 0xdac143e0 },
		{ 0xec00, 0x4c00 }, { 0x7fff0000, 0x5ac00000 },
	};
	u8 a[72], b[72];
	u64 base = (u64)(uintptr_t)ref_dpr - 0x1000;
	int i, bad = 0;

	alarm(120);
	signal(SIGSEGV, crash_report);
	signal(SIGILL, crash_report);
	signal(SIGALRM, timeout_report);
	for (i = 0; i < n; i++) {
		u64 idx = (u64)(start + i);
		u32 w, ra, rb;

		if ((idx % 3) == 0) {
			memcpy(&w, (void *)(base + ((idx * 4) % 0x2000)), 4);
		} else if ((idx % 3) == 1) {
			u32 k = (u32)((idx / 3) % (sizeof(seed) / sizeof(seed[0])));

			w = seed[k].val |
			    (word_at(0x7f4a7c15, idx) & ~seed[k].mask);
		} else {
			w = word_at(0x2545f491, idx);
		}
		g_case_idx = (u32)idx;
		memset(a, (idx & 1) ? 0x00 : 0xcc, sizeof(a));
		memset(b, (idx & 1) ? 0x00 : 0xcc, sizeof(b));
		ra = call_dec((void *)ref_dpr, w, a);
		rb = my_decode_dpr(w, b);
		if (memcmp(a, b, sizeof(a)) || ra != rb) {
			if (bad < 10)
				printf("DDIFF %08x ref=%u my=%u\n", w, ra, rb);
			bad++;
		}
	}
	printf("dpr diff: %d words, %d mismatches\n", n, bad);
}

/* =====================================================================
 * arm64_decode_simd port
 * ===================================================================== */
/* system-register helpers the lifted emulate_insn calls; same code as the
 * driver's p3.c @EMU-IO@ region (extract_emu.sh carries it there) */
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

static u64 tpidr_el0_read(void)
{
	u64 v;

	asm volatile("mrs %0, tpidr_el0" : "=r"(v));
	return v;
}

static void tpidr_el0_write(u64 v)
{
	asm volatile("msr tpidr_el0, %0" :: "r"(v));
}

static u64 tpidrro_el0_read(void)
{
	u64 v;

	asm volatile("mrs %0, tpidrro_el0" : "=r"(v));
	return v;
}

static u64 cntvct_el0_read(void)
{
	u64 v;

	asm volatile("mrs %0, cntvct_el0" : "=r"(v));
	return v;
}

#include "fp_simd_blob.h"
#include "simd_port.c"
#include "ldst_lift.c"
#include "emulate_insn_port.c"

/* =====================================================================
 * emulate_insn (reference 0xd964, 0x416c) - lifted port
 *
 * Reference interface: x0 -> context (a pointer to the instruction word sits
 * at +256), x1 -> guest register file (32 x 16-byte registers).  Both sides
 * run on identical copies of the context, register file and a guest memory
 * window; return value, register file and memory are compared afterwards.
 * ===================================================================== */
typedef uint64_t (*dec2_fn)(uint64_t, uint64_t);
static dec2_fn ref_emulate;
static sigjmp_buf g_emu_jmp;

static void emu_crash(int sig)
{
	fprintf(stderr, "EMUCRASH sig=%d word=%08x\n", sig, g_crash_word);
	fflush(stderr);
	siglongjmp(g_emu_jmp, sig);
}

/* qemu user-mode cannot emulate the PAN register (msr pan) - patch those
 * instructions to nops in the loaded reference image */
static void patch_word(void *p, u32 w)
{
	long pg = sysconf(_SC_PAGESIZE);
	void *base = (void *)((uintptr_t)p & ~(uintptr_t)(pg - 1));

	mprotect(base, (size_t)pg, PROT_READ | PROT_WRITE | PROT_EXEC);
	*(u32 *)p = w;
	mprotect(base, (size_t)pg, PROT_READ | PROT_EXEC);
}

static void emu_setup(u8 *mem, u8 *regs, u8 *ctx, u32 *insn, int memsz)
{
	int i;

	for (i = 0; i < memsz; i++)
		mem[i] = (u8)(i * 37 + 11);
	memset(regs, 0, 512);
	for (i = 0; i < 32; i++)
		*(u64 *)(regs + i * 16) = (u64)(uintptr_t)(mem + memsz / 2 + i * 0x20);
	for (i = 0; i < 32; i++)
		*(u64 *)(regs + i * 16 + 8) = 0x0101010101010101ULL * (u64)(i + 1);
	memset(ctx, 0, 0x400);
	*(u64 *)(ctx + 256) = (u64)(uintptr_t)insn;
	if (getenv("EMU_PSTATE"))
		*(u32 *)(ctx + 0x108) =
			(u32)strtoul(getenv("EMU_PSTATE"), NULL, 0);
}

#define EMU_MEM (0x40000)

static u8 g_emu_mem[EMU_MEM] __attribute__((aligned(16)));
static u8 g_emu_regs[512] __attribute__((aligned(16)));
static u8 g_emu_ctx[0x400];

static int emu_one(u32 w, int verbose)
{
	static u8 mem_s[EMU_MEM] __attribute__((aligned(16)));
	static u8 regs_s[512] __attribute__((aligned(16)));
	static u8 regs_init[512] __attribute__((aligned(16)));
	u32 insn = w;
	u64 xa, xb;
	u32 ps_a, ps_b;
	int k;

	emu_setup(g_emu_mem, g_emu_regs, g_emu_ctx, &insn, sizeof(g_emu_mem));
	memcpy(regs_init, g_emu_regs, 512);
	g_crash_word = w;
	if (sigsetjmp(g_emu_jmp, 1))
		return -1;
	xa = call_dec2(ref_emulate, (u64)(uintptr_t)g_emu_ctx, (u64)(uintptr_t)g_emu_regs);
	ps_a = *(u32 *)(g_emu_ctx + 0x108);
	if (sigsetjmp(g_emu_jmp, 1)) {
		if (verbose)
			printf("EDIFF %08x ref=%llx my=CRASH\n", w,
			       (unsigned long long)xa);
		return 1;
	}
	memcpy(mem_s, g_emu_mem, sizeof(mem_s));
	memcpy(regs_s, g_emu_regs, sizeof(regs_s));
	insn = w;
	emu_setup(g_emu_mem, g_emu_regs, g_emu_ctx, &insn, sizeof(g_emu_mem));
	if (sigsetjmp(g_emu_jmp, 1)) {
		if (verbose)
			printf("EDIFF %08x ref=%llx my=CRASH\n", w,
			       (unsigned long long)xa);
		return 1;
	}
	xb = my_emulate_insn((u64)(uintptr_t)g_emu_ctx, (u64)(uintptr_t)g_emu_regs);
	ps_b = *(u32 *)(g_emu_ctx + 0x108);
	if (verbose)
		printf("EMU %08x ref=%llx/%08x my=%llx/%08x\n", w,
		       (unsigned long long)xa, ps_a,
		       (unsigned long long)xb, ps_b);
	if (xa == xb && ps_a == ps_b && !memcmp(regs_s, g_emu_regs, 512)
	    && !memcmp(mem_s, g_emu_mem, sizeof(mem_s)))
		return 0;
	if (!verbose)
		return 1;
	printf("EDIFF %08x ref=%llx my=%llx ps %08x/%08x\n", w,
	       (unsigned long long)xa, (unsigned long long)xb, ps_a, ps_b);
	for (k = 0; k < 32; k++) {
		int cr = memcmp(regs_init + k * 16, regs_s + k * 16, 16);
		int cm = memcmp(regs_init + k * 16, g_emu_regs + k * 16, 16);

		if (!cr && !cm)
			continue;
		printf("  v%d:%s%s\n    init %016llx %016llx\n    ref  %016llx %016llx\n    my   %016llx %016llx\n",
		       k, cr ? " ref-wrote" : "", cm ? " my-wrote" : "",
		       (unsigned long long)*(u64 *)(regs_init + k * 16),
		       (unsigned long long)*(u64 *)(regs_init + k * 16 + 8),
		       (unsigned long long)*(u64 *)(regs_s + k * 16),
		       (unsigned long long)*(u64 *)(regs_s + k * 16 + 8),
		       (unsigned long long)*(u64 *)(g_emu_regs + k * 16),
		       (unsigned long long)*(u64 *)(g_emu_regs + k * 16 + 8));
	}
	for (k = 0; k < (int)sizeof(mem_s); k++) {
		if (mem_s[k] != g_emu_mem[k]) {
			int j;

			printf("  mem @%x:\n   ref", k);
			for (j = 0; j < 16; j++)
				printf(" %02x", mem_s[k + j]);
			printf("\n   my ");
			for (j = 0; j < 16; j++)
				printf(" %02x", g_emu_mem[k + j]);
			printf("\n");
			break;
		}
	}
	return 1;
}

static void emu_diff(int n, int start)
{
	int i, bad = 0, skip = 0;

	alarm(300);
	if (!getenv("EMU_NO_CATCH")) {
		signal(SIGSEGV, emu_crash);
		signal(SIGILL, emu_crash);
		signal(SIGBUS, emu_crash);
		signal(SIGFPE, emu_crash);
		signal(SIGTRAP, emu_crash);
	}
	for (i = 0; i < n; i++) {
		uint64_t idx = (uint64_t)(start + i);
		u32 w = word_at(0xfeedface, idx);
		int fd[2], res = -2, st = 0;
		pid_t p;

		g_case_idx = (u32)idx;
		if (pipe(fd))
			exit(1);
		p = fork();
		if (p == 0) {
			int r;

			close(fd[0]);
			r = emu_one(w, bad < 10);
			fflush(stdout);
			if (write(fd[1], &r, sizeof(r)) != sizeof(r))
				_exit(1);
			_exit(0);
		}
		close(fd[1]);
		if (read(fd[0], &res, sizeof(res)) != sizeof(res))
			res = -2;
		close(fd[0]);
		waitpid(p, &st, 0);
		if (res == 0)
			;
		else if (res < 0)
			skip++;
		else
			bad++;
	}
	printf("emulate diff: %d words, %d mismatches, %d skipped (ref or wild-access crash)\n",
	       n, bad, skip);
}

static void simd_diff(int n, int start)
{
	u8 a[72] __attribute__((aligned(8)));
	u8 b[72] __attribute__((aligned(8)));
	u64 text = (u64)(uintptr_t)ref_insn - 0x1fd74;
	int i, bad = 0;

	alarm(120);
	signal(SIGSEGV, crash_report);
	signal(SIGILL, crash_report);
	signal(SIGALRM, timeout_report);
	for (i = 0; i < n; i++) {
		u64 idx = (u64)(start + i);
		u32 w, ra, rb;

		if ((idx & 1) == 0) {
			/* real instruction words from the module's own text */
			memcpy(&w, (void *)(text + ((idx * 4) % 0x12000)), 4);
		} else {
			w = word_at(0x68e31da4, idx);
		}
		g_case_idx = (u32)idx;
		memset(a, (idx & 2) ? 0x00 : 0xcc, sizeof(a));
		memset(b, (idx & 2) ? 0x00 : 0xcc, sizeof(b));
		ra = call_dec((void *)ref_simd, w, a);
		rb = my_decode_simd(w, b);
		if (memcmp(a, b, sizeof(a)) || ra != rb) {
			if (bad < 10) {
				int k = 0;

				while (k < 72 && a[k] == b[k])
					k++;
				printf("SDIFF %08x ref=%u my=%u off=%d refb=%02x myb=%02x\n",
				       w, ra, rb, k, a[k], b[k]);
			}
			bad++;
		}
	}
	printf("simd diff: %d words, %d mismatches\n", n, bad);
}

static int simd_mismatch(u32 w, u8 *a, u8 *b)
{
	memset(a, 0xcc, 72);
	memset(b, 0xcc, 72);
	call_dec((void *)ref_simd, w, a);
	my_decode_simd(w, b);
	return memcmp(a, b, 72) != 0;
}

static void simd_reduce(u32 w)
{
	u8 a[72], b[72];
	int changed = 1, bit, k;

	if (!simd_mismatch(w, a, b)) {
		printf("%08x: no mismatch\n", w);
		return;
	}
	/* clear bits only: the word loses bits monotonically, so the loop
	 * always terminates */
	for (bit = 0; bit < 32; bit++) {
		u32 t;

		if (!(w & (1u << bit)))
			continue;
		t = w & ~(1u << bit);
		if (simd_mismatch(t, a, b))
			w = t;
	}
	simd_mismatch(w, a, b);
	printf("reduced: %08x\nref:", w);
	for (k = 0; k < 72; k++)
		printf(" %02x", a[k]);
	printf("\nmy :");
	for (k = 0; k < 72; k++)
		printf(" %02x", b[k]);
	printf("\n");
}

int main(int argc, char **argv)
{
	uint8_t out[128];
	int n, i, calls = 0;

	if (argc < 2) {
		fprintf(stderr, "usage: %s 5.10.ko [count]\n", argv[0]);
		return 2;
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	load(argv[1]);
	if (argc > 2 && !strcmp(argv[2], "done")) {
		u32 w = (u32)strtoul(argv[3], NULL, 16);
		u8 a[72], b[72];
		u32 ca, cb;
		int k;

		ref_dpr = (dec_fn)sym_addr(find_sym(
			"arm64_decode_data_processing_register"));
		memset(a, 0xcc, sizeof(a));
		memset(b, 0xcc, sizeof(b));
		ca = call_dec((void *)ref_dpr, w, a);
		cb = my_decode_dpr(w, b);
		printf("%08x ref=%u my=%u\nref:", w, ca, cb);
		for (k = 0; k < 72; k++)
			printf(" %02x", a[k]);
		printf("\nmy :");
		for (k = 0; k < 72; k++)
			printf(" %02x", b[k]);
		printf("\n");
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "llift")) {
		int n = argc > 3 ? atoi(argv[3]) : 1000000;
		int start = argc > 4 ? atoi(argv[4]) : 0;

		ref_ldst = (dec_fn)sym_addr(find_sym("arm64_decode_ldst"));
		ldst_diff_fn(n, start, my_decode_ldst_lift);
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "l1")) {
		/* one ref + one lifted ldst call on one word, structs printed */
		u8 a[72], b[72];
		u32 w = (u32)strtoul(argv[3], NULL, 16);
		int k;

		ref_ldst = (dec_fn)sym_addr(find_sym("arm64_decode_ldst"));
		memset(a, 0xcc, sizeof(a));
		memset(b, 0xcc, sizeof(b));
		call_dec((void *)ref_ldst, w, a);
		my_decode_ldst_lift(w, b);
		for (k = 0; k < 72; k++)
			printf("%02x%s", a[k], k % 16 == 15 ? "\n" : " ");
		printf("---\n");
		for (k = 0; k < 72; k++)
			printf("%02x%s", b[k], k % 16 == 15 ? "\n" : " ");
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "e2")) {
		/* one detailed ref-vs-lifted emulator diff on one word */
		u32 w = (u32)strtoul(argv[3], NULL, 16);

		ref_emulate = (dec2_fn)sym_addr(find_sym("emulate_insn"));
		patch_word((void *)((uintptr_t)ref_emulate + (0xd9b8 - 0xd964)), 0xd503201f);
		patch_word((void *)((uintptr_t)ref_emulate + (0x1194c - 0xd964)), 0xd503201f);
		/* feature-ID mrs that trap at EL0: force the feature-absent
		 * path exactly like the driver blob (build_fp_simd_blob.py) */
		patch_word((void *)((uintptr_t)ref_emulate + (0x12490 - 0xd964)), 0xd280000e);
		patch_word((void *)((uintptr_t)ref_emulate + (0x12ba0 - 0xd964)), 0xd280000d);
		ref_insn = (dec_fn)sym_addr(find_sym("arm64_decode_insn"));
		ref_branch = (dec_fn)sym_addr(find_sym("arm64_decode_branch"));
		ref_dpi = (dec_fn)sym_addr(find_sym("arm64_decode_data_processing_immediate"));
		ref_dpr = (dec_fn)sym_addr(find_sym("arm64_decode_data_processing_register"));
		ref_simd = (dec_fn)sym_addr(find_sym("arm64_decode_simd"));
		ref_ldst = (dec_fn)sym_addr(find_sym("arm64_decode_ldst"));
		if (!getenv("EMU_NO_CATCH")) {
			signal(SIGSEGV, emu_crash);
			signal(SIGILL, emu_crash);
			signal(SIGBUS, emu_crash);
			signal(SIGFPE, emu_crash);
			signal(SIGTRAP, emu_crash);
		}
		printf("result %d\n", emu_one(w, 1));
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "ediff")) {
		int n = argc > 3 ? atoi(argv[3]) : 1000;
		int start = argc > 4 ? atoi(argv[4]) : 0;

		ref_emulate = (dec2_fn)sym_addr(find_sym("emulate_insn"));
		/* msr pan, #0x0 / #0x1 are SIGILL under qemu user mode */
		patch_word((void *)((uintptr_t)ref_emulate + (0xd9b8 - 0xd964)), 0xd503201f);
		patch_word((void *)((uintptr_t)ref_emulate + (0x1194c - 0xd964)), 0xd503201f);
		/* the class-5 blob is real code: keep its bl, but patch the
		 * EL0-trapping feature-ID mrs exactly as the driver blob does */
		patch_word((void *)((uintptr_t)ref_emulate + (0x12490 - 0xd964)), 0xd280000e);
		patch_word((void *)((uintptr_t)ref_emulate + (0x12ba0 - 0xd964)), 0xd280000d);
		ref_insn = (dec_fn)sym_addr(find_sym("arm64_decode_insn"));
		ref_branch = (dec_fn)sym_addr(find_sym("arm64_decode_branch"));
		ref_dpi = (dec_fn)sym_addr(find_sym("arm64_decode_data_processing_immediate"));
		ref_dpr = (dec_fn)sym_addr(find_sym("arm64_decode_data_processing_register"));
		ref_simd = (dec_fn)sym_addr(find_sym("arm64_decode_simd"));
		ref_ldst = (dec_fn)sym_addr(find_sym("arm64_decode_ldst"));
		emu_diff(n, start);
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "s1")) {
		/* one reference call on one word: prints the address (for exec-log
		 * path mapping) and the resulting struct */
		u8 a[72];
		u32 w = (u32)strtoul(argv[3], NULL, 16);

		ref_simd = (dec_fn)sym_addr(find_sym("arm64_decode_simd"));
		memset(a, 0xcc, sizeof(a));
		printf("SIMD %p\n", (void *)ref_simd);
		call_dec((void *)ref_simd, w, a);
		for (int k = 0; k < 72; k++)
			printf("%02x%s", a[k], k % 16 == 15 ? "\n" : " ");
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "e1")) {
		/* smoke: one lifted emulator call on one word with a zeroed
		 * context and register file */
		u8 regs[512], ctx[0x200];
		u32 insn = (u32)strtoul(argv[3], NULL, 16);

		ref_insn = (dec_fn)sym_addr(find_sym("arm64_decode_insn"));
		ref_branch = (dec_fn)sym_addr(find_sym("arm64_decode_branch"));
		ref_dpi = (dec_fn)sym_addr(find_sym("arm64_decode_data_processing_immediate"));
		ref_dpr = (dec_fn)sym_addr(find_sym("arm64_decode_data_processing_register"));
		ref_simd = (dec_fn)sym_addr(find_sym("arm64_decode_simd"));
		ref_ldst = (dec_fn)sym_addr(find_sym("arm64_decode_ldst"));
		memset(regs, 0, sizeof(regs));
		memset(ctx, 0, sizeof(ctx));
		*(u64 *)(ctx + 256) = (u64)(uintptr_t)&insn;
		printf("ret %u\n", (unsigned)my_emulate_insn((u64)(uintptr_t)ctx, (u64)(uintptr_t)regs));
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "m1")) {
		/* one lifted call on one word */
		u8 a[72];
		u32 w = (u32)strtoul(argv[3], NULL, 16);

		memset(a, 0xcc, sizeof(a));
		my_decode_simd(w, a);
		for (int k = 0; k < 72; k++)
			printf("%02x%s", a[k], k % 16 == 15 ? "\n" : " ");
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "sred")) {
		ref_insn = (dec_fn)sym_addr(find_sym("arm64_decode_insn"));
		ref_simd = (dec_fn)sym_addr(find_sym("arm64_decode_simd"));
		simd_reduce((u32)strtoul(argv[3], NULL, 16));
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "sdiff")) {
		int n = argc > 3 ? atoi(argv[3]) : 1000000;
		int start = argc > 4 ? atoi(argv[4]) : 0;

		ref_insn = (dec_fn)sym_addr(find_sym("arm64_decode_insn"));
		ref_simd = (dec_fn)sym_addr(find_sym("arm64_decode_simd"));
		simd_diff(n, start);
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "ddiff")) {
		int n = argc > 3 ? atoi(argv[3]) : 1000000;
		int start = argc > 4 ? atoi(argv[4]) : 0;

		ref_dpr = (dec_fn)sym_addr(find_sym(
			"arm64_decode_data_processing_register"));
		dpr_diff(n, start);
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "pdiff")) {
		int n = argc > 3 ? atoi(argv[3]) : 1000000;
		int start = argc > 4 ? atoi(argv[4]) : 0;

		ref_dpi = (dec_fn)sym_addr(find_sym(
			"arm64_decode_data_processing_immediate"));
		dpi_diff(n, start);
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "ldiff")) {
		int n = argc > 3 ? atoi(argv[3]) : 1000000;
		int start = argc > 4 ? atoi(argv[4]) : 0;

		ref_ldst = (dec_fn)sym_addr(find_sym("arm64_decode_ldst"));
		ldst_diff(n, start);
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "mdiff")) {
		int n = argc > 3 ? atoi(argv[3]) : 1000000;
		int start = argc > 4 ? atoi(argv[4]) : 0;

		ref_bit_masks = (bm_fn)sym_addr(find_sym(
			"arm64_decode_bit_masks"));
		bitmask_diff(n, start);
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "bone")) {
		/* single-word branch diff with full struct dump */
		u32 w = (u32)strtoul(argv[3], NULL, 16);
		u8 a[72], b[72];
		u32 ca, cb;
		int k;

		ref_branch = (dec_fn)sym_addr(find_sym("arm64_decode_branch"));
		printf("ref_branch at %p\n", (void *)ref_branch);
		{
			/* debug: PATCH=textoff:hexword replaces one word of the
			 * loaded reference before the call */
			const char *pt = getenv("PATCH");

			if (pt) {
				unsigned long off;
				unsigned int v;
				uint32_t *w;

				if (sscanf(pt, "%lx:%x", &off, &v) == 2) {
					w = (uint32_t *)((uint64_t)ref_branch -
							 0x20d1c + off);
					printf("patch %lx: %08x -> %08x\n", off,
					       *w, v);
					*w = v;
				}
			}
		}
		memset(a, 0xcc, sizeof(a));
		memset(b, 0xcc, sizeof(b));
		ca = call_dec((void *)ref_branch, w, a);
		cb = my_decode_branch(w, b);
		printf("%08x ref=%u my=%u\nref:", w, ca, cb);
		for (k = 0; k < 72; k++)
			printf(" %02x", a[k]);
		printf("\nmy :");
		for (k = 0; k < 72; k++)
			printf(" %02x", b[k]);
		printf("\n");
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "bdiff")) {
		int n = argc > 3 ? atoi(argv[3]) : 1000000;
		int start = argc > 4 ? atoi(argv[4]) : 0;

		ref_branch = (dec_fn)sym_addr(find_sym("arm64_decode_branch"));
		bdiff_corpus(n, start);
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "svdiff")) {
		/* the two small vector-extension decoders */
		int n = argc > 3 ? atoi(argv[3]) : 1000000;
		int start = argc > 4 ? atoi(argv[4]) : 0;
		dec_fn rs = (dec_fn)sym_addr(find_sym("arm64_decode_sme"));
		dec_fn rv = (dec_fn)sym_addr(find_sym("arm64_decode_sve"));
		int i, bad = 0;

		for (i = 0; i < n; i++) {
			u32 w = word_at(0x5a5a5a5a, (u64)(start + i));
			u8 a[72], b[72];
			u32 ra, rb;

			memset(a, 0xcc, sizeof(a));
			memset(b, 0xcc, sizeof(b));
			ra = (u32)call_dec((void *)rs, w, a);
			rb = my_decode_sme(w, b);
			if (ra != rb || memcmp(a, b, 72)) {
				if (bad < 5)
					printf("SMEDIFF %08x ref=%u my=%u\n", w, ra, rb);
				bad++;
			}
			memset(a, 0xcc, sizeof(a));
			memset(b, 0xcc, sizeof(b));
			ra = (u32)call_dec((void *)rv, w, a);
			rb = my_decode_sve(w, b);
			if (ra != rb || memcmp(a, b, 72)) {
				if (bad < 5)
					printf("SVEDIFF %08x ref=%u my=%u\n", w, ra, rb);
				bad++;
			}
		}
		printf("sme/sve diff: %d words, %d mismatches\n", n, bad);
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "diff")) {
		int n = argc > 3 ? atoi(argv[3]) : 1000000;
		int start = argc > 4 ? atoi(argv[4]) : 0;

		ref_insn = (dec_fn)sym_addr(find_sym("arm64_decode_insn"));
		ref_branch = (dec_fn)sym_addr(find_sym("arm64_decode_branch"));
		ref_dpi = (dec_fn)sym_addr(find_sym(
			"arm64_decode_data_processing_immediate"));
		ref_dpr = (dec_fn)sym_addr(find_sym(
			"arm64_decode_data_processing_register"));
		ref_simd = (dec_fn)sym_addr(find_sym("arm64_decode_simd"));
		ref_ldst = (dec_fn)sym_addr(find_sym("arm64_decode_ldst"));
		diff_corpus(n, start);
		return 0;
	}
	if (argc > 2 && !strncmp(argv[2], "0x", 2)) {
		/* dump mode: decode each listed instruction word */
		int k;

		i = find_sym("arm64_decode_insn");
		if (i < 0) {
			fprintf(stderr, "arm64_decode_insn not found\n");
			return 2;
		}
		for (k = 2; k < argc; k++) {
			uint32_t w = (uint32_t)strtoul(argv[k], NULL, 16);
			int j;

			memset(out, 0, sizeof(out));
			call_dec((void *)sym_addr(i), w, out);
			printf("%08x: class=%u", w, *(uint32_t *)(out + 4));
			for (j = 0; j < 72; j += 4)
				printf(" %02x", out[j]);
			printf("\n");
		}
		return 0;
	}
	n = argc > 2 ? atoi(argv[2]) : 200000;
	i = find_sym("arm64_decode_insn");
	if (i < 0) {
		fprintf(stderr, "arm64_decode_insn not found\n");
		return 2;
	}
	printf("arm64_decode_insn at %p\n", (void *)sym_addr(i));
	{
		uint32_t *p = (uint32_t *)sym_addr(i);
		int k;

		for (k = 0; k < 8; k++)
			printf("  %08x", p[k]);
		printf("\n");
		printf("scs_top=%p\n", g_scs_top);
	}
	for (int k = 0; k < n; k++) {
		uint32_t w = word_at(0x12345678, k);

		if (n <= 64)
			printf("word %08x: ", w);
		memset(out, 0xcc, sizeof(out));
		call_dec((void *)sym_addr(i), w, out);
		if (n <= 64)
			printf("class=%u op=%u:%u\n", *(uint32_t *)(out + 4),
			       *(uint32_t *)(out + 8), *(uint32_t *)(out + 12));
		calls++;
	}
	printf("called %d words ok\n", calls);
	return 0;
}
