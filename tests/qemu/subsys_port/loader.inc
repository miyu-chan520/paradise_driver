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

/* trampoline page for CALL26/JUMP26 relocations to undefined (stubbed)
 * symbols.  Each trampoline loads the stub's guest address via movz/movk
 * and branches to it, so the 26-bit branch from the ko call site only has
 * to reach the trampoline page (placed right after the image), not the
 * stub itself (which lives in the ref_sub binary, possibly far away). */
static uint64_t g_tramp_base;
#define TRAMP_SIZE 16
#define TRAMP_MAX 256

/* Reference functions keep their shadow-call-stack pointer in x18 across
 * every call.  Host glibc does not preserve x18, so any stub that calls into
 * libc must save/restore it around the call. */
#define GUARD_X18_VOID(expr) do { \
	uint64_t x18_; \
	asm volatile("mov %0, x18" : "=r"(x18_)); \
	(expr); \
	asm volatile("mov x18, %0" :: "r"(x18_)); \
} while (0)
#define GUARD_X18(expr) ({ \
	typeof(expr) r_; \
	uint64_t x18_; \
	asm volatile("mov %0, x18" : "=r"(x18_)); \
	r_ = (expr); \
	asm volatile("mov x18, %0" :: "r"(x18_)); \
	r_; \
})

static void die(const char *msg);

struct tramp_entry {
	char name[64];
	uint64_t addr;   /* guest address of trampoline */
	uint64_t host;   /* guest address of the stub (&stub_xxx) */
};
static struct tramp_entry g_tramps[TRAMP_MAX];
static int g_ntramp;

/* stub_addr is defined in ref_sub.c: returns the GUEST address of the
 * deterministic stub for `name`, or 0 if unknown. */
extern uint64_t stub_addr(const char *name);
extern uint64_t g_fake_current_addr;
extern uint64_t g_fake_fd_addr;

/* allocate a trampoline for `name` -> guest stub address `host`. */
static uint64_t tramp_for(const char *name, uint64_t host)
{
	int i;

	for (i = 0; i < g_ntramp; i++)
		if (!strcmp(g_tramps[i].name, name))
			return g_tramps[i].addr;
	if (g_ntramp >= TRAMP_MAX)
		die("too many trampolines");
	strncpy(g_tramps[g_ntramp].name, name, sizeof(g_tramps[g_ntramp].name) - 1);
	g_tramps[g_ntramp].name[sizeof(g_tramps[g_ntramp].name) - 1] = 0;
	g_tramps[g_ntramp].host = host;
	g_tramps[g_ntramp].addr = g_tramp_base + (uint64_t)g_ntramp * TRAMP_SIZE;

	{
		uint32_t *p = (uint32_t *)((uint8_t *)g_img + (g_tramps[g_ntramp].addr - g_base[0]));
		uint64_t H = host;

		/* movz x17, #lo16(H) */
		p[0] = 0xd2800000 | (((uint16_t)H) << 5) | 17;
		/* movk x17, #(H>>16), lsl 16 */
		p[1] = 0xf2800000 | ((((uint16_t)(H >> 16))) << 5) | (1 << 21) | 17;
		/* movk x17, #(H>>32), lsl 32 */
		p[2] = 0xf2800000 | ((((uint16_t)(H >> 32))) << 5) | (2 << 21) | 17;
		/* br x17 */
		p[3] = 0xd61f0000 | (17 << 5);
	}
	g_ntramp++;
	return g_tramps[g_ntramp - 1].addr;
}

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
		return stub_addr(g_symstr + s->st_name);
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

	/* trampoline page right after the image (within 128MB of all ko code) */
	g_tramp_base = top;
	{
		uint64_t tsz = 4096;
		uint8_t *tp = mmap((void *)top, tsz,
				   PROT_READ | PROT_WRITE | PROT_EXEC,
				   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
		if (tp == MAP_FAILED)
			die("mmap trampoline");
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
			uint64_t S;
			uint64_t A = ra[j].r_addend;
			uint32_t *w = (uint32_t *)P;
			int64_t d;

			const char *sname = g_symstr + g_sym[si].st_name;
			int branch = (type == R_AARCH64_CALL26 ||
				      type == R_AARCH64_JUMP26);

			if (branch && g_sym[si].st_shndx == SHN_UNDEF) {
				/* branch to a trampoline that loads &stub and br's */
				S = tramp_for(sname, stub_addr(sname));
				if (!S)
					die("no stub for indirect call");
				A = 0;
			} else {
				S = sym_addr(si);
				if (branch && S == g_base[1]) {
					/* STT_SECTION relocation into .text: the
					 * addend is the real helper offset. */
					uint64_t tgt = g_base[1] + A;
					const char *cname = NULL;
					static const uint64_t from_tbl[] = {
						0x6408, 0xa594, 0x1e524,
						0x24404, 0x8e08
					};
					static const uint64_t to_tbl[] = {
						0x6744, 0xa758, 0x1f60c,
						0x252f0, 0x8fcc
					};
					unsigned k;

					for (k = 0; k < sizeof(from_tbl) / sizeof(from_tbl[0]); k++)
						if (tgt == g_base[1] + from_tbl[k])
							cname = "copy_from_user";
					for (k = 0; k < sizeof(to_tbl) / sizeof(to_tbl[0]); k++)
						if (tgt == g_base[1] + to_tbl[k])
							cname = "copy_to_user";
					if (tgt == g_base[1] + 0xb420)
						cname = "hook_entry_install";
					if (tgt == g_base[1] + 0xbdf8)
						cname = "hook_entry_remove";
					if (cname) {
						S = tramp_for(cname,
							      stub_addr(cname));
						if (!S)
							die("no copy stub");
						A = 0;
					}
				}
			}
			d = (int64_t)(S + A - P);

			switch (type) {
			case R_AARCH64_NONE:
				break;
			case R_AARCH64_CALL26:
			case R_AARCH64_JUMP26:
				if (d < -0x10000000LL || d >= 0x10000000LL)
					fprintf(stderr, "call26 out of range at %s+0x%llx\n",
						sec_name(g_sh[i].sh_info),
						(unsigned long long)ra[j].r_offset);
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

	/* qemu -cpu max implements `mrs Rt, sp_el0` but returns the emulator's
	 * own EL0 sp, not the fake current_task used by the harness.  Replace
	 * every such read with a PC-relative 64-bit literal load from a free
	 * gap 0x80000 past .text holding the address of g_fake_current. */
	{
		int text_idx = -1;
		uint64_t lit = g_base[1] + 0x80000;

		for (i = 0; i < g_nsh; i++)
			if (!strcmp(sec_name(i), ".text")) { text_idx = i; break; }
		if (text_idx >= 0) {
			uint32_t *t = (uint32_t *)g_img +
				(g_base[text_idx] - g_base[0]);
			uint64_t nw = g_sh[text_idx].sh_size / 4;
			uint64_t off;

			*(uint64_t *)(g_img + (lit - g_base[0])) =
				g_fake_current_addr;
			*(uint64_t *)(g_img + (lit + 8 - g_base[0])) =
				g_fake_fd_addr;
			for (off = 0; off < nw; off++) {
				uint32_t w = t[off];

				if ((w & 0xffffff00U) == 0xd5384100U) {
					uint64_t P = g_base[text_idx] + off * 4;
					int64_t d = (int64_t)(lit - P);

					t[off] = 0x58000000U |
						(((uint32_t)(d >> 2) & 0x7ffffU) << 5) |
						(w & 31);
				}
			}
			/* touch_read_pre_handler loads fd via `ldr x8, [x1]`
			 * (pt_regs); bind it to g_fake_fd directly. */
			if (t[0x24680 / 4] == 0xf9400028U) {
				int64_t d = (int64_t)(lit + 8 -
						      (g_base[text_idx] + 0x24680));

				t[0x24680 / 4] = 0x58000000U |
					(((uint32_t)(d >> 2) & 0x7ffffU) << 5) | 8;
			}
		}
	}

	/* ARMv8.1 PAC/BTI instructions are CFI baggage on the 4.9 A73 target;
	 * canonicalize them to NOPs so host QEMU PAC keys never affect control
	 * flow (autiasp on a PAC-less build would otherwise return 0). */
	{
		int text_idx = -1;
		uint64_t off;

		for (i = 0; i < g_nsh; i++)
			if (!strcmp(sec_name(i), ".text")) { text_idx = i; break; }
		if (text_idx >= 0) {
			uint32_t *t = (uint32_t *)g_img +
				(g_base[text_idx] - g_base[0]);
			uint64_t nw = g_sh[text_idx].sh_size / 4;

			for (off = 0; off < nw; off++) {
				uint32_t w = t[off];

				if (w == 0xd503233fU || w == 0xd50323bfU ||
				    w == 0xd503245fU || w == 0xd503249fU)
					t[off] = 0xd503201fU; /* nop */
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
