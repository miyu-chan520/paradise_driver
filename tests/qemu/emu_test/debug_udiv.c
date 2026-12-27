#include "emu_shim.h"
#include "emu_extract.h"

struct fake_current g_fake_current;
struct mm_struct g_fake_mm;
u64 g_arena_base, g_arena_len, g_fake_pte;

int main(void)
{
	struct pt_regs r;
	u32 words[] = { 0x9ac20820, 0x9ac20c20, 0x1ac20820 };
	int i, j;

	for (i = 0; i < 3; i++) {
		u32 insn = words[i];
		bool ok;

		memset(&r, 0, sizeof(r));
		for (j = 0; j < 31; j++)
			r.regs[j] = 0x1000 + j;
		r.regs[1] = 100;
		r.regs[2] = 7;
		r.pc = (u64)&insn;
		ok = bp_emulate(&r);
		printf("word=%08x ok=%d x0=%llx pc=%llx\n", insn, ok,
		       (unsigned long long)r.regs[0],
		       (unsigned long long)r.pc);
	}
	return 0;
}
