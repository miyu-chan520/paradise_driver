/* emu_shim.h - the kernel surface the extracted emulator needs, stood up in
 * user space so it can run under qemu-aarch64 next to native execution. */
#ifndef EMU_SHIM_H
#define EMU_SHIM_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

typedef uint8_t  u8;
typedef int8_t   s8;
typedef uint16_t u16;
typedef int16_t  s16;
typedef uint32_t u32;
typedef int32_t  s32;
typedef uint64_t u64;
typedef int64_t  s64;

#define __user

/* the slice of struct pt_regs the emulator touches */
struct pt_regs {
	u64 regs[31];
	u64 sp;
	u64 pc;
	u64 pstate;
};

static inline int user_mode(const struct pt_regs *r) { (void)r; return 1; }

/* instruction fetch and user copies: the arena is plain memory here */
static inline unsigned long __arch_copy_from_user(void *to, const void *from,
						  unsigned long n)
{
	memcpy(to, from, n);
	return 0;
}
static inline unsigned long __arch_copy_to_user(void *to, const void *from,
						unsigned long n)
{
	memcpy(to, from, n);
	return 0;
}

/* page-table stand-in for bp_user_ptep(): the harness registers one arena
 * page with the permission bits a test asks for. */
#define PAGE_SHIFT 12
#define PAGE_SIZE  (1UL << PAGE_SHIFT)
#define PAGE_MASK  (~(PAGE_SIZE - 1))
#ifndef PTE_RDONLY
#define PTE_RDONLY (1UL << 7)
#endif
#define READ_ONCE(x) (*(volatile __typeof__(x) *)&(x))
#define TASK_SIZE (1ULL << 48)
static inline void pagefault_disable(void) { }
static inline void pagefault_enable(void) { }
static inline u32 ror32(u32 v, unsigned int n)
{
	return (v >> (n & 31)) | (v << ((32 - (n & 31)) & 31));
}

struct mm_struct { int dummy; };
struct fake_current {
	struct mm_struct *mm;
	char comm[16];
};
extern struct fake_current g_fake_current;
extern struct mm_struct g_fake_mm;
#define current (&g_fake_current)

extern u64 g_arena_base;
extern u64 g_arena_len;
extern u64 g_fake_pte;

static inline u64 *walk_ptep(struct mm_struct *mm, u64 addr)
{
	(void)mm;
	if (addr < g_arena_base || addr >= g_arena_base + g_arena_len)
		return NULL;
	return &g_fake_pte;
}

#endif
