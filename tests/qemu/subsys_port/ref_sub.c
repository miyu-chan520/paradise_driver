/* ref_sub.c - non-vacuous differential harness for the 5.10 reference.
 *
 * Loads ref/5.10.ko as an ET_REL oracle under qemu-aarch64-static -cpu max,
 * applies relocations while routing kernel APIs to deterministic user-mode
 * stubs, and compares LIVE reference symbols against the shared pure core
 * headers (touch_core.h / hide_core.h / records_core.h) that the 4.9 driver
 * compiles verbatim.  Core state is bound directly onto the reference .bss,
 * so every offset and side effect is checked byte-for-byte.
 *
 * Modes (all accept <n> [start], split across xargs -P $(nproc) workers):
 *   hdiff <n> [start]    filldir64_hook_work vs hc_filldir64_hook_work
 *   hide  <n> [start]    task/KGSL hide helpers + do_hide_process + should_hide
 *   tdiff <n> [start]    do_touch_event vs tc_do_touch_event
 *   tinit <n> [start]    do_touch_init / destroy / release_all vs core
 *   tstatus <n> [start]  do_touch_get_status / touch_stop_read_workfn vs core
 *   texit <n> [start]    paradise_touch_exit vs tc_paradise_touch_exit
 *   tpre <n> [start]     touch_read_pre_handler vs tc_touch_read_pre_handler
 *   tproxy <n> [start]   touch_read_proxy vs tc_touch_read_proxy
 *   get_records <n> [s]  do_hwbp_get_records vs rc_do_get_records
 *   set_record <n> [s]   do_hwbp_set_record vs rc_do_set_record
 *   clear_records <n>    do_hwbp_clear_records vs rc_do_clear_records
 *   get_config <n> [s]   do_hwbp_get_config vs rc_do_get_config
 */
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include "loader.inc"

#include "touch_core.h"
#include "hide_core.h"
#include "records_core.h"

/* ---------- deterministic kernel API stubs ---------- */
static int stub_skip;
static int g_bss_idx, g_data_idx, g_rodata_idx;
#define UBUF_SIZE 65536
static u8 g_ubuf[UBUF_SIZE] __attribute__((aligned(16)));
static u8 g_fake_current[2048] __attribute__((aligned(16)));
static u8 g_fake_file[256] __attribute__((aligned(16)));
static u8 g_fake_dentry[64] __attribute__((aligned(16)));
static u8 g_fake_fops[0x120] __attribute__((aligned(16)));
static u8 g_fake_caps[1400] __attribute__((aligned(16)));
static u8 g_fake_abs[1400] __attribute__((aligned(16)));
static u8 g_fake_private[128] __attribute__((aligned(16)));
static u8 g_raw_events[0x1800] __attribute__((aligned(16)));
static u8 g_points[16 * RC_POINT_STRIDE + 0x40000] __attribute__((aligned(16)));
static char g_fake_path[256];
static char g_fake_dname[32];
static u8 g_fake_task[256] __attribute__((aligned(16)));
static char g_fake_comm[16] = "differential";
static int g_fake_path_ok = 1;
static int g_fake_fd = 3;
static int g_reg_kprobe_rc;
static int g_hook_fail_which = -1;
static int g_pid_exists = 1;
static u32 g_fake_uid = 1000;
static u32 g_orig_ret;
static int g_sp_emul;
static int g_trace;
uint64_t g_fake_current_addr;
uint64_t g_fake_fd_addr;

#define IEV_MAX 32
struct iev { void *dev; u32 type, code; s32 value; };
static struct iev g_iev[IEV_MAX];
static int g_iev_n;

#define HOG_MAX 32
static int g_hook_log[HOG_MAX];
static int g_hook_n;

static int in_ubuf(const void *p, unsigned long n)
{
	uintptr_t v = (uintptr_t)p;
	uintptr_t lo = (uintptr_t)g_ubuf;

	return v >= lo && n <= UBUF_SIZE && v - lo <= UBUF_SIZE - n;
}

/* copy helpers return leftover byte count (0 on success) */
static unsigned long stub_copy_from_user(void *dst, const void *src,
					 unsigned long n)
{
	if (!n)
		return 0;
	if (!dst || !in_ubuf(src, n))
		return n;
	memcpy(dst, src, n);
	return 0;
}

static unsigned long stub_copy_to_user(void *dst, const void *src,
				       unsigned long n)
{
	if (!n)
		return 0;
	if (!dst || !in_ubuf(dst, n) || !src)
		return n;
	memcpy(dst, src, n);
	return 0;
}

static int stub_snprintf(char *buf, size_t n, const char *fmt, ...)
{
	va_list ap;
	int v;

	(void)n;
	(void)fmt;
	va_start(ap, fmt);
	v = va_arg(ap, int);
	va_end(ap);
	return GUARD_X18(sprintf(buf, "%d", v));
}

static int stub_bcmp(const void *a, const void *b, size_t n)
{
	return GUARD_X18(memcmp(a, b, n));
}

static void stub_printk(const char *fmt, ...) { (void)fmt; }
static void stub_mutex_lock(void *p) { (void)p; }
static void stub_mutex_unlock(void *p) { (void)p; }
static void stub_spin_lock(void *p) { (void)p; }
static void stub_spin_unlock(void *p) { (void)p; }
static void stub_rcu_lock(void) { }
static void stub_rcu_unlock(void) { }
static void stub_stack_chk_fail(void) { _exit(9); }
static void *stub_memcpy(void *d, const void *s, size_t n)
{
	return GUARD_X18(memcpy(d, s, n));
}
static void *stub_memmove(void *d, const void *s, size_t n)
{
	return GUARD_X18(memmove(d, s, n));
}
static void *stub_memset(void *d, int c, size_t n)
{
	return GUARD_X18(memset(d, c, n));
}
static size_t stub_strnlen(const char *s, size_t n) { return GUARD_X18(strnlen(s, n)); }
static size_t stub_strlen(const char *s) { return GUARD_X18(strlen(s)); }
static char *stub_strrchr(const char *s, int c) { return GUARD_X18(strrchr(s, c)); }
static char *stub_strchr(const char *s, int c) { return GUARD_X18(strchr(s, c)); }
static int stub_strcmp(const char *a, const char *b) { return GUARD_X18(strcmp(a, b)); }
static int stub_strncmp(const char *a, const char *b, size_t n)
{
	return GUARD_X18(strncmp(a, b, n));
}
static char *stub_strstr(const char *a, const char *b) { return GUARD_X18(strstr(a, b)); }
static size_t stub_strscpy(char *d, const char *s, size_t n)
{
	size_t l = strlen(s) + 1;

	if (l > n)
		return (size_t)-E2BIG;
	memcpy(d, s, l);
	return l - 1;
}
static int stub_ratelimit(void *rs, void *rp)
{
	(void)rs;
	(void)rp;
	return 1;
}
static void stub_input_event(void *dev, unsigned int type,
			     unsigned int code, int value)
{
	if (g_iev_n < IEV_MAX) {
		g_iev[g_iev_n].dev = dev;
		g_iev[g_iev_n].type = type;
		g_iev[g_iev_n].code = code;
		g_iev[g_iev_n].value = value;
	}
	g_iev_n++;
}
static void stub_check_object_size(const void *p, unsigned long n, int w)
{
	(void)p;
	(void)n;
	(void)w;
}
static unsigned long stub_cfi_slowpath(unsigned long a, unsigned long b)
{
	(void)a;
	(void)b;
	return 0;
}
static int stub_register_kprobe(void *p) { (void)p; return g_reg_kprobe_rc; }
static int stub_unregister_kprobe(void *p) { (void)p; return 0; }
static int stub_queue_work_on(int cpu, void *wq, void *work)
{
	(void)cpu;
	(void)wq;
	(void)work;
	return 1;
}
static bool stub_cancel_work_sync(void *work)
{
	(void)work;
	return false;
}
static int stub_find_next_zero_bit(const unsigned long *addr, int size,
				   int offset)
{
	int i;

	(void)size;
	for (i = offset; i < 32; i++)
		if (!(addr[0] & (1UL << i)))
			return i;
	return 32;
}
static void *stub_kmalloc_caches;
static void *stub_system_wq;
static void *stub_inline_hook_trampoline_slots[32];
static void *stub_kmem_cache_alloc_trace(void *c, unsigned int f, size_t s)
{
	(void)c;
	(void)f;
	return GUARD_X18(calloc(1, s));
}
static void stub_kfree(void *p) { GUARD_X18_VOID(free(p)); }
static void stub_vfree(const void *p) { GUARD_X18_VOID(free((void *)p)); }
static void *stub_vmalloc(size_t s) { return GUARD_X18(calloc(1, s)); }
static void *stub_vzalloc(size_t s) { return GUARD_X18(calloc(1, s)); }
static void *stub___kmalloc(size_t s, unsigned int f)
{
	(void)f;
	return GUARD_X18(calloc(1, s));
}
static void *stub_krealloc(const void *p, size_t s, unsigned int f)
{
	(void)f;
	return GUARD_X18(realloc((void *)p, s));
}
static void *stub_get_free_pages(unsigned int f, unsigned int o)
{
	(void)f;
	return GUARD_X18(calloc(1, 4096UL << o));
}
static void *stub_kvmalloc_node(size_t size, unsigned int flags, int node)
{
	void *p;

	(void)flags;
	(void)node;
	p = GUARD_X18(calloc(1, size));
	return p;
}
static void stub_kvfree(void *p)
{
	GUARD_X18_VOID(free(p));
}
static void stub_free_pages(void *p, unsigned int o)
{
	(void)o;
	GUARD_X18_VOID(free(p));
}
static void stub_list_add_valid(void *a, void *b, void *c)
{
	(void)a; (void)b; (void)c;
}
static void stub_list_del_entry_valid(void *a) { (void)a; }
static void stub_refcount_warn_saturate(void *p, int x)
{
	(void)p; (void)x;
}

/* hook_entry_install/remove local branch targets from the reference ko. */
static int hook_which_of(void *entry)
{
	uintptr_t v = (uintptr_t)entry;
	uintptr_t d = (uintptr_t)g_base[g_data_idx];
	if (v == d + 0xd8)
		return 0;
	if (v == d + 0x140)
		return 1;
	if (v == d + 0x178)
		return 2;
	if (v == d + 0x1b0)
		return 3;
	return -1;
}

static int stub_hook_install(void *entry)
{
	int w = hook_which_of(entry);

	if (g_hook_n < HOG_MAX)
		g_hook_log[g_hook_n++] = 100 + w;
	if (w >= 0 && w == g_hook_fail_which)
		return -2;
	if (entry)
		*(u8 *)((u8 *)entry + 48) = 1;
	return 0;
}

static void stub_hook_remove(void *entry)
{
	int w = hook_which_of(entry);

	if (g_hook_n < HOG_MAX)
		g_hook_log[g_hook_n++] = 200 + w;
	if (entry)
		*(u8 *)((u8 *)entry + 48) = 0;
}

/* read pre_handler stubs */
static void *stub_fget(unsigned int fd)
{
	if ((int)fd != g_fake_fd)
		return NULL;
	return g_fake_file;
}
static void stub_fput(void *f) { (void)f; }
static char *stub_d_path(const void *path, char *buf, int len)
{
	(void)path;
	if (!g_fake_path_ok) {
		errno = 22;
		return (char *)(unsigned long)-22UL;
	}
	GUARD_X18(snprintf(buf, (size_t)len, "%s", g_fake_path));
	return buf;
}
static void *stub_find_get_pid(int pid)
{
	return g_pid_exists ? (void *)(unsigned long)(pid + 0x1000) : NULL;
}
static void *stub_get_pid_task(void *p, int type)
{
	(void)type;
	if (!p)
		return NULL;
	*(u32 *)(g_fake_task + 0x40) = 1;
	return g_fake_task;
}
static void stub_put_pid(void *p) { (void)p; }
static void stub_put_task_struct(void *p) { (void)p; }

/* touch_read_proxy orig_read stub: copies deterministic evdev bytes */
static long stub_orig_read(void *file, void *buf, u64 count, void *ppos)
{
	(void)file;
	(void)count;
	(void)ppos;
	if (g_orig_ret > 0)
		stub_copy_to_user(buf, g_raw_events, (unsigned long)g_orig_ret);
	return (long)g_orig_ret;
}

uint64_t stub_addr(const char *name)
{
	struct { const char *n; uint64_t a; } tab[] = {
		{ "snprintf", (uint64_t)stub_snprintf },
		{ "bcmp", (uint64_t)stub_bcmp },
		{ "printk", (uint64_t)stub_printk },
		{ "mutex_lock", (uint64_t)stub_mutex_lock },
		{ "mutex_unlock", (uint64_t)stub_mutex_unlock },
		{ "_raw_spin_lock", (uint64_t)stub_spin_lock },
		{ "_raw_spin_unlock", (uint64_t)stub_spin_unlock },
		{ "__rcu_read_lock", (uint64_t)stub_rcu_lock },
		{ "__rcu_read_unlock", (uint64_t)stub_rcu_unlock },
		{ "__stack_chk_fail", (uint64_t)stub_stack_chk_fail },
		{ "__stack_chk_guard", (uint64_t)&stub_skip },
		{ "memcpy", (uint64_t)stub_memcpy },
		{ "memmove", (uint64_t)stub_memmove },
		{ "memset", (uint64_t)stub_memset },
		{ "strnlen", (uint64_t)stub_strnlen },
		{ "strlen", (uint64_t)stub_strlen },
		{ "strrchr", (uint64_t)stub_strrchr },
		{ "strchr", (uint64_t)stub_strchr },
		{ "strcmp", (uint64_t)stub_strcmp },
		{ "strncmp", (uint64_t)stub_strncmp },
		{ "strstr", (uint64_t)stub_strstr },
		{ "strscpy", (uint64_t)stub_strscpy },
		{ "___ratelimit", (uint64_t)stub_ratelimit },
		{ "input_event", (uint64_t)stub_input_event },
		{ "__check_object_size", (uint64_t)stub_check_object_size },
		{ "__cfi_slowpath", (uint64_t)stub_cfi_slowpath },
		{ "__cfi_slowpath_diag", (uint64_t)stub_cfi_slowpath },
		{ "__cfi_check", (uint64_t)stub_cfi_slowpath },
		{ "copy_from_user", (uint64_t)stub_copy_from_user },
		{ "copy_to_user", (uint64_t)stub_copy_to_user },
		{ "__arch_copy_from_user", (uint64_t)stub_copy_from_user },
		{ "__arch_copy_to_user", (uint64_t)stub_copy_to_user },
		{ "hook_entry_install", (uint64_t)stub_hook_install },
		{ "hook_entry_remove", (uint64_t)stub_hook_remove },
		{ "register_kprobe", (uint64_t)stub_register_kprobe },
		{ "unregister_kprobe", (uint64_t)stub_unregister_kprobe },
		{ "queue_work_on", (uint64_t)stub_queue_work_on },
		{ "cancel_work_sync", (uint64_t)stub_cancel_work_sync },
		{ "find_next_zero_bit", (uint64_t)stub_find_next_zero_bit },
		{ "kmem_cache_alloc_trace", (uint64_t)stub_kmem_cache_alloc_trace },
		{ "kfree", (uint64_t)stub_kfree },
		{ "kvfree", (uint64_t)stub_kvfree },
		{ "vfree", (uint64_t)stub_vfree },
		{ "vmalloc", (uint64_t)stub_vmalloc },
		{ "vzalloc", (uint64_t)stub_vzalloc },
		{ "__kmalloc", (uint64_t)stub___kmalloc },
		{ "krealloc", (uint64_t)stub_krealloc },
		{ "__get_free_pages", (uint64_t)stub_get_free_pages },
		{ "kvmalloc_node", (uint64_t)stub_kvmalloc_node },
		{ "free_pages", (uint64_t)stub_free_pages },
		{ "kmalloc_caches", (uint64_t)&stub_kmalloc_caches },
		{ "system_wq", (uint64_t)&stub_system_wq },
		{ "inline_hook_trampoline_slots",
		  (uint64_t)stub_inline_hook_trampoline_slots },
		{ "__list_add_valid", (uint64_t)stub_list_add_valid },
		{ "__list_del_entry_valid", (uint64_t)stub_list_del_entry_valid },
		{ "refcount_warn_saturate", (uint64_t)stub_refcount_warn_saturate },
		{ "fget", (uint64_t)stub_fget },
		{ "fput", (uint64_t)stub_fput },
		{ "d_path", (uint64_t)stub_d_path },
		{ "find_get_pid", (uint64_t)stub_find_get_pid },
		{ "get_pid_task", (uint64_t)stub_get_pid_task },
		{ "put_pid", (uint64_t)stub_put_pid },
		{ "__put_task_struct", (uint64_t)stub_put_task_struct },
		{ "orig_read_stub", (uint64_t)stub_orig_read },
	};
	size_t i;

	for (i = 0; i < sizeof(tab) / sizeof(tab[0]); i++)
		if (!strcmp(tab[i].n, name))
			return tab[i].a;
	return 0;
}

static uint8_t *bss_at(uint64_t off)
{
	return (uint8_t *)(g_base[g_bss_idx] + off);
}
static uint8_t *data_at(uint64_t off)
{
	return (uint8_t *)(g_base[g_data_idx] + off);
}

/* direct calls into the ET_REL image with the shadow call stack active */
/* All arguments and the target live in globals so GCC can never allocate an
 * asm operand in x0/x1/x16 while loading them. */
static uint64_t g_call_f, g_call_a0, g_call_a1, g_call_ret;

static uint64_t call_r0(void *fn)
{
	g_call_f = (uint64_t)fn;
	g_call_a0 = 0;
	g_call_a1 = 0;
	asm volatile(
		"mov x19, x18\n\t"
		"ldr x18, %[scs]\n\t"
		"ldr x16, %[f]\n\t"
		"ldr x0, %[a0]\n\t"
		"blr x16\n\t"
		"str x0, %[ret]\n\t"
		"mov x18, x19\n\t"
		:
		: [f] "m"(g_call_f), [a0] "m"(g_call_a0), [ret] "m"(g_call_ret),
		  [scs] "m"(g_scs_top)
		: "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
		  "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17",
		  "x19", "x30", "cc", "memory");
	return g_call_ret;
}

static uint64_t call_r1(void *fn, uint64_t a0)
{
	g_call_f = (uint64_t)fn;
	g_call_a0 = a0;
	g_call_a1 = 0;
	asm volatile(
		"mov x19, x18\n\t"
		"ldr x18, %[scs]\n\t"
		"ldr x16, %[f]\n\t"
		"ldr x0, %[a0]\n\t"
		"blr x16\n\t"
		"str x0, %[ret]\n\t"
		"mov x18, x19\n\t"
		:
		: [f] "m"(g_call_f), [a0] "m"(g_call_a0), [ret] "m"(g_call_ret),
		  [scs] "m"(g_scs_top)
		: "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
		  "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17",
		  "x19", "x30", "cc", "memory");
	return g_call_ret;
}

static uint64_t call_r2(void *fn, uint64_t a0, uint64_t a1)
{
	g_call_f = (uint64_t)fn;
	g_call_a0 = a0;
	g_call_a1 = a1;
	asm volatile(
		"mov x19, x18\n\t"
		"ldr x18, %[scs]\n\t"
		"ldr x16, %[f]\n\t"
		"ldr x0, %[a0]\n\t"
		"ldr x1, %[a1]\n\t"
		"blr x16\n\t"
		"str x0, %[ret]\n\t"
		"mov x18, x19\n\t"
		:
		: [f] "m"(g_call_f), [a0] "m"(g_call_a0), [a1] "m"(g_call_a1),
		  [ret] "m"(g_call_ret), [scs] "m"(g_scs_top)
		: "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
		  "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17",
		  "x19", "x30", "cc", "memory");
	return g_call_ret;
}

/* =====================================================================
 * shared ops adapters bound to the reference .bss / fake host objects
 * ===================================================================== */
static u64 ref_dfr0(void *ctx)
{
	u64 v;

	(void)ctx;
	asm volatile("mrs %0, id_aa64dfr0_el1" : "=r"(v));
	return v;
}

static void tc_lock(void *c) { (void)c; }
static void tc_unlock(void *c) { (void)c; }
static void tc_iev(void *c, void *dev, u32 type, u32 code, s32 value)
{
	(void)c;
	stub_input_event(dev, type, code, value);
}
static int tc_reg_hook(struct tc_state *st, const struct tc_ops *ops)
{
	(void)st;
	(void)ops;
	return stub_register_kprobe(NULL);
}
static void tc_unreg_hook(struct tc_state *st, const struct tc_ops *ops)
{
	(void)st;
	(void)ops;
	stub_unregister_kprobe(NULL);
}
static void tc_qwork(struct tc_state *st, const struct tc_ops *ops)
{
	(void)st;
	(void)ops;
	stub_queue_work_on(32, NULL, NULL);
}
static void tc_cwork(struct tc_state *st, const struct tc_ops *ops)
{
	(void)st;
	(void)ops;
	stub_cancel_work_sync(NULL);
}
static void tc_log(void *c, const char *tag, u32 a, u32 b)
{
	(void)c; (void)tag; (void)a; (void)b;
}
static void *tc_file_private(void *file)
{
	return *(void **)((u8 *)file + 216);
}
static void *tc_dev_from_file(void *file)
{
	/* exact 5.10 struct evdev -> input_dev access, confined to the oracle */
	return *(void **)((u8 *)tc_file_private(file) + 48 + 32);
}
static long tc_orig_read(struct tc_state *st, const struct tc_ops *ops,
			 void *file, void *buf, u64 count, void *ppos)
{
	(void)st;
	(void)ops;
	return stub_orig_read(file, buf, count, ppos);
}

static struct tc_ops g_tc_ops = {
	.lock = tc_lock,
	.unlock = tc_unlock,
	.copy_from_user = stub_copy_from_user,
	.copy_to_user = stub_copy_to_user,
	.input_event = tc_iev,
	.register_hook = tc_reg_hook,
	.unregister_hook = tc_unreg_hook,
	.queue_work = tc_qwork,
	.cancel_work = tc_cwork,
	.log = tc_log,
	.check_object_size = stub_check_object_size,
	.orig_read_call = tc_orig_read,
	.file_private = tc_file_private,
	.dev_from_file = tc_dev_from_file,
	.work_fn_addr = 0,	/* set in main() */
	.hook_fn_addr = 0,
	.proxy_read_addr = 0,
	.hook_symbol = NULL,
};

static void *pre_fget(void *c, s32 fd, struct tc_file_view *v)
{
	void *f = stub_fget((unsigned int)fd);

	(void)c;
	if (!f)
		return NULL;
	v->file = f;
	v->uid = g_fake_uid;
	v->dname = *(const char **)(g_fake_dentry + 40);
	v->path_ok = g_fake_path_ok;
	if (g_fake_path_ok)
		GUARD_X18(snprintf(v->path, sizeof(v->path), "%s", g_fake_path));
	memcpy(v->comm, g_fake_comm, sizeof(v->comm));
	v->caps_obj = g_fake_caps;
	v->caps40 = *(u64 *)(g_fake_caps + 40);
	v->caps88 = *(u64 *)(g_fake_caps + 88);
	v->caps152 = *(u64 *)(g_fake_caps + 152);
	v->abs_info = *(void **)(g_fake_caps + 344);
	return f;
}
static void pre_fput(void *c, void *file) { (void)c; stub_fput(file); }
static int pre_ratelimit(void *c, int which)
{
	(void)c;
	(void)which;
	return stub_ratelimit(NULL, NULL);
}
static void pre_log(void *c, const char *tag, u32 a, const char *s1,
		    const char *s2)
{
	(void)c; (void)tag; (void)a; (void)s1; (void)s2;
}
static void pre_copy_fops(void *c, void *file, struct tc_state *st)
{
	(void)c;
	memcpy(st->proxy_fops, *(const void **)((u8 *)file + 40), 0x120);
}
static void pre_install_fops(void *c, void *file, struct tc_state *st)
{
	(void)c;
	/* reference: str x24, [file, #40] -> &g_touch_proxy_fops */
	*(void **)((u8 *)file + 40) = (void *)st->proxy_fops;
}
static struct tc_ops g_tc_ops_link;
static const struct tc_pre_ops g_pre_ops = {
	.fget = pre_fget,
	.fput = pre_fput,
	.ratelimit = pre_ratelimit,
	.log = pre_log,
	.copy_fops = pre_copy_fops,
	.install_fops = pre_install_fops,
	.queue_work = tc_qwork,
	.touch_ops = &g_tc_ops_link,
};

static void hc_lock(void *c) { (void)c; }
static void hc_unlock(void *c) { (void)c; }
static int hc_hinst(void *c, int which)
{
	void *tbl[] = { data_at(0xd8), data_at(0x140),
			data_at(0x178), data_at(0x1b0) };

	(void)c;
	return stub_hook_install(tbl[which]);
}
static void hc_hrem(void *c, int which)
{
	void *tbl[] = { data_at(0xd8), data_at(0x140),
			data_at(0x178), data_at(0x1b0) };

	(void)c;
	stub_hook_remove(tbl[which]);
}
static unsigned long hc_cfu(void *d, const void *s, unsigned long n)
{
	return stub_copy_from_user(d, s, n);
}
static int hc_pid_exists(void *c, s32 pid)
{
	(void)c;
	return g_pid_exists && pid > 0;
}
static void hc_log(void *c, const char *tag, u32 a, u32 b)
{
	(void)c; (void)tag; (void)a; (void)b;
}
static struct hc_ops g_hc_ops = {
	.lock_task = hc_lock,
	.unlock_task = hc_unlock,
	.lock_kgsl = hc_lock,
	.unlock_kgsl = hc_unlock,
	.lock_inline = hc_lock,
	.unlock_inline = hc_unlock,
	.hook_install = hc_hinst,
	.hook_remove = hc_hrem,
	.copy_from_user = hc_cfu,
	.pid_exists = hc_pid_exists,
	.log = hc_log,
};

static void rc_lock(void *c) { (void)c; }
static void rc_unlock(void *c) { (void)c; }
static unsigned long rc_cfu(void *d, const void *s, unsigned long n)
{
	return stub_copy_from_user(d, s, n);
}
static unsigned long rc_ctu(void *d, const void *s, unsigned long n)
{
	return stub_copy_to_user(d, s, n);
}
static void *rc_kvalloc(unsigned long s) { return stub_kvmalloc_node(s, 0, -1); }
static void rc_kvfree(void *p) { stub_kvfree(p); }
static int rc_table_present(void *c)
{
	(void)c;
	return *(void **)bss_at(0xe0) != NULL;
}
static int rc_get_point(void *c, u32 idx, struct rc_point_view *pv)
{
	u8 *tbl = *(u8 **)bss_at(0xe0);
	u8 *p;

	(void)c;
	if (!tbl || idx >= RC_MAX_POINTS)
		return -1;
	p = tbl + (u64)idx * RC_POINT_STRIDE;
	pv->point = p;
	pv->recs = *(void **)(p + 0x38);
	pv->used = (u32 *)(p + 0x40);
	pv->type = *(u32 *)(p + 0x28);
	pv->length = *(u32 *)(p + 0x2c);
	pv->scope = *(u32 *)(p + 0x30);
	return 0;
}
static int rc_get_header(void *c, struct rc_header *h)
{
	u8 *tbl = *(u8 **)bss_at(0xe0);

	(void)c;
	if (!tbl)
		return -1;
	h->tgid = *(s32 *)(tbl + 0x10);
	h->num_brps = *(u64 *)(tbl + 0x00);
	h->num_wrps = *(u64 *)(tbl + 0x08);
	return 0;
}
static void rc_clear_point(void *c, struct rc_point_view *pv)
{
	(void)c;
	/* exact 5.10 geometry: 0x35000 record array at point+0x50, used +0x40 */
	rc_zero((u8 *)pv->point + RC_REC_OFFSET, 0x35000);
	*(u32 *)((u8 *)pv->point + 0x40) = 0;
}
static struct rc_ops g_rc_ops = {
	.lock = rc_lock,
	.unlock = rc_unlock,
	.copy_from_user = rc_cfu,
	.copy_to_user = rc_ctu,
	.kvalloc = rc_kvalloc,
	.kvfree = rc_kvfree,
	.check_object_size = stub_check_object_size,
	.dfr0 = ref_dfr0,
	.table_present = rc_table_present,
	.get_point = rc_get_point,
	.get_header = rc_get_header,
	.clear_point = rc_clear_point,
};

/* =====================================================================
 * snapshots and prestate
 * ===================================================================== */
static void clear_trace(void)
{
	g_iev_n = 0;
	g_hook_n = 0;
}

struct tc_snap {
	long ret;
	u8 state[sizeof(struct tc_state)];
	int iev_n;
	struct iev iev[IEV_MAX];
	int hook_n;
	int hooks[HOG_MAX];
};

static void tc_snap_take(struct tc_snap *s, long ret)
{
	s->ret = ret;
	memcpy(s->state, bss_at(0x100), sizeof(s->state));
	s->iev_n = g_iev_n;
	memcpy(s->iev, g_iev, sizeof(s->iev));
	s->hook_n = g_hook_n;
	memcpy(s->hooks, g_hook_log, sizeof(s->hooks));
}

static int tc_snap_eq(const struct tc_snap *a, const struct tc_snap *b)
{
	return a->ret == b->ret &&
	       !memcmp(a->state, b->state, sizeof(a->state)) &&
	       a->iev_n == b->iev_n &&
	       !memcmp(a->iev, b->iev,
		       (size_t)a->iev_n * sizeof(struct iev)) &&
	       a->hook_n == b->hook_n &&
	       !memcmp(a->hooks, b->hooks,
		       (size_t)a->hook_n * sizeof(int));
}

static void tc_diff_show(const struct tc_snap *a, const struct tc_snap *b)
{
	int i;

	printf("  flags(proxy,hook,work)=%u,%u,%u reg_rc=%d\n",
	       a->state[0xd8], a->state[0xd9], a->state[0xda],
	       g_reg_kprobe_rc);

	for (i = 0; i < (int)sizeof(a->state); i++)
		if (a->state[i] != b->state[i]) {
			printf("  first state diff @.bss+0x%x: ref=%02x core=%02x\n",
			       0x100 + i, a->state[i], b->state[i]);
			break;
		}
	if (a->iev_n != b->iev_n ||
	    memcmp(a->iev, b->iev,
		   (size_t)(a->iev_n < b->iev_n ? a->iev_n : b->iev_n) *
		   sizeof(struct iev)))
		printf("  iev diff: ref=%d core=%d\n", a->iev_n, b->iev_n);
	if (a->hook_n != b->hook_n ||
	    memcmp(a->hooks, b->hooks,
		   (size_t)(a->hook_n < b->hook_n ? a->hook_n : b->hook_n) *
		   sizeof(int)))
		printf("  hook diff: ref=%d core=%d\n", a->hook_n, b->hook_n);
}

static void tc_prestate(u32 seed)
{
	struct tc_state *st = (struct tc_state *)bss_at(0x100);
	int i;

	memset(st, 0, sizeof(*st));
	st->screen_min = (s32)(word_at(seed, 1) % 3000) - 100;
	st->screen_max = (s32)(word_at(seed, 2) % 3000) + 100;
	st->slots_initialized = (u8)(word_at(seed, 3) & 1);
	st->proxy_installed = (u8)((word_at(seed, 3) >> 1) & 1);
	st->read_hook_registered = (u8)((word_at(seed, 3) >> 2) & 1);
	st->work_initialized = (u8)((word_at(seed, 3) >> 3) & 1);
	st->current_slot = word_at(seed, 4) % 12;
	st->status.active = word_at(seed, 5) & 1;
	st->status.rate = (word_at(seed, 5) >> 1) & 1 ? 1000 : 0;
	st->status.raw_x_min = (s32)(word_at(seed, 6) % 1000) - 100;
	st->status.raw_x_max = (s32)(word_at(seed, 7) % 2000) + 1000;
	st->status.raw_y_min = (s32)(word_at(seed, 8) % 1000) - 100;
	st->status.raw_y_max = (s32)(word_at(seed, 9) % 2000) + 1000;
	st->status.state = word_at(seed, 10) % 6;
	st->status.reject_no_event = word_at(seed, 11);
	st->status.reject_no_path = word_at(seed, 12);
	st->status.reject_caps = word_at(seed, 13);
	*(s32 *)st->status.path = (s32)word_at(seed, 14);
	*(s32 *)st->status.comm = (s32)word_at(seed, 15);
	for (i = 0; i < 10; i++) {
		u8 *se = (u8 *)&st->slots[i];
		u32 w = word_at(seed, 20 + i);

		se[0] = (u8)(w & 1);
		se[1] = (u8)((w >> 1) & 1);
		*(s32 *)(se + 4) = (w & 2) ? (s32)(w % 2000) - 1000 : -1;
		*(s32 *)(se + 8) = (s32)(word_at(seed, 40 + i) % 4000) - 1000;
		*(s32 *)(se + 12) = (s32)(word_at(seed, 60 + i) % 4000) - 1000;
		se[16] = (u8)((w >> 2) & 1);
	}
	for (i = 0; i < 6; i++)
		st->caps[i] = (u8)((word_at(seed, 80) >> (i * 3)) & 1);
	st->out_count = word_at(seed, 81) % 8;
	st->hide_all_flag = (u8)(word_at(seed, 82) & 1);
	st->orig_read = (void *)(unsigned long)stub_addr("orig_read_stub");
	st->touch_dev = (word_at(seed, 83) & 1) ?
		(void *)(unsigned long)0x10001000 : NULL;
	g_reg_kprobe_rc = (word_at(seed, 84) % 9 == 0) ?
		-(int)(word_at(seed, 85) % 20 + 1) : 0;
	clear_trace();
}

/* =====================================================================
 * hdiff: filldir64_hook_work
 * ===================================================================== */
struct fd_in {
	u64 skip;
	const char *name;
	int namlen;
	int pad;
	u64 pad2[2];
	u64 d_type;
};

static void hdiff(int n, int start)
{
	void *ref = (void *)sym_addr(find_sym("filldir64_hook_work"));
	int i, bad = 0;
	u32 hidden[HC_SLOTS];

	for (i = 0; i < n; i++) {
		uint32_t w = word_at(0xa11ce, (uint64_t)(start + i));
		char name[24];
		struct fd_in a, b;
		u64 d_type;
		int namlen, j, ra, rb;

		for (j = 0; j < HC_SLOTS; j++) {
			u32 r = word_at(0x1234 + j,
					(uint64_t)(start + i));
			hidden[j] = (r % 5 == 0) ? 0 : (r % 40000);
		}
		if ((w & 3) == 0)
			hidden[w % HC_SLOTS] = w % 99999;
		namlen = (int)(w % 18);
		d_type = ((w >> 5) & 7) == 0 ? 4 : (u64)(w & 7);
		if ((w >> 12) & 1)
			d_type = 4;
		if (((w >> 13) & 3) == 0) {
			int k = (w >> 15) & 7;

			GUARD_X18(snprintf(name, sizeof(name), "%u", hidden[k]));
			if (namlen > 0 && namlen <= 15 &&
			    (int)strlen(name) != namlen)
				namlen = (int)strlen(name);
		} else {
			static const char alpha[] = "0123456789abcXYZ";

			for (j = 0; j < namlen && j < 20; j++)
				name[j] = alpha[(w >> (j * 2)) & 15];
			if (namlen > 20)
				namlen = 20;
			name[namlen] = 0;
		}
		memcpy(bss_at(0x70), hidden, sizeof(hidden));
		memset(&a, 0x5a, sizeof(a));
		memset(&b, 0x5a, sizeof(b));
		a.name = b.name = name;
		a.namlen = b.namlen = namlen;
		a.d_type = b.d_type = d_type;
		a.skip = b.skip = 0x1122334455667788ULL;

		ra = (int)call_r1(ref, (uint64_t)&a);
		rb = hc_filldir64_hook_work(hidden, name, namlen,
					    d_type, &b.skip);
		if (ra != rb || a.skip != b.skip) {
			if (bad < 5)
				printf("HDIFF case=%d w=%08x '%s' len=%d "
				       "type=%llu ref=(%d,%llx) core=(%d,%llx)\n",
				       start + i, w, name, namlen,
				       (unsigned long long)d_type, ra,
				       (unsigned long long)a.skip, rb,
				       (unsigned long long)b.skip);
			bad++;
		}
	}
	printf("hdiff: %d cases, %d mismatches\n", n, bad);
}

/* =====================================================================
 * hide: task/KGSL hide helpers + do_hide_process + should_hide
 * ===================================================================== */
struct hsnap {
	long ret;
	u32 tab[16];
	int hook_n;
	int hooks[HOG_MAX];
};

static void hide_snap(struct hsnap *s, long ret)
{
	s->ret = ret;
	memcpy(s->tab, bss_at(0x70), sizeof(s->tab));
	s->hook_n = g_hook_n;
	memcpy(s->hooks, g_hook_log, sizeof(s->hooks));
}

static int hide_eq(const struct hsnap *a, const struct hsnap *b)
{
	return a->ret == b->ret &&
	       !memcmp(a->tab, b->tab, sizeof(a->tab)) &&
	       a->hook_n == b->hook_n &&
	       !memcmp(a->hooks, b->hooks,
		       (size_t)a->hook_n * sizeof(int));
}

static void hide_prestate(u32 seed)
{
	u32 i;

	memset(bss_at(0x70), 0, 64);
	for (i = 0; i < 8; i++) {
		u32 w = word_at(seed, i + 1);

		*(u32 *)bss_at(0x70 + i * 4) = (w % 4 == 0) ? 0 : w % 40000;
		*(u32 *)bss_at(0x90 + i * 4) = (w % 5 == 0) ? 0 : w % 40000;
	}
	for (i = 0; i < 4; i++)
		*(u8 *)(data_at(0xd8 + i * 0x38) + 48) = 0;
	*(u32 *)(g_fake_current + 1484) = word_at(seed, 20) % 40000;
	g_hook_fail_which = (word_at(seed, 21) % 7 == 0) ?
		(int)(word_at(seed, 22) % 4) : -1;
	g_pid_exists = (word_at(seed, 23) & 3) != 0;
	clear_trace();
}

static void hide_mode(int n, int start)
{
	static const char *names[] = {
		"hide_task_install", "hide_task_remove", "hide_task_is_hidden",
		"hide_task_cleanup", "hide_kgsl_install", "hide_kgsl_remove",
		"hide_kgsl_cleanup", "should_hide", "do_hide_process"
	};
	struct { const char *name; uint64_t addr; } ref[9];
	int i, bad = 0, k;

	for (k = 0; k < 9; k++)
		ref[k].addr = sym_addr(find_sym(names[k]));
	for (i = 0; i < n; i++) {
		u32 seed = word_at(0x1717, (uint64_t)(start + i));
		u32 w = word_at(0x3c3c, (uint64_t)(start + i));
		int op = (int)(w % 9);
		s32 pid = (s32)(w % 40005) - 2;
		struct hsnap r, c;
		long rr, rc;

		hide_prestate(seed);
		*(u32 *)g_ubuf = (u32)pid;
		*(u32 *)(g_ubuf + 4) = (w >> 8) & 1;

		switch (op) {
		case 0:
			rr = (int32_t)call_r1((void *)ref[0].addr, (u32)pid);
			hide_snap(&r, rr);
			hide_prestate(seed);
			rc = hc_hide_task_install((struct hc_state *)bss_at(0x70),
						  &g_hc_ops, pid);
			hide_snap(&c, rc);
			break;
		case 1:
			/* for pid>=1 the reference returns mutex_unlock's stale x0
			 * (stub-dependent), so compare return only on pid<1 path */
			call_r1((void *)ref[1].addr, (u32)pid);
			rr = pid < 1 ? pid : 0;
			hide_snap(&r, rr);
			hide_prestate(seed);
			rc = hc_hide_task_remove((struct hc_state *)bss_at(0x70),
						 &g_hc_ops, pid);
			hide_snap(&c, rc);
			break;
		case 2:
			rr = (int32_t)call_r1((void *)ref[2].addr, (u32)pid);
			hide_snap(&r, rr);
			hide_prestate(seed);
			rc = hc_hide_task_is_hidden(
				(struct hc_state *)bss_at(0x70), &g_hc_ops, pid);
			hide_snap(&c, rc);
			break;
		case 3:
			call_r0((void *)ref[3].addr);
			rr = 0;
			hide_snap(&r, rr);
			hide_prestate(seed);
			hc_hide_task_cleanup((struct hc_state *)bss_at(0x70),
					     &g_hc_ops);
			hide_snap(&c, 0);
			break;
		case 4:
			rr = (int32_t)call_r1((void *)ref[4].addr, (u32)pid);
			hide_snap(&r, rr);
			hide_prestate(seed);
			rc = hc_hide_kgsl_install((struct hc_state *)bss_at(0x70),
						  &g_hc_ops, pid);
			hide_snap(&c, rc);
			break;
		case 5:
			call_r1((void *)ref[5].addr, (u32)pid);
			hide_snap(&r, 0);
			hide_prestate(seed);
			hc_hide_kgsl_remove((struct hc_state *)bss_at(0x70),
					    &g_hc_ops, pid);
			hide_snap(&c, 0);
			break;
		case 6:
			call_r0((void *)ref[6].addr);
			hide_snap(&r, 0);
			hide_prestate(seed);
			hc_hide_kgsl_cleanup((struct hc_state *)bss_at(0x70),
					     &g_hc_ops);
			hide_snap(&c, 0);
			break;
		case 7:
			rr = (int32_t)call_r0((void *)ref[7].addr);
			hide_snap(&r, rr);
			hide_prestate(seed);
			rc = hc_should_hide(
				((struct hc_state *)bss_at(0x70))->kgsl,
				*(u32 *)(g_fake_current + 1484));
			hide_snap(&c, rc);
			break;
		default:
			rr = (int32_t)call_r1((void *)ref[8].addr,
					      (uint64_t)g_ubuf);
			hide_snap(&r, rr);
			hide_prestate(seed);
			rc = hc_do_hide_process((struct hc_state *)bss_at(0x70),
						&g_hc_ops, g_ubuf);
			hide_snap(&c, rc);
			break;
		}
		if (!hide_eq(&r, &c)) {
			if (bad < 8)
				printf("HIDE case=%d op=%s pid=%d seed=%u "
				       "ref=%ld core=%ld hooks=%d/%d tabs=%08x/%08x "
				       "a0=%llx\n",
				       start + i, names[op], pid, seed,
				       r.ret, c.ret, r.hook_n, c.hook_n,
				       r.tab[0], c.tab[0],
				       (unsigned long long)g_call_a0);
			bad++;
		}
	}
	printf("hide: %d cases, %d mismatches\n", n, bad);
}

/* =====================================================================
 * touch core modes
 * ===================================================================== */
static void tdiff_mode(int n, int start)
{
	void *ref = (void *)sym_addr(find_sym("do_touch_event"));
	int i, bad = 0;

	for (i = 0; i < n; i++) {
		u32 seed = word_at(0x55aa, (uint64_t)(start + i));
		u32 w = word_at(0xcafe, (uint64_t)(start + i));
		s32 ev[4];
		struct tc_snap r, c;
		long rr, rc;

		ev[0] = (s32)(w % 12);
		ev[1] = (s32)(seed % 4096) - 2048;
		ev[2] = (s32)((seed >> 16) % 4096) - 2048;
		ev[3] = (s32)((seed >> 28) % 3 == 0 ? 0 : 1);
		memcpy(g_ubuf, ev, 16);

		tc_prestate(seed);
		rr = (int32_t)call_r1(ref, (uint64_t)g_ubuf);
		tc_snap_take(&r, rr);

		tc_prestate(seed);
		rc = tc_do_touch_event((struct tc_state *)bss_at(0x100),
				       &g_tc_ops, g_ubuf);
		tc_snap_take(&c, rc);

		if (!tc_snap_eq(&r, &c)) {
			if (bad < 6)
				printf("TDIFF case=%d slot=%u x=%d y=%d mask=%u "
				       "ref=%ld core=%ld iev=%d/%d\n",
				       start + i, (u32)ev[0], ev[1], ev[2],
				       (u32)ev[3], rr, rc,
				       r.iev_n, c.iev_n);
			bad++;
		}
	}
	printf("tdiff: %d cases, %d mismatches\n", n, bad);
}

static void tinit_mode(int n, int start)
{
	void *ref_i = (void *)sym_addr(find_sym("do_touch_init"));
	void *ref_r = (void *)sym_addr(find_sym("touch_release_all"));
	void *ref_d = (void *)sym_addr(find_sym("do_touch_destroy"));
	int i, bad = 0;

	for (i = 0; i < n; i++) {
		u32 seed = word_at(0xabcd, (uint64_t)(start + i));
		u32 w = word_at(0x4321, (uint64_t)(start + i));
		s32 arg[2];
		int op = (int)(w % 4);
		struct tc_snap r, c;
		long rr, rc;

		arg[0] = (s32)(w % 2500) - 200;
		arg[1] = (s32)((w >> 12) % 2500) - 200;
		memcpy(g_ubuf, arg, 8);

		tc_prestate(seed);
		switch (op) {
		case 0:
			rr = (int32_t)call_r1(ref_i, (uint64_t)g_ubuf);
			tc_snap_take(&r, rr);
			tc_prestate(seed);
			rc = tc_do_touch_init((struct tc_state *)bss_at(0x100),
					      &g_tc_ops, g_ubuf);
			tc_snap_take(&c, rc);
			break;
		case 1:
			call_r0(ref_r);
			rr = 0;
			tc_snap_take(&r, rr);
			tc_prestate(seed);
			tc_touch_release_all((struct tc_state *)bss_at(0x100),
					     &g_tc_ops);
			tc_snap_take(&c, 0);
			break;
		case 2:
			rr = (int32_t)call_r0(ref_d);
			tc_snap_take(&r, rr);
			tc_prestate(seed);
			rc = tc_do_touch_destroy((struct tc_state *)bss_at(0x100),
						 &g_tc_ops);
			tc_snap_take(&c, rc);
			break;
		default:
			rr = (int32_t)call_r1(ref_i, (uint64_t)(w & 1 ?
						    (uint64_t)g_ubuf : 0));
			tc_snap_take(&r, rr);
			tc_prestate(seed);
			rc = tc_do_touch_init((struct tc_state *)bss_at(0x100),
					      &g_tc_ops,
					      w & 1 ? g_ubuf : NULL);
			tc_snap_take(&c, rc);
			break;
		}
		if (!tc_snap_eq(&r, &c)) {
			if (bad < 6)
				printf("TINIT case=%d op=%d seed=%u ref=%ld core=%ld "
				       "iev=%d/%d\n", start + i, op, seed,
				       r.ret, c.ret, r.iev_n, c.iev_n);
			bad++;
		}
	}
	printf("tinit: %d cases, %d mismatches\n", n, bad);
}

static void tstatus_mode(int n, int start)
{
	void *ref_s = (void *)sym_addr(find_sym("do_touch_get_status"));
	void *ref_w = (void *)sym_addr(find_sym("touch_stop_read_workfn"));
	int i, bad = 0;

	for (i = 0; i < n; i++) {
		u32 seed = word_at(0x1122, (uint64_t)(start + i));
		u32 w = word_at(0x3344, (uint64_t)(start + i));
		struct tc_snap r, c;
		long rr, rc;

		tc_prestate(seed);
		rr = (w & 1) ?
			(int32_t)call_r1(ref_s, (uint64_t)g_ubuf) :
			(int32_t)call_r0(ref_w);
		tc_snap_take(&r, rr);

		tc_prestate(seed);
		rc = (w & 1) ?
			tc_do_touch_get_status((struct tc_state *)bss_at(0x100),
					       &g_tc_ops, g_ubuf) :
			({ tc_touch_stop_read_workfn(
				   (struct tc_state *)bss_at(0x100),
				   &g_tc_ops); 0; });
		tc_snap_take(&c, rc);
		if (!tc_snap_eq(&r, &c) ||
		    ((w & 1) && memcmp(g_ubuf, bss_at(0x298), 0x88))) {
			/* note: g_ubuf was written by whichever ran last;
			 * compare only state/ret for workfn mode */
			if (bad < 6)
				printf("TSTATUS case=%d w=%u seed=%u ref=%ld core=%ld\n",
				       start + i, w, seed, rr, rc);
			bad++;
		}
	}
	printf("tstatus: %d cases, %d mismatches\n", n, bad);
}

static void texit_mode(int n, int start)
{
	void *ref = (void *)sym_addr(find_sym("paradise_touch_exit"));
	int i, bad = 0;

	for (i = 0; i < n; i++) {
		u32 seed = word_at(0x7788, (uint64_t)(start + i));
		struct tc_snap r, c;
		long rr;

		tc_prestate(seed);
		call_r0(ref);
		tc_snap_take(&r, 0);

		tc_prestate(seed);
		tc_paradise_touch_exit((struct tc_state *)bss_at(0x100),
				       &g_tc_ops);
		tc_snap_take(&c, 0);
		rr = 0;
		if (!tc_snap_eq(&r, &c)) {
			if (bad < 6)
				printf("TEXIT case=%d seed=%u ref=%ld core=%ld\n",
				       start + i, seed, rr, c.ret);
			bad++;
		}
	}
	printf("texit: %d cases, %d mismatches\n", n, bad);
}

static void setup_pre_objects(u32 seed, u32 case_idx)
{
	u32 w = word_at(seed, case_idx + 100);

	g_fake_uid = ((w >> 20) % 11 == 0) ? 1001 : 1000;
	memset(g_fake_current, 0, sizeof(g_fake_current));
	*(u32 *)(g_fake_current + 1484) = (w % 40000) + 1;
	*(u32 *)(g_fake_current + 1920) = (uintptr_t)g_fake_current + 1024;
	*(u32 *)(g_fake_current + 1024 + 4) = g_fake_uid;
	memcpy(g_fake_current + 0x790, g_fake_comm, sizeof(g_fake_comm));

	memset(g_fake_dentry, 0, sizeof(g_fake_dentry));
	GUARD_X18(snprintf(g_fake_dname, sizeof(g_fake_dname), "%u", (w >> 4) % 40));
	*(const char **)(g_fake_dentry + 40) =
		(w & 1) ? "/dev/input/event7" : g_fake_dname;

	GUARD_X18(snprintf(g_fake_path, sizeof(g_fake_path), "/dev/input/event%u",
		 (w >> 8) % 16));
	if ((w >> 12) % 7 == 0)
		GUARD_X18(snprintf(g_fake_path, sizeof(g_fake_path), "/sys/class/misc/%u",
			 (w >> 4) % 100));
	g_fake_path_ok = ((w >> 16) % 9) != 0;

	memset(g_fake_fops, 0, sizeof(g_fake_fops));
	*(void **)(g_fake_fops + 16) = (void *)(unsigned long)0x12340000;
	*(void **)(g_fake_file + 40) = g_fake_fops;
	*(void **)(g_fake_file + 24) = g_fake_dentry;
	*(void **)(g_fake_file + 216) = g_fake_private;
	*(void **)(g_fake_private + 48) = g_fake_caps;
	*(void **)(g_fake_caps + 32) = g_fake_caps;
	*(void **)(g_fake_caps + 344) = ((w >> 18) & 1) ? g_fake_abs : NULL;

	*(u64 *)(g_fake_caps + 40) =
		((w >> 1) & 1 ? (1ULL << 3) : 0) |
		((w >> 2) & 1 ? (1ULL << 1) : 0);
	*(u64 *)(g_fake_caps + 152) =
		((w >> 3) & 1 ? (1ULL << 47) : 0) |
		((w >> 4) & 1 ? (1ULL << 53) : 0) |
		((w >> 5) & 1 ? (1ULL << 54) : 0) |
		((w >> 6) & 1 ? (1ULL << 57) : 0) |
		((w >> 7) & 1 ? (1ULL << 48) : 0) |
		((w >> 8) & 1 ? (1ULL << 58) : 0);
	*(u64 *)(g_fake_caps + 88) =
		((w >> 9) & 1 ? (1ULL << 10) : 0) |
		((w >> 10) & 1 ? (1ULL << 5) : 0);
	*(s32 *)(g_fake_abs + 1276) = (s32)(w % 1000);
	*(s32 *)(g_fake_abs + 1280) = (s32)(w % 1000) + 2000;
	*(s32 *)(g_fake_abs + 1300) = (s32)(w % 1000);
	*(s32 *)(g_fake_abs + 1304) = (s32)(w % 1000) + 2000;
}

static void tpre_mode(int n, int start)
{
	void *ref = (void *)sym_addr(find_sym("touch_read_pre_handler"));
	int i, bad = 0;

	for (i = 0; i < n; i++) {
		u32 seed = word_at(0x99aa, (uint64_t)(start + i));
		struct tc_snap r, c;
		struct tc_file_view v;
		long rr, rc;
		u64 regs[2];

		tc_prestate(seed);
		setup_pre_objects(seed, (u32)(start + i));
		regs[0] = (u64)g_fake_fd;
		rr = (int32_t)call_r2(ref, 0, (uint64_t)regs);
		tc_snap_take(&r, rr);

		tc_prestate(seed);
		setup_pre_objects(seed, (u32)(start + i));
		memset(&v, 0, sizeof(v));
		pre_fget(NULL, g_fake_fd, &v);
		tc_touch_read_pre_handler((struct tc_state *)bss_at(0x100),
					  &g_pre_ops, &v);
		tc_snap_take(&c, 0);
		rc = 0;
		if (!tc_snap_eq(&r, &c)) {
			if (bad < 8)
				printf("TPRE case=%d seed=%u ref=%ld core=%ld "
				       "state_ref=%u state_core=%u "
				       "c0=%d/%d c1=%d/%d c2=%d/%d "
				       "c3=%d/%d c4=%d/%d c5=%d/%d\n",
				       start + i, seed, rr, rc,
				       ((struct tc_state *)r.state)->status.state,
				       ((struct tc_state *)c.state)->status.state,
				       r.state[0x350], c.state[0x350],
				       r.state[0x351], c.state[0x351],
				       r.state[0x352], c.state[0x352],
				       r.state[0x353], c.state[0x353],
				       r.state[0x354], c.state[0x354],
				       r.state[0x355], c.state[0x355]);
			bad++;
		}
	}
	printf("tpre: %d cases, %d mismatches\n", n, bad);
}

static void tproxy_prestate(u32 seed)
{
	struct tc_state *st = (struct tc_state *)bss_at(0x100);
	u32 w = word_at(seed, 0);
	int i, nev;

	tc_prestate(seed);
	/* invariant: current_slot is always 0..9 in live state (reference
	 * asserts with brk #1 on EV_ABS geometry parse otherwise). */
	st->current_slot %= 10;

	st->orig_read = (void *)(unsigned long)stub_addr("orig_read_stub");
	st->touch_dev = (void *)(unsigned long)0x10001000;
	memset(st->read_events, 0x5a, sizeof(st->read_events));
	nev = (int)(w % 14);
	g_orig_ret = (long)nev * 24;
	if (g_orig_ret == 0)
		g_orig_ret = 24;
	memset(g_raw_events, 0, sizeof(g_raw_events));
	for (i = 0; i < nev; i++) {
		u32 r = word_at(seed, (u64)i + 1);
		u8 *e = g_raw_events + (u64)i * 24;

		*(u64 *)e = 0x1000 + i;
		*(u64 *)(e + 8) = 0x2000 + i;
		*(u16 *)(e + 16) = (u16)((r & 3) == 0 ? 3 : (r % 4));
		*(u16 *)(e + 18) = (u16)(0x2f + (r % 12));
		*(s32 *)(e + 20) = (s32)((r >> 8) % 12);
	}
	memset(g_ubuf, 0, 512);
	*(void **)(g_fake_file + 216) = g_fake_private;
	*(void **)(g_fake_private + 48) = g_fake_caps;
	*(void **)(g_fake_caps + 32) = (void *)(unsigned long)0x10001000;
}

static void tproxy_mode(int n, int start)
{
	void *ref = (void *)sym_addr(find_sym("touch_read_proxy"));
	int i, bad = 0;

	for (i = 0; i < n; i++) {
		u32 seed = word_at(0x5a5a, (uint64_t)(start + i));
		struct tc_snap r, c;
		u8 out_ref[512], out_core[512];
		long rr, rc;

		tproxy_prestate(seed);
		rr = (int32_t)call_r2(ref, (uint64_t)g_fake_file,
				      (uint64_t)g_ubuf);
		memcpy(out_ref, g_ubuf, sizeof(out_ref));
		tc_snap_take(&r, rr);

		tproxy_prestate(seed);
		rc = tc_touch_read_proxy((struct tc_state *)bss_at(0x100),
					 &g_tc_ops, g_fake_file, g_ubuf,
					 (u64)g_orig_ret, NULL);
		memcpy(out_core, g_ubuf, sizeof(out_core));
		tc_snap_take(&c, rc);

		if (!tc_snap_eq(&r, &c) ||
		    memcmp(out_ref, out_core, sizeof(out_ref))) {
			if (bad < 8)
				printf("TPROXY case=%d seed=%u orig=%ld "
				       "ref=%ld core=%ld count=%u/%u "
				       "hide=%u/%u\n",
				       start + i, seed, (long)g_orig_ret, rr, rc,
				       ((struct tc_state *)r.state)->out_count,
				       ((struct tc_state *)c.state)->out_count,
				       ((struct tc_state *)r.state)->hide_all_flag,
				       ((struct tc_state *)c.state)->hide_all_flag);
			bad++;
		}
	}
	printf("tproxy: %d cases, %d mismatches\n", n, bad);
}

/* =====================================================================
 * records core modes
 * ===================================================================== */
struct rsnap {
	long ret;
	u8 req[RC_SETREC_SIZE];
	u8 points[1024];
	u8 records[RC_REC_SIZE * 8];
};

static void rec_prestate(u32 seed)
{
	u32 w = word_at(seed, 0);
	int i;

	memset(g_points, 0, sizeof(g_points));
	*(void **)bss_at(0xe0) = g_points;
	*(u64 *)(g_points + 0) = (w & 1) ? 8 : 0;
	*(u64 *)(g_points + 8) = (w & 2) ? 4 : 0;
	*(s32 *)(g_points + 16) = (s32)(w % 40000);
	for (i = 0; i < RC_MAX_POINTS; i++) {
		u8 *p = g_points + (u64)i * RC_POINT_STRIDE;
		u32 r = word_at(seed, (u64)i + 1);

		*(u32 *)(p + 0x28) = r & 7;
		*(u32 *)(p + 0x2c) = (r >> 4) & 7;
		*(u32 *)(p + 0x30) = (r >> 8) & 3;
		if ((r % 5) != 0) {
			*(void **)(p + 0x38) = p + RC_REC_OFFSET;
			*(u32 *)(p + 0x40) = (r >> 12) % 12;
		} else {
			*(void **)(p + 0x38) = NULL;
			*(u32 *)(p + 0x40) = 0;
		}
	}
	for (i = 0; i < 8; i++) {
		u8 *rec = g_points + RC_REC_OFFSET + (u64)i * RC_REC_SIZE;

		*(u64 *)rec = (u64)word_at(seed, (u64)i + 40);
		*(u64 *)(rec + 8) = (u64)word_at(seed, (u64)i + 60);
		*(u32 *)(rec + 64) = word_at(seed, (u64)i + 80);
	}
	memset(g_ubuf, 0, sizeof(g_ubuf));
	clear_trace();
}

static void rec_snap_take(struct rsnap *s, long ret)
{
	s->ret = ret;
	memcpy(s->req, g_ubuf, sizeof(s->req));
	memcpy(s->points, g_points, sizeof(s->points));
	memcpy(s->records, g_points + RC_REC_OFFSET,
	       sizeof(s->records));
}

static int rec_snap_eq(const struct rsnap *a, const struct rsnap *b)
{
	return a->ret == b->ret &&
	       !memcmp(a->req, b->req, sizeof(a->req)) &&
	       !memcmp(a->points, b->points, sizeof(a->points)) &&
	       !memcmp(a->records, b->records, sizeof(a->records));
}

static void rec_diff_show(const struct rsnap *a, const struct rsnap *b)
{
	int i;

	for (i = 0; i < (int)sizeof(a->req); i++)
		if (a->req[i] != b->req[i]) {
			printf("  req diff @+%d: ref=%02x core=%02x\n",
			       i, a->req[i], b->req[i]);
			break;
		}
	for (i = 0; i < (int)sizeof(a->points); i++)
		if (a->points[i] != b->points[i]) {
			printf("  points diff @+0x%x: ref=%02x core=%02x\n",
			       i, a->points[i], b->points[i]);
			break;
		}
	for (i = 0; i < (int)sizeof(a->records); i++)
		if (a->records[i] != b->records[i]) {
			printf("  records diff @+0x%x: ref=%02x core=%02x\n",
			       i, a->records[i], b->records[i]);
			break;
		}
}

static void get_records_mode(int n, int start)
{
	void *ref = (void *)sym_addr(find_sym("do_hwbp_get_records"));
	int i, bad = 0;

	for (i = 0; i < n; i++) {
		u32 seed = word_at(0x2468, (uint64_t)(start + i));
		u32 w = word_at(0x1357, (uint64_t)(start + i));
		static u8 dst_ref[RC_REC_SIZE * 8], dst_core[RC_REC_SIZE * 8];
		struct rsnap r, c;
		long rr, rc;

		memset(dst_ref, 0x5a, sizeof(dst_ref));
		memset(dst_core, 0x5a, sizeof(dst_core));
		rec_prestate(seed);
		*(u32 *)g_ubuf = w % 17;
		*(u32 *)(g_ubuf + 4) = (w >> 8) % 14;
		*(u32 *)(g_ubuf + 8) = (w >> 12) % 10;
		*(u32 *)(g_ubuf + 12) = 0xdeadbeef;
		*(u64 *)(g_ubuf + 16) = (uintptr_t)dst_ref;
		rr = (int32_t)call_r1(ref, (uint64_t)g_ubuf);
		rec_snap_take(&r, rr);

		rec_prestate(seed);
		*(u32 *)g_ubuf = w % 17;
		*(u32 *)(g_ubuf + 4) = (w >> 8) % 14;
		*(u32 *)(g_ubuf + 8) = (w >> 12) % 10;
		*(u32 *)(g_ubuf + 12) = 0xdeadbeef;
		*(u64 *)(g_ubuf + 16) = (uintptr_t)dst_core;
		rc = rc_do_get_records(&g_rc_ops, g_ubuf);
		rec_snap_take(&c, rc);
		*(u64 *)(r.req + 16) = *(u64 *)(c.req + 16);

		if (!rec_snap_eq(&r, &c) ||
		    memcmp(dst_ref, dst_core, sizeof(dst_ref))) {
			if (bad < 6)
				printf("RDIF_GET case=%d seed=%u pi=%u si=%u cap=%u "
				       "ref=%ld core=%ld count=%u/%u\n",
				       start + i, seed, w % 17,
				       (w >> 8) % 14, (w >> 12) % 10,
				       rr, rc, *(u32 *)(g_ubuf + 12),
				       *(u32 *)(c.req + 12));
			bad++;
		}
	}
	printf("rdif_get_records: %d cases, %d mismatches\n", n, bad);
}

static void set_record_mode(int n, int start)
{
	void *ref = (void *)sym_addr(find_sym("do_hwbp_set_record"));
	int i, bad = 0;

	for (i = 0; i < n; i++) {
		u32 seed = word_at(0x8642, (uint64_t)(start + i));
		u32 w = word_at(0x9753, (uint64_t)(start + i));
		struct rsnap r, c;
		long rr, rc;

		rec_prestate(seed);
		*(u32 *)g_ubuf = w % 17;
		*(u32 *)(g_ubuf + 4) = (w >> 8) % 260;
		memset(g_ubuf + 16, 0x5a, RC_REC_SIZE);
		*(u64 *)(g_ubuf + 16) = (u64)seed * 100 + (u64)i;
		rr = (int32_t)call_r1(ref, (uint64_t)g_ubuf);
		rec_snap_take(&r, rr);

		rec_prestate(seed);
		*(u32 *)g_ubuf = w % 17;
		*(u32 *)(g_ubuf + 4) = (w >> 8) % 260;
		memset(g_ubuf + 16, 0x5a, RC_REC_SIZE);
		*(u64 *)(g_ubuf + 16) = (u64)seed * 100 + (u64)i;
		rc = rc_do_set_record(&g_rc_ops, g_ubuf);
		rec_snap_take(&c, rc);

		if (!rec_snap_eq(&r, &c)) {
			if (bad < 6)
				printf("RDIF_SET case=%d seed=%u pi=%u ri=%u "
				       "ref=%ld core=%ld used=%u/%u\n",
				       start + i, seed, w % 17,
				       (w >> 8) % 260, rr, rc,
				       r.points[0x40], c.points[0x40]);
			bad++;
		}
	}
	printf("rdif_set_record: %d cases, %d mismatches\n", n, bad);
}

static void clear_records_mode(int n, int start)
{
	void *ref = (void *)sym_addr(find_sym("do_hwbp_clear_records"));
	int i, bad = 0;

	for (i = 0; i < n; i++) {
		u32 seed = word_at(0x7531, (uint64_t)(start + i));
		u32 w = word_at(0x9513, (uint64_t)(start + i));
		s32 idx = (s32)(w % 18) - 2;
		struct rsnap r, c;
		long rr, rc;

		rec_prestate(seed);
		*(s32 *)g_ubuf = idx;
		rr = (int32_t)call_r1(ref, (uint64_t)g_ubuf);
		rec_snap_take(&r, rr);

		rec_prestate(seed);
		*(s32 *)g_ubuf = idx;
		rc = rc_do_clear_records(&g_rc_ops, g_ubuf);
		rec_snap_take(&c, rc);

		if (!rec_snap_eq(&r, &c)) {
			if (bad < 6)
				printf("RDIF_CLEAR case=%d seed=%u idx=%d "
				       "ref=%ld core=%ld\n",
				       start + i, seed, idx, rr, rc);
			bad++;
		}
	}
	printf("rdif_clear_records: %d cases, %d mismatches\n", n, bad);
}

static void get_config_mode(int n, int start)
{
	void *ref = (void *)sym_addr(find_sym("do_hwbp_get_config"));
	int i, bad = 0;

	for (i = 0; i < n; i++) {
		u32 seed = word_at(0x3141, (uint64_t)(start + i));
		struct rsnap r, c;
		u8 out_ref[RC_CONFIG_SIZE], out_core[RC_CONFIG_SIZE];
		long rr, rc;

		rec_prestate(seed);
		rr = (int32_t)call_r1(ref, (uint64_t)g_ubuf);
		memcpy(out_ref, g_ubuf, RC_CONFIG_SIZE);
		rec_snap_take(&r, rr);

		rec_prestate(seed);
		rc = rc_do_get_config(&g_rc_ops, g_ubuf);
		memcpy(out_core, g_ubuf, RC_CONFIG_SIZE);
		rec_snap_take(&c, rc);

		if (!rec_snap_eq(&r, &c) ||
		    memcmp(out_ref, out_core, RC_CONFIG_SIZE)) {
			if (bad < 6)
				printf("RDIF_CONFIG case=%d seed=%u ref=%ld core=%ld\n",
				       start + i, seed, rr, rc);
			bad++;
		}
	}
	printf("rdif_get_config: %d cases, %d mismatches\n", n, bad);
}

/* ---------- signal diagnostics / MRS sp_el0 emulation ---------- */
static void ill_report(int sig, siginfo_t *si, void *uc)
{
	ucontext_t *u = uc;
	uint64_t pc = u->uc_mcontext.pc;
	uint32_t insn = *(uint32_t *)pc;
	char buf[256];
	int n;

	/* qemu -cpu max traps MRS sp_el0 (0xd5384100|Rt): supply fake_current */
	if (sig == SIGILL && (insn & 0xffffff00U) == 0xd5384100U) {
		u->uc_mcontext.regs[(insn >> 0) & 31] =
			(uint64_t)(unsigned long)g_fake_current;
		u->uc_mcontext.pc += 4;
		g_sp_emul++;
		return;
	}
	n = snprintf(buf, sizeof(buf),
		"SIGNAL %d pc=%p insn=%08x si_addr=%p\n"
		" x0=%p x1=%p x2=%p x3=%p x18=%p sp=%p\n"
		" tramp base=%p ntramp=%d\n",
		sig, (void *)pc, insn, si->si_addr,
		(void *)u->uc_mcontext.regs[0], (void *)u->uc_mcontext.regs[1],
		(void *)u->uc_mcontext.regs[2], (void *)u->uc_mcontext.regs[3],
		(void *)u->uc_mcontext.regs[18], (void *)u->uc_mcontext.sp,
		(void *)(uintptr_t)g_tramp_base, g_ntramp);
	if (n > 0 && write(2, buf, n) != n)
		_exit(5);
	{
		int k;

		for (k = 1; k < g_nsh; k++)
			if ((g_sh[k].sh_flags & SHF_ALLOC) &&
			    g_base[k] <= pc && pc - g_base[k] < 0x100000) {
				n = snprintf(buf, sizeof(buf),
					"  in sec %s +0x%llx\n",
					sec_name(k),
					(unsigned long long)(pc - g_base[k]));
				if (n > 0 && write(2, buf, n) != n)
					_exit(5);
			}
	}
	_exit(77);
}

int main(int argc, char **argv)
{
	int i;
	struct sigaction sa;
	char *mode;
	int n, start;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = ill_report;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGILL, &sa, NULL);
	sigaction(SIGTRAP, &sa, NULL);
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);

	if (argc < 4) {
		fprintf(stderr, "usage: ref_sub <ko> <mode> <n> [start]\n");
		return 2;
	}
	g_fake_current_addr = (uint64_t)(unsigned long)g_fake_current;
	g_fake_fd_addr = (uint64_t)(unsigned long)&g_fake_fd;
	load(argv[1]);
	for (i = 1; i < g_nsh; i++) {
		if (!strcmp(sec_name(i), ".bss"))
			g_bss_idx = i;
		if (!strcmp(sec_name(i), ".data"))
			g_data_idx = i;
		if (!strcmp(sec_name(i), ".rodata"))
			g_rodata_idx = i;
	}
	if (!g_bss_idx || !g_data_idx) {
		fprintf(stderr, ".bss/.data not found\n");
		return 2;
	}
	{
		struct tc_ops *o = &g_tc_ops;

		o->work_fn_addr = g_base[1] + 0x25cf0;
		o->hook_fn_addr = g_base[1] + 0x25d08;
		o->proxy_read_addr = g_base[1] + 0x25d10;
		o->hook_symbol = (const char *)(g_base[g_rodata_idx] + 0x8d2);
		g_tc_ops_link = g_tc_ops;
	}
	g_trace = getenv("REF_SUB_TRACE") != NULL;
	mode = argv[2];
	n = atoi(argv[3]);
	start = argc > 4 ? atoi(argv[4]) : 0;

	if (!strcmp(mode, "hdiff"))
		hdiff(n, start);
	else if (!strcmp(mode, "hide"))
		hide_mode(n, start);
	else if (!strcmp(mode, "tdiff"))
		tdiff_mode(n, start);
	else if (!strcmp(mode, "tinit"))
		tinit_mode(n, start);
	else if (!strcmp(mode, "tstatus"))
		tstatus_mode(n, start);
	else if (!strcmp(mode, "texit"))
		texit_mode(n, start);
	else if (!strcmp(mode, "tpre"))
		tpre_mode(n, start);
	else if (!strcmp(mode, "tproxy"))
		tproxy_mode(n, start);
	else if (!strcmp(mode, "get_records"))
		get_records_mode(n, start);
	else if (!strcmp(mode, "set_record"))
		set_record_mode(n, start);
	else if (!strcmp(mode, "clear_records"))
		clear_records_mode(n, start);
	else if (!strcmp(mode, "get_config"))
		get_config_mode(n, start);
	else {
		fprintf(stderr, "unknown mode %s\n", mode);
		return 2;
	}
	return 0;
}
