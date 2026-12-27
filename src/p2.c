
/* =====================================================================
 * target-kernel compatibility shims (src/generated_target_config.h)
 *
 * Every branch below is selected by scripts/gen_kernel_offsets.py from the
 * target kernel tree.  A 4.9 target compiles the original paths untouched.
 * ===================================================================== */
#if PARADISE_NEED_LOOKUP_FALLBACK
#if PARADISE_HAVE_KPROBES
#include <linux/kprobes.h>
static unsigned long paradise_lookup_name(const char *name)
{
	struct kprobe kp;
	unsigned long addr = 0;

	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = name;
	if (register_kprobe(&kp) == 0) {
		addr = (unsigned long)kp.addr;
		unregister_kprobe(&kp);
	}
	return addr;
}
#define kallsyms_lookup_name(name) paradise_lookup_name(name)
#else
#error "kallsyms_lookup_name is not exported and CONFIG_KPROBES is disabled"
#endif
#endif

#if PARADISE_COMPAT_MMAP_LOCK
#define mmap_sem mmap_lock
#define paradise_mmap_read_lock(mm)	mmap_read_lock(mm)
#define paradise_mmap_read_unlock(mm)	mmap_read_unlock(mm)
#else
#define paradise_mmap_read_lock(mm)	down_read(&(mm)->mmap_sem)
#define paradise_mmap_read_unlock(mm)	up_read(&(mm)->mmap_sem)
#endif

#if PARADISE_COMPAT_SYNC_SCHED_RCU
#include <linux/rcupdate.h>
#define synchronize_sched()	synchronize_rcu()
#endif

#if PARADISE_COMPAT_NF_NET_HOOK
#include <net/net_namespace.h>
#define nf_register_hook(ops)		nf_register_net_hook(&init_net, (ops))
#define nf_unregister_hook(ops)		nf_unregister_net_hook(&init_net, (ops))
#endif

#if PARADISE_COMPAT_CALL_SINGLE_DATA
#include <linux/smp.h>
#define call_single_data __call_single_data
#endif

#if PARADISE_COMPAT_THREAD_UW
#define tp_value uw.tp_value
#endif

#if PARADISE_COMPAT_SCHED_MM_H
#include <linux/sched/mm.h>
#endif

#if PARADISE_COMPAT_LOCAL_DAIF
/* arm64 5.x dropped local_dbg_save/restore from asm/irqflags.h; keep the
 * original daif-save + D-bit-mask sequence so debug exceptions alone are
 * masked and IRQs keep their prior state. */
#define local_dbg_save(flags)						\
	do {								\
		typecheck(unsigned long, flags);			\
		asm volatile(						\
		"mrs    %0, daif		// local_dbg_save\n"	\
		"msr    daifset, #8"					\
		: "=r" (flags) : : "memory");				\
	} while (0)
#define local_dbg_restore(flags)					\
	do {								\
		typecheck(unsigned long, flags);			\
		asm volatile(						\
		"msr    daif, %0		// local_dbg_restore\n"	\
		: : "r" (flags) : "memory");				\
	} while (0)
#endif

#if PARADISE_COMPAT_GUP_STYLE == 0
#define paradise_gup_remote(task, mm, addr, pages) \
	get_user_pages_remote((task), (mm), (addr), 1, 0, (pages), NULL)
#elif PARADISE_COMPAT_GUP_STYLE == 1
#define paradise_gup_remote(task, mm, addr, pages) \
	get_user_pages_remote((task), (mm), (addr), 1, 0, (pages), NULL, NULL)
#elif PARADISE_COMPAT_GUP_STYLE == 2
#define paradise_gup_remote(task, mm, addr, pages) \
	get_user_pages_remote((mm), (addr), 1, 0, (pages), NULL, NULL)
#else
#define paradise_gup_remote(task, mm, addr, pages) \
	get_user_pages_remote((mm), (addr), 1, 0, (pages), NULL)
#endif

#line 492
/* =====================================================================
 * resolved kernel symbols
 * ===================================================================== */
static unsigned long (*fn_module_alloc)(unsigned long);
static int  (*fn_patch_text)(void **, u32 *, int);
static int  (*fn_access_process_vm)(struct task_struct *, unsigned long,
				    void *, int, int);
static void (*fn_put_files_struct)(struct files_struct *);

#define RESOLVE(fnptr, name)						\
	do {								\
		void *p_ = (void *)kallsyms_lookup_name(name);		\
		if (p_)							\
			memcpy(&(fnptr), &p_, sizeof(p_));		\
	} while (0)

static void *ksym(const char *name)
{
	return (void *)kallsyms_lookup_name(name);
}

static int resolve_symbols(void)
{
	RESOLVE(fn_module_alloc, P_MODULE_ALLOC);
	RESOLVE(fn_patch_text, P_AARCH64_INSN_PATCH_TEXT);
	RESOLVE(fn_access_process_vm, P_ACCESS_PROCESS_VM);
	RESOLVE(fn_put_files_struct, P_PUT_FILES_STRUCT);

	if (!fn_module_alloc || !fn_patch_text || !fn_access_process_vm)
		return -ENOENT;
	return 0;
}

/* =====================================================================
 * instruction hook: absolute 4-word branch island
 *
 *   target[0] = ldr  x16, #8      (literal at target+8)
 *   target[1] = br   x16
 *   target[2] = hook_fn[31:0]
 *   target[3] = hook_fn[63:32]
 *
 * The four displaced instructions are replayed from a module_alloc() island
 * which then branches absolutely to target+16, so no +/-128 MB range limit
 * applies between module space and the kernel image.
 * ===================================================================== */
#define A64_LDR_X16_LIT2 0x58000050u	/* ldr x16, #8 */
#define A64_BR_X16       0xd61f0200u	/* br  x16    */
#define HOOK_WORDS       4

#define A64_IS_PCREL(i) \
	((((i) & 0x9f000000u) == 0x90000000u) || /* ADRP    */ \
	 (((i) & 0x9f000000u) == 0x10000000u) || /* ADR     */ \
	 (((i) & 0xff000000u) == 0x54000000u) || /* B.cond  */ \
	 (((i) & 0x7c000000u) == 0x14000000u) || /* B/BL    */ \
	 (((i) & 0x7e000000u) == 0x34000000u) || /* CBZ/CBNZ*/ \
	 (((i) & 0x3b000000u) == 0x18000000u))   /* LDR lit */

struct insn_hook {
	void *target;
	void *tramp;
	u32 saved[HOOK_WORDS];
	bool live;
};

static int patch_words(void *addr, const u32 *insns, int n)
{
	void *addrs[HOOK_WORDS];
	u32 tmp[HOOK_WORDS];
	int i;

	if (n > HOOK_WORDS)
		return -EINVAL;
	for (i = 0; i < n; i++) {
		addrs[i] = (u8 *)addr + 4 * i;
		tmp[i] = insns[i];
	}
	return fn_patch_text(addrs, tmp, n);
}

static int hook_install(struct insn_hook *h, void *target, void *fn)
{
	u32 *tp = target;
	u32 *tr;
	u32 insns[HOOK_WORDS];
	u64 back = (u64)target + 4 * HOOK_WORDS;
	u64 where = (u64)fn;
	int i;

	for (i = 0; i < HOOK_WORDS; i++) {
		h->saved[i] = tp[i];
		if (A64_IS_PCREL(tp[i]))
			return -EINVAL;
	}

	tr = (u32 *)fn_module_alloc(PAGE_SIZE);
	if (!tr)
		return -ENOMEM;

	for (i = 0; i < HOOK_WORDS; i++)
		tr[i] = h->saved[i];
	tr[HOOK_WORDS + 0] = A64_LDR_X16_LIT2;
	tr[HOOK_WORDS + 1] = A64_BR_X16;
	*(u64 *)&tr[HOOK_WORDS + 2] = back;
	flush_icache_range((unsigned long)tr,
			   (unsigned long)tr + 4 * (HOOK_WORDS + 4));

	insns[0] = A64_LDR_X16_LIT2;
	insns[1] = A64_BR_X16;
	insns[2] = (u32)(where & 0xffffffffu);
	insns[3] = (u32)(where >> 32);

	/* publish the trampoline before stop_machine makes the hook live:
	 * the very first hit on another cpu loads h->tramp (read-hook entry
	 * asm, filldir/input/reboot tramps), so a field store after the patch
	 * would race a NULL indirect call */
	h->target = target;
	h->tramp = tr;
	h->live = true;
	if (patch_words(target, insns, HOOK_WORDS)) {
		h->live = false;
		h->tramp = NULL;
		h->target = NULL;
		vfree(tr);
		return -EIO;
	}
	return 0;
}

static void hook_uninstall(struct insn_hook *h)
{
	if (!h->live)
		return;
	patch_words(h->target, h->saved, HOOK_WORDS);
	h->live = false;
}

/* =====================================================================
 * hidden task / KGSL tables (shared core) and path fallback table
 * ===================================================================== */
#define MAX_HIDDEN 64
static char g_hidden_paths[MAX_HIDDEN][256];
static int  g_hidden_path_count;
static DEFINE_MUTEX(g_hide_lock);
static DEFINE_MUTEX(g_hide_task_lock);
static DEFINE_MUTEX(g_hide_kgsl_lock);
static DEFINE_MUTEX(g_hide_inline_lock);
static struct hc_state g_hide_state;

typedef int (*filldir64_fn)(struct dir_context *, const char *, int, loff_t,
			    u64, unsigned int);
static filldir64_fn g_orig_filldir;
static struct insn_hook g_filldir_hook;

static struct task_struct *pid_to_task(int pid);

static int hide_hook_install(void *ctx, int which)
{
	(void)ctx;
	if (which == HC_HOOK_FILLDIR)
		return g_filldir_hook.live ? 0 : -ENOENT;
	/* 4.9 has no KGSL debugfs entries; the three hook slots are still
	 * tracked by the shared core so install/rollback ordering matches. */
	return 0;
}

static void hide_hook_remove(void *ctx, int which)
{
	(void)ctx;
	(void)which;
}

static unsigned long hide_copy_from_user(void *dst, const void *src,
					 unsigned long n)
{
	return copy_from_user(dst, src, n);
}

static int hide_pid_exists(void *ctx, s32 pid)
{
	struct task_struct *t;

	(void)ctx;
	t = pid_to_task(pid);
	if (t)
		put_task_struct(t);
	return t != NULL;
}

static void hide_core_log(void *ctx, const char *tag, u32 a, u32 b)
{
	(void)ctx;
	pr_info("[paradise] hide %s %u %u\n", tag, a, b);
}

/* ops->ctx is NULL for the 4.9 driver, so every lock callback binds its
 * own mutex directly — passing ctx to mutex_lock() would dereference NULL. */
static void hc_lock_task(void *c) { (void)c; mutex_lock(&g_hide_task_lock); }
static void hc_unlock_task(void *c) { (void)c; mutex_unlock(&g_hide_task_lock); }
static void hc_lock_kgsl(void *c) { (void)c; mutex_lock(&g_hide_kgsl_lock); }
static void hc_unlock_kgsl(void *c) { (void)c; mutex_unlock(&g_hide_kgsl_lock); }
static void hc_lock_inline(void *c) { (void)c; mutex_lock(&g_hide_inline_lock); }
static void hc_unlock_inline(void *c) { (void)c; mutex_unlock(&g_hide_inline_lock); }

static const struct hc_ops g_hc_ops = {
	.lock_task = hc_lock_task,
	.unlock_task = hc_unlock_task,
	.lock_kgsl = hc_lock_kgsl,
	.unlock_kgsl = hc_unlock_kgsl,
	.lock_inline = hc_lock_inline,
	.unlock_inline = hc_unlock_inline,
	.hook_install = hide_hook_install,
	.hook_remove = hide_hook_remove,
	.copy_from_user = hide_copy_from_user,
	.pid_exists = hide_pid_exists,
	.log = hide_core_log,
};

static bool name_is_hidden_path(const char *name, int namlen)
{
	int i, count;
	size_t n;

	if (namlen <= 0)
		return false;
	smp_rmb();
	count = READ_ONCE(g_hidden_path_count);
	for (i = 0; i < count; i++) {
		const char *base = strrchr(g_hidden_paths[i], '/');

		base = base ? base + 1 : g_hidden_paths[i];
		n = strlen(base);
		if ((int)n == namlen && !memcmp(base, name, n))
			return true;
	}
	return false;
}

/* =====================================================================
 * path hiding, reference style
 *
 * The reference resolves the path and mounts a zero-size tmpfs
 * ("size=0,mode=0555", flags 0x800e) over it, which hides the contents from
 * every process, then unmounts it on request.  On 4.9 the call is do_mount()
 * (path_mount() does not exist) and the teardown is kern_path() +
 * path_umount().
 *
 * The name filter above stays as a fallback for paths a mount cannot cover
 * (a regular file is not a mountpoint: do_mount answers -ENOTDIR).
 * ===================================================================== */
struct hidden_mount {
	struct list_head node;
	char path[512];
};
static LIST_HEAD(g_hidden_mounts);
static long (*fn_do_mount)(const char *, const char __user *, const char *,
			  unsigned long, void *);
static int (*fn_path_umount)(struct path *, int);

#define HIDE_MNT_FLAGS 0x800e   /* RDONLY|NOSUID|NODEV|NOEXEC|SILENT */
#define MNT_DETACH_ 2

static int hide_mount_symbols(void)
{
	if (fn_do_mount)
		return 0;
	RESOLVE(fn_do_mount, P_DO_MOUNT);
	RESOLVE(fn_path_umount, P_PATH_UMOUNT);
	if (!fn_do_mount || !fn_path_umount)
		return -ENOENT;
	return 0;
}

/* the reference mounts a page-backed data string: do_mount() writes a NUL at
 * data[PAGE_SIZE-1], so a static string would be corrupted */
static int hide_mount(const char __user *upath)
{
	char *page;
	long rc;

	page = (char *)__get_free_page(GFP_KERNEL);
	if (!page)
		return -ENOMEM;
	strcpy(page, "size=0,mode=0555");
	rc = fn_do_mount("tmpfs", upath, "tmpfs", HIDE_MNT_FLAGS, page);
	free_page((unsigned long)page);
	return (int)rc;
}

static int hide_path_mount_add(const char *path, const char __user *upath)
{
	struct hidden_mount *hm;
	int rc;

	mutex_lock(&g_hide_lock);
	list_for_each_entry(hm, &g_hidden_mounts, node) {
		if (!strcmp(hm->path, path)) {
			mutex_unlock(&g_hide_lock);
			return 0;
		}
	}
	mutex_unlock(&g_hide_lock);

	hm = kzalloc(sizeof(*hm), GFP_KERNEL);
	if (!hm)
		return -ENOMEM;
	strlcpy(hm->path, path, sizeof(hm->path));
	rc = hide_mount(upath);
	if (rc) {
		kfree(hm);
		return rc;
	}
	mutex_lock(&g_hide_lock);
	list_add_tail(&hm->node, &g_hidden_mounts);
	mutex_unlock(&g_hide_lock);
	return 0;
}

static bool hide_path_mount_del(const char *path)
{
	struct hidden_mount *hm;
	struct path p;
	bool found = false;

	mutex_lock(&g_hide_lock);
	list_for_each_entry(hm, &g_hidden_mounts, node) {
		if (!strcmp(hm->path, path)) {
			found = true;
			break;
		}
	}
	if (found) {
		list_del(&hm->node);
		mutex_unlock(&g_hide_lock);
		if (kern_path(hm->path, LOOKUP_FOLLOW, &p) == 0)
			fn_path_umount(&p, MNT_DETACH_);  /* consumes the path */
		kfree(hm);
		return true;
	}
	mutex_unlock(&g_hide_lock);
	return false;
}

/* name-filter fallback list */
static void hide_name_add(const char *path)
{
	int i;

	mutex_lock(&g_hide_lock);
	for (i = 0; i < g_hidden_path_count; i++)
		if (!strcmp(g_hidden_paths[i], path))
			break;
	if (i == g_hidden_path_count && g_hidden_path_count < MAX_HIDDEN) {
		int idx = g_hidden_path_count;

		strncpy(g_hidden_paths[idx], path,
			sizeof(g_hidden_paths[0]) - 1);
		g_hidden_paths[idx][sizeof(g_hidden_paths[0]) - 1] = 0;
		/* publish the finished string before the count the filldir
		 * reader samples with READ_ONCE */
		smp_wmb();
		WRITE_ONCE(g_hidden_path_count, idx + 1);
	}
	mutex_unlock(&g_hide_lock);
}

static bool hide_name_del(const char *path)
{
	int i;
	bool found = false;

	mutex_lock(&g_hide_lock);
	for (i = 0; i < g_hidden_path_count; i++) {
		if (!strcmp(g_hidden_paths[i], path)) {
			memcpy(g_hidden_paths[i],
			       g_hidden_paths[--g_hidden_path_count],
			       sizeof(g_hidden_paths[0]));
			found = true;
			break;
		}
	}
	mutex_unlock(&g_hide_lock);
	return found;
}

static int hide_path(const char *path, int hide, const char __user *upath)
{
	int rc;

	if (hide) {
		if (hide_mount_symbols() == 0) {
			rc = hide_path_mount_add(path, upath);
			if (rc == 0)
				return 0;
		}
		hide_name_add(path);
		return 0;
	}
	if (hide_path_mount_del(path))
		return 0;
	if (hide_name_del(path))
		return 0;
	return -ENOENT;
}

static void hide_paths_cleanup(void)
{
	struct hidden_mount *hm, *tmp;
	struct path p;

	if (!fn_path_umount)
		return;
	mutex_lock(&g_hide_lock);
	list_for_each_entry_safe(hm, tmp, &g_hidden_mounts, node) {
		list_del(&hm->node);
		if (kern_path(hm->path, LOOKUP_FOLLOW, &p) == 0)
			fn_path_umount(&p, MNT_DETACH_);
		kfree(hm);
	}
	mutex_unlock(&g_hide_lock);
}

static int paradise_filldir64(struct dir_context *ctx, const char *name,
			      int namlen, loff_t offset, u64 ino,
			      unsigned int d_type)
{
	u64 pos_zero = 0;

	if (hc_filldir64_hook_work(g_hide_state.task, name, namlen,
				   d_type, &pos_zero) ||
	    name_is_hidden_path(name, namlen))
		return 0;
	{
		filldir64_fn orig = READ_ONCE(g_orig_filldir);

		if (!orig)
			orig = (filldir64_fn)READ_ONCE(g_filldir_hook.tramp);
		if (!orig)
			return 0;
		return orig(ctx, name, namlen, offset, ino, d_type);
	}
}

static int hide_filter_install(void)
{
	void *target = ksym(P_FILLDIR64);
	int ret;

	if (!target)
		return -ENOENT;
	g_orig_filldir = NULL;
	ret = hook_install(&g_filldir_hook, target, paradise_filldir64);
	if (ret)
		return ret;
	g_orig_filldir = (filldir64_fn)g_filldir_hook.tramp;
	return 0;
}

/* =====================================================================
 * VA -> PA and VA -> PTE
 *
 * This tree is CONFIG_PGTABLE_LEVELS=3 / CONFIG_ARM64_VA_BITS=39 /
 * PAGE_SHIFT=12: the root table (mm->pgd) is hardware level 1, PGDIR_SHIFT
 * is 30, and a walk is three steps: pgd(30) -> pmd(21) -> pte(12).
 * PGDIR_SHIFT and PMD_SHIFT come from asm/pgtable-hwdef.h, so a tree built
 * with different VA_BITS/levels lands on the right shifts without a port.
 * ===================================================================== */
#define PTE_ADDR(e) ((e) & 0x0000fffffffff000ULL)
#define DESC_TABLE  0x3ULL
#define DESC_BLOCK  0x1ULL
#define PTE_UXN_BIT (1ULL << 54)

#if PARADISE_PGTABLE_LEVELS == 3
#line 963
static const int pwalk_shift[3] = { PGDIR_SHIFT, PMD_SHIFT, PAGE_SHIFT };

static u64 walk_va(struct mm_struct *mm, u64 va, bool *present)
{
	u64 *tbl, e;
	int lvl;

	*present = false;
	if (!mm || !mm->pgd)
		return 0;

	tbl = (u64 *)mm->pgd;
	for (lvl = 0; lvl < 3; lvl++) {
		e = READ_ONCE(tbl[(va >> pwalk_shift[lvl]) & 0x1ff]);
		if (!(e & 1))
			return 0;
		if (lvl == 2) {
			if ((e & DESC_TABLE) != DESC_TABLE)
				return 0;
			*present = true;
			return PTE_ADDR(e) | (va & ~PAGE_MASK);
		}
		if ((e & DESC_TABLE) == DESC_TABLE) {
			tbl = (u64 *)__va(PTE_ADDR(e));
			continue;
		}
		if ((e & DESC_TABLE) == DESC_BLOCK) {
			u64 bmask = (1ULL << pwalk_shift[lvl]) - 1;

			*present = true;
			return PTE_ADDR(e) | (va & bmask);
		}
		return 0;
	}
	return 0;
}

/* PMD entry for a user VA (the level pte_offset_map_lock() needs).  Returns
 * NULL unless every level down to the pmd is a table entry. */
static pmd_t *walk_pmd(struct mm_struct *mm, u64 va)
{
	u64 *tbl, e;
	int lvl;

	if (!mm || !mm->pgd)
		return NULL;
	tbl = (u64 *)mm->pgd;
	for (lvl = 0; lvl < 2; lvl++) {
		int idx = (va >> pwalk_shift[lvl]) & 0x1ff;

		e = READ_ONCE(tbl[idx]);
		if (!(e & 1) || (e & DESC_TABLE) != DESC_TABLE)
			return NULL;
		if (lvl == 1)
			return (pmd_t *)&tbl[idx];
		tbl = (u64 *)__va(PTE_ADDR(e));
	}
	return NULL;
}

/* returns the live PTE pointer for a user VA, or NULL when the address is
 * not mapped through a level-3 table (1G/2M block mappings are rejected:
 * there is no single PTE to flip). */
static u64 *walk_ptep(struct mm_struct *mm, u64 va)
{
	u64 *tbl, e;
	int lvl;

	if (!mm || !mm->pgd)
		return NULL;
	tbl = (u64 *)mm->pgd;
	for (lvl = 0; lvl < 3; lvl++) {
		int idx = (va >> pwalk_shift[lvl]) & 0x1ff;

		e = READ_ONCE(tbl[idx]);
		if (!(e & 1))
			return NULL;
		if (lvl == 2)
			return (e & DESC_TABLE) == DESC_TABLE ? &tbl[idx] : NULL;
		if ((e & DESC_TABLE) != DESC_TABLE)
			return NULL;
		tbl = (u64 *)__va(PTE_ADDR(e));
	}
	return NULL;
}

/* A page the target has not touched yet has no level-3 entry to flip, and a
 * clone built on a missing entry is a guaranteed -EFAULT.  Fault the page in
 * against the target's own mm and walk again before giving up; this is the
 * same handle_mm_fault path a real access would take, just driven from here. */
static u64 *walk_ptep_faultin(struct task_struct *task, struct mm_struct *mm,
			      u64 va)
{
	struct page *pg = NULL;
	u64 *ptep;
	long n;

	ptep = walk_ptep(mm, va);
	if (ptep)
		return ptep;
	down_read(&mm->mmap_sem);
#if PARADISE_COMPAT_GUP_STYLE != 0
#line 1064
	n = paradise_gup_remote(task, mm, va & PAGE_MASK, &pg);
#else
#line 1064
	n = get_user_pages_remote(task, mm, va & PAGE_MASK, 1, 0, &pg, NULL);
#endif
#line 1065
	up_read(&mm->mmap_sem);
	if (n <= 0) {
		pr_info("[paradise] walk: gup on %llx returned %ld\n", va, n);
		return NULL;
	}
	put_page(pg);
	return walk_ptep(mm, va);
}

/* diagnostic: dump every table entry the walk for va touches.  Only used on
 * the failure path, where "no pte" alone does not say whether the address is
 * unmapped, block-mapped, or walked against the wrong pgd. */
static void walk_trace(struct mm_struct *mm, u64 va, const char *tag)
{
	u64 *tbl, e;
	int lvl;

	if (!mm) {
		pr_info("[paradise] walk %s %llx: no mm\n", tag, va);
		return;
	}
	if (!mm->pgd) {
		pr_info("[paradise] walk %s %llx: mm %px has no pgd\n", tag, va, mm);
		return;
	}
	tbl = (u64 *)mm->pgd;
	for (lvl = 0; lvl < 3; lvl++) {
		int idx = (va >> pwalk_shift[lvl]) & 0x1ff;

		e = READ_ONCE(tbl[idx]);
		pr_info("[paradise] walk %s %llx L%d idx %d @%px = %llx\n",
			tag, va, lvl, idx, &tbl[idx], e);
		if (!(e & 1))
			return;
		if (lvl == 2)
			return;
		if ((e & DESC_TABLE) != DESC_TABLE)
			return;
		tbl = (u64 *)__va(PTE_ADDR(e));
	}
}
#else
/* Generic walk for 4-level targets (VA_BITS=48): PGD->PUD->PMD->PTE.
 * The array size and terminal indices follow PARADISE_PGTABLE_LEVELS; the
 * per-level shifts come from the target's asm/pgtable-hwdef.h. */
static const int pwalk_shift[PARADISE_PGTABLE_LEVELS] = {
#if PARADISE_PGTABLE_LEVELS == 4
	PGDIR_SHIFT, PUD_SHIFT, PMD_SHIFT, PAGE_SHIFT
#elif PARADISE_PGTABLE_LEVELS == 3
	PGDIR_SHIFT, PMD_SHIFT, PAGE_SHIFT
#else
#error "unsupported PARADISE_PGTABLE_LEVELS"
#endif
};
#define PWALK_LAST	(PARADISE_PGTABLE_LEVELS - 1)
#define PWALK_PMD	(PARADISE_PGTABLE_LEVELS - 2)
#define PWALK_IDX_MASK	(PTRS_PER_PTE - 1)

static u64 walk_va(struct mm_struct *mm, u64 va, bool *present)
{
	u64 *tbl, e;
	int lvl;

	*present = false;
	if (!mm || !mm->pgd)
		return 0;

	tbl = (u64 *)mm->pgd;
	for (lvl = 0; lvl < PARADISE_PGTABLE_LEVELS; lvl++) {
		e = READ_ONCE(tbl[(va >> pwalk_shift[lvl]) & PWALK_IDX_MASK]);
		if (!(e & 1))
			return 0;
		if (lvl == PWALK_LAST) {
			if ((e & DESC_TABLE) != DESC_TABLE)
				return 0;
			*present = true;
			return PTE_ADDR(e) | (va & ~PAGE_MASK);
		}
		if ((e & DESC_TABLE) == DESC_TABLE) {
			tbl = (u64 *)__va(PTE_ADDR(e));
			continue;
		}
		if ((e & DESC_TABLE) == DESC_BLOCK) {
			u64 bmask = (1ULL << pwalk_shift[lvl]) - 1;

			*present = true;
			return PTE_ADDR(e) | (va & bmask);
		}
		return 0;
	}
	return 0;
}

/* PMD entry for a user VA (the level pte_offset_map_lock() needs). */
static pmd_t *walk_pmd(struct mm_struct *mm, u64 va)
{
	u64 *tbl, e;
	int lvl;

	if (!mm || !mm->pgd)
		return NULL;
	tbl = (u64 *)mm->pgd;
	for (lvl = 0; lvl < PWALK_PMD + 1; lvl++) {
		int idx = (va >> pwalk_shift[lvl]) & PWALK_IDX_MASK;

		e = READ_ONCE(tbl[idx]);
		if (!(e & 1) || (e & DESC_TABLE) != DESC_TABLE)
			return NULL;
		if (lvl == PWALK_PMD)
			return (pmd_t *)&tbl[idx];
		tbl = (u64 *)__va(PTE_ADDR(e));
	}
	return NULL;
}

static u64 *walk_ptep(struct mm_struct *mm, u64 va)
{
	u64 *tbl, e;
	int lvl;

	if (!mm || !mm->pgd)
		return NULL;
	tbl = (u64 *)mm->pgd;
	for (lvl = 0; lvl < PARADISE_PGTABLE_LEVELS; lvl++) {
		int idx = (va >> pwalk_shift[lvl]) & PWALK_IDX_MASK;

		e = READ_ONCE(tbl[idx]);
		if (!(e & 1))
			return NULL;
		if (lvl == PWALK_LAST)
			return (e & DESC_TABLE) == DESC_TABLE ? &tbl[idx] : NULL;
		if ((e & DESC_TABLE) != DESC_TABLE)
			return NULL;
		tbl = (u64 *)__va(PTE_ADDR(e));
	}
	return NULL;
}

static u64 *walk_ptep_faultin(struct task_struct *task, struct mm_struct *mm,
			      u64 va)
{
	struct page *pg = NULL;
	u64 *ptep;
	long n;

	ptep = walk_ptep(mm, va);
	if (ptep)
		return ptep;
	paradise_mmap_read_lock(mm);
	n = paradise_gup_remote(task, mm, va & PAGE_MASK, &pg);
	paradise_mmap_read_unlock(mm);
	if (n <= 0) {
		pr_info("[paradise] walk: gup on %llx returned %ld\n", va, n);
		return NULL;
	}
	put_page(pg);
	return walk_ptep(mm, va);
}

static void walk_trace(struct mm_struct *mm, u64 va, const char *tag)
{
	u64 *tbl, e;
	int lvl;

	if (!mm) {
		pr_info("[paradise] walk %s %llx: no mm\n", tag, va);
		return;
	}
	if (!mm->pgd) {
		pr_info("[paradise] walk %s %llx: mm %px has no pgd\n", tag, va, mm);
		return;
	}
	tbl = (u64 *)mm->pgd;
	for (lvl = 0; lvl < PARADISE_PGTABLE_LEVELS; lvl++) {
		int idx = (va >> pwalk_shift[lvl]) & PWALK_IDX_MASK;

		e = READ_ONCE(tbl[idx]);
		pr_info("[paradise] walk %s %llx L%d idx %d @%px = %llx\n",
			tag, va, lvl, idx, &tbl[idx], e);
		if (!(e & 1))
			return;
		if (lvl == PWALK_LAST)
			return;
		if ((e & DESC_TABLE) != DESC_TABLE)
			return;
		tbl = (u64 *)__va(PTE_ADDR(e));
	}
}
#endif
#line 1106

static void dcache_inval(const void *addr, size_t len)
{
	u64 p = (u64)addr & ~63ULL;
	u64 end = ((u64)addr + len + 63) & ~63ULL;

	for (; p < end; p += 64)
		asm volatile("dc civac, %0" : : "r"(p) : "memory");
	dsb(sy);
}

static void dcache_clean(const void *addr, size_t len)
{
	u64 p = (u64)addr & ~63ULL;
	u64 end = ((u64)addr + len + 63) & ~63ULL;

	for (; p < end; p += 64)
		asm volatile("dc cvac, %0" : : "r"(p) : "memory");
	dsb(sy);
}

static struct task_struct *pid_to_task(int pid)
{
	struct pid *p = find_get_pid(pid);
	struct task_struct *t;

	if (!p)
		return NULL;
	t = get_pid_task(p, PIDTYPE_PID);
	put_pid(p);
	return t;
}

/* 0, -EFAULT, -ESRCH, -EINVAL */
static int mem_read(struct w_mem_req *r)
{
	struct task_struct *task;
	struct mm_struct *mm;
	void __user *ubuf;
	u64 off = 0;
	bool present;
	int ret = 0;

	if (!r || !r->b || !r->size)
		return -EINVAL;
	ubuf = (void __user *)r->b;
#if PARADISE_COMPAT_ACCESS_OK_2ARG
#line 1152
	if (!access_ok(ubuf, r->size))
#else
#line 1152
	if (!access_ok(VERIFY_WRITE, ubuf, r->size))
#endif
#line 1153
		return -EFAULT;

	task = pid_to_task(r->pid);
	if (!task)
		return -ESRCH;
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return -ESRCH;
	}

	while (off < r->size) {
		u64 va = r->a + off;
		u64 pa = walk_va(mm, va, &present);
		u64 chunk;

		if (!present || !pa)
			break;
		if (!r->pa)
			r->pa = pa;
		chunk = PAGE_SIZE - (va & ~PAGE_MASK);
		if (chunk > (r->size - off))
			chunk = r->size - off;

		dcache_inval(__va(pa & PAGE_MASK), PAGE_SIZE);
		if (__arch_copy_to_user((u8 __user *)ubuf + off, __va(pa), chunk)) {
			ret = -EFAULT;
			break;
		}
		off += chunk;
	}

	if (ret == 0 && off < r->size) {
		int n = fn_access_process_vm(task, r->a + off,
					     (u8 __user *)ubuf + off,
					     r->size - off, 0);

		if (n <= 0 || (u64)n < r->size - off)
			ret = -EFAULT;
	}

	mmput(mm);
	put_task_struct(task);
	return ret;
}

static int mem_write(struct w_mem_req *r)
{
	struct task_struct *task;
	struct mm_struct *mm;
	void __user *ubuf;
	u64 off = 0;
	bool present;
	int ret = 0;

	if (!r || !r->b || !r->size)
		return -EINVAL;
	ubuf = (void __user *)r->b;
#if PARADISE_COMPAT_ACCESS_OK_2ARG
#line 1211
	if (!access_ok(ubuf, r->size))
#else
#line 1211
	if (!access_ok(VERIFY_READ, ubuf, r->size))
#endif
#line 1212
		return -EFAULT;

	task = pid_to_task(r->pid);
	if (!task)
		return -ESRCH;
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return -ESRCH;
	}

	while (off < r->size) {
		u64 va = r->a + off;
		u64 pa = walk_va(mm, va, &present);
		u64 chunk;

		if (!present || !pa)
			break;
		if (!r->pa)
			r->pa = pa;
		chunk = PAGE_SIZE - (va & ~PAGE_MASK);
		if (chunk > (r->size - off))
			chunk = r->size - off;

		if (__arch_copy_from_user(__va(pa), (const u8 __user *)ubuf + off,
					  chunk)) {
			ret = -EFAULT;
			break;
		}
		dcache_clean(__va(pa & PAGE_MASK), PAGE_SIZE);
		off += chunk;
	}

	if (ret == 0 && off < r->size) {
		int n = fn_access_process_vm(task, r->a + off,
					     (u8 __user *)ubuf + off,
					     r->size - off, 1);

		if (n <= 0 || (u64)n < r->size - off)
			ret = -EFAULT;
	}

	mmput(mm);
	put_task_struct(task);
	return ret;
}

/* kernel-side read of a target VA (cmdline, ELF header) */
static int read_target(struct mm_struct *mm, struct task_struct *task,
		       u64 va, void *dst, size_t len)
{
	u8 *out = dst;
	size_t off = 0;

	while (off < len) {
		bool present;
		u64 pa = walk_va(mm, va + off, &present);
		size_t chunk;

		if (!present || !pa)
			break;
		chunk = PAGE_SIZE - ((va + off) & ~PAGE_MASK);
		if (chunk > len - off)
			chunk = len - off;
		dcache_inval(__va(pa & PAGE_MASK), PAGE_SIZE);
		memcpy(out + off, __va(pa), chunk);
		off += chunk;
	}
	if (off == len)
		return 0;
	if (task) {
		int n = fn_access_process_vm(task, va + off, out + off,
					     len - off, 0);

		if (n > 0 && (size_t)n == len - off)
			return 0;
	}
	return -EFAULT;
}

/* =====================================================================
 * process / module queries
 * ===================================================================== */
static int list_processes(struct w_list_req *r)
{
	struct task_struct *p;
	u8 *kbuf;
	u64 count = 0;

	if (!r || !r->bitmap || r->size < 8 || r->size > (1u << 20))
		return -EINVAL;

	kbuf = kzalloc(r->size, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	rcu_read_lock();
	for_each_process(p) {
		int pid = p->pid;

		if (pid < 0 || (u64)pid >= 65536)
			continue;
		if ((u64)pid >= r->size * 8)
			continue;
		kbuf[pid >> 3] |= 1u << (pid & 7);
		count++;
	}
	rcu_read_unlock();

	if (copy_to_user((void __user *)r->bitmap, kbuf, r->size)) {
		kfree(kbuf);
		return -EFAULT;
	}
	kfree(kbuf);
	r->count = count;
	return 0;
}

static int cmdline_of(struct task_struct *task, char *out, int len)
{
	struct mm_struct *mm;
	u64 start, end;
	int n;

	out[0] = 0;
	mm = get_task_mm(task);
	if (!mm)
		return -ESRCH;
	start = mm->arg_start;
	end = mm->arg_end;
	if (!start || end <= start) {
		mmput(mm);
		return -ENOENT;
	}
	if (end - start > (u64)len - 1)
		end = start + len - 1;
	n = (int)(end - start);
	if (read_target(mm, task, start, out, n)) {
		mmput(mm);
		return -EFAULT;
	}
	mmput(mm);
	out[n] = 0;
	return 0;
}

#define PROC_SCAN_MAX 2048

static int find_process_by_name(const char *name, s32 *pid_out)
{
	struct task_struct **arr;
	struct task_struct *p;
	char buf[256];
	size_t want;
	int n = 0, i, ret = -ESRCH;

	if (!name)
		return -EINVAL;
	want = strnlen(name, 255);
	if (!want)
		return -EINVAL;

	arr = kcalloc(PROC_SCAN_MAX, sizeof(*arr), GFP_KERNEL);
	if (!arr)
		return -ENOMEM;

	rcu_read_lock();
	for_each_process(p) {
		if (n >= PROC_SCAN_MAX)
			break;
		if (!p->mm)
			continue;
		get_task_struct(p);
		arr[n++] = p;
	}
	rcu_read_unlock();

	for (i = 0; i < n; i++) {
		struct task_struct *t = arr[i];
		const char *base;
		bool hit = false;

		if (!cmdline_of(t, buf, sizeof(buf))) {
			base = strrchr(buf, '/');
			base = base ? base + 1 : buf;
			if (!strncmp(base, name, want) || strstr(buf, name))
				hit = true;
		}
		if (!hit && !strncmp(t->comm, name, want))
			hit = true;
		if (hit) {
			*pid_out = t->pid;
			ret = 0;
			put_task_struct(t);
			i++;
			break;
		}
		put_task_struct(t);
	}
	for (; i < n; i++)
		put_task_struct(arr[i]);
	kfree(arr);
	return ret;
}

/* lowest vm_start / highest vm_end of any mapping of `name` inside mm */
static int module_bounds(struct mm_struct *mm, const char *name, u32 name_len,
			 u64 *start_out, u64 *end_out)
{
	struct vm_area_struct *vma;
	u64 start = 0, end = 0;
	size_t n = name_len ? name_len : strlen(name);

	if (!start_out || !end_out || !n)
		return -EINVAL;

	down_read(&mm->mmap_sem);
	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		const char *dname;

		if (!vma->vm_file)
			continue;
		dname = vma->vm_file->f_path.dentry->d_name.name;
		if (!dname)
			continue;
		if (strncmp(dname, name, n))
			continue;
		if (!start || vma->vm_start < start)
			start = vma->vm_start;
		if (vma->vm_end > end)
			end = vma->vm_end;
	}
	up_read(&mm->mmap_sem);

	if (!start)
		return -ENOENT;
	*start_out = start;
	*end_out = end;
	return 0;
}

static int module_query(struct w_module_req *r)
{
	struct task_struct *task;
	struct mm_struct *mm;
	u64 start = 0, end = 0;
	int ret;

	if (!r)
		return -EINVAL;
	r->name[255] = 0;
	task = pid_to_task(r->pid);
	if (!task)
		return -ESRCH;
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return -ESRCH;
	}
	ret = module_bounds(mm, r->name, r->name_len, &start, &end);
	mmput(mm);
	put_task_struct(task);
	if (ret)
		return ret;
	r->base = start;
	r->size = end - start;
	return 0;
}

static u64 elf_base_of(struct task_struct *task)
{
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	u64 base = 0;

	mm = get_task_mm(task);
	if (!mm)
		return 0;
	down_read(&mm->mmap_sem);
	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		if (vma->vm_file && vma->vm_file == mm->exe_file) {
			base = vma->vm_start;
			break;
		}
	}
	up_read(&mm->mmap_sem);
	mmput(mm);
	return base;
}

/* =====================================================================
 * should_hide / hide_task_* / hide_kgsl_* / do_hide_process
 *
 * Pure logic lives in hide_core.h (shared with the 5.10 differential
 * harness).  The 4.9 driver supplies mutexes, hook slots and pid_exists.
 * ===================================================================== */
static int should_hide(void)
{
	return hc_should_hide(g_hide_state.kgsl, (u32)current->pid);
}

static int hide_task_install(pid_t pid)
{
	return hc_hide_task_install(&g_hide_state, &g_hc_ops, pid);
}

static int hide_task_remove(pid_t pid)
{
	return hc_hide_task_remove(&g_hide_state, &g_hc_ops, pid);
}

static int hide_task_is_hidden(pid_t pid)
{
	return hc_hide_task_is_hidden(&g_hide_state, &g_hc_ops, pid);
}

static int hide_kgsl_install(pid_t pid)
{
	return hc_hide_kgsl_install(&g_hide_state, &g_hc_ops, pid);
}

static void hide_kgsl_remove(pid_t pid)
{
	hc_hide_kgsl_remove(&g_hide_state, &g_hc_ops, pid);
}

static int do_hide_process(const void __user *arg)
{
	return hc_do_hide_process(&g_hide_state, &g_hc_ops, arg);
}

static void hide_core_cleanup(void)
{
	hc_hide_task_cleanup(&g_hide_state, &g_hc_ops);
	hc_hide_kgsl_cleanup(&g_hide_state, &g_hc_ops);
}
