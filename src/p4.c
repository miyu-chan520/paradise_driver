
/* =====================================================================
 * breakpoint installation: the hardware surface lives in the raw backend
 * (see p4's raw section); no perf path is compiled in.
 * ===================================================================== */

/* =====================================================================
 * ptebp / clonebp trap plumbing
 * ===================================================================== */
#define MAX_SETS 8
static struct pbp_set *g_pte_sets[MAX_SETS];
static struct pbp_set *g_clone_sets[MAX_SETS];
static DEFINE_SPINLOCK(g_bp_reg_lock);

static struct insn_hook g_pgf_hook;
static struct insn_hook g_dbg_hook;
static bool g_trap_ready;
static void bp_pte_disarm(struct pbp_set *s);
static void bp_clone_unmap(struct pbp_set *s);

static int bp_reg_add(struct pbp_set **arr, struct pbp_set *s)
{
	unsigned long flags;
	int i, rc = -ENOSPC;

	spin_lock_irqsave(&g_bp_reg_lock, flags);
	for (i = 0; i < MAX_SETS; i++) {
		if (arr[i] == s) {
			rc = 0;         /* already registered: never add a duplicate */
			break;
		}
		if (!arr[i]) {
			arr[i] = s;
			rc = 0;
			break;
		}
	}
	spin_unlock_irqrestore(&g_bp_reg_lock, flags);
	return rc;
}

static void bp_reg_del(struct pbp_set **arr, struct pbp_set *s)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&g_bp_reg_lock, flags);
	for (i = 0; i < MAX_SETS; i++) {
		if (arr[i] == s) {
			arr[i] = NULL;
			break;
		}
	}
	spin_unlock_irqrestore(&g_bp_reg_lock, flags);
}

/* set or clear the EL0-execute-inhibit bit on the page backing addr */
static void pte_trap(struct mm_struct *mm, u64 addr, bool on)
{
	u64 *ptep;
	u64 v;

	if (!mm)
		return;
	ptep = walk_ptep(mm, addr);
	if (!ptep)
		return;
	v = READ_ONCE(*ptep);
	if (on)
		v |= PTE_UXN_BIT;
	else
		v &= ~PTE_UXN_BIT;
	WRITE_ONCE(*ptep, v);
	/* ASID-scoped shootdown leaves the live entry in place when the task is
	 * already executing on another CPU with a valid TLB line, and a stale
	 * line is identical to "the arm did nothing".  VMALLE1IS is the hammer:
	 * every stage-1 entry for the VMID goes, on every CPU. */
	flush_tlb_all();
}

static bool bp_scope_match(struct pbp_set *s, u32 scope)
{
	if (scope == BP_SCOPE_MAIN)
		return current->pid == s->tgid;
	if (scope == BP_SCOPE_OTHERS)
		return current->pid != s->tgid &&
		       (current->tgid == s->tgid || current->pid == s->tgid);
	return current->pid == s->tgid || current->tgid == s->tgid;
}

static void bp_coord_for_pc(struct pbp_set *s, struct pbp_point *p, u64 pc)
{
	unsigned long flags;
	u32 i;

	spin_lock_irqsave(&p->lock, flags);
	if (!p->dead && p->recs) {
		for (i = 0; i < p->used && i < BP_MAX_RECORDS; i++) {
			if (p->recs[i].pc == pc && p->recs[i].hit_count) {
				bp_coord_push(s, p, &p->recs[i]);
				break;
			}
		}
	}
	spin_unlock_irqrestore(&p->lock, flags);
}

/* raw hwbp backend state (defined below; the exception hook needs it here) */
struct raw_pt {
	struct pbp_point *pt;
	u64 addr;
	u64 ctrl;
};
static bool raw_active;
static s32 raw_tgid;
static struct raw_pt *raw_match(bool wp, u64 addr, struct pt_regs *regs);

/* arch/arm64/mm/fault.c: instruction abort (EC 0x20) on an EL0 fetch that
 * hit the UXN bit this surface owns */
static int paradise_page_fault(u64 addr, u32 esr, struct pt_regs *regs)
{
	int (*orig)(u64, u32, struct pt_regs *) = (void *)g_pgf_hook.tramp;
	u32 ec = (esr >> 26) & 0x3f;
	struct pbp_set *hit_set = NULL;
	struct pbp_point *hit = NULL;
	unsigned long flags;
	bool targets_me = false;
	int i, j;

	if (!user_mode(regs) || ec != 0x20)
		return orig(addr, esr, regs);
	/* nothing armed on this surface: this is every other app's EL0
	 * instruction abort, not ours - no log, no scan */
	if (!READ_ONCE(g_pte_sets[0]))
		return orig(addr, esr, regs);

	spin_lock_irqsave(&g_bp_reg_lock, flags);
	for (i = 0; i < MAX_SETS && !hit; i++) {
		struct pbp_set *s = g_pte_sets[i];

		if (!s)
			continue;
		if (s->tgid == current->tgid || s->tgid == current->pid)
			targets_me = true;
		for (j = 0; j < (int)s->count; j++) {
			struct pbp_point *p = &s->pt[j];

			/* page granularity: the prefetcher decides which
			 * instruction in the stream reports the abort, so an
			 * exact-PC match both misses and livelocks the task
			 * (handle_mm_fault() returns 0 for a present PTE and
			 * the instruction simply re-faults) */
			if ((p->cfg.address ^ addr) & PAGE_MASK)
				continue;
			if (!bp_scope_match(s, p->cfg.scope))
				continue;
			hit_set = s;
			hit = p;
			break;
		}
	}
	if (!hit) {
		spin_unlock_irqrestore(&g_bp_reg_lock, flags);
		/* only a process the client armed is worth a line: every
		 * other EL0 abort in the system lands here too */
		if (targets_me)
			pr_info_ratelimited("[paradise] EL0 IA tgid=%d addr=%llx esr=%08x pc=%llx: no page match\n",
					    current->tgid, addr, esr, regs->pc);
		return orig(addr, esr, regs);
	}
	hit->armed = false;
	spin_unlock_irqrestore(&g_bp_reg_lock, flags);
	pr_info_ratelimited("[paradise] ptebp hit pc=%llx fault=%llx\n",
			    regs->pc, addr);

	/* let the instruction run once, then trap again on the step exception */
	pte_trap(current->mm, hit->cfg.address, false);
	bp_record_hit(hit, regs);
	if (hit_set->kind == BPK_PTE)
		bp_coord_for_pc(hit_set, hit, regs->pc);
	if (bp_emulate(regs)) {
		/* executed in software: re-arm the page now instead of waiting
		 * for a step completion */
		pte_trap(current->mm, hit->cfg.address, true);
		hit->armed = true;
	} else {
		/* only instructions the emulator deliberately refuses land
		 * here (atomics, msr/mrs, unimplemented vector forms); the
		 * line makes that visible on the next device run */
		pr_info_ratelimited("[paradise] ptebp: step fallback pc=%llx\n",
				    regs->pc);
		bp_step_arm(hit, regs);
	}
	return 0;
}

static void pte_rearm_all(struct mm_struct *mm)
{
	unsigned long flags;
	int i, j;

	spin_lock_irqsave(&g_bp_reg_lock, flags);
	for (i = 0; i < MAX_SETS; i++) {
		struct pbp_set *s = g_pte_sets[i];

		if (!s || s->tgid != current->tgid)
			continue;
		for (j = 0; j < (int)s->count; j++) {
			struct pbp_point *p = &s->pt[j];

			if (p->armed)
				continue;
			if (!bp_scope_match(s, p->cfg.scope))
				continue;
			pte_trap(mm, p->cfg.address, true);
			p->armed = true;
		}
	}
	spin_unlock_irqrestore(&g_bp_reg_lock, flags);
}

/* arch/arm64/kernel/debug-monitors.c */
static int paradise_debug_exception(u64 addr_if_watchpoint, u32 esr,
				    struct pt_regs *regs)
{
	int (*orig)(u64, u32, struct pt_regs *) = (void *)g_dbg_hook.tramp;
	u32 ec = (esr >> 26) & 0x3f;
	unsigned long flags;
	int i, j;
	u64 pc = instruction_pointer(regs);

	/* raw hwbp backend: hardware breakpoint (0x30) or watchpoint (0x34) */
	if (raw_active && user_mode(regs) && (ec == 0x30 || ec == 0x34)) {
		struct raw_pt *rp = raw_match(ec == 0x34, addr_if_watchpoint,
					      regs);

		if (rp && rp->pt && rp->pt->recs) {
			struct pbp_point *p = rp->pt;

			if (current->tgid == raw_tgid)
				bp_record_hit(p, regs);
			if (!bp_emulate(regs))
				bp_step_arm(p, regs);
			return 1;            /* handled: no SIGTRAP */
		}
	}

	if (ec == 0x3c && user_mode(regs)) {   /* BRK from a cloned page */
		struct pbp_point *hit = NULL;

		pr_info_ratelimited("[paradise] EL0 BRK tgid=%d pc=%llx\n",
				    current->tgid, pc);
		spin_lock_irqsave(&g_bp_reg_lock, flags);
		for (i = 0; i < MAX_SETS && !hit; i++) {
			struct pbp_set *s = g_clone_sets[i];

			if (!s)
				continue;
			for (j = 0; j < (int)s->count; j++) {
				struct pbp_point *p = &s->pt[j];

				if (p->cfg.address != pc)
					continue;
				if (!bp_scope_match(s, p->cfg.scope))
					continue;
				hit = p;
				break;
			}
		}
		spin_unlock_irqrestore(&g_bp_reg_lock, flags);
		if (hit) {
			bp_record_hit(hit, regs);
			regs->pc = pc + 4;   /* skip the injected BRK */
			return 1;            /* handled: no SIGTRAP */
		}
	}

	/* EL0 software step we armed to let one instruction retire after a
	 * UXN fault: do exactly what single_step_handler() ->
	 * reinstall_suspended_bps() would do - re-enable the debug registers,
	 * clear the step - then re-arm the page and swallow the exception.
	 * EC 0x32 is "Software Step from a lower Exception level"; 0x36 does
	 * not exist and was why the SIGTRAP kept leaking.
	 *
	 * Forwarding to the original handler instead would call
	 * send_user_sigtrap(TRAP_TRACE) whenever no debug_info flag was set,
	 * which kills a task that has no SIGTRAP handler. */
	if (ec == 0x32 && user_mode(regs) &&
	    (current->thread.debug.bps_disabled ||
	     current->thread.debug.wps_disabled)) {
		struct debug_info *di = &current->thread.debug;

		pr_info_ratelimited("[paradise] EL0 step tgid=%d pc=%llx\n",
				    current->tgid, pc);
		if (di->bps_disabled) {
			di->bps_disabled = 0;
			wb_toggle(AARCH64_DBG_REG_BCR, 1);
		}
		if (di->wps_disabled) {
			di->wps_disabled = 0;
			wb_toggle(AARCH64_DBG_REG_WCR, 1);
		}
		di->suspended_step = 0;
		if (fn_user_disable_single_step)
			fn_user_disable_single_step(current);
		pte_rearm_all(current->mm);
		return 1;
	}

	return orig(addr_if_watchpoint, esr, regs);
}

/* the fault dispatch table is read-only data that kallsyms still names: the
 * two entries an EL0 instruction abort can land on are index 7 (level 3
 * translation fault) and index 15 (level 3 permission fault).  Printing them
 * next to the hooked symbols proves, on the device, that the hook sits on the
 * function the abort actually calls - %pS resolves the target name. */
static int trap_hooks_install(void)
{
	void *pgf, *dbg;
	int ret;

	if (g_trap_ready)
		return 0;
	pgf = ksym(P_DO_PAGE_FAULT);
	dbg = ksym(P_DO_DEBUG_EXCEPTION);
	if (!pgf || !dbg)
		return -ENOENT;
	bp_step_resolve();
	if (!fn_user_enable_single_step || !fn_user_disable_single_step)
		return -ENOENT;
	ret = hook_install(&g_pgf_hook, pgf, paradise_page_fault);
	if (ret)
		return ret;
	ret = hook_install(&g_dbg_hook, dbg, paradise_debug_exception);
	if (ret) {
		hook_uninstall(&g_pgf_hook);
		return ret;
	}
	g_trap_ready = true;
	return 0;
}

/* =====================================================================
 * raw debug-register backend (the reference's mechanism)
 *
 * Selected with hwbp_raw=1.  The points are programmed straight into
 * DBGBVR/DBGBCR (and WVR/WCR) on every cpu, and the debug exception hook
 * matches the faulting address, applies the record and emulates the
 * instruction.  No perf layer, no per-thread events.
 *
 * Synchronization: the exception path never takes raw_lock.  Removal sets
 * raw_active = false, then clears the registers on every cpu with an IPI;
 * an IPI is only delivered after an in-flight exception handler returns, so
 * once the clear round completes no handler can still reference the points.
 * ===================================================================== */
#define RAW_MAX 16
static struct raw_pt raw_bp[RAW_MAX];
static int raw_nbp;
static struct raw_pt raw_wp[RAW_MAX];
static int raw_nwp;
static bool raw_active;
static s32 raw_tgid;
static struct pbp_set *raw_owner;
static DEFINE_MUTEX(raw_lock);
static void (*fn_enable_debug_monitors)(int el);
static void (*fn_disable_debug_monitors)(int el);
static DEFINE_PER_CPU(bool, raw_mde_on);
static DEFINE_PER_CPU(bool, raw_armed);

static u32 raw_len_bits(u32 length)
{
	switch (length) {
	case 1: return ARM_BREAKPOINT_LEN_1;
	case 2: return ARM_BREAKPOINT_LEN_2;
	case 3: return ARM_BREAKPOINT_LEN_3;
	case 4: return ARM_BREAKPOINT_LEN_4;
	case 5: return ARM_BREAKPOINT_LEN_5;
	case 6: return ARM_BREAKPOINT_LEN_6;
	case 7: return ARM_BREAKPOINT_LEN_7;
	default: return ARM_BREAKPOINT_LEN_8;
	}
}

/* same ctrl word the kernel's encode_ctrl_reg() builds for a user point */
static u64 raw_ctrl(u32 type, u32 length)
{
	u32 t = type == BP_TYPE_READ ? ARM_BREAKPOINT_LOAD :
		type == BP_TYPE_WRITE ? ARM_BREAKPOINT_STORE :
		type == BP_TYPE_READ_WRITE ?
			(ARM_BREAKPOINT_LOAD | ARM_BREAKPOINT_STORE) :
		ARM_BREAKPOINT_EXECUTE;
	u32 l = type == BP_TYPE_EXECUTE ? ARM_BREAKPOINT_LEN_4 :
		raw_len_bits(length);

	return ((u64)l << 5) | ((u64)t << 3) |
	       ((u64)AARCH64_BREAKPOINT_EL0 << 1) | 1;
}

/* watchpoint: the byte-address-select field shifts with the address offset,
 * exactly like arch_validate_hwbkpt_settings() does (ctrl.len <<= offset) */
static u64 raw_ctrl_wp(u32 type, u32 length, u32 off)
{
	u32 t = type == BP_TYPE_READ ? ARM_BREAKPOINT_LOAD :
		type == BP_TYPE_WRITE ? ARM_BREAKPOINT_STORE :
		(ARM_BREAKPOINT_LOAD | ARM_BREAKPOINT_STORE);

	return (((u64)raw_len_bits(length) << off) << 5) | ((u64)t << 3) |
	       ((u64)AARCH64_BREAKPOINT_EL0 << 1) | 1;
}

/* Idempotent: called on every context switch into the watched tgid (and
 * again from raw_run), so a slot that already holds this exact point is
 * reused instead of filling the next slot.  An enabled slot owned by the
 * kernel (ptrace/perf) has a different control word and is never touched;
 * a disabled slot is free.  CPU hotplug's hw_breakpoint_reset clears every
 * slot and CPU PM can clear MDSCR, so both the registers and the monitor
 * bit are re-established on each arm. */
static void raw_prog_regs(int reg, struct raw_pt *pts, int n, u64 mask)
{
	bool used[16] = { false };
	int max = wb_slots(reg), i, s;

	for (i = 0; i < n && i < RAW_MAX; i++) {
		int chosen = -1, free_slot = -1;

		for (s = 0; s < max && s < 16; s++) {
			u64 c, a;

			if (used[s])
				continue;
			c = wb_read(reg, s);
			a = wb_read_val(reg, s);
			if ((c & 1) && ((a & ~mask) == (pts[i].addr & ~mask)) &&
			    c == pts[i].ctrl) {
				chosen = s;
				break;
			}
			if (!(c & 1) && free_slot < 0)
				free_slot = s;
		}
		if (chosen < 0)
			chosen = free_slot;
		if (chosen < 0 || chosen >= 16)
			break;
		wb_write_val(reg, chosen, pts[i].addr);
		wb_write(reg, chosen, pts[i].ctrl);
		used[chosen] = true;
	}
}

/* MDSCR.MDE: without the monitor enabled the registers are inert.  The
 * kernel's enable_debug_monitors() can skip the write when its per-cpu
 * refcount survived a CPU hotplug, so force the bit directly as well. */
static void raw_mdscr_mde_on(void)
{
	unsigned long flags;
	u32 mdscr;

	local_dbg_save(flags);
	asm volatile("mrs %0, mdscr_el1" : "=r"(mdscr));
	if (!(mdscr & DBG_MDSCR_MDE)) {
		mdscr |= DBG_MDSCR_MDE;
		asm volatile("msr mdscr_el1, %0" :: "r"(mdscr));
		asm volatile("isb");
	}
	local_dbg_restore(flags);
}

static void raw_prog_cpu(void *info)
{
	(void)info;
	raw_prog_regs(AARCH64_DBG_REG_BCR, raw_bp, raw_nbp, 0x3ULL);
	raw_prog_regs(AARCH64_DBG_REG_WCR, raw_wp, raw_nwp, 0x7ULL);
	if (fn_enable_debug_monitors && !this_cpu_read(raw_mde_on)) {
		fn_enable_debug_monitors(0);       /* DBG_ACTIVE_EL0 */
		this_cpu_write(raw_mde_on, true);
	}
	raw_mdscr_mde_on();
	asm volatile("isb");
}

/* clear only the slots that carry one of our points */
static void raw_clear_cpu(void *info)
{
	int i, k, n;

	(void)info;
	n = wb_slots(AARCH64_DBG_REG_BCR);
	for (i = 0; i < n && i < 16; i++) {
		u64 c = wb_read(AARCH64_DBG_REG_BCR, i);
		u64 a = wb_read_val(AARCH64_DBG_REG_BCR, i);

		if (!(c & 1))
			continue;
		for (k = 0; k < raw_nbp; k++)
			if ((a & ~3ULL) == (raw_bp[k].addr & ~3ULL)) {
				wb_write(AARCH64_DBG_REG_BCR, i, 0);
				break;
			}
	}
	n = wb_slots(AARCH64_DBG_REG_WCR);
	for (i = 0; i < n && i < 16; i++) {
		u64 c = wb_read(AARCH64_DBG_REG_WCR, i);
		u64 a = wb_read_val(AARCH64_DBG_REG_WCR, i);

		if (!(c & 1))
			continue;
		for (k = 0; k < raw_nwp; k++)
			if ((a & ~7ULL) == (raw_wp[k].addr & ~7ULL)) {
				wb_write(AARCH64_DBG_REG_WCR, i, 0);
				break;
			}
	}
	asm volatile("isb");
	if (fn_disable_debug_monitors && this_cpu_read(raw_mde_on)) {
		fn_disable_debug_monitors(0);
		this_cpu_write(raw_mde_on, false);
	}
}

static void raw_run(void (*fn)(void *))
{
	unsigned long flags;

	smp_call_function(fn, NULL, 1);
	preempt_disable();
	local_irq_save(flags);
	fn(NULL);
	local_irq_restore(flags);
	preempt_enable();
}

/* =====================================================================
 * context-switch programming
 *
 * cpu_switch_to is the one switch point 4.9 exposes by symbol.  The hook is
 * assembly, not C: it must hand the replayed prologue the exact register
 * state it had at entry, and a C function cannot promise that.  It saves
 * x0..x30, programs or clears this cpu's registers for the incoming task,
 * restores everything, replays the four prologue instructions, and resumes
 * at cpu_switch_to+16.  The resume address and the context offset are set
 * before the patch, so no switch can observe half-initialized state.
 * ===================================================================== */
static struct insn_hook g_switch_hook;
static u64 switch_resume;

struct switch_ret {
	u64 resume;
	u64 off;
};

/* called only from the asm hook: keep it in the object.  Returns the address
 * to resume at (cpu_switch_to+16) and the cpu_context offset, so the thunk
 * needs no data relocation at all. */
__attribute__((__used__, __noinline__))
static struct switch_ret paradise_switch_c(struct task_struct *prev,
					   struct task_struct *next)
{
	struct switch_ret ret = {
		READ_ONCE(switch_resume),
		offsetof(struct task_struct, thread.cpu_context),
	};
	bool want = READ_ONCE(raw_active) && next->tgid == raw_tgid;

	(void)prev;   /* the hook only classifies the incoming task */

	if (want) {
		/* always re-program on switch-in: CPU hotplug/PM reset the
		 * debug registers behind our back, and raw_prog_cpu is
		 * idempotent now */
		raw_prog_cpu(NULL);
		this_cpu_write(raw_armed, true);
	} else if (this_cpu_read(raw_armed)) {
		raw_clear_cpu(NULL);
		this_cpu_write(raw_armed, false);
	}
	return ret;
}

asm(
".pushsection .text\n"
".global paradise_switch_asm\n"
"paradise_switch_asm:\n"
"	sub	sp, sp, #0x110\n"
"	stp	x0, x1, [sp, #0x00]\n"
"	stp	x2, x3, [sp, #0x10]\n"
"	stp	x4, x5, [sp, #0x20]\n"
"	stp	x6, x7, [sp, #0x30]\n"
"	stp	x8, x9, [sp, #0x40]\n"
"	stp	x10, x11, [sp, #0x50]\n"
"	stp	x12, x13, [sp, #0x60]\n"
"	stp	x14, x15, [sp, #0x70]\n"
"	stp	x16, x17, [sp, #0x80]\n"
"	stp	x18, x19, [sp, #0x90]\n"
"	stp	x20, x21, [sp, #0xa0]\n"
"	stp	x22, x23, [sp, #0xb0]\n"
"	stp	x24, x25, [sp, #0xc0]\n"
"	stp	x26, x27, [sp, #0xd0]\n"
"	stp	x28, x29, [sp, #0xe0]\n"
"	str	x30, [sp, #0xf0]\n"
"	bl	paradise_switch_c\n"
"	stp	x0, x1, [sp, #0x100]\n"
"	ldp	x0, x1, [sp, #0x00]\n"
"	ldp	x2, x3, [sp, #0x10]\n"
"	ldp	x4, x5, [sp, #0x20]\n"
"	ldp	x6, x7, [sp, #0x30]\n"
"	ldp	x8, x9, [sp, #0x40]\n"
"	ldp	x10, x11, [sp, #0x50]\n"
"	ldp	x12, x13, [sp, #0x60]\n"
"	ldp	x14, x15, [sp, #0x70]\n"
"	ldp	x16, x17, [sp, #0x80]\n"
"	ldp	x18, x19, [sp, #0x90]\n"
"	ldp	x20, x21, [sp, #0xa0]\n"
"	ldp	x22, x23, [sp, #0xb0]\n"
"	ldp	x24, x25, [sp, #0xc0]\n"
"	ldp	x26, x27, [sp, #0xd0]\n"
"	ldp	x28, x29, [sp, #0xe0]\n"
"	ldr	x30, [sp, #0xf0]\n"
"	ldp	x16, x10, [sp, #0x100]\n"
"	add	sp, sp, #0x110\n"
"	add	x8, x0, x10\n"
"	mov	x9, sp\n"
"	stp	x19, x20, [x8], #16\n"
"	br	x16\n"
".popsection\n");
extern void paradise_switch_asm(void);

static int switch_hook_install(void)
{
	void *target;
	int ret;

	if (g_switch_hook.live)
		return 0;
	target = ksym(P_CPU_SWITCH_TO);
	if (!target)
		return -ENOENT;
	switch_resume = (u64)target + 16;
	ret = hook_install(&g_switch_hook, target, (void *)paradise_switch_asm);
	if (ret)
		return ret;
	return 0;
}

static int bp_raw_install(struct pbp_set *s, const struct w_bp_config *cfg)
{
	struct task_struct *leader;
	int i, rc = 0;

	if (cfg->point_count < 1 || cfg->point_count > BP_MAX_POINTS)
		return -EINVAL;
	for (i = 0; i < (int)cfg->point_count; i++) {
		const struct w_bp_point *c = &cfg->points[i];

		if (!c->address || c->type < BP_TYPE_READ ||
		    c->type > BP_TYPE_EXECUTE || c->scope > BP_SCOPE_ALL)
			return -EINVAL;
		if (c->length < 1 || c->length > 8)
			return -EINVAL;
	}
	leader = pid_to_task(cfg->tgid);
	if (!leader)
		return -ESRCH;
	if (leader->tgid != cfg->tgid) {
		put_task_struct(leader);
		return -EINVAL;
	}
	put_task_struct(leader);

	/* the debug-exception hook is what routes a hwbp fault to us: install
	 * it now, not only when a ptebp/clonebp set happens to come first */
	rc = trap_hooks_install();
	if (rc)
		return rc;

	if (!fn_enable_debug_monitors) {
		RESOLVE(fn_enable_debug_monitors, P_ENABLE_DEBUG_MONITORS);
		RESOLVE(fn_disable_debug_monitors, P_DISABLE_DEBUG_MONITORS);
	}
	if (!fn_enable_debug_monitors || !fn_disable_debug_monitors) {
		pr_info("[paradise] hwbp raw: debug-monitor symbols unavailable\n");
		return -ENOENT;
	}

	rc = switch_hook_install();
	if (rc) {
		pr_info("[paradise] hwbp raw: switch hook failed %d\n", rc);
		return rc;
	}

	mutex_lock(&raw_lock);
	if (raw_active) {
		rc = -EBUSY;
		goto out;
	}
	raw_nbp = raw_nwp = 0;
	for (i = 0; i < (int)cfg->point_count; i++) {
		const struct w_bp_point *c = &cfg->points[i];
		struct pbp_point *p = &s->pt[i];
		u64 addr = c->address;
		u32 len = c->length;

		p->cfg = *c;
		spin_lock_init(&p->lock);
		p->recs = vzalloc(sizeof(struct w_bp_record) * BP_MAX_RECORDS);
		if (!p->recs) {
			rc = -ENOMEM;
			goto fail;
		}
		if (c->type == BP_TYPE_EXECUTE) {
			addr &= ~3ULL;
			raw_bp[raw_nbp].pt = p;
			raw_bp[raw_nbp].addr = addr;
			raw_bp[raw_nbp].ctrl = raw_ctrl(c->type, len);
			raw_nbp++;
		} else {
			u32 off = addr & 7;

			addr &= ~7ULL;
			raw_wp[raw_nwp].pt = p;
			raw_wp[raw_nwp].addr = addr;
			raw_wp[raw_nwp].ctrl = raw_ctrl_wp(c->type, len, off);
			raw_nwp++;
		}
	}
	raw_tgid = cfg->tgid;
	raw_owner = s;
	raw_active = true;
	s->count = cfg->point_count;
	s->tgid = cfg->tgid;
	s->raw = true;
	raw_run(raw_prog_cpu);
	mutex_unlock(&raw_lock);
	return 0;
fail:
	for (i = 0; i < BP_MAX_POINTS; i++)
		bp_point_free(&s->pt[i], s->kind);
	s->count = 0;
	raw_nbp = raw_nwp = 0;
out:
	mutex_unlock(&raw_lock);
	return rc;
}

static void bp_raw_remove(struct pbp_set *s)
{
	mutex_lock(&raw_lock);
	if (raw_owner == s) {
		raw_active = false;
		smp_mb();
		raw_run(raw_clear_cpu);
		raw_nbp = raw_nwp = 0;
		raw_owner = NULL;
	}
	mutex_unlock(&raw_lock);
}

/* match the exception to one of our raw points (lockless by design) */
static struct raw_pt *raw_match(bool wp, u64 addr, struct pt_regs *regs)
{
	int i, n = wp ? raw_nwp : raw_nbp;

	for (i = 0; i < n; i++) {
		struct raw_pt *r = wp ? &raw_wp[i] : &raw_bp[i];

		if (!wp && r->addr == regs->pc)
			return r;
		if (wp && addr >= (r->addr & ~7ULL) &&
		    addr < (r->addr & ~7ULL) + 8)
			return r;
	}
	return NULL;
}

/* =====================================================================
 * ptebp install: EL0 execute permission trap + coordinate ring
 * ===================================================================== */
static int bp_pte_install(struct pbp_set *s, const struct w_bp_config *cfg)
{
	struct task_struct *task;
	struct mm_struct *mm;
	int i, rc = 0;

	if (cfg->point_count < 1 || cfg->point_count > BP_MAX_POINTS)
		return -EINVAL;
	rc = trap_hooks_install();
	if (rc)
		return rc;
	task = pid_to_task(cfg->tgid);
	if (!task)
		return -ESRCH;
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return -ESRCH;
	}

	mutex_lock(&s->lock);
	/* drop any previous registration first: bp_reg_del must run before the
	 * points are reconfigured and must leave exactly one slot on success,
	 * or a later remove would leave a dangling pointer in g_pte_sets */
	bp_reg_del(g_pte_sets, s);
	bp_pte_disarm(s);
	for (i = 0; i < BP_MAX_POINTS; i++)
		bp_point_free(&s->pt[i], s->kind);
	s->count = 0;
	s->tgid = cfg->tgid;
	s->coord_head = 0;
	s->coord_count = 0;
	s->coord_seq = 0;

	if (!s->coord) {
		s->coord_cap = 2048;
		s->coord = vzalloc(sizeof(struct w_coord_sample) * s->coord_cap);
		if (!s->coord) {
			rc = -ENOMEM;
			goto out;
		}
	}

	for (i = 0; i < (int)cfg->point_count; i++) {
		const struct w_bp_point *c = &cfg->points[i];
		struct pbp_point *p = &s->pt[i];
		u64 *ptep;

		if (!c->address || (c->address & 3) || c->type != BP_TYPE_EXECUTE ||
		    c->length != 4 || c->scope > BP_SCOPE_ALL) {
			rc = -EINVAL;
			goto fail;
		}
		if (c->reserved & ~(COORD_X0_Q0_Q1_Q2 | COORD_X20_XY_X8_Z_X9 |
				    COORD_X19_XY_X9_Z_X8 | COORD_X19_Q0_Q1_Q2 |
				    COORD_X22_XY_X8_Z_X10)) {
			rc = -EINVAL;
			goto fail;
		}
		ptep = walk_ptep_faultin(task, mm, c->address);
		if (!ptep || (READ_ONCE(*ptep) & PTE_UXN_BIT)) {
			pr_info("[paradise] ptebp: addr %llx ptep %px pte %llx\n",
				c->address, ptep,
				ptep ? (unsigned long long)READ_ONCE(*ptep) : 0ULL);
			walk_trace(mm, c->address, "ptebp");
			rc = -EFAULT;      /* unmapped or already non-executable */
			goto fail;
		}
		p->cfg = *c;
		p->force_capture = (c->reserved != 0);
		spin_lock_init(&p->lock);
		p->recs = vzalloc(sizeof(struct w_bp_record) * BP_MAX_RECORDS);
		if (!p->recs) {
			rc = -ENOMEM;
			goto fail;
		}
		s->count = i + 1;
	}
	rc = bp_reg_add(g_pte_sets, s);
	if (rc)
		goto fail;
	for (i = 0; i < (int)s->count; i++) {
		pte_trap(mm, s->pt[i].cfg.address, true);
		s->pt[i].armed = true;
	}
	mutex_unlock(&s->lock);
	mmput(mm);
	put_task_struct(task);
	return 0;
fail:
	for (i = 0; i < BP_MAX_POINTS; i++)
		bp_point_free(&s->pt[i], s->kind);
	s->count = 0;
out:
	mutex_unlock(&s->lock);
	mmput(mm);
	put_task_struct(task);
	return rc;
}

/* =====================================================================
 * clonebp install: private copy of the page with a BRK at the address
 *
 * The clone page is inserted into the target mm the same way a page fault
 * inserts an anonymous page (rmap + rss + lru), and the displaced page's
 * accounting is moved out with it.  A pte swap without that bookkeeping
 * makes exit_mmap tear down a mapping it never accounted for: rss underflow,
 * "Bad page map", and the clone page freed twice.
 * ===================================================================== */
static void (*fn_page_add_new_anon_rmap)(struct page *, struct vm_area_struct *,
					 unsigned long, bool);
static void (*fn_page_add_file_rmap)(struct page *, bool);
static void (*fn_page_add_anon_rmap)(struct page *, struct vm_area_struct *,
				    unsigned long, bool);
static void (*fn_page_remove_rmap)(struct page *, bool);
static void (*fn_lru_cache_add_active_or_unevictable)(struct page *,
						     struct vm_area_struct *);
#if PARADISE_COMPAT_MM_TRACE_RSS_STAT_MM
static void (*fn_mm_trace_rss_stat)(struct mm_struct *, int, long);
#else
#line 4493
static void (*fn_mm_trace_rss_stat)(int, long, long);
#endif
#line 4494
static void (*fn_sync_icache_dcache)(pte_t, unsigned long);
static int (*fn_anon_vma_prepare)(struct vm_area_struct *);

/* rss counter update without the link-time dependency on the tree's tracing
 * hook: the counter itself is what teardown checks, the trace is replayed
 * through kallsyms when the symbol is there */
static void bp_mm_counter(struct mm_struct *mm, int member, long delta)
{
	long count = atomic_long_add_return(delta, &mm->rss_stat.count[member]);

	if (fn_mm_trace_rss_stat)
#if PARADISE_COMPAT_MM_TRACE_RSS_STAT_MM
		fn_mm_trace_rss_stat(mm, member, count);
#else
#line 4505
		fn_mm_trace_rss_stat(member, count, delta);
#endif
#line 4506
}

/* set_pte_at() minus its non-exported icache helper, which is replayed
 * through kallsyms: same RDONLY fixup, then the dcache/icache sync for an
 * executable user mapping */
static void bp_set_pte_at(struct mm_struct *mm, unsigned long addr,
			  pte_t *ptep, pte_t pte)
{
	(void)mm;   /* the 4.9 icache sync takes (pte, addr), not the mm */
	if (pte_present(pte)) {
		if (pte_sw_dirty(pte) && pte_write(pte))
			pte_val(pte) &= ~PTE_RDONLY;
		else
			pte_val(pte) |= PTE_RDONLY;
		if (pte_user_exec(pte) && !pte_special(pte) &&
		    fn_sync_icache_dcache)
			fn_sync_icache_dcache(pte, addr);
	}
	WRITE_ONCE(*ptep, pte);
}

static int clone_rmap_resolve(void)
{
	if (fn_page_remove_rmap)
		return 0;
	RESOLVE(fn_page_add_new_anon_rmap, P_PAGE_ADD_NEW_ANON_RMAP);
	RESOLVE(fn_page_add_file_rmap, P_PAGE_ADD_FILE_RMAP);
	RESOLVE(fn_page_add_anon_rmap, P_PAGE_ADD_ANON_RMAP);
	RESOLVE(fn_page_remove_rmap, P_PAGE_REMOVE_RMAP);
	RESOLVE(fn_lru_cache_add_active_or_unevictable,
		P_LRU_CACHE_ADD_ACTIVE_OR_UNEVICTABLE);
	RESOLVE(fn_mm_trace_rss_stat, P_MM_TRACE_RSS_STAT);
	RESOLVE(fn_sync_icache_dcache, P___SYNC_ICACHE_DCACHE);
	RESOLVE(fn_anon_vma_prepare, P_ANON_VMA_PREPARE);
	if (!fn_page_add_new_anon_rmap || !fn_page_add_file_rmap ||
	    !fn_page_add_anon_rmap || !fn_page_remove_rmap ||
	    !fn_lru_cache_add_active_or_unevictable || !fn_anon_vma_prepare)
		return -ENOENT;
	return 0;
}

static int bp_clone_install(struct pbp_set *s, const struct w_bp_config *cfg)
{
	struct task_struct *task;
	struct mm_struct *mm;
	int i, rc = 0;

	if (cfg->point_count < 1 || cfg->point_count > BP_MAX_POINTS)
		return -EINVAL;
	rc = trap_hooks_install();
	if (rc)
		return rc;
	rc = clone_rmap_resolve();
	if (rc)
		return rc;
	task = pid_to_task(cfg->tgid);
	if (!task)
		return -ESRCH;
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return -ESRCH;
	}

	mutex_lock(&s->lock);
	bp_reg_del(g_clone_sets, s);
	bp_clone_unmap(s);
	for (i = 0; i < BP_MAX_POINTS; i++)
		bp_point_free(&s->pt[i], s->kind);
	s->count = 0;
	s->tgid = cfg->tgid;

	for (i = 0; i < (int)cfg->point_count; i++) {
		const struct w_bp_point *c = &cfg->points[i];
		struct pbp_point *p = &s->pt[i];
		struct vm_area_struct *vma;
		struct page *orig_pg, *clone_pg;
		pmd_t *pmd;
		pte_t *ptep, orig;
		spinlock_t *ptl;
		void *clone_va;
		u64 orig_v, clone_pa, newpte, off;
		bool orig_anon;

		if (!c->address || (c->address & 3) || c->type != BP_TYPE_EXECUTE ||
		    c->length != 4 || c->scope > BP_SCOPE_ALL ||
		    c->reserved) {
			rc = -EINVAL;
			goto fail;
		}
		if (!walk_ptep_faultin(task, mm, c->address)) {
			pr_info("[paradise] clonebp: addr %llx has no pte\n",
				c->address);
			walk_trace(mm, c->address, "clonebp");
			rc = -EFAULT;
			goto fail;
		}
		spin_lock_init(&p->lock);
		p->recs = vzalloc(sizeof(struct w_bp_record) * BP_MAX_RECORDS);
		if (!p->recs) {
			rc = -ENOMEM;
			goto fail;
		}
		p->cfg = *c;
		p->force_capture = false;

		/* allocate before the pte lock: GFP_HIGHUSER_MOVABLE may
		 * reclaim, and reclaim can want the very pte lock we hold
		 * (self-deadlock, then a watchdog reboot) */
		clone_pg = alloc_page(GFP_HIGHUSER_MOVABLE | __GFP_ZERO);
		if (!clone_pg) {
			rc = -ENOMEM;
			goto fail;
		}

		down_read(&mm->mmap_sem);
		vma = find_vma(mm, c->address);
		pmd = walk_pmd(mm, c->address);
		if (!vma || c->address < vma->vm_start || !pmd ||
		    (vma->vm_flags & (VM_PFNMAP | VM_IO))) {
			up_read(&mm->mmap_sem);
			__free_pages(clone_pg, 0);
			rc = -EFAULT;
			goto fail;
		}
		/* page_add_new_anon_rmap() BUGs on a vma without an anon_vma;
		 * a read-only file mapping has none until something faults an
		 * anon page into it (a COW does exactly this prepare) */
		if (!vma->anon_vma && fn_anon_vma_prepare(vma)) {
			up_read(&mm->mmap_sem);
			__free_pages(clone_pg, 0);
			rc = -ENOMEM;
			goto fail;
		}
		ptep = pte_offset_map_lock(mm, pmd, c->address, &ptl);
		orig = *ptep;
		orig_v = pte_val(orig);
		if (!pte_present(orig) || pte_special(orig)) {
			pte_unmap_unlock(ptep, ptl);
			up_read(&mm->mmap_sem);
			__free_pages(clone_pg, 0);
			rc = -EFAULT;
			goto fail;
		}
		orig_pg = pfn_to_page(pte_pfn(orig));
		orig_anon = PageAnon(orig_pg);
		clone_va = page_address(clone_pg);
		memcpy(clone_va, page_address(orig_pg), PAGE_SIZE);
		off = c->address & ~PAGE_MASK;
		*(u32 *)((u8 *)clone_va + off) = 0xd4200000u;   /* brk #0 */
		flush_icache_range((unsigned long)clone_va,
				   (unsigned long)clone_va + PAGE_SIZE);

		/* move the mapping's accounting to the clone page */
		if (orig_anon)
			bp_mm_counter(mm, MM_ANONPAGES, -1);
		else
			bp_mm_counter(mm, MM_FILEPAGES, -1);
		fn_page_remove_rmap(orig_pg, false);

		bp_mm_counter(mm, MM_ANONPAGES, 1);
		fn_page_add_new_anon_rmap(clone_pg, vma, c->address, false);
		fn_lru_cache_add_active_or_unevictable(clone_pg, vma);
		get_page(clone_pg);          /* our own reference */

		clone_pa = page_to_phys(clone_pg) & 0x0000fffffffff000ULL;
		newpte = (orig_v & ~0x0000fffffffff000ULL) | clone_pa;
		newpte &= ~(1ULL << 52);     /* no contiguous hint */
		newpte &= ~PTE_UXN_BIT;      /* the clone is executable */
		newpte |= (1ULL << 10);      /* AF: mapped and accessed */
		bp_set_pte_at(mm, c->address, ptep, __pte(newpte));
		pte_unmap_unlock(ptep, ptl);
		up_read(&mm->mmap_sem);
		flush_tlb_all();

		p->clone_pg = clone_pg;
		p->orig_pg = orig_pg;
		p->orig_anon = orig_anon;
		p->clone_pa = clone_pa;
		p->orig_pte = orig_v;
		s->count = i + 1;
	}
	rc = bp_reg_add(g_clone_sets, s);
	if (rc)
		goto fail;
	mutex_unlock(&s->lock);
	mmput(mm);
	put_task_struct(task);
	return 0;
fail:
	bp_clone_unmap(s);
	for (i = 0; i < BP_MAX_POINTS; i++)
		bp_point_free(&s->pt[i], s->kind);
	s->count = 0;
	mutex_unlock(&s->lock);
	mmput(mm);
	put_task_struct(task);
	return rc;
}

/* restore the original page for every clone point.  If the process is gone,
 * or its pte moved on, drop our references instead: the mm already released
 * the clone through normal teardown. */
static void bp_clone_unmap(struct pbp_set *s)
{
	struct task_struct *task;
	struct mm_struct *mm;
	int i;

	if (!s->tgid)
		return;
	task = pid_to_task(s->tgid);
	mm = task ? get_task_mm(task) : NULL;
	for (i = 0; i < (int)s->count; i++) {
		struct pbp_point *p = &s->pt[i];
		bool restored = false;

		if (!p->clone_pg)
			continue;
		if (mm) {
			struct vm_area_struct *vma;
			pmd_t *pmd;
			pte_t *ptep;
			spinlock_t *ptl;

			down_read(&mm->mmap_sem);
			vma = find_vma(mm, p->cfg.address);
			pmd = walk_pmd(mm, p->cfg.address);
			if (vma && pmd) {
				ptep = pte_offset_map_lock(mm, pmd,
							  p->cfg.address, &ptl);
				if (pte_present(*ptep) &&
				    (pte_val(*ptep) & 0x0000fffffffff000ULL) ==
				    p->clone_pa) {
					if (p->orig_anon)
						bp_mm_counter(mm, MM_ANONPAGES, 1);
					else
						bp_mm_counter(mm, MM_FILEPAGES, 1);
					if (p->orig_anon)
						fn_page_add_anon_rmap(p->orig_pg,
								     vma, p->cfg.address,
								     false);
					else
						fn_page_add_file_rmap(p->orig_pg,
								      false);
					bp_set_pte_at(mm, p->cfg.address, ptep,
						       __pte(p->orig_pte));
					fn_page_remove_rmap(p->clone_pg, false);
					bp_mm_counter(mm, MM_ANONPAGES, -1);
					put_page(p->clone_pg);  /* pte reference */
					restored = true;
				}
				pte_unmap_unlock(ptep, ptl);
			}
			up_read(&mm->mmap_sem);
		}
		put_page(p->clone_pg);                  /* our own reference */
		if (!restored)
			put_page(p->orig_pg);           /* displaced pte is gone */
		p->clone_pg = NULL;
		p->orig_pg = NULL;
	}
	flush_tlb_all();
	if (mm)
		mmput(mm);
	if (task)
		put_task_struct(task);
}

/* clear the UXN bit on every armed ptebp page: without this the target
 * process keeps faulting on its own instructions after the points are gone */
static void bp_pte_disarm(struct pbp_set *s)
{
	struct task_struct *task;
	struct mm_struct *mm;
	int i;

	if (!s->tgid)
		return;
	task = pid_to_task(s->tgid);
	if (!task)
		return;
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return;
	}
	for (i = 0; i < (int)s->count; i++) {
		if (!s->pt[i].cfg.address)
			continue;
		pte_trap(mm, s->pt[i].cfg.address, false);
		s->pt[i].armed = false;
	}
	mmput(mm);
	put_task_struct(task);
}