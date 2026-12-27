/* hide_core.h - shared pure task/KGSL hiding logic from ref/5.10.ko.
 *
 * Included by p2.c (4.9 driver) and subsys_port/ref_sub.c (live differential
 * harness against ref/5.10.ko).  struct hc_state is byte-exact to the
 * reference .bss+0x70..0xac (8 task pids, 8 KGSL pids).
 */
#ifndef PARADISE_HIDE_CORE_H
#define PARADISE_HIDE_CORE_H

#ifndef __user
#define __user
#endif

#define HC_SLOTS 8
#define HC_HOOK_FILLDIR 0	/* .data+0xd8 */
#define HC_HOOK_KGSL0   1	/* .data+0x140 */
#define HC_HOOK_KGSL1   2	/* .data+0x178 */
#define HC_HOOK_KGSL2   3	/* .data+0x1b0 */

struct hc_state {
	u32 task[HC_SLOTS];	/* .bss+0x70 .. 0x8c */
	u32 kgsl[HC_SLOTS];	/* .bss+0x90 .. 0xac */
};

struct hc_ops {
	void *ctx;
	void (*lock_task)(void *ctx);		/* .data+0xa8 */
	void (*unlock_task)(void *ctx);
	void (*lock_kgsl)(void *ctx);		/* .data+0x110 */
	void (*unlock_kgsl)(void *ctx);
	void (*lock_inline)(void *ctx);		/* .data+0x2b8 */
	void (*unlock_inline)(void *ctx);
	int  (*hook_install)(void *ctx, int which);
	void (*hook_remove)(void *ctx, int which);
	unsigned long (*copy_from_user)(void *dst, const void *src,
					unsigned long n);
	int  (*pid_exists)(void *ctx, s32 pid);
	void (*log)(void *ctx, const char *tag, u32 a, u32 b);
};

/* .text+0x95f4: filldir64_hook_work */
static inline int hc_filldir64_hook_work(const u32 hidden[HC_SLOTS],
					 const char *name, int namlen,
					 u64 d_type, u64 *dir_ctx)
{
	int i, any = 0;

	for (i = 0; i < HC_SLOTS; i++)
		any |= hidden[i] != 0;
	if (!any)
		return 0;
	if (namlen < 1 || !name || d_type != 4 || namlen > 15)
		return 0;
	for (i = 0; i < HC_SLOTS; i++) {
		char tmp[16];
		int n;

		if (!hidden[i])
			continue;
		n = snprintf(tmp, sizeof(tmp), "%d", (int)hidden[i]);
		if (n == namlen && !memcmp(name, tmp, (size_t)namlen)) {
			*dir_ctx = 0;
			return 1;
		}
	}
	return 0;
}

/* .text+0xa080: should_hide (no-arg, reads current->pid) */
static inline int hc_should_hide(const u32 kgsl[HC_SLOTS], u32 pid)
{
	int i;

	for (i = 0; i < HC_SLOTS; i++)
		if (kgsl[i] && kgsl[i] == pid)
			return 1;
	return 0;
}

static inline int hc_all_zero(const u32 *tab)
{
	int i;

	for (i = 0; i < HC_SLOTS; i++)
		if (tab[i])
			return 0;
	return 1;
}

/* .text+0x9418 */
static inline int hc_hide_task_install(struct hc_state *st,
				       const struct hc_ops *ops, s32 pid)
{
	int i, rc;

	if (pid < 1)
		return -22;
	ops->lock_task(ops->ctx);
	ops->lock_inline(ops->ctx);
	rc = ops->hook_install(ops->ctx, HC_HOOK_FILLDIR);
	ops->unlock_inline(ops->ctx);
	if (rc)
		goto out;

	for (i = 0; i < HC_SLOTS; i++)
		if (st->task[i] == (u32)pid)
			goto out;
	for (i = 0; i < HC_SLOTS; i++) {
		if (st->task[i] == 0) {
			st->task[i] = (u32)pid;
			rc = 0;
			goto out;
		}
	}
	rc = -28;

out:
	ops->unlock_task(ops->ctx);
	return rc;
}

/* .text+0x9950: pid < 1 returns pid unchanged */
static inline int hc_hide_task_remove(struct hc_state *st,
				      const struct hc_ops *ops, s32 pid)
{
	int i;

	if (pid < 1)
		return pid;
	ops->lock_task(ops->ctx);
	for (i = 0; i < HC_SLOTS; i++)
		if (st->task[i] == (u32)pid)
			st->task[i] = 0;
	if (hc_all_zero(st->task)) {
		ops->lock_inline(ops->ctx);
		ops->hook_remove(ops->ctx, HC_HOOK_FILLDIR);
		ops->unlock_inline(ops->ctx);
	}
	ops->unlock_task(ops->ctx);
	return 0;
}

/* .text+0x9b64 */
static inline int hc_hide_task_is_hidden(struct hc_state *st,
					 const struct hc_ops *ops, s32 pid)
{
	int i, found = 0;

	if (pid < 1)
		return 0;
	ops->lock_task(ops->ctx);
	for (i = 0; i < HC_SLOTS; i++) {
		if (st->task[i] == (u32)pid) {
			found = 1;
			break;
		}
	}
	ops->unlock_task(ops->ctx);
	return found;
}

/* .text+0x9c84 */
static inline void hc_hide_task_cleanup(struct hc_state *st,
					const struct hc_ops *ops)
{
	int i;

	ops->lock_task(ops->ctx);
	for (i = 0; i < HC_SLOTS; i++)
		st->task[i] = 0;
	ops->lock_inline(ops->ctx);
	ops->hook_remove(ops->ctx, HC_HOOK_FILLDIR);
	ops->unlock_inline(ops->ctx);
	ops->unlock_task(ops->ctx);
}

/* .text+0x9d10 */
static inline int hc_hide_kgsl_install(struct hc_state *st,
				       const struct hc_ops *ops, s32 pid)
{
	int i, w, rc = 0;

	if (pid < 1)
		return -22;
	ops->lock_kgsl(ops->ctx);
	ops->lock_inline(ops->ctx);
	for (w = 0; w < 3; w++) {
		rc = ops->hook_install(ops->ctx, HC_HOOK_KGSL0 + w);
		if (rc)
			break;
	}
	if (rc) {
		while (w-- > 0)
			ops->hook_remove(ops->ctx, HC_HOOK_KGSL0 + w);
		ops->unlock_inline(ops->ctx);
		ops->log(ops->ctx, "kgsl_hooks_fail", (u32)rc, 0);
		ops->unlock_kgsl(ops->ctx);
		return rc;
	}
	ops->unlock_inline(ops->ctx);
	ops->log(ops->ctx, "kgsl_hooks", 0, 0);

	for (i = 0; i < HC_SLOTS; i++)
		if (st->kgsl[i] == (u32)pid)
			goto out;
	for (i = 0; i < HC_SLOTS; i++) {
		if (st->kgsl[i] == 0) {
			st->kgsl[i] = (u32)pid;
			ops->log(ops->ctx, "kgsl_add", (u32)pid, (u32)i);
			goto out;
		}
	}
	rc = -28;

out:
	ops->unlock_kgsl(ops->ctx);
	return rc;
}

/* .text+0xa1bc */
static inline void hc_hide_kgsl_remove(struct hc_state *st,
				       const struct hc_ops *ops, s32 pid)
{
	int i;

	if (pid < 1)
		return;
	ops->lock_kgsl(ops->ctx);
	for (i = 0; i < HC_SLOTS; i++)
		if (st->kgsl[i] == (u32)pid)
			st->kgsl[i] = 0;
	if (hc_all_zero(st->kgsl)) {
		ops->lock_inline(ops->ctx);
		ops->hook_remove(ops->ctx, HC_HOOK_KGSL2);
		ops->hook_remove(ops->ctx, HC_HOOK_KGSL1);
		ops->hook_remove(ops->ctx, HC_HOOK_KGSL0);
		ops->unlock_inline(ops->ctx);
	}
	ops->unlock_kgsl(ops->ctx);
}

/* .text+0xa3e4 */
static inline void hc_hide_kgsl_cleanup(struct hc_state *st,
					const struct hc_ops *ops)
{
	int i;

	ops->lock_kgsl(ops->ctx);
	for (i = 0; i < HC_SLOTS; i++)
		st->kgsl[i] = 0;
	ops->lock_inline(ops->ctx);
	ops->hook_remove(ops->ctx, HC_HOOK_KGSL2);
	ops->hook_remove(ops->ctx, HC_HOOK_KGSL1);
	ops->hook_remove(ops->ctx, HC_HOOK_KGSL0);
	ops->unlock_inline(ops->ctx);
	ops->unlock_kgsl(ops->ctx);
}

/* .text+0x7f98: user struct is {s32 pid; s32 remove} */
static inline int hc_do_hide_process(struct hc_state *st,
				     const struct hc_ops *ops,
				     const void __user *arg)
{
	s32 req[2];
	int already_hidden, rc;

	if (!arg)
		return -14;
	if (ops->copy_from_user(req, arg, 8))
		return -14;
	if (req[0] < 1)
		return -22;
	if (req[1] == 0) {
		hc_hide_kgsl_remove(st, ops, req[0]);
		hc_hide_task_remove(st, ops, req[0]);
		ops->log(ops->ctx, "hide_remove", (u32)req[0], 0);
		return 0;
	}
	if (!ops->pid_exists(ops->ctx, req[0]))
		return -3;

	ops->lock_task(ops->ctx);
	already_hidden = 0;
	{
		int i;

		for (i = 0; i < HC_SLOTS; i++)
			if (st->task[i] == (u32)req[0])
				already_hidden = 1;
	}
	ops->unlock_task(ops->ctx);

	rc = hc_hide_task_install(st, ops, req[0]);
	if (rc)
		return rc;
	rc = hc_hide_kgsl_install(st, ops, req[0]);
	if (rc) {
		if (already_hidden)
			return rc;
		hc_hide_task_remove(st, ops, req[0]);
		return rc;
	}
	ops->log(ops->ctx, "hide_add", (u32)req[0], 0);
	return 0;
}

#endif
