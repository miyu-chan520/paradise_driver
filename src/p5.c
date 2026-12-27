
/* =====================================================================
 * breakpoint surface dispatch, records, config, coordinates
 * ===================================================================== */
static int bp_install(struct pbp_set *s, const struct w_bp_config *cfg)
{
	if (s->kind == BPK_HW)
		return bp_raw_install(s, cfg);
	if (s->kind == BPK_PTE)
		return bp_pte_install(s, cfg);
	return bp_clone_install(s, cfg);
}

static int bp_remove(struct pbp_set *s)
{
	if (s->kind == BPK_HW) {
		bp_raw_remove(s);
		s->raw = false;
		bp_set_free(s);
		return 0;
	}
	if (s->kind == BPK_PTE) {
		bp_pte_disarm(s);
		bp_reg_del(g_pte_sets, s);
	}
	if (s->kind == BPK_CLONE) {
		bp_reg_del(g_clone_sets, s);
		bp_clone_unmap(s);
	}
	bp_set_free(s);
	return 0;
}

static unsigned long rc_cfu(void *dst, const void *src, unsigned long n)
{
	return copy_from_user(dst, src, n);
}
static unsigned long rc_ctu(void *dst, const void *src, unsigned long n)
{
	return copy_to_user(dst, src, n);
}
/* ops->ctx is struct pbp_set *, NOT &s->lock: mutex_lock(s) would treat
 * pt[0] as a mutex and corrupt point 0 / panic on the first record ioctl. */
static void rc_lock(void *c)
{
	struct pbp_set *s = c;

	mutex_lock(&s->lock);
}
static void rc_unlock(void *c)
{
	struct pbp_set *s = c;

	mutex_unlock(&s->lock);
}
static void *rc_kvalloc(unsigned long n) { return vmalloc(n); }
static void rc_kvfree(void *p) { vfree(p); }
static void rc_chk_size(const void *p, unsigned long n, int w)
{
	(void)p; (void)n; (void)w;
}
static u64 rc_dfr0(void *c)
{
	u64 v;

	(void)c;
	asm volatile("mrs %0, id_aa64dfr0_el1" : "=r"(v));
	return v;
}
static int rc_table_present(void *c) { return c != NULL; }
static int rc_get_point(void *c, u32 idx, struct rc_point_view *pv)
{
	struct pbp_set *s = c;
	struct pbp_point *p;

	if (!s || idx >= BP_MAX_POINTS)
		return -1;
	p = &s->pt[idx];
	pv->point = p;
	pv->recs = p->recs;
	pv->used = &p->used;
	pv->type = p->cfg.type;
	pv->length = p->cfg.length;
	pv->scope = p->cfg.scope;
	return 0;
}
static int rc_get_header(void *c, struct rc_header *h)
{
	struct pbp_set *s = c;

	if (!s)
		return -1;
	h->tgid = s->tgid;
	h->num_brps = 0;
	h->num_wrps = 0;
	return 0;
}
/* The 5.10 reference embeds its 0x35000-byte record array at point+0x50.
 * On 4.9 the record buffer is vzalloc'd separately on each pbp_point; zeroing
 * point+0x50 here would overwrite the surrounding pbp_set and corrupt the heap. */
static void rc_clear_point(void *c, struct rc_point_view *pv)
{
	struct pbp_set *s = c;
	struct pbp_point *p;

	if (!s || !pv || !pv->point)
		return;
	p = (struct pbp_point *)pv->point;
	{
		unsigned long flags;

		spin_lock_irqsave(&p->lock, flags);
		if (p->recs)
			memset(p->recs, 0,
			       sizeof(struct w_bp_record) * BP_MAX_RECORDS);
		p->used = 0;
		spin_unlock_irqrestore(&p->lock, flags);
	}
}

static const struct rc_ops g_rc_ops_template = {
	.lock = rc_lock,
	.unlock = rc_unlock,
	.copy_from_user = rc_cfu,
	.copy_to_user = rc_ctu,
	.kvalloc = rc_kvalloc,
	.kvfree = rc_kvfree,
	.check_object_size = rc_chk_size,
	.dfr0 = rc_dfr0,
	.table_present = rc_table_present,
	.get_point = rc_get_point,
	.get_header = rc_get_header,
	.clear_point = rc_clear_point,
};

static void bp_fill_config(struct pbp_set *s, struct w_bp_config *out)
{
	struct rc_ops ops = g_rc_ops_template;
	struct rc_config cfg;
	int i;

	ops.ctx = s;
	mutex_lock(&s->lock);
	rc_fill_config(&ops, &cfg);
	mutex_unlock(&s->lock);
	memset(out, 0, sizeof(*out));
	out->tgid = cfg.tgid;
	out->point_count = cfg.point_count;
	out->num_brps = cfg.num_brps;
	out->num_wrps = cfg.num_wrps;
	for (i = 0; i < (int)cfg.point_count && i < BP_MAX_POINTS; i++) {
		out->points[i].address = cfg.points[i].address;
		out->points[i].type = cfg.points[i].type;
		out->points[i].length = cfg.points[i].length;
		out->points[i].scope = cfg.points[i].scope;
		out->points[i].reserved = cfg.points[i].reserved;
	}
}

static int bp_get_records(struct pbp_set *s, struct w_bp_recs_req *r,
			  void __user *u)
{
	struct rc_ops ops = g_rc_ops_template;

	ops.ctx = s;
	return rc_do_get_records(&ops, u);
}

static int bp_set_record(struct pbp_set *s, const void __user *u)
{
	struct rc_ops ops = g_rc_ops_template;

	ops.ctx = s;
	return rc_do_set_record(&ops, u);
}

static int bp_clear_records(struct pbp_set *s, const void __user *u)
{
	struct rc_ops ops = g_rc_ops_template;

	ops.ctx = s;
	return rc_do_clear_records(&ops, u);
}

static int bp_coord(struct pbp_set *s, struct w_coord_req *r, void __user *u)
{
	struct w_coord_sample *buf;
	u32 n = 0, total = 0, idx, i, cap;
	int rc = 0;

	if (!r->samples || r->capacity < 1 || r->capacity > 2048)
		return -EINVAL;
	cap = r->capacity;
	buf = vmalloc(sizeof(*buf) * cap);
	if (!buf)
		return -ENOMEM;

	mutex_lock(&s->lock);
	{
		unsigned long flags;

		spin_lock_irqsave(&s->coord_lock, flags);
		if (s->coord && s->coord_cap) {
			u32 start = (s->coord_head + s->coord_cap -
				     s->coord_count) % s->coord_cap;

			for (i = 0; i < s->coord_count; i++) {
				idx = (start + i) % s->coord_cap;
				if (s->coord[idx].sequence <= r->after_sequence)
					continue;
				total++;
				if (n < cap) {
					buf[n] = s->coord[idx];
					if (buf[n].sequence > r->newest_sequence)
						r->newest_sequence =
							buf[n].sequence;
					n++;
				}
			}
		}
		spin_unlock_irqrestore(&s->coord_lock, flags);
	}
	mutex_unlock(&s->lock);

	if (total > cap) {              /* the caller must grow its buffer */
		r->count = 0;
		vfree(buf);
		if (copy_to_user(u, r, sizeof(*r)))
			rc = -EFAULT;
		return rc ? rc : -ENOSPC;
	}
	if (n && copy_to_user((void __user *)r->samples, buf, sizeof(*buf) * n))
		rc = -EFAULT;
	r->count = n;
	vfree(buf);
	if (!rc && copy_to_user(u, r, sizeof(*r)))
		rc = -EFAULT;
	return rc;
}

/* =====================================================================
 * IPI engine — cross-core user register read/write + periodic sampling
 * ===================================================================== */
struct ipi_state {
	struct hrtimer timer;
	bool timer_live;
	struct task_struct *task;      /* pinned while sampling */
	spinlock_t lock;
	struct call_single_data csd;    /* async IPI, usable from hardirq */
	struct w_ipi_regs *ring;
	u32 capacity;
	u32 head;
	u32 tail;
	u32 count;
	u32 tid;
	u32 running;
	u32 interval_us;
	u32 jitter_pct;
	u64 attempts, valid, not_running, invalid, send_errors, coalesced,
	    overwritten;
	int busy;
	int csd_active;                /* async IPI queued or running */
	int csd_cpu;
	int ok;
	int not_running_flag;
	int want_fp;
	int fp_ok;
	u8 fp_q[32][16];
	u32 fp_fpsr, fp_fpcr;
	u64 fp_ts;
	struct w_ipi_regs snap;
};

struct ipi_wrctx {
	struct task_struct *task;
	int reg;                       /* -1 = PC */
	u64 value;
	int ok;
};

static void ipi_snapshot(struct w_ipi_regs *out, struct pt_regs *regs)
{
	int i;

	memset(out, 0, sizeof(*out));
	if (!user_mode(regs))
		return;
	for (i = 0; i < 31; i++)
		out->x[i] = regs->regs[i];
	out->sp = regs->sp;
	out->pc = regs->pc;
	out->pstate = regs->pstate;
	out->valid = 1;
	out->is_user = 1;
}

static void ipi_read_fn(void *info)
{
	struct ipi_state *st = info;

	if (current != st->task) {
		st->not_running_flag = 1;
		return;
	}
	ipi_snapshot(&st->snap, task_pt_regs(current));
	st->ok = st->snap.valid;
	if (st->ok && st->want_fp) {
		/* the IPI interrupted this thread in EL0: q0..q31 and FPSR/FPCR
		 * still hold the user values (no kernel NEON section is live on
		 * an EL0 context), and stp only reads them */
		fp_read_q(st->fp_q, &st->fp_fpsr, &st->fp_fpcr);
		st->fp_ts = ktime_get_ns();
		st->fp_ok = 1;
	}
}

static void ipi_async_fn(void *info)
{
	struct ipi_state *st = info;

	ipi_read_fn(info);
	/* release so the state ipi_read_fn wrote is visible to anyone
	 * that observes csd_active == 0 */
	smp_store_release(&st->csd_active, 0);
}

static void ipi_write_fn(void *info)
{
	struct ipi_wrctx *c = info;
	struct pt_regs *regs;

	if (current != c->task)
		return;
	regs = task_pt_regs(current);
	if (!user_mode(regs))
		return;
	if (c->reg < 0)
		regs->pc = c->value;
	else
		regs->regs[c->reg] = c->value;
	c->ok = 1;
}

static bool cpu_has_sve(void)
{
#ifdef CONFIG_ARM64_SVE
	return true;
#else
	return false;
#endif
}

static int ipi_dispatch_read(pid_t tid, struct w_ipi_regs *out,
			     struct w_ipi_fp_regs *fpout)
{
	struct ipi_state st;
	struct task_struct *t;
	int cpu, rc, try;
	bool want_fp = fpout != NULL;

	if (tid <= 0)
		return -EINVAL;
	if (want_fp && cpu_has_sve())
		return -EOPNOTSUPP;
	t = pid_to_task(tid);           /* holds the task reference */
	if (!t)
		return -ESRCH;
	memset(&st, 0, sizeof(st));
	st.task = t;
	st.want_fp = want_fp;
	rc = -ESRCH;
	/* the target can migrate between task_cpu() and the IPI; on a
	 * not-running snapshot, re-read the cpu and try again */
	for (try = 0; try < 4; try++) {
		cpu = task_cpu(t);
		st.ok = 0;
		st.fp_ok = 0;
		st.not_running_flag = 0;
		rc = smp_call_function_single(cpu, ipi_read_fn, &st, 1);
		if (rc || st.ok)
			break;
		rc = -ESRCH;
	}
	if (rc || !st.ok) {
		put_task_struct(t);
		return rc ? rc : -ESRCH;
	}
	*out = st.snap;
	if (want_fp) {
		if (!st.fp_ok) {
			put_task_struct(t);
			return -EOPNOTSUPP;
		}
		memset(fpout, 0, sizeof(*fpout));
		fpout->gp = st.snap;
		memcpy(fpout->q, st.fp_q, sizeof(fpout->q));
		fpout->fpsr = st.fp_fpsr;
		fpout->fpcr = st.fp_fpcr;
		fpout->timestamp_ns = st.fp_ts;
		fpout->valid = 1;
		fpout->fp_source = 1;   /* PARADISE_IPI_FP_SOURCE_HARDWARE */
	}
	put_task_struct(t);
	return 0;
}

static int ipi_write_reg(pid_t tid, struct w_ipi_write *r)
{
	struct ipi_wrctx c;
	struct task_struct *t;
	int cpu, rc;

	if (tid <= 0 || r->op < 1 || r->op > 2)
		return -EINVAL;
	if (r->op == 1 && r->reg > 30)
		return -EINVAL;
	if (r->op == 2 && (r->pc & 3))
		return -EINVAL;

	t = pid_to_task(tid);           /* holds the task reference */
	if (!t)
		return -ESRCH;
	c.task = t;
	c.reg = r->op == 1 ? (int)r->reg : -1;
	c.value = r->op == 1 ? r->value : r->pc;
	c.ok = 0;
	cpu = task_cpu(t);
	rc = smp_call_function_single(cpu, ipi_write_fn, &c, 1);
	put_task_struct(t);
	if (rc)
		return rc;
	r->ok = c.ok;
	return c.ok ? 0 : -ESRCH;
}

static void ipi_drain(struct ipi_state *st)
{
	unsigned long flags;

	spin_lock_irqsave(&st->lock, flags);
	if (st->busy) {
		if (st->ok && st->snap.valid) {
			if (st->count >= st->capacity && st->capacity) {
				st->overwritten++;
				st->tail = (st->tail + 1) % st->capacity;
				st->count--;
			}
			if (st->capacity) {
				st->ring[st->head] = st->snap;
				st->head = (st->head + 1) % st->capacity;
				st->count++;
			}
			st->valid++;
		} else if (st->not_running_flag) {
			st->not_running++;
		} else {
			st->invalid++;
		}
		st->busy = 0;
	}
	spin_unlock_irqrestore(&st->lock, flags);
}

static enum hrtimer_restart ipi_timer_fn(struct hrtimer *tmr)
{
	struct ipi_state *st = container_of(tmr, struct ipi_state, timer);
	struct task_struct *task;
	unsigned long flags;
	u32 iv;
	int cpu, rc;

	if (!st->running)
		return HRTIMER_NORESTART;

	ipi_drain(st);

	iv = st->interval_us;
	if (st->jitter_pct) {
		u32 span = iv * st->jitter_pct / 100;
		u32 rnd;

		if (span) {
			rnd = prandom_u32() % (span + 1);
			iv = iv - span / 2 + rnd;
		}
	}
	hrtimer_forward_now(tmr, ktime_set(0, (u64)iv * 1000));

	task = st->task;
	if (!task)
		return HRTIMER_RESTART;
	get_task_struct(task);
	cpu = task_cpu(task);

	spin_lock_irqsave(&st->lock, flags);
	/* hold the slot while the previous async IPI is in flight: its csd
	 * must be unlocked before it is reused */
	if (st->busy || st->csd.flags) {
		st->coalesced++;
		spin_unlock_irqrestore(&st->lock, flags);
		put_task_struct(task);
		return HRTIMER_RESTART;
	}
	st->busy = 1;
	st->ok = 0;
	st->not_running_flag = 0;
	st->attempts++;
	st->csd.func = ipi_async_fn;
	st->csd.info = st;
	st->csd_cpu = cpu;
	WRITE_ONCE(st->csd_active, 1);
	/* async form: the synchronous one warns and can deadlock when called
	 * with interrupts disabled from a hrtimer callback */
	rc = smp_call_function_single_async(cpu, &st->csd);
	if (rc) {
		st->send_errors++;
		st->busy = 0;
		WRITE_ONCE(st->csd_active, 0);
	}
	spin_unlock_irqrestore(&st->lock, flags);
	put_task_struct(task);
	return HRTIMER_RESTART;
}

static void ipi_noop(void *info)
{
	(void)info;
}

static int ipi_stop(struct paradise_priv *priv)
{
	struct ipi_state *st = priv->ipi;
	unsigned long flags;
	int i, cpu;
	bool active;

	if (!st)
		return -EINVAL;
	st->running = 0;
	if (st->timer_live) {
		hrtimer_cancel(&st->timer);
		st->timer_live = false;
	}
	/* The async IPI was queued on csd_cpu; the target task may have
	 * migrated since then, so flush the recorded cpu and wait for the
	 * wrapper to finish before draining or freeing the state.
	 * ipi_timer_fn writes csd_cpu then csd_active under st->lock and
	 * hrtimer_cancel above waited for it, so the snapshot is stable. */
	spin_lock_irqsave(&st->lock, flags);
	active = smp_load_acquire(&st->csd_active);
	cpu = st->csd_cpu;
	spin_unlock_irqrestore(&st->lock, flags);
	if (active) {
		/* csd_unlock() clears csd.flags before the callback body
		 * runs for an async call, so only csd_active (cleared with
		 * release semantics at the end of ipi_async_fn) proves the
		 * callback is finished */
		if (cpu >= 0 && cpu < nr_cpu_ids)
			smp_call_function_single(cpu, ipi_noop, NULL, 1);
		for (i = 0; i < 1000 && smp_load_acquire(&st->csd_active); i++)
			msleep(1);
	}
	ipi_drain(st);
	if (st->task) {
		put_task_struct(st->task);
		st->task = NULL;
	}
	spin_lock_irqsave(&st->lock, flags);
	{
		struct w_ipi_regs *ring = st->ring;

		st->ring = NULL;
		st->capacity = 0;
		st->count = st->head = st->tail = 0;
		spin_unlock_irqrestore(&st->lock, flags);
		/* vfree may sleep: never under the spinlock */
		vfree(ring);
	}
	st->tid = 0;
	return 0;
}

static int ipi_start(struct paradise_priv *priv, struct w_ipi_start *r)
{
	struct ipi_state *st = priv->ipi;
	struct task_struct *t;
	u32 iv = r->interval_us ? r->interval_us : 8333;

	if (r->tid == 0 || iv < 100 || iv > 1000000)
		return -EINVAL;
	if (r->jitter_pct > 50)
		return -EINVAL;
	if (r->max_samples < 1 || r->max_samples > IPI_CAP_MAX)
		return -EINVAL;
	t = pid_to_task(r->tid);
	if (!t)
		return -ESRCH;

	ipi_stop(priv);

	spin_lock_init(&st->lock);
	st->ring = vzalloc(sizeof(struct w_ipi_regs) * r->max_samples);
	if (!st->ring) {
		put_task_struct(t);
		return -ENOMEM;
	}
	st->capacity = r->max_samples;
	st->head = st->tail = st->count = 0;
	st->tid = r->tid;
	st->interval_us = iv;
	st->jitter_pct = r->jitter_pct;
	st->attempts = st->valid = st->not_running = st->invalid = 0;
	st->send_errors = st->coalesced = st->overwritten = 0;
	st->busy = 0;
	st->task = t;
	st->running = 1;
	hrtimer_init(&st->timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	st->timer.function = ipi_timer_fn;
	st->timer_live = true;
	hrtimer_start(&st->timer, ktime_set(0, (u64)iv * 1000),
		      HRTIMER_MODE_REL);
	return 0;
}

static int ipi_fetch(struct paradise_priv *priv, struct w_ipi_fetch *r,
		     void __user *u)
{
	struct ipi_state *st = priv->ipi;
	struct w_ipi_regs *buf;
	u32 n = 0;
	unsigned long flags;
	int rc = 0;

	if (!r->out || r->capacity < 1 || r->capacity > IPI_CAP_MAX)
		return -EINVAL;
	buf = vmalloc(sizeof(*buf) * r->capacity);
	if (!buf)
		return -ENOMEM;

	ipi_drain(st);
	spin_lock_irqsave(&st->lock, flags);
	while (n < r->capacity && st->count && st->ring && st->capacity) {
		buf[n++] = st->ring[st->tail];
		st->tail = (st->tail + 1) % st->capacity;
		st->count--;
	}
	r->dropped = (u32)st->overwritten;
	st->overwritten = 0;
	spin_unlock_irqrestore(&st->lock, flags);
	r->fetched = n;

	if (n && copy_to_user((void __user *)r->out, buf, sizeof(*buf) * n))
		rc = -EFAULT;
	vfree(buf);
	if (!rc && copy_to_user(u, r, sizeof(*r)))
		rc = -EFAULT;
	return rc;
}

static int ipi_stats(struct paradise_priv *priv, struct w_ipi_stats *o)
{
	struct ipi_state *st = priv->ipi;
	unsigned long flags;

	memset(o, 0, sizeof(*o));
	ipi_drain(st);
	spin_lock_irqsave(&st->lock, flags);
	o->attempts = st->attempts;
	o->valid = st->valid;
	o->not_running = st->not_running;
	o->invalid = st->invalid;
	o->send_errors = st->send_errors;
	o->coalesced = st->coalesced;
	o->overwritten = st->overwritten;
	o->tid = st->running ? st->tid : 0;
	o->running = st->running;
	o->capacity = st->running ? st->capacity : 0;
	o->buffered = st->count;
	spin_unlock_irqrestore(&st->lock, flags);
	return 0;
}
