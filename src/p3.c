
/* =====================================================================
 * touch injection / read proxy — shared pure core (touch_core.h)
 *
 * The 5.10 reference's state machine, slot scaling and evdev translation
 * are compiled verbatim from touch_core.h.  Only kernel-object access,
 * locking, copies and hook registration are supplied here.  On 4.9
 * CONFIG_KPROBES is unset, so the reference's kprobe on __arm64_sys_read
 * is implemented with the existing absolute 4-word insn_hook.
 * ===================================================================== */
static struct input_dev *g_touch_dev;
static DEFINE_MUTEX(g_tc_lock);
static struct tc_state g_tc_state;
static struct insn_hook g_read_hook;
static bool g_tc_read_hook_active;
static struct work_struct g_tc_work;
static u8 g_tc_raw_abs[1320] __attribute__((aligned(8)));

/* files whose f_op was redirected to g_tc_state.proxy_fops.  Reference
 * (5.10) leaves the swapped pointer in the target file and is never unloaded;
 * on 4.9 the module is removed, so keep a reference and restore the original
 * f_op at exit or a still-open event fd would jump into freed module memory. */
#define TC_PROXY_FILES 32
struct tc_proxy_file {
	struct file *file;
	const struct file_operations *orig;
};
static struct tc_proxy_file g_proxy_files[TC_PROXY_FILES];
static DEFINE_MUTEX(g_proxy_file_lock);

static struct input_dev *touch_find(const char *name);
static struct input_dev *input_find_rel_gyro(void);
static void input_dump_names(void);
static struct input_dev *input_find_ci(const char *needle);

/* fallback lookup that does not depend on a name at all: the sensorhub
 * publishes the gyro as an EV_REL node carrying REL_RX/REL_RY (and REL_RZ on
 * a three-axis node). */
static struct input_dev *input_find_rel_gyro(void)
{
	struct list_head *head = ksym(P_INPUT_DEV_LIST);
	struct input_dev *dev, *best = NULL;

	if (!head)
		return NULL;
	list_for_each_entry(dev, head, node) {
		if (!dev->evbit || !dev->relbit)
			continue;
		if (!test_bit(EV_REL, dev->evbit))
			continue;
		if (!test_bit(REL_RX, dev->relbit) ||
		    !test_bit(REL_RY, dev->relbit))
			continue;
		if (test_bit(REL_RZ, dev->relbit))
			return dev;          /* three-axis node wins */
		if (!best)
			best = dev;
	}
	return best;
}

/* every input node the kernel registered, once, on the failure path */
static void input_dump_names(void)
{
	struct list_head *head = ksym(P_INPUT_DEV_LIST);
	struct input_dev *dev;
	int n = 0;

	if (!head) {
		pr_info("[paradise] input_dev_list not in kallsyms\n");
		return;
	}
	list_for_each_entry(dev, head, node) {
		if (n >= 24)
			break;
		pr_info("[paradise] input[%d] '%s' ev=%lx rel=%lx key=%lx\n",
			n++, dev->name ? dev->name : "?",
			dev->evbit[0], dev->relbit[0], dev->keybit[0]);
	}
}

/* case-insensitive substring lookup */
static struct input_dev *input_find_ci(const char *needle)
{
	struct list_head *head = ksym(P_INPUT_DEV_LIST);
	struct input_dev *dev;
	size_t n;

	if (!head || !needle || !needle[0])
		return NULL;
	n = strlen(needle);
	list_for_each_entry(dev, head, node) {
		const char *p;

		if (!dev->name)
			continue;
		for (p = dev->name; *p; p++) {
			if (strncasecmp(p, needle, n) == 0)
				return dev;
		}
	}
	return NULL;
}

static void tc_input_event(void *ctx, void *dev, u32 type, u32 code,
			   s32 value)
{
	(void)ctx;
	(void)dev;
	/* never pass a NULL input_dev to input_event(): the core's tc_syn_pair
	 * checks st->touch_dev, which may not be the same object as g_touch_dev
	 * on 4.9 */
	if (!g_touch_dev)
		return;
	input_event(g_touch_dev, type, code, value);
}

/* forward declaration of the proxy read entry */
static ssize_t paradise_touch_read_proxy(struct file *file, char __user *buf,
					 size_t count, loff_t *ppos);
extern void paradise_read_hook_entry(void);
static void tc_work_fn(struct work_struct *work);

static void tc_check_object_size(const void *p, unsigned long n, int w)
{
	(void)p; (void)n; (void)w;
}
static void tc_lock(void *ctx) { (void)ctx; mutex_lock(&g_tc_lock); }
static void tc_unlock(void *ctx) { (void)ctx; mutex_unlock(&g_tc_lock); }
static unsigned long tc_copy_from_user(void *dst, const void *src,
				       unsigned long n)
{
	return copy_from_user(dst, src, n);
}
static unsigned long tc_copy_to_user(void *dst, const void *src,
				     unsigned long n)
{
	return copy_to_user(dst, src, n);
}
/* shipped P_TOUCH builds the event on the kernel stack; the core's
 * copy_from_user hook so user accessors are never pointed at kernel memory. */
static unsigned long tc_copy_kernel(void *dst, const void *src,
				    unsigned long n)
{
	memcpy(dst, src, n);
	return 0;
}
static int tc_register_hook(struct tc_state *st, const struct tc_ops *ops)
{
	void *target = ksym(P_SYS_READ);
	int ret;

	(void)st;
	(void)ops;
	/* 4.9 exports sys_read(unsigned int fd, char __user *buf, size_t count),
	 * NOT the 4.17+ __arm64_sys_read(const struct pt_regs *) wrapper. */
	if (!target)
		return -ENOENT;
	if (g_read_hook.live)
		return 0;
	ret = hook_install(&g_read_hook, target,
			   (void *)paradise_read_hook_entry);
	if (!ret)
		g_tc_read_hook_active = true;
	return ret;
}
static void tc_unregister_hook(struct tc_state *st, const struct tc_ops *ops)
{
	(void)st;
	(void)ops;
	g_tc_read_hook_active = false;
	hook_uninstall(&g_read_hook);
}
static void tc_queue_work(struct tc_state *st, const struct tc_ops *ops)
{
	(void)st;
	(void)ops;
	schedule_work(&g_tc_work);
}
static void tc_cancel_work(struct tc_state *st, const struct tc_ops *ops)
{
	(void)st;
	(void)ops;
	cancel_work_sync(&g_tc_work);
}
static void tc_log(void *ctx, const char *tag, u32 a, u32 b)
{
	(void)ctx;
	if (!strcmp(tag, "init"))
		pr_info("[paradise] touch: screen=(%d,%d)\n", (s32)a, (s32)b);
}
static void *tc_file_private(void *file)
{
	return ((struct file *)file)->private_data;
}
/* On 4.9 there is no 5.10 struct evdev offset to dereference: the touch
 * input_dev is the one resolved from the vendor drvdata. */
static void *tc_dev_from_file(void *file)
{
	(void)file;
	return g_touch_dev;
}
static long tc_orig_read_call(struct tc_state *st, const struct tc_ops *ops,
			      void *file, void *buf, u64 count, void *ppos)
{
	ssize_t (*orig)(struct file *, char __user *, size_t, loff_t *);

	(void)ops;
	orig = *(void **)&st->orig_read;
	if (!orig)
		return -EINVAL;
	return orig((struct file *)file, (char __user *)buf,
		    (size_t)count, (loff_t *)ppos);
}

#define TC_OPS_INIT(_cfu) { \
	.lock = tc_lock, \
	.unlock = tc_unlock, \
	.copy_from_user = (_cfu), \
	.copy_to_user = tc_copy_to_user, \
	.input_event = tc_input_event, \
	.register_hook = tc_register_hook, \
	.unregister_hook = tc_unregister_hook, \
	.queue_work = tc_queue_work, \
	.cancel_work = tc_cancel_work, \
	.log = tc_log, \
	.check_object_size = tc_check_object_size, \
	.orig_read_call = tc_orig_read_call, \
	.file_private = tc_file_private, \
	.dev_from_file = tc_dev_from_file, \
	.work_fn_addr = (u64)(unsigned long)tc_work_fn, \
	.hook_fn_addr = (u64)(unsigned long)paradise_read_hook_entry, \
	.proxy_read_addr = (u64)(unsigned long)paradise_touch_read_proxy, \
	.hook_symbol = P_SYS_READ, \
}
static struct tc_ops g_tc_ops = TC_OPS_INIT(tc_copy_from_user);
static struct tc_ops g_tc_ops_k = TC_OPS_INIT(tc_copy_kernel);

static void tc_work_fn(struct work_struct *work)
{
	(void)work;
	tc_touch_stop_read_workfn(&g_tc_state, &g_tc_ops);
}

/* 4.9 kernel-object inspection for the read pre-handler */
static void *tc_pre_fget(void *ctx, s32 fd, struct tc_file_view *v)
{
	struct file *f;
#if PARADISE_HAVE_SEC_TS
#line 1796
	struct sec_ts_data *ts;
#endif
#line 1797
	const char *dname;

	(void)ctx;
	if (fd < 0)
		return NULL;
	/* Hot path: uid 1000 system services (sensors/composer) do thousands of
	 * reads/sec.  Peek the dentry name under RCU first and only take an
	 * fget ref for *event* nodes; this avoids refcount churn on all other fds. */
	rcu_read_lock();
	f = fcheck_files(current->files, (unsigned int)fd);
	dname = (f && f->f_path.dentry) ? f->f_path.dentry->d_name.name : NULL;
	if (!dname || !strstr(dname, "event")) {
		rcu_read_unlock();
		return NULL;
	}
	if (unlikely(!get_file_rcu(f))) {
		rcu_read_unlock();
		return NULL;
	}
	rcu_read_unlock();

	v->file = f;
	v->uid = from_kuid_munged(current_user_ns(), current_uid());
	v->dname = dname;
	v->path[0] = 0;
	v->path_ok = 0;

	{
		char *p = d_path(&f->f_path, v->path, sizeof(v->path));

		if (!IS_ERR(p)) {
			v->path_ok = 1;
			memmove(v->path, p, strlen(p) + 1);
		}
	}
	strlcpy(v->comm, current->comm, sizeof(v->comm));

#if PARADISE_HAVE_SEC_TS
#line 1834
	if (!g_touch_dev) {
		g_touch_dev = touch_find(touch_dev_name);
		if (g_touch_dev) {
			ts = input_get_drvdata(g_touch_dev);
			if (!ts || ts->input_dev != g_touch_dev)
				g_touch_dev = NULL;
		}
	}
	v->caps_obj = g_touch_dev;
	ts = g_touch_dev ? input_get_drvdata(g_touch_dev) : NULL;
	if (!ts || ts->input_dev != g_touch_dev) {
		v->caps40 = 0;
		v->caps88 = 0;
		v->caps152 = 0;
		v->abs_info = NULL;
		return f;
	}
#else
#line 1834
	if (!g_touch_dev)
		g_touch_dev = touch_find(touch_dev_name);
	v->caps_obj = g_touch_dev;
	if (!g_touch_dev) {
		v->caps40 = 0;
		v->caps88 = 0;
		v->caps152 = 0;
		v->abs_info = NULL;
		return f;
	}
#endif
#line 1851
	/* The 5.10 reference's capability words are struct input_dev bitmaps:
	 * +40 evbit, +88 keybit[5], +152 absbit.  These offsets are the real
	 * 4.9 include/linux/input.h layout, and sec_ts_set_input_prop() sets
	 * these exact bits on the live touch input_dev.  Synthesizing them from
	 * power_status/input_closed wrongly rejected a uid-1000 evdev read while
	 * the panel was in LPM, so read the actual capability bitmaps. */
#if PARADISE_LEGACY_INPUT_DEV_LAYOUT
#line 1857
	ABI_ASSERT(offsetof(struct input_dev, evbit) == 40);
	ABI_ASSERT(offsetof(struct input_dev, keybit) +
		   5 * sizeof(unsigned long) == 88);
	ABI_ASSERT(offsetof(struct input_dev, absbit) == 152);
#endif
#line 1861
	v->caps40 = (test_bit(EV_ABS, g_touch_dev->evbit) ? (1ULL << 3) : 0) |
		    (test_bit(EV_KEY, g_touch_dev->evbit) ? (1ULL << 1) : 0);
	v->caps88 = (test_bit(BTN_TOUCH, g_touch_dev->keybit) ?
		     (1ULL << 10) : 0) |
		    (test_bit(BTN_TOOL_FINGER, g_touch_dev->keybit) ?
		     (1ULL << 5) : 0);
	v->caps152 = (test_bit(ABS_MT_SLOT, g_touch_dev->absbit) ?
		      (1ULL << 47) : 0) |
		     (test_bit(ABS_MT_TOUCH_MAJOR, g_touch_dev->absbit) ?
		      (1ULL << 48) : 0) |
		     (test_bit(ABS_MT_POSITION_X, g_touch_dev->absbit) ?
		      (1ULL << 53) : 0) |
		     (test_bit(ABS_MT_POSITION_Y, g_touch_dev->absbit) ?
		      (1ULL << 54) : 0) |
		     (test_bit(ABS_MT_TRACKING_ID, g_touch_dev->absbit) ?
		      (1ULL << 57) : 0) |
		     (test_bit(ABS_MT_PRESSURE, g_touch_dev->absbit) ?
		      (1ULL << 58) : 0);
	memset(g_tc_raw_abs, 0, sizeof(g_tc_raw_abs));
	if (g_touch_dev->absinfo) {
		*(s32 *)(g_tc_raw_abs + 1276) =
			g_touch_dev->absinfo[ABS_MT_POSITION_X].minimum;
		*(s32 *)(g_tc_raw_abs + 1280) =
			g_touch_dev->absinfo[ABS_MT_POSITION_X].maximum;
		*(s32 *)(g_tc_raw_abs + 1300) =
			g_touch_dev->absinfo[ABS_MT_POSITION_Y].minimum;
		*(s32 *)(g_tc_raw_abs + 1304) =
			g_touch_dev->absinfo[ABS_MT_POSITION_Y].maximum;
	}
	v->abs_info = g_tc_raw_abs;
	return f;
}
static void tc_pre_fput(void *ctx, void *file)
{
	(void)ctx;
	fput((struct file *)file);
}
static int tc_pre_ratelimit(void *ctx, int which)
{
	(void)ctx;
	(void)which;
	/* keep the reject path silent on the device (no kmsg flood from
	 * Android's frequent /proc and /dev/input walks) */
	return 0;
}
static void tc_pre_log(void *ctx, const char *tag, u32 a,
		       const char *s1, const char *s2)
{
	(void)ctx;
	(void)a;
	(void)s2;
	if (!strcmp(tag, "proxy_installed"))
		pr_info("[paradise] touch: proxy installed on %s\n", s1);
}
static void tc_pre_copy_fops(void *ctx, void *file, struct tc_state *st)
{
	size_t n = sizeof(struct file_operations);

	(void)ctx;
	if (n > sizeof(st->proxy_fops))
		n = sizeof(st->proxy_fops);
	memcpy(st->proxy_fops, ((struct file *)file)->f_op, n);
}
static void tc_pre_install_fops(void *ctx, void *file, struct tc_state *st)
{
	struct file *f = file;
	const struct file_operations *orig = READ_ONCE(f->f_op);
	int i, slot = -1;

	(void)ctx;
	mutex_lock(&g_proxy_file_lock);
	for (i = 0; i < TC_PROXY_FILES; i++) {
		if (g_proxy_files[i].file == f) {
			mutex_unlock(&g_proxy_file_lock);
			return;
		}
		if (!g_proxy_files[i].file && slot < 0)
			slot = i;
	}
	if (slot < 0) {
		mutex_unlock(&g_proxy_file_lock);
		return;
	}
	get_file(f);
	g_proxy_files[slot].file = f;
	g_proxy_files[slot].orig = orig;
	WRITE_ONCE(f->f_op, (const struct file_operations *)st->proxy_fops);
	mutex_unlock(&g_proxy_file_lock);
}
static void tc_proxy_files_restore(void)
{
	int i;

	mutex_lock(&g_proxy_file_lock);
	for (i = 0; i < TC_PROXY_FILES; i++) {
		struct file *f = g_proxy_files[i].file;

		if (!f)
			continue;
		WRITE_ONCE(f->f_op, g_proxy_files[i].orig);
		g_proxy_files[i].file = NULL;
		g_proxy_files[i].orig = NULL;
		mutex_unlock(&g_proxy_file_lock);
		synchronize_sched();
		fput(f);
		mutex_lock(&g_proxy_file_lock);
	}
	mutex_unlock(&g_proxy_file_lock);
}

static struct tc_pre_ops g_tc_pre_ops = {
	.fget = tc_pre_fget,
	.fput = tc_pre_fput,
	.ratelimit = tc_pre_ratelimit,
	.log = tc_pre_log,
	.copy_fops = tc_pre_copy_fops,
	.install_fops = tc_pre_install_fops,
	.queue_work = tc_queue_work,
	.touch_ops = &g_tc_ops,
};

/* The absolute 4-word branch island lands here with sys_read's exact live
 * register file (x0=fd, x1=buf, x2=count).  A plain C function would clobber
 * caller-saved registers before the trampoline replays sys_read's prologue and
 * continues at sys_read+16.  Save x0..x18 and x30, run the C pre-handler,
 * restore everything, then branch to the trampoline.  176 bytes keeps sp
 * 16-byte aligned. */
__asm__ (
".pushsection .text\n"
".align 2\n"
".global paradise_read_hook_entry\n"
".type paradise_read_hook_entry, %function\n"
"paradise_read_hook_entry:\n"
"\tstp\tx0, x1, [sp, #-176]!\n"
"\tstp\tx2, x3, [sp, #16]\n"
"\tstp\tx4, x5, [sp, #32]\n"
"\tstp\tx6, x7, [sp, #48]\n"
"\tstp\tx8, x9, [sp, #64]\n"
"\tstp\tx10, x11, [sp, #80]\n"
"\tstp\tx12, x13, [sp, #96]\n"
"\tstp\tx14, x15, [sp, #112]\n"
"\tstp\tx16, x17, [sp, #128]\n"
"\tstr\tx18, [sp, #144]\n"
"\tstr\tx30, [sp, #152]\n"
"\tbl\ttouch_read_pre_handler_c\n"
"\tldp\tx2, x3, [sp, #16]\n"
"\tldp\tx4, x5, [sp, #32]\n"
"\tldp\tx6, x7, [sp, #48]\n"
"\tldp\tx8, x9, [sp, #64]\n"
"\tldp\tx10, x11, [sp, #80]\n"
"\tldp\tx12, x13, [sp, #96]\n"
"\tldp\tx14, x15, [sp, #112]\n"
"\tldp\tx16, x17, [sp, #128]\n"
"\tldr\tx18, [sp, #144]\n"
"\tldr\tx30, [sp, #152]\n"
/* ADRP/ADD_ABS_LO12 (RELA 275/277) is rejected by the device's hardened
 * module loader; an ABS64 literal (RELA 257) is the same relocation class
 * the rest of this module already uses. */
"\tldr\tx17, .Lparadise_read_hook_ptr\n"
"\tldr\tx17, [x17, #8]\n"
"\tldp\tx0, x1, [sp], #176\n"
"\tbr\tx17\n"
".Lparadise_read_hook_ptr:\n"
"\t.quad\tg_read_hook\n"
".size paradise_read_hook_entry, .-paradise_read_hook_entry\n"
".popsection\n"
);

/* must keep this exact global symbol: paradise_read_hook_entry's asm `bl`
 * references it directly, and LTO would internalize a static definition. */
#if PARADISE_SYSCALL_WRAPPER
#line 2031
__visible void touch_read_pre_handler_c(const struct pt_regs *regs)
{
	unsigned int fd = (unsigned int)regs->regs[0];
	char __user *buf = (char __user *)regs->regs[1];
	size_t count = (size_t)regs->regs[2];
#else
#line 2031
__visible void touch_read_pre_handler_c(unsigned int fd, char __user *buf,
					size_t count)
{
#endif
#line 2034
	struct tc_file_view v;

	(void)buf;
	(void)count;
	/* This hook sits on 4.9 sys_read(), so it fires on every read() on the
	 * device.  Bail before fget/fput/d_path when disarmed, proxy already
	 * installed, or caller is not uid 1000 (hot path for sensors/composer). */
	if (!READ_ONCE(g_tc_read_hook_active) ||
	    READ_ONCE(g_tc_state.proxy_installed))
		return;
	if (current_uid().val != 1000)
		return;
	if (unlikely((s32)fd < 0) || !current || !current->mm)
		return;
	/* Full namespace check only for uid-1000 callers (system_server etc.). */
	if (from_kuid_munged(current_user_ns(), current_uid()) != 1000)
		return;
	if (tc_pre_fget(NULL, (s32)fd, &v))
		tc_touch_read_pre_handler(&g_tc_state, &g_tc_pre_ops, &v);
}

static ssize_t paradise_touch_read_proxy(struct file *file, char __user *buf,
					 size_t count, loff_t *ppos)
{
	return tc_touch_read_proxy(&g_tc_state, &g_tc_ops, file, buf,
				   (u64)count, ppos);
}

static struct input_dev *touch_find(const char *name)
{
	struct list_head *head = ksym(P_INPUT_DEV_LIST);
	struct input_dev *dev;
	size_t n;

	if (!head || !name || !name[0])
		return NULL;
	n = strlen(name);
	list_for_each_entry(dev, head, node) {
		if (!dev->name)
			continue;
		if (!strncmp(dev->name, name, n))
			return dev;
	}
	return NULL;
}

static void touch_early_init(void)
{
	INIT_WORK(&g_tc_work, tc_work_fn);
}

static int touch_init(struct w_touch_init *r)
{
	struct input_dev *dev;

	mutex_lock(&g_tc_lock);
	if (!g_touch_dev)
		g_touch_dev = touch_find(touch_dev_name);
	dev = g_touch_dev;
	mutex_unlock(&g_tc_lock);
	if (!dev)
		return -ENODEV;
	if (!dev->absinfo)
		return -EOPNOTSUPP;

	/* seed the reference state from the panel's live raw axes */
	mutex_lock(&g_tc_lock);
	g_tc_state.status.raw_x_min = dev->absinfo[ABS_MT_POSITION_X].minimum;
	g_tc_state.status.raw_x_max = dev->absinfo[ABS_MT_POSITION_X].maximum;
	g_tc_state.status.raw_y_min = dev->absinfo[ABS_MT_POSITION_Y].minimum;
	g_tc_state.status.raw_y_max = dev->absinfo[ABS_MT_POSITION_Y].maximum;
	mutex_unlock(&g_tc_lock);
	r->x_max = g_tc_state.status.raw_x_max;
	r->y_max = g_tc_state.status.raw_y_max;
	return 0;
}

static int touch_inject_raw(u32 cmd, u32 x, u32 y, u32 mask)
{
	struct w_touch_event ev;

	ev.slot = cmd;
	ev.x = (s32)x;
	ev.y = (s32)y;
	ev.mask = mask;
	return tc_do_touch_event(&g_tc_state, &g_tc_ops_k, &ev);
}

/* p7.c builds these request structs on the kernel stack, so the core's
 * copy_from_user hook must be the kernel-copy variant; user pointers are
 * copied at the ioctl boundary. */
static int touch_do_init(const struct w_touch_init *r)
{
	return tc_do_touch_init(&g_tc_state, &g_tc_ops_k, r);
}

static int touch_do_event(const struct w_touch_event *ev)
{
	return tc_do_touch_event(&g_tc_state, &g_tc_ops_k, ev);
}

static int touch_release_all(void)
{
	tc_touch_release_all(&g_tc_state, &g_tc_ops);
	return 0;
}

static int touch_destroy(void)
{
	return tc_do_touch_destroy(&g_tc_state, &g_tc_ops);
}

static int touch_get_status(void __user *u)
{
	return tc_do_touch_get_status(&g_tc_state, &g_tc_ops, u);
}

static void touch_exit(void)
{
	tc_paradise_touch_exit(&g_tc_state, &g_tc_ops);
	tc_proxy_files_restore();
	/* drain any sys_read entry still replaying the read hook tramp
	 * before its module_alloc page is returned */
	synchronize_sched();
	if (g_read_hook.tramp) {
		vfree(g_read_hook.tramp);
		g_read_hook.tramp = NULL;
	}
}

/* =====================================================================
 * gyro spoofing: offset EV_ABS X/Y on the named gyro input device
 *
 * input_event() runs for every input device in the system, so the filter
 * compares the device pointer first and falls straight through otherwise.
 * ===================================================================== */
typedef void (*input_event_fn)(struct input_dev *, unsigned int,
			       unsigned int, int);
static input_event_fn g_orig_input_event;
static struct insn_hook g_input_hook;
static struct input_dev *g_gyro_dev;
static bool g_gyro_on;
static u32 g_gyro_mode;
static s32 g_gyro_dx, g_gyro_dy;

/* IEEE-754 single -> signed integer without touching the FPU.  The ABI
 * carries the gyro offsets as float bits, and kernel code must not execute
 * FP instructions outside a NEON section. */
static s32 f32_to_i32(u32 b)
{
	int e = (b >> 23) & 0xff;
	u32 m = (b & 0x7fffff) | 0x800000;
	s64 v;
	int sh;

	if (e == 0xff || e == 0)
		return 0;
	sh = e - 127 - 23;
	if (sh >= 0) {
		if (sh > 8)
			return (b >> 31) ? -2147483647 : 2147483647;
		v = (s64)((u64)m << sh);
	} else {
		int rs = -sh;

		v = rs >= 32 ? 0 : (s64)(m >> rs);
	}
	if (b >> 31)
		v = -v;
	if (v > 2147483647LL)
		v = 2147483647LL;
	if (v < -2147483647LL)
		v = -2147483647LL;
	return (s32)v;
}

static void paradise_input_event(struct input_dev *dev, unsigned int type,
				 unsigned int code, int value)
{
	/* the island enters input_event after its `type > EV_MAX` guard, so
	 * reproduce that early return here instead of walking the body */
	if (type > EV_MAX)
		return;
	/* the sensorhub exposes the gyro as an EV_REL node (REL_RX/RY/RZ);
	 * EV_ABS is accepted too so a panel-style node still works */
	if (g_gyro_on && dev && dev == g_gyro_dev) {
		if (type == EV_REL) {
			if (code == REL_RX && (g_gyro_mode & 1))
				value += g_gyro_dx;
			else if (code == REL_RY && (g_gyro_mode & 2))
				value += g_gyro_dy;
		} else if (type == EV_ABS) {
			if ((code == ABS_X || code == ABS_RX) &&
			    (g_gyro_mode & 1))
				value += g_gyro_dx;
			else if ((code == ABS_Y || code == ABS_RY) &&
				 (g_gyro_mode & 2))
				value += g_gyro_dy;
		}
	}
	{
		input_event_fn orig = READ_ONCE(g_orig_input_event);

		if (!orig)
			orig = (input_event_fn)READ_ONCE(g_input_hook.tramp);
		if (!orig)
			return;
		orig(dev, type, code, value);
	}
}

static int gyro_hook_install(void)
{
	void *target = ksym(P_INPUT_EVENT);
	void *entry;
	int ret;

	if (!gyro_dev_name || !gyro_dev_name[0])
		return 0;
	if (!target)
		return -ENOENT;
	g_gyro_dev = input_find_ci(gyro_dev_name);
	if (!g_gyro_dev)
		g_gyro_dev = input_find_rel_gyro();
	if (!g_gyro_dev) {
		input_dump_names();
		pr_warn("[paradise] gyro device '%s' not found\n", gyro_dev_name);
		return -ENODEV;
	}
	/* input_event opens with `cmp w1,#EV_MAX; b.hi +0x74`, and b.cond is
	 * PC-relative, which the island cannot replay.  Entering at +8 skips
	 * exactly those two words; the four displaced instructions from +8 are
	 * SP-relative only.  EV_ABS events never take the skipped branch. */
	entry = (u8 *)target + 8;
	ret = hook_install(&g_input_hook, entry, paradise_input_event);
	if (ret) {
		pr_warn("[paradise] input_event hook failed: %d\n", ret);
		return ret;
	}
	g_orig_input_event = (input_event_fn)g_input_hook.tramp;
	return 0;
}

/* =====================================================================
 * live FP/SIMD snapshot
 *
 * An exception taken from EL0 leaves the thread's FP state in the real
 * registers; the kernel never touches them on the entry path, so reading
 * q0..q31 here yields exactly what user space has.  No NEON section is
 * entered, which is what makes this callable from an IPI or a perf
 * overflow callback.
 * ===================================================================== */
/* @EMU-FP-BEGIN@ */
static void fp_read_q(u8 q[32][16], u32 *fpsr, u32 *fpcr)
{
	asm volatile(
		"stp q0,  q1,  [%0, #0]\n\t"
		"stp q2,  q3,  [%0, #32]\n\t"
		"stp q4,  q5,  [%0, #64]\n\t"
		"stp q6,  q7,  [%0, #96]\n\t"
		"stp q8,  q9,  [%0, #128]\n\t"
		"stp q10, q11, [%0, #160]\n\t"
		"stp q12, q13, [%0, #192]\n\t"
		"stp q14, q15, [%0, #224]\n\t"
		"stp q16, q17, [%0, #256]\n\t"
		"stp q18, q19, [%0, #288]\n\t"
		"stp q20, q21, [%0, #320]\n\t"
		"stp q22, q23, [%0, #352]\n\t"
		"stp q24, q25, [%0, #384]\n\t"
		"stp q26, q27, [%0, #416]\n\t"
		"stp q28, q29, [%0, #448]\n\t"
		"stp q30, q31, [%0, #480]\n\t"
		: : "r"(q) : "memory",
		"v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
		"v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
		"v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
		"v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31");
	asm volatile("mrs %0, fpsr" : "=r"(*fpsr));
	asm volatile("mrs %0, fpcr" : "=r"(*fpcr));
}

static void fp_write_q(const u8 q[32][16], u32 fpsr, u32 fpcr)
{
	asm volatile("msr fpsr, %0" : : "r"(fpsr));
	asm volatile("msr fpcr, %0" : : "r"(fpcr));
	asm volatile(
		"ldp q0,  q1,  [%0, #0]\n\t"
		"ldp q2,  q3,  [%0, #32]\n\t"
		"ldp q4,  q5,  [%0, #64]\n\t"
		"ldp q6,  q7,  [%0, #96]\n\t"
		"ldp q8,  q9,  [%0, #128]\n\t"
		"ldp q10, q11, [%0, #160]\n\t"
		"ldp q12, q13, [%0, #192]\n\t"
		"ldp q14, q15, [%0, #224]\n\t"
		"ldp q16, q17, [%0, #256]\n\t"
		"ldp q18, q19, [%0, #288]\n\t"
		"ldp q20, q21, [%0, #320]\n\t"
		"ldp q22, q23, [%0, #352]\n\t"
		"ldp q24, q25, [%0, #384]\n\t"
		"ldp q26, q27, [%0, #416]\n\t"
		"ldp q28, q29, [%0, #448]\n\t"
		"ldp q30, q31, [%0, #480]\n\t"
		: : "r"(q) : "memory",
		"v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
		"v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
		"v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
		"v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31");
}
/* @EMU-FP-END@ */

/* =====================================================================
 * breakpoint engine — one table per API surface (hw / pte / clone)
 * ===================================================================== */
enum { BPK_HW = 0, BPK_PTE = 1, BPK_CLONE = 2, BPK_NR = 3 };

static const char *bp_kind_name[BPK_NR] = { "hwbp", "ptebp", "clonebp" };

static inline const char *bp_kind_str(int kind)
{
	return (kind >= 0 && kind < BPK_NR) ? bp_kind_name[kind] : "?";
}

struct pbp_point {
	struct w_bp_point cfg;
	spinlock_t lock;
	struct w_bp_record *recs;      /* BP_MAX_RECORDS entries */
	u32 used;
	struct page *clone_pg;         /* clonebp: the page the pte points at */
	struct page *orig_pg;          /* clonebp: page whose pte we displaced */
	u64 clone_pa;
	u64 orig_pte;                  /* clonebp: PTE value before the swap */
	bool orig_anon;                /* clonebp: accounting class of orig_pg */
	bool armed;                    /* ptebp/clonebp trap state */
	bool force_capture;            /* ptebp: always snapshot x0..x29 + q0..q31 */
	bool dead;                     /* records are being torn down */
};

struct pbp_set {
	struct pbp_point pt[BP_MAX_POINTS];
	u32 count;
	s32 tgid;
	int kind;
	bool raw;                      /* hw: points live in the raw backend */
	struct mutex lock;
	spinlock_t coord_lock;         /* protects the coordinate ring */
	struct w_coord_sample *coord;  /* ptebp coordinate ring */
	u32 coord_cap;
	u32 coord_head;
	u32 coord_count;
	u64 coord_seq;
};

static u32 bp_mask_get(const struct w_bp_record *r, int reg)
{
	return (r->mask[reg >> 2] >> ((reg & 3) * 2)) & 3;
}

static void bp_mask_set(struct w_bp_record *r, int reg, u32 op)
{
	r->mask[reg >> 2] = (r->mask[reg >> 2] & ~(3u << ((reg & 3) * 2))) |
			    ((op & 3) << ((reg & 3) * 2));
}
/* the userspace QEMU harness compiles this region verbatim
 * (see emu_test/extract_emu.sh); keep it free of driver state. */
/* @EMU-IO-BEGIN@ */
#define Q_STORE(n) case n: asm volatile("str q" #n ", [%0]" :: "r"(dst) : "memory"); break
static void q_store(int i, void *dst)
{
	switch (i) {
	Q_STORE(0);  Q_STORE(1);  Q_STORE(2);  Q_STORE(3);
	Q_STORE(4);  Q_STORE(5);  Q_STORE(6);  Q_STORE(7);
	Q_STORE(8);  Q_STORE(9);  Q_STORE(10); Q_STORE(11);
	Q_STORE(12); Q_STORE(13); Q_STORE(14); Q_STORE(15);
	Q_STORE(16); Q_STORE(17); Q_STORE(18); Q_STORE(19);
	Q_STORE(20); Q_STORE(21); Q_STORE(22); Q_STORE(23);
	Q_STORE(24); Q_STORE(25); Q_STORE(26); Q_STORE(27);
	Q_STORE(28); Q_STORE(29); Q_STORE(30); Q_STORE(31);
	}
}

#define Q_LOAD(n) case n: asm volatile("ldr q" #n ", [%0]" :: "r"(src) : "memory"); break
static void q_load(int i, const void *src)
{
	switch (i) {
	Q_LOAD(0);  Q_LOAD(1);  Q_LOAD(2);  Q_LOAD(3);
	Q_LOAD(4);  Q_LOAD(5);  Q_LOAD(6);  Q_LOAD(7);
	Q_LOAD(8);  Q_LOAD(9);  Q_LOAD(10); Q_LOAD(11);
	Q_LOAD(12); Q_LOAD(13); Q_LOAD(14); Q_LOAD(15);
	Q_LOAD(16); Q_LOAD(17); Q_LOAD(18); Q_LOAD(19);
	Q_LOAD(20); Q_LOAD(21); Q_LOAD(22); Q_LOAD(23);
	Q_LOAD(24); Q_LOAD(25); Q_LOAD(26); Q_LOAD(27);
	Q_LOAD(28); Q_LOAD(29); Q_LOAD(30); Q_LOAD(31);
	}
}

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
/* @EMU-IO-END@ */

/* one record field <-> the live register it names.  Field order is the
 * reference layout: 0 pc, 1 hit_count (engine-owned, never touched), 2 lr,
 * 3 sp, 4 orig_x0, 5 syscallno, 6 pstate, 7..36 x0..x29, 37 fpsr, 38 fpcr,
 * 39..70 q0..q31. */
static void bp_reg_store(struct w_bp_record *r, int reg, struct pt_regs *regs)
{
	if (reg == 0) {
		r->pc = regs->pc;
	} else if (reg == 1) {
		/* HIT_COUNT is the engine's own counter */
	} else if (reg == 2) {
		r->lr = regs->regs[30];
	} else if (reg == 3) {
		r->sp = regs->sp;
	} else if (reg == 4) {
		r->orig_x0 = regs->orig_x0;
	} else if (reg == 5) {
		r->syscallno = (s32)regs->syscallno;
	} else if (reg == 6) {
		r->pstate = regs->pstate;
	} else if (reg >= 7 && reg <= 36) {
		r->x[reg - 7] = regs->regs[reg - 7];
	} else if (reg == 37) {
		r->fpsr = fpsr_read();
	} else if (reg == 38) {
		r->fpcr = fpcr_read();
	} else if (reg >= 39 && reg < REG_COUNT) {
		q_store(reg - 39, r->q[reg - 39]);
	}
}

/* push the record's value into the live register that `reg` names */
static void bp_reg_load(struct w_bp_record *r, int reg, struct pt_regs *regs)
{
	if (reg == 0) {
		regs->pc = r->pc;
	} else if (reg == 1) {
		/* HIT_COUNT is the engine's own counter */
	} else if (reg == 2) {
		regs->regs[30] = r->lr;
	} else if (reg == 3) {
		regs->sp = r->sp;
	} else if (reg == 4) {
		regs->orig_x0 = r->orig_x0;
	} else if (reg == 5) {
		/* 32-bit field on the wire; keep the frame's upper half */
		regs->syscallno = (regs->syscallno & ~0xffffffffULL) |
				  (u32)r->syscallno;
	} else if (reg == 6) {
		regs->pstate = r->pstate;
	} else if (reg >= 7 && reg <= 36) {
		regs->regs[reg - 7] = r->x[reg - 7];
	} else if (reg == 37) {
		fpsr_write(r->fpsr);
	} else if (reg == 38) {
		fpcr_write(r->fpcr);
	} else if (reg >= 39 && reg < REG_COUNT) {
		q_load(reg - 39, r->q[reg - 39]);
	}
}

/* Apply the record mask to the live register file in field order, one
 * register at a time: READ stores live -> record, WRITE loads record -> live,
 * op value 3 and 0 are untouched (the reference handler ignores 3 and has no
 * op for 0).  `force` is the ptebp extension: the coordinate extractor reads
 * x0..x29 and q0..q31 straight out of the record, so fill the fields the
 * client left unstaged - never a field it staged a WRITE into, or the staged
 * value would be clobbered by the live one before it is applied. */
static void bp_capture(struct w_bp_record *rec, struct pt_regs *regs, bool force)
{
	int reg;

	for (reg = 0; reg < REG_COUNT; reg++) {
		u32 op = bp_mask_get(rec, reg);

		if (op == BP_OP_READ) {
			bp_reg_store(rec, reg, regs);
		} else if (op == BP_OP_WRITE) {
			bp_reg_load(rec, reg, regs);
		} else if (force && op == BP_OP_NONE &&
			   ((reg >= 7 && reg <= 36) || reg >= 39)) {
			bp_reg_store(rec, reg, regs);
		}
	}
}

/* one hit on a point: a record is keyed by its pc field exactly as the client
 * sees it (a staged pc write therefore stops matching the real pc and the hit
 * lands in a fresh record, same as the reference), a fresh record starts with
 * an all-READ mask so it snapshots everything, hit_count bumps on every hit,
 * and only then is the mask applied. */
static void bp_record_hit(struct pbp_point *p, struct pt_regs *regs)
{
	struct w_bp_record *rec = NULL;
	unsigned long flags;
	u32 i;

	spin_lock_irqsave(&p->lock, flags);
	if (p->dead || !p->recs) {
		spin_unlock_irqrestore(&p->lock, flags);
		return;
	}
	for (i = 0; i < p->used && i < BP_MAX_RECORDS; i++) {
		if (p->recs[i].pc == regs->pc) {
			rec = &p->recs[i];
			break;
		}
	}
	if (!rec && p->used < BP_MAX_RECORDS) {
		rec = &p->recs[p->used];
		rec->pc = regs->pc;
		for (i = 0; i < REG_COUNT; i++)
			bp_mask_set(rec, i, BP_OP_READ);
		p->used++;
	}
	if (!rec) {
		spin_unlock_irqrestore(&p->lock, flags);
		return;
	}
	rec->hit_count++;
	bp_capture(rec, regs, p->force_capture);
	spin_unlock_irqrestore(&p->lock, flags);
}

/* =====================================================================
 * single-step release for the perf overflow path
 *
 * arch/arm64/kernel/hw_breakpoint.c:breakpoint_handler()/watchpoint_handler()
 * arm the single-step only when is_default_overflow_handler(bp) is true.  A
 * custom overflow handler makes `step` stay 0, so the watched instruction is
 * retried forever: the records fill up, the child never advances.  Worse, the
 * single-step alone is not enough - the debug registers must be disabled
 * before it is armed, otherwise the watched access re-triggers during the
 * stepped instruction and the step never retires.
 *
 * So the overflow callback does the kernel's own work: toggle the EL0 debug
 * registers of that class off, set the matching debug_info flag, request the
 * step.  On completion single_step_handler() -> reinstall_suspended_bps()
 * re-enables the registers, clears the step and returns 0, so the task is
 * released with no SIGTRAP.  This mirrors toggle_bp_registers(reg, EL0, en)
 * (static, not in kallsyms) bit for bit: same privilege filter, same slots,
 * same isb.
 * ===================================================================== */
static void (*fn_user_enable_single_step)(struct task_struct *);
static void (*fn_user_disable_single_step)(struct task_struct *);

static void bp_step_resolve(void)
{
	if (fn_user_enable_single_step)
		return;
	RESOLVE(fn_user_enable_single_step, P_USER_ENABLE_SINGLE_STEP);
	RESOLVE(fn_user_disable_single_step, P_USER_DISABLE_SINGLE_STEP);
}

#define WB_RD_CASE(reg, n)						\
	case n: asm volatile("mrs %0, " #reg #n "_el1" : "=r"(v)); break
#define WB_WR_CASE(reg, n)						\
	case n: asm volatile("msr " #reg #n "_el1, %0" :: "r"(v)); break

static u64 wb_read(int reg, int n)
{
	u64 v = 0;

	if (reg == AARCH64_DBG_REG_BCR) {
		switch (n) {
		WB_RD_CASE(dbgbcr, 0);  WB_RD_CASE(dbgbcr, 1);
		WB_RD_CASE(dbgbcr, 2);  WB_RD_CASE(dbgbcr, 3);
		WB_RD_CASE(dbgbcr, 4);  WB_RD_CASE(dbgbcr, 5);
		WB_RD_CASE(dbgbcr, 6);  WB_RD_CASE(dbgbcr, 7);
		WB_RD_CASE(dbgbcr, 8);  WB_RD_CASE(dbgbcr, 9);
		WB_RD_CASE(dbgbcr, 10); WB_RD_CASE(dbgbcr, 11);
		WB_RD_CASE(dbgbcr, 12); WB_RD_CASE(dbgbcr, 13);
		WB_RD_CASE(dbgbcr, 14); WB_RD_CASE(dbgbcr, 15);
		}
	} else {
		switch (n) {
		WB_RD_CASE(dbgwcr, 0);  WB_RD_CASE(dbgwcr, 1);
		WB_RD_CASE(dbgwcr, 2);  WB_RD_CASE(dbgwcr, 3);
		WB_RD_CASE(dbgwcr, 4);  WB_RD_CASE(dbgwcr, 5);
		WB_RD_CASE(dbgwcr, 6);  WB_RD_CASE(dbgwcr, 7);
		WB_RD_CASE(dbgwcr, 8);  WB_RD_CASE(dbgwcr, 9);
		WB_RD_CASE(dbgwcr, 10); WB_RD_CASE(dbgwcr, 11);
		WB_RD_CASE(dbgwcr, 12); WB_RD_CASE(dbgwcr, 13);
		WB_RD_CASE(dbgwcr, 14); WB_RD_CASE(dbgwcr, 15);
		}
	}
	return v;
}

/* value register of one slot: the watched address itself */
static u64 wb_read_val(int reg, int n)
{
	u64 v = 0;

	if (reg == AARCH64_DBG_REG_BCR) {
		switch (n) {
		WB_RD_CASE(dbgbvr, 0);  WB_RD_CASE(dbgbvr, 1);
		WB_RD_CASE(dbgbvr, 2);  WB_RD_CASE(dbgbvr, 3);
		WB_RD_CASE(dbgbvr, 4);  WB_RD_CASE(dbgbvr, 5);
		WB_RD_CASE(dbgbvr, 6);  WB_RD_CASE(dbgbvr, 7);
		WB_RD_CASE(dbgbvr, 8);  WB_RD_CASE(dbgbvr, 9);
		WB_RD_CASE(dbgbvr, 10); WB_RD_CASE(dbgbvr, 11);
		WB_RD_CASE(dbgbvr, 12); WB_RD_CASE(dbgbvr, 13);
		WB_RD_CASE(dbgbvr, 14); WB_RD_CASE(dbgbvr, 15);
		}
	} else {
		switch (n) {
		WB_RD_CASE(dbgwvr, 0);  WB_RD_CASE(dbgwvr, 1);
		WB_RD_CASE(dbgwvr, 2);  WB_RD_CASE(dbgwvr, 3);
		WB_RD_CASE(dbgwvr, 4);  WB_RD_CASE(dbgwvr, 5);
		WB_RD_CASE(dbgwvr, 6);  WB_RD_CASE(dbgwvr, 7);
		WB_RD_CASE(dbgwvr, 8);  WB_RD_CASE(dbgwvr, 9);
		WB_RD_CASE(dbgwvr, 10); WB_RD_CASE(dbgwvr, 11);
		WB_RD_CASE(dbgwvr, 12); WB_RD_CASE(dbgwvr, 13);
		WB_RD_CASE(dbgwvr, 14); WB_RD_CASE(dbgwvr, 15);
		}
	}
	return v;
}

/* write one value register (the watched address) */
static void wb_write_val(int reg, int n, u64 v)
{
	if (reg == AARCH64_DBG_REG_BCR) {
		switch (n) {
		WB_WR_CASE(dbgbvr, 0);  WB_WR_CASE(dbgbvr, 1);
		WB_WR_CASE(dbgbvr, 2);  WB_WR_CASE(dbgbvr, 3);
		WB_WR_CASE(dbgbvr, 4);  WB_WR_CASE(dbgbvr, 5);
		WB_WR_CASE(dbgbvr, 6);  WB_WR_CASE(dbgbvr, 7);
		WB_WR_CASE(dbgbvr, 8);  WB_WR_CASE(dbgbvr, 9);
		WB_WR_CASE(dbgbvr, 10); WB_WR_CASE(dbgbvr, 11);
		WB_WR_CASE(dbgbvr, 12); WB_WR_CASE(dbgbvr, 13);
		WB_WR_CASE(dbgbvr, 14); WB_WR_CASE(dbgbvr, 15);
		}
	} else {
		switch (n) {
		WB_WR_CASE(dbgwvr, 0);  WB_WR_CASE(dbgwvr, 1);
		WB_WR_CASE(dbgwvr, 2);  WB_WR_CASE(dbgwvr, 3);
		WB_WR_CASE(dbgwvr, 4);  WB_WR_CASE(dbgwvr, 5);
		WB_WR_CASE(dbgwvr, 6);  WB_WR_CASE(dbgwvr, 7);
		WB_WR_CASE(dbgwvr, 8);  WB_WR_CASE(dbgwvr, 9);
		WB_WR_CASE(dbgwvr, 10); WB_WR_CASE(dbgwvr, 11);
		WB_WR_CASE(dbgwvr, 12); WB_WR_CASE(dbgwvr, 13);
		WB_WR_CASE(dbgwvr, 14); WB_WR_CASE(dbgwvr, 15);
		}
	}
}

static void wb_write(int reg, int n, u64 v)
{	if (reg == AARCH64_DBG_REG_BCR) {
		switch (n) {
		WB_WR_CASE(dbgbcr, 0);  WB_WR_CASE(dbgbcr, 1);
		WB_WR_CASE(dbgbcr, 2);  WB_WR_CASE(dbgbcr, 3);
		WB_WR_CASE(dbgbcr, 4);  WB_WR_CASE(dbgbcr, 5);
		WB_WR_CASE(dbgbcr, 6);  WB_WR_CASE(dbgbcr, 7);
		WB_WR_CASE(dbgbcr, 8);  WB_WR_CASE(dbgbcr, 9);
		WB_WR_CASE(dbgbcr, 10); WB_WR_CASE(dbgbcr, 11);
		WB_WR_CASE(dbgbcr, 12); WB_WR_CASE(dbgbcr, 13);
		WB_WR_CASE(dbgbcr, 14); WB_WR_CASE(dbgbcr, 15);
		}
	} else {
		switch (n) {
		WB_WR_CASE(dbgwcr, 0);  WB_WR_CASE(dbgwcr, 1);
		WB_WR_CASE(dbgwcr, 2);  WB_WR_CASE(dbgwcr, 3);
		WB_WR_CASE(dbgwcr, 4);  WB_WR_CASE(dbgwcr, 5);
		WB_WR_CASE(dbgwcr, 6);  WB_WR_CASE(dbgwcr, 7);
		WB_WR_CASE(dbgwcr, 8);  WB_WR_CASE(dbgwcr, 9);
		WB_WR_CASE(dbgwcr, 10); WB_WR_CASE(dbgwcr, 11);
		WB_WR_CASE(dbgwcr, 12); WB_WR_CASE(dbgwcr, 13);
		WB_WR_CASE(dbgwcr, 14); WB_WR_CASE(dbgwcr, 15);
		}
	}
}

/* implemented slot count from ID_AA64DFR0_EL1 (same source bp_fill_config
 * reports to the client) */
static int wb_slots(int reg)
{
	u64 dfr0;

	asm volatile("mrs %0, id_aa64dfr0_el1" : "=r"(dfr0));
	return reg == AARCH64_DBG_REG_BCR ? (int)(((dfr0 >> 12) & 0xf) + 1)
					  : (int)(((dfr0 >> 20) & 0xf) + 1);
}

static void wb_toggle(int reg, int enable)
{
	int slots = wb_slots(reg), i;

	for (i = 0; i < slots && i < 16; i++) {
		u64 v = wb_read(reg, i);

		/* privilege 2 = EL0, exactly what toggle_bp_registers filters
		 * on; a per-CPU kernel breakpoint in the same slot is left
		 * alone */
		if (((v >> 1) & 3) != 2)
			continue;
		if ((int)(v & 1) == enable)
			continue;
		v = enable ? (v | 1) : (v & ~1ULL);
		wb_write(reg, i, v);
	}
	asm volatile("isb");
}

/* Disable only the slots that belong to this point: the single step must not
 * retrigger the breakpoint that just hit, but every other breakpoint has to
 * stay live or every call inside the step window is lost (that's the miss
 * rate).  The kernel aligns BVR to 4 and WVR to 8, so match accordingly. */
static void wb_disable_point(int reg, u64 addr)
{
	u64 mask = reg == AARCH64_DBG_REG_BCR ? 0x3ULL : 0x7ULL;
	int slots = wb_slots(reg), i;

	for (i = 0; i < slots && i < 16; i++) {
		u64 c = wb_read(reg, i);

		if (!(c & 1))
			continue;
		if (((c >> 1) & 3) != 2)          /* EL0 */
			continue;
		if ((wb_read_val(reg, i) & ~mask) != (addr & ~mask))
			continue;
		wb_write(reg, i, c & ~1ULL);
	}
	asm volatile("isb");
}

/* Arm the one-instruction release for the point that just hit, doing the
 * kernel's own bookkeeping from breakpoint_handler()/watchpoint_handler():
 * the disabled flag for that class, the debug registers of that class off,
 * and - only when no step is already pending - the EL0 single step.  The
 * overflow callback is custom, so is_default_overflow_handler() is false and
 * the kernel leaves `step` at 0: without this the watched instruction
 * retries forever. */
static void bp_step_arm(struct pbp_point *p, struct pt_regs *regs)
{
	struct debug_info *di = &current->thread.debug;

	if (!user_mode(regs))
		return;
	if (p->cfg.type != BP_TYPE_EXECUTE) {
		/* watchpoint_handler() order: toggle first, then flag */
		wb_disable_point(AARCH64_DBG_REG_WCR, p->cfg.address);
		di->wps_disabled = 1;
		if (di->bps_disabled)
			return;
	} else {
		/* breakpoint_handler() order: flag first, then toggle */
		di->bps_disabled = 1;
		wb_disable_point(AARCH64_DBG_REG_BCR, p->cfg.address);
		if (di->wps_disabled)
			return;
	}
	if (test_thread_flag(TIF_SINGLESTEP)) {
		/* a step is already pending: reinstall_suspended_bps() will
		 * re-enable our registers and hand the step back */
		di->suspended_step = 1;
		return;
	}
	bp_step_resolve();
	if (fn_user_enable_single_step)
		fn_user_enable_single_step(current);
}

/* =====================================================================
 * trapped-instruction emulation
 *
 * The reference driver emulates the instruction it trapped and advances pc,
 * so the breakpoint is never disabled and no call is lost.  We do the same
 * for instructions that cannot fault and cannot touch memory: hint space,
 * moves, add/sub immediate, adr/adrp, direct branches, ret/br.  Anything
 * else returns false and the caller falls back to the single-step release.
 * Every accepted form is fully masked, so an unknown encoding is never
 * guessed at.
 * ===================================================================== */
/* @EMU-CORE-BEGIN@ */
static bool bp_emu_ls(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_lsp(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_fp2(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_fp1(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_fcmp(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_vfp(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_emu_vfe(struct pt_regs *regs, u32 insn, u64 pc);
static bool bp_mem_copy(void *kdst, u64 uaddr, u64 len, bool to_user);
static u64 bp_reg_get(struct pt_regs *regs, int r);
static void bp_reg_set(struct pt_regs *regs, int r, u64 v, int bytes);

static s64 bp_sext(u64 v, int bits)
{
	u64 m = 1ULL << (bits - 1);

	return (s64)((v ^ m) - m);
}

/* NZCV update, bits 31..28 of pstate */
static void bp_set_flags(struct pt_regs *regs, u64 res, int carry, int overflow,
			 int width)
{
	u64 mask = width == 64 ? ~0ULL : 0xffffffffULL;
	u64 f = regs->pstate & ~(0xfULL << 28);
	int n = (res >> (width - 1)) & 1;
	int z = (res & mask) == 0;

	f |= ((u64)n << 31) | ((u64)z << 30) | ((u64)(carry & 1) << 29) |
	     ((u64)(overflow & 1) << 28);
	regs->pstate = f;
}

/* condition code evaluation against NZCV in pstate */
static bool bp_cond_eval(u64 pstate, int cond)
{
	int n = (pstate >> 31) & 1, z = (pstate >> 30) & 1;
	int c = (pstate >> 29) & 1, v = (pstate >> 28) & 1;

	switch (cond) {
	case 0:  return z;
	case 1:  return !z;
	case 2:  return c;
	case 3:  return !c;
	case 4:  return n;
	case 5:  return !n;
	case 6:  return v;
	case 7:  return !v;
	case 8:  return c && !z;
	case 9:  return !c || z;
	case 10: return n == v;
	case 11: return n != v;
	case 12: return !z && n == v;
	case 13: return z || n != v;
	case 14: return true;
	default: return false;
	}
}

static u64 bp_ror(u64 v, int amount, int width)
{
	u64 m = width == 64 ? ~0ULL : 0xffffffffULL;

	amount &= width - 1;
	if (!amount)
		return v & m;
	return ((v >> amount) | (v << (width - amount))) & m;
}

static u64 bp_shift(u64 v, int type, int amount, int width)
{
	if (width == 32)
		v = (u32)v;
	if (!amount)
		return v;
	switch (type) {
	case 0:  return (v << amount) & (width == 64 ? ~0ULL : 0xffffffffULL);
	case 1:  return width == 64 ? v >> amount : (u32)v >> amount;
	case 2:  return (u64)(width == 64 ? (s64)v >> amount : (s32)v >> amount);
	default: return bp_ror(v, amount, width);
	}
}

/* The instruction emulator is the table-driven port in p8 (bp_emulate). */
static bool bp_emulate(struct pt_regs *regs);

/* =====================================================================
 * memory-instruction emulation
 *
 * A memory access may only be emulated when the whole range sits in one
 * user page that is already present and safe to touch: EL0-readable for a
 * load, EL0-writable and not copy-on-write for a store (a COW page must take
 * its real fault, or we would write the shared page).  Even then the copy
 * goes through the fault-safe user accessors, so a concurrent unmap can
 * never oops the kernel - it just reports a failed copy and we fall back to
 * the single step.
 * ===================================================================== */
static u64 *bp_user_ptep(u64 addr, u64 len, bool write)
{
	struct mm_struct *mm = current->mm;
	u64 *ptep, e;
	u32 ap;

	if (!mm || !len || addr + len < addr)
		return NULL;
	if ((addr & ~PAGE_MASK) + len > PAGE_SIZE)
		return NULL;                     /* crosses a page: let it fault */
	ptep = walk_ptep(mm, addr);
	if (!ptep)
		return NULL;
	e = READ_ONCE(*ptep);
	if (!(e & 1) || !(e & (1ULL << 10)))   /* valid and AF */
		return NULL;
	ap = (e >> 6) & 3;
	if (write) {
		if (ap != 1 || (e & PTE_RDONLY))
			return NULL;
	} else if (!(ap & 1)) {
		return NULL;
	}
	return ptep;
}

static bool bp_mem_copy(void *kdst, u64 uaddr, u64 len, bool to_user)
{
	if (!bp_user_ptep(uaddr, len, to_user))
		return false;
	/* __arch_*: the instrumented wrappers run check_object_size(), which
	 * is not usable from the exception context this runs in */
	if (to_user)
		return __arch_copy_to_user((void __user *)uaddr, kdst, len) == 0;
	return __arch_copy_from_user(kdst, (const void __user *)uaddr, len) == 0;
}

static u64 bp_reg_get(struct pt_regs *regs, int r)
{
	return r == 31 ? 0 : regs->regs[r];
}

static void bp_reg_set(struct pt_regs *regs, int r, u64 v, int bytes)
{
	if (r == 31)
		return;
	regs->regs[r] = bytes == 4 ? (u32)v : v;
}

/* single register load/store: unsigned offset, unscaled, pre/post */
static bool bp_emu_ls(struct pt_regs *regs, u32 insn, u64 pc)
{
	int size = insn >> 30, v = (insn >> 26) & 1, opc = (insn >> 22) & 3;
	int rt = insn & 0x1f, rn = (insn >> 5) & 0x1f;
	bool uimm = (insn & 0x3b000000) == 0x39000000;
	bool unsc = (insn & 0x3b200000) == 0x38000000;
	bool regoff = (insn & 0x3b200c00) == 0x38200800;
	int mode = 0, n;
	bool load, wb = false;
	s64 imm;
	u64 base, addr, val = 0;
	u8 tmp[16];

	if (!uimm && !unsc && !regoff)
		return false;
	if (v) {
		n = opc >= 2 ? 16 : (1 << size);
		if (opc >= 2 && size != 0)
			return false;
	} else {
		n = 1 << size;
		if (opc == 3 && size == 3)
			return false;            /* reserved */
	}
	load = v ? (opc & 1) : (opc != 0);
	/* PRFM/PRFUM: a prefetch is a hint, consume it as a nop */
	if (!v && opc == 2 && size == 3) {
		regs->pc = pc + 4;
		return true;
	}
	base = rn == 31 ? regs->sp : regs->regs[rn];
	if (regoff) {
		int rm = (insn >> 16) & 0x1f, option = (insn >> 13) & 7;
		bool sh = (insn >> 12) & 1;
		u64 off;

		switch (option) {
		case 2:  off = (u32)regs->regs[rm]; break;              /* uxtw */
		case 3:  off = regs->regs[rm]; break;                   /* lsl */
		case 6:  off = (u64)(s64)(s32)regs->regs[rm]; break;    /* sxtw */
		case 7:  off = regs->regs[rm]; break;                   /* sxtx */
		default: return false;
		}
		if (sh)
			off <<= size;
		imm = (s64)off;
	} else if (uimm) {
		imm = (s64)(((insn >> 10) & 0xfff) << size);
	} else {
		imm = (insn >> 12) & 0x1ff;
		if (imm & 0x100)
			imm -= 0x200;            /* sign-extend 9 bits */
		mode = (insn >> 10) & 3;
		wb = mode == 1 || mode == 3;
	}
	/* bits 11:10: 00 unscaled, 01 post-index, 10 unprivileged, 11 pre-index */
	addr = (mode == 1) ? base : base + imm;

	if (v) {
		if (load) {
			memset(tmp, 0, sizeof(tmp));
			if (!bp_mem_copy(tmp, addr, n, false))
				return false;
			q_load(rt, tmp);
		} else {
			q_store(rt, tmp);
			if (!bp_mem_copy(tmp, addr, n, true))
				return false;
		}
	} else if (load) {
		if (!bp_mem_copy(&val, addr, n, false))
			return false;
		if (opc == 2) {              /* sign-extend to X */
			if (size == 0)
				val = (u64)(s64)(s8)val;
			else if (size == 1)
				val = (u64)(s64)(s16)val;
			else
				val = (u64)(s64)(s32)val;
			bp_reg_set(regs, rt, val, 8);
		} else if (opc == 3) {        /* sign-extend to W */
			if (size == 0)
				val = (u32)(s32)(s8)val;
			else if (size == 1)
				val = (u32)(s32)(s16)val;
			bp_reg_set(regs, rt, val, 4);
		} else {
			bp_reg_set(regs, rt, val, 8);
		}
	} else {
		val = bp_reg_get(regs, rt);
		if (!bp_mem_copy(&val, addr, n, true))
			return false;
	}
	if (wb) {
		u64 nb = (mode == 1) ? base + imm : addr;

		if (rn == 31)
			regs->sp = nb;
		else
			regs->regs[rn] = nb;
	}
	regs->pc = pc + 4;
	return true;
}

/* register pair load/store: offset, pre/post, non-temporal */
static bool bp_emu_lsp(struct pt_regs *regs, u32 insn, u64 pc)
{
	bool simd = (insn & 0x3e000000) == 0x2c000000;
	bool pair = simd || (insn & 0x3e000000) == 0x28000000;
	int opc = insn >> 30, mode = (insn >> 23) & 3, l = (insn >> 22) & 1;
	int rt = insn & 0x1f, rn = (insn >> 5) & 0x1f, rt2 = (insn >> 10) & 0x1f;
	s64 imm;
	int elem, k;
	u64 base, addr;
	u8 tmp[16];

	if (!pair)
		return false;
	if (simd) {
		if (opc == 0)
			elem = 4;
		else if (opc == 1)
			elem = 8;
		else if (opc == 2)
			elem = 16;
		else
			return false;
	} else {
		if (opc == 0)
			elem = 4;
		else if (opc == 2)
			elem = 8;
		else if (opc == 1 && l)
			elem = 4;               /* LDPSW */
		else
			return false;
	}
	imm = (insn >> 15) & 0x7f;
	if (imm & 0x40)
		imm -= 0x80;                     /* sign-extend 7 bits */
	imm *= elem;
	base = rn == 31 ? regs->sp : regs->regs[rn];
	/* bits 24:23: 00 non-temporal, 01 post-index, 10 offset, 11 pre-index */
	addr = (mode == 1) ? base : base + imm;

	for (k = 0; k < 2; k++) {
		int r = k ? rt2 : rt;
		u64 ea = addr + k * elem;
		u64 val = 0;

		if (l) {
			if (simd) {
				memset(tmp, 0, sizeof(tmp));
				if (!bp_mem_copy(tmp, ea, elem, false))
					return false;
				q_load(r, tmp);
			} else {
				if (!bp_mem_copy(&val, ea, elem, false))
					return false;
				if (!simd && opc == 1) {  /* LDPSW: 64-bit result */
					val = (u64)(s64)(s32)val;
					bp_reg_set(regs, r, val, 8);
					continue;
				}
				bp_reg_set(regs, r, val, elem);
			}
		} else {
			if (simd) {
				q_store(r, tmp);
				if (!bp_mem_copy(tmp, ea, elem, true))
					return false;
			} else {
				val = bp_reg_get(regs, r);
				if (!bp_mem_copy(&val, ea, elem, true))
					return false;
			}
		}
	}
	if (mode == 1 || mode == 3) {        /* post / pre writeback */
		u64 nb = (mode == 1) ? base + imm : addr;

		if (rn == 31)
			regs->sp = nb;
		else
			regs->regs[rn] = nb;
	}
	regs->pc = pc + 4;
	return true;
}

/* =====================================================================
 * scalar FP arithmetic (2-source)
 *
 * The handler replays the real FP instruction on scratch vector registers:
 * the operands are copied out first, the destination's scratch is restored
 * unless it is the destination itself, and FPCR rounding/exception state is
 * the live one, so the result is bit-exact.  Encoding family verified by
 * assembling every accepted form:
 *   0x1e200800 mask 0xff200c00: type[23:22] 00=S 01=D, opcode[15:12]
 * ===================================================================== */
static bool bp_emu_fp2(struct pt_regs *regs, u32 insn, u64 pc)
{
	int type = (insn >> 22) & 3, op = (insn >> 12) & 0xf;
	int rn = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f, rd = insn & 0x1f;
	u8 a[16], b[16], out[16], s0[16], s1[16], s2[16];
	int is_d;

	if ((insn & 0xff200c00) != 0x1e200800)
		return false;
	if (type == 0)
		is_d = 0;
	else if (type == 1)
		is_d = 1;
	else
		return false;
	if (op > 8)
		return false;

	q_store(rn, a);
	q_store(rm, b);
	q_store(0, s0);
	q_store(1, s1);
	q_store(2, s2);
	q_load(1, a);
	q_load(2, b);
	switch (op * 2 + is_d) {
#define FP2(mn, t) asm volatile(mn " " #t "0, " #t "1, " #t "2")
	case 0:  FP2("fmul", s); break;
	case 1:  FP2("fmul", d); break;
	case 2:  FP2("fdiv", s); break;
	case 3:  FP2("fdiv", d); break;
	case 4:  FP2("fadd", s); break;
	case 5:  FP2("fadd", d); break;
	case 6:  FP2("fsub", s); break;
	case 7:  FP2("fsub", d); break;
	case 8:  FP2("fmax", s); break;
	case 9:  FP2("fmax", d); break;
	case 10: FP2("fmin", s); break;
	case 11: FP2("fmin", d); break;
	case 12: FP2("fmaxnm", s); break;
	case 13: FP2("fmaxnm", d); break;
	case 14: FP2("fminnm", s); break;
	case 15: FP2("fminnm", d); break;
	case 16: FP2("fnmul", s); break;
	case 17: FP2("fnmul", d); break;
	}
#undef FP2
	q_store(0, out);
	q_load(rd, out);
	if (rd != 0)
		q_load(0, s0);
	if (rd != 1)
		q_load(1, s1);
	if (rd != 2)
		q_load(2, s2);
	regs->pc = pc + 4;
	return true;
}

/* =====================================================================
 * scalar FP 1-source: fmov / fabs / fneg / fsqrt (S and D)
 *
 * Same replay method as the 2-source family.  Encoding family checked from
 * the assembler words: (insn & 0xff200c00) == 0x1e200000 and the 11-bit
 * opcode field [20:10] is 0x10 fmov, 0x30 fabs, 0x50 fneg, 0x70 fsqrt.
 * ===================================================================== */
static bool bp_emu_fp1(struct pt_regs *regs, u32 insn, u64 pc)
{
	int type = (insn >> 22) & 3, op = (insn >> 10) & 0x7ff;
	int rn = (insn >> 5) & 0x1f, rd = insn & 0x1f;
	u8 a[16], out[16], s0[16], s1[16];
	int is_d;

	if ((insn & 0xff200c00) != 0x1e200000)
		return false;
	if (type == 0)
		is_d = 0;
	else if (type == 1)
		is_d = 1;
	else
		return false;
	if (op != 0x10 && op != 0x30 && op != 0x50 && op != 0x70)
		return false;

	q_store(rn, a);
	q_store(0, s0);
	q_store(1, s1);
	q_load(1, a);
	switch (op + is_d) {
#define FP1(mn, t) asm volatile(mn " " #t "0, " #t "1")
	case 0x10: FP1("fmov", s); break;
	case 0x11: FP1("fmov", d); break;
	case 0x30: FP1("fabs", s); break;
	case 0x31: FP1("fabs", d); break;
	case 0x50: FP1("fneg", s); break;
	case 0x51: FP1("fneg", d); break;
	case 0x70: FP1("fsqrt", s); break;
	case 0x71: FP1("fsqrt", d); break;
	}
#undef FP1
	q_store(0, out);
	q_load(rd, out);
	if (rd != 0)
		q_load(0, s0);
	if (rd != 1)
		q_load(1, s1);
	regs->pc = pc + 4;
	return true;
}

/* =====================================================================
 * FP compare: fcmp / fcmpe (register forms)
 *
 * Executed for real on scratch registers and the resulting NZCV is read back
 * and written into pstate, so NaN/quiet semantics are the hardware's, not a
 * reimplementation.  Register and #0.0 forms are both accepted, and the
 * harness compares each against native execution.
 * ===================================================================== */
static bool bp_emu_fcmp(struct pt_regs *regs, u32 insn, u64 pc)
{
	int type = (insn >> 22) & 3;
	int rn = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f;
	int zero, e;
	u8 a[16], b[16], s1[16], s2[16];
	u64 nz = 0;

	if ((insn & 0xff20fc1f) == 0x1e202000 ||
	    (insn & 0xff20fc1f) == 0x1e202010)
		zero = 0;
	else if ((insn & 0xff20fc1f) == 0x1e202008 ||
		 (insn & 0xff20fc1f) == 0x1e202018)
		zero = 1;
	else
		return false;
	if (type != 0 && type != 1)
		return false;
	e = (insn >> 4) & 1;
	q_store(rn, a);
	q_store(1, s1);
	if (!zero) {
		q_store(rm, b);
		q_store(2, s2);
		q_load(2, b);
	}
	q_load(1, a);
	switch ((type << 2) | (zero << 1) | e) {
#define FCMP(mn, t, arg) \
	asm volatile(mn " " #t "1, " arg "\n mrs %0, nzcv" : "=r"(nz) :: "cc")
	case 0: FCMP("fcmp", s, "s2"); break;
	case 1: FCMP("fcmpe", s, "s2"); break;
	case 2: FCMP("fcmp", s, "#0.0"); break;
	case 3: FCMP("fcmpe", s, "#0.0"); break;
	case 4: FCMP("fcmp", d, "d2"); break;
	case 5: FCMP("fcmpe", d, "d2"); break;
	case 6: FCMP("fcmp", d, "#0.0"); break;
	case 7: FCMP("fcmpe", d, "#0.0"); break;
	}
#undef FCMP
	q_load(1, s1);
	if (!zero)
		q_load(2, s2);
	regs->pstate = (regs->pstate & ~(0xfULL << 28)) |
		       (((nz >> 28) & 0xf) << 28);
	regs->pc = pc + 4;
	return true;
}

/* =====================================================================
 * vector FP arithmetic (Advanced SIMD three same, S/D)
 *
 * Same replay method, one register wider.  Family verified from the
 * assembler matrix: (insn & 0x1f20041f) == 0x0e200400; the case key is
 * bit29, bit23, bit22 (size) and opcode[15:11], and only combinations that
 * were actually assembled are accepted:
 *   fadd 1a/3a  fsub 5a/7a  fmul 9b/bb  fdiv 9f/bf  fmax 1e/3e
 *   fmin 5e/7e  fmla 19/39  fmls 59/79  faddp 9a/ba      (S / D)
 * ===================================================================== */
static bool bp_emu_vfp(struct pt_regs *regs, u32 insn, u64 pc)
{
	int rn = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f, rd = insn & 0x1f;
	u32 key;
	u8 a[16], b[16], c0[16], out[16], s0[16], s1[16], s2[16];

	if ((insn & 0x5f20041f) != 0x4e200400)
		return false;
	key = (((insn >> 29) & 1) << 7) | (((insn >> 23) & 1) << 6) |
	      (((insn >> 22) & 1) << 5) | ((insn >> 11) & 0x1f);
	switch (key) {
	case 0x1a: case 0x3a: case 0x5a: case 0x7a:
	case 0x9b: case 0xbb: case 0x9f: case 0xbf:
	case 0x1e: case 0x3e: case 0x5e: case 0x7e:
	case 0x19: case 0x39: case 0x59: case 0x79:
	case 0x9a: case 0xba:
		break;
	default:
		return false;
	}

	q_store(rn, a);
	q_store(rm, b);
	q_store(rd, c0);
	q_store(0, s0);
	q_store(1, s1);
	q_store(2, s2);
	q_load(0, c0);
	q_load(1, a);
	q_load(2, b);
	switch (key) {
#define VFP(mn, t) asm volatile(mn " v0." #t ", v1." #t ", v2." #t)
	case 0x1a: VFP("fadd", 4s); break;
	case 0x3a: VFP("fadd", 2d); break;
	case 0x5a: VFP("fsub", 4s); break;
	case 0x7a: VFP("fsub", 2d); break;
	case 0x9b: VFP("fmul", 4s); break;
	case 0xbb: VFP("fmul", 2d); break;
	case 0x9f: VFP("fdiv", 4s); break;
	case 0xbf: VFP("fdiv", 2d); break;
	case 0x1e: VFP("fmax", 4s); break;
	case 0x3e: VFP("fmax", 2d); break;
	case 0x5e: VFP("fmin", 4s); break;
	case 0x7e: VFP("fmin", 2d); break;
	case 0x19: VFP("fmla", 4s); break;
	case 0x39: VFP("fmla", 2d); break;
	case 0x59: VFP("fmls", 4s); break;
	case 0x79: VFP("fmls", 2d); break;
	case 0x9a: VFP("faddp", 4s); break;
	case 0xba: VFP("faddp", 2d); break;
	}
#undef VFP
	q_store(0, out);
	q_load(rd, out);
	if (rd != 0)
		q_load(0, s0);
	if (rd != 1)
		q_load(1, s1);
	if (rd != 2)
		q_load(2, s2);
	regs->pc = pc + 4;
	return true;
}

/* =====================================================================
 * vector FP by element (fmul/fmla/fmls Vd, Vn, Vm.e[i])
 *
 * Only encodings verified with the assembler are accepted; the index bits
 * stay inside the key so a case can never replay a different element:
 *   mask 0x7fe0fc00 (Q, Rm, Rn, Rd ignored)
 *   0x4fa09000 fmul 4s s[1]   0x4fc09000 fmul 2d d[0]
 *   0x4f801800 fmla 4s s[2]   0x4fc05800 fmls 2d d[1]
 * ===================================================================== */
static bool bp_emu_vfe(struct pt_regs *regs, u32 insn, u64 pc)
{
	int rn = (insn >> 5) & 0x1f, rm = (insn >> 16) & 0x1f, rd = insn & 0x1f;
	u32 key = insn & 0x7fe0fc00;
	u8 a[16], b[16], c0[16], out[16], s0[16], s1[16], s2[16];

	switch (key) {
	case 0x4fa09000: case 0x4fc09000: case 0x4f801800: case 0x4fc05800:
		break;
	default:
		return false;
	}
	q_store(rn, a);
	q_store(rm, b);
	q_store(rd, c0);
	q_store(0, s0);
	q_store(1, s1);
	q_store(2, s2);
	q_load(0, c0);
	q_load(1, a);
	q_load(2, b);
	switch (key) {
	case 0x4fa09000: asm volatile("fmul v0.4s, v1.4s, v2.s[1]"); break;
	case 0x4fc09000: asm volatile("fmul v0.2d, v1.2d, v2.d[0]"); break;
	case 0x4f801800: asm volatile("fmla v0.4s, v1.4s, v2.s[2]"); break;
	case 0x4fc05800: asm volatile("fmls v0.2d, v1.2d, v2.d[1]"); break;
	}
	q_store(0, out);
	q_load(rd, out);
	if (rd != 0)
		q_load(0, s0);
	if (rd != 1)
		q_load(1, s1);
	if (rd != 2)
		q_load(2, s2);
	regs->pc = pc + 4;
	return true;
}
/* @EMU-CORE-END@ */

static void bp_coord_push(struct pbp_set *s, struct pbp_point *p,
			  struct w_bp_record *rec)
{
	struct w_coord_sample cs;
	u32 mode = p->cfg.reserved;
	u32 *x;
	unsigned long flags;

	if (!s->coord || !s->coord_cap || !mode)
		return;
	x = (u32 *)rec->x;

	memset(&cs, 0, sizeof(cs));
	cs.hit_count = rec->hit_count;
	cs.pc = rec->pc;
	if (mode & COORD_X0_Q0_Q1_Q2) {
		cs.component = rec->x[0];
		memcpy(&cs.x_bits, &rec->q[0][0], 4);
		memcpy(&cs.y_bits, &rec->q[0][8], 4);
		memcpy(&cs.z_bits, &rec->q[1][0], 4);
	} else if (mode & COORD_X20_XY_X8_Z_X9) {
		cs.component = rec->x[20];
		cs.x_bits = *(u32 *)&rec->x[8];
		cs.y_bits = *((u32 *)&rec->x[8] + 1);
		cs.z_bits = *(u32 *)&rec->x[9];
	} else if (mode & COORD_X19_XY_X9_Z_X8) {
		cs.component = rec->x[19];
		cs.x_bits = *(u32 *)&rec->x[9];
		cs.y_bits = *((u32 *)&rec->x[9] + 1);
		cs.z_bits = *(u32 *)&rec->x[8];
	} else if (mode & COORD_X19_Q0_Q1_Q2) {
		cs.component = rec->x[19];
		memcpy(&cs.x_bits, &rec->q[0][0], 4);
		memcpy(&cs.y_bits, &rec->q[0][8], 4);
		memcpy(&cs.z_bits, &rec->q[1][0], 4);
	} else if (mode & COORD_X22_XY_X8_Z_X10) {
		cs.component = rec->x[22];
		cs.x_bits = *(u32 *)&rec->x[8];
		cs.y_bits = *((u32 *)&rec->x[8] + 1);
		cs.z_bits = *(u32 *)&rec->x[10];
	} else {
		return;
	}
	if (!cs.component && !cs.x_bits && !cs.y_bits && !cs.z_bits)
		return;

	spin_lock_irqsave(&s->coord_lock, flags);
	cs.sequence = ++s->coord_seq;
	s->coord[s->coord_head] = cs;
	s->coord_head = (s->coord_head + 1) % s->coord_cap;
	if (s->coord_count < s->coord_cap)
		s->coord_count++;
	spin_unlock_irqrestore(&s->coord_lock, flags);
	(void)x;
}

static void bp_point_free(struct pbp_point *p, int kind)
{
	unsigned long flags;

	if (p->recs) {
		/* an in-flight trap may still be inside bp_record_hit: close the
		 * door under the same lock it takes, so a later hit bails before
		 * touching the freed records */
		spin_lock_irqsave(&p->lock, flags);
		p->dead = true;
		spin_unlock_irqrestore(&p->lock, flags);
	}
	if (p->clone_pg) {
		/* our own reference; the pte's reference belongs to the mm */
		put_page(p->clone_pg);
		p->clone_pg = NULL;
	}
	if (p->orig_pg) {
		put_page(p->orig_pg);
		p->orig_pg = NULL;
	}
	vfree(p->recs);
	p->recs = NULL;
	p->used = 0;
	p->armed = false;
	p->dead = false;
	memset(&p->cfg, 0, sizeof(p->cfg));
	(void)kind;
}

static void bp_set_free(struct pbp_set *s)
{
	int i;

	mutex_lock(&s->lock);
	for (i = 0; i < BP_MAX_POINTS; i++)
		bp_point_free(&s->pt[i], s->kind);
	s->count = 0;
	s->coord_head = 0;
	s->coord_count = 0;
	mutex_unlock(&s->lock);
}
