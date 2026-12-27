#if PARADISE_HAVE_PAC
#include <asm/sysreg.h>

static u32 paradise_pac_algo(void)
{
	u64 isar2 = read_sysreg_s(sys_reg(3, 0, 0, 6, 2)); /* ID_AA64ISAR2_EL1 */
	u64 midr;
	u32 part;

	if (isar2 & 0xf00)
		return 3;
	if (read_cpuid(ID_AA64ISAR1_EL1) & 0x0f000000)
		return 5;
	midr = read_cpuid(MIDR_EL1);
	part = (u32)((midr >> 4) & 0xfff);
	if (part - 0xd4d <= 0x3a &&
	    ((1ULL << (part - 0xd4d)) & 0x0538000000000003ULL))
		return 3;
	return 5;
}

static struct task_struct *paradise_pac_task(s32 tid)
{
	struct pid *pid = find_get_pid(tid);
	struct task_struct *t;

	if (!pid)
		return NULL;
	t = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	return t;
}

static long paradise_get_thread_pac_key(s32 tid, bool generic,
					struct w_pac_req *r)
{
	struct task_struct *t = paradise_pac_task(tid);
	struct ptrauth_key key;

	if (!t)
		return -ESRCH;
	key = generic ? t->thread.keys_user.apga : t->thread.keys_user.apia;
	r->lo = key.lo;
	r->hi = key.hi;
	r->algo = paradise_pac_algo();
	put_task_struct(t);
	return 0;
}

static long paradise_bind_thread_pac_key(struct w_bindpac_req *r)
{
	struct task_struct *src = paradise_pac_task(r->target_tid);
	struct task_struct *dst;
	struct ptrauth_key key;

	if (!src)
		return -ESRCH;
	dst = paradise_pac_task(r->tid);
	if (!dst) {
		put_task_struct(src);
		return -ESRCH;
	}
	key = src->thread.keys_user.apga;
	dst->thread.keys_user.apga = key;
	if (dst == current) {
		write_sysreg_s(key.lo, SYS_APGAKEYLO_EL1);
		write_sysreg_s(key.hi, SYS_APGAKEYHI_EL1);
		isb();
	}
	put_task_struct(dst);
	put_task_struct(src);
	return 0;
}
#endif
#line 5915

/* =====================================================================
 * ioctl dispatch — every command of the library, exact wire structs
 * ===================================================================== */
static long paradise_anon_ioctl(struct file *file, unsigned int cmd,
				unsigned long arg)
{
	struct paradise_priv *priv = file->private_data;
	void __user *u = (void __user *)arg;
	struct pbp_set *s;
	u32 sz = _IOC_SIZE(cmd);
	int rc;

	if (!priv || priv->magic != PARADISE_PRIV_MAGIC)
		return -EBADF;
	if (_IOC_TYPE(cmd) != 'W' && _IOC_TYPE(cmd) != 'I')
		return -ENOTTY;
	if (sz > 0x1000)
		return -EINVAL;
#if PARADISE_COMPAT_ACCESS_OK_2ARG
#line 5934
	if (sz && !access_ok(u, sz))
#else
#line 5934
	if (sz && !access_ok(VERIFY_WRITE, u, sz))
#endif
#line 5935
		return -EFAULT;
	rc = priv_init(priv);
	if (rc)
		return rc;

	switch (cmd) {
	case P_READ: {
		struct w_mem_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		rc = mem_read(&r);
		if (!rc && copy_to_user(u, &r, sizeof(r)))
			rc = -EFAULT;
		return rc;
	}
	case P_WRITE: {
		struct w_mem_req r, m;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		m = r;
		m.a = r.b;              /* wire: buffer @8 */
		m.b = r.a;              /* wire: address @16 */
		rc = mem_write(&m);
		if (!rc) {
			r.pa = m.pa;
			if (copy_to_user(u, &r, sizeof(r)))
				rc = -EFAULT;
		}
		return rc;
	}
	case P_ALIVE: {
		struct w_alive_req r;
		struct task_struct *t;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		t = pid_to_task(r.pid);
		r.alive = (t && t->mm) ? 1 : 0;
		if (t)
			put_task_struct(t);
		if (copy_to_user(u, &r, sizeof(r)))
			return -EFAULT;
		return 0;
	}
	case P_GETPID: {
		struct w_pid_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		r.name[255] = 0;
		r.pid = 0;
		find_process_by_name(r.name, &r.pid);
		/* reference: not found -> -119, nothing copied back */
		if (r.pid == 0)
			return -119;
		if (copy_to_user(u, &r, sizeof(r)))
			return -EFAULT;
		return 0;
	}	case P_MODULE: {
		struct w_module_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		r.name[255] = 0;
		r.base = 0;
		r.size = 0;
		module_query(&r);
		/* reference: lookup failed or no base -> -119, no copyback */
		if (!r.base)
			return -119;
		if (copy_to_user(u, &r, sizeof(r)))
			return -EFAULT;
		return 0;
	}
	case P_LISTPROC: {
		struct w_list_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		rc = list_processes(&r);
		if (!rc && copy_to_user(u, &r, sizeof(r)))
			rc = -EFAULT;
		return rc;
	}
	case P_ELF0: {
		struct w_u64_req r;
		struct task_struct *t;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		if (r.pid < 1)
			return -EINVAL;
		r.out = 0;
		t = pid_to_task(r.pid);
		if (t) {
			r.out = elf_base_of(t);
			put_task_struct(t);
		}
		if (copy_to_user(u, &r, sizeof(r)))
			return -EFAULT;
		return 0;
	}
	case P_TPIDR: {
		struct w_u64_req r;
		struct task_struct *t;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		if (r.pid < 1)
			return -EINVAL;
		r.out = 0;
		t = pid_to_task(r.pid);
		if (t) {
			r.out = t->thread.tp_value;
			put_task_struct(t);
		}
		if (copy_to_user(u, &r, sizeof(r)))
			return -EFAULT;
		return 0;
	}
	case P_PACGA:
	case P_PACIA: {
		struct w_pac_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		if (r.tid < 1)
			return -EINVAL;
#if PARADISE_HAVE_PAC
		rc = (int)paradise_get_thread_pac_key(r.tid, cmd == P_PACGA, &r);
		if (rc)
			return rc;
		if (copy_to_user(u, &r, sizeof(r)))
			return -EFAULT;
		return 0;
#else
#line 6065
		/* Cortex-A73 is ARMv8.0: pointer authentication does not exist */
		return -ENOSYS;
#endif
#line 6067
	}
	case P_BINDPAC: {
		struct w_bindpac_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		if (r.tid < 1 || r.target_tid < 1)
			return -EINVAL;
#if PARADISE_HAVE_PAC
		return paradise_bind_thread_pac_key(&r);
#else
#line 6075
		return -ENOSYS;
#endif
#line 6076
	}
	case P_TOUCH_INIT: {
		struct w_touch_init r;

		memset(&r, 0, sizeof(r));
		rc = touch_init(&r);
		if (rc)
			return rc;
		if (copy_to_user(u, &r, sizeof(r)))
			return -EFAULT;
		return 0;
	}
	/* the original driver's touch words: init is write-direction and the
	 * event form is the 16-byte prefix {cmd, x, y, mask} */
	case P_REF_TOUCH_INIT: {
		struct w_touch_init r;

		memset(&r, 0, sizeof(r));
		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		rc = touch_do_init(&r);
		if (rc)
			return rc;
		if (copy_to_user(u, &r, sizeof(r)))
			return -EFAULT;
		return 0;
	}
	case P_TOUCH: {
		struct w_touch_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		return touch_inject_raw(r.cmd, r.x, r.y, r.mask);
	}
	case P_REF_TOUCH_EVENT: {
		struct w_touch_event ev;

		if (copy_from_user(&ev, u, sizeof(ev)))
			return -EFAULT;
		return touch_do_event(&ev);
	}
	case 0x00005720u:                /* release every active slot + clear axes */
		return touch_destroy();
	case P_REF_TOUCH_STATUS:        /* touch status, 0x88 bytes */
		return touch_get_status(u);
	case P_GYRO: {
		struct w_gyro_req r;
		int rc;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		if (!r.enable) {
			g_gyro_on = false;
			return 0;
		}
		if (!g_input_hook.live) {
			rc = gyro_hook_install();   /* device may probe late */
			if (rc)
				return rc == -ENODEV ? -ENODEV : -ENOTSUPP;
		}
		g_gyro_dx = f32_to_i32(r.x_bits);
		g_gyro_dy = f32_to_i32(r.y_bits);
		g_gyro_mode = r.mode ? r.mode : 3;
		g_gyro_on = true;
		return 0;
	}
	case P_HIDE_PROC:
		return do_hide_process(u);
	case P_HIDE_PATH: {
		char path[512];
		int hide;

		if (copy_from_user(path, u, sizeof(path)))
			return -EFAULT;
		if (get_user(hide, (int __user *)((u8 __user *)u + 512)))
			return -EFAULT;
		path[511] = 0;
		return hide_path(path, hide, (const char __user *)u);
	}
	/* ---------- hardware breakpoints ---------- */
	case P_HWBP_SET: {
		struct w_bp_config c;

		if (copy_from_user(&c, u, sizeof(c)))
			return -EFAULT;
		rc = bp_install(priv->bp[BPK_HW], &c);
		/* reference copies the config back after a successful set */
		if (!rc && copy_to_user(u, &c, sizeof(c)))
			return -EFAULT;
		return rc;
	}
	case P_HWBP_REMOVE:
		return bp_remove(priv->bp[BPK_HW]);
	case P_HWBP_CONFIG: {
		struct w_bp_config c;

		bp_fill_config(priv->bp[BPK_HW], &c);
		if (copy_to_user(u, &c, sizeof(c)))
			return -EFAULT;
		return 0;
	}
	case P_HWBP_RECS: {
		struct w_bp_recs_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		return bp_get_records(priv->bp[BPK_HW], &r, u);
	}
	case P_HWBP_SETREC:
		return bp_set_record(priv->bp[BPK_HW], u);
	case P_HWBP_CLEAR:
		return bp_clear_records(priv->bp[BPK_HW], u);
	/* ---------- page-table execute breakpoints ---------- */
	case P_PTE_SET: {
		struct w_bp_config c;

		if (copy_from_user(&c, u, sizeof(c)))
			return -EFAULT;
		return bp_install(priv->bp[BPK_PTE], &c);
	}
	case P_PTE_REMOVE:
		return bp_remove(priv->bp[BPK_PTE]);
	case P_PTE_CONFIG: {
		struct w_bp_config c;

		bp_fill_config(priv->bp[BPK_PTE], &c);
		if (copy_to_user(u, &c, sizeof(c)))
			return -EFAULT;
		return 0;
	}
	case P_PTE_RECS: {
		struct w_bp_recs_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		return bp_get_records(priv->bp[BPK_PTE], &r, u);
	}
	case P_PTE_SETREC:
		return bp_set_record(priv->bp[BPK_PTE], u);
	case P_PTE_CLEAR:
		return bp_clear_records(priv->bp[BPK_PTE], u);
	case P_PTE_COORD: {
		struct w_coord_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		return bp_coord(priv->bp[BPK_PTE], &r, u);
	}
	/* ---------- cloned-page execute breakpoints ---------- */
	case P_CLONE_SET: {
		struct w_bp_config c;

		if (copy_from_user(&c, u, sizeof(c)))
			return -EFAULT;
		return bp_install(priv->bp[BPK_CLONE], &c);
	}
	case P_CLONE_REMOVE:
		return bp_remove(priv->bp[BPK_CLONE]);
	case P_CLONE_CONFIG: {
		struct w_bp_config c;

		bp_fill_config(priv->bp[BPK_CLONE], &c);
		if (copy_to_user(u, &c, sizeof(c)))
			return -EFAULT;
		return 0;
	}
	case P_CLONE_RECS: {
		struct w_bp_recs_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		return bp_get_records(priv->bp[BPK_CLONE], &r, u);
	}
	case P_CLONE_SETREC:
		return bp_set_record(priv->bp[BPK_CLONE], u);
	case P_CLONE_CLEAR:
		return bp_clear_records(priv->bp[BPK_CLONE], u);
	/* ---------- IPI ---------- */
	case P_IPI_REGS: {
		struct w_ipi_regs_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		rc = ipi_dispatch_read(r.tid, &r.regs, NULL);
		if (!rc && copy_to_user(u, &r, sizeof(r)))
			rc = -EFAULT;
		return rc;
	}
	case P_IPI_FP: {
		struct w_ipi_fp_req r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		rc = ipi_dispatch_read(r.tid, &r.fp.gp, &r.fp);
		if (!rc && copy_to_user(u, &r, sizeof(r)))
			rc = -EFAULT;
		return rc;
	}
	case P_IPI_WRITE: {
		struct w_ipi_write r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		rc = ipi_write_reg(r.tid, &r);
		if (!rc && copy_to_user(u, &r, sizeof(r)))
			rc = -EFAULT;
		return rc;
	}
	case P_IPI_START: {
		struct w_ipi_start r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		return ipi_start(priv, &r);
	}
	case P_IPI_STOP:
		return ipi_stop(priv);
	case P_IPI_FETCH: {
		struct w_ipi_fetch r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		return ipi_fetch(priv, &r, u);
	}
	case P_IPI_STATS: {
		struct w_ipi_stats o;

		rc = ipi_stats(priv, &o);
		if (!rc && copy_to_user(u, &o, sizeof(o)))
			rc = -EFAULT;
		return rc;
	}
	/* ---------- UDP capture ---------- */
	case P_UDP_INIT: {
		struct w_udp_init r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		return udp_init(priv, &r);
	}
	case P_UDP_STOP:
		return udp_stop(priv);
	case P_UDP_BIND: {
		struct w_udp_bind r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		rc = udp_bind(priv, &r);
		if (!rc && copy_to_user(u, &r, sizeof(r)))
			rc = -EFAULT;
		return rc;
	}
	case P_UDP_READ: {
		struct w_udp_read r;

		if (copy_from_user(&r, u, sizeof(r)))
			return -EFAULT;
		return udp_read(priv, &r, u);
	}
	default:
		return -ENOTTY;
	}
	(void)s;
}

static const struct file_operations paradise_fops = {
	.owner = THIS_MODULE,
	.open = paradise_anon_open,
	.release = paradise_anon_release,
	.unlocked_ioctl = paradise_anon_ioctl,
	.compat_ioctl = paradise_anon_ioctl,
};

/* =====================================================================
 * bootstrap — the client issues
 *
 *   syscall(142, 0x7a3b9c4d, 0x2f8e1d6b, 0, &fd);   -- nr 142 is reboot
 *
 * magics arrive as integer arguments in x0/x1, the out pointer in x3.
 * ===================================================================== */
static struct insn_hook g_reboot_hook;
static void touch_early_init(void);

static int install_fd(void)
{
	struct file *f;
	struct paradise_priv *p;
	int fd;

	fd = get_unused_fd_flags(O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return fd;
	/* anon_inode_getfile() stores priv in file->private_data and never
	 * calls fops->open, so the magic the dispatcher checks lives here. */
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p) {
		put_unused_fd(fd);
		return -ENOMEM;
	}
	p->magic = PARADISE_PRIV_MAGIC;
	if (priv_init(p)) {
		priv_free(p);
		put_unused_fd(fd);
		return -ENOMEM;
	}
	f = anon_inode_getfile("[eventpoll]", &paradise_fops, p, O_RDWR);
	if (IS_ERR(f)) {
		priv_free(p);
		put_unused_fd(fd);
		return PTR_ERR(f);
	}
	fd_install(fd, f);
	return fd;
}

#if PARADISE_REBOOT_WRAPPER
static long paradise_reboot(const struct pt_regs *regs)
{
	u64 a0 = regs->regs[0];
	u64 a1 = regs->regs[1];
	u64 a2 = regs->regs[2];
	u64 a3 = regs->regs[3];
	long (*orig)(const struct pt_regs *) = (void *)g_reboot_hook.tramp;
	int fd;

	(void)a2;
	if ((u32)a0 != PARADISE_REBOOT_MAGIC1 ||
	    (u32)a1 != PARADISE_REBOOT_MAGIC2)
		return orig(regs);
	if (!a3)
		return -EINVAL;

	fd = install_fd();
	if (fd < 0)
		return fd;
	if (put_user(fd, (int __user *)a3)) {
		/* the fd is already installed; the caller simply never sees it */
		return -EFAULT;
	}
	return 0;
}
#else
#line 6391
static long paradise_reboot(u64 a0, u64 a1, u64 a2, u64 a3)
{
	long (*orig)(u64, u64, u64, u64) = (void *)g_reboot_hook.tramp;
	int fd;

	if ((u32)a0 != PARADISE_REBOOT_MAGIC1 ||
	    (u32)a1 != PARADISE_REBOOT_MAGIC2)
		return orig(a0, a1, a2, a3);
	if (!a3)
		return -EINVAL;

	fd = install_fd();
	if (fd < 0)
		return fd;
	if (put_user(fd, (int __user *)a3)) {
		/* the fd is already installed; the caller simply never sees it */
		return -EFAULT;
	}
	return 0;
}
#endif
#line 6411

static int supercall_install(void)
{
	void *target = ksym(P_SYS_REBOOT);
	int ret;

	if (!target)
		return -ENOENT;
	ret = hook_install(&g_reboot_hook, target, paradise_reboot);
	if (ret)
		return ret;
	return 0;
}

/* =====================================================================
 * module unhide / init / exit
 * ===================================================================== */
static bool g_module_hidden;

static void hide_self(void)
{
	if (g_module_hidden || !ksym(P_MODULES))
		return;
	list_del(&THIS_MODULE->list);
	g_module_hidden = true;
}

static int __init paradise_init(void)
{
	int ret;

	abi_checks();
	touch_early_init();

	ret = resolve_symbols();
	if (ret) {
		pr_err("[paradise] symbol resolution failed: %d\n", ret);
		return ret;
	}
	ret = supercall_install();
	if (ret) {
		pr_err("[paradise] reboot supercall failed: %d\n", ret);
		return ret;
	}
	ret = hide_filter_install();
	if (ret)
		pr_warn("[paradise] filldir64 hook failed: %d (hiding disabled)\n",
			ret);
	gyro_hook_install();
	if (hide_module_on_load)
		hide_self();
	return 0;
}

static void __exit paradise_exit(void)
{
	if (g_switch_hook.live)
		hook_uninstall(&g_switch_hook);
	hide_paths_cleanup();
	hook_uninstall(&g_reboot_hook);
	hook_uninstall(&g_filldir_hook);
	if (g_input_hook.live)
		hook_uninstall(&g_input_hook);
	if (g_pgf_hook.live)
		hook_uninstall(&g_pgf_hook);
	if (g_dbg_hook.live)
		hook_uninstall(&g_dbg_hook);
	g_gyro_on = false;
	touch_exit();
	hide_core_cleanup();
	/* every hook site is restored now; wait out any cpu that entered a
	 * hook before the stop_machine patch before freeing its trampoline */
	synchronize_sched();
	if (g_filldir_hook.tramp) {
		vfree(g_filldir_hook.tramp);
		g_filldir_hook.tramp = NULL;
	}
	if (g_input_hook.tramp) {
		vfree(g_input_hook.tramp);
		g_input_hook.tramp = NULL;
	}
	if (g_reboot_hook.tramp) {
		vfree(g_reboot_hook.tramp);
		g_reboot_hook.tramp = NULL;
	}
	if (g_pgf_hook.tramp) {
		vfree(g_pgf_hook.tramp);
		g_pgf_hook.tramp = NULL;
	}
	if (g_dbg_hook.tramp) {
		vfree(g_dbg_hook.tramp);
		g_dbg_hook.tramp = NULL;
	}
	if (g_switch_hook.tramp) {
		vfree(g_switch_hook.tramp);
		g_switch_hook.tramp = NULL;
	}
}

module_init(paradise_init);
module_exit(paradise_exit);
