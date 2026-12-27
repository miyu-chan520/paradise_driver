/* touch_core.h - shared pure touch state machine, ported from ref/5.10.ko.
 *
 * Included by p3.c (4.9 driver) and subsys_port/ref_sub.c (live differential
 * harness against ref/5.10.ko).  All kernel-object access, locking, copies,
 * input_event emission and hook registration are injected through tc_ops.
 *
 * Layout is byte-exact to the reference .bss+0x100..0x3464 so the harness can
 * bind the core directly onto the reference image's state.
 */
#ifndef PARADISE_TOUCH_CORE_H
#define PARADISE_TOUCH_CORE_H

#ifndef EV_ABS
#define EV_ABS 0x03
#endif

#define TC_SLOTS        10
#define TC_SLOT_SIZE    20
#define TC_STATUS_SIZE  0x88
#define TC_FOPS_SIZE    0x120
#define TC_RAW_BYTES    0x1800
#define TC_OUT_BYTES    0x1808
#define TC_OUT_CAP      256
#define TC_EV_SIZE      24

struct tc_slot {
	u8  flag0;		/* +0: finger down */
	u8  flag1;		/* +1: tracking id > 0x299 */
	u8  pad[2];
	s32 track;		/* +4: slot + 0x29a, or -1 */
	s32 sx;			/* +8: scaled X */
	s32 sy;			/* +12: scaled Y */
	u8  marker;		/* +16: parse/emit marker */
	u8  pad2[3];
};

struct tc_status {
	u32 active;		/* +0x00 */
	u32 rate;		/* +0x04 = 1000 */
	char path[64];		/* +0x08 */
	char comm[16];		/* +0x48 */
	s32 raw_x_min;		/* +0x58 = .bss+0x2f0 */
	s32 raw_x_max;		/* +0x5c */
	s32 raw_y_min;		/* +0x60 */
	s32 raw_y_max;		/* +0x64 */
	u32 cap0;		/* +0x68 */
	u32 cap1;		/* +0x6c */
	u32 cap4;		/* +0x70 */
	u32 state;		/* +0x74 */
	u32 unused;		/* +0x78 */
	u32 reject_no_event;	/* +0x7c */
	u32 reject_no_path;	/* +0x80 */
	u32 reject_caps;	/* +0x84 */
};

struct tc_state {
	s32 screen_min;				/* +0x100 */
	s32 screen_max;				/* +0x104 */
	u8  slots_initialized;			/* +0x108 */
	struct tc_slot slots[TC_SLOTS];		/* +0x10c .. 0x1d4 */
	u32 current_slot;			/* +0x1d4 */
	u8  proxy_installed;			/* +0x1d8 */
	u8  read_hook_registered;		/* +0x1d9 */
	u8  work_initialized;			/* +0x1da */
	u8  pad1da[5];
	u8  work[32];				/* +0x1e0 */
	u8  pad200[0x10];
	u8  kprobe[136];			/* +0x210 */
	struct tc_status status;		/* +0x298 .. 0x320 */
	u8  proxy_fops[TC_FOPS_SIZE];		/* +0x320 .. 0x440 */
	void *orig_read;			/* +0x440 */
	void *touch_dev;			/* +0x448 */
	u8  caps[6];				/* +0x450 */
	u8  pad456[2];
	u8  read_events[TC_RAW_BYTES];		/* +0x458 */
	u8  out_events[0x1800];			/* +0x1c58 .. 0x3458 */
	u32 out_count;				/* +0x3458 = out_events[0x1800] */
	u32 out_pad;
	u8  hide_all_flag;			/* +0x3460 */
	u8  pad3461[3];
};

struct tc_ops {
	void *ctx;
	void (*lock)(void *ctx);
	void (*unlock)(void *ctx);
	unsigned long (*copy_from_user)(void *dst, const void *src,
					unsigned long n);
	unsigned long (*copy_to_user)(void *dst, const void *src,
				      unsigned long n);
	void (*input_event)(void *ctx, void *dev, u32 type, u32 code, s32 value);
	int  (*register_hook)(struct tc_state *st, const struct tc_ops *ops);
	void (*unregister_hook)(struct tc_state *st, const struct tc_ops *ops);
	void (*queue_work)(struct tc_state *st, const struct tc_ops *ops);
	void (*cancel_work)(struct tc_state *st, const struct tc_ops *ops);
	void (*log)(void *ctx, const char *tag, u32 a, u32 b);
	void (*check_object_size)(const void *p, unsigned long n, int write);
	long (*orig_read_call)(struct tc_state *st, const struct tc_ops *ops,
			       void *file, void *buf, u64 count, void *ppos);
	void *(*file_private)(void *file);
	void *(*dev_from_file)(void *file);
	u64 work_fn_addr;		/* .text+0x25cf0 in the reference */
	u64 hook_fn_addr;		/* .text+0x25d08 in the reference */
	u64 proxy_read_addr;		/* .text+0x25d10 in the reference */
	const char *hook_symbol;	/* "__arm64_sys_read" */
};

/* kernel-object view filled by the driver/harness for the read pre-handler */
struct tc_file_view {
	void *file;
	u32  uid;
	const char *dname;
	char path[256];
	int  path_ok;			/* 1 = d_path succeeded, 0 = error */
	char comm[16];
	void *caps_obj;
	u64  caps40;
	u64  caps88;
	u64  caps152;
	void *abs_info;
};

struct tc_pre_ops {
	void *ctx;
	void *(*fget)(void *ctx, s32 fd, struct tc_file_view *v);
	void  (*fput)(void *ctx, void *file);
	int   (*ratelimit)(void *ctx, int which);
	void  (*log)(void *ctx, const char *tag, u32 a, const char *s1,
		     const char *s2);
	void  (*copy_fops)(void *ctx, void *file, struct tc_state *st);
	/* point the live file's f_op at st->proxy_fops (reference writes
	 * file+40 after patching the read slot) */
	void  (*install_fops)(void *ctx, void *file, struct tc_state *st);
	void  (*queue_work)(struct tc_state *st, const struct tc_ops *ops);
	struct tc_ops *touch_ops;
};

#define TC_PROXY_READ_MAGIC 0x25d10ULL

static inline void tc_copy32(u8 *dst, const u8 *src, u32 n)
{
	u32 i;

	for (i = 0; i < n; i++)
		dst[i] = src[i];
}

static inline void tc_zero32(u8 *dst, u32 n)
{
	u32 i;

	for (i = 0; i < n; i++)
		dst[i] = 0;
}

static inline s32 tc_min_s32(s32 a, s32 b)
{
	return a < b ? a : b;
}

/* initialize or reinitialize the ten-slot table (200 bytes) */
static inline void tc_init_slots(struct tc_state *st)
{
	int i;

	for (i = 0; i < TC_SLOTS; i++) {
		u8 *se = (u8 *)&st->slots[i];

		tc_zero32(se, 20);
		*(s32 *)(se + 4) = -1;
	}
	st->current_slot = 0;
	st->slots_initialized = 1;
}

static inline void tc_syn_pair(struct tc_state *st,
			       const struct tc_ops *ops)
{
	void *dev = st->touch_dev;

	if (!dev)
		return;
	ops->input_event(ops->ctx, dev, 0, 1, 0);
	ops->input_event(ops->ctx, dev, 0, 0, 0);
}

/* .text+0x241b4 */
static inline int tc_do_touch_init(struct tc_state *st,
				   const struct tc_ops *ops,
				   const void *arg)
{
	s32 a[2];
	s32 lo, hi;
	int rc = 0;

	if (!arg)
		return -22;
	if (ops->copy_from_user(a, arg, 8))
		return -14;
	if (a[0] < 2 || a[1] < 2)
		return -22;

	ops->lock(ops->ctx);
	lo = tc_min_s32(a[0], a[1]);
	hi = a[0] < a[1] ? a[1] : a[0];
	st->screen_min = lo;
	st->screen_max = hi;

	if (!st->slots_initialized)
		tc_init_slots(st);

	if (!st->proxy_installed && !st->read_hook_registered) {
		if (!st->work_initialized) {
			u64 self = (u64)(unsigned long)&st->work[8];

			*(u64 *)&st->work[0] = 0xfffffffe0ULL;
			*(u64 *)&st->work[8] = self;
			*(u64 *)&st->work[16] = self;
			*(u64 *)&st->work[24] = ops->work_fn_addr;
			st->work_initialized = 1;
		}
		/* kprobe: +40 symbol name, +48 zeroed, +64 pre_handler */
		{
			u64 *p = (u64 *)st->kprobe;
			int i;

			for (i = 0; i < 136 / 8; i++)
				p[i] = 0;
		}
		*(const char **)&st->kprobe[48] = ops->hook_symbol;
		*(u64 *)&st->kprobe[64] = ops->hook_fn_addr;
		rc = ops->register_hook(st, ops);
		if (rc < 0) {
			st->screen_min = 0;
			st->screen_max = 0;
			ops->unlock(ops->ctx);
			return rc;
		}
		st->read_hook_registered = 1;
	}
	ops->log(ops->ctx, "init", (u32)a[0], (u32)a[1]);
	ops->unlock(ops->ctx);
	return 0;
}

/* .text+0x25474: event = {u32 slot; s32 x; s32 y; u32 mask} */
static inline int tc_do_touch_event(struct tc_state *st,
				    const struct tc_ops *ops,
				    const void *arg)
{
	s32 ev[4];
	u32 slot;
	s32 sx, sy;
	u8 *se;
	int rc = 0;

	if (!arg)
		return -22;
	if (ops->copy_from_user(ev, arg, 16))
		return -14;

	ops->lock(ops->ctx);
	if (!st->slots_initialized)
		tc_init_slots(st);

	if (!st->proxy_installed && !st->read_hook_registered) {
		if (!st->work_initialized) {
			u64 self = (u64)(unsigned long)&st->work[8];

			*(u64 *)&st->work[0] = 0xfffffffe0ULL;
			*(u64 *)&st->work[8] = self;
			*(u64 *)&st->work[16] = self;
			*(u64 *)&st->work[24] = ops->work_fn_addr;
			st->work_initialized = 1;
		}
		{
			u64 *p = (u64 *)st->kprobe;
			int i;

			for (i = 0; i < 136 / 8; i++)
				p[i] = 0;
		}
		*(const char **)&st->kprobe[48] = ops->hook_symbol;
		*(u64 *)&st->kprobe[64] = ops->hook_fn_addr;
		rc = ops->register_hook(st, ops);
		if (rc < 0) {
			ops->unlock(ops->ctx);
			return rc;
		}
		st->read_hook_registered = 1;
	}

	slot = (u32)ev[0];
	if (slot > 9) {
		rc = -22;
		goto out;
	}
	if (!st->slots_initialized)
		tc_init_slots(st);
	se = (u8 *)&st->slots[slot];

	if (ev[3] == 0) {
		if (se[0] == 0 && *(s32 *)(se + 4) == -1)
			goto out;
		se[0] = 0;
		se[1] = 1;
		*(s32 *)(se + 4) = -1;
		se[16] = 1;
		tc_syn_pair(st, ops);
		goto out;
	}

	if (st->status.active == 0 || st->screen_min < 2 ||
	    st->screen_max < 2) {
		rc = -11;
		goto out;
	}
	if (st->status.raw_x_max <= st->status.raw_x_min ||
	    st->status.raw_y_max <= st->status.raw_y_min) {
		rc = -11;
		goto out;
	}

	/* X: signed 64-bit range/division, then clamp to raw range */
	{
		s64 range = (s64)st->status.raw_x_max -
			    (s64)st->status.raw_x_min;
		s64 q = (range + 1) / (s64)st->screen_min;
		s32 cx = ev[1];
		s64 sx0;

		if (cx < st->screen_min) {
			if (cx < 0)
				cx = 0;
		} else {
			cx = st->screen_min - 1;
		}
		if (q >= 1) {
			sx0 = q * (s64)cx;
		} else {
			s32 divisor = st->screen_min - 1;

			if (divisor <= 0)
				sx0 = 0;
			else
				sx0 = (range * (s64)cx + (divisor / 2)) /
				      (s64)divisor;
		}
		sx = sx0 < 0 ? st->status.raw_x_min :
		     (s32)((sx0 + st->status.raw_x_min) >
			   (s64)st->status.raw_x_max ?
			   (s64)st->status.raw_x_max :
			   sx0 + st->status.raw_x_min);
	}
	/* Y: same form, divided by screen_max */
	{
		s64 range = (s64)st->status.raw_y_max -
			    (s64)st->status.raw_y_min;
		s64 q = (range + 1) / (s64)st->screen_max;
		s32 cy = ev[2];
		s64 sy0;

		if (cy < st->screen_max) {
			if (cy < 0)
				cy = 0;
		} else {
			cy = st->screen_max - 1;
		}
		if (q >= 1) {
			sy0 = q * (s64)cy;
		} else {
			s32 divisor = st->screen_max - 1;

			if (divisor <= 0)
				sy0 = 0;
			else
				sy0 = (range * (s64)cy + (divisor / 2)) /
				      (s64)divisor;
		}
		sy = sy0 < 0 ? st->status.raw_y_min :
		     (s32)((sy0 + st->status.raw_y_min) >
			   (s64)st->status.raw_y_max ?
			   (s64)st->status.raw_y_max :
			   sy0 + st->status.raw_y_min);
	}

	se[0] = 1;
	se[1] = 1;
	*(s32 *)(se + 4) = (s32)(slot + 0x29a);
	*(s32 *)(se + 8) = sx;
	*(s32 *)(se + 12) = sy;
	se[16] = 1;
	tc_syn_pair(st, ops);

out:
	ops->unlock(ops->ctx);
	return rc;
}

/* .text+0x25a30 */
static inline void tc_touch_release_all(struct tc_state *st,
					const struct tc_ops *ops)
{
	int i;

	ops->lock(ops->ctx);
	if (!st->slots_initialized)
		tc_init_slots(st);
	for (i = 0; i < TC_SLOTS; i++) {
		u8 *se = (u8 *)&st->slots[i];

		if (se[1] == 0)
			continue;
		if (se[0] == 0 && *(s32 *)(se + 4) == -1)
			continue;
		se[0] = 0;
		se[1] = 1;
		*(s32 *)(se + 4) = -1;
		se[16] = 1;
		tc_syn_pair(st, ops);
	}
	ops->unlock(ops->ctx);
}

/* .text+0x259d8 */
static inline int tc_do_touch_destroy(struct tc_state *st,
				      const struct tc_ops *ops)
{
	tc_touch_release_all(st, ops);
	ops->lock(ops->ctx);
	st->screen_min = 0;
	st->screen_max = 0;
	ops->unlock(ops->ctx);
	return 0;
}

/* .text+0x25908 */
static inline int tc_do_touch_get_status(struct tc_state *st,
					 const struct tc_ops *ops,
					 void *arg)
{
	u8 buf[TC_STATUS_SIZE];

	if (!arg)
		return -22;
	ops->lock(ops->ctx);
	tc_copy32(buf, (const u8 *)&st->status, TC_STATUS_SIZE);
	ops->unlock(ops->ctx);
	return ops->copy_to_user(arg, buf, TC_STATUS_SIZE) ? -14 : 0;
}

/* .text+0x245c8 */
static inline void tc_touch_stop_read_workfn(struct tc_state *st,
					     const struct tc_ops *ops)
{
	if (st->read_hook_registered == 1) {
		ops->unregister_hook(st, ops);
		st->read_hook_registered = 0;
	}
}

/* .text+0x25b8c */
static inline void tc_paradise_touch_exit(struct tc_state *st,
					  const struct tc_ops *ops)
{
	tc_touch_release_all(st, ops);
	if (st->work_initialized == 1)
		ops->cancel_work(st, ops);
	ops->lock(ops->ctx);
	if (st->read_hook_registered == 1) {
		ops->unregister_hook(st, ops);
		st->read_hook_registered = 0;
	}
	st->proxy_installed = 0;
	st->orig_read = NULL;
	st->touch_dev = NULL;
	st->screen_min = 0;
	st->screen_max = 0;
	*(u32 *)&st->caps[0] = 0;
	*(u16 *)&st->caps[4] = 0;
	{
		u64 *p = (u64 *)&st->status;
		int i;

		for (i = 0; i < TC_STATUS_SIZE / 8; i++)
			p[i] = 0;
	}
	ops->unlock(ops->ctx);
}

/* .text+0x24610: read pre-handler decision and proxy installation.
 * `v` holds the inspected file/cred/path/driver objects for uid 1000. */
static inline void tc_touch_read_pre_handler(struct tc_state *st,
					     const struct tc_pre_ops *ops,
					     const struct tc_file_view *v)
{
	const char *path = NULL;
	u64 a, b;

	if (!v || !v->file)
		return;
	if (v->uid != 1000)
		goto fput_out;
	if (!v->caps_obj)
		goto fput_out;

	if (!v->dname || !strstr(v->dname, "event")) {
		st->status.state = 2;
		st->status.reject_no_event++;
		goto fput_out;
	}
	if (!v->path_ok || strncmp(v->path, "/dev/input/event", 16) != 0) {
		st->status.state = 3;
		st->status.reject_no_path++;
		goto fput_out;
	}
	path = v->path;

	/* caps gate: bit3@[+40], bits47/53/54@[+152], bit57,
	 * plus bit1@[+40] and (bit10 or bit5)@[+88] */
	a = v->caps152;
	b = v->caps40;
	if (!(b & (1ULL << 3)) || !(a & (1ULL << 47)) ||
	    !(a & (1ULL << 53)) || !(a & (1ULL << 54)) ||
	    !(a & (1ULL << 57)) || !(b & (1ULL << 1)) ||
	    !((v->caps88 & (1ULL << 10)) || (v->caps88 & (1ULL << 5)))) {
		st->status.state = 4;
		st->status.reject_caps++;
		if (ops->ratelimit(ops->ctx, 0))
			ops->log(ops->ctx, "note_reject", v->uid,
				 v->comm, path ? path : "?");
		if (ops->ratelimit(ops->ctx, 1))
			ops->log(ops->ctx, "caps_reject", 1000,
				 v->comm, path ? path : "?");
		goto fput_out;
	}

	if (st->proxy_installed == 1) {
		st->status.state = 5;
		if (st->work_initialized == 1)
			ops->queue_work(st, ops->touch_ops);
		goto fput_out;
	}

	ops->copy_fops(ops->ctx, v->file, st);
	st->orig_read = *(void **)&st->proxy_fops[16];
	*(u64 *)&st->proxy_fops[16] = ops->touch_ops->proxy_read_addr;
	*(void **)&st->proxy_fops[16] = (void *)(unsigned long)
		ops->touch_ops->proxy_read_addr;
	ops->install_fops(ops->ctx, v->file, st);
	st->touch_dev = v->caps_obj;
	st->caps[0] = (u8)((v->caps152 >> 47) & 1);
	st->caps[1] = (u8)((v->caps152 >> 57) & 1);
	st->caps[2] = (u8)((v->caps152 >> 48) & 1);
	st->caps[3] = (u8)((v->caps152 >> 58) & 1);
	st->caps[4] = (u8)((v->caps88 >> 10) & 1);
	st->caps[5] = (u8)((v->caps88 >> 5) & 1);
	st->proxy_installed = 1;
	st->status.active = 1;
	st->status.rate = 1000;
	{
		size_t l = strlen(path) + 1;

		if (l > sizeof(st->status.path))
			l = sizeof(st->status.path);
		if (l) {
			tc_copy32((u8 *)st->status.path, (const u8 *)path,
				  (u32)(l - 1));
			st->status.path[l - 1] = 0;
		}
		l = strlen(v->comm) + 1;
		if (l > sizeof(st->status.comm))
			l = sizeof(st->status.comm);
		if (l) {
			tc_copy32((u8 *)st->status.comm, (const u8 *)v->comm,
				  (u32)(l - 1));
			st->status.comm[l - 1] = 0;
		}
	}
	if (v->abs_info) {
		st->status.raw_x_min = *(s32 *)((u8 *)v->abs_info + 1276);
		st->status.raw_x_max = *(s32 *)((u8 *)v->abs_info + 1280);
		st->status.raw_y_min = *(s32 *)((u8 *)v->abs_info + 1300);
		st->status.raw_y_max = *(s32 *)((u8 *)v->abs_info + 1304);
	} else {
		st->status.raw_x_min = 0;
		st->status.raw_x_max = 0;
		st->status.raw_y_min = 0;
		st->status.raw_y_max = 0;
	}
	st->status.cap0 = st->caps[0];
	st->status.cap1 = st->caps[1];
	st->status.cap4 = st->caps[4];
	st->status.state = 0;
	if (st->work_initialized == 1)
		ops->queue_work(st, ops->touch_ops);
	/* reload raw range after work queue, matching reference */
	if (v->abs_info) {
		st->status.raw_x_min = *(s32 *)((u8 *)v->abs_info + 1276);
		st->status.raw_x_max = *(s32 *)((u8 *)v->abs_info + 1280);
		st->status.raw_y_min = *(s32 *)((u8 *)v->abs_info + 1300);
		st->status.raw_y_max = *(s32 *)((u8 *)v->abs_info + 1304);
	}
	ops->log(ops->ctx, "proxy_installed", 0, path, v->comm);

fput_out:
	ops->fput(ops->ctx, v->file);
}

/* .text+0x24ab0: evdev read proxy / MT event translator */
static inline long tc_touch_read_proxy(struct tc_state *st,
				       const struct tc_ops *ops,
				       void *file, void *buf, u64 count,
				       void *ppos)
{
	long ret;
	u64 i;
	u32 cur_slot;
	u8 *raw = st->read_events;
	u8 *out = st->out_events;

	if (!ops->file_private(file) || !st->orig_read)
		return -22;

	ops->lock(ops->ctx);
	if (!st->slots_initialized)
		tc_init_slots(st);
	if (st->touch_dev == NULL && ops->dev_from_file)
		st->touch_dev = ops->dev_from_file(file);
	ret = ops->orig_read_call(st, ops, file, buf, count, ppos);
	if (ret < 1 || (u64)ret % TC_EV_SIZE ||
	    ((u64)ret >> 3) >= 0x303)
		goto unlock_out;

	tc_zero32(raw, TC_RAW_BYTES);
	tc_zero32(out, TC_OUT_BYTES);		/* covers out_count at +0x1800 */
	ops->check_object_size(raw, (unsigned long)ret, 0);
	if (ops->copy_from_user(raw, buf, (unsigned long)ret)) {
		ret = -14;
		goto unlock_out;
	}

	/* first pass: parse EV_ABS MT state into the 10 slot records.
	 * cur_slot comes from .bss+0x1d4 (current_slot). */
	cur_slot = st->current_slot;
	if ((u64)ret >= 0x18) {
		u64 nr = (u64)ret / TC_EV_SIZE;
		u64 lim = nr > 1 ? nr : 1;

		for (i = 0; i < lim; i++) {
			const u8 *e = raw + i * TC_EV_SIZE;
			u32 type, code;
			s32 value;
			u8 *se;

			if (i == 0x100)
				goto brk1;
			type = *(const u16 *)(e + 16);
			if (type != EV_ABS)
				continue;
			if (i * TC_EV_SIZE > 6126)
				goto brk1;
			code = *(const u16 *)(e + 18);
			value = *(const s32 *)(e + 20);
			se = (u8 *)&st->slots[cur_slot];

			if ((code >= 0x35 && code <= 0x36) || code == 0x39) {
				if (i * TC_EV_SIZE > 6124 ||
				    cur_slot * TC_SLOT_SIZE + 16 > 200 ||
				    cur_slot >= 10)
					goto brk1;
				if (code == 0x36) {
					*(s32 *)(se + 12) = value;
					if (se[0] == 0)
						se[0] = 1;
					se[16] = 1;
				} else if (code == 0x35) {
					*(s32 *)(se + 8) = value;
					if (se[0] == 0)
						se[0] = 1;
					se[16] = 1;
				} else {
					*(s32 *)(se + 4) = value;
					se[1] = (u8)(value > 0x299);
					se[0] = (u8)(value >= 0);
					se[16] = 1;
				}
			} else if (code == 0x2f) {
				if (i * TC_EV_SIZE > 6124)
					goto brk1;
				if (value < 10)
					cur_slot = (u32)value;
			}
		}
	}

	/* .text+0x24ca0: current_slot is written back after the first pass */
	st->current_slot = cur_slot;

	/* second pass: emit output events for every touched slot */
#define TC_EMIT64(w64) do { \
		u32 c_ = st->out_count; \
		u8 *o_ = out + (u64)c_ * TC_EV_SIZE; \
		if (c_ <= 0xff) { \
			st->out_count = c_ + 1; \
			if (c_ >= 0x101) { ret = -14; goto unlock_out; } \
			tc_copy32(o_, raw, 16); \
			*(u64 *)(o_ + 16) = (u64)(w64); \
		} \
	} while (0)
#define TC_EMIT32(wlo, val) do { \
		u32 c_ = st->out_count; \
		u8 *o_ = out + (u64)c_ * TC_EV_SIZE; \
		if (c_ <= 0xff) { \
			st->out_count = c_ + 1; \
			if (c_ >= 0x101) { ret = -14; goto unlock_out; } \
			tc_copy32(o_, raw, 16); \
			*(u32 *)(o_ + 16) = (u32)(wlo); \
			*(u32 *)(o_ + 20) = (u32)(val); \
		} \
	} while (0)
#define TC_EMIT_SYN() do { \
		u32 c_ = st->out_count; \
		u8 *o_ = out + (u64)c_ * TC_EV_SIZE; \
		if (c_ <= 0xff) { \
			st->out_count = c_ + 1; \
			if (c_ >= 0x101) { ret = -14; goto unlock_out; } \
			tc_copy32(o_, raw, 16); \
			*(u64 *)(o_ + 16) = 0; \
		} \
	} while (0)

	for (i = 0; i < TC_SLOTS; i++) {
		u8 *se = (u8 *)&st->slots[i];
		u32 marker = se[16];

		se[16] = 0;
		if (!marker)
			continue;
		if (st->caps[0])
			TC_EMIT32(0x002f0003U, i);
		if (se[0]) {
			if (st->caps[1])
				TC_EMIT32(0x00390003U, *(s32 *)(se + 4));
			if (st->caps[2])
				TC_EMIT64(0x0000000200300003ULL);
			if (st->caps[3])
				TC_EMIT64(0x00000001003a0003ULL);
			if (!st->hide_all_flag) {
				if (st->caps[4])
					TC_EMIT64(0x00000001014a0001ULL);
				if (st->caps[5])
					TC_EMIT64(0x0000000101450001ULL);
				st->hide_all_flag = 1;
			}
			TC_EMIT32(0x00350003U, *(s32 *)(se + 8));
			TC_EMIT32(0x00360003U, *(s32 *)(se + 12));
		} else {
			if (st->caps[2])
				TC_EMIT64(0x0000000000300003ULL);
			if (st->caps[3])
				TC_EMIT64(0x00000000003a0003ULL);
			if (st->caps[1])
				TC_EMIT64(0xffffffff00390003ULL);
		}
	}
	{
		int any_flag0 = 0;

		for (i = 0; i < TC_SLOTS; i++)
			any_flag0 |= st->slots[i].flag0;
		if (!any_flag0 && st->hide_all_flag == 1) {
			st->hide_all_flag = 0;
			if (st->caps[4])
				TC_EMIT64(0x00000000014a0001ULL);
			if (st->caps[5])
				TC_EMIT64(0x0000000001450001ULL);
		}
	}
	TC_EMIT_SYN();
#undef TC_EMIT64
#undef TC_EMIT32
#undef TC_EMIT_SYN

	{
		u64 bytes = (u64)st->out_count * TC_EV_SIZE;

		ops->unlock(ops->ctx);
		ops->check_object_size(out, bytes, 1);
		ret = ops->copy_to_user(buf, out, bytes) ? -14 : (long)bytes;
		return ret;
	}

brk1:
	ret = -14;
unlock_out:
	ops->unlock(ops->ctx);
	return ret;
}
#endif
