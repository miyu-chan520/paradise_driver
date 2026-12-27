/* records_core.h - shared pure record engine from ref/5.10.ko.
 *
 * Included by p5.c (4.9 driver) and subsys_port/ref_sub.c (live differential
 * harness against ref/5.10.ko).  All table geometry, validation order,
 * return codes and copy order come from the 5.10 disassembly:
 *   point stride 0x35030, recs pointer at point+0x38 (= point+0x50),
 *   used at point+0x40, record size 0x350, capacity 256.
 */
#ifndef PARADISE_RECORDS_CORE_H
#define PARADISE_RECORDS_CORE_H

#define RC_POINT_STRIDE 0x35030UL
#define RC_REC_OFFSET   0x50UL
#define RC_REC_SIZE     0x350UL
#define RC_MAX_POINTS   16
#define RC_MAX_RECORDS  256
#define RC_REQ_SIZE     0x18
#define RC_SETREC_SIZE  0x360
#define RC_CONFIG_SIZE  0x198

struct rc_point_view {
	void *point;		/* point struct base, stride RC_POINT_STRIDE */
	void *recs;		/* [point+0x38] for get/set/config */
	u32 *used;		/* (u32*)(point+0x40) */
	u32 type;
	u32 length;
	u32 scope;
};

struct rc_header {
	s32 tgid;
	u64 num_brps;
	u64 num_wrps;
};

struct rc_ops {
	void *ctx;
	void (*lock)(void *ctx);
	void (*unlock)(void *ctx);
	unsigned long (*copy_from_user)(void *dst, const void *src,
					unsigned long n);
	unsigned long (*copy_to_user)(void *dst, const void *src,
				      unsigned long n);
	void *(*kvalloc)(unsigned long size);
	void (*kvfree)(void *p);
	void (*check_object_size)(const void *p, unsigned long n, int write);
	u64  (*dfr0)(void *ctx);
	int  (*table_present)(void *ctx);
	int  (*get_point)(void *ctx, u32 idx, struct rc_point_view *pv);
	int  (*get_header)(void *ctx, struct rc_header *h);
	void (*clear_point)(void *ctx, struct rc_point_view *pv);
};

struct rc_bp_point {
	u64 address;
	u32 type;
	u32 length;
	u32 scope;
	u32 reserved;
};

struct rc_config {
	s32 tgid;
	u32 point_count;
	u64 num_brps;
	u64 num_wrps;
	struct rc_bp_point points[RC_MAX_POINTS];
};

static inline void rc_zero(u8 *p, u32 n)
{
	u32 i;

	for (i = 0; i < n; i++)
		p[i] = 0;
}

/* .text+0x1f8b0 */
static inline int rc_do_get_records(const struct rc_ops *ops, const void *arg)
{
	u8 req[RC_REQ_SIZE];
	u32 pi, start, cap, n, used;
	u64 records;
	void *buf;
	struct rc_point_view pv;
	int rc;

	rc_zero(req, sizeof(req));
	if (!arg)
		return -14;
	if (ops->copy_from_user(req, arg, RC_REQ_SIZE))
		return -14;
	pi = *(u32 *)(req + 0);
	start = *(u32 *)(req + 4);
	cap = *(u32 *)(req + 8);
	records = *(u64 *)(req + 16);
	if (!records || pi > 15 || start > 0xff || cap - 1 > 0xff)
		return -22;

	ops->lock(ops->ctx);
	if (!ops->table_present(ops->ctx)) {
		ops->unlock(ops->ctx);
		return -2;
	}
	if (ops->get_point(ops->ctx, pi, &pv) || !pv.recs) {
		ops->unlock(ops->ctx);
		return -2;
	}
	used = *pv.used < 0x100 ? *pv.used : 0x100;
	if (used <= start) {
		*(u32 *)(req + 12) = 0;
		ops->unlock(ops->ctx);
		return ops->copy_to_user((void *)arg, req, RC_REQ_SIZE) ?
			-14 : 0;
	}
	n = used - start;
	if (n > cap)
		n = cap;
	buf = ops->kvalloc((unsigned long)n * RC_REC_SIZE);
	if (!buf) {
		ops->unlock(ops->ctx);
		return -12;
	}
	memcpy(buf, (u8 *)pv.recs + (u64)start * RC_REC_SIZE,
	       (size_t)((u64)n * RC_REC_SIZE));
	*(u32 *)(req + 12) = n;
	ops->unlock(ops->ctx);

	ops->check_object_size(buf, (unsigned long)n * RC_REC_SIZE, 1);
	rc = 0;
	if (ops->copy_to_user((void *)(unsigned long)records, buf,
			      (unsigned long)n * RC_REC_SIZE))
		rc = -14;
	ops->kvfree(buf);
	if (rc)
		return rc;
	return ops->copy_to_user((void *)arg, req, RC_REQ_SIZE) ? -14 : 0;
}

/* .text+0x1fafc */
static inline int rc_do_set_record(const struct rc_ops *ops, const void *arg)
{
	u8 rec[RC_SETREC_SIZE];
	u32 pi, ri;
	struct rc_point_view pv;

	rc_zero(rec, sizeof(rec));
	if (!arg)
		return -14;
	if (ops->copy_from_user(rec, arg, RC_SETREC_SIZE))
		return -14;
	pi = *(u32 *)(rec + 0);
	ri = *(u32 *)(rec + 4);
	if (pi > 15 || ri > 0xff)
		return -22;

	ops->lock(ops->ctx);
	if (!ops->table_present(ops->ctx) ||
	    ops->get_point(ops->ctx, pi, &pv) || !pv.recs) {
		ops->unlock(ops->ctx);
		return -2;
	}
	memcpy((u8 *)pv.recs + (u64)ri * RC_REC_SIZE, rec + 0x10,
	       RC_REC_SIZE);
	if (*pv.used <= ri)
		*pv.used = ri + 1;
	ops->unlock(ops->ctx);
	return 0;
}

/* .text+0x1fc50 */
static inline int rc_do_clear_records(const struct rc_ops *ops,
				      const void *arg)
{
	s32 idx = 0;
	int i;

	if (arg && ops->copy_from_user(&idx, arg, 4))
		return -14;
	if (idx < -1 || idx > 15)
		return -22;

	ops->lock(ops->ctx);
	if (!ops->table_present(ops->ctx)) {
		ops->unlock(ops->ctx);
		return -19;
	}
	for (i = 0; i < RC_MAX_POINTS; i++) {
		struct rc_point_view pv;

		if (idx >= 0 && i != idx)
			continue;
		if (ops->get_point(ops->ctx, (u32)i, &pv))
			continue;
		/* reference geometry is point+0x50 (0x35000 bytes) with used at
		 * +0x40; the 4.9 adapter binds the separately allocated record
		 * buffer instead. */
		ops->clear_point(ops->ctx, &pv);
	}
	ops->unlock(ops->ctx);
	return 0;
}

/* .text+0x1f520 */
static inline void rc_fill_config(const struct rc_ops *ops,
				  struct rc_config *cfg)
{
	struct rc_header h;
	u64 dfr0;
	int i;

	rc_zero((u8 *)cfg, RC_CONFIG_SIZE);
	dfr0 = ops->dfr0(ops->ctx);
	cfg->num_brps = ((dfr0 >> 12) & 0xf) + 1;
	cfg->num_wrps = ((dfr0 >> 20) & 0xf) + 1;
	if (!ops->table_present(ops->ctx))
		return;
	if (ops->get_header && !ops->get_header(ops->ctx, &h)) {
		cfg->tgid = h.tgid;
		if (h.num_brps)
			cfg->num_brps = h.num_brps;
		if (h.num_wrps)
			cfg->num_wrps = h.num_wrps;
	}
	for (i = 0; i < RC_MAX_POINTS; i++) {
		struct rc_point_view pv;
		struct rc_bp_point *p;

		if (ops->get_point(ops->ctx, (u32)i, &pv) || !pv.recs)
			continue;
		if (cfg->point_count >= RC_MAX_POINTS)
			break;
		p = &cfg->points[cfg->point_count];
		p->address = (u64)pv.recs;
		p->type = pv.type;
		p->length = pv.length;
		p->scope = pv.scope;
		cfg->point_count++;
	}
}

/* .text+0x1f7fc */
static inline int rc_do_get_config(const struct rc_ops *ops, const void *arg)
{
	struct rc_config cfg;

	if (!arg)
		return -14;
	ops->lock(ops->ctx);
	rc_fill_config(ops, &cfg);
	ops->unlock(ops->ctx);
	return ops->copy_to_user((void *)arg, &cfg, RC_CONFIG_SIZE) ? -14 : 0;
}

#endif
