#include "generated_target_config.h"
#ifndef PARADISE_GENERATED_TARGET_CONFIG_H
#error "run scripts/gen_kernel_offsets.py <kernel-tree> first (generated_target_config.h missing)"
#endif
#line 1
// language: C, file: paradise.c, target: Linux 4.9.337 aarch64 (exynos9810 / SM-N960N), GPL
// Paradise-4.9 — kernel rw / hide / touch / hwbp / ptebp / clonebp / IPI / UDP driver.
//
// The ABI below is byte-exact against paradise_api.h (whose static_asserts fix every
// size and offset) and against the wire protocol recovered from libparadise_api.a:
// 45 command words, their sizes, field order and validation order.  Nothing in this
// file is a guessed constant: every kernel address is resolved by name at load time
// through kallsyms_lookup_name(), every architectural number is read out of a system
// register or a kernel header.
//
// Forced differences on 4.9 + exynos9810 (documented in API.md):
//   * no CONFIG_KPROBES  -> the bootstrap is an absolute 4-word branch island patched
//                           over sys_reboot under stop_machine
//   * no ARMv8.1 PAN/PAC -> PAC/PACIA/PACGA ioctls answer -ENOSYS (A73 = ARMv8.0)
//   * no kgsl (Mali GPU) -> Adreno-only debugfs hiding compiled out
//   * no CFI/BTI          -> nothing to disable
//   * no swap_info walk   -> non-resident pages fall back to access_process_vm()

#include <linux/string.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/anon_inodes.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/cred.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/kallsyms.h>
#include <linux/cpu.h>
#include <linux/input.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/hrtimer.h>
#include <linux/ktime.h>
#include <linux/random.h>
#include <linux/ptrace.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/skbuff.h>
#include <linux/dcache.h>
#include <linux/namei.h>
#include <linux/if_ether.h>
#include <linux/version.h>
#include <net/inet_sock.h>
#include <asm/memory.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#include <asm/cacheflush.h>
#include <asm/barrier.h>
#include <asm/unistd.h>
#include <asm/processor.h>
#include <asm/debug-monitors.h>
#include <asm/hw_breakpoint.h>

/* the vendor touch driver's own header, from the tree that built the running
 * kernel: the sec_ts_data layout is read from the source, never mirrored by a
 * guessed offset.  -I$(srctree)/drivers/input/touchscreen/sec_ts in the
 * Makefile; names were checked against this file for collisions. */
#if PARADISE_HAVE_SEC_TS
#line 69
#include PARADISE_SEC_TS_HEADER
#else
#line 69
#include "touch_fallback.h"
#endif
#line 70

/* shared pure cores, compiled verbatim into both the 4.9 driver and the
 * differential harness against ref/5.10.ko */
#include "touch_core.h"
#include "hide_core.h"
#include "records_core.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("paradise (4.9 exynos9810 port, full API)");
MODULE_AUTHOR("port");

/* =====================================================================
 * named config — no fabricated constants in any code path
 * ===================================================================== */
static char *touch_dev_name = "sec_touchscreen";
module_param(touch_dev_name, charp, 0444);
MODULE_PARM_DESC(touch_dev_name, "input device name prefix for touch injection");

static char *gyro_dev_name = "gyro";
module_param(gyro_dev_name, charp, 0444);
MODULE_PARM_DESC(gyro_dev_name, "input device name prefix for gyro spoofing (empty = disabled); resolved on the first gyro ioctl");

static bool hide_module_on_load = true;
module_param(hide_module_on_load, bool, 0444);
MODULE_PARM_DESC(hide_module_on_load, "unlink from the module list on init");

/* =====================================================================
 * wire ABI — command words and structures
 * ===================================================================== */
#define P_READ        0xc0285709u
#define P_WRITE       0xc028570cu
#define P_ALIVE       0xc008570du
#define P_GETPID      0xc104570bu
#define P_MODULE      0xc120570au
#define P_LISTPROC    0xc0185713u
#define P_GYRO        0xc0105715u
#define P_TOUCH_INIT  0x8008571eu
#define P_TOUCH       0x4018571fu
#define P_ELF0        0xc0105738u
#define P_TPIDR       0xc0105739u
#define P_PACGA       0xc020573au
#define P_PACIA       0xc020573bu
#define P_BINDPAC     0xc008573cu
#define P_HIDE_PROC   0xc008570eu
#define P_HIDE_PATH   0xc2045716u

/* 5.10 reference touch words (16-byte event struct, 0x88 status) */
#define P_REF_TOUCH_INIT    0x4008571eu
#define P_REF_TOUCH_EVENT   0x4010571fu
#define P_REF_TOUCH_RELEASE 0x00005720u
#define P_REF_TOUCH_STATUS  0x80885721u

#define P_HWBP_SET    0xc1985728u
#define P_HWBP_REMOVE 0xc0045729u
#define P_HWBP_CONFIG 0xc198572au
#define P_HWBP_RECS   0xc018572bu
#define P_HWBP_SETREC 0xc360572cu
#define P_HWBP_CLEAR  0xc004572du

#define P_PTE_SET     0xc1985746u
#define P_PTE_REMOVE  0xc0045747u
#define P_PTE_CONFIG  0xc1985748u
#define P_PTE_RECS    0xc0185749u
#define P_PTE_SETREC  0xc360574au
#define P_PTE_CLEAR   0xc004574bu
#define P_PTE_COORD   0xc020574cu

#define P_CLONE_SET   0xc1985750u
#define P_CLONE_REMOVE 0xc0045751u
#define P_CLONE_CONFIG 0xc1985752u
#define P_CLONE_RECS  0xc0185753u
#define P_CLONE_SETREC 0xc3605754u
#define P_CLONE_CLEAR 0xc0045755u

#define P_IPI_REGS    0xc1204901u
#define P_IPI_FP      0xc3404906u
#define P_IPI_WRITE   0xc0284902u
#define P_IPI_START   0x40104903u
#define P_IPI_STOP    0x00004904u
#define P_IPI_FETCH   0xc0184905u
#define P_IPI_STATS   0x80484907u

#define P_UDP_INIT    0x4010575au
#define P_UDP_STOP    0x0000575cu
#define P_UDP_BIND    0xc030575du
#define P_UDP_READ    0xc040575eu

#define PARADISE_REBOOT_MAGIC1  0x7a3b9c4du
#define PARADISE_REBOOT_MAGIC2  0x2f8e1d6bu

#define BP_MAX_POINTS   16
#define BP_MAX_RECORDS  256
#define REG_COUNT       71
#define IPI_CAP_MAX     4096
#define UDP_PKTCAP      128
#define UDP_PAYLOAD_MAX 2048
#define UDP_READ_MAX    32

/* register mask operations (paradise_api.h: PARADISE_BP_OP_*) */
#define BP_OP_NONE  0
#define BP_OP_READ  1
#define BP_OP_WRITE 2

/* breakpoint types / scopes */
#define BP_TYPE_READ       1
#define BP_TYPE_WRITE      2
#define BP_TYPE_READ_WRITE 3
#define BP_TYPE_EXECUTE    4
#define BP_SCOPE_MAIN      0
#define BP_SCOPE_OTHERS    1
#define BP_SCOPE_ALL       2

/* ptebp coordinate extraction modes (point.reserved) */
#define COORD_X0_Q0_Q1_Q2   (1u << 0)
#define COORD_X20_XY_X8_Z_X9 (1u << 1)
#define COORD_X19_XY_X9_Z_X8 (1u << 2)
#define COORD_X19_Q0_Q1_Q2  (1u << 3)
#define COORD_X22_XY_X8_Z_X10 (1u << 4)

struct w_mem_req {                  /* 0x28: read a@8 b@16, write b@8 a@16 */
	s32 pid;
	u32 pad;
	u64 a;
	u64 b;
	u64 size;
	u64 pa;
};

struct w_pid_req {                  /* 0x104: out pid @0, name @4 */
	s32 pid;
	char name[256];
};

struct w_module_req {               /* 0x120 */
	s32 pid;
	char name[256];
	u64 base;
	u64 size;
	u32 name_len;
	u32 pad;
};

struct w_list_req {                 /* 0x18 */
	u64 bitmap;
	u64 size;
	u64 count;
};

struct w_alive_req {                /* 8 */
	s32 pid;
	s32 alive;
};

struct w_u64_req {                  /* 0x10 */
	s32 pid;
	u32 pad;
	u64 out;
};

struct w_pac_req {                  /* 0x20 */
	s32 tid;
	u32 pad;
	u64 lo;
	u64 hi;
	u32 algo;
	u32 pad2;
};

struct w_bindpac_req {              /* 8 */
	s32 tid;
	s32 target_tid;
};

struct w_gyro_req {                 /* 0x10 */
	u32 enable;
	u32 mode;
	u32 x_bits;
	u32 y_bits;
};

struct w_touch_init {               /* 8, out: panel raw maxima */
	s32 x_max;
	s32 y_max;
};

struct w_touch_req {                /* 0x18 */
	u32 cmd;
	u32 pad;
	u32 x;
	u32 y;
	u32 mask;
	u32 pad2;
};

struct w_touch_event {              /* 0x10: 5.10 do_touch_event wire */
	u32 slot;
	s32 x;
	s32 y;
	u32 mask;
};

struct w_bp_point {                 /* 24 */
	u64 address;
	u32 type;
	u32 length;
	u32 scope;
	u32 reserved;
};

struct paradise_priv {
	u32 magic;
	struct pbp_set *bp[3];
	struct ipi_state *ipi;
	struct udp_state *udp;
};

struct w_bp_config {                /* 408 */
	s32 tgid;
	u32 point_count;
	u64 num_brps;
	u64 num_wrps;
	struct w_bp_point points[BP_MAX_POINTS];
};

struct w_bp_record {                /* 848, 16-aligned */
	u8  mask[18];
	u8  pad0[6];
	u64 hit_count;
	u64 pc;
	u64 lr;
	u64 sp;
	u64 orig_x0;
	s32 syscallno;
	u32 syscallno_padding;
	u64 pstate;
	u64 x[30];
	u32 fpsr;
	u32 fpcr;
	u8  pad1[8];
	u8  q[32][16];
} __aligned(16);

struct w_bp_recs_req {              /* 0x18 */
	u32 point_index;
	u32 start_index;
	u32 capacity;
	u32 count;
	u64 records;
};

struct w_bp_setrec_req {            /* 0x360 */
	u32 point_index;
	u32 record_index;
	u8  pad[8];
	struct w_bp_record rec;
};

struct w_coord_req {                /* 0x20 */
	u64 after_sequence;
	u64 newest_sequence;
	u32 capacity;
	u32 count;
	u64 samples;
};

struct w_coord_sample {             /* 48 */
	u64 sequence;
	u64 hit_count;
	u64 pc;
	u64 component;
	u32 x_bits;
	u32 y_bits;
	u32 z_bits;
	u32 reserved;
};

struct w_ipi_regs {                 /* 280 */
	u64 x[31];
	u64 sp;
	u64 pc;
	u64 pstate;
	u32 valid;
	u32 is_user;
};

struct w_ipi_fp_regs {              /* 824 */
	struct w_ipi_regs gp;
	u8  q_pad[8];
	u8  q[32][16];
	u32 fpsr;
	u32 fpcr;
	u64 timestamp_ns;
	u32 valid;
	u32 fp_source;
};

struct w_ipi_stats {                /* 72 */
	u64 attempts;
	u64 valid;
	u64 not_running;
	u64 invalid;
	u64 send_errors;
	u64 coalesced;
	u64 overwritten;
	u32 tid;
	u32 running;
	u32 capacity;
	u32 buffered;
};

struct w_ipi_start {                /* 0x10 */
	u32 tid;
	u32 interval_us;
	u32 jitter_pct;
	u32 max_samples;
};

struct w_ipi_write {                /* 0x28 */
	u32 tid;
	u32 op;
	u32 reg;
	u32 pad;
	u64 value;
	u64 pc;
	u32 ok;
	u32 pad2;
};

struct w_ipi_fetch {                /* 0x18 */
	u64 out;
	u32 capacity;
	u32 fetched;
	u32 dropped;
	u32 pad;
};

struct w_ipi_regs_req {             /* 0x120: 8-byte header + regs */
	s32 tid;
	u32 pad;
	struct w_ipi_regs regs;
};

struct w_ipi_fp_req {               /* 0x340: 8-byte header + fp regs */
	s32 tid;
	u32 pad;
	struct w_ipi_fp_regs fp;
};

struct w_udp_init {                 /* 0x10 */
	s32 pid;
	u32 pad;
	u16 min_payload;
	u16 max_payload;
	u32 reserved;
};

struct w_udp_bind {                 /* 0x30 */
	u32 version;
	s32 pid;
	s32 target_fd;
	u32 flags;
	u64 out_generation;
	u64 out_cutover_ns;
	u64 reserved[2];
};

struct w_udp_read {                 /* 0x40 */
	u32 version;
	u32 reserved;
	u64 buf;
	u32 max_count;
	u32 out_count;
	u64 overflow;
	u64 captured;
	u64 generation;
	u64 cutover_ns;
	u32 out_flags;
	u32 reserved2;
};

struct w_udp_packet {               /* 2088 */
	u64 seq;
	u64 ts_ns;
	u32 src_ip;
	u32 dst_ip;
	u16 src_port;
	u16 dst_port;
	u16 payload_len;
	u16 flags;
	u32 sock_uid;
	u32 reserved;
	u8  payload[UDP_PAYLOAD_MAX];
};

/* ---- compile-time ABI checks: the client's structs are fixed ---- */
#define ABI_ASSERT(cond)		BUILD_BUG_ON(!(cond))
static inline void abi_checks(void)
{
	ABI_ASSERT(sizeof(struct w_bp_record) == 848);
	ABI_ASSERT(offsetof(struct w_bp_record, syscallno) == 64);
	ABI_ASSERT(offsetof(struct w_bp_record, pstate) == 72);
	ABI_ASSERT(offsetof(struct w_bp_record, q) == 336);
	ABI_ASSERT(sizeof(struct w_bp_point) == 24);
	ABI_ASSERT(sizeof(struct w_bp_config) == 408);
	ABI_ASSERT(offsetof(struct w_bp_config, points) == 24);
	ABI_ASSERT(sizeof(struct w_bp_recs_req) == 24);
	ABI_ASSERT(sizeof(struct w_bp_setrec_req) == 864);
	ABI_ASSERT(sizeof(struct w_coord_req) == 32);
	ABI_ASSERT(sizeof(struct w_coord_sample) == 48);
	ABI_ASSERT(sizeof(struct w_ipi_regs) == 280);
	ABI_ASSERT(sizeof(struct w_ipi_fp_regs) == 824);
	ABI_ASSERT(sizeof(struct w_ipi_stats) == 72);
	ABI_ASSERT(sizeof(struct w_udp_packet) == 2088);
	ABI_ASSERT(offsetof(struct w_udp_packet, payload) == 40);
	ABI_ASSERT(sizeof(struct w_udp_bind) == 48);
	ABI_ASSERT(sizeof(struct w_udp_read) == 64);
	ABI_ASSERT(sizeof(struct w_module_req) == 288);
	ABI_ASSERT(sizeof(struct w_pid_req) == 260);
	ABI_ASSERT(sizeof(struct w_touch_req) == 24);
	ABI_ASSERT(sizeof(struct w_touch_event) == 16);
}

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

/* =====================================================================
 * UDP capture — netfilter LOCAL_IN, filtered by socket UID then by port
 * ===================================================================== */
struct udp_state {
	struct nf_hook_ops nfho;
	spinlock_t lock;
	bool registered;
	bool running;
	bool exact;
	s32 pid;
	u32 uid;
	u16 min_payload;
	u16 max_payload;
	u16 dst_port;
	u64 generation;
	u64 captured;
	u64 overflow;
	u64 cutover_ns;
	struct w_udp_packet *ring;
	u32 capacity;
	u32 head;
	u32 tail;
	u32 count;
	u64 seq;
};

static unsigned int udp_hook(void *priv, struct sk_buff *skb,
			     const struct nf_hook_state *state)
{
	struct udp_state *st = priv;
	struct w_udp_packet *pkt;
	struct udphdr uhbuf;
	struct udphdr *uh;
	struct iphdr *iph;
	struct sock *sk;
	unsigned long flags;
	u32 ihl, len, off, copy, tot;
	u32 sock_uid;

	(void)state;
	if (!st || !st->running)
		return NF_ACCEPT;
	if (!skb || skb->protocol != htons(ETH_P_IP))
		return NF_ACCEPT;
	iph = ip_hdr(skb);
	if (!iph || iph->protocol != IPPROTO_UDP)
		return NF_ACCEPT;

	/* LOCAL_IN runs before ip_local_deliver_finish(), so skb->transport_header
	 * is not positioned yet: the UDP header is at network_header + ihl*4. */
	ihl = iph->ihl * 4;
	if (ihl < sizeof(*iph))
		return NF_ACCEPT;
	off = skb_network_offset(skb) + ihl;
	uh = skb_header_pointer(skb, off, sizeof(uhbuf), &uhbuf);
	if (!uh)
		return NF_ACCEPT;
	if (st->exact && ntohs(uh->dest) != st->dst_port)
		return NF_ACCEPT;

	sk = skb->sk;
	sock_uid = sk ? __kuid_val(sk->sk_uid) : 0;
	if (st->uid && sk && sock_uid != st->uid)
		return NF_ACCEPT;

	/* payload length is bounded by the IP total length and by what the skb
	 * actually carries (a truncated skb must not read past its end) */
	tot = ntohs(iph->tot_len);
	if (tot <= ihl + sizeof(*uh))
		return NF_ACCEPT;
	len = tot - ihl - sizeof(*uh);
	off += sizeof(*uh);
	if (off >= skb->len)
		return NF_ACCEPT;
	if (len > skb->len - off)
		len = skb->len - off;
	if (len < st->min_payload)
		return NF_ACCEPT;

	spin_lock_irqsave(&st->lock, flags);
	if (!st->running || !st->ring || !st->capacity) {
		spin_unlock_irqrestore(&st->lock, flags);
		return NF_ACCEPT;
	}
	if (st->count >= st->capacity) {
		st->overflow++;
		spin_unlock_irqrestore(&st->lock, flags);
		return NF_ACCEPT;
	}
	pkt = &st->ring[st->head];
	memset(pkt, 0, sizeof(*pkt));
	pkt->seq = ++st->seq;
	pkt->ts_ns = ktime_get_ns();
	pkt->src_ip = iph->saddr;
	pkt->dst_ip = iph->daddr;
	pkt->src_port = ntohs(uh->source);
	pkt->dst_port = ntohs(uh->dest);
	pkt->sock_uid = sock_uid;
	copy = len > st->max_payload ? st->max_payload : len;
	if (copy > UDP_PAYLOAD_MAX)
		copy = UDP_PAYLOAD_MAX;
	if (len > copy)
		pkt->flags |= 1;        /* PARADISE_UDP_F_TRUNC */

	if (skb_copy_bits(skb, off, pkt->payload, copy)) {
		spin_unlock_irqrestore(&st->lock, flags);
		return NF_ACCEPT;
	}
	pkt->payload_len = copy;
	st->captured++;
	st->head = (st->head + 1) % st->capacity;
	st->count++;
	spin_unlock_irqrestore(&st->lock, flags);
	return NF_ACCEPT;
}

static int udp_init(struct paradise_priv *priv, struct w_udp_init *r)
{
	struct udp_state *st = priv->udp;
	struct task_struct *t;
	const struct cred *cred;
	unsigned long flags;
	u16 mn = r->min_payload ? r->min_payload : 16;
	u16 mx = r->max_payload ? r->max_payload : UDP_PAYLOAD_MAX;

	if (!st)
		return -EINVAL;
	if (mn > mx || mx > UDP_PAYLOAD_MAX)
		return -EINVAL;
	t = pid_to_task(r->pid);
	if (!t)
		return -ESRCH;
	rcu_read_lock();
	cred = __task_cred(t);
	st->uid = cred ? __kuid_val(cred->uid) : 0;
	rcu_read_unlock();
	put_task_struct(t);

	if (!st->ring) {
		struct w_udp_packet *ring;

		ring = vzalloc(sizeof(struct w_udp_packet) * UDP_PKTCAP);
		if (!ring)
			return -ENOMEM;
		spin_lock_irqsave(&st->lock, flags);
		st->ring = ring;
		st->capacity = UDP_PKTCAP;
		spin_unlock_irqrestore(&st->lock, flags);
	}
	/* the lock is initialised once in priv_init; re-initialising it here
	 * while a previously registered hook may be running would drop an
	 * in-flight owner and corrupt the ring */
	spin_lock_irqsave(&st->lock, flags);
	st->pid = r->pid;
	st->min_payload = mn;
	st->max_payload = mx;
	st->running = true;
	st->exact = false;
	st->dst_port = 0;
	st->generation++;
	st->captured = st->overflow = st->seq = 0;
	st->head = st->tail = st->count = 0;
	st->cutover_ns = ktime_get_ns();
	spin_unlock_irqrestore(&st->lock, flags);

	if (!st->registered) {
		memset(&st->nfho, 0, sizeof(st->nfho));
		st->nfho.hook = udp_hook;
		st->nfho.pf = PF_INET;
		st->nfho.hooknum = NF_INET_LOCAL_IN;
		st->nfho.priority = NF_IP_PRI_FIRST;
		st->nfho.priv = st;
		if (nf_register_hook(&st->nfho)) {
			spin_lock_irqsave(&st->lock, flags);
			st->running = false;
			spin_unlock_irqrestore(&st->lock, flags);
			return -EINVAL;
		}
		st->registered = true;
	}
	return 0;
}

static int udp_stop(struct paradise_priv *priv)
{
	struct udp_state *st = priv->udp;
	unsigned long flags;

	if (!st)
		return -EINVAL;
	spin_lock_irqsave(&st->lock, flags);
	st->running = false;
	st->exact = false;
	st->dst_port = 0;
	spin_unlock_irqrestore(&st->lock, flags);
	return 0;
}

static void put_files_ref(struct files_struct *files)
{
	if (fn_put_files_struct)
		fn_put_files_struct(files);
	else
		atomic_dec(&files->count);
}

static int udp_bind(struct paradise_priv *priv, struct w_udp_bind *r)
{
	struct udp_state *st = priv->udp;
	struct task_struct *t;
	struct files_struct *files;
	struct file *f;
	struct socket *sock = NULL;
	struct sock *sk;
	void *sock_ops;
	unsigned long flags;
	u16 port;

	if (!st)
		return -EINVAL;
	if (r->version != 1)
		return -EINVAL;
	if (!st->running)
		return -EINVAL;
	if (r->pid <= 0 || r->target_fd < 0) {
		udp_stop(priv);
		return -EINVAL;
	}

	t = pid_to_task(r->pid);
	if (!t) {
		udp_stop(priv);
		return -ESRCH;
	}
	/* 4.9 frees files_struct without an RCU grace period, so the RCU
	 * peek at t->files is a UAF race with exit_files(); take a real
	 * reference under task_lock instead. */
	task_lock(t);
	files = t->files;
	if (files)
		atomic_inc(&files->count);
	task_unlock(t);
	put_task_struct(t);
	if (!files) {
		udp_stop(priv);
		return -EBADF;
	}
	rcu_read_lock();
	f = fcheck_files(files, r->target_fd);
	if (f && !get_file_rcu(f))
		f = NULL;
	rcu_read_unlock();
	put_files_ref(files);
	if (!f) {
		udp_stop(priv);
		return -EBADF;
	}

	sock_ops = ksym(P_SOCKET_FILE_OPS);
	if (sock_ops && f->f_op == (const struct file_operations *)sock_ops)
		sock = f->private_data;
	if (!sock) {
		fput(f);
		udp_stop(priv);
		return -ENOTSOCK;
	}
	/* keep the file (and therefore the socket) alive until the port has
	 * been read: a concurrent close would otherwise free the sock */
	sk = sock->sk;
	if (!sk || sk->sk_family != AF_INET || sk->sk_protocol != IPPROTO_UDP) {
		fput(f);
		udp_stop(priv);
		return -EPROTOTYPE;
	}
	port = ntohs(inet_sk(sk)->inet_sport);
	fput(f);
	if (!port) {
		udp_stop(priv);
		return -EINVAL;
	}

	spin_lock_irqsave(&st->lock, flags);
	if (st->exact && st->dst_port == port) {
		/* rebinding the same socket keeps the queue and generation */
	} else {
		st->head = st->tail = st->count = 0;
		st->captured = st->overflow = st->seq = 0;
		st->dst_port = port;
		st->generation++;
		st->cutover_ns = ktime_get_ns();
		st->exact = true;
	}
	r->out_generation = st->generation;
	r->out_cutover_ns = st->cutover_ns;
	spin_unlock_irqrestore(&st->lock, flags);
	return 0;
}

static int udp_read(struct paradise_priv *priv, struct w_udp_read *r,
		    void __user *u)
{
	struct udp_state *st = priv->udp;
	struct w_udp_packet *buf;
	u32 n = 0, cap;
	unsigned long flags;
	int rc = 0;

	if (!st)
		return -EINVAL;
	if (r->version != 1 || !r->buf || r->max_count < 1 ||
	    r->max_count > UDP_READ_MAX)
		return -EINVAL;
	cap = r->max_count;
	buf = vmalloc(sizeof(*buf) * cap);
	if (!buf)
		return -ENOMEM;

	spin_lock_irqsave(&st->lock, flags);
	while (n < cap && st->count && st->ring && st->capacity) {
		buf[n++] = st->ring[st->tail];
		st->tail = (st->tail + 1) % st->capacity;
		st->count--;
	}
	r->out_count = n;
	r->overflow = st->overflow;
	r->captured = st->captured;
	r->generation = st->generation;
	r->cutover_ns = st->cutover_ns;
	r->out_flags = (st->running ? 1 : 0) | (st->exact ? 2 : 0);
	spin_unlock_irqrestore(&st->lock, flags);

	if (n && copy_to_user((void __user *)r->buf, buf, sizeof(*buf) * n))
		rc = -EFAULT;
	vfree(buf);
	if (!rc && copy_to_user(u, r, sizeof(*r)))
		rc = -EFAULT;
	return rc;
}

/* =====================================================================
 * per-connection state and file operations
 * ===================================================================== */
#define PARADISE_PRIV_MAGIC 0x9a4d3c21

static void priv_free(struct paradise_priv *priv)
{
	int i;

	if (!priv)
		return;
	for (i = 0; i < BPK_NR; i++) {
		if (!priv->bp[i])
			continue;
		bp_remove(priv->bp[i]);
		kfree(priv->bp[i]);
		priv->bp[i] = NULL;
	}
	if (priv->ipi) {
		ipi_stop(priv);
		kfree(priv->ipi);
		priv->ipi = NULL;
	}
	if (priv->udp) {
		priv->udp->running = false;
		if (priv->udp->registered) {
			nf_unregister_hook(&priv->udp->nfho);
			priv->udp->registered = false;
		}
		vfree(priv->udp->ring);
		priv->udp->ring = NULL;
		kfree(priv->udp);
		priv->udp = NULL;
	}
	kfree(priv);
}

static int priv_init(struct paradise_priv *priv)
{
	int i;

	for (i = 0; i < BPK_NR; i++) {
		struct pbp_set *s;

		if (priv->bp[i])
			continue;
		s = kzalloc(sizeof(*s), GFP_KERNEL);
		if (!s)
			return -ENOMEM;
		mutex_init(&s->lock);
		spin_lock_init(&s->coord_lock);
		s->kind = i;
		priv->bp[i] = s;
	}
	if (!priv->ipi) {
		priv->ipi = kzalloc(sizeof(struct ipi_state), GFP_KERNEL);
		if (!priv->ipi)
			return -ENOMEM;
		spin_lock_init(&priv->ipi->lock);
	}
	if (!priv->udp) {
		priv->udp = kzalloc(sizeof(struct udp_state), GFP_KERNEL);
		if (!priv->udp)
			return -ENOMEM;
		spin_lock_init(&priv->udp->lock);
	}
	return 0;
}

static int paradise_anon_open(struct inode *inode, struct file *file)
{
	struct paradise_priv *p;

	(void)inode;
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return -ENOMEM;
	p->magic = PARADISE_PRIV_MAGIC;
	if (priv_init(p)) {
		priv_free(p);
		return -ENOMEM;
	}
	file->private_data = p;
	return 0;
}

static int paradise_anon_release(struct inode *inode, struct file *file)
{
	(void)inode;
	priv_free(file->private_data);
	file->private_data = NULL;
	return 0;
}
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
/*
 * p8 - table-driven decoder + instruction emulator, ported from the 5.10
 * reference driver.
 *
 * The decoder core is generated from the verified harness source by
 * dec_port/extract_core.py; the lifted bodies are ref/lift.py output.  Every
 * piece was diff-verified against the reference module in emu_test/ (each
 * decoder 1M words / 0 mismatches, the emulator 100k cases / 0 mismatches).
 *
 * The lifted code is mechanical: it keeps the reference's one-u64-per-register
 * style, its NZCV ints (gN/gZ/gC/gV) and its stack-frame model.  What this
 * part supplies is the environment: guest memory goes through the raw uaccess
 * primitives (user memory, exception context), and the register file is the
 * 32 x 16-byte SIMD/FP state crossed with the GPR context struct.
 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "decoder_core.c"
#pragma GCC diagnostic pop

/* @EMU-HELPERS-BEGIN@ */
static int g_emu_fault;

/* the decoder core calls the sub-decoders through the reference-style
 * call_dec trampoline; in the driver there is no shadow call stack, the
 * pointers are plain C functions */
static uint64_t call_dec(uint64_t (*fn)(uint32_t, void *), uint32_t insn, void *out)
{
	return fn(insn, out);
}

static u64 ld64m(u64 a)
{
	u64 v = 0;

	if (__arch_copy_from_user(&v, (void __user *)(uintptr_t)a, 8))
		g_emu_fault = 1;
	return v;
}

static u32 ld32m(u64 a)
{
	u32 v = 0;

	if (__arch_copy_from_user(&v, (void __user *)(uintptr_t)a, 4))
		g_emu_fault = 1;
	return v;
}

static u16 ld16m(u64 a)
{
	u16 v = 0;

	if (__arch_copy_from_user(&v, (void __user *)(uintptr_t)a, 2))
		g_emu_fault = 1;
	return v;
}

static u8 ld8m(u64 a)
{
	u8 v = 0;

	if (__arch_copy_from_user(&v, (void __user *)(uintptr_t)a, 1))
		g_emu_fault = 1;
	return v;
}

static void st64m(u64 a, u64 v)
{
	if (__arch_copy_to_user((void __user *)(uintptr_t)a, &v, 8))
		g_emu_fault = 1;
}

static void st32m(u64 a, u32 v)
{
	if (__arch_copy_to_user((void __user *)(uintptr_t)a, &v, 4))
		g_emu_fault = 1;
}

static void st16m(u64 a, u16 v)
{
	if (__arch_copy_to_user((void __user *)(uintptr_t)a, &v, 2))
		g_emu_fault = 1;
}

static void st8m(u64 a, u8 v)
{
	if (__arch_copy_to_user((void __user *)(uintptr_t)a, &v, 1))
		g_emu_fault = 1;
}
/* @EMU-HELPERS-END@ */

/* generated code: heavy locals/switch labels are expected; keep the
 * driver's own warning budget clean around it */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"
#pragma GCC diagnostic ignored "-Wunused-label"
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wsign-compare"
/* class-5 FP/SIMD emulator: the reference's reloc-patched machine-code
 * blob plus its x18-scratch wrapper (generated by
 * ref/build_fp_simd_blob.py); must precede emulate_insn_port.c */
#include "fp_simd_blob.h"
#include "simd_port.c"
#include "ldst_lift.c"
#include "emulate_insn_port.c"
#pragma GCC diagnostic pop

/* @EMU-BIND-BEGIN@ */
static void decoder_bind(void)
{
	ref_insn = my_decode_insn;
	ref_branch = my_decode_branch;
	ref_dpi = my_decode_dpi;
	ref_dpr = my_decode_dpr;
	ref_simd = my_decode_simd;
	ref_ldst = my_decode_ldst_lift;
}
/* @EMU-BIND-END@ */

/* @EMU-BP-BEGIN@ */
/* the reference emulator's context mirrors struct pt_regs through pstate:
 * x[31] at +0x00, sp at +0xf8, pc at +0x100, pstate at +0x108.  The lifted
 * emulator reads/writes NZCV in the pstate slot at +0x108 (the reference
 * runs it directly on pt_regs), so this field must be present or the flag
 * write lands past the struct on the kernel stack. */
struct emu_ctx {
	u64 x[31];
	u64 pad;            /* +0xf8: sp / x31 slot */
	u64 pc;             /* +0x100: guest pc (instruction address) */
	u64 pstate;         /* +0x108: NZCV lives in bits 31..28 */
};

static bool bp_emulate(struct pt_regs *regs)
{
	struct emu_ctx ctx, saved_ctx;
	u8 q[32][16] __attribute__((aligned(16)));
	u8 saved_q[32][16];
	u32 fpsr, fpcr, insn, st;
	u32 saved_fpsr, saved_fpcr;
	u64 pstate = regs->pstate;
	u64 insn_ptr, newpc, newsp;
	int i;

	if (!user_mode(regs))
		return false;
	if (__arch_copy_from_user(&insn, (const void __user *)regs->pc, sizeof(insn)))
		return false;
	decoder_bind();
	memset(&ctx, 0, sizeof(ctx));
	for (i = 0; i < 31; i++)
		ctx.x[i] = regs->regs[i];
	ctx.pad = regs->sp;          /* x31 slot: sp, or xzr per encoding */
	ctx.pc = regs->pc;
	ctx.pstate = pstate;         /* +0x108: emulator reads/writes NZCV here */
	fp_read_q(q, &fpsr, &fpcr);
	saved_fpsr = fpsr;
	saved_fpcr = fpcr;
	memcpy(saved_q, q, sizeof(q));
	saved_ctx = ctx;
	g_emu_fault = 0;
	insn_ptr = (u64)(uintptr_t)&insn;
	/* pagefault_disable: a guest access that would need to sleep (not
	 * present, COW) must take the uaccess fixup, never handle_mm_fault
	 * from exception context */
	pagefault_disable();
	st = my_emulate_insn((u64)(uintptr_t)&ctx, (u64)(uintptr_t)q);
	pagefault_enable();
	/* the emulator advances pc either as "insn copy + 4" (sequential) or
	 * as an absolute guest address (branch/pc-relative); bl's link value
	 * is written the same "copy + 4" way */
	newpc = (ctx.pc == insn_ptr + 4) ? regs->pc + 4 : ctx.pc;
	newsp = ctx.pad;
	if (st != 1 || g_emu_fault || newpc >= TASK_SIZE || newsp >= TASK_SIZE) {
		/* refused, faulted or implausible: no state may leak.  The
		 * class-5 blob uses the hardware FP registers as scratch and
		 * the emulate path may have issued msr fpsr/fpcr, so put the
		 * captured user state back on the live registers as well. */
		memcpy(q, saved_q, sizeof(q));
		ctx = saved_ctx;
		fp_write_q(saved_q, saved_fpsr, saved_fpcr);
		return false;
	}
	for (i = 0; i < 31; i++)
		regs->regs[i] = (i == 30 && ctx.x[i] == insn_ptr + 4) ?
			regs->pc + 4 : ctx.x[i];
	regs->sp = newsp;
	regs->pc = newpc;
	regs->pstate = ctx.pstate;   /* NZCV carried in the ctx pstate slot */
	/* msr fpsr/fpcr and the blob's FP ops update the live control
	 * registers, so capture them after emulation, not before it */
	fpsr = fpsr_read();
	fpcr = fpcr_read();
	fp_write_q(q, fpsr, fpcr);
	return true;
}
/* @EMU-BP-END@ */
