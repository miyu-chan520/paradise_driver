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
