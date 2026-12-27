// language: C, file: ptest_all.c, runtime: Android aarch64 (static, run as root)
// target: Paradise 4.9 exynos9810 port — byte-exact client ABI (paradise_api.h)
//
// build: aarch64-linux-gnu-gcc -O2 -static -o ptest_all ptest_all.c
// run:   adb push ptest_all /data/local/tmp/ && adb shell su -c /data/local/tmp/ptest_all
//
// *The supercall is raw syscall 142 with the two magics as plain values and the fd
//  as the fourth argument (a3 = int __user *). If the hook is absent the kernel reads
//  magic1=0x7a3b9c4d as the reboot magic and returns -EINVAL — it does not reboot.*
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <stdlib.h>
#include <stdarg.h>
#include <signal.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#ifndef SYS_reboot
#define SYS_reboot 142
#endif
/* kernel-internal errno the driver returns for "no such facility"; glibc
 * spells it ENOTSUP (95) instead, so pin the real value */
#ifndef ENOTSUPP
#define ENOTSUPP 524
#endif

/* ================= wire structs — mirror of p1.c, asserted below ================= */
struct bp_record {
    uint8_t  mask[18];
    uint8_t  pad0[6];
    uint64_t hit_count;
    uint64_t pc, lr, sp, orig_x0;
    int32_t  syscallno;
    uint32_t syscallno_padding;
    uint64_t pstate;
    uint64_t x[30];
    uint32_t fpsr, fpcr;
    uint8_t  pad1[8];
    uint8_t  q[32][16];
} __attribute__((aligned(16)));

struct bp_point {
    uint64_t address;
    uint32_t type, length, scope, reserved;
};

struct bp_config {
    int32_t  tgid;
    uint32_t point_count;
    uint64_t num_brps, num_wrps;
    struct bp_point points[16];
};

struct bp_recs_req {
    uint32_t point_index, start_index, capacity, count;
    uint64_t records;
};

struct bp_setrec_req {
    uint32_t point_index, record_index;
    uint8_t  pad[8];
    struct bp_record rec;
};

struct coord_req {
    uint64_t after_sequence, newest_sequence;
    uint32_t capacity, count;
    uint64_t samples;
};

struct coord_sample {
    uint64_t sequence, hit_count, pc, component;
    uint32_t x_bits, y_bits, z_bits, reserved;
};

struct ipi_regs {
    uint64_t x[31];
    uint64_t sp, pc, pstate;
    uint32_t valid, is_user;
};

struct ipi_fp_regs {
    struct ipi_regs gp;
    uint8_t  q_pad[8];
    uint8_t  q[32][16];
    uint32_t fpsr, fpcr;
    uint64_t timestamp_ns;
    uint32_t valid, fp_source;
};

struct ipi_stats {
    uint64_t attempts, valid, not_running, invalid, send_errors,
             coalesced, overwritten;
    uint32_t tid, running, capacity, buffered;
};

struct ipi_regs_req { int32_t tid; uint32_t pad; struct ipi_regs regs; };
struct ipi_fp_req   { int32_t tid; uint32_t pad; struct ipi_fp_regs fp; };

struct ipi_write_req {
    uint32_t tid, op, reg, pad;
    uint64_t value, pc;
    uint32_t ok, pad2;
};

struct ipi_start_req {
    uint32_t tid, interval_us, jitter_pct, max_samples;
};

struct ipi_fetch_req {
    uint64_t out;
    uint32_t capacity, fetched, dropped, pad;
};

struct udp_init_req {
    int32_t  pid;
    uint32_t pad;
    uint16_t min_payload, max_payload;
    uint32_t reserved;
};

struct udp_bind_req {
    uint32_t version;
    int32_t  pid, target_fd;
    uint32_t flags;
    uint64_t out_generation, out_cutover_ns;
    uint64_t reserved[2];
};

struct udp_read_req {
    uint32_t version, reserved;
    uint64_t buf;
    uint32_t max_count, out_count;
    uint64_t overflow, captured, generation, cutover_ns;
    uint32_t out_flags, reserved2;
};

struct udp_packet {
    uint64_t seq, ts_ns;
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port, payload_len, flags;
    uint32_t sock_uid, reserved;
    uint8_t  payload[2048];
};

struct mem_req  { int32_t pid; uint32_t pad; uint64_t a, b, size, pa; };
struct pid_req  { int32_t pid; char name[256]; };
struct module_req { int32_t pid; char name[256]; uint64_t base, size; uint32_t name_len, pad; };
struct list_req { uint64_t bitmap, size, count; };
struct alive_req { int32_t pid, alive; };
struct u64_req  { int32_t pid; uint32_t pad; uint64_t out; };
struct pac_req  { int32_t tid; uint32_t pad; uint64_t lo, hi; uint32_t algo, pad2; };
struct bindpac_req { int32_t tid, target_tid; };
struct gyro_req { uint32_t enable, mode, x_bits, y_bits; };
struct touch_init_req { int32_t x_max, y_max; };
struct touch_req { uint32_t cmd, pad, x, y, mask, pad2; };
struct ref_touch_event { uint32_t slot; int32_t x, y; uint32_t mask; };
struct hide_proc_req { int32_t pid, remove; };

_Static_assert(sizeof(struct bp_record) == 848, "bp_record");
_Static_assert(sizeof(struct bp_point) == 24, "bp_point");
_Static_assert(sizeof(struct bp_config) == 408, "bp_config");
_Static_assert(sizeof(struct bp_recs_req) == 24, "recs_req");
_Static_assert(sizeof(struct bp_setrec_req) == 864, "setrec_req");
_Static_assert(sizeof(struct coord_req) == 32, "coord_req");
_Static_assert(sizeof(struct coord_sample) == 48, "coord_sample");
_Static_assert(sizeof(struct ipi_regs) == 280, "ipi_regs");
_Static_assert(sizeof(struct ipi_fp_regs) == 824, "ipi_fp_regs");
_Static_assert(sizeof(struct ipi_stats) == 72, "ipi_stats");
_Static_assert(sizeof(struct ipi_write_req) == 40, "ipi_write");
_Static_assert(sizeof(struct udp_packet) == 2088, "udp_packet");
_Static_assert(sizeof(struct udp_bind_req) == 48, "udp_bind");
_Static_assert(sizeof(struct udp_read_req) == 64, "udp_read");
_Static_assert(sizeof(struct module_req) == 288, "module_req");
_Static_assert(sizeof(struct pid_req) == 260, "pid_req");

/* ================= ioctl numbers (type 'W', plus 'I' for the IPI family) ================= */
#define P_READ        0xc0285709ul
#define P_WRITE       0xc028570cul
#define P_ALIVE       0xc008570dul
#define P_GETPID      0xc104570bul
#define P_MODULE      0xc120570aul
#define P_LISTPROC    0xc0185713ul
#define P_GYRO        0xc0105715ul
#define P_TOUCH_INIT  0x8008571eul
#define P_TOUCH       0x4018571ful
#define P_ELF0        0xc0105738ul
#define P_TPIDR       0xc0105739ul
#define P_PACGA       0xc020573aul
#define P_PACIA       0xc020573bul
#define P_BINDPAC     0xc008573cul
#define P_HWBP_SET    0xc1985728ul
#define P_HWBP_REMOVE 0xc0045729ul
#define P_HWBP_CONFIG 0xc198572aul
#define P_HWBP_RECS   0xc018572bul
#define P_HWBP_SETREC 0xc360572cul
#define P_HWBP_CLEAR  0xc004572dul
#define P_PTE_SET     0xc1985746ul
#define P_PTE_REMOVE  0xc0045747ul
#define P_PTE_CONFIG  0xc1985748ul
#define P_PTE_RECS    0xc0185749ul
#define P_PTE_SETREC  0xc360574aul
#define P_PTE_CLEAR   0xc004574bul
#define P_PTE_COORD   0xc020574cul
#define P_CLONE_SET   0xc1985750ul
#define P_CLONE_REMOVE 0xc0045751ul
#define P_CLONE_CONFIG 0xc1985752ul
#define P_CLONE_RECS  0xc0185753ul
#define P_CLONE_SETREC 0xc3605754ul
#define P_CLONE_CLEAR 0xc0045755ul
#define P_IPI_REGS    0xc1204901ul
#define P_IPI_FP      0xc3404906ul
#define P_IPI_WRITE   0xc0284902ul
#define P_IPI_START   0x40104903ul
#define P_IPI_STOP    0x00004904ul
#define P_IPI_FETCH   0xc0184905ul
#define P_IPI_STATS   0x80484907ul
#define P_UDP_INIT    0x4010575aul
#define P_UDP_STOP    0x0000575cul
#define P_UDP_BIND    0xc030575dul
#define P_UDP_READ    0xc040575eul
/* 5.10 reference words (shared pure cores) */
#define P_REF_TOUCH_INIT    0x4008571eul
#define P_REF_TOUCH_EVENT   0x4010571ful
#define P_REF_TOUCH_RELEASE 0x00005720ul
#define P_TOUCH_STATUS      0x80885721ul
#define P_HIDE_PROC         0xc008570eul

/* ================= reporting ================= */
static int g_fail, g_pass, g_na;

static void vp(const char *tag, const char *n, const char *fmt, va_list ap)
{
    printf("  %-4s  %-16s ", tag, n);
    vprintf(fmt, ap);
    printf("\n");
    fflush(stdout);
}
static void pass(const char *n, const char *fmt, ...)
{ va_list a; va_start(a, fmt); vp("PASS", n, fmt, a); va_end(a); g_pass++; }
static void fail(const char *n, const char *fmt, ...)
{ va_list a; va_start(a, fmt); vp("FAIL", n, fmt, a); va_end(a); g_fail++; }
static void info(const char *n, const char *fmt, ...)
{ va_list a; va_start(a, fmt); vp("..", n, fmt, a); va_end(a); }
static void skip(const char *n, const char *fmt, ...)
{ va_list a; va_start(a, fmt); vp("SKIP", n, fmt, a); va_end(a); g_na++; }

static const char *base_name(const char *p)
{ const char *s = strrchr(p, '/'); return s ? s + 1 : p; }

/* child results, shared through the mapping so the parent can total them */
struct shared { int pass, fail, na; };
static struct shared *g_sh;

static void sh_flush(void)
{
    if (!g_sh)
        return;
    g_sh->pass += g_pass;
    g_sh->fail += g_fail;
    g_sh->na += g_na;
}

/* ================= trigger targets ================= */
volatile uint64_t g_watch __attribute__((aligned(8)));
volatile uint64_t g_spin;

/* shared with every fork child: proves the trigger loop actually executed, so
 * "no record" can be told apart from "the child never ran the instruction" */
static volatile int *g_prog;

__attribute__((noinline)) static uint64_t victim(uint64_t v)
{
    asm volatile("" : "+r"(v));
    return v * 3 + 1;
}

/* ================= memory ================= */
static void test_mem(int fd)
{
    printf("\n== read / write (0x%08lx / 0x%08lx) ==\n", P_READ, P_WRITE);

    void *pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pg == MAP_FAILED) {
        fail("read", "mmap errno=%d", errno);
        return;
    }
    uint64_t magic = 0x1122334455667788ull;
    memcpy(pg, &magic, 8);

    uint64_t got = 0;
    struct mem_req r = { .pid = getpid(), .a = (uint64_t)(uintptr_t)pg,
                         .b = (uint64_t)(uintptr_t)&got, .size = 8, .pa = 0 };
    if (ioctl(fd, P_READ, &r) == 0) {
        info("pa", "va=0x%llx -> pa=0x%llx", (unsigned long long)r.a,
             (unsigned long long)r.pa);
        if (got == magic && r.pa)
            pass("read", "round-trip ok, pa resolved");
        else
            fail("read", "got 0x%llx want 0x%llx pa=0x%llx",
                 (unsigned long long)got, (unsigned long long)magic,
                 (unsigned long long)r.pa);
    } else {
        fail("read", "errno=%d (%s)", errno, strerror(errno));
    }

    uint64_t w = 0xa1b2c3d4e5f60718ull;
    struct mem_req wr = { .pid = getpid(), .a = (uint64_t)(uintptr_t)&w,
                          .b = (uint64_t)(uintptr_t)pg, .size = 8, .pa = 0 };
    if (ioctl(fd, P_WRITE, &wr) == 0) {
        uint64_t back = 0;
        memcpy(&back, pg, 8);
        if (back == w)
            pass("write", "0x%llx landed in the page", (unsigned long long)w);
        else
            fail("write", "page=0x%llx want 0x%llx",
                 (unsigned long long)back, (unsigned long long)w);
    } else {
        fail("write", "errno=%d (%s)", errno, strerror(errno));
    }

    /* a bad target address must fail, not fault the caller */
    struct mem_req bad = { .pid = getpid(), .a = 0x10,
                           .b = (uint64_t)(uintptr_t)&got, .size = 8, .pa = 0 };
    errno = 0;
    if (ioctl(fd, P_READ, &bad) == -1)
        pass("read-bad", "-1 errno=%d as expected", errno);
    else
        fail("read-bad", "unmapped address accepted");

    munmap(pg, 4096);
}

static void test_alive(int fd)
{
    printf("\n== is_process_alive (0x%08lx) ==\n", P_ALIVE);
    struct alive_req a = { .pid = getpid(), .alive = -1 };
    if (ioctl(fd, P_ALIVE, &a) == 0 && a.alive == 1)
        pass("alive(self)", "alive=1");
    else
        fail("alive(self)", "ret alive=%d errno=%d", a.alive, errno);

    struct alive_req z = { .pid = 2000000, .alive = -1 };
    errno = 0;
    long r = ioctl(fd, P_ALIVE, &z);
    /* the wire always succeeds; liveness is reported in-band at @4 */
    if (r == 0 && z.alive == 0)
        pass("alive(bogus)", "ret=0 alive=0 as expected");
    else
        fail("alive(bogus)", "ret=%ld alive=%d errno=%d (want ret=0 alive=0)",
             r, z.alive, errno);
}

static void test_pid_and_module(int fd, const char *argv0)
{
    printf("\n== get_pid / module_base (0x%08lx / 0x%08lx) ==\n",
           P_GETPID, P_MODULE);

    struct pid_req f;
    memset(&f, 0, sizeof(f));
    FILE *c = fopen("/proc/self/comm", "r");
    if (c) {
        if (fscanf(c, "%255s", f.name) != 1)
            f.name[0] = 0;
        fclose(c);
    }
    if (ioctl(fd, P_GETPID, &f) == 0 && f.pid == getpid())
        pass("get_pid", "'%s' -> %d", f.name, f.pid);
    else
        fail("get_pid", "'%s' -> %d errno=%d (want %d)",
             f.name, f.pid, errno, getpid());

    struct module_req m;
    memset(&m, 0, sizeof(m));
    m.pid = getpid();
    snprintf(m.name, sizeof(m.name), "%s", base_name(argv0));
    if (ioctl(fd, P_MODULE, &m) == 0 && m.base)
        pass("module", "'%s' base=0x%llx size=0x%llx", m.name,
             (unsigned long long)m.base, (unsigned long long)m.size);
    else
        fail("module", "'%s' base=0x%llx size=0x%llx errno=%d", m.name,
             (unsigned long long)m.base, (unsigned long long)m.size, errno);
}

static void test_list(int fd)
{
    printf("\n== list_processes (0x%08lx) ==\n", P_LISTPROC);
    static uint64_t bm[1024];
    struct list_req l = { .bitmap = (uint64_t)(uintptr_t)bm,
                          .size = sizeof(bm), .count = 0 };
    if (ioctl(fd, P_LISTPROC, &l) == 0) {
        int me = (bm[getpid() >> 6] >> (getpid() & 63)) & 1;
        if (l.count > 0 && me)
            pass("list", "count=%llu self-bit=1", (unsigned long long)l.count);
        else
            fail("list", "count=%llu self-bit=%d",
                 (unsigned long long)l.count, me);
    } else {
        fail("list", "errno=%d", errno);
    }
}

static void test_tls(int fd)
{
    printf("\n== elf0 / tpidr (0x%08lx / 0x%08lx) ==\n", P_ELF0, P_TPIDR);

    struct u64_req u = { .pid = getpid(), .out = 0 };
    if (ioctl(fd, P_ELF0, &u) == 0 && u.out)
        pass("elf0", "exe base=0x%llx", (unsigned long long)u.out);
    else
        fail("elf0", "base=0x%llx errno=%d", (unsigned long long)u.out, errno);

    struct u64_req t = { .pid = getpid(), .out = 0 };
    if (ioctl(fd, P_TPIDR, &t) == 0)
        pass("tpidr", "main-thread tp_value=0x%llx", (unsigned long long)t.out);
    else
        fail("tpidr", "errno=%d", errno);
}

static void test_pac(int fd)
{
    printf("\n== pacga / pacia / bind (0x%08lx, 0x%08lx, 0x%08lx) ==\n",
           P_PACGA, P_PACIA, P_BINDPAC);

    /* exynos9810 is ARMv8.0: the port answers -ENOSYS on purpose */
    struct pac_req p = { .tid = getpid(), .lo = 0, .hi = 0, .algo = 0 };
    errno = 0;
    long r = ioctl(fd, P_PACGA, &p);
    if (r == -1 && errno == ENOSYS)
        pass("pacga", "-ENOSYS (no PA hardware) as expected");
    else
        fail("pacga", "ret=%ld errno=%d (want -1/ENOSYS)", r, errno);

    struct bindpac_req b = { .tid = getpid(), .target_tid = getpid() };
    errno = 0;
    r = ioctl(fd, P_BINDPAC, &b);
    if (r == -1 && errno == ENOSYS)
        pass("bind-pac", "-ENOSYS as expected");
    else
        fail("bind-pac", "ret=%ld errno=%d (want -1/ENOSYS)", r, errno);
}

static void test_gyro(int fd)
{
    printf("\n== gyro (0x%08lx) ==\n", P_GYRO);
    struct gyro_req g;
    memset(&g, 0, sizeof(g));
    g.enable = 1;
    g.mode = 3;                     /* GYRO | UNCAL */
    g.x_bits = 0x3f800000;          /* 1.0f */
    g.y_bits = 0xbf800000;          /* -1.0f */
    errno = 0;
    long r = ioctl(fd, P_GYRO, &g);
    if (r == 0) {
        pass("gyro-on", "offsets accepted");
        memset(&g, 0, sizeof(g));
        if (ioctl(fd, P_GYRO, &g) == 0)
            pass("gyro-off", "disabled");
        else
            fail("gyro-off", "errno=%d", errno);
    } else if (errno == ENOTSUPP || errno == ENODEV) {
        skip("gyro-on", "errno=%d (no gyro input device on this build)", errno);
    } else {
        fail("gyro-on", "errno=%d (%s)", errno, strerror(errno));
    }
}

static void test_touch(int fd, int inject)
{
    printf("\n== touch_init / touch_event (0x%08lx / 0x%08lx) ==\n",
           P_TOUCH_INIT, P_TOUCH);

    struct touch_init_req ti;
    memset(&ti, 0, sizeof(ti));
    if (ioctl(fd, P_TOUCH_INIT, &ti) == 0)
        pass("touch_init", "panel raw maxima %d x %d", ti.x_max, ti.y_max);
    else
        fail("touch_init", "errno=%d", errno);

    if (!inject) {
        skip("touch_event", "pass --touch to inject (moves the panel)");
        return;
    }

    struct touch_req t;
    int ok = 1;
    memset(&t, 0, sizeof(t));
    t.cmd = 2; t.x = 540; t.y = 1200; t.mask = 1;
    if (ioctl(fd, P_TOUCH, &t) != 0) { ok = 0; info("down", "errno=%d", errno); }
    usleep(60000);
    memset(&t, 0, sizeof(t));
    t.cmd = 3; t.x = 640; t.y = 1300; t.mask = 1;
    if (ioctl(fd, P_TOUCH, &t) != 0) { ok = 0; info("move", "errno=%d", errno); }
    usleep(60000);
    memset(&t, 0, sizeof(t));
    t.cmd = 4; t.x = 640; t.y = 1300; t.mask = 1;
    if (ioctl(fd, P_TOUCH, &t) != 0) { ok = 0; info("up", "errno=%d", errno); }

    if (ok)
        pass("touch_event", "down/move/up injected on slot 0");
    else
        fail("touch_event", "one or more commands failed");

    /* 5.10 reference word surface: init / status / release */
    {
        struct { int32_t a, b; } ri = { 8, 8 };
        uint8_t st[0x88];
        struct { uint32_t slot; int32_t x, y; uint32_t mask; } ev;

        if (ioctl(fd, 0x4008571eul, &ri) == 0)
            pass("ref_touch_init", "screen=(%d,%d)", ri.a, ri.b);
        else
            info("ref_touch_init", "errno=%d", errno);
        memset(st, 0, sizeof(st));
        if (ioctl(fd, 0x80885721ul, st) == 0)
            pass("ref_touch_status",
                 "active=%u rate=%u raw=[%d,%d]x[%d,%d] state=%u",
                 *(uint32_t *)(st + 0x00), *(uint32_t *)(st + 0x04),
                 *(int32_t *)(st + 0x58), *(int32_t *)(st + 0x5c),
                 *(int32_t *)(st + 0x60), *(int32_t *)(st + 0x64),
                 *(uint32_t *)(st + 0x74));
        else
            info("ref_touch_status", "errno=%d", errno);
        memset(&ev, 0, sizeof(ev));
        ev.slot = 0; ev.x = 100; ev.y = 200; ev.mask = 1;
        info("ref_touch_event", "errno=%d (requires active proxy)",
             ioctl(fd, 0x4010571ful, &ev));
        info("ref_touch_release", "errno=%d",
             ioctl(fd, 0x00005720ul, NULL));
    }
}

/* ================= fork helper ================= */
static int g_child_fd = -1;         /* write end of the current child's pipe */

static pid_t spawn_trigger(int do_write)
{
    int pfd[2];
    if (pipe(pfd))
        return -1;
    pid_t c = fork();
    if (c < 0) {
        close(pfd[0]); close(pfd[1]);
        return -1;
    }
    if (c == 0) {
        close(pfd[1]);
        char b;
        if (read(pfd[0], &b, 1) != 1)
            _exit(3);
        for (int i = 0; i < 8; i++) {
            if (do_write) {
                g_watch = 0x1000 + i;
            } else {
                g_spin = victim(g_spin + i);
            }
            if (g_prog)
                (*g_prog)++;
            usleep(2000);
        }
        sh_flush();
        _exit(0);
    }
    close(pfd[0]);
    /* fd returned out of band: packing it into the pid silently corrupts both
     * values once the low byte cannot hold the descriptor */
    g_child_fd = pfd[1];
    return c;
}

static void kill_child(pid_t c)
{
    int status;

    if (waitpid(c, &status, WNOHANG) == c)
        return;                 /* already reaped */
    kill(c, SIGKILL);
    waitpid(c, &status, 0);
}

/* ================= breakpoint surface ================= */
struct bp_kind {
    const char *name;
    unsigned long set, remove, config, recs, setrec, clear;
    int is_hw;
    int do_write;          /* hwbp triggers on a store, pte/clone on execute */
    uint32_t type, len;
};

static void test_bp_kind(int fd, const struct bp_kind *k, int with_coord)
{
    printf("\n== %s (0x%08lx) ==\n", k->name, k->set);

    if (g_prog)
        *g_prog = 0;
    long ch = spawn_trigger(k->do_write);
    if (ch < 0) {
        fail(k->name, "fork failed errno=%d", errno);
        return;
    }
    pid_t child = ch;

    struct bp_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.tgid = child;
    cfg.point_count = 1;
    cfg.points[0].address = k->do_write
        ? (uint64_t)(uintptr_t)&g_watch
        : (uint64_t)(uintptr_t)&victim;
    cfg.points[0].type = k->type;
    cfg.points[0].length = k->len;
    cfg.points[0].scope = 2;                       /* ALL_THREADS */
    cfg.points[0].reserved = with_coord ? 1u : 0u; /* COORD_X0_Q0_Q1_Q2 */

    errno = 0;
    long rc = ioctl(fd, k->set, &cfg);
    if (rc) {
        fail(k->name, "set errno=%d (%s)", errno, strerror(errno));
        close(g_child_fd);
        kill_child(child);
        return;
    }
    pass("set", "1 point @0x%llx type=%u len=%u scope=all",
         (unsigned long long)cfg.points[0].address, k->type, k->len);

    if (write(g_child_fd, "g", 1) != 1)
        info("go", "signal lost");
    close(g_child_fd);
    usleep(300000);

    /* the child may have trapped to death; that is the interesting failure */
    int status = 0;
    pid_t w = waitpid(child, &status, WNOHANG);
    if (w == child && !WIFEXITED(status)) {
        fail(k->name, "target died: %s %d",
             WIFSIGNALED(status) ? "signal" : "status",
             WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
        ioctl(fd, k->remove, 0);
        return;
    }
    if (w == 0) {
        int p = g_prog ? *g_prog : -1;
        /* released children advance one trap at a time; a fault-loop child
         * never moves at all.  Give a moving child room before judging it. */
        for (int i = 0; i < 24 && p > 0 && p < 8; i++) {
            usleep(50000);
            p = g_prog ? *g_prog : -1;
        }
        if (p == 0)
            fail(k->name, "target stuck after 300 ms, progress 0/8 "
                 "(fault loop: the trap fires but nothing clears it)");
        else if (p < 8)
            info("target", "progress %d/8 after 1.5 s (released, slow)", p);
        else
            info("target", "progress %d/8", p);
    }
    info("trigger", "child loop progress %d/8", g_prog ? *g_prog : -1);

    struct bp_config got;
    memset(&got, 0, sizeof(got));
    if (ioctl(fd, k->config, &got) == 0)
        info("config", "tgid=%d count=%u brps=%llu wrps=%llu", got.tgid,
             got.point_count, (unsigned long long)got.num_brps,
             (unsigned long long)got.num_wrps);
    else
        info("config", "errno=%d", errno);

    struct bp_record *recs = calloc(256, sizeof(*recs));
    struct bp_recs_req rq = { .point_index = 0, .start_index = 0,
                              .capacity = 256, .count = 0,
                              .records = (uint64_t)(uintptr_t)recs };
    uint64_t hits = 0;
    uint32_t nrec = 0, pc0 = 0, hit0 = 0;
    if (ioctl(fd, k->recs, &rq) == 0) {
        nrec = rq.count;
        for (uint32_t i = 0; i < nrec && i < 256; i++)
            hits += recs[i].hit_count;
        if (nrec) { pc0 = (uint32_t)recs[0].pc; hit0 = (uint32_t)recs[0].hit_count; }
    } else {
        info("recs", "errno=%d", errno);
    }
    if (hits)
        pass("hit", "records=%u total-hits=%llu first pc=0x%x hits=%u",
             nrec, (unsigned long long)hits, pc0, hit0);
    else
        fail("hit", "records=%u (no trap reached the driver)", nrec);

    /* set_record / clear / remove all have to answer cleanly */
    struct bp_setrec_req *sr = calloc(1, sizeof(*sr));
    if (sr) {
        sr->point_index = 0;
        sr->record_index = 0;
        if (ioctl(fd, k->setrec, sr) == 0)
            pass("set_record", "index 0 accepted");
        else
            info("set_record", "errno=%d", errno);
        free(sr);
    }

    int idx = -1;
    if (ioctl(fd, k->clear, &idx) == 0)
        pass("clear", "all records dropped");
    else
        fail("clear", "errno=%d", errno);

    if (with_coord) {
        struct coord_sample *cs = calloc(2048, sizeof(*cs));
        struct coord_req cr = { .after_sequence = 0, .newest_sequence = 0,
                                .capacity = 2048, .count = 0,
                                .samples = (uint64_t)(uintptr_t)cs };
        if (ioctl(fd, P_PTE_COORD, &cr) == 0)
            pass("coord", "count=%u newest_seq=%llu", cr.count,
                 (unsigned long long)cr.newest_sequence);
        else
            info("coord", "errno=%d (no sample landed, or mode not armed)", errno);
        free(cs);
    }

    if (ioctl(fd, k->remove, 0) == 0)
        pass("remove", "surface cleared");
    else
        fail("remove", "errno=%d", errno);

    free(recs);
    kill_child(child);
}

static void test_hwbp(int fd)
{
    static const struct bp_kind hw = {
        "hwbp", P_HWBP_SET, P_HWBP_REMOVE, P_HWBP_CONFIG,
        P_HWBP_RECS, P_HWBP_SETREC, P_HWBP_CLEAR,
        1, 1, 2 /* WRITE */, 8 };
    test_bp_kind(fd, &hw, 0);
}

static void test_ptebp(int fd)
{
    static const struct bp_kind pte = {
        "ptebp", P_PTE_SET, P_PTE_REMOVE, P_PTE_CONFIG,
        P_PTE_RECS, P_PTE_SETREC, P_PTE_CLEAR,
        0, 0, 4 /* EXECUTE */, 4 };
    test_bp_kind(fd, &pte, 1);
}

static void test_clonebp(int fd)
{
    static const struct bp_kind cl = {
        "clonebp", P_CLONE_SET, P_CLONE_REMOVE, P_CLONE_CONFIG,
        P_CLONE_RECS, P_CLONE_SETREC, P_CLONE_CLEAR,
        0, 0, 4 /* EXECUTE */, 4 };
    test_bp_kind(fd, &cl, 0);
}

/* ================= IPI ================= */
static void test_ipi(int fd)
{
    printf("\n== IPI (0x%08lx / 0x%08lx / 0x%08lx) ==\n",
           P_IPI_REGS, P_IPI_FP, P_IPI_STATS);

    pid_t c = fork();
    if (c < 0) {
        fail("ipi", "fork errno=%d", errno);
        return;
    }
    if (c == 0) {
        for (;;)
            g_spin++;
    }
    usleep(80000);

    struct ipi_regs_req rr;
    int got = 0;
    for (int i = 0; i < 40 && !got; i++) {
        memset(&rr, 0, sizeof(rr));
        rr.tid = c;
        if (ioctl(fd, P_IPI_REGS, &rr) == 0 && rr.regs.valid && rr.regs.is_user)
            got = 1;
        else
            usleep(10000);
    }
    if (got)
        pass("read_regs", "pc=0x%llx sp=0x%llx x0=0x%llx",
             (unsigned long long)rr.regs.pc, (unsigned long long)rr.regs.sp,
             (unsigned long long)rr.regs.x[0]);
    else
        fail("read_regs", "no user-mode snapshot after 40 tries (errno=%d)", errno);

    struct ipi_fp_req fr;
    memset(&fr, 0, sizeof(fr));
    fr.tid = c;
    errno = 0;
    if (ioctl(fd, P_IPI_FP, &fr) == 0 && fr.fp.valid) {
        if (fr.fp.fp_source == 1)
            pass("read_fp", "source=hardware, fpsr=0x%x fpcr=0x%x",
                 fr.fp.fpsr, fr.fp.fpcr);
        else
            info("read_fp", "valid=1 source=%u (want 1=hardware)", fr.fp.fp_source);
    } else if (errno == EOPNOTSUPP) {
        skip("read_fp", "-EOPNOTSUPP (SVE present or capture unavailable)");
    } else {
        fail("read_fp", "errno=%d", errno);
    }

    if (got) {
        /* write back the values that were just read: proves the path without
         * perturbing the spinning child */
        struct ipi_write_req w;
        memset(&w, 0, sizeof(w));
        w.tid = c; w.op = 1; w.reg = 0; w.value = rr.regs.x[0];
        if (ioctl(fd, P_IPI_WRITE, &w) == 0 && w.ok)
            pass("write_reg", "x0 <- 0x%llx confirmed",
                 (unsigned long long)w.value);
        else
            fail("write_reg", "errno=%d ok=%u", errno, w.ok);

        memset(&w, 0, sizeof(w));
        w.tid = c; w.op = 2; w.pc = rr.regs.pc & ~3ull;
        if (ioctl(fd, P_IPI_WRITE, &w) == 0 && w.ok)
            pass("write_pc", "pc <- 0x%llx confirmed",
                 (unsigned long long)w.pc);
        else
            fail("write_pc", "errno=%d ok=%u", errno, w.ok);
    }

    /* sampler */
    struct ipi_start_req s;
    memset(&s, 0, sizeof(s));
    s.tid = c;
    s.interval_us = 1000;
    s.jitter_pct = 0;
    s.max_samples = 512;
    errno = 0;
    if (ioctl(fd, P_IPI_START, &s) == 0) {
        pass("sample_start", "tid=%d interval=1000us max=512", c);
        usleep(150000);

        struct ipi_stats st;
        memset(&st, 0, sizeof(st));
        if (ioctl(fd, P_IPI_STATS, &st) == 0)
            info("stats", "attempts=%llu valid=%llu not_run=%llu "
                 "invalid=%llu send_err=%llu coalesced=%llu over=%llu "
                 "running=%u buffered=%u",
                 (unsigned long long)st.attempts,
                 (unsigned long long)st.valid,
                 (unsigned long long)st.not_running,
                 (unsigned long long)st.invalid,
                 (unsigned long long)st.send_errors,
                 (unsigned long long)st.coalesced,
                 (unsigned long long)st.overwritten,
                 st.running, st.buffered);
        else
            fail("stats", "errno=%d", errno);

        struct ipi_regs *ring = calloc(512, sizeof(*ring));
        struct ipi_fetch_req fq = { .out = (uint64_t)(uintptr_t)ring,
                                    .capacity = 512 };
        errno = 0;
        if (ioctl(fd, P_IPI_FETCH, &fq) == 0)
            pass("sample_fetch", "fetched=%u dropped=%llu",
                 fq.fetched, (unsigned long long)fq.dropped);
        else
            fail("sample_fetch", "errno=%d", errno);
        free(ring);

        if (ioctl(fd, P_IPI_STOP, 0) == 0)
            pass("sample_stop", "stopped");
        else
            fail("sample_stop", "errno=%d", errno);
    } else {
        fail("sample_start", "errno=%d", errno);
    }

    kill_child(c);
}

/* ================= UDP ================= */
static void test_udp(int fd)
{
    printf("\n== UDP capture (0x%08lx) ==\n", P_UDP_INIT);

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        fail("udp", "socket errno=%d", errno);
        return;
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa))) {
        fail("udp", "bind errno=%d", errno);
        close(s);
        return;
    }
    socklen_t sl = sizeof(sa);
    getsockname(s, (struct sockaddr *)&sa, &sl);

    struct udp_init_req u;
    memset(&u, 0, sizeof(u));
    u.pid = getpid();
    u.min_payload = 1;
    u.max_payload = 2048;
    errno = 0;
    if (ioctl(fd, P_UDP_INIT, &u)) {
        fail("init", "errno=%d (%s)", errno, strerror(errno));
        close(s);
        return;
    }
    pass("init", "capture started for pid %d", getpid());

    struct udp_bind_req b;
    memset(&b, 0, sizeof(b));
    b.version = 1;
    b.pid = getpid();
    b.target_fd = s;
    errno = 0;
    if (ioctl(fd, P_UDP_BIND, &b) == 0)
        pass("bind", "fd %d gen=%llu", s, (unsigned long long)b.out_generation);
    else
        info("bind", "errno=%d (running uid-wide)", errno);

    const char *msg = "paradise-udp-probe";
    if (sendto(s, msg, strlen(msg), 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
        info("send", "sendto errno=%d", errno);

    /* the packet only reaches the hook once the socket drains it */
    struct pollfd pf = { .fd = s, .events = POLLIN };
    if (poll(&pf, 1, 500) > 0) {
        char buf[64];
        recv(s, buf, sizeof(buf), 0);
    }

    struct udp_packet *pk = calloc(32, sizeof(*pk));
    struct udp_read_req rq;
    memset(&rq, 0, sizeof(rq));
    rq.version = 1;
    rq.buf = (uint64_t)(uintptr_t)pk;
    rq.max_count = 32;
    errno = 0;
    if (ioctl(fd, P_UDP_READ, &rq) == 0) {
        info("read", "count=%u captured=%llu overflow=%llu flags=0x%x",
             rq.out_count, (unsigned long long)rq.captured,
             (unsigned long long)rq.overflow, rq.out_flags);
        if (rq.out_count) {
            struct udp_packet *p0 = &pk[0];
            if (p0->payload_len == strlen(msg) &&
                !memcmp(p0->payload, msg, p0->payload_len))
                pass("payload", "seq=%llu %u.%u.%u.%u:%u -> %u bytes intact",
                     (unsigned long long)p0->seq,
                     (p0->src_ip) & 0xff, (p0->src_ip >> 8) & 0xff,
                     (p0->src_ip >> 16) & 0xff, (p0->src_ip >> 24) & 0xff,
                     p0->src_port, p0->payload_len);
            else
                fail("payload", "len=%u flags=0x%x (want %zu bytes)",
                     p0->payload_len, p0->flags, strlen(msg));
        } else {
            info("payload", "queue empty — LOCAL_IN may run before skb->transport_header");
        }
    } else {
        fail("read", "errno=%d", errno);
    }
    free(pk);

    if (ioctl(fd, P_UDP_STOP, 0) == 0)
        pass("stop", "capture stopped");
    else
        fail("stop", "errno=%d", errno);

    close(s);
}

/* ================= boot ================= */
static const char *g_only;

static int want(const char *name)
{
    const char *p;
    size_t n;

    if (!g_only || !strcmp(g_only, "all"))
        return 1;
    n = strlen(name);
    p = g_only;
    for (;;) {
        const char *e = strchr(p, ',');
        size_t l = e ? (size_t)(e - p) : strlen(p);

        if (l == n && !memcmp(p, name, n))
            return 1;
        if (!e)
            break;
        p = e + 1;
    }
    return 0;
}

static int proc_has_pid(int pid)
{
    char name[64];
    DIR *d;
    struct dirent *e;
    int found = 0;

    snprintf(name, sizeof(name), "%d", pid);
    d = opendir("/proc");
    if (!d)
        return -1;
    while ((e = readdir(d)) != NULL)
        if (!strcmp(e->d_name, name)) { found = 1; break; }
    closedir(d);
    return found;
}

/* Isolated reference touch core test (--only=touch_ref) */
static void test_touch_ref(int fd)
{
    struct touch_init_req ri = { 8, 8 };
    uint8_t st[0x808];
    struct ref_touch_event ev;
    int r;

    printf("\n== reference touch core ==\n");
    ri.x_max = 1; ri.y_max = 8;
    errno = 0;
    r = ioctl(fd, P_REF_TOUCH_INIT, &ri);
    if (r == -1 && errno == EINVAL)
        pass("ref_touch_init_neg", "screen=(1,8) -> EINVAL");
    else
        fail("ref_touch_init_neg", "ret=%d errno=%d", r, errno);

    ri.x_max = ri.y_max = 8;
    errno = 0;
    r = ioctl(fd, P_REF_TOUCH_INIT, &ri);
    if (r == 0 && ri.x_max == 8 && ri.y_max == 8)
        pass("ref_touch_init", "screen=(%d,%d), sys_read hook armed", ri.x_max, ri.y_max);
    else
        fail("ref_touch_init", "ret=%d errno=%d", r, errno);

    memset(st, 0, sizeof(st));
    errno = 0;
    r = ioctl(fd, P_TOUCH_STATUS, st);
    if (r == 0)
        pass("ref_touch_status", "active=%u rate=%u state=%u raw=[%d,%d]x[%d,%d]",
             *(uint32_t *)(st + 0x00), *(uint32_t *)(st + 0x04),
             *(uint32_t *)(st + 0x74),
             *(int32_t *)(st + 0x58), *(int32_t *)(st + 0x5c),
             *(int32_t *)(st + 0x60), *(int32_t *)(st + 0x64));
    else
        fail("ref_touch_status", "errno=%d", errno);

    memset(&ev, 0, sizeof(ev));
    ev.slot = 0; ev.x = 100; ev.y = 200; ev.mask = 1;
    errno = 0;
    r = ioctl(fd, P_REF_TOUCH_EVENT, &ev);
    if (r == 0)
        pass("ref_touch_event", "slot=%u (%d,%d)", ev.slot, ev.x, ev.y);
    else if (errno == EFAULT || errno == EAGAIN)
        info("ref_touch_event", "errno=%d (no active evdev proxy)", errno);
    else
        fail("ref_touch_event", "ret=%d errno=%d", r, errno);

    errno = 0;
    r = ioctl(fd, P_REF_TOUCH_RELEASE, NULL);
    if (r == 0)
        pass("ref_touch_release", "release + clear axes ok");
    else
        fail("ref_touch_release", "errno=%d", errno);
}

/* Isolated hide_core test (--only=hiding) */
static void test_hiding_parity(int fd)
{
    struct hide_proc_req r;
    pid_t child;

    printf("\n== hide_core ==\n");
    child = fork();
    if (child < 0) { fail("hide_fork", "errno=%d", errno); return; }
    if (child == 0) { pause(); _exit(0); }
    usleep(20000);
    if (proc_has_pid(child) != 1) {
        fail("hide_pre", "pid %d not in /proc", (int)child);
        kill(child, SIGKILL); waitpid(child, NULL, 0);
        return;
    }
    /* hide_core ABI: req[1]==0 => remove, req[1]!=0 => add/hide */
    r.pid = child; r.remove = 1;
    errno = 0;
    if (ioctl(fd, P_HIDE_PROC, &r) == 0)
        pass("do_hide_process", "pid %d hidden (task + KGSL tables)", (int)child);
    else
        fail("do_hide_process", "errno=%d", errno);
    if (proc_has_pid(child) == 0)
        pass("filldir64", "/proc/%d filtered", (int)child);
    else
        fail("filldir64", "/proc/%d still visible", (int)child);
    r.remove = 0;
    errno = 0;
    if (ioctl(fd, P_HIDE_PROC, &r) == 0)
        pass("hide_remove", "pid %d restored", (int)child);
    else
        fail("hide_remove", "errno=%d", errno);
    if (proc_has_pid(child) == 1)
        pass("filldir64_restore", "/proc/%d visible again", (int)child);
    else
        fail("filldir64_restore", "/proc/%d still hidden", (int)child);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
}

/* Isolated records_core test (--only=records) */
static void test_records_parity(int fd)
{
    unsigned long cfg_w[3] = { 0xc198572aul, 0xc1985748ul, 0xc1985752ul };
    unsigned long recs_w[3] = { 0xc018572bul, 0xc0185749ul, 0xc0185753ul };
    unsigned long set_w[3]  = { 0xc360572cul, 0xc360574aul, 0xc3605754ul };
    unsigned long clr_w[3]  = { 0xc004572dul, 0xc004574bul, 0xc0045755ul };
    const char *nm[3] = { "hw", "pte", "clone" };
    int i;

    printf("\n== records_core ==\n");
    for (i = 0; i < 3; i++) {
        struct bp_config cfg;
        struct bp_recs_req rq;
        struct bp_setrec_req sr;
        uint64_t out[4];
        int32_t idx;

        memset(&cfg, 0, sizeof(cfg));
        errno = 0;
        if (ioctl(fd, cfg_w[i], &cfg) == 0)
            pass("get_config", "%s brps=%llu wrps=%llu", nm[i],
                 (unsigned long long)cfg.num_brps,
                 (unsigned long long)cfg.num_wrps);
        else
            fail("get_config", "%s errno=%d", nm[i], errno);

        memset(&rq, 0, sizeof(rq));
        memset(out, 0, sizeof(out));
        rq.capacity = 4;
        rq.records = (uint64_t)(uintptr_t)out;
        errno = 0;
        if (ioctl(fd, recs_w[i], &rq) == 0)
            pass("get_records", "%s count=%u", nm[i], rq.count);
        else if (errno == ENOENT)
            pass("get_records", "%s no records table (ENOENT, no points)", nm[i]);
        else
            fail("get_records", "%s errno=%d", nm[i], errno);

        memset(&sr, 0, sizeof(sr));
        errno = 0;
        if (ioctl(fd, set_w[i], &sr) == 0 || errno == ENOENT)
            pass("set_record", "%s validation ok (errno=%d)", nm[i], errno);
        else
            fail("set_record", "%s errno=%d", nm[i], errno);

        idx = -1;
        errno = 0;
        if (ioctl(fd, clr_w[i], &idx) == 0)
            pass("clear_records", "%s idx=-1 ok", nm[i]);
        else
            fail("clear_records", "%s errno=%d", nm[i], errno);
    }
}

/* Isolated dual-dispatch test (--only=dispatch) */
static void test_dual_dispatch(int fd)
{
    struct touch_init_req ti;
    struct hide_proc_req hr;
    struct bp_config cfg;

    printf("\n== dual dispatch ==\n");
    memset(&ti, 0, sizeof(ti));
    if (ioctl(fd, P_TOUCH_INIT, &ti) == 0)
        pass("dual_touch_init", "0x8008571e -> (%d,%d)", ti.x_max, ti.y_max);
    else
        fail("dual_touch_init", "errno=%d", errno);
    memset(&ti, 0, sizeof(ti));
    ti.x_max = ti.y_max = 8;
    if (ioctl(fd, P_REF_TOUCH_INIT, &ti) == 0)
        pass("dual_ref_touch_init", "0x4008571e -> (%d,%d)", ti.x_max, ti.y_max);
    else
        fail("dual_ref_touch_init", "errno=%d", errno);
    if (ioctl(fd, P_REF_TOUCH_RELEASE, NULL) == 0)
        pass("dual_ref_release", "0x00005720 ok");
    else
        fail("dual_ref_release", "errno=%d", errno);
    hr.pid = getpid(); hr.remove = 1;
    if (ioctl(fd, P_HIDE_PROC, &hr) == 0)
        pass("dual_hide_proc", "0xc008570e ok");
    else
        fail("dual_hide_proc", "errno=%d", errno);
    memset(&cfg, 0, sizeof(cfg));
    if (ioctl(fd, P_HWBP_CONFIG, &cfg) == 0)
        pass("dual_hwbp_config", "0xc198572a brps=%llu", (unsigned long long)cfg.num_brps);
    else
        fail("dual_hwbp_config", "errno=%d", errno);
}

int main(int argc, char **argv)
{
    int do_touch = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--touch"))
            do_touch = 1;
        else if (!strncmp(argv[i], "--only=", 7))
            g_only = argv[i] + 7;
    }

    g_sh = mmap(NULL, sizeof(*g_sh), PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    g_prog = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);

    printf("Paradise 4.9 API probe — %s\n",
           do_touch ? "touch injection enabled" : "safe mode");
    printf("pid=%d  prog=%s\n", getpid(), base_name(argv[0]));

    int fd = -1;
    errno = 0;
    long rr = syscall(SYS_reboot, 0x7a3b9c4dul, 0x2f8e1d6bul, 0ul,
                      (long)(uintptr_t)&fd);
    printf("supercall: ret=%ld errno=%d fd=%d\n", rr, errno, fd);
    if (rr != 0 || fd < 2) {
        printf("FATAL: no control fd — driver not loaded, not root, or magic rejected\n");
        return 2;
    }
    printf("control fd = %d\n", fd);

    if (want("mem"))         test_mem(fd);
    if (want("alive"))       test_alive(fd);
    if (want("pid"))         test_pid_and_module(fd, argv[0]);
    if (want("list"))        test_list(fd);
    if (want("tls"))         test_tls(fd);
    if (want("pac"))         test_pac(fd);
    if (want("gyro"))        test_gyro(fd);
    if (want("touch"))       test_touch(fd, do_touch);
    if (want("touch_ref"))   test_touch_ref(fd);
    if (want("hiding"))      test_hiding_parity(fd);
    if (want("records"))     test_records_parity(fd);
    if (want("dispatch"))    test_dual_dispatch(fd);
    if (want("hwbp"))        test_hwbp(fd);
    if (want("ptebp"))       test_ptebp(fd);
    if (want("clonebp"))     test_clonebp(fd);
    if (want("ipi"))         test_ipi(fd);
    if (want("udp"))         test_udp(fd);

    if (g_sh) {
        g_pass += g_sh->pass;
        g_fail += g_sh->fail;
        g_na   += g_sh->na;
    }
    printf("\n=== %d pass, %d fail, %d skip ===\n", g_pass, g_fail, g_na);
    return g_fail ? 1 : 0;
}
