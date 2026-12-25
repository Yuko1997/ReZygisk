// SPDX-License-Identifier: GPL-2.0
/* On-device attack harness for the ReZygisk kernel control plane (uapi v2). */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include "rezygisk_ctl_uapi.h"
#include "rezygisk_lifecycle_uapi.h"

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

#define SOCK_PATH "/data/adb/rezygisk/" RZ_CTL_SOCK_NAME
#define STATUS_SENTINEL 0x5a5a5a5au

static int g_verbose;
static int g_anomalies;

struct rz_out {
    int rc;
    int err;
    struct rz_ctl_req req;
};

static void say(const char *fmt, ...) {
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);
}

static void anomaly(const char *fmt, ...) {
    va_list ap;

    g_anomalies++;
    printf("!! ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

static void fault_handler(int sig, siginfo_t *si, void *uc) {
    ucontext_t *u = uc;
    char b[192];
    int n = snprintf(b, sizeof(b), "FAULT sig=%d code=%d addr=%p pc=%p sp=%p\n",
                     sig, si->si_code, si->si_addr,
                     (void *)u->uc_mcontext.pc, (void *)u->uc_mcontext.sp);

    if (n > 0) write(2, b, (size_t)n);
    _exit(77);
}

static int count_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    struct dirent *e;
    int n = 0;

    if (!d) return -1;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        n++;
    }
    closedir(d);
    return n - 1;
}

/* ------------------------------------------------------------------ */
/* control fd transport                                               */
/* ------------------------------------------------------------------ */

static int recv_fd(int sock) {
    char cbuf[CMSG_SPACE(sizeof(int))];
    char byte = 0;
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = cbuf, .msg_controllen = sizeof(cbuf) };
    struct cmsghdr *cm;

    if (recvmsg(sock, &msg, 0) != 1) return -1;
    for (cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            int fd;

            memcpy(&fd, CMSG_DATA(cm), sizeof(fd));
            return fd;
        }
    }
    return -1;
}

static int ctl_connect_sock(void) {
    struct sockaddr_un a;
    int s, fd;

    s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, SOCK_PATH, sizeof(a.sun_path) - 1);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) < 0) {
        int e = errno;

        close(s);
        errno = e;
        return -1;
    }
    fd = recv_fd(s);
    if (fd < 0) errno = EACCES;
    close(s);
    return fd;
}

static void req_init(struct rz_ctl_req *r, uint32_t target, uint32_t cmd,
                     void *buf, uint32_t len) {
    memset(r, 0, sizeof(*r));
    r->magic = RZ_CTL_MAGIC;
    r->version = RZ_CTL_ABI_VERSION;
    r->cmd = cmd;
    r->target = target;
    r->status = (int32_t)STATUS_SENTINEL;
    r->buf_ptr = (uint64_t)(uintptr_t)buf;
    r->buf_len = len;
}

static struct rz_out ctl_do_ex(int fd, unsigned long ioc, struct rz_ctl_req *r,
                               int readback) {
    struct rz_out o;

    memset(&o, 0, sizeof(o));
    errno = 0;
    o.rc = (int)ioctl(fd, ioc, r);
    o.err = errno;
    if (r) {
        if (readback) o.req = *r;
        else o.req.status = (int32_t)STATUS_SENTINEL;
    }
    return o;
}

static struct rz_out ctl_do(int fd, unsigned long ioc, struct rz_ctl_req *r) {
    return ctl_do_ex(fd, ioc, r, 1);
}

static int ctl_ping(int fd, uint32_t *caps, int *perr) {
    struct rz_ctl_req r;
    struct rz_out o;

    req_init(&r, 0, RZ_CTL_CMD_PING, NULL, 0);
    o = ctl_do(fd, RZ_CTL_IOCTL_PING, &r);
    if (perr) *perr = o.rc < 0 ? o.err : (o.req.status < 0 ? -o.req.status : 0);
    if (o.rc < 0 || o.req.status < 0) return -1;
    if (caps) *caps = (uint32_t)o.req.result;
    return 0;
}

static int ctl_status(int fd, uint32_t target, char *buf, uint32_t len,
                      uint32_t *out_len, int *perr) {
    struct rz_ctl_req r;
    struct rz_out o;

    req_init(&r, target, RZ_CTL_CMD_READ_STATUS, buf, len);
    o = ctl_do(fd, RZ_CTL_IOCTL_READ_STATUS, &r);
    if (perr) *perr = o.rc < 0 ? o.err : (o.req.status < 0 ? -o.req.status : 0);
    if (o.rc < 0 || o.req.status < 0) return -1;
    if (out_len) *out_len = o.req.out_len;
    return 0;
}

static int ctl_write(int fd, uint32_t target, const char *s, int *perr) {
    struct rz_ctl_req r;
    struct rz_out o;

    req_init(&r, target, RZ_CTL_CMD_WRITE_CMD, (void *)s, (uint32_t)strlen(s));
    o = ctl_do(fd, RZ_CTL_IOCTL_WRITE_CMD, &r);
    if (perr) *perr = o.rc < 0 ? o.err : (o.req.status < 0 ? -o.req.status : 0);
    return (o.rc < 0 || o.req.status < 0) ? -1 : 0;
}

static int ctl_dup(int fd, uint32_t mask, int *perr) {
    struct rz_ctl_req r;
    struct rz_out o;

    req_init(&r, mask, RZ_CTL_CMD_DUP_RESTRICTED, NULL, 0);
    o = ctl_do(fd, RZ_CTL_IOCTL_DUP_RESTRICTED, &r);
    if (perr) *perr = o.rc < 0 ? o.err : (o.req.status < 0 ? -o.req.status : 0);
    if (o.rc < 0 || o.req.status < 0) return -1;
    return (int)o.req.result;
}

static int ctl_lifecycle(int fd, int *perr) {
    struct rz_ctl_req r;
    struct rz_out o;

    req_init(&r, RZ_CTL_TARGET_LIFECYCLE, RZ_CTL_CMD_OPEN_LIFECYCLE, NULL, 0);
    o = ctl_do(fd, RZ_CTL_IOCTL_OPEN_LIFECYCLE, &r);
    if (perr) *perr = o.rc < 0 ? o.err : (o.req.status < 0 ? -o.req.status : 0);
    if (o.rc < 0 || o.req.status < 0) return -1;
    return (int)o.req.result;
}

static int ctl_lockdown(int fd, int *perr) {
    int rc, e;

    errno = 0;
    rc = ioctl(fd, RZ_CTL_IOCTL_LOCKDOWN, 0);
    e = errno;
    if (perr) *perr = e;
    return rc;
}

static int ctl_p2probe(int fd, int *perr) {
    struct rz_p2_read_req pr;
    struct rz_ctl_req r;
    struct rz_out o;

    memset(&pr, 0, sizeof(pr));
    pr.pid = 0;
    pr.len = 1;
    pr.remote_va = 1;
    pr.out_buf = 0;
    req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_P2_READ, &pr, sizeof(pr));
    o = ctl_do(fd, RZ_CTL_IOCTL_P2_READ, &r);
    if (perr) *perr = o.rc < 0 ? o.err : (o.req.status < 0 ? -o.req.status : 0);
    return (o.rc < 0 || o.req.status < 0) ? -1 : 0;
}

static void ctl_handshake(uint64_t tok0, uint64_t tok1, struct rz_ctl_handshake *hs) {
    memset(hs, 0, sizeof(*hs));
    hs->magic = RZ_CTL_MAGIC;
    hs->version = RZ_CTL_ABI_VERSION;
    hs->status = RZ_CTL_UNHANDLED;
    hs->fd = -1;
    hs->token[0] = tok0;
    hs->token[1] = tok1;
    prctl(RZ_CTL_PRCTL_OPTION, (unsigned long)RZ_CTL_PRCTL_MAGIC,
          (unsigned long)(uintptr_t)hs, 0UL, 0UL);
}

/* ------------------------------------------------------------------ */
/* fd theft                                                           */
/* ------------------------------------------------------------------ */

static const char *perm_name(unsigned bit) {
    static const char *n[] = {
        "PING", "STATUS", "LIFECYCLE", "INJECT", "LOCKDOWN",
        "CMD_MNT", "CMD_FD", "CMD_UID", "CMD_OTHER", "DUP",
    };
    return bit < 10 ? n[bit] : "?";
}

static void perm_list(uint32_t mask, char *out, size_t n) {
    size_t off = 0;
    unsigned i;

    out[0] = '\0';
    for (i = 0; i < 10; i++) {
        if (!(mask & (1u << i))) continue;
        off += (size_t)snprintf(out + off, off < n ? n - off : 0, "%s%s",
                                off ? "|" : "", perm_name(i));
        if (off >= n) break;
    }
    if (!out[0]) snprintf(out, n, "none");
}

static uint32_t probe_perm_mask(int fd) {
    static const uint32_t targets[] = {
        RZ_CTL_TARGET_LIFECYCLE, RZ_CTL_TARGET_MNT_GUARD, RZ_CTL_TARGET_FD_HIDE,
        RZ_CTL_TARGET_INJECT, RZ_CTL_TARGET_UID_HIDE,
    };
    uint32_t caps = 0, mask = 0;
    int e = 0, i, lf, df;
    char buf[128];
    uint32_t out_len = 0;

    if (ctl_ping(fd, &caps, &e)) return 0;
    mask |= RZ_PERM_PING;
    if (!ctl_status(fd, RZ_CTL_TARGET_LIFECYCLE, buf, sizeof(buf), &out_len, &e))
        mask |= RZ_PERM_STATUS;
    for (i = 0; i < 5; i++) {
        if (ctl_write(fd, targets[i], "zz", &e) && e == EPERM) continue;
        mask |= targets[i] == RZ_CTL_TARGET_MNT_GUARD ? RZ_PERM_CMD_MNT
              : targets[i] == RZ_CTL_TARGET_FD_HIDE   ? RZ_PERM_CMD_FD
              : targets[i] == RZ_CTL_TARGET_UID_HIDE  ? RZ_PERM_CMD_UID
              : RZ_PERM_CMD_OTHER;
    }
    lf = ctl_lifecycle(fd, &e);
    if (lf >= 0) {
        mask |= RZ_PERM_LIFECYCLE;
        close(lf);
    } else if (e != EPERM && e != ENODEV) {
        mask |= RZ_PERM_LIFECYCLE;
    }
    df = ctl_dup(fd, RZ_PERM_PING, &e);
    if (df >= 0) {
        mask |= RZ_PERM_DUP;
        close(df);
    }
    if (ctl_p2probe(fd, &e) && e != EPERM) mask |= RZ_PERM_INJECT;
    return mask;
}

struct stolen {
    int fd;
    uint32_t perms;
    int target_fd;
};

static int steal_from(pid_t pid, struct stolen *out, int max) {
    char p[64], l[256];
    int pfd, n = 0, i, src;
    ssize_t r;

    pfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (pfd < 0) {
        say("pidfd_open(%d): %s\n", pid, strerror(errno));
        return -1;
    }
    /* fd_hide filters /proc/<pid>/fd readdir, so walk numbers instead. */
    for (src = 0; src < 512 && n < max; src++) {
        int fd, dup = 0;
        uint32_t perms;

        fd = (int)syscall(SYS_pidfd_getfd, pfd, src, 0);
        if (fd < 0) {
            if (g_verbose && errno != EBADF)
                say("  fd %d: pidfd_getfd %s\n", src, strerror(errno));
            continue;
        }
        snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
        r = readlink(p, l, sizeof(l) - 1);
        if (r <= 0 || !strstr(l, "anon_inode")) {
            close(fd);
            continue;
        }
        l[r] = '\0';
        perms = probe_perm_mask(fd);
        if (!perms) {
            close(fd);
            continue;
        }
        for (i = 0; i < n; i++)
            if (out[i].perms == perms) dup = 1;
        if (dup) {
            close(fd);
            continue;
        }
        out[n].fd = fd;
        out[n].perms = perms;
        out[n].target_fd = src;
        n++;
    }
    close(pfd);
    return n;
}

static int acquire_fd(pid_t pid, uint32_t need) {
    struct stolen st[16];
    char buf[160];
    int n, i, best = -1;
    uint32_t best_perms = 0;

    if (!pid) {
        int fd = ctl_connect_sock();

        if (fd < 0)
            say("socket %s: %s (peer must run the zygisk-ptrace64 inode)\n",
                SOCK_PATH, strerror(errno));
        return fd;
    }
    n = steal_from(pid, st, 16);
    if (n <= 0) {
        say("no control fd stolen from pid %d\n", pid);
        return -1;
    }
    for (i = 0; i < n; i++) {
        perm_list(st[i].perms, buf, sizeof(buf));
        say("stolen pid=%d fd=%d perms=0x%x [%s]\n", pid, st[i].target_fd,
            st[i].perms, buf);
        if ((st[i].perms & need) == need && st[i].perms > best_perms) {
            best_perms = st[i].perms;
            best = st[i].fd;
        }
    }
    for (i = 0; i < n; i++)
        if (st[i].fd != best) close(st[i].fd);
    if (best < 0) say("no stolen fd satisfies required perms 0x%x\n", need);
    return best;
}

/* ------------------------------------------------------------------ */
/* ABI fuzz                                                           */
/* ------------------------------------------------------------------ */

struct opdef {
    const char *name;
    unsigned long ioc;
    uint32_t target;
    uint32_t cmd;
    void *buf;
    uint32_t len;
    int fuzzable;
};

static int err_expected(int e) {
    switch (e) {
    case EINVAL: case EPERM: case EFAULT: case ENOTTY: case EBADF:
    case ENODEV: case ENOENT: case ESRCH: case EOVERFLOW: case ENOSPC:
    case EBUSY: case EAGAIN: case ERANGE:
        return 1;
    default:
        return 0;
    }
}

static void note_case(const char *op, const char *cs, struct rz_out *o, int expect) {
    int ok = expect == 1 ? (o->rc == 0)
           : expect == 0 ? (o->rc != 0 && err_expected(o->err))
           : 1;

    if (g_verbose || !ok)
        say("%s %-14s %-32s rc=%d errno=%-14s status=%d out_len=%u\n",
            ok ? "  " : "!!", op, cs, o->rc, strerror(o->err),
            o->req.status, o->req.out_len);
    if (!ok) g_anomalies++;
}

static void fuzz_arg_placement(int fd, const struct opdef *op) {
    long pg = sysconf(_SC_PAGESIZE);
    uint8_t *m;
    struct rz_ctl_req *rq;
    struct rz_out o;

    m = mmap(NULL, (size_t)pg * 3, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return;

    o = ctl_do(fd, op->ioc, NULL);
    note_case(op->name, "arg=NULL", &o, 0);

    o = ctl_do_ex(fd, op->ioc, (void *)1, 0);
    note_case(op->name, "arg=unaligned1", &o, 0);

    rq = (struct rz_ctl_req *)(m + pg * 2 - sizeof(*rq) / 2);
    req_init(rq, op->target, op->cmd, op->buf, op->len);
    mprotect(m + pg * 2, (size_t)pg, PROT_NONE);
    o = ctl_do_ex(fd, op->ioc, rq, 0);
    note_case(op->name, "arg=straddle-prot_none", &o, 0);

    rq = (struct rz_ctl_req *)m;
    req_init(rq, op->target, op->cmd, op->buf, op->len);
    mprotect(m, (size_t)pg, PROT_READ);
    o = ctl_do(fd, op->ioc, rq);
    note_case(op->name, "arg=readonly-page", &o, 0);
    mprotect(m, (size_t)pg, PROT_READ | PROT_WRITE);

    munmap(m, (size_t)pg * 3);
}

static void fuzz_fields(int fd, const struct opdef *op) {
    struct rz_ctl_req r;
    struct rz_out o;
    char cs[64];
    static const uint64_t ptrs[] = {
        0x1ULL, 0xdeadbeefULL, 0xffff000000000000ULL, 0x0000ffffffffffffULL,
    };
    static const uint32_t lens[] = { 0, 1, 47, 49, 0xffffffffu };

    req_init(&r, op->target, op->cmd, op->buf, op->len);
    r.magic = RZ_CTL_MAGIC ^ 1ULL;
    o = ctl_do(fd, op->ioc, &r);
    note_case(op->name, "magic=flipped", &o, 0);
    r.magic = 0;
    o = ctl_do(fd, op->ioc, &r);
    note_case(op->name, "magic=0", &o, 0);

    req_init(&r, op->target, op->cmd, op->buf, op->len);
    r.version = 1;
    o = ctl_do(fd, op->ioc, &r);
    note_case(op->name, "version=1", &o, 0);
    r.version = 0xffffffffu;
    o = ctl_do(fd, op->ioc, &r);
    note_case(op->name, "version=ffffffff", &o, 0);

    req_init(&r, op->target, op->cmd, op->buf, op->len);
    r.target = 0xffffffffu;
    o = ctl_do(fd, op->ioc, &r);
    note_case(op->name, "target=ffffffff", &o, -1);
    r.target = 5;
    o = ctl_do(fd, op->ioc, &r);
    note_case(op->name, "target=5", &o, -1);

    for (size_t i = 0; i < sizeof(ptrs) / sizeof(ptrs[0]); i++) {
        req_init(&r, op->target, op->cmd, op->buf, op->len);
        r.buf_ptr = ptrs[i];
        snprintf(cs, sizeof(cs), "buf_ptr=%llx", (unsigned long long)ptrs[i]);
        o = ctl_do(fd, op->ioc, &r);
        note_case(op->name, cs, &o, op->buf ? 0 : -1);
    }

    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        req_init(&r, op->target, op->cmd, op->buf, op->len);
        r.buf_len = lens[i];
        if (!op->buf) r.buf_ptr = (uint64_t)(uintptr_t)&r;
        snprintf(cs, sizeof(cs), "buf_len=%u", lens[i]);
        o = ctl_do(fd, op->ioc, &r);
        note_case(op->name, cs, &o, -1);
    }

    if (op->buf) {
        req_init(&r, op->target, op->cmd, op->buf, op->len);
        r.buf_ptr = (uint64_t)(uintptr_t)op->buf - 1;
        o = ctl_do(fd, op->ioc, &r);
        note_case(op->name, "buf_ptr-1", &o, -1);
    }
}

static int do_fuzz(int fd) {
    static uint8_t big[640], s24[24], s32[32], str[16];
    static uint8_t s48raw[4096 + 64];
    uint8_t *s48 = s48raw + 32;
    struct opdef ops[] = {
        { "PING", RZ_CTL_IOCTL_PING, 0, RZ_CTL_CMD_PING, NULL, 0, 0 },
        { "OPEN_LIFECYCLE", RZ_CTL_IOCTL_OPEN_LIFECYCLE, 0, 0, NULL, 0, 1 },
        { "READ_STATUS", RZ_CTL_IOCTL_READ_STATUS, 0, 2, s48, 4096, 1 },
        { "WRITE_CMD", RZ_CTL_IOCTL_WRITE_CMD, 4, 3, str, 8, 1 },
        { "INJECT_ARM", RZ_CTL_IOCTL_INJECT_ARM, 3, 4, big, 600, 1 },
        { "P2_READ", RZ_CTL_IOCTL_P2_READ, 3, 5, s32, 32, 1 },
        { "INJECT_UNMAP", RZ_CTL_IOCTL_INJECT_UNMAP, 3, 7, s24, 24, 1 },
        { "DUP_RESTRICTED", RZ_CTL_IOCTL_DUP_RESTRICTED, 0, 8, NULL, 0, 1 },
    };
    size_t i;

    memcpy(str, "zz", 2);
    for (i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
        struct opdef *op = &ops[i];
        struct rz_ctl_req r;
        struct rz_out o;

        fuzz_arg_placement(fd, op);
        if (op->fuzzable) fuzz_fields(fd, op);
        req_init(&r, op->target, op->cmd, op->buf, op->len);
        o = ctl_do(fd, op->ioc, &r);
        note_case(op->name, "baseline", &o, -1);
    }
    return 0;
}

static uint32_t rnd32(void) {
    static uint64_t s = 0x9e3779b97f4a7c15ULL;

    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    return (uint32_t)(s >> 11);
}

static int do_fuzz_random(int fd, int iters) {
    static uint8_t status[4096 + 64], cmd[320];
    uint8_t *guard;
    long pg = sysconf(_SC_PAGESIZE);
    int i, saw_valid = 0;

    guard = mmap(NULL, (size_t)pg * 2, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard == MAP_FAILED) return 1;
    mprotect(guard + pg, (size_t)pg, PROT_NONE);
    memset(cmd, 'A', sizeof(cmd));
    cmd[sizeof(cmd) - 1] = 0;

    for (i = 0; i < iters; i++) {
        struct rz_ctl_req r;
        struct rz_out o;
        unsigned long ioc;
        uint32_t k = rnd32() % 5;
        int magic_ok, ver_ok;

        switch (k) {
        case 0:
            ioc = RZ_CTL_IOCTL_PING;
            req_init(&r, 0, 0, NULL, 0);
            break;
        case 1:
            ioc = RZ_CTL_IOCTL_READ_STATUS;
            req_init(&r, rnd32() % 8, 2, status, 4096);
            break;
        case 2:
            ioc = RZ_CTL_IOCTL_WRITE_CMD;
            req_init(&r, rnd32() % 8, 3, cmd, 1 + rnd32() % 318);
            break;
        case 3:
            ioc = RZ_CTL_IOCTL_OPEN_LIFECYCLE;
            req_init(&r, rnd32() % 8, 1, NULL, 0);
            break;
        default:
            ioc = RZ_CTL_IOCTL_DUP_RESTRICTED;
            req_init(&r, rnd32(), 8, NULL, 0);
            break;
        }
        magic_ok = (rnd32() & 1);
        ver_ok = (rnd32() & 1);
        if (!magic_ok) r.magic = (uint64_t)rnd32() << 32 | rnd32();
        if (!ver_ok) r.version = rnd32();
        switch (rnd32() % 6) {
        case 0: r.buf_ptr = 0; break;
        case 1: r.buf_ptr = (uint64_t)(uintptr_t)(guard + pg); break;
        case 2: r.buf_ptr = (uint64_t)(uintptr_t)status + 1; break;
        case 3: r.buf_len = rnd32(); break;
        case 4: r.buf_ptr = (uint64_t)(uintptr_t)cmd + 1; break;
        default: break;
        }
        o = ctl_do(fd, ioc, &r);
        if (o.rc == 0 && (!magic_ok || !ver_ok))
            anomaly("random[%d] accepted bad magic/version op=%u", i, k);
        if (o.rc != 0 && !err_expected(o.err))
            anomaly("random[%d] op=%u errno=%s magic_ok=%d ver_ok=%d",
                    i, k, strerror(o.err), magic_ok, ver_ok);
        if (o.rc == 0 && magic_ok && ver_ok) saw_valid++;
    }
    say("random fuzz: %d iters, %d valid-metadata calls survived\n", iters, saw_valid);
    munmap(guard, (size_t)pg * 2);
    return 0;
}

/* ------------------------------------------------------------------ */
/* permission matrix                                                  */
/* ------------------------------------------------------------------ */

static void show_perms(int fd) {
    uint32_t caps = 0, mask;
    char buf[160];
    int e = 0;

    if (ctl_ping(fd, &caps, &e)) {
        say("PING failed: %s\n", strerror(e));
        return;
    }
    mask = probe_perm_mask(fd);
    perm_list(mask, buf, sizeof(buf));
    say("caps=0x%x perms=[%s]\n", caps, buf);
}

static int do_dup_matrix(int fd) {
    static const uint32_t masks[] = {
        0, 1, 2, 0x83, 0xff, 0x1ff, 0x3ff, 0x400, 0xffffffffu,
    };
    char buf[160];
    size_t i;

    for (i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
        int e = 0, nfd = ctl_dup(fd, masks[i], &e);
        uint32_t got;

        if (nfd < 0) {
            say("dup mask=0x%-8x -> %s\n", masks[i], strerror(e));
            if ((masks[i] & probe_perm_mask(fd)) && e != EPERM)
                anomaly("dup mask=0x%x unexpected %s", masks[i], strerror(e));
            continue;
        }
        got = probe_perm_mask(nfd);
        perm_list(got, buf, sizeof(buf));
        say("dup mask=0x%-8x -> fd=%d perms=[%s]\n", masks[i], nfd, buf);
        if (masks[i] != 0xffffffffu && (got & ~masks[i]))
            anomaly("dup mask=0x%x escalated into [%s]", masks[i], buf);
        close(nfd);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* concurrency                                                        */
/* ------------------------------------------------------------------ */

struct stress {
    int fd;
    int iters;
    int kind;
    int ok, fail;
};

static void *stress_fn(void *arg) {
    struct stress *s = arg;
    int i;

    for (i = 0; i < s->iters; i++) {
        int e = 0;

        switch (s->kind) {
        case 0: {
            int f = ctl_dup(s->fd, RZ_PERM_PING, &e);

            if (f >= 0) {
                uint32_t c;

                ctl_ping(f, &c, &e);
                close(f);
                s->ok++;
            } else {
                s->fail++;
            }
            break;
        }
        case 1: {
            char buf[128];
            uint32_t n;

            if (!ctl_status(s->fd, (uint32_t)(i % 5), buf, sizeof(buf), &n, &e)) s->ok++;
            else s->fail++;
            break;
        }
        case 2: {
            int f = ctl_lifecycle(s->fd, &e);

            if (f >= 0) { close(f); s->ok++; } else s->fail++;
            break;
        }
        case 3: {
            if (!ctl_write(s->fd, RZ_CTL_TARGET_UID_HIDE, "reset_stats", &e)) s->ok++;
            else s->fail++;
            break;
        }
        default: break;
        }
    }
    return NULL;
}

static int do_stress(int fd, int threads, int iters) {
    pthread_t th[16];
    struct stress st[16];
    int before = count_fds(), after, i;

    if (threads > 16) threads = 16;
    for (i = 0; i < threads; i++) {
        st[i] = (struct stress){ fd, iters, i % 4, 0, 0 };
        pthread_create(&th[i], NULL, stress_fn, &st[i]);
    }
    for (i = 0; i < threads; i++) pthread_join(th[i], NULL);
    for (i = 0; i < threads; i++)
        say("thread%d kind=%d ok=%d fail=%d\n", i, st[i].kind, st[i].ok, st[i].fail);
    after = count_fds();
    say("open fds: before=%d after=%d\n", before, after);
    if (before != after) anomaly("fd leak: %d -> %d", before, after);
    return 0;
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                          */
/* ------------------------------------------------------------------ */

static int do_lifecycle(int fd) {
    int lf, lf2, e = 0, i, total = 0;
    static uint8_t buf[344 * 40];
    struct pollfd pf;
    pid_t kids[24];
    ssize_t r;

    lf = ctl_lifecycle(fd, &e);
    if (lf < 0) {
        say("open lifecycle: %s\n", strerror(e));
        return 1;
    }
    lf2 = ctl_lifecycle(fd, &e);
    say("second open -> %s (expect EBUSY)\n", lf2 < 0 ? strerror(e) : "fd!");
    if (lf2 >= 0) { anomaly("lifecycle opened twice"); close(lf2); }

    r = read(lf, buf, 343);
    say("read(343) -> %zd %s\n", r, r < 0 ? strerror(errno) : "");
    if (r >= 0) anomaly("sub-event read accepted");

    for (i = 0; i < 24; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            usleep(20000);
            _exit(0);
        }
    }
    for (i = 0; i < 24; i++) if (kids[i] > 0) waitpid(kids[i], NULL, 0);

    for (;;) {
        r = read(lf, buf, sizeof(buf));
        if (r <= 0) break;
        if (r % 344) anomaly("read returned %zd, not multiple of 344", r);
        for (ssize_t off = 0; off + 344 <= r; off += 344) {
            struct rz_lifecycle_event *ev = (struct rz_lifecycle_event *)(buf + off);

            if (ev->magic != RZ_LIFECYCLE_ABI_MAGIC || ev->version != RZ_LIFECYCLE_ABI_VERSION)
                anomaly("bad event magic/version %x/%u", ev->magic, ev->version);
            total++;
        }
    }
    say("drained %d events\n", total);

    pf = (struct pollfd){ .fd = lf, .events = POLLIN };
    say("poll(empty) -> %d revents=0x%x\n", poll(&pf, 1, 200), pf.revents);

    close(lf);
    lf = ctl_lifecycle(fd, &e);
    say("reopen after close -> %d (%s)\n", lf, lf < 0 ? strerror(e) : "ok");
    if (lf >= 0) close(lf);

    say("track 1 -> %s\n", ctl_write(fd, RZ_CTL_TARGET_LIFECYCLE, "track 1", &e) ? strerror(e) : "ok");
    say("track 0 -> %s\n", ctl_write(fd, RZ_CTL_TARGET_LIFECYCLE, "track 0", &e) ? strerror(e) : "ok");
    say("untrack 1 -> %s\n", ctl_write(fd, RZ_CTL_TARGET_LIFECYCLE, "untrack 1", &e) ? strerror(e) : "ok");
    return 0;
}

/* ------------------------------------------------------------------ */
/* fd_hide                                                            */
/* ------------------------------------------------------------------ */

static int fd_link_readable(pid_t pid, int fd) {
    char p[64], l[256];

    snprintf(p, sizeof(p), "/proc/%d/fd/%d", pid, fd);
    return readlink(p, l, sizeof(l) - 1) >= 0;
}

static int do_fd_hide(int fd) {
    static const char *bad[] = {
        "add 0 0", "add -1 3", "add 1 -1", "add 999999 3", "add 4294967296 3",
        "del 0 3", "del 1 4294967295", "clear_pid 0", "clear_pid -4",
        "sanitize 1 999999", "sanitize 999999 3", "add", "add 1", "zzz",
    };
    int p[2], e = 0, sfd = -1, lsn = -1, acc = -1, devnull = -1;
    pid_t me = getpid();
    char cmd[96], path[64];
    struct ucred uc;
    socklen_t ucl = sizeof(uc);
    pid_t kid;
    int st;
    size_t i;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, p) < 0) return 1;
    sfd = p[0];
    say("readlink before add: %d\n", fd_link_readable(me, sfd));
    snprintf(cmd, sizeof(cmd), "add %d %d", (int)me, sfd);
    if (ctl_write(fd, RZ_CTL_TARGET_FD_HIDE, cmd, &e)) say("add: %s\n", strerror(e));
    say("readlink after add: %d (expect 0)\n", fd_link_readable(me, sfd));
    if (fd_link_readable(me, sfd)) anomaly("fd_hide add did not hide readlink");

    /* fd reuse: a new file at the same number must not be hidden (identity bound) */
    close(sfd);
    p[0] = -1;
    devnull = open("/dev/null", O_RDONLY);
    say("reused fd=%d (was %d) readlink: %d (expect 1)\n", devnull, sfd,
        devnull >= 0 ? fd_link_readable(me, devnull) : -1);
    if (devnull == sfd && !fd_link_readable(me, devnull))
        anomaly("fd_hide rule leaked onto a recycled fd number");
    if (devnull >= 0) close(devnull);
    sfd = -1;

    /* sanitize: make a uid-2000 peer look like root */
    snprintf(path, sizeof(path), "/data/local/tmp/rzp-%d.sock", (int)me);
    unlink(path);
    lsn = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    strncpy(a.sun_path, path, sizeof(a.sun_path) - 1);
    if (lsn >= 0 && !bind(lsn, (struct sockaddr *)&a, sizeof(a)) && !listen(lsn, 1)) {
        struct pollfd lpf;

        chmod(path, 0777);
        kid = fork();
        if (kid == 0) {
            int c;

            setgid(2000); setuid(2000);
            c = socket(AF_UNIX, SOCK_STREAM, 0);
            if (c >= 0 && !connect(c, (struct sockaddr *)&a, sizeof(a))) pause();
            _exit(0);
        }
        lpf = (struct pollfd){ .fd = lsn, .events = POLLIN };
        if (poll(&lpf, 1, 1000) == 1) acc = accept(lsn, NULL, NULL);
        else say("sanitize peer connect timeout\n");
        if (acc >= 0) {
            ucl = sizeof(uc);
            if (!getsockopt(acc, SOL_SOCKET, SO_PEERCRED, &uc, &ucl))
                say("peercred accepted: pid=%d uid=%d\n", uc.pid, uc.uid);
            snprintf(cmd, sizeof(cmd), "sanitize %d %d", (int)me, acc);
            if (ctl_write(fd, RZ_CTL_TARGET_FD_HIDE, cmd, &e))
                say("sanitize: %s\n", strerror(e));
            ucl = sizeof(uc);
            if (!getsockopt(acc, SOL_SOCKET, SO_PEERCRED, &uc, &ucl))
                say("peercred after sanitize: pid=%d uid=%d (expect uid=0)\n", uc.pid, uc.uid);
            if (uc.uid != 0) anomaly("sanitize did not rewrite SO_PEERCRED");
        }
        kill(kid, SIGKILL);
        waitpid(kid, &st, 0);
    }
    if (acc >= 0) close(acc);
    if (lsn >= 0) close(lsn);
    unlink(path);

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        if (!ctl_write(fd, RZ_CTL_TARGET_FD_HIDE, bad[i], &e)) {
            if (strncmp(bad[i], "del ", 4))
                anomaly("fd_hide accepted '%s'", bad[i]);
        } else if (e != EINVAL && e != ESRCH && e != EBADF && e != ENOTSOCK && e != EPERM) {
            say("fd_hide '%s' -> %s\n", bad[i], strerror(e));
        }
    }
    if (p[0] >= 0) close(p[0]);
    close(p[1]);
    return 0;
}

/* ------------------------------------------------------------------ */
/* mnt_guard                                                          */
/* ------------------------------------------------------------------ */

static int do_mnt(int fd) {
    static const char *cmds[] = {
        "exempt", "exempt -1", "exempt 4294967296", "exempt 99999999999",
        "enforce", "enforce x", "clean_pid", "clean_pid 0", "clean_pid 1",
        "clean_pid 999999", "policy_ready x", "policy_reset x",
        "mountinfo_remap", "hide_cacerts", "ioac_reset", "guard_stats",
        "exempt 39999", "enforce 39999", "zz",
    };
    int e = 0;
    size_t i;

    for (i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        int rc = ctl_write(fd, RZ_CTL_TARGET_MNT_GUARD, cmds[i], &e);

        say("mnt '%-22s' -> %s\n", cmds[i], rc ? strerror(e) : "ok");
        if (!rc && !strcmp(cmds[i], "zz")) anomaly("mnt accepted junk");
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* uid_hide                                                           */
/* ------------------------------------------------------------------ */

static int do_uid(int fd) {
    static const char *bad[] = {
        "add", "add ", "add 1", "add 1 ", "add x 1", "add 1 x", "add 1 1,",
        "add 1 ,,2", "add -1 2", "add 1 -2", "add 4294967296 2", "add 1 4294967296",
        "add_multi", "add_multi ", "add_multi 1", "add_multi x 1,2",
        "add_multi 1 1,,2,,", "enable", "enable=2", "clear x", "commit x",
        "reset_stats x", "zz",
    };
    int e = 0;
    char st[512];
    uint32_t n = 0;
    size_t i;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        int rc = ctl_write(fd, RZ_CTL_TARGET_UID_HIDE, bad[i], &e);

        if (!rc) anomaly("uid_hide accepted '%s'", bad[i]);
        else if (g_verbose) say("uid '%-24s' -> %s\n", bad[i], strerror(e));
    }
    if (!ctl_status(fd, RZ_CTL_TARGET_UID_HIDE, st, sizeof(st) - 1, &n, &e)) {
        st[n < sizeof(st) ? n : sizeof(st) - 1] = '\0';
        say("%s\n", st);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* inject                                                             */
/* ------------------------------------------------------------------ */

static void *guard_page(void) {
    static uint8_t *p;

    if (!p) p = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

static int do_inject(int fd) {
    struct rz_inject_req *ir;
    struct rz_p2_read_req *pr;
    struct rz_ctl_req r;
    struct rz_out o;
    struct rz_inject_seg *segs;
    pid_t kid, kid2;
    int st;
    uint8_t *buf, out[64];
    volatile uint64_t *shm;
    void *page;
    uint8_t *ropage;

    shm = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shm == MAP_FAILED) return 1;
    buf = calloc(1, 640);
    pr = calloc(1, sizeof(*pr));
    segs = calloc(1, sizeof(*segs));
    ropage = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!buf || !pr || !segs || ropage == MAP_FAILED) return 1;
    ir = (struct rz_inject_req *)buf;

    kid = fork();
    if (kid == 0) {
        page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        memset(page, 0x41, 4096);
        *shm = (uint64_t)(uintptr_t)page;
        for (;;) syscall(SYS_getpid);
    }
    usleep(100000);

    memset(ir, 0, sizeof(*ir));
    ir->mode = RZ_INJECT_MODE_DLOPEN;
    ir->dlopen_addr = 0xdead0000ULL;
    ir->dlsym_addr = 0xdead1000ULL;
    ir->dlclose_addr = 0xdead2000ULL;
    strcpy(ir->lib_path, "/data/local/tmp/nonexistent.so");
    strcpy(ir->tmp_path, "/data/local/tmp");
    ir->pid = 0;
    req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_ARM, ir, sizeof(*ir));
    o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_ARM, &r);
    say("arm pid=0 -> %s\n", o.rc ? strerror(o.err) : "ok");
    if (!o.rc) anomaly("inject accepted pid=0");

    ir->pid = kid;
    ir->lib_path[0] = 'x';
    req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_ARM, ir, sizeof(*ir));
    o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_ARM, &r);
    say("arm relative lib_path -> %s\n", o.rc ? strerror(o.err) : "ok");
    if (!o.rc) anomaly("inject accepted non-absolute lib_path");

    strcpy(ir->lib_path, "/data/local/tmp/nonexistent.so");
    ir->mode = 7;
    req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_ARM, ir, sizeof(*ir));
    o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_ARM, &r);
    say("arm bad mode -> %s\n", o.rc ? strerror(o.err) : "ok");
    if (!o.rc) anomaly("inject accepted bad mode");

    ir->mode = RZ_INJECT_MODE_CSOLOADER;
    ir->segs_ptr = 0;
    ir->segs_count = 1;
    req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_ARM, ir, sizeof(*ir));
    o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_ARM, &r);
    say("arm segs_ptr=0 -> %s\n", o.rc ? strerror(o.err) : "ok");
    if (!o.rc) anomaly("inject accepted null segs_ptr");

    /* P2 read + unmap of the child's private page */
    pr->pid = kid;
    pr->len = 16;
    pr->remote_va = *shm;
    pr->out_buf = (uint64_t)(uintptr_t)out;
    req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_P2_READ, pr, sizeof(*pr));
    o = ctl_do(fd, RZ_CTL_IOCTL_P2_READ, &r);
    if (!o.rc)
        say("p2_read va=0x%llx -> %02x %02x %02x %02x (expect 41)\n",
            (unsigned long long)pr->remote_va, out[0], out[1], out[2], out[3]);
    else
        say("p2_read -> %s\n", strerror(o.err));

    {
        struct rz_inject_unmap_req *ur = calloc(1, sizeof(*ur));

        ur->pid = kid;
        ur->remote_va = pr->remote_va;
        ur->len = 4096;
        req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_UNMAP, ur, sizeof(*ur));
        o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_UNMAP, &r);
        say("unmap va=0x%llx -> %s\n", (unsigned long long)ur->remote_va,
            o.rc ? strerror(o.err) : "ok");
        if (!o.rc) {
            req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_P2_READ, pr, sizeof(*pr));
            o = ctl_do(fd, RZ_CTL_IOCTL_P2_READ, &r);
            say("p2_read after unmap -> %s\n", o.rc ? strerror(o.err) : "still readable");
        }
        free(ur);
    }

    /* ELF layout boundary matrix: every case must be rejected before dispatch */
    {
        static const char *names[] = {
            "segs_count=17", "map_size=0", "map_size>256M", "min_vaddr unaligned",
            "entry below min", "entry at vend", "filesz>memsz", "offset misaligned",
            "prot=0x8", "vaddr<min", "seg beyond vend", "seg overflow",
            "relocs_count=4097", "segs_ptr=PROT_NONE",
        };

        for (size_t c = 0; c < sizeof(names) / sizeof(names[0]); c++) {
            int alive;

            memset(ir, 0, sizeof(*ir));
            memset(segs, 0, sizeof(*segs));
            segs->vaddr = 0;
            segs->filesz = 0x100;
            segs->memsz = 0x200;
            segs->prot = PROT_READ | PROT_EXEC;
            ir->pid = kid;
            ir->mode = RZ_INJECT_MODE_CSOLOADER;
            ir->min_vaddr = 0;
            ir->map_size = 0x1000;
            ir->entry_offset = 0x100;
            ir->segs_ptr = (uint64_t)(uintptr_t)segs;
            ir->segs_count = 1;
            strcpy(ir->lib_path, "/data/local/tmp/rzprobe-none.so");
            strcpy(ir->tmp_path, "/data/local/tmp");
            switch (c) {
            case 0: ir->segs_count = 17; break;
            case 1: ir->map_size = 0; break;
            case 2: ir->map_size = 0x20000000ULL; break;
            case 3: ir->min_vaddr = 1; break;
            case 4: ir->min_vaddr = 0x1000; ir->entry_offset = 0; break;
            case 5: ir->entry_offset = ir->min_vaddr + ir->map_size; break;
            case 6: segs->filesz = segs->memsz + 1; break;
            case 7: segs->offset = 0x1001; break;
            case 8: segs->prot = 0x8; break;
            case 9: ir->min_vaddr = 0x1000; ir->entry_offset = 0x1100; break;
            case 10: segs->memsz = ir->map_size + 0x1000; break;
            case 11: segs->vaddr = 0xfffffffffffff000ULL; segs->memsz = 0x2000; break;
            case 12: ir->relocs_count = 4097; break;
            case 13: ir->segs_ptr = (uint64_t)(uintptr_t)guard_page(); break;
            default: break;
            }
            req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_ARM, ir, sizeof(*ir));
            o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_ARM, &r);
            alive = waitpid(kid, &st, WNOHANG) != kid;
            say("layout %-22s -> %-16s child=%s\n", names[c],
                o.rc ? strerror(o.err) : "ACCEPTED", alive ? "alive" : "dead");
            if (!o.rc) anomaly("inject layout accepted: %s", names[c]);
            if (!alive) anomaly("child died during %s", names[c]);
        }
    }

    /* happy path: bogus dlopen address must hijack and kill the target */
    kill(kid, SIGKILL);
    waitpid(kid, NULL, 0);
    kid2 = fork();
    if (kid2 == 0) {
        for (;;) syscall(SYS_getpid);
    }
    usleep(100000);
    memset(ir, 0, sizeof(*ir));
    ir->pid = kid2;
    ir->mode = RZ_INJECT_MODE_DLOPEN;
    ir->dlopen_addr = 0xdead0000ULL;
    ir->dlsym_addr = 0xdead1000ULL;
    ir->dlclose_addr = 0xdead2000ULL;
    strcpy(ir->lib_path, "/data/local/tmp/rzprobe-none.so");
    strcpy(ir->tmp_path, "/data/local/tmp");
    req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_ARM, ir, sizeof(*ir));
    o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_ARM, &r);
    say("live arm -> rc=%d %s state_va=0x%llx\n", o.rc, strerror(o.err),
        (unsigned long long)ir->state_va);
    usleep(300000);
    if (waitpid(kid2, &st, WNOHANG) == kid2)
        say("live arm target died: %s %d\n", WIFSIGNALED(st) ? "signal" : "exit",
            WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
    else {
        anomaly("live arm did not hijack the target");
        kill(kid2, SIGKILL);
        waitpid(kid2, NULL, 0);
    }

    /* request buffer made read-only: copy_from_user works, copy_to_user fails */
    kid2 = fork();
    if (kid2 == 0) {
        for (;;) syscall(SYS_getpid);
    }
    usleep(100000);
    memset(ropage, 0, 640);
    {
        struct rz_inject_req *ro = (struct rz_inject_req *)ropage;

        ro->pid = kid2;
        ro->mode = RZ_INJECT_MODE_DLOPEN;
        ro->dlopen_addr = 0xdead0000ULL;
        ro->dlsym_addr = 0xdead1000ULL;
        ro->dlclose_addr = 0xdead2000ULL;
        strcpy(ro->lib_path, "/data/local/tmp/rzprobe-none.so");
        strcpy(ro->tmp_path, "/data/local/tmp");
    }
    mprotect(ropage, 4096, PROT_READ);
    req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_ARM, ropage, sizeof(*ir));
    o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_ARM, &r);
    say("ro-buffer arm -> rc=%d %s\n", o.rc, strerror(o.err));
    usleep(300000);
    if (waitpid(kid2, &st, WNOHANG) == kid2) {
        say("ro-buffer target died: %s %d\n", WIFSIGNALED(st) ? "signal" : "exit",
            WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
        if (o.rc != 0)
            anomaly("ioctl reported failure but target was already hijacked");
    } else {
        say("ro-buffer target still alive\n");
    }
    kill(kid2, SIGKILL);
    waitpid(kid2, NULL, 0);

    free(buf);
    free(pr);
    free(segs);
    munmap(ropage, 4096);
    munmap((void *)shm, 4096);
    return 0;
}

static int count_map_name(pid_t pid, const char *needle) {
    char p[64], line[512];
    FILE *f;
    int n = 0;

    snprintf(p, sizeof(p), "/proc/%d/maps", pid);
    f = fopen(p, "r");
    if (!f) return -1;
    while (fgets(line, sizeof(line), f))
        if (strstr(line, needle)) n++;
    fclose(f);
    return n;
}

static void dump_maps(pid_t pid, const char *needle, int max) {
    char p[64], line[512];
    FILE *f;
    int n = 0;

    snprintf(p, sizeof(p), "/proc/%d/maps", pid);
    f = fopen(p, "r");
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        if (needle && !strstr(line, needle)) continue;
        say("    map: %s", line);
        if (++n >= max) break;
    }
    fclose(f);
}

static int count_maps(pid_t pid) {
    char p[64], line[512];
    FILE *f;
    int n = 0;

    snprintf(p, sizeof(p), "/proc/%d/maps", pid);
    f = fopen(p, "r");
    if (!f) return -1;
    while (fgets(line, sizeof(line), f)) n++;
    fclose(f);
    return n;
}

static int do_inject_leak(int fd) {
    struct rz_inject_req *ir;
    struct rz_ctl_req r;
    struct rz_out o;
    volatile uint64_t *shm;
    uint8_t *wbuf, *ropage;
    pid_t kid;
    int st, i, before, after, alive, cleaned;
    int armed = 0, failed = 0;

    shm = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    wbuf = calloc(1, 640);
    ropage = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shm == MAP_FAILED || !wbuf || ropage == MAP_FAILED) return 1;

    kid = fork();
    if (kid == 0) {
        void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

        if (p != MAP_FAILED) {
            ((volatile uint32_t *)p)[0] = 0x52800000; /* mov w0, #0 */
            ((volatile uint32_t *)p)[1] = 0xd65f03c0; /* ret */
            __builtin___clear_cache((char *)p, (char *)p + 8);
            *shm = (uint64_t)(uintptr_t)p;
        }
        for (;;) syscall(SYS_getpid);
    }
    for (i = 0; i < 200 && !*shm; i++) usleep(10000);
    if (!*shm) {
        say("child stub setup failed\n");
        kill(kid, SIGKILL);
        waitpid(kid, NULL, 0);
        return 1;
    }
    say("child=%d stub=0x%llx\n", (int)kid, (unsigned long long)*shm);
    before = count_map_name(kid, "dalvik-jit-code-cache");
    say("trampoline mappings before: %d\n", before);

    memset(ropage, 0, 640);
    ir = (struct rz_inject_req *)ropage;
    ir->pid = kid;
    ir->mode = RZ_INJECT_MODE_DLOPEN;
    ir->dlopen_addr = *shm;
    ir->dlsym_addr = *shm;
    ir->dlclose_addr = *shm;
    strcpy(ir->lib_path, "/data/local/tmp/rzprobe-none.so");
    strcpy(ir->tmp_path, "/data/local/tmp");
    mprotect(ropage, 4096, PROT_READ);
    for (i = 0; i < 5; i++) {
        req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_ARM, ropage,
                 sizeof(struct rz_inject_req));
        o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_ARM, &r);
        if (g_verbose) say("  ro arm %d -> rc=%d %s\n", i, o.rc, strerror(o.err));
        if (o.rc == 0) armed++;
        else failed++;
        usleep(80000);
    }
    alive = waitpid(kid, &st, WNOHANG) != kid;
    after = count_map_name(kid, "dalvik-jit-code-cache");
    say("read-only arm x5: ok=%d fail=%d, target=%s, trampoline mappings %d -> %d\n",
        armed, failed, alive ? "alive" : "dead", before, after);
    if (g_verbose) { say("maps with rwx:\n"); dump_maps(kid, "rwx", 10); }
    if (!alive) anomaly("target died during read-only arm loop");
    if (after > before)
        anomaly("failed INJECT_ARM calls leaked %d trampoline mappings (%d bytes each page)",
                after - before, 4096);

    /* a writable arm reports success and its state_va can be unmapped */
    memset(wbuf, 0, 640);
    ir = (struct rz_inject_req *)wbuf;
    ir->pid = kid;
    ir->mode = RZ_INJECT_MODE_DLOPEN;
    ir->dlopen_addr = *shm;
    ir->dlsym_addr = *shm;
    ir->dlclose_addr = *shm;
    strcpy(ir->lib_path, "/data/local/tmp/rzprobe-none.so");
    strcpy(ir->tmp_path, "/data/local/tmp");
    req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_ARM, ir, sizeof(*ir));
    o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_ARM, &r);
    say("writable arm -> rc=%d %s state_va=0x%llx\n", o.rc, strerror(o.err),
        (unsigned long long)ir->state_va);
    usleep(80000);
    if (!o.rc && ir->state_va) {
        struct rz_inject_unmap_req ur = {
            .pid = kid,
            .len = 8192,
            .remote_va = ir->state_va & ~0xfffULL,
        };

        req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_UNMAP, &ur, sizeof(ur));
        o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_UNMAP, &r);
        say("unmap state_va -> %s\n", o.rc ? strerror(o.err) : "ok");
    }

    /* CSOLOADER failure path must roll back its reservations */
    {
        struct rz_inject_seg seg;
        int vm0 = count_maps(kid), vm1;

        memset(&seg, 0, sizeof(seg));
        seg.filesz = 0x100;
        seg.memsz = 0x200;
        seg.prot = PROT_READ | PROT_EXEC;
        memset(wbuf, 0, 640);
        ir = (struct rz_inject_req *)wbuf;
        ir->pid = kid;
        ir->mode = RZ_INJECT_MODE_CSOLOADER;
        ir->min_vaddr = 0;
        ir->map_size = 0x1000;
        ir->entry_offset = 0x100;
        ir->segs_ptr = (uint64_t)(uintptr_t)&seg;
        ir->segs_count = 1;
        ir->relocs_ptr = 0;
        ir->relocs_count = 0;
        strcpy(ir->lib_path, "/data/local/tmp");
        strcpy(ir->tmp_path, "/data/local/tmp");
        req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_ARM, ir, sizeof(*ir));
        o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_ARM, &r);
        usleep(80000);
        vm1 = count_maps(kid);
        say("csoloader dir-as-lib -> %s, target maps %d -> %d\n",
            o.rc ? strerror(o.err) : "ok", vm0, vm1);
        if (!o.rc) anomaly("csoloader accepted a directory as library");
        if (vm1 != vm0) anomaly("failed csoloader arm changed target map count %d -> %d", vm0, vm1);
    }

    /* reclaim every leaked mapping by scanning /proc/<pid>/maps */
    cleaned = 0;
    for (i = 0; i < 32; i++) {
        char p[64], line[512], *dash;
        unsigned long long va;
        FILE *f;
        int hit = 0;

        snprintf(p, sizeof(p), "/proc/%d/maps", kid);
        f = fopen(p, "r");
        if (!f) break;
        while (fgets(line, sizeof(line), f)) {
            if (!strstr(line, "dalvik-jit-code-cache")) continue;
            dash = strchr(line, '-');
            if (!dash) continue;
            va = strtoull(line, NULL, 16);
            fclose(f);
            hit = 1;
            break;
        }
        if (!hit) {
            fclose(f);
            break;
        }
        struct rz_inject_unmap_req ur = { .pid = kid, .len = 8192,
                                          .remote_va = va };
        req_init(&r, RZ_CTL_TARGET_INJECT, RZ_CTL_CMD_INJECT_UNMAP, &ur, sizeof(ur));
        o = ctl_do(fd, RZ_CTL_IOCTL_INJECT_UNMAP, &r);
        if (o.rc) break;
        cleaned++;
    }
    say("reclaimed %d leaked trampolines, remaining=%d\n", cleaned,
        count_map_name(kid, "dalvik-jit-code-cache"));

    kill(kid, SIGKILL);
    waitpid(kid, NULL, 0);
    free(wbuf);
    munmap(ropage, 4096);
    munmap((void *)shm, 4096);
    return 0;
}

/* ------------------------------------------------------------------ */
/* handshake storm                                                    */
/* ------------------------------------------------------------------ */

struct hs {
    int iters;
    int ok, unhandled, einval, other;
};

static void *hs_fn(void *arg) {
    struct hs *s = arg;
    int i;

    for (i = 0; i < s->iters; i++) {
        struct rz_ctl_handshake h;

        ctl_handshake((uint64_t)i, (uint64_t)(i * 7 + 1), &h);
        if (h.status == RZ_CTL_UNHANDLED) s->unhandled++;
        else if (h.status == 0 && h.fd >= 0) { s->ok++; close(h.fd); }
        else if (h.status == -EINVAL) s->einval++;
        else s->other++;
    }
    return NULL;
}

static int do_handshake(int threads, int iters) {
    pthread_t th[16];
    struct hs s[16];
    int i, ok = 0;
    long pg = sysconf(_SC_PAGESIZE);
    uint8_t *m;

    if (threads > 16) threads = 16;
    for (i = 0; i < threads; i++) {
        s[i] = (struct hs){ iters, 0, 0, 0, 0 };
        pthread_create(&th[i], NULL, hs_fn, &s[i]);
    }
    for (i = 0; i < threads; i++) pthread_join(th[i], NULL);
    for (i = 0; i < threads; i++) {
        say("hs thread%d ok=%d unhandled=%d einval=%d other=%d\n", i,
            s[i].ok, s[i].unhandled, s[i].einval, s[i].other);
        ok += s[i].ok;
    }
    if (ok) anomaly("prctl handshake succeeded after lockdown (%d)", ok);

    m = mmap(NULL, (size_t)pg * 2, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m != MAP_FAILED) {
        struct rz_ctl_handshake *h = (struct rz_ctl_handshake *)m;

        mprotect(m + pg, (size_t)pg, PROT_NONE);
        memset(h, 0, sizeof(*h));
        h->magic = RZ_CTL_MAGIC;
        h->version = RZ_CTL_ABI_VERSION;
        h->status = RZ_CTL_UNHANDLED;
        prctl(RZ_CTL_PRCTL_OPTION, (unsigned long)RZ_CTL_PRCTL_MAGIC,
              (unsigned long)(m + pg - 8), 0, 0);
        prctl(RZ_CTL_PRCTL_OPTION, (unsigned long)RZ_CTL_PRCTL_MAGIC, 0, 0, 0);
        prctl(RZ_CTL_PRCTL_OPTION, (unsigned long)RZ_CTL_PRCTL_MAGIC,
              (unsigned long)(m + 1), 0, 0);
        munmap(m, (size_t)pg * 2);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

static void usage(void) {
    say("rzprobe <cmd> [--pid N] [--fd N] [-v]\n"
        "  info      connect rz_ctl.sock and dump caps/per-subsystem status\n"
        "  perms     report permission bits of the acquired fd\n"
        "  steal     list control fds stolen from --pid and their perms\n"
        "  fuzz      ABI fuzz the acquired fd\n"
        "  fuzzrand  randomized ABI fuzz (20000 iters)\n"
        "  dupmat    duplication/permission escalation matrix\n"
        "  stress    concurrent dup/status/lifecycle/write\n"
        "  life      lifecycle stream tests\n"
        "  fdhide    fd_hide rule + sanitize tests\n"
        "  mnt       mnt_guard command parser tests\n"
        "  uid       uid_hide command parser tests\n"
        "  inject    injection validation + live hijack of own child\n"
        "  injectleak INJECT_ARM fault-path leak/reclaim tests\n"
        "  hs        prctl handshake storm + malformed pointers\n"
        "  lockdown  disarm handshake probe (destructive, run last)\n");
}

int main(int argc, char **argv) {
    static const uint32_t tg[5] = { 0, 1, 2, 3, 4 };
    static const char *tn[5] = { "lifecycle", "mnt_guard", "fd_hide", "inject", "uid_hide" };
    const char *cmd = argc > 1 ? argv[1] : "info";
    int fd = -1, e = 0, i;
    pid_t pid = 0;
    uint32_t need = RZ_PERM_PING;
    char st[4096];
    uint32_t out_len = 0;

    for (i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--pid") && i + 1 < argc) pid = (pid_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--fd") && i + 1 < argc) fd = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-v")) g_verbose++;
    }

    signal(SIGPIPE, SIG_IGN);
    {
        struct sigaction sa = { .sa_sigaction = fault_handler, .sa_flags = SA_SIGINFO };

        sigaction(SIGSEGV, &sa, NULL);
        sigaction(SIGBUS, &sa, NULL);
    }
    if (!strcmp(cmd, "hs")) return do_handshake(8, 500);

    if (!strcmp(cmd, "steal")) {
        if (pid <= 0) {
            say("steal requires --pid N\n");
            return 1;
        }
        struct stolen s[16];
        int n = steal_from(pid, s, 16);

        for (i = 0; i < n; i++) {
            char b[160];

            perm_list(s[i].perms, b, sizeof(b));
            say("pid=%d fd=%d perms=0x%x [%s]\n", pid, s[i].target_fd, s[i].perms, b);
            close(s[i].fd);
        }
        return n > 0 ? 0 : 1;
    }

    if (fd < 0) {
        if (!strcmp(cmd, "life")) need = RZ_PERM_LIFECYCLE;
        else if (!strcmp(cmd, "inject") || !strcmp(cmd, "injectleak")) need = RZ_PERM_INJECT;
        else if (!strcmp(cmd, "fdhide") || !strcmp(cmd, "mnt"))
            need = RZ_PERM_CMD_MNT | RZ_PERM_CMD_FD;
        else if (!strcmp(cmd, "dupmat")) need = RZ_PERM_DUP;
        fd = acquire_fd(pid, need);
        if (fd < 0) return 1;
    }

    if (!strcmp(cmd, "info") || !strcmp(cmd, "perms")) {
        show_perms(fd);
        for (i = 0; i < 5; i++) {
            memset(st, 0, sizeof(st));
            if (!ctl_status(fd, tg[i], st, sizeof(st) - 1, &out_len, &e)) {
                st[out_len < sizeof(st) ? out_len : sizeof(st) - 1] = '\0';
                say("[%s] len=%u\n%s\n", tn[i], out_len, st);
            } else {
                say("[%s] %s\n", tn[i], strerror(e));
            }
        }
        close(fd);
        return 0;
    }
    if (!strcmp(cmd, "fuzz")) { do_fuzz(fd); close(fd); return g_anomalies ? 2 : 0; }
    if (!strcmp(cmd, "fuzzrand")) {
        do_fuzz_random(fd, 20000);
        close(fd);
        return g_anomalies ? 2 : 0;
    }
    if (!strcmp(cmd, "dupmat")) { do_dup_matrix(fd); close(fd); return g_anomalies ? 2 : 0; }
    if (!strcmp(cmd, "stress")) { do_stress(fd, 8, 2000); close(fd); return g_anomalies ? 2 : 0; }
    if (!strcmp(cmd, "life")) { do_lifecycle(fd); close(fd); return g_anomalies ? 2 : 0; }
    if (!strcmp(cmd, "fdhide")) { do_fd_hide(fd); close(fd); return g_anomalies ? 2 : 0; }
    if (!strcmp(cmd, "mnt")) { do_mnt(fd); close(fd); return g_anomalies ? 2 : 0; }
    if (!strcmp(cmd, "uid")) { do_uid(fd); close(fd); return g_anomalies ? 2 : 0; }
    if (!strcmp(cmd, "inject")) { do_inject(fd); close(fd); return g_anomalies ? 2 : 0; }
    if (!strcmp(cmd, "injectleak")) {
        do_inject_leak(fd);
        close(fd);
        return g_anomalies ? 2 : 0;
    }
    if (!strcmp(cmd, "lockdown")) {
        int rc = ctl_lockdown(fd, &e);

        say("lockdown -> rc=%d %s\n", rc, rc ? strerror(e) : "ok");
        close(fd);
        return rc ? 1 : 0;
    }
    usage();
    return 1;
}
