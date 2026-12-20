#include "probes.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef NETLINK_SOCK_DIAG
#define NETLINK_SOCK_DIAG 4
#endif

/* sock_diag UNIX ABI kept local so the probe builds on any NDK sysroot. */
#define RZD_DIAG_BY_FAMILY 20
#define RZD_ALIGN4(n) (((n) + 3u) & ~3u)
#define RZD_UDIAG_SHOW_NAME 0x01u
#define RZD_UNIX_DIAG_NAME 0

struct rzd_diag_req {
    uint8_t sdiag_family;
    uint8_t sdiag_protocol;
    uint16_t pad;
    uint32_t udiag_states;
    uint32_t udiag_ino;
    uint32_t udiag_show;
    uint32_t udiag_cookie[2];
};

struct rzd_diag_msg {
    uint8_t udiag_family;
    uint8_t udiag_type;
    uint8_t udiag_state;
    uint8_t pad;
    uint32_t udiag_ino;
    uint32_t udiag_cookie[2];
};

struct rzd_attr {
    uint16_t rta_len;
    uint16_t rta_type;
};

#define RZD_ATTR_OK(a, len)                                                    \
    ((len) >= (int)sizeof(struct rzd_attr) &&                                  \
     (a)->rta_len >= sizeof(struct rzd_attr) && (int)(a)->rta_len <= (len))
#define RZD_ATTR_NEXT(a)                                                       \
    ((struct rzd_attr *)((unsigned char *)(a) + RZD_ALIGN4((a)->rta_len)))
#define RZD_ATTR_PAYLOAD(a) ((size_t)((a)->rta_len - sizeof(struct rzd_attr)))
#define RZD_ATTR_DATA(a) ((unsigned char *)(a) + sizeof(struct rzd_attr))

static const char *const k_comm_tokens[] = {
    "zygiskd", "zygisk-ptrace", "rezygisk", "libzygisk",
};

static bool comm_hit(const char *comm) {
    size_t i;

    for (i = 0; i < sizeof(k_comm_tokens) / sizeof(k_comm_tokens[0]); i++)
        if (rzd_contains_ci(comm, k_comm_tokens[i])) return true;
    return false;
}

static bool read_stat_comm(pid_t pid, char *comm, size_t cap, int *err) {
    char path[64];
    char buf[1024];
    int fd;
    ssize_t n;
    char *open_p;
    char *close_p;

    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        *err = -errno;
        return false;
    }

    n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0) {
        *err = n < 0 ? -errno : -EIO;
        close(fd);
        return false;
    }
    close(fd);
    buf[n] = '\0';
    *err = 0;

    open_p = strchr(buf, '(');
    close_p = strrchr(buf, ')');
    if (!open_p || !close_p || close_p <= open_p) return false;

    *close_p = '\0';
    snprintf(comm, cap, "%s", open_p + 1);
    return true;
}

static bool readable(const char *path) {
    char buf[8];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;

    if (fd < 0) return false;
    n = read(fd, buf, sizeof(buf));
    close(fd);
    return n >= 0;
}

struct pid_scan {
    int entries;
    int stat_ok;
    int stat_denied;
    int cmdline_ok;
    int status_ok;
    int matches;
    int zygote_pid;
    char first[200];
};

static void probe_pids(struct rzd_ctx *ctx) {
    DIR *d;
    struct dirent *de;
    struct pid_scan st;

    memset(&st, 0, sizeof(st));

    d = opendir("/proc");
    if (!d) {
        rzd_blocked(ctx, "global.pids", "/proc", -errno);
        return;
    }

    while ((de = readdir(d)) != NULL) {
        char *end = NULL;
        long pid = strtol(de->d_name, &end, 10);
        char comm[64];
        char path[64];
        int err = 0;

        if (!end || *end != '\0' || end == de->d_name || pid <= 0) continue;
        st.entries++;

        if (!read_stat_comm((pid_t)pid, comm, sizeof(comm), &err)) {
            if (err == -EACCES || err == -EPERM) st.stat_denied++;
            continue;
        }
        st.stat_ok++;

        if (strcmp(comm, "zygote64") == 0 || strcmp(comm, "zygote") == 0) {
            if (st.zygote_pid == 0) st.zygote_pid = (int)pid;
        }

        snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
        if (readable(path)) st.cmdline_ok++;
        snprintf(path, sizeof(path), "/proc/%ld/status", pid);
        if (readable(path)) st.status_ok++;

        if (!comm_hit(comm)) continue;
        if (st.matches++ == 0)
            snprintf(st.first, sizeof(st.first), "%ld:%s", pid, comm);
    }
    closedir(d);

    ctx->global_pid_matches = st.matches;

    if (st.matches)
        rzd_add(ctx, "global.pids", RZD_DECISIVE,
                "%d of %d processes expose a zygisk name through /proc/<pid>/stat, "
                "first '%s'",
                st.matches, st.entries, st.first);
    else if (st.entries <= 2)
        rzd_add(ctx, "global.pids", RZD_INFO,
                "/proc listing is restricted to %d entr%s for an app, so "
                "cross-process enumeration is closed on this build",
                st.entries, st.entries == 1 ? "y" : "ies");
    else if (st.stat_ok > 0)
        rzd_add(ctx, "global.pids", RZD_INFO,
                "%d pids, %d stat readable (%d denied), %d cmdline readable, %d "
                "status readable, no zygisk name",
                st.entries, st.stat_ok, st.stat_denied, st.cmdline_ok, st.status_ok);
    else
        rzd_add(ctx, "global.pids", RZD_INFO,
                "%d pids, stat unreadable for all (%d denied)", st.entries,
                st.stat_denied);

    if (st.zygote_pid) {
        char path[64];
        char buf[1u << 16];
        size_t len = 0;

        snprintf(path, sizeof(path), "/proc/%d/maps", st.zygote_pid);
        if (rzd_slurp(path, buf, sizeof(buf), &len) >= 0 && len > 0) {
            if (rzd_contains_ci(buf, "/data/adb") || rzd_contains_ci(buf, "libzygisk"))
                rzd_add(ctx, "global.zygote", RZD_DECISIVE,
                        "zygote %d maps readable from an app and expose module "
                        "mappings",
                        st.zygote_pid);
            else
                rzd_add(ctx, "global.zygote", RZD_STRONG,
                        "zygote %d maps readable from an app (%zu bytes) without "
                        "module paths",
                        st.zygote_pid, len);
        } else {
            rzd_add(ctx, "global.zygote", RZD_INFO,
                    "zygote %d found by comm, its maps are not readable",
                    st.zygote_pid);
        }
    }
}

struct diag_scan {
    int msgs;
    int named;
    int abstract;
    int datadir;
    int selfcheck;
    int err;
    char first_datadir[220];
    char first_abstract[120];
};

static void diag_handle_attr(struct diag_scan *st, struct rzd_attr *a, int len) {
    while (RZD_ATTR_OK(a, len)) {
        if (a->rta_type == RZD_UNIX_DIAG_NAME) {
            size_t plen = RZD_ATTR_PAYLOAD(a);
            unsigned char *data = RZD_ATTR_DATA(a);
            char name[128];

            if (plen == 0) break;

            if (data[0] == '\0' && plen > 1) {
                snprintf(name, sizeof(name), "@%.*s", (int)(plen - 1 > 100 ? 100 : plen - 1),
                         (const char *)data + 1);
                st->abstract++;
                if (!st->first_abstract[0])
                    snprintf(st->first_abstract, sizeof(st->first_abstract), "%s", name);
                if (rzd_contains_ci((const char *)data, "rzdet_selfcheck"))
                    st->selfcheck++;
            } else {
                snprintf(name, sizeof(name), "%.*s",
                         (int)(plen > sizeof(name) - 1 ? sizeof(name) - 1 : plen),
                         (const char *)data);
                st->named++;
            }

            if (rzd_contains_ci((const char *)data, "/data/adb") ||
                rzd_contains_ci((const char *)data, "rezygisk") ||
                rzd_contains_ci((const char *)data, "rz_ctl") ||
                rzd_contains_ci((const char *)data, "zygisk")) {
                if (!st->first_datadir[0])
                    snprintf(st->first_datadir, sizeof(st->first_datadir), "%s", name);
                st->datadir++;
            }
        }

        len -= (int)RZD_ALIGN4(a->rta_len);
        a = RZD_ATTR_NEXT(a);
    }
}

static int diag_dump(struct diag_scan *st) {
    struct {
        struct nlmsghdr nlh;
        struct rzd_diag_req req;
    } msg;
    char buf[16384];
    int fd;
    int ret = 0;
    bool done = false;

    memset(&msg, 0, sizeof(msg));
    msg.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rzd_diag_req));
    msg.nlh.nlmsg_type = RZD_DIAG_BY_FAMILY;
    msg.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    msg.nlh.nlmsg_seq = 1;
    msg.req.sdiag_family = AF_UNIX;
    msg.req.udiag_states = ~0u;
    msg.req.udiag_show = RZD_UDIAG_SHOW_NAME;

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0) return -errno;

    if (send(fd, &msg, msg.nlh.nlmsg_len, 0) < 0) {
        ret = -errno;
        close(fd);
        return ret;
    }

    while (!done) {
        ssize_t got = recv(fd, buf, sizeof(buf), 0);
        struct nlmsghdr *nlh;

        if (got < 0) {
            if (errno == EINTR) continue;
            ret = -errno;
            break;
        }
        if (got == 0) break;

        for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, (unsigned)got);
             nlh = NLMSG_NEXT(nlh, got)) {
            if (nlh->nlmsg_type == NLMSG_DONE) {
                done = true;
                break;
            }
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *e = NLMSG_DATA(nlh);

                if (nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(*e)) && e->error)
                    ret = e->error;
                done = true;
                break;
            }
            if (nlh->nlmsg_type != RZD_DIAG_BY_FAMILY) continue;

            {
                struct rzd_diag_msg *um = NLMSG_DATA(nlh);
                int alen = (int)(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*um)));

                if (alen <= 0) continue;
                st->msgs++;
                diag_handle_attr(
                    st, (struct rzd_attr *)((unsigned char *)um +
                                            RZD_ALIGN4(sizeof(*um))),
                    alen);
            }
        }
    }

    close(fd);
    return ret;
}

static void probe_diag(struct rzd_ctx *ctx) {
    struct diag_scan st;
    struct sockaddr_un addr;
    char name[64];
    int fd;
    int ret;
    socklen_t alen;

    memset(&st, 0, sizeof(st));
    snprintf(name, sizeof(name), "rzdet_selfcheck_%d", (int)getpid());

    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        rzd_blocked(ctx, "global.sockdiag", "socket(AF_UNIX)", -errno);
        return;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, name, strlen(name));
    alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));

    if (bind(fd, (struct sockaddr *)&addr, alen) != 0) {
        rzd_add(ctx, "global.sockdiag", RZD_INFO,
                "cannot bind control abstract socket: %s", strerror(errno));
        close(fd);
        fd = -1;
    }

    ret = diag_dump(&st);
    if (fd >= 0) close(fd);

    if (ret < 0) {
        rzd_blocked(ctx, "global.sockdiag", "NETLINK_SOCK_DIAG", ret);
        return;
    }

    if (!st.selfcheck)
        rzd_add(ctx, "global.sockdiag", RZD_STRONG,
                "diagnostic channel returned %d sockets but missed the planted one "
                "(%d named, %d abstract)",
                st.msgs, st.named, st.abstract);

    if (st.datadir)
        rzd_add(ctx, "global.sockdiag", RZD_DECISIVE,
                "%d of %d unix sockets expose a module or agent name without root, "
                "first '%s'",
                st.datadir, st.msgs, st.first_datadir);
    else
        rzd_add(ctx, "global.sockdiag", RZD_INFO,
                "%d unix sockets (%d named, %d abstract), selfcheck=%d, none module "
                "related",
                st.msgs, st.named, st.abstract, st.selfcheck);
}

static int abstract_connect(const char *name) {
    struct sockaddr_un addr;
    socklen_t alen;
    int fd;
    int rc;

    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, name, strlen(name));
    alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));

    rc = connect(fd, (struct sockaddr *)&addr, alen);
    rc = rc == 0 ? 0 : -errno;
    close(fd);
    return rc;
}

static void probe_abstract(struct rzd_ctx *ctx) {
    static const char *const names[] = {
        "rezygisk",        "zygiskd",     "rz_ctl",      "zygisk",
        "zygisk-ptrace",   "csoloader",   "zygisk_monitor",
        "rezygisk_monitor",
    };
    char hits[160];
    size_t hits_off = 0;
    int refused = 0;
    int other = 0;
    size_t i;

    hits[0] = '\0';

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int rc = abstract_connect(names[i]);

        if (rc == 0) {
            hits_off += (size_t)snprintf(hits + hits_off, sizeof(hits) - hits_off,
                                         "@%s ", names[i]);
        } else if (rc == -ECONNREFUSED) {
            refused++;
        } else {
            other++;
        }
        if (hits_off + 40 >= sizeof(hits)) break;
    }

    if (hits[0])
        rzd_add(ctx, "global.abstract", RZD_DECISIVE,
                "abstract socket accepted a connection from an app: %s", hits);
    else
        rzd_add(ctx, "global.abstract", RZD_INFO,
                "%zu abstract names probed: %d refused, %d other error, none accepted",
                sizeof(names) / sizeof(names[0]), refused, other);
}

static void probe_nsview(struct rzd_ctx *ctx) {
    static const char *const paths[] = {
        "/proc/1/stat",  "/proc/1/status", "/proc/1/cmdline",
        "/proc/1/maps",  "/proc/1/mountinfo",
    };
    char list[220];
    size_t off = 0;
    size_t i;
    int ok = 0;

    list[0] = '\0';

    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if (readable(paths[i])) {
            ok++;
            off += (size_t)snprintf(list + off, sizeof(list) - off, "%s ",
                                    paths[i]);
        }
        if (off + 40 >= sizeof(list)) break;
    }

    if (ok)
        rzd_add(ctx, "global.initview", RZD_STRONG,
                "%d init paths readable from an app: %s", ok, list);
    else
        rzd_add(ctx, "global.initview", RZD_INFO,
                "none of the %zu init paths are readable from an app",
                sizeof(paths) / sizeof(paths[0]));
}

static void probe_procnet(struct rzd_ctx *ctx) {
    static const char *const paths[] = {
        "/proc/net/unix", "/proc/net/tcp", "/proc/net/udp",
        "/proc/net/netlink", "/proc/net/packet",
    };
    char open_list[200];
    char closed_list[200];
    size_t open_off = 0;
    size_t closed_off = 0;
    size_t i;
    int opened = 0;

    open_list[0] = '\0';
    closed_list[0] = '\0';

    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if (readable(paths[i])) {
            opened++;
            open_off += (size_t)snprintf(open_list + open_off,
                                         sizeof(open_list) - open_off, "%s ",
                                         paths[i]);
        } else {
            closed_off += (size_t)snprintf(closed_list + closed_off,
                                           sizeof(closed_list) - closed_off, "%s ",
                                           paths[i]);
        }
        if (open_off + 32 >= sizeof(open_list) ||
            closed_off + 32 >= sizeof(closed_list))
            break;
    }

    rzd_add(ctx, "global.procnet", RZD_INFO, "%d of %zu readable [%s] blocked [%s]",
            opened, sizeof(paths) / sizeof(paths[0]), open_list, closed_list);
}

static void prop_read(const char *key, char *out, size_t cap) {
    char value[PROP_VALUE_MAX];

    value[0] = '\0';
    if (__system_property_get(key, value) <= 0) {
        snprintf(out, cap, "?");
        return;
    }
    snprintf(out, cap, "%s", value);
}

static void probe_props(struct rzd_ctx *ctx) {
    char vbs[64];
    char locked[64];
    char vbmeta[64];
    char debuggable[64];
    char btype[64];
    char secure[64];

    prop_read("ro.boot.verifiedbootstate", vbs, sizeof(vbs));
    prop_read("ro.boot.flash.locked", locked, sizeof(locked));
    prop_read("ro.boot.vbmeta.device_state", vbmeta, sizeof(vbmeta));
    prop_read("ro.debuggable", debuggable, sizeof(debuggable));
    prop_read("ro.build.type", btype, sizeof(btype));
    prop_read("ro.secure", secure, sizeof(secure));

    rzd_add(ctx, "global.props", RZD_INFO,
            "verifiedbootstate=%s flash.locked=%s vbmeta=%s debuggable=%s "
            "build.type=%s secure=%s",
            vbs, locked, vbmeta, debuggable, btype, secure);

    if (strcmp(vbs, "green") == 0 && strcmp(locked, "0") == 0)
        rzd_add(ctx, "global.props", RZD_STRONG,
                "verifiedbootstate claims green while flash.locked is 0: props are "
                "rewritten");
    if (strcmp(vbmeta, "unlocked") == 0 && strcmp(vbs, "green") == 0)
        rzd_add(ctx, "global.props", RZD_STRONG,
                "vbmeta says unlocked while verifiedbootstate claims green");
    if (strcmp(btype, "user") == 0 && strcmp(debuggable, "1") == 0)
        rzd_add(ctx, "global.props", RZD_STRONG,
                "build.type=user with ro.debuggable=1");
}

static void probe_socketdir(struct rzd_ctx *ctx) {
    DIR *d;
    struct dirent *de;
    int total = 0;
    int hits = 0;
    char first[128] = "";

    d = opendir("/dev/socket");
    if (!d) {
        rzd_blocked(ctx, "global.socketdir", "/dev/socket", -errno);
        return;
    }

    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        total++;
        if (!rzd_contains_ci(de->d_name, "zygisk") && !comm_hit(de->d_name)) continue;
        if (hits++ == 0) snprintf(first, sizeof(first), "%s", de->d_name);
    }
    closedir(d);

    if (hits)
        rzd_add(ctx, "global.socketdir", RZD_DECISIVE,
                "%d zygisk socket(s) in /dev/socket, first '%s'", hits, first);
    else
        rzd_add(ctx, "global.socketdir", RZD_INFO,
                "/dev/socket lists %d entries, none zygisk named", total);
}

static void probe_rootfiles(struct rzd_ctx *ctx) {
    static const char *const paths[] = {
        "/system/bin/su",       "/system/xbin/su",    "/sbin/su",
        "/debug_ramdisk/su",    "/system/bin/ksud",   "/system/bin/magisk",
        "/system/bin/magiskpolicy",
    };
    char present[200];
    size_t off = 0;
    size_t i;
    int hits = 0;

    present[0] = '\0';

    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat sb;

        if (stat(paths[i], &sb) != 0) continue;
        hits++;
        off += (size_t)snprintf(present + off, sizeof(present) - off, "%s ",
                                paths[i]);
        if (off + 40 >= sizeof(present)) break;
    }

    if (hits)
        rzd_add(ctx, "global.rootfiles", RZD_STRONG,
                "%d root-manager binary path(s) stat-able from an app: %s", hits,
                present);
    else
        rzd_add(ctx, "global.rootfiles", RZD_INFO,
                "none of the %zu root-manager binary paths are stat-able",
                sizeof(paths) / sizeof(paths[0]));
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;

    return (x > y) - (x < y);
}

static uint64_t measure_spawn(int rounds, bool do_exec) {
    uint64_t samples[32];
    int i;

    if (rounds > 32) rounds = 32;

    for (i = 0; i < rounds; i++) {
        uint64_t t0 = rzd_now_us();
        pid_t pid = fork();

        if (pid == 0) {
            if (do_exec) {
                execl("/system/bin/true", "true", (char *)NULL);
                _exit(127);
            }
            _exit(0);
        }
        if (pid < 0) return 0;
        waitpid(pid, NULL, 0);
        samples[i] = rzd_now_us() - t0;
    }

    qsort(samples, (size_t)rounds, sizeof(samples[0]), cmp_u64);
    return samples[rounds / 2];
}

static void probe_forkcost(struct rzd_ctx *ctx) {
    uint64_t fork_only = measure_spawn(24, false);
    uint64_t fork_exec = measure_spawn(24, true);

    if (fork_only == 0 || fork_exec == 0) {
        rzd_add(ctx, "global.forkcost", RZD_INFO, "spawn timings unavailable");
        return;
    }

    rzd_add(ctx, "global.forkcost", RZD_INFO,
            "median fork %llu us, fork+exec %llu us (delta %llu us); needs a "
            "same-model baseline before it can score",
            (unsigned long long)fork_only, (unsigned long long)fork_exec,
            (unsigned long long)(fork_exec - fork_only));
}

void rzd_probe_global(struct rzd_ctx *ctx) {
    probe_pids(ctx);
    probe_diag(ctx);
    probe_abstract(ctx);
    probe_nsview(ctx);
    probe_procnet(ctx);
    probe_props(ctx);
    probe_socketdir(ctx);
    probe_rootfiles(ctx);
    probe_forkcost(ctx);
}

