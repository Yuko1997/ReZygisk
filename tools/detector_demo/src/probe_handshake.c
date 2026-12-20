#include "probes.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define RZD_PRCTL_OPTION 0x525A4354ul
#define RZD_PRCTL_MAGIC 0x525A5F31ul
#define RZD_CTL_MAGIC 0x525A5F43544C5F31ull
#define RZD_CTL_UNHANDLED (-0x525A)

struct rzd_handshake {
    uint64_t magic;
    uint32_t version;
    int32_t status;
    int32_t fd;
    uint32_t caps;
};

static void probe_prctl(struct rzd_ctx *ctx) {
    struct rzd_handshake hs;
    int rc;

    memset(&hs, 0, sizeof(hs));
    hs.magic = RZD_CTL_MAGIC;
    hs.version = 1;
    hs.status = RZD_CTL_UNHANDLED;
    hs.fd = -1;

    errno = 0;
    rc = prctl((int)RZD_PRCTL_OPTION, RZD_PRCTL_MAGIC, (unsigned long)&hs, 0ul,
               0ul);

    if (hs.status != RZD_CTL_UNHANDLED || hs.fd >= 0 || hs.caps != 0) {
        rzd_add(ctx, "ctl.prctl", RZD_DECISIVE,
                "prctl probe was answered by a kernel handler (rc=%d errno=%d "
                "status=%d fd=%d caps=0x%x)",
                rc, errno, hs.status, hs.fd, hs.caps);
        return;
    }

    rzd_add(ctx, "ctl.prctl", RZD_INFO,
            "prctl probe unanswered (rc=%d errno=%d), struct untouched", rc,
            errno);
}

static void probe_socket(struct rzd_ctx *ctx) {
    struct sockaddr_un addr;
    int fd;
    int rc;
    int err;

    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "/data/adb/rezygisk/rz_ctl.sock");

    rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    err = errno;
    close(fd);

    if (rc == 0) {
        rzd_add(ctx, "ctl.socket", RZD_DECISIVE,
                "connected to the kernel control socket as an untrusted app");
        return;
    }

    rzd_add(ctx, "ctl.socket", RZD_INFO,
            "connect to /data/adb/rezygisk/rz_ctl.sock failed: %s",
            strerror(err));
}

static void probe_paths(struct rzd_ctx *ctx) {
    static const char *const paths[] = {
        "/data/adb",
        "/data/adb/modules",
        "/data/adb/modules/rezygisk",
        "/data/adb/modules/rezygisk/bin/zygisk-ptrace64",
        "/data/adb/ksu",
        "/data/adb/magisk",
        "/data/adb/apd",
    };
    size_t i;

    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        struct stat sb;

        if (stat(paths[i], &sb) == 0) {
            rzd_add(ctx, "ctl.stat", RZD_STRONG, "%s is stat-able from this app",
                    paths[i]);
            continue;
        }
        rzd_add(ctx, "ctl.stat", RZD_INFO, "%s -> %s", paths[i], strerror(errno));
    }
}

static void probe_uid_visibility(struct rzd_ctx *ctx) {
    static const uid_t who[] = { 0, 1000, 2000, 10123, 10200 };
    size_t i;
    char buf[256];
    size_t off = 0;

    for (i = 0; i < sizeof(who) / sizeof(who[0]); i++) {
        errno = 0;
        {
            int prio = getpriority(PRIO_USER, who[i]);

            off += snprintf(buf + off, sizeof(buf) - off, "%u:%d/%d ",
                            (unsigned)who[i], prio, errno);
        }
        if (off + 32 >= sizeof(buf)) break;
    }

    rzd_add(ctx, "ctl.uid", RZD_INFO,
            "getpriority(PRIO_USER) uid:value/errno -> %s", buf);
}

void rzd_probe_handshake(struct rzd_ctx *ctx) {
    probe_prctl(ctx);
    probe_socket(ctx);
    probe_paths(ctx);
    probe_uid_visibility(ctx);
}
