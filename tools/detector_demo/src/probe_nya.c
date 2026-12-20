#include "probes.h"
#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int occupancy(int type, const char *prefix, uint64_t suffix) {
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    int len = snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1,
                       "%s%016llx", prefix, (unsigned long long)suffix);
    if (len <= 0 || (size_t)len >= sizeof(addr.sun_path) - 1) return -EINVAL;
    int fd = socket(AF_UNIX, type | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int rc = bind(fd, (const struct sockaddr *)&addr,
                  offsetof(struct sockaddr_un, sun_path) + 1 + len);
    int err = rc == 0 ? 0 : errno;
    close(fd);
    return err == EADDRINUSE ? 1 : -err;
}

static int check_name(int type, const char *prefix, uint64_t hash) {
    uint64_t nonce = rzd_now_us() ^ ((uint64_t)getpid() << 32);
    int control = occupancy(type, "rz_test_", nonce);
    if (control) return control < 0 ? control : -EADDRINUSE;
    return occupancy(type, prefix, hash);
}

void rzd_probe_nya(struct rzd_ctx *ctx) {
    uint64_t hash = UINT64_C(0xcbf29ce484222325);
    for (const char *p = "/data/system_de/0/.nz"; *p; p++)
        hash = (hash ^ (unsigned char)*p) * UINT64_C(0x100000001b3);

    int daemon = check_name(SOCK_STREAM, "nz_cp64_", hash);
    int monitor = check_name(SOCK_DGRAM, "nz_mo_", hash);
    ctx->nya_environment = daemon == 1 && monitor == 1;
    enum rzd_level level = ctx->nya_environment ? RZD_DECISIVE :
                           daemon == 1 || monitor == 1 ? RZD_STRONG : RZD_INFO;
    rzd_add(ctx, "global.nya", level,
            "NyaZygisk abstract names occupied: daemon=%d monitor=%d (negative = -errno)",
            daemon, monitor);
}
