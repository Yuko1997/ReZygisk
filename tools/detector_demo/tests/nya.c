#include <assert.h>
#include "../src/probe_nya.c"
#include "../src/probe_family.c"

static void socket_case(int type) {
    uint64_t nonce = rzd_now_us();
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    int len = snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1,
                       "rz_fixture_%016llx", (unsigned long long)nonce);
    assert(check_name(type, "rz_fixture_", nonce) == 0);
    int fd = socket(AF_UNIX, type | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    assert(bind(fd, (struct sockaddr *)&addr,
                offsetof(struct sockaddr_un, sun_path) + 1 + len) == 0);
    assert(check_name(type, "rz_fixture_", nonce) == 1);
    assert(check_name(type, "rz_fixture_", nonce + 1) == 0);
    close(fd);
    assert(check_name(type, "rz_fixture_", nonce) == 0);
}

int main(void) {
    socket_case(SOCK_STREAM);
    socket_case(SOCK_DGRAM);
    assert(occupancy(-1, "rz_fixture_", 1) < 0);
    static const char loader[] = "/data/system_de/0/.nz/lib64/libzygisk.so";
    static char buf[2 * BLOCK];
    struct rzd_map m = {
        .start = (uintptr_t)buf, .end = (uintptr_t)(buf + sizeof(buf)),
        .perms = "rw-p", .path = "[anon:libc_malloc]",
    };
    for (size_t split = 0; split < sizeof(loader); ++split) {
        struct scan s = {0};
        memset(buf, 0, sizeof(buf));
        memcpy(buf + BLOCK - split, loader, sizeof(loader));
        assert(inspect(&m, &s) && s.nya_loader);
        buf[BLOCK - split + sizeof(loader) - 1] = '.';
        s = (struct scan){0};
        assert(inspect(&m, &s) && !s.nya_loader);
    }
    strcpy(buf, loader);
    m.inode = 1;
    struct scan s = {0};
    assert(inspect(&m, &s) && !s.nya_loader);
    return 0;
}
