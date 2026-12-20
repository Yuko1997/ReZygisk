#include <assert.h>
#include "../src/probe_family.c"

static void check(const char *text, unsigned mask) {
    assert(match(text, strlen(text) + 1) == mask);
}

int main(void) {
    check("/data/system_de/0/.nz", 1);
    check("/data/system_de/0/.nz/lib64/libzygisk.so", 1);
    check("/data/system_de/0/.nz_backup", 0);
    check("/data/adb/yukizygisk/lib/libyloader64.so", 2 | 16);
    check("/data/adb/modules/yukizygisk/bin/zygiskd64", 4);
    check("/data/adb/modules/yukizygisk-test", 0);
    check("/memfd:libyukizncore64.so (deleted)", 8);
    check("otherlibyloader64.so", 0);
    check("libyloader64.so.bak", 0);
    check("libzygisk.so", 0);

    static char bytes[2 * BLOCK];
    struct rzd_map map = {
        .start = (uintptr_t)bytes, .end = (uintptr_t)(bytes + sizeof(bytes)),
        .perms = "rw-p", .path = "[anon:libc_malloc]",
    };
    for (size_t i = 0; i < COUNT; i++) {
        size_t len = strlen(markers[i].token);
        assert(len < OVERLAP);
        for (size_t split = 0; split <= len; split++) {
            struct scan scan = {0};
            memset(bytes, 0, sizeof(bytes));
            memcpy(bytes + BLOCK - split, markers[i].token, len);
            assert(inspect(&map, &scan));
            assert(!scan.failed && scan.residual == (1u << i) && !scan.mapped);
        }
    }
    struct scan scan = {0};
    map.inode = 1;
    inspect(&map, &scan);
    assert(!scan.bytes && !scan.residual);
    strcpy(map.perms, "r-xp");
    strcpy(map.path, "/data/adb/yukizygisk/lib/libyloader64.so");
    inspect(&map, &scan);
    assert(scan.mapped == (2 | 16) && !scan.bytes);
    return 0;
}
