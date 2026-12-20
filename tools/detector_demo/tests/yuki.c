#include <assert.h>
#include "../src/yuki.h"

static void put(char *dst, uint64_t value) {
    memcpy(dst, &value, sizeof(value));
}

int main(void) {
    struct yz_observations out = {0};
    char owner[72] = {0};
    put(owner, UINT64_C(0x59554b4952544d31));
    yz_inspect(&out, owner, sizeof(owner), 0);
    assert(!out.owners);
    put(owner + 8, UINT64_C(0x100000060));
    for (int i = 0; i < 6; ++i) put(owner + 24 + 8*i, 0x10000 + 4*i);
    yz_inspect(&out, owner, 71, 0);
    assert(!out.owners);
    yz_inspect(&out, owner, 72, 71);
    yz_inspect(&out, owner, 72, 72);
    assert(out.owners == 1);

    char buf[YZ_WINDOW] = {0};
    char *origin = buf + YZ_PREFIX;
    char *tail = origin + YZ_PATH;
    strcpy(origin, "/data/adb/modules/example/zygisk/arm64-v8a.so");
    yz_inspect(&out, buf, sizeof(buf), 0);
    assert(!out.libraries && !out.images);

    put(origin - 16, 7);
    put(tail, UINT64_MAX);
    tail[16] = tail[18] = 1;
    yz_inspect(&out, buf, sizeof(buf)-1, 0);
    assert(!out.libraries);
    yz_inspect(&out, buf, sizeof(buf), sizeof(buf)-1);
    yz_inspect(&out, buf, sizeof(buf), 0);
    assert(out.libraries == 1 && !out.images && !out.pairs);

    memset(tail, 0, 80);
    put(origin - 8, 1);
    put(tail + 16, 1);
    put(tail + 24, 123);
    put(tail + 40, 8);
    put(tail + 56, 2);
    put(tail + 64, 1);
    yz_inspect(&out, buf, sizeof(buf), 0);
    assert(out.images == 1 && !out.pairs);
    put(tail + 40, 7);
    origin[18] = 'y';
    yz_inspect(&out, buf, sizeof(buf), 0);
    assert(out.images == 2 && !out.pairs);
    origin[18] = 'e';
    tail[-1] = 1;
    yz_inspect(&out, buf, sizeof(buf), 0);
    assert(out.images == 2 && !out.pairs);
    tail[-1] = 0;
    yz_inspect(&out, buf, sizeof(buf), 0);
    assert(out.images == 3 && out.pairs == 1);
    return 0;
}
