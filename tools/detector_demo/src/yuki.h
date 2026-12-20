#ifndef RZD_YUKI_H
#define RZD_YUKI_H

#include "probes.h"
#include <string.h>

enum { YZ_PREFIX = 48, YZ_PATH = 4096, YZ_WINDOW = YZ_PREFIX + YZ_PATH + 80 };

struct yz_observations {
    unsigned owners;
    unsigned libraries;
    unsigned images;
    unsigned pairs;
    struct {
        uint64_t generation;
        char id[64];
        unsigned types;
    } records[64];
    unsigned count;
};

static uint64_t yz_word(const char *p) {
    uint64_t word;
    memcpy(&word, p, sizeof(word));
    return word;
}

static bool yz_owner(const char *p) {
    if (yz_word(p) != UINT64_C(0x59554b4952544d31) ||
        yz_word(p + 8) != (UINT64_C(1) << 32 | 96)) return false;
    for (int i = 0; i < 6; ++i) {
        uint64_t fn = yz_word(p + 24 + 8 * i);
        if (fn < 65536 || (fn & 3)) return false;
    }
    return true;
}

static void yz_record(struct yz_observations *out, const char *id, size_t len,
                      uint64_t generation, unsigned type) {
    if (!generation) return;
    unsigned i = 0;
    for (; i < out->count; ++i)
        if (out->records[i].generation == generation &&
            !memcmp(out->records[i].id, id, len) && !out->records[i].id[len]) break;
    if (i == out->count) {
        if (i == sizeof(out->records) / sizeof(out->records[0])) return;
        out->count++;
        out->records[i].generation = generation;
        memcpy(out->records[i].id, id, len);
    }
    if (out->records[i].types & type) return;
    out->records[i].types |= type;
    if (type == 1) out->libraries++;
    else out->images++;
    if (out->records[i].types == 3) out->pairs++;
}

static void yz_origin(struct yz_observations *out, const char *p) {
    static const char suffix[] = "/zygisk/arm64-v8a.so";
    const char *id = p + sizeof("/data/adb/modules/") - 1;
    const char *slash = memchr(id, '/', 64);
    if (!slash || slash == id || memcmp(slash, suffix, sizeof(suffix))) return;
    for (const char *c = id; c < slash; ++c)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') ||
              (*c >= '0' && *c <= '9') || *c == '_' || *c == '-' || *c == '.')) return;
    const char *tail = p + YZ_PATH;
    for (const char *c = slash + sizeof(suffix); c < tail; ++c)
        if (*c) return;

    // YukiZygisk LibraryState and YukiLinker ImageState have distinct layouts.
    if (yz_word(tail) == UINT64_MAX && !yz_word(tail + 8) &&
        !memcmp(tail + 16, "\1\0\1\0\0", 5) && !yz_word(p - 8) &&
        !yz_word(p - 24) && !yz_word(p - 32) && !yz_word(p - 40))
        yz_record(out, id, slash - id, yz_word(p - 16), 1);

    if (yz_word(tail + 16) == 1 && yz_word(tail + 24) && !yz_word(tail + 32) &&
        !yz_word(tail + 48) && yz_word(tail + 56) && yz_word(tail + 64) &&
        !yz_word(tail + 72) && yz_word(p - 16) && yz_word(p - 8))
        yz_record(out, id, slash - id, yz_word(tail + 40), 2);
}

static void yz_inspect(struct yz_observations *out, const char *buf, size_t size,
                       size_t carry) {
    static const uint64_t magic = UINT64_C(0x59554b4952544d31);
    static const char prefix[] = "/data/adb/modules/";
    const char *end = buf + size;
    const char *p = buf + (carry >= 72 ? carry - 71 : 0);
    while ((p = memmem(p, end - p, &magic, sizeof(magic)))) {
        if (end - p < 72) break;
        if (yz_owner(p)) out->owners++;
        p += sizeof(magic);
    }
    if (size < YZ_WINDOW) return;
    p = buf + YZ_PREFIX;
    while ((p = memmem(p, end - p, prefix, sizeof(prefix) - 1))) {
        if (end - p < YZ_PATH + 80) break;
        yz_origin(out, p);
        p += sizeof(prefix) - 1;
    }
}

#endif
