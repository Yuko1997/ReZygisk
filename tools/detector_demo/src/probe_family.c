#include "probes.h"
#include "yuki.h"

#include <string.h>

struct marker {
    const char *token;
    const char *family;
    const char *kind;
};

static const struct marker markers[] = {
    {"/data/system_de/0/.nz", "NyaZygisk", "runtime"},
    {"/data/adb/yukizygisk", "YukiZygisk", "runtime"},
    {"/data/adb/modules/yukizygisk", "YukiZygisk", "module"},
    {"libyukizncore64.so", "YukiZygisk", "ZN core"},
    {"libyloader64.so", "YukiZygisk", "loader"},
};

enum { COUNT = sizeof(markers) / sizeof(markers[0]), BLOCK = 16384, OVERLAP = YZ_WINDOW - 1 };

struct scan {
    struct yz_observations yz;
    unsigned mapped;
    unsigned residual;
    bool nya_loader;
    size_t bytes;
    bool capped;
    int failed;
    int error;
    uint64_t elapsed;
};

static unsigned match(const char *buf, size_t size) {
    unsigned mask = 0;
    for (size_t i = 0; i < COUNT; i++) {
        const char *token = markers[i].token;
        size_t len = strlen(token);
        const char *end = buf + size;
        const char *p = buf;
        while ((p = memmem(p, end - p, token, len))) {
            bool boundary = *token == '/' || p == buf || !p[-1] || p[-1] == '/' || p[-1] == ':';
            p += len;
            if (p == end) break;
            if (boundary && (!*p || (*token == '/' && *p == '/') || *p == ' ')) {
                mask |= 1u << i;
                break;
            }
        }
    }
    return mask;
}

static bool inspect(const struct rzd_map *m, void *data) {
    struct scan *s = data;
    if (m->perms[2] == 'x') s->mapped |= match(m->path, strlen(m->path) + 1);
    if (strcmp(m->perms, "rw-p") || m->inode) return true;
    if (strcmp(m->path, "[anon:libc_malloc]") && strcmp(m->path, "[heap]") &&
        strncmp(m->path, "[anon:scudo:", 12)) return true;

    char buf[BLOCK + OVERLAP];
    size_t carry = 0;
    for (uintptr_t p = m->start; p < m->end; ) {
        size_t n = m->end - p;
        if (n > BLOCK) n = BLOCK;
        if (s->bytes + n > 32u * 1024 * 1024) {
            s->capped = true;
            break;
        }
        if (rzd_self_read(p, buf + carry, n) < 0) {
            s->failed++;
            break;
        }
        static const char loader[] = "/data/system_de/0/.nz/lib64/libzygisk.so";
        if (!s->nya_loader && memmem(buf, carry + n, loader, sizeof(loader)))
            s->nya_loader = true;
        yz_inspect(&s->yz, buf, carry + n, carry);
        s->bytes += n;
        s->residual |= match(buf, carry + n);
        size_t total = carry + n;
        carry = total < OVERLAP ? total : OVERLAP;
        memmove(buf, buf + total - carry, carry);
        p += n;
    }
    return true;
}

static struct scan startup;

void rzd_start_family(void) {
    uint64_t start = rzd_now_us();
    startup.error = rzd_maps_each(inspect, &startup);
    memset(startup.yz.records, 0, sizeof(startup.yz.records));
    startup.elapsed = rzd_now_us() - start;
}

void rzd_probe_family(struct rzd_ctx *ctx) {
    const struct scan s = startup;
    if (s.error < 0) {
        rzd_blocked(ctx, "zygisk.family", "/proc/self/maps", s.error);
        return;
    }
    rzd_add(ctx, "zygisk.family", RZD_INFO,
            "startup native heap %zu KiB, capped=%d, %d read failures, %llu us",
            s.bytes / 1024, s.capped, s.failed, (unsigned long long)s.elapsed);
    const struct yz_observations *y = &s.yz;
    bool paired = y->pairs && y->owners;
    bool strong = y->owners || y->pairs || y->libraries >= 2 || y->images >= 2;
    rzd_add(ctx, "zygisk.yuki", paired ? RZD_DECISIVE : strong ? RZD_STRONG : RZD_INFO,
            "YukiLinker runtime=%u YukiZygisk libraries=%u images=%u matched=%u",
            y->owners, y->libraries, y->images, y->pairs);
    ctx->yuki_matched = paired;
    if (strong) ctx->zygisk_hits++;
    ctx->nya_loader = s.nya_loader;
    rzd_add(ctx, "zygisk.nya", s.nya_loader ? RZD_STRONG : RZD_INFO,
            "NyaZygisk full loader path in startup heap=%d", s.nya_loader);
    if (s.nya_loader) ctx->zygisk_hits++;
    // Count correlated names from the same snapshot only once.
    enum rzd_level level = s.mapped ? RZD_STRONG : RZD_WEAK;
    for (size_t i = 0; i < COUNT; i++) {
        unsigned bit = 1u << i;
        if (i == 0 && s.nya_loader) continue;
        if (!((s.mapped | s.residual) & bit)) continue;
        enum rzd_level current = (s.mapped && !(s.mapped & bit)) ? RZD_INFO : level;
        rzd_add(ctx, "zygisk.marker", current, "%s %s: executable=%d heap=%d",
                markers[i].family, markers[i].kind, !!(s.mapped & bit),
                !!(s.residual & bit));
        if (current != RZD_INFO) {
            ctx->zygisk_hits++;
            level = RZD_INFO;
        }
    }
}
