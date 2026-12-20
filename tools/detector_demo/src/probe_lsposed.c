#include "probes.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * LSPosed-side evidence. Duck Detector reads the framework from maps, from the
 * dalvik heap, from socket tables and from descriptor targets; the Java side
 * adds class, loader and stack probes that arrive through collect_java.
 */

#define RZD_LSPOSED_HEAP_BUDGET (32ull * 1024ull * 1024ull)
#define RZD_LSPOSED_REGION_MAX (64ull * 1024ull * 1024ull)
#define RZD_LSPOSED_CHUNK (64ull * 1024ull)
#define RZD_LSPOSED_OVERLAP 128u

static const char *const k_tokens[] = {
    "lsposed",   "org.lsposed", "libxposed", "xposedbridge", "lsplant",
    "lspd.dex",  "lspd.so",     "liblspd",   "edxposed",     "libedxp",
    "lspatch",   "lsphooker_",
    NULL,
};

/*
 * Heap tokens drop every spelling this detector resolves by name, so its own
 * class-name strings cannot be read back as payload evidence.
 */
static const char *const k_heap_tokens[] = {
    "org.lsposed", "lsplant", "lspd.dex", "liblspd",
    "edxposed",    "libedxp", "lspatch",  "lsphooker_",
    NULL,
};

static const char *const k_self_markers[] = {
    "rzdetector", "dev.rz.detector", "RZDET",
    NULL,
};

static size_t token_count(const char *const *list) {
    size_t n = 0;

    while (list[n]) n++;
    return n;
}

static bool window_has_self_marker(const unsigned char *buf, size_t len,
                                   size_t at) {
    size_t start = at > 64 ? at - 64 : 0;
    size_t end = at + 64 < len ? at + 64 : len;
    size_t i;

    for (i = 0; i < token_count(k_self_markers); i++)
        if (rzd_contains_ci_n((const char *)buf + start, end - start,
                              k_self_markers[i]))
            return true;
    return false;
}

static bool find_token_ci(const unsigned char *buf, size_t len,
                          const char *needle, size_t *out_at) {
    size_t nlen = strlen(needle);
    size_t at;

    if (nlen == 0 || len < nlen) return false;

    for (at = 0; at + nlen <= len; at++) {
        size_t i;

        for (i = 0; i < nlen; i++) {
            if (tolower(buf[at + i]) != tolower((unsigned char)needle[i])) break;
        }
        if (i == nlen) {
            *out_at = at;
            return true;
        }
    }

    return false;
}

struct lsposed_state {
    struct rzd_ctx *ctx;
    int maps_hits;
    int maps_extra;
    char maps_seen[4][RZD_PATH_MAX];
    int maps_seen_n;
    int unix_hits;
    int fd_hits;
    int heap_hits;
    int heap_regions;
    unsigned long long scanned;
};

static bool maps_cb(const struct rzd_map *m, void *ud) {
    struct lsposed_state *st = ud;
    size_t i;

    if (m->path[0] == '\0') return true;

    for (i = 0; i < token_count(k_tokens); i++) {
        if (!rzd_contains_ci(m->path, k_tokens[i])) continue;
        {
            int k;

            for (k = 0; k < st->maps_seen_n; k++) {
                if (strcmp(st->maps_seen[k], m->path) == 0) {
                    st->maps_extra++;
                    return true;
                }
            }
            if (st->maps_seen_n <
                (int)(sizeof(st->maps_seen) / sizeof(st->maps_seen[0])))
                snprintf(st->maps_seen[st->maps_seen_n++], RZD_PATH_MAX, "%s",
                         m->path);
        }
        if (st->maps_hits < 4)
            rzd_add(st->ctx, "lsposed.maps", RZD_STRONG,
                    "mapping 0x%lx-0x%lx carries %s %s", (unsigned long)m->start,
                    (unsigned long)m->end, k_tokens[i], m->path);
        st->maps_hits++;
        st->ctx->lsposed_hits++;
        return true;
    }

    return true;
}

static bool unix_line(char *line, void *ud) {
    struct lsposed_state *st = ud;
    size_t i;

    for (i = 0; i < token_count(k_tokens); i++) {
        if (!rzd_contains_ci(line, k_tokens[i])) continue;
        if (st->unix_hits < 3)
            rzd_add(st->ctx, "lsposed.unix", RZD_STRONG,
                    "socket table names %s: %s", k_tokens[i], line);
        st->unix_hits++;
        st->ctx->lsposed_hits++;
        return true;
    }

    return true;
}

static void probe_unix(struct lsposed_state *st) {
    if (rzd_scan_lines("/proc/self/net/unix", unix_line, st) < 0) {
        rzd_blocked(st->ctx, "lsposed.unix", "/proc/self/net/unix", -EACCES);
        return;
    }

    if (st->unix_hits == 0)
        rzd_add(st->ctx, "lsposed.unix", RZD_INFO,
                "socket table readable, no framework name present");
}

static void probe_fds(struct lsposed_state *st) {
    DIR *dir = opendir("/proc/self/fd");
    struct dirent *ent;
    int fds = 0;

    if (!dir) {
        rzd_blocked(st->ctx, "lsposed.fd", "/proc/self/fd", -errno);
        return;
    }

    while ((ent = readdir(dir)) != NULL) {
        char path[96];
        char link[RZD_PATH_MAX] = "";

        if (ent->d_name[0] == '.') continue;
        snprintf(path, sizeof(path), "/proc/self/fd/%s", ent->d_name);
        if (rzd_readlink(path, link, sizeof(link)) <= 0) continue;
        fds++;

        if (!rzd_framework_keyword(link)) continue;
        if (st->fd_hits < 3)
            rzd_add(st->ctx, "lsposed.fd", RZD_STRONG,
                    "descriptor %s -> %s", ent->d_name, link);
        st->fd_hits++;
        st->ctx->lsposed_hits++;
    }

    closedir(dir);

    if (st->fd_hits == 0)
        rzd_add(st->ctx, "lsposed.fd", RZD_INFO,
                "%d descriptor(s) resolve, none names a hooking framework", fds);
}

static void scan_region(struct lsposed_state *st, const struct rzd_map *m,
                        unsigned char *buf, size_t cap) {
    uintptr_t addr = m->start;
    size_t carry = 0;
    unsigned int found = 0;

    while (addr < m->end && found != (1u << token_count(k_heap_tokens))) {
        size_t want = (size_t)(m->end - addr);
        size_t total;
        size_t i;

        if (want > cap - carry) want = cap - carry;
        if (st->scanned + want > RZD_LSPOSED_HEAP_BUDGET) return;
        if (rzd_self_read(addr, buf + carry, want) < 0) return;

        total = carry + want;
        for (i = 0; i < token_count(k_heap_tokens); i++) {
            size_t at = 0;

            if (found & (1u << i)) continue;
            if (!find_token_ci(buf, total, k_heap_tokens[i], &at)) continue;
            if (window_has_self_marker(buf, total, at)) continue;

            found |= 1u << i;
            if (st->heap_hits < 4)
                rzd_add(st->ctx, "lsposed.heap", RZD_STRONG,
                        "%s lives in %s at +0x%zx", k_heap_tokens[i],
                        m->path[0] ? m->path : "[anonymous dalvik space]",
                        (size_t)(addr - m->start) + at);
            st->heap_hits++;
            st->ctx->lsposed_hits++;
        }

        st->scanned += want;
        addr += want;
        carry = total < RZD_LSPOSED_OVERLAP ? total : RZD_LSPOSED_OVERLAP;
        if (total > carry) memmove(buf, buf + total - carry, carry);
    }
}

static void probe_heap(struct lsposed_state *st) {
    struct rzd_map *maps;
    size_t n = 0;
    size_t i;
    size_t cap = (size_t)RZD_LSPOSED_CHUNK + RZD_LSPOSED_OVERLAP;
    unsigned char *buf;

    maps = rzd_maps_snapshot(&n);
    if (!maps) {
        rzd_blocked(st->ctx, "lsposed.heap", "/proc/self/maps", -errno);
        return;
    }

    buf = malloc(cap);
    if (!buf) {
        free(maps);
        return;
    }

    for (i = 0; i < n; i++) {
        const struct rzd_map *m = &maps[i];

        if (m->perms[0] != 'r') continue;
        if (!rzd_contains_ci(m->path, "dalvik-")) continue;
        if ((unsigned long long)(m->end - m->start) > RZD_LSPOSED_REGION_MAX)
            continue;
        st->heap_regions++;
        scan_region(st, m, buf, cap);
    }

    free(buf);
    free(maps);

    if (st->heap_hits == 0)
        rzd_add(st->ctx, "lsposed.heap", RZD_INFO,
                "%d dalvik space region(s), %llu KiB read, no framework string",
                st->heap_regions, st->scanned / 1024);
}

void rzd_probe_lsposed(struct rzd_ctx *ctx, bool deep) {
    struct lsposed_state st;

    memset(&st, 0, sizeof(st));
    st.ctx = ctx;

    if (rzd_maps_each(maps_cb, &st) < 0)
        rzd_blocked(ctx, "lsposed.maps", "/proc/self/maps", -errno);
    else if (st.maps_hits == 0)
        rzd_add(ctx, "lsposed.maps", RZD_INFO,
                "no mapping name carries an LSPosed, libXposed or LSPatch token");
    else if (st.maps_extra)
        rzd_add(ctx, "lsposed.maps", RZD_INFO,
                "%d further mapping(s) of the same path(s) counted once",
                st.maps_extra);

    probe_unix(&st);
    probe_fds(&st);

    if (deep) probe_heap(&st);
}
