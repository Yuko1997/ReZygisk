#include "probes.h"

#include <elf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

/*
 * Every Zygisk implementation hooks the zygote and maps its own payload from the
 * root manager's tree before the app class loader exists. The mapping name is the
 * only part of that layout an untrusted_app can still read, and its shape does
 * not depend on which implementation placed it, so this probe keys on the tree
 * and records implementation names separately.
 */
struct module_state {
    int total;
    int loader_named;
    int framework_named;
    char first[RZD_PATH_MAX];
    unsigned long first_inode;
    unsigned long first_kib;
};

static bool module_cb(const struct rzd_map *m, void *ud) {
    struct module_state *st = ud;

    if (m->perms[2] != 'x') return true;
    if (m->path[0] == '\0') return true;
    if (!rzd_module_tree_path(m->path)) return true;

    if (st->total++ == 0) {
        snprintf(st->first, sizeof(st->first), "%s", m->path);
        st->first_inode = (unsigned long)m->inode;
        st->first_kib = (unsigned long)(m->end - m->start) / 1024;
    }
    if (rzd_loader_keyword(m->path)) st->loader_named++;
    if (rzd_framework_keyword(m->path)) st->framework_named++;
    return true;
}

/*
 * Zygisk Next drops its payload out of the file-backed view: the loader and each
 * module image are mapped into anonymous memory, so the mapping carries neither a
 * path nor a bracketed name and every path-keyed probe reads zero. The layout is
 * built in the zygote and inherited by every scoped child through fork, while a
 * packaged app never creates such a mapping on its own.
 *
 * Identity survives inside the image. The loader keeps its own soname and its
 * allocator entry points as strings, and the dynamic section that would index
 * them is cleared once the image is linked, so the table cannot be walked. A
 * content scan over the anonymous window reaches them without it.
 */
static const char *const k_zn_tokens[] = {
    "zn_alloc_lob", "zn_alloc_small_objects", "zygisk_entry",
    "libzygisk.so", "libzn_loader.so", "ZNAllocator",
};

#define RZD_BLOCK 8192
#define RZD_OVERLAP 64
#define RZD_WINDOW 65536
#define RZD_TOTAL_BUDGET (8u << 20)

static const char *zn_token_in(uintptr_t start, size_t span) {
    char buf[RZD_BLOCK + RZD_OVERLAP];
    size_t want = span < RZD_WINDOW ? span : RZD_WINDOW;
    size_t off = 0;

    while (off < want) {
        size_t chunk = want - off;
        size_t got;
        size_t t;

        if (chunk > RZD_BLOCK) chunk = RZD_BLOCK;
        got = chunk + (off + chunk < want ? RZD_OVERLAP : 0);
        if (rzd_self_read(start + off, buf, got) != 0) return NULL;

        for (t = 0; t < sizeof(k_zn_tokens) / sizeof(k_zn_tokens[0]); t++)
            if (rzd_contains_ci_n(buf, got, k_zn_tokens[t]))
                return k_zn_tokens[t];

        off += chunk;
    }
    return NULL;
}

static bool anon_cb(const struct rzd_map *m, void *ud) {
    struct rzd_anon_exec *st = ud;
    unsigned char head[SELFMAG];
    size_t span = (size_t)(m->end - m->start);
    bool exec = m->perms[2] == 'x';
    bool elf;
    const char *token;

    if (m->path[0] != '\0') return true;
    if (m->perms[0] != 'r') return true;
    if (span < 4096) return true;

    if (rzd_self_read(m->start, head, sizeof(head)) != 0) return true;
    elf = memcmp(head, ELFMAG, SELFMAG) == 0;

    if (exec) {
        if (st->total++ == 0) {
            st->first_addr = m->start;
            st->first_kib = (unsigned long)span / 1024;
        }
        if (elf) st->elf++;
        st->bytes += (unsigned long)span;
    } else if (elf && st->residue++ == 0) {
        st->first_residue = m->start;
        st->first_residue_kib = (unsigned long)span / 1024;
    }

    if (st->scanned >= RZD_TOTAL_BUDGET) return true;
    token = zn_token_in(m->start, span);
    if (!token) return true;

    st->scanned += span < RZD_WINDOW ? span : RZD_WINDOW;
    if (st->zn++ == 0) {
        snprintf(st->first_token, sizeof(st->first_token), "%s", token);
        st->first_zn = m->start;
        st->first_zn_kib = (unsigned long)span / 1024;
    }
    if (exec) st->zn_exec++;
    return true;
}

int rzd_module_anon_scan(struct rzd_anon_exec *out) {
    struct rzd_anon_exec st;

    memset(&st, 0, sizeof(st));
    if (rzd_maps_each(anon_cb, &st) < 0) return -errno;
    if (out) *out = st;
    return st.total;
}

void rzd_probe_module(struct rzd_ctx *ctx) {
    struct module_state st;
    struct rzd_anon_exec anon;
    int anon_ret;

    memset(&st, 0, sizeof(st));
    memset(&anon, 0, sizeof(anon));

    anon_ret = rzd_module_anon_scan(&anon);
    if (anon_ret < 0) {
        rzd_blocked(ctx, "module.anon", "/proc/self/maps", anon_ret);
    } else {
        ctx->module_anon = anon.total;

        if (anon.zn > 0) {
            ctx->zygisk_hits += anon.zn;
            rzd_add(ctx, "zygisk.image", RZD_DECISIVE,
                    "%d anonymous window(s) carry the Zygisk loader identity "
                    "string '%s', %d of them executable, first at 0x%lx "
                    "size=%lu KiB",
                    anon.zn, anon.first_token, anon.zn_exec,
                    (unsigned long)anon.first_zn, anon.first_zn_kib);
        }

        if (anon.total == 0)
            rzd_add(ctx, "module.anon", RZD_INFO,
                    "0 executable mapping(s) carry neither a file path nor a "
                    "bracketed name");
        else
            rzd_add(ctx, "module.anon",
                    anon.elf ? RZD_DECISIVE : RZD_STRONG,
                    "%d executable mapping(s) carry neither a file path nor a "
                    "bracketed name, %d of them start with an ELF header, first "
                    "at 0x%lx size=%lu KiB, total %lu KiB",
                    anon.total, anon.elf, (unsigned long)anon.first_addr,
                    anon.first_kib, anon.bytes / 1024);

        if (anon.residue > 0)
            rzd_add(ctx, "module.residue", RZD_STRONG,
                    "%d readable anonymous mapping(s) outside the executable "
                    "set start with an ELF header, first at 0x%lx size=%lu KiB",
                    anon.residue, (unsigned long)anon.first_residue,
                    anon.first_residue_kib);
    }

    if (rzd_maps_each(module_cb, &st) < 0) {
        rzd_blocked(ctx, "module.form", "/proc/self/maps", -errno);
        return;
    }

    ctx->module_hits = st.total;
    ctx->zygisk_hits += st.loader_named;

    if (st.total == 0) {
        rzd_add(ctx, "module.form", RZD_INFO,
                "0 executable mapping(s) resolve under /data/adb, /debug_ramdisk "
                "or /sbin/.magisk");
        return;
    }

    rzd_add(ctx, "module.form", RZD_DECISIVE,
            "%d executable mapping(s) inside a root-manager module tree, first "
            "'%s' inode=%lu size=%lu KiB, %d carry a loader name and %d a "
            "hooking-framework name",
            st.total, st.first, st.first_inode, st.first_kib, st.loader_named,
            st.framework_named);
}

/*
 * Plants an anonymous executable window holding the loader identity string, so a
 * negative scan cannot be mistaken for a window the reader failed to reach. The
 * window is released before the probes run and must leave no trace behind.
 */
bool rzd_znimage_selftest(void) {
    const size_t span = 65536;
    const size_t at = 0x1000;
    static const char mark[] = "zn_alloc_lob";
    struct rzd_anon_exec during;
    struct rzd_anon_exec after;
    unsigned char *img;
    bool ok = false;

    img = mmap(NULL, span, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (img == MAP_FAILED) return false;

    memset(&during, 0, sizeof(during));
    memset(&after, 0, sizeof(after));

    memcpy(img + at, mark, sizeof(mark) - 1);

    if (mprotect(img, span, PROT_READ | PROT_EXEC) == 0) {
        ok = rzd_module_anon_scan(&during) > 0 && during.zn > 0;
        munmap(img, span);
        if (ok) ok = rzd_module_anon_scan(&after) == 0 && after.zn == 0;
    } else {
        munmap(img, span);
    }

    return ok;
}

