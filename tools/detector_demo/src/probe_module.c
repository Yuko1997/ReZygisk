#include "probes.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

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

void rzd_probe_module(struct rzd_ctx *ctx) {
    struct module_state st;

    memset(&st, 0, sizeof(st));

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

