#include "probes.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct unix_scan {
    struct rzd_ctx *ctx;
    int total;
    int datadir;
    int named;
    int abstract;
    char first[200];
};

static bool unix_line(char *line, void *ud) {
    struct unix_scan *st = ud;
    char *path;

    if (strncmp(line, "Num", 3) == 0) return true;

    st->total++;
    path = strrchr(line, ' ');
    if (!path || !path[1]) return true;
    path++;

    if (rzd_contains_ci(path, "/data/adb") ||
        rzd_contains_ci(path, "rezygisk") || rzd_contains_ci(path, "rz_ctl") ||
        rzd_contains_ci(path, "init_monitor") ||
        rzd_contains_ci(path, "cp64.sock") || rzd_contains_ci(path, "cp32.sock")) {
        if (st->datadir++ == 0)
            snprintf(st->first, sizeof(st->first), "%s", path);
    }

    if (path[0] == '@')
        st->abstract++;
    else if (path[0] == '/')
        st->named++;

    return true;
}

void rzd_probe_unix(struct rzd_ctx *ctx) {
    struct unix_scan st;
    int ret;

    memset(&st, 0, sizeof(st));
    st.ctx = ctx;

    ret = rzd_scan_lines("/proc/net/unix", unix_line, &st);
    if (ret == -EACCES || ret == -EPERM) {
        rzd_blocked(ctx, "unix.table", "/proc/net/unix", ret);
        return;
    }
    if (ret < 0) {
        rzd_blocked(ctx, "unix.table", "/proc/net/unix", ret);
        return;
    }

    if (st.datadir)
        rzd_add(ctx, "unix.table", RZD_DECISIVE,
                "%d of %d unix sockets expose the root-manager data dir, first "
                "'%s'",
                st.datadir, st.total, st.first);
    else
        rzd_add(ctx, "unix.table", RZD_WEAK,
                "%d unix sockets (%d named, %d abstract), none under /data/adb",
                st.total, st.named, st.abstract);
}
