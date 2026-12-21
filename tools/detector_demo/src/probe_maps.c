#include "probes.h"

#include <errno.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static const char *const k_allow[] = {
    "/system", "/apex", "/vendor", "/product", "/dev/", "/data/app/",
    "/data/dalvik-cache", "/data/misc/profiles", "/data/user", "/data/data",
    "/data/local/tmp/", "/data/resource-cache", "/memfd:", "/dev/ashmem",
    "[vdso]", "[vvar]", "[sigpage]", "[vectors]",
};

static bool allowed(const char *path) {
    size_t i;

    for (i = 0; i < sizeof(k_allow) / sizeof(k_allow[0]); i++)
        if (strncmp(path, k_allow[i], strlen(k_allow[i])) == 0) return true;
    return false;
}

struct dl_lookup {
    const char *want;
    bool hit;
};

static int dl_cb(struct dl_phdr_info *info, size_t size, void *ud) {
    struct dl_lookup *lk = ud;

    (void)size;
    if (!info->dlpi_name || !*info->dlpi_name) return 0;
    if (strcmp(info->dlpi_name, lk->want) == 0) {
        lk->hit = true;
        return 1;
    }
    return 0;
}

static bool linked_via_solist(const char *path) {
    struct dl_lookup lk;

    lk.want = path;
    lk.hit = false;
    dl_iterate_phdr(dl_cb, &lk);
    return lk.hit;
}

bool rzd_maps_path_in_solist(const char *path) {
    return linked_via_solist(path);
}

struct maps_count {
    const char *needle;
    bool exec_only;
    int hits;
};

static bool maps_count_line(char *line, void *ud) {
    struct maps_count *st = ud;
    char perms[8] = "";
    unsigned long start = 0;
    unsigned long end = 0;
    unsigned long offset = 0;
    unsigned long inode = 0;
    char dev[16] = "";

    if (sscanf(line, "%lx-%lx %7s %lx %15s %lx", &start, &end, perms, &offset,
               dev, &inode) < 5)
        return true;
    if (st->exec_only && perms[2] != 'x') return true;
    if (strstr(line, st->needle)) st->hits++;
    return true;
}

int rzd_maps_count_path(const char *needle, bool exec_only) {
    struct maps_count st;

    memset(&st, 0, sizeof(st));
    st.needle = needle;
    st.exec_only = exec_only;
    if (rzd_scan_lines("/proc/self/maps", maps_count_line, &st) < 0) return -1;
    return st.hits;
}

struct maps_scan {
    int total;
    int exec;
    int file_exec;
    int allowlisted;
    int rwx;
    int anon_exec;
    unsigned long anon_exec_bytes;
    int anon_exec_big;
    int ghost_paths;
    int inode_mismatch;
    int not_in_solist;
    int deleted_exec;
    int deleted_tmp;
    char first_ghost[220];
    char first_mismatch[220];
    char first_unlinked[220];
    char first_deleted[220];
    char first_anon[80];
};

static bool maps_line(char *line, void *ud) {
    struct maps_scan *st = ud;
    unsigned long start = 0;
    unsigned long end = 0;
    unsigned long offset = 0;
    unsigned long inode = 0;
    char perms[8] = "";
    char dev[16] = "";
    char *path;

    if (sscanf(line, "%lx-%lx %7s %lx %15s %lx", &start, &end, perms, &offset,
               dev, &inode) < 5)
        return true;

    st->total++;
    if (perms[2] != 'x') return true;

    st->exec++;
    if (perms[0] == 'r' && perms[1] == 'w') st->rwx++;

    path = strchr(line, '/');
    if (!path) {
        char *br = strchr(line, '[');

        /*
         * The kernel names a shared anonymous object, and every process that
         * maps the zygote jit cache carries the same name. A mapping with such
         * a name is a labelled object the platform created, not the untagged
         * anonymous executable memory an injected payload needs.
         */
        if (br && strncmp(br, "[anon_shmem:", 12) == 0) return true;

        st->anon_exec++;
        st->anon_exec_bytes += end - start;
        if (end - start >= 65536) {
            st->anon_exec_big++;
            if (!st->first_anon[0] && br)
                snprintf(st->first_anon, sizeof(st->first_anon), "%s", br);
        }
        return true;
    }

    {
        size_t n = strlen(path);

        while (n && (path[n - 1] == '\n' || path[n - 1] == ' ' || path[n - 1] == '\r'))
            path[--n] = '\0';
    }

    if (strstr(path, "(deleted)")) {
        if (rzd_contains_ci(path, "jit") || rzd_contains_ci(path, "dalvik")) {
            st->deleted_exec++;
        } else {
            if (st->deleted_tmp++ == 0)
                snprintf(st->first_deleted, sizeof(st->first_deleted), "%s", path);
        }
        return true;
    }

    if (rzd_module_tree_path(path) || rzd_loader_keyword(path)) return true;

    if (allowed(path)) {
        st->allowlisted++;
        return true;
    }

    st->file_exec++;

    {
        struct stat sb;

        if (stat(path, &sb) != 0) {
            if (st->ghost_paths++ == 0)
                snprintf(st->first_ghost, sizeof(st->first_ghost), "%s (%s)",
                         path, strerror(errno));
        } else {
            if (inode != 0 && (unsigned long)sb.st_ino != inode &&
                st->inode_mismatch++ == 0)
                snprintf(st->first_mismatch, sizeof(st->first_mismatch),
                         "%s maps ino %lu stat ino %lu", path, inode,
                         (unsigned long)sb.st_ino);
            if (!linked_via_solist(path) && st->not_in_solist++ == 0)
                snprintf(st->first_unlinked, sizeof(st->first_unlinked), "%s",
                         path);
        }
    }

    return true;
}

void rzd_probe_maps(struct rzd_ctx *ctx) {
    struct maps_scan st;
    int ret;

    memset(&st, 0, sizeof(st));

    ret = rzd_scan_lines("/proc/self/maps", maps_line, &st);
    if (ret < 0) {
        rzd_blocked(ctx, "maps.self", "/proc/self/maps", ret);
        return;
    }
    if (st.ghost_paths)
        rzd_add(ctx, "maps.ghost", RZD_DECISIVE,
                "%d executable mapping(s) name a file that does not exist: %s",
                st.ghost_paths, st.first_ghost);
    if (st.not_in_solist)
        rzd_add(ctx, "maps.solist", RZD_STRONG,
                "%d executable mapping(s) absent from dl_iterate_phdr, first '%s'",
                st.not_in_solist, st.first_unlinked);
    if (st.inode_mismatch)
        rzd_add(ctx, "maps.inode", RZD_STRONG,
                "%d mapping(s) report an inode the file does not have: %s",
                st.inode_mismatch, st.first_mismatch);
    if (st.rwx)
        rzd_add(ctx, "maps.rwx", RZD_STRONG, "%d writable+executable mapping(s)",
                st.rwx);
    if (st.deleted_exec)
        rzd_add(ctx, "maps.deleted", RZD_INFO,
                "%d executable mapping(s) back a deleted JIT/dalvik file",
                st.deleted_exec);
    if (st.deleted_tmp)
        rzd_add(ctx, "maps.tmpdeleted", RZD_STRONG,
                "%d executable mapping(s) back a deleted non-JIT file, first '%s'",
                st.deleted_tmp, st.first_deleted);
    if (st.anon_exec_big)
        rzd_add(ctx, "maps.anon", RZD_WEAK,
                "%d anonymous executable mapping(s) >=64K (%s), anon-exec total %lu KiB",
                st.anon_exec_big, st.first_anon[0] ? st.first_anon : "unnamed",
                st.anon_exec_bytes / 1024);

    rzd_add(ctx, "maps.coverage", RZD_INFO,
            "%d mappings, %d executable, %d of them file-backed outside the system "
            "allowlist, %d allowlisted",
            st.total, st.exec, st.file_exec, st.allowlisted);
}

