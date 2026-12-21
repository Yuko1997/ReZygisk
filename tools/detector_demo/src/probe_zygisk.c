#include "probes.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

/*
 * Zygisk-side evidence. Duck Detector keeps these in separate environment,
 * namespace, linker, vmap, thread, fd, smaps, heap and solist probes; here they
 * share one score bucket because a single hit is equally actionable.
 */

static void note_hit(struct rzd_ctx *ctx) { ctx->zygisk_hits++; }

struct solist_state {
    struct rzd_ctx *ctx;
    int objects;
    int unnamed;
    int suspicious;
    unsigned long long adds;
    unsigned long long subs;
};

static int solist_cb(struct dl_phdr_info *info, size_t size, void *ud) {
    struct solist_state *st = ud;

    (void)size;
    st->objects++;
    if (st->objects == 1) {
        st->adds = (unsigned long long)info->dlpi_adds;
        st->subs = (unsigned long long)info->dlpi_subs;
    }

    if (!info->dlpi_name || !*info->dlpi_name) {
        st->unnamed++;
        return 0;
    }

    if (rzd_restricted_path(info->dlpi_name) ||
        rzd_loader_keyword(info->dlpi_name)) {
        st->suspicious++;
        rzd_add(st->ctx, "zygisk.solist", RZD_STRONG,
                "dl_iterate_phdr lists an object a packaged app never links: %s",
                info->dlpi_name);
        note_hit(st->ctx);
    }

    return 0;
}

static const char *const k_work_dirs[] = {
    "/data/system/neozygisk",
    "/data/system/nyazygisk",
    "/data/system/kazezygisk",
};

/*
 * A work tree outlives the module that made it, and every directory under
 * /data/system stays stat-able from an app long after the module is gone. What
 * separates a running installer from a leftover is whether one of its sockets
 * accepts a connection, which only resolves when this uid may traverse the
 * tree at all.
 */
static bool work_dir_answers(const char *dir) {
    DIR *dh = opendir(dir);
    struct dirent *ent;
    bool live = false;

    if (!dh) return false;

    while (!live && (ent = readdir(dh)) != NULL) {
        struct sockaddr_un sa;
        struct stat sb;
        char path[RZD_PATH_MAX];
        int fd;

        if (ent->d_name[0] == '.') continue;
        snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name);
        if (stat(path, &sb) != 0 || !S_ISSOCK(sb.st_mode)) continue;

        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);

        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) continue;
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) live = true;
        close(fd);
    }

    closedir(dh);
    return live;
}

static void probe_environment(struct rzd_ctx *ctx) {
    size_t i;
    int found = 0;
    int live = 0;

    for (i = 0; i < sizeof(k_work_dirs) / sizeof(k_work_dirs[0]); i++) {
        struct stat sb;

        if (stat(k_work_dirs[i], &sb) != 0) continue;
        found++;

        if (access(k_work_dirs[i], X_OK) == 0 && work_dir_answers(k_work_dirs[i])) {
            live++;
            rzd_add(ctx, "zygisk.env", RZD_STRONG,
                    "the zygisk work tree %s answers on one of its own sockets "
                    "(dir=%d mode=%04o), so its loader runs now and this app "
                    "reaches it",
                    k_work_dirs[i], S_ISDIR(sb.st_mode) ? 1 : 0,
                    (unsigned)(sb.st_mode & 07777));
            continue;
        }

        rzd_add(ctx, "zygisk.env", RZD_INFO,
                "%s is stat-able (dir=%d mode=%04o) while no socket inside it "
                "answers this uid; a tree that outlived its module reads the same",
                k_work_dirs[i], S_ISDIR(sb.st_mode) ? 1 : 0,
                (unsigned)(sb.st_mode & 07777));
    }
    if (found == 0)
        rzd_add(ctx, "zygisk.env", RZD_INFO,
                "no /data/system/{neo,nya,kaze}zygisk work directory is stat-able");
    ctx->zygisk_hits += live;

    {
        const char *tmp = getenv("TMP_PATH");

        if (tmp && *tmp) {
            if ((rzd_contains_ci(tmp, "/data/adb") ||
                 rzd_contains_ci(tmp, "/data/system")) &&
                rzd_contains_ci(tmp, "zygisk")) {
                rzd_add(ctx, "zygisk.tmp", RZD_STRONG,
                        "TMP_PATH still points into a zygisk staging tree: %s", tmp);
                note_hit(ctx);
            } else {
                rzd_add(ctx, "zygisk.tmp", RZD_INFO, "TMP_PATH=%s", tmp);
            }
        } else {
            rzd_add(ctx, "zygisk.tmp", RZD_INFO, "TMP_PATH is not present");
        }
    }
}

static void probe_namespace(struct rzd_ctx *ctx) {
    struct solist_state st;

    memset(&st, 0, sizeof(st));
    st.ctx = ctx;
    dl_iterate_phdr(solist_cb, &st);

    if (st.suspicious == 0)
        rzd_add(ctx, "zygisk.namespace", RZD_INFO,
                "%d object(s) enumerated, every name stays inside an app-reachable "
                "path", st.objects);

    if (st.unnamed > 1)
        rzd_add(ctx, "zygisk.solist", RZD_WEAK,
                "%d enumerated object(s) carry an empty dlpi_name while only the "
                "executable itself should", st.unnamed);

    if (st.adds != 0 && st.adds - st.subs != (unsigned long long)st.objects)
        rzd_add(ctx, "zygisk.solist", RZD_WEAK,
                "dlpi_adds=%llu dlpi_subs=%llu leaves %llu live object(s) while "
                "dl_iterate_phdr returned %d",
                st.adds, st.subs, st.adds - st.subs, st.objects);
}

/*
 * An arm64 import stub is a literal load followed by a register branch. When the
 * literal leaves the owning image the entry point was redirected by a PLT or
 * GOT rewrite rather than resolved by the linker.
 */
static bool decode_stub_target(uintptr_t addr, uintptr_t *out) {
    unsigned int insn[2] = { 0, 0 };
    int imm;
    uintptr_t literal;
    unsigned long long raw = 0;

    if (rzd_self_read(addr, insn, sizeof(insn)) < 0) return false;
    if ((insn[0] & 0xff00001fu) != 0x58000000u) return false;
    if ((insn[1] & 0xfffffc1fu) != 0xd61f0000u) return false;

    imm = (int)((insn[0] >> 5) & 0x7ffffu);
    imm = (imm << 13) >> 13;
    literal = (uintptr_t)((long long)addr + (long long)imm * 4);

    if (rzd_self_read(literal, &raw, sizeof(raw)) < 0) return false;
    *out = (uintptr_t)(raw & 0x00ffffffffffffffull);
    return true;
}

struct linker_symbol {
    const char *name;
    bool libc;
};

static void probe_linker_hooks(struct rzd_ctx *ctx) {
    static const struct linker_symbol syms[] = {
        { "dlopen", false },
        { "dlsym", false },
        { "dlclose", false },
        { "__cxa_atexit", true },
        { "__cxa_finalize", true },
    };
    struct rzd_map *maps;
    size_t n = 0;
    size_t i;
    int own = 0;

    maps = rzd_maps_snapshot(&n);
    if (!maps) {
        rzd_blocked(ctx, "zygisk.linker", "/proc/self/maps", -errno);
        return;
    }

    for (i = 0; i < sizeof(syms) / sizeof(syms[0]); i++) {
        void *sym = dlsym(RTLD_DEFAULT, syms[i].name);
        const struct rzd_map *entry;
        const char *path;
        uintptr_t addr;
        uintptr_t target = 0;
        bool owned;

        if (!sym) continue;
        addr = (uintptr_t)sym;
        entry = rzd_map_lookup(maps, n, addr);
        path = entry ? entry->path : "[unmapped]";
        owned = entry != NULL &&
                (rzd_contains_ci(path, "linker") ||
                 rzd_contains_ci(path, "libdl.so") ||
                 (syms[i].libc && rzd_contains_ci(path, "libc.so")));
        if (owned) {
            own++;
        } else {
            rzd_add(ctx, "zygisk.linker", RZD_STRONG,
                    "%s resolves into %s @ 0x%lx, outside the module that owns it",
                    syms[i].name, path[0] ? path : "[anonymous]",
                    (unsigned long)addr);
            note_hit(ctx);
            continue;
        }

        if (!decode_stub_target(addr, &target)) continue;
        {
            const struct rzd_map *landing = rzd_map_lookup(maps, n, target);

            if (landing && strcmp(landing->path, path) == 0) continue;
            rzd_add(ctx, "zygisk.linker", RZD_STRONG,
                    "%s opens with a literal stub that branches to 0x%lx in %s "
                    "instead of its own image", syms[i].name,
                    (unsigned long)target,
                    landing ? (landing->path[0] ? landing->path : "[anonymous]")
                            : "[unmapped]");
            note_hit(ctx);
        }
    }

    if (own == (int)(sizeof(syms) / sizeof(syms[0])))
        rzd_add(ctx, "zygisk.linker", RZD_INFO,
                "%d linker and libc entry point(s) resolve inside the module that "
                "owns them", own);

    free(maps);
}

struct vmap_state {
    struct rzd_ctx *ctx;
    int reported;
    int hits;
    int jit_seen;
    unsigned long long jit_inode[8];
    int jit_inodes;
    char jit_path[160];
};

static void vmap_jit(struct vmap_state *st, const struct rzd_map *m) {
    int i;

    if (m->inode == 0) return;
    if (st->jit_seen == 0) {
        snprintf(st->jit_path, sizeof(st->jit_path), "%s", m->path);
        st->jit_seen = 1;
    }
    for (i = 0; i < st->jit_inodes; i++)
        if (st->jit_inode[i] == m->inode) return;
    if (st->jit_inodes < (int)(sizeof(st->jit_inode) / sizeof(st->jit_inode[0])))
        st->jit_inode[st->jit_inodes++] = m->inode;
}

static bool vmap_cb(const struct rzd_map *m, void *ud) {
    struct vmap_state *st = ud;

    if (m->perms[2] != 'x') return true;

    if (m->path[0] && !rzd_module_tree_path(m->path) &&
        (rzd_restricted_path(m->path) || rzd_loader_keyword(m->path))) {
        if (st->reported < 3)
            rzd_add(st->ctx, "zygisk.vmap", RZD_STRONG,
                    "executable mapping 0x%lx-0x%lx backs onto %s",
                    (unsigned long)m->start, (unsigned long)m->end, m->path);
        st->reported++;
        note_hit(st->ctx);
        return true;
    }

    if (rzd_contains_ci(m->path, "jit-cache")) vmap_jit(st, m);
    st->hits++;
    return true;
}

static void probe_vmap(struct rzd_ctx *ctx) {
    struct vmap_state st;

    memset(&st, 0, sizeof(st));
    st.ctx = ctx;
    if (rzd_maps_each(vmap_cb, &st) < 0) {
        rzd_blocked(ctx, "zygisk.vmap", "/proc/self/maps", -errno);
        return;
    }

    if (st.reported == 0)
        rzd_add(ctx, "zygisk.vmap", RZD_INFO,
                "%d executable mapping(s) scanned, none outside the module tree "
                "carries a loader or staging path", st.hits);

    if (st.jit_inodes > 1)
        rzd_add(ctx, "zygisk.vmap", RZD_WEAK,
                "jit-cache resolves to %d distinct inode(s), first seen as %s",
                st.jit_inodes, st.jit_path);
}

static void probe_threads(struct rzd_ctx *ctx) {
    static const char *const names[] = {
        "zygisk", "magisk", "riru", "xposed", "lsposed", "lsplant",
    };
    DIR *dir;
    struct dirent *ent;
    int threads = 0;
    int bad = 0;

    dir = opendir("/proc/self/task");
    if (!dir) {
        rzd_blocked(ctx, "zygisk.thread", "/proc/self/task", -errno);
        return;
    }

    while ((ent = readdir(dir)) != NULL) {
        char path[96];
        char name[64] = "";
        size_t i;

        if (ent->d_name[0] == '.') continue;
        threads++;
        snprintf(path, sizeof(path), "/proc/self/task/%s/comm", ent->d_name);
        if (rzd_slurp(path, name, sizeof(name), NULL) <= 0) continue;

        for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            if (!rzd_contains_ci(name, names[i])) continue;
            if (bad < 3)
                rzd_add(ctx, "zygisk.thread", RZD_STRONG,
                        "thread %s carries the loader name '%s'", ent->d_name,
                        name);
            bad++;
            note_hit(ctx);
            break;
        }
    }

    closedir(dir);

    if (bad == 0)
        rzd_add(ctx, "zygisk.thread", RZD_INFO,
                "%d thread(s), no comm string carries a loader or framework name",
                threads);
}

static bool benign_deleted(const char *path) {
    return rzd_contains_ci(path, "/cache/") ||
           rzd_contains_ci(path, "/code_cache/") ||
           rzd_contains_ci(path, "/tmp/") || rzd_contains_ci(path, ".tmp") ||
           rzd_contains_ci(path, ".apk");
}

static void probe_fds(struct rzd_ctx *ctx) {
    DIR *dir;
    struct dirent *ent;
    int fds = 0;
    int sus = 0;

    dir = opendir("/proc/self/fd");
    if (!dir) {
        rzd_blocked(ctx, "zygisk.fd", "/proc/self/fd", -errno);
        return;
    }

    while ((ent = readdir(dir)) != NULL) {
        char path[96];
        char link[RZD_PATH_MAX] = "";

        if (ent->d_name[0] == '.') continue;
        snprintf(path, sizeof(path), "/proc/self/fd/%s", ent->d_name);
        if (rzd_readlink(path, link, sizeof(link)) <= 0) continue;
        fds++;

        if (!strcmp(link, "anon_inode:yukizygisk-bootstrap") ||
            !strcmp(link, "anon_inode:[yukizygisk_exit]")) {
            rzd_add(ctx, "zygisk.fd", RZD_STRONG, "YukiZygisk descriptor %s -> %s",
                    ent->d_name, link);
            sus++;
            note_hit(ctx);
            continue;
        }
        if (strstr(link, "anon_inode") || strstr(link, "socket:") ||
            strstr(link, "pipe:") || strstr(link, "/dev/"))
            continue;

        if (rzd_restricted_path(link) || rzd_loader_keyword(link)) {
            if (sus < 3)
                rzd_add(ctx, "zygisk.fd", RZD_STRONG,
                        "descriptor %s -> %s, a path a packaged app never holds",
                        ent->d_name, link);
            sus++;
            note_hit(ctx);
            continue;
        }

        if (strstr(link, "(deleted)") && rzd_contains_ci(link, ".so") &&
            !benign_deleted(link)) {
            if (sus < 3)
                rzd_add(ctx, "zygisk.fd", RZD_WEAK,
                        "descriptor %s -> %s, a shared object unlinked while still "
                        "mapped", ent->d_name, link);
            sus++;
        }
    }

    closedir(dir);

    if (sus == 0)
        rzd_add(ctx, "zygisk.fd", RZD_INFO,
                "%d descriptor(s) resolve, none points into a loader tree", fds);
}

struct smaps_state {
    struct rzd_ctx *ctx;
    char path[RZD_PATH_MAX];
    bool exec;
    bool system;
    int private_dirty;
    int shared_dirty;
    int hits;
    int reported;
};

static void smaps_flush(struct smaps_state *st) {
    int dirty;

    if (!st->exec || !st->system || st->path[0] == '\0') return;
    dirty = st->private_dirty + st->shared_dirty;
    if (dirty < 8) return;

    if (st->reported < 3)
        rzd_add(st->ctx, "zygisk.smaps", RZD_STRONG,
                "%s carries %d kB of dirty private and shared executable pages, a "
                "read-only system code page was written", st->path, dirty);
    st->hits++;
    st->reported++;
    note_hit(st->ctx);
}

static bool smaps_line(char *line, void *ud) {
    struct smaps_state *st = ud;
    struct rzd_map map;

    if (rzd_map_line_parse(line, &map)) {
        smaps_flush(st);
        snprintf(st->path, sizeof(st->path), "%s", map.path);
        st->exec = map.perms[2] == 'x';
        st->system = rzd_contains_ci(map.path, "/system/") ||
                     rzd_contains_ci(map.path, "/vendor/") ||
                     rzd_contains_ci(map.path, "/apex/") ||
                     rzd_contains_ci(map.path, "/system_ext/") ||
                     rzd_contains_ci(map.path, "/product/");
        st->private_dirty = 0;
        st->shared_dirty = 0;
        return true;
    }

    if (strncmp(line, "Private_Dirty:", 14) == 0)
        st->private_dirty = atoi(line + 14);
    else if (strncmp(line, "Shared_Dirty:", 13) == 0)
        st->shared_dirty = atoi(line + 13);

    return true;
}

static void probe_smaps(struct rzd_ctx *ctx) {
    struct smaps_state st;

    memset(&st, 0, sizeof(st));
    st.ctx = ctx;
    if (rzd_scan_lines("/proc/self/smaps", smaps_line, &st) < 0) {
        rzd_blocked(ctx, "zygisk.smaps", "/proc/self/smaps", -EACCES);
        return;
    }
    smaps_flush(&st);

    if (st.hits == 0)
        rzd_add(ctx, "zygisk.smaps", RZD_INFO,
                "no executable system mapping carries dirty pages above 8 kB");
}

struct mallinfo2_compat {
    size_t arena;
    size_t ordblks;
    size_t smblks;
    size_t hblks;
    size_t hblkhd;
    size_t usmblks;
    size_t fsmblks;
    size_t uordblks;
    size_t fordblks;
    size_t keepcost;
};

static void probe_heap(struct rzd_ctx *ctx) {
    struct mallinfo2_compat info;
    struct mallinfo2_compat (*query)(void);
    void *libc;
    double ratio;

    libc = dlopen("libc.so", RTLD_NOW);
    if (!libc) {
        rzd_add(ctx, "zygisk.heap", RZD_INFO, "libc.so is not open: %s",
                dlerror() ? dlerror() : "no reason");
        return;
    }

    query = (struct mallinfo2_compat(*)(void))dlsym(libc, "mallinfo2");
    if (!query) {
        rzd_add(ctx, "zygisk.heap", RZD_INFO,
                "mallinfo2 is not exported by this libc, the arena shape stays "
                "unmeasured");
        dlclose(libc);
        return;
    }

    info = query();
    dlclose(libc);

    ratio = info.uordblks > 0
                ? (double)info.fordblks / (double)info.uordblks
                : 0.0;

    if ((info.fordblks >= 256u * 1024u && ratio >= 0.20) ||
        (info.fordblks >= 512u * 1024u && ratio >= 0.35)) {
        rzd_add(ctx, "zygisk.heap", RZD_WEAK,
                "heap keeps %zu KiB free against %zu KiB live (ratio %.2f), the "
                "shape of a trimmed allocation arena", info.fordblks / 1024,
                info.uordblks / 1024, ratio);
        note_hit(ctx);
    } else {
        rzd_add(ctx, "zygisk.heap", RZD_INFO,
                "heap free-kept %zu KiB against %zu KiB live (ratio %.2f)",
                info.fordblks / 1024, info.uordblks / 1024, ratio);
    }
}

void rzd_probe_zygisk(struct rzd_ctx *ctx) {
    probe_environment(ctx);
    probe_namespace(ctx);
    probe_linker_hooks(ctx);
    probe_vmap(ctx);
    probe_threads(ctx);
    probe_fds(ctx);
    probe_smaps(ctx);
    probe_heap(ctx);
}
