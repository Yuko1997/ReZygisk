#include "probes.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

void rzd_add(struct rzd_ctx *ctx, const char *probe, enum rzd_level level,
             const char *fmt, ...) {
    struct rzd_finding *f;
    va_list ap;

    if (ctx->n_findings >= RZD_MAX_FINDINGS) {
        ctx->findings_dropped++;
        return;
    }

    f = &ctx->findings[ctx->n_findings++];
    f->probe = probe;
    f->level = level;

    va_start(ap, fmt);
    vsnprintf(f->detail, sizeof(f->detail), fmt, ap);
    va_end(ap);
}

void rzd_blocked(struct rzd_ctx *ctx, const char *probe, const char *path,
                 int err) {
    ctx->probes_blocked++;
    rzd_add(ctx, probe, RZD_INFO, "unobservable from app: %s -> %s", path,
            strerror(err < 0 ? -err : err));
}

bool rzd_contains_ci(const char *hay, const char *needle) {
    size_t nlen;
    size_t i;
    const char *p;

    if (!hay || !needle) return false;
    nlen = strlen(needle);
    if (nlen == 0) return false;

    for (p = hay; *p; p++) {
        for (i = 0; i < nlen; i++) {
            if (!p[i]) return false;
            if (tolower((unsigned char)p[i]) !=
                tolower((unsigned char)needle[i]))
                break;
        }
        if (i == nlen) return true;
    }
    return false;
}

bool rzd_contains_ci_n(const char *hay, size_t hay_len, const char *needle) {
    size_t nlen;
    size_t i;
    size_t p;

    if (!hay || !needle) return false;
    nlen = strlen(needle);
    if (nlen == 0 || hay_len < nlen) return false;

    for (p = 0; p + nlen <= hay_len; p++) {
        for (i = 0; i < nlen; i++) {
            if (tolower((unsigned char)hay[p + i]) !=
                tolower((unsigned char)needle[i]))
                break;
        }
        if (i == nlen) return true;
    }
    return false;
}

/*
 * The layout every Zygisk implementation shares: the payload lives under the
 * root manager's own directory, which a packaged app never maps. The tree names
 * outlive the implementations that introduced them, so the check keys on the
 * tree rather than on a loader name.
 */
bool rzd_module_tree_path(const char *path) {
    if (!path) return false;
    return rzd_contains_ci(path, "/data/adb") ||
           rzd_contains_ci(path, "/debug_ramdisk") ||
           rzd_contains_ci(path, "/sbin/.magisk");
}

/*
 * Paths a zygote-time loader can reach but a packaged app never maps: the module
 * trees plus the app-writable staging directory.
 */
bool rzd_restricted_path(const char *path) {
    if (!path) return false;
    return rzd_module_tree_path(path) ||
           rzd_contains_ci(path, "/data/local/tmp");
}

bool rzd_loader_keyword(const char *path) {
    if (!path) return false;
    return rzd_contains_ci(path, "zygisk") ||
           rzd_contains_ci(path, "magisk") ||
           rzd_contains_ci(path, "riru") ||
           rzd_contains_ci(path, "rezygisk") ||
           rzd_contains_ci(path, "csoloader") ||
           rzd_contains_ci(path, "machikado");
}

bool rzd_framework_keyword(const char *text) {
    static const char *const tokens[] = {
        "lsposed", "xposed", "edxposed", "lspd", "libxposed", "lspatch",
        "lsplant",
    };
    size_t i;

    if (!text) return false;
    for (i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++)
        if (rzd_contains_ci(text, tokens[i])) return true;
    return false;
}

/*
 * Reports whether guest machine code in this process is executed by a native
 * bridge rather than by the cpu. Under a bridge the guest libraries are mapped
 * read-only, the code that runs lives in memfd translation caches, and one
 * translated instruction expands into several host instructions. Every figure
 * this detector takes from page faults, code bytes or instruction counts is
 * therefore calibrated for a different machine, and the bridge names itself in
 * the mapping table of every process it carries.
 */
static const char *const k_bridge_tokens[] = {
    "native_bridge", "ndk_translation", "libnb.so", "houdini", "berberis",
    "libarm_translation",
};

static bool bridge_line(char *line, void *ud) {
    bool *hit = ud;
    size_t i;

    for (i = 0; i < sizeof(k_bridge_tokens) / sizeof(k_bridge_tokens[0]); i++) {
        if (rzd_contains_ci(line, k_bridge_tokens[i])) {
            *hit = true;
            return false;
        }
    }

    return true;
}

/*
 * The app zygote the system forks for this package runs in a zygote role, and
 * that role is what it is supposed to have there. A process in any other role
 * reading a zygote domain is looking at a role the system did not hand out.
 */
bool rzd_in_zygote_domain(void) {
    char buf[160];
    size_t len = 0;

    if (rzd_slurp("/proc/self/attr/current", buf, sizeof(buf) - 1, &len) < 0)
        return false;
    buf[len] = '\0';
    return rzd_contains_ci(buf, "zygote");
}

bool rzd_native_bridge(void) {
    bool hit = false;

    if (rzd_scan_lines("/proc/self/maps", bridge_line, &hit) < 0) return false;
    return hit;
}

/*
 * Reads this process's own memory by handing the address to write() on a pipe.
 * copy_from_user runs in write() without the dumpability gate that rejects
 * /proc/self/mem for an untrusted_app, so libc and linker structures stay
 * reachable after prctl(PR_SET_DUMPABLE, 0).
 */
int rzd_self_read(uintptr_t addr, void *out, size_t len) {
    static int fds[2] = { -1, -1 };
    size_t done = 0;
    int spins = 0;

    if (!out && len) return -EINVAL;

    if (fds[0] < 0) {
        int made[2];

        if (syscall(__NR_pipe2, made, O_CLOEXEC | O_NONBLOCK) != 0)
            return -errno;
        fds[0] = made[0];
        fds[1] = made[1];
    }

    while (done < len) {
        size_t chunk = len - done;
        size_t got = 0;
        ssize_t sent;

        if (chunk > 4096) chunk = 4096;
        sent = write(fds[1], (const void *)(addr + done), chunk);
        if (sent < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (sent == 0) return -EIO;

        while (got < (size_t)sent) {
            ssize_t n = read(fds[0], (char *)out + done + got, (size_t)sent - got);

            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN && spins++ < 64) continue;
                return -errno;
            }
            if (n == 0) return -EIO;
            got += (size_t)n;
        }
        done += (size_t)sent;
    }

    return 0;
}

uint64_t rzd_now_us(void) {
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000);
}

int rzd_scan_lines(const char *path, rzd_line_cb cb, void *ud) {
    FILE *fp;
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int ret = 0;

    fp = fopen(path, "re");
    if (!fp) return -errno;

    while ((len = getline(&line, &cap, fp)) >= 0) {
        if (len > 0 && line[len - 1] == '\n') line[--len] = '\0';
        if (len > 0 && line[len - 1] == '\r') line[--len] = '\0';
        if (!cb(line, ud)) break;
    }

    free(line);
    if (ferror(fp)) ret = -EIO;
    fclose(fp);
    return ret;
}

int rzd_slurp(const char *path, char *buf, size_t cap, size_t *out_len) {
    int fd;
    size_t used = 0;

    if (!buf || cap < 2) return -EINVAL;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    while (used + 1 < cap) {
        ssize_t got = read(fd, buf + used, cap - 1 - used);

        if (got < 0) {
            if (errno == EINTR) continue;
            {
                int err = -errno;
                close(fd);
                return err;
            }
        }
        if (got == 0) break;
        used += (size_t)got;
    }

    close(fd);
    buf[used] = '\0';
    if (out_len) *out_len = used;
    return (int)used;
}

int rzd_readlink(const char *path, char *buf, size_t cap) {
    ssize_t n;

    if (!buf || cap < 2) return -EINVAL;
    n = readlink(path, buf, cap - 1);
    if (n < 0) {
        buf[0] = '\0';
        return -errno;
    }
    buf[n] = '\0';
    return (int)n;
}

static bool parse_mount_line(char *line, struct rzd_mount *m) {
    char *tok[96];
    int ntok = 0;
    int sep = -1;
    int i;
    char *cur = line;

    memset(m, 0, sizeof(*m));

    while (*cur && ntok < 96) {
        while (*cur == ' ') cur++;
        if (!*cur) break;
        tok[ntok++] = cur;
        while (*cur && *cur != ' ') cur++;
        if (*cur) *cur++ = '\0';
    }

    if (ntok < 7) return false;
    if (sscanf(tok[2], "%u:%u", &m->major, &m->minor) != 2) return false;

    m->id = atoi(tok[0]);
    m->parent = atoi(tok[1]);
    snprintf(m->root, sizeof(m->root), "%s", tok[3]);
    snprintf(m->point, sizeof(m->point), "%s", tok[4]);
    snprintf(m->opts, sizeof(m->opts), "%s", tok[5]);

    for (i = 6; i < ntok; i++) {
        if (strcmp(tok[i], "-") == 0) {
            sep = i;
            break;
        }
    }
    if (sep < 0 || sep + 2 >= ntok) return false;

    snprintf(m->fstype, sizeof(m->fstype), "%s", tok[sep + 1]);
    snprintf(m->source, sizeof(m->source), "%s", tok[sep + 2]);

    for (i = 6; i < sep; i++) {
        if (strncmp(tok[i], "shared:", 7) == 0) {
            m->shared = true;
            m->shared_id = atoi(tok[i] + 7);
        } else if (strncmp(tok[i], "master:", 7) == 0) {
            m->master = true;
            m->master_id = atoi(tok[i] + 7);
        }
    }

    return true;
}

int rzd_read_mountinfo(pid_t pid, struct rzd_mount **out, size_t *out_n) {
    char path[64];
    char *data;
    char *line;
    struct rzd_mount *list;
    size_t len = 0;
    size_t cap = 1u << 16;
    size_t alloc = 256;
    size_t n = 0;
    int fd;

    if (!out || !out_n) return -EINVAL;
    if (pid > 0)
        snprintf(path, sizeof(path), "/proc/%d/mountinfo", (int)pid);
    else
        snprintf(path, sizeof(path), "/proc/self/mountinfo");

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    data = malloc(cap);
    if (!data) {
        close(fd);
        return -ENOMEM;
    }

    for (;;) {
        ssize_t got;

        if (len + 1 >= cap) {
            char *grown;

            cap *= 2;
            grown = realloc(data, cap);
            if (!grown) {
                free(data);
                close(fd);
                return -ENOMEM;
            }
            data = grown;
        }

        got = read(fd, data + len, cap - 1 - len);
        if (got < 0) {
            if (errno == EINTR) continue;
            {
                int err = -errno;
                free(data);
                close(fd);
                return err;
            }
        }
        if (got == 0) break;
        len += (size_t)got;
    }

    close(fd);
    data[len] = '\0';

    list = calloc(alloc, sizeof(*list));
    if (!list) {
        free(data);
        return -ENOMEM;
    }

    line = data;
    while (line && *line) {
        char *nl = strchr(line, '\n');

        if (nl) *nl = '\0';

        if (n == alloc) {
            struct rzd_mount *grown;

            alloc *= 2;
            grown = realloc(list, alloc * sizeof(*list));
            if (!grown) {
                free(list);
                free(data);
                return -ENOMEM;
            }
            list = grown;
        }

        if (parse_mount_line(line, &list[n])) n++;
        line = nl ? nl + 1 : NULL;
    }

    free(data);
    *out = list;
    *out_n = n;
    return 0;
}

void rzd_free_mountinfo(struct rzd_mount *list) {
    free(list);
}

const struct rzd_mount *rzd_find_mount(const struct rzd_ctx *ctx,
                                      const char *point) {
    size_t i;

    for (i = 0; i < ctx->n_mounts; i++)
        if (strcmp(ctx->mounts[i].point, point) == 0) return &ctx->mounts[i];
    return NULL;
}

bool rzd_map_line_parse(const char *line, struct rzd_map *map) {
    unsigned long long start = 0;
    unsigned long long end = 0;
    unsigned long long offset = 0;
    unsigned long long inode = 0;
    char perms[8] = "";
    char dev[16] = "";
    int path_at = 0;
    const char *path;
    size_t len;

    if (!line || !map) return false;
    if (sscanf(line, "%llx-%llx %7s %llx %15s %llu %n", &start, &end, perms,
               &offset, dev, &inode, &path_at) != 6)
        return false;

    memset(map, 0, sizeof(*map));
    map->start = (uintptr_t)start;
    map->end = (uintptr_t)end;
    snprintf(map->perms, sizeof(map->perms), "%s", perms);
    map->offset = (uint64_t)offset;
    snprintf(map->dev, sizeof(map->dev), "%s", dev);
    map->inode = (uint64_t)inode;

    if (path_at > 0) {
        path = line + path_at;
        while (*path == ' ' || *path == '\t') path++;
        len = strlen(path);
        while (len > 0 && (path[len - 1] == '\n' || path[len - 1] == '\r' ||
                           path[len - 1] == ' '))
            len--;
        if (len >= sizeof(map->path)) len = sizeof(map->path) - 1;
        memcpy(map->path, path, len);
        map->path[len] = '\0';
    }

    return map->end > map->start;
}

struct rzd_map *rzd_maps_snapshot(size_t *out_n) {
    FILE *fp;
    char line[768];
    struct rzd_map *list;
    size_t cap = 512;
    size_t n = 0;

    if (out_n) *out_n = 0;

    fp = fopen("/proc/self/maps", "re");
    if (!fp) return NULL;

    list = calloc(cap, sizeof(*list));
    if (!list) {
        fclose(fp);
        return NULL;
    }

    while (fgets(line, sizeof(line), fp)) {
        if (n == cap) {
            struct rzd_map *grown;

            cap *= 2;
            grown = realloc(list, cap * sizeof(*list));
            if (!grown) break;
            list = grown;
        }
        if (rzd_map_line_parse(line, &list[n])) n++;
    }

    fclose(fp);
    if (out_n) *out_n = n;
    return list;
}

int rzd_maps_each(rzd_map_cb cb, void *ud) {
    struct rzd_map *list;
    size_t n = 0;
    size_t i;

    list = rzd_maps_snapshot(&n);
    if (!list) return -errno;

    for (i = 0; i < n; i++)
        if (!cb(&list[i], ud)) break;

    free(list);
    return 0;
}

const struct rzd_map *rzd_map_lookup(const struct rzd_map *list, size_t n,
                                     uintptr_t addr) {
    size_t i;

    for (i = 0; i < n; i++)
        if (addr >= list[i].start && addr < list[i].end) return &list[i];
    return NULL;
}
