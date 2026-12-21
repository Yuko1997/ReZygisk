#include "probes.h"

#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define RZD_DEX_MAGIC "dex\n035"
#define RZD_DEX_REGION_MAX (64u << 20)
#define RZD_DEX_SCAN_BUDGET (576u << 20)
#define RZD_DEX_CHUNK 262144u
#define RZD_DEX_MAX_REGIONS 1024u

struct dex_region {
    unsigned long start;
    unsigned long size;
    char name[80];
};

struct region_list {
    struct dex_region *items;
    unsigned int count;
    unsigned int cap;
};

static sigjmp_buf g_dex_jmp;
static volatile sig_atomic_t g_dex_armed;
static int g_dex_mode;

enum {
    RZD_READ_UNKNOWN = 0,
    RZD_READ_VM = 1,
    RZD_READ_DIRECT = 2,
};

static void dex_segv(int sig) {
    if (g_dex_armed) {
        g_dex_armed = 0;
        siglongjmp(g_dex_jmp, 1);
    }
    _exit(128 + sig);
}

/*
 * process_vm_readv reports EFAULT instead of killing the process, so it is the
 * preferred reader. Where seccomp denies it, fall back to a guarded memcpy.
 */
static ssize_t dex_read(void *dst, const void *src, size_t len) {
    if (g_dex_mode == RZD_READ_UNKNOWN || g_dex_mode == RZD_READ_VM) {
        struct iovec local;
        struct iovec remote;
        ssize_t n;

        local.iov_base = dst;
        local.iov_len = len;
        remote.iov_base = (void *)src;
        remote.iov_len = len;

        n = (ssize_t)syscall(__NR_process_vm_readv, getpid(), &local, 1, &remote, 1,
                             0ul);
        if (n > 0) {
            g_dex_mode = RZD_READ_VM;
            return n;
        }

        if (errno != ENOSYS && errno != EPERM && errno != EACCES) {
            g_dex_mode = RZD_READ_VM;
            return -1;
        }

        g_dex_mode = RZD_READ_DIRECT;
    }

    if (sigsetjmp(g_dex_jmp, 1) == 0) {
        g_dex_armed = 1;
        memcpy(dst, src, len);
        g_dex_armed = 0;
        return (ssize_t)len;
    }

    g_dex_armed = 0;
    return -1;
}

static unsigned int le32(const unsigned char *p) {
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) |
           ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

static bool region_line(char *line, void *ud) {
    struct region_list *list = ud;
    unsigned long start = 0;
    unsigned long end = 0;
    unsigned long offset = 0;
    unsigned long inode = 0;
    char perms[8] = "";
    char dev[16] = "";
    char *path;
    size_t size;
    struct dex_region *slot;

    if (sscanf(line, "%lx-%lx %7s %lx %15s %lx", &start, &end, perms, &offset, dev,
               &inode) < 5)
        return true;

    if (perms[0] != 'r') return true;

    size = (size_t)(end - start);
    if (size == 0 || size > RZD_DEX_REGION_MAX) return true;

    path = strchr(line, '/');
    path = path ? path : strchr(line, '[');

    if (path) {
        size_t n = strlen(path);

        while (n && (path[n - 1] == '\n' || path[n - 1] == '\r')) path[--n] = '\0';
        if (!strstr(path, "[anon:") && !strstr(path, "/memfd:")) return true;
    }

    if (list->count >= list->cap) return true;

    slot = &list->items[list->count++];
    slot->start = start;
    slot->size = size;
    if (path)
        snprintf(slot->name, sizeof(slot->name), "%s", path);
    else
        slot->name[0] = '\0';

    return true;
}

static bool scan_region(struct region_list *list, unsigned char *buf,
                        unsigned int budget_share, struct dex_region *out,
                        unsigned int *file_size, unsigned int *class_defs,
                        unsigned long *scanned, unsigned int *reached,
                        bool *exhausted) {
    size_t idx;

    for (idx = 0; idx < list->count; idx++) {
        struct dex_region *r = &list->items[idx];
        unsigned long addr;
        unsigned long used = 0;

        (*reached)++;
        for (addr = r->start; addr < r->start + r->size; addr += RZD_DEX_CHUNK) {
            size_t want = r->start + r->size - addr;
            ssize_t got;
            size_t i;

            if (*scanned >= budget_share) {
                *exhausted = true;
                return false;
            }
            if (want > RZD_DEX_CHUNK) want = RZD_DEX_CHUNK;

            got = dex_read(buf, (const void *)addr, want);
            if (got <= 0) break;

            *scanned += (unsigned long)got;
            used += (unsigned long)got;

            for (i = 0; i + 0x70 <= (size_t)got; i++) {
                unsigned char *p = buf + i;
                unsigned int fs;
                unsigned int hs;
                unsigned int endian;
                unsigned int classes;

                if (memcmp(p, RZD_DEX_MAGIC, 8) != 0) continue;

                hs = le32(p + 0x24);
                endian = le32(p + 0x28);
                fs = le32(p + 0x20);
                classes = le32(p + 0x60);

                if (hs != 0x70) continue;
                if (endian != 0x12345678u) continue;
                if (fs < 0x70 || fs > r->size) continue;
                if (classes == 0 || classes > 20000) continue;

                *out = *r;
                out->start = addr + i;
                *file_size = fs;
                *class_defs = classes;
                return true;
            }
        }

        (void)used;
    }

    return false;
}

static bool collect_and_scan(struct region_list *list, unsigned char *buf,
                             struct dex_region *hit, unsigned int *file_size,
                             unsigned int *class_defs, unsigned long *scanned,
                             unsigned int *reached, bool *exhausted) {
    struct sigaction sa;
    struct sigaction old;
    bool found;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = dex_segv;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGSEGV, &sa, &old);
    sigaction(SIGBUS, &sa, &sa);

    found = scan_region(list, buf, RZD_DEX_SCAN_BUDGET, hit, file_size, class_defs,
                        scanned, reached, exhausted);

    sigaction(SIGSEGV, &old, NULL);
    sigaction(SIGBUS, &old, NULL);

    return found;
}

static void put_le32(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

/*
 * Plants a well-formed dex header in anonymous memory and confirms the scanner
 * finds it, so a negative scan means "no dex image", not "probe broken".
 */
static bool dexscan_plant_and_scan(void) {
    struct region_list list;
    struct dex_region hit;
    unsigned char *page;
    unsigned char *buf;
    unsigned int file_size = 0;
    unsigned int class_defs = 0;
    unsigned long scanned = 0;
    unsigned int reached = 0;
    bool exhausted = false;
    bool found;

    page = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return false;

    memcpy(page, RZD_DEX_MAGIC, 8);
    put_le32(page + 0x20, 0x4000u);
    put_le32(page + 0x24, 0x70u);
    put_le32(page + 0x28, 0x12345678u);
    put_le32(page + 0x60, 3u);

    memset(&list, 0, sizeof(list));
    memset(&hit, 0, sizeof(hit));
    buf = malloc(RZD_DEX_CHUNK + 16);
    list.items = calloc(RZD_DEX_MAX_REGIONS, sizeof(*list.items));
    if (!buf || !list.items) {
        free(buf);
        free(list.items);
        munmap(page, 65536);
        return false;
    }
    list.cap = RZD_DEX_MAX_REGIONS;

    if (rzd_scan_lines("/proc/self/maps", region_line, &list) < 0) {
        free(buf);
        free(list.items);
        munmap(page, 65536);
        return false;
    }

    /*
     * The planted page is the only region this self test has an opinion about.
     * Scanning the rest of the address space would spend the budget on memory
     * the app happens to own and turn a scanner that works into a reported
     * failure.
     */
    {
        unsigned int kept = 0;
        unsigned int j;

        for (j = 0; j < list.count; j++) {
            const struct dex_region *r = &list.items[j];

            if ((unsigned long)page < r->start ||
                (unsigned long)page + 4096ul > r->start + r->size)
                continue;
            list.items[kept++] = *r;
        }
        list.count = kept;
    }

    found = collect_and_scan(&list, buf, &hit, &file_size, &class_defs, &scanned,
                             &reached, &exhausted);

    free(buf);
    free(list.items);
    munmap(page, 65536);

    return found && file_size == 0x4000u && class_defs == 3u;
}

/*
 * Runs in a child so the planted page can never be mistaken for a payload later
 * in the parent's own address space.
 */
bool rzd_dexscan_selftest(void) {
    pid_t child;
    int status = 0;

    child = fork();
    if (child < 0) return false;
    if (child == 0) _exit(dexscan_plant_and_scan() ? 0 : 1);

    if (waitpid(child, &status, 0) != child) return false;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

void rzd_probe_dexscan(struct rzd_ctx *ctx) {
    struct region_list list;
    struct dex_region hit;
    unsigned long scanned = 0;
    unsigned int file_size = 0;
    unsigned int class_defs = 0;
    unsigned char *buf;

    memset(&list, 0, sizeof(list));
    memset(&hit, 0, sizeof(hit));

    buf = malloc(RZD_DEX_CHUNK + 16);
    list.items = calloc(RZD_DEX_MAX_REGIONS, sizeof(*list.items));
    if (!buf || !list.items) {
        free(buf);
        free(list.items);
        return;
    }
    list.cap = RZD_DEX_MAX_REGIONS;

    if (rzd_scan_lines("/proc/self/maps", region_line, &list) < 0) {
        rzd_blocked(ctx, "dex.scan", "/proc/self/maps", -errno);
        free(buf);
        free(list.items);
        return;
    }

    scanned = 0;
    {
        unsigned int reached = 0;
        bool exhausted = false;
        bool found = collect_and_scan(&list, buf, &hit, &file_size, &class_defs,
                                      &scanned, &reached, &exhausted);

        if (found) {
            ctx->dex_in_memory = 1;
            rzd_add(ctx, "dex.memory", RZD_DECISIVE,
                    "a complete dex image sits in anonymous memory at 0x%lx (%s, %u "
                    "bytes, %u class_defs); no file backs it",
                    hit.start, hit.name[0] ? hit.name : "unnamed anon", file_size,
                    class_defs);
        } else if (exhausted) {
            rzd_add(ctx, "dex.scan", RZD_INFO,
                    "%u of %u anonymous rw region(s) scanned within a %lu KiB "
                    "budget, no dex image found, the remaining region(s) stay "
                    "unread",
                    reached, list.count, scanned / 1024);
        } else {
            rzd_add(ctx, "dex.scan", RZD_INFO,
                    "%u anonymous rw region(s) below %u KiB, %lu KiB scanned, no dex "
                    "image found",
                    list.count, RZD_DEX_REGION_MAX / 1024, scanned / 1024);
        }
    }

    free(buf);
    free(list.items);
}

