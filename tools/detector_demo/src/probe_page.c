#include "probes.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/*
 * Page level residue. A loader that puts every byte and every permission back
 * the way it found them still leaves the copy on write accounting behind,
 * because the kernel charged that write to this process when the store landed
 * and user space has no interface that gives it back.
 */

#define RZD_PAGE_SIZE 4096u
#define RZD_COW_DIRTY_FLOOR 4u
#define RZD_TLS_KEY_PROBE 24

static bool core_library(const char *path) {
    static const char *const names[] = {
        "/libc.so", "/libm.so", "/libdl.so", "/libart.so",
        "/libandroid_runtime.so", "/linker64", "/libc++.so",
    };
    size_t i;

    if (!path || !path[0]) return false;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (rzd_contains_ci(path, names[i])) return true;
    return false;
}

static bool page_present(uintptr_t addr) {
    unsigned char vec = 0;
    uintptr_t base = addr & ~(uintptr_t)(RZD_PAGE_SIZE - 1);

    if (mincore((void *)base, RZD_PAGE_SIZE, &vec) != 0) return false;
    return (vec & 1) != 0;
}

struct cow_state {
    struct rzd_ctx *ctx;
    struct rzd_map map;
    bool active;
    unsigned long private_dirty;
    unsigned long shared_dirty;
    unsigned char *vec;
    size_t vec_pages;
    int segments;
    int dirty;
    int reported;
    unsigned long dirty_kib;
    unsigned long exec_pages;
    unsigned long exec_present;
};

static void cow_warmth(struct cow_state *st) {
    size_t pages = (size_t)((st->map.end - st->map.start) / RZD_PAGE_SIZE);
    size_t i;

    if (st->map.perms[2] != 'x') return;
    if (pages == 0 || pages > st->vec_pages) return;
    if (mincore((void *)st->map.start, pages * RZD_PAGE_SIZE, st->vec) != 0) return;

    for (i = 0; i < pages; i++) {
        st->exec_pages++;
        if (st->vec[i] & 1) st->exec_present++;
    }
}

static void cow_flush(struct cow_state *st) {
    if (!st->active) return;
    st->active = false;
    st->segments++;

    if (st->private_dirty < RZD_COW_DIRTY_FLOOR) return;

    st->dirty++;
    st->dirty_kib += st->private_dirty;
    if (st->reported < 3) {
        rzd_add(st->ctx, "page.cow", RZD_STRONG,
                "%s %s 0x%lx-0x%lx holds %lu KiB private dirty against %lu KiB "
                "shared, and a code page inherited from the process that loaded "
                "it stays shared until this process stores instruction bytes into "
                "it",
                st->map.path, st->map.perms, (unsigned long)st->map.start,
                (unsigned long)st->map.end, st->private_dirty, st->shared_dirty);
        st->reported++;
    }
}

static bool cow_line(char *line, void *ud) {
    struct cow_state *st = ud;
    struct rzd_map next;

    if (rzd_map_line_parse(line, &next)) {
        if (st->active) {
            cow_warmth(st);
            cow_flush(st);
        }
        st->map = next;
        st->private_dirty = 0;
        st->shared_dirty = 0;
        /*
         * Only an executable segment prices a rewrite of the object. The loader
         * writes the relro range of every library it relocates in this process
         * and relro never lands in a segment that carries the execute bit, so a
         * private page under this filter was stored into as code.
         */
        st->active = core_library(st->map.path) && st->map.perms[2] == 'x';
        return true;
    }

    if (strncmp(line, "Private_Dirty:", 14) == 0)
        st->private_dirty = strtoul(line + 14, NULL, 10);
    else if (strncmp(line, "Shared_Dirty:", 13) == 0)
        st->shared_dirty = strtoul(line + 13, NULL, 10);

    return true;
}

void rzd_probe_page(struct rzd_ctx *ctx) {
    struct cow_state st;
    struct {
        const char *name;
        uintptr_t addr;
    } hot[12];
    int n_hot = 0;
    int absent = 0;
    int i;
    pthread_key_t keys[RZD_TLS_KEY_PROBE];
    int made = 0;
    int nonnull = 0;
    int contiguous = 1;
    unsigned first_key = 0;
    unsigned last_key = 0;

    memset(&st, 0, sizeof(st));
    st.ctx = ctx;
    st.vec_pages = 8192;
    st.vec = malloc(st.vec_pages);

    if (!st.vec) {
        rzd_add(ctx, "page.cow", RZD_INFO,
                "no buffer for the residency read, the section is skipped");
        return;
    }

    if (rzd_scan_lines("/proc/self/smaps", cow_line, &st) < 0) {
        rzd_blocked(ctx, "page.cow", "/proc/self/smaps", -errno);
        free(st.vec);
        return;
    }
    if (st.active) {
        cow_warmth(&st);
        cow_flush(&st);
    }

    if (st.dirty == 0)
        rzd_add(ctx, "page.cow", RZD_INFO,
                "%d executable core segment(s) carry no private dirty page, so none "
                "of them had instruction bytes stored into it after this process "
                "inherited it",
                st.segments);

    /*
     * A function that has just returned has to leave its own page present,
     * because running it faulted that page in. Reading a page as absent right
     * after calling into it means the page table no longer describes the code
     * that ran.
     */
    (void)getpid();
    hot[n_hot].name = "getpid";
    hot[n_hot++].addr = (uintptr_t)&getpid;
    (void)syscall(SYS_gettid);
    hot[n_hot].name = "syscall";
    hot[n_hot++].addr = (uintptr_t)&syscall;
    {
        struct timespec ts;

        (void)clock_gettime(CLOCK_MONOTONIC, &ts);
        hot[n_hot].name = "clock_gettime";
        hot[n_hot++].addr = (uintptr_t)&clock_gettime;
    }
    (void)prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    hot[n_hot].name = "prctl";
    hot[n_hot++].addr = (uintptr_t)&prctl;
    {
        struct stat sb;

        (void)stat("/dev/null", &sb);
        hot[n_hot].name = "stat";
        hot[n_hot++].addr = (uintptr_t)&stat;
    }
    (void)access("/dev/null", F_OK);
    hot[n_hot].name = "access";
    hot[n_hot++].addr = (uintptr_t)&access;
    {
        int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);

        if (fd >= 0) close(fd);
        hot[n_hot].name = "open";
        hot[n_hot++].addr = (uintptr_t)&open;
    }
    {
        char buf[64];

        (void)readlink("/proc/self/exe", buf, sizeof(buf));
        hot[n_hot].name = "readlink";
        hot[n_hot++].addr = (uintptr_t)&readlink;
    }
    (void)dlsym(RTLD_DEFAULT, "getpid");
    hot[n_hot].name = "dlsym";
    hot[n_hot++].addr = (uintptr_t)&dlsym;
    {
        void *chunk = malloc(16);

        free(chunk);
        hot[n_hot].name = "malloc";
        hot[n_hot++].addr = (uintptr_t)&malloc;
    }
    (void)getpriority(PRIO_PROCESS, 0);
    hot[n_hot].name = "getpriority";
    hot[n_hot++].addr = (uintptr_t)&getpriority;

    for (i = 0; i < n_hot; i++)
        if (!page_present(hot[i].addr)) absent++;

    if (absent) {
        rzd_add(ctx, "page.mincore", RZD_STRONG,
                "%d of %d function(s) invoked here read as absent from the page "
                "they just ran on, first %s at 0x%lx",
                absent, n_hot, hot[n_hot - 1].name,
                (unsigned long)hot[n_hot - 1].addr);
    } else {
        rzd_add(ctx, "page.mincore", RZD_INFO,
                "%d function(s) invoked here stay present on the page they ran on; "
                "%lu of %lu executable core page(s) read as cached",
                n_hot, st.exec_present, st.exec_pages);
    }

    free(st.vec);

    /*
     * Bionic hands out thread local storage keys from a bitmap and keeps the
     * slot of a deleted key free. A loader that allocates a key and deletes it
     * therefore leaves the run of keys it handed out non contiguous, while a
     * process that never did reads as one block.
     */
    for (i = 0; i < RZD_TLS_KEY_PROBE; i++) {
        if (pthread_key_create(&keys[i], NULL) != 0) break;
        made++;
    }

    if (made > 0) {
        first_key = (unsigned)keys[0];
        last_key = (unsigned)keys[made - 1];
    }
    for (i = 0; i < made; i++) {
        if (i > 0 && (unsigned)keys[i] != (unsigned)keys[i - 1] + 1) contiguous = 0;
        if (pthread_getspecific(keys[i]) != NULL) nonnull++;
    }
    for (i = 0; i < made; i++) pthread_key_delete(keys[i]);

    rzd_add(ctx, "page.tlskey", RZD_INFO,
            "%d key(s) created in this process, first %u last %u, contiguous %d, "
            "and %d of them already carried a thread value", made, first_key,
            last_key, contiguous, nonnull);
}
