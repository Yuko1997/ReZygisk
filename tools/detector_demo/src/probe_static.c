#define _GNU_SOURCE 1

#include "probes.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <link.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#define RZD_PAGE 4096u
#define RZD_FAULT_AROUND 65536u

static size_t runtime_page(void) {
    long v = sysconf(_SC_PAGESIZE);

    return v > 0 ? (size_t)v : RZD_PAGE;
}
#define RZD_PTE_PAGES 1024
#define RZD_GOT_OBJECTS 16

static char smaps_dump[393216];
static size_t smaps_used;
static char pte_dump[24576];
static size_t pte_used;
static char hotpte_dump[8192];
static size_t hotpte_used;

struct sig_capture {
    int signo;
    uintptr_t handler;
    int flags;
};

static struct sig_capture signals[64];
static int signal_count;
static int signal_ignored;
static int altstack_flags = -1;
static size_t altstack_size;

static long thread_minflt(void) {
    struct rusage ru;

    if (getrusage(RUSAGE_THREAD, &ru) != 0) return -1;
    return ru.ru_minflt;
}

static const struct rzd_map *exec_owner(const struct rzd_map *maps, size_t n,
                                        uintptr_t addr, const char **owner) {
    const struct rzd_map *m = rzd_map_lookup(maps, n, addr);

    if (owner) *owner = m && m->path[0] ? m->path : "[anonymous]";
    if (!m || m->perms[2] != 'x') return NULL;
    return m;
}

/*
 * A page whose code already ran cannot fault on its first read unless the
 * entry was dropped after the code ran. The probe therefore prices a page table
 * instead of the bytes: mincore answers whether the page cache holds the page,
 * while this answers whether this process still maps it.
 */
static void probe_pte(struct rzd_ctx *ctx) {
    static const char *const names[] = {
        "libandroid_runtime.so", "libselinux.so", "libc.so", "app_process64",
    };
    struct rzd_map *maps;
    size_t n_maps = 0;
    size_t mi;
    size_t ni;
    unsigned long pages = 0;
    unsigned long faults = 0;
    unsigned long reported = 0;
    unsigned long warm = 0;
    volatile unsigned char sink = 0;
    int segments = 0;
    const char *first_path = "";

    maps = rzd_maps_snapshot(&n_maps);
    if (!maps) {
        rzd_blocked(ctx, "page.pte", "/proc/self/maps", -1);
        return;
    }

    pte_used = (size_t)snprintf(pte_dump, sizeof(pte_dump),
                                "page probe over executable segments\n");

    for (mi = 0; mi < n_maps; mi++) {
        const struct rzd_map *m = &maps[mi];
        int match = 0;
        uintptr_t p;

        if (m->perms[0] != 'r' || m->perms[2] != 'x' || !m->path[0]) continue;
        for (ni = 0; ni < sizeof(names) / sizeof(names[0]); ni++)
            if (rzd_contains_ci(m->path, names[ni])) match = 1;
        if (!match) continue;
        segments++;

        unsigned long page = runtime_page();
        long before = thread_minflt();
        int pass;

        /*
         * The kernel fills up to 64 KiB around a faulting file page, so a
         * sequential walk reads fifteen neighbours that the fault before it
         * already brought in. Each 64 KiB bucket is therefore entered through
         * its first page before the pages behind it are read.
         */
        for (pass = 0; pass < 2; pass++)
        for (p = m->start; p + page <= m->end; p += page) {
            unsigned long off = (unsigned long)(p - m->start);
            bool head = (off % RZD_FAULT_AROUND) == 0;
            long after;

            if ((pass == 0) != head) continue;
            if (before < 0) before = thread_minflt();
            sink ^= *(volatile unsigned char *)p;
            after = thread_minflt();
            pages++;

            if (before < 0 || after < before) {
                before = after;
                continue;
            }
            if (after == before) {
                warm++;
                before = after;
                continue;
            }
            faults++;
            before = after;
            if (!first_path[0]) {
                first_path = m->path;
            }
            if (pte_used + 160 < sizeof(pte_dump)) {
                int wrote = snprintf(pte_dump + pte_used,
                                     sizeof(pte_dump) - pte_used,
                                     "%s 0x%lx off=+0x%lx fault=%ld\n", m->path,
                                     (unsigned long)p, off, after - before);

                if (wrote > 0) pte_used += (size_t)wrote;
            }
            if (reported < 4) {
                rzd_add(ctx, "page.pte", RZD_INFO,
                        "page 0x%lx in %s at +0x%lx faulted on a read that should "
                        "have found it resident (%ld fault(s))",
                        (unsigned long)p, m->path, off, after - before);
                reported++;
            }
        }
    }
    (void)sink;

    rzd_add(ctx, "page.pte", RZD_INFO,
            "%lu page(s) over %d executable segment(s) of libandroid_runtime, "
            "libselinux, libc and app_process64 were read, %lu were already "
            "present and %lu faulted in%s%s; a clean launch leaves cold pages in "
            "this range too, so this count stays a reading and the hot function "
            "pages below decide",
            pages, segments, warm, faults, first_path[0] ? ", first " : "",
            first_path[0] ? first_path : "");

    free(maps);
}

struct hot_symbol {
    const char *library;
    const char *name;
    const char *label;
    bool substring;
};

static const struct hot_symbol hot_symbols[] = {
    {"libandroid_runtime.so", "ForkCommon", "ForkCommon", true},
    {"libandroid_runtime.so", "forkApp", "forkApp", true},
    {"libandroid_runtime.so", "set_app_zygote_seccomp_filter",
     "set_app_zygote_seccomp_filter", true},
    {"libselinux.so", "selinux_android_setcontext",
     "selinux_android_setcontext", false},
    {"libc.so", "unshare", "unshare", false},
    {"libc.so", "setresuid", "setresuid", false},
    {"libc.so", "setresgid", "setresgid", false},
    {"libc.so", "setgroups", "setgroups", false},
};

static int symbol_value(const char *path, const char *needle, bool substring,
                        uintptr_t *value, size_t *size) {
    int fd;
    struct stat sb;
    const ElfW(Ehdr) *eh;
    const ElfW(Shdr) *sh;
    void *map;
    int found = -ENOENT;
    size_t i;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    if (fstat(fd, &sb) != 0 || sb.st_size < (off_t)sizeof(ElfW(Ehdr))) {
        close(fd);
        return -EINVAL;
    }
    map = mmap(NULL, (size_t)sb.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return -errno;
    eh = (const ElfW(Ehdr) *)map;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_shentsize != sizeof(ElfW(Shdr)) || eh->e_shoff == 0) {
        munmap(map, (size_t)sb.st_size);
        return -EINVAL;
    }
    sh = (const ElfW(Shdr) *)((const char *)map + eh->e_shoff);
    for (i = 0; i < eh->e_shnum && found < 0; i++) {
        const ElfW(Sym) *syms;
        const char *strs;
        size_t n;
        size_t j;

        if (sh[i].sh_type != SHT_DYNSYM || sh[i].sh_link >= eh->e_shnum ||
            sh[i].sh_entsize != sizeof(ElfW(Sym)))
            continue;
        syms = (const ElfW(Sym) *)((const char *)map + sh[i].sh_offset);
        strs = (const char *)map + sh[sh[i].sh_link].sh_offset;
        n = sh[i].sh_size / sizeof(ElfW(Sym));
        for (j = 0; j < n; j++) {
            const char *name = strs + syms[j].st_name;
            bool hit = substring ? strstr(name, needle) != NULL
                                 : strcmp(name, needle) == 0;

            if (!hit || syms[j].st_shndx == SHN_UNDEF) continue;
            *value = (uintptr_t)syms[j].st_value;
            *size = (size_t)syms[j].st_size;
            found = 0;
            break;
        }
    }
    munmap(map, (size_t)sb.st_size);
    return found;
}

static uintptr_t library_base(const struct rzd_map *maps, size_t n,
                              const char *name, char *path, size_t cap) {
    size_t i;

    for (i = 0; i < n; i++) {
        if (maps[i].offset != 0 || !maps[i].path[0]) continue;
        if (!strstr(maps[i].path, name)) continue;
        snprintf(path, cap, "%s", maps[i].path);
        return maps[i].start;
    }
    return 0;
}

/*
 * The whole segment scan carries a baseline: pages that never ran are cold in
 * both states. This scan prices only the pages that the fork and specialize
 * path itself executed, so a missing entry there has one cause.
 */
static void probe_hotpte(struct rzd_ctx *ctx) {
    struct rzd_map *maps;
    size_t n_maps = 0;
    uintptr_t pages[32];
    const char *labels[32];
    size_t n_pages = 0;
    size_t i;
    unsigned long faults = 0;
    unsigned long present = 0;
    int found = 0;
    volatile unsigned char sink = 0;

    maps = rzd_maps_snapshot(&n_maps);
    if (!maps) {
        rzd_blocked(ctx, "page.hotpte", "/proc/self/maps", -1);
        return;
    }
    hotpte_used = (size_t)snprintf(hotpte_dump, sizeof(hotpte_dump),
                                   "pages backing the fork and specialize path\n");

    for (i = 0; i < sizeof(hot_symbols) / sizeof(hot_symbols[0]); i++) {
        char path[256] = "";
        uintptr_t base;
        uintptr_t value = 0;
        size_t size = 0;
        uintptr_t p;

        base = library_base(maps, n_maps, hot_symbols[i].library, path,
                            sizeof(path));
        if (!base) continue;
        if (symbol_value(path, hot_symbols[i].name, hot_symbols[i].substring,
                         &value, &size) != 0)
            continue;
        if (size == 0) size = 1;
        found++;
        for (p = base + (value & ~(uintptr_t)(RZD_PAGE - 1));
             p < base + value + size; p += RZD_PAGE) {
            size_t k;
            bool seen = false;

            for (k = 0; k < n_pages; k++)
                if (pages[k] == p) seen = true;
            if (seen || n_pages >= sizeof(pages) / sizeof(pages[0])) continue;
            pages[n_pages] = p;
            labels[n_pages] = hot_symbols[i].label;
            n_pages++;
        }
    }
    free(maps);

    for (i = 0; i < n_pages; i++) {
        long before = thread_minflt();
        long after;

        sink ^= *(volatile unsigned char *)pages[i];
        after = thread_minflt();
        if (before < 0 || after < before) continue;
        if (after == before) {
            present++;
            continue;
        }
        faults++;
        if (hotpte_used + 128 < sizeof(hotpte_dump)) {
            int wrote = snprintf(hotpte_dump + hotpte_used,
                                 sizeof(hotpte_dump) - hotpte_used,
                                 "%s 0x%lx fault=%ld\n", labels[i],
                                 (unsigned long)pages[i], after - before);

            if (wrote > 0) hotpte_used += (size_t)wrote;
        }
    }
    (void)sink;

    if (found == 0) {
        rzd_add(ctx, "page.hotpte", RZD_INFO,
                "none of the %d fork and specialize symbols resolve from the "
                "loaded libraries, so their pages stay unobserved",
                (int)(sizeof(hot_symbols) / sizeof(hot_symbols[0])));
    } else if (faults) {
        rzd_add(ctx, "page.hotpte", RZD_WEAK,
                "%lu of %zu page(s) backing %d fork and specialize symbol(s) "
                "faulted on first read, so their page table entries were not "
                "held although this code ran in the parent",
                faults, n_pages, found);
    } else {
        rzd_add(ctx, "page.hotpte", RZD_INFO,
                "%lu of %zu page(s) backing %d fork and specialize symbol(s) "
                "were already present on first read", present, n_pages, found);
    }
}

static bool smaps_target(const char *path) {
    if (!path || !path[0]) return false;
    return !strncmp(path, "/system/", 8) || !strncmp(path, "/apex/", 6) ||
           !strncmp(path, "/vendor/", 8) ||
           rzd_contains_ci(path, "app_process64") ||
           rzd_contains_ci(path, "boot-framework.art") ||
           rzd_contains_ci(path, "boot.art");
}

/*
 * Private_Dirty only prices stores made after the fork. A loader that rewrote a
 * zygote page before the fork leaves the child a shared dirty page instead, and
 * that page stays dirty even after the bytes are put back. Both fields are
 * therefore recorded, for every file backed segment and not only the six core
 * libraries.
 */
static void probe_smaps(struct rzd_ctx *ctx) {
    struct {
        struct rzd_map map;
        unsigned long pd;
        unsigned long sd;
        unsigned long rss;
        unsigned long pss;
        bool active;
    } cur;
    char line[512];
    FILE *fp;
    unsigned long segments = 0;
    unsigned long total_pd = 0;
    unsigned long total_sd = 0;
    unsigned long exec_sd = 0;
    unsigned long exec_segments = 0;
    unsigned long dirty_pd = 0;
    char first_exec[256] = "";
    unsigned long first_exec_kib = 0;

    memset(&cur, 0, sizeof(cur));
    smaps_used = 0;
    fp = fopen("/proc/self/smaps", "r");
    if (!fp) {
        rzd_blocked(ctx, "page.shared", "/proc/self/smaps", -1);
        return;
    }
    smaps_used = (size_t)snprintf(smaps_dump, sizeof(smaps_dump),
                                  "path perms start end offset "
                                  "private_dirty shared_dirty rss pss\n");

    while (fgets(line, sizeof(line), fp)) {
        struct rzd_map next;

        if (rzd_map_line_parse(line, &next)) {
            if (cur.active && smaps_target(cur.map.path)) {
                segments++;
                total_pd += cur.pd;
                total_sd += cur.sd;
                if (cur.pd >= 4) dirty_pd++;
                if (cur.map.perms[2] == 'x' && cur.sd >= 4) {
                    exec_segments++;
                    exec_sd += cur.sd;
                    if (!first_exec[0]) {
                        snprintf(first_exec, sizeof(first_exec), "%s",
                                 cur.map.path);
                        first_exec_kib = cur.sd;
                    }
                }
                if (smaps_used + 320 < sizeof(smaps_dump)) {
                    int wrote = snprintf(smaps_dump + smaps_used,
                                         sizeof(smaps_dump) - smaps_used,
                                         "%s %s 0x%lx 0x%lx 0x%llx %lu %lu %lu "
                                         "%lu\n",
                                         cur.map.path, cur.map.perms,
                                         (unsigned long)cur.map.start,
                                         (unsigned long)cur.map.end,
                                         (unsigned long long)cur.map.offset, cur.pd,
                                         cur.sd, cur.rss, cur.pss);

                    if (wrote > 0) smaps_used += (size_t)wrote;
                }
            }
            cur.map = next;
            cur.pd = cur.sd = cur.rss = cur.pss = 0;
            cur.active = true;
            continue;
        }
        if (!cur.active) continue;
        if (!strncmp(line, "Private_Dirty:", 14))
            cur.pd = strtoul(line + 14, NULL, 10);
        else if (!strncmp(line, "Shared_Dirty:", 13))
            cur.sd = strtoul(line + 13, NULL, 10);
        else if (!strncmp(line, "Rss:", 4))
            cur.rss = strtoul(line + 4, NULL, 10);
        else if (!strncmp(line, "Pss:", 4))
            cur.pss = strtoul(line + 4, NULL, 10);
    }
    if (cur.active && smaps_target(cur.map.path)) {
        segments++;
        total_pd += cur.pd;
        total_sd += cur.sd;
        if (cur.pd >= 4) dirty_pd++;
        if (cur.map.perms[2] == 'x' && cur.sd >= 4) {
            exec_segments++;
            exec_sd += cur.sd;
            if (!first_exec[0]) {
                snprintf(first_exec, sizeof(first_exec), "%s", cur.map.path);
                first_exec_kib = cur.sd;
            }
        }
        if (smaps_used + 320 < sizeof(smaps_dump)) {
            int wrote = snprintf(smaps_dump + smaps_used,
                                 sizeof(smaps_dump) - smaps_used,
                                 "%s %s 0x%lx 0x%lx 0x%llx %lu %lu %lu %lu\n",
                                 cur.map.path, cur.map.perms,
                                 (unsigned long)cur.map.start,
                                 (unsigned long)cur.map.end,
                                 (unsigned long long)cur.map.offset, cur.pd,
                                 cur.sd, cur.rss, cur.pss);

            if (wrote > 0) smaps_used += (size_t)wrote;
        }
    }
    fclose(fp);

    if (exec_segments) {
        rzd_add(ctx, "page.shared", RZD_STRONG,
                "%lu executable segment(s) under /system, /apex or /vendor carry "
                "%lu KiB shared dirty in total, first %s with %lu KiB; a store "
                "made before this process was forked is charged here and stays "
                "charged after the bytes are restored",
                exec_segments, exec_sd, first_exec, first_exec_kib);
    } else {
        rzd_add(ctx, "page.shared", RZD_INFO,
                "%lu file backed segment(s) under /system, /apex and /vendor hold "
                "%lu KiB private dirty and %lu KiB shared dirty in total; %lu of "
                "them carry at least 4 KiB private dirty, and no executable "
                "segment carries shared dirty",
                segments, total_pd, total_sd, dirty_pd);
    }
}

struct got_state {
    struct rzd_ctx *ctx;
    const struct rzd_map *maps;
    size_t n_maps;
    int objects;
    int slots;
    int outside;
    int reported;
};

static int scan_jmprel(struct got_state *st, const char *name, uintptr_t image,
                       uintptr_t bias) {
    const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *)image;
    const ElfW(Phdr) *ph;
    const ElfW(Dyn) *dyn = NULL;
    const ElfW(Rela) *jmprel = NULL;
    size_t pltrelsz = 0;
    unsigned long pltrel = 0;
    const ElfW(Rela) *rela = NULL;
    size_t relasz = 0;
    size_t i;
    size_t j;

    if (!image || memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) return 0;
    if (eh->e_type != ET_DYN) return 0;
    ph = (const ElfW(Phdr) *)(image + eh->e_phoff);
    for (i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_DYNAMIC) {
            dyn = (const ElfW(Dyn) *)(bias + ph[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;
    for (; dyn->d_tag != DT_NULL; dyn++) {
        if (dyn->d_tag == DT_JMPREL) jmprel = (const ElfW(Rela) *)(bias + dyn->d_un.d_ptr);
        else if (dyn->d_tag == DT_PLTRELSZ) pltrelsz = dyn->d_un.d_val;
        else if (dyn->d_tag == DT_PLTREL) pltrel = dyn->d_un.d_val;
        else if (dyn->d_tag == DT_RELA) rela = (const ElfW(Rela) *)(bias + dyn->d_un.d_ptr);
        else if (dyn->d_tag == DT_RELASZ) relasz = dyn->d_un.d_val;
    }
    st->objects++;
    if (jmprel && pltrel == DT_RELA)
    for (j = 0; j < pltrelsz / sizeof(ElfW(Rela)); j++) {
        uintptr_t slot = bias + jmprel[j].r_offset;
        uintptr_t value = 0;
        const char *owner = "";

        if (!rzd_map_lookup(st->maps, st->n_maps, slot)) continue;
        memcpy(&value, (const void *)slot, sizeof(value));
        st->slots++;
        if (value == 0) continue;
        if (!exec_owner(st->maps, st->n_maps, value, &owner)) {
            st->outside++;
            if (st->reported < 4) {
                rzd_add(st->ctx, "page.got", RZD_STRONG,
                        "%s relocates slot 0x%lx to 0x%lx, which no executable "
                        "mapping owns (%s); a function pointer that survives a "
                        "loader's removal cannot point outside every image",
                        name, (unsigned long)slot, (unsigned long)value, owner);
                st->reported++;
            }
        }
    }
    /*
     * Full RELRO moves most function pointers out of the jump table and into
     * GLOB_DAT and RELATIVE entries, which a jump table walk never reaches.
     */
    for (j = 0; rela && j < relasz / sizeof(ElfW(Rela)); j++) {
        unsigned int type = (unsigned int)ELF64_R_TYPE(rela[j].r_info);
        uintptr_t slot = bias + rela[j].r_offset;
        uintptr_t value = 0;
        const char *owner = "";

        if (type != R_AARCH64_GLOB_DAT) continue;
        if (!rzd_map_lookup(st->maps, st->n_maps, slot)) continue;
        memcpy(&value, (const void *)slot, sizeof(value));
        st->slots++;
        if (value == 0) continue;
        /*
         * A global data slot may name a function or an object, so any mapped
         * target is legitimate; only a pointer into no mapping at all is a
         * value that outlived the image it was written for.
         */
        if (rzd_map_lookup(st->maps, st->n_maps, value)) continue;
        st->outside++;
        if (st->reported < 4) {
            rzd_add(st->ctx, "page.got", RZD_STRONG,
                    "%s relocates slot 0x%lx (type %u) to 0x%lx, which no "
                    "mapping owns at all (%s)",
                    name, (unsigned long)slot, type, (unsigned long)value, owner);
            st->reported++;
        }
    }
    return 0;
}

static int got_cb(struct dl_phdr_info *info, size_t size, void *ud) {
    struct got_state *st = ud;
    const char *name = info->dlpi_name;

    (void)size;
    if (!name || (!strstr(name, "libandroid_runtime.so") &&
                  !strstr(name, "libselinux.so") &&
                  !strstr(name, "libart.so") && !strstr(name, "libc.so")))
        return 0;
    return scan_jmprel(st, name, (uintptr_t)info->dlpi_addr,
                       (uintptr_t)info->dlpi_addr);
}

static void probe_got(struct rzd_ctx *ctx) {
    struct got_state st;
    struct rzd_map *maps;
    size_t n_maps = 0;
    char exe[256];
    size_t i;

    maps = rzd_maps_snapshot(&n_maps);
    if (!maps) {
        rzd_blocked(ctx, "page.got", "/proc/self/maps", -1);
        return;
    }
    memset(&st, 0, sizeof(st));
    st.ctx = ctx;
    st.maps = maps;
    st.n_maps = n_maps;

    dl_iterate_phdr(got_cb, &st);

    if (rzd_readlink("/proc/self/exe", exe, sizeof(exe)) > 0) {
        for (i = 0; i < n_maps; i++) {
            if (maps[i].offset == 0 && !strcmp(maps[i].path, exe)) {
                scan_jmprel(&st, "[main]", maps[i].start, maps[i].start);
                break;
            }
        }
    }

    if (st.outside == 0)
        rzd_add(ctx, "page.got", RZD_INFO,
                "%d relocated slot(s) over %d loaded object(s) resolve into "
                "executable mappings; no jump slot points outside an image",
                st.slots, st.objects);
    free(maps);
}

struct zygote_entry {
    const char *name;
    const char *sig;
};

/*
 * These are the prototypes the runtime ships on Android 16. Reflection hides
 * them from an app, while jni lookup does not, so the addresses come back
 * directly as the ArtMethod pointer.
 */
static const struct zygote_entry zygote_entries[] = {
    {
        "nativeForkAndSpecialize",
        "(II[II[[IILjava/lang/String;Ljava/lang/String;[I[IZLjava/lang/String;"
        "Ljava/lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZZ)I",
    },
    {"nativeForkApp", "(II[IZZ)I"},
    {"nativeForkSystemServer", "(II[II[[IJJ)I"},
    {
        "nativeSpecializeAppProcess",
        "(II[II[[IILjava/lang/String;Ljava/lang/String;ZLjava/lang/String;"
        "Ljava/lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZZ)V",
    },
};

static void probe_artmethod(struct rzd_ctx *ctx, void *env_ptr) {
    JNIEnv *env = (JNIEnv *)env_ptr;
    jclass zygote;
    struct rzd_map *maps;
    size_t n_maps = 0;
    int found = 0;
    int outside = 0;
    int reported = 0;
    int public_ok = 0;
    int main_ok = 0;
    int class_exc = 0;
    int calibrated = 0;
    char class_name[96] = "";
    size_t i;

    if (!env) {
        rzd_add(ctx, "page.artmethod", RZD_INFO,
                "no JNIEnv is reachable from this thread");
        return;
    }
    zygote = (*env)->FindClass(env, "com/android/internal/os/Zygote");
    if (!zygote) {
        (*env)->ExceptionClear(env);
        rzd_add(ctx, "page.artmethod", RZD_INFO,
                "com.android.internal.os.Zygote does not resolve through this "
                "loader, so its native entry slots cannot be read");
        return;
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        class_exc = 1;
    }
    {
        jclass meta = (*env)->GetObjectClass(env, zygote);
        jmethodID get_name = (*env)->GetMethodID(env, meta, "getName",
                                                 "()Ljava/lang/String;");
        jstring name = get_name
                           ? (jstring)(*env)->CallObjectMethod(env, zygote, get_name)
                           : NULL;

        if (name) {
            const char *chars = (*env)->GetStringUTFChars(env, name, NULL);

            if (chars) {
                snprintf(class_name, sizeof(class_name), "%s", chars);
                (*env)->ReleaseStringUTFChars(env, name, chars);
            }
        } else {
            (*env)->ExceptionClear(env);
        }
    }
    maps = rzd_maps_snapshot(&n_maps);
    if (!maps) {
        rzd_add(ctx, "page.artmethod", RZD_INFO,
                "no mapping table, entry slots cannot be classified");
        return;
    }
    {
        jmethodID pub = (*env)->GetStaticMethodID(env, zygote,
                                                  "nativeSupportsMemoryTagging",
                                                  "()Z");
        jmethodID main_id;

        if (pub) public_ok = 1;
        else (*env)->ExceptionClear(env);
        main_id = (*env)->GetStaticMethodID(env, zygote, "main",
                                            "([Ljava/lang/String;)V");
        if (main_id) main_ok = 1;
        else (*env)->ExceptionClear(env);
    }
    {
        jclass mine = (*env)->FindClass(env, "dev/rz/detector/MainActivity");
        jmethodID own = mine
                            ? (*env)->GetStaticMethodID(env, mine, "nativeAlpha", "()I")
                            : NULL;

        if (own) {
            const struct rzd_map *mm = rzd_map_lookup(maps, n_maps, (uintptr_t)own);

            if (mm && mm->perms[0] == 'r' && mm->end >= (uintptr_t)own + 32) {
                uint64_t data = 0;
                const char *owner = "";

                memcpy(&data, (const void *)((uintptr_t)own + 16), sizeof(data));
                calibrated = data && exec_owner(maps, n_maps, (uintptr_t)data,
                                                &owner) != NULL;
            }
        } else {
            (*env)->ExceptionClear(env);
        }
    }

    for (i = 0; i < sizeof(zygote_entries) / sizeof(zygote_entries[0]); i++) {
        jmethodID id = (*env)->GetStaticMethodID(env, zygote,
                                                 zygote_entries[i].name,
                                                 zygote_entries[i].sig);
        const struct rzd_map *mm;
        uintptr_t art;
        uint64_t data = 0;
        uint64_t entry = 0;
        const char *owner = "";

        if (!id) {
            (*env)->ExceptionClear(env);
            continue;
        }
        art = (uintptr_t)id;
        mm = rzd_map_lookup(maps, n_maps, art);
        if (!mm || mm->perms[0] != 'r' || mm->end < art + 32) continue;
        memcpy(&data, (const void *)(art + 16), sizeof(data));
        memcpy(&entry, (const void *)(art + 24), sizeof(entry));
        found++;
        if (data && !exec_owner(maps, n_maps, (uintptr_t)data, &owner)) {
            outside++;
            if (reported < 4) {
                rzd_add(ctx, "page.artmethod", RZD_STRONG,
                        "%s keeps its jni entry at 0x%llx, outside every "
                        "executable mapping (%s)",
                        zygote_entries[i].name, (unsigned long long)data, owner);
                reported++;
            }
        }
        if (entry && !exec_owner(maps, n_maps, (uintptr_t)entry, &owner)) {
            outside++;
            if (reported < 4) {
                rzd_add(ctx, "page.artmethod", RZD_STRONG,
                        "%s keeps its quick entry at 0x%llx, outside every "
                        "executable mapping (%s)",
                        zygote_entries[i].name, (unsigned long long)entry, owner);
                reported++;
            }
        }
    }
    free(maps);

    if (found == 0)
        rzd_add(ctx, "page.artmethod", RZD_INFO,
                "none of the %d known Zygote entry signatures resolve on this "
                "runtime (public method %s, main %s, class exception %d, class "
                "name %s, own offset calibration %s), so the slots stay "
                "unobserved",
                (int)(sizeof(zygote_entries) / sizeof(zygote_entries[0])),
                public_ok ? "resolves" : "fails", main_ok ? "resolves" : "fails",
                class_exc, class_name[0] ? class_name : "-",
                calibrated ? "holds" : "fails");
    else if (outside == 0)
        rzd_add(ctx, "page.artmethod", RZD_INFO,
                "%d of %d Zygote entry method(s) resolved and both pointers of "
                "each land inside executable mappings",
                found, (int)(sizeof(zygote_entries) / sizeof(zygote_entries[0])));
}

void rzd_signal_capture(void) {
    stack_t stack;
    int i;

    signal_count = 0;
    signal_ignored = 0;
    for (i = 1; i <= 64; i++) {
        struct sigaction sa;

        if (sigaction(i, NULL, &sa) != 0) continue;
        if (sa.sa_handler == SIG_IGN) {
            signal_ignored++;
            continue;
        }
        if (sa.sa_handler == SIG_DFL) continue;
        if (signal_count < (int)(sizeof(signals) / sizeof(signals[0]))) {
            signals[signal_count].signo = i;
            signals[signal_count].handler = (uintptr_t)sa.sa_handler;
            signals[signal_count].flags = sa.sa_flags;
            signal_count++;
        }
    }
    if (sigaltstack(NULL, &stack) == 0) {
        altstack_flags = stack.ss_flags;
        altstack_size = stack.ss_size;
    }
}

static void probe_signals(struct rzd_ctx *ctx) {
    struct rzd_map *maps;
    size_t n_maps = 0;
    int outside = 0;
    int reported = 0;
    char owners[384];
    size_t used = 0;
    int i;

    maps = rzd_maps_snapshot(&n_maps);
    owners[0] = '\0';
    for (i = 0; i < signal_count; i++) {
        const struct rzd_map *m =
            maps ? rzd_map_lookup(maps, n_maps, signals[i].handler) : NULL;
        const char *base = m && m->path[0] ? m->path : "[anonymous]";
        const char *slash = strrchr(base, '/');

        if (slash) base = slash + 1;
        if (!m) {
            outside++;
            if (reported < 3) {
                rzd_add(ctx, "inherit.signals", RZD_STRONG,
                        "signal %d keeps a handler at 0x%lx that no mapping owns",
                        signals[i].signo, (unsigned long)signals[i].handler);
                reported++;
            }
        }
        if (used + 48 < sizeof(owners) && i < 8)
            used += (size_t)snprintf(owners + used, sizeof(owners) - used,
                                     i ? " %d:%s" : "%d:%s", signals[i].signo,
                                     base);
    }
    free(maps);

    if (outside == 0)
        rzd_add(ctx, "inherit.signals", RZD_INFO,
                "%d signal(s) carry a handler and %d are ignored; altstack "
                "flags=%d size=%zu; every handler resolves inside a mapping: %s",
                signal_count, signal_ignored, altstack_flags, altstack_size,
                owners[0] ? owners : "-");
}

void rzd_probe_static(struct rzd_ctx *ctx, void *env) {
    probe_hotpte(ctx);
    probe_pte(ctx);
    probe_smaps(ctx);
    probe_got(ctx);
    probe_artmethod(ctx, env);
    probe_signals(ctx);
}

static void write_blob(const char *dir, const char *name, const char *data,
                       size_t len) {
    char path[512];
    FILE *fp;

    snprintf(path, sizeof(path), "%s/%s", dir, name);
    fp = fopen(path, "we");
    if (!fp) return;
    fwrite(data, 1, len, fp);
    fclose(fp);
}

/*
 * The report carries a summary; the tables behind it go next to the report so
 * two loader states can be compared line by line without guessing which offset
 * the summary dropped.
 */
void rzd_lab_dump(const char *out_path, bool deep) {
    char dir[512];
    char name[64];
    const char *slash;

    if (!out_path || !out_path[0]) return;
    snprintf(dir, sizeof(dir), "%s", out_path);
    slash = strrchr(dir, '/');
    if (!slash) return;
    dir[slash - dir] = '\0';

    snprintf(name, sizeof(name), "%ssmaps.txt", deep ? "lab-" : "lab-quick-");
    write_blob(dir, name, smaps_dump, smaps_used);
    snprintf(name, sizeof(name), "%spte.txt", deep ? "lab-" : "lab-quick-");
    write_blob(dir, name, pte_dump, pte_used);
    snprintf(name, sizeof(name), "%shotpte.txt", deep ? "lab-" : "lab-quick-");
    write_blob(dir, name, hotpte_dump, hotpte_used);
}
