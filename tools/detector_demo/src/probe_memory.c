#include "probes.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

/*
 * Memory-side evidence. Duck Detector compares mapped text against its backing
 * file, walks r_debug, checks vDSO identity, inspects signal handlers, resolves
 * libc entry points and decodes arm64 indirect branches whose target leaves the
 * image that contains them.
 */

#define RZD_TEXT_CHUNK 4096u
#define RZD_OWN_TEXT_BUDGET (8ull * 1024ull * 1024ull)
#define RZD_SYSTEM_TEXT_BUDGET (24ull * 1024ull * 1024ull)
#define RZD_JUMP_BUDGET (32ull * 1024ull * 1024ull)
#define RZD_JUMP_CHUNK 4096u
#define RZD_MAX_SEGS 8
#define RZD_MAX_DYN 512

struct text_seg {
    uintptr_t start;
    uintptr_t end;
};

static bool is_system_path(const char *path) {
    return rzd_contains_ci(path, "/system/") ||
           rzd_contains_ci(path, "/system_ext/") ||
           rzd_contains_ci(path, "/vendor/") ||
           rzd_contains_ci(path, "/product/") ||
           rzd_contains_ci(path, "/odm/") ||
           rzd_contains_ci(path, "/apex/");
}

static bool untrusted_exec_path(const char *path) {
    if (path[0] == '\0') return true;
    if (strncmp(path, "[anon", 5) == 0) return true;
    if (rzd_contains_ci(path, "/memfd:") || rzd_contains_ci(path, "memfd:"))
        return true;
    if (rzd_contains_ci(path, "/dev/ashmem")) return true;
    if (rzd_contains_ci(path, "/dev/zero")) return true;
    return false;
}

struct text_scan {
    uintptr_t anchor;
    const char *suffix;
    struct text_seg segs[RZD_MAX_SEGS];
    int n_segs;
    struct rzd_map *maps;
    size_t n_maps;
    unsigned long long budget;
    unsigned long long compared;
    int modified;
    int transient;
    int foreign;
    uintptr_t first_diff;
    char path[RZD_PATH_MAX];
    char reason[RZD_DETAIL_MAX];
    char mapping[RZD_PATH_MAX + 64];
    char bytes_mem[16];
    char bytes_disk[16];
};

static int text_collect(struct dl_phdr_info *info, size_t size, void *ud) {
    struct text_scan *st = ud;
    const char *name = info->dlpi_name ? info->dlpi_name : "";
    bool owns = false;
    int n = 0;
    int i;

    (void)size;
    if (!info->dlpi_phdr || info->dlpi_phnum > 256) return 0;

    if (st->suffix) {
        size_t nlen = strlen(name);
        size_t slen = strlen(st->suffix);

        if (nlen < slen || strcmp(name + nlen - slen, st->suffix) != 0) return 0;
        if (!is_system_path(name)) return 0;
    }

    for (i = 0; i < (int)info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t start;
        uintptr_t end;

        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X) || ph->p_filesz == 0)
            continue;
        start = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        end = start + (uintptr_t)ph->p_filesz;
        if (n < RZD_MAX_SEGS) {
            st->segs[n].start = start;
            st->segs[n].end = end;
            n++;
        }
        if (st->anchor >= start && st->anchor < end) owns = true;
    }

    if (n == 0) return 0;
    if (st->suffix == NULL && !owns) return 0;

    st->n_segs = n;
    snprintf(st->path, sizeof(st->path), "%s", name);
    return 1;
}

static bool text_mapping_usable(const struct rzd_map *m) {
    return m->perms[0] == 'r' && m->perms[1] != 'w' && m->perms[2] == 'x' &&
           m->inode != 0 && m->path[0] != '\0';
}

static void compare_segment(struct text_scan *st, const struct text_seg *seg,
                            unsigned char *mem, unsigned char *disk,
                            unsigned char *alt_mem, unsigned char *alt_disk) {
    struct stat own;
    int fd = -1;
    size_t i;
    bool stop = false;

    for (i = 0; i < st->n_maps && !stop; i++) {
        const struct rzd_map *m = &st->maps[i];
        uintptr_t from;
        uintptr_t to;

        if (m->end <= seg->start || m->start >= seg->end) continue;

        if (!text_mapping_usable(m)) {
            snprintf(st->reason, sizeof(st->reason),
                     "segment 0x%lx-0x%lx is covered by %s, which does not map "
                     "this object read-only and executable",
                     (unsigned long)seg->start, (unsigned long)seg->end,
                     m->path[0] ? m->path : "[anonymous]");
            continue;
        }

        if (fd < 0) {
            fd = open(st->path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fd < 0) {
                snprintf(st->reason, sizeof(st->reason), "cannot open %s: %s",
                         st->path, strerror(errno));
                return;
            }
            if (fstat(fd, &own) != 0 || !S_ISREG(own.st_mode) || own.st_size <= 0) {
                snprintf(st->reason, sizeof(st->reason),
                         "%s is not a regular file with content", st->path);
                close(fd);
                return;
            }
        }

        /*
         * A mapping prices this image only when it holds this image. A
         * neighbour that merely overlaps the segment carries another file, and
         * comparing against it reports a difference that belongs to neither
         * object.
         */
        if ((uint64_t)m->inode != (uint64_t)own.st_ino) {
            st->foreign++;
            snprintf(st->reason, sizeof(st->reason),
                     "segment 0x%lx-0x%lx is covered by %s, which holds a "
                     "different file than %s",
                     (unsigned long)seg->start, (unsigned long)seg->end, m->path,
                     st->path);
            continue;
        }

        from = m->start > seg->start ? m->start : seg->start;
        to = m->end < seg->end ? m->end : seg->end;

        while (from < to) {
            size_t count = (size_t)(to - from);
            uint64_t offset = m->offset + (uint64_t)(from - m->start);
            size_t at;

            if (count > RZD_TEXT_CHUNK) count = RZD_TEXT_CHUNK;
            if (offset >= (uint64_t)own.st_size) break;
            if ((uint64_t)count + offset > (uint64_t)own.st_size)
                count = (size_t)((uint64_t)own.st_size - offset);
            if (count == 0) break;
            if (st->compared + count > st->budget) {
                stop = true;
                break;
            }

            if (rzd_self_read(from, mem, count) < 0) {
                snprintf(st->reason, sizeof(st->reason),
                         "self read failed at 0x%lx", (unsigned long)from);
                stop = true;
                break;
            }
            if (pread(fd, disk, count, (off_t)offset) != (ssize_t)count) {
                snprintf(st->reason, sizeof(st->reason),
                         "short read from %s at offset 0x%llx", m->path,
                         (unsigned long long)offset);
                stop = true;
                break;
            }

            st->compared += count;
            if (memcmp(mem, disk, count) == 0) {
                from += count;
                continue;
            }

            at = 0;
            while (at < count && mem[at] == disk[at]) at++;

            /*
             * A page that differs once and matches on the second pass was
             * remapped while it was read. Only a difference that both passes
             * read back from memory and both reads reproduce from the file
             * names a byte this process rewrote.
             */
            if (rzd_self_read(from, alt_mem, count) < 0 ||
                pread(fd, alt_disk, count, (off_t)offset) != (ssize_t)count ||
                memcmp(alt_mem, alt_disk, count) == 0 || alt_mem[at] != mem[at] ||
                alt_disk[at] != disk[at]) {
                st->transient++;
                snprintf(st->reason, sizeof(st->reason),
                         "the page at 0x%lx read back differently on a second "
                         "pass, so it was being remapped", (unsigned long)from);
                from += count;
                continue;
            }

            st->modified++;
            if (st->first_diff == 0) st->first_diff = from + at;
            snprintf(st->mapping, sizeof(st->mapping),
                     "%s %s 0x%lx-0x%lx at file offset 0x%llx over segment "
                     "0x%lx-0x%lx",
                     m->path, m->perms, (unsigned long)m->start,
                     (unsigned long)m->end, (unsigned long long)offset,
                     (unsigned long)seg->start, (unsigned long)seg->end);
            snprintf(st->bytes_mem, sizeof(st->bytes_mem), "0x%02x%02x", mem[at],
                     at + 1 < count ? mem[at + 1] : 0);
            snprintf(st->bytes_disk, sizeof(st->bytes_disk), "0x%02x%02x",
                     disk[at], at + 1 < count ? disk[at + 1] : 0);
            break;
        }
    }

    if (fd >= 0) close(fd);
}

/*
 * A native bridge maps its own prepared copy of every guest library, so the
 * byte at a given address does not have to equal the byte at the matching file
 * offset and a comparison there reports the bridge, not a rewrite. Native
 * processes never reach this branch because the bridge gate stays false.
 */
static bool guest_image(const char *path) {
    return rzd_contains_ci(path, "/lib64/arm64/") ||
           rzd_contains_ci(path, "/bin/arm64/") ||
           rzd_contains_ci(path, "/lib64/x86_64/") ||
           rzd_contains_ci(path, "/bin/x86_64/") ||
           rzd_contains_ci(path, "/lib/arm/") ||
           rzd_contains_ci(path, "/bin/arm/");
}

static void compare_image(struct rzd_ctx *ctx, const char *label,
                          uintptr_t anchor, const char *suffix,
                          unsigned long long budget, const char *probe) {
    struct text_scan st;
    unsigned char *mem;
    unsigned char *disk;
    unsigned char *alt_mem;
    unsigned char *alt_disk;
    int i;

    memset(&st, 0, sizeof(st));
    st.anchor = anchor;
    st.suffix = suffix;
    st.budget = budget;
    st.maps = rzd_maps_snapshot(&st.n_maps);
    if (!st.maps) {
        rzd_blocked(ctx, probe, "/proc/self/maps", -errno);
        return;
    }

    dl_iterate_phdr(text_collect, &st);
    if (st.n_segs == 0) {
        rzd_add(ctx, probe, RZD_INFO, "%s: no executable segment identified",
                label);
        free(st.maps);
        return;
    }

    if (guest_image(st.path) && rzd_native_bridge()) {
        rzd_add(ctx, probe, RZD_INFO,
                "%s: this build runs guest code through a native bridge, which "
                "lays out its own image of %s, so a mapped byte and its file "
                "offset are not required to agree here and nothing is compared",
                label, st.path);
        free(st.maps);
        return;
    }

    mem = malloc(RZD_TEXT_CHUNK);
    disk = malloc(RZD_TEXT_CHUNK);
    alt_mem = malloc(RZD_TEXT_CHUNK);
    alt_disk = malloc(RZD_TEXT_CHUNK);
    if (!mem || !disk || !alt_mem || !alt_disk) {
        free(mem);
        free(disk);
        free(alt_mem);
        free(alt_disk);
        free(st.maps);
        return;
    }

    for (i = 0; i < st.n_segs; i++)
        compare_segment(&st, &st.segs[i], mem, disk, alt_mem, alt_disk);

    free(mem);
    free(disk);
    free(alt_mem);
    free(alt_disk);
    free(st.maps);

    if (st.modified > 0) {
        rzd_add(ctx, probe, RZD_STRONG,
                "%s: the executable byte at 0x%lx reads %s where %s holds %s at "
                "the same offset (%s), and a second pass reproduced both sides",
                label, (unsigned long)st.first_diff, st.bytes_mem, st.path,
                st.bytes_disk, st.mapping);
        ctx->memory_hits++;
    } else if (st.compared > 0) {
        rzd_add(ctx, probe, RZD_INFO,
                "%s: %llu KiB of executable text matches the backing file%s%s",
                label, st.compared / 1024, st.reason[0] ? ", stopped at " : "",
                st.reason);
    } else {
        rzd_add(ctx, probe, RZD_INFO, "%s: no executable byte compared%s%s",
                label, st.reason[0] ? ", " : "", st.reason);
    }
}

struct anomaly_state {
    struct rzd_ctx *ctx;
    int rwx;
    int anon_exec;
    unsigned long long anon_bytes;
    char first_anon[96];
};

static bool anomaly_cb(const struct rzd_map *m, void *ud) {
    struct anomaly_state *st = ud;

    if (m->perms[2] != 'x') return true;

    if (m->perms[1] == 'w') {
        st->rwx++;
        if (st->rwx <= 2)
            rzd_add(st->ctx, "mem.maps", RZD_STRONG,
                    "writable and executable mapping 0x%lx-0x%lx %s",
                    (unsigned long)m->start, (unsigned long)m->end,
                    m->path[0] ? m->path : "[anonymous]");
        st->ctx->memory_hits++;
        return true;
    }

    /*
     * A kernel named shared object carries a label the platform chose, and the
     * zygote jit cache is one of them in every app on this device. Untagged
     * anonymous executable memory is the shape an injected payload leaves.
     */
    if (strncmp(m->path, "[anon_shmem:", 12) == 0) return true;

    if (m->path[0] == '\0' || strncmp(m->path, "[anon", 5) == 0) {
        st->anon_exec++;
        st->anon_bytes += (unsigned long long)(m->end - m->start);
        if (st->first_anon[0] == '\0')
            snprintf(st->first_anon, sizeof(st->first_anon), "%s",
                     m->path[0] ? m->path : "[anonymous]");
    }

    return true;
}

static void probe_maps_anomalies(struct rzd_ctx *ctx) {
    struct anomaly_state st;

    memset(&st, 0, sizeof(st));
    st.ctx = ctx;
    if (rzd_maps_each(anomaly_cb, &st) < 0) {
        rzd_blocked(ctx, "mem.maps", "/proc/self/maps", -errno);
        return;
    }

    if (st.rwx == 0)
        rzd_add(ctx, "mem.maps", RZD_INFO, "no writable executable mapping");

    if (st.anon_exec == 0) {
        rzd_add(ctx, "mem.maps", RZD_INFO, "no anonymous executable mapping");
    } else if (st.anon_bytes >= 65536ull) {
        rzd_add(ctx, "mem.maps", RZD_WEAK,
                "%d anonymous executable mapping(s) totalling %llu KiB, first %s",
                st.anon_exec, st.anon_bytes / 1024, st.first_anon);
    } else {
        rzd_add(ctx, "mem.maps", RZD_INFO,
                "%d anonymous executable mapping(s) totalling %llu KiB, below the "
                "reporting floor", st.anon_exec, st.anon_bytes / 1024);
    }
}

static void probe_vdso(struct rzd_ctx *ctx) {
    struct rzd_map *maps;
    size_t n = 0;
    size_t i;
    int count = 0;
    bool writable = false;
    bool bridge = false;
    uintptr_t start = 0;
    uintptr_t auxv;
    char bridge_path[128] = "";

    maps = rzd_maps_snapshot(&n);
    if (!maps) {
        rzd_blocked(ctx, "mem.vdso", "/proc/self/maps", -errno);
        return;
    }

    auxv = (uintptr_t)getauxval(AT_SYSINFO_EHDR);

    for (i = 0; i < n; i++) {
        if (strcmp(maps[i].path, "[vdso]") == 0) {
            count++;
            if (maps[i].perms[1] == 'w') writable = true;
            start = maps[i].start;
        }

        /*
         * A native bridge ships a vdso of its own and points AT_SYSINFO_EHDR
         * at it while the kernel mapping stays in place, so the two addresses
         * name different objects on a translated process.
         */
        if (auxv < maps[i].start || auxv >= maps[i].end) continue;
        if (rzd_contains_ci(maps[i].path, "native_bridge") ||
            rzd_contains_ci(maps[i].path, "houdini") ||
            rzd_contains_ci(maps[i].path, "berberis")) {
            bridge = true;
            snprintf(bridge_path, sizeof(bridge_path), "%s", maps[i].path);
        }
    }

    free(maps);

    if (count != 1) {
        rzd_add(ctx, "mem.vdso", RZD_STRONG,
                "%d [vdso] mapping(s) present, AT_SYSINFO_EHDR=0x%lx", count,
                (unsigned long)auxv);
        ctx->memory_hits++;
        return;
    }

    if (writable) {
        rzd_add(ctx, "mem.vdso", RZD_STRONG, "[vdso] at 0x%lx is writable",
                (unsigned long)start);
        ctx->memory_hits++;
        return;
    }

    if (auxv != 0 && auxv != start && bridge)
        rzd_add(ctx, "mem.vdso", RZD_INFO,
                "AT_SYSINFO_EHDR=0x%lx names %s while the kernel [vdso] sits at "
                "0x%lx; the bridge installs its own vdso and leaves the kernel "
                "one in place", (unsigned long)auxv, bridge_path,
                (unsigned long)start);
    else if (auxv != 0 && auxv != start)
        rzd_add(ctx, "mem.vdso", RZD_WEAK,
                "AT_SYSINFO_EHDR=0x%lx while [vdso] starts at 0x%lx",
                (unsigned long)auxv, (unsigned long)start);
    else
        rzd_add(ctx, "mem.vdso", RZD_INFO,
                "one read-only [vdso] at 0x%lx matching AT_SYSINFO_EHDR",
                (unsigned long)start);
}

static void probe_signals(struct rzd_ctx *ctx) {
    static const int watched[] = { SIGTRAP, SIGBUS, SIGSEGV, SIGILL };
    struct rzd_map *maps;
    size_t n = 0;
    size_t i;
    int hits = 0;

    maps = rzd_maps_snapshot(&n);

    for (i = 0; i < sizeof(watched) / sizeof(watched[0]); i++) {
        struct sigaction sa;
        uintptr_t handler;
        const struct rzd_map *entry;
        const char *path;

        memset(&sa, 0, sizeof(sa));
        if (sigaction(watched[i], NULL, &sa) != 0) continue;
        handler = (uintptr_t)((sa.sa_flags & SA_SIGINFO) != 0
                                  ? (uintptr_t)(void *)sa.sa_sigaction
                                  : (uintptr_t)(void *)sa.sa_handler);
        if (handler == 0 || handler == (uintptr_t)SIG_DFL ||
            handler == (uintptr_t)SIG_IGN)
            continue;

        entry = maps ? rzd_map_lookup(maps, n, handler) : NULL;
        path = entry ? entry->path : "";

        if (entry == NULL || path[0] == '\0' || untrusted_exec_path(path)) {
            rzd_add(ctx, "mem.signal", RZD_STRONG,
                    "signal %d handler at 0x%lx sits in %s", watched[i],
                    (unsigned long)handler,
                    path[0] ? path : "[anonymous or unmapped]");
            hits++;
            ctx->memory_hits++;
            continue;
        }

        if (rzd_loader_keyword(path) || rzd_framework_keyword(path)) {
            rzd_add(ctx, "mem.signal", RZD_STRONG,
                    "signal %d handler at 0x%lx sits in %s", watched[i],
                    (unsigned long)handler, path);
            hits++;
            ctx->memory_hits++;
        }
    }

    free(maps);

    if (hits == 0)
        rzd_add(ctx, "mem.signal", RZD_INFO,
                "no SIGTRAP, SIGBUS, SIGSEGV or SIGILL handler sits outside a "
                "named system image");
}

struct dl_state {
    uintptr_t dynamic[RZD_MAX_DYN];
    int n_dynamic;
    struct r_debug *debug;
    int objects;
    int executable_dynamic;
};

static int dl_collect(struct dl_phdr_info *info, size_t size, void *ud) {
    struct dl_state *st = ud;
    const char *name = info->dlpi_name ? info->dlpi_name : "";
    int i;

    (void)size;
    st->objects++;

    for (i = 0; i < (int)info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t dynamic;

        if (ph->p_type != PT_DYNAMIC) continue;
        dynamic = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        if (st->objects == 1) st->executable_dynamic++;

        if (name[0] == '/' && strstr(name, ".so") && st->n_dynamic < RZD_MAX_DYN)
            st->dynamic[st->n_dynamic++] = dynamic;

        if (st->objects == 1 && st->debug == NULL) {
            const ElfW(Dyn) *d = (const ElfW(Dyn) *)dynamic;
            size_t count = ph->p_memsz / sizeof(ElfW(Dyn));
            size_t k;

            if (count > RZD_MAX_DYN) count = RZD_MAX_DYN;
            for (k = 0; k < count; k++) {
                if (d[k].d_tag == DT_NULL) break;
                if (d[k].d_tag == DT_DEBUG && d[k].d_un.d_ptr) {
                    st->debug = (struct r_debug *)(uintptr_t)d[k].d_un.d_ptr;
                    break;
                }
            }
        }
    }

    return 0;
}

static void probe_debug_link_map(struct rzd_ctx *ctx) {
    struct dl_state st;
    struct link_map *walk;
    const char *source;
    uintptr_t seen[RZD_MAX_DYN];
    int n_seen = 0;
    int missing = 0;
    int i;

    memset(&st, 0, sizeof(st));
    dl_iterate_phdr(dl_collect, &st);

    /*
     * Bionic leaves DT_DEBUG at zero unless a debugger attached before the
     * linker ran. Without r_debug there is no second view of the object list,
     * and the solist counters in zygisk.solist carry the count check instead.
     */
    if (st.debug && st.debug->r_version == 1 && st.debug->r_map) {
        walk = st.debug->r_map;
        source = "r_debug";
    } else {
        walk = NULL;
        source = NULL;
    }

    if (!walk) {
        rzd_add(ctx, "mem.relink", RZD_INFO,
                "DT_DEBUG stays unset, so r_debug is unavailable: %d object(s), "
                "%d named dynamic table(s), %d PT_DYNAMIC on the executable",
                st.objects, st.n_dynamic, st.executable_dynamic);
        return;
    }

    while (walk && n_seen < RZD_MAX_DYN) {
        if (walk->l_ld) seen[n_seen++] = (uintptr_t)walk->l_ld;
        walk = walk->l_next;
    }

    for (i = 0; i < st.n_dynamic; i++) {
        int k;
        bool found = false;

        for (k = 0; k < n_seen; k++)
            if (seen[k] == st.dynamic[i]) {
                found = true;
                break;
            }
        if (!found) missing++;
    }

    if (missing > 0) {
        rzd_add(ctx, "mem.relink", RZD_WEAK,
                "%d named object(s) appear in dl_iterate_phdr while %s holds %d "
                "node(s), %d dynamic table(s) absent", st.n_dynamic, source,
                n_seen, missing);
        ctx->memory_hits++;
    } else {
        rzd_add(ctx, "mem.relink", RZD_INFO,
                "%s lists %d node(s) and covers every one of the %d named "
                "dynamic table(s)", source, n_seen, st.n_dynamic);
    }
}

static bool decode_branch(uintptr_t pc, unsigned int i0, unsigned int i1,
                          uintptr_t *target, const char **pattern) {
    if ((i0 & 0x7c000000u) == 0x14000000u) {
        int rel = (int)(i0 & 0x03ffffffu);

        rel = (rel << 6) >> 6;
        *target = (uintptr_t)((long long)pc + (long long)rel * 4);
        *pattern = (i0 >> 31) != 0 ? "BL" : "B";
        return true;
    }

    if ((i0 & 0xff000000u) == 0x58000000u &&
        (i1 & 0xfffffc1fu) == 0xd61f0000u) {
        unsigned int load_reg = i0 & 0x1fu;
        unsigned int branch_reg = (i1 >> 5) & 0x1fu;
        unsigned long long literal = 0;
        int imm;
        uintptr_t slot;

        if (load_reg != branch_reg) return false;
        imm = (int)((i0 >> 5) & 0x7ffffu);
        imm = (imm << 13) >> 13;
        slot = (uintptr_t)((long long)pc + (long long)imm * 4);
        if (rzd_self_read(slot, &literal, sizeof(literal)) < 0) return false;
        *target = (uintptr_t)(literal & 0x00ffffffffffffffull);
        *pattern = "LDR+BR";
        return true;
    }

    return false;
}

struct hook_target {
    const char *name;
    const char *needle;
};

static void probe_function_hooks(struct rzd_ctx *ctx) {
    static const struct hook_target targets[] = {
        { "open", "libc.so" },     { "openat", "libc.so" },
        { "read", "libc.so" },     { "write", "libc.so" },
        { "stat", "libc.so" },     { "access", "libc.so" },
        { "readlink", "libc.so" }, { "mmap", "libc.so" },
        { "mprotect", "libc.so" }, { "dlopen", "libdl.so" },
        { "dlsym", "libdl.so" },   { "dlclose", "libdl.so" },
    };
    struct rzd_map *maps;
    size_t n = 0;
    size_t i;
    int escaped = 0;
    int hooked = 0;

    maps = rzd_maps_snapshot(&n);
    if (!maps) {
        rzd_blocked(ctx, "mem.hook", "/proc/self/maps", -errno);
        return;
    }

    for (i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        void *sym = dlsym(RTLD_DEFAULT, targets[i].name);
        const struct rzd_map *entry;
        unsigned int insn[2] = { 0, 0 };
        uintptr_t target = 0;
        const char *pattern = NULL;
        const char *path;

        if (!sym) continue;
        entry = rzd_map_lookup(maps, n, (uintptr_t)sym);
        path = entry ? entry->path : "";

        if (entry == NULL || !rzd_contains_ci(path, targets[i].needle)) {
            if (escaped < 3)
                rzd_add(ctx, "mem.hook", RZD_STRONG,
                        "%s resolves to 0x%lx in %s instead of %s",
                        targets[i].name, (unsigned long)(uintptr_t)sym,
                        path[0] ? path : "[unmapped]", targets[i].needle);
            escaped++;
            ctx->memory_hits++;
            continue;
        }

        if (rzd_self_read((uintptr_t)sym, &insn[0], sizeof(insn[0])) < 0 ||
            rzd_self_read((uintptr_t)sym + 4, &insn[1], sizeof(insn[1])) < 0)
            continue;
        if (!decode_branch((uintptr_t)sym, insn[0], insn[1], &target, &pattern))
            continue;

        {
            const struct rzd_map *landing = rzd_map_lookup(maps, n, target);

            if (landing && landing->perms[2] == 'x' &&
                !untrusted_exec_path(landing->path))
                continue;

            if (hooked < 3)
                rzd_add(ctx, "mem.hook", RZD_STRONG,
                        "%s opens with %s to 0x%lx in %s", targets[i].name,
                        pattern, (unsigned long)target,
                        landing ? (landing->path[0] ? landing->path
                                                    : "[anonymous]")
                                : "[unmapped]");
            hooked++;
            ctx->memory_hits++;
        }
    }

    free(maps);

    if (escaped == 0 && hooked == 0)
        rzd_add(ctx, "mem.hook", RZD_INFO,
                "%d entry point(s) resolve inside their own module and branch "
                "inside executable images",
                (int)(sizeof(targets) / sizeof(targets[0])));
}

struct jump_state {
    struct rzd_ctx *ctx;
    struct rzd_map *maps;
    size_t n_maps;
    unsigned long long budget;
    int hits;
};

static void report_jump(struct jump_state *st, const struct rzd_map *source,
                        uintptr_t pc, const char *pattern, uintptr_t target,
                        const struct rzd_map *landing) {
    const char *base = strrchr(source->path, '/');

    if (st->hits < 8)
        rzd_add(st->ctx, "mem.jump", RZD_STRONG,
                "%s+0x%lx (%s) branches to 0x%lx in %s",
                base ? base + 1 : source->path,
                (unsigned long)(pc - source->start), pattern,
                (unsigned long)target,
                landing->path[0] ? landing->path : "[anonymous]");
    st->hits++;
    st->ctx->memory_hits++;
}

static void scan_code(struct jump_state *st, const struct rzd_map *m,
                      unsigned char *buf) {
    bool allow_direct = rzd_contains_ci(m->path, "libc.so") ||
                        rzd_contains_ci(m->path, "libart.so") ||
                        rzd_contains_ci(m->path, "linker");
    uintptr_t addr = m->start;

    while (addr < m->end) {
        size_t want = (size_t)(m->end - addr);
        size_t step;
        size_t i;

        if (want > RZD_JUMP_CHUNK) want = RZD_JUMP_CHUNK;
        step = want & ~(size_t)3u;
        if (step < 8) break;
        if (st->budget < step) return;
        if (rzd_self_read(addr, buf, step) < 0) return;
        st->budget -= step;

        for (i = 0; i + 8 <= step; i += 4) {
            unsigned int i0 = 0;
            unsigned int i1 = 0;
            uintptr_t pc = addr + i;
            uintptr_t target = 0;
            const char *pattern = NULL;
            const struct rzd_map *landing;

            memcpy(&i0, buf + i, sizeof(i0));
            memcpy(&i1, buf + i + 4, sizeof(i1));

            if (!allow_direct && (i0 & 0x7c000000u) == 0x14000000u) continue;
            if (!decode_branch(pc, i0, i1, &target, &pattern)) continue;

            landing = rzd_map_lookup(st->maps, st->n_maps, target);
            if (!landing || landing->perms[2] != 'x') continue;
            if (!untrusted_exec_path(landing->path)) continue;

            report_jump(st, m, pc, pattern, target, landing);
        }

        addr += step;
    }
}

static void probe_inline_jumps(struct rzd_ctx *ctx) {
    struct jump_state st;
    struct rzd_map *maps;
    size_t n = 0;
    size_t i;
    unsigned char *buf;
    int candidates = 0;

    maps = rzd_maps_snapshot(&n);
    if (!maps) {
        rzd_blocked(ctx, "mem.jump", "/proc/self/maps", -errno);
        return;
    }

    buf = malloc(RZD_JUMP_CHUNK);
    if (!buf) {
        free(maps);
        return;
    }

    memset(&st, 0, sizeof(st));
    st.ctx = ctx;
    st.maps = maps;
    st.n_maps = n;
    st.budget = RZD_JUMP_BUDGET;

    for (i = 0; i < n; i++) {
        const struct rzd_map *m = &maps[i];

        if (m->perms[0] != 'r' || m->perms[2] != 'x' || m->path[0] == '\0')
            continue;
        if (untrusted_exec_path(m->path)) continue;
        if (rzd_contains_ci(m->path, ".vdex") ||
            rzd_contains_ci(m->path, ".odex") ||
            rzd_contains_ci(m->path, ".oat"))
            continue;
        if (!rzd_contains_ci(m->path, ".so") &&
            !rzd_contains_ci(m->path, "linker"))
            continue;
        if ((unsigned long long)(m->end - m->start) > 16ull * 1024ull * 1024ull)
            continue;
        if (st.budget == 0) break;

        candidates++;
        scan_code(&st, m, buf);

        if (st.hits >= 8) break;
    }

    free(buf);
    free(maps);

    if (st.hits == 0)
        rzd_add(ctx, "mem.jump", RZD_INFO,
                "%d named code segment(s) decoded within %llu KiB, no indirect "
                "branch lands in anonymous or memfd executable memory",
                candidates, (RZD_JUMP_BUDGET - st.budget) / 1024);
}

void rzd_probe_memory(struct rzd_ctx *ctx, bool deep) {
    probe_maps_anomalies(ctx);
    probe_vdso(ctx);
    probe_signals(ctx);
    probe_function_hooks(ctx);
    probe_debug_link_map(ctx);
    compare_image(ctx, "own image", (uintptr_t)&rzd_probe_memory, NULL,
                  RZD_OWN_TEXT_BUDGET, "mem.text");
    compare_image(ctx, "/libc.so", 0, "/libc.so", RZD_SYSTEM_TEXT_BUDGET,
                  "mem.textlibc");
    if (deep) {
        compare_image(ctx, "/libart.so", 0, "/libart.so",
                      RZD_SYSTEM_TEXT_BUDGET, "mem.textart");
        probe_inline_jumps(ctx);
    }
}
