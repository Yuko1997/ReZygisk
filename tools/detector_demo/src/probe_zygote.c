#include "probes.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * Zygote-side evidence. The app process inherits whatever the zygote did before
 * fork: a JNI registration path still sitting in stale stack slots, a loader
 * argument tail, or a descriptor an injector had to keep alive.
 */

#define RZD_STACK_CAPTURE (64u * 1024u)
#define RZD_STACK_SEARCH (12u * 1024u)
#define RZD_TRAP_SIG "rzdetector:zygote:fdtrap:v1"

static const unsigned char k_mask_word[4] = { 1, 4, 16, 64 };
static const char k_anchor[] = "\0PATH=/";

static bool stack_range(unsigned long *low, unsigned long *high) {
    FILE *fp;
    char line[512];
    bool found = false;

    *low = 0;
    *high = 0;

    fp = fopen("/proc/self/maps", "re");
    if (!fp) return false;

    while (fgets(line, sizeof(line), fp)) {
        char perms[8] = "";
        unsigned long start = 0;
        unsigned long end = 0;

        if (!strstr(line, "[stack]")) continue;
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) break;
        if (perms[0] != 'r') break;
        *low = start;
        *high = end;
        found = true;
        break;
    }

    fclose(fp);
    return found && *high > *low;
}

static bool printable_lane(const unsigned char *lane) {
    size_t i;

    for (i = 0; i < 16; i++)
        if (lane[i] < 32 || lane[i] > 126) return false;
    return true;
}

static bool lane_has_descriptor(const unsigned char *lane) {
    if (!printable_lane(lane)) return false;
    return rzd_contains_ci_n((const char *)lane, 16, "Ljava/") ||
           rzd_contains_ci_n((const char *)lane, 16, "/lang/");
}

static void probe_simd_stack(struct rzd_ctx *ctx) {
    unsigned long low = 0;
    unsigned long high = 0;
    unsigned char *buf;
    size_t want;
    size_t anchor = 0;
    unsigned int anchors = 0;
    int locators = 0;
    int descriptors = 0;
    size_t i;
    int ret;

    if (!stack_range(&low, &high)) {
        rzd_add(ctx, "zygote.stack", RZD_INFO,
                "no readable [stack] mapping, JNI stack residue cannot be sampled");
        return;
    }

    want = high - low < RZD_STACK_CAPTURE ? (size_t)(high - low) : RZD_STACK_CAPTURE;
    buf = malloc(want);
    if (!buf) {
        rzd_add(ctx, "zygote.stack", RZD_INFO, "stack buffer allocation failed");
        return;
    }

    ret = rzd_self_read((uintptr_t)(high - want), buf, want);
    if (ret < 0) {
        rzd_add(ctx, "zygote.stack", RZD_INFO,
                "self memory read failed on the stack: %s", strerror(-ret));
        free(buf);
        return;
    }

    for (i = 0; i + sizeof(k_anchor) - 1 <= want; i++) {
        if (memcmp(buf + i, k_anchor, sizeof(k_anchor) - 1) != 0) continue;
        anchor = i;
        anchors++;
    }

    if (anchors == 1 && anchor >= RZD_STACK_SEARCH) {
        for (i = anchor - RZD_STACK_SEARCH; i + 48 <= anchor; i++) {
            size_t j = 0;

            while (j < 16 && buf[i + j] == k_mask_word[j % 4]) j++;
            if (j != 16) continue;
            locators++;
            if (lane_has_descriptor(buf + i + 32)) descriptors++;
        }
    }

    if (locators > 0 && descriptors > 0)
        rzd_add(ctx, "zygote.stack", RZD_STRONG,
                "%d JNI locator lane(s) with %d java descriptor(s) survive in the "
                "stack tail below the PATH= anchor at +0x%zx", locators, descriptors,
                anchor);
    else if (locators > 0)
        rzd_add(ctx, "zygote.stack", RZD_INFO,
                "%d JNI locator lane(s) survive in the stack tail, no java descriptor "
                "adjacent", locators);
    else
        rzd_add(ctx, "zygote.stack", RZD_INFO,
                "%zu bytes of stack tail read, anchor=%s locators=0 descriptors=0",
                want, anchors == 1 ? "unique" : anchors ? "repeated" : "absent");

    free(buf);
}

static void probe_cmdline(struct rzd_ctx *ctx) {
    char buf[512] = "";
    char shown[220] = "";
    size_t i;

    if (rzd_slurp("/proc/self/cmdline", buf, sizeof(buf), NULL) <= 0) {
        rzd_blocked(ctx, "zygote.cmdline", "/proc/self/cmdline", -EACCES);
        return;
    }

    for (i = 0; i < sizeof(buf) && buf[i]; i++)
        if (buf[i] == '\0') buf[i] = ' ';

    snprintf(shown, sizeof(shown), "%s", buf);

    if (ctx->in_app_zygote && rzd_contains_ci(buf, "zygote"))
        rzd_add(ctx, "zygote.cmdline", RZD_INFO,
                "cmdline '%s' names the app zygote this package asked for, so "
                "the name is the expected one", shown);
    else if (rzd_contains_ci(buf, "zygote"))
        rzd_add(ctx, "zygote.cmdline", RZD_STRONG,
                "process command line still names a zygote role: %s", shown);
    else if (strstr(buf, "--nice-name=") || strstr(buf, "--package-name="))
        rzd_add(ctx, "zygote.cmdline", RZD_WEAK,
                "command line carries a launch argument tail: %s", shown);
    else
        rzd_add(ctx, "zygote.cmdline", RZD_INFO, "cmdline '%s'", shown);
}

static int status_int(const char *key) {
    FILE *fp;
    char line[256];
    size_t klen = strlen(key);
    int value = -1;

    fp = fopen("/proc/self/status", "re");
    if (!fp) return -1;

    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, key, klen) != 0) continue;
        value = atoi(line + klen);
        break;
    }

    fclose(fp);
    return value;
}

static int nspid_depth(void) {
    FILE *fp;
    char line[512];
    int depth = -1;

    fp = fopen("/proc/self/status", "re");
    if (!fp) return -1;

    while (fgets(line, sizeof(line), fp)) {
        char *p;

        if (strncmp(line, "NSpid:", 6) != 0) continue;
        depth = 0;
        p = line + 6;
        while (*p) {
            while (*p == ' ' || *p == '\t') p++;
            if (*p >= '0' && *p <= '9') {
                depth++;
                while (*p >= '0' && *p <= '9') p++;
            } else if (*p) {
                p++;
            }
        }
        break;
    }

    fclose(fp);
    return depth;
}

static void probe_status(struct rzd_ctx *ctx) {
    int tracer = status_int("TracerPid:");
    int dumpable = status_int("Dumpable:");
    int depth = nspid_depth();

    if (tracer > 0)
        rzd_add(ctx, "zygote.tracer", RZD_STRONG,
                "TracerPid=%d, another process holds this task under ptrace", tracer);
    else
        rzd_add(ctx, "zygote.tracer", RZD_INFO,
                "TracerPid=%d, no tracing relationship", tracer);

    rzd_add(ctx, "zygote.nspid", RZD_INFO,
            depth < 0 ? "NSpid is absent, the task sits in a single pid namespace"
                      : "NSpid depth=%d%s",
            depth, depth > 1 ? ", a nested pid namespace is in play" : "");
    rzd_add(ctx, "zygote.dumpable", RZD_INFO,
            dumpable < 0 ? "Dumpable is absent, the task keeps its default state"
                          : "Dumpable=%d%s",
            dumpable,
            dumpable == 0
                ? ", self memory stays reachable through the pipe path only"
                : "");
}

static void probe_selinux(struct rzd_ctx *ctx) {
    char buf[256] = "";
    char shown[220] = "";

    if (rzd_slurp("/proc/self/attr/current", buf, sizeof(buf), NULL) <= 0) {
        rzd_blocked(ctx, "zygote.selinux", "/proc/self/attr/current", -EACCES);
        return;
    }

    snprintf(shown, sizeof(shown), "%s", buf);

    if (ctx->in_app_zygote && rzd_contains_ci(buf, "zygote"))
        rzd_add(ctx, "zygote.selinux", RZD_INFO,
                "domain %s is the app zygote this package asked the system to "
                "fork for its own preload hook, so the role is the expected one",
                shown);
    else if (rzd_contains_ci(buf, "zygote"))
        rzd_add(ctx, "zygote.selinux", RZD_STRONG,
                "SELinux domain carries a zygote role: %s", shown);
    else if (rzd_framework_keyword(buf))
        rzd_add(ctx, "zygote.selinux", RZD_STRONG,
                "SELinux domain names a hooking framework: %s", shown);
    else
        rzd_add(ctx, "zygote.selinux", RZD_INFO, "domain %s", shown);
}

/*
 * A zygote specialization pass hands descriptors to a forked child. An injector
 * that rewrites the descriptor table leaves either a closed trap or altered
 * contents behind, so the child re-verifies instead of the parent.
 */
static void probe_fd_trap(struct rzd_ctx *ctx) {
    int fd;
    pid_t child;
    int status = 0;

    fd = (int)syscall(__NR_memfd_create, "rz_fdtrap", 0u);
    if (fd < 0) {
        rzd_add(ctx, "zygote.fdtrap", RZD_INFO,
                "trap descriptor could not be created: %s", strerror(errno));
        return;
    }
    if (write(fd, RZD_TRAP_SIG, sizeof(RZD_TRAP_SIG) - 1) !=
        (ssize_t)(sizeof(RZD_TRAP_SIG) - 1)) {
        rzd_add(ctx, "zygote.fdtrap", RZD_INFO, "trap payload write failed");
        close(fd);
        return;
    }

    child = fork();
    if (child < 0) {
        rzd_add(ctx, "zygote.fdtrap", RZD_INFO, "fork failed: %s", strerror(errno));
        close(fd);
        return;
    }

    if (child == 0) {
        char buf[sizeof(RZD_TRAP_SIG)] = "";
        char link[128] = "";
        char proc[64];
        struct stat sb;
        int code = 0;

        if (fstat(fd, &sb) != 0) {
            code = 1;
        } else if (pread(fd, buf, sizeof(RZD_TRAP_SIG) - 1, 0) !=
                   (ssize_t)(sizeof(RZD_TRAP_SIG) - 1)) {
            code = 2;
        } else if (memcmp(buf, RZD_TRAP_SIG, sizeof(RZD_TRAP_SIG) - 1) != 0) {
            code = 2;
        } else {
            snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
            if (rzd_readlink(proc, link, sizeof(link)) <= 0) code = 3;
        }

        _exit(code);
    }

    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
    }

    if (!WIFEXITED(status))
        rzd_add(ctx, "zygote.fdtrap", RZD_INFO,
                "trap child did not exit normally (status 0x%x)", status);
    else if (WEXITSTATUS(status) == 0)
        rzd_add(ctx, "zygote.fdtrap", RZD_INFO,
                "trap descriptor survived specialization: content intact and "
                "/proc/self/fd resolves");
    else if (WEXITSTATUS(status) == 1)
        rzd_add(ctx, "zygote.fdtrap", RZD_STRONG,
                "trap descriptor was closed between the parent and the child (EBADF)");
    else if (WEXITSTATUS(status) == 2)
        rzd_add(ctx, "zygote.fdtrap", RZD_STRONG,
                "trap descriptor content drifted across specialization");
    else
        rzd_add(ctx, "zygote.fdtrap", RZD_WEAK,
                "trap descriptor stayed readable but /proc/self/fd lost its target");

    close(fd);
}

void rzd_probe_zygote(struct rzd_ctx *ctx) {
    size_t before = ctx->n_findings;
    size_t i;

    probe_simd_stack(ctx);
    probe_cmdline(ctx);
    probe_status(ctx);
    probe_selinux(ctx);
    probe_fd_trap(ctx);

    for (i = before; i < ctx->n_findings; i++)
        if (ctx->findings[i].level >= RZD_STRONG) ctx->zygote_hits++;
}

