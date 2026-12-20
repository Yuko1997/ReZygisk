#include "probes.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const k_tokens[] = {
    "rezygisk", "rz_ctl", "rz_lifecycle", "rz_mnt_guard", "rz_inject",
    "zygisk_kernel",
};

static bool token_hit(const char *s) {
    size_t i;

    for (i = 0; i < sizeof(k_tokens) / sizeof(k_tokens[0]); i++)
        if (rzd_contains_ci(s, k_tokens[i])) return true;
    return false;
}

struct mod_scan {
    struct rzd_ctx *ctx;
    int hits;
    int lines;
};

static bool mod_line(char *line, void *ud) {
    struct mod_scan *st = ud;

    st->lines++;
    if (!token_hit(line)) return true;
    if (st->hits++ == 0)
        rzd_add(st->ctx, "kernel.modules", RZD_DECISIVE,
                "/proc/modules lists a rezygisk symbol: %.180s", line);
    return true;
}

static void probe_modules(struct rzd_ctx *ctx) {
    struct mod_scan st = { ctx, 0, 0 };
    int ret;

    ret = rzd_scan_lines("/proc/modules", mod_line, &st);
    if (ret < 0) {
        rzd_blocked(ctx, "kernel.modules", "/proc/modules", ret);
        return;
    }

    if (st.hits == 0)
        rzd_add(ctx, "kernel.modules", RZD_WEAK,
                "readable (%d modules) and no rezygisk entry; hide_module also "
                "produces this state",
                st.lines);
}

static void probe_kallsyms(struct rzd_ctx *ctx) {
    char buf[4096];
    size_t len = 0;
    int ret;

    ret = rzd_slurp("/proc/kallsyms", buf, sizeof(buf), &len);
    if (ret < 0) {
        rzd_blocked(ctx, "kernel.kallsyms", "/proc/kallsyms", ret);
        return;
    }

    if (token_hit(buf))
        rzd_add(ctx, "kernel.kallsyms", RZD_DECISIVE,
                "kallsyms exposes rezygisk symbols");
    else
        rzd_add(ctx, "kernel.kallsyms", RZD_INFO,
                "readable prefix (%zu bytes) without rezygisk symbols", len);
}

static void probe_sys_module(struct rzd_ctx *ctx) {
    DIR *d;
    struct dirent *de;
    int hits = 0;
    int total = 0;
    char first[128] = "";

    d = opendir("/sys/module");
    if (!d) {
        rzd_blocked(ctx, "kernel.sysfs", "/sys/module", -errno);
        return;
    }

    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        total++;
        if (!token_hit(de->d_name)) continue;
        if (hits++ == 0) snprintf(first, sizeof(first), "%s", de->d_name);
    }
    closedir(d);

    if (hits)
        rzd_add(ctx, "kernel.sysfs", RZD_DECISIVE,
                "/sys/module contains %d rezygisk entries, first '%s'", hits,
                first);
    else
        rzd_add(ctx, "kernel.sysfs", RZD_WEAK,
                "/sys/module readable (%d entries) without rezygisk names", total);
}

static void probe_misc(struct rzd_ctx *ctx) {
    char buf[256];
    int ret;

    ret = rzd_slurp("/proc/sys/kernel/tainted", buf, sizeof(buf), NULL);
    if (ret < 0)
        rzd_blocked(ctx, "kernel.tainted", "/proc/sys/kernel/tainted", ret);
    else
        rzd_add(ctx, "kernel.tainted", RZD_WEAK, "value %s", buf);

    ret = rzd_slurp("/proc/sys/kernel/kptr_restrict", buf, sizeof(buf), NULL);
    if (ret < 0)
        rzd_blocked(ctx, "kernel.kptr", "/proc/sys/kernel/kptr_restrict", ret);
    else
        rzd_add(ctx, "kernel.kptr", RZD_INFO, "kptr_restrict=%s", buf);

    ret = rzd_slurp("/proc/sys/kernel/dmesg_restrict", buf, sizeof(buf), NULL);
    if (ret < 0)
        rzd_blocked(ctx, "kernel.dmesg", "/proc/sys/kernel/dmesg_restrict", ret);
    else
        rzd_add(ctx, "kernel.dmesg", RZD_INFO, "dmesg_restrict=%s", buf);
}

static void probe_dmesg(struct rzd_ctx *ctx) {
    pid_t child;
    int status = 0;

    child = fork();
    if (child < 0) {
        rzd_add(ctx, "kernel.dmesglog", RZD_INFO, "fork failed: %s",
                strerror(errno));
        return;
    }

    if (child == 0) {
        char buf[4096];
        int got = klogctl(3, buf, (int)sizeof(buf) - 1);

        _exit(got > 0 && token_hit(buf) ? 1 : 0);
    }

    waitpid(child, &status, 0);

    if (WIFSIGNALED(status))
        rzd_add(ctx, "kernel.dmesglog", RZD_INFO,
                "klogctl terminated by signal %d: app seccomp policy blocks syslog",
                WTERMSIG(status));
    else if (WIFEXITED(status) && WEXITSTATUS(status) == 1)
        rzd_add(ctx, "kernel.dmesglog", RZD_DECISIVE,
                "kernel ring buffer readable from an app process");
    else
        rzd_add(ctx, "kernel.dmesglog", RZD_INFO,
                "klogctl returned no data (exit %d)", WEXITSTATUS(status));
}

static void probe_vmalloc(struct rzd_ctx *ctx) {
    char buf[8192];
    int ret;

    ret = rzd_slurp("/proc/vmallocinfo", buf, sizeof(buf), NULL);
    if (ret < 0) {
        rzd_blocked(ctx, "kernel.vmalloc", "/proc/vmallocinfo", ret);
        return;
    }

    rzd_add(ctx, "kernel.vmalloc", RZD_INFO,
            "vmallocinfo readable prefix without address data");
}

void rzd_probe_kernel(struct rzd_ctx *ctx) {
    probe_modules(ctx);
    probe_kallsyms(ctx);
    probe_sys_module(ctx);
    probe_misc(ctx);
    probe_dmesg(ctx);
    probe_vmalloc(ctx);
}
