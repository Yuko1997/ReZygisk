#include "probes.h"

#include <link.h>
#include <stdio.h>
#include <string.h>

struct linker_counts {
    unsigned long long adds;
    unsigned long long subs;
    unsigned live;
    bool valid;
};

static struct linker_counts startup;
static int runtime_kib, runtime_rss = -1;
static int stack_rss = -1, linear_rss = -1;

static int count_image(struct dl_phdr_info *info, size_t size, void *data) {
    struct linker_counts *c = data;
    if (c->live++ == 0 &&
        size >= offsetof(struct dl_phdr_info, dlpi_subs) + sizeof(info->dlpi_subs)) {
        c->adds = info->dlpi_adds;
        c->subs = info->dlpi_subs;
        c->valid = true;
    }
    return 0;
}

static bool startup_usage(char *line, void *data) {
    int **metric = data;
    if (*metric && !strncmp(line, "Rss:", 4)) {
        int rss;
        if (sscanf(line + 4, "%d", &rss) == 1 && rss >= 0)
            **metric = (**metric < 0 ? 0 : **metric) + rss;
        *metric = NULL;
        return true;
    }
    if (!strchr(line, '-')) return true;
    struct rzd_map m;
    if (!rzd_map_line_parse(line, &m)) return true;
    *metric = NULL;
    if (!m.offset && !strcmp(m.perms, "r--p") &&
        !strcmp(m.path, "/system/lib64/libandroid_runtime.so")) {
        runtime_kib += (int)((m.end - m.start) / 1024);
        *metric = &runtime_rss;
    } else if (!strcmp(m.path, "[stack]")) {
        *metric = &stack_rss;
    } else if (!strcmp(m.path, "[anon:dalvik-Pre-zygote-LinearAlloc]")) {
        *metric = &linear_rss;
    }
    return true;
}

void rzd_history_init(void) {
    // Later framework loads obscure the attachBaseContext baseline.
    int *metric = NULL;
    if (rzd_scan_lines("/proc/self/smaps", startup_usage, &metric) < 0)
        stack_rss = linear_rss = runtime_rss = -1;
    dl_iterate_phdr(count_image, &startup);
}

void rzd_history(struct rzd_ctx *ctx) {
    rzd_add(ctx, "zygisk.startup", RZD_INFO,
            "stack_rss=%d prezygote_rss=%d KiB", stack_rss, linear_rss);
    struct linker_counts now = {0};
    dl_iterate_phdr(count_image, &now);
    if (!startup.valid || !now.valid || startup.adds < startup.subs ||
        startup.adds - startup.subs != startup.live ||
        now.subs < startup.subs || now.adds < startup.adds) {
        rzd_add(ctx, "zygisk.history", RZD_INFO, "linker counters unavailable or inconsistent");
        return;
    }
    rzd_add(ctx, "zygisk.history", RZD_INFO,
            "early=%llu/%llu/%u now=%llu/%llu/%u runtime_rss=%d/%d KiB",
            startup.adds, startup.subs, startup.live, now.adds, now.subs, now.live,
            runtime_rss, runtime_kib);
    if (startup.subs) {
        rzd_add(ctx, "zygisk.unload", RZD_INFO,
                "%llu native image(s) unloaded before the detector started",
                startup.subs);
    }
}
