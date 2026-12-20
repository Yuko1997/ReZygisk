#include "probes.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;

    return (x > y) - (x < y);
}

static uint64_t median_cost_us(const char *path, int rounds, uint64_t *bytes_out) {
    uint64_t samples[64];
    int i;
    uint64_t bytes = 0;

    if (rounds > 64) rounds = 64;

    for (i = 0; i < rounds; i++) {
        char buf[4096];
        int fd;
        uint64_t t0;
        uint64_t t1;

        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return 0;

        t0 = rzd_now_us();
        for (;;) {
            ssize_t got = read(fd, buf, sizeof(buf));

            if (got <= 0) break;
            bytes += (uint64_t)got;
        }
        t1 = rzd_now_us();
        close(fd);

        samples[i] = t1 - t0;
    }

    qsort(samples, (size_t)rounds, sizeof(samples[0]), cmp_u64);
    if (bytes_out) *bytes_out = bytes / (uint64_t)rounds;
    return samples[rounds / 2];
}

void rzd_probe_timing(struct rzd_ctx *ctx) {
    uint64_t mountinfo;
    uint64_t mounts;
    uint64_t bytes_mi = 0;
    uint64_t bytes_mt = 0;
    uint64_t per_kb_mi;
    uint64_t per_kb_mt;

    mountinfo = median_cost_us("/proc/self/mountinfo", 64, &bytes_mi);
    mounts = median_cost_us("/proc/self/mounts", 64, &bytes_mt);

    if (mountinfo == 0 || mounts == 0) {
        rzd_add(ctx, "timing.mountinfo", RZD_INFO, "timing samples unavailable");
        return;
    }

    per_kb_mi = bytes_mi ? mountinfo * 1024 / bytes_mi : 0;
    per_kb_mt = bytes_mt ? mounts * 1024 / bytes_mt : 0;

    if (per_kb_mt == 0) {
        rzd_add(ctx, "timing.mountinfo", RZD_INFO, "no byte accounting");
        return;
    }

    /*
     * mountinfo decodes far more per entry than mounts, so an untouched device
     * already lands near 3x. Until a clean same-model baseline exists this stays
     * a measurement rather than a verdict.
     */
    rzd_add(ctx, "timing.mountinfo", RZD_INFO,
            "mountinfo %llu us (%llu us/KiB) vs mounts %llu us (%llu us/KiB), "
            "ratio %llu%%; a clean baseline of the same model is required before "
            "this can score",
            (unsigned long long)mountinfo, (unsigned long long)per_kb_mi,
            (unsigned long long)mounts, (unsigned long long)per_kb_mt,
            (unsigned long long)(mounts ? mountinfo * 100 / mounts : 0));
}

