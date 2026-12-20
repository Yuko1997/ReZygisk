// SPDX-License-Identifier: GPL-2.0
/*
 * Userspace real-syscall benchmark harness for ReZygisk kernel module.
 * No hardcoded hosts, IPs, or credential paths.
 *
 * Build:
 *   gcc -O2 -pthread -Wall -Wextra -o rz_kernel_bench rz_kernel_bench.c
 *
 * Usage:
 *   ./rz_kernel_bench --mode <uid_prio|uid_ioprio|fd_readlink|lifecycle_fork|mnt_read|mnt_unshare>
 *                     [--iters N] [--warmup W] [--threads T] [--uid UID]
 *                     [--fd FD] [--pid PID] [--label NAME]
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef IOPRIO_WHO_USER
#define IOPRIO_WHO_USER 3
#endif

enum bench_mode {
    MODE_UID_PRIO,
    MODE_UID_IOPRIO,
    MODE_FD_READLINK,
    MODE_LIFECYCLE_FORK,
    MODE_MNT_READ,
    MODE_MNT_UNSHARE,
};

struct bench_cfg {
    enum bench_mode mode;
    uint64_t iters;
    uint64_t warmup;
    int threads;
    uid_t target_uid;
    int target_fd;
    pid_t target_pid;
    const char *label;
};

struct worker_arg {
    const struct bench_cfg *cfg;
    uint64_t *samples;
    uint64_t nsamples;
    int tid;
    uint64_t errors;
};

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int run_one_op(const struct bench_cfg *cfg, const char *fd_path,
                      char *buf, size_t bufsz) {
    switch (cfg->mode) {
    case MODE_UID_PRIO:
        errno = 0;
        (void)getpriority(PRIO_USER, (id_t)cfg->target_uid);
        return (errno != 0 && errno != ESRCH && errno != EACCES &&
                errno != EPERM) ? -1 : 0;
    case MODE_UID_IOPRIO:
        errno = 0;
        (void)syscall(SYS_ioprio_get, IOPRIO_WHO_USER, (int)cfg->target_uid);
        return (errno != 0 && errno != ESRCH && errno != EACCES &&
                errno != EPERM) ? -1 : 0;
    case MODE_FD_READLINK: {
        ssize_t n = readlink(fd_path, buf, bufsz - 1);
        return (n < 0 && errno != ENOENT) ? -1 : 0;
    }
    case MODE_LIFECYCLE_FORK: {
        pid_t pid = fork();
        if (pid < 0) return -1;
        if (pid == 0) _exit(0);
        int status = 0;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        return 0;
    }
    case MODE_MNT_READ: {
        int fd = open("/proc/self/mountinfo", O_RDONLY);
        if (fd < 0) return -1;
        ssize_t r;
        while ((r = read(fd, buf, bufsz)) > 0) {}
        close(fd);
        return r < 0 ? -1 : 0;
    }
    case MODE_MNT_UNSHARE: {
        pid_t pid = fork();
        if (pid < 0) return -1;
        if (pid == 0) {
            if (unshare(CLONE_NEWNS) != 0) _exit(2);
            _exit(0);
        }
        int status = 0;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
    }
    }
    return -1;
}

static void *worker_fn(void *arg) {
    struct worker_arg *wa = (struct worker_arg *)arg;
    const struct bench_cfg *cfg = wa->cfg;
    char fd_path[128];
    char buf[8192];

    snprintf(fd_path, sizeof(fd_path), "/proc/%d/fd/%d",
             (int)(cfg->target_pid > 0 ? cfg->target_pid : getpid()),
             cfg->target_fd);

    for (uint64_t i = 0; i < cfg->warmup; i++)
        (void)run_one_op(cfg, fd_path, buf, sizeof(buf));

    for (uint64_t i = 0; i < wa->nsamples; i++) {
        uint64_t t0 = now_ns();
        int rc = run_one_op(cfg, fd_path, buf, sizeof(buf));
        uint64_t t1 = now_ns();
        wa->samples[i] = t1 - t0;
        if (rc != 0) wa->errors++;
    }
    return NULL;
}

static int parse_mode(const char *s, enum bench_mode *out) {
    if (strcmp(s, "uid_prio") == 0) *out = MODE_UID_PRIO;
    else if (strcmp(s, "uid_ioprio") == 0) *out = MODE_UID_IOPRIO;
    else if (strcmp(s, "fd_readlink") == 0) *out = MODE_FD_READLINK;
    else if (strcmp(s, "lifecycle_fork") == 0) *out = MODE_LIFECYCLE_FORK;
    else if (strcmp(s, "mnt_read") == 0) *out = MODE_MNT_READ;
    else if (strcmp(s, "mnt_unshare") == 0) *out = MODE_MNT_UNSHARE;
    else return -1;
    return 0;
}

static uint64_t pct(const uint64_t *sorted, uint64_t n, double p) {
    if (n == 0) return 0;
    uint64_t idx = (uint64_t)((double)(n - 1) * p);
    if (idx >= n) idx = n - 1;
    return sorted[idx];
}

int main(int argc, char **argv) {
    struct bench_cfg cfg = {
        .mode = MODE_UID_PRIO,
        .iters = 50000,
        .warmup = 1000,
        .threads = 1,
        .target_uid = 10123,
        .target_fd = 0,
        .target_pid = 0,
        .label = "default",
    };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            if (parse_mode(argv[++i], &cfg.mode) != 0) {
                fprintf(stderr, "invalid mode: %s\n", argv[i]);
                return 2;
            }
        } else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            cfg.iters = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
            cfg.warmup = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            cfg.threads = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--uid") == 0 && i + 1 < argc) {
            cfg.target_uid = (uid_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--fd") == 0 && i + 1 < argc) {
            cfg.target_fd = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            cfg.target_pid = (pid_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--label") == 0 && i + 1 < argc) {
            cfg.label = argv[++i];
        } else {
            fprintf(stderr, "unknown arg: %s\n", argv[i]);
            return 2;
        }
    }

    if (cfg.threads < 1) cfg.threads = 1;
    if (cfg.iters < 1) cfg.iters = 1;

    uint64_t total = cfg.iters * (uint64_t)cfg.threads;
    uint64_t *all = calloc((size_t)total, sizeof(uint64_t));
    pthread_t *th = calloc((size_t)cfg.threads, sizeof(pthread_t));
    struct worker_arg *args = calloc((size_t)cfg.threads, sizeof(*args));
    if (!all || !th || !args) {
        fprintf(stderr, "oom\n");
        free(all);
        free(th);
        free(args);
        return 1;
    }

    uint64_t wall_t0 = now_ns();
    for (int i = 0; i < cfg.threads; i++) {
        args[i].cfg = &cfg;
        args[i].samples = all + (uint64_t)i * cfg.iters;
        args[i].nsamples = cfg.iters;
        args[i].tid = i;
        args[i].errors = 0;
        if (pthread_create(&th[i], NULL, worker_fn, &args[i]) != 0) {
            perror("pthread_create");
            free(all);
            free(th);
            free(args);
            return 1;
        }
    }

    uint64_t errors = 0;
    for (int i = 0; i < cfg.threads; i++) {
        pthread_join(th[i], NULL);
        errors += args[i].errors;
    }
    uint64_t wall_ns = now_ns() - wall_t0;

    qsort(all, (size_t)total, sizeof(uint64_t), cmp_u64);
    double ops_per_s = wall_ns > 0 ? ((double)total * 1e9 / (double)wall_ns) : 0.0;

    printf("label=%s threads=%d total=%llu errors=%llu "
           "p50_ns=%llu p95_ns=%llu p99_ns=%llu max_ns=%llu ops_per_s=%.1f\n",
           cfg.label, cfg.threads, (unsigned long long)total,
           (unsigned long long)errors,
           (unsigned long long)pct(all, total, 0.50),
           (unsigned long long)pct(all, total, 0.95),
           (unsigned long long)pct(all, total, 0.99),
           (unsigned long long)(total ? all[total - 1] : 0),
           ops_per_s);

    free(all);
    free(th);
    free(args);
    return errors ? 1 : 0;
}
