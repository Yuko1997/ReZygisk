#include "probes.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <unistd.h>

static int status_field(const char *key, char *out, size_t cap) {
    FILE *fp;
    char line[512];
    size_t klen = strlen(key);
    int found = -1;

    fp = fopen("/proc/self/status", "re");
    if (!fp) return -errno;

    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, key, klen) != 0) continue;
        {
            char *val = line + klen;

            while (*val == ' ' || *val == '\t' || *val == ':') val++;
            snprintf(out, cap, "%s", val);
            {
                size_t n = strlen(out);

                while (n && (out[n - 1] == '\n' || out[n - 1] == '\r'))
                    out[--n] = '\0';
            }
            found = 0;
        }
        break;
    }

    fclose(fp);
    if (found < 0) return -ENOENT;
    return 0;
}

static void probe_status(struct rzd_ctx *ctx) {
    char buf[256];
    int ret;

    ret = status_field("TracerPid", buf, sizeof(buf));
    if (ret < 0) {
        rzd_blocked(ctx, "self.status", "/proc/self/status", ret);
        return;
    }

    if (strcmp(buf, "0") != 0)
        rzd_add(ctx, "self.tracerpid", RZD_STRONG,
                "own process reports TracerPid=%s while no debugger is attached",
                buf);
    else
        rzd_add(ctx, "self.tracerpid", RZD_INFO, "TracerPid=0");

    if (status_field("Seccomp", buf, sizeof(buf)) == 0)
        rzd_add(ctx, "self.seccomp", RZD_INFO, "Seccomp mode %s", buf);
    if (status_field("Seccomp_filters", buf, sizeof(buf)) == 0)
        rzd_add(ctx, "self.seccomp", RZD_INFO, "Seccomp filters %s", buf);
    if (status_field("NoNewPrivs", buf, sizeof(buf)) == 0)
        rzd_add(ctx, "self.nnp", RZD_INFO, "NoNewPrivs=%s", buf);
    /*
     * A process the system forked as an app zygote already runs under the
     * zygote's own filter, so one app filter on top of it is the plain count
     * there while two on an ordinary app would be one too many.
     */
    if (status_field("Seccomp_filters", buf, sizeof(buf)) == 0 &&
        atoi(buf) > (ctx->in_app_zygote ? 2 : 1))
        rzd_add(ctx, "self.seccomp", RZD_STRONG,
                "%s seccomp filters stacked on an app process", buf);
}

struct env_scan {
    struct rzd_ctx *ctx;
    int n_entries;
    int hits;
};

static void probe_environ(struct rzd_ctx *ctx) {
    char *buf;
    const size_t cap = 1u << 15;
    size_t len = 0;
    int ret;
    int entries = 0;
    char *p;

    buf = malloc(cap);
    if (!buf) return;

    ret = rzd_slurp("/proc/self/environ", buf, cap, &len);
    if (ret < 0) {
        rzd_blocked(ctx, "self.environ", "/proc/self/environ", ret);
        free(buf);
        return;
    }

    for (p = buf; (size_t)(p - buf) < len; p += strlen(p) + 1)
        if (*p) entries++;

    if (rzd_contains_ci(buf, "RZ_CTL_FD="))
        rzd_add(ctx, "self.environ", RZD_DECISIVE,
                "RZ_CTL_FD leaked into the app environment (kernel control fd)");
    if (rzd_contains_ci(buf, "LD_PRELOAD="))
        rzd_add(ctx, "self.environ", RZD_STRONG, "LD_PRELOAD present in environ");
    if (rzd_contains_ci(buf, "MAGISK") || rzd_contains_ci(buf, "KSU"))
        rzd_add(ctx, "self.environ", RZD_WEAK,
                "root-manager token present in environ");

    rzd_add(ctx, "self.environ", RZD_INFO, "%d environment entries, %zu bytes",
            entries, len);
    free(buf);
}

static void probe_threads(struct rzd_ctx *ctx) {
    DIR *d;
    struct dirent *de;
    int n = 0;
    int odd = 0;
    char first[96] = "";

    d = opendir("/proc/self/task");
    if (!d) {
        rzd_blocked(ctx, "self.tasks", "/proc/self/task", -errno);
        return;
    }

    while ((de = readdir(d)) != NULL) {
        char path[96];
        char comm[64];
        char *end = NULL;
        long tid;

        if (de->d_name[0] == '.') continue;
        tid = strtol(de->d_name, &end, 10);
        if (!end || *end) continue;
        n++;

        snprintf(path, sizeof(path), "/proc/self/task/%ld/comm", tid);
        if (rzd_slurp(path, comm, sizeof(comm), NULL) < 0) continue;
        if (!rzd_contains_ci(comm, "zygisk") && !rzd_contains_ci(comm, "csoloader"))
            continue;
        if (odd++ == 0) snprintf(first, sizeof(first), "%s", comm);
    }
    closedir(d);

    if (odd)
        rzd_add(ctx, "self.tasks", RZD_STRONG,
                "%d thread(s) carry a zygisk name, first '%s'", odd, first);
    else
        rzd_add(ctx, "self.tasks", RZD_INFO, "%d threads, none zygisk-named", n);
}

static void probe_paths(struct rzd_ctx *ctx) {
    char buf[RZD_PATH_MAX];

    if (rzd_readlink("/proc/self/ns/mnt", buf, sizeof(buf)) >= 0)
        rzd_add(ctx, "self.ns", RZD_INFO, "mnt namespace %s", buf);
    if (rzd_readlink("/proc/self/exe", buf, sizeof(buf)) >= 0)
        rzd_add(ctx, "self.exe", RZD_INFO, "exe %s", buf);
    if (rzd_slurp("/proc/self/attr/current", buf, sizeof(buf), NULL) >= 0)
        rzd_add(ctx, "self.selinux", RZD_INFO, "domain %s", buf);

    rzd_add(ctx, "self.ids", RZD_INFO, "pid=%d ppid=%d uid=%u euid=%u",
            (int)getpid(), (int)getppid(), (unsigned)getuid(),
            (unsigned)geteuid());

    {
        unsigned long secure = getauxval(AT_SECURE);
        const char *execfn = (const char *)getauxval(AT_EXECFN);

        rzd_add(ctx, "self.auxv", RZD_INFO, "AT_SECURE=%lu AT_EXECFN=%s", secure,
                execfn ? execfn : "?");
    }
}

static void probe_fds(struct rzd_ctx *ctx) {
    DIR *d;
    struct dirent *de;
    int total = 0;
    int dead = 0;
    int churn = 0;
    int deadErr = 0;
    int suspicious = 0;
    char first[220] = "";

    d = opendir("/proc/self/fd");
    if (!d) {
        rzd_blocked(ctx, "self.fd", "/proc/self/fd", -errno);
        return;
    }

    while ((de = readdir(d)) != NULL) {
        char path[96];
        char target[RZD_PATH_MAX];
        struct stat st;
        int alive;
        int err;
        int ret;

        if (de->d_name[0] == '.') continue;
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        total++;

        snprintf(path, sizeof(path), "/proc/self/fd/%s", de->d_name);
        ret = rzd_readlink(path, target, sizeof(target));
        if (ret < 0) {
            err = errno;
            alive = fstat(atoi(de->d_name), &st) == 0;
            if (!alive) {
                churn++;
                continue;
            }
            dead++;
            if (deadErr == 0) deadErr = err;
            continue;
        }

        if (rzd_contains_ci(target, "/data/adb") ||
            rzd_contains_ci(target, "zygisk") ||
            rzd_contains_ci(target, "rz_ctl")) {
            if (suspicious++ == 0) snprintf(first, sizeof(first), "%s", target);
        }
    }
    closedir(d);

    if (suspicious)
        rzd_add(ctx, "self.fd", RZD_DECISIVE,
                "%d own descriptor(s) resolve into the root-manager tree, first '%s'",
                suspicious, first);
    else if (dead)
        rzd_add(ctx, "self.fd", RZD_STRONG,
                "%d of %d live descriptor(s) have no readable link (errno %d), "
                "%d more were closed mid-scan",
                dead, total, deadErr, churn);
    else
        rzd_add(ctx, "self.fd", RZD_INFO,
                "%d own descriptors, all resolvable; %d closed mid-scan", total,
                churn);
}

void rzd_probe_self(struct rzd_ctx *ctx) {
    probe_status(ctx);
    probe_environ(ctx);
    probe_threads(ctx);
    probe_paths(ctx);
    probe_fds(ctx);
}
