#define _GNU_SOURCE 1

#include "probes.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/*
 * fork() zeroes the accounting a task owns: sum_exec_runtime in
 * /proc/self/schedstat, both halves of getrusage and the counters in
 * /proc/self/status all restart at the values the child inherits at fork.
 * Every cycle the child runs before its own first line therefore sits inside
 * these counters, including work another process inserted into the child right
 * after the fork. A loader that decides per child whether to keep its payload
 * pays that decision here, and nothing has to survive in the mapping table for
 * the price to remain visible.
 */
struct rzd_birth {
    unsigned long long cpu_ns;
    unsigned long long delay_ns;
    unsigned long sched_count;
    unsigned long utime_us;
    unsigned long stime_us;
    unsigned long proc_minflt;
    unsigned long proc_majflt;
    unsigned long task_minflt;
    unsigned long task_majflt;
    unsigned long long proc_cpu_ns;
    unsigned long long thr_cpu_ns;
    unsigned long yield_count;
    unsigned long preempt_count;
    unsigned long hwm_kib;
    unsigned long rss_kib;
    unsigned long pte_kib;
    unsigned long age_ms;
    int status_err;
    int age_err;
    unsigned long thr_nvcsw;
    unsigned long thr_nivcsw;
    unsigned long thr_minflt;
    unsigned long thr_majflt;
    int thr_err;
    unsigned long long io_rchar;
    unsigned long long io_wchar;
    unsigned long long io_syscr;
    unsigned long long io_syscw;
    int io_err;
    bool sched_ok;
    bool valid;
};

/*
 * Counted on this device across twenty launches of four builds in two install
 * states. The loader-off launches faulted 1676 to 1859 pages and arrived 32 to
 * 51 times; the launches with one module loaded faulted 1753 to 2135 pages and
 * arrived 43 to 87 times. The two counters move against each other inside a
 * single state, so neither separates the states alone: eight consecutive
 * launches of one build produced a loader-off sample at 51 arrivals and 47
 * blocks, above the lowest loaded sample at 45 arrivals and 43 blocks, while
 * that loaded sample faulted 52 pages more than the loader-off one.
 *
 * The fault count is the gate and the two schedule counters carry the verdict
 * above it. Every loader-off launch that arrived or blocked above the floors
 * below faulted fewer than 1755 pages, including the two first-launch-after-boot
 * samples of an earlier build that arrived 84 and 109 times at 1676 to 1711
 * pages. Above the gate both schedule counters have to clear their floors,
 * because clearing either one alone lands inside the other state's spread.
 */
#define RZD_BIRTH_FAULTS_STRONG 1755u
#define RZD_BIRTH_FAULTS_ALONE 1785u
#define RZD_BIRTH_RUNS_FLOOR 44u
#define RZD_BIRTH_YIELDS_STRONG 40u
/*
 * The witnesses price three different kinds of work. The fault count carries
 * the loader's bulk: pages it touched to decide the child's scope and to run
 * module code before this code existed. The arrival count separates a walk of
 * freshly mapped pages from the loader's own path, because the loader hands the
 * cpu back to the zygote while it learns who the child is, while a cold cache
 * faults pages in a tight loop and keeps it. voluntary_ctxt_switches counts the
 * times this task entered the scheduler on its own, so it prices blocking waits
 * and not preemption: loader off read 29 to 47 across these launches, loader on
 * 40 to 73.
 *
 * The plain exec the probe forks prices this boot's own cold-cache state, so the
 * birth count divided by it sheds the part of the band that belongs to the boot:
 * loader off read 3614 to 4056 per mille and loader on 3787 to 4187. That ratio
 * separates the two groups inside one install state and stops separating them
 * across two, so it stays in the detail line and never decides.
 */

/*
 * The same counters, read from the earliest Java hook instead of from
 * JNI_OnLoad. At that point this process has not mapped its own native library,
 * has not verified its own dex and has not started a runtime thread, so the
 * figures price the fork hand-over and whatever ran inside the child before it,
 * with this application's own weight left out.
 */
struct rzd_prescan {
    unsigned long minflt;
    unsigned long majflt;
    unsigned long proc_minflt;
    unsigned long proc_majflt;
    unsigned long proc_rss_pages;
    unsigned long runs;
    unsigned long vsize_kib;
    unsigned long rss_pages;
    unsigned long yields;
    unsigned long preempts;
    unsigned long rollup_rss;
    unsigned long rollup_pss;
    unsigned long shared_clean;
    unsigned long shared_dirty;
    unsigned long private_clean;
    unsigned long private_dirty;
    unsigned long fd_count;
    unsigned long fd_sockets;
    unsigned long fd_anon;
    unsigned long fd_pipes;
    unsigned long fd_files;
    unsigned long seccomp;
    unsigned long seccomp_filters;
    unsigned long no_new_privs;
    char fd_nums[96];
    char sig_cgt[24];
    char sig_ign[24];
    char sig_blk[24];
    bool stat_ok;
    bool proc_ok;
    bool rollup_ok;
    bool sched_ok;
    bool status_ok;
    bool seen;
};

static struct rzd_prescan prescan;
static struct rzd_birth birth;

/*
 * The two slopes come from eight clean prescan samples on one install, each
 * computed as -Cov(F, B) / Var(B) over the voluntary switch count. They carry
 * opposite signs because a main thread that blocks hands the shared pages to
 * the runtime threads: the main count falls as the block count rises, while
 * the process total rises. Projecting the process total therefore removes the
 * direction the thread count moves in.
 */
#define RZD_PROJECT_ALPHA_THREAD (-749)
#define RZD_PROJECT_ALPHA_PROC 458
/*
 * The projection carries the same install dependence as the fault band: this
 * build reads 3967 per mille on a clean boot, 4103 to 4135 in the first minute
 * after a boot with the loader present, and 4295 to 4408 once the device has
 * settled. The gate sits between the highest clean reading and the lowest
 * loaded one, so a fresh boot lands on the loaded side.
 */
#define RZD_PROJECT_GATE_RATIO 4110u

/*
 * The first launch after a boot pays for a zygote that has not settled yet and
 * reads 100 to 300 pages below the rest of that boot; a single launch is
 * therefore a poor sample. Three readings from the same boot are enough to
 * drop that transient with a median, and the boot id keeps readings from
 * different boots out of the same median.
 */
struct birth_rec {
    long pid;
    unsigned long ratio;
    unsigned long faults;
    unsigned long runs;
    unsigned long yields;
};

static char birth_state_path[512];
static char birth_boot[64];

void rzd_birth_state(const char *report_path) {
    const char *slash;
    size_t dir;
    char boot[64];

    birth_state_path[0] = '\0';
    birth_boot[0] = '\0';
    if (!report_path || !report_path[0]) return;
    slash = strrchr(report_path, '/');
    if (!slash) return;
    dir = (size_t)(slash - report_path) + 1;
    if (dir + 32 >= sizeof(birth_state_path)) return;
    memcpy(birth_state_path, report_path, dir);
    snprintf(birth_state_path + dir, sizeof(birth_state_path) - dir,
             "timing-history.txt");
    if (rzd_slurp("/proc/sys/kernel/random/boot_id", boot, sizeof(boot), NULL) > 0) {
        size_t n = strlen(boot);

        while (n && (boot[n - 1] == '\n' || boot[n - 1] == '\r')) boot[--n] = '\0';
        snprintf(birth_boot, sizeof(birth_boot), "%s", boot);
    }
}

static int birth_cmp(const void *a, const void *b) {
    unsigned long x = *(const unsigned long *)a;
    unsigned long y = *(const unsigned long *)b;

    return (x > y) - (x < y);
}

/*
 * Returns how many readings the median covers: the earlier ones from this boot
 * plus the one taken now. Values are replaced by the median when at least two
 * readings exist.
 */
static int birth_history(unsigned long *ratio, unsigned long *faults,
                         unsigned long *runs, unsigned long *yields) {
    struct birth_rec rec[3];
    int have = 0;
    int kept = 0;
    FILE *fp;
    char line[256];

    if (!birth_state_path[0]) return 1;
    fp = fopen(birth_state_path, "r");
    if (fp) {
        while (have < 2 && fgets(line, sizeof(line), fp)) {
            char boot[64] = "";
            struct birth_rec r;

            if (sscanf(line,
                       "boot=%63s pid=%ld ratio=%lu faults=%lu runs=%lu yields=%lu",
                       boot, &r.pid, &r.ratio, &r.faults, &r.runs,
                       &r.yields) != 6)
                continue;
            if (strcmp(boot, birth_boot) != 0) continue;
            if (r.pid == (long)getpid()) continue;
            rec[have++] = r;
        }
        fclose(fp);
    }
    rec[have].pid = (long)getpid();
    rec[have].ratio = *ratio;
    rec[have].faults = *faults;
    rec[have].runs = *runs;
    rec[have].yields = *yields;
    have++;

    {
        unsigned long v[3];
        int n = have;

        v[0] = rec[0].ratio;
        if (n > 1) v[1] = rec[1].ratio;
        if (n > 2) v[2] = rec[2].ratio;
        qsort(v, (size_t)n, sizeof(v[0]), birth_cmp);
        *ratio = (n & 1) ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;

        v[0] = rec[0].faults;
        if (n > 1) v[1] = rec[1].faults;
        if (n > 2) v[2] = rec[2].faults;
        qsort(v, (size_t)n, sizeof(v[0]), birth_cmp);
        *faults = (n & 1) ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;

        v[0] = rec[0].runs;
        if (n > 1) v[1] = rec[1].runs;
        if (n > 2) v[2] = rec[2].runs;
        qsort(v, (size_t)n, sizeof(v[0]), birth_cmp);
        *runs = (n & 1) ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;

        v[0] = rec[0].yields;
        if (n > 1) v[1] = rec[1].yields;
        if (n > 2) v[2] = rec[2].yields;
        qsort(v, (size_t)n, sizeof(v[0]), birth_cmp);
        *yields = (n & 1) ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;

        kept = n;
    }

    fp = fopen(birth_state_path, "w");
    if (fp) {
        int i;
        int start = kept > 3 ? kept - 3 : 0;

        for (i = start; i < kept; i++)
            fprintf(fp,
                    "boot=%s pid=%ld ratio=%lu faults=%lu runs=%lu yields=%lu\n",
                    birth_boot, rec[i].pid, rec[i].ratio, rec[i].faults,
                    rec[i].runs, rec[i].yields);
        fclose(fp);
    }
    return kept;
}

int rzd_alpha_milli(void) {
    return RZD_PROJECT_ALPHA_THREAD;
}

int rzd_alpha_proc_milli(void) {
    return RZD_PROJECT_ALPHA_PROC;
}

/*
 * /proc/self resolves to the thread group leader, so the leader's runtime would
 * be read even when the probe runs on another thread. The task path names the
 * caller exactly.
 */
static bool read_schedstat(pid_t tid, unsigned long long *cpu,
                           unsigned long long *delay,
                           unsigned long *sched_count) {
    char buf[192];
    char path[64];
    int fd;
    ssize_t n;

    *sched_count = 0;
    snprintf(path, sizeof(path), "/proc/self/task/%d/schedstat", (int)tid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    return sscanf(buf, "%llu %llu %lu", cpu, delay, sched_count) == 3;
}

/*
 * Field 10 and 12 of a task stat are that task's own minor and major faults.
 * The process wide rusage counters also collect every other thread, so the
 * per-task pair is what pairs with a per-task runtime.
 */
static void read_task_faults(pid_t tid, unsigned long *minflt,
                             unsigned long *majflt) {
    char path[64];
    char buf[1024];
    char *p;
    int fd;
    ssize_t n;
    int idx;

    *minflt = 0;
    *majflt = 0;
    snprintf(path, sizeof(path), "/proc/self/task/%d/stat", (int)tid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = '\0';
    p = strrchr(buf, ')');
    if (!p) return;
    p++;
    for (idx = 3; *p && idx <= 12; idx++) {
        while (*p == ' ') p++;
        if (idx == 10) (void)sscanf(p, "%lu", minflt);
        else if (idx == 12) (void)sscanf(p, "%lu", majflt);
        while (*p && *p != ' ') p++;
    }
}

static unsigned long long cpu_us(const struct rusage *ru) {
    return (unsigned long long)ru->ru_utime.tv_sec * 1000000ull +
           (unsigned long long)ru->ru_utime.tv_usec +
           (unsigned long long)ru->ru_stime.tv_sec * 1000000ull +
           (unsigned long long)ru->ru_stime.tv_usec;
}

static unsigned long long clock_ns(clockid_t id) {
    struct timespec ts;

    if (clock_gettime(id, &ts) != 0) return 0;
    return (unsigned long long)ts.tv_sec * 1000000000ull +
           (unsigned long long)ts.tv_nsec;
}

/*
 * voluntary_ctxt_switches counts the calls this task made into the scheduler
 * itself, nonvoluntary_ctxt_switches counts the times the scheduler took the cpu
 * away, and VmHWM is the peak resident set reached since fork. All three are
 * zeroed at fork and none of them fall back: a payload that blocked on a reply,
 * or touched pages and then unmapped them, stays counted in them afterwards.
 */
static int read_status(unsigned long *yield, unsigned long *preempt,
                       unsigned long *hwm, unsigned long *rss,
                       unsigned long *pte) {
    char buf[4096];
    size_t len = 0;
    const char *p;
    const char *end;
    int seen = 0;
    int rc;

    *yield = 0;
    *preempt = 0;
    *hwm = 0;
    *rss = 0;
    *pte = 0;
    rc = rzd_slurp("/proc/self/status", buf, sizeof(buf) - 1, &len);
    if (rc < 0) return rc;
    buf[len] = '\0';
    p = buf;
    end = buf + len;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t span = nl ? (size_t)(nl - p) : (size_t)(end - p);

        if (span > 0 && span < 96) {
            char line[96];
            unsigned long val;

            memcpy(line, p, span);
            line[span] = '\0';
            if (!strncmp(line, "voluntary_ctxt_switches:", 24) &&
                sscanf(line + 24, "%lu", &val) == 1) {
                *yield = val;
                seen++;
            } else if (!strncmp(line, "nonvoluntary_ctxt_switches:", 27) &&
                       sscanf(line + 27, "%lu", &val) == 1) {
                *preempt = val;
                seen++;
            } else if (!strncmp(line, "VmHWM:", 6) &&
                       sscanf(line + 6, "%lu", &val) == 1) {
                *hwm = val;
                seen++;
            } else if (!strncmp(line, "VmRSS:", 6) &&
                       sscanf(line + 6, "%lu", &val) == 1) {
                *rss = val;
                seen++;
            } else if (!strncmp(line, "VmPTE:", 6) &&
                       sscanf(line + 6, "%lu", &val) == 1) {
                *pte = val;
                seen++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return seen >= 5 ? 0 : -EINVAL;
}

/*
 * Field 22 of a task stat counts clock ticks since boot, so comparing it with
 * CLOCK_BOOTTIME yields how long the process has existed. The birth verdict
 * attributes work to whoever ran inside this process before its first line, and
 * a process that simply lived longer would reach a higher reading the same way.
 * Both sides of the comparison have to show the same age for the verdict to hold.
 */
static int read_age_ms(unsigned long *out_ms) {
    char buf[1024];
    size_t len = 0;
    char *p;
    int idx;
    int rc;
    unsigned long long start_ticks = 0;
    unsigned long long boot_ms;
    unsigned long long age;

    *out_ms = 0;
    rc = rzd_slurp("/proc/self/stat", buf, sizeof(buf) - 1, &len);
    if (rc < 0) return rc;
    buf[len] = '\0';
    p = strrchr(buf, ')');
    if (!p) return -EINVAL;
    p++;
    for (idx = 3; *p && idx <= 22; idx++) {
        while (*p == ' ') p++;
        if (idx == 22) {
            if (sscanf(p, "%llu", &start_ticks) != 1) return -EINVAL;
            break;
        }
        while (*p && *p != ' ') p++;
    }
    if (start_ticks == 0) return -ENODATA;

    boot_ms = clock_ns(CLOCK_BOOTTIME) / 1000000ull;
    if (boot_ms == 0) return -EIO;

    age = boot_ms > start_ticks * 10ull ? boot_ms - start_ticks * 10ull : 0;
    *out_ms = (unsigned long)age;
    return 0;
}

/*
 * /proc/self/io counts the read and write calls this process made, and binder
 * traffic goes through ioctl, which those counters do not see at all. A loader
 * that reads its own configuration for every child, or that talks to its daemon
 * over a pipe or a socket, leaves a count here on a process that has not opened
 * a file of its own yet.
 */
static int read_io(unsigned long long *rchar, unsigned long long *wchar,
                   unsigned long long *syscr, unsigned long long *syscw) {
    char buf[512];
    size_t len = 0;
    const char *p;
    int rc;

    *rchar = 0;
    *wchar = 0;
    *syscr = 0;
    *syscw = 0;
    rc = rzd_slurp("/proc/self/io", buf, sizeof(buf) - 1, &len);
    if (rc < 0) return rc;
    buf[len] = '\0';
    if ((p = strstr(buf, "rchar:")) != NULL) *rchar = strtoull(p + 6, NULL, 10);
    if ((p = strstr(buf, "wchar:")) != NULL) *wchar = strtoull(p + 6, NULL, 10);
    if ((p = strstr(buf, "syscr:")) != NULL) *syscr = strtoull(p + 6, NULL, 10);
    if ((p = strstr(buf, "syscw:")) != NULL) *syscw = strtoull(p + 6, NULL, 10);
    return 0;
}

void rzd_birth_capture(void) {
    struct rusage ru;
    struct rusage tr;

    memset(&birth, 0, sizeof(birth));
    memset(&ru, 0, sizeof(ru));

    birth.proc_cpu_ns = clock_ns(CLOCK_PROCESS_CPUTIME_ID);
    birth.thr_cpu_ns = clock_ns(CLOCK_THREAD_CPUTIME_ID);
    birth.sched_ok = read_schedstat((pid_t)syscall(SYS_gettid),
                                    &birth.cpu_ns, &birth.delay_ns,
                                    &birth.sched_count);
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
        birth.utime_us = (unsigned long)(ru.ru_utime.tv_sec * 1000000 +
                                         ru.ru_utime.tv_usec);
        birth.stime_us = (unsigned long)(ru.ru_stime.tv_sec * 1000000 +
                                         ru.ru_stime.tv_usec);
        birth.proc_minflt = (unsigned long)ru.ru_minflt;
        birth.proc_majflt = (unsigned long)ru.ru_majflt;
        birth.valid = true;
    }
    read_task_faults((pid_t)syscall(SYS_gettid), &birth.task_minflt,
                     &birth.task_majflt);
    birth.status_err = read_status(&birth.yield_count, &birth.preempt_count,
                                   &birth.hwm_kib, &birth.rss_kib,
                                   &birth.pte_kib);
    birth.age_err = read_age_ms(&birth.age_ms);
    birth.valid = birth.valid || birth.sched_ok;
    memset(&tr, 0, sizeof(tr));
    birth.thr_err = getrusage(RUSAGE_THREAD, &tr);
    if (birth.thr_err == 0) {
        birth.thr_nvcsw = (unsigned long)tr.ru_nvcsw;
        birth.thr_nivcsw = (unsigned long)tr.ru_nivcsw;
        birth.thr_minflt = (unsigned long)tr.ru_minflt;
        birth.thr_majflt = (unsigned long)tr.ru_majflt;
    }
    birth.io_err = read_io(&birth.io_rchar, &birth.io_wchar, &birth.io_syscr,
                           &birth.io_syscw);
}

static const char *prescan_line(const char *text, const char *tag) {
    size_t n = strlen(tag);
    const char *p = text;

    while (*p) {
        if (strncmp(p, tag, n) == 0 && p[n] == '=') return p + n + 1;
        p = strchr(p, '\n');
        if (!p) return NULL;
        p++;
    }
    return NULL;
}

static size_t prescan_tokens(const char *line, unsigned long *out, size_t cap) {
    char tok[32];
    size_t n = 0;
    size_t ti;

    while (*line && *line != '\n' && n < cap) {
        while (*line == ' ' || *line == '\t') line++;
        if (*line == 0 || *line == '\n') break;
        ti = 0;
        while (*line && *line != ' ' && *line != '\t' && *line != '\n' &&
               ti + 1 < sizeof(tok))
            tok[ti++] = *line++;
        tok[ti] = 0;
        out[n++] = strtoul(tok, NULL, 10);
    }
    return n;
}

static const char *prescan_field(const char *text, const char *key) {
    size_t n = strlen(key);
    const char *p = text;

    while (p && *p) {
        if (!strncmp(p, key, n)) return p + n;
        p = strchr(p, '\n');
        if (p) p++;
    }
    return NULL;
}

static void prescan_token_copy(const char *text, const char *key, char *out,
                               size_t cap) {
    const char *p = prescan_field(text, key);
    size_t n = 0;

    out[0] = '\0';
    if (!p) return;
    while (*p == ' ' || *p == '\t') p++;
    while (*p && *p != ' ' && *p != '\t' && *p != '\n' && n + 1 < cap)
        out[n++] = *p++;
    out[n] = '\0';
}

static unsigned long prescan_value(const char *text, const char *key) {
    const char *p = prescan_field(text, key);

    if (!p) return 0;
    return strtoul(p, NULL, 10);
}

static unsigned long rollup_value(const char *text, const char *key) {
    const char *p = strstr(text, key);

    if (!p) return 0;
    return strtoul(p + strlen(key), NULL, 10);
}

/*
 * The descriptor list is recorded as ranges so a shift of one number stays
 * visible without spending the whole detail line on it.
 */
static void prescan_fds(const char *text) {
    const char *p = prescan_field(text, "fds=");
    unsigned long prev = 0;
    bool have_prev = false;
    bool open = false;
    size_t used = 0;

    if (!p) return;
    while (*p && *p != '\n') {
        char *end;
        unsigned long fd;
        const char *target;

        if (*p < '0' || *p > '9') {
            p++;
            continue;
        }
        fd = strtoul(p, &end, 10);
        if (*end != '=') {
            p = end;
            continue;
        }
        target = end + 1;
        end = (char *)strchr(target, ';');
        if (!end) break;

        prescan.fd_count++;
        if (!strncmp(target, "socket:", 7)) prescan.fd_sockets++;
        else if (!strncmp(target, "anon_inode:", 11)) prescan.fd_anon++;
        else if (!strncmp(target, "pipe:", 5)) prescan.fd_pipes++;
        else if (*target == '/') prescan.fd_files++;

        if (!have_prev || fd != prev + 1) {
            if (open)
                used += (size_t)snprintf(prescan.fd_nums + used,
                                         sizeof(prescan.fd_nums) - used, "-%lu,",
                                         prev);
            if (used + 24 < sizeof(prescan.fd_nums))
                used += (size_t)snprintf(prescan.fd_nums + used,
                                         sizeof(prescan.fd_nums) - used, "%lu",
                                         fd);
            open = true;
        }
        prev = fd;
        have_prev = true;
        p = end + 1;
    }
    if (open && used + 24 < sizeof(prescan.fd_nums))
        snprintf(prescan.fd_nums + used, sizeof(prescan.fd_nums) - used, "-%lu",
                 prev);
}

void rzd_prescan_store(const char *text) {
    unsigned long v[24];
    const char *sched;
    const char *stat;
    const char *hit;
    size_t n;

    memset(&prescan, 0, sizeof(prescan));
    if (!text || !*text) return;
    prescan.seen = true;

    sched = prescan_line(text, "sched");
    if (sched) {
        n = prescan_tokens(sched, v, 3);
        if (n >= 3) {
            prescan.runs = v[2];
            prescan.sched_ok = true;
        }
    }

    stat = prescan_line(text, "stat");
    if (stat) {
        const char *p = strchr(stat, ')');

        if (p) {
            n = prescan_tokens(p + 1, v, 24);
            if (n >= 22) {
                prescan.minflt = v[7];
                prescan.majflt = v[9];
                prescan.vsize_kib = v[20];
                prescan.rss_pages = v[21];
                prescan.stat_ok = true;
            }
        }
    }

    stat = prescan_line(text, "proc");
    if (stat) {
        const char *p = strchr(stat, ')');

        if (p) {
            n = prescan_tokens(p + 1, v, 24);
            if (n >= 22) {
                prescan.proc_minflt = v[7];
                prescan.proc_majflt = v[9];
                prescan.proc_rss_pages = v[21];
                prescan.proc_ok = true;
            }
        }
    }

    hit = strstr(text, "rollup=");
    if (hit) {
        prescan.rollup_rss = rollup_value(hit, "Rss:");
        prescan.rollup_pss = rollup_value(hit, "Pss:");
        prescan.shared_clean = rollup_value(hit, "Shared_Clean:");
        prescan.shared_dirty = rollup_value(hit, "Shared_Dirty:");
        prescan.private_clean = rollup_value(hit, "Private_Clean:");
        prescan.private_dirty = rollup_value(hit, "Private_Dirty:");
        prescan.rollup_ok = prescan.rollup_rss != 0;
    }

    prescan_fds(text);

    hit = strstr(text, "\nnonvoluntary_ctxt_switches:");
    if (hit) prescan.preempts = strtoul(hit + 28, NULL, 10);
    hit = strstr(text, "\nvoluntary_ctxt_switches:");
    if (hit) {
        prescan.yields = strtoul(hit + 25, NULL, 10);
        prescan.status_ok = true;
    }
    prescan.seccomp = prescan_value(text, "Seccomp:");
    prescan.seccomp_filters = prescan_value(text, "Seccomp_filters:");
    prescan.no_new_privs = prescan_value(text, "NoNewPrivs:");
    prescan_token_copy(text, "SigCgt:", prescan.sig_cgt, sizeof(prescan.sig_cgt));
    prescan_token_copy(text, "SigIgn:", prescan.sig_ign, sizeof(prescan.sig_ign));
    prescan_token_copy(text, "SigBlk:", prescan.sig_blk, sizeof(prescan.sig_blk));
}

/*
 * The control is a process the kernel created for this measurement alone: sh is
 * exec'd into a fresh address space, so it never passes through the system
 * zygote and carries no per-child decision from there. Its figures price an
 * untouched exec on this machine at this moment.
 */
static int control_cost(unsigned long long *cpu_ns_out,
                        unsigned long *faults_out) {
    unsigned long long ns[3] = {0, 0, 0};
    unsigned long faults[3] = {0, 0, 0};
    char *argv[4];
    int run;
    int ok = 0;
    int i;
    int j;

    argv[0] = "/system/bin/sh";
    argv[1] = "-c";
    argv[2] = "exit 0";
    argv[3] = NULL;

    /*
     * One exec prices the cache as much as the machine: the second and third
     * runs pass through an already warm sh, and the median drops the first.
     */
    for (run = 0; run < 3; run++) {
        struct rusage ru;
        pid_t pid;
        int status;

        memset(&ru, 0, sizeof(ru));
        pid = fork();
        if (pid < 0) return -errno;
        if (pid == 0) {
            execv(argv[0], argv);
            _exit(127);
        }
        if (wait4(pid, &status, 0, &ru) < 0) return -errno;
        if (!WIFEXITED(status)) return -ECHILD;
        ns[run] = cpu_us(&ru) * 1000ull;
        faults[run] = (unsigned long)ru.ru_minflt + (unsigned long)ru.ru_majflt;
        ok++;
    }
    if (ok < 3) return -EIO;

    for (i = 1; i < 3; i++)
        for (j = i; j > 0 && faults[j - 1] > faults[j]; j--) {
            unsigned long tf = faults[j];
            unsigned long long tn = ns[j];

            faults[j] = faults[j - 1];
            ns[j] = ns[j - 1];
            faults[j - 1] = tf;
            ns[j - 1] = tn;
        }
    *cpu_ns_out = ns[1];
    *faults_out = faults[1];
    return 0;
}

void rzd_probe_birth(struct rzd_ctx *ctx) {
    unsigned long long control_ns = 0;
    unsigned long control_faults = 0;
    unsigned long long task_per_fault;
    unsigned long ratio_x1000;
    unsigned long med_ratio = 0;
    unsigned long med_faults = birth.task_minflt;
    unsigned long med_runs = birth.sched_count;
    unsigned long med_yields = birth.yield_count;
    int samples = 1;
    int rc;
    bool gate;

    if (!birth.valid) {
        rzd_blocked(ctx, "timing.birth", "/proc/self/schedstat", -ENOENT);
        return;
    }

    task_per_fault = birth.cpu_ns / (birth.task_minflt + 1);
    rc = control_cost(&control_ns, &control_faults);
    ratio_x1000 = (rc == 0 && control_faults >= 64)
                      ? birth.task_minflt * 1000ul / control_faults
                      : 0ul;

    rzd_add(ctx, "timing.birth", RZD_INFO,
            "birth thread %llu ns on cpu, %llu ns waiting, %lu run(s), over "
            "%lu+%lu faults (%llu ns per fault); process %lu+%lu us over "
            "%lu+%lu faults; a plain exec here pays %llu ns over %lu faults, so "
            "this birth paid %lu per mille of an exec's fault count (rc %d)",
            birth.cpu_ns, birth.delay_ns, birth.sched_count, birth.task_minflt,
            birth.task_majflt, task_per_fault,
            birth.utime_us, birth.stime_us, birth.proc_minflt, birth.proc_majflt,
            control_ns, control_faults, ratio_x1000, rc);

    rzd_add(ctx, "timing.birthcpu", RZD_INFO,
            "this process held %llu ns of cpu on the thread that runs this code "
            "and %lld ns on its other threads, yielded %lu time(s) and lost the "
            "cpu %lu time(s) before the first line; peak rss %lu KiB against "
            "%lu KiB now over %lu KiB of page tables; age %lu ms (status %d, "
            "age %d); this thread alone made %lu voluntary and %lu involuntary "
            "switch(es) over %lu+%lu fault(s) (rc %d)",
            birth.thr_cpu_ns,
            (long long)birth.proc_cpu_ns - (long long)birth.thr_cpu_ns,
            birth.yield_count, birth.preempt_count, birth.hwm_kib,
            birth.rss_kib, birth.pte_kib, birth.age_ms, birth.status_err,
            birth.age_err, birth.thr_nvcsw, birth.thr_nivcsw, birth.thr_minflt,
            birth.thr_majflt, birth.thr_err);

    if (birth.io_err == 0)
        rzd_add(ctx, "timing.birthio", RZD_INFO,
                "this process read %llu byte(s) in %llu call(s) and wrote %llu "
                "byte(s) in %llu call(s) before the first line",
                birth.io_rchar, birth.io_syscr, birth.io_wchar, birth.io_syscw);
    else
        rzd_blocked(ctx, "timing.birthio", "/proc/self/io", birth.io_err);

    if (!prescan.seen)
        rzd_add(ctx, "timing.prescan", RZD_INFO,
                "the manifest hook that reads the counters before this app "
                "loads anything did not run, so the birth figures below still "
                "carry this app's own loading cost");
    else if (!prescan.stat_ok || !prescan.sched_ok || !prescan.status_ok)
        rzd_add(ctx, "timing.prescan", RZD_INFO,
                "the early sample came back incomplete (stat %d, schedstat %d, "
                "status %d), so the share this app paid for itself cannot be "
                "priced",
                (int)prescan.stat_ok, (int)prescan.sched_ok,
                (int)prescan.status_ok);
    else
        rzd_add(ctx, "timing.prescan", RZD_INFO,
                "read at the first java line, before this app mapped its own "
                "library or a runtime thread existed: %lu+%lu fault(s) on the "
                "birth thread over %lu run(s), %lu voluntary and %lu involuntary "
                "switch(es); the same counters at JNI_OnLoad had grown by %lu "
                "fault(s) and %lu run(s), which is what this app's own loading "
                "cost",
                prescan.minflt, prescan.majflt, prescan.runs, prescan.yields,
                prescan.preempts,
                birth.task_minflt > prescan.minflt
                    ? birth.task_minflt - prescan.minflt
                    : 0ul,
                birth.sched_count > prescan.runs ? birth.sched_count - prescan.runs
                                                : 0ul);

    if (prescan.seen && prescan.proc_ok) {
        unsigned long other_pre =
            prescan.proc_minflt > prescan.minflt
                ? prescan.proc_minflt - prescan.minflt
                : 0ul;
        unsigned long other_jni =
            birth.proc_minflt > birth.task_minflt
                ? birth.proc_minflt - birth.task_minflt
                : 0ul;

        rzd_add(ctx, "timing.faults", RZD_INFO,
                "at the first java line this thread had faulted %lu page(s) and "
                "the whole process %lu, so other threads had already taken %lu; "
                "at JNI_OnLoad the pair reads %lu and %lu, other threads %lu; a "
                "loader that wakes a runtime thread before this process reaches "
                "its first line moves faults from the thread count into this "
                "difference",
                prescan.minflt, prescan.proc_minflt, other_pre, birth.task_minflt,
                birth.proc_minflt, other_jni);

        {
            long long lt_pre =
                (long long)prescan.minflt +
                (long long)RZD_PROJECT_ALPHA_THREAD *
                    (long long)prescan.yields / 1000;
            long long lp_pre =
                (long long)prescan.proc_minflt +
                (long long)RZD_PROJECT_ALPHA_PROC *
                    (long long)prescan.yields / 1000;
            long long lt_jni =
                (long long)birth.task_minflt +
                (long long)RZD_PROJECT_ALPHA_THREAD *
                    (long long)birth.yield_count / 1000;
            long long lp_jni =
                (long long)birth.proc_minflt +
                (long long)RZD_PROJECT_ALPHA_PROC *
                    (long long)birth.yield_count / 1000;
            unsigned long project_ratio = 0;

            if (control_faults >= 64)
                project_ratio =
                    (unsigned long)(lp_pre * 1000 / (long long)control_faults);

            med_ratio = project_ratio;
            samples = birth_history(&med_ratio, &med_faults, &med_runs,
                                    &med_yields);

            if (med_ratio >= RZD_PROJECT_GATE_RATIO)
                rzd_add(ctx, "timing.projection", RZD_STRONG,
                        "L = F + alpha/1000 * B reads %lld on the process total "
                        "at the first java line, %lu per mille of a plain exec's "
                        "%lu fault(s) (thread line %lld, alpha thread %d, process "
                        "%d), median of %d launch(es) in this boot %lu; clean "
                        "launches on both devices stayed at or below 4090 and "
                        "loaded launches started at 4148, so this line clearing "
                        "%u means the work was paid inside this process rather "
                        "than by the app",
                        lp_pre, project_ratio, control_faults, lt_pre,
                        RZD_PROJECT_ALPHA_THREAD, RZD_PROJECT_ALPHA_PROC, samples,
                        med_ratio, RZD_PROJECT_GATE_RATIO);
            else if (med_ratio + 20 >= RZD_PROJECT_GATE_RATIO)
                rzd_add(ctx, "timing.projection", RZD_INFO,
                        "L reads %lld on the process total, %lu per mille of the "
                        "%lu fault exec control, median of %d launch(es) in this "
                        "boot %lu, inside the 20 per mille band below the %u gate; "
                        "a reading this close cannot be separated on this install",
                        lp_pre, project_ratio, control_faults, samples, med_ratio,
                        RZD_PROJECT_GATE_RATIO);
            else
                rzd_add(ctx, "timing.projection", RZD_INFO,
                        "L = F + alpha/1000 * B reads %lld on the process total "
                        "(%lu per mille of %lu exec faults, median of %d "
                        "launch(es) in this boot %lu) and %lld on the thread "
                        "line; clean launches on both devices read 3750 to 4090 "
                        "and loaded launches 4148 to 4553, while JNI_OnLoad reads "
                        "%lld and %lld here",
                        lp_pre, project_ratio, control_faults, samples, med_ratio,
                        lt_pre, lp_jni, lt_jni);
        }

        rzd_add(ctx, "inherit.status", RZD_INFO,
                "SigCgt=%s SigIgn=%s SigBlk=%s Seccomp=%lu filter(s)=%lu "
                "NoNewPrivs=%lu; smaps_rollup at the same moment reads shared "
                "%lu dirty / %lu clean KiB and private %lu dirty / %lu clean "
                "KiB over %lu KiB pss",
                prescan.sig_cgt[0] ? prescan.sig_cgt : "-",
                prescan.sig_ign[0] ? prescan.sig_ign : "-",
                prescan.sig_blk[0] ? prescan.sig_blk : "-", prescan.seccomp,
                prescan.seccomp_filters, prescan.no_new_privs,
                prescan.shared_dirty, prescan.shared_clean,
                prescan.private_dirty, prescan.private_clean, prescan.rollup_pss);

        rzd_add(ctx, "inherit.fds", RZD_INFO,
                "%lu of the first 48 descriptor number(s) are open at the first "
                "java line: %lu socket, %lu anonymous, %lu pipe, %lu file; "
                "numbers %s",
                prescan.fd_count, prescan.fd_sockets, prescan.fd_anon,
                prescan.fd_pipes, prescan.fd_files,
                prescan.fd_nums[0] ? prescan.fd_nums : "-");
    } else if (prescan.seen) {
        rzd_add(ctx, "timing.faults", RZD_INFO,
                "the early snapshot carried no process wide counters (stat %d, "
                "rollup %d), so the share other threads took cannot be priced",
                (int)prescan.stat_ok, (int)prescan.rollup_ok);
    }

    gate = med_faults >= RZD_BIRTH_FAULTS_ALONE ||
           (med_faults >= RZD_BIRTH_FAULTS_STRONG &&
            med_runs >= RZD_BIRTH_RUNS_FLOOR &&
            birth.status_err == 0 &&
            med_yields >= RZD_BIRTH_YIELDS_STRONG);

    /*
     * The bands below price a thread that the zygote hands straight to an app on
     * a cpu that runs this build's own instructions. A native bridge expands one
     * guest instruction into several and turns the guest libc text into a
     * translation cache, so a translated app faults thirteen thousand pages where
     * a plain exec on the same phone faults six hundred with no loader anywhere in
     * the picture. The figures stay reported and the verdict stays unwritten on
     * such a build, because these bands would score every translated app.
     */
    if (rzd_native_bridge()) {
        rzd_add(ctx, "timing.birth", RZD_INFO,
                "this process executes guest code through a native bridge: %lu "
                "fault(s) and %lu run(s) before the first line against %lu fault(s) "
                "for a plain native exec here, so the bands calibrated on a native "
                "cpu do not price this build",
                birth.task_minflt, birth.sched_count, control_faults);
        return;
    }

    /*
     * Builds differ in size, and this application's own dex and image pages are
     * part of what the birth thread faults in, so the band of a clean launch
     * moves with every rebuild: the same device read 1684 to 1715 pages before a
     * reinstall and 1799 to 1882 after it, with the loader in the same state.
     * The fault count therefore only carries a verdict in the far end of its
     * range, where no clean launch of any build has landed, and a launch near
     * the floor has to show the scheduler moving the thread before it counts.
     */
    if (gate)
        rzd_add(ctx, "timing.birth", RZD_STRONG,
                "this thread faulted %lu pages before its first line, %lu per "
                "mille of the fault count a plain exec pays here, was scheduled "
                "in %lu times and blocked %lu time(s), median of %d launch(es) "
                "in this boot reads %lu/%lu/%lu, and a thread the zygote hands "
                "straight to an app stays below both counts on every build "
                "measured here, so code that does not belong to the app touched "
                "memory inside this process before the detector started",
                birth.task_minflt, ratio_x1000, birth.sched_count,
                birth.yield_count, samples, med_faults, med_runs, med_yields);
    /*
     * The two counts trade against each other on this machine: a launch that
     * faults a cold cache arrives few times, and a launch the system keeps
     * interrupting faults fewer pages. A loader-off launch therefore lands
     * inside the loaded band on one count whenever it clears the other, and a
     * reading this close to the gate cannot be separated from a loaded one.
     * Saying so costs one line and keeps a quiet verdict from reading as proof.
     */
    else if (birth.task_minflt + 32ul >= RZD_BIRTH_FAULTS_ALONE &&
             birth.sched_count >= RZD_BIRTH_RUNS_FLOOR &&
             birth.status_err == 0)
        rzd_add(ctx, "timing.margin", RZD_INFO,
                "this launch faulted %lu page(s), %lu short of the %u page gate, "
                "while already arriving %lu times and blocking %lu time(s); the "
                "two counts move against each other here, so a launch this close "
                "to the gate reads the same as a loaded one on this machine",
                birth.task_minflt,
                RZD_BIRTH_FAULTS_ALONE > birth.task_minflt
                    ? RZD_BIRTH_FAULTS_ALONE - birth.task_minflt
                    : 0ul,
                RZD_BIRTH_FAULTS_ALONE, birth.sched_count, birth.yield_count);
}

int rzd_birth_selftest(unsigned long long *cpu_ns, unsigned long long *us) {
    unsigned long long t0 = 0;
    unsigned long long t1 = 0;
    unsigned long long d = 0;
    unsigned long count = 0;
    struct timespec start;
    struct timespec now;
    struct rusage ru;
    unsigned long long before;
    unsigned long long after;
    unsigned long long spin;
    volatile unsigned long long acc = 0;

    *cpu_ns = 0;
    *us = 0;
    if (!read_schedstat((pid_t)syscall(SYS_gettid), &t0, &d, &count))
        return -ENOENT;

    memset(&ru, 0, sizeof(ru));
    if (getrusage(RUSAGE_SELF, &ru) != 0) return -EIO;
    before = cpu_us(&ru);

    /*
     * The scheduler folds a task's slice into its accounting at scheduling
     * points, so the burn has to span several ticks for the counter to move.
     */
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) return -EIO;
    do {
        for (spin = 0; spin < 200000ull; spin++) acc += spin ^ (acc >> 1);
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -EIO;
    } while ((now.tv_sec - start.tv_sec) * 1000ll +
                 (now.tv_nsec - start.tv_nsec) / 1000000ll <
             30);
    (void)acc;

    if (!read_schedstat((pid_t)syscall(SYS_gettid), &t1, &d, &count))
        return -ENOENT;
    memset(&ru, 0, sizeof(ru));
    if (getrusage(RUSAGE_SELF, &ru) != 0) return -EIO;
    after = cpu_us(&ru);

    *cpu_ns = t1 > t0 ? t1 - t0 : 0;
    *us = after > before ? (after - before) * 1000ull : 0;
    if (*cpu_ns == 0) return -EAGAIN;
    if (*us == 0) return -ERANGE;
    return 0;
}

