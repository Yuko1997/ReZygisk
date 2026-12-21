#define _GNU_SOURCE 1

#include "probes.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/*
 * fork() zeroes the accounting a task owns: sum_exec_runtime in
 * /proc/self/schedstat and both halves of getrusage start at zero in the child.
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
    bool sched_ok;
    bool valid;
};

/*
 * Counted on this device over seven boots with the loader on and off. With a
 * loader in the zygote the birth thread arrives 58 to 80 times and faults 1790
 * to 2069 pages; without one it arrives 32 to 51 times and faults 1687 to 1748.
 * Neither counter alone is safe, because the first launch after a boot pays for
 * cold caches and the fault count of the same build moves by hundreds from one
 * boot generation to the next. Both counters move together only when code that
 * is not the app ran here, so a verdict needs both to clear its band.
 */
#define RZD_BIRTH_RUNS_STRONG 56u
#define RZD_BIRTH_FAULTS_STRONG 1770u
#define RZD_BIRTH_RUNS_WEAK 54u
#define RZD_BIRTH_FAULTS_WEAK 1765u

static struct rzd_birth birth;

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
 * Field 10 and 12 of a task stat are that task's own minor and major faults. The
 * process wide rusage counters also collect every other thread, so the per-task
 * pair is what pairs with a per-task runtime.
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

void rzd_birth_capture(void) {
    struct rusage ru;

    memset(&birth, 0, sizeof(birth));
    memset(&ru, 0, sizeof(ru));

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
    birth.valid = birth.valid || birth.sched_ok;
}

/*
 * The control is a process the kernel created for this measurement alone: sh is
 * exec'd into a fresh address space, so it never passes through the system
 * zygote and carries no per-child decision from there. Its figures price an
 * untouched exec on this machine at this moment.
 */
static int control_cost(unsigned long long *cpu_ns_out,
                        unsigned long *faults_out) {
    struct rusage ru;
    char *argv[4];
    pid_t pid;
    int status;

    argv[0] = "/system/bin/sh";
    argv[1] = "-c";
    argv[2] = "exit 0";
    argv[3] = NULL;

    memset(&ru, 0, sizeof(ru));
    pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    if (wait4(pid, &status, 0, &ru) < 0) return -errno;
    if (!WIFEXITED(status)) return -ECHILD;

    *cpu_ns_out = cpu_us(&ru) * 1000ull;
    *faults_out = (unsigned long)ru.ru_minflt + (unsigned long)ru.ru_majflt;
    return 0;
}

void rzd_probe_birth(struct rzd_ctx *ctx) {
    unsigned long long control_ns = 0;
    unsigned long control_faults = 0;
    unsigned long long task_per_fault;
    int rc;

    if (!birth.valid) {
        rzd_blocked(ctx, "timing.birth", "/proc/self/schedstat", -ENOENT);
        return;
    }

    task_per_fault = birth.cpu_ns / (birth.task_minflt + 1);
    rc = control_cost(&control_ns, &control_faults);

    rzd_add(ctx, "timing.birth", RZD_INFO,
            "birth thread %llu ns on cpu, %llu ns waiting, %lu run(s), over "
            "%lu+%lu faults (%llu ns per fault); process %lu+%lu us over "
            "%lu+%lu faults; a plain exec here pays %llu ns over %lu faults "
            "(rc %d)",
            birth.cpu_ns, birth.delay_ns, birth.sched_count, birth.task_minflt,
            birth.task_majflt, task_per_fault,
            birth.utime_us, birth.stime_us, birth.proc_minflt, birth.proc_majflt,
            control_ns, control_faults, rc);

    /*
     * A thread that the zygote forks and hands straight to the app is woken a
     * few dozen times while the framework brings it up, and that count holds
     * steady across reboots even though the fault count of the same thread moves
     * by hundreds. Loader code that decides per child whether to keep itself has
     * to learn the child's identity and scope while the child is running, and
     * every one of those lookups blocks the thread it runs on. The extra arrivals
     * outlive the decision that caused them.
     */
    if (birth.sched_count >= RZD_BIRTH_RUNS_STRONG &&
        birth.task_minflt >= RZD_BIRTH_FAULTS_STRONG)
        rzd_add(ctx, "timing.birth", RZD_STRONG,
                "the thread running this code was scheduled in %lu times and "
                "faulted %lu pages before its first line, and a thread handed "
                "over by the zygote reaches the app well below both figures, so "
                "code that is not part of the app blocked and touched memory "
                "inside this process before the detector started",
                birth.sched_count, birth.task_minflt);
    else if (birth.sched_count >= RZD_BIRTH_RUNS_WEAK &&
             birth.task_minflt >= RZD_BIRTH_FAULTS_WEAK)
        rzd_add(ctx, "timing.birth", RZD_WEAK,
                "the thread running this code was scheduled in %lu times and "
                "faulted %lu pages before its first line, above what a plain "
                "zygote hand-over costs here but short of a decisive pair",
                birth.sched_count, birth.task_minflt);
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

