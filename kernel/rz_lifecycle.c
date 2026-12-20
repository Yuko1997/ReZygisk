// SPDX-License-Identifier: GPL-2.0
/*
 * ReZygisk tracepoint-based lifecycle event stream.
 *
 * Hooks sched_process_fork / sched_process_exec / sched_process_exit (with
 * sched_process_free fallback). Non-init forks return immediately at entry with
 * zero locks. Carries 64-bit start_boottime to prevent PID-reuse races.
 */

#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/wait.h>
#include <trace/events/sched.h>

#include "include/rezygisk_lifecycle_uapi.h"
#include "include/rz_bench_stats.h"
#include "rz_kernel.h"

#define RZ_LIFE_MAX_EVENTS  256
#define RZ_LIFE_MAX_TRACKED 64
#define RZ_LIFE_READ_BATCH  32

struct rz_tracked_zygote {
    pid_t pid;
    u64 start_boottime;
};

static struct rz_lifecycle_event *rz_ring;
static u32 rz_head;
static u32 rz_tail;
static u32 rz_count;
static u64 rz_seq;
static DEFINE_SPINLOCK(rz_ring_lock);
static DECLARE_WAIT_QUEUE_HEAD(rz_wait);

static struct rz_tracked_zygote rz_tracked[RZ_LIFE_MAX_TRACKED];
static DEFINE_SPINLOCK(rz_tracked_lock);

static struct tracepoint *rz_fork_tp;
static struct tracepoint *rz_exec_tp;
static struct tracepoint *rz_exit_tp;
static bool rz_exit_uses_process_exit;

static bool rz_lifecycle_active;
static bool rz_lifecycle_reboot_required;
static atomic_t rz_lifecycle_reader_open = ATOMIC_INIT(0);

static atomic64_t rz_fork_events = ATOMIC64_INIT(0);
static atomic64_t rz_exec_events = ATOMIC64_INIT(0);
static atomic64_t rz_exit_events = ATOMIC64_INIT(0);
static atomic64_t rz_dropped = ATOMIC64_INIT(0);
static atomic64_t rz_track_dropped = ATOMIC64_INIT(0);

bool rz_lifecycle_enabled = true;
module_param_named(lifecycle, rz_lifecycle_enabled, bool, 0600);
MODULE_PARM_DESC(lifecycle, "Emit lifecycle events (default: true)");

static bool rz_track_zygote_forks;
module_param_named(track_zygote_forks, rz_track_zygote_forks, bool, 0600);
MODULE_PARM_DESC(track_zygote_forks,
                 "Also report forks from tracked zygote pids (default: false)");

static bool rz_emit_exit = true;
module_param_named(emit_exit, rz_emit_exit, bool, 0600);
MODULE_PARM_DESC(emit_exit,
                 "Emit EXIT events for tracked zygote pids (default: true)");

RZ_BENCH_DEFINE(rz_life_fork_bench);
RZ_BENCH_DEFINE(rz_life_exec_bench);

static_assert(sizeof(struct rz_lifecycle_event) == RZ_LIFECYCLE_EVENT_SIZE,
              "lifecycle event ABI size mismatch");

static bool rz_is_tracked_locked(pid_t pid, u64 start_boottime) {
    unsigned int i;

    for (i = 0; i < RZ_LIFE_MAX_TRACKED; i++) {
        if (rz_tracked[i].pid != pid) continue;
        if (start_boottime && rz_tracked[i].start_boottime &&
            rz_tracked[i].start_boottime != start_boottime)
            continue;
        return true;
    }
    return false;
}

static void rz_track(pid_t pid, u64 start_boottime) {
    unsigned long flags;
    int free_slot = -1;
    int i;

    if (pid <= 0) return;

    spin_lock_irqsave(&rz_tracked_lock, flags);
    for (i = 0; i < RZ_LIFE_MAX_TRACKED; i++) {
        if (rz_tracked[i].pid == pid) {
            rz_tracked[i].start_boottime = start_boottime;
            goto out;
        }
        if (free_slot < 0 && rz_tracked[i].pid == 0) free_slot = i;
    }

    if (free_slot < 0) {
        atomic64_inc(&rz_track_dropped);
        goto out;
    }

    rz_tracked[free_slot].pid = pid;
    rz_tracked[free_slot].start_boottime = start_boottime;
out:
    spin_unlock_irqrestore(&rz_tracked_lock, flags);
}

static bool rz_untrack(pid_t pid, u64 start_boottime) {
    unsigned long flags;
    bool removed = false;
    int i;

    spin_lock_irqsave(&rz_tracked_lock, flags);
    for (i = 0; i < RZ_LIFE_MAX_TRACKED; i++) {
        if (rz_tracked[i].pid != pid) continue;
        if (start_boottime && rz_tracked[i].start_boottime != start_boottime)
            continue;
        rz_tracked[i].pid = 0;
        rz_tracked[i].start_boottime = 0;
        removed = true;
        break;
    }
    spin_unlock_irqrestore(&rz_tracked_lock, flags);
    return removed;
}

static inline bool rz_comm_is_stub_zygote(const char *comm) {
    /*
     * "stub_zygote" is 11 chars and task->comm is at most 15 chars (+ NUL),
     * so a match can only start at index 0..4. Reject non-matching comms early
     * without scanning the full string.
     */
    if (comm[0] != 's' && comm[1] != 's' && comm[2] != 's' &&
        comm[3] != 's' && comm[4] != 's')
        return false;
    return strstr(comm, "stub_zygote") != NULL;
}

static bool rz_parent_is_zygote_spawner(struct task_struct *task) {
    struct task_struct *parent;
    bool match = false;

    rcu_read_lock();
    parent = rcu_dereference(task->real_parent);
    if (parent)
        match = (parent->tgid == 1) || rz_comm_is_stub_zygote(parent->comm);
    rcu_read_unlock();
    return match;
}

static bool rz_is_zygote_exec(struct task_struct *task, const char *filename) {
    size_t len;

    if (!filename) return false;
    len = strlen(filename);
    if (len < 10) return false;
    if (len >= 18 && !memcmp(filename, "/system/bin/zygote", 18)) return true;
    if (len >= 23 && !memcmp(filename, "/system/bin/app_process", 23) &&
        rz_parent_is_zygote_spawner(task))
        return true;
    if (len == 32 && !memcmp(filename, "/system_ext/bin/tango_translator", 32))
        return true;
    if (memchr(filename, '_', len)) {
        if (strstr(filename, "stub_zygote")) return true;
        if (strstr(filename, "app_zygote")) return true;
    }
    return false;
}

static void rz_emit(u16 type, struct task_struct *task,
                    struct task_struct *parent, u32 old_pid,
                    const char *filename) {
    struct rz_lifecycle_event *slot;
    const struct cred *cred;
    u32 uid = 0, gid = 0;
    u64 ts_ns = ktime_get_ns();
    unsigned long flags;
    bool was_empty;

    if (type != RZ_LIFECYCLE_EVENT_EXIT) {
        rcu_read_lock();
        cred = __task_cred(task);
        if (cred) {
            uid = __kuid_val(cred->uid);
            gid = __kgid_val(cred->gid);
        }
        rcu_read_unlock();
    }

    spin_lock_irqsave(&rz_ring_lock, flags);
    if (!rz_ring) {
        spin_unlock_irqrestore(&rz_ring_lock, flags);
        return;
    }
    if (rz_count == RZ_LIFE_MAX_EVENTS) {
        rz_tail = (rz_tail + 1) % RZ_LIFE_MAX_EVENTS;
        WRITE_ONCE(rz_count, rz_count - 1);
        atomic64_inc(&rz_dropped);
    }

    /*
     * Write directly into the ring slot to avoid a 344-byte stack memset +
     * copy. Every numeric field is explicitly written; when reusing a slot
     * after ring wraparound, clear any non-empty previous parent_comm or
     * filename so stale trailing bytes never leak across events.
     */
    slot = &rz_ring[rz_head];
    slot->magic = RZ_LIFECYCLE_ABI_MAGIC;
    slot->version = RZ_LIFECYCLE_ABI_VERSION;
    slot->type = type;
    slot->seq = ++rz_seq;
    slot->reserved = 0;
    slot->ts_ns = ts_ns;
    slot->start_boottime = task->start_boottime;
    slot->pid = task->pid;
    slot->tgid = task->tgid;
    slot->ppid = parent ? parent->tgid : 0;
    slot->old_pid = old_pid;
    slot->uid = uid;
    slot->gid = gid;
    memcpy(slot->comm, task->comm, TASK_COMM_LEN);
    slot->comm[RZ_LIFECYCLE_COMM_LEN - 1] = '\0';
    if (parent) {
        memcpy(slot->parent_comm, parent->comm, TASK_COMM_LEN);
        slot->parent_comm[RZ_LIFECYCLE_COMM_LEN - 1] = '\0';
    } else if (slot->parent_comm[0] != '\0') {
        memset(slot->parent_comm, 0, sizeof(slot->parent_comm));
    }
    if (filename) {
        if (slot->filename[0] != '\0')
            memset(slot->filename, 0, sizeof(slot->filename));
        strscpy(slot->filename, filename, sizeof(slot->filename));
    } else if (slot->filename[0] != '\0') {
        memset(slot->filename, 0, sizeof(slot->filename));
    }

    was_empty = (rz_count == 0);
    rz_head = (rz_head + 1) % RZ_LIFE_MAX_EVENTS;
    WRITE_ONCE(rz_count, rz_count + 1);
    spin_unlock_irqrestore(&rz_ring_lock, flags);

    /*
     * Wakeup coalescing contract:
     * Only wake readers on the 0 -> 1 transition. Readers in rz_event_read()
     * drain the ring under rz_ring_lock and re-check READ_ONCE(rz_count) != 0
     * inside wait_event_interruptible()'s prepare_to_wait barrier (and
     * rz_event_poll() registers the waitqueue before checking rz_has_events()).
     * The spin_unlock release above ensures the incremented rz_count is visible
     * before wake_up_interruptible() observes waitqueue sleepers.
     */
    if (was_empty) wake_up_interruptible(&rz_wait);
}

static void rz_on_fork_probe(void *data, struct task_struct *parent,
                             struct task_struct *child) {
    bool lifecycle_parent;
    u64 bench_t0;
    bool do_sample;

    (void)data;

    RZ_BENCH_SAMPLE_START(rz_life_fork_bench, bench_t0, do_sample);

    if (!READ_ONCE(rz_lifecycle_enabled) || child->pid != child->tgid) {
        RZ_BENCH_INC(rz_life_fork_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_life_fork_bench, bench_t0, do_sample);
        return;
    }

    lifecycle_parent =
        (parent->tgid == 1) || rz_comm_is_stub_zygote(parent->comm);
    if (!lifecycle_parent && READ_ONCE(rz_track_zygote_forks)) {
        unsigned long flags;

        spin_lock_irqsave(&rz_tracked_lock, flags);
        lifecycle_parent =
            rz_is_tracked_locked(parent->pid, parent->start_boottime);
        spin_unlock_irqrestore(&rz_tracked_lock, flags);
    }
    if (!lifecycle_parent) {
        RZ_BENCH_INC(rz_life_fork_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_life_fork_bench, bench_t0, do_sample);
        return;
    }

    RZ_BENCH_INC(rz_life_fork_bench, slow_hits);
    rz_emit(RZ_LIFECYCLE_EVENT_FORK, child, parent, 0, NULL);
    atomic64_inc(&rz_fork_events);
    RZ_BENCH_SAMPLE_END(rz_life_fork_bench, bench_t0, do_sample);
}

static void rz_on_exec_probe(void *data, struct task_struct *task,
                             pid_t old_pid, struct linux_binprm *bprm) {
    const char *filename = bprm ? bprm->filename : NULL;
    u64 bench_t0;
    bool do_sample;

    (void)data;

    RZ_BENCH_SAMPLE_START(rz_life_exec_bench, bench_t0, do_sample);

    if (!READ_ONCE(rz_lifecycle_enabled) || !rz_is_zygote_exec(task, filename)) {
        RZ_BENCH_INC(rz_life_exec_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_life_exec_bench, bench_t0, do_sample);
        return;
    }

    RZ_BENCH_INC(rz_life_exec_bench, slow_hits);
    rz_track(task->pid, task->start_boottime);
    rz_emit(RZ_LIFECYCLE_EVENT_EXEC, task, NULL, (u32)old_pid, filename);
    atomic64_inc(&rz_exec_events);
    RZ_BENCH_SAMPLE_END(rz_life_exec_bench, bench_t0, do_sample);
}

static void rz_on_exit_probe(void *data, struct task_struct *task) {
    (void)data;

    if (!task) return;
    rz_fd_hide_on_exit(task);

    if (!READ_ONCE(rz_lifecycle_enabled) || task->pid != task->tgid) return;
    if (!rz_untrack(task->pid, task->start_boottime)) return;
    if (!READ_ONCE(rz_emit_exit)) return;

    rz_emit(RZ_LIFECYCLE_EVENT_EXIT, task, NULL, 0, NULL);
    atomic64_inc(&rz_exit_events);
}

static struct tracepoint *rz_lookup_tracepoint(const char *name) {
    char symbol[128];
    int len;

    len = scnprintf(symbol, sizeof(symbol), "__tracepoint_%s", name);
    if (len <= 0 || len >= (int)sizeof(symbol)) return NULL;
    return (struct tracepoint *)rz_kallsyms_lookup(symbol);
}

static int rz_register_tp(struct tracepoint **slot, const char *name,
                          void *probe) {
    struct tracepoint *tp;
    int ret;

    tp = rz_lookup_tracepoint(name);
    if (!tp) return -ENOENT;

    ret = tracepoint_probe_register(tp, probe, NULL);
    if (ret) return ret;

    *slot = tp;
    return 0;
}

static int rz_unregister_tp(struct tracepoint **slot, void *probe) {
    int ret;

    if (!*slot) return 0;

    ret = tracepoint_probe_unregister(*slot, probe, NULL);
    if (ret) {
        rz_pr_err("rezygisk_lifecycle: tracepoint unregister failed: %d; "
                  "reboot required\n",
                  ret);
        WRITE_ONCE(rz_lifecycle_reboot_required, true);
        return ret;
    }

    *slot = NULL;
    return 0;
}

static bool rz_has_events(void) { return READ_ONCE(rz_count) != 0; }

static int rz_event_release(struct inode *inode, struct file *file) {
    (void)inode;
    (void)file;
    atomic_set(&rz_lifecycle_reader_open, 0);
    rz_module_put();
    return 0;
}

static ssize_t rz_event_read(struct file *file, char __user *buffer,
                             size_t length, loff_t *offset) {
    struct rz_lifecycle_event single;
    struct rz_lifecycle_event *batch;
    size_t wanted;
    unsigned int copied = 0;
    unsigned long flags;
    ssize_t ret;

    (void)offset;

    if (length < sizeof(struct rz_lifecycle_event)) return -EINVAL;

    wanted = min_t(size_t, length / sizeof(struct rz_lifecycle_event),
                   RZ_LIFE_READ_BATCH);
    if (!wanted) return -EINVAL;

    if (wanted == 1) {
        batch = &single;
    } else {
        batch = kmalloc_array(wanted, sizeof(*batch), GFP_KERNEL);
        if (!batch) return -ENOMEM;
    }

    for (;;) {
        if (!rz_has_events()) {
            if (file->f_flags & O_NONBLOCK) {
                ret = -EAGAIN;
                goto out;
            }
            if (wait_event_interruptible(rz_wait, rz_has_events())) {
                ret = -ERESTARTSYS;
                goto out;
            }
        }

        spin_lock_irqsave(&rz_ring_lock, flags);
        while (rz_ring && copied < wanted && rz_count) {
            batch[copied++] = rz_ring[rz_tail];
            rz_tail = (rz_tail + 1) % RZ_LIFE_MAX_EVENTS;
            WRITE_ONCE(rz_count, rz_count - 1);
        }
        spin_unlock_irqrestore(&rz_ring_lock, flags);

        if (copied) break;
        if (file->f_flags & O_NONBLOCK) {
            ret = -EAGAIN;
            goto out;
        }
    }

    if (copy_to_user(buffer, batch, copied * sizeof(struct rz_lifecycle_event)))
        ret = -EFAULT;
    else
        ret = copied * sizeof(struct rz_lifecycle_event);

out:
    if (batch != &single) kfree(batch);
    return ret;
}

static __poll_t rz_event_poll(struct file *file, poll_table *wait) {
    __poll_t mask = 0;

    poll_wait(file, &rz_wait, wait);
    if (rz_has_events()) mask |= EPOLLIN | EPOLLRDNORM;
    return mask;
}

static int rz_track_pid_command(pid_t pid) {
    struct task_struct *task;
    u64 start_boottime = 0;
    bool is_leader = false;

    rcu_read_lock();
    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (task) {
        is_leader = (task->pid == task->tgid);
        if (is_leader) start_boottime = task->start_boottime;
    }
    rcu_read_unlock();

    if (!task) return -ESRCH;
    if (!is_leader) return -EINVAL;
    if (start_boottime) rz_track(pid, start_boottime);
    return 0;
}

int rz_lifecycle_handle_cmd(char *cmd) {
    pid_t pid;
    int ret;

    if (!strcmp(cmd, "on")) {
        WRITE_ONCE(rz_lifecycle_enabled, true);
    } else if (!strcmp(cmd, "off")) {
        WRITE_ONCE(rz_lifecycle_enabled, false);
    } else if (!strcmp(cmd, "emit_exit=1")) {
        WRITE_ONCE(rz_emit_exit, true);
    } else if (!strcmp(cmd, "emit_exit=0")) {
        WRITE_ONCE(rz_emit_exit, false);
    } else if (!strcmp(cmd, "clear")) {
        unsigned long flags;

        spin_lock_irqsave(&rz_ring_lock, flags);
        rz_head = 0;
        rz_tail = 0;
        WRITE_ONCE(rz_count, 0);
        spin_unlock_irqrestore(&rz_ring_lock, flags);
    } else if (sscanf(cmd, "track %d", &pid) == 1) {
        if (pid <= 1) return -EINVAL;
        ret = rz_track_pid_command(pid);
        if (ret) return ret;
    } else if (sscanf(cmd, "untrack %d", &pid) == 1) {
        if (pid <= 0) return -EINVAL;
        rz_untrack(pid, 0);
    } else {
        return -EINVAL;
    }

    return 0;
}

static ssize_t rz_event_write(struct file *file, const char __user *buffer,
                              size_t length, loff_t *offset) {
    char command[64];
    int ret;

    (void)file;
    (void)offset;

    if (length >= sizeof(command)) return -EINVAL;
    if (copy_from_user(command, buffer, length)) return -EFAULT;
    command[length] = '\0';

    ret = rz_lifecycle_handle_cmd(strim(command));
    return ret ? ret : (ssize_t)length;
}

static const struct file_operations rz_event_fops = {
    .read = rz_event_read,
    .write = rz_event_write,
    .llseek = no_llseek,
    .poll = rz_event_poll,
    .release = rz_event_release,
};

int rz_lifecycle_open_fd(void) {
    int fd;

    if (!READ_ONCE(rz_lifecycle_active)) return -ENODEV;
    if (atomic_cmpxchg(&rz_lifecycle_reader_open, 0, 1) != 0) return -EBUSY;
    if (!rz_module_get()) {
        atomic_set(&rz_lifecycle_reader_open, 0);
        return -ENODEV;
    }
    fd = rz_compat_anon_inode_getfd("[eventpoll]", &rz_event_fops, NULL,
                                    O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        atomic_set(&rz_lifecycle_reader_open, 0);
        rz_module_put();
    }
    return fd;
}

int rz_lifecycle_format_status(struct rz_strbuf *sb) {
    struct rz_tracked_zygote tracked[8];
    unsigned int tracked_total = 0;
    unsigned int tracked_count;
    unsigned long flags;
    unsigned int i;

    if (!READ_ONCE(rz_lifecycle_active)) return -ENODEV;

    spin_lock_irqsave(&rz_tracked_lock, flags);
    for (i = 0, tracked_count = 0; i < RZ_LIFE_MAX_TRACKED; i++) {
        if (!rz_tracked[i].pid) continue;
        tracked_total++;
        if (tracked_count < ARRAY_SIZE(tracked))
            tracked[tracked_count++] = rz_tracked[i];
    }
    spin_unlock_irqrestore(&rz_tracked_lock, flags);

    rz_sb_printf(sb, "state=loaded\n");
    rz_sb_printf(sb, "enabled=%u\n", READ_ONCE(rz_lifecycle_enabled) ? 1 : 0);
    rz_sb_printf(sb, "reboot_required=%u\n",
                 READ_ONCE(rz_lifecycle_reboot_required) ? 1 : 0);
    rz_sb_printf(sb, "reader_open=%d\n",
                 atomic_read(&rz_lifecycle_reader_open));
    rz_sb_printf(sb, "track_zygote_forks=%u\n",
                 READ_ONCE(rz_track_zygote_forks) ? 1 : 0);
    rz_sb_printf(sb, "emit_exit=%u\n", READ_ONCE(rz_emit_exit) ? 1 : 0);
    rz_sb_printf(sb, "exit_hook=%s\n",
                 rz_exit_uses_process_exit ? "sched_process_exit"
                                           : (rz_exit_tp ? "sched_process_free"
                                                         : "none"));
    rz_sb_printf(sb, "fork_events=%llu\n", atomic64_read(&rz_fork_events));
    rz_sb_printf(sb, "exec_events=%llu\n", atomic64_read(&rz_exec_events));
    rz_sb_printf(sb, "exit_events=%llu\n", atomic64_read(&rz_exit_events));
    rz_sb_printf(sb, "dropped=%llu\n", atomic64_read(&rz_dropped));
    rz_sb_printf(sb, "track_dropped=%llu\n", atomic64_read(&rz_track_dropped));
    rz_sb_printf(sb, "pending=%u\n", READ_ONCE(rz_count));
    rz_sb_printf(sb, "tracked=%u\n", tracked_total);
    for (i = 0; i < tracked_count; i++)
        rz_sb_printf(sb, "tracked_pid=%d\n", tracked[i].pid);
    if (tracked_total > tracked_count)
        rz_sb_printf(sb, "tracked_truncated=1\n");
    rz_sb_printf(sb, "abi=1\n");
    RZ_BENCH_FORMAT(sb, "life_fork", rz_life_fork_bench);
    RZ_BENCH_FORMAT(sb, "life_exec", rz_life_exec_bench);
    return 0;
}

int rz_lifecycle_init(void) {
    int ret;

    if (rz_lifecycle_active) return 0;

    ret = rz_compat_lifecycle_init();
    if (ret) return ret;

    rz_ring = kvcalloc(RZ_LIFE_MAX_EVENTS, sizeof(*rz_ring), GFP_KERNEL);
    if (!rz_ring) return -ENOMEM;

    rz_head = 0;
    rz_tail = 0;
    WRITE_ONCE(rz_count, 0);

    ret = rz_register_tp(&rz_fork_tp, "sched_process_fork", rz_on_fork_probe);
    if (ret) {
        rz_pr_err("rezygisk_lifecycle: fork tracepoint failed: %d\n", ret);
        goto err_ring;
    }

    ret = rz_register_tp(&rz_exec_tp, "sched_process_exec", rz_on_exec_probe);
    if (ret) {
        rz_pr_err("rezygisk_lifecycle: exec tracepoint failed: %d\n", ret);
        goto err_fork;
    }

    ret = rz_register_tp(&rz_exit_tp, "sched_process_exit", rz_on_exit_probe);
    if (!ret) {
        rz_exit_uses_process_exit = true;
    } else {
        rz_exit_uses_process_exit = false;
        ret = rz_register_tp(&rz_exit_tp, "sched_process_free", rz_on_exit_probe);
        if (ret)
            rz_pr_warn("rezygisk_lifecycle: exit/free tracepoint unavailable: %d\n",
                       ret);
    }

    rz_lifecycle_active = true;
    rz_pr_info("rezygisk_lifecycle: loaded\n");
    return 0;

err_fork:
    rz_unregister_tp(&rz_fork_tp, rz_on_fork_probe);
    rz_compat_tracepoint_synchronize_unregister();
err_ring:
    kvfree(rz_ring);
    rz_ring = NULL;
    return ret;
}

void rz_lifecycle_exit(void) {
    unsigned long flags;
    struct rz_lifecycle_event *ring;
    bool unregister_failed = false;

    if (!rz_lifecycle_active) return;

    if (rz_unregister_tp(&rz_exit_tp, rz_on_exit_probe))
        unregister_failed = true;
    if (rz_unregister_tp(&rz_exec_tp, rz_on_exec_probe))
        unregister_failed = true;
    if (rz_unregister_tp(&rz_fork_tp, rz_on_fork_probe))
        unregister_failed = true;
    rz_compat_tracepoint_synchronize_unregister();

    if (unregister_failed) {
        WRITE_ONCE(rz_lifecycle_enabled, false);
        rz_lifecycle_active = false;
        rz_pr_err("rezygisk_lifecycle: unloaded with active probes "
                  "(reboot_required=1)\n");
        return;
    }

    spin_lock_irqsave(&rz_ring_lock, flags);
    ring = rz_ring;
    rz_ring = NULL;
    rz_head = 0;
    rz_tail = 0;
    WRITE_ONCE(rz_count, 0);
    spin_unlock_irqrestore(&rz_ring_lock, flags);

    kvfree(ring);
    rz_exit_uses_process_exit = false;
    rz_lifecycle_active = false;
    rz_pr_info("rezygisk_lifecycle: unloaded\n");
}
