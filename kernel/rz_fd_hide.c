// SPDX-License-Identifier: GPL-2.0
/*
 * ReZygisk FD hygiene: zero-probe SO_PEERCRED sanitization and strictly
 * lazy-registered proc_fd_link hiding.
 */

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/path.h>
#include <linux/percpu.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <net/sock.h>
#include <asm/barrier.h>

#include "include/rz_bench_stats.h"
#include "rz_arm64_hook.h"
#include "rz_kernel.h"

#define RZ_FD_MAXACTIVE      512
#define RZ_FD_MAX_RULES      512
#define RZ_FD_HT_BITS        9 /* 512 buckets */
#define RZ_FD_PUT_RING_SIZE  2048
#define RZ_FD_EXIT_RING_SIZE 1024
#define RZ_FD_GC_INTERVAL    (30 * HZ)
#define RZ_FD_DRAIN_MS       5000

typedef int (*rz_proc_fd_link_fn)(struct dentry *dentry, struct path *path);

struct rz_fd_rule {
    struct hlist_node hnode;
    struct list_head free_list;
    struct rcu_head rcu;
    pid_t tgid;
    struct pid *tgid_pid;
    unsigned int fd;
};

struct rz_fd_probe_inst {
    bool hide;
    struct path *path;
};

bool rz_fd_hide_enabled = true;
module_param_named(fd_hide, rz_fd_hide_enabled, bool, 0600);
MODULE_PARM_DESC(fd_hide,
                 "Enable SO_PEERCRED sanitization and lazy proc_fd_link hiding "
                 "(default: true)");

static DEFINE_HASHTABLE(rz_fd_ht, RZ_FD_HT_BITS);
static DEFINE_SPINLOCK(rz_fd_lock);

static LIST_HEAD(rz_fd_free_queue);
static DEFINE_SPINLOCK(rz_fd_free_lock);
static struct work_struct rz_fd_free_work;

static struct path rz_fd_put_ring[RZ_FD_PUT_RING_SIZE];
static unsigned int rz_fd_put_head;
static unsigned int rz_fd_put_tail;
static unsigned int rz_fd_put_count;
static bool rz_fd_put_work_queued;
static DEFINE_SPINLOCK(rz_fd_put_lock);
static struct work_struct rz_fd_put_work;

static struct delayed_work rz_fd_gc_work;
static struct work_struct rz_fd_sync_probe_work;

static pid_t rz_fd_exit_ring[RZ_FD_EXIT_RING_SIZE];
static unsigned int rz_fd_exit_head;
static unsigned int rz_fd_exit_tail;
static unsigned int rz_fd_exit_count;
static bool rz_fd_exit_overflow;
static DEFINE_SPINLOCK(rz_fd_exit_lock);
static struct work_struct rz_fd_exit_work;

struct rz_fd_inflight_pcpu {
    u64 inc;
    u64 dec;
};

static struct rz_fd_inflight_pcpu __percpu *rz_fd_inflight_pcpu;

static struct rz_inline_hook rz_fd_link_hook = { .label = "proc_fd_link" };
static struct rz_arm64_hook_ops rz_fd_hook_ops;

static atomic_t rz_fd_rule_count = ATOMIC_INIT(0);
static atomic64_t rz_fd_hidden = ATOMIC64_INIT(0);
static atomic64_t rz_fd_sanitized = ATOMIC64_INIT(0);
static atomic64_t rz_fd_put_dropped = ATOMIC64_INIT(0);
RZ_BENCH_DEFINE(rz_fd_bench);
static DEFINE_MUTEX(rz_fd_probe_lock);
static bool rz_fd_active;
static bool rz_fd_probe_active;
static bool rz_fd_inline_active;
static bool rz_fd_kretprobe_active;
static bool rz_fd_reboot_required;
static const char *rz_fd_probe_mode = "none";

static inline void rz_fd_inflight_inc(void) {
    this_cpu_inc(rz_fd_inflight_pcpu->inc);
}

static inline void rz_fd_inflight_dec(void) {
    /* Pair with smp_rmb() in rz_fd_inflight_sum() so dec never leads inc. */
    smp_wmb();
    this_cpu_inc(rz_fd_inflight_pcpu->dec);
}

static inline long rz_fd_inflight_sum(void) {
    u64 decs = 0, incs = 0;
    int cpu;

    if (!rz_fd_inflight_pcpu) return 0L;
    for_each_possible_cpu(cpu)
        decs += READ_ONCE(per_cpu_ptr(rz_fd_inflight_pcpu, cpu)->dec);
    smp_rmb();
    for_each_possible_cpu(cpu)
        incs += READ_ONCE(per_cpu_ptr(rz_fd_inflight_pcpu, cpu)->inc);
    return (incs > decs) ? (long)(incs - decs) : 0L;
}

static inline bool rz_fd_task_alive(struct task_struct *t) {
    return t && !(READ_ONCE(t->flags) & PF_EXITING) &&
           READ_ONCE(t->exit_state) == 0;
}

static bool rz_fd_should_hide_dentry(struct dentry *dentry);
static int rz_fd_link_entry(struct kretprobe_instance *ri, struct pt_regs *regs);
static int rz_fd_link_return(struct kretprobe_instance *ri,
                             struct pt_regs *regs);

static struct kretprobe rz_fd_link_probe = {
    .entry_handler = rz_fd_link_entry,
    .handler = rz_fd_link_return,
    .data_size = sizeof(struct rz_fd_probe_inst),
    .maxactive = RZ_FD_MAXACTIVE,
    .kp.symbol_name = "proc_fd_link",
};

static noinline int __nocfi rz_call_orig_proc_fd_link(struct dentry *dentry,
                                                      struct path *path) {
    return ((rz_proc_fd_link_fn)rz_fd_link_hook.trampoline)(dentry, path);
}

static noinline int __nocfi rz_fd_link_inline(struct dentry *dentry,
                                              struct path *path) {
    int ret;
    bool hide;
    u64 bench_t0;
    bool do_sample;

    rz_fd_inflight_inc();
    RZ_BENCH_SAMPLE_START(rz_fd_bench, bench_t0, do_sample);

    if (!READ_ONCE(rz_fd_hide_enabled) ||
        atomic_read(&rz_fd_rule_count) == 0 || !dentry || !path) {
        RZ_BENCH_INC(rz_fd_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_fd_bench, bench_t0, do_sample);
        ret = rz_call_orig_proc_fd_link(dentry, path);
        rz_fd_inflight_dec();
        return ret;
    }

    hide = rz_fd_should_hide_dentry(dentry);
    RZ_BENCH_SAMPLE_END(rz_fd_bench, bench_t0, do_sample);

    if (unlikely(hide)) {
        /*
         * proc_fd_access_allowed() runs in proc_pid_readlink()/proc_pid_get_link()
         * before proc_fd_link(); returning -ENOENT directly avoids fget_task(),
         * path_get(), put_ring queueing, kworker wakeups, and any fail-open window.
         */
        atomic64_inc(&rz_fd_hidden);
        rz_fd_inflight_dec();
        return -ENOENT;
    }

    ret = rz_call_orig_proc_fd_link(dentry, path);
    rz_fd_inflight_dec();
    return ret;
}

static unsigned long rz_fd_resolve_proc_fd_link(void) {
    unsigned long addr = rz_kallsyms_lookup("proc_fd_link");
    char name[128];

    if (!addr) {
        struct kprobe kp = {
            .symbol_name = "proc_fd_link",
        };

        if (register_kprobe(&kp) == 0) {
            addr = (unsigned long)kp.addr;
            unregister_kprobe(&kp);
        }
    }
    if (!addr) return 0;

    sprint_symbol(name, addr);
    if (!strstr(name, "proc_fd_link")) {
        rz_pr_warn("rezygisk_fd_hide: proc_fd_link symbol mismatch: %s\n", name);
        return 0;
    }
    return addr;
}

static int rz_fd_register_probe_locked(void) {
    unsigned long addr;
    int ret;

    if (READ_ONCE(rz_fd_probe_active)) return 0;
    if (READ_ONCE(rz_fd_reboot_required)) return -EBUSY;

    if (!rz_fd_inflight_pcpu)
        rz_fd_inflight_pcpu = alloc_percpu(struct rz_fd_inflight_pcpu);

    if (rz_fd_inflight_pcpu && rz_arm64_hook_resolve_ops(&rz_fd_hook_ops) == 0) {
        addr = rz_fd_resolve_proc_fd_link();
        if (addr &&
            rz_arm64_hook_install(&rz_fd_link_hook, &rz_fd_hook_ops, addr,
                                  rz_fd_link_inline, false) == 0) {
            rz_fd_inline_active = true;
            rz_fd_probe_mode = rz_fd_link_hook.patch_mode
                                   ? rz_fd_link_hook.patch_mode
                                   : "b";
            WRITE_ONCE(rz_fd_probe_active, true);
            return 0;
        }
        rz_pr_warn("rezygisk_fd_hide: proc_fd_link inline hook unavailable; "
                   "falling back to kretprobe\n");
    }

    rz_fd_link_probe.kp.addr = NULL;
    rz_fd_link_probe.kp.flags = 0;
    ret = register_kretprobe(&rz_fd_link_probe);
    if (ret) {
        WRITE_ONCE(rz_fd_probe_active, false);
        rz_fd_probe_mode = "none";
        rz_pr_warn("rezygisk_fd_hide: proc_fd_link kretprobe unavailable: %d\n",
                   ret);
        return ret;
    }
    rz_fd_kretprobe_active = true;
    rz_fd_probe_mode = "kretprobe";
    WRITE_ONCE(rz_fd_probe_active, true);
    return 0;
}

static void rz_fd_unregister_probe_locked(void) {
    if (rz_fd_kretprobe_active) {
        unregister_kretprobe(&rz_fd_link_probe);
        rz_fd_kretprobe_active = false;
        rz_fd_probe_mode = "none";
        WRITE_ONCE(rz_fd_probe_active, false);
    }

    if (rz_fd_inline_active) {
        int ret;
        int i;

        ret = rz_arm64_hook_restore(&rz_fd_link_hook);
        if (ret) {
            rz_pr_err("rezygisk_fd_hide: cannot restore proc_fd_link: %d; "
                      "reboot required\n",
                      ret);
            WRITE_ONCE(rz_fd_reboot_required, true);
            return;
        }
        synchronize_rcu();
        for (i = 0; i < RZ_FD_DRAIN_MS; i++) {
            if (rz_fd_inflight_sum() == 0) break;
            msleep(1);
        }
        if (rz_fd_inflight_sum() != 0) {
            rz_pr_err("rezygisk_fd_hide: in-flight proc_fd_link calls remain; "
                      "reboot required\n");
            WRITE_ONCE(rz_fd_reboot_required, true);
            return;
        }
        rz_arm64_hook_sync_rcu_tasks();
        rz_arm64_hook_free(&rz_fd_link_hook);
        rz_fd_inline_active = false;
        rz_fd_probe_mode = "none";
        WRITE_ONCE(rz_fd_probe_active, false);
    }
}

static void rz_fd_sync_probe_state(void) {
    if (!READ_ONCE(rz_fd_active)) return;

    mutex_lock(&rz_fd_probe_lock);
    if (READ_ONCE(rz_fd_hide_enabled) && atomic_read(&rz_fd_rule_count) > 0)
        rz_fd_register_probe_locked();
    else
        rz_fd_unregister_probe_locked();
    mutex_unlock(&rz_fd_probe_lock);
}

static void rz_fd_sync_probe_work_fn(struct work_struct *work) {
    (void)work;
    rz_fd_sync_probe_state();
}

static void rz_fd_put_work_fn(struct work_struct *work) {
    struct path batch[64];
    unsigned int n;
    unsigned int i;
    unsigned long flags;

    (void)work;

    for (;;) {
        n = 0;
        spin_lock_irqsave(&rz_fd_put_lock, flags);
        while (rz_fd_put_count > 0 && n < ARRAY_SIZE(batch)) {
            batch[n++] = rz_fd_put_ring[rz_fd_put_tail];
            rz_fd_put_tail = (rz_fd_put_tail + 1) % RZ_FD_PUT_RING_SIZE;
            rz_fd_put_count--;
        }
        if (n == 0) rz_fd_put_work_queued = false;
        spin_unlock_irqrestore(&rz_fd_put_lock, flags);

        if (n == 0) break;
        for (i = 0; i < n; i++) rz_compat_path_put(&batch[i]);
    }
}

static void rz_fd_free_work_fn(struct work_struct *work) {
    LIST_HEAD(local);
    struct rz_fd_rule *rule, *tmp;
    unsigned long flags;

    (void)work;

    spin_lock_irqsave(&rz_fd_free_lock, flags);
    list_splice_init(&rz_fd_free_queue, &local);
    spin_unlock_irqrestore(&rz_fd_free_lock, flags);

    list_for_each_entry_safe(rule, tmp, &local, free_list) {
        list_del(&rule->free_list);
        if (rule->tgid_pid) put_pid(rule->tgid_pid);
        kfree(rule);
    }
}

static void rz_fd_rule_free_rcu(struct rcu_head *head) {
    struct rz_fd_rule *rule = container_of(head, struct rz_fd_rule, rcu);
    unsigned long flags;

    spin_lock_irqsave(&rz_fd_free_lock, flags);
    list_add_tail(&rule->free_list, &rz_fd_free_queue);
    spin_unlock_irqrestore(&rz_fd_free_lock, flags);

    schedule_work(&rz_fd_free_work);
}

static void rz_fd_retire_rule_locked(struct rz_fd_rule *rule) {
    hash_del_rcu(&rule->hnode);
    if (atomic_dec_and_test(&rz_fd_rule_count) && READ_ONCE(rz_fd_active))
        schedule_work(&rz_fd_sync_probe_work);
    call_rcu(&rule->rcu, rz_fd_rule_free_rcu);
}

static void rz_fd_gc_dead_locked(void) {
    int bkt;
    struct hlist_node *tmp;
    struct rz_fd_rule *rule;

    hash_for_each_safe(rz_fd_ht, bkt, tmp, rule, hnode) {
        bool alive;

        rcu_read_lock();
        alive = rule->tgid_pid &&
                rz_fd_task_alive(pid_task(rule->tgid_pid, PIDTYPE_PID));
        rcu_read_unlock();

        if (!alive) rz_fd_retire_rule_locked(rule);
    }
}

static void rz_fd_gc_work_fn(struct work_struct *work) {
    unsigned long flags;

    (void)work;
    if (!READ_ONCE(rz_fd_active)) return;

    if (atomic_read(&rz_fd_rule_count) > 0) {
        spin_lock_irqsave(&rz_fd_lock, flags);
        rz_fd_gc_dead_locked();
        spin_unlock_irqrestore(&rz_fd_lock, flags);
    }

    if (READ_ONCE(rz_fd_active) && atomic_read(&rz_fd_rule_count) > 0)
        schedule_delayed_work(&rz_fd_gc_work, RZ_FD_GC_INTERVAL);
}

static void rz_fd_exit_work_fn(struct work_struct *work) {
    pid_t batch[64];
    unsigned int n, i;
    bool overflow;
    unsigned long flags;

    (void)work;
    if (!READ_ONCE(rz_fd_active)) return;

    for (;;) {
        n = 0;
        overflow = false;
        spin_lock_irqsave(&rz_fd_exit_lock, flags);
        if (rz_fd_exit_overflow) {
            overflow = true;
            rz_fd_exit_overflow = false;
            rz_fd_exit_head = 0;
            rz_fd_exit_tail = 0;
            rz_fd_exit_count = 0;
        } else {
            while (rz_fd_exit_count > 0 && n < ARRAY_SIZE(batch)) {
                batch[n++] = rz_fd_exit_ring[rz_fd_exit_tail];
                rz_fd_exit_tail = (rz_fd_exit_tail + 1) % RZ_FD_EXIT_RING_SIZE;
                rz_fd_exit_count--;
            }
        }
        spin_unlock_irqrestore(&rz_fd_exit_lock, flags);

        if (overflow) {
            if (atomic_read(&rz_fd_rule_count) > 0) {
                spin_lock_irqsave(&rz_fd_lock, flags);
                rz_fd_gc_dead_locked();
                spin_unlock_irqrestore(&rz_fd_lock, flags);
            }
            continue;
        }
        if (n == 0) break;
        if (atomic_read(&rz_fd_rule_count) == 0) continue;

        spin_lock_irqsave(&rz_fd_lock, flags);
        for (i = 0; i < n; i++) {
            struct rz_fd_rule *rule;
            struct hlist_node *tmp;
            pid_t tgid = batch[i];

            hash_for_each_possible_safe(rz_fd_ht, rule, tmp, hnode,
                                        (u32)tgid) {
                bool alive = false;

                if (rule->tgid != tgid) continue;
                rcu_read_lock();
                if (rule->tgid_pid)
                    alive = rz_fd_task_alive(
                        pid_task(rule->tgid_pid, PIDTYPE_PID));
                rcu_read_unlock();
                if (!alive) rz_fd_retire_rule_locked(rule);
            }
        }
        spin_unlock_irqrestore(&rz_fd_lock, flags);
    }
}

void rz_fd_hide_on_exit(struct task_struct *task) {
    unsigned long flags;
    pid_t tgid;

    if (!READ_ONCE(rz_fd_active) || !task) return;
    if (atomic_read(&rz_fd_rule_count) == 0) return;

    tgid = task->tgid;
    if (tgid <= 0) return;

    spin_lock_irqsave(&rz_fd_exit_lock, flags);
    if (!rz_fd_exit_overflow && rz_fd_exit_count < RZ_FD_EXIT_RING_SIZE) {
        rz_fd_exit_ring[rz_fd_exit_head] = tgid;
        rz_fd_exit_head = (rz_fd_exit_head + 1) % RZ_FD_EXIT_RING_SIZE;
        rz_fd_exit_count++;
    } else {
        rz_fd_exit_overflow = true;
    }
    spin_unlock_irqrestore(&rz_fd_exit_lock, flags);

    schedule_work(&rz_fd_exit_work);
}

static int rz_fd_sanitize_peercred(pid_t tgid, unsigned int fd) {
    struct pid *pid_struct;
    struct task_struct *task;
    struct files_struct *files;
    struct file *file = NULL;
    struct socket *sock;
    struct sock *sk;
    const struct cred *new_cred, *old_cred;
    struct pid *new_pid, *old_pid;

    rcu_read_lock();
    pid_struct = find_vpid(tgid);
    task = pid_struct ? pid_task(pid_struct, PIDTYPE_PID) : NULL;
    if (task) get_task_struct(task);
    rcu_read_unlock();

    if (!task) return -ESRCH;

    task_lock(task);
    files = task->files;
    if (files) {
        spin_lock(&files->file_lock);
        file = files_lookup_fd_locked(files, fd);
        if (file && !get_file_rcu(file)) file = NULL;
        spin_unlock(&files->file_lock);
    }
    task_unlock(task);

    if (!file) {
        put_task_struct(task);
        return -EBADF;
    }

    sock = rz_compat_sock_from_file(file);
    if (!sock || !sock->sk) {
        fput(file);
        put_task_struct(task);
        return -ENOTSOCK;
    }

    sk = sock->sk;
    if (sk->sk_family != AF_UNIX) {
        fput(file);
        put_task_struct(task);
        return -EAFNOSUPPORT;
    }

    new_cred = rz_compat_get_task_cred(task);
    if (!new_cred) {
        fput(file);
        put_task_struct(task);
        return -ENOENT;
    }
    rcu_read_lock();
    new_pid = get_pid(task_tgid(task));
    rcu_read_unlock();

    spin_lock(&sk->sk_peer_lock);
    old_pid = sk->sk_peer_pid;
    old_cred = sk->sk_peer_cred;
    sk->sk_peer_pid = new_pid;
    sk->sk_peer_cred = new_cred;
    spin_unlock(&sk->sk_peer_lock);

    if (old_pid) put_pid(old_pid);
    if (old_cred) rz_compat_put_cred(old_cred);

    fput(file);
    put_task_struct(task);
    atomic64_inc(&rz_fd_sanitized);
    return 0;
}

static int rz_fd_add_rule(pid_t tgid, unsigned int fd) {
    struct pid *pid_struct;
    struct pid *tgid_pid = NULL;
    struct task_struct *task;
    struct rz_fd_rule *rule, *cur;
    struct hlist_node *tmp;
    unsigned long flags;
    pid_t resolved_tgid = 0;

    if (tgid <= 0) return -EINVAL;

    rcu_read_lock();
    pid_struct = find_vpid(tgid);
    task = pid_struct ? pid_task(pid_struct, PIDTYPE_PID) : NULL;
    if (rz_fd_task_alive(task)) {
        resolved_tgid = task->tgid;
        tgid_pid = get_pid(task_tgid(task));
    }
    rcu_read_unlock();

    if (!tgid_pid || resolved_tgid <= 0) {
        if (tgid_pid) put_pid(tgid_pid);
        return -ESRCH;
    }

    {
        int ret = rz_fd_sanitize_peercred(resolved_tgid, fd);

        if (ret != 0 && ret != -ENOTSOCK && ret != -EAFNOSUPPORT) {
            put_pid(tgid_pid);
            return ret;
        }
    }

    rule = kzalloc(sizeof(*rule), GFP_KERNEL);
    if (!rule) {
        put_pid(tgid_pid);
        return -ENOMEM;
    }

    rule->tgid = resolved_tgid;
    rule->tgid_pid = tgid_pid;
    rule->fd = fd;

    spin_lock_irqsave(&rz_fd_lock, flags);
    {
        bool still_alive;

        rcu_read_lock();
        still_alive = rz_fd_task_alive(pid_task(tgid_pid, PIDTYPE_PID));
        rcu_read_unlock();

        if (!still_alive) {
            spin_unlock_irqrestore(&rz_fd_lock, flags);
            put_pid(tgid_pid);
            kfree(rule);
            return -ESRCH;
        }
    }
    if (atomic_read(&rz_fd_rule_count) >= RZ_FD_MAX_RULES)
        rz_fd_gc_dead_locked();

    hash_for_each_possible_safe(rz_fd_ht, cur, tmp, hnode,
                                (u32)resolved_tgid) {
        if (cur->tgid == resolved_tgid && cur->fd == fd) {
            bool alive;

            rcu_read_lock();
            alive = cur->tgid_pid &&
                    rz_fd_task_alive(pid_task(cur->tgid_pid, PIDTYPE_PID));
            rcu_read_unlock();

            if (alive) {
                spin_unlock_irqrestore(&rz_fd_lock, flags);
                put_pid(tgid_pid);
                kfree(rule);
                return 0;
            }
            rz_fd_retire_rule_locked(cur);
        }
    }

    if (atomic_read(&rz_fd_rule_count) >= RZ_FD_MAX_RULES) {
        spin_unlock_irqrestore(&rz_fd_lock, flags);
        put_pid(tgid_pid);
        kfree(rule);
        return -ENOSPC;
    }

    hash_add_rcu(rz_fd_ht, &rule->hnode, (u32)resolved_tgid);
    atomic_inc(&rz_fd_rule_count);
    spin_unlock_irqrestore(&rz_fd_lock, flags);

    /* Lazy-register proc_fd_link kretprobe only while active rules exist. */
    rz_fd_sync_probe_state();
    if (READ_ONCE(rz_fd_active))
        schedule_delayed_work(&rz_fd_gc_work, RZ_FD_GC_INTERVAL);
    return 0;
}

static void rz_fd_del_rule(pid_t tgid, unsigned int fd) {
    struct rz_fd_rule *rule;
    struct hlist_node *tmp;
    unsigned long flags;

    spin_lock_irqsave(&rz_fd_lock, flags);
    hash_for_each_possible_safe(rz_fd_ht, rule, tmp, hnode, (u32)tgid) {
        if (rule->tgid == tgid && rule->fd == fd)
            rz_fd_retire_rule_locked(rule);
    }
    spin_unlock_irqrestore(&rz_fd_lock, flags);
    rz_fd_sync_probe_state();
}

static void rz_fd_clear_pid(pid_t tgid) {
    struct rz_fd_rule *rule;
    struct hlist_node *tmp;
    unsigned long flags;

    spin_lock_irqsave(&rz_fd_lock, flags);
    hash_for_each_possible_safe(rz_fd_ht, rule, tmp, hnode, (u32)tgid) {
        if (rule->tgid == tgid) rz_fd_retire_rule_locked(rule);
    }
    spin_unlock_irqrestore(&rz_fd_lock, flags);
    rz_fd_sync_probe_state();
}

static void rz_fd_clear_all(void) {
    int bkt;
    struct hlist_node *tmp;
    struct rz_fd_rule *rule;
    unsigned long flags;

    spin_lock_irqsave(&rz_fd_lock, flags);
    hash_for_each_safe(rz_fd_ht, bkt, tmp, rule, hnode) {
        rz_fd_retire_rule_locked(rule);
    }
    spin_unlock_irqrestore(&rz_fd_lock, flags);
    rz_fd_sync_probe_state();
}

static inline bool rz_fd_parse_uint_name(const char *s, unsigned int len,
                                         unsigned int *out) {
    unsigned int val = 0;
    unsigned int i;

    if (!s || len == 0 || len > 10) return false;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c < '0' || c > '9') return false;
        if (val > (UINT_MAX - (unsigned int)(c - '0')) / 10u) return false;
        val = val * 10u + (unsigned int)(c - '0');
    }
    *out = val;
    return true;
}

static bool rz_fd_should_hide_dentry(struct dentry *dentry) {
    struct dentry *dir_fd, *dir_pid, *dir_parent;
    struct rz_fd_rule *rule;
    const unsigned char *fd_name, *pid_name, *dir_name;
    unsigned int fd_len, pid_len, dir_len;
    unsigned int fd = 0;
    unsigned int tgid_u = 0;
    int tgid = 0;

    rcu_read_lock();
    dir_fd = READ_ONCE(dentry->d_parent);
    if (!dir_fd) goto out_miss;
    dir_name = READ_ONCE(dir_fd->d_name.name);
    dir_len = READ_ONCE(dir_fd->d_name.len);
    if (!dir_name || dir_len != 2 || memcmp(dir_name, "fd", 2) != 0)
        goto out_miss;

    dir_pid = READ_ONCE(dir_fd->d_parent);
    if (!dir_pid) goto out_miss;

    fd_name = READ_ONCE(dentry->d_name.name);
    fd_len = READ_ONCE(dentry->d_name.len);
    if (!rz_fd_parse_uint_name((const char *)fd_name, fd_len, &fd))
        goto out_miss;

    pid_name = READ_ONCE(dir_pid->d_name.name);
    pid_len = READ_ONCE(dir_pid->d_name.len);
    if (!rz_fd_parse_uint_name((const char *)pid_name, pid_len, &tgid_u) ||
        tgid_u == 0 || tgid_u > (unsigned int)INT_MAX)
        goto out_miss;
    tgid = (int)tgid_u;

    dir_parent = READ_ONCE(dir_pid->d_parent);
    if (dir_parent) {
        const unsigned char *p_name = READ_ONCE(dir_parent->d_name.name);
        unsigned int p_len = READ_ONCE(dir_parent->d_name.len);

        if (p_name && p_len == 4 && memcmp(p_name, "task", 4) == 0) {
            struct dentry *dir_tgid = READ_ONCE(dir_parent->d_parent);

            if (dir_tgid) {
                const unsigned char *t_name = READ_ONCE(dir_tgid->d_name.name);
                unsigned int t_len = READ_ONCE(dir_tgid->d_name.len);
                unsigned int real_tgid_u = 0;

                if (rz_fd_parse_uint_name((const char *)t_name, t_len,
                                          &real_tgid_u) &&
                    real_tgid_u > 0 && real_tgid_u <= (unsigned int)INT_MAX)
                    tgid = (int)real_tgid_u;
            }
        }
    }

    RZ_BENCH_INC(rz_fd_bench, slow_hits);

    hash_for_each_possible_rcu(rz_fd_ht, rule, hnode, (u32)tgid) {
        if (rule->tgid == tgid && rule->fd == fd && rule->tgid_pid &&
            pid_task(rule->tgid_pid, PIDTYPE_PID) != NULL) {
            rcu_read_unlock();
            return true;
        }
    }
    rcu_read_unlock();
    return false;

out_miss:
    rcu_read_unlock();
    RZ_BENCH_INC(rz_fd_bench, fast_exits);
    return false;
}

static int rz_fd_link_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct dentry *dentry = (struct dentry *)regs->regs[0];
    struct path *path = (struct path *)regs->regs[1];
    struct rz_fd_probe_inst *inst = (struct rz_fd_probe_inst *)ri->data;
    bool hide;
    u64 bench_t0;
    bool do_sample;

    RZ_BENCH_SAMPLE_START(rz_fd_bench, bench_t0, do_sample);

    inst->hide = false;
    inst->path = NULL;

    if (!READ_ONCE(rz_fd_hide_enabled) ||
        atomic_read(&rz_fd_rule_count) == 0 || !dentry || !path) {
        RZ_BENCH_INC(rz_fd_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_fd_bench, bench_t0, do_sample);
        return 1;
    }

    hide = rz_fd_should_hide_dentry(dentry);
    RZ_BENCH_SAMPLE_END(rz_fd_bench, bench_t0, do_sample);
    if (!hide) return 1;

    inst->hide = true;
    inst->path = path;
    return 0;
}

static int rz_fd_link_return(struct kretprobe_instance *ri,
                             struct pt_regs *regs) {
    struct rz_fd_probe_inst *inst = (struct rz_fd_probe_inst *)ri->data;
    int ret;
    unsigned long flags;
    bool queued = false;
    bool need_sched = false;

    if (!inst->hide) return 0;

    ret = (int)regs_return_value(regs);
    if (ret == 0 && inst->path && inst->path->mnt && inst->path->dentry) {
        spin_lock_irqsave(&rz_fd_put_lock, flags);
        if (rz_fd_put_count < RZ_FD_PUT_RING_SIZE) {
            rz_fd_put_ring[rz_fd_put_head] = *inst->path;
            rz_fd_put_head = (rz_fd_put_head + 1) % RZ_FD_PUT_RING_SIZE;
            rz_fd_put_count++;
            inst->path->mnt = NULL;
            inst->path->dentry = NULL;
            queued = true;
            /* Edge-triggered 0 -> 1 wakeup to avoid flooding kworker. */
            if (!rz_fd_put_work_queued) {
                rz_fd_put_work_queued = true;
                need_sched = true;
            }
        }
        spin_unlock_irqrestore(&rz_fd_put_lock, flags);

        if (queued) {
            if (need_sched) schedule_work(&rz_fd_put_work);
            regs_set_return_value(regs, (unsigned long)-ENOENT);
            atomic64_inc(&rz_fd_hidden);
        } else {
            atomic64_inc(&rz_fd_put_dropped);
        }
    }
    return 0;
}

bool rz_fd_hide_is_probe_active(void) {
    return READ_ONCE(rz_fd_probe_active);
}

int rz_fd_hide_format_status(struct rz_strbuf *sb) {
    if (!READ_ONCE(rz_fd_active)) return -ENODEV;

    rz_sb_printf(sb, "state=loaded\n");
    rz_sb_printf(sb, "enabled=%u\n", READ_ONCE(rz_fd_hide_enabled) ? 1 : 0);
    rz_sb_printf(sb, "probe_active=%u\n", READ_ONCE(rz_fd_probe_active) ? 1 : 0);
    rz_sb_printf(sb, "probe_mode=%s\n", READ_ONCE(rz_fd_probe_mode));
    rz_sb_printf(sb, "reboot_required=%u\n",
                 READ_ONCE(rz_fd_reboot_required) ? 1 : 0);
    rz_sb_printf(sb, "rules=%d\n", atomic_read(&rz_fd_rule_count));
    rz_sb_printf(sb, "hidden=%llu\n", atomic64_read(&rz_fd_hidden));
    rz_sb_printf(sb, "sanitized=%llu\n", atomic64_read(&rz_fd_sanitized));
    rz_sb_printf(sb, "put_dropped=%llu\n", atomic64_read(&rz_fd_put_dropped));
    rz_sb_printf(sb, "nmissed=%d\n",
                 rz_fd_kretprobe_active ? rz_fd_link_probe.nmissed : 0);
    rz_sb_printf(sb, "abi=1\n");
    RZ_BENCH_FORMAT(sb, "fd_hide", rz_fd_bench);
    return 0;
}

int rz_fd_hide_handle_cmd(char *p) {
    char *tok;

    if (!READ_ONCE(rz_fd_active)) return -ENODEV;

    if (!strcmp(p, "on") || !strcmp(p, "enable=1")) {
        WRITE_ONCE(rz_fd_hide_enabled, true);
        rz_fd_sync_probe_state();
    } else if (!strcmp(p, "off") || !strcmp(p, "enable=0")) {
        WRITE_ONCE(rz_fd_hide_enabled, false);
        smp_mb();
        rz_fd_sync_probe_state();
    } else if (!strcmp(p, "clear")) {
        rz_fd_clear_all();
    } else if (!strncmp(p, "clear_pid ", 10)) {
        int tgid = 0;

        if (kstrtoint(strim(p + 10), 10, &tgid) || tgid <= 0) return -EINVAL;
        rz_fd_clear_pid(tgid);
    } else if (!strncmp(p, "sanitize ", 9)) {
        int tgid = 0;
        unsigned int fd = 0;
        char *cursor = p + 9;
        int ret;

        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoint(tok, 10, &tgid) || tgid <= 0) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok || kstrtouint(tok, 10, &fd)) return -EINVAL;
        ret = rz_fd_sanitize_peercred(tgid, fd);
        if (ret) return ret;
    } else if (!strncmp(p, "add ", 4)) {
        int tgid = 0;
        unsigned int fd = 0;
        char *cursor = p + 4;
        int ret;

        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoint(tok, 10, &tgid) || tgid <= 0) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok || kstrtouint(tok, 10, &fd)) return -EINVAL;
        ret = rz_fd_add_rule(tgid, fd);
        if (ret) return ret;
    } else if (!strncmp(p, "del ", 4)) {
        int tgid = 0;
        unsigned int fd = 0;
        char *cursor = p + 4;

        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoint(tok, 10, &tgid) || tgid <= 0) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok || kstrtouint(tok, 10, &fd)) return -EINVAL;
        rz_fd_del_rule(tgid, fd);
    } else {
        return -EINVAL;
    }

    return 0;
}

int rz_fd_hide_init(void) {
    int ret;

    if (rz_fd_active) return 0;

    ret = rz_compat_fd_init();
    if (ret) return ret;

    hash_init(rz_fd_ht);
    INIT_WORK(&rz_fd_free_work, rz_fd_free_work_fn);
    INIT_WORK(&rz_fd_put_work, rz_fd_put_work_fn);
    INIT_WORK(&rz_fd_sync_probe_work, rz_fd_sync_probe_work_fn);
    INIT_WORK(&rz_fd_exit_work, rz_fd_exit_work_fn);
    INIT_DELAYED_WORK(&rz_fd_gc_work, rz_fd_gc_work_fn);
    rz_fd_put_head = 0;
    rz_fd_put_tail = 0;
    rz_fd_put_count = 0;
    rz_fd_put_work_queued = false;
    rz_fd_exit_head = 0;
    rz_fd_exit_tail = 0;
    rz_fd_exit_count = 0;
    rz_fd_exit_overflow = false;

    WRITE_ONCE(rz_fd_active, true);
    rz_pr_info("rezygisk_fd_hide: loaded (lazy proc_fd_link probe)\n");
    return 0;
}

void rz_fd_hide_exit(void) {
    if (!READ_ONCE(rz_fd_active)) return;

    WRITE_ONCE(rz_fd_active, false);
    smp_mb();

    cancel_work_sync(&rz_fd_sync_probe_work);
    mutex_lock(&rz_fd_probe_lock);
    rz_fd_unregister_probe_locked();
    mutex_unlock(&rz_fd_probe_lock);

    flush_work(&rz_fd_put_work);
    cancel_work_sync(&rz_fd_exit_work);
    cancel_delayed_work_sync(&rz_fd_gc_work);

    rz_fd_clear_all();
    rcu_barrier();
    flush_work(&rz_fd_free_work);
    if (!READ_ONCE(rz_fd_reboot_required) && !rz_fd_inline_active &&
        rz_fd_inflight_pcpu) {
        free_percpu(rz_fd_inflight_pcpu);
        rz_fd_inflight_pcpu = NULL;
    }

    rz_pr_info("rezygisk_fd_hide: unloaded\n");
}
