// SPDX-License-Identifier: GPL-2.0
/*
 * Deferred mount-namespace normalization workqueue with exponential backoff.
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/jiffies.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/mnt_namespace.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#include <mount.h>

#include "rz_mg_internal.h"

struct rz_pending_ns {
    struct list_head node;
    struct mnt_namespace *ns;
    unsigned int elapsed_secs;
    unsigned int backoff_secs;
    unsigned long next_jiffies;
};

static LIST_HEAD(rz_pending_list);
static DEFINE_SPINLOCK(rz_pending_lock);
static struct delayed_work rz_pending_work;
static unsigned long rz_pending_next_jiffies;
static bool rz_pending_timer_armed;
static bool rz_pending_work_ready;
static bool rz_pending_work_initialized;

static void rz_pending_arm_locked(unsigned long target_jiffies) {
    unsigned long now = jiffies;
    unsigned long delay;

    if (!READ_ONCE(rz_pending_work_ready)) return;
    if (rz_pending_timer_armed &&
        !time_before(target_jiffies, rz_pending_next_jiffies))
        return;

    delay = time_after(target_jiffies, now) ? (target_jiffies - now) : 0;
    rz_pending_next_jiffies = target_jiffies;
    rz_pending_timer_armed = true;
    mod_delayed_work(system_wq, &rz_pending_work, delay);
}

static atomic64_t rz_pending_namespaces = ATOMIC64_INIT(0);
static atomic64_t rz_pending_overflow = ATOMIC64_INIT(0);
static atomic64_t rz_deferred_normalized = ATOMIC64_INIT(0);
static atomic64_t rz_deferred_timeouts = ATOMIC64_INIT(0);
static atomic64_t rz_deferred_dropped = ATOMIC64_INIT(0);

static bool rz_pending_ns_alive(const struct rz_pending_ns *pending) {
    return refcount_read(&pending->ns->ns.count) > 1;
}

static void rz_advance_pending_backoff(struct rz_pending_ns *pending,
                                       unsigned long now, bool *done) {
    pending->elapsed_secs += pending->backoff_secs;
    if (pending->elapsed_secs >= RZ_PENDING_MAX_SECS) {
        atomic64_inc(&rz_deferred_timeouts);
        *done = true;
    } else {
        pending->backoff_secs =
            min(pending->backoff_secs * 2u, RZ_PENDING_MAX_BACKOFF);
        pending->next_jiffies = now + pending->backoff_secs * HZ;
    }
}

static void rz_pending_work_fn(struct work_struct *work) {
    LIST_HEAD(local);
    struct rz_pending_ns *pending, *tmp;
    char *path_buf;
    unsigned long now = jiffies;
    unsigned long next_delay = 0;
    bool has_remaining = false;
    bool do_unmount = (rz_mg_unmount_mode != RZ_UMOUNT_NONE);
    unsigned long flags;

    (void)work;

    spin_lock_irqsave(&rz_pending_lock, flags);
    list_splice_init(&rz_pending_list, &local);
    rz_pending_timer_armed = false;
    spin_unlock_irqrestore(&rz_pending_lock, flags);

    if (list_empty(&local)) return;

    path_buf = kmalloc(PATH_MAX * 2, GFP_KERNEL);

    list_for_each_entry_safe(pending, tmp, &local, node) {
        bool has_storage = false;
        bool normalized = false;
        bool deterministic_skip = false;
        bool done = false;

        if (!rz_pending_ns_alive(pending)) {
            atomic64_inc(&rz_deferred_dropped);
            done = true;
        } else if (time_before(now, pending->next_jiffies)) {
            /* Waiting for backoff timer. */
        } else if (!path_buf) {
            rz_mg_inc_normalize_failures();
            rz_mg_record_error(-ENOMEM);
            rz_advance_pending_backoff(pending, now, &done);
        } else {
            down_read(rz_mg_syms.namespace_sem);
            has_storage =
                rz_mg_ns_has_user_storage_locked(pending->ns, path_buf);
            up_read(rz_mg_syms.namespace_sem);

            if (has_storage) {
                int ret;

                down_write(rz_mg_syms.namespace_sem);
                ret = rz_mg_apply_guard_locked(pending->ns, path_buf,
                                               &normalized, &deterministic_skip,
                                               true, do_unmount, true, NULL);
                up_write(rz_mg_syms.namespace_sem);

                if (ret) {
                    rz_mg_inc_normalize_failures();
                    if (do_unmount) rz_mg_inc_unmount_failures();
                    rz_mg_record_error(ret);
                }
                if (normalized) {
                    atomic64_inc(&rz_deferred_normalized);
                    done = true;
                } else if (deterministic_skip) {
                    done = true;
                } else {
                    rz_advance_pending_backoff(pending, now, &done);
                }
            } else {
                rz_advance_pending_backoff(pending, now, &done);
            }
        }

        if (done) {
            list_del(&pending->node);
            atomic64_dec(&rz_pending_namespaces);
            rz_mg_call_put_mnt_ns(pending->ns);
            kfree(pending);
        }
    }

    kfree(path_buf);

    spin_lock_irqsave(&rz_pending_lock, flags);
    if (!list_empty(&local)) list_splice_tail(&local, &rz_pending_list);
    has_remaining = false;
    next_delay = 0;
    list_for_each_entry(pending, &rz_pending_list, node) {
        if (!has_remaining || time_before(pending->next_jiffies, next_delay)) {
            next_delay = pending->next_jiffies;
            has_remaining = true;
        }
    }
    if (has_remaining && READ_ONCE(rz_pending_work_ready))
        rz_pending_arm_locked(next_delay);
    spin_unlock_irqrestore(&rz_pending_lock, flags);
}

void rz_mg_pending_init(void) {
    INIT_DELAYED_WORK(&rz_pending_work, rz_pending_work_fn);
    rz_pending_timer_armed = false;
    rz_pending_work_initialized = true;
    WRITE_ONCE(rz_pending_work_ready, true);
}

void rz_mg_pending_stop(void) {
    WRITE_ONCE(rz_pending_work_ready, false);
    smp_wmb();
}

void rz_mg_pending_cancel_sync(void) {
    if (rz_pending_work_initialized) {
        cancel_delayed_work_sync(&rz_pending_work);
        rz_pending_timer_armed = false;
        rz_pending_work_initialized = false;
    }
}

void rz_mg_pending_flush(void) {
    LIST_HEAD(local);
    struct rz_pending_ns *pending, *tmp;
    unsigned long flags;

    spin_lock_irqsave(&rz_pending_lock, flags);
    list_splice_init(&rz_pending_list, &local);
    rz_pending_timer_armed = false;
    spin_unlock_irqrestore(&rz_pending_lock, flags);

    list_for_each_entry_safe(pending, tmp, &local, node) {
        rz_mg_call_put_mnt_ns(pending->ns);
        kfree(pending);
    }
    atomic64_set(&rz_pending_namespaces, 0);
}

void rz_mg_queue_pending_ns(struct mnt_namespace *ns) {
    struct rz_pending_ns *pending;
    unsigned long flags;

    if (!READ_ONCE(rz_pending_work_ready)) return;

    if ((u64)atomic64_read(&rz_pending_namespaces) >= RZ_MAX_PENDING_NS) {
        atomic64_inc(&rz_pending_overflow);
        return;
    }

    pending = kzalloc(sizeof(*pending), GFP_KERNEL);
    if (!pending) {
        rz_mg_inc_normalize_failures();
        rz_mg_record_error(-ENOMEM);
        return;
    }

    get_mnt_ns(ns);
    pending->ns = ns;
    pending->backoff_secs = 1;
    pending->next_jiffies = jiffies + HZ;
    INIT_LIST_HEAD(&pending->node);

    spin_lock_irqsave(&rz_pending_lock, flags);
    if (!READ_ONCE(rz_pending_work_ready)) {
        spin_unlock_irqrestore(&rz_pending_lock, flags);
        rz_mg_call_put_mnt_ns(ns);
        kfree(pending);
        return;
    }
    list_add_tail(&pending->node, &rz_pending_list);
    atomic64_inc(&rz_pending_namespaces);
    rz_pending_arm_locked(pending->next_jiffies);
    spin_unlock_irqrestore(&rz_pending_lock, flags);
}

void rz_mg_normalize_mnt_ns(struct mnt_namespace *ns) {
    bool has_storage;
    bool normalized = false;
    bool do_unmount = (rz_mg_unmount_mode == RZ_UMOUNT_COPY_MNT_NS);
    char *path_buf;
    int ret;

    path_buf = kmalloc(PATH_MAX * 2, GFP_KERNEL);
    if (!path_buf) {
        rz_mg_inc_normalize_failures();
        rz_mg_record_error(-ENOMEM);
        return;
    }

    down_read(rz_mg_syms.namespace_sem);
    has_storage = rz_mg_ns_has_user_storage_locked(ns, path_buf);
    up_read(rz_mg_syms.namespace_sem);

    if (!has_storage) {
        kfree(path_buf);
        rz_mg_inc_skipped_no_storage();
        rz_mg_queue_pending_ns(ns);
        return;
    }

    {
        bool deterministic_skip = false;

        down_write(rz_mg_syms.namespace_sem);
        ret = rz_mg_apply_guard_locked(ns, path_buf, &normalized,
                                       &deterministic_skip, true, do_unmount,
                                       true, NULL);
        up_write(rz_mg_syms.namespace_sem);

        kfree(path_buf);
        if (ret) {
            rz_mg_inc_normalize_failures();
            if (do_unmount) rz_mg_inc_unmount_failures();
            rz_mg_record_error(ret);
        } else if (!normalized && !deterministic_skip) {
            rz_mg_queue_pending_ns(ns);
        }
    }
}

void rz_mg_pending_format_status(struct rz_strbuf *sb) {
    rz_sb_printf(sb, "pending_namespaces=%llu\n",
                 atomic64_read(&rz_pending_namespaces));
    rz_sb_printf(sb, "deferred_normalized=%llu\n",
                 atomic64_read(&rz_deferred_normalized));
    rz_sb_printf(sb, "deferred_timeouts=%llu\n",
                 atomic64_read(&rz_deferred_timeouts));
    rz_sb_printf(sb, "deferred_dropped=%llu\n",
                 atomic64_read(&rz_deferred_dropped));
}
