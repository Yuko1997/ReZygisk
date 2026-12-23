// SPDX-License-Identifier: GPL-2.0
/*
 * Clean native template mount namespace creation, switching, and teardown.
 */

#include <linux/atomic.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fs_struct.h>
#include <linux/idr.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mnt_namespace.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/path.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/seqlock.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <uapi/linux/mount.h>

#include <mount.h>

#include "rz_mg_internal.h"

#define RZ_NATIVE_NS_MAX_RETRIES 3

static DEFINE_MUTEX(rz_native_ns_lock);
static struct mnt_namespace *rz_native_mnt_ns;
static struct mount *rz_native_root_mnt;
static struct nsproxy *rz_native_nsproxy;
static bool rz_native_ns_attempted;
static unsigned int rz_native_ns_failures_streak;
static int rz_native_root_group_id;

static atomic64_t rz_native_ns_created = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_switched = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_switch_fallbacks = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_create_failures = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_fs_failures = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_ids_min = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_ids_max = ATOMIC64_INIT(0);

static bool rz_cmdline_is_zygote(void) {
    struct mm_struct *mm = current->mm;
    unsigned long arg_start, arg_end, len, i;
    char buf[128];

    if (!mm) return false;

    arg_start = READ_ONCE(mm->arg_start);
    arg_end = READ_ONCE(mm->arg_end);
    if (!arg_start || arg_end <= arg_start) return false;

    len = min_t(unsigned long, arg_end - arg_start, sizeof(buf) - 1);
    if (copy_from_user(buf, (const void __user *)arg_start, len))
        return false;
    buf[len] = '\0';

    if (!strcmp(buf, "zygote64") || !strcmp(buf, "zygote"))
        return true;

    if (!strcmp(buf, "/system/bin/app_process64") ||
        !strcmp(buf, "/system/bin/app_process32") ||
        !strcmp(buf, "/system/bin/app_process")) {
        for (i = 0; i + 8 < len; i++) {
            if (buf[i] == '\0' && !strcmp(&buf[i + 1], "--zygote"))
                return true;
        }
    }
    return false;
}

static bool rz_is_init_zygote(void) {
    struct task_struct *parent;
    bool parent_is_init = false;

    if (strcmp(current->comm, "zygote64") && strcmp(current->comm, "zygote") &&
        strcmp(current->comm, "main") &&
        strcmp(current->comm, "app_process64") &&
        strcmp(current->comm, "app_process32"))
        return false;

    rcu_read_lock();
    parent = rcu_dereference(current->real_parent);
    if (parent && parent->tgid == 1) parent_is_init = true;
    rcu_read_unlock();

    if (!parent_is_init) return false;

    if (!strcmp(current->comm, "zygote64") || !strcmp(current->comm, "zygote"))
        return true;

    return rz_cmdline_is_zygote();
}

static int rz_alloc_root_group_id(struct mount *root) {
    int id;

    if (root->mnt_group_id) return 0;
    if (rz_mg_syms.mnt_alloc_group_id)
        return rz_mg_call_mnt_alloc_group_id(root);
    if (rz_mg_syms.invent_group_ids)
        return rz_mg_call_invent_group_ids(root, false);
    if (rz_mg_syms.mnt_group_ida) {
        id = ida_alloc_min(rz_mg_syms.mnt_group_ida, 1, GFP_KERNEL);
        if (id < 0) return id;
        root->mnt_group_id = id;
        return 0;
    }
    return -EOPNOTSUPP;
}

bool rz_mg_native_ns_should_create(struct mnt_namespace *ns) {
    return !READ_ONCE(rz_native_mnt_ns) && !READ_ONCE(rz_native_ns_attempted) &&
           (!rz_mg_syms.init_nsproxy || ns == rz_mg_syms.init_nsproxy->mnt_ns) &&
           rz_mg_native_ns_supported() && rz_is_init_zygote();
}

bool rz_mg_maybe_create_native_ns(struct mnt_namespace *src_ns,
                                  struct user_namespace *user_ns,
                                  rz_copy_mnt_ns_fn orig_copy_mnt_ns) {
    struct mnt_namespace *filtered_ns = NULL;
    struct mnt_namespace *clean_ns = NULL;
    struct mount *top_root = NULL;
    struct nsproxy *tpl_nsp = NULL;
    struct mount *mnt;
    bool normalized = false;
    bool ignored_root_shared = false;
    u64 min_id = U64_MAX;
    u64 max_id = 0;
    int ret;

    if (!src_ns || !src_ns->root || !orig_copy_mnt_ns) return false;

    mutex_lock(&rz_native_ns_lock);
    if (rz_native_ns_attempted) {
        mutex_unlock(&rz_native_ns_lock);
        return false;
    }
    rz_native_ns_attempted = true;

    filtered_ns = orig_copy_mnt_ns(CLONE_NEWNS, src_ns, user_ns, NULL);
    if (IS_ERR_OR_NULL(filtered_ns)) {
        ret = IS_ERR(filtered_ns) ? (int)PTR_ERR(filtered_ns) : -ENOMEM;
        filtered_ns = NULL;
        goto fail;
    }

    down_write(rz_mg_syms.namespace_sem);
    ret = rz_mg_apply_guard_locked(filtered_ns, NULL, &normalized, NULL, true,
                                   true, false, NULL);
    up_write(rz_mg_syms.namespace_sem);
    if (ret || !normalized) {
        if (!ret) ret = -EFAULT;
        goto fail;
    }

    clean_ns = orig_copy_mnt_ns(CLONE_NEWNS, filtered_ns, user_ns, NULL);
    rz_mg_call_put_mnt_ns(filtered_ns);
    filtered_ns = NULL;
    if (IS_ERR_OR_NULL(clean_ns)) {
        ret = IS_ERR(clean_ns) ? (int)PTR_ERR(clean_ns) : -ENOMEM;
        clean_ns = NULL;
        goto fail;
    }

    down_write(rz_mg_syms.namespace_sem);
    rz_mg_privatize_and_filter(clean_ns, NULL, 0, true, false,
                               &ignored_root_shared, NULL, NULL, NULL, 0);
    top_root = rz_mg_top_stacked_root(clean_ns->root);
    if (!top_root || !top_root->mnt.mnt_root) {
        up_write(rz_mg_syms.namespace_sem);
        ret = -ENOENT;
        goto fail;
    }

    {
        struct mount *chain[16];
        unsigned int chain_len = 0;
        unsigned int i;
        struct mount *cur = clean_ns->root;

        while (cur && chain_len < ARRAY_SIZE(chain)) {
            struct mount *child;
            struct mount *next = NULL;

            chain[chain_len++] = cur;
            list_for_each_entry(child, &cur->mnt_mounts, mnt_child) {
                if (child->mnt_mountpoint == cur->mnt.mnt_root) {
                    next = child;
                    break;
                }
            }
            cur = next;
        }

        write_seqlock(rz_mg_syms.mount_lock);
        for (i = 0; i < chain_len; i++) {
            if ((chain[i]->mnt.mnt_flags & MNT_SHARED) ||
                chain[i]->mnt_master)
                rz_mg_call_change_mnt_propagation(chain[i], MS_PRIVATE);
        }
        write_sequnlock(rz_mg_syms.mount_lock);

        ret = rz_alloc_root_group_id(top_root);
        if (ret) {
            up_write(rz_mg_syms.namespace_sem);
            goto fail;
        }

        write_seqlock(rz_mg_syms.mount_lock);
        rz_mg_call_change_mnt_propagation(top_root, MS_SHARED);
        write_sequnlock(rz_mg_syms.mount_lock);
        WRITE_ONCE(rz_native_root_group_id, top_root->mnt_group_id);
    }

    list_for_each_entry(mnt, &clean_ns->list, mnt_list) {
        u64 id = (u64)mnt->mnt_id;

        if (mnt == clean_ns->root && top_root != clean_ns->root) continue;
        if (id < min_id) min_id = id;
        if (id > max_id) max_id = id;
    }
    up_write(rz_mg_syms.namespace_sem);

    tpl_nsp = rz_mg_alloc_nsproxy_for_mnt_ns(clean_ns, user_ns);
    if (IS_ERR_OR_NULL(tpl_nsp)) {
        ret = IS_ERR(tpl_nsp) ? (int)PTR_ERR(tpl_nsp) : -ENOMEM;
        tpl_nsp = NULL;
        goto fail;
    }

    WRITE_ONCE(rz_native_root_mnt, top_root);
    WRITE_ONCE(rz_native_mnt_ns, clean_ns);
    /* Publish tpl_nsp last with release semantics so lock-free readers that
       observe it via smp_load_acquire() also see root_mnt and clean_ns. */
    smp_store_release(&rz_native_nsproxy, tpl_nsp);
    rz_mg_mountinfo_set_native_target(clean_ns,
                                      READ_ONCE(rz_native_root_group_id));
    if (min_id <= max_id) {
        atomic64_set(&rz_native_ns_ids_min, (s64)min_id);
        atomic64_set(&rz_native_ns_ids_max, (s64)max_id);
    }
    atomic64_inc(&rz_native_ns_created);
    rz_native_ns_failures_streak = 0;
    mutex_unlock(&rz_native_ns_lock);

    rz_pr_info("rezygisk_mnt_guard: created clean native ns (ids=%llu..%llu, "
               "comm=%s)\n",
               min_id <= max_id ? min_id : 0ULL, max_id, current->comm);
    return READ_ONCE(rz_native_root_group_id) > 1;

fail:
    if (tpl_nsp) rz_mg_put_nsproxy(tpl_nsp);
    if (clean_ns) rz_mg_call_put_mnt_ns(clean_ns);
    if (filtered_ns) rz_mg_call_put_mnt_ns(filtered_ns);
    atomic64_inc(&rz_native_ns_create_failures);
    rz_native_ns_failures_streak++;
    if (rz_native_ns_failures_streak < RZ_NATIVE_NS_MAX_RETRIES) {
        WRITE_ONCE(rz_native_ns_attempted, false);
    }
    rz_mg_record_error(ret);
    mutex_unlock(&rz_native_ns_lock);
    rz_pr_warn("rezygisk_mnt_guard: clean native ns creation failed (%u/%u): %d\n",
               rz_native_ns_failures_streak, RZ_NATIVE_NS_MAX_RETRIES, ret);
    return false;
}

/*
 * Lifetime contract: lock-free reads of rz_native_nsproxy / rz_native_mnt_ns /
 * rz_native_root_mnt are safe only because callers run under rz_mg_inflight
 * (or rz_mg_tw_inflight), and rz_mnt_guard_exit() waits for both counters to
 * reach zero after hook restoration before invoking rz_mg_native_ns_cleanup().
 */
bool rz_mg_try_switch_native_ns(void) {
    struct nsproxy *tpl;
    struct mnt_namespace *clean_ns;
    struct mount *eff_root;
    struct nsproxy *cur_nsp;
    struct fs_struct *fs;
    struct path root;

    tpl = smp_load_acquire(&rz_native_nsproxy);
    if (!tpl) return false;
    clean_ns = READ_ONCE(rz_native_mnt_ns);
    eff_root = READ_ONCE(rz_native_root_mnt);
    if (!clean_ns || !eff_root || !rz_mg_native_ns_supported())
        return false;
    if (in_atomic() || !current->mm || !thread_group_empty(current))
        return false;

    cur_nsp = current->nsproxy;
    if (!cur_nsp) return false;

    if (cur_nsp->uts_ns != tpl->uts_ns ||
        cur_nsp->ipc_ns != tpl->ipc_ns ||
        cur_nsp->pid_ns_for_children != tpl->pid_ns_for_children ||
        cur_nsp->net_ns != tpl->net_ns ||
        cur_nsp->cgroup_ns != tpl->cgroup_ns ||
        cur_nsp->time_ns != tpl->time_ns ||
        cur_nsp->time_ns_for_children != tpl->time_ns_for_children) {
        atomic64_inc(&rz_native_ns_switch_fallbacks);
        return false;
    }

    fs = current->fs;
    if (!fs) {
        atomic64_inc(&rz_native_ns_fs_failures);
        atomic64_inc(&rz_native_ns_switch_fallbacks);
        return false;
    }

    spin_lock(&fs->lock);
    if (fs->users > 1) {
        spin_unlock(&fs->lock);
        atomic64_inc(&rz_native_ns_fs_failures);
        atomic64_inc(&rz_native_ns_switch_fallbacks);
        return false;
    }
    spin_unlock(&fs->lock);

    if (!eff_root->mnt.mnt_root) {
        atomic64_inc(&rz_native_ns_fs_failures);
        atomic64_inc(&rz_native_ns_switch_fallbacks);
        return false;
    }

    root.mnt = rz_mg_call_mntget(&eff_root->mnt);
    root.dentry = dget(eff_root->mnt.mnt_root);

    get_nsproxy(tpl);
    rz_mg_call_switch_task_namespaces(current, tpl);

    rz_mg_call_set_fs_root(fs, &root);
    rz_mg_call_set_fs_pwd(fs, &root);
    rz_mg_call_path_put(&root);

    if (atomic64_inc_return(&rz_native_ns_switched) == 1) {
        rz_pr_info("rezygisk_mnt_guard: switched first native child "
                   "pid=%d (%s) to clean ns\n",
                   current->pid, current->comm);
    }
    return true;
}

void rz_mg_native_ns_cleanup(void) {
    mutex_lock(&rz_native_ns_lock);
    WRITE_ONCE(rz_native_root_mnt, NULL);
    WRITE_ONCE(rz_native_root_group_id, 0);
    rz_mg_mountinfo_set_native_target(NULL, 0);
    if (rz_native_nsproxy) {
        rz_mg_put_nsproxy(rz_native_nsproxy);
        rz_native_nsproxy = NULL;
    }
    if (rz_native_mnt_ns) {
        rz_mg_call_put_mnt_ns(rz_native_mnt_ns);
        rz_native_mnt_ns = NULL;
    }
    rz_native_ns_attempted = false;
    rz_native_ns_failures_streak = 0;
    mutex_unlock(&rz_native_ns_lock);
}

void rz_mg_native_ns_format_status(struct rz_strbuf *sb) {
    rz_sb_printf(sb, "native_ns_created=%llu\n",
                 atomic64_read(&rz_native_ns_created));
    rz_sb_printf(sb, "native_ns_switched=%llu\n",
                 atomic64_read(&rz_native_ns_switched));
    rz_sb_printf(sb, "native_ns_switch_fallbacks=%llu\n",
                 atomic64_read(&rz_native_ns_switch_fallbacks));
    rz_sb_printf(sb, "native_ns_create_failures=%llu\n",
                 atomic64_read(&rz_native_ns_create_failures));
    rz_sb_printf(sb, "native_ns_fs_failures=%llu\n",
                 atomic64_read(&rz_native_ns_fs_failures));
    rz_sb_printf(sb, "native_ns_ids_min=%llu\n",
                 atomic64_read(&rz_native_ns_ids_min));
    rz_sb_printf(sb, "native_ns_ids_max=%llu\n",
                 atomic64_read(&rz_native_ns_ids_max));
}
