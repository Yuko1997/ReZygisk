// SPDX-License-Identifier: GPL-2.0
/*
 * ReZygisk mount-namespace guard.
 *
 * Uses ARM64 single-instruction inline patching (BTI-aware at +0/+4 with
 * 16-byte ldr/br fallback) on copy_mnt_ns(), sharedsubtree propagation
 * demotion (MS_SLAVE/MS_PRIVATE), and dual-mode module mount removal
 * (in-place copy_mnt_ns or security_task_fix_setuid TWA_RESUME task_work
 * backed by a double-buffered RCU lock-free UID exemption table).
 */

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/capability.h>
#include <linux/cpumask.h>
#include <linux/cgroup.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/hashtable.h>
#include <linux/idr.h>
#include <linux/init.h>
#include <linux/ipc_namespace.h>
#include <linux/jiffies.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ktime.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mnt_namespace.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/path.h>
#include <linux/percpu.h>
#include <linux/pid_namespace.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stop_machine.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/time_namespace.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/utsname.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <net/net_namespace.h>
#include <asm/barrier.h>
#include <uapi/linux/mount.h>

#include <mount.h>

#include "include/rz_bench_stats.h"
#include "rz_kernel.h"

#define RZ_GUARD_ABI              1u
#define RZ_PATCH_TIMEOUT_MS       5000
#define RZ_PENDING_MAX_SECS       86400u
#define RZ_PENDING_MAX_BACKOFF    30u
#define RZ_MAX_PENDING_NS         256u
#define RZ_MAX_CANDIDATES         4096u
#define RZ_UNMOUNT_PASSES         16u
#define RZ_MAX_EXEMPT_UIDS        2048u
#define RZ_DEFAULT_MIN_UID        10000u
#define RZ_AID_WEBVIEW_ZYGOTE     1053u
#define RZ_AID_APP_ZYGOTE_START   90000u
#define RZ_MAX_DENTRY_DEPTH       16u
#define RZ_LATENCY_BUCKETS        12u

#define RZ_PATCH_B4               1
#define RZ_PATCH_LDR16            4
#define RZ_ARM64_BTI_C            0xd503245fu
#define RZ_ARM64_NOP              0xd503201fu

static const unsigned int rz_latency_upper_us[RZ_LATENCY_BUCKETS] = {
    10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 25000, 50000,
};

enum rz_unmount_mode_kind {
    RZ_UMOUNT_NONE = 0,
    RZ_UMOUNT_COPY_MNT_NS = 1,
    RZ_UMOUNT_SETUID_TW = 2,
};

typedef struct mnt_namespace *(*rz_copy_mnt_ns_fn)(
    unsigned long flags, struct mnt_namespace *ns,
    struct user_namespace *user_ns, struct fs_struct *new_fs);
typedef int (*rz_setuid_lsm_fn)(struct cred *new, const struct cred *old,
                                int flags);
typedef void (*rz_change_prop_fn)(struct mount *mnt, int type);
typedef void (*rz_put_mnt_ns_fn)(struct mnt_namespace *ns);
typedef void *(*rz_module_alloc_fn)(unsigned long size);
typedef void (*rz_module_memfree_fn)(void *addr);
typedef int (*rz_set_memory_fn)(unsigned long addr, int numpages);
typedef void (*rz_flush_fn)(unsigned long start, unsigned long end);
typedef int (*rz_patch_text_fn)(void *addr, u32 insn);
typedef void (*rz_umount_tree_fn)(struct mount *mnt, int how);
typedef void (*rz_namespace_unlock_fn)(void);
typedef char *(*rz_d_absolute_path_fn)(const struct path *path, char *buf,
                                       int buflen);
typedef int (*rz_task_work_add_fn)(struct task_struct *task,
                                   struct callback_head *twork,
                                   enum task_work_notify_mode mode);
typedef int (*rz_ksys_unshare_fn)(unsigned long unshare_flags);
typedef const struct cred *(*rz_override_creds_fn)(const struct cred *new);
typedef void (*rz_revert_creds_fn)(const struct cred *old);
typedef void (*rz_sync_rcu_tasks_fn)(void);
typedef struct nsproxy *(*rz_create_new_namespaces_fn)(
    unsigned long flags, struct task_struct *tsk,
    struct user_namespace *user_ns, struct fs_struct *new_fs);
typedef void (*rz_switch_task_namespaces_fn)(struct task_struct *tsk,
                                             struct nsproxy *new);
typedef void (*rz_free_nsproxy_fn)(struct nsproxy *ns);
typedef void (*rz_set_fs_path_fn)(struct fs_struct *fs,
                                  const struct path *path);
typedef void (*rz_path_put_fn)(const struct path *path);
typedef int (*rz_mnt_alloc_group_id_fn)(struct mount *mnt);
typedef int (*rz_invent_group_ids_fn)(struct mount *mnt, bool recurse);
typedef struct vfsmount *(*rz_mntget_fn)(struct vfsmount *mnt);

struct rz_guard_syms {
    rz_change_prop_fn change_mnt_propagation;
    rz_put_mnt_ns_fn put_mnt_ns;
    struct rw_semaphore *namespace_sem;
    seqlock_t *mount_lock;
    rz_module_alloc_fn module_alloc;
    rz_module_memfree_fn module_memfree;
    rz_set_memory_fn set_memory_rw;
    rz_set_memory_fn set_memory_ro;
    rz_set_memory_fn set_memory_x;
    rz_set_memory_fn set_memory_nx;
    rz_flush_fn dcache_clean_inval_poc;
    rz_flush_fn icache_inval_pou;
    rz_patch_text_fn patch_text_nosync;
    rz_umount_tree_fn umount_tree;
    rz_namespace_unlock_fn namespace_unlock;
    rz_d_absolute_path_fn d_absolute_path;
    rz_task_work_add_fn task_work_add;
    rz_ksys_unshare_fn ksys_unshare;
    const struct cred *init_cred;
    rz_override_creds_fn override_creds;
    rz_revert_creds_fn revert_creds;
    rz_sync_rcu_tasks_fn synchronize_rcu_tasks;
    struct nsproxy *init_nsproxy;
    rz_create_new_namespaces_fn create_new_namespaces;
    struct kmem_cache **nsproxy_cachep_ptr;
    rz_switch_task_namespaces_fn switch_task_namespaces;
    rz_free_nsproxy_fn free_nsproxy;
    rz_set_fs_path_fn set_fs_root;
    rz_set_fs_path_fn set_fs_pwd;
    rz_path_put_fn path_put;
    rz_mnt_alloc_group_id_fn mnt_alloc_group_id;
    rz_invent_group_ids_fn invent_group_ids;
    struct ida *mnt_group_ida;
    rz_mntget_fn mntget;
};

struct rz_inline_hook {
    const char *label;
    unsigned long func_addr;
    unsigned long patch_addr;
    unsigned long entry_offset; /* 0 or 4 (when entry+0 is BTI C) */
    void *hook_fn;
    void *trampoline;
    u32 orig_insns[4];
    u32 patch_insns[4];
    int patch_words;
    const char *patch_mode;
    bool patched;
};

struct rz_pending_ns {
    struct list_head node;
    struct mnt_namespace *ns;
    unsigned int elapsed_secs;
    unsigned int backoff_secs;
    unsigned long next_jiffies;
};

struct rz_umount_tw {
    struct callback_head work;
    uid_t target_uid;
};

static struct rz_guard_syms rz_syms;
static struct rz_inline_hook rz_copy_mnt_hook = { .label = "copy_mnt_ns" };
static struct rz_inline_hook rz_setuid_hook = {
    .label = "cap_task_fix_setuid",
};

bool rz_mnt_guard_enabled = true;
module_param_named(mnt_guard, rz_mnt_guard_enabled, bool, 0400);
MODULE_PARM_DESC(mnt_guard,
                 "Normalize and filter new mount namespaces (default: true)");

static bool rz_normalize = true;
module_param_named(normalize, rz_normalize, bool, 0600);
MODULE_PARM_DESC(normalize,
                 "Normalize propagation and remove module mounts (default: true)");

static bool rz_force_b16;
module_param_named(force_b16, rz_force_b16, bool, 0400);
MODULE_PARM_DESC(force_b16,
                 "Force 16-byte ldr/br inline hook (default: false)");

static bool rz_lock_audit;
module_param_named(lock_audit, rz_lock_audit, bool, 0600);
MODULE_PARM_DESC(lock_audit,
                 "Record namespace_sem/mount_lock state (default: false)");

static bool rz_require_private_root;
module_param_named(require_private_root, rz_require_private_root, bool, 0600);
MODULE_PARM_DESC(require_private_root,
                 "Skip unmount unless new root is private (default: false)");

static bool rz_copy_unmount;
module_param_named(copy_unmount, rz_copy_unmount, bool, 0600);
MODULE_PARM_DESC(copy_unmount,
                 "Enable fallback copy_mnt_ns unmounting for non-KSU managers "
                 "(default: false)");

static bool rz_respect_app_profile = true;
module_param_named(respect_app_profile, rz_respect_app_profile, bool, 0400);
MODULE_PARM_DESC(respect_app_profile,
                 "Honor KernelSU App Profile via synced UID exemption table "
                 "(default: true)");

static bool rz_skip_system_daemons = true;
module_param_named(skip_system_daemons, rz_skip_system_daemons, bool, 0600);
MODULE_PARM_DESC(skip_system_daemons,
                 "Keep propagation intact for core init daemons (default: true)");

static unsigned int rz_unmount_min_uid = RZ_DEFAULT_MIN_UID;
module_param_named(unmount_min_uid, rz_unmount_min_uid, uint, 0600);
MODULE_PARM_DESC(unmount_min_uid,
                 "Minimum target UID for setuid task_work unmounting (default: 10000)");

static char rz_root_manager[16];
module_param_string(root_manager, rz_root_manager, sizeof(rz_root_manager), 0);
MODULE_PARM_DESC(root_manager,
                 "Active root manager: KSU, magisk, or APatch");

static bool rz_guard_stats;
module_param_named(guard_stats, rz_guard_stats, bool, 0600);
MODULE_PARM_DESC(guard_stats,
                 "Collect latency and scan counters for copy_mnt_ns (default: false)");

static bool rz_mountinfo_remap = true;
module_param_named(mountinfo_remap, rz_mountinfo_remap, bool, 0600);
MODULE_PARM_DESC(mountinfo_remap,
                 "Remap mountinfo peer group IDs contiguously for target apps (default: true)");

static bool rz_hide_cacerts;
module_param_named(hide_cacerts, rz_hide_cacerts, bool, 0600);
MODULE_PARM_DESC(hide_cacerts,
                 "Unmount tmpfs overlays on system/conscrypt cacerts for target apps (default: false)");

static bool rz_ioac_reset;
module_param_named(ioac_reset, rz_ioac_reset, bool, 0600);
MODULE_PARM_DESC(ioac_reset,
                 "Reset task_io_accounting on target app setuid task_work (default: false)");

static atomic64_t rz_ioac_resets = ATOMIC64_INIT(0);

static bool rz_active;
static bool rz_state_error;
static bool rz_reboot_required;
static enum rz_unmount_mode_kind rz_unmount_mode = RZ_UMOUNT_NONE;
static bool rz_profile_required;
static bool rz_policy_synced;
static bool rz_setuid_kprobe_active;
static bool rz_setuid_inline_active;
static bool rz_setuid_is_cap;
static const char *rz_setuid_hook_target = "none";
static atomic64_t rz_setuid_calls = ATOMIC64_INIT(0);

static DEFINE_PER_CPU(u64, rz_inflight_inc_pcpu);
static DEFINE_PER_CPU(u64, rz_inflight_dec_pcpu);
static atomic_t rz_tw_inflight = ATOMIC_INIT(0);
RZ_BENCH_DEFINE(rz_mnt_show_bench);

static inline void rz_inflight_inc(void) {
    this_cpu_inc(rz_inflight_inc_pcpu);
}

static inline void rz_inflight_dec(void) {
    /*
     * Ensure this caller's prior inc is visible before its matching dec so a
     * reader summing decs -> smp_rmb() -> incs can never observe a dec without
     * also counting the corresponding inc.
     */
    smp_wmb();
    this_cpu_inc(rz_inflight_dec_pcpu);
}

/*
 * Sum monotonic per-CPU inc/dec counters without false-zero risk:
 * Read all decs first, issue smp_rmb(), then read all incs. Paired with
 * smp_wmb() in rz_inflight_dec(), every dec counted in `decs` has its matching
 * inc strictly visible in `incs`, guaranteeing `incs >= decs` and never
 * missing an in-flight caller.
 */
static inline long rz_inflight_sum(void) {
    u64 decs = 0, incs = 0;
    int cpu;

    for_each_possible_cpu(cpu)
        decs += READ_ONCE(*per_cpu_ptr(&rz_inflight_dec_pcpu, cpu));
    smp_rmb();
    for_each_possible_cpu(cpu)
        incs += READ_ONCE(*per_cpu_ptr(&rz_inflight_inc_pcpu, cpu));
    return (incs > decs) ? (long)(incs - decs) : 0L;
}
static atomic64_t rz_calls = ATOMIC64_INIT(0);
static atomic64_t rz_namespaces = ATOMIC64_INIT(0);
static atomic64_t rz_guarded_namespaces = ATOMIC64_INIT(0);
static atomic64_t rz_scanned_mounts = ATOMIC64_INIT(0);
static atomic64_t rz_candidate_mounts = ATOMIC64_INIT(0);

static DEFINE_MUTEX(rz_native_ns_lock);
static struct mnt_namespace *rz_native_mnt_ns;
static struct mount *rz_native_root_mnt;
static struct nsproxy *rz_native_nsproxy;
static bool rz_native_ns_attempted;
static unsigned int rz_native_ns_failures_streak;
#define RZ_NATIVE_NS_MAX_RETRIES 3
static int rz_native_root_group_id;

#define RZ_MAX_GAP_IDS 16
#define RZ_GAP_HT_BITS 8
#define RZ_MAX_GAP_NODES 1024u

struct rz_ns_gap_node {
    struct hlist_node node;
    struct rcu_head rcu;
    struct mnt_namespace *ns;
    u64 ns_seq;
    unsigned int count;
    int ids[RZ_MAX_GAP_IDS];
};

static DEFINE_SPINLOCK(rz_gap_ids_lock);
static DEFINE_HASHTABLE(rz_gap_ht, RZ_GAP_HT_BITS);
static atomic_t rz_gap_node_count = ATOMIC_INIT(0);
static atomic64_t rz_gap_reaped = ATOMIC64_INIT(0);
static bool rz_ns_free_probe_active;
static bool rz_gap_record_enabled;
static const char *rz_ns_free_probe_sym = "none";

static unsigned int rz_collect_missing_gap_ids_locked(struct mnt_namespace *ns,
                                                      const int *gids,
                                                      unsigned int gid_cnt,
                                                      int *missing_out) {
    bool present[RZ_MAX_GAP_IDS];
    unsigned int remaining = gid_cnt;
    unsigned int missing_cnt = 0;
    unsigned int i;
    struct mount *m;

    if (!ns || !gids || gid_cnt == 0 || !missing_out) return 0;
    if (gid_cnt > RZ_MAX_GAP_IDS) gid_cnt = RZ_MAX_GAP_IDS;
    remaining = gid_cnt;
    memset(present, 0, sizeof(present));

    /* Single pass over ns->list with early exit once all gids are seen. */
    list_for_each_entry(m, &ns->list, mnt_list) {
        int m_gid = m->mnt_master ? m->mnt_master->mnt_group_id
                                  : m->mnt_group_id;

        for (i = 0; i < gid_cnt; i++) {
            if (present[i]) continue;
            if (m_gid == gids[i] || m->mnt_group_id == gids[i]) {
                present[i] = true;
                remaining--;
                if (remaining == 0) return 0;
            }
        }
    }

    for (i = 0; i < gid_cnt; i++) {
        if (!present[i] && gids[i] > 1)
            missing_out[missing_cnt++] = gids[i];
    }
    return missing_cnt;
}

static bool rz_gap_ids_insert(int *ids, unsigned int *count, int gid) {
    unsigned int i, pos;

    for (i = 0; i < *count; i++) {
        if (ids[i] == gid) return false;
    }
    if (*count >= RZ_MAX_GAP_IDS) return false;

    pos = *count;
    while (pos > 0 && ids[pos - 1] > gid) {
        ids[pos] = ids[pos - 1];
        pos--;
    }
    ids[pos] = gid;
    (*count)++;
    return true;
}

static struct rz_ns_gap_node *rz_find_gap_node_locked(struct mnt_namespace *ns,
                                                      u64 ns_seq) {
    struct rz_ns_gap_node *cur;

    hash_for_each_possible(rz_gap_ht, cur, node, ns_seq) {
        if (cur->ns == ns && cur->ns_seq == ns_seq) return cur;
    }
    return NULL;
}

static void rz_remove_ns_gaps(struct mnt_namespace *ns) {
    struct rz_ns_gap_node *cur;
    unsigned long flags;
    u64 ns_seq;

    if (!ns || atomic_read(&rz_gap_node_count) == 0) return;
    ns_seq = READ_ONCE(ns->seq);
    if (!ns_seq) return;

    spin_lock_irqsave(&rz_gap_ids_lock, flags);
    cur = rz_find_gap_node_locked(ns, ns_seq);
    if (cur) {
        hash_del_rcu(&cur->node);
        atomic_dec(&rz_gap_node_count);
    }
    spin_unlock_irqrestore(&rz_gap_ids_lock, flags);

    if (cur) {
        atomic64_inc(&rz_gap_reaped);
        kfree_rcu(cur, rcu);
    }
}

static void rz_record_gap_ids_batch(struct mnt_namespace *ns,
                                    const int *gids, unsigned int gid_cnt) {
    struct rz_ns_gap_node *old_node, *new_node;
    unsigned long flags;
    unsigned int i, inserted = 0;
    bool need_alloc = false;
    u64 ns_seq;
    gfp_t gfp;

    if (!ns || !gids || gid_cnt == 0) return;
    if (!READ_ONCE(rz_mountinfo_remap) || !READ_ONCE(rz_gap_record_enabled))
        return;
    ns_seq = READ_ONCE(ns->seq);
    if (!ns_seq) return;

    rcu_read_lock();
    hash_for_each_possible_rcu(rz_gap_ht, old_node, node, ns_seq) {
        if (old_node->ns == ns && old_node->ns_seq == ns_seq) {
            if (old_node->count < RZ_MAX_GAP_IDS) {
                for (i = 0; i < gid_cnt; i++) {
                    unsigned int j;
                    bool exists = false;

                    if (gids[i] <= 1) continue;
                    for (j = 0; j < old_node->count; j++) {
                        if (old_node->ids[j] == gids[i]) {
                            exists = true;
                            break;
                        }
                    }
                    if (!exists) {
                        need_alloc = true;
                        break;
                    }
                }
            }
            goto rcu_done;
        }
    }
    /* No existing node: enforce upper bound before allocating. */
    if ((unsigned int)atomic_read(&rz_gap_node_count) < RZ_MAX_GAP_NODES)
        need_alloc = true;
rcu_done:
    rcu_read_unlock();
    if (!need_alloc) return;

    gfp = preemptible() ? GFP_KERNEL : GFP_ATOMIC;
    new_node = kzalloc(sizeof(*new_node), gfp);
    if (!new_node) return;

    spin_lock_irqsave(&rz_gap_ids_lock, flags);
    if (!READ_ONCE(rz_mountinfo_remap) || !READ_ONCE(rz_gap_record_enabled)) {
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        kfree(new_node);
        return;
    }
    old_node = rz_find_gap_node_locked(ns, ns_seq);
    if (old_node) {
        memcpy(new_node->ids, old_node->ids,
               old_node->count * sizeof(new_node->ids[0]));
        new_node->count = old_node->count;
    } else if ((unsigned int)atomic_read(&rz_gap_node_count) >=
               RZ_MAX_GAP_NODES) {
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        kfree(new_node);
        return;
    }

    for (i = 0; i < gid_cnt; i++) {
        if (gids[i] > 1 &&
            rz_gap_ids_insert(new_node->ids, &new_node->count, gids[i]))
            inserted++;
    }
    if (!inserted) {
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        kfree(new_node);
        return;
    }

    new_node->ns = ns;
    new_node->ns_seq = ns_seq;
    if (old_node) {
        hash_del_rcu(&old_node->node);
    } else {
        atomic_inc(&rz_gap_node_count);
    }
    hash_add_rcu(rz_gap_ht, &new_node->node, ns_seq);
    spin_unlock_irqrestore(&rz_gap_ids_lock, flags);

    if (old_node) kfree_rcu(old_node, rcu);
}

static void rz_transfer_ns_gaps(struct mnt_namespace *old_ns,
                                struct mnt_namespace *new_ns) {
    struct rz_ns_gap_node *old_node, *dst_node, *new_node;
    unsigned long flags;
    bool found = false;
    u64 old_seq, new_seq;
    unsigned int j, inserted = 0;
    gfp_t gfp;

    if (!old_ns || !new_ns || old_ns == new_ns) return;
    if (atomic_read(&rz_gap_node_count) == 0) return;

    old_seq = READ_ONCE(old_ns->seq);
    new_seq = READ_ONCE(new_ns->seq);
    if (!old_seq || !new_seq) return;

    rcu_read_lock();
    hash_for_each_possible_rcu(rz_gap_ht, old_node, node, old_seq) {
        if (old_node->ns == old_ns && old_node->ns_seq == old_seq) {
            found = true;
            break;
        }
    }
    rcu_read_unlock();
    if (!found) return;

    gfp = preemptible() ? GFP_KERNEL : GFP_ATOMIC;
    new_node = kzalloc(sizeof(*new_node), gfp);
    if (!new_node) return;

    spin_lock_irqsave(&rz_gap_ids_lock, flags);
    old_node = rz_find_gap_node_locked(old_ns, old_seq);
    if (!old_node) {
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        kfree(new_node);
        return;
    }
    dst_node = rz_find_gap_node_locked(new_ns, new_seq);
    if (dst_node) {
        memcpy(new_node->ids, dst_node->ids,
               dst_node->count * sizeof(new_node->ids[0]));
        new_node->count = dst_node->count;
    } else if ((unsigned int)atomic_read(&rz_gap_node_count) >=
               RZ_MAX_GAP_NODES) {
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        kfree(new_node);
        return;
    }
    for (j = 0; j < old_node->count; j++) {
        if (rz_gap_ids_insert(new_node->ids, &new_node->count,
                              old_node->ids[j]))
            inserted++;
    }
    if (dst_node && !inserted) {
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        kfree(new_node);
        return;
    }

    /* Keep old_node in rz_gap_ht so other tasks still sharing old_ns retain
       their gap remap entries until put_mnt_ns/free_mnt_ns reaps old_ns. */
    new_node->ns = new_ns;
    new_node->ns_seq = new_seq;
    if (dst_node) {
        hash_del_rcu(&dst_node->node);
    } else {
        atomic_inc(&rz_gap_node_count);
    }
    hash_add_rcu(rz_gap_ht, &new_node->node, new_seq);
    spin_unlock_irqrestore(&rz_gap_ids_lock, flags);

    if (dst_node) kfree_rcu(dst_node, rcu);
}

static unsigned int rz_snapshot_gap_ids(struct mnt_namespace *ns, int *out,
                                        unsigned int max_out) {
    struct rz_ns_gap_node *cur;
    unsigned int count = 0;
    unsigned int i;
    int nat_gid = READ_ONCE(rz_native_root_group_id);
    u64 ns_seq;

    if (!ns || max_out == 0) return 0;
    ns_seq = READ_ONCE(ns->seq);

    if (ns_seq && atomic_read(&rz_gap_node_count) > 0) {
        rcu_read_lock();
        hash_for_each_possible_rcu(rz_gap_ht, cur, node, ns_seq) {
            if (cur->ns == ns && cur->ns_seq == ns_seq) {
                count = min(cur->count, max_out);
                if (count > 0)
                    memcpy(out, cur->ids, count * sizeof(out[0]));
                break;
            }
        }
        rcu_read_unlock();
    }

    if (nat_gid > 1 && ns != READ_ONCE(rz_native_mnt_ns)) {
        bool exists = false;

        for (i = 0; i < count; i++) {
            if (out[i] == nat_gid) {
                exists = true;
                break;
            }
        }
        if (!exists && count < max_out) {
            unsigned int pos = count;

            while (pos > 0 && out[pos - 1] > nat_gid) {
                out[pos] = out[pos - 1];
                pos--;
            }
            out[pos] = nat_gid;
            count++;
        }
    }
    return count;
}

static unsigned int rz_snapshot_gap_ids_summary(int *out, unsigned int max_out,
                                                unsigned int *out_ns_count) {
    struct rz_ns_gap_node *cur;
    unsigned int out_cnt = 0;
    unsigned int ns_cnt = 0;
    unsigned int bkt, j, k;

    rcu_read_lock();
    hash_for_each_rcu(rz_gap_ht, bkt, cur, node) {
        ns_cnt++;
        for (j = 0; j < cur->count; j++) {
            int gid = cur->ids[j];
            bool seen = false;

            for (k = 0; k < out_cnt; k++) {
                if (out[k] == gid) {
                    seen = true;
                    break;
                }
            }
            if (!seen && out_cnt < max_out) out[out_cnt++] = gid;
        }
    }
    rcu_read_unlock();
    if (out_ns_count) *out_ns_count = ns_cnt;
    return out_cnt;
}

static void rz_clear_all_gap_nodes(void) {
    struct rz_ns_gap_node *cur;
    struct hlist_node *tmp;
    unsigned long flags;
    unsigned int bkt;

    spin_lock_irqsave(&rz_gap_ids_lock, flags);
    hash_for_each_safe(rz_gap_ht, bkt, tmp, cur, node) {
        hash_del_rcu(&cur->node);
        atomic_dec(&rz_gap_node_count);
        kfree_rcu(cur, rcu);
    }
    spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
}

static int rz_free_mnt_ns_pre_handler(struct kprobe *p, struct pt_regs *regs) {
    struct mnt_namespace *ns = (struct mnt_namespace *)regs->regs[0];

    (void)p;
    if (atomic_read(&rz_gap_node_count) == 0 || !ns) return 0;
    rz_remove_ns_gaps(ns);
    return 0;
}

static int rz_put_mnt_ns_pre_handler(struct kprobe *p, struct pt_regs *regs) {
    struct mnt_namespace *ns = (struct mnt_namespace *)regs->regs[0];

    (void)p;
    if (atomic_read(&rz_gap_node_count) == 0 || !ns) return 0;
    if (refcount_read(&ns->ns.count) == 1) rz_remove_ns_gaps(ns);
    return 0;
}

static struct kprobe rz_ns_free_probe = {
    .symbol_name = "free_mnt_ns",
    .pre_handler = rz_free_mnt_ns_pre_handler,
};

static atomic64_t rz_native_ns_created = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_switched = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_switch_fallbacks = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_create_failures = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_fs_failures = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_ids_min = ATOMIC64_INIT(0);
static atomic64_t rz_native_ns_ids_max = ATOMIC64_INIT(0);

struct rz_show_mountinfo_inst {
    struct seq_file *m;
    size_t start_pos;
    int gap_ids[RZ_MAX_GAP_IDS];
    unsigned int gap_count;
    bool skip;
};

static atomic64_t rz_mountinfo_remap_calls = ATOMIC64_INIT(0);
static atomic64_t rz_mountinfo_remap_rewrites = ATOMIC64_INIT(0);
static DEFINE_MUTEX(rz_mountinfo_probe_lock);
static bool rz_mountinfo_probes_active;
static void rz_sync_mountinfo_probes(void);
static atomic64_t rz_skipped_no_candidates = ATOMIC64_INIT(0);
static atomic64_t rz_guard_ns = ATOMIC64_INIT(0);
static atomic64_t rz_guard_ns_total_us = ATOMIC64_INIT(0);
static atomic64_t rz_guard_ns_max_us = ATOMIC64_INIT(0);
static atomic64_t rz_guard_ns_hist[RZ_LATENCY_BUCKETS] = { 0 };
static atomic_t rz_last_guard_pid = ATOMIC_INIT(0);
static atomic_t rz_last_guard_us = ATOMIC_INIT(0);
static atomic64_t rz_privatized = ATOMIC64_INIT(0);
static atomic64_t rz_normalize_failures = ATOMIC64_INIT(0);
static atomic64_t rz_residual = ATOMIC64_INIT(0);
static atomic64_t rz_skipped_no_storage = ATOMIC64_INIT(0);
static atomic64_t rz_skipped_system_daemons = ATOMIC64_INIT(0);
static atomic64_t rz_pending_namespaces = ATOMIC64_INIT(0);
static atomic64_t rz_pending_overflow = ATOMIC64_INIT(0);
static atomic64_t rz_deferred_normalized = ATOMIC64_INIT(0);
static atomic64_t rz_deferred_timeouts = ATOMIC64_INIT(0);
static atomic64_t rz_deferred_dropped = ATOMIC64_INIT(0);
static atomic64_t rz_mounts_removed = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_failures = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_shared_skips = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_root_skips = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_locked_skips = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_overflow = ATOMIC64_INIT(0);
static atomic64_t rz_dpath_failures = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_passes = ATOMIC64_INIT(0);
static atomic64_t rz_skipped_atomic = ATOMIC64_INIT(0);
static atomic64_t rz_setuid_unmounted = ATOMIC64_INIT(0);
static atomic64_t rz_setuid_unshared = ATOMIC64_INIT(0);
static atomic64_t rz_compact_attempts = ATOMIC64_INIT(0);
static atomic64_t rz_compact_skip_no_unshare = ATOMIC64_INIT(0);
static atomic64_t rz_compact_skip_atomic = ATOMIC64_INIT(0);
static atomic64_t rz_compact_skip_no_mm = ATOMIC64_INIT(0);
static atomic64_t rz_compact_skip_mt = ATOMIC64_INIT(0);
static atomic64_t rz_compact_unshare_errs = ATOMIC64_INIT(0);
static atomic64_t rz_compact_bad_ns = ATOMIC64_INIT(0);
static atomic_t rz_compact_last_err = ATOMIC_INIT(0);
static atomic64_t rz_setuid_exempt_skips = ATOMIC64_INIT(0);
static atomic64_t rz_setuid_initns_skips = ATOMIC64_INIT(0);
static atomic64_t rz_setuid_tw_failures = ATOMIC64_INIT(0);
static atomic64_t rz_clean_pid_calls = ATOMIC64_INIT(0);
static atomic64_t rz_lock_checks = ATOMIC64_INIT(0);
static atomic64_t rz_lock_namespace_sem_held = ATOMIC64_INIT(0);
static atomic64_t rz_lock_namespace_sem_self_held = ATOMIC64_INIT(0);
static atomic64_t rz_lock_namespace_sem_other_held = ATOMIC64_INIT(0);
static atomic64_t rz_lock_mount_hash_held = ATOMIC64_INIT(0);
static atomic_t rz_lock_last_phase = ATOMIC_INIT(0);
static bool rz_last_root_shared;
static atomic_t rz_last_errno = ATOMIC_INIT(0);
static pid_t rz_last_pid;
static char rz_last_comm[TASK_COMM_LEN];
static uid_t rz_last_uid;
static DEFINE_SPINLOCK(rz_last_lock);

/* RCU lock-free UID exemption hash table (zero exported symbol deps). */
#define RZ_EXEMPT_HASH_BITS 8

struct rz_exempt_node {
    uid_t uid;
    struct hlist_node node;
    struct rcu_head rcu;
};

static DEFINE_HASHTABLE(rz_exempt_ht, RZ_EXEMPT_HASH_BITS);
static atomic_t rz_exempt_count = ATOMIC_INIT(0);
static DEFINE_MUTEX(rz_exempt_write_lock);

static char rz_ksu_source_cache[64];
static DEFINE_SPINLOCK(rz_ksu_source_lock);
enum rz_ksu_source_state {
    RZ_KSU_SOURCE_UNKNOWN = 0,
    RZ_KSU_SOURCE_PRESENT,
    RZ_KSU_SOURCE_ABSENT,
};
static atomic_t rz_ksu_source_state = ATOMIC_INIT(RZ_KSU_SOURCE_UNKNOWN);

static LIST_HEAD(rz_pending_list);
static DEFINE_SPINLOCK(rz_pending_lock);
static struct delayed_work rz_pending_work;
static bool rz_pending_work_ready;
static bool rz_pending_work_initialized;

static unsigned long rz_resolve_kprobe(const char *name) {
    struct kprobe probe = {
        .symbol_name = name,
    };
    unsigned long address;

    if (register_kprobe(&probe)) return 0;
    address = (unsigned long)probe.addr;
    unregister_kprobe(&probe);
    return address;
}

static unsigned long rz_resolve(const char *name) {
    unsigned long address = rz_kallsyms_lookup(name);

    if (!address) address = rz_resolve_kprobe(name);
    return address;
}

static bool rz_root_manager_is_ksu(void) {
    return rz_root_manager[0] && !strcasecmp(rz_root_manager, "KSU");
}

static const char *rz_unmount_mode_str(void) {
    switch (rz_unmount_mode) {
    case RZ_UMOUNT_COPY_MNT_NS:
        return "copy_mnt_ns";
    case RZ_UMOUNT_SETUID_TW:
        return "setuid_task_work";
    default:
        return "none";
    }
}

static const char *rz_profile_mode(void) {
    if (!rz_profile_required) return "none";
    if (rz_unmount_mode == RZ_UMOUNT_SETUID_TW)
        return READ_ONCE(rz_policy_synced) ? "kernel_synced" : "kernel_waiting";
    return "userspace";
}

static bool rz_is_unmount_available(void) {
    if (rz_unmount_mode == RZ_UMOUNT_COPY_MNT_NS) return true;
    if (rz_unmount_mode == RZ_UMOUNT_SETUID_TW)
        return (rz_setuid_inline_active || rz_setuid_kprobe_active) &&
               READ_ONCE(rz_policy_synced);
    return false;
}

static void rz_record_error(int error) {
    unsigned long flags;

    atomic_set(&rz_last_errno, error < 0 ? -error : error);
    spin_lock_irqsave(&rz_last_lock, flags);
    rz_last_pid = current->pid;
    rz_last_uid = from_kuid_munged(&init_user_ns, current_fsuid());
    strscpy(rz_last_comm, current->comm, sizeof(rz_last_comm));
    spin_unlock_irqrestore(&rz_last_lock, flags);
}

/* Lock-free RCU read path for UID exemption checks. */
static inline bool rz_uid_is_exempt(uid_t uid) {
    struct rz_exempt_node *entry;
    bool found = false;

    rcu_read_lock();
    hash_for_each_possible_rcu(rz_exempt_ht, entry, node, uid) {
        if (entry->uid == uid) {
            found = true;
            break;
        }
    }
    rcu_read_unlock();
    return found;
}

static int rz_uid_add_exempt(uid_t uid) {
    struct rz_exempt_node *entry;
    int ret = 0;

    mutex_lock(&rz_exempt_write_lock);
    hash_for_each_possible(rz_exempt_ht, entry, node, uid) {
        if (entry->uid == uid) goto out;
    }

    if ((u32)atomic_read(&rz_exempt_count) >= RZ_MAX_EXEMPT_UIDS) {
        ret = -ENOSPC;
        goto out;
    }

    entry = kmalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        ret = -ENOMEM;
        goto out;
    }
    entry->uid = uid;
    hash_add_rcu(rz_exempt_ht, &entry->node, uid);
    atomic_inc(&rz_exempt_count);
out:
    mutex_unlock(&rz_exempt_write_lock);
    return ret;
}

static void rz_uid_remove_exempt(uid_t uid) {
    struct rz_exempt_node *entry;
    struct hlist_node *tmp;

    mutex_lock(&rz_exempt_write_lock);
    hash_for_each_possible_safe(rz_exempt_ht, entry, tmp, node, uid) {
        if (entry->uid == uid) {
            hash_del_rcu(&entry->node);
            kfree_rcu(entry, rcu);
            atomic_dec(&rz_exempt_count);
            break;
        }
    }
    mutex_unlock(&rz_exempt_write_lock);
}

static void rz_uid_clear_exempt(void) {
    struct rz_exempt_node *entry;
    struct hlist_node *tmp;
    int bkt;

    mutex_lock(&rz_exempt_write_lock);
    hash_for_each_safe(rz_exempt_ht, bkt, tmp, entry, node) {
        hash_del_rcu(&entry->node);
        kfree_rcu(entry, rcu);
    }
    atomic_set(&rz_exempt_count, 0);
    mutex_unlock(&rz_exempt_write_lock);
}

static void rz_uid_commit_policy_ready(void) {
    mutex_lock(&rz_exempt_write_lock);
    WRITE_ONCE(rz_policy_synced, true);
    mutex_unlock(&rz_exempt_write_lock);
}

static void rz_audit_locks(int phase) {
    bool ns_held;
    bool ns_self_held = false;
    bool mount_held;

    if (!READ_ONCE(rz_lock_audit)) return;

    ns_held = rwsem_is_locked(rz_syms.namespace_sem);
#ifdef CONFIG_RWSEM_SPIN_ON_OWNER
    if (ns_held) {
        unsigned long owner =
            atomic_long_read(&rz_syms.namespace_sem->owner) & ~0x7UL;
        ns_self_held = (struct task_struct *)owner == current;
    }
#endif
    mount_held = spin_is_locked(&rz_syms.mount_lock->lock);

    atomic64_inc(&rz_lock_checks);
    atomic_set(&rz_lock_last_phase, phase);
    if (ns_held) {
        atomic64_inc(&rz_lock_namespace_sem_held);
        if (ns_self_held) {
            atomic64_inc(&rz_lock_namespace_sem_self_held);
            rz_pr_warn("rezygisk_mnt_guard: namespace_sem self-held at phase %d\n",
                       phase);
        } else {
            atomic64_inc(&rz_lock_namespace_sem_other_held);
        }
    }
    if (mount_held) atomic64_inc(&rz_lock_mount_hash_held);
}

static void __nocfi rz_call_change_mnt_propagation(struct mount *mnt, int type) {
    rz_syms.change_mnt_propagation(mnt, type);
}

static void __nocfi rz_call_put_mnt_ns(struct mnt_namespace *ns) {
    rz_syms.put_mnt_ns(ns);
}

static void *__nocfi rz_call_module_alloc(unsigned long size) {
    return rz_syms.module_alloc(size);
}

static void __nocfi rz_call_module_memfree(void *addr) {
    rz_syms.module_memfree(addr);
}

static void __nocfi rz_call_dcache_flush(unsigned long start,
                                         unsigned long end) {
    rz_syms.dcache_clean_inval_poc(start, end);
}

static void __nocfi rz_call_icache_flush(unsigned long start,
                                         unsigned long end) {
    rz_syms.icache_inval_pou(start, end);
}

static int __nocfi rz_call_set_memory_rw(unsigned long addr, int numpages) {
    return rz_syms.set_memory_rw(addr, numpages);
}

static int __nocfi rz_call_set_memory_ro(unsigned long addr, int numpages) {
    return rz_syms.set_memory_ro(addr, numpages);
}

static int __nocfi rz_call_set_memory_x(unsigned long addr, int numpages) {
    return rz_syms.set_memory_x(addr, numpages);
}

static int __nocfi rz_call_set_memory_nx(unsigned long addr, int numpages) {
    return rz_syms.set_memory_nx(addr, numpages);
}

static int __nocfi rz_call_patch_text_nosync(void *addr, u32 insn) {
    return rz_syms.patch_text_nosync(addr, insn);
}

static void __nocfi rz_call_umount_tree(struct mount *mnt, int how) {
    rz_syms.umount_tree(mnt, how);
}

static void __nocfi rz_call_namespace_unlock(void) {
    rz_syms.namespace_unlock();
}

static char *__nocfi rz_call_d_absolute_path(const struct path *path, char *buf,
                                             int buflen) {
    return rz_syms.d_absolute_path(path, buf, buflen);
}

static int __nocfi rz_call_task_work_add(struct task_struct *task,
                                         struct callback_head *twork,
                                         enum task_work_notify_mode mode) {
    return rz_syms.task_work_add(task, twork, mode);
}

static int __nocfi rz_call_ksys_unshare(unsigned long unshare_flags) {
    return rz_syms.ksys_unshare(unshare_flags);
}

static void __nocfi rz_call_synchronize_rcu_tasks(void) {
    if (rz_syms.synchronize_rcu_tasks)
        rz_syms.synchronize_rcu_tasks();
    else
        synchronize_rcu();
}

static struct nsproxy *__nocfi rz_call_create_new_namespaces(
    unsigned long flags, struct task_struct *tsk,
    struct user_namespace *user_ns, struct fs_struct *new_fs) {
    return rz_syms.create_new_namespaces(flags, tsk, user_ns, new_fs);
}

static void __nocfi rz_call_switch_task_namespaces(struct task_struct *tsk,
                                                   struct nsproxy *new_nsp) {
    rz_syms.switch_task_namespaces(tsk, new_nsp);
}

static void __nocfi rz_call_free_nsproxy(struct nsproxy *nsp) {
    rz_syms.free_nsproxy(nsp);
}

static void __nocfi rz_call_set_fs_root(struct fs_struct *fs,
                                        const struct path *path) {
    rz_syms.set_fs_root(fs, path);
}

static void __nocfi rz_call_set_fs_pwd(struct fs_struct *fs,
                                       const struct path *path) {
    rz_syms.set_fs_pwd(fs, path);
}

static void __nocfi rz_call_path_put(const struct path *path) {
    rz_syms.path_put(path);
}

static int __nocfi rz_call_mnt_alloc_group_id(struct mount *mnt) {
    return rz_syms.mnt_alloc_group_id(mnt);
}

static int __nocfi rz_call_invent_group_ids(struct mount *mnt, bool recurse) {
    return rz_syms.invent_group_ids(mnt, recurse);
}

static struct vfsmount *__nocfi rz_call_mntget(struct vfsmount *mnt) {
    return rz_syms.mntget(mnt);
}

static void rz_put_nsproxy(struct nsproxy *nsp) {
    if (!nsp) return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
    if (refcount_dec_and_test(&nsp->count))
        rz_call_free_nsproxy(nsp);
#else
    if (atomic_dec_and_test(&nsp->count))
        rz_call_free_nsproxy(nsp);
#endif
}

static bool rz_native_ns_supported(void) {
    return rz_syms.switch_task_namespaces && rz_syms.free_nsproxy &&
           rz_syms.set_fs_root && rz_syms.set_fs_pwd && rz_syms.path_put &&
           rz_syms.mntget &&
           rz_syms.umount_tree && rz_syms.namespace_unlock &&
           (rz_syms.create_new_namespaces || rz_syms.nsproxy_cachep_ptr) &&
           (rz_syms.mnt_alloc_group_id || rz_syms.invent_group_ids ||
            rz_syms.mnt_group_ida);
}

static noinline struct mnt_namespace *__nocfi rz_call_orig_copy_mnt_ns(
    unsigned long flags, struct mnt_namespace *ns,
    struct user_namespace *user_ns, struct fs_struct *new_fs) {
    return ((rz_copy_mnt_ns_fn)rz_copy_mnt_hook.trampoline)(flags, ns, user_ns,
                                                             new_fs);
}

static noinline int __nocfi rz_call_orig_setuid(struct cred *new,
                                                const struct cred *old,
                                                int flags) {
    return ((rz_setuid_lsm_fn)rz_setuid_hook.trampoline)(new, old, flags);
}

static char *rz_format_mount_path(const struct path *path, char *buf,
                                  int buflen) {
    if (rz_syms.d_absolute_path)
        return rz_call_d_absolute_path(path, buf, buflen);
    return d_path(path, buf, buflen);
}

/* ---- Generic ARM64 BTI-aware inline patching engine ---- */

static bool rz_is_cbz_cbnz(u32 insn) {
    return (insn & 0x7e000000u) == 0x34000000u;
}

static bool rz_is_tbz_tbnz(u32 insn) {
    return (insn & 0x7e000000u) == 0x36000000u;
}

static bool rz_is_bcond(u32 insn) {
    return (insn & 0xff000010u) == 0x54000000u;
}

static bool rz_is_cond_branch(u32 insn) {
    return rz_is_cbz_cbnz(insn) || rz_is_tbz_tbnz(insn) || rz_is_bcond(insn);
}

static bool rz_is_safe_first_insn(u32 insn) {
    if ((insn & 0x7c000000u) == 0x14000000u) return false; /* B / BL */
    if ((insn & 0x1f000000u) == 0x10000000u) return false; /* ADR / ADRP */
    if ((insn & 0x3b000000u) == 0x18000000u) return false; /* LDR literal */
    if ((insn & 0xfe000000u) == 0xd6000000u) return false; /* BR / BLR / RET */
    if ((insn & 0xff000010u) == 0x54000010u) return false; /* BC.cond */
    return true;
}

static bool rz_is_relocatable_insn(u32 insn) {
    return rz_is_safe_first_insn(insn) && !rz_is_cbz_cbnz(insn) &&
           !rz_is_tbz_tbnz(insn) && !rz_is_bcond(insn);
}

static bool rz_insn_may_write_reg(u32 insn, unsigned int reg) {
    if ((insn & 0xff000000u) == 0xd5000000u) return false;
    if ((insn & 0x1fu) == reg) return true;
    if (((insn >> 10) & 0x1fu) == reg) return true;
    return false;
}

static bool rz_emit_branch(u32 *slot, unsigned long from, unsigned long to) {
    s64 delta = (s64)to - (s64)from;

    if (delta & 3) return false;
    if (delta < -(1LL << 27) || delta >= (1LL << 27)) return false;

    *slot = 0x14000000u | ((u32)(delta >> 2) & 0x03ffffffu);
    return true;
}

static bool rz_emit_cbz_cbnz(u32 *slot, u32 insn, unsigned long from,
                             unsigned long to) {
    s64 delta = (s64)to - (s64)from;
    u32 base = 0x34000000u;

    if (delta & 3) return false;
    if (delta < -(1LL << 20) || delta >= (1LL << 20)) return false;

    if (insn & 0x80000000u) base |= 0x80000000u;
    if (insn & 0x01000000u) base |= 0x01000000u;
    *slot = base | ((((u32)(delta >> 2)) & 0x7ffffu) << 5) | (insn & 0x1fu);
    return true;
}

static bool rz_emit_tbz_tbnz(u32 *slot, u32 insn, unsigned long from,
                             unsigned long to) {
    s64 delta = (s64)to - (s64)from;

    if (delta & 3) return false;
    if (delta < -(1LL << 15) || delta >= (1LL << 15)) return false;

    *slot = 0x36000000u | (insn & 0x80000000u) | (insn & 0x01000000u) |
            (insn & 0x00f80000u) | ((((u32)(delta >> 2)) & 0x3fffu) << 5) |
            (insn & 0x1fu);
    return true;
}

static bool rz_emit_bcond(u32 *slot, u32 insn, unsigned long from,
                          unsigned long to) {
    s64 delta = (s64)to - (s64)from;

    if (delta & 3) return false;
    if (delta < -(1LL << 20) || delta >= (1LL << 20)) return false;

    *slot = 0x54000000u | ((((u32)(delta >> 2)) & 0x7ffffu) << 5) |
            (insn & 0xfu);
    return true;
}

static unsigned long rz_cond_target(unsigned long pc, u32 insn) {
    s64 offset;

    if (rz_is_cbz_cbnz(insn) || rz_is_bcond(insn)) {
        offset = sign_extend64((insn >> 5) & 0x7ffffu, 18) << 2;
        return pc + offset;
    }
    offset = sign_extend64((insn >> 5) & 0x3fffu, 13) << 2;
    return pc + offset;
}

static bool rz_cond_target_safe(unsigned long pc, u32 insn,
                                unsigned long patch_bytes) {
    unsigned long target;

    if (!rz_is_cond_branch(insn)) return true;
    target = rz_cond_target(pc, insn);
    return target < pc || target >= pc + patch_bytes;
}

struct rz_patch_info {
    void *dst;
    const u32 *insns;
    const u32 *rollback;
    int count;
    atomic_t cpu_count;
    int ret;
};

static int rz_patch_cb(void *data) {
    struct rz_patch_info *info = data;
    int i;

    if (atomic_inc_return(&info->cpu_count) == (int)num_online_cpus()) {
        int ret = 0;

        for (i = 0; i < info->count; i++) {
            ret = rz_call_patch_text_nosync((char *)info->dst + i * 4,
                                            info->insns[i]);
            if (ret) {
                int j;

                if (info->rollback) {
                    for (j = 0; j < i; j++)
                        rz_call_patch_text_nosync((char *)info->dst + j * 4,
                                                  info->rollback[j]);
                }
                break;
            }
        }
        info->ret = ret;
        smp_wmb();
        atomic_inc(&info->cpu_count);
    } else {
        while (atomic_read(&info->cpu_count) <= (int)num_online_cpus())
            cpu_relax();
        isb();
    }
    return 0;
}

static int rz_write_insns(void *dst, const u32 *insns, const u32 *rollback,
                          int count) {
    struct rz_patch_info info = {
        .dst = dst,
        .insns = insns,
        .rollback = rollback,
        .count = count,
        .cpu_count = ATOMIC_INIT(0),
        .ret = 0,
    };
    int ret;

    ret = rz_compat_stop_machine(rz_patch_cb, &info, cpu_online_mask);
    if (!ret) ret = info.ret;
    if (ret)
        rz_pr_err("rezygisk_mnt_guard: stop_machine patch failed: %d\n", ret);
    return ret;
}

static bool rz_verify_patched_insns(const void *addr, const u32 *expected,
                                    size_t words) {
    u32 readback[4];

    if (words == 0 || words > ARRAY_SIZE(readback)) return false;
    if (rz_compat_copy_from_kernel_nofault(readback, addr, words * sizeof(u32)))
        return false;
    return memcmp(readback, expected, words * sizeof(u32)) == 0;
}

static void rz_free_trampoline_pages(void *code) {
    if (!code) return;
    /* Drop execute permission before restoring RW, resetting linear-map RO under rodata_full. */
    if (rz_syms.set_memory_nx)
        rz_call_set_memory_nx((unsigned long)code, 1);
    rz_call_set_memory_rw((unsigned long)code, 1);
    rz_call_module_memfree(code);
}

static int rz_build_trampoline_b4(struct rz_inline_hook *h) {
    u32 *code;
    unsigned long code_addr;
    unsigned long flush_len;
    u32 orig0 = h->orig_insns[0];
    int ret;

    if (!rz_cond_target_safe(h->patch_addr, orig0, 4)) return -EINVAL;

    code = rz_call_module_alloc(PAGE_SIZE);
    if (!code) return -ENOMEM;

    code_addr = (unsigned long)code;
    ret = rz_call_set_memory_rw(code_addr, 1);
    if (ret) goto err_free;

    /* BTI C landing pad at trampoline entry. */
    code[0] = RZ_ARM64_BTI_C;

    if (rz_is_cond_branch(orig0)) {
        unsigned long target = rz_cond_target(h->patch_addr, orig0);
        bool ok;

        if (rz_is_cbz_cbnz(orig0))
            ok = rz_emit_cbz_cbnz(&code[1], orig0, code_addr + 4,
                                  code_addr + 12);
        else if (rz_is_tbz_tbnz(orig0))
            ok = rz_emit_tbz_tbnz(&code[1], orig0, code_addr + 4,
                                  code_addr + 12);
        else
            ok = rz_emit_bcond(&code[1], orig0, code_addr + 4,
                               code_addr + 12);

        if (!ok ||
            !rz_emit_branch(&code[2], code_addr + 8, h->patch_addr + 4) ||
            !rz_emit_branch(&code[3], code_addr + 12, target)) {
            ret = -ERANGE;
            goto err_free;
        }
        flush_len = 16;
    } else {
        code[1] = orig0;
        if (!rz_emit_branch(&code[2], code_addr + 8, h->patch_addr + 4)) {
            ret = -ERANGE;
            goto err_free;
        }
        flush_len = 12;
    }

    ret = rz_call_set_memory_ro(code_addr, 1);
    if (ret) goto err_free;
    ret = rz_call_set_memory_x(code_addr, 1);
    if (ret) goto err_free;

    rz_call_dcache_flush(code_addr, code_addr + flush_len);
    rz_call_icache_flush(code_addr, code_addr + flush_len);
    isb();

    h->trampoline = code;
    return 0;

err_free:
    rz_free_trampoline_pages(code);
    return ret;
}

static int rz_pick_b16_scratch_reg(const struct rz_inline_hook *h) {
    bool x16_busy = false;
    bool x17_busy = false;
    int i;

    for (i = 0; i < 4; i++) {
        if (rz_insn_may_write_reg(h->orig_insns[i], 16)) x16_busy = true;
        if (rz_insn_may_write_reg(h->orig_insns[i], 17)) x17_busy = true;
    }
    if (!x16_busy) return 16;
    if (!x17_busy) return 17;
    return -1;
}

static int rz_build_trampoline_b16(struct rz_inline_hook *h, int *scratch_reg) {
    u32 *code;
    unsigned long code_addr;
    u64 target;
    u32 ldr_insn;
    u32 ret_insn;
    bool conditional;
    unsigned long flush_len;
    int reg;
    int ret;

    if (!rz_cond_target_safe(h->patch_addr, h->orig_insns[0], 16))
        return -EINVAL;

    reg = rz_pick_b16_scratch_reg(h);
    if (reg < 0) return -EINVAL;
    *scratch_reg = reg;

    ldr_insn = 0x58000040u | (u32)reg;
    ret_insn = 0xd65f0000u | ((u32)reg << 5);

    code = rz_call_module_alloc(PAGE_SIZE);
    if (!code) return -ENOMEM;

    code_addr = (unsigned long)code;
    ret = rz_call_set_memory_rw(code_addr, 1);
    if (ret) goto err_free;

    conditional = rz_is_cond_branch(h->orig_insns[0]);
    code[0] = RZ_ARM64_BTI_C;

    if (conditional) {
        bool ok;

        if (rz_is_cbz_cbnz(h->orig_insns[0]))
            ok = rz_emit_cbz_cbnz(&code[1], h->orig_insns[0], code_addr + 4,
                                  code_addr + 40);
        else if (rz_is_tbz_tbnz(h->orig_insns[0]))
            ok = rz_emit_tbz_tbnz(&code[1], h->orig_insns[0], code_addr + 4,
                                  code_addr + 40);
        else
            ok = rz_emit_bcond(&code[1], h->orig_insns[0], code_addr + 4,
                               code_addr + 40);
        if (!ok) {
            ret = -ERANGE;
            goto err_free;
        }
    } else {
        code[1] = h->orig_insns[0];
    }

    code[2] = h->orig_insns[1];
    code[3] = h->orig_insns[2];
    code[4] = h->orig_insns[3];
    code[5] = RZ_ARM64_NOP;
    code[6] = ldr_insn;
    code[7] = ret_insn;
    target = (u64)(h->patch_addr + 16);
    memcpy(&code[8], &target, sizeof(target));
    flush_len = 40;

    if (conditional) {
        code[10] = ldr_insn;
        code[11] = ret_insn;
        target = (u64)rz_cond_target(h->patch_addr, h->orig_insns[0]);
        memcpy(&code[12], &target, sizeof(target));
        flush_len = 56;
    }

    ret = rz_call_set_memory_ro(code_addr, 1);
    if (ret) goto err_free;
    ret = rz_call_set_memory_x(code_addr, 1);
    if (ret) goto err_free;

    rz_call_dcache_flush(code_addr, code_addr + flush_len);
    rz_call_icache_flush(code_addr, code_addr + flush_len);
    isb();

    h->trampoline = code;
    return 0;

err_free:
    rz_free_trampoline_pages(code);
    return ret;
}

static int rz_install_inline_hook(struct rz_inline_hook *h,
                                  unsigned long func_addr, void *hook_fn) {
    u32 first_word = 0;
    bool b4_possible;
    bool b16_possible = true;
    u64 target;
    int i;
    int ret;

    h->func_addr = func_addr;
    h->hook_fn = hook_fn;
    h->patch_mode = "none";
    h->patch_words = 0;
    h->patched = false;

    if (rz_compat_copy_from_kernel_nofault(&first_word, (void *)func_addr,
                                           sizeof(first_word))) {
        rz_pr_err("rezygisk_mnt_guard: cannot read %s entry\n", h->label);
        return -EFAULT;
    }

    /* Preserve initial BTI C at +0 and patch at +4 to keep indirect calls valid. */
    h->entry_offset = (first_word == RZ_ARM64_BTI_C) ? 4 : 0;
    h->patch_addr = func_addr + h->entry_offset;

    if (rz_compat_copy_from_kernel_nofault(h->orig_insns, (void *)h->patch_addr,
                                           sizeof(h->orig_insns))) {
        rz_pr_err("rezygisk_mnt_guard: cannot read %s prologue\n", h->label);
        return -EFAULT;
    }

    b4_possible = (rz_is_cond_branch(h->orig_insns[0]) ||
                   rz_is_safe_first_insn(h->orig_insns[0])) &&
                  rz_cond_target_safe(h->patch_addr, h->orig_insns[0], 4) &&
                  rz_emit_branch(&h->patch_insns[0], h->patch_addr,
                                 (unsigned long)hook_fn);

    if (rz_is_cond_branch(h->orig_insns[0])) {
        if (!rz_cond_target_safe(h->patch_addr, h->orig_insns[0], 16))
            b16_possible = false;
        for (i = 1; i < 4; i++) {
            if (!rz_is_relocatable_insn(h->orig_insns[i]))
                b16_possible = false;
        }
    } else {
        for (i = 0; i < 4; i++) {
            if (!rz_is_relocatable_insn(h->orig_insns[i]))
                b16_possible = false;
        }
    }
    if (rz_pick_b16_scratch_reg(h) < 0) b16_possible = false;

    if (!b4_possible && !b16_possible) {
        rz_pr_err("rezygisk_mnt_guard: no safe hook form for %s\n", h->label);
        return -EINVAL;
    }

    if (!rz_force_b16 && b4_possible) {
        ret = rz_build_trampoline_b4(h);
        if (!ret) {
            h->patch_words = RZ_PATCH_B4;
            h->patch_mode = h->entry_offset ? "b+bti" : "b";
            ret = rz_write_insns((void *)h->patch_addr, h->patch_insns,
                                 h->orig_insns, h->patch_words);
            if (ret || !rz_verify_patched_insns((void *)h->patch_addr,
                                                h->patch_insns,
                                                h->patch_words)) {
                if (!ret) {
                    rz_write_insns((void *)h->patch_addr, h->orig_insns,
                                   h->patch_insns, h->patch_words);
                    ret = -EFAULT;
                }
                rz_free_trampoline_pages(h->trampoline);
                h->trampoline = NULL;
                return ret;
            }
            h->patched = true;
            return 0;
        }
        if (!b16_possible) return ret;
    }

    if (!b16_possible) return -EINVAL;

    {
        int scratch_reg = 16;

        ret = rz_build_trampoline_b16(h, &scratch_reg);
        if (ret) return ret;

        /* Keep patch-site scratch register aligned with trampoline (BTI-C allows x16/x17). */
        h->patch_insns[0] = 0x58000040u | (u32)scratch_reg;        /* ldr xN, #8 */
        h->patch_insns[1] = 0xd61f0000u | ((u32)scratch_reg << 5); /* br xN */
    }
    target = (u64)hook_fn;
    memcpy(&h->patch_insns[2], &target, sizeof(target));
    h->patch_words = RZ_PATCH_LDR16;
    h->patch_mode = h->entry_offset ? "ldr+bti" : "ldr";

    ret = rz_write_insns((void *)h->patch_addr, h->patch_insns, h->orig_insns,
                         h->patch_words);
    if (ret || !rz_verify_patched_insns((void *)h->patch_addr, h->patch_insns,
                                        h->patch_words)) {
        if (!ret) {
            rz_write_insns((void *)h->patch_addr, h->orig_insns,
                           h->patch_insns, h->patch_words);
            ret = -EFAULT;
        }
        rz_free_trampoline_pages(h->trampoline);
        h->trampoline = NULL;
        return ret;
    }

    h->patched = true;
    return 0;
}

static int rz_restore_inline_hook(struct rz_inline_hook *h) {
    int ret;

    if (!h->patched) return 0;
    ret = rz_write_insns((void *)h->patch_addr, h->orig_insns, NULL,
                         h->patch_words);
    if (ret) return ret;
    h->patched = false;
    return 0;
}

static void rz_free_inline_hook(struct rz_inline_hook *h) {
    if (h->trampoline) {
        rz_free_trampoline_pages(h->trampoline);
        h->trampoline = NULL;
    }
}

/* ---- Mount namespace normalization and module mount filtering ---- */

static bool rz_starts_with(const char *value, const char *prefix) {
    size_t len;

    if (!value || !prefix) return false;
    len = strlen(prefix);
    return strncmp(value, prefix, len) == 0;
}

static void rz_note_guard_ns(u32 elapsed_us) {
    unsigned int bucket = RZ_LATENCY_BUCKETS - 1;
    unsigned int i;

    atomic64_inc(&rz_guard_ns);
    atomic64_add(elapsed_us, &rz_guard_ns_total_us);
    for (;;) {
        s64 old = atomic64_read(&rz_guard_ns_max_us);

        if (elapsed_us <= old ||
            atomic64_cmpxchg(&rz_guard_ns_max_us, old, elapsed_us) == old)
            break;
    }
    for (i = 0; i < RZ_LATENCY_BUCKETS; i++) {
        if (elapsed_us <= rz_latency_upper_us[i]) {
            bucket = i;
            break;
        }
    }
    atomic64_inc(&rz_guard_ns_hist[bucket]);

    atomic_set(&rz_last_guard_pid, current->pid);
    atomic_set(&rz_last_guard_us, (int)min_t(u32, elapsed_us, (u32)INT_MAX));
}

static bool rz_source_is_module(const char *source) {
    if (!*rz_root_manager || !source) return false;
    return !strcasecmp(source, rz_root_manager);
}

static void rz_cache_ksu_source(const char *source) {
    unsigned long flags;

    if (!source || !*source) return;
    spin_lock_irqsave(&rz_ksu_source_lock, flags);
    if (strcmp(rz_ksu_source_cache, source))
        strscpy(rz_ksu_source_cache, source, sizeof(rz_ksu_source_cache));
    spin_unlock_irqrestore(&rz_ksu_source_lock, flags);
}

static bool rz_dentry_under_name(const struct dentry *dentry, const char *name,
                                 const char *parent_name) {
    const struct dentry *cur;
    bool matched = false;
    unsigned int depth = 0;

    if (!dentry) return false;
    rcu_read_lock();
    cur = dentry;
    while (cur && depth < RZ_MAX_DENTRY_DEPTH) {
        const struct dentry *parent = READ_ONCE(cur->d_parent);
        const char *cur_name = READ_ONCE(cur->d_name.name);

        if (cur_name && !strcmp(cur_name, name)) {
            if (!parent_name) {
                matched = true;
                break;
            }
            if (parent && parent != cur) {
                const char *p_name = READ_ONCE(parent->d_name.name);

                if (p_name && !strcmp(p_name, parent_name)) {
                    matched = true;
                    break;
                }
            }
        }
        if (!parent || parent == cur) break;
        cur = parent;
        depth++;
    }
    rcu_read_unlock();
    return matched;
}

static bool rz_mountpoint_names_modules(const struct mount *mnt) {
    return rz_dentry_under_name(READ_ONCE(mnt->mnt_mountpoint), "modules",
                                NULL);
}

/* Single-pass candidate collector using stack buffer first and lazy path alloc. */

static bool rz_is_stacked_root_mount(struct mount *root, struct mount *target) {
    struct mount *cur = root;
    unsigned int depth = 0;

    while (cur && depth < 16) {
        struct mount *child;
        struct mount *next = NULL;

        if (cur == target) return true;
        list_for_each_entry(child, &cur->mnt_mounts, mnt_child) {
            if (child->mnt_mountpoint == cur->mnt.mnt_root) next = child;
        }
        cur = next;
        depth++;
    }
    return false;
}

static struct mount *rz_top_stacked_root(struct mount *root) {
    struct mount *cur = root;
    unsigned int depth = 0;

    while (cur && depth < 16) {
        struct mount *child;
        struct mount *next = NULL;

        list_for_each_entry(child, &cur->mnt_mounts, mnt_child) {
            if (child->mnt_mountpoint == cur->mnt.mnt_root) {
                next = child;
                break;
            }
        }
        if (!next) break;
        cur = next;
        depth++;
    }
    return cur;
}

static bool rz_root_chain_is_shared(struct mount *root) {
    struct mount *cur = root;
    unsigned int depth = 0;

    while (cur && depth < 16) {
        struct mount *child;
        struct mount *next = NULL;

        if ((cur->mnt.mnt_flags & MNT_SHARED) || cur->mnt_master) return true;
        list_for_each_entry(child, &cur->mnt_mounts, mnt_child) {
            if (child->mnt_mountpoint == cur->mnt.mnt_root) next = child;
        }
        cur = next;
        depth++;
    }
    return false;
}

static unsigned int rz_mount_depth(struct mount *mnt) {
    unsigned int depth = 0;

    while (mnt && mnt->mnt_parent != mnt && depth < 4096) {
        mnt = mnt->mnt_parent;
        depth++;
    }
    return depth;
}

static void rz_cand_sift_down(struct mount **candidates, unsigned int *depths,
                              unsigned int start, unsigned int end) {
    unsigned int root = start;

    /* Min-heap property puts the smallest depth at root so extraction builds descending order. */
    while (root * 2 + 1 < end) {
        unsigned int child = root * 2 + 1;
        unsigned int swap_idx = root;

        if (depths[swap_idx] > depths[child]) swap_idx = child;
        if (child + 1 < end && depths[swap_idx] > depths[child + 1])
            swap_idx = child + 1;
        if (swap_idx == root) return;

        swap(depths[root], depths[swap_idx]);
        swap(candidates[root], candidates[swap_idx]);
        root = swap_idx;
    }
}

static void rz_sort_candidates(struct mount **candidates, unsigned int count) {
    unsigned int stack_depths[64];
    unsigned int *depths = stack_depths;
    unsigned int i;

    if (count < 2) return;

    if (count > ARRAY_SIZE(stack_depths)) {
        depths = kmalloc_array(count, sizeof(*depths), GFP_ATOMIC);
        if (!depths) {
            /* Fallback O(n^2) depth check only under extreme atomic OOM. */
            for (i = 1; i < count; i++) {
                struct mount *key = candidates[i];
                unsigned int key_depth = rz_mount_depth(key);
                unsigned int j = i;

                while (j > 0 && rz_mount_depth(candidates[j - 1]) < key_depth) {
                    candidates[j] = candidates[j - 1];
                    j--;
                }
                candidates[j] = key;
            }
            return;
        }
    }

    for (i = 0; i < count; i++) depths[i] = rz_mount_depth(candidates[i]);

    for (i = count / 2; i > 0; i--)
        rz_cand_sift_down(candidates, depths, i - 1, count);

    for (i = count - 1; i > 0; i--) {
        swap(depths[0], depths[i]);
        swap(candidates[0], candidates[i]);
        rz_cand_sift_down(candidates, depths, 0, i);
    }

    if (depths != stack_depths) kfree(depths);
}

static bool rz_subtree_has_locked(struct mount *root) {
    struct mount *p = root;
    unsigned int visited = 0;

    while (p && visited < 4096) {
        if (p->mnt.mnt_flags & MNT_LOCKED) return true;
        visited++;

        if (!list_empty(&p->mnt_mounts)) {
            p = list_first_entry(&p->mnt_mounts, struct mount, mnt_child);
            continue;
        }

        while (p != root) {
            struct mount *parent = p->mnt_parent;

            if (p->mnt_child.next != &parent->mnt_mounts) {
                p = list_next_entry(p, mnt_child);
                break;
            }
            p = parent;
        }
        if (p == root) break;
    }
    return false;
}

static char *rz_ensure_path_buf(char **path_buf) {
    if (!*path_buf) *path_buf = kmalloc(PATH_MAX, GFP_KERNEL);
    return *path_buf;
}

static unsigned int rz_collect_candidates(struct mnt_namespace *ns,
                                          struct mount **candidates,
                                          unsigned int capacity,
                                          char **path_buf,
                                          bool *truncated) {
    struct mount *root = ns->root;
    struct mount *mnt;
    char small_buf[256];
    char cached_ksu[64];
    unsigned long flags;
    unsigned long scanned = 0;
    int ksu_state;
    unsigned int count = 0;
    bool track_stats = READ_ONCE(rz_guard_stats);

    *truncated = false;
    if (!root) return 0;

    ksu_state = atomic_read(&rz_ksu_source_state);
    if (ksu_state == RZ_KSU_SOURCE_PRESENT) {
        spin_lock_irqsave(&rz_ksu_source_lock, flags);
        strscpy(cached_ksu, rz_ksu_source_cache, sizeof(cached_ksu));
        spin_unlock_irqrestore(&rz_ksu_source_lock, flags);
    } else {
        cached_ksu[0] = '\0';
    }

    list_for_each_entry(mnt, &ns->list, mnt_list) {
        const char *source = mnt->mnt_devname;
        bool matched = false;

        scanned++;
        if (mnt->mnt_parent == mnt || rz_is_stacked_root_mount(root, mnt))
            continue;

        if (rz_source_is_module(source)) {
            matched = true;
        } else if (cached_ksu[0] && source && !strcmp(source, cached_ksu)) {
            matched = true;
        } else if (ksu_state == RZ_KSU_SOURCE_UNKNOWN && source &&
                   rz_starts_with(source, "/dev/block/loop")) {
            struct path path = {
                .mnt = &mnt->mnt,
                .dentry = mnt->mnt.mnt_root,
            };
            char *name = rz_format_mount_path(&path, small_buf, sizeof(small_buf));

            if (PTR_ERR(name) == -ENAMETOOLONG) {
                char *big = rz_ensure_path_buf(path_buf);

                if (big) name = rz_format_mount_path(&path, big, PATH_MAX);
            }
            if (!IS_ERR(name) && !strcmp(name, "/data/adb/modules")) {
                rz_cache_ksu_source(source);
                atomic_set(&rz_ksu_source_state, RZ_KSU_SOURCE_PRESENT);
                strscpy(cached_ksu, source, sizeof(cached_ksu));
                ksu_state = RZ_KSU_SOURCE_PRESENT;
                matched = true;
            }
        }

        if (!matched && mnt->mnt.mnt_sb &&
            mnt->mnt.mnt_root != mnt->mnt.mnt_sb->s_root &&
            rz_dentry_under_name(mnt->mnt.mnt_root, "modules", "adb")) {
            char *rp = rz_compat_dentry_path_raw(mnt->mnt.mnt_root, small_buf,
                                                 sizeof(small_buf));

            if (PTR_ERR(rp) == -ENAMETOOLONG) {
                char *big = rz_ensure_path_buf(path_buf);

                if (big)
                    rp = rz_compat_dentry_path_raw(mnt->mnt.mnt_root, big,
                                                   PATH_MAX);
            }
            if (IS_ERR(rp)) {
                atomic64_inc(&rz_dpath_failures);
            } else if (rz_starts_with(rp, "/adb/modules")) {
                matched = true;
            }
        }

        if (!matched && READ_ONCE(rz_hide_cacerts) && mnt->mnt.mnt_sb &&
            mnt->mnt.mnt_sb->s_type && mnt->mnt.mnt_sb->s_type->name &&
            !strcmp(mnt->mnt.mnt_sb->s_type->name, "tmpfs") &&
            rz_dentry_under_name(READ_ONCE(mnt->mnt_mountpoint), "cacerts",
                                 NULL)) {
            struct path mount_path_obj = {
                .mnt = &mnt->mnt,
                .dentry = mnt->mnt.mnt_root,
            };
            char *mp = rz_format_mount_path(&mount_path_obj, small_buf,
                                            sizeof(small_buf));

            if (PTR_ERR(mp) == -ENAMETOOLONG) {
                char *big = rz_ensure_path_buf(path_buf);

                if (big)
                    mp = rz_format_mount_path(&mount_path_obj, big, PATH_MAX);
            }
            if (!IS_ERR(mp) &&
                (!strcmp(mp, "/apex/com.android.conscrypt/cacerts") ||
                 !strcmp(mp, "/system/etc/security/cacerts") ||
                 rz_starts_with(mp, "/apex/com.android.conscrypt@"))) {
                matched = true;
            }
        }

        if (!matched && rz_mountpoint_names_modules(mnt)) {
            struct path mount_path_obj = {
                .mnt = &mnt->mnt,
                .dentry = mnt->mnt.mnt_root,
            };
            char *mp = rz_format_mount_path(&mount_path_obj, small_buf,
                                            sizeof(small_buf));

            if (PTR_ERR(mp) == -ENAMETOOLONG) {
                char *big = rz_ensure_path_buf(path_buf);

                if (big)
                    mp = rz_format_mount_path(&mount_path_obj, big, PATH_MAX);
            }
            if (IS_ERR(mp)) {
                atomic64_inc(&rz_dpath_failures);
                continue;
            }
            if (rz_starts_with(mp, "/data/adb/modules")) matched = true;
        }

        if (!matched) continue;

        if (count == capacity) {
            atomic64_inc(&rz_unmount_overflow);
            *truncated = true;
            break;
        }
        candidates[count++] = mnt;
    }

    if (track_stats) {
        atomic64_add(scanned, &rz_scanned_mounts);
        atomic64_add(count, &rz_candidate_mounts);
    }
    return count;
}

static unsigned int rz_privatize_and_filter(struct mnt_namespace *ns,
                                            struct mount **candidates,
                                            unsigned int count,
                                            bool privatize,
                                            bool privatize_candidates,
                                            bool *root_shared,
                                            bool *had_transient_skip,
                                            int *out_cacerts_gids,
                                            unsigned int *out_cacerts_count,
                                            unsigned int max_cacerts_gids) {
    struct mount *root = ns->root;
    struct mount *mnt;
    unsigned int written = 0;
    unsigned long privatized = 0;
    unsigned int i;

    *root_shared = false;
    if (had_transient_skip) *had_transient_skip = false;
    if (!root) return 0;

    write_seqlock(rz_syms.mount_lock);

    *root_shared = rz_root_chain_is_shared(root);
    WRITE_ONCE(rz_last_root_shared, *root_shared);

    if (privatize) {
        list_for_each_entry(mnt, &ns->list, mnt_list) {
            if (rz_is_stacked_root_mount(root, mnt)) continue;

            if (mnt->mnt.mnt_flags & MNT_SHARED) {
                rz_call_change_mnt_propagation(mnt, MS_SLAVE);
                privatized++;
            }
            if (mnt->mnt.mnt_flags & MNT_SHARED)
                atomic64_inc(&rz_residual);
        }
    }

    for (i = 0; i < count; i++) {
        mnt = candidates[i];
        if (!mnt || mnt->mnt_ns != ns || (mnt->mnt.mnt_flags & MNT_UMOUNT))
            continue;
        if (rz_subtree_has_locked(mnt)) {
            atomic64_inc(&rz_unmount_locked_skips);
            if (had_transient_skip) *had_transient_skip = true;
            continue;
        }
        {
            int saved_gid = 0;
            bool is_cacerts_tmpfs = false;

            if (READ_ONCE(rz_hide_cacerts) && mnt->mnt.mnt_sb &&
                mnt->mnt.mnt_sb->s_type && mnt->mnt.mnt_sb->s_type->name &&
                !strcmp(mnt->mnt.mnt_sb->s_type->name, "tmpfs") &&
                rz_dentry_under_name(READ_ONCE(mnt->mnt_mountpoint), "cacerts",
                                     NULL)) {
                is_cacerts_tmpfs = true;
                saved_gid = mnt->mnt_master
                                ? mnt->mnt_master->mnt_group_id
                                : mnt->mnt_group_id;
            }
            if ((privatize || privatize_candidates) &&
                ((mnt->mnt.mnt_flags & MNT_SHARED) || mnt->mnt_master)) {
                rz_call_change_mnt_propagation(mnt, MS_PRIVATE);
            }
            if ((mnt->mnt.mnt_flags & MNT_SHARED) || mnt->mnt_master) {
                atomic64_inc(&rz_unmount_shared_skips);
                if (had_transient_skip) *had_transient_skip = true;
                continue;
            }
            if (is_cacerts_tmpfs && saved_gid > 1 && out_cacerts_gids &&
                out_cacerts_count && *out_cacerts_count < max_cacerts_gids) {
                out_cacerts_gids[(*out_cacerts_count)++] = saved_gid;
            }
        }
        candidates[written++] = mnt;
    }

    write_sequnlock(rz_syms.mount_lock);
    if (privatized) atomic64_add(privatized, &rz_privatized);
    return written;
}

static int rz_apply_guard_locked(struct mnt_namespace *ns, char *path_buf,
                                 bool *normalized, bool *deterministic_skip,
                                 bool do_privatize, bool do_unmount,
                                 bool record_gaps, bool *out_removed) {
    struct mount *stack_cands[64];
    struct mount **heap_cands = NULL;
    struct mount **candidates = stack_cands;
    char *local_path_buf = path_buf;
    unsigned int capacity = ARRAY_SIZE(stack_cands);
    unsigned int count;
    unsigned int i;
    unsigned int pass;
    u64 start_ns;
    bool root_shared = false;
    bool completed = false;
    bool truncated = false;
    bool any_removed = false;
    int ret = 0;

    if (out_removed) *out_removed = false;

    if (deterministic_skip) *deterministic_skip = false;
    if (!ns->root) {
        *normalized = true;
        return 0;
    }

    start_ns = READ_ONCE(rz_guard_stats) ? ktime_get_ns() : 0;

    if (!do_unmount) {
        bool ignored_root_shared = false;

        atomic64_inc(&rz_guarded_namespaces);
        if (do_privatize)
            rz_privatize_and_filter(ns, NULL, 0, true, false,
                                    &ignored_root_shared, NULL, NULL, NULL, 0);
        *normalized = true;
        if (start_ns)
            rz_note_guard_ns((u32)div_u64(ktime_get_ns() - start_ns,
                                          NSEC_PER_USEC));
        return 0;
    }

    atomic64_inc(&rz_guarded_namespaces);

    for (pass = 0; pass < RZ_UNMOUNT_PASSES; pass++) {
        unsigned int before_mounts;
        unsigned int after_mounts;

        count = rz_collect_candidates(ns, candidates, capacity, &local_path_buf,
                                      &truncated);
        if (truncated && candidates == stack_cands) {
            unsigned int heap_cap =
                min_t(unsigned int, ns->mounts + 1, RZ_MAX_CANDIDATES);

            if (heap_cap > capacity) {
                heap_cands = kcalloc(heap_cap, sizeof(*heap_cands), GFP_NOWAIT);
                if (!heap_cands)
                    heap_cands = kcalloc(heap_cap, sizeof(*heap_cands), GFP_NOFS);
                if (heap_cands) {
                    candidates = heap_cands;
                    capacity = heap_cap;
                    count = rz_collect_candidates(ns, candidates, capacity,
                                                  &local_path_buf, &truncated);
                }
            }
        }

        if (!count) {
            if (pass == 0) {
                bool ignored_root_shared = false;

                atomic64_inc(&rz_skipped_no_candidates);
                if (do_privatize)
                    rz_privatize_and_filter(ns, NULL, 0, true, false,
                                            &ignored_root_shared, NULL, NULL,
                                            NULL, 0);
            }
            completed = true;
            break;
        }

        {
            bool transient_skip = false;
            int cacerts_gids[RZ_MAX_GAP_IDS];
            unsigned int cacerts_gid_cnt = 0;

            count = rz_privatize_and_filter(
                ns, candidates, count, do_privatize && pass == 0, !do_privatize,
                &root_shared, &transient_skip, cacerts_gids, &cacerts_gid_cnt,
                ARRAY_SIZE(cacerts_gids));
            if (!count) {
                if (!transient_skip) completed = true;
                break;
            }

            if (READ_ONCE(rz_require_private_root) && root_shared) {
                atomic64_add(count, &rz_unmount_root_skips);
                if (deterministic_skip) *deterministic_skip = true;
                break;
            }

            rz_sort_candidates(candidates, count);
            before_mounts = ns->mounts;
            write_seqlock(rz_syms.mount_lock);
            for (i = 0; i < count; i++) {
                struct mount *m = candidates[i];

                if (!m || m->mnt_ns != ns || (m->mnt.mnt_flags & MNT_UMOUNT))
                    continue;
                rz_call_umount_tree(m, 0);
            }
            write_sequnlock(rz_syms.mount_lock);
            after_mounts = ns->mounts;

            rz_call_namespace_unlock();
            if (before_mounts > after_mounts) {
                atomic64_add(before_mounts - after_mounts, &rz_mounts_removed);
                any_removed = true;
            }
            atomic64_inc(&rz_unmount_passes);

            down_write(rz_syms.namespace_sem);
            if (record_gaps && before_mounts > after_mounts &&
                cacerts_gid_cnt > 0 && READ_ONCE(rz_mountinfo_remap) &&
                READ_ONCE(rz_gap_record_enabled)) {
                int missing_gids[RZ_MAX_GAP_IDS];
                unsigned int missing_cnt;

                missing_cnt = rz_collect_missing_gap_ids_locked(
                    ns, cacerts_gids, cacerts_gid_cnt, missing_gids);
                if (missing_cnt > 0)
                    rz_record_gap_ids_batch(ns, missing_gids, missing_cnt);
            }
            if (!truncated) {
                if (!transient_skip) completed = true;
                break;
            }
        }
    }

    if (completed && !truncated) *normalized = true;
    if (out_removed) *out_removed = any_removed;

    if (local_path_buf != path_buf) kfree(local_path_buf);
    kfree(heap_cands);
    if (start_ns)
        rz_note_guard_ns((u32)div_u64(ktime_get_ns() - start_ns, NSEC_PER_USEC));
    return ret;
}

static bool rz_ns_has_user_storage_locked(struct mnt_namespace *ns, char *buf) {
    struct mount *m;

    list_for_each_entry(m, &ns->list, mnt_list) {
        struct path path = {
            .mnt = &m->mnt,
            .dentry = m->mnt.mnt_root,
        };
        const char *source = m->mnt_devname;
        char *name;

        if (!path.dentry) continue;
        if (source && *source && !rz_starts_with(source, "tmpfs") &&
            !rz_starts_with(source, "sdcardfs") &&
            !rz_starts_with(source, "fuse") &&
            !rz_starts_with(source, "/dev/fuse") &&
            !rz_starts_with(source, "/data/media") &&
            !rz_starts_with(source, "overlay") &&
            !rz_starts_with(source, "/dev/block/"))
            continue;
        name = rz_format_mount_path(&path, buf, PATH_MAX);
        if (IS_ERR(name)) continue;

        if (rz_starts_with(name, "/mnt/user/") ||
            rz_starts_with(name, "/mnt/pass_through/") ||
            !strcmp(name, "/storage/emulated") ||
            !strcmp(name, "/storage/self/primary"))
            return true;
    }
    return false;
}

static void rz_queue_pending_ns(struct mnt_namespace *ns) {
    struct rz_pending_ns *pending;
    unsigned long flags;

    if (!READ_ONCE(rz_pending_work_ready)) return;

    if ((u64)atomic64_read(&rz_pending_namespaces) >= RZ_MAX_PENDING_NS) {
        atomic64_inc(&rz_pending_overflow);
        return;
    }

    pending = kzalloc(sizeof(*pending), GFP_KERNEL);
    if (!pending) {
        atomic64_inc(&rz_normalize_failures);
        rz_record_error(-ENOMEM);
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
        rz_call_put_mnt_ns(ns);
        kfree(pending);
        return;
    }
    list_add_tail(&pending->node, &rz_pending_list);
    atomic64_inc(&rz_pending_namespaces);
    spin_unlock_irqrestore(&rz_pending_lock, flags);

    schedule_delayed_work(&rz_pending_work, HZ);
}

static void rz_normalize_mnt_ns(struct mnt_namespace *ns) {
    bool has_storage;
    bool normalized = false;
    bool do_unmount = (rz_unmount_mode == RZ_UMOUNT_COPY_MNT_NS);
    char *path_buf;
    int ret;

    path_buf = kmalloc(PATH_MAX * 2, GFP_KERNEL);
    if (!path_buf) {
        atomic64_inc(&rz_normalize_failures);
        rz_record_error(-ENOMEM);
        return;
    }

    down_read(rz_syms.namespace_sem);
    has_storage = rz_ns_has_user_storage_locked(ns, path_buf);
    up_read(rz_syms.namespace_sem);

    if (!has_storage) {
        kfree(path_buf);
        atomic64_inc(&rz_skipped_no_storage);
        rz_queue_pending_ns(ns);
        return;
    }

    {
        bool deterministic_skip = false;

        down_write(rz_syms.namespace_sem);
        ret = rz_apply_guard_locked(ns, path_buf, &normalized,
                                    &deterministic_skip, true, do_unmount,
                                    true, NULL);
        up_write(rz_syms.namespace_sem);

        kfree(path_buf);
        if (ret) {
            atomic64_inc(&rz_normalize_failures);
            if (do_unmount) atomic64_inc(&rz_unmount_failures);
            rz_record_error(ret);
        } else if (!normalized && !deterministic_skip) {
            rz_queue_pending_ns(ns);
        }
    }
}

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
    bool do_unmount = (rz_unmount_mode != RZ_UMOUNT_NONE);
    unsigned long flags;

    (void)work;

    spin_lock_irqsave(&rz_pending_lock, flags);
    list_splice_init(&rz_pending_list, &local);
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
            atomic64_inc(&rz_normalize_failures);
            rz_record_error(-ENOMEM);
            rz_advance_pending_backoff(pending, now, &done);
        } else {
            down_read(rz_syms.namespace_sem);
            has_storage = rz_ns_has_user_storage_locked(pending->ns, path_buf);
            up_read(rz_syms.namespace_sem);

            if (has_storage) {
                int ret;

                down_write(rz_syms.namespace_sem);
                ret = rz_apply_guard_locked(pending->ns, path_buf, &normalized,
                                            &deterministic_skip, true,
                                            do_unmount, true, NULL);
                up_write(rz_syms.namespace_sem);

                if (ret) {
                    atomic64_inc(&rz_normalize_failures);
                    if (do_unmount) atomic64_inc(&rz_unmount_failures);
                    rz_record_error(ret);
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
            rz_call_put_mnt_ns(pending->ns);
            kfree(pending);
        } else {
            unsigned long rem = time_after(pending->next_jiffies, now)
                                    ? (pending->next_jiffies - now)
                                    : HZ;
            if (!has_remaining || rem < next_delay) next_delay = rem;
            has_remaining = true;
        }
    }

    kfree(path_buf);

    spin_lock_irqsave(&rz_pending_lock, flags);
    if (!list_empty(&local)) list_splice_tail(&local, &rz_pending_list);
    has_remaining = !list_empty(&rz_pending_list);
    spin_unlock_irqrestore(&rz_pending_lock, flags);

    if (has_remaining && READ_ONCE(rz_pending_work_ready))
        schedule_delayed_work(&rz_pending_work, next_delay ? next_delay : HZ);
}

static void rz_flush_pending_ns(void) {
    LIST_HEAD(local);
    struct rz_pending_ns *pending, *tmp;
    unsigned long flags;

    spin_lock_irqsave(&rz_pending_lock, flags);
    list_splice_init(&rz_pending_list, &local);
    spin_unlock_irqrestore(&rz_pending_lock, flags);

    list_for_each_entry_safe(pending, tmp, &local, node) {
        rz_call_put_mnt_ns(pending->ns);
        kfree(pending);
    }
    atomic64_set(&rz_pending_namespaces, 0);
}

static bool rz_should_skip_system_daemon(void) {
    struct task_struct *parent;
    bool parent_is_init = false;

    if (!READ_ONCE(rz_skip_system_daemons)) return false;

    rcu_read_lock();
    parent = rcu_dereference(current->real_parent);
    if (parent && parent->tgid == 1) parent_is_init = true;
    rcu_read_unlock();

    if (!parent_is_init) return false;

    return !strcmp(current->comm, "vold") || !strcmp(current->comm, "apexd") ||
           !strcmp(current->comm, "installd") || !strcmp(current->comm, "init") ||
           !strcmp(current->comm, "zygote64") ||
           !strcmp(current->comm, "zygote");
}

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
    if (rz_syms.mnt_alloc_group_id)
        return rz_call_mnt_alloc_group_id(root);
    if (rz_syms.invent_group_ids)
        return rz_call_invent_group_ids(root, false);
    if (rz_syms.mnt_group_ida) {
        id = ida_alloc_min(rz_syms.mnt_group_ida, 1, GFP_KERNEL);
        if (id < 0) return id;
        root->mnt_group_id = id;
        return 0;
    }
    return -EOPNOTSUPP;
}

static struct nsproxy *rz_create_template_nsproxy(
    struct mnt_namespace *clean_ns, struct user_namespace *user_ns) {
    struct nsproxy *nsp;

    if (rz_syms.create_new_namespaces) {
        nsp = rz_call_create_new_namespaces(0, current, user_ns, current->fs);
        if (!IS_ERR_OR_NULL(nsp)) {
            if (nsp->mnt_ns) rz_call_put_mnt_ns(nsp->mnt_ns);
            get_mnt_ns(clean_ns);
            nsp->mnt_ns = clean_ns;
            return nsp;
        }
    }

    if (rz_syms.nsproxy_cachep_ptr && *rz_syms.nsproxy_cachep_ptr &&
        current->nsproxy) {
        struct nsproxy *cur = current->nsproxy;

        nsp = kmem_cache_alloc(*rz_syms.nsproxy_cachep_ptr, GFP_KERNEL);
        if (!nsp) return ERR_PTR(-ENOMEM);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
        refcount_set(&nsp->count, 1);
#else
        atomic_set(&nsp->count, 1);
#endif
        nsp->uts_ns = cur->uts_ns;
        if (nsp->uts_ns) get_uts_ns(nsp->uts_ns);
        nsp->ipc_ns = cur->ipc_ns;
        if (nsp->ipc_ns) get_ipc_ns(nsp->ipc_ns);
        get_mnt_ns(clean_ns);
        nsp->mnt_ns = clean_ns;
        nsp->pid_ns_for_children = cur->pid_ns_for_children;
        if (nsp->pid_ns_for_children) get_pid_ns(nsp->pid_ns_for_children);
        nsp->net_ns = cur->net_ns;
        if (nsp->net_ns) get_net(nsp->net_ns);
        nsp->time_ns = cur->time_ns;
        if (nsp->time_ns) get_time_ns(nsp->time_ns);
        nsp->time_ns_for_children = cur->time_ns_for_children;
        if (nsp->time_ns_for_children) get_time_ns(nsp->time_ns_for_children);
        nsp->cgroup_ns = cur->cgroup_ns;
        if (nsp->cgroup_ns) get_cgroup_ns(nsp->cgroup_ns);
        return nsp;
    }

    return ERR_PTR(-EOPNOTSUPP);
}

static void rz_maybe_create_native_ns(struct mnt_namespace *src_ns,
                                      struct user_namespace *user_ns) {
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

    if (!src_ns || !src_ns->root) return;

    mutex_lock(&rz_native_ns_lock);
    if (rz_native_ns_attempted) {
        mutex_unlock(&rz_native_ns_lock);
        return;
    }
    rz_native_ns_attempted = true;

    filtered_ns = rz_call_orig_copy_mnt_ns(CLONE_NEWNS, src_ns, user_ns, NULL);
    if (IS_ERR_OR_NULL(filtered_ns)) {
        ret = IS_ERR(filtered_ns) ? (int)PTR_ERR(filtered_ns) : -ENOMEM;
        filtered_ns = NULL;
        goto fail;
    }

    down_write(rz_syms.namespace_sem);
    ret = rz_apply_guard_locked(filtered_ns, NULL, &normalized, NULL, true,
                                true, false, NULL);
    up_write(rz_syms.namespace_sem);
    if (ret || !normalized) {
        if (!ret) ret = -EFAULT;
        goto fail;
    }

    clean_ns = rz_call_orig_copy_mnt_ns(CLONE_NEWNS, filtered_ns, user_ns, NULL);
    rz_call_put_mnt_ns(filtered_ns);
    filtered_ns = NULL;
    if (IS_ERR_OR_NULL(clean_ns)) {
        ret = IS_ERR(clean_ns) ? (int)PTR_ERR(clean_ns) : -ENOMEM;
        clean_ns = NULL;
        goto fail;
    }

    down_write(rz_syms.namespace_sem);
    rz_privatize_and_filter(clean_ns, NULL, 0, true, false,
                            &ignored_root_shared, NULL, NULL, NULL, 0);
    top_root = rz_top_stacked_root(clean_ns->root);
    if (!top_root || !top_root->mnt.mnt_root) {
        up_write(rz_syms.namespace_sem);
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

        write_seqlock(rz_syms.mount_lock);
        for (i = 0; i < chain_len; i++) {
            if ((chain[i]->mnt.mnt_flags & MNT_SHARED) ||
                chain[i]->mnt_master)
                rz_call_change_mnt_propagation(chain[i], MS_PRIVATE);
        }
        write_sequnlock(rz_syms.mount_lock);

        ret = rz_alloc_root_group_id(top_root);
        if (ret) {
            up_write(rz_syms.namespace_sem);
            goto fail;
        }

        write_seqlock(rz_syms.mount_lock);
        rz_call_change_mnt_propagation(top_root, MS_SHARED);
        write_sequnlock(rz_syms.mount_lock);
        WRITE_ONCE(rz_native_root_group_id, top_root->mnt_group_id);
    }

    list_for_each_entry(mnt, &clean_ns->list, mnt_list) {
        u64 id = (u64)mnt->mnt_id;

        if (mnt == clean_ns->root && top_root != clean_ns->root) continue;
        if (id < min_id) min_id = id;
        if (id > max_id) max_id = id;
    }
    up_write(rz_syms.namespace_sem);

    tpl_nsp = rz_create_template_nsproxy(clean_ns, user_ns);
    if (IS_ERR_OR_NULL(tpl_nsp)) {
        ret = IS_ERR(tpl_nsp) ? (int)PTR_ERR(tpl_nsp) : -ENOMEM;
        tpl_nsp = NULL;
        goto fail;
    }

    WRITE_ONCE(rz_native_root_mnt, top_root);
    WRITE_ONCE(rz_native_mnt_ns, clean_ns);
    WRITE_ONCE(rz_native_nsproxy, tpl_nsp);
    if (min_id <= max_id) {
        atomic64_set(&rz_native_ns_ids_min, (s64)min_id);
        atomic64_set(&rz_native_ns_ids_max, (s64)max_id);
    }
    atomic64_inc(&rz_native_ns_created);
    rz_native_ns_failures_streak = 0;
    mutex_unlock(&rz_native_ns_lock);

    if (preemptible() && READ_ONCE(rz_mountinfo_remap) &&
        READ_ONCE(rz_native_root_group_id) > 1 &&
        !READ_ONCE(rz_mountinfo_probes_active)) {
        rz_sync_mountinfo_probes();
    }

    rz_pr_info("rezygisk_mnt_guard: created clean native ns (ids=%llu..%llu, "
               "comm=%s)\n",
               min_id <= max_id ? min_id : 0ULL, max_id, current->comm);
    return;

fail:
    if (tpl_nsp) rz_put_nsproxy(tpl_nsp);
    if (clean_ns) rz_call_put_mnt_ns(clean_ns);
    if (filtered_ns) rz_call_put_mnt_ns(filtered_ns);
    atomic64_inc(&rz_native_ns_create_failures);
    rz_native_ns_failures_streak++;
    if (rz_native_ns_failures_streak < RZ_NATIVE_NS_MAX_RETRIES) {
        WRITE_ONCE(rz_native_ns_attempted, false);
    }
    rz_record_error(ret);
    mutex_unlock(&rz_native_ns_lock);
    rz_pr_warn("rezygisk_mnt_guard: clean native ns creation failed (%u/%u): %d\n",
               rz_native_ns_failures_streak, RZ_NATIVE_NS_MAX_RETRIES, ret);
}

static noinline struct mnt_namespace *__nocfi rz_guard_copy_mnt_ns(
    unsigned long flags, struct mnt_namespace *ns,
    struct user_namespace *user_ns, struct fs_struct *new_fs) {
    struct mnt_namespace *new_ns;

    rz_inflight_inc();
    if ((flags & CLONE_NEWNS) && !in_atomic() && READ_ONCE(rz_normalize) &&
        !READ_ONCE(rz_native_mnt_ns) && !READ_ONCE(rz_native_ns_attempted) &&
        (!rz_syms.init_nsproxy || ns == rz_syms.init_nsproxy->mnt_ns) &&
        rz_native_ns_supported() && rz_is_init_zygote()) {
        rz_maybe_create_native_ns(ns, user_ns);
    }
    rz_audit_locks(1);
    new_ns = rz_call_orig_copy_mnt_ns(flags, ns, user_ns, new_fs);
    rz_audit_locks(2);

    if (!IS_ERR_OR_NULL(new_ns) && (flags & CLONE_NEWNS) && new_ns != ns) {
        atomic64_inc(&rz_calls);
        atomic64_inc(&rz_namespaces);
        if (READ_ONCE(rz_normalize) &&
            rz_unmount_mode == RZ_UMOUNT_COPY_MNT_NS) {
            if (in_atomic()) {
                atomic64_inc(&rz_skipped_atomic);
            } else if (rz_should_skip_system_daemon()) {
                atomic64_inc(&rz_skipped_system_daemons);
            } else {
                rz_normalize_mnt_ns(new_ns);
            }
        }
    }

    rz_inflight_dec();
    return new_ns;
}

static bool rz_is_target_unmount_uid(uid_t uid) {
    return uid == RZ_AID_WEBVIEW_ZYGOTE || uid >= READ_ONCE(rz_unmount_min_uid);
}

static int rz_clean_pid_ns(pid_t pid) {
    struct task_struct *task;
    struct mnt_namespace *ns = NULL;
    bool normalized = false;
    int ret;

    if (pid <= 1) return -EINVAL;
    if (!rz_syms.umount_tree || !rz_syms.namespace_unlock ||
        !rz_syms.put_mnt_ns || !rz_syms.namespace_sem ||
        !rz_syms.mount_lock || !rz_syms.change_mnt_propagation)
        return -EOPNOTSUPP;

    rcu_read_lock();
    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (task) get_task_struct(task);
    rcu_read_unlock();
    if (!task) return -ESRCH;

    task_lock(task);
    if (task->nsproxy && task->nsproxy->mnt_ns) {
        ns = task->nsproxy->mnt_ns;
        get_mnt_ns(ns);
    }
    task_unlock(task);
    put_task_struct(task);

    if (!ns) return -ENOENT;
    if (rz_syms.init_nsproxy && ns == rz_syms.init_nsproxy->mnt_ns) {
        rz_call_put_mnt_ns(ns);
        return -EPERM;
    }

    down_write(rz_syms.namespace_sem);
    ret = rz_apply_guard_locked(ns, NULL, &normalized, NULL, false, true, true,
                                NULL);
    up_write(rz_syms.namespace_sem);

    rz_call_put_mnt_ns(ns);
    if (!ret) atomic64_inc(&rz_clean_pid_calls);
    return ret;
}

static inline bool rz_is_fast_target_uid(uid_t old_uid, uid_t new_uid) {
    if (likely(old_uid != 0)) {
        uid_t appid = new_uid % 100000u;

        return unlikely(appid >= RZ_AID_APP_ZYGOTE_START && new_uid != old_uid);
    }
    if (likely(new_uid == 0)) return false;
    if (new_uid == RZ_AID_WEBVIEW_ZYGOTE) return true;
    if (likely(new_uid < READ_ONCE(rz_unmount_min_uid))) return false;
    return (new_uid % 100000u) >= RZ_DEFAULT_MIN_UID;
}

static bool rz_try_switch_native_ns(void) {
    struct nsproxy *tpl;
    struct mnt_namespace *clean_ns;
    struct mount *eff_root;
    struct nsproxy *cur_nsp;
    struct fs_struct *fs;
    struct path root;

    tpl = READ_ONCE(rz_native_nsproxy);
    clean_ns = READ_ONCE(rz_native_mnt_ns);
    eff_root = READ_ONCE(rz_native_root_mnt);
    if (!tpl || !clean_ns || !eff_root || !rz_native_ns_supported())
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

    root.mnt = rz_call_mntget(&eff_root->mnt);
    root.dentry = dget(eff_root->mnt.mnt_root);

    get_nsproxy(tpl);
    rz_call_switch_task_namespaces(current, tpl);

    rz_call_set_fs_root(fs, &root);
    rz_call_set_fs_pwd(fs, &root);
    rz_call_path_put(&root);

    if (atomic64_inc_return(&rz_native_ns_switched) == 1) {
        rz_pr_info("rezygisk_mnt_guard: switched first native child "
                   "pid=%d (%s) to clean ns\n",
                   current->pid, current->comm);
    }
    return true;
}

static const struct cred *__nocfi rz_call_override_creds(
    const struct cred *new) {
    return rz_syms.override_creds(new);
}

static void __nocfi rz_call_revert_creds(const struct cred *old) {
    rz_syms.revert_creds(old);
}

static int rz_clone_switch_mnt_ns(struct mnt_namespace *old_ns,
                                  struct mnt_namespace **out_new_ns) {
    struct fs_struct *fs = current->fs;
    struct mnt_namespace *new_ns;
    struct nsproxy *new_nsp;
    struct user_namespace *user_ns;
    bool fs_shared = false;

    if (!old_ns || !fs || !rz_syms.switch_task_namespaces)
        return -EOPNOTSUPP;

    /* copy_mnt_ns() updates new_fs->root/pwd in place without fs->lock, so
       require an unshared fs_struct (true for single-threaded app children). */
    spin_lock(&fs->lock);
    fs_shared = (fs->users > 1);
    spin_unlock(&fs->lock);
    if (fs_shared) return -EUSERS;

    user_ns = old_ns->user_ns ? old_ns->user_ns : current_cred()->user_ns;

    /* Allocate the nsproxy BEFORE copy_mnt_ns() mutates fs->root/pwd so any
       allocation failure leaves current->fs untouched. */
    new_nsp = rz_create_template_nsproxy(old_ns, user_ns);
    if (IS_ERR_OR_NULL(new_nsp))
        return IS_ERR(new_nsp) ? (int)PTR_ERR(new_nsp) : -ENOMEM;

    new_ns = rz_call_orig_copy_mnt_ns(CLONE_NEWNS, old_ns, user_ns, fs);
    if (IS_ERR_OR_NULL(new_ns)) {
        int err = IS_ERR(new_ns) ? (int)PTR_ERR(new_ns) : -ENOMEM;
        rz_put_nsproxy(new_nsp);
        return err;
    }

    /* Transfer copy_mnt_ns()'s initial ref to new_nsp->mnt_ns and drop the
       temporary ref that rz_create_template_nsproxy() took on old_ns. */
    new_nsp->mnt_ns = new_ns;
    rz_call_put_mnt_ns(old_ns);

    rz_call_switch_task_namespaces(current, new_nsp);
    if (out_new_ns) *out_new_ns = new_ns;
    return 0;
}

static int rz_unshare_mnt_ns(bool allow_cred_override) {
    struct nsproxy *nsp = current->nsproxy;
    struct mnt_namespace *old_ns = nsp ? nsp->mnt_ns : NULL;
    const struct cred *saved = NULL;
    int err;

    /* Prefer direct copy_mnt_ns() + switch_task_namespaces() in deferred
       TWA_RESUME path: avoids ksys_unshare()'s ns_capable()/SELinux check
       which fails with -EPERM on Android 13-5.15 even under init_cred. */
    if (allow_cred_override && old_ns) {
        struct mnt_namespace *new_ns = NULL;

        get_mnt_ns(old_ns);
        err = rz_clone_switch_mnt_ns(old_ns, &new_ns);
        rz_call_put_mnt_ns(old_ns);
        if (err == 0 || err != -EUSERS) return err;
    }

    if (!cap_raised(current_cred()->cap_effective, CAP_SYS_ADMIN)) {
        if (!allow_cred_override) return -EPERM;
        if (!rz_syms.init_cred || !rz_syms.override_creds ||
            !rz_syms.revert_creds)
            return -ENOENT;
        if (current_cred()->user_ns != rz_syms.init_cred->user_ns)
            return -EXDEV;
        /* TWA_RESUME runs after commit_creds(), so temporarily override with
           init_cred (without changing real_cred) to perform CLONE_NEWNS. */
        saved = rz_call_override_creds(rz_syms.init_cred);
    }

    err = rz_call_ksys_unshare(CLONE_NEWNS);

    if (saved) rz_call_revert_creds(saved);
    return err;
}

static void rz_unmount_current_ns(bool allow_unshare,
                                  bool allow_cred_override) {
    struct nsproxy *nsp;
    struct mnt_namespace *ns;
    bool unshared_here = false;
    bool normalized = false;
    bool did_remove = false;
    int ret;

    nsp = current->nsproxy;
    ns = nsp ? nsp->mnt_ns : NULL;
    if (unlikely(!ns)) {
        atomic64_inc(&rz_setuid_initns_skips);
        return;
    }

    if (rz_syms.init_nsproxy && ns == rz_syms.init_nsproxy->mnt_ns) {
        int err;

        if (rz_try_switch_native_ns()) return;

        if (!allow_unshare ||
            (!rz_syms.ksys_unshare && !rz_syms.switch_task_namespaces) ||
            in_atomic() || !current->mm || !thread_group_empty(current)) {
            atomic64_inc(&rz_setuid_initns_skips);
            return;
        }

        /*
         * Android 17 zygote_next spawns native-app children in init_mnt_ns
         * without calling unshare(CLONE_NEWNS). Isolate single-threaded
         * children here (using temporary init_cred override in TWA_RESUME).
         */
        err = rz_unshare_mnt_ns(allow_cred_override);
        nsp = current->nsproxy;
        ns = nsp ? nsp->mnt_ns : NULL;
        if (err || !ns || ns == rz_syms.init_nsproxy->mnt_ns) {
            atomic64_inc(&rz_setuid_initns_skips);
            if (err) rz_record_error(err);
            return;
        }
        atomic64_inc(&rz_setuid_unshared);
        unshared_here = true;
    }

    {
        bool deterministic_skip = false;

        down_write(rz_syms.namespace_sem);
        ret = rz_apply_guard_locked(ns, NULL, &normalized, &deterministic_skip,
                                    unshared_here, true, true, &did_remove);
        up_write(rz_syms.namespace_sem);

        /*
         * Compact mount IDs by cloning the now-clean namespace once while
         * single-threaded, eliminating unmount gaps (e.g. NativeTest mount bits
         * 8/16 in mountinfo).
         */
        if (!ret && did_remove) {
            atomic64_inc(&rz_compact_attempts);
            if (!allow_unshare ||
                (!rz_syms.ksys_unshare && !rz_syms.switch_task_namespaces)) {
                atomic64_inc(&rz_compact_skip_no_unshare);
            } else if (in_atomic()) {
                atomic64_inc(&rz_compact_skip_atomic);
            } else if (!current->mm) {
                atomic64_inc(&rz_compact_skip_no_mm);
            } else if (!thread_group_empty(current)) {
                atomic64_inc(&rz_compact_skip_mt);
            } else {
                struct mnt_namespace *old_ns = ns;
                int err;

                /* Hold a ref across ksys_unshare() so old_ns is neither freed nor
                   reaped by the put_mnt_ns kprobe before rz_transfer_ns_gaps(). */
                get_mnt_ns(old_ns);
                err = rz_unshare_mnt_ns(allow_cred_override);

                nsp = current->nsproxy;
                ns = nsp ? nsp->mnt_ns : NULL;
                if (err) {
                    atomic64_inc(&rz_compact_unshare_errs);
                    atomic_set(&rz_compact_last_err, err);
                    rz_record_error(err);
                } else if (!ns || (rz_syms.init_nsproxy &&
                                   ns == rz_syms.init_nsproxy->mnt_ns)) {
                    atomic64_inc(&rz_compact_bad_ns);
                } else {
                    bool ignored_root_shared = false;

                    rz_transfer_ns_gaps(old_ns, ns);
                    down_write(rz_syms.namespace_sem);
                    rz_privatize_and_filter(ns, NULL, 0, true, false,
                                            &ignored_root_shared, NULL, NULL,
                                            NULL, 0);
                    up_write(rz_syms.namespace_sem);
                    atomic64_inc(&rz_setuid_unshared);
                }
                rz_call_put_mnt_ns(old_ns);
            }
        }

        if (ret) {
            atomic64_inc(&rz_unmount_failures);
            rz_record_error(ret);
        } else if (normalized) {
            atomic64_inc(&rz_setuid_unmounted);
        } else if (!deterministic_skip &&
                   (!rz_syms.init_nsproxy || ns != rz_syms.init_nsproxy->mnt_ns)) {
            rz_queue_pending_ns(ns);
        }
    }

#ifdef CONFIG_TASK_XACCT
    if (READ_ONCE(rz_ioac_reset) && current->sighand && current->signal) {
        unsigned long flags;
        struct task_struct *t;

        spin_lock_irqsave(&current->sighand->siglock, flags);
        memset(&current->signal->ioac, 0, sizeof(current->signal->ioac));
        for_each_thread(current, t)
            memset(&t->ioac, 0, sizeof(t->ioac));
        spin_unlock_irqrestore(&current->sighand->siglock, flags);
        atomic64_inc(&rz_ioac_resets);
    }
#endif
}

static void rz_umount_task_work(struct callback_head *work) {
    struct rz_umount_tw *tw = container_of(work, struct rz_umount_tw, work);
    uid_t uid;

    if (!READ_ONCE(rz_normalize) || !READ_ONCE(rz_policy_synced)) goto out;

    uid = tw->target_uid;
    if (from_kuid_munged(&init_user_ns, current_uid()) != uid ||
        !rz_is_target_unmount_uid(uid) || rz_uid_is_exempt(uid)) {
        atomic64_inc(&rz_setuid_exempt_skips);
        goto out;
    }

    rz_unmount_current_ns(true, true);

out:
    kfree(tw);
    atomic_dec(&rz_tw_inflight);
    rz_module_put();
}

static void rz_maybe_queue_setuid_tw(const struct cred *new_cred,
                                     const struct cred *old_cred, int flags) {
    uid_t old_uid;
    uid_t new_uid;
    struct rz_umount_tw *tw;

    if (rz_unmount_mode != RZ_UMOUNT_SETUID_TW) return;
    if (!READ_ONCE(rz_normalize) || !READ_ONCE(rz_policy_synced)) return;
    if (!new_cred || !old_cred || flags == LSM_SETID_FS) return;

    old_uid = from_kuid_munged(&init_user_ns, old_cred->uid);
    new_uid = from_kuid_munged(&init_user_ns, new_cred->uid);
    if (!rz_is_fast_target_uid(old_uid, new_uid)) return;

    if (rz_uid_is_exempt(new_uid)) {
        atomic64_inc(&rz_setuid_exempt_skips);
        return;
    }

    if (!rz_module_get()) return;

    tw = kmalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        rz_module_put();
        atomic64_inc(&rz_setuid_tw_failures);
        return;
    }

    init_task_work(&tw->work, rz_umount_task_work);
    tw->target_uid = new_uid;
    atomic_inc(&rz_tw_inflight);

    if (rz_call_task_work_add(current, &tw->work, TWA_RESUME)) {
        atomic_dec(&rz_tw_inflight);
        rz_module_put();
        kfree(tw);
        atomic64_inc(&rz_setuid_tw_failures);
    }
}

static noinline int __nocfi rz_guard_setuid_lsm(struct cred *new,
                                                const struct cred *old,
                                                int flags) {
    int ret;

    rz_inflight_inc();
    atomic64_inc(&rz_setuid_calls);
    ret = rz_call_orig_setuid(new, old, flags);
    /*
     * Run synchronously before commit_creds() so old_cred still holds
     * CAP_SYS_ADMIN for ksys_unshare(CLONE_NEWNS): required for isolating
     * init_mnt_ns children (e.g. Android 17 zygote_next) and compacting
     * mount IDs after unmount to avoid mountinfo gaps.
     */
    if (likely(ret == 0) && rz_unmount_mode == RZ_UMOUNT_SETUID_TW &&
        READ_ONCE(rz_normalize) && READ_ONCE(rz_policy_synced) &&
        likely(flags != LSM_SETID_FS) && new && old) {
        uid_t old_uid = from_kuid_munged(&init_user_ns, old->uid);
        uid_t new_uid = from_kuid_munged(&init_user_ns, new->uid);

        if (unlikely(rz_is_fast_target_uid(old_uid, new_uid))) {
            if (rz_uid_is_exempt(new_uid))
                atomic64_inc(&rz_setuid_exempt_skips);
            else if (READ_ONCE(rz_setuid_is_cap))
                /* cap_task_fix_setuid runs before other LSM hooks; defer until
                   TWA_RESUME so rz_umount_task_work verifies final uid. */
                rz_maybe_queue_setuid_tw(new, old, flags);
            else
                rz_unmount_current_ns(true, false);
        }
    }
    rz_inflight_dec();
    return ret;
}

static int rz_setuid_pre_handler(struct kprobe *p, struct pt_regs *regs) {
    const struct cred *new_cred = (const struct cred *)regs->regs[0];
    const struct cred *old_cred = (const struct cred *)regs->regs[1];
    int flags = (int)regs->regs[2];

    (void)p;
    atomic64_inc(&rz_setuid_calls);
    rz_maybe_queue_setuid_tw(new_cred, old_cred, flags);
    return 0;
}

static struct kprobe rz_setuid_probe = {
    .symbol_name = "cap_task_fix_setuid",
    .pre_handler = rz_setuid_pre_handler,
};

static int rz_parse_pos_dec(const char *s, size_t len, int *out) {
    unsigned long val = 0;
    size_t i;

    if (len == 0 || len > 10) return -EINVAL;
    for (i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return -EINVAL;
        val = val * 10 + (unsigned long)(s[i] - '0');
        if (val > INT_MAX) return -ERANGE;
    }
    if (val == 0) return -EINVAL;
    *out = (int)val;
    return 0;
}

static int rz_show_mountinfo_entry(struct kretprobe_instance *ri,
                                   struct pt_regs *regs) {
    struct rz_show_mountinfo_inst *inst =
        (struct rz_show_mountinfo_inst *)ri->data;
    struct seq_file *m;
    struct proc_mounts *pm;
    struct mnt_namespace *target_ns;
    unsigned int gap_count;
    uid_t uid;
    u64 bench_t0;
    bool do_sample;

    RZ_BENCH_SAMPLE_START(rz_mnt_show_bench, bench_t0, do_sample);

    if (!READ_ONCE(rz_mountinfo_remap) || !READ_ONCE(rz_normalize) ||
        !READ_ONCE(rz_policy_synced) ||
        (atomic_read(&rz_gap_node_count) == 0 &&
         READ_ONCE(rz_native_root_group_id) <= 1)) {
        RZ_BENCH_INC(rz_mnt_show_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_mnt_show_bench, bench_t0, do_sample);
        return 1;
    }

    m = (struct seq_file *)regs->regs[0];
    if (!m) {
        RZ_BENCH_INC(rz_mnt_show_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_mnt_show_bench, bench_t0, do_sample);
        return 1;
    }

    pm = (struct proc_mounts *)READ_ONCE(m->private);
    target_ns = pm ? READ_ONCE(pm->ns)
                   : (current->nsproxy ? READ_ONCE(current->nsproxy->mnt_ns)
                                       : NULL);
    if (!target_ns || target_ns == READ_ONCE(rz_native_mnt_ns)) {
        RZ_BENCH_INC(rz_mnt_show_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_mnt_show_bench, bench_t0, do_sample);
        return 1;
    }

    uid = from_kuid_munged(&init_user_ns, current_uid());
    if (!(uid == RZ_AID_WEBVIEW_ZYGOTE ||
          (uid >= READ_ONCE(rz_unmount_min_uid) &&
           (uid % 100000u) >= RZ_DEFAULT_MIN_UID)) ||
        rz_uid_is_exempt(uid)) {
        RZ_BENCH_INC(rz_mnt_show_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_mnt_show_bench, bench_t0, do_sample);
        return 1;
    }

    gap_count = rz_snapshot_gap_ids(target_ns, inst->gap_ids, RZ_MAX_GAP_IDS);
    if (gap_count == 0) {
        RZ_BENCH_INC(rz_mnt_show_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_mnt_show_bench, bench_t0, do_sample);
        return 1;
    }

    inst->m = m;
    inst->start_pos = m->count;
    inst->gap_count = gap_count;
    inst->skip = false;
    RZ_BENCH_INC(rz_mnt_show_bench, slow_hits);
    RZ_BENCH_SAMPLE_END(rz_mnt_show_bench, bench_t0, do_sample);
    return 0;
}

static int rz_show_mountinfo_return(struct kretprobe_instance *ri,
                                    struct pt_regs *regs) {
    struct rz_show_mountinfo_inst *inst =
        (struct rz_show_mountinfo_inst *)ri->data;
    struct seq_file *m;
    char *line;
    size_t len;
    size_t sep_off = 0;
    bool found_sep = false;
    size_t opt_start = 0;
    unsigned int spaces = 0;
    size_t i;
    size_t old_opt_len;
    char new_opts[256];
    size_t new_len = 0;
    bool changed = false;
    ssize_t delta;

    if (inst->skip) return 0;
    if ((int)regs_return_value(regs) != 0) return 0;

    m = inst->m;
    if (!m || !m->buf || seq_has_overflowed(m) || m->count <= inst->start_pos)
        return 0;

    line = m->buf + inst->start_pos;
    len = m->count - inst->start_pos;
    if (len < 12) return 0;

    for (i = 0; i + 2 < len; i++) {
        if (line[i] == ' ' && line[i + 1] == '-' && line[i + 2] == ' ') {
            sep_off = i;
            found_sep = true;
            break;
        }
    }
    if (!found_sep) return 0;

    for (i = 0; i < sep_off; i++) {
        if (line[i] == ' ') {
            spaces++;
            if (spaces == 6) {
                opt_start = i + 1;
                break;
            }
        }
    }
    if (spaces < 6 || opt_start >= sep_off) return 0;

    atomic64_inc(&rz_mountinfo_remap_calls);
    old_opt_len = sep_off - opt_start;

    i = opt_start;
    while (i < sep_off) {
        size_t tok_start = i;
        size_t tok_len;
        const char *pfx = NULL;
        size_t pfx_len = 0;
        int orig_id = 0;

        while (i < sep_off && line[i] != ' ') i++;
        tok_len = i - tok_start;

        if (tok_len > 7 && !memcmp(line + tok_start, "shared:", 7)) {
            pfx = "shared:";
            pfx_len = 7;
        } else if (tok_len > 7 && !memcmp(line + tok_start, "master:", 7)) {
            pfx = "master:";
            pfx_len = 7;
        } else if (tok_len > 15 &&
                   !memcmp(line + tok_start, "propagate_from:", 15)) {
            pfx = "propagate_from:";
            pfx_len = 15;
        }

        if (new_len > 0) {
            if (new_len + 1 >= sizeof(new_opts)) return 0;
            new_opts[new_len++] = ' ';
        }

        if (pfx && rz_parse_pos_dec(line + tok_start + pfx_len,
                                    tok_len - pfx_len, &orig_id) == 0) {
            unsigned int g;
            int shift = 0;

            for (g = 0; g < inst->gap_count; g++) {
                if (orig_id > inst->gap_ids[g])
                    shift++;
                else
                    break;
            }
            if (shift > 0) {
                int virt_id = orig_id - shift;
                int n;

                changed = true;
                if (new_len + pfx_len + 12 >= sizeof(new_opts)) return 0;
                memcpy(new_opts + new_len, pfx, pfx_len);
                new_len += pfx_len;
                n = snprintf(new_opts + new_len, sizeof(new_opts) - new_len,
                             "%d", virt_id);
                if (n <= 0 || (size_t)n >= sizeof(new_opts) - new_len) return 0;
                new_len += (size_t)n;
            } else {
                if (new_len + tok_len >= sizeof(new_opts)) return 0;
                memcpy(new_opts + new_len, line + tok_start, tok_len);
                new_len += tok_len;
            }
        } else {
            if (new_len + tok_len >= sizeof(new_opts)) return 0;
            memcpy(new_opts + new_len, line + tok_start, tok_len);
            new_len += tok_len;
        }

        if (i < sep_off && line[i] == ' ') i++;
    }

    if (!changed) return 0;
    if (new_len == old_opt_len &&
        !memcmp(line + opt_start, new_opts, old_opt_len))
        return 0;

    delta = (ssize_t)new_len - (ssize_t)old_opt_len;
    if (delta > 0 && m->count + (size_t)delta >= m->size) return 0;

    if (delta != 0) {
        size_t tail_len = len - sep_off;
        memmove(line + opt_start + new_len, line + sep_off, tail_len);
        m->count = (size_t)((ssize_t)m->count + delta);
    }
    memcpy(line + opt_start, new_opts, new_len);
    atomic64_inc(&rz_mountinfo_remap_rewrites);
    return 0;
}

static struct kretprobe rz_show_mountinfo_probe = {
    .entry_handler = rz_show_mountinfo_entry,
    .handler = rz_show_mountinfo_return,
    .data_size = sizeof(struct rz_show_mountinfo_inst),
    .maxactive = 64,
    .kp.symbol_name = "show_mountinfo",
};

static int rz_resolve_symbols(unsigned long *out_copy_mnt_ns,
                              unsigned long *out_setuid_lsm) {
    unsigned long addr;
    bool umount_syms_ok;

    memset(&rz_syms, 0, sizeof(rz_syms));
    *out_copy_mnt_ns = 0;
    *out_setuid_lsm = 0;

    addr = rz_resolve("copy_mnt_ns");
    if (!addr) return -ENOENT;
    *out_copy_mnt_ns = addr;

    rz_syms.change_mnt_propagation =
        (rz_change_prop_fn)rz_resolve("change_mnt_propagation");
    rz_syms.put_mnt_ns = (rz_put_mnt_ns_fn)rz_resolve("put_mnt_ns");
    rz_syms.namespace_sem =
        (struct rw_semaphore *)rz_resolve("namespace_sem");
    rz_syms.mount_lock = (seqlock_t *)rz_resolve("mount_lock");
    rz_syms.module_alloc = (rz_module_alloc_fn)rz_resolve("module_alloc");
    rz_syms.module_memfree =
        (rz_module_memfree_fn)rz_resolve("module_memfree");
    rz_syms.set_memory_rw = (rz_set_memory_fn)rz_resolve("set_memory_rw");
    rz_syms.set_memory_ro = (rz_set_memory_fn)rz_resolve("set_memory_ro");
    rz_syms.set_memory_x = (rz_set_memory_fn)rz_resolve("set_memory_x");
    rz_syms.set_memory_nx = (rz_set_memory_fn)rz_resolve("set_memory_nx");
    rz_syms.dcache_clean_inval_poc =
        (rz_flush_fn)rz_resolve("dcache_clean_inval_poc");
    rz_syms.icache_inval_pou = (rz_flush_fn)rz_resolve("icache_inval_pou");
    rz_syms.patch_text_nosync =
        (rz_patch_text_fn)rz_resolve("aarch64_insn_patch_text_nosync");
    rz_syms.umount_tree = (rz_umount_tree_fn)rz_resolve("umount_tree");
    rz_syms.namespace_unlock =
        (rz_namespace_unlock_fn)rz_resolve("namespace_unlock");
    rz_syms.d_absolute_path =
        (rz_d_absolute_path_fn)rz_resolve("d_absolute_path");
    rz_syms.task_work_add = (rz_task_work_add_fn)rz_resolve("task_work_add");
    rz_syms.ksys_unshare = (rz_ksys_unshare_fn)rz_resolve("ksys_unshare");
    rz_syms.init_cred = (const struct cred *)rz_resolve("init_cred");
    rz_syms.override_creds = (rz_override_creds_fn)rz_resolve("override_creds");
    rz_syms.revert_creds = (rz_revert_creds_fn)rz_resolve("revert_creds");
    rz_syms.synchronize_rcu_tasks =
        (rz_sync_rcu_tasks_fn)rz_resolve("synchronize_rcu_tasks");
    rz_syms.init_nsproxy = (struct nsproxy *)rz_resolve("init_nsproxy");
    rz_syms.create_new_namespaces =
        (rz_create_new_namespaces_fn)rz_resolve("create_new_namespaces");
    rz_syms.nsproxy_cachep_ptr =
        (struct kmem_cache **)rz_resolve("nsproxy_cachep");
    rz_syms.switch_task_namespaces =
        (rz_switch_task_namespaces_fn)rz_resolve("switch_task_namespaces");
    rz_syms.free_nsproxy =
        (rz_free_nsproxy_fn)rz_resolve("free_nsproxy");
    rz_syms.set_fs_root = (rz_set_fs_path_fn)rz_resolve("set_fs_root");
    rz_syms.set_fs_pwd = (rz_set_fs_path_fn)rz_resolve("set_fs_pwd");
    rz_syms.path_put = (rz_path_put_fn)rz_resolve("path_put");
    rz_syms.mnt_alloc_group_id =
        (rz_mnt_alloc_group_id_fn)rz_resolve("mnt_alloc_group_id");
    rz_syms.invent_group_ids =
        (rz_invent_group_ids_fn)rz_resolve("invent_group_ids");
    rz_syms.mnt_group_ida = (struct ida *)rz_resolve("mnt_group_ida");
    rz_syms.mntget = (rz_mntget_fn)rz_resolve("mntget");

    if (!rz_syms.change_mnt_propagation || !rz_syms.put_mnt_ns ||
        !rz_syms.namespace_sem || !rz_syms.mount_lock ||
        !rz_syms.module_alloc || !rz_syms.module_memfree ||
        !rz_syms.set_memory_rw || !rz_syms.set_memory_ro ||
        !rz_syms.set_memory_x || !rz_syms.dcache_clean_inval_poc ||
        !rz_syms.icache_inval_pou || !rz_syms.patch_text_nosync)
        return -ENOENT;

    umount_syms_ok = rz_syms.umount_tree && rz_syms.namespace_unlock;
    if (!umount_syms_ok) {
        rz_unmount_mode = RZ_UMOUNT_NONE;
        rz_pr_warn("rezygisk_mnt_guard: umount_tree/namespace_unlock missing; "
                   "normalization-only\n");
    } else if (rz_respect_app_profile &&
               (rz_resolve("ksu_uid_should_umount") ||
                rz_resolve("ksu_handle_umount") || rz_root_manager_is_ksu())) {
        rz_profile_required = true;
        if (rz_syms.task_work_add && rz_syms.init_nsproxy) {
            rz_unmount_mode = RZ_UMOUNT_SETUID_TW;
            /* Prefer cap_task_fix_setuid because security_task_fix_setuid is
               LTO-inlined into setresuid on Android 13-5.15 GKI. When hooked
               on cap_task_fix_setuid, rz_guard_setuid_lsm() defers unmounting
               to TWA_RESUME task_work so final uid is verified after the full
               LSM chain succeeds. */
            *out_setuid_lsm = rz_resolve("cap_task_fix_setuid");
            if (*out_setuid_lsm) {
                rz_setuid_hook_target = "cap_task_fix_setuid";
                rz_setuid_is_cap = true;
            } else {
                *out_setuid_lsm = rz_resolve("security_task_fix_setuid");
                if (*out_setuid_lsm) {
                    rz_setuid_hook_target = "security_task_fix_setuid";
                    rz_setuid_is_cap = false;
                }
            }
        } else {
            rz_unmount_mode = RZ_UMOUNT_NONE;
        }
    } else {
        rz_unmount_mode =
            rz_copy_unmount ? RZ_UMOUNT_COPY_MNT_NS : RZ_UMOUNT_NONE;
    }

    {
        char name[128];

        sprint_symbol(name, *out_copy_mnt_ns);
        if (!strstr(name, "copy_mnt_ns")) {
            rz_pr_err("rezygisk_mnt_guard: copy_mnt_ns symbol mismatch: %s\n",
                      name);
            return -EINVAL;
        }
    }

    return 0;
}

int rz_mnt_guard_format_status(struct rz_strbuf *sb) {
    bool unmount_avail = rz_is_unmount_available();
    bool hook_patched = rz_copy_mnt_hook.patched || rz_setuid_inline_active ||
                        rz_setuid_kprobe_active;
    bool takeover;
    u32 exempt_cnt = (u32)max(0, atomic_read(&rz_exempt_count));
    unsigned int bucket;
    unsigned long flags;
    pid_t last_pid;
    uid_t last_uid;
    char last_comm[TASK_COMM_LEN];

    if (!READ_ONCE(rz_active)) return -ENODEV;

    takeover = (rz_unmount_mode == RZ_UMOUNT_SETUID_TW) &&
               READ_ONCE(rz_policy_synced) && READ_ONCE(rz_normalize) &&
               unmount_avail && hook_patched &&
               !READ_ONCE(rz_require_private_root);

    rz_sb_printf(sb, "state=%s\n",
                 rz_state_error ? "error"
                                : (hook_patched ? "loaded" : "disabled"));
    rz_sb_printf(sb, "enabled=%u\n", rz_mnt_guard_enabled ? 1 : 0);
    rz_sb_printf(sb, "patched=%u\n", hook_patched ? 1 : 0);
    rz_sb_printf(sb, "reboot_required=%u\n", READ_ONCE(rz_reboot_required) ? 1 : 0);
    rz_sb_printf(sb, "normalize=%u\n", READ_ONCE(rz_normalize) ? 1 : 0);
    rz_sb_printf(sb, "takeover=%u\n", takeover ? 1 : 0);
    rz_sb_printf(sb, "unmount_available=%u\n", unmount_avail ? 1 : 0);
    rz_sb_printf(sb, "unmount_mode=%s\n", rz_unmount_mode_str());
    rz_sb_printf(sb, "app_profile=%s\n", rz_profile_mode());
    rz_sb_printf(sb, "policy_synced=%u\n", READ_ONCE(rz_policy_synced) ? 1 : 0);
    rz_sb_printf(sb, "exempt_uids=%u\n", exempt_cnt);
    rz_sb_printf(sb, "setuid_hook=%s\n",
                 rz_setuid_inline_active
                     ? rz_setuid_hook.patch_mode
                     : (rz_setuid_kprobe_active ? "kprobe" : "none"));
    rz_sb_printf(sb, "setuid_hook_target=%s\n", rz_setuid_hook_target);
    rz_sb_printf(sb, "setuid_calls=%llu\n", atomic64_read(&rz_setuid_calls));
    rz_sb_printf(sb, "require_private_root=%u\n",
                 READ_ONCE(rz_require_private_root) ? 1 : 0);
    rz_sb_printf(sb, "skip_system_daemons=%u\n",
                 READ_ONCE(rz_skip_system_daemons) ? 1 : 0);
    rz_sb_printf(sb, "patch_mode=%s\n",
                 rz_copy_mnt_hook.patch_mode ? rz_copy_mnt_hook.patch_mode
                                             : "none");
    rz_sb_printf(sb, "patch_words=%d\n", rz_copy_mnt_hook.patch_words);
    rz_sb_printf(sb, "calls=%llu\n", atomic64_read(&rz_calls));
    rz_sb_printf(sb, "namespaces=%llu\n", atomic64_read(&rz_namespaces));
    rz_sb_printf(sb, "guarded_namespaces=%llu\n",
                 atomic64_read(&rz_guarded_namespaces));
    rz_sb_printf(sb, "scanned_mounts=%llu\n", atomic64_read(&rz_scanned_mounts));
    rz_sb_printf(sb, "candidate_mounts=%llu\n",
                 atomic64_read(&rz_candidate_mounts));
    rz_sb_printf(sb, "skipped_no_candidates=%llu\n",
                 atomic64_read(&rz_skipped_no_candidates));
    rz_sb_printf(sb, "guard_ns=%llu\n", atomic64_read(&rz_guard_ns));
    rz_sb_printf(sb, "guard_ns_total_us=%llu\n",
                 atomic64_read(&rz_guard_ns_total_us));
    rz_sb_printf(sb, "guard_ns_max_us=%llu\n",
                 atomic64_read(&rz_guard_ns_max_us));
    rz_sb_printf(sb, "guard_ns_hist=");
    for (bucket = 0; bucket < RZ_LATENCY_BUCKETS; bucket++) {
        rz_sb_printf(sb, "%s%llu", bucket ? "," : "",
                     atomic64_read(&rz_guard_ns_hist[bucket]));
    }
    rz_sb_printf(sb, "\n");
    rz_sb_printf(sb, "last_guard_pid=%d\n", atomic_read(&rz_last_guard_pid));
    rz_sb_printf(sb, "last_guard_us=%d\n", atomic_read(&rz_last_guard_us));
    rz_sb_printf(sb, "mounts_privatized=%llu\n", atomic64_read(&rz_privatized));
    rz_sb_printf(sb, "normalize_failures=%llu\n",
                 atomic64_read(&rz_normalize_failures));
    rz_sb_printf(sb, "residual_mounts=%llu\n", atomic64_read(&rz_residual));
    rz_sb_printf(sb, "mounts_removed=%llu\n", atomic64_read(&rz_mounts_removed));
    rz_sb_printf(sb, "unmount_failures=%llu\n",
                 atomic64_read(&rz_unmount_failures));
    rz_sb_printf(sb, "unmount_shared_skips=%llu\n",
                 atomic64_read(&rz_unmount_shared_skips));
    rz_sb_printf(sb, "unmount_root_skips=%llu\n",
                 atomic64_read(&rz_unmount_root_skips));
    rz_sb_printf(sb, "unmount_locked_skips=%llu\n",
                 atomic64_read(&rz_unmount_locked_skips));
    rz_sb_printf(sb, "unmount_overflow=%llu\n",
                 atomic64_read(&rz_unmount_overflow));
    rz_sb_printf(sb, "dpath_failures=%llu\n", atomic64_read(&rz_dpath_failures));
    rz_sb_printf(sb, "unmount_passes=%llu\n", atomic64_read(&rz_unmount_passes));
    rz_sb_printf(sb, "skipped_atomic=%llu\n", atomic64_read(&rz_skipped_atomic));
    rz_sb_printf(sb, "skipped_system_daemons=%llu\n",
                 atomic64_read(&rz_skipped_system_daemons));
    rz_sb_printf(sb, "setuid_unmounted=%llu\n",
                 atomic64_read(&rz_setuid_unmounted));
    rz_sb_printf(sb, "setuid_unshared=%llu\n",
                 atomic64_read(&rz_setuid_unshared));
    rz_sb_printf(sb, "compact_syms=0x%x\n",
                 (rz_syms.ksys_unshare ? 1u : 0u) |
                 (rz_syms.init_cred ? 2u : 0u) |
                 (rz_syms.override_creds ? 4u : 0u) |
                 (rz_syms.revert_creds ? 8u : 0u));
    rz_sb_printf(sb, "compact_attempts=%llu\n",
                 atomic64_read(&rz_compact_attempts));
    rz_sb_printf(sb, "compact_skip_no_unshare=%llu\n",
                 atomic64_read(&rz_compact_skip_no_unshare));
    rz_sb_printf(sb, "compact_skip_atomic=%llu\n",
                 atomic64_read(&rz_compact_skip_atomic));
    rz_sb_printf(sb, "compact_skip_no_mm=%llu\n",
                 atomic64_read(&rz_compact_skip_no_mm));
    rz_sb_printf(sb, "compact_skip_mt=%llu\n",
                 atomic64_read(&rz_compact_skip_mt));
    rz_sb_printf(sb, "compact_unshare_errs=%llu\n",
                 atomic64_read(&rz_compact_unshare_errs));
    rz_sb_printf(sb, "compact_last_err=%d\n",
                 atomic_read(&rz_compact_last_err));
    rz_sb_printf(sb, "compact_bad_ns=%llu\n",
                 atomic64_read(&rz_compact_bad_ns));
    rz_sb_printf(sb, "setuid_exempt_skips=%llu\n",
                 atomic64_read(&rz_setuid_exempt_skips));
    rz_sb_printf(sb, "setuid_initns_skips=%llu\n",
                 atomic64_read(&rz_setuid_initns_skips));
    rz_sb_printf(sb, "setuid_tw_failures=%llu\n",
                 atomic64_read(&rz_setuid_tw_failures));
    rz_sb_printf(sb, "clean_pid_calls=%llu\n",
                 atomic64_read(&rz_clean_pid_calls));
    rz_sb_printf(sb, "last_root_shared=%u\n",
                 READ_ONCE(rz_last_root_shared) ? 1 : 0);
    rz_sb_printf(sb, "skipped_no_storage=%llu\n",
                 atomic64_read(&rz_skipped_no_storage));
    rz_sb_printf(sb, "pending_namespaces=%llu\n",
                 atomic64_read(&rz_pending_namespaces));
    rz_sb_printf(sb, "deferred_normalized=%llu\n",
                 atomic64_read(&rz_deferred_normalized));
    rz_sb_printf(sb, "deferred_timeouts=%llu\n",
                 atomic64_read(&rz_deferred_timeouts));
    rz_sb_printf(sb, "deferred_dropped=%llu\n",
                 atomic64_read(&rz_deferred_dropped));
    rz_sb_printf(sb, "inflight=%ld\n", rz_inflight_sum());
    rz_sb_printf(sb, "tw_inflight=%d\n", atomic_read(&rz_tw_inflight));

    spin_lock_irqsave(&rz_last_lock, flags);
    last_pid = rz_last_pid;
    last_uid = rz_last_uid;
    strscpy(last_comm, rz_last_comm, sizeof(last_comm));
    spin_unlock_irqrestore(&rz_last_lock, flags);

    rz_sb_printf(sb, "last_errno=%d\n", atomic_read(&rz_last_errno));
    rz_sb_printf(sb, "last_pid=%d\n", last_pid);
    rz_sb_printf(sb, "last_comm=%s\n", last_comm);
    rz_sb_printf(sb, "last_uid=%u\n", last_uid);
    rz_sb_printf(sb, "lock_audit=%u\n", READ_ONCE(rz_lock_audit) ? 1 : 0);
    rz_sb_printf(sb, "lock_checks=%llu\n", atomic64_read(&rz_lock_checks));
    rz_sb_printf(sb, "lock_namespace_sem_held=%llu\n",
                 atomic64_read(&rz_lock_namespace_sem_held));
    rz_sb_printf(sb, "lock_namespace_sem_self_held=%llu\n",
                 atomic64_read(&rz_lock_namespace_sem_self_held));
    rz_sb_printf(sb, "lock_namespace_sem_other_held=%llu\n",
                 atomic64_read(&rz_lock_namespace_sem_other_held));
    rz_sb_printf(sb, "lock_mount_hash_held=%llu\n",
                 atomic64_read(&rz_lock_mount_hash_held));
    rz_sb_printf(sb, "lock_last_phase=%d\n", atomic_read(&rz_lock_last_phase));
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
    rz_sb_printf(sb, "mountinfo_remap=%u\n",
                 READ_ONCE(rz_mountinfo_remap) ? 1 : 0);
    rz_sb_printf(sb, "mountinfo_remap_active=%u\n",
                 rz_mountinfo_probes_active ? 1 : 0);
    rz_sb_printf(sb, "mountinfo_remap_calls=%llu\n",
                 atomic64_read(&rz_mountinfo_remap_calls));
    rz_sb_printf(sb, "mountinfo_remap_rewrites=%llu\n",
                 atomic64_read(&rz_mountinfo_remap_rewrites));
    rz_sb_printf(sb, "mountinfo_gap_id=%d\n",
                 READ_ONCE(rz_native_root_group_id));
    {
        int snap[RZ_MAX_GAP_IDS];
        unsigned int ns_cnt = 0;
        unsigned int n =
            rz_snapshot_gap_ids_summary(snap, RZ_MAX_GAP_IDS, &ns_cnt);
        unsigned int gi;

        rz_sb_printf(sb, "mountinfo_gap_ns=%u\n", ns_cnt);
    rz_sb_printf(sb, "mountinfo_gap_reaped=%llu\n",
                 atomic64_read(&rz_gap_reaped));
    rz_sb_printf(sb, "mountinfo_gap_probe=%s\n", rz_ns_free_probe_sym);
        rz_sb_printf(sb, "mountinfo_gap_ids=");
        for (gi = 0; gi < n; gi++)
            rz_sb_printf(sb, "%s%d", gi ? "," : "", snap[gi]);
        rz_sb_printf(sb, "\n");
    }
    rz_sb_printf(sb, "hide_cacerts=%u\n",
                 READ_ONCE(rz_hide_cacerts) ? 1 : 0);
    rz_sb_printf(sb, "ioac_reset=%u\n",
                 READ_ONCE(rz_ioac_reset) ? 1 : 0);
    rz_sb_printf(sb, "ioac_resets=%llu\n",
                 atomic64_read(&rz_ioac_resets));
    rz_sb_printf(sb, "abi=%u\n", RZ_GUARD_ABI);
    RZ_BENCH_FORMAT(sb, "mnt_show", rz_mnt_show_bench);
    return 0;
}

static void rz_sync_mountinfo_probes(void) {
    unsigned long flags;
    bool hide_ca;
    bool remap;
    bool can_remap;
    bool have_gaps;
    bool want_show;
    bool want_free;
    bool record_enabled;

    mutex_lock(&rz_mountinfo_probe_lock);
    hide_ca = READ_ONCE(rz_hide_cacerts);
    remap = READ_ONCE(rz_mountinfo_remap);
    can_remap = (rz_unmount_mode != RZ_UMOUNT_NONE) && rz_native_ns_supported();
    have_gaps = atomic_read(&rz_gap_node_count) > 0;

    want_show = can_remap && remap &&
                (hide_ca || READ_ONCE(rz_native_root_group_id) > 1 || have_gaps);
    if (want_show && !rz_mountinfo_probes_active) {
        int maxa = max_t(int, 64, num_possible_cpus() * 2);

        rz_show_mountinfo_probe.kp.addr = NULL;
        rz_show_mountinfo_probe.kp.flags = 0;
        rz_show_mountinfo_probe.maxactive = maxa;
        if (register_kretprobe(&rz_show_mountinfo_probe) == 0) {
            WRITE_ONCE(rz_mountinfo_probes_active, true);
        } else {
            rz_pr_warn("rezygisk_mnt_guard: show_mountinfo kretprobe unavailable\n");
        }
    } else if (!want_show && rz_mountinfo_probes_active) {
        spin_lock_irqsave(&rz_gap_ids_lock, flags);
        WRITE_ONCE(rz_gap_record_enabled, false);
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        unregister_kretprobe(&rz_show_mountinfo_probe);
        WRITE_ONCE(rz_mountinfo_probes_active, false);
    }

    /* Drop stale gap nodes once remapping is disabled so the free kprobe can
       be unregistered immediately without leaking unreaped entries. */
    if ((!can_remap || !remap) && have_gaps) {
        spin_lock_irqsave(&rz_gap_ids_lock, flags);
        WRITE_ONCE(rz_gap_record_enabled, false);
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        rz_clear_all_gap_nodes();
        have_gaps = atomic_read(&rz_gap_node_count) > 0;
    }

    want_free = can_remap && remap &&
                ((hide_ca && rz_mountinfo_probes_active) || have_gaps);
    if (want_free && !rz_ns_free_probe_active) {
        /* Prefer put_mnt_ns because static free_mnt_ns can be inlined into
           put_mnt_ns under Clang LTO while keeping a dead symbol in kallsyms. */
        rz_ns_free_probe.symbol_name = "put_mnt_ns";
        rz_ns_free_probe.pre_handler = rz_put_mnt_ns_pre_handler;
        rz_ns_free_probe.addr = NULL;
        rz_ns_free_probe.flags = 0;
        if (register_kprobe(&rz_ns_free_probe) == 0) {
            spin_lock_irqsave(&rz_gap_ids_lock, flags);
            WRITE_ONCE(rz_ns_free_probe_active, true);
            spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
            rz_ns_free_probe_sym = "put_mnt_ns";
        } else {
            rz_ns_free_probe.symbol_name = "free_mnt_ns";
            rz_ns_free_probe.pre_handler = rz_free_mnt_ns_pre_handler;
            rz_ns_free_probe.addr = NULL;
            rz_ns_free_probe.flags = 0;
            if (register_kprobe(&rz_ns_free_probe) == 0) {
                spin_lock_irqsave(&rz_gap_ids_lock, flags);
                WRITE_ONCE(rz_ns_free_probe_active, true);
                spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
                rz_ns_free_probe_sym = "free_mnt_ns";
            } else {
                rz_pr_warn("rezygisk_mnt_guard: mnt_ns free kprobe unavailable; "
                           "gap table bounded to %u entries\n",
                           RZ_MAX_GAP_NODES);
            }
        }
    } else if (!want_free && rz_ns_free_probe_active) {
        bool can_unreg = false;

        /* Only unregister the free probe when no gap nodes remain, and flip
           both flags under rz_gap_ids_lock so rz_record_gap_ids_batch() cannot
           insert an unreaped node concurrently. */
        spin_lock_irqsave(&rz_gap_ids_lock, flags);
        if (atomic_read(&rz_gap_node_count) == 0) {
            WRITE_ONCE(rz_gap_record_enabled, false);
            WRITE_ONCE(rz_ns_free_probe_active, false);
            can_unreg = true;
        }
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        if (can_unreg) {
            unregister_kprobe(&rz_ns_free_probe);
            rz_ns_free_probe_sym = "none";
        }
    }

    /* Record gaps whenever show_mountinfo remap + hide_cacerts are active
       (including bounded fallback if the free kprobe failed to register). */
    record_enabled = can_remap && remap && hide_ca && rz_mountinfo_probes_active;
    spin_lock_irqsave(&rz_gap_ids_lock, flags);
    WRITE_ONCE(rz_gap_record_enabled, record_enabled);
    spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
    mutex_unlock(&rz_mountinfo_probe_lock);
}

static void rz_unregister_mountinfo_probes(void) {
    unsigned long flags;
    bool had_free;

    mutex_lock(&rz_mountinfo_probe_lock);
    spin_lock_irqsave(&rz_gap_ids_lock, flags);
    had_free = rz_ns_free_probe_active;
    WRITE_ONCE(rz_gap_record_enabled, false);
    WRITE_ONCE(rz_ns_free_probe_active, false);
    spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
    if (had_free) {
        unregister_kprobe(&rz_ns_free_probe);
        rz_ns_free_probe_sym = "none";
    }
    if (rz_mountinfo_probes_active) {
        unregister_kretprobe(&rz_show_mountinfo_probe);
        WRITE_ONCE(rz_mountinfo_probes_active, false);
    }
    mutex_unlock(&rz_mountinfo_probe_lock);
}

int rz_mnt_guard_handle_cmd(char *cmd) {
    unsigned int uid_val;
    int ret;

    if (!READ_ONCE(rz_active)) return -ENODEV;

    if (!strncmp(cmd, "exempt ", 7)) {
        if (kstrtouint(cmd + 7, 10, &uid_val)) return -EINVAL;
        ret = rz_uid_add_exempt(uid_val);
        if (ret) return ret;
    } else if (!strncmp(cmd, "enforce ", 8)) {
        if (kstrtouint(cmd + 8, 10, &uid_val)) return -EINVAL;
        rz_uid_remove_exempt(uid_val);
    } else if (!strncmp(cmd, "clean_pid ", 10)) {
        int pid_val;

        if (kstrtoint(cmd + 10, 10, &pid_val) || pid_val <= 1) return -EINVAL;
        ret = rz_clean_pid_ns((pid_t)pid_val);
        if (ret) return ret;
    } else if (!strcmp(cmd, "clear_exempt")) {
        rz_uid_clear_exempt();
    } else if (!strcmp(cmd, "policy_ready")) {
        rz_uid_commit_policy_ready();
    } else if (!strcmp(cmd, "policy_reset")) {
        WRITE_ONCE(rz_policy_synced, false);
        rz_uid_clear_exempt();
    } else if (!strcmp(cmd, "guard_stats on") || !strcmp(cmd, "guard_stats=1")) {
        WRITE_ONCE(rz_guard_stats, true);
    } else if (!strcmp(cmd, "guard_stats off") || !strcmp(cmd, "guard_stats=0")) {
        WRITE_ONCE(rz_guard_stats, false);
    } else if (!strcmp(cmd, "guard_stats reset")) {
        unsigned int bucket;

        atomic64_set(&rz_guarded_namespaces, 0);
        atomic64_set(&rz_scanned_mounts, 0);
        atomic64_set(&rz_candidate_mounts, 0);
        atomic64_set(&rz_skipped_no_candidates, 0);
        atomic64_set(&rz_guard_ns, 0);
        atomic64_set(&rz_guard_ns_total_us, 0);
        atomic64_set(&rz_guard_ns_max_us, 0);
        for (bucket = 0; bucket < RZ_LATENCY_BUCKETS; bucket++)
            atomic64_set(&rz_guard_ns_hist[bucket], 0);
        atomic_set(&rz_last_guard_pid, 0);
        atomic_set(&rz_last_guard_us, 0);
    } else if (!strcmp(cmd, "mountinfo_remap on") ||
               !strcmp(cmd, "mountinfo_remap=1")) {
        WRITE_ONCE(rz_mountinfo_remap, true);
        rz_sync_mountinfo_probes();
    } else if (!strcmp(cmd, "mountinfo_remap off") ||
               !strcmp(cmd, "mountinfo_remap=0")) {
        WRITE_ONCE(rz_mountinfo_remap, false);
        rz_sync_mountinfo_probes();
    } else if (!strcmp(cmd, "hide_cacerts on") ||
               !strcmp(cmd, "hide_cacerts=1")) {
        WRITE_ONCE(rz_hide_cacerts, true);
        rz_sync_mountinfo_probes();
    } else if (!strcmp(cmd, "hide_cacerts off") ||
               !strcmp(cmd, "hide_cacerts=0")) {
        WRITE_ONCE(rz_hide_cacerts, false);
        rz_sync_mountinfo_probes();
    } else if (!strcmp(cmd, "ioac_reset on") ||
               !strcmp(cmd, "ioac_reset=1")) {
        WRITE_ONCE(rz_ioac_reset, true);
    } else if (!strcmp(cmd, "ioac_reset off") ||
               !strcmp(cmd, "ioac_reset=0")) {
        WRITE_ONCE(rz_ioac_reset, false);
    } else {
        return -EINVAL;
    }

    return 0;
}

int rz_mnt_guard_init(void) {
    unsigned long copy_mnt_addr = 0;
    unsigned long setuid_addr = 0;
    int ret;

    if (!rz_mnt_guard_enabled) {
        rz_pr_info("rezygisk_mnt_guard: disabled\n");
        return 0;
    }

    ret = rz_compat_mnt_init();
    if (ret) return ret;

    ret = rz_resolve_symbols(&copy_mnt_addr, &setuid_addr);
    if (ret) {
        rz_state_error = true;
        rz_pr_err("rezygisk_mnt_guard: symbol resolution failed: %d\n", ret);
        rz_mnt_guard_exit();
        return ret;
    }

    if (rz_unmount_mode == RZ_UMOUNT_SETUID_TW) {
        static const char *const candidates[] = {
            "cap_task_fix_setuid",
            "security_task_fix_setuid",
        };
        unsigned int ci;
        bool hooked = false;

        for (ci = 0; ci < ARRAY_SIZE(candidates); ci++) {
            const char *sym = candidates[ci];
            unsigned long addr = (ci == 0 && setuid_addr &&
                                  !strcmp(rz_setuid_hook_target, sym))
                                     ? setuid_addr
                                     : rz_resolve(sym);

            if (!addr) continue;
            rz_setuid_hook.label = sym;
            rz_setuid_probe.symbol_name = sym;
            rz_setuid_probe.addr = NULL;
            rz_setuid_probe.flags = 0;
            rz_setuid_hook_target = sym;
            rz_setuid_is_cap = (strcmp(sym, "cap_task_fix_setuid") == 0);

            if (rz_install_inline_hook(&rz_setuid_hook, addr,
                                       rz_guard_setuid_lsm) == 0) {
                rz_setuid_inline_active = true;
                hooked = true;
                break;
            }
            if (register_kprobe(&rz_setuid_probe) == 0) {
                rz_setuid_kprobe_active = true;
                hooked = true;
                break;
            }
            rz_pr_warn("rezygisk_mnt_guard: setuid hook failed for %s; "
                       "trying fallback\n",
                       sym);
        }
        if (!hooked) {
            rz_setuid_hook_target = "none";
            rz_setuid_is_cap = false;
            rz_pr_warn("rezygisk_mnt_guard: setuid hook unavailable; falling back to userspace\n");
            rz_unmount_mode = RZ_UMOUNT_NONE;
        }
    }

    if (rz_unmount_mode != RZ_UMOUNT_NONE) {
        INIT_DELAYED_WORK(&rz_pending_work, rz_pending_work_fn);
        rz_pending_work_initialized = true;
        WRITE_ONCE(rz_pending_work_ready, true);
    }

    if (rz_unmount_mode != RZ_UMOUNT_NONE && copy_mnt_addr) {
        ret = rz_install_inline_hook(&rz_copy_mnt_hook, copy_mnt_addr,
                                     rz_guard_copy_mnt_ns);
        if (ret) {
            if (rz_unmount_mode == RZ_UMOUNT_COPY_MNT_NS) {
                rz_state_error = true;
                rz_pr_err("rezygisk_mnt_guard: copy_mnt_ns patch failed: %d\n",
                          ret);
                rz_mnt_guard_exit();
                return ret;
            }
            rz_pr_warn("rezygisk_mnt_guard: copy_mnt_ns patch failed in "
                       "setuid mode: %d\n",
                       ret);
        }
    }

    rz_sync_mountinfo_probes();

    rz_active = true;
    rz_pr_info("rezygisk_mnt_guard: loaded copy_patch=%s setuid_patch=%s unmount_mode=%s\n",
               rz_copy_mnt_hook.patch_mode ? rz_copy_mnt_hook.patch_mode
                                           : "none",
               rz_setuid_inline_active
                   ? rz_setuid_hook.patch_mode
                   : (rz_setuid_kprobe_active ? "kprobe" : "none"),
               rz_unmount_mode_str());
    return 0;
}

void rz_mnt_guard_exit(void) {
    int i;
    int ret;
    bool had_hooks = rz_setuid_kprobe_active || rz_setuid_inline_active ||
                     rz_copy_mnt_hook.patched;
    bool setuid_live = false;
    bool copy_live = false;
    bool inflight_left = false;

    rz_unregister_mountinfo_probes();

    if (rz_setuid_kprobe_active) {
        unregister_kprobe(&rz_setuid_probe);
        rz_setuid_kprobe_active = false;
    }
    if (rz_setuid_inline_active) {
        ret = rz_restore_inline_hook(&rz_setuid_hook);
        if (ret) {
            rz_pr_err("rezygisk_mnt_guard: cannot restore setuid hook: %d; "
                      "reboot required\n",
                      ret);
            WRITE_ONCE(rz_reboot_required, true);
            rz_state_error = true;
            setuid_live = true;
        } else {
            rz_setuid_inline_active = false;
        }
    }

    ret = rz_restore_inline_hook(&rz_copy_mnt_hook);
    if (ret) {
        rz_pr_err("rezygisk_mnt_guard: cannot restore copy_mnt_ns: %d; "
                  "reboot required\n",
                  ret);
        WRITE_ONCE(rz_reboot_required, true);
        rz_state_error = true;
        copy_live = true;
    }

    WRITE_ONCE(rz_pending_work_ready, false);
    smp_wmb();

    if (had_hooks) {
        /*
         * Wait for any CPU that entered a hook trampoline prior to patch
         * restoration to publish its rz_inflight_inc() before draining.
         */
        synchronize_rcu();
        for (i = 0; i < RZ_PATCH_TIMEOUT_MS; i++) {
            if (rz_inflight_sum() == 0 && !atomic_read(&rz_tw_inflight))
                break;
            msleep(1);
        }
        if (rz_inflight_sum() != 0 || atomic_read(&rz_tw_inflight)) {
            rz_pr_err("rezygisk_mnt_guard: in-flight calls remain; reboot required\n");
            WRITE_ONCE(rz_reboot_required, true);
            rz_state_error = true;
            inflight_left = true;
        } else if (!setuid_live && !copy_live) {
            rz_call_synchronize_rcu_tasks();
        }
    }

    if (rz_pending_work_initialized) {
        cancel_delayed_work_sync(&rz_pending_work);
        rz_pending_work_initialized = false;
    }
    if (!inflight_left) {
        rz_flush_pending_ns();
        rz_uid_clear_exempt();
        rz_clear_all_gap_nodes();
        mutex_lock(&rz_native_ns_lock);
        WRITE_ONCE(rz_native_root_mnt, NULL);
        WRITE_ONCE(rz_native_root_group_id, 0);
        if (rz_native_nsproxy) {
            rz_put_nsproxy(rz_native_nsproxy);
            rz_native_nsproxy = NULL;
        }
        if (rz_native_mnt_ns) {
            rz_call_put_mnt_ns(rz_native_mnt_ns);
            rz_native_mnt_ns = NULL;
        }
        rz_native_ns_attempted = false;
        rz_native_ns_failures_streak = 0;
        mutex_unlock(&rz_native_ns_lock);
        rcu_barrier();
    }

    if (!setuid_live && !inflight_left) rz_free_inline_hook(&rz_setuid_hook);
    if (!copy_live && !inflight_left) rz_free_inline_hook(&rz_copy_mnt_hook);
    rz_active = false;
    rz_pr_info("rezygisk_mnt_guard: unloaded (reboot_required=%u)\n",
               READ_ONCE(rz_reboot_required) ? 1 : 0);
}
