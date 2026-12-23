// SPDX-License-Identifier: GPL-2.0
/*
 * Mount namespace normalization, module candidate filtering, and unmounting.
 */

#include <linux/atomic.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/ktime.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/mnt_namespace.h>
#include <linux/nsproxy.h>
#include <linux/path.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <uapi/linux/mount.h>

#include <mount.h>

#include "rz_mg_internal.h"

static const unsigned int rz_latency_upper_us[RZ_LATENCY_BUCKETS] = {
    10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 25000, 50000,
};

enum rz_ksu_source_state {
    RZ_KSU_SOURCE_UNKNOWN = 0,
    RZ_KSU_SOURCE_PRESENT,
    RZ_KSU_SOURCE_ABSENT,
};

static char rz_ksu_source_cache[64];
static DEFINE_SPINLOCK(rz_ksu_source_lock);
static atomic_t rz_ksu_source_state = ATOMIC_INIT(RZ_KSU_SOURCE_UNKNOWN);

static atomic64_t rz_guarded_namespaces = ATOMIC64_INIT(0);
static atomic64_t rz_scanned_mounts = ATOMIC64_INIT(0);
static atomic64_t rz_candidate_mounts = ATOMIC64_INIT(0);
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
static atomic64_t rz_mounts_removed = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_failures = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_shared_skips = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_root_skips = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_locked_skips = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_overflow = ATOMIC64_INIT(0);
static atomic64_t rz_dpath_failures = ATOMIC64_INIT(0);
static atomic64_t rz_unmount_passes = ATOMIC64_INIT(0);
static atomic64_t rz_clean_pid_calls = ATOMIC64_INIT(0);
static bool rz_last_root_shared;

void rz_mg_inc_normalize_failures(void) {
    atomic64_inc(&rz_normalize_failures);
}

void rz_mg_inc_unmount_failures(void) {
    atomic64_inc(&rz_unmount_failures);
}

void rz_mg_inc_skipped_no_storage(void) {
    atomic64_inc(&rz_skipped_no_storage);
}

void rz_mg_reset_guard_stats(void) {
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
    if (!*rz_mg_root_manager || !source) return false;
    return !strcasecmp(source, rz_mg_root_manager);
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

static bool rz_is_cacerts_tmpfs(const struct mount *mnt) {
    return mnt && mnt->mnt.mnt_sb && mnt->mnt.mnt_sb->s_type &&
           mnt->mnt.mnt_sb->s_type->name &&
           !strcmp(mnt->mnt.mnt_sb->s_type->name, "tmpfs") &&
           rz_dentry_under_name(READ_ONCE(mnt->mnt_mountpoint), "cacerts",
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

struct mount *rz_mg_top_stacked_root(struct mount *root) {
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
    bool track_stats = READ_ONCE(rz_mg_guard_stats);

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
                   rz_mg_starts_with(source, "/dev/block/loop")) {
            struct path path = {
                .mnt = &mnt->mnt,
                .dentry = mnt->mnt.mnt_root,
            };
            char *name =
                rz_mg_format_mount_path(&path, small_buf, sizeof(small_buf));

            if (PTR_ERR(name) == -ENAMETOOLONG) {
                char *big = rz_ensure_path_buf(path_buf);

                if (big) name = rz_mg_format_mount_path(&path, big, PATH_MAX);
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
            } else if (rz_mg_starts_with(rp, "/adb/modules")) {
                matched = true;
            }
        }

        if (!matched && READ_ONCE(rz_mg_hide_cacerts) &&
            rz_is_cacerts_tmpfs(mnt)) {
            struct path mount_path_obj = {
                .mnt = &mnt->mnt,
                .dentry = mnt->mnt.mnt_root,
            };
            char *mp = rz_mg_format_mount_path(&mount_path_obj, small_buf,
                                               sizeof(small_buf));

            if (PTR_ERR(mp) == -ENAMETOOLONG) {
                char *big = rz_ensure_path_buf(path_buf);

                if (big)
                    mp = rz_mg_format_mount_path(&mount_path_obj, big,
                                                 PATH_MAX);
            }
            if (!IS_ERR(mp) &&
                (!strcmp(mp, "/apex/com.android.conscrypt/cacerts") ||
                 !strcmp(mp, "/system/etc/security/cacerts") ||
                 rz_mg_starts_with(mp, "/apex/com.android.conscrypt@"))) {
                matched = true;
            }
        }

        if (!matched && rz_mountpoint_names_modules(mnt)) {
            struct path mount_path_obj = {
                .mnt = &mnt->mnt,
                .dentry = mnt->mnt.mnt_root,
            };
            char *mp = rz_mg_format_mount_path(&mount_path_obj, small_buf,
                                               sizeof(small_buf));

            if (PTR_ERR(mp) == -ENAMETOOLONG) {
                char *big = rz_ensure_path_buf(path_buf);

                if (big)
                    mp = rz_mg_format_mount_path(&mount_path_obj, big,
                                                 PATH_MAX);
            }
            if (IS_ERR(mp)) {
                atomic64_inc(&rz_dpath_failures);
                continue;
            }
            if (rz_mg_starts_with(mp, "/data/adb/modules")) matched = true;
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

unsigned int rz_mg_privatize_and_filter(struct mnt_namespace *ns,
                                        struct mount **candidates,
                                        unsigned int count, bool privatize,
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

    write_seqlock(rz_mg_syms.mount_lock);

    *root_shared = rz_root_chain_is_shared(root);
    WRITE_ONCE(rz_last_root_shared, *root_shared);

    if (privatize) {
        list_for_each_entry(mnt, &ns->list, mnt_list) {
            if (rz_is_stacked_root_mount(root, mnt)) continue;

            if (mnt->mnt.mnt_flags & MNT_SHARED) {
                rz_mg_call_change_mnt_propagation(mnt, MS_SLAVE);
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

            if (READ_ONCE(rz_mg_hide_cacerts) && rz_is_cacerts_tmpfs(mnt)) {
                is_cacerts_tmpfs = true;
                saved_gid = mnt->mnt_master
                                ? mnt->mnt_master->mnt_group_id
                                : mnt->mnt_group_id;
            }
            if ((privatize || privatize_candidates) &&
                ((mnt->mnt.mnt_flags & MNT_SHARED) || mnt->mnt_master)) {
                rz_mg_call_change_mnt_propagation(mnt, MS_PRIVATE);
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

    write_sequnlock(rz_mg_syms.mount_lock);
    if (privatized) atomic64_add(privatized, &rz_privatized);
    return written;
}

int rz_mg_apply_guard_locked(struct mnt_namespace *ns, char *path_buf,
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

    start_ns = READ_ONCE(rz_mg_guard_stats) ? ktime_get_ns() : 0;

    if (!do_unmount) {
        bool ignored_root_shared = false;

        atomic64_inc(&rz_guarded_namespaces);
        if (do_privatize)
            rz_mg_privatize_and_filter(ns, NULL, 0, true, false,
                                       &ignored_root_shared, NULL, NULL, NULL,
                                       0);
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
                    heap_cands =
                        kcalloc(heap_cap, sizeof(*heap_cands), GFP_NOFS);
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
                    rz_mg_privatize_and_filter(ns, NULL, 0, true, false,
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

            count = rz_mg_privatize_and_filter(
                ns, candidates, count, do_privatize && pass == 0, !do_privatize,
                &root_shared, &transient_skip, cacerts_gids, &cacerts_gid_cnt,
                ARRAY_SIZE(cacerts_gids));
            if (!count) {
                if (!transient_skip) completed = true;
                break;
            }

            if (READ_ONCE(rz_mg_require_private_root) && root_shared) {
                atomic64_add(count, &rz_unmount_root_skips);
                if (deterministic_skip) *deterministic_skip = true;
                break;
            }

            rz_sort_candidates(candidates, count);
            before_mounts = ns->mounts;
            write_seqlock(rz_mg_syms.mount_lock);
            for (i = 0; i < count; i++) {
                struct mount *m = candidates[i];

                if (!m || m->mnt_ns != ns || (m->mnt.mnt_flags & MNT_UMOUNT))
                    continue;
                rz_mg_call_umount_tree(m, 0);
            }
            write_sequnlock(rz_mg_syms.mount_lock);
            after_mounts = ns->mounts;

            rz_mg_call_namespace_unlock();
            if (before_mounts > after_mounts) {
                atomic64_add(before_mounts - after_mounts, &rz_mounts_removed);
                any_removed = true;
            }
            atomic64_inc(&rz_unmount_passes);

            down_write(rz_mg_syms.namespace_sem);
            if (record_gaps && before_mounts > after_mounts &&
                cacerts_gid_cnt > 0 && READ_ONCE(rz_mg_mountinfo_remap) &&
                rz_mg_mountinfo_gap_record_enabled()) {
                int missing_gids[RZ_MAX_GAP_IDS];
                unsigned int missing_cnt;

                missing_cnt = rz_mg_mountinfo_collect_missing_gids_locked(
                    ns, cacerts_gids, cacerts_gid_cnt, missing_gids);
                if (missing_cnt > 0)
                    rz_mg_mountinfo_record_gap_ids_batch(ns, missing_gids,
                                                         missing_cnt);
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

bool rz_mg_ns_has_user_storage_locked(struct mnt_namespace *ns, char *buf) {
    struct mount *m;

    list_for_each_entry(m, &ns->list, mnt_list) {
        struct path path = {
            .mnt = &m->mnt,
            .dentry = m->mnt.mnt_root,
        };
        const char *source = m->mnt_devname;
        char *name;

        if (!path.dentry) continue;
        if (source && *source && !rz_mg_starts_with(source, "tmpfs") &&
            !rz_mg_starts_with(source, "sdcardfs") &&
            !rz_mg_starts_with(source, "fuse") &&
            !rz_mg_starts_with(source, "/dev/fuse") &&
            !rz_mg_starts_with(source, "/data/media") &&
            !rz_mg_starts_with(source, "overlay") &&
            !rz_mg_starts_with(source, "/dev/block/"))
            continue;
        name = rz_mg_format_mount_path(&path, buf, PATH_MAX);
        if (IS_ERR(name)) continue;

        if (rz_mg_starts_with(name, "/mnt/user/") ||
            rz_mg_starts_with(name, "/mnt/pass_through/") ||
            !strcmp(name, "/storage/emulated") ||
            !strcmp(name, "/storage/self/primary"))
            return true;
    }
    return false;
}

int rz_mg_clean_pid_ns(pid_t pid) {
    struct task_struct *task;
    struct mnt_namespace *ns = NULL;
    bool normalized = false;
    int ret;

    if (pid <= 1) return -EINVAL;
    if (!rz_mg_syms.umount_tree || !rz_mg_syms.namespace_unlock ||
        !rz_mg_syms.put_mnt_ns || !rz_mg_syms.namespace_sem ||
        !rz_mg_syms.mount_lock || !rz_mg_syms.change_mnt_propagation)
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
    if (rz_mg_syms.init_nsproxy && ns == rz_mg_syms.init_nsproxy->mnt_ns) {
        rz_mg_call_put_mnt_ns(ns);
        return -EPERM;
    }

    down_write(rz_mg_syms.namespace_sem);
    ret = rz_mg_apply_guard_locked(ns, NULL, &normalized, NULL, false, true,
                                   true, NULL);
    up_write(rz_mg_syms.namespace_sem);

    rz_mg_call_put_mnt_ns(ns);
    if (!ret) atomic64_inc(&rz_clean_pid_calls);
    return ret;
}

void rz_mg_normalize_format_status_core(struct rz_strbuf *sb) {
    unsigned int bucket;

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
}

void rz_mg_normalize_format_status_mounts(struct rz_strbuf *sb) {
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
}

void rz_mg_normalize_format_status_tail(struct rz_strbuf *sb) {
    rz_sb_printf(sb, "clean_pid_calls=%llu\n",
                 atomic64_read(&rz_clean_pid_calls));
    rz_sb_printf(sb, "last_root_shared=%u\n",
                 READ_ONCE(rz_last_root_shared) ? 1 : 0);
    rz_sb_printf(sb, "skipped_no_storage=%llu\n",
                 atomic64_read(&rz_skipped_no_storage));
}
