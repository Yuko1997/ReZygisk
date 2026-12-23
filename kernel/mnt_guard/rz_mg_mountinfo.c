// SPDX-License-Identifier: GPL-2.0
/*
 * Mountinfo peer-group gap tracking and show_mountinfo kretprobe remapping.
 */

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/hashtable.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/mnt_namespace.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uidgid.h>
#include <asm/barrier.h>

#include <mount.h>

#include "rz_bench_stats.h"
#include "rz_mg_internal.h"

#define RZ_GAP_HT_BITS   8
#define RZ_MAX_GAP_NODES 1024u

struct rz_ns_gap_node {
    struct hlist_node node;
    struct rcu_head rcu;
    struct mnt_namespace *ns;
    u64 ns_seq;
    unsigned int count;
    int ids[RZ_MAX_GAP_IDS];
};

struct rz_show_mountinfo_inst {
    struct seq_file *m;
    size_t start_pos;
    int gap_ids[RZ_MAX_GAP_IDS];
    unsigned int gap_count;
    bool skip;
};

static DEFINE_SPINLOCK(rz_gap_ids_lock);
static DEFINE_HASHTABLE(rz_gap_ht, RZ_GAP_HT_BITS);
static atomic_t rz_gap_node_count = ATOMIC_INIT(0);
static atomic64_t rz_gap_reaped = ATOMIC64_INIT(0);
static bool rz_ns_free_probe_active;
static bool rz_gap_record_enabled;
static const char *rz_ns_free_probe_sym = "none";

/* Read-only mirror synced from rz_mg_native_ns.c to break module cycle. */
static struct mnt_namespace *rz_mi_native_mnt_ns;
static int rz_mi_native_root_group_id;

static atomic64_t rz_mountinfo_remap_calls = ATOMIC64_INIT(0);
static atomic64_t rz_mountinfo_remap_rewrites = ATOMIC64_INIT(0);
static atomic64_t rz_mountinfo_gap_collisions = ATOMIC64_INIT(0);
static DEFINE_MUTEX(rz_mountinfo_probe_lock);
struct rz_mi_inflight_pcpu {
    u64 inc;
    u64 dec;
};

static struct rz_mi_inflight_pcpu __percpu *rz_mi_inflight_pcpu;
static struct rz_inline_hook rz_show_mountinfo_hook = {
    .label = "show_mountinfo",
};
static struct rz_arm64_hook_ops rz_mi_hook_ops;
static bool rz_mountinfo_probes_active;
static bool rz_mountinfo_inline_active;
static bool rz_mountinfo_kretprobe_active;
static const char *rz_mountinfo_hook_mode = "none";
RZ_BENCH_DEFINE(rz_mnt_show_bench);

typedef int (*rz_show_mountinfo_fn)(struct seq_file *m, struct vfsmount *mnt);

static inline void rz_mi_inflight_inc(void) {
    this_cpu_inc(rz_mi_inflight_pcpu->inc);
}

static inline void rz_mi_inflight_dec(void) {
    /* Pair with smp_rmb() in rz_mi_inflight_sum() so dec never leads inc. */
    smp_wmb();
    this_cpu_inc(rz_mi_inflight_pcpu->dec);
}

static inline long rz_mi_inflight_sum(void) {
    u64 decs = 0, incs = 0;
    int cpu;

    if (!rz_mi_inflight_pcpu) return 0L;
    for_each_possible_cpu(cpu)
        decs += READ_ONCE(per_cpu_ptr(rz_mi_inflight_pcpu, cpu)->dec);
    smp_rmb();
    for_each_possible_cpu(cpu)
        incs += READ_ONCE(per_cpu_ptr(rz_mi_inflight_pcpu, cpu)->inc);
    return (incs > decs) ? (long)(incs - decs) : 0L;
}

void rz_mg_mountinfo_set_native_target(struct mnt_namespace *ns, int root_gid) {
    WRITE_ONCE(rz_mi_native_mnt_ns, ns);
    WRITE_ONCE(rz_mi_native_root_group_id, root_gid);
}

bool rz_mg_mountinfo_is_active(void) {
    return READ_ONCE(rz_mountinfo_probes_active);
}

bool rz_mg_mountinfo_gap_record_enabled(void) {
    return READ_ONCE(rz_gap_record_enabled);
}

static_assert(RZ_MAX_GAP_IDS <= 32, "gap mask requires <= 32 entries");

unsigned int rz_mg_mountinfo_collect_missing_gids_locked(
    struct mnt_namespace *ns, const int *gids, unsigned int gid_cnt,
    int *missing_out) {
    u32 remaining_mask;
    unsigned int missing_cnt = 0;
    struct mount *m;

    if (!ns || !gids || gid_cnt == 0 || !missing_out) return 0;
    if (gid_cnt > RZ_MAX_GAP_IDS) gid_cnt = RZ_MAX_GAP_IDS;
    remaining_mask = (gid_cnt == 32) ? ~0u : ((1u << gid_cnt) - 1u);

    /* Single pass over ns->list scanning only still-missing gid bits. */
    list_for_each_entry(m, &ns->list, mnt_list) {
        int m_gid = m->mnt_master ? m->mnt_master->mnt_group_id
                                  : m->mnt_group_id;
        u32 pending = remaining_mask;

        while (pending) {
            unsigned int i = __ffs(pending);
            int g = gids[i];

            pending &= pending - 1u;
            if (m_gid == g || m->mnt_group_id == g) {
                remaining_mask &= ~(1u << i);
                if (!remaining_mask) return 0;
            }
        }
    }

    while (remaining_mask) {
        unsigned int i = __ffs(remaining_mask);

        remaining_mask &= remaining_mask - 1u;
        if (gids[i] > 1) missing_out[missing_cnt++] = gids[i];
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

void rz_mg_mountinfo_record_gap_ids_batch(struct mnt_namespace *ns,
                                          const int *gids,
                                          unsigned int gid_cnt) {
    struct rz_ns_gap_node *old_node, *new_node;
    unsigned long flags;
    unsigned int i, inserted = 0;
    bool need_alloc = false;
    u64 ns_seq;
    gfp_t gfp;

    if (!ns || !gids || gid_cnt == 0) return;
    if (!READ_ONCE(rz_mg_mountinfo_remap) || !READ_ONCE(rz_gap_record_enabled))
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
    if (!READ_ONCE(rz_mg_mountinfo_remap) ||
        !READ_ONCE(rz_gap_record_enabled)) {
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

void rz_mg_mountinfo_transfer_ns_gaps(struct mnt_namespace *old_ns,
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
    int nat_gid = READ_ONCE(rz_mi_native_root_group_id);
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

    if (nat_gid > 1 && ns != READ_ONCE(rz_mi_native_mnt_ns)) {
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

void rz_mg_mountinfo_clear_all_gaps(void) {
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

static unsigned int rz_show_mountinfo_prepare(struct seq_file *m,
                                              int *gap_ids_out) {
    struct proc_mounts *pm;
    struct mnt_namespace *target_ns;
    uid_t uid;

    if (!READ_ONCE(rz_mg_mountinfo_remap) || !READ_ONCE(rz_mg_normalize) ||
        !rz_mg_policy_is_synced() ||
        (atomic_read(&rz_gap_node_count) == 0 &&
         READ_ONCE(rz_mi_native_root_group_id) <= 1))
        return 0;

    if (!m) return 0;

    pm = (struct proc_mounts *)READ_ONCE(m->private);
    target_ns = pm ? READ_ONCE(pm->ns)
                   : (current->nsproxy ? READ_ONCE(current->nsproxy->mnt_ns)
                                       : NULL);
    if (!target_ns || target_ns == READ_ONCE(rz_mi_native_mnt_ns)) return 0;

    uid = from_kuid_munged(&init_user_ns, current_uid());
    if (!(uid == RZ_AID_WEBVIEW_ZYGOTE ||
          (uid >= READ_ONCE(rz_mg_unmount_min_uid) &&
           (uid % 100000u) >= RZ_DEFAULT_MIN_UID)) ||
        rz_mg_uid_is_exempt(uid))
        return 0;

    return rz_snapshot_gap_ids(target_ns, gap_ids_out, RZ_MAX_GAP_IDS);
}

static noinline void rz_show_mountinfo_rewrite(struct seq_file *m,
                                               size_t start_pos,
                                               const int *gap_ids,
                                               unsigned int gap_count) {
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

    if (!m || !m->buf || seq_has_overflowed(m) || m->count <= start_pos)
        return;

    line = m->buf + start_pos;
    len = m->count - start_pos;
    if (len < 12) return;

    for (i = 0; i + 2 < len; i++) {
        if (line[i] == ' ' && line[i + 1] == '-' && line[i + 2] == ' ') {
            sep_off = i;
            found_sep = true;
            break;
        }
    }
    if (!found_sep) return;

    for (i = 0; i < sep_off; i++) {
        if (line[i] == ' ') {
            spaces++;
            if (spaces == 6) {
                opt_start = i + 1;
                break;
            }
        }
    }
    if (spaces < 6 || opt_start >= sep_off) return;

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
            if (new_len + 1 >= sizeof(new_opts)) return;
            new_opts[new_len++] = ' ';
        }

        if (pfx && rz_parse_pos_dec(line + tok_start + pfx_len,
                                    tok_len - pfx_len, &orig_id) == 0) {
            unsigned int g;
            int shift = 0;

            for (g = 0; g < gap_count; g++) {
                if (orig_id > gap_ids[g]) {
                    shift++;
                } else if (orig_id == gap_ids[g]) {
                    /* Unexpected live reference to a recorded gap ID; abort
                       remapping this line so shifted IDs cannot collide. */
                    atomic64_inc(&rz_mountinfo_gap_collisions);
                    return;
                } else {
                    break;
                }
            }
            if (shift > 0) {
                int virt_id = orig_id - shift;
                int n;

                changed = true;
                if (new_len + pfx_len + 12 >= sizeof(new_opts)) return;
                memcpy(new_opts + new_len, pfx, pfx_len);
                new_len += pfx_len;
                n = snprintf(new_opts + new_len, sizeof(new_opts) - new_len,
                             "%d", virt_id);
                if (n <= 0 || (size_t)n >= sizeof(new_opts) - new_len) return;
                new_len += (size_t)n;
            } else {
                if (new_len + tok_len >= sizeof(new_opts)) return;
                memcpy(new_opts + new_len, line + tok_start, tok_len);
                new_len += tok_len;
            }
        } else {
            if (new_len + tok_len >= sizeof(new_opts)) return;
            memcpy(new_opts + new_len, line + tok_start, tok_len);
            new_len += tok_len;
        }

        if (i < sep_off && line[i] == ' ') i++;
    }

    if (!changed) return;
    if (new_len == old_opt_len &&
        !memcmp(line + opt_start, new_opts, old_opt_len))
        return;

    delta = (ssize_t)new_len - (ssize_t)old_opt_len;
    if (delta > 0 && m->count + (size_t)delta >= m->size) return;

    if (delta != 0) {
        size_t tail_len = len - sep_off;
        memmove(line + opt_start + new_len, line + sep_off, tail_len);
        m->count = (size_t)((ssize_t)m->count + delta);
    }
    memcpy(line + opt_start, new_opts, new_len);
    atomic64_inc(&rz_mountinfo_remap_rewrites);
}

static noinline int __nocfi rz_call_orig_show_mountinfo(struct seq_file *m,
                                                        struct vfsmount *mnt) {
    return ((rz_show_mountinfo_fn)rz_show_mountinfo_hook.trampoline)(m, mnt);
}

static noinline int __nocfi rz_show_mountinfo_inline(struct seq_file *m,
                                                     struct vfsmount *mnt) {
    int gap_ids[RZ_MAX_GAP_IDS];
    unsigned int gap_count;
    size_t start_pos;
    int ret;
    u64 bench_t0;
    bool do_sample;

    rz_mi_inflight_inc();
    RZ_BENCH_SAMPLE_START(rz_mnt_show_bench, bench_t0, do_sample);

    gap_count = rz_show_mountinfo_prepare(m, gap_ids);
    if (likely(gap_count == 0)) {
        RZ_BENCH_INC(rz_mnt_show_bench, fast_exits);
        RZ_BENCH_SAMPLE_END(rz_mnt_show_bench, bench_t0, do_sample);
        ret = rz_call_orig_show_mountinfo(m, mnt);
        rz_mi_inflight_dec();
        return ret;
    }

    start_pos = m->count;
    RZ_BENCH_INC(rz_mnt_show_bench, slow_hits);
    RZ_BENCH_SAMPLE_END(rz_mnt_show_bench, bench_t0, do_sample);

    ret = rz_call_orig_show_mountinfo(m, mnt);
    if (ret == 0) rz_show_mountinfo_rewrite(m, start_pos, gap_ids, gap_count);
    rz_mi_inflight_dec();
    return ret;
}

static int rz_show_mountinfo_entry(struct kretprobe_instance *ri,
                                   struct pt_regs *regs) {
    struct rz_show_mountinfo_inst *inst =
        (struct rz_show_mountinfo_inst *)ri->data;
    struct seq_file *m = (struct seq_file *)regs->regs[0];
    unsigned int gap_count;
    u64 bench_t0;
    bool do_sample;

    RZ_BENCH_SAMPLE_START(rz_mnt_show_bench, bench_t0, do_sample);

    gap_count = rz_show_mountinfo_prepare(m, inst->gap_ids);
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

    if (inst->skip) return 0;
    if ((int)regs_return_value(regs) != 0) return 0;
    rz_show_mountinfo_rewrite(inst->m, inst->start_pos, inst->gap_ids,
                              inst->gap_count);
    return 0;
}

static struct kretprobe rz_show_mountinfo_probe = {
    .entry_handler = rz_show_mountinfo_entry,
    .handler = rz_show_mountinfo_return,
    .data_size = sizeof(struct rz_show_mountinfo_inst),
    .maxactive = 64,
    .kp.symbol_name = "show_mountinfo",
};

static void rz_mi_unregister_show_locked(void) {
    if (rz_mountinfo_kretprobe_active) {
        unregister_kretprobe(&rz_show_mountinfo_probe);
        rz_mountinfo_kretprobe_active = false;
        rz_mountinfo_hook_mode = "none";
        WRITE_ONCE(rz_mountinfo_probes_active, false);
    }

    if (rz_mountinfo_inline_active) {
        int ret;
        int i;

        ret = rz_arm64_hook_restore(&rz_show_mountinfo_hook);
        if (ret) {
            rz_pr_err("rezygisk_mnt_guard: cannot restore show_mountinfo: %d; "
                      "reboot required\n",
                      ret);
            WRITE_ONCE(rz_mg_reboot_required, true);
            rz_mg_state_error = true;
            return;
        }
        synchronize_rcu();
        for (i = 0; i < RZ_PATCH_TIMEOUT_MS; i++) {
            if (rz_mi_inflight_sum() == 0) break;
            msleep(1);
        }
        if (rz_mi_inflight_sum() != 0) {
            rz_pr_err("rezygisk_mnt_guard: in-flight show_mountinfo calls remain; "
                      "reboot required\n");
            WRITE_ONCE(rz_mg_reboot_required, true);
            rz_mg_state_error = true;
            return;
        }
        rz_mg_call_synchronize_rcu_tasks();
        rz_arm64_hook_free(&rz_show_mountinfo_hook);
        rz_mountinfo_inline_active = false;
        rz_mountinfo_hook_mode = "none";
        WRITE_ONCE(rz_mountinfo_probes_active, false);
    }
}

static bool rz_mi_register_show_locked(void) {
    unsigned long addr;
    int maxa;

    if (READ_ONCE(rz_mg_reboot_required)) return false;

    if (!rz_mi_inflight_pcpu)
        rz_mi_inflight_pcpu = alloc_percpu(struct rz_mi_inflight_pcpu);

    rz_mg_fill_hook_ops(&rz_mi_hook_ops);
    addr = rz_mi_inflight_pcpu ? rz_mg_resolve("show_mountinfo") : 0;
    if (addr) {
        char name[128];

        sprint_symbol(name, addr);
        if (strstr(name, "show_mountinfo") &&
            rz_arm64_hook_install(&rz_show_mountinfo_hook, &rz_mi_hook_ops,
                                  addr, rz_show_mountinfo_inline,
                                  rz_mg_force_b16) == 0) {
            rz_mountinfo_inline_active = true;
            rz_mountinfo_hook_mode = rz_show_mountinfo_hook.patch_mode
                                         ? rz_show_mountinfo_hook.patch_mode
                                         : "b";
            WRITE_ONCE(rz_mountinfo_probes_active, true);
            return true;
        }
        rz_pr_warn("rezygisk_mnt_guard: show_mountinfo inline hook unavailable; "
                   "falling back to kretprobe\n");
    }

    maxa = max_t(int, 64, num_possible_cpus() * 2);
    rz_show_mountinfo_probe.kp.addr = NULL;
    rz_show_mountinfo_probe.kp.flags = 0;
    rz_show_mountinfo_probe.maxactive = maxa;
    if (register_kretprobe(&rz_show_mountinfo_probe) == 0) {
        rz_mountinfo_kretprobe_active = true;
        rz_mountinfo_hook_mode = "kretprobe";
        WRITE_ONCE(rz_mountinfo_probes_active, true);
        return true;
    }

    rz_mountinfo_hook_mode = "none";
    rz_pr_warn("rezygisk_mnt_guard: show_mountinfo kretprobe unavailable\n");
    return false;
}

void rz_mg_mountinfo_sync_probes(void) {
    unsigned long flags;
    bool hide_ca;
    bool remap;
    bool can_remap;
    bool have_gaps;
    bool want_show;
    bool want_free;
    bool record_enabled;

    mutex_lock(&rz_mountinfo_probe_lock);
    hide_ca = READ_ONCE(rz_mg_hide_cacerts);
    remap = READ_ONCE(rz_mg_mountinfo_remap);
    can_remap =
        (rz_mg_unmount_mode != RZ_UMOUNT_NONE) && rz_mg_native_ns_supported();
    have_gaps = atomic_read(&rz_gap_node_count) > 0;

    want_show =
        can_remap && remap &&
        (hide_ca || READ_ONCE(rz_mi_native_root_group_id) > 1 || have_gaps);
    if (want_show && !rz_mountinfo_probes_active) {
        rz_mi_register_show_locked();
    } else if (!want_show && rz_mountinfo_probes_active) {
        spin_lock_irqsave(&rz_gap_ids_lock, flags);
        WRITE_ONCE(rz_gap_record_enabled, false);
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        rz_mi_unregister_show_locked();
    }

    /* Drop stale gap nodes once remapping is disabled so the free kprobe can
       be unregistered immediately without leaking unreaped entries. */
    if ((!can_remap || !remap) && have_gaps) {
        spin_lock_irqsave(&rz_gap_ids_lock, flags);
        WRITE_ONCE(rz_gap_record_enabled, false);
        spin_unlock_irqrestore(&rz_gap_ids_lock, flags);
        rz_mg_mountinfo_clear_all_gaps();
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
           both flags under rz_gap_ids_lock so record_gap_ids_batch() cannot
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

void rz_mg_mountinfo_unregister_probes(void) {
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
    if (rz_mountinfo_probes_active) rz_mi_unregister_show_locked();
    if (!rz_mountinfo_inline_active && !READ_ONCE(rz_mg_reboot_required) &&
        rz_mi_inflight_pcpu) {
        free_percpu(rz_mi_inflight_pcpu);
        rz_mi_inflight_pcpu = NULL;
    }
    mutex_unlock(&rz_mountinfo_probe_lock);
}

void rz_mg_mountinfo_format_status(struct rz_strbuf *sb) {
    int snap[RZ_MAX_GAP_IDS];
    unsigned int ns_cnt = 0;
    unsigned int n;
    unsigned int gi;

    rz_sb_printf(sb, "mountinfo_remap=%u\n",
                 READ_ONCE(rz_mg_mountinfo_remap) ? 1 : 0);
    rz_sb_printf(sb, "mountinfo_remap_active=%u\n",
                 READ_ONCE(rz_mountinfo_probes_active) ? 1 : 0);
    rz_sb_printf(sb, "mountinfo_hook=%s\n", READ_ONCE(rz_mountinfo_hook_mode));
    rz_sb_printf(sb, "mountinfo_remap_calls=%llu\n",
                 atomic64_read(&rz_mountinfo_remap_calls));
    rz_sb_printf(sb, "mountinfo_remap_rewrites=%llu\n",
                 atomic64_read(&rz_mountinfo_remap_rewrites));
    rz_sb_printf(sb, "mountinfo_gap_collisions=%llu\n",
                 atomic64_read(&rz_mountinfo_gap_collisions));
    rz_sb_printf(sb, "mountinfo_gap_id=%d\n",
                 READ_ONCE(rz_mi_native_root_group_id));

    n = rz_snapshot_gap_ids_summary(snap, RZ_MAX_GAP_IDS, &ns_cnt);
    rz_sb_printf(sb, "mountinfo_gap_ns=%u\n", ns_cnt);
    rz_sb_printf(sb, "mountinfo_gap_reaped=%llu\n",
                 atomic64_read(&rz_gap_reaped));
    rz_sb_printf(sb, "mountinfo_gap_probe=%s\n", rz_ns_free_probe_sym);
    rz_sb_printf(sb, "mountinfo_gap_ids=");
    for (gi = 0; gi < n; gi++)
        rz_sb_printf(sb, "%s%d", gi ? "," : "", snap[gi]);
    rz_sb_printf(sb, "\n");
}

void rz_mg_mountinfo_format_bench(struct rz_strbuf *sb) {
    RZ_BENCH_FORMAT(sb, "mnt_show", rz_mnt_show_bench);
}
