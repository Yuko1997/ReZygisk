// SPDX-License-Identifier: GPL-2.0
/*
 * ReZygisk kernel UID visibility hiding (inspired by hma-uidfake).
 *
 * Redirects getpriority/setpriority/ioprio_get/ioprio_set slots in
 * sys_call_table (and compat_sys_call_table when CONFIG_COMPAT is enabled)
 * after verifying the slot holds the expected resolved syscall symbol.
 *
 * On a matching (caller_uid, target_uid) rule, the wrapper copies pt_regs on
 * the stack, rewrites the uid argument to a low non-existent UID in the same
 * uidhash bucket, and calls the original syscall so the kernel takes its own
 * find_user() miss path without touching the task's pt_regs or using seccomp.
 */

#include <asm/cacheflush.h>
#include <asm/fixmap.h>
#include <asm/pgtable.h>
#include <asm/unistd.h>
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/hash.h>
#include <linux/ioprio.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/log2.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/resource.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/stop_machine.h>
#include <linux/string.h>
#include <linux/uidgid.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "include/rz_bench_stats.h"
#include "rz_kernel.h"

#define RZ_UID_HIDE_ABI         1u
#define RZ_UID_HIDE_MAX_RULES   4096u
#define RZ_UID_HASH_BUCKETS     128u
/* Place fake UIDs outside app (10000..19999), SDK sandbox (20000..29999),
   and isolated (90000..99999) ranges. */
#define RZ_FAKE_UID_BASE        70001u
#define RZ_USER_UID_STRIDE      100000u

#define RZ_USE_KCFI (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0))

typedef long (*rz_syscall_fn_t)(const struct pt_regs *);
typedef void (*rz_set_fixmap_fn)(enum fixed_addresses idx, phys_addr_t phys,
                                 pgprot_t prot);
typedef long (*rz_copy_nofault_fn)(void *dst, const void *src, size_t size);

bool rz_uid_hide_enabled;
module_param_named(uid_hide, rz_uid_hide_enabled, bool, 0600);
MODULE_PARM_DESC(uid_hide,
                 "Hide configured app UIDs from getpriority/ioprio queries "
                 "(default: false)");

struct rz_uid_rule {
    uid_t caller_uid;
    uid_t target_uid;
};

struct rz_uid_hook_slot {
    unsigned int nr;
    unsigned int nr_resolved;
    rz_syscall_fn_t ours;
    rz_syscall_fn_t orig;
    const char *sym64;
    const char *sym32;
    unsigned long *slot_addr;
    bool installed;
};

struct rz_patch_ptr_args {
    unsigned long *slot;
    unsigned long new_val;
    unsigned long expected_val;
    int err;
};

struct rz_uid_u32_table {
    u32 *keys;
    unsigned int mask;
    u8 bits;
};

struct rz_uid_u64_table {
    u64 *keys;
    unsigned int mask;
    u8 bits;
};

struct rz_uid_rule_index {
    struct rcu_head rcu;
    struct work_struct free_work;
    bool wildcard_all;
    unsigned int rule_count;
    u64 wt_bloom;
    u64 wc_bloom;
    u64 ex_bloom;
    struct rz_uid_u32_table wildcard_target; /* target == 0, key = caller_uid */
    struct rz_uid_u32_table wildcard_caller; /* caller == 0, key = target_uid */
    struct rz_uid_u64_table exact;           /* key = (caller << 32) | target */
};

static DEFINE_MUTEX(rz_uid_hide_lock);

static struct rz_uid_rule *rz_rules;
static unsigned int rz_rules_count;
static bool rz_rules_dirty;
static struct rz_uid_rule_index __rcu *rz_rules_index;
static struct workqueue_struct *rz_uid_free_wq;
static bool rz_uid_policy_synced;
static bool rz_uid_hooks_active;
static bool rz_uid_reboot_required;
static bool rz_uid_module_pinned;
static atomic_t rz_uid_last_err = ATOMIC_INIT(0);
struct rz_uid_stats_pcpu {
    u64 queries;
    u64 hits;
};

static struct rz_uid_stats_pcpu __percpu *rz_uid_stats_pcpu;
RZ_BENCH_DEFINE(rz_uid_bench);

static unsigned long rz_text_start;
static unsigned long rz_text_end;
static unsigned long *rz_kimage_voffset_ptr;
static unsigned long rz_set_fixmap_addr;
static unsigned long rz_copy_to_nofault_addr;
static unsigned long rz_fixmap_top;
static bool rz_patch_ready;

static unsigned long rz_fake_uids[RZ_UID_HASH_BUCKETS];

static unsigned long *rz_sys_call_table;
#ifdef CONFIG_COMPAT
static unsigned long *rz_compat_sys_call_table;
#endif

static inline unsigned int rz_uidhash_bucket(unsigned int uid) {
    return ((uid >> 7) + uid) & (RZ_UID_HASH_BUCKETS - 1u);
}

static void rz_init_fake_uid_pool(void) {
    unsigned int b;

    for (b = 0; b < RZ_UID_HASH_BUCKETS; b++) {
        unsigned int u = RZ_FAKE_UID_BASE;

        while (rz_uidhash_bucket(u) != b) u++;
        rz_fake_uids[b] = u;
    }
}

static unsigned long rz_resolve_sym_kprobe(const char *name) {
    struct kprobe kp = {
        .symbol_name = name,
    };
    unsigned long addr;

    if (register_kprobe(&kp)) return 0;
    addr = (unsigned long)kp.addr;
    unregister_kprobe(&kp);
    return addr;
}

static unsigned long rz_resolve_sym(const char *name) {
    unsigned long addr;

    if (!name || !*name) return 0;
    addr = rz_kallsyms_lookup(name);
    if (!addr) addr = rz_resolve_sym_kprobe(name);
    return addr;
}

static noinline void __nocfi rz_call_set_fixmap(enum fixed_addresses idx,
                                                phys_addr_t phys,
                                                pgprot_t prot) {
    ((rz_set_fixmap_fn)rz_set_fixmap_addr)(idx, phys, prot);
}

static noinline long __nocfi rz_call_copy_to_nofault(void *dst, const void *src,
                                                     size_t size) {
    return ((rz_copy_nofault_fn)rz_copy_to_nofault_addr)(dst, src, size);
}

static unsigned long rz_fixmap_va(unsigned long top, enum fixed_addresses idx) {
    return top - ((unsigned long)idx << PAGE_SHIFT);
}

static int rz_uid_patch_init(void) {
    unsigned long vmemmap_sym;
    int ret;

    if (rz_patch_ready) return 0;

    ret = rz_compat_uid_init();
    if (ret) return ret;

    rz_text_start = rz_resolve_sym("_stext");
    rz_text_end = rz_resolve_sym("_end");
    rz_kimage_voffset_ptr = (unsigned long *)rz_resolve_sym("kimage_voffset");
    rz_set_fixmap_addr = rz_resolve_sym("__set_fixmap");
    rz_copy_to_nofault_addr = rz_resolve_sym("copy_to_kernel_nofault");
    vmemmap_sym = rz_resolve_sym("vmemmap");

    if (!rz_text_start || !rz_text_end || rz_text_start >= rz_text_end ||
        !rz_kimage_voffset_ptr || !rz_set_fixmap_addr ||
        !rz_copy_to_nofault_addr) {
        return -ENOENT;
    }

    if (vmemmap_sym) {
        unsigned long vbase = 0;

        if (rz_compat_copy_from_kernel_nofault(&vbase, (void *)vmemmap_sym,
                                               sizeof(vbase)) == 0 &&
            vbase > SZ_32M) {
            rz_fixmap_top = vbase - SZ_32M;
        }
    }

    rz_patch_ready = true;
    return 0;
}

static int rz_write_ro_ptr_stopped(void *data) {
    struct rz_patch_ptr_args *args = data;
    unsigned long target = (unsigned long)args->slot;
    unsigned long cur = 0;
    unsigned long page_off;
    unsigned long kimage_voff = 0;
    phys_addr_t phys;
    unsigned long tops[2];
    int n_tops = 0;
    int t;
    bool written = false;

    if (target < rz_text_start || target + sizeof(unsigned long) > rz_text_end) {
        args->err = -EINVAL;
        return 0;
    }

    if (rz_compat_copy_from_kernel_nofault(&cur, args->slot, sizeof(cur))) {
        args->err = -EFAULT;
        return 0;
    }
    if (args->expected_val && cur != args->expected_val) {
        args->err = -EBUSY;
        return 0;
    }

    if (rz_compat_copy_from_kernel_nofault(&kimage_voff, rz_kimage_voffset_ptr,
                                           sizeof(kimage_voff))) {
        args->err = -EFAULT;
        return 0;
    }

    phys = (phys_addr_t)(target - kimage_voff);
    page_off = target & ~PAGE_MASK;

    tops[n_tops++] = FIXADDR_TOP;
    if (rz_fixmap_top && rz_fixmap_top != FIXADDR_TOP)
        tops[n_tops++] = rz_fixmap_top;

    for (t = 0; t < n_tops; t++) {
        unsigned long alias_page = rz_fixmap_va(tops[t], FIX_TEXT_POKE0);
        void *alias = (void *)(alias_page + page_off);
        unsigned long probe_val = 0;

        rz_call_set_fixmap(FIX_TEXT_POKE0, phys & PAGE_MASK, PAGE_KERNEL);
        isb();
        if (rz_compat_copy_from_kernel_nofault(&probe_val, alias,
                                               sizeof(probe_val)) == 0 &&
            probe_val == cur) {
            long wr = rz_call_copy_to_nofault(alias, &args->new_val,
                                              sizeof(args->new_val));
            if (wr == 0) {
                dsb(ish);
                isb();
                written = true;
            }
        }
        rz_call_set_fixmap(FIX_TEXT_POKE0, 0, __pgprot(0));
        if (written) break;
    }

    if (!written) {
        args->err = -EIO;
        return 0;
    }

    {
        unsigned long check = 0;

        if (rz_compat_copy_from_kernel_nofault(&check, args->slot,
                                               sizeof(check)) ||
            check != args->new_val) {
            args->err = -EIO;
            return 0;
        }
    }

    args->err = 0;
    return 0;
}

static int rz_patch_ro_ptr(unsigned long *slot, unsigned long new_val,
                           unsigned long expected_val) {
    struct rz_patch_ptr_args args = {
        .slot = slot,
        .new_val = new_val,
        .expected_val = expected_val,
        .err = -EIO,
    };

    int sm_ret;

    if (!slot || !rz_patch_ready) return -ENODEV;
    sm_ret = rz_compat_stop_machine(rz_write_ro_ptr_stopped, &args, NULL);
    if (sm_ret) return sm_ret;
    return args.err;
}

static inline unsigned int rz_uid_table_slots(unsigned int count) {
    unsigned int want = count * 2u;

    if (want < 16u) want = 16u;
    return roundup_pow_of_two(want);
}

static inline u64 rz_uid_pack_pair(uid_t caller_uid, uid_t target_uid) {
    return ((u64)caller_uid << 32) | (u64)target_uid;
}

static inline u64 rz_uid_bloom_bit32(u32 key) {
    return 1ULL << hash_32(key, 6);
}

static inline u64 rz_uid_bloom_bit64(u64 key) {
    return 1ULL << hash_64(key, 6);
}

static int rz_uid_u32_table_insert(struct rz_uid_u32_table *tbl, u32 key) {
    unsigned int slot = hash_32(key, tbl->bits);
    unsigned int step;

    for (step = 0; step <= tbl->mask; step++) {
        unsigned int idx = (slot + step) & tbl->mask;
        u32 cur = tbl->keys[idx];

        if (cur == 0) {
            tbl->keys[idx] = key;
            return 0;
        }
        if (cur == key) return 0;
    }
    return -ENOSPC;
}

static bool rz_uid_u32_table_contains(const struct rz_uid_u32_table *tbl,
                                      u32 key) {
    unsigned int slot;
    unsigned int step;

    if (!tbl->keys) return false;
    slot = hash_32(key, tbl->bits);
    for (step = 0; step <= tbl->mask; step++) {
        unsigned int idx = (slot + step) & tbl->mask;
        u32 cur = tbl->keys[idx];

        if (cur == 0) return false;
        if (cur == key) return true;
    }
    return false;
}

static int rz_uid_u64_table_insert(struct rz_uid_u64_table *tbl, u64 key) {
    unsigned int slot = hash_64(key, tbl->bits);
    unsigned int step;

    for (step = 0; step <= tbl->mask; step++) {
        unsigned int idx = (slot + step) & tbl->mask;
        u64 cur = tbl->keys[idx];

        if (cur == 0) {
            tbl->keys[idx] = key;
            return 0;
        }
        if (cur == key) return 0;
    }
    return -ENOSPC;
}

static bool rz_uid_u64_table_contains(const struct rz_uid_u64_table *tbl,
                                      u64 key) {
    unsigned int slot;
    unsigned int step;

    if (!tbl->keys) return false;
    slot = hash_64(key, tbl->bits);
    for (step = 0; step <= tbl->mask; step++) {
        unsigned int idx = (slot + step) & tbl->mask;
        u64 cur = tbl->keys[idx];

        if (cur == 0) return false;
        if (cur == key) return true;
    }
    return false;
}

static void rz_uid_index_free_now(struct rz_uid_rule_index *idx) {
    if (!idx) return;
    kvfree(idx->wildcard_target.keys);
    kvfree(idx->wildcard_caller.keys);
    kvfree(idx->exact.keys);
    kfree(idx);
}

static void rz_uid_index_free_work(struct work_struct *work) {
    struct rz_uid_rule_index *idx =
        container_of(work, struct rz_uid_rule_index, free_work);

    rz_uid_index_free_now(idx);
}

static void rz_uid_index_rcu_cb(struct rcu_head *rcu) {
    struct rz_uid_rule_index *idx =
        container_of(rcu, struct rz_uid_rule_index, rcu);

    INIT_WORK(&idx->free_work, rz_uid_index_free_work);
    if (rz_uid_free_wq)
        queue_work(rz_uid_free_wq, &idx->free_work);
    else
        schedule_work(&idx->free_work);
}

static void rz_uid_index_free_rcu(struct rz_uid_rule_index *idx) {
    if (!idx) return;
    call_rcu(&idx->rcu, rz_uid_index_rcu_cb);
}

static struct rz_uid_rule_index *rz_uid_build_index_locked(void) {
    struct rz_uid_rule_index *idx;
    unsigned int n_wt = 0, n_wc = 0, n_ex = 0;
    unsigned int i;
    int err = 0;

    idx = kzalloc(sizeof(*idx), GFP_KERNEL);
    if (!idx) return ERR_PTR(-ENOMEM);

    idx->rule_count = rz_rules_count;
    for (i = 0; i < rz_rules_count; i++) {
        uid_t c = rz_rules[i].caller_uid;
        uid_t t = rz_rules[i].target_uid;

        if (c == 0 && t == 0)
            idx->wildcard_all = true;
        else if (t == 0)
            n_wt++;
        else if (c == 0)
            n_wc++;
        else
            n_ex++;
    }

    if (n_wt > 0) {
        unsigned int slots = rz_uid_table_slots(n_wt);

        idx->wildcard_target.keys =
            kvcalloc(slots, sizeof(*idx->wildcard_target.keys), GFP_KERNEL);
        if (!idx->wildcard_target.keys) {
            err = -ENOMEM;
            goto err_free;
        }
        idx->wildcard_target.mask = slots - 1u;
        idx->wildcard_target.bits = (u8)ilog2(slots);
    }

    if (n_wc > 0) {
        unsigned int slots = rz_uid_table_slots(n_wc);

        idx->wildcard_caller.keys =
            kvcalloc(slots, sizeof(*idx->wildcard_caller.keys), GFP_KERNEL);
        if (!idx->wildcard_caller.keys) {
            err = -ENOMEM;
            goto err_free;
        }
        idx->wildcard_caller.mask = slots - 1u;
        idx->wildcard_caller.bits = (u8)ilog2(slots);
    }

    if (n_ex > 0) {
        unsigned int slots = rz_uid_table_slots(n_ex);

        idx->exact.keys = kvcalloc(slots, sizeof(*idx->exact.keys), GFP_KERNEL);
        if (!idx->exact.keys) {
            err = -ENOMEM;
            goto err_free;
        }
        idx->exact.mask = slots - 1u;
        idx->exact.bits = (u8)ilog2(slots);
    }

    for (i = 0; i < rz_rules_count; i++) {
        uid_t c = rz_rules[i].caller_uid;
        uid_t t = rz_rules[i].target_uid;

        if (c == 0 && t == 0) {
            continue;
        } else if (t == 0) {
            idx->wt_bloom |= rz_uid_bloom_bit32(c);
            err = rz_uid_u32_table_insert(&idx->wildcard_target, c);
        } else if (c == 0) {
            idx->wc_bloom |= rz_uid_bloom_bit32(t);
            err = rz_uid_u32_table_insert(&idx->wildcard_caller, t);
        } else {
            u64 pair = rz_uid_pack_pair(c, t);

            idx->ex_bloom |= rz_uid_bloom_bit64(pair);
            err = rz_uid_u64_table_insert(&idx->exact, pair);
        }
        if (err) goto err_free;
    }

    return idx;

err_free:
    rz_uid_index_free_now(idx);
    return ERR_PTR(err);
}

static int rz_uid_publish_index_locked(void) {
    struct rz_uid_rule_index *new_idx = NULL;
    struct rz_uid_rule_index *old_idx;

    if (rz_rules_count > 0) {
        new_idx = rz_uid_build_index_locked();
        if (IS_ERR(new_idx)) return PTR_ERR(new_idx);
    }

    old_idx = rcu_dereference_protected(rz_rules_index,
                                        lockdep_is_held(&rz_uid_hide_lock));
    rcu_assign_pointer(rz_rules_index, new_idx);
    rz_rules_dirty = false;
    rz_uid_index_free_rcu(old_idx);
    return 0;
}

static inline bool rz_uid_rule_index_match(const struct rz_uid_rule_index *idx,
                                           uid_t caller_uid, uid_t target_uid) {
    u64 pair;

    if (idx->wildcard_all) return true;
    if ((idx->wt_bloom & rz_uid_bloom_bit32(caller_uid)) &&
        rz_uid_u32_table_contains(&idx->wildcard_target, caller_uid))
        return true;
    if ((idx->wc_bloom & rz_uid_bloom_bit32(target_uid)) &&
        rz_uid_u32_table_contains(&idx->wildcard_caller, target_uid))
        return true;
    if (idx->ex_bloom) {
        pair = rz_uid_pack_pair(caller_uid, target_uid);
        if ((idx->ex_bloom & rz_uid_bloom_bit64(pair)) &&
            rz_uid_u64_table_contains(&idx->exact, pair))
            return true;
    }
    return false;
}

static bool rz_uid_should_hide(uid_t caller_uid, uid_t target_uid) {
    const struct rz_uid_rule_index *idx;
    bool hit = false;
    u64 bench_t0;
    bool do_sample;

    RZ_BENCH_SAMPLE_START(rz_uid_bench, bench_t0, do_sample);

    if (!READ_ONCE(rz_uid_hide_enabled) || !READ_ONCE(rz_uid_policy_synced)) {
        RZ_BENCH_INC(rz_uid_bench, fast_exits);
        goto out;
    }

    /* Never hide a caller's own UID from itself. */
    if (target_uid == caller_uid) {
        RZ_BENCH_INC(rz_uid_bench, fast_exits);
        goto out;
    }

    /* Fast path: only filter ordinary app UIDs (10000..19999 per user). */
    if ((target_uid % RZ_USER_UID_STRIDE) < 10000u ||
        (target_uid % RZ_USER_UID_STRIDE) >= 20000u) {
        RZ_BENCH_INC(rz_uid_bench, fast_exits);
        goto out;
    }

    if (likely(rz_uid_stats_pcpu)) this_cpu_inc(rz_uid_stats_pcpu->queries);
    RZ_BENCH_INC(rz_uid_bench, slow_hits);

    rcu_read_lock();
    idx = rcu_dereference(rz_rules_index);
    if (idx) hit = rz_uid_rule_index_match(idx, caller_uid, target_uid);
    rcu_read_unlock();

    if (hit && likely(rz_uid_stats_pcpu)) this_cpu_inc(rz_uid_stats_pcpu->hits);

out:
    RZ_BENCH_SAMPLE_END(rz_uid_bench, bench_t0, do_sample);
    return hit;
}

static long __nocfi rz_uid_filter_syscall(rz_syscall_fn_t orig,
                                          const struct pt_regs *regs,
                                          int user_which) {
    unsigned int which = (unsigned int)regs->regs[0];
    unsigned int who = (unsigned int)regs->regs[1];

    if (orig && which == (unsigned int)user_which && who != 0) {
        uid_t caller_uid = from_kuid_munged(&init_user_ns, current_uid());

        if (rz_uid_should_hide(caller_uid, (uid_t)who)) {
            struct pt_regs fake = *regs;
            unsigned int bucket = rz_uidhash_bucket(who);

            fake.regs[1] = rz_fake_uids[bucket];
            return orig(&fake);
        }
    }
    return orig ? orig(regs) : -ENOSYS;
}

static struct rz_uid_hook_slot rz_hooks64[];
#ifdef CONFIG_COMPAT
static struct rz_uid_hook_slot rz_hooks32[];
#endif

static asmlinkage long rz_sys_getpriority(const struct pt_regs *regs) {
    return rz_uid_filter_syscall(rz_hooks64[0].orig, regs, PRIO_USER);
}
static asmlinkage long rz_sys_setpriority(const struct pt_regs *regs) {
    return rz_uid_filter_syscall(rz_hooks64[1].orig, regs, PRIO_USER);
}
static asmlinkage long rz_sys_ioprio_get(const struct pt_regs *regs) {
    return rz_uid_filter_syscall(rz_hooks64[2].orig, regs, IOPRIO_WHO_USER);
}
static asmlinkage long rz_sys_ioprio_set(const struct pt_regs *regs) {
    return rz_uid_filter_syscall(rz_hooks64[3].orig, regs, IOPRIO_WHO_USER);
}

static struct rz_uid_hook_slot rz_hooks64[] = {
    { __NR_getpriority, 0, rz_sys_getpriority, NULL, "__arm64_sys_getpriority",
      NULL, NULL, false },
    { __NR_setpriority, 0, rz_sys_setpriority, NULL, "__arm64_sys_setpriority",
      NULL, NULL, false },
    { __NR_ioprio_get, 0, rz_sys_ioprio_get, NULL, "__arm64_sys_ioprio_get",
      NULL, NULL, false },
    { __NR_ioprio_set, 0, rz_sys_ioprio_set, NULL, "__arm64_sys_ioprio_set",
      NULL, NULL, false },
};

#ifdef CONFIG_COMPAT
#define RZ_NR32_GETPRIORITY 96
#define RZ_NR32_SETPRIORITY 97
#define RZ_NR32_IOPRIO_SET  314
#define RZ_NR32_IOPRIO_GET  315

static asmlinkage long rz_csys_getpriority(const struct pt_regs *regs) {
    return rz_uid_filter_syscall(rz_hooks32[0].orig, regs, PRIO_USER);
}
static asmlinkage long rz_csys_setpriority(const struct pt_regs *regs) {
    return rz_uid_filter_syscall(rz_hooks32[1].orig, regs, PRIO_USER);
}
static asmlinkage long rz_csys_ioprio_get(const struct pt_regs *regs) {
    return rz_uid_filter_syscall(rz_hooks32[2].orig, regs, IOPRIO_WHO_USER);
}
static asmlinkage long rz_csys_ioprio_set(const struct pt_regs *regs) {
    return rz_uid_filter_syscall(rz_hooks32[3].orig, regs, IOPRIO_WHO_USER);
}

static struct rz_uid_hook_slot rz_hooks32[] = {
    { RZ_NR32_GETPRIORITY, 0, rz_csys_getpriority, NULL,
      "__arm64_sys_getpriority", "__arm64_compat_sys_getpriority", NULL, false },
    { RZ_NR32_SETPRIORITY, 0, rz_csys_setpriority, NULL,
      "__arm64_sys_setpriority", "__arm64_compat_sys_setpriority", NULL, false },
    { RZ_NR32_IOPRIO_GET, 0, rz_csys_ioprio_get, NULL, "__arm64_sys_ioprio_get",
      "__arm64_compat_sys_ioprio_get", NULL, false },
    { RZ_NR32_IOPRIO_SET, 0, rz_csys_ioprio_set, NULL, "__arm64_sys_ioprio_set",
      "__arm64_compat_sys_ioprio_set", NULL, false },
};
#endif

static bool rz_addr_matches_sym(unsigned long val, const char *sym_name) {
    unsigned long a;
#if !RZ_USE_KCFI
    char jt_name[64];
#endif

    if (!sym_name || !val) return false;
    a = rz_resolve_sym(sym_name);
    if (a && val == a) return true;
#if !RZ_USE_KCFI
    snprintf(jt_name, sizeof(jt_name), "%s.cfi_jt", sym_name);
    a = rz_resolve_sym(jt_name);
    if (a && val == a) return true;
#endif
    return false;
}

static int rz_install_slot(unsigned long *table, struct rz_uid_hook_slot *h) {
    unsigned long cur = 0;
    int err;

    if (!table || h->installed) return 0;

    if (rz_compat_copy_from_kernel_nofault(&cur, &table[h->nr], sizeof(cur)))
        return -EFAULT;

    if (!rz_addr_matches_sym(cur, h->sym64) &&
        !rz_addr_matches_sym(cur, h->sym32)) {
        return -ENOENT;
    }

    h->orig = (rz_syscall_fn_t)cur;
    h->nr_resolved = h->nr;
    h->slot_addr = &table[h->nr];

    err = rz_patch_ro_ptr(h->slot_addr, (unsigned long)h->ours, cur);
    if (err) {
        h->orig = NULL;
        h->slot_addr = NULL;
        return err;
    }

    h->installed = true;
    return 0;
}

static int rz_restore_slot(struct rz_uid_hook_slot *h) {
    int err;

    if (!h->installed || !h->slot_addr || !h->orig) return 0;

    err = rz_patch_ro_ptr(h->slot_addr, (unsigned long)h->orig,
                          (unsigned long)h->ours);
    if (err) {
        atomic_set(&rz_uid_last_err, err);
        rz_pr_err("rezygisk_uid_hide: failed to restore slot %u (%s): %d\n",
                  h->nr_resolved, h->sym64 ? h->sym64 : "?", err);
        return err;
    }

    h->installed = false;
    h->slot_addr = NULL;
    return 0;
}

static bool rz_uid_any_slot_installed_locked(void) {
    unsigned int i;

    for (i = 0; i < ARRAY_SIZE(rz_hooks64); i++) {
        if (rz_hooks64[i].installed) return true;
    }
#ifdef CONFIG_COMPAT
    for (i = 0; i < ARRAY_SIZE(rz_hooks32); i++) {
        if (rz_hooks32[i].installed) return true;
    }
#endif
    return false;
}

static int rz_uid_restore_all_slots_locked(void) {
    unsigned int i;
    int first_err = 0;
    int err;

    for (i = 0; i < ARRAY_SIZE(rz_hooks64); i++) {
        err = rz_restore_slot(&rz_hooks64[i]);
        if (err && !first_err) first_err = err;
    }
#ifdef CONFIG_COMPAT
    for (i = 0; i < ARRAY_SIZE(rz_hooks32); i++) {
        err = rz_restore_slot(&rz_hooks32[i]);
        if (err && !first_err) first_err = err;
    }
#endif
    return first_err;
}

static int rz_uid_install_hooks_locked(void) {
    int err;
    unsigned int i;
    unsigned int installed64 = 0;
    unsigned int installed32 = 0;

    if (rz_uid_hooks_active) return 0;

    err = rz_uid_patch_init();
    if (err) {
        atomic_set(&rz_uid_last_err, err);
        return err;
    }

    if (!rz_sys_call_table)
        rz_sys_call_table = (unsigned long *)rz_resolve_sym("sys_call_table");
    if (!rz_sys_call_table) {
        atomic_set(&rz_uid_last_err, -ENOENT);
        return -ENOENT;
    }

    if (!rz_uid_module_pinned) {
        __module_get(THIS_MODULE);
        rz_uid_module_pinned = true;
    }

    for (i = 0; i < ARRAY_SIZE(rz_hooks64); i++) {
        err = rz_install_slot(rz_sys_call_table, &rz_hooks64[i]);
        if (!err) installed64++;
        else atomic_set(&rz_uid_last_err, err);
    }

#ifdef CONFIG_COMPAT
    if (!rz_compat_sys_call_table)
        rz_compat_sys_call_table =
            (unsigned long *)rz_resolve_sym("compat_sys_call_table");
    if (rz_compat_sys_call_table) {
        for (i = 0; i < ARRAY_SIZE(rz_hooks32); i++) {
            err = rz_install_slot(rz_compat_sys_call_table, &rz_hooks32[i]);
            if (!err) installed32++;
            else atomic_set(&rz_uid_last_err, err);
        }
    }
#endif

    if (installed64 == 0) {
        int rerr = rz_uid_restore_all_slots_locked();

        if (rerr || rz_uid_any_slot_installed_locked()) {
            WRITE_ONCE(rz_uid_reboot_required, true);
            WRITE_ONCE(rz_uid_hooks_active, true);
            rz_pr_err("rezygisk_uid_hide: rollback incomplete after install "
                      "failure (installed32=%u err=%d); reboot required\n",
                      installed32, rerr);
            return rerr ? rerr : -EIO;
        }
        if (rz_uid_module_pinned) {
            module_put(THIS_MODULE);
            rz_uid_module_pinned = false;
        }
        atomic_set(&rz_uid_last_err, -ENOENT);
        return -ENOENT;
    }

    WRITE_ONCE(rz_uid_reboot_required, false);
    WRITE_ONCE(rz_uid_hooks_active, true);
    return 0;
}

static int rz_uid_remove_hooks_locked(void) {
    int err;

    if (!rz_uid_hooks_active && !rz_uid_any_slot_installed_locked()) {
        if (rz_uid_module_pinned) {
            module_put(THIS_MODULE);
            rz_uid_module_pinned = false;
        }
        return 0;
    }

    err = rz_uid_restore_all_slots_locked();
    if (err || rz_uid_any_slot_installed_locked()) {
        WRITE_ONCE(rz_uid_reboot_required, true);
        WRITE_ONCE(rz_uid_hooks_active, true);
        rz_pr_err("rezygisk_uid_hide: hook restore failed (%d); keeping hooks "
                  "and module pinned until reboot\n",
                  err ? err : -EIO);
        return err ? err : -EIO;
    }

    WRITE_ONCE(rz_uid_reboot_required, false);
    WRITE_ONCE(rz_uid_hooks_active, false);
    if (rz_uid_module_pinned) {
        module_put(THIS_MODULE);
        rz_uid_module_pinned = false;
    }
    return 0;
}

static int rz_uid_add_rule_locked(uid_t caller_uid, uid_t target_uid) {
    unsigned int i;

    for (i = 0; i < rz_rules_count; i++) {
        if (rz_rules[i].caller_uid == caller_uid &&
            rz_rules[i].target_uid == target_uid)
            return 0;
    }
    if (rz_rules_count >= RZ_UID_HIDE_MAX_RULES) return -ENOSPC;
    rz_rules[rz_rules_count].caller_uid = caller_uid;
    rz_rules[rz_rules_count].target_uid = target_uid;
    rz_rules_count++;
    return 0;
}

int rz_uid_hide_init(void) {
    rz_init_fake_uid_pool();

    rz_rules = kvcalloc(RZ_UID_HIDE_MAX_RULES, sizeof(*rz_rules), GFP_KERNEL);
    if (!rz_rules) return -ENOMEM;

    rz_uid_free_wq = alloc_workqueue("rz_uid_rcu", WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
    if (!rz_uid_free_wq) {
        kvfree(rz_rules);
        rz_rules = NULL;
        return -ENOMEM;
    }

    if (!rz_uid_stats_pcpu) {
        rz_uid_stats_pcpu = alloc_percpu(struct rz_uid_stats_pcpu);
        if (!rz_uid_stats_pcpu) {
            destroy_workqueue(rz_uid_free_wq);
            rz_uid_free_wq = NULL;
            kvfree(rz_rules);
            rz_rules = NULL;
            return -ENOMEM;
        }
    }

    mutex_lock(&rz_uid_hide_lock);
    if (READ_ONCE(rz_uid_hide_enabled)) {
        int err = rz_uid_install_hooks_locked();
        if (err) {
            bool hooks_left = READ_ONCE(rz_uid_hooks_active) ||
                              READ_ONCE(rz_uid_reboot_required) ||
                              rz_uid_any_slot_installed_locked();
            if (hooks_left) {
                /*
                 * Returning an error from module_init makes do_init_module()
                 * call free_module() regardless of module refcount. Stay loaded
                 * with rules intact and reboot_required=1 so patched syscall
                 * slots never point to freed module memory.
                 */
                WRITE_ONCE(rz_uid_hide_enabled, false);
                WRITE_ONCE(rz_uid_reboot_required, true);
                rz_pr_err("rezygisk_uid_hide: install failed with residual "
                          "hooks (%d); staying loaded until reboot\n",
                          err);
                mutex_unlock(&rz_uid_hide_lock);
                return 0;
            }
            rz_pr_warn("rezygisk_uid_hide: failed to install hooks: %d\n", err);
            mutex_unlock(&rz_uid_hide_lock);
            destroy_workqueue(rz_uid_free_wq);
            rz_uid_free_wq = NULL;
            free_percpu(rz_uid_stats_pcpu);
            rz_uid_stats_pcpu = NULL;
            kvfree(rz_rules);
            rz_rules = NULL;
            return err;
        }
    }
    mutex_unlock(&rz_uid_hide_lock);

    rz_pr_info("rezygisk_uid_hide: initialized (enabled=%u hooks=%u)\n",
               READ_ONCE(rz_uid_hide_enabled) ? 1 : 0,
               rz_uid_hooks_active ? 1 : 0);
    return 0;
}

void rz_uid_hide_exit(void) {
    struct rz_uid_rule_index *old_idx;
    int err;

    mutex_lock(&rz_uid_hide_lock);
    WRITE_ONCE(rz_uid_hide_enabled, false);
    WRITE_ONCE(rz_uid_policy_synced, false);
    err = rz_uid_remove_hooks_locked();
    if (!err) {
        old_idx = rcu_dereference_protected(rz_rules_index,
                                            lockdep_is_held(&rz_uid_hide_lock));
        rcu_assign_pointer(rz_rules_index, NULL);
        rz_rules_count = 0;
        rz_rules_dirty = false;
        rz_uid_index_free_rcu(old_idx);
    }
    mutex_unlock(&rz_uid_hide_lock);

    if (err) {
        rz_pr_err("rezygisk_uid_hide: retaining rules buffer because hooks "
                  "could not be fully restored (%d)\n",
                  err);
        return;
    }

    rcu_barrier();
    if (rz_uid_free_wq) {
        flush_workqueue(rz_uid_free_wq);
        destroy_workqueue(rz_uid_free_wq);
        rz_uid_free_wq = NULL;
    }

    free_percpu(rz_uid_stats_pcpu);
    rz_uid_stats_pcpu = NULL;
    kvfree(rz_rules);
    rz_rules = NULL;
}

static void rz_uid_sum_counters(u64 *queries, u64 *hits) {
    u64 q = 0, h = 0;
    int cpu;

    if (rz_uid_stats_pcpu) {
        for_each_possible_cpu(cpu) {
            struct rz_uid_stats_pcpu *s = per_cpu_ptr(rz_uid_stats_pcpu, cpu);

            q += READ_ONCE(s->queries);
            h += READ_ONCE(s->hits);
        }
    }
    *queries = q;
    *hits = h;
}

static void rz_uid_reset_counters(void) {
    int cpu;

    if (!rz_uid_stats_pcpu) return;
    for_each_possible_cpu(cpu) {
        struct rz_uid_stats_pcpu *s = per_cpu_ptr(rz_uid_stats_pcpu, cpu);

        WRITE_ONCE(s->queries, 0);
        WRITE_ONCE(s->hits, 0);
    }
}

int rz_uid_hide_format_status(struct rz_strbuf *sb) {
    unsigned int i;
    unsigned int n64 = 0, n32 = 0;
    unsigned int rcount;
    u64 queries = 0, hits = 0;

    mutex_lock(&rz_uid_hide_lock);
    for (i = 0; i < ARRAY_SIZE(rz_hooks64); i++) {
        if (rz_hooks64[i].installed) n64++;
    }
#ifdef CONFIG_COMPAT
    for (i = 0; i < ARRAY_SIZE(rz_hooks32); i++) {
        if (rz_hooks32[i].installed) n32++;
    }
#endif
    rcount = rz_rules_count;
    mutex_unlock(&rz_uid_hide_lock);

    rz_uid_sum_counters(&queries, &hits);

    rz_sb_printf(sb, "state=loaded\n");
    rz_sb_printf(sb, "enabled=%u\n", READ_ONCE(rz_uid_hide_enabled) ? 1 : 0);
    rz_sb_printf(sb, "hooks_active=%u\n", READ_ONCE(rz_uid_hooks_active) ? 1 : 0);
    rz_sb_printf(sb, "reboot_required=%u\n", READ_ONCE(rz_uid_reboot_required) ? 1 : 0);
    rz_sb_printf(sb, "native_hooks=%u\n", n64);
    rz_sb_printf(sb, "compat_hooks=%u\n", n32);
    rz_sb_printf(sb, "policy_synced=%u\n", READ_ONCE(rz_uid_policy_synced) ? 1 : 0);
    rz_sb_printf(sb, "rules=%u\n", rcount);
    rz_sb_printf(sb, "fake_uid_base=%u\n", RZ_FAKE_UID_BASE);
    rz_sb_printf(sb, "queries=%llu\n", (unsigned long long)queries);
    rz_sb_printf(sb, "hits=%llu\n", (unsigned long long)hits);
    rz_sb_printf(sb, "last_error=%d\n", atomic_read(&rz_uid_last_err));
    rz_sb_printf(sb, "abi=%u\n", RZ_UID_HIDE_ABI);
    RZ_BENCH_FORMAT(sb, "uid_hide", rz_uid_bench);
    return 0;
}

int rz_uid_hide_handle_cmd(char *cmd) {
    if (!rz_rules) return -ENODEV;

    if (!strcmp(cmd, "enable=1") || !strcmp(cmd, "enable on")) {
        bool prev;
        int err;

        mutex_lock(&rz_uid_hide_lock);
        prev = READ_ONCE(rz_uid_hide_enabled);
        WRITE_ONCE(rz_uid_hide_enabled, true);
        err = rz_uid_install_hooks_locked();
        if (err && !READ_ONCE(rz_uid_hooks_active))
            WRITE_ONCE(rz_uid_hide_enabled, prev);
        mutex_unlock(&rz_uid_hide_lock);
        return err;
    } else if (!strcmp(cmd, "enable=0") || !strcmp(cmd, "enable off")) {
        mutex_lock(&rz_uid_hide_lock);
        WRITE_ONCE(rz_uid_hide_enabled, false);
        mutex_unlock(&rz_uid_hide_lock);
        return 0;
    } else if (!strcmp(cmd, "clear")) {
        struct rz_uid_rule_index *old_idx;

        mutex_lock(&rz_uid_hide_lock);
        WRITE_ONCE(rz_uid_policy_synced, false);
        rz_rules_count = 0;
        rz_rules_dirty = true;
        old_idx = rcu_dereference_protected(rz_rules_index,
                                            lockdep_is_held(&rz_uid_hide_lock));
        rcu_assign_pointer(rz_rules_index, NULL);
        rz_uid_index_free_rcu(old_idx);
        mutex_unlock(&rz_uid_hide_lock);
        return 0;
    } else if (!strcmp(cmd, "commit")) {
        int err = 0;

        mutex_lock(&rz_uid_hide_lock);
        if (rz_rules_dirty ||
            (rz_rules_count > 0 &&
             !rcu_dereference_protected(rz_rules_index,
                                        lockdep_is_held(&rz_uid_hide_lock)))) {
            err = rz_uid_publish_index_locked();
        }
        if (!err) WRITE_ONCE(rz_uid_policy_synced, true);
        mutex_unlock(&rz_uid_hide_lock);
        return err;
    } else if (!strcmp(cmd, "reset_stats")) {
        rz_uid_reset_counters();
        atomic_set(&rz_uid_last_err, 0);
        return 0;
    } else if (!strncmp(cmd, "add ", 4)) {
        unsigned int caller_u = 0, target_u = 0;
        int ret;

        if (sscanf(cmd + 4, "%u %u", &caller_u, &target_u) != 2)
            return -EINVAL;
        mutex_lock(&rz_uid_hide_lock);
        ret = rz_uid_add_rule_locked((uid_t)caller_u, (uid_t)target_u);
        if (!ret) {
            rz_rules_dirty = true;
            if (READ_ONCE(rz_uid_policy_synced))
                ret = rz_uid_publish_index_locked();
        }
        mutex_unlock(&rz_uid_hide_lock);
        return ret;
    } else if (!strncmp(cmd, "add_multi ", 10)) {
        char *p = cmd + 10;
        char *sp = strchr(p, ' ');
        unsigned int caller_u = 0;
        char *tok;
        int ret = 0;

        if (!sp) return -EINVAL;
        *sp++ = '\0';
        if (kstrtouint(p, 10, &caller_u)) return -EINVAL;

        mutex_lock(&rz_uid_hide_lock);
        {
            unsigned int old_count = rz_rules_count;

            while ((tok = strsep(&sp, ",")) != NULL) {
                unsigned int target_u = 0;

                if (!*tok) continue;
                if (kstrtouint(tok, 10, &target_u)) {
                    ret = -EINVAL;
                    break;
                }
                ret = rz_uid_add_rule_locked((uid_t)caller_u, (uid_t)target_u);
                if (ret) break;
            }
            if (ret) {
                /* Roll back partial batch so rules_count stays atomic. */
                rz_rules_count = old_count;
            } else if (rz_rules_count != old_count) {
                rz_rules_dirty = true;
                if (READ_ONCE(rz_uid_policy_synced))
                    ret = rz_uid_publish_index_locked();
            }
        }
        mutex_unlock(&rz_uid_hide_lock);
        return ret;
    }

    return -EINVAL;
}
