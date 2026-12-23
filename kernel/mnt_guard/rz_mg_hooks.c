// SPDX-License-Identifier: GPL-2.0
/*
 * Inline/kprobe hook handlers for copy_mnt_ns() and setuid task_work removal.
 */

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs_struct.h>
#include <linux/kprobes.h>
#include <linux/mnt_namespace.h>
#include <linux/nsproxy.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/uidgid.h>
#include <uapi/linux/mount.h>

#include <mount.h>

#include "rz_mg_internal.h"

struct rz_umount_tw {
    struct callback_head work;
    uid_t target_uid;
};

static struct rz_inline_hook rz_copy_mnt_hook = { .label = "copy_mnt_ns" };
static struct rz_inline_hook rz_setuid_hook = {
    .label = "cap_task_fix_setuid",
};
static struct rz_arm64_hook_ops rz_hook_ops;

static bool rz_setuid_kprobe_active;
static bool rz_setuid_inline_active;
static bool rz_setuid_is_cap;
static const char *rz_setuid_hook_target = "none";

static atomic64_t rz_calls = ATOMIC64_INIT(0);
static atomic64_t rz_namespaces = ATOMIC64_INIT(0);
static atomic64_t rz_setuid_calls = ATOMIC64_INIT(0);
static atomic64_t rz_skipped_atomic = ATOMIC64_INIT(0);
static atomic64_t rz_skipped_system_daemons = ATOMIC64_INIT(0);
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
static atomic64_t rz_ioac_resets = ATOMIC64_INIT(0);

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

static bool rz_should_skip_system_daemon(void) {
    struct task_struct *parent;
    bool parent_is_init = false;

    if (!READ_ONCE(rz_mg_skip_system_daemons)) return false;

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

static noinline struct mnt_namespace *__nocfi rz_guard_copy_mnt_ns(
    unsigned long flags, struct mnt_namespace *ns,
    struct user_namespace *user_ns, struct fs_struct *new_fs) {
    struct mnt_namespace *new_ns;

    rz_mg_inflight_inc();
    if ((flags & CLONE_NEWNS) && !in_atomic() && READ_ONCE(rz_mg_normalize) &&
        rz_mg_native_ns_should_create(ns)) {
        if (rz_mg_maybe_create_native_ns(ns, user_ns,
                                         rz_call_orig_copy_mnt_ns) &&
            preemptible() && READ_ONCE(rz_mg_mountinfo_remap) &&
            !rz_mg_mountinfo_is_active()) {
            rz_mg_mountinfo_sync_probes();
        }
    }
    rz_mg_audit_locks(1);
    new_ns = rz_call_orig_copy_mnt_ns(flags, ns, user_ns, new_fs);
    rz_mg_audit_locks(2);

    if (!IS_ERR_OR_NULL(new_ns) && (flags & CLONE_NEWNS) && new_ns != ns) {
        atomic64_inc(&rz_calls);
        atomic64_inc(&rz_namespaces);
        if (READ_ONCE(rz_mg_normalize) &&
            rz_mg_unmount_mode == RZ_UMOUNT_COPY_MNT_NS) {
            if (in_atomic()) {
                atomic64_inc(&rz_skipped_atomic);
            } else if (rz_should_skip_system_daemon()) {
                atomic64_inc(&rz_skipped_system_daemons);
            } else {
                rz_mg_normalize_mnt_ns(new_ns);
            }
        }
    }

    rz_mg_inflight_dec();
    return new_ns;
}

static bool rz_is_target_unmount_uid(uid_t uid) {
    return uid == RZ_AID_WEBVIEW_ZYGOTE ||
           uid >= READ_ONCE(rz_mg_unmount_min_uid);
}

static inline bool rz_is_fast_target_uid(uid_t old_uid, uid_t new_uid) {
    if (likely(old_uid != 0)) {
        uid_t appid = new_uid % 100000u;

        return unlikely(appid >= RZ_AID_APP_ZYGOTE_START && new_uid != old_uid);
    }
    if (likely(new_uid == 0)) return false;
    if (new_uid == RZ_AID_WEBVIEW_ZYGOTE) return true;
    if (likely(new_uid < READ_ONCE(rz_mg_unmount_min_uid))) return false;
    return (new_uid % 100000u) >= RZ_DEFAULT_MIN_UID;
}

static int rz_clone_switch_mnt_ns(struct mnt_namespace *old_ns,
                                  struct mnt_namespace **out_new_ns) {
    struct fs_struct *fs = current->fs;
    struct mnt_namespace *new_ns;
    struct nsproxy *new_nsp;
    struct user_namespace *user_ns;
    bool fs_shared = false;

    if (!old_ns || !fs || !rz_mg_syms.switch_task_namespaces)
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
    new_nsp = rz_mg_alloc_nsproxy_for_mnt_ns(old_ns, user_ns);
    if (IS_ERR_OR_NULL(new_nsp))
        return IS_ERR(new_nsp) ? (int)PTR_ERR(new_nsp) : -ENOMEM;

    new_ns = rz_call_orig_copy_mnt_ns(CLONE_NEWNS, old_ns, user_ns, fs);
    if (IS_ERR_OR_NULL(new_ns)) {
        int err = IS_ERR(new_ns) ? (int)PTR_ERR(new_ns) : -ENOMEM;

        rz_mg_put_nsproxy(new_nsp);
        return err;
    }

    /* Transfer copy_mnt_ns()'s initial ref to new_nsp->mnt_ns and drop the
       temporary ref that rz_mg_alloc_nsproxy_for_mnt_ns() took on old_ns. */
    new_nsp->mnt_ns = new_ns;
    rz_mg_call_put_mnt_ns(old_ns);

    rz_mg_call_switch_task_namespaces(current, new_nsp);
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
        rz_mg_call_put_mnt_ns(old_ns);
        if (err == 0 || err != -EUSERS) return err;
    }

    if (!cap_raised(current_cred()->cap_effective, CAP_SYS_ADMIN)) {
        if (!allow_cred_override) return -EPERM;
        if (!rz_mg_syms.init_cred || !rz_mg_syms.override_creds ||
            !rz_mg_syms.revert_creds)
            return -ENOENT;
        if (current_cred()->user_ns != rz_mg_syms.init_cred->user_ns)
            return -EXDEV;
        /* TWA_RESUME runs after commit_creds(), so temporarily override with
           init_cred (without changing real_cred) to perform CLONE_NEWNS. */
        saved = rz_mg_call_override_creds(rz_mg_syms.init_cred);
    }

    err = rz_mg_call_ksys_unshare(CLONE_NEWNS);

    if (saved) rz_mg_call_revert_creds(saved);
    return err;
}

static void rz_maybe_reset_ioac(void) {
#ifdef CONFIG_TASK_XACCT
    if (READ_ONCE(rz_mg_ioac_reset) && current->sighand && current->signal) {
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

    if (rz_mg_syms.init_nsproxy && ns == rz_mg_syms.init_nsproxy->mnt_ns) {
        int err;

        if (rz_mg_try_switch_native_ns()) {
            rz_maybe_reset_ioac();
            return;
        }

        if (!allow_unshare ||
            (!rz_mg_syms.ksys_unshare && !rz_mg_syms.switch_task_namespaces) ||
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
        if (err || !ns || ns == rz_mg_syms.init_nsproxy->mnt_ns) {
            atomic64_inc(&rz_setuid_initns_skips);
            if (err) rz_mg_record_error(err);
            return;
        }
        atomic64_inc(&rz_setuid_unshared);
        unshared_here = true;
    }

    {
        bool deterministic_skip = false;

        down_write(rz_mg_syms.namespace_sem);
        ret = rz_mg_apply_guard_locked(ns, NULL, &normalized,
                                       &deterministic_skip, unshared_here, true,
                                       true, &did_remove);
        up_write(rz_mg_syms.namespace_sem);

        /*
         * Compact mount IDs by cloning the now-clean namespace once while
         * single-threaded, eliminating unmount gaps (e.g. NativeTest mount bits
         * 8/16 in mountinfo).
         */
        if (!ret && did_remove) {
            atomic64_inc(&rz_compact_attempts);
            if (!allow_unshare || (!rz_mg_syms.ksys_unshare &&
                                   !rz_mg_syms.switch_task_namespaces)) {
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
                   reaped by the put_mnt_ns kprobe before transfer_ns_gaps(). */
                get_mnt_ns(old_ns);
                err = rz_unshare_mnt_ns(allow_cred_override);

                nsp = current->nsproxy;
                ns = nsp ? nsp->mnt_ns : NULL;
                if (err) {
                    atomic64_inc(&rz_compact_unshare_errs);
                    atomic_set(&rz_compact_last_err, err);
                    rz_mg_record_error(err);
                } else if (!ns || (rz_mg_syms.init_nsproxy &&
                                   ns == rz_mg_syms.init_nsproxy->mnt_ns)) {
                    atomic64_inc(&rz_compact_bad_ns);
                } else {
                    bool ignored_root_shared = false;

                    rz_mg_mountinfo_transfer_ns_gaps(old_ns, ns);
                    down_write(rz_mg_syms.namespace_sem);
                    rz_mg_privatize_and_filter(ns, NULL, 0, true, false,
                                               &ignored_root_shared, NULL, NULL,
                                               NULL, 0);
                    up_write(rz_mg_syms.namespace_sem);
                    atomic64_inc(&rz_setuid_unshared);
                }
                rz_mg_call_put_mnt_ns(old_ns);
            }
        }

        if (ret) {
            rz_mg_inc_unmount_failures();
            rz_mg_record_error(ret);
        } else if (normalized) {
            atomic64_inc(&rz_setuid_unmounted);
        } else if (!deterministic_skip &&
                   (!rz_mg_syms.init_nsproxy ||
                    ns != rz_mg_syms.init_nsproxy->mnt_ns)) {
            rz_mg_queue_pending_ns(ns);
        }
    }

    rz_maybe_reset_ioac();
}

static void rz_umount_task_work(struct callback_head *work) {
    struct rz_umount_tw *tw = container_of(work, struct rz_umount_tw, work);
    uid_t uid;

    if (!READ_ONCE(rz_mg_normalize) || !rz_mg_policy_is_synced()) goto out;

    uid = tw->target_uid;
    if (from_kuid_munged(&init_user_ns, current_uid()) != uid ||
        !rz_is_target_unmount_uid(uid) || rz_mg_uid_is_exempt(uid)) {
        atomic64_inc(&rz_setuid_exempt_skips);
        goto out;
    }

    rz_unmount_current_ns(true, true);

out:
    kfree(tw);
    atomic_dec(&rz_mg_tw_inflight);
    rz_module_put();
}

static void rz_maybe_queue_setuid_tw(const struct cred *new_cred,
                                     const struct cred *old_cred, int flags) {
    uid_t old_uid;
    uid_t new_uid;
    struct rz_umount_tw *tw;

    if (rz_mg_unmount_mode != RZ_UMOUNT_SETUID_TW) return;
    if (!READ_ONCE(rz_mg_normalize) || !rz_mg_policy_is_synced()) return;
    if (!new_cred || !old_cred || flags == LSM_SETID_FS) return;

    old_uid = from_kuid_munged(&init_user_ns, old_cred->uid);
    new_uid = from_kuid_munged(&init_user_ns, new_cred->uid);
    if (!rz_is_fast_target_uid(old_uid, new_uid)) return;

    if (rz_mg_uid_is_exempt(new_uid)) {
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
    atomic_inc(&rz_mg_tw_inflight);

    if (rz_mg_call_task_work_add(current, &tw->work, TWA_RESUME)) {
        atomic_dec(&rz_mg_tw_inflight);
        rz_module_put();
        kfree(tw);
        atomic64_inc(&rz_setuid_tw_failures);
    }
}

static noinline int __nocfi rz_guard_setuid_lsm(struct cred *new,
                                                const struct cred *old,
                                                int flags) {
    int ret;

    rz_mg_inflight_inc();
    atomic64_inc(&rz_setuid_calls);
    ret = rz_call_orig_setuid(new, old, flags);
    /*
     * Run synchronously before commit_creds() so old_cred still holds
     * CAP_SYS_ADMIN for ksys_unshare(CLONE_NEWNS): required for isolating
     * init_mnt_ns children (e.g. Android 17 zygote_next) and compacting
     * mount IDs after unmount to avoid mountinfo gaps.
     */
    if (likely(ret == 0) && rz_mg_unmount_mode == RZ_UMOUNT_SETUID_TW &&
        READ_ONCE(rz_mg_normalize) && rz_mg_policy_is_synced() &&
        likely(flags != LSM_SETID_FS) && new && old) {
        uid_t old_uid = from_kuid_munged(&init_user_ns, old->uid);
        uid_t new_uid = from_kuid_munged(&init_user_ns, new->uid);

        if (unlikely(rz_is_fast_target_uid(old_uid, new_uid))) {
            if (rz_mg_uid_is_exempt(new_uid))
                atomic64_inc(&rz_setuid_exempt_skips);
            else if (READ_ONCE(rz_setuid_is_cap))
                /* cap_task_fix_setuid runs before other LSM hooks; defer until
                   TWA_RESUME so rz_umount_task_work verifies final uid. */
                rz_maybe_queue_setuid_tw(new, old, flags);
            else
                rz_unmount_current_ns(true, false);
        }
    }
    rz_mg_inflight_dec();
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

int rz_mg_hooks_install(unsigned long copy_mnt_addr,
                        unsigned long setuid_addr,
                        const char *setuid_target, bool setuid_is_cap) {
    int ret;

    rz_mg_fill_hook_ops(&rz_hook_ops);
    rz_setuid_hook_target = setuid_target ? setuid_target : "none";
    rz_setuid_is_cap = setuid_is_cap;

    if (rz_mg_unmount_mode == RZ_UMOUNT_SETUID_TW) {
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
                                     : rz_mg_resolve(sym);

            if (!addr) continue;
            rz_setuid_hook.label = sym;
            rz_setuid_probe.symbol_name = sym;
            rz_setuid_probe.addr = NULL;
            rz_setuid_probe.flags = 0;
            rz_setuid_hook_target = sym;
            rz_setuid_is_cap = (strcmp(sym, "cap_task_fix_setuid") == 0);

            if (rz_arm64_hook_install(&rz_setuid_hook, &rz_hook_ops, addr,
                                      rz_guard_setuid_lsm,
                                      rz_mg_force_b16) == 0) {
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
            rz_mg_unmount_mode = RZ_UMOUNT_NONE;
        }
    }

    if (rz_mg_unmount_mode != RZ_UMOUNT_NONE) {
        rz_mg_pending_init();
    }

    if (rz_mg_unmount_mode != RZ_UMOUNT_NONE && copy_mnt_addr) {
        ret = rz_arm64_hook_install(&rz_copy_mnt_hook, &rz_hook_ops,
                                    copy_mnt_addr, rz_guard_copy_mnt_ns,
                                    rz_mg_force_b16);
        if (ret) {
            if (rz_mg_unmount_mode == RZ_UMOUNT_COPY_MNT_NS) {
                rz_mg_state_error = true;
                rz_pr_err("rezygisk_mnt_guard: copy_mnt_ns patch failed: %d\n",
                          ret);
                return ret;
            }
            rz_pr_warn("rezygisk_mnt_guard: copy_mnt_ns patch failed in "
                       "setuid mode: %d\n",
                       ret);
        }
    }

    return 0;
}

void rz_mg_hooks_restore(bool *out_had_hooks, bool *out_setuid_live,
                         bool *out_copy_live) {
    bool had_hooks = rz_setuid_kprobe_active || rz_setuid_inline_active ||
                     rz_copy_mnt_hook.patched;
    bool setuid_live = false;
    bool copy_live = false;
    int ret;

    if (rz_setuid_kprobe_active) {
        unregister_kprobe(&rz_setuid_probe);
        rz_setuid_kprobe_active = false;
    }
    if (rz_setuid_inline_active) {
        ret = rz_arm64_hook_restore(&rz_setuid_hook);
        if (ret) {
            rz_pr_err("rezygisk_mnt_guard: cannot restore setuid hook: %d; "
                      "reboot required\n",
                      ret);
            WRITE_ONCE(rz_mg_reboot_required, true);
            rz_mg_state_error = true;
            setuid_live = true;
        } else {
            rz_setuid_inline_active = false;
        }
    }

    ret = rz_arm64_hook_restore(&rz_copy_mnt_hook);
    if (ret) {
        rz_pr_err("rezygisk_mnt_guard: cannot restore copy_mnt_ns: %d; "
                  "reboot required\n",
                  ret);
        WRITE_ONCE(rz_mg_reboot_required, true);
        rz_mg_state_error = true;
        copy_live = true;
    }

    *out_had_hooks = had_hooks;
    *out_setuid_live = setuid_live;
    *out_copy_live = copy_live;
}

void rz_mg_hooks_free(bool setuid_live, bool copy_live) {
    if (!setuid_live) rz_arm64_hook_free(&rz_setuid_hook);
    if (!copy_live) rz_arm64_hook_free(&rz_copy_mnt_hook);
}

bool rz_mg_hooks_is_patched(void) {
    return rz_copy_mnt_hook.patched || rz_setuid_inline_active ||
           rz_setuid_kprobe_active;
}

bool rz_mg_hooks_is_setuid_active(void) {
    return rz_setuid_inline_active || rz_setuid_kprobe_active;
}

const char *rz_mg_hooks_copy_patch_mode(void) {
    return rz_copy_mnt_hook.patch_mode ? rz_copy_mnt_hook.patch_mode : "none";
}

const char *rz_mg_hooks_setuid_patch_mode(void) {
    if (rz_setuid_inline_active)
        return rz_setuid_hook.patch_mode ? rz_setuid_hook.patch_mode : "none";
    return rz_setuid_kprobe_active ? "kprobe" : "none";
}

void rz_mg_hooks_format_status_header(struct rz_strbuf *sb) {
    rz_sb_printf(sb, "setuid_hook=%s\n", rz_mg_hooks_setuid_patch_mode());
    rz_sb_printf(sb, "setuid_hook_target=%s\n", rz_setuid_hook_target);
    rz_sb_printf(sb, "setuid_calls=%llu\n", atomic64_read(&rz_setuid_calls));
}

void rz_mg_hooks_format_status_copy(struct rz_strbuf *sb) {
    rz_sb_printf(sb, "patch_mode=%s\n", rz_mg_hooks_copy_patch_mode());
    rz_sb_printf(sb, "patch_words=%d\n", rz_copy_mnt_hook.patch_words);
    rz_sb_printf(sb, "calls=%llu\n", atomic64_read(&rz_calls));
    rz_sb_printf(sb, "namespaces=%llu\n", atomic64_read(&rz_namespaces));
}

void rz_mg_hooks_format_status_counters(struct rz_strbuf *sb) {
    rz_sb_printf(sb, "skipped_atomic=%llu\n", atomic64_read(&rz_skipped_atomic));
    rz_sb_printf(sb, "skipped_system_daemons=%llu\n",
                 atomic64_read(&rz_skipped_system_daemons));
    rz_sb_printf(sb, "setuid_unmounted=%llu\n",
                 atomic64_read(&rz_setuid_unmounted));
    rz_sb_printf(sb, "setuid_unshared=%llu\n",
                 atomic64_read(&rz_setuid_unshared));
    rz_sb_printf(sb, "compact_syms=0x%x\n", rz_mg_compact_syms_mask());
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
}

void rz_mg_hooks_format_status_ioac(struct rz_strbuf *sb) {
    rz_sb_printf(sb, "ioac_reset=%u\n", READ_ONCE(rz_mg_ioac_reset) ? 1 : 0);
    rz_sb_printf(sb, "ioac_resets=%llu\n", atomic64_read(&rz_ioac_resets));
}
