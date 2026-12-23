// SPDX-License-Identifier: GPL-2.0
/*
 * ReZygisk mount-namespace guard facade.
 *
 * Uses ARM64 single-instruction inline patching (BTI-aware at +0/+4 with
 * 16-byte ldr/br fallback) on copy_mnt_ns(), shared-subtree propagation
 * demotion (MS_SLAVE/MS_PRIVATE), and dual-mode module mount removal
 * (in-place copy_mnt_ns or setuid TWA_RESUME task_work backed by an RCU
 * lock-free UID exemption hash table).
 *
 * Implementation lives in rz_arm64_hook.c and mnt_guard/rz_mg_*.c.
 */

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/seqlock.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uidgid.h>

#include "mnt_guard/rz_mg_internal.h"

bool rz_mnt_guard_enabled = true;
module_param_named(mnt_guard, rz_mnt_guard_enabled, bool, 0400);
MODULE_PARM_DESC(mnt_guard,
                 "Normalize and filter new mount namespaces (default: true)");

bool rz_mg_normalize = true;
module_param_named(normalize, rz_mg_normalize, bool, 0600);
MODULE_PARM_DESC(normalize,
                 "Normalize propagation and remove module mounts (default: true)");

bool rz_mg_force_b16;
module_param_named(force_b16, rz_mg_force_b16, bool, 0400);
MODULE_PARM_DESC(force_b16,
                 "Force 16-byte ldr/br inline hook (default: false)");

bool rz_mg_lock_audit;
module_param_named(lock_audit, rz_mg_lock_audit, bool, 0600);
MODULE_PARM_DESC(lock_audit,
                 "Record namespace_sem/mount_lock state (default: false)");

bool rz_mg_require_private_root;
module_param_named(require_private_root, rz_mg_require_private_root, bool, 0600);
MODULE_PARM_DESC(require_private_root,
                 "Skip unmount unless new root is private (default: false)");

bool rz_mg_copy_unmount;
module_param_named(copy_unmount, rz_mg_copy_unmount, bool, 0600);
MODULE_PARM_DESC(copy_unmount,
                 "Enable fallback copy_mnt_ns unmounting for non-KSU managers "
                 "(default: false)");

bool rz_mg_respect_app_profile = true;
module_param_named(respect_app_profile, rz_mg_respect_app_profile, bool, 0400);
MODULE_PARM_DESC(respect_app_profile,
                 "Honor KernelSU App Profile via synced UID exemption table "
                 "(default: true)");

bool rz_mg_skip_system_daemons = true;
module_param_named(skip_system_daemons, rz_mg_skip_system_daemons, bool, 0600);
MODULE_PARM_DESC(skip_system_daemons,
                 "Keep propagation intact for core init daemons (default: true)");

unsigned int rz_mg_unmount_min_uid = RZ_DEFAULT_MIN_UID;
module_param_named(unmount_min_uid, rz_mg_unmount_min_uid, uint, 0600);
MODULE_PARM_DESC(unmount_min_uid,
                 "Minimum target UID for setuid task_work unmounting (default: 10000)");

char rz_mg_root_manager[16];
module_param_string(root_manager, rz_mg_root_manager,
                    sizeof(rz_mg_root_manager), 0);
MODULE_PARM_DESC(root_manager,
                 "Active root manager: KSU, magisk, or APatch");

bool rz_mg_guard_stats;
module_param_named(guard_stats, rz_mg_guard_stats, bool, 0600);
MODULE_PARM_DESC(guard_stats,
                 "Collect latency and scan counters for copy_mnt_ns (default: false)");

bool rz_mg_mountinfo_remap = true;
module_param_named(mountinfo_remap, rz_mg_mountinfo_remap, bool, 0600);
MODULE_PARM_DESC(mountinfo_remap,
                 "Remap mountinfo peer group IDs contiguously for target apps (default: true)");

bool rz_mg_hide_cacerts;
module_param_named(hide_cacerts, rz_mg_hide_cacerts, bool, 0600);
MODULE_PARM_DESC(hide_cacerts,
                 "Unmount tmpfs overlays on system/conscrypt cacerts for target apps (default: false)");

bool rz_mg_ioac_reset;
module_param_named(ioac_reset, rz_mg_ioac_reset, bool, 0600);
MODULE_PARM_DESC(ioac_reset,
                 "Reset task_io_accounting on target app setuid task_work (default: false)");

static bool rz_active;
bool rz_mg_state_error;
bool rz_mg_reboot_required;
enum rz_unmount_mode_kind rz_mg_unmount_mode = RZ_UMOUNT_NONE;
bool rz_mg_profile_required;

struct rz_mg_inflight_pcpu __percpu *rz_mg_inflight_pcpu;
atomic_t rz_mg_tw_inflight = ATOMIC_INIT(0);

static atomic64_t rz_lock_checks = ATOMIC64_INIT(0);
static atomic64_t rz_lock_namespace_sem_held = ATOMIC64_INIT(0);
static atomic64_t rz_lock_namespace_sem_self_held = ATOMIC64_INIT(0);
static atomic64_t rz_lock_namespace_sem_other_held = ATOMIC64_INIT(0);
static atomic64_t rz_lock_mount_hash_held = ATOMIC64_INIT(0);
static atomic_t rz_lock_last_phase = ATOMIC_INIT(0);

static atomic_t rz_last_errno = ATOMIC_INIT(0);
static pid_t rz_last_pid;
static char rz_last_comm[TASK_COMM_LEN];
static uid_t rz_last_uid;
static DEFINE_SPINLOCK(rz_last_lock);

bool rz_mg_root_manager_is_ksu(void) {
    return rz_mg_root_manager[0] && !strcasecmp(rz_mg_root_manager, "KSU");
}

const char *rz_mg_unmount_mode_str(void) {
    switch (rz_mg_unmount_mode) {
    case RZ_UMOUNT_COPY_MNT_NS:
        return "copy_mnt_ns";
    case RZ_UMOUNT_SETUID_TW:
        return "setuid_task_work";
    default:
        return "none";
    }
}

const char *rz_mg_profile_mode(void) {
    if (!rz_mg_profile_required) return "none";
    if (rz_mg_unmount_mode == RZ_UMOUNT_SETUID_TW)
        return rz_mg_policy_is_synced() ? "kernel_synced" : "kernel_waiting";
    return "userspace";
}

static bool rz_is_unmount_available(void) {
    if (rz_mg_unmount_mode == RZ_UMOUNT_COPY_MNT_NS) return true;
    if (rz_mg_unmount_mode == RZ_UMOUNT_SETUID_TW)
        return rz_mg_hooks_is_setuid_active() && rz_mg_policy_is_synced();
    return false;
}

void rz_mg_record_error(int error) {
    unsigned long flags;

    atomic_set(&rz_last_errno, error < 0 ? -error : error);
    spin_lock_irqsave(&rz_last_lock, flags);
    rz_last_pid = current->pid;
    rz_last_uid = from_kuid_munged(&init_user_ns, current_fsuid());
    strscpy(rz_last_comm, current->comm, sizeof(rz_last_comm));
    spin_unlock_irqrestore(&rz_last_lock, flags);
}

void rz_mg_audit_locks(int phase) {
    bool ns_held;
    bool ns_self_held = false;
    bool mount_held;

    if (!READ_ONCE(rz_mg_lock_audit)) return;

    ns_held = rwsem_is_locked(rz_mg_syms.namespace_sem);
#ifdef CONFIG_RWSEM_SPIN_ON_OWNER
    if (ns_held) {
        unsigned long owner =
            atomic_long_read(&rz_mg_syms.namespace_sem->owner) & ~0x7UL;
        ns_self_held = (struct task_struct *)owner == current;
    }
#endif
    mount_held = spin_is_locked(&rz_mg_syms.mount_lock->lock);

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

int rz_mnt_guard_format_status(struct rz_strbuf *sb) {
    bool unmount_avail = rz_is_unmount_available();
    bool hook_patched = rz_mg_hooks_is_patched();
    bool policy_synced = rz_mg_policy_is_synced();
    bool takeover;
    unsigned long flags;
    pid_t last_pid;
    uid_t last_uid;
    char last_comm[TASK_COMM_LEN];

    if (!READ_ONCE(rz_active)) return -ENODEV;

    takeover = (rz_mg_unmount_mode == RZ_UMOUNT_SETUID_TW) && policy_synced &&
               READ_ONCE(rz_mg_normalize) && unmount_avail && hook_patched &&
               !READ_ONCE(rz_mg_require_private_root);

    rz_sb_printf(sb, "state=%s\n",
                 rz_mg_state_error ? "error"
                                   : (hook_patched ? "loaded" : "disabled"));
    rz_sb_printf(sb, "enabled=%u\n", rz_mnt_guard_enabled ? 1 : 0);
    rz_sb_printf(sb, "patched=%u\n", hook_patched ? 1 : 0);
    rz_sb_printf(sb, "reboot_required=%u\n",
                 READ_ONCE(rz_mg_reboot_required) ? 1 : 0);
    rz_sb_printf(sb, "normalize=%u\n", READ_ONCE(rz_mg_normalize) ? 1 : 0);
    rz_sb_printf(sb, "takeover=%u\n", takeover ? 1 : 0);
    rz_sb_printf(sb, "unmount_available=%u\n", unmount_avail ? 1 : 0);
    rz_sb_printf(sb, "unmount_mode=%s\n", rz_mg_unmount_mode_str());
    rz_sb_printf(sb, "app_profile=%s\n", rz_mg_profile_mode());
    rz_sb_printf(sb, "policy_synced=%u\n", policy_synced ? 1 : 0);
    rz_sb_printf(sb, "exempt_uids=%u\n", rz_mg_uid_exempt_count());
    rz_mg_hooks_format_status_header(sb);
    rz_sb_printf(sb, "require_private_root=%u\n",
                 READ_ONCE(rz_mg_require_private_root) ? 1 : 0);
    rz_sb_printf(sb, "skip_system_daemons=%u\n",
                 READ_ONCE(rz_mg_skip_system_daemons) ? 1 : 0);
    rz_mg_hooks_format_status_copy(sb);
    rz_mg_normalize_format_status_core(sb);
    rz_mg_normalize_format_status_mounts(sb);
    rz_mg_hooks_format_status_counters(sb);
    rz_mg_normalize_format_status_tail(sb);
    rz_mg_pending_format_status(sb);
    rz_sb_printf(sb, "inflight=%ld\n", rz_mg_inflight_sum());
    rz_sb_printf(sb, "tw_inflight=%d\n", atomic_read(&rz_mg_tw_inflight));

    spin_lock_irqsave(&rz_last_lock, flags);
    last_pid = rz_last_pid;
    last_uid = rz_last_uid;
    strscpy(last_comm, rz_last_comm, sizeof(last_comm));
    spin_unlock_irqrestore(&rz_last_lock, flags);

    rz_sb_printf(sb, "last_errno=%d\n", atomic_read(&rz_last_errno));
    rz_sb_printf(sb, "last_pid=%d\n", last_pid);
    rz_sb_printf(sb, "last_comm=%s\n", last_comm);
    rz_sb_printf(sb, "last_uid=%u\n", last_uid);
    rz_sb_printf(sb, "lock_audit=%u\n", READ_ONCE(rz_mg_lock_audit) ? 1 : 0);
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
    rz_mg_native_ns_format_status(sb);
    rz_mg_mountinfo_format_status(sb);
    rz_sb_printf(sb, "hide_cacerts=%u\n",
                 READ_ONCE(rz_mg_hide_cacerts) ? 1 : 0);
    rz_mg_hooks_format_status_ioac(sb);
    rz_sb_printf(sb, "abi=%u\n", RZ_GUARD_ABI);
    rz_mg_mountinfo_format_bench(sb);
    return 0;
}

int rz_mnt_guard_handle_cmd(char *cmd) {
    unsigned int uid_val;
    int ret;

    if (!READ_ONCE(rz_active)) return -ENODEV;

    if (!strncmp(cmd, "exempt ", 7)) {
        if (kstrtouint(cmd + 7, 10, &uid_val)) return -EINVAL;
        ret = rz_mg_uid_add_exempt(uid_val);
        if (ret) return ret;
    } else if (!strncmp(cmd, "enforce ", 8)) {
        if (kstrtouint(cmd + 8, 10, &uid_val)) return -EINVAL;
        rz_mg_uid_remove_exempt(uid_val);
    } else if (!strncmp(cmd, "clean_pid ", 10)) {
        int pid_val;

        if (kstrtoint(cmd + 10, 10, &pid_val) || pid_val <= 1) return -EINVAL;
        ret = rz_mg_clean_pid_ns((pid_t)pid_val);
        if (ret) return ret;
    } else if (!strcmp(cmd, "clear_exempt")) {
        rz_mg_uid_clear_exempt();
    } else if (!strcmp(cmd, "policy_ready")) {
        rz_mg_policy_commit_ready();
    } else if (!strcmp(cmd, "policy_reset")) {
        rz_mg_policy_reset();
    } else if (!strcmp(cmd, "guard_stats on") || !strcmp(cmd, "guard_stats=1")) {
        WRITE_ONCE(rz_mg_guard_stats, true);
    } else if (!strcmp(cmd, "guard_stats off") || !strcmp(cmd, "guard_stats=0")) {
        WRITE_ONCE(rz_mg_guard_stats, false);
    } else if (!strcmp(cmd, "guard_stats reset")) {
        rz_mg_reset_guard_stats();
    } else if (!strcmp(cmd, "mountinfo_remap on") ||
               !strcmp(cmd, "mountinfo_remap=1")) {
        WRITE_ONCE(rz_mg_mountinfo_remap, true);
        rz_mg_mountinfo_sync_probes();
    } else if (!strcmp(cmd, "mountinfo_remap off") ||
               !strcmp(cmd, "mountinfo_remap=0")) {
        WRITE_ONCE(rz_mg_mountinfo_remap, false);
        rz_mg_mountinfo_sync_probes();
    } else if (!strcmp(cmd, "hide_cacerts on") ||
               !strcmp(cmd, "hide_cacerts=1")) {
        WRITE_ONCE(rz_mg_hide_cacerts, true);
        rz_mg_mountinfo_sync_probes();
    } else if (!strcmp(cmd, "hide_cacerts off") ||
               !strcmp(cmd, "hide_cacerts=0")) {
        WRITE_ONCE(rz_mg_hide_cacerts, false);
        rz_mg_mountinfo_sync_probes();
    } else if (!strcmp(cmd, "ioac_reset on") ||
               !strcmp(cmd, "ioac_reset=1")) {
        WRITE_ONCE(rz_mg_ioac_reset, true);
    } else if (!strcmp(cmd, "ioac_reset off") ||
               !strcmp(cmd, "ioac_reset=0")) {
        WRITE_ONCE(rz_mg_ioac_reset, false);
    } else {
        return -EINVAL;
    }

    return 0;
}

int rz_mnt_guard_init(void) {
    unsigned long copy_mnt_addr = 0;
    unsigned long setuid_addr = 0;
    const char *setuid_target = "none";
    bool setuid_is_cap = false;
    int ret;

    if (!rz_mnt_guard_enabled) {
        rz_pr_info("rezygisk_mnt_guard: disabled\n");
        return 0;
    }

    ret = rz_compat_mnt_init();
    if (ret) return ret;

    if (!rz_mg_inflight_pcpu) {
        rz_mg_inflight_pcpu = alloc_percpu(struct rz_mg_inflight_pcpu);
        if (!rz_mg_inflight_pcpu) return -ENOMEM;
    }

    ret = rz_mg_resolve_symbols(&copy_mnt_addr, &setuid_addr, &setuid_target,
                                &setuid_is_cap);
    if (ret) {
        rz_mg_state_error = true;
        rz_pr_err("rezygisk_mnt_guard: symbol resolution failed: %d\n", ret);
        rz_mnt_guard_exit();
        return ret;
    }

    ret = rz_mg_hooks_install(copy_mnt_addr, setuid_addr, setuid_target,
                              setuid_is_cap);
    if (ret) {
        rz_mnt_guard_exit();
        return ret;
    }

    rz_mg_mountinfo_sync_probes();

    rz_active = true;
    rz_pr_info("rezygisk_mnt_guard: loaded copy_patch=%s setuid_patch=%s unmount_mode=%s\n",
               rz_mg_hooks_copy_patch_mode(), rz_mg_hooks_setuid_patch_mode(),
               rz_mg_unmount_mode_str());
    return 0;
}

void rz_mnt_guard_exit(void) {
    int i;
    bool had_hooks = false;
    bool setuid_live = false;
    bool copy_live = false;
    bool inflight_left = false;

    rz_mg_mountinfo_unregister_probes();
    rz_mg_hooks_restore(&had_hooks, &setuid_live, &copy_live);
    rz_mg_pending_stop();

    if (had_hooks) {
        /*
         * Wait for any CPU that entered a hook trampoline prior to patch
         * restoration to publish its rz_mg_inflight_inc() before draining.
         */
        synchronize_rcu();
        for (i = 0; i < RZ_PATCH_TIMEOUT_MS; i++) {
            if (rz_mg_inflight_sum() == 0 && !atomic_read(&rz_mg_tw_inflight))
                break;
            msleep(1);
        }
        if (rz_mg_inflight_sum() != 0 || atomic_read(&rz_mg_tw_inflight)) {
            rz_pr_err("rezygisk_mnt_guard: in-flight calls remain; reboot required\n");
            WRITE_ONCE(rz_mg_reboot_required, true);
            rz_mg_state_error = true;
            inflight_left = true;
        } else if (!setuid_live && !copy_live) {
            rz_mg_call_synchronize_rcu_tasks();
        }
    }

    rz_mg_pending_cancel_sync();
    if (!inflight_left) {
        rz_mg_pending_flush();
        rz_mg_uid_clear_exempt();
        rz_mg_mountinfo_clear_all_gaps();
        rz_mg_native_ns_cleanup();
        rcu_barrier();
    }

    if (!inflight_left) {
        rz_mg_hooks_free(setuid_live, copy_live);
        if (!setuid_live && !copy_live && !READ_ONCE(rz_mg_reboot_required) &&
            rz_mg_inflight_pcpu) {
            free_percpu(rz_mg_inflight_pcpu);
            rz_mg_inflight_pcpu = NULL;
        }
    }
    rz_active = false;
    rz_pr_info("rezygisk_mnt_guard: unloaded (reboot_required=%u)\n",
               READ_ONCE(rz_mg_reboot_required) ? 1 : 0);
}
