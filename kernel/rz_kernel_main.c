// SPDX-License-Identifier: GPL-2.0
/*
 * ReZygisk runtime kernel module entry point.
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/mutex.h>

#include "include/rezygisk_ctl_uapi.h"
#include "rz_kernel.h"

typedef unsigned long (*rz_kallsyms_fn)(const char *name);

static bool rz_lifecycle_active;
static bool rz_mnt_guard_active;
static bool rz_fd_hide_active;
static bool rz_inject_active;
static bool rz_uid_hide_active;
bool rz_hide_module_enabled;

static rz_kallsyms_fn rz_kallsyms_fn_ptr;
static bool rz_kallsyms_probed;
static DEFINE_MUTEX(rz_kallsyms_lock);

module_param_named(hide_module, rz_hide_module_enabled, bool, 0400);
MODULE_PARM_DESC(hide_module,
                 "Hide the resident module from module lists, sysfs and dmesg "
                 "until the next cold reboot (default: false)");

u32 rz_feature_caps(void) {
    u32 caps = 0;

    if (READ_ONCE(rz_lifecycle_active)) caps |= RZ_CTL_CAP_LIFECYCLE;
    if (READ_ONCE(rz_mnt_guard_active)) caps |= RZ_CTL_CAP_MNT_GUARD;
    if (READ_ONCE(rz_fd_hide_active)) caps |= RZ_CTL_CAP_FD_HIDE;
    if (READ_ONCE(rz_inject_active)) caps |= RZ_CTL_CAP_INJECT;
    if (READ_ONCE(rz_uid_hide_active)) caps |= RZ_CTL_CAP_UID_HIDE;
    return caps;
}

static unsigned long rz_resolve_kprobe_once(const char *name) {
    struct kprobe probe = {
        .symbol_name = name,
    };
    unsigned long address;
    int ret;

    ret = register_kprobe(&probe);
    if (ret) return 0;

    address = (unsigned long)probe.addr;
    unregister_kprobe(&probe);
    return address;
}

static unsigned long __nocfi rz_call_kallsyms_ptr(rz_kallsyms_fn fn,
                                                  const char *name) {
    return fn(name);
}

unsigned long rz_kallsyms_lookup(const char *name) {
    rz_kallsyms_fn fn;

    if (!name || !*name) return 0;

    mutex_lock(&rz_kallsyms_lock);
    if (!rz_kallsyms_probed) {
        unsigned long addr = rz_resolve_kprobe_once("kallsyms_lookup_name");
        if (addr) rz_kallsyms_fn_ptr = (rz_kallsyms_fn)addr;
        rz_kallsyms_probed = true;
    }
    fn = READ_ONCE(rz_kallsyms_fn_ptr);
    mutex_unlock(&rz_kallsyms_lock);

    if (fn) return rz_call_kallsyms_ptr(fn, name);
    return 0;
}

static int __init rz_kernel_init(void) {
    bool any = false;
    int ret = -EINVAL;

    if (rz_lifecycle_enabled) {
        ret = rz_lifecycle_init();
        if (ret) {
            rz_pr_err("rezygisk_kernel: lifecycle init failed: %d\n", ret);
        } else {
            rz_lifecycle_active = true;
            any = true;
        }
    } else {
        rz_pr_info("rezygisk_kernel: lifecycle disabled\n");
    }

    if (rz_mnt_guard_enabled) {
        ret = rz_mnt_guard_init();
        if (ret) {
            rz_pr_warn("rezygisk_kernel: mnt_guard unavailable: %d\n", ret);
        } else {
            rz_mnt_guard_active = true;
            any = true;
        }
    } else {
        rz_pr_info("rezygisk_kernel: mnt_guard disabled\n");
    }

    if (rz_fd_hide_enabled) {
        ret = rz_fd_hide_init();
        if (ret) {
            rz_pr_warn("rezygisk_kernel: fd_hide unavailable: %d\n", ret);
        } else {
            rz_fd_hide_active = true;
            any = true;
        }
    } else {
        rz_pr_info("rezygisk_kernel: fd_hide disabled\n");
    }

    if (rz_inject_enabled) {
        ret = rz_inject_init();
        if (ret) {
            rz_pr_warn("rezygisk_kernel: inject unavailable: %d\n", ret);
        } else {
            rz_inject_active = true;
            any = true;
        }
    } else {
        rz_pr_info("rezygisk_kernel: inject disabled\n");
    }

    if (!any && !READ_ONCE(rz_uid_hide_enabled)) {
        rz_pr_err("rezygisk_kernel: no features enabled "
                  "(lifecycle=%u mnt_guard=%u fd_hide=%u inject=%u uid_hide=%u)\n",
                  rz_lifecycle_enabled ? 1 : 0, rz_mnt_guard_enabled ? 1 : 0,
                  rz_fd_hide_enabled ? 1 : 0, rz_inject_enabled ? 1 : 0,
                  READ_ONCE(rz_uid_hide_enabled) ? 1 : 0);
        ret = -EINVAL;
        goto err_rollback;
    }

    ret = rz_ctl_init();
    if (ret) {
        rz_pr_err("rezygisk_kernel: ctl init failed: %d\n", ret);
        goto err_rollback;
    }

    /*
     * Install uid_hide syscall hooks after every other fallible init step so
     * err_rollback can never leave a patched sys_call_table slot behind when
     * do_init_module() frees the module.
     */
    ret = rz_uid_hide_init();
    if (ret) {
        rz_pr_warn("rezygisk_kernel: uid_hide unavailable: %d\n", ret);
        if (!any) {
            rz_pr_err("rezygisk_kernel: no features enabled after uid_hide init failure\n");
            goto err_rollback;
        }
    } else {
        rz_uid_hide_active = true;
        if (READ_ONCE(rz_uid_hide_enabled)) any = true;
    }

    /*
     * Hide the module last, after every subsystem (including uid_hide) has
     * settled, so err_rollback never runs after THIS_MODULE state/kobject are
     * altered. If register_module_notifier() fails, warn and stay loaded so
     * active uid_hide hooks are never torn down on a rollback path.
     */
    if (rz_hide_module_enabled) {
        ret = rz_module_hide_prepare();
        if (ret) {
            rz_pr_warn("rezygisk_kernel: module hide failed: %d; staying visible\n",
                       ret);
            ret = 0;
        }
    }

    rz_pr_info("rezygisk_kernel: loaded lifecycle=%u mnt_guard=%u fd_hide=%u inject=%u uid_hide=%u\n",
               rz_lifecycle_active ? 1 : 0, rz_mnt_guard_active ? 1 : 0,
               rz_fd_hide_active ? 1 : 0, rz_inject_active ? 1 : 0,
               rz_uid_hide_active ? 1 : 0);
    return 0;

err_rollback:
    rz_module_hide_exit();
    rz_ctl_exit();
    if (rz_lifecycle_active) rz_lifecycle_exit();
    if (rz_inject_active) rz_inject_exit();
    if (rz_uid_hide_active) rz_uid_hide_exit();
    if (rz_fd_hide_active) rz_fd_hide_exit();
    rz_mnt_guard_exit();

    rz_uid_hide_active = false;
    rz_inject_active = false;
    rz_fd_hide_active = false;
    rz_mnt_guard_active = false;
    rz_lifecycle_active = false;
    return ret ? ret : -EINVAL;
}

static void __exit rz_kernel_exit(void) {
    rz_module_hide_exit();
    rz_ctl_exit();
    if (rz_lifecycle_active) rz_lifecycle_exit();
    if (rz_inject_active) rz_inject_exit();
    if (rz_uid_hide_active) rz_uid_hide_exit();
    if (rz_fd_hide_active) rz_fd_hide_exit();
    rz_mnt_guard_exit();

    rz_uid_hide_active = false;
    rz_inject_active = false;
    rz_fd_hide_active = false;
    rz_mnt_guard_active = false;
    rz_lifecycle_active = false;
    rz_pr_info("rezygisk_kernel: unloaded\n");
}

module_init(rz_kernel_init);
module_exit(rz_kernel_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("ReZygisk Contributors");
MODULE_DESCRIPTION("ReZygisk runtime kernel acceleration and hygiene module");
MODULE_VERSION("1.0");
MODULE_INFO(intree, "Y");
