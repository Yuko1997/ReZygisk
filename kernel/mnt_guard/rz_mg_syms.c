// SPDX-License-Identifier: GPL-2.0
/*
 * Kernel symbol resolution and __nocfi wrappers for mount-namespace guard.
 */

#include <linux/cgroup.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/ipc_namespace.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/mnt_namespace.h>
#include <linux/nsproxy.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/time_namespace.h>
#include <linux/user_namespace.h>
#include <linux/utsname.h>
#include <linux/version.h>
#include <net/net_namespace.h>

#include <mount.h>

#include "rz_mg_internal.h"

struct rz_guard_syms rz_mg_syms;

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

unsigned long rz_mg_resolve(const char *name) {
    unsigned long address = rz_kallsyms_lookup(name);

    if (!address) address = rz_resolve_kprobe(name);
    return address;
}

void rz_mg_fill_hook_ops(struct rz_arm64_hook_ops *ops) {
    ops->module_alloc = rz_mg_syms.module_alloc;
    ops->module_memfree = rz_mg_syms.module_memfree;
    ops->set_memory_rw = rz_mg_syms.set_memory_rw;
    ops->set_memory_ro = rz_mg_syms.set_memory_ro;
    ops->set_memory_x = rz_mg_syms.set_memory_x;
    ops->set_memory_nx = rz_mg_syms.set_memory_nx;
    ops->dcache_clean_inval_poc = rz_mg_syms.dcache_clean_inval_poc;
    ops->icache_inval_pou = rz_mg_syms.icache_inval_pou;
    ops->patch_text_nosync = rz_mg_syms.patch_text_nosync;
}

void __nocfi rz_mg_call_change_mnt_propagation(struct mount *mnt, int type) {
    rz_mg_syms.change_mnt_propagation(mnt, type);
}

void __nocfi rz_mg_call_put_mnt_ns(struct mnt_namespace *ns) {
    rz_mg_syms.put_mnt_ns(ns);
}

void __nocfi rz_mg_call_umount_tree(struct mount *mnt, int how) {
    rz_mg_syms.umount_tree(mnt, how);
}

void __nocfi rz_mg_call_namespace_unlock(void) {
    rz_mg_syms.namespace_unlock();
}

char *__nocfi rz_mg_call_d_absolute_path(const struct path *path, char *buf,
                                         int buflen) {
    return rz_mg_syms.d_absolute_path(path, buf, buflen);
}

int __nocfi rz_mg_call_task_work_add(struct task_struct *task,
                                     struct callback_head *twork,
                                     enum task_work_notify_mode mode) {
    return rz_mg_syms.task_work_add(task, twork, mode);
}

int __nocfi rz_mg_call_ksys_unshare(unsigned long unshare_flags) {
    return rz_mg_syms.ksys_unshare(unshare_flags);
}

const struct cred *__nocfi rz_mg_call_override_creds(const struct cred *new) {
    return rz_mg_syms.override_creds(new);
}

void __nocfi rz_mg_call_revert_creds(const struct cred *old) {
    rz_mg_syms.revert_creds(old);
}

void __nocfi rz_mg_call_synchronize_rcu_tasks(void) {
    if (rz_mg_syms.synchronize_rcu_tasks)
        rz_mg_syms.synchronize_rcu_tasks();
    else
        synchronize_rcu();
}

struct nsproxy *__nocfi rz_mg_call_create_new_namespaces(
    unsigned long flags, struct task_struct *tsk,
    struct user_namespace *user_ns, struct fs_struct *new_fs) {
    return rz_mg_syms.create_new_namespaces(flags, tsk, user_ns, new_fs);
}

void __nocfi rz_mg_call_switch_task_namespaces(struct task_struct *tsk,
                                               struct nsproxy *new_nsp) {
    rz_mg_syms.switch_task_namespaces(tsk, new_nsp);
}

void __nocfi rz_mg_call_free_nsproxy(struct nsproxy *nsp) {
    rz_mg_syms.free_nsproxy(nsp);
}

void __nocfi rz_mg_call_set_fs_root(struct fs_struct *fs,
                                    const struct path *path) {
    rz_mg_syms.set_fs_root(fs, path);
}

void __nocfi rz_mg_call_set_fs_pwd(struct fs_struct *fs,
                                   const struct path *path) {
    rz_mg_syms.set_fs_pwd(fs, path);
}

void __nocfi rz_mg_call_path_put(const struct path *path) {
    rz_mg_syms.path_put(path);
}

int __nocfi rz_mg_call_mnt_alloc_group_id(struct mount *mnt) {
    return rz_mg_syms.mnt_alloc_group_id(mnt);
}

int __nocfi rz_mg_call_invent_group_ids(struct mount *mnt, bool recurse) {
    return rz_mg_syms.invent_group_ids(mnt, recurse);
}

struct vfsmount *__nocfi rz_mg_call_mntget(struct vfsmount *mnt) {
    return rz_mg_syms.mntget(mnt);
}

struct nsproxy *rz_mg_alloc_nsproxy_for_mnt_ns(
    struct mnt_namespace *mnt_ns, struct user_namespace *user_ns) {
    struct nsproxy *nsp;

    if (rz_mg_syms.create_new_namespaces) {
        nsp = rz_mg_call_create_new_namespaces(0, current, user_ns,
                                               current->fs);
        if (!IS_ERR_OR_NULL(nsp)) {
            if (nsp->mnt_ns) rz_mg_call_put_mnt_ns(nsp->mnt_ns);
            get_mnt_ns(mnt_ns);
            nsp->mnt_ns = mnt_ns;
            return nsp;
        }
    }

    if (rz_mg_syms.nsproxy_cachep_ptr && *rz_mg_syms.nsproxy_cachep_ptr &&
        current->nsproxy) {
        struct nsproxy *cur = current->nsproxy;

        nsp = kmem_cache_alloc(*rz_mg_syms.nsproxy_cachep_ptr, GFP_KERNEL);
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
        get_mnt_ns(mnt_ns);
        nsp->mnt_ns = mnt_ns;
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

void rz_mg_put_nsproxy(struct nsproxy *nsp) {
    if (!nsp) return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
    if (refcount_dec_and_test(&nsp->count))
        rz_mg_call_free_nsproxy(nsp);
#else
    if (atomic_dec_and_test(&nsp->count))
        rz_mg_call_free_nsproxy(nsp);
#endif
}

bool rz_mg_native_ns_supported(void) {
    return rz_mg_syms.switch_task_namespaces && rz_mg_syms.free_nsproxy &&
           rz_mg_syms.set_fs_root && rz_mg_syms.set_fs_pwd &&
           rz_mg_syms.path_put && rz_mg_syms.mntget &&
           rz_mg_syms.umount_tree && rz_mg_syms.namespace_unlock &&
           (rz_mg_syms.create_new_namespaces ||
            rz_mg_syms.nsproxy_cachep_ptr) &&
           (rz_mg_syms.mnt_alloc_group_id || rz_mg_syms.invent_group_ids ||
            rz_mg_syms.mnt_group_ida);
}

char *rz_mg_format_mount_path(const struct path *path, char *buf, int buflen) {
    if (rz_mg_syms.d_absolute_path)
        return rz_mg_call_d_absolute_path(path, buf, buflen);
    return d_path(path, buf, buflen);
}

unsigned int rz_mg_compact_syms_mask(void) {
    return (rz_mg_syms.ksys_unshare ? 1u : 0u) |
           (rz_mg_syms.init_cred ? 2u : 0u) |
           (rz_mg_syms.override_creds ? 4u : 0u) |
           (rz_mg_syms.revert_creds ? 8u : 0u);
}

int rz_mg_resolve_symbols(unsigned long *out_copy_mnt_ns,
                          unsigned long *out_setuid_lsm,
                          const char **out_setuid_target,
                          bool *out_setuid_is_cap) {
    unsigned long addr;
    bool umount_syms_ok;

    memset(&rz_mg_syms, 0, sizeof(rz_mg_syms));
    *out_copy_mnt_ns = 0;
    *out_setuid_lsm = 0;
    *out_setuid_target = "none";
    *out_setuid_is_cap = false;

    addr = rz_mg_resolve("copy_mnt_ns");
    if (!addr) return -ENOENT;
    *out_copy_mnt_ns = addr;

    rz_mg_syms.change_mnt_propagation =
        (rz_change_prop_fn)rz_mg_resolve("change_mnt_propagation");
    rz_mg_syms.put_mnt_ns = (rz_put_mnt_ns_fn)rz_mg_resolve("put_mnt_ns");
    rz_mg_syms.namespace_sem =
        (struct rw_semaphore *)rz_mg_resolve("namespace_sem");
    rz_mg_syms.mount_lock = (seqlock_t *)rz_mg_resolve("mount_lock");
    rz_mg_syms.module_alloc = (rz_module_alloc_fn)rz_mg_resolve("module_alloc");
    rz_mg_syms.module_memfree =
        (rz_module_memfree_fn)rz_mg_resolve("module_memfree");
    rz_mg_syms.set_memory_rw = (rz_set_memory_fn)rz_mg_resolve("set_memory_rw");
    rz_mg_syms.set_memory_ro = (rz_set_memory_fn)rz_mg_resolve("set_memory_ro");
    rz_mg_syms.set_memory_x = (rz_set_memory_fn)rz_mg_resolve("set_memory_x");
    rz_mg_syms.set_memory_nx = (rz_set_memory_fn)rz_mg_resolve("set_memory_nx");
    rz_mg_syms.dcache_clean_inval_poc =
        (rz_flush_fn)rz_mg_resolve("dcache_clean_inval_poc");
    rz_mg_syms.icache_inval_pou =
        (rz_flush_fn)rz_mg_resolve("icache_inval_pou");
    rz_mg_syms.patch_text_nosync =
        (rz_patch_text_fn)rz_mg_resolve("aarch64_insn_patch_text_nosync");
    rz_mg_syms.umount_tree = (rz_umount_tree_fn)rz_mg_resolve("umount_tree");
    rz_mg_syms.namespace_unlock =
        (rz_namespace_unlock_fn)rz_mg_resolve("namespace_unlock");
    rz_mg_syms.d_absolute_path =
        (rz_d_absolute_path_fn)rz_mg_resolve("d_absolute_path");
    rz_mg_syms.task_work_add =
        (rz_task_work_add_fn)rz_mg_resolve("task_work_add");
    rz_mg_syms.ksys_unshare =
        (rz_ksys_unshare_fn)rz_mg_resolve("ksys_unshare");
    rz_mg_syms.init_cred = (const struct cred *)rz_mg_resolve("init_cred");
    rz_mg_syms.override_creds =
        (rz_override_creds_fn)rz_mg_resolve("override_creds");
    rz_mg_syms.revert_creds =
        (rz_revert_creds_fn)rz_mg_resolve("revert_creds");
    rz_mg_syms.synchronize_rcu_tasks =
        (rz_sync_rcu_tasks_fn)rz_mg_resolve("synchronize_rcu_tasks");
    rz_mg_syms.init_nsproxy = (struct nsproxy *)rz_mg_resolve("init_nsproxy");
    rz_mg_syms.create_new_namespaces =
        (rz_create_new_namespaces_fn)rz_mg_resolve("create_new_namespaces");
    rz_mg_syms.nsproxy_cachep_ptr =
        (struct kmem_cache **)rz_mg_resolve("nsproxy_cachep");
    rz_mg_syms.switch_task_namespaces =
        (rz_switch_task_namespaces_fn)rz_mg_resolve("switch_task_namespaces");
    rz_mg_syms.free_nsproxy =
        (rz_free_nsproxy_fn)rz_mg_resolve("free_nsproxy");
    rz_mg_syms.set_fs_root = (rz_set_fs_path_fn)rz_mg_resolve("set_fs_root");
    rz_mg_syms.set_fs_pwd = (rz_set_fs_path_fn)rz_mg_resolve("set_fs_pwd");
    rz_mg_syms.path_put = (rz_path_put_fn)rz_mg_resolve("path_put");
    rz_mg_syms.mnt_alloc_group_id =
        (rz_mnt_alloc_group_id_fn)rz_mg_resolve("mnt_alloc_group_id");
    rz_mg_syms.invent_group_ids =
        (rz_invent_group_ids_fn)rz_mg_resolve("invent_group_ids");
    rz_mg_syms.mnt_group_ida = (struct ida *)rz_mg_resolve("mnt_group_ida");
    rz_mg_syms.mntget = (rz_mntget_fn)rz_mg_resolve("mntget");

    if (!rz_mg_syms.change_mnt_propagation || !rz_mg_syms.put_mnt_ns ||
        !rz_mg_syms.namespace_sem || !rz_mg_syms.mount_lock ||
        !rz_mg_syms.module_alloc || !rz_mg_syms.module_memfree ||
        !rz_mg_syms.set_memory_rw || !rz_mg_syms.set_memory_ro ||
        !rz_mg_syms.set_memory_x || !rz_mg_syms.dcache_clean_inval_poc ||
        !rz_mg_syms.icache_inval_pou || !rz_mg_syms.patch_text_nosync)
        return -ENOENT;

    umount_syms_ok = rz_mg_syms.umount_tree && rz_mg_syms.namespace_unlock;
    if (!umount_syms_ok) {
        rz_mg_unmount_mode = RZ_UMOUNT_NONE;
        rz_pr_warn("rezygisk_mnt_guard: umount_tree/namespace_unlock missing; "
                   "normalization-only\n");
    } else if (rz_mg_respect_app_profile &&
               (rz_mg_resolve("ksu_uid_should_umount") ||
                rz_mg_resolve("ksu_handle_umount") ||
                rz_mg_root_manager_is_ksu())) {
        rz_mg_profile_required = true;
        if (rz_mg_syms.task_work_add && rz_mg_syms.init_nsproxy) {
            rz_mg_unmount_mode = RZ_UMOUNT_SETUID_TW;
            /* Prefer cap_task_fix_setuid because security_task_fix_setuid is
               LTO-inlined into setresuid on Android 13-5.15 GKI. When hooked
               on cap_task_fix_setuid, rz_guard_setuid_lsm() defers unmounting
               to TWA_RESUME task_work so final uid is verified after the full
               LSM chain succeeds. */
            *out_setuid_lsm = rz_mg_resolve("cap_task_fix_setuid");
            if (*out_setuid_lsm) {
                *out_setuid_target = "cap_task_fix_setuid";
                *out_setuid_is_cap = true;
            } else {
                *out_setuid_lsm = rz_mg_resolve("security_task_fix_setuid");
                if (*out_setuid_lsm) {
                    *out_setuid_target = "security_task_fix_setuid";
                    *out_setuid_is_cap = false;
                }
            }
        } else {
            rz_mg_unmount_mode = RZ_UMOUNT_NONE;
        }
    } else {
        rz_mg_unmount_mode =
            rz_mg_copy_unmount ? RZ_UMOUNT_COPY_MNT_NS : RZ_UMOUNT_NONE;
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
