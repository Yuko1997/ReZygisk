/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _REZYGISK_MNT_GUARD_INTERNAL_H
#define _REZYGISK_MNT_GUARD_INTERNAL_H

#include <linux/atomic.h>
#include <linux/percpu.h>
#include <linux/seqlock.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/types.h>
#include <asm/barrier.h>

#include "rz_arm64_hook.h"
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
#define RZ_MAX_GAP_IDS            16

enum rz_unmount_mode_kind {
    RZ_UMOUNT_NONE = 0,
    RZ_UMOUNT_COPY_MNT_NS = 1,
    RZ_UMOUNT_SETUID_TW = 2,
};

struct callback_head;
struct cred;
struct fs_struct;
struct ida;
struct kmem_cache;
struct mnt_namespace;
struct mount;
struct nsproxy;
struct path;
struct rw_semaphore;
struct task_struct;
struct user_namespace;
struct vfsmount;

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

/* Shared configuration and facade state (defined in rz_mnt_guard.c). */
extern bool rz_mg_normalize;
extern bool rz_mg_force_b16;
extern bool rz_mg_lock_audit;
extern bool rz_mg_require_private_root;
extern bool rz_mg_copy_unmount;
extern bool rz_mg_respect_app_profile;
extern bool rz_mg_skip_system_daemons;
extern unsigned int rz_mg_unmount_min_uid;
extern char rz_mg_root_manager[16];
extern bool rz_mg_guard_stats;
extern bool rz_mg_mountinfo_remap;
extern bool rz_mg_hide_cacerts;
extern bool rz_mg_ioac_reset;

extern enum rz_unmount_mode_kind rz_mg_unmount_mode;
extern bool rz_mg_profile_required;
extern bool rz_mg_reboot_required;
extern bool rz_mg_state_error;
extern struct rz_guard_syms rz_mg_syms;
extern atomic_t rz_mg_tw_inflight;

struct rz_mg_inflight_pcpu {
    u64 inc;
    u64 dec;
};

extern struct rz_mg_inflight_pcpu __percpu *rz_mg_inflight_pcpu;

static inline void rz_mg_inflight_inc(void) {
    if (likely(rz_mg_inflight_pcpu)) this_cpu_inc(rz_mg_inflight_pcpu->inc);
}

static inline void rz_mg_inflight_dec(void) {
    /*
     * Ensure this caller's prior inc is visible before its matching dec so a
     * reader summing decs -> smp_rmb() -> incs can never observe a dec without
     * also counting the corresponding inc.
     */
    smp_wmb();
    if (likely(rz_mg_inflight_pcpu)) this_cpu_inc(rz_mg_inflight_pcpu->dec);
}

/*
 * Sum monotonic per-CPU inc/dec counters without false-zero risk:
 * Read all decs first, issue smp_rmb(), then read all incs. Paired with
 * smp_wmb() in rz_mg_inflight_dec(), every dec counted in `decs` has its
 * matching inc strictly visible in `incs`, guaranteeing `incs >= decs`.
 */
static inline long rz_mg_inflight_sum(void) {
    u64 decs = 0, incs = 0;
    int cpu;

    if (!rz_mg_inflight_pcpu) return 0L;
    for_each_possible_cpu(cpu)
        decs += READ_ONCE(per_cpu_ptr(rz_mg_inflight_pcpu, cpu)->dec);
    smp_rmb();
    for_each_possible_cpu(cpu)
        incs += READ_ONCE(per_cpu_ptr(rz_mg_inflight_pcpu, cpu)->inc);
    return (incs > decs) ? (long)(incs - decs) : 0L;
}

static inline bool rz_mg_starts_with(const char *value, const char *prefix) {
    size_t len;

    if (!value || !prefix) return false;
    len = strlen(prefix);
    return strncmp(value, prefix, len) == 0;
}

/* rz_mnt_guard.c facade helpers */
bool rz_mg_root_manager_is_ksu(void);
const char *rz_mg_unmount_mode_str(void);
const char *rz_mg_profile_mode(void);
void rz_mg_record_error(int error);
void rz_mg_audit_locks(int phase);

/* rz_mg_syms.c (Level 0) */
unsigned long rz_mg_resolve(const char *name);
int rz_mg_resolve_symbols(unsigned long *out_copy_mnt_ns,
                          unsigned long *out_setuid_lsm,
                          const char **out_setuid_target,
                          bool *out_setuid_is_cap);
void rz_mg_fill_hook_ops(struct rz_arm64_hook_ops *ops);
void rz_mg_call_change_mnt_propagation(struct mount *mnt, int type);
void rz_mg_call_put_mnt_ns(struct mnt_namespace *ns);
void rz_mg_call_umount_tree(struct mount *mnt, int how);
void rz_mg_call_namespace_unlock(void);
char *rz_mg_call_d_absolute_path(const struct path *path, char *buf,
                                 int buflen);
int rz_mg_call_task_work_add(struct task_struct *task,
                             struct callback_head *twork,
                             enum task_work_notify_mode mode);
int rz_mg_call_ksys_unshare(unsigned long unshare_flags);
const struct cred *rz_mg_call_override_creds(const struct cred *new);
void rz_mg_call_revert_creds(const struct cred *old);
void rz_mg_call_synchronize_rcu_tasks(void);
struct nsproxy *rz_mg_call_create_new_namespaces(
    unsigned long flags, struct task_struct *tsk,
    struct user_namespace *user_ns, struct fs_struct *new_fs);
void rz_mg_call_switch_task_namespaces(struct task_struct *tsk,
                                       struct nsproxy *new_nsp);
void rz_mg_call_free_nsproxy(struct nsproxy *nsp);
void rz_mg_call_set_fs_root(struct fs_struct *fs, const struct path *path);
void rz_mg_call_set_fs_pwd(struct fs_struct *fs, const struct path *path);
void rz_mg_call_path_put(const struct path *path);
int rz_mg_call_mnt_alloc_group_id(struct mount *mnt);
int rz_mg_call_invent_group_ids(struct mount *mnt, bool recurse);
struct vfsmount *rz_mg_call_mntget(struct vfsmount *mnt);
struct nsproxy *rz_mg_alloc_nsproxy_for_mnt_ns(struct mnt_namespace *mnt_ns,
                                               struct user_namespace *user_ns);
void rz_mg_put_nsproxy(struct nsproxy *nsp);
bool rz_mg_native_ns_supported(void);
char *rz_mg_format_mount_path(const struct path *path, char *buf, int buflen);
unsigned int rz_mg_compact_syms_mask(void);

/* rz_mg_policy.c (Level 0) */
extern bool rz_mg_policy_synced;

static inline bool rz_mg_policy_is_synced(void) {
    return READ_ONCE(rz_mg_policy_synced);
}

bool rz_mg_uid_is_exempt(uid_t uid);
int rz_mg_uid_add_exempt(uid_t uid);
void rz_mg_uid_remove_exempt(uid_t uid);
void rz_mg_uid_clear_exempt(void);
u32 rz_mg_uid_exempt_count(void);
void rz_mg_policy_commit_ready(void);
void rz_mg_policy_reset(void);

/* rz_mg_mountinfo.c (Level 1) */
void rz_mg_mountinfo_set_native_target(struct mnt_namespace *ns, int root_gid);
unsigned int rz_mg_mountinfo_collect_missing_gids_locked(
    struct mnt_namespace *ns, const int *gids, unsigned int gid_cnt,
    int *missing_out);
void rz_mg_mountinfo_record_gap_ids_batch(struct mnt_namespace *ns,
                                          const int *gids,
                                          unsigned int gid_cnt);
void rz_mg_mountinfo_transfer_ns_gaps(struct mnt_namespace *old_ns,
                                      struct mnt_namespace *new_ns);
void rz_mg_mountinfo_clear_all_gaps(void);
void rz_mg_mountinfo_sync_probes(void);
void rz_mg_mountinfo_unregister_probes(void);
bool rz_mg_mountinfo_is_active(void);
bool rz_mg_mountinfo_gap_record_enabled(void);
void rz_mg_mountinfo_format_status(struct rz_strbuf *sb);
void rz_mg_mountinfo_format_bench(struct rz_strbuf *sb);

/* rz_mg_normalize.c (Level 2) */
struct mount *rz_mg_top_stacked_root(struct mount *root);
unsigned int rz_mg_privatize_and_filter(struct mnt_namespace *ns,
                                        struct mount **candidates,
                                        unsigned int count, bool privatize,
                                        bool privatize_candidates,
                                        bool *root_shared,
                                        bool *had_transient_skip,
                                        int *out_cacerts_gids,
                                        unsigned int *out_cacerts_count,
                                        unsigned int max_cacerts_gids);
int rz_mg_apply_guard_locked(struct mnt_namespace *ns, char *path_buf,
                             bool *normalized, bool *deterministic_skip,
                             bool do_privatize, bool do_unmount,
                             bool record_gaps, bool *out_removed);
bool rz_mg_ns_has_user_storage_locked(struct mnt_namespace *ns, char *buf);
int rz_mg_clean_pid_ns(pid_t pid);
void rz_mg_reset_guard_stats(void);
void rz_mg_inc_normalize_failures(void);
void rz_mg_inc_unmount_failures(void);
void rz_mg_inc_skipped_no_storage(void);
void rz_mg_normalize_format_status_core(struct rz_strbuf *sb);
void rz_mg_normalize_format_status_mounts(struct rz_strbuf *sb);
void rz_mg_normalize_format_status_tail(struct rz_strbuf *sb);

/* rz_mg_pending.c (Level 3) */
void rz_mg_pending_init(void);
void rz_mg_pending_stop(void);
void rz_mg_pending_cancel_sync(void);
void rz_mg_pending_flush(void);
void rz_mg_queue_pending_ns(struct mnt_namespace *ns);
void rz_mg_normalize_mnt_ns(struct mnt_namespace *ns);
void rz_mg_pending_format_status(struct rz_strbuf *sb);

/* rz_mg_native_ns.c (Level 3) */
bool rz_mg_native_ns_should_create(struct mnt_namespace *ns);
bool rz_mg_maybe_create_native_ns(struct mnt_namespace *src_ns,
                                  struct user_namespace *user_ns,
                                  rz_copy_mnt_ns_fn orig_copy_mnt_ns);
bool rz_mg_try_switch_native_ns(void);
void rz_mg_native_ns_cleanup(void);
void rz_mg_native_ns_format_status(struct rz_strbuf *sb);

/* rz_mg_hooks.c (Level 4) */
int rz_mg_hooks_install(unsigned long copy_mnt_addr,
                        unsigned long setuid_addr,
                        const char *setuid_target, bool setuid_is_cap);
void rz_mg_hooks_restore(bool *out_had_hooks, bool *out_setuid_live,
                         bool *out_copy_live);
void rz_mg_hooks_free(bool setuid_live, bool copy_live);
bool rz_mg_hooks_is_patched(void);
bool rz_mg_hooks_is_setuid_active(void);
const char *rz_mg_hooks_copy_patch_mode(void);
const char *rz_mg_hooks_setuid_patch_mode(void);
void rz_mg_hooks_format_status_header(struct rz_strbuf *sb);
void rz_mg_hooks_format_status_copy(struct rz_strbuf *sb);
void rz_mg_hooks_format_status_counters(struct rz_strbuf *sb);
void rz_mg_hooks_format_status_ioac(struct rz_strbuf *sb);

#endif /* _REZYGISK_MNT_GUARD_INTERNAL_H */
