// SPDX-License-Identifier: GPL-2.0
/*
 * ReZygisk mount-namespace guard: inline copy_mnt_ns & setuid hooks, RCU UID
 * exemption policy, propagation demotion, module unmount, clean native
 * template namespace, and mount ID compaction.
 */

#include <linux/capability.h>
#include <linux/cgroup.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/fs_struct.h>
#include <linux/hashtable.h>
#include <linux/idr.h>
#include <linux/ipc_namespace.h>
#include <linux/kallsyms.h>
#include <linux/mm.h>
#include <linux/mnt_namespace.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/pid_namespace.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/time_namespace.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/utsname.h>
#include <linux/version.h>
#include <net/net_namespace.h>
#include <uapi/linux/mount.h>
#include <mount.h>

#include "rz_arm64_hook.h"
#include "rz_kernel.h"
#include "rz_mnt_guard.h"

#define RZ_PATCH_TIMEOUT_MS    5000
#define RZ_MAX_CANDIDATES      4096u
#define RZ_UNMOUNT_PASSES      16u
#define RZ_MAX_EXEMPT_UIDS     2048u
#define RZ_EXEMPT_HASH_BITS    8
#define RZ_MAX_DENTRY_DEPTH    16u
#define RZ_NATIVE_NS_MAX_RETRY 3u

typedef struct mnt_namespace *(*rz_copy_mnt_ns_fn)(unsigned long, struct mnt_namespace *,
						   struct user_namespace *, struct fs_struct *);
typedef int (*rz_setuid_lsm_fn)(struct cred *, const struct cred *, int);

bool rz_mnt_guard_enabled = true;
module_param_named(mnt_guard, rz_mnt_guard_enabled, bool, 0400);
bool rz_mg_normalize = true;
module_param_named(normalize, rz_mg_normalize, bool, 0600);
bool rz_mg_force_b16;
module_param_named(force_b16, rz_mg_force_b16, bool, 0400);
static bool rz_mg_lock_audit, rz_mg_require_private_root, rz_mg_copy_unmount;
static bool rz_mg_guard_stats, rz_mg_ioac_reset;
static bool rz_mg_respect_app_profile = true, rz_mg_skip_system_daemons = true;
module_param_named(lock_audit, rz_mg_lock_audit, bool, 0600);
module_param_named(require_private_root, rz_mg_require_private_root, bool, 0600);
module_param_named(copy_unmount, rz_mg_copy_unmount, bool, 0600);
module_param_named(respect_app_profile, rz_mg_respect_app_profile, bool, 0400);
module_param_named(skip_system_daemons, rz_mg_skip_system_daemons, bool, 0600);
module_param_named(guard_stats, rz_mg_guard_stats, bool, 0600);
module_param_named(ioac_reset, rz_mg_ioac_reset, bool, 0600);
unsigned int rz_mg_unmount_min_uid = RZ_DEFAULT_MIN_UID;
module_param_named(unmount_min_uid, rz_mg_unmount_min_uid, uint, 0600);
static char rz_mg_root_manager[16];
module_param_string(root_manager, rz_mg_root_manager, sizeof(rz_mg_root_manager), 0);
bool rz_mg_mountinfo_remap = true, rz_mg_hide_cacerts;
module_param_named(mountinfo_remap, rz_mg_mountinfo_remap, bool, 0600);
module_param_named(hide_cacerts, rz_mg_hide_cacerts, bool, 0600);

static struct {
	void (*change_mnt_propagation)(struct mount *, int);
	void (*put_mnt_ns)(struct mnt_namespace *);
	struct rw_semaphore *namespace_sem;
	seqlock_t *mount_lock;
	void (*umount_tree)(struct mount *, int);
	void (*namespace_unlock)(void);
	char *(*d_absolute_path)(const struct path *, char *, int);
	int (*ksys_unshare)(unsigned long);
	const struct cred *init_cred;
	const struct cred *(*override_creds)(const struct cred *);
	void (*revert_creds)(const struct cred *);
	struct nsproxy *init_nsproxy;
	struct nsproxy *(*create_new_namespaces)(unsigned long, struct task_struct *,
						 struct user_namespace *, struct fs_struct *);
	struct kmem_cache **nsproxy_cachep;
	void (*switch_task_namespaces)(struct task_struct *, struct nsproxy *);
	void (*free_nsproxy)(struct nsproxy *);
	void (*set_fs_root)(struct fs_struct *, const struct path *);
	void (*set_fs_pwd)(struct fs_struct *, const struct path *);
	struct vfsmount *(*mntget)(struct vfsmount *);
} s;

enum rz_unmount_mode_kind rz_mg_unmount_mode = RZ_UMOUNT_NONE;
bool rz_mg_policy_synced, rz_mg_reboot_required, rz_mg_state_error;
static bool rz_active, rz_profile_required, rz_setuid_active, rz_setuid_is_cap;
static const char *rz_setuid_target = "none";
static struct pid *rz_pid1_pid;

static struct rz_inflight __percpu *rz_mg_inflight;
static atomic_t rz_tw_inflight = ATOMIC_INIT(0), rz_last_errno = ATOMIC_INIT(0);
static struct rz_arm64_hook_ops rz_hook_ops;
static struct rz_inline_hook rz_copy_hook = { .label = "copy_mnt_ns" };
static struct rz_inline_hook rz_setuid_hook = { .label = "cap_task_fix_setuid" };

static atomic64_t rz_calls, rz_privatized, rz_removed, rz_umount_fail;
static atomic64_t rz_setuid_calls, rz_setuid_umount, rz_setuid_unshared;
static atomic64_t rz_setuid_exempt_skips, rz_setuid_initns_skips, rz_ioac_resets;
static atomic64_t rz_native_created, rz_native_switched, rz_native_fallbacks, rz_clean_pid_calls;

struct rz_exempt_node { uid_t uid; struct hlist_node node; struct rcu_head rcu; };
static DEFINE_HASHTABLE(rz_exempt_ht, RZ_EXEMPT_HASH_BITS);
static atomic_t rz_exempt_count = ATOMIC_INIT(0);
static DEFINE_MUTEX(rz_exempt_lock);

/* Serialized by namespace_sem write lock during candidate collection. */
static char rz_ksu_src[64];

static DEFINE_MUTEX(rz_native_lock);
static struct mnt_namespace *rz_native_ns;
static struct mount *rz_native_root;
static struct nsproxy *rz_native_nsp;
static bool rz_native_attempted;
static unsigned int rz_native_fail_streak;
static int rz_native_root_gid;
static u64 rz_native_event;

struct rz_umount_tw { struct callback_head work; uid_t target_uid; };

static inline bool starts_with(const char *v, const char *p) { return v && !strncmp(v, p, strlen(p)); }
static inline void record_err(int e) { atomic_set(&rz_last_errno, e < 0 ? -e : e); }

static bool is_init_mnt_ns(const struct mnt_namespace *ns) {
	struct task_struct *t;
	bool hit = false;

	if (!ns) return false;
	if (s.init_nsproxy && ns == s.init_nsproxy->mnt_ns) return true;
	if (!rz_pid1_pid) return false;
	rcu_read_lock();
	if ((t = pid_task(rz_pid1_pid, PIDTYPE_PID))) get_task_struct(t);
	rcu_read_unlock();
	if (t) {
		task_lock(t);
		hit = t->nsproxy && t->nsproxy->mnt_ns == ns;
		task_unlock(t);
		put_task_struct(t);
	}
	return hit;
}

bool rz_mg_native_ns_supported(void) {
	return s.switch_task_namespaces && s.free_nsproxy && s.set_fs_root &&
	       s.set_fs_pwd && s.mntget && s.umount_tree && s.namespace_unlock &&
	       (s.create_new_namespaces || s.nsproxy_cachep);
}

bool rz_mg_uid_is_exempt(uid_t uid) {
	struct rz_exempt_node *e;
	bool found = false;

	rcu_read_lock();
	hash_for_each_possible_rcu(rz_exempt_ht, e, node, uid)
		if (e->uid == uid) { found = true; break; }
	rcu_read_unlock();
	return found;
}

static int uid_add_exempt(uid_t uid) {
	struct rz_exempt_node *e;
	int ret = 0;

	mutex_lock(&rz_exempt_lock);
	hash_for_each_possible(rz_exempt_ht, e, node, uid)
		if (e->uid == uid) goto out;
	if ((u32)atomic_read(&rz_exempt_count) >= RZ_MAX_EXEMPT_UIDS) { ret = -ENOSPC; goto out; }
	if (!(e = kmalloc(sizeof(*e), GFP_KERNEL))) { ret = -ENOMEM; goto out; }
	e->uid = uid;
	hash_add_rcu(rz_exempt_ht, &e->node, uid);
	atomic_inc(&rz_exempt_count);
out:
	mutex_unlock(&rz_exempt_lock);
	return ret;
}

static void uid_del_exempt(uid_t uid, bool all) {
	struct rz_exempt_node *e;
	struct hlist_node *tmp;
	int bkt;

	mutex_lock(&rz_exempt_lock);
	if (all) {
		hash_for_each_safe(rz_exempt_ht, bkt, tmp, e, node) {
			hash_del_rcu(&e->node);
			kfree_rcu(e, rcu);
		}
		atomic_set(&rz_exempt_count, 0);
	} else {
		hash_for_each_possible_safe(rz_exempt_ht, e, tmp, node, uid)
			if (e->uid == uid) {
				hash_del_rcu(&e->node);
				kfree_rcu(e, rcu);
				atomic_dec(&rz_exempt_count);
				break;
			}
	}
	mutex_unlock(&rz_exempt_lock);
}

static noinline struct nsproxy *__nocfi alloc_nsproxy_for_mnt(struct mnt_namespace *mnt_ns,
							      struct user_namespace *user_ns) {
	struct nsproxy *nsp;

	if (s.create_new_namespaces) {
		nsp = s.create_new_namespaces(0, current, user_ns, current->fs);
		if (!IS_ERR_OR_NULL(nsp)) {
			if (nsp->mnt_ns) s.put_mnt_ns(nsp->mnt_ns);
			get_mnt_ns(mnt_ns);
			nsp->mnt_ns = mnt_ns;
			return nsp;
		}
	}
	if (s.nsproxy_cachep && *s.nsproxy_cachep && current->nsproxy) {
		struct nsproxy *cur = current->nsproxy;

		if (!(nsp = kmem_cache_alloc(*s.nsproxy_cachep, GFP_KERNEL)))
			return ERR_PTR(-ENOMEM);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
		refcount_set(&nsp->count, 1);
#else
		atomic_set(&nsp->count, 1);
#endif
		if ((nsp->uts_ns = cur->uts_ns)) get_uts_ns(nsp->uts_ns);
		if ((nsp->ipc_ns = cur->ipc_ns)) get_ipc_ns(nsp->ipc_ns);
		get_mnt_ns(mnt_ns);
		nsp->mnt_ns = mnt_ns;
		if ((nsp->pid_ns_for_children = cur->pid_ns_for_children))
			get_pid_ns(nsp->pid_ns_for_children);
		if ((nsp->net_ns = cur->net_ns)) get_net(nsp->net_ns);
		if ((nsp->time_ns = cur->time_ns)) get_time_ns(nsp->time_ns);
		if ((nsp->time_ns_for_children = cur->time_ns_for_children))
			get_time_ns(nsp->time_ns_for_children);
		if ((nsp->cgroup_ns = cur->cgroup_ns)) get_cgroup_ns(nsp->cgroup_ns);
		return nsp;
	}
	return ERR_PTR(-EOPNOTSUPP);
}

static noinline void __nocfi put_nsproxy_safe(struct nsproxy *nsp) {
	if (!nsp) return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
	if (refcount_dec_and_test(&nsp->count)) s.free_nsproxy(nsp);
#else
	if (atomic_dec_and_test(&nsp->count)) s.free_nsproxy(nsp);
#endif
}

static unsigned int get_root_chain(struct mount *root, struct mount **out, unsigned int max_n) {
	struct mount *cur = root;
	unsigned int n = 0;

	while (cur && n < max_n) {
		struct mount *c, *next = NULL;

		out[n++] = cur;
		list_for_each_entry(c, &cur->mnt_mounts, mnt_child)
			if (c->mnt_mountpoint == cur->mnt.mnt_root) { next = c; break; }
		cur = next;
	}
	return n;
}

static bool in_chain(struct mount *const *ch, unsigned int n, struct mount *m) {
	while (n--) if (ch[n] == m) return true;
	return false;
}

static bool dentry_under(const struct dentry *d, const char *name, const char *par_name) {
	unsigned int depth = 0;
	bool hit = false;

	if (!d) return false;
	rcu_read_lock();
	while (d && depth++ < RZ_MAX_DENTRY_DEPTH) {
		const struct dentry *p = READ_ONCE(d->d_parent);
		const char *cn = READ_ONCE(d->d_name.name);

		if (cn && !strcmp(cn, name)) {
			if (!par_name || (p && p != d && READ_ONCE(p->d_name.name) &&
					  !strcmp(READ_ONCE(p->d_name.name), par_name))) {
				hit = true;
				break;
			}
		}
		if (!p || p == d) break;
		d = p;
	}
	rcu_read_unlock();
	return hit;
}

static bool is_cacerts_tmpfs(const struct mount *m) {
	return m && m->mnt.mnt_sb && m->mnt.mnt_sb->s_type && m->mnt.mnt_sb->s_type->name &&
	       !strcmp(m->mnt.mnt_sb->s_type->name, "tmpfs") &&
	       dentry_under(READ_ONCE(m->mnt_mountpoint), "cacerts", NULL);
}

static noinline char *__nocfi fmt_mnt_path(struct mount *m, bool raw, char *sm, int ssz, char **big) {
	struct path p = { .mnt = &m->mnt, .dentry = m->mnt.mnt_root };
	char *r = raw ? rz_compat_dentry_path_raw(p.dentry, sm, ssz)
		      : (s.d_absolute_path ? s.d_absolute_path(&p, sm, ssz) : d_path(&p, sm, ssz));

	if (PTR_ERR(r) == -ENAMETOOLONG) {
		if (!*big) *big = kmalloc(PATH_MAX, GFP_KERNEL);
		if (*big)
			r = raw ? rz_compat_dentry_path_raw(p.dentry, *big, PATH_MAX)
				: (s.d_absolute_path ? s.d_absolute_path(&p, *big, PATH_MAX)
						     : d_path(&p, *big, PATH_MAX));
	}
	return r;
}

static unsigned int mnt_depth(struct mount *m) {
	unsigned int d = 0;

	while (m && m->mnt_parent != m && d < 4096) { m = m->mnt_parent; d++; }
	return d;
}

static bool subtree_has_locked(struct mount *root) {
	struct mount *p = root;
	unsigned int v = 0;

	while (p) {
		if (p->mnt.mnt_flags & MNT_LOCKED) return true;
		if (++v >= 4096) return true;
		if (!list_empty(&p->mnt_mounts)) {
			p = list_first_entry(&p->mnt_mounts, struct mount, mnt_child);
			continue;
		}
		while (p != root) {
			struct mount *par = p->mnt_parent;

			if (p->mnt_child.next != &par->mnt_mounts) {
				p = list_next_entry(p, mnt_child);
				break;
			}
			p = par;
		}
		if (p == root) break;
	}
	return false;
}

static unsigned int collect_cands(struct mnt_namespace *ns, struct mount **cands,
				  unsigned int cap, char **pbuf, bool *trunc) {
	struct mount *ch[16], *mnt;
	unsigned int clen, cnt = 0;
	char sm[256];

	*trunc = false;
	if (!ns->root) return 0;
	clen = get_root_chain(ns->root, ch, ARRAY_SIZE(ch));

	list_for_each_entry(mnt, &ns->list, mnt_list) {
		const char *src = mnt->mnt_devname;
		bool hit = false;

		if (mnt->mnt_parent == mnt || in_chain(ch, clen, mnt)) continue;
		if ((*rz_mg_root_manager && src && !strcasecmp(src, rz_mg_root_manager)) ||
		    (rz_ksu_src[0] && src && !strcmp(src, rz_ksu_src))) {
			hit = true;
		} else if (!rz_ksu_src[0] && starts_with(src, "/dev/block/loop")) {
			char *nm = fmt_mnt_path(mnt, false, sm, sizeof(sm), pbuf);

			if (!IS_ERR(nm) && !strcmp(nm, "/data/adb/modules")) {
				strscpy(rz_ksu_src, src, sizeof(rz_ksu_src));
				hit = true;
			}
		}
		if (!hit && mnt->mnt.mnt_sb && mnt->mnt.mnt_root != mnt->mnt.mnt_sb->s_root &&
		    dentry_under(mnt->mnt.mnt_root, "modules", "adb")) {
			char *rp = fmt_mnt_path(mnt, true, sm, sizeof(sm), pbuf);

			if (!IS_ERR(rp) && starts_with(rp, "/adb/modules")) hit = true;
		}
		if (!hit && READ_ONCE(rz_mg_hide_cacerts) && is_cacerts_tmpfs(mnt)) {
			char *mp = fmt_mnt_path(mnt, false, sm, sizeof(sm), pbuf);

			if (!IS_ERR(mp) && (!strcmp(mp, "/apex/com.android.conscrypt/cacerts") ||
					    !strcmp(mp, "/system/etc/security/cacerts") ||
					    starts_with(mp, "/apex/com.android.conscrypt@")))
				hit = true;
		}
		if (!hit && dentry_under(READ_ONCE(mnt->mnt_mountpoint), "modules", NULL)) {
			char *mp = fmt_mnt_path(mnt, false, sm, sizeof(sm), pbuf);

			if (!IS_ERR(mp) && starts_with(mp, "/data/adb/modules")) hit = true;
		}
		if (!hit) continue;
		if (cnt == cap) { *trunc = true; break; }
		cands[cnt++] = mnt;
	}
	return cnt;
}

static noinline unsigned int __nocfi privatize_and_filter(
	struct mnt_namespace *ns, struct mount **cands, unsigned int cnt,
	bool priv_all, bool priv_cands, bool *rshared,
	int *ca_gids, unsigned int *ca_cnt, unsigned int ca_max) {
	struct mount *ch[16], *mnt;
	unsigned int clen, i, w = 0;
	unsigned long priv = 0;

	*rshared = false;
	if (!ns->root) return 0;
	clen = get_root_chain(ns->root, ch, ARRAY_SIZE(ch));

	write_seqlock(s.mount_lock);
	for (i = 0; i < clen; i++)
		if ((ch[i]->mnt.mnt_flags & MNT_SHARED) || ch[i]->mnt_master) *rshared = true;
	if (priv_all) {
		list_for_each_entry(mnt, &ns->list, mnt_list)
			if (!in_chain(ch, clen, mnt) && (mnt->mnt.mnt_flags & MNT_SHARED)) {
				s.change_mnt_propagation(mnt, MS_SLAVE);
				priv++;
			}
	}
	for (i = 0; i < cnt; i++) {
		int gid = 0;
		bool is_ca = false;

		mnt = cands[i];
		if (!mnt || mnt->mnt_ns != ns || (mnt->mnt.mnt_flags & MNT_UMOUNT) ||
		    subtree_has_locked(mnt))
			continue;
		if (READ_ONCE(rz_mg_hide_cacerts) && is_cacerts_tmpfs(mnt)) {
			is_ca = true;
			gid = mnt->mnt_master ? mnt->mnt_master->mnt_group_id : mnt->mnt_group_id;
		}
		if ((priv_all || priv_cands) && ((mnt->mnt.mnt_flags & MNT_SHARED) || mnt->mnt_master))
			s.change_mnt_propagation(mnt, MS_PRIVATE);
		if ((mnt->mnt.mnt_flags & MNT_SHARED) || mnt->mnt_master)
			continue;
		if (is_ca && gid > 1 && ca_gids && ca_cnt && *ca_cnt < ca_max)
			ca_gids[(*ca_cnt)++] = gid;
		cands[w++] = mnt;
	}
	write_sequnlock(s.mount_lock);
	if (priv) atomic64_add(priv, &rz_privatized);
	return w;
}

static noinline int __nocfi apply_guard_locked(struct mnt_namespace *ns, bool *norm,
					       bool do_priv, bool rec_gaps, bool *out_rem,
					       int *out_gaps, unsigned int *out_gap_cnt) {
	struct mount *scands[64], **hcands = NULL, **cands = scands;
	char *pbuf = NULL;
	unsigned int cap = ARRAY_SIZE(scands), cnt, i, j, pass;
	bool rsh = false, trunc = false, any = false;

	if (out_rem) *out_rem = false;
	if (!ns->root) { *norm = true; return 0; }

	for (pass = 0; pass < RZ_UNMOUNT_PASSES; pass++) {
		unsigned int before, after, ca_cnt = 0;
		int ca_gids[RZ_MAX_GAP_IDS];

		cnt = collect_cands(ns, cands, cap, &pbuf, &trunc);
		if (trunc && cands == scands) {
			unsigned int hc = min_t(unsigned int, ns->mounts + 1, RZ_MAX_CANDIDATES);

			if (hc > cap && ((hcands = kcalloc(hc, sizeof(*hcands), GFP_NOWAIT)) ||
					 (hcands = kcalloc(hc, sizeof(*hcands), GFP_NOFS)))) {
				cands = hcands;
				cap = hc;
				cnt = collect_cands(ns, cands, cap, &pbuf, &trunc);
			}
		}
		if (!cnt) {
			if (!pass && do_priv)
				privatize_and_filter(ns, NULL, 0, true, false, &rsh, NULL, NULL, 0);
			*norm = true;
			break;
		}
		cnt = privatize_and_filter(ns, cands, cnt, do_priv && !pass, !do_priv,
					   &rsh, ca_gids, &ca_cnt, ARRAY_SIZE(ca_gids));
		if (!cnt || (READ_ONCE(rz_mg_require_private_root) && rsh)) break;

		/* Sort deepest-first so children unmount before parents. */
		for (i = 1; i < cnt; i++) {
			struct mount *km = cands[i];
			unsigned int kd = mnt_depth(km);

			for (j = i; j > 0 && mnt_depth(cands[j - 1]) < kd; j--)
				cands[j] = cands[j - 1];
			cands[j] = km;
		}

		before = ns->mounts;
		write_seqlock(s.mount_lock);
		for (i = 0; i < cnt; i++)
			if (cands[i] && cands[i]->mnt_ns == ns && !(cands[i]->mnt.mnt_flags & MNT_UMOUNT))
				s.umount_tree(cands[i], 0);
		write_sequnlock(s.mount_lock);
		after = ns->mounts;

		s.namespace_unlock();
		if (before > after) {
			atomic64_add(before - after, &rz_removed);
			any = true;
		}
		down_write(s.namespace_sem);
		if (before > after && ca_cnt && READ_ONCE(rz_mg_mountinfo_remap)) {
			if (out_gaps && out_gap_cnt) {
				int miss[RZ_MAX_GAP_IDS];
				unsigned int mc = rz_mg_mountinfo_collect_missing_gids_locked(ns, ca_gids, ca_cnt, miss);
				unsigned int k;

				for (k = 0; k < mc && *out_gap_cnt < RZ_MAX_GAP_IDS; k++)
					out_gaps[(*out_gap_cnt)++] = miss[k];
			} else if (rec_gaps && rz_mg_mountinfo_gap_record_enabled()) {
				int miss[RZ_MAX_GAP_IDS];
				unsigned int mc = rz_mg_mountinfo_collect_missing_gids_locked(ns, ca_gids, ca_cnt, miss);

				if (mc) rz_mg_mountinfo_record_gap_ids_batch(ns, miss, mc);
			}
		}
		if (!trunc) { *norm = true; break; }
	}
	if (out_rem) *out_rem = any;
	kfree(pbuf);
	kfree(hcands);
	return 0;
}

static bool is_init_zygote(void) {
	struct task_struct *par;
	struct mm_struct *mm = current->mm;
	unsigned long as, ae, len, i;
	char buf[128];
	bool par_init = false;

	if (strcmp(current->comm, "zygote64") && strcmp(current->comm, "zygote") &&
	    strcmp(current->comm, "main") && strcmp(current->comm, "app_process64") &&
	    strcmp(current->comm, "app_process32"))
		return false;
	rcu_read_lock();
	par = rcu_dereference(current->real_parent);
	par_init = par && par->tgid == 1;
	rcu_read_unlock();
	if (!par_init) return false;
	if (!strcmp(current->comm, "zygote64") || !strcmp(current->comm, "zygote")) return true;
	if (!mm || !(as = READ_ONCE(mm->arg_start)) || (ae = READ_ONCE(mm->arg_end)) <= as)
		return false;
	len = min_t(unsigned long, ae - as, sizeof(buf) - 1);
	if (copy_from_user(buf, (const void __user *)as, len)) return false;
	buf[len] = '\0';
	if (!strcmp(buf, "zygote64") || !strcmp(buf, "zygote")) return true;
	if (!strcmp(buf, "/system/bin/app_process64") ||
	    !strcmp(buf, "/system/bin/app_process32") || !strcmp(buf, "/system/bin/app_process"))
		for (i = 0; i + 8 < len; i++)
			if (!buf[i] && !strcmp(&buf[i + 1], "--zygote")) return true;
	return false;
}

static noinline bool __nocfi maybe_create_native_ns(struct mnt_namespace *src,
						    struct user_namespace *uns) {
	rz_copy_mnt_ns_fn orig_copy = (rz_copy_mnt_ns_fn)rz_copy_hook.trampoline;
	struct mnt_namespace *filt = NULL, *clean = NULL;
	struct mount *ch[16], *top;
	struct nsproxy *tpl = NULL;
	int nat_gaps[RZ_MAX_GAP_IDS];
	unsigned int clen, i, nat_gap_cnt = 0;
	bool norm = false, rsh = false;
	int ret;

	if (!src || !src->root) return false;
	mutex_lock(&rz_native_lock);
	if (rz_native_attempted) { mutex_unlock(&rz_native_lock); return false; }
	rz_native_attempted = true;

	filt = orig_copy(CLONE_NEWNS, src, uns, NULL);
	if (IS_ERR_OR_NULL(filt)) { ret = IS_ERR(filt) ? PTR_ERR(filt) : -ENOMEM; filt = NULL; goto fail; }

	down_write(s.namespace_sem);
	ret = apply_guard_locked(filt, &norm, true, false, NULL, nat_gaps, &nat_gap_cnt);
	up_write(s.namespace_sem);
	if (ret || !norm) { ret = ret ?: -EFAULT; goto fail; }

	clean = orig_copy(CLONE_NEWNS, filt, uns, NULL);
	s.put_mnt_ns(filt);
	filt = NULL;
	if (IS_ERR_OR_NULL(clean)) { ret = IS_ERR(clean) ? PTR_ERR(clean) : -ENOMEM; clean = NULL; goto fail; }

	down_write(s.namespace_sem);
	privatize_and_filter(clean, NULL, 0, true, false, &rsh, NULL, NULL, 0);
	clen = get_root_chain(clean->root, ch, ARRAY_SIZE(ch));
	top = clen ? ch[clen - 1] : NULL;
	if (!top || !top->mnt.mnt_root) { up_write(s.namespace_sem); ret = -ENOENT; goto fail; }

	/*
	 * Keep the stock Android root propagation (MS_SLAVE -> master:1)
	 * instead of allocating a new peer-group ID for clean->root.
	 */
	write_seqlock(s.mount_lock);
	for (i = 0; i < clen; i++)
		if (ch[i]->mnt.mnt_flags & MNT_SHARED)
			s.change_mnt_propagation(ch[i], MS_SLAVE);
	write_sequnlock(s.mount_lock);
	WRITE_ONCE(rz_native_root_gid, 0);
	WRITE_ONCE(rz_native_event, READ_ONCE(clean->event));
	up_write(s.namespace_sem);

	tpl = alloc_nsproxy_for_mnt(clean, uns);
	if (IS_ERR_OR_NULL(tpl)) { ret = IS_ERR(tpl) ? PTR_ERR(tpl) : -ENOMEM; tpl = NULL; goto fail; }

	WRITE_ONCE(rz_native_root, top);
	WRITE_ONCE(rz_native_ns, clean);
	smp_store_release(&rz_native_nsp, tpl);
	rz_mg_mountinfo_set_native_target(clean, 0);
	if (nat_gap_cnt)
		rz_mg_mountinfo_record_gap_ids_force(clean, nat_gaps, nat_gap_cnt);
	atomic64_inc(&rz_native_created);
	rz_native_fail_streak = 0;
	mutex_unlock(&rz_native_lock);
	return nat_gap_cnt > 0;
fail:
	if (tpl) put_nsproxy_safe(tpl);
	if (clean) s.put_mnt_ns(clean);
	if (filt) s.put_mnt_ns(filt);
	if (++rz_native_fail_streak < RZ_NATIVE_NS_MAX_RETRY) WRITE_ONCE(rz_native_attempted, false);
	record_err(ret);
	mutex_unlock(&rz_native_lock);
	return false;
}

static noinline bool __nocfi try_switch_native_ns(void) {
	rz_copy_mnt_ns_fn orig_copy = (rz_copy_mnt_ns_fn)rz_copy_hook.trampoline;
	struct nsproxy *tpl = smp_load_acquire(&rz_native_nsp), *cur, *nsp;
	struct mnt_namespace *clean = READ_ONCE(rz_native_ns), *nns;
	struct user_namespace *uns;
	struct mount *ch[16], *top = NULL;
	struct fs_struct *fs = current->fs;
	struct path root = { };
	unsigned int clen;
	bool shared;

	if (!tpl || !clean || !orig_copy || !rz_mg_native_ns_supported() ||
	    in_atomic() || !current->mm || !thread_group_empty(current) || !(cur = current->nsproxy))
		return false;
	if (cur->uts_ns != tpl->uts_ns || cur->ipc_ns != tpl->ipc_ns ||
	    cur->pid_ns_for_children != tpl->pid_ns_for_children ||
	    cur->net_ns != tpl->net_ns || cur->cgroup_ns != tpl->cgroup_ns ||
	    cur->time_ns != tpl->time_ns || cur->time_ns_for_children != tpl->time_ns_for_children ||
	    !fs) {
		atomic64_inc(&rz_native_fallbacks);
		return false;
	}
	spin_lock(&fs->lock);
	shared = fs->users > 1;
	spin_unlock(&fs->lock);
	if (shared) { atomic64_inc(&rz_native_fallbacks); return false; }

	/*
	 * Because rz_native_ns keeps stock MS_SLAVE (master:1) root propagation,
	 * late boot mounts under / (e.g. service.sh bindhosts) can propagate into
	 * clean after creation. Lazily scrub clean whenever clean->event advances.
	 */
	if (unlikely(READ_ONCE(clean->event) != READ_ONCE(rz_native_event))) {
		mutex_lock(&rz_native_lock);
		if (READ_ONCE(rz_native_ns) == clean &&
		    READ_ONCE(clean->event) != READ_ONCE(rz_native_event)) {
			bool norm = false;

			down_write(s.namespace_sem);
			apply_guard_locked(clean, &norm, false, true, NULL, NULL, NULL);
			WRITE_ONCE(rz_native_event, READ_ONCE(clean->event));
			up_write(s.namespace_sem);
		}
		mutex_unlock(&rz_native_lock);
	}

	/*
	 * Clone a dedicated mnt_namespace per process from the clean template so
	 * distinct App UIDs transitioning out of init_ns never share a mnt_ns inode.
	 */
	uns = clean->user_ns ?: current_cred()->user_ns;
	nns = orig_copy(CLONE_NEWNS, clean, uns, NULL);
	if (IS_ERR_OR_NULL(nns)) {
		if (IS_ERR(nns)) record_err(PTR_ERR(nns));
		atomic64_inc(&rz_native_fallbacks);
		return false;
	}

	down_read(s.namespace_sem);
	clen = nns->root ? get_root_chain(nns->root, ch, ARRAY_SIZE(ch)) : 0;
	top = clen ? ch[clen - 1] : NULL;
	if (top && top->mnt.mnt_root) {
		root.mnt = s.mntget(&top->mnt);
		root.dentry = dget(top->mnt.mnt_root);
	}
	up_read(s.namespace_sem);
	if (!root.mnt || !root.dentry) {
		s.put_mnt_ns(nns);
		atomic64_inc(&rz_native_fallbacks);
		return false;
	}

	nsp = alloc_nsproxy_for_mnt(nns, uns);
	if (IS_ERR_OR_NULL(nsp)) {
		if (IS_ERR(nsp)) record_err(PTR_ERR(nsp));
		rz_compat_path_put(&root);
		s.put_mnt_ns(nns);
		atomic64_inc(&rz_native_fallbacks);
		return false;
	}

	rz_mg_mountinfo_transfer_ns_gaps(clean, nns);
	s.put_mnt_ns(nns);
	s.switch_task_namespaces(current, nsp);
	s.set_fs_root(fs, &root);
	s.set_fs_pwd(fs, &root);
	rz_compat_path_put(&root);
	atomic64_inc(&rz_native_switched);
	return true;
}

static bool should_skip_system_daemon(void) {
	struct task_struct *par;
	bool par_init = false;

	if (!READ_ONCE(rz_mg_skip_system_daemons)) return false;
	rcu_read_lock();
	par = rcu_dereference(current->real_parent);
	par_init = par && par->tgid == 1;
	rcu_read_unlock();
	if (!par_init) return false;
	return !strcmp(current->comm, "vold") || !strcmp(current->comm, "apexd") ||
	       !strcmp(current->comm, "installd") || !strcmp(current->comm, "init") ||
	       !strcmp(current->comm, "zygote64") || !strcmp(current->comm, "zygote");
}

static noinline struct mnt_namespace *__nocfi rz_guard_copy_mnt_ns(
	unsigned long flags, struct mnt_namespace *ns,
	struct user_namespace *uns, struct fs_struct *new_fs) {
	struct mnt_namespace *new_ns;

	rz_inflight_inc(rz_mg_inflight);
	if ((flags & CLONE_NEWNS) && !in_atomic() && READ_ONCE(rz_mg_normalize) &&
	    !READ_ONCE(rz_native_ns) && !READ_ONCE(rz_native_attempted) &&
	    ((!s.init_nsproxy && !rz_pid1_pid) || is_init_mnt_ns(ns)) &&
	    rz_mg_native_ns_supported() && is_init_zygote()) {
		if (maybe_create_native_ns(ns, uns) && preemptible() &&
		    READ_ONCE(rz_mg_mountinfo_remap) && !rz_mg_mountinfo_is_active())
			rz_mg_mountinfo_sync_probes();
	}
	new_ns = ((rz_copy_mnt_ns_fn)rz_copy_hook.trampoline)(flags, ns, uns, new_fs);
	if (!IS_ERR_OR_NULL(new_ns) && (flags & CLONE_NEWNS) && new_ns != ns) {
		atomic64_inc(&rz_calls);
		if (READ_ONCE(rz_mg_normalize) && rz_mg_unmount_mode == RZ_UMOUNT_COPY_MNT_NS &&
		    !in_atomic() && !should_skip_system_daemon()) {
			bool norm = false;
			int ret;

			down_write(s.namespace_sem);
			ret = apply_guard_locked(new_ns, &norm, true, true, NULL, NULL, NULL);
			up_write(s.namespace_sem);
			if (ret) { atomic64_inc(&rz_umount_fail); record_err(ret); }
		}
	}
	rz_inflight_dec(rz_mg_inflight);
	return new_ns;
}

static inline bool is_fast_target_uid(uid_t old_u, uid_t new_u) {
	if (likely(old_u != 0))
		return unlikely((new_u % 100000u) >= RZ_AID_APP_ZYGOTE_START && new_u != old_u);
	if (likely(new_u == 0)) return false;
	return new_u == RZ_AID_WEBVIEW_ZYGOTE ||
	       (unlikely(new_u >= READ_ONCE(rz_mg_unmount_min_uid)) &&
		(new_u % 100000u) >= RZ_DEFAULT_MIN_UID);
}

static noinline int __nocfi unshare_mnt_ns(bool allow_override) {
	struct mnt_namespace *old_ns = current->nsproxy ? current->nsproxy->mnt_ns : NULL;
	const struct cred *saved = NULL;
	int err;

	if (allow_override && old_ns && current->fs && s.switch_task_namespaces) {
		struct fs_struct *fs = current->fs;
		bool shared;

		spin_lock(&fs->lock);
		shared = fs->users > 1;
		spin_unlock(&fs->lock);
		if (!shared) {
			struct user_namespace *uns = old_ns->user_ns ?: current_cred()->user_ns;
			struct nsproxy *nsp;
			struct mnt_namespace *nns;

			get_mnt_ns(old_ns);
			nsp = alloc_nsproxy_for_mnt(old_ns, uns);
			if (IS_ERR_OR_NULL(nsp)) {
				s.put_mnt_ns(old_ns);
				return IS_ERR(nsp) ? PTR_ERR(nsp) : -ENOMEM;
			}
			nns = ((rz_copy_mnt_ns_fn)rz_copy_hook.trampoline)(CLONE_NEWNS, old_ns, uns, fs);
			if (IS_ERR_OR_NULL(nns)) {
				put_nsproxy_safe(nsp);
				s.put_mnt_ns(old_ns);
				return IS_ERR(nns) ? PTR_ERR(nns) : -ENOMEM;
			}
			nsp->mnt_ns = nns;
			s.put_mnt_ns(old_ns);
			s.switch_task_namespaces(current, nsp);
			s.put_mnt_ns(old_ns);
			return 0;
		}
	}
	if (!cap_raised(current_cred()->cap_effective, CAP_SYS_ADMIN)) {
		if (!allow_override) return -EPERM;
		if (!s.init_cred || !s.override_creds || !s.revert_creds) return -ENOENT;
		if (current_cred()->user_ns != s.init_cred->user_ns) return -EXDEV;
		saved = s.override_creds(s.init_cred);
	}
	err = s.ksys_unshare ? s.ksys_unshare(CLONE_NEWNS) : -EOPNOTSUPP;
	if (saved) s.revert_creds(saved);
	return err;
}

static void maybe_reset_ioac(void) {
#ifdef CONFIG_TASK_XACCT
	if (READ_ONCE(rz_mg_ioac_reset) && current->sighand && current->signal) {
		unsigned long f;
		struct task_struct *t;

		spin_lock_irqsave(&current->sighand->siglock, f);
		memset(&current->signal->ioac, 0, sizeof(current->signal->ioac));
		for_each_thread(current, t) memset(&t->ioac, 0, sizeof(t->ioac));
		spin_unlock_irqrestore(&current->sighand->siglock, f);
		atomic64_inc(&rz_ioac_resets);
	}
#endif
}

static noinline void __nocfi unmount_current_ns(bool allow_override) {
	struct mnt_namespace *ns = current->nsproxy ? current->nsproxy->mnt_ns : NULL;
	bool unshared = false, norm = false, removed = false;
	int ret;

	if (unlikely(!ns)) { atomic64_inc(&rz_setuid_initns_skips); return; }
	if (is_init_mnt_ns(ns)) {
		int err;

		if (try_switch_native_ns()) { maybe_reset_ioac(); return; }
		if ((!s.ksys_unshare && !s.switch_task_namespaces) ||
		    in_atomic() || !current->mm || !thread_group_empty(current)) {
			atomic64_inc(&rz_setuid_initns_skips);
			return;
		}
		err = unshare_mnt_ns(allow_override);
		ns = current->nsproxy ? current->nsproxy->mnt_ns : NULL;
		if (err || !ns || is_init_mnt_ns(ns)) {
			atomic64_inc(&rz_setuid_initns_skips);
			if (err) record_err(err);
			return;
		}
		atomic64_inc(&rz_setuid_unshared);
		unshared = true;
	}

	down_write(s.namespace_sem);
	ret = apply_guard_locked(ns, &norm, unshared, true, &removed, NULL, NULL);
	up_write(s.namespace_sem);

	if (!ret && removed && (s.ksys_unshare || s.switch_task_namespaces) &&
	    !in_atomic() && current->mm && thread_group_empty(current)) {
		struct mnt_namespace *old_ns = ns;
		int err;

		get_mnt_ns(old_ns);
		err = unshare_mnt_ns(allow_override);
		ns = current->nsproxy ? current->nsproxy->mnt_ns : NULL;
		if (err) {
			record_err(err);
		} else if (ns && !is_init_mnt_ns(ns)) {
			bool rsh = false;

			rz_mg_mountinfo_transfer_ns_gaps(old_ns, ns);
			down_write(s.namespace_sem);
			privatize_and_filter(ns, NULL, 0, true, false, &rsh, NULL, NULL, 0);
			up_write(s.namespace_sem);
			atomic64_inc(&rz_setuid_unshared);
		}
		s.put_mnt_ns(old_ns);
	}
	if (ret) { atomic64_inc(&rz_umount_fail); record_err(ret); }
	else if (norm) atomic64_inc(&rz_setuid_umount);
	maybe_reset_ioac();
}

static void umount_tw_fn(struct callback_head *w) {
	struct rz_umount_tw *tw = container_of(w, struct rz_umount_tw, work);
	uid_t uid = tw->target_uid;

	if (READ_ONCE(rz_mg_normalize) && READ_ONCE(rz_mg_policy_synced)) {
		if (from_kuid_munged(&init_user_ns, current_uid()) != uid ||
		    (uid != RZ_AID_WEBVIEW_ZYGOTE && uid < READ_ONCE(rz_mg_unmount_min_uid)) ||
		    rz_mg_uid_is_exempt(uid))
			atomic64_inc(&rz_setuid_exempt_skips);
		else
			unmount_current_ns(true);
	}
	kfree(tw);
	atomic_dec(&rz_tw_inflight);
	rz_module_put();
}

static noinline int __nocfi rz_guard_setuid(struct cred *nc, const struct cred *oc, int flags) {
	int ret;

	rz_inflight_inc(rz_mg_inflight);
	atomic64_inc(&rz_setuid_calls);
	ret = ((rz_setuid_lsm_fn)rz_setuid_hook.trampoline)(nc, oc, flags);
	if (likely(!ret) && rz_mg_unmount_mode == RZ_UMOUNT_SETUID_TW &&
	    READ_ONCE(rz_mg_normalize) && READ_ONCE(rz_mg_policy_synced) &&
	    likely(flags != LSM_SETID_FS) && nc && oc) {
		uid_t ou = from_kuid_munged(&init_user_ns, oc->uid);
		uid_t nu = from_kuid_munged(&init_user_ns, nc->uid);

		if (unlikely(is_fast_target_uid(ou, nu))) {
			if (rz_mg_uid_is_exempt(nu)) {
				atomic64_inc(&rz_setuid_exempt_skips);
			} else if (READ_ONCE(rz_setuid_is_cap)) {
				struct rz_umount_tw *tw;

				if (rz_module_get()) {
					tw = kmalloc(sizeof(*tw), GFP_ATOMIC);
					if (tw) {
						init_task_work(&tw->work, umount_tw_fn);
						tw->target_uid = nu;
						atomic_inc(&rz_tw_inflight);
						if (rz_compat_task_work_add(current, &tw->work, TWA_RESUME)) {
							atomic_dec(&rz_tw_inflight);
							rz_module_put();
							kfree(tw);
						}
					} else {
						rz_module_put();
					}
				}
			} else {
				unmount_current_ns(false);
			}
		}
	}
	rz_inflight_dec(rz_mg_inflight);
	return ret;
}

static noinline int __nocfi clean_pid_ns(pid_t pid) {
	struct task_struct *t;
	struct mnt_namespace *ns = NULL;
	bool norm = false;
	int ret;

	if (pid <= 1) return -EINVAL;
	if (!s.umount_tree || !s.namespace_unlock) return -EOPNOTSUPP;
	rcu_read_lock();
	if ((t = pid_task(find_vpid(pid), PIDTYPE_PID))) get_task_struct(t);
	rcu_read_unlock();
	if (!t) return -ESRCH;
	task_lock(t);
	if (t->nsproxy && t->nsproxy->mnt_ns) { ns = t->nsproxy->mnt_ns; get_mnt_ns(ns); }
	task_unlock(t);
	put_task_struct(t);
	if (!ns) return -ENOENT;
	if (is_init_mnt_ns(ns)) { s.put_mnt_ns(ns); return -EPERM; }
	down_write(s.namespace_sem);
	ret = apply_guard_locked(ns, &norm, false, true, NULL, NULL, NULL);
	up_write(s.namespace_sem);
	s.put_mnt_ns(ns);
	if (!ret) atomic64_inc(&rz_clean_pid_calls);
	return ret;
}

int rz_mnt_guard_format_status(struct rz_strbuf *sb) {
	bool patched = rz_copy_hook.patched || rz_setuid_active;
	bool synced = READ_ONCE(rz_mg_policy_synced);
	bool um_avail = rz_mg_unmount_mode == RZ_UMOUNT_COPY_MNT_NS ||
			(rz_mg_unmount_mode == RZ_UMOUNT_SETUID_TW && rz_setuid_active && synced);
	bool takeover = rz_mg_unmount_mode == RZ_UMOUNT_SETUID_TW && um_avail &&
			READ_ONCE(rz_mg_normalize) && patched &&
			!READ_ONCE(rz_mg_require_private_root);

	if (!READ_ONCE(rz_active)) return -ENODEV;
	rz_sb_printf(sb,
		     "state=%s\nenabled=%u\npatched=%u\nreboot_required=%u\nnormalize=%u\n"
		     "takeover=%u\nunmount_available=%u\nunmount_mode=%s\napp_profile=%s\n"
		     "policy_synced=%u\nexempt_uids=%u\nsetuid_hook=%s\nsetuid_hook_target=%s\n"
		     "setuid_calls=%llu\nrequire_private_root=%u\npatch_mode=%s\ncalls=%llu\n"
		     "mounts_privatized=%llu\nmounts_removed=%llu\nunmount_failures=%llu\n"
		     "setuid_unmounted=%llu\nsetuid_unshared=%llu\nsetuid_exempt_skips=%llu\n"
		     "setuid_initns_skips=%llu\nclean_pid_calls=%llu\ninflight=%ld\n"
		     "tw_inflight=%d\nlast_errno=%d\nnative_ns_created=%llu\n"
		     "native_ns_switched=%llu\nnative_ns_switch_fallbacks=%llu\n"
		     "hide_cacerts=%u\nioac_reset=%u\nioac_resets=%llu\n",
		     rz_mg_state_error ? "error" : (patched ? "loaded" : "disabled"),
		     rz_mnt_guard_enabled ? 1 : 0, patched ? 1 : 0,
		     READ_ONCE(rz_mg_reboot_required) ? 1 : 0, READ_ONCE(rz_mg_normalize) ? 1 : 0,
		     takeover ? 1 : 0, um_avail ? 1 : 0,
		     rz_mg_unmount_mode == RZ_UMOUNT_COPY_MNT_NS ? "copy_mnt_ns"
			: (rz_mg_unmount_mode == RZ_UMOUNT_SETUID_TW ? "setuid_task_work" : "none"),
		     !rz_profile_required ? "none" : (rz_mg_unmount_mode == RZ_UMOUNT_SETUID_TW
			? (synced ? "kernel_synced" : "kernel_waiting") : "userspace"),
		     synced ? 1 : 0, (u32)max(0, atomic_read(&rz_exempt_count)),
		     rz_setuid_active ? (rz_setuid_hook.patch_mode ?: "none") : "none",
		     rz_setuid_target, atomic64_read(&rz_setuid_calls),
		     READ_ONCE(rz_mg_require_private_root) ? 1 : 0,
		     rz_copy_hook.patch_mode ?: "none", atomic64_read(&rz_calls),
		     atomic64_read(&rz_privatized), atomic64_read(&rz_removed),
		     atomic64_read(&rz_umount_fail), atomic64_read(&rz_setuid_umount),
		     atomic64_read(&rz_setuid_unshared), atomic64_read(&rz_setuid_exempt_skips),
		     atomic64_read(&rz_setuid_initns_skips), atomic64_read(&rz_clean_pid_calls),
		     rz_inflight_sum(rz_mg_inflight), atomic_read(&rz_tw_inflight),
		     atomic_read(&rz_last_errno), atomic64_read(&rz_native_created),
		     atomic64_read(&rz_native_switched), atomic64_read(&rz_native_fallbacks),
		     READ_ONCE(rz_mg_hide_cacerts) ? 1 : 0, READ_ONCE(rz_mg_ioac_reset) ? 1 : 0,
		     atomic64_read(&rz_ioac_resets));
	rz_mg_mountinfo_format_status(sb);
	rz_sb_printf(sb, "abi=1\n");
	return 0;
}

int rz_mnt_guard_handle_cmd(char *cmd) {
	unsigned int u;
	int pid;

	if (!READ_ONCE(rz_active)) return -ENODEV;
	if (!strncmp(cmd, "exempt ", 7)) return kstrtouint(cmd + 7, 10, &u) ? -EINVAL : uid_add_exempt(u);
	if (!strncmp(cmd, "enforce ", 8)) {
		if (kstrtouint(cmd + 8, 10, &u)) return -EINVAL;
		uid_del_exempt(u, false);
	} else if (!strncmp(cmd, "clean_pid ", 10)) {
		return (kstrtoint(cmd + 10, 10, &pid) || pid <= 1) ? -EINVAL : clean_pid_ns(pid);
	} else if (!strcmp(cmd, "clear_exempt")) {
		uid_del_exempt(0, true);
	} else if (!strcmp(cmd, "policy_ready")) {
		mutex_lock(&rz_exempt_lock); WRITE_ONCE(rz_mg_policy_synced, true); mutex_unlock(&rz_exempt_lock);
	} else if (!strcmp(cmd, "policy_reset")) {
		WRITE_ONCE(rz_mg_policy_synced, false); uid_del_exempt(0, true);
	} else if (!strcmp(cmd, "mountinfo_remap on") || !strcmp(cmd, "mountinfo_remap=1")) {
		WRITE_ONCE(rz_mg_mountinfo_remap, true); rz_mg_mountinfo_sync_probes();
	} else if (!strcmp(cmd, "mountinfo_remap off") || !strcmp(cmd, "mountinfo_remap=0")) {
		WRITE_ONCE(rz_mg_mountinfo_remap, false); rz_mg_mountinfo_sync_probes();
	} else if (!strcmp(cmd, "hide_cacerts on") || !strcmp(cmd, "hide_cacerts=1")) {
		WRITE_ONCE(rz_mg_hide_cacerts, true); rz_mg_mountinfo_sync_probes();
	} else if (!strcmp(cmd, "hide_cacerts off") || !strcmp(cmd, "hide_cacerts=0")) {
		WRITE_ONCE(rz_mg_hide_cacerts, false); rz_mg_mountinfo_sync_probes();
	} else if (!strcmp(cmd, "ioac_reset on") || !strcmp(cmd, "ioac_reset=1")) {
		WRITE_ONCE(rz_mg_ioac_reset, true);
	} else if (!strcmp(cmd, "ioac_reset off") || !strcmp(cmd, "ioac_reset=0")) {
		WRITE_ONCE(rz_mg_ioac_reset, false);
	} else if (!strncmp(cmd, "guard_stats", 11)) {
		WRITE_ONCE(rz_mg_guard_stats, !strcmp(cmd, "guard_stats on") || !strcmp(cmd, "guard_stats=1"));
	} else {
		return -EINVAL;
	}
	return 0;
}

int rz_mnt_guard_init(void) {
	unsigned long copy_addr = 0;
	char symname[128];
	const struct rz_sym_entry syms[] = {
		{ &copy_addr, "copy_mnt_ns", false },
		{ &s.change_mnt_propagation, "change_mnt_propagation", false },
		{ &s.put_mnt_ns, "put_mnt_ns", false },
		{ &s.namespace_sem, "namespace_sem", false },
		{ &s.mount_lock, "mount_lock", false },
		{ &s.umount_tree, "umount_tree", true },
		{ &s.namespace_unlock, "namespace_unlock", true },
		{ &s.d_absolute_path, "d_absolute_path", true },
		{ &s.ksys_unshare, "ksys_unshare", true },
		{ &s.init_cred, "init_cred", true },
		{ &s.override_creds, "override_creds", true },
		{ &s.revert_creds, "revert_creds", true },
		{ &s.init_nsproxy, "init_nsproxy", true },
		{ &s.create_new_namespaces, "create_new_namespaces", true },
		{ &s.nsproxy_cachep, "nsproxy_cachep", true },
		{ &s.switch_task_namespaces, "switch_task_namespaces", true },
		{ &s.free_nsproxy, "free_nsproxy", true },
		{ &s.set_fs_root, "set_fs_root", true },
		{ &s.set_fs_pwd, "set_fs_pwd", true },
		{ &s.mntget, "mntget", true },
	};
	int ret;

	if (!rz_mnt_guard_enabled) return 0;
	ret = rz_compat_init_mask(RZ_SYM_COPY_NF | RZ_SYM_DENTRY_P | RZ_SYM_STOP_MACH |
				  RZ_SYM_PATH_PUT | RZ_SYM_TW_ADD);
	if (ret || (ret = rz_arm64_hook_resolve_ops(&rz_hook_ops))) return ret;
	if (!rz_mg_inflight && !(rz_mg_inflight = alloc_percpu(struct rz_inflight))) return -ENOMEM;

	memset(&s, 0, sizeof(s));
	if ((ret = rz_resolve_syms(syms, ARRAY_SIZE(syms)))) goto err;
	sprint_symbol(symname, copy_addr);
	if (!strstr(symname, "copy_mnt_ns")) { ret = -EINVAL; goto err; }
	rcu_read_lock();
	rz_pid1_pid = get_pid(find_vpid(1));
	rcu_read_unlock();

	rz_mg_unmount_mode = RZ_UMOUNT_NONE;
	rz_profile_required = false;
	if (s.umount_tree && s.namespace_unlock) {
		if (rz_mg_respect_app_profile &&
		    (rz_kallsyms_lookup("ksu_uid_should_umount") || rz_kallsyms_lookup("ksu_handle_umount") ||
		     (rz_mg_root_manager[0] && !strcasecmp(rz_mg_root_manager, "KSU")))) {
			rz_profile_required = true;
			if (s.init_nsproxy || rz_pid1_pid) {
				static const char *const cands[] = { "cap_task_fix_setuid", "security_task_fix_setuid" };
				unsigned int i;

				for (i = 0; i < ARRAY_SIZE(cands); i++) {
					unsigned long a = rz_kallsyms_lookup(cands[i]);

					if (!a) continue;
					rz_setuid_hook.label = rz_setuid_target = cands[i];
					rz_setuid_is_cap = (i == 0);
					if (rz_arm64_hook_install(&rz_setuid_hook, &rz_hook_ops, a,
								  rz_guard_setuid, rz_mg_force_b16) == 0) {
						rz_setuid_active = true;
						rz_mg_unmount_mode = RZ_UMOUNT_SETUID_TW;
						break;
					}
				}
				if (!rz_setuid_active) rz_setuid_target = "none";
			}
		} else if (rz_mg_copy_unmount) {
			rz_mg_unmount_mode = RZ_UMOUNT_COPY_MNT_NS;
		}
	}

	if (rz_mg_unmount_mode != RZ_UMOUNT_NONE) {
		ret = rz_arm64_hook_install(&rz_copy_hook, &rz_hook_ops, copy_addr,
					    rz_guard_copy_mnt_ns, rz_mg_force_b16);
		if (ret && rz_mg_unmount_mode == RZ_UMOUNT_COPY_MNT_NS) goto err;
	}

	rz_mg_mountinfo_sync_probes();
	rz_active = true;
	return 0;
err:
	rz_mg_state_error = true;
	rz_mnt_guard_exit();
	return ret;
}

void __nocfi rz_mnt_guard_exit(void) {
	bool had = rz_setuid_active || rz_copy_hook.patched;
	bool slive = false, clive = false, left = false;
	int i;

	rz_mg_mountinfo_unregister_probes();
	if (rz_setuid_active) {
		if (rz_arm64_hook_restore(&rz_setuid_hook)) {
			WRITE_ONCE(rz_mg_reboot_required, true);
			rz_mg_state_error = slive = true;
		} else rz_setuid_active = false;
	}
	if (rz_arm64_hook_restore(&rz_copy_hook)) {
		WRITE_ONCE(rz_mg_reboot_required, true);
		rz_mg_state_error = clive = true;
	}
	if (had) {
		synchronize_rcu();
		for (i = 0; i < RZ_PATCH_TIMEOUT_MS; i++) {
			if (!rz_inflight_sum(rz_mg_inflight) && !atomic_read(&rz_tw_inflight)) break;
			msleep(1);
		}
		if (rz_inflight_sum(rz_mg_inflight) || atomic_read(&rz_tw_inflight)) {
			WRITE_ONCE(rz_mg_reboot_required, true);
			rz_mg_state_error = left = true;
		} else if (!slive && !clive) {
			rz_arm64_hook_sync_rcu_tasks();
		}
	}
	if (!left) {
		uid_del_exempt(0, true);
		rz_mg_mountinfo_clear_all_gaps();
		mutex_lock(&rz_native_lock);
		WRITE_ONCE(rz_native_root, NULL);
		WRITE_ONCE(rz_native_root_gid, 0);
		WRITE_ONCE(rz_native_event, 0);
		rz_mg_mountinfo_set_native_target(NULL, 0);
		if (rz_native_nsp) { put_nsproxy_safe(rz_native_nsp); rz_native_nsp = NULL; }
		if (rz_native_ns) { s.put_mnt_ns(rz_native_ns); rz_native_ns = NULL; }
		rz_native_attempted = false;
		rz_native_fail_streak = 0;
		mutex_unlock(&rz_native_lock);
		rcu_barrier();
		if (!slive) rz_arm64_hook_free(&rz_setuid_hook);
		if (!clive) rz_arm64_hook_free(&rz_copy_hook);
		if (!slive && !clive && !READ_ONCE(rz_mg_reboot_required)) {
			if (rz_pid1_pid) { put_pid(rz_pid1_pid); rz_pid1_pid = NULL; }
			if (rz_mg_inflight) { free_percpu(rz_mg_inflight); rz_mg_inflight = NULL; }
		}
	}
	rz_active = false;
}
