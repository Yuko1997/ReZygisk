// SPDX-License-Identifier: GPL-2.0
/* ReZygisk FD hygiene: SO_PEERCRED sanitization and lazy inline proc_fd_link hiding. */

#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/kallsyms.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/net.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <net/sock.h>
#include <proc/internal.h>

#include "rz_arm64_hook.h"
#include "rz_kernel.h"

#define RZ_FD_MAX_RULES   512
#define RZ_FD_HT_BITS     9
#define RZ_FD_GC_INTERVAL   (30 * HZ)
#define RZ_FD_DRAIN_MS      5000
#define RZ_FD_READDIR_BATCH 16

typedef int (*rz_proc_fd_link_fn)(struct dentry *, struct path *);
typedef struct dentry *(*rz_proc_lookupfd_common_fn)(struct inode *, struct dentry *, void *);
typedef int (*rz_proc_readfd_common_fn)(struct file *, struct dir_context *, void *);
typedef int (*rz_seq_fdinfo_open_fn)(struct inode *, struct file *);
typedef int (*rz_tid_fd_revalidate_fn)(struct dentry *, unsigned int);

struct rz_fd_id {
	const struct file *file_ptr;
	const struct super_block *sb;
	unsigned long ino;
};

struct rz_fd_rule {
	struct hlist_node hnode;
	struct rcu_head rcu;
	pid_t tgid;
	struct pid *tgid_pid;
	unsigned int fd;
	struct rz_fd_id id;
};

bool rz_fd_hide_enabled = true;
module_param_named(fd_hide, rz_fd_hide_enabled, bool, 0600);

static DEFINE_HASHTABLE(rz_fd_ht, RZ_FD_HT_BITS);
static DEFINE_SPINLOCK(rz_fd_lock);
static DEFINE_MUTEX(rz_fd_probe_lock);
static struct work_struct rz_fd_sync_work;
static struct delayed_work rz_fd_gc_work;

static struct rz_inflight __percpu *rz_fd_inflight;
static struct rz_inline_hook rz_fd_hook = { .label = "proc_fd_link" };
static struct rz_inline_hook rz_fd_lookup_hook = { .label = "proc_lookupfd_common" };
static struct rz_inline_hook rz_fd_readdir_hook = { .label = "proc_readfd_common" };
static struct rz_inline_hook rz_fd_fdinfo_hook = { .label = "seq_fdinfo_open" };
static struct rz_inline_hook rz_fd_reval_hook = { .label = "tid_fd_revalidate" };
static struct rz_arm64_hook_ops rz_fd_hook_ops;

static atomic_t rz_fd_rule_count = ATOMIC_INIT(0);
static atomic64_t rz_fd_hidden, rz_fd_sanitized;
static bool rz_fd_active, rz_fd_probe_active, rz_fd_reboot_req;
static bool rz_fd_lookup_active, rz_fd_readdir_active, rz_fd_fdinfo_active, rz_fd_reval_active;
static const char *rz_fd_mode = "none";

static inline bool task_alive(struct task_struct *t) {
	return t && !(READ_ONCE(t->flags) & PF_EXITING) && !READ_ONCE(t->exit_state);
}

static bool rule_alive(const struct rz_fd_rule *r) {
	bool alive;

	rcu_read_lock();
	alive = r->tgid_pid && task_alive(pid_task(r->tgid_pid, PIDTYPE_PID));
	rcu_read_unlock();
	return alive;
}

static bool parse_uint(const char *s, unsigned int len, unsigned int *out) {
	unsigned int v = 0, i;

	if (!s || !len || len > 10) return false;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c < '0' || c > '9' || v > (UINT_MAX - (c - '0')) / 10u) return false;
		v = v * 10u + (c - '0');
	}
	*out = v;
	return true;
}

static void rz_fd_retire_locked(struct rz_fd_rule *r);

static void rz_fd_retire_stale(pid_t tgid, unsigned int fd, const struct rz_fd_id *id) {
	struct rz_fd_rule *r;
	struct hlist_node *tmp;
	unsigned long flags;

	spin_lock_irqsave(&rz_fd_lock, flags);
	hash_for_each_possible_safe(rz_fd_ht, r, tmp, hnode, (u32)tgid) {
		if (r->tgid == tgid && r->fd == fd &&
		    r->id.file_ptr == id->file_ptr &&
		    r->id.sb == id->sb && r->id.ino == id->ino) {
			rz_fd_retire_locked(r);
			break;
		}
	}
	spin_unlock_irqrestore(&rz_fd_lock, flags);
}

static bool is_fd_or_fdinfo_dentry(const struct dentry *d, unsigned int *out_dtype) {
	unsigned int len;
	const unsigned char *name;

	if (!d) return false;
	len = READ_ONCE(d->d_name.len);
	name = READ_ONCE(d->d_name.name);
	if (!name) return false;
	if (len == 2 && !memcmp(name, "fd", 2)) {
		if (out_dtype) *out_dtype = DT_LNK;
		return true;
	}
	if (len == 6 && !memcmp(name, "fdinfo", 6)) {
		if (out_dtype) *out_dtype = DT_REG;
		return true;
	}
	return false;
}

static bool rz_fd_dir_tgid(const struct dentry *dfd, pid_t *out_tgid, pid_t *out_lookup_pid) {
	const struct dentry *dpid, *dpar;
	unsigned int pid_u = 0;
	pid_t tgid;

	dpid = READ_ONCE(dfd->d_parent);
	if (!dpid ||
	    !parse_uint((const char *)READ_ONCE(dpid->d_name.name),
			READ_ONCE(dpid->d_name.len), &pid_u) ||
	    !pid_u || pid_u > (unsigned int)INT_MAX)
		return false;
	tgid = (pid_t)pid_u;
	if (out_lookup_pid) *out_lookup_pid = tgid;
	dpar = READ_ONCE(dpid->d_parent);
	if (dpar && READ_ONCE(dpar->d_name.len) == 4 && READ_ONCE(dpar->d_name.name) &&
	    !memcmp(READ_ONCE(dpar->d_name.name), "task", 4)) {
		const struct dentry *dt = READ_ONCE(dpar->d_parent);
		unsigned int rt = 0;

		if (dt && parse_uint((const char *)READ_ONCE(dt->d_name.name),
				     READ_ONCE(dt->d_name.len), &rt) &&
		    rt && rt <= (unsigned int)INT_MAX)
			tgid = (pid_t)rt;
	}
	*out_tgid = tgid;
	return true;
}

static bool rz_fd_tgid_has_rules(pid_t tgid) {
	struct rz_fd_rule *r;
	bool found = false;

	rcu_read_lock();
	hash_for_each_possible_rcu(rz_fd_ht, r, hnode, (u32)tgid) {
		if (r->tgid == tgid && r->tgid_pid &&
		    task_alive(pid_task(r->tgid_pid, PIDTYPE_PID))) {
			found = true;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static bool rz_fd_matches_rule_id(pid_t tgid, unsigned int fd, const struct rz_fd_id *cur_id) {
	struct rz_fd_rule *r;
	struct rz_fd_id exp_id = { };
	bool found = false, match = false;

	rcu_read_lock();
	hash_for_each_possible_rcu(rz_fd_ht, r, hnode, (u32)tgid) {
		if (r->tgid == tgid && r->fd == fd && r->tgid_pid) {
			if (task_alive(pid_task(r->tgid_pid, PIDTYPE_PID))) {
				exp_id = r->id;
				found = true;
			}
			break;
		}
	}
	rcu_read_unlock();
	if (!found) return false;
	match = (cur_id->file_ptr == exp_id.file_ptr &&
		 cur_id->sb == exp_id.sb && cur_id->ino == exp_id.ino);
	if (!match)
		rz_fd_retire_stale(tgid, fd, &exp_id);
	return match;
}

static bool rz_fd_should_hide(struct dentry *dentry) {
	struct dentry *dfd;
	struct rz_fd_rule *r;
	struct task_struct *task = NULL;
	struct rz_fd_id exp_id = { };
	unsigned int fd = 0;
	pid_t tgid = 0;
	bool found = false, match = false;

	rcu_read_lock();
	dfd = READ_ONCE(dentry->d_parent);
	if (!is_fd_or_fdinfo_dentry(dfd, NULL) ||
	    !parse_uint((const char *)READ_ONCE(dentry->d_name.name),
			READ_ONCE(dentry->d_name.len), &fd) ||
	    !rz_fd_dir_tgid(dfd, &tgid, NULL))
		goto out_rcu;
	hash_for_each_possible_rcu(rz_fd_ht, r, hnode, (u32)tgid)
		if (r->tgid == tgid && r->fd == fd && r->tgid_pid) {
			struct task_struct *t = pid_task(r->tgid_pid, PIDTYPE_PID);

			if (task_alive(t)) {
				get_task_struct(t);
				task = t;
				exp_id = r->id;
				found = true;
			}
			break;
		}
out_rcu:
	rcu_read_unlock();
	if (!found) return false;

	task_lock(task);
	if (task->files) {
		struct file *f;

		spin_lock(&task->files->file_lock);
		f = files_lookup_fd_locked(task->files, fd);
		if (f && f == exp_id.file_ptr) {
			struct inode *ino = file_inode(f);

			match = ino && ino->i_sb == exp_id.sb && ino->i_ino == exp_id.ino;
		}
		spin_unlock(&task->files->file_lock);
	}
	task_unlock(task);
	put_task_struct(task);

	if (!match)
		rz_fd_retire_stale(tgid, fd, &exp_id);
	return match;
}

static inline __nocfi bool call_filldir(struct dir_context *ctx, const char *name,
					int len, loff_t pos, u64 ino, unsigned int dtype) {
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
	return ctx->actor(ctx, name, len, pos, ino, dtype) == 0;
#else
	return ctx->actor(ctx, name, len, pos, ino, dtype);
#endif
}

static noinline int __nocfi rz_fd_link_inline(struct dentry *dentry, struct path *path) {
	int ret;

	rz_inflight_inc(rz_fd_inflight);
	if (READ_ONCE(rz_fd_hide_enabled) && atomic_read(&rz_fd_rule_count) > 0 &&
	    dentry && path && unlikely(rz_fd_should_hide(dentry))) {
		atomic64_inc(&rz_fd_hidden);
		rz_inflight_dec(rz_fd_inflight);
		return -ENOENT;
	}
	ret = ((rz_proc_fd_link_fn)rz_fd_hook.trampoline)(dentry, path);
	rz_inflight_dec(rz_fd_inflight);
	return ret;
}

static noinline struct dentry *__nocfi rz_fd_lookup_inline(struct inode *dir,
							   struct dentry *dentry,
							   void *instantiate) {
	struct dentry *ret;

	rz_inflight_inc(rz_fd_inflight);
	if (READ_ONCE(rz_fd_hide_enabled) && atomic_read(&rz_fd_rule_count) > 0 &&
	    dentry && unlikely(rz_fd_should_hide(dentry))) {
		atomic64_inc(&rz_fd_hidden);
		rz_inflight_dec(rz_fd_inflight);
		return ERR_PTR(-ENOENT);
	}
	ret = ((rz_proc_lookupfd_common_fn)rz_fd_lookup_hook.trampoline)(dir, dentry, instantiate);
	rz_inflight_dec(rz_fd_inflight);
	return ret;
}

static noinline int __nocfi rz_fd_fdinfo_open_inline(struct inode *inode, struct file *file) {
	int ret;

	rz_inflight_inc(rz_fd_inflight);
	if (READ_ONCE(rz_fd_hide_enabled) && atomic_read(&rz_fd_rule_count) > 0 &&
	    file && file->f_path.dentry && unlikely(rz_fd_should_hide(file->f_path.dentry))) {
		atomic64_inc(&rz_fd_hidden);
		rz_inflight_dec(rz_fd_inflight);
		return -ENOENT;
	}
	ret = ((rz_seq_fdinfo_open_fn)rz_fd_fdinfo_hook.trampoline)(inode, file);
	rz_inflight_dec(rz_fd_inflight);
	return ret;
}

static noinline int __nocfi rz_fd_revalidate_inline(struct dentry *dentry, unsigned int flags) {
	int ret;

	rz_inflight_inc(rz_fd_inflight);
	if (READ_ONCE(rz_fd_hide_enabled) && atomic_read(&rz_fd_rule_count) > 0 && dentry) {
		if (flags & LOOKUP_RCU) {
			rz_inflight_dec(rz_fd_inflight);
			return -ECHILD;
		}
		if (unlikely(rz_fd_should_hide(dentry))) {
			atomic64_inc(&rz_fd_hidden);
			rz_inflight_dec(rz_fd_inflight);
			return 0;
		}
	}
	ret = ((rz_tid_fd_revalidate_fn)rz_fd_reval_hook.trampoline)(dentry, flags);
	rz_inflight_dec(rz_fd_inflight);
	return ret;
}

static noinline int __nocfi rz_fd_readfd_common_inline(struct file *file,
						       struct dir_context *ctx,
						       void *instantiate) {
	struct task_struct *p = NULL;
	pid_t tgid = 0, lookup_pid = 0;
	unsigned int d_type = DT_LNK;
	bool intercept = false;
	int ret;

	rz_inflight_inc(rz_fd_inflight);
	if (READ_ONCE(rz_fd_hide_enabled) && atomic_read(&rz_fd_rule_count) > 0 &&
	    file && ctx && file->f_path.dentry) {
		rcu_read_lock();
		if (is_fd_or_fdinfo_dentry(file->f_path.dentry, &d_type) &&
		    rz_fd_dir_tgid(file->f_path.dentry, &tgid, &lookup_pid) &&
		    rz_fd_tgid_has_rules(tgid))
			intercept = true;
		rcu_read_unlock();
	}
	if (!intercept) {
		ret = ((rz_proc_readfd_common_fn)rz_fd_readdir_hook.trampoline)(file, ctx, instantiate);
		rz_inflight_dec(rz_fd_inflight);
		return ret;
	}

	p = get_proc_task(file_inode(file));
	if (!p) {
		rcu_read_lock();
		if ((p = pid_task(find_vpid(lookup_pid), PIDTYPE_PID)))
			get_task_struct(p);
		rcu_read_unlock();
	}
	if (!p) {
		rz_inflight_dec(rz_fd_inflight);
		return -ENOENT;
	}

	if (ctx->pos == 0) {
		if (!call_filldir(ctx, ".", 1, 0, file_inode(file)->i_ino, DT_DIR))
			goto out_put;
		ctx->pos = 1;
	}
	if (ctx->pos == 1) {
		if (!call_filldir(ctx, "..", 2, 1, parent_ino(file->f_path.dentry), DT_DIR))
			goto out_put;
		ctx->pos = 2;
	}
	if (ctx->pos < 2 || ctx->pos >= (loff_t)UINT_MAX + 2LL)
		goto out_put;

	{
		struct {
			unsigned int fd;
			struct rz_fd_id id;
		} batch[RZ_FD_READDIR_BATCH];
		unsigned int cur_fd = (unsigned int)(ctx->pos - 2);

		for (;;) {
			unsigned int cnt = 0, max_fds = 0, i;

			task_lock(p);
			if (p->files) {
				struct fdtable *fdt;

				spin_lock(&p->files->file_lock);
				fdt = files_fdtable(p->files);
				max_fds = fdt->max_fds;
				while (cur_fd < max_fds && cnt < RZ_FD_READDIR_BATCH) {
					struct file *f = rcu_dereference_check_fdtable(p->files, fdt->fd[cur_fd]);

					if (f) {
						struct inode *ino = file_inode(f);

						batch[cnt].fd = cur_fd;
						batch[cnt].id.file_ptr = f;
						batch[cnt].id.sb = ino ? ino->i_sb : NULL;
						batch[cnt].id.ino = ino ? ino->i_ino : 0;
						cnt++;
					}
					cur_fd++;
				}
				spin_unlock(&p->files->file_lock);
			}
			task_unlock(p);

			if (!cnt) {
				ctx->pos = (loff_t)max(cur_fd, max_fds) + 2LL;
				break;
			}
			for (i = 0; i < cnt; i++) {
				unsigned int fd = batch[i].fd, len;
				char name[12];

				ctx->pos = (loff_t)fd + 2LL;
				if (rz_fd_matches_rule_id(tgid, fd, &batch[i].id)) {
					atomic64_inc(&rz_fd_hidden);
					ctx->pos = (loff_t)fd + 3LL;
					continue;
				}
				len = (unsigned int)snprintf(name, sizeof(name), "%u", fd);
				if (!call_filldir(ctx, name, (int)len, ctx->pos, 1, d_type))
					goto out_put;
				ctx->pos = (loff_t)fd + 3LL;
			}
			if (cur_fd >= max_fds) {
				ctx->pos = (loff_t)max(cur_fd, max_fds) + 2LL;
				break;
			}
			cond_resched();
		}
	}
out_put:
	put_task_struct(p);
	rz_inflight_dec(rz_fd_inflight);
	return 0;
}

static bool rz_fd_try_install_opt(struct rz_inline_hook *h, const char *sym, void *fn) {
	unsigned long addr = rz_kallsyms_lookup(sym);
	char nm[128];

	if (!addr) return false;
	sprint_symbol(nm, addr);
	if (!strstr(nm, sym)) return false;
	return rz_arm64_hook_install(h, &rz_fd_hook_ops, addr, fn, false) == 0;
}

static void rz_fd_unreg_locked(void) {
	int i;
	bool any = rz_fd_probe_active || rz_fd_lookup_active ||
		   rz_fd_readdir_active || rz_fd_fdinfo_active || rz_fd_reval_active;

	if (!any) return;
	if (rz_fd_probe_active && rz_arm64_hook_restore(&rz_fd_hook)) WRITE_ONCE(rz_fd_reboot_req, true);
	if (rz_fd_lookup_active && rz_arm64_hook_restore(&rz_fd_lookup_hook)) WRITE_ONCE(rz_fd_reboot_req, true);
	if (rz_fd_readdir_active && rz_arm64_hook_restore(&rz_fd_readdir_hook)) WRITE_ONCE(rz_fd_reboot_req, true);
	if (rz_fd_fdinfo_active && rz_arm64_hook_restore(&rz_fd_fdinfo_hook)) WRITE_ONCE(rz_fd_reboot_req, true);
	if (rz_fd_reval_active && rz_arm64_hook_restore(&rz_fd_reval_hook)) WRITE_ONCE(rz_fd_reboot_req, true);
	if (READ_ONCE(rz_fd_reboot_req)) return;
	synchronize_rcu();
	for (i = 0; i < RZ_FD_DRAIN_MS && rz_inflight_sum(rz_fd_inflight); i++) msleep(1);
	if (rz_inflight_sum(rz_fd_inflight)) { WRITE_ONCE(rz_fd_reboot_req, true); return; }
	rz_arm64_hook_sync_rcu_tasks();
	if (rz_fd_probe_active) { rz_arm64_hook_free(&rz_fd_hook); WRITE_ONCE(rz_fd_probe_active, false); }
	if (rz_fd_lookup_active) { rz_arm64_hook_free(&rz_fd_lookup_hook); WRITE_ONCE(rz_fd_lookup_active, false); }
	if (rz_fd_readdir_active) { rz_arm64_hook_free(&rz_fd_readdir_hook); WRITE_ONCE(rz_fd_readdir_active, false); }
	if (rz_fd_fdinfo_active) { rz_arm64_hook_free(&rz_fd_fdinfo_hook); WRITE_ONCE(rz_fd_fdinfo_active, false); }
	if (rz_fd_reval_active) { rz_arm64_hook_free(&rz_fd_reval_hook); WRITE_ONCE(rz_fd_reval_active, false); }
	rz_fd_mode = "none";
}

static void rz_fd_sync_probe(void) {
	if (!READ_ONCE(rz_fd_active)) return;
	mutex_lock(&rz_fd_probe_lock);
	if (READ_ONCE(rz_fd_hide_enabled) && atomic_read(&rz_fd_rule_count) > 0) {
		unsigned long addr;
		char nm[128];

		if (!rz_fd_probe_active && !READ_ONCE(rz_fd_reboot_req)) {
			if (!rz_fd_inflight) rz_fd_inflight = alloc_percpu(struct rz_inflight);
			if (rz_fd_inflight && rz_arm64_hook_resolve_ops(&rz_fd_hook_ops) == 0 &&
			    (addr = rz_kallsyms_lookup("proc_fd_link"))) {
				sprint_symbol(nm, addr);
				if (strstr(nm, "proc_fd_link") &&
				    rz_arm64_hook_install(&rz_fd_hook, &rz_fd_hook_ops, addr,
							  rz_fd_link_inline, false) == 0) {
					rz_fd_mode = rz_fd_hook.patch_mode ?: "b";
					WRITE_ONCE(rz_fd_probe_active, true);
					if (rz_fd_try_install_opt(&rz_fd_lookup_hook, "proc_lookupfd_common",
								  rz_fd_lookup_inline))
						WRITE_ONCE(rz_fd_lookup_active, true);
					if (rz_fd_try_install_opt(&rz_fd_readdir_hook, "proc_readfd_common",
								  rz_fd_readfd_common_inline))
						WRITE_ONCE(rz_fd_readdir_active, true);
					if (rz_fd_try_install_opt(&rz_fd_fdinfo_hook, "seq_fdinfo_open",
								  rz_fd_fdinfo_open_inline))
						WRITE_ONCE(rz_fd_fdinfo_active, true);
					if (rz_fd_try_install_opt(&rz_fd_reval_hook, "tid_fd_revalidate",
								  rz_fd_revalidate_inline))
						WRITE_ONCE(rz_fd_reval_active, true);
				}
			}
		}
	} else {
		rz_fd_unreg_locked();
	}
	mutex_unlock(&rz_fd_probe_lock);
}

static void rz_fd_sync_work_fn(struct work_struct *w) { rz_fd_sync_probe(); }

static void rz_fd_rule_free_rcu(struct rcu_head *head) {
	struct rz_fd_rule *r = container_of(head, struct rz_fd_rule, rcu);

	if (r->tgid_pid) put_pid(r->tgid_pid);
	kfree(r);
}

static void rz_fd_retire_locked(struct rz_fd_rule *r) {
	hash_del_rcu(&r->hnode);
	if (atomic_dec_and_test(&rz_fd_rule_count) && READ_ONCE(rz_fd_active))
		schedule_work(&rz_fd_sync_work);
	call_rcu(&r->rcu, rz_fd_rule_free_rcu);
}

static void rz_fd_gc_dead_locked(void) {
	int bkt;
	struct hlist_node *tmp;
	struct rz_fd_rule *r;

	hash_for_each_safe(rz_fd_ht, bkt, tmp, r, hnode)
		if (!rule_alive(r)) rz_fd_retire_locked(r);
}

static void rz_fd_gc_work_fn(struct work_struct *w) {
	unsigned long flags;

	if (!READ_ONCE(rz_fd_active)) return;
	if (atomic_read(&rz_fd_rule_count) > 0) {
		spin_lock_irqsave(&rz_fd_lock, flags);
		rz_fd_gc_dead_locked();
		spin_unlock_irqrestore(&rz_fd_lock, flags);
	}
	if (READ_ONCE(rz_fd_active) && atomic_read(&rz_fd_rule_count) > 0)
		schedule_delayed_work(&rz_fd_gc_work, RZ_FD_GC_INTERVAL);
}

void rz_fd_hide_on_exit(struct task_struct *task) {
	struct rz_fd_rule *r;
	struct hlist_node *tmp;
	unsigned long flags;

	if (!READ_ONCE(rz_fd_active) || !task || task->tgid <= 0 ||
	    atomic_read(&rz_fd_rule_count) == 0)
		return;
	spin_lock_irqsave(&rz_fd_lock, flags);
	hash_for_each_possible_safe(rz_fd_ht, r, tmp, hnode, (u32)task->tgid)
		if (r->tgid == task->tgid && !rule_alive(r)) rz_fd_retire_locked(r);
	spin_unlock_irqrestore(&rz_fd_lock, flags);
}

static int rz_fd_sanitize_peercred(pid_t tgid, unsigned int fd, struct rz_fd_id *out_id) {
	struct task_struct *task;
	struct file *file = NULL;
	struct socket *sock;
	struct sock *sk;
	const struct cred *nc, *oc;
	struct pid *np, *op;
	int ret = 0;

	if (out_id) memset(out_id, 0, sizeof(*out_id));
	rcu_read_lock();
	if ((task = pid_task(find_vpid(tgid), PIDTYPE_PID))) get_task_struct(task);
	rcu_read_unlock();
	if (!task) return -ESRCH;

	task_lock(task);
	if (task->files) {
		spin_lock(&task->files->file_lock);
		file = files_lookup_fd_locked(task->files, fd);
		if (file && !get_file_rcu(file)) file = NULL;
		spin_unlock(&task->files->file_lock);
	}
	task_unlock(task);
	if (!file) { put_task_struct(task); return -EBADF; }

	if (out_id) {
		struct inode *ino = file_inode(file);

		out_id->file_ptr = file;
		out_id->sb = ino ? ino->i_sb : NULL;
		out_id->ino = ino ? ino->i_ino : 0;
	}

	sock = rz_compat_sock_from_file(file);
	if (!sock || !sock->sk) { ret = -ENOTSOCK; goto out; }
	sk = sock->sk;
	if (sk->sk_family != AF_UNIX) { ret = -EAFNOSUPPORT; goto out; }
	if (!(nc = rz_compat_get_task_cred(task))) { ret = -ENOENT; goto out; }
	rcu_read_lock();
	np = get_pid(task_tgid(task));
	rcu_read_unlock();

	spin_lock(&sk->sk_peer_lock);
	op = sk->sk_peer_pid; oc = sk->sk_peer_cred;
	sk->sk_peer_pid = np; sk->sk_peer_cred = nc;
	spin_unlock(&sk->sk_peer_lock);
	if (op) put_pid(op);
	if (oc) rz_compat_put_cred(oc);
	atomic64_inc(&rz_fd_sanitized);
out:
	fput(file);
	put_task_struct(task);
	return ret;
}

static int rz_fd_add_rule(pid_t tgid, unsigned int fd) {
	struct pid *tp = NULL;
	struct task_struct *task;
	struct rz_fd_rule *rule, *cur;
	struct rz_fd_id fid = { };
	struct hlist_node *tmp;
	unsigned long flags;
	pid_t rt = 0;
	int ret;

	if (tgid <= 0) return -EINVAL;
	rcu_read_lock();
	task = pid_task(find_vpid(tgid), PIDTYPE_PID);
	if (task_alive(task)) { rt = task->tgid; tp = get_pid(task_tgid(task)); }
	rcu_read_unlock();
	if (!tp || rt <= 0) { if (tp) put_pid(tp); return -ESRCH; }

	ret = rz_fd_sanitize_peercred(rt, fd, &fid);
	if (ret && ret != -ENOTSOCK && ret != -EAFNOSUPPORT) { put_pid(tp); return ret; }
	if (!fid.file_ptr || !fid.sb) { put_pid(tp); return -EBADF; }
	if (!(rule = kzalloc(sizeof(*rule), GFP_KERNEL))) { put_pid(tp); return -ENOMEM; }
	rule->tgid = rt; rule->tgid_pid = tp; rule->fd = fd; rule->id = fid;

	spin_lock_irqsave(&rz_fd_lock, flags);
	if (!rule_alive(rule)) { ret = -ESRCH; goto err; }
	if (atomic_read(&rz_fd_rule_count) >= RZ_FD_MAX_RULES) rz_fd_gc_dead_locked();
	hash_for_each_possible_safe(rz_fd_ht, cur, tmp, hnode, (u32)rt) {
		if (cur->tgid == rt && cur->fd == fd) {
			if (rule_alive(cur) &&
			    cur->id.file_ptr == fid.file_ptr &&
			    cur->id.sb == fid.sb && cur->id.ino == fid.ino) {
				ret = 0;
				goto err;
			}
			rz_fd_retire_locked(cur);
		}
	}
	if (atomic_read(&rz_fd_rule_count) >= RZ_FD_MAX_RULES) { ret = -ENOSPC; goto err; }
	hash_add_rcu(rz_fd_ht, &rule->hnode, (u32)rt);
	atomic_inc(&rz_fd_rule_count);
	spin_unlock_irqrestore(&rz_fd_lock, flags);

	rz_fd_sync_probe();
	if (READ_ONCE(rz_fd_active)) schedule_delayed_work(&rz_fd_gc_work, RZ_FD_GC_INTERVAL);
	return 0;
err:
	spin_unlock_irqrestore(&rz_fd_lock, flags);
	put_pid(tp);
	kfree(rule);
	return ret;
}

static void rz_fd_remove(pid_t tgid, unsigned int fd, bool mfd, bool all) {
	struct rz_fd_rule *r;
	struct hlist_node *tmp;
	unsigned long flags;
	int bkt;

	spin_lock_irqsave(&rz_fd_lock, flags);
	if (all) {
		hash_for_each_safe(rz_fd_ht, bkt, tmp, r, hnode) rz_fd_retire_locked(r);
	} else {
		hash_for_each_possible_safe(rz_fd_ht, r, tmp, hnode, (u32)tgid)
			if (r->tgid == tgid && (!mfd || r->fd == fd)) rz_fd_retire_locked(r);
	}
	spin_unlock_irqrestore(&rz_fd_lock, flags);
	rz_fd_sync_probe();
}

int rz_fd_hide_format_status(struct rz_strbuf *sb) {
	if (!READ_ONCE(rz_fd_active)) return -ENODEV;
	rz_sb_printf(sb,
		     "state=loaded\nenabled=%u\nprobe_active=%u\nprobe_mode=%s\n"
		     "lookup_hook=%u\nreaddir_hook=%u\nfdinfo_hook=%u\nreval_hook=%u\n"
		     "reboot_required=%u\nrules=%d\nhidden=%llu\nsanitized=%llu\nabi=1\n",
		     READ_ONCE(rz_fd_hide_enabled) ? 1 : 0, READ_ONCE(rz_fd_probe_active) ? 1 : 0,
		     READ_ONCE(rz_fd_mode), READ_ONCE(rz_fd_lookup_active) ? 1 : 0,
		     READ_ONCE(rz_fd_readdir_active) ? 1 : 0, READ_ONCE(rz_fd_fdinfo_active) ? 1 : 0,
		     READ_ONCE(rz_fd_reval_active) ? 1 : 0,
		     READ_ONCE(rz_fd_reboot_req) ? 1 : 0,
		     atomic_read(&rz_fd_rule_count), atomic64_read(&rz_fd_hidden),
		     atomic64_read(&rz_fd_sanitized));
	return 0;
}

int rz_fd_hide_handle_cmd(char *p) {
	int tgid;
	unsigned int fd;

	if (!READ_ONCE(rz_fd_active)) return -ENODEV;
	if (!strcmp(p, "on") || !strcmp(p, "enable=1")) {
		WRITE_ONCE(rz_fd_hide_enabled, true); rz_fd_sync_probe();
	} else if (!strcmp(p, "off") || !strcmp(p, "enable=0")) {
		WRITE_ONCE(rz_fd_hide_enabled, false); smp_mb(); rz_fd_sync_probe();
	} else if (!strcmp(p, "clear")) {
		rz_fd_remove(0, 0, false, true);
	} else if (!strncmp(p, "clear_pid ", 10)) {
		if (kstrtoint(strim(p + 10), 10, &tgid) || tgid <= 0) return -EINVAL;
		rz_fd_remove(tgid, 0, false, false);
	} else if (sscanf(p, "sanitize %d %u", &tgid, &fd) == 2 && tgid > 0) {
		return rz_fd_sanitize_peercred(tgid, fd, NULL);
	} else if (sscanf(p, "add %d %u", &tgid, &fd) == 2 && tgid > 0) {
		return rz_fd_add_rule(tgid, fd);
	} else if (sscanf(p, "del %d %u", &tgid, &fd) == 2 && tgid > 0) {
		rz_fd_remove(tgid, fd, true, false);
	} else {
		return -EINVAL;
	}
	return 0;
}

int rz_fd_hide_init(void) {
	int ret;

	if (rz_fd_active) return 0;
	if ((ret = rz_compat_init_mask(RZ_SYM_CRED | RZ_SYM_SOCK_FILE))) return ret;
	hash_init(rz_fd_ht);
	INIT_WORK(&rz_fd_sync_work, rz_fd_sync_work_fn);
	INIT_DELAYED_WORK(&rz_fd_gc_work, rz_fd_gc_work_fn);
	WRITE_ONCE(rz_fd_active, true);
	return 0;
}

void rz_fd_hide_exit(void) {
	if (!READ_ONCE(rz_fd_active)) return;
	WRITE_ONCE(rz_fd_active, false);
	smp_mb();
	cancel_work_sync(&rz_fd_sync_work);
	mutex_lock(&rz_fd_probe_lock);
	rz_fd_unreg_locked();
	mutex_unlock(&rz_fd_probe_lock);
	cancel_delayed_work_sync(&rz_fd_gc_work);
	rz_fd_remove(0, 0, false, true);
	rcu_barrier();
	if (!READ_ONCE(rz_fd_reboot_req) && !rz_fd_probe_active && !rz_fd_lookup_active &&
	    !rz_fd_readdir_active && !rz_fd_fdinfo_active && !rz_fd_reval_active && rz_fd_inflight) {
		free_percpu(rz_fd_inflight);
		rz_fd_inflight = NULL;
	}
}
