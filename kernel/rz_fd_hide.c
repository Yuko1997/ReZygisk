// SPDX-License-Identifier: GPL-2.0
/* ReZygisk FD hygiene: SO_PEERCRED sanitization and lazy inline proc_fd_link hiding. */

#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/hashtable.h>
#include <linux/kallsyms.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <net/sock.h>

#include "rz_arm64_hook.h"
#include "rz_kernel.h"

#define RZ_FD_MAX_RULES   512
#define RZ_FD_HT_BITS     9
#define RZ_FD_GC_INTERVAL (30 * HZ)
#define RZ_FD_DRAIN_MS    5000

typedef int (*rz_proc_fd_link_fn)(struct dentry *, struct path *);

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
static struct rz_arm64_hook_ops rz_fd_hook_ops;

static atomic_t rz_fd_rule_count = ATOMIC_INIT(0);
static atomic64_t rz_fd_hidden, rz_fd_sanitized;
static bool rz_fd_active, rz_fd_probe_active, rz_fd_reboot_req;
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

static bool rz_fd_should_hide(struct dentry *dentry) {
	struct dentry *dfd, *dpid, *dpar;
	struct rz_fd_rule *r;
	struct task_struct *task = NULL;
	struct rz_fd_id exp_id = { };
	unsigned int fd = 0, tgid_u = 0;
	int tgid = 0;
	bool found = false, match = false;

	rcu_read_lock();
	dfd = READ_ONCE(dentry->d_parent);
	if (!dfd || READ_ONCE(dfd->d_name.len) != 2 || !READ_ONCE(dfd->d_name.name) ||
	    memcmp(READ_ONCE(dfd->d_name.name), "fd", 2))
		goto out_rcu;
	dpid = READ_ONCE(dfd->d_parent);
	if (!dpid ||
	    !parse_uint((const char *)READ_ONCE(dentry->d_name.name), READ_ONCE(dentry->d_name.len), &fd) ||
	    !parse_uint((const char *)READ_ONCE(dpid->d_name.name), READ_ONCE(dpid->d_name.len), &tgid_u) ||
	    !tgid_u || tgid_u > (unsigned int)INT_MAX)
		goto out_rcu;
	tgid = (int)tgid_u;
	dpar = READ_ONCE(dpid->d_parent);
	if (dpar && READ_ONCE(dpar->d_name.len) == 4 && READ_ONCE(dpar->d_name.name) &&
	    !memcmp(READ_ONCE(dpar->d_name.name), "task", 4)) {
		struct dentry *dt = READ_ONCE(dpar->d_parent);
		unsigned int rt = 0;

		if (dt && parse_uint((const char *)READ_ONCE(dt->d_name.name),
				     READ_ONCE(dt->d_name.len), &rt) &&
		    rt && rt <= (unsigned int)INT_MAX)
			tgid = (int)rt;
	}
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

static void rz_fd_unreg_locked(void) {
	int i;

	if (!rz_fd_probe_active) return;
	if (rz_arm64_hook_restore(&rz_fd_hook)) { WRITE_ONCE(rz_fd_reboot_req, true); return; }
	synchronize_rcu();
	for (i = 0; i < RZ_FD_DRAIN_MS && rz_inflight_sum(rz_fd_inflight); i++) msleep(1);
	if (rz_inflight_sum(rz_fd_inflight)) { WRITE_ONCE(rz_fd_reboot_req, true); return; }
	rz_arm64_hook_sync_rcu_tasks();
	rz_arm64_hook_free(&rz_fd_hook);
	rz_fd_mode = "none";
	WRITE_ONCE(rz_fd_probe_active, false);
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
		     "reboot_required=%u\nrules=%d\nhidden=%llu\nsanitized=%llu\nabi=1\n",
		     READ_ONCE(rz_fd_hide_enabled) ? 1 : 0, READ_ONCE(rz_fd_probe_active) ? 1 : 0,
		     READ_ONCE(rz_fd_mode), READ_ONCE(rz_fd_reboot_req) ? 1 : 0,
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
	if (!READ_ONCE(rz_fd_reboot_req) && !rz_fd_probe_active && rz_fd_inflight) {
		free_percpu(rz_fd_inflight);
		rz_fd_inflight = NULL;
	}
}
