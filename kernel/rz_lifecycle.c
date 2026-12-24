// SPDX-License-Identifier: GPL-2.0
/* ReZygisk tracepoint-based lifecycle event stream. */

#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/rcupdate.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <trace/events/sched.h>

#include "include/rezygisk_lifecycle_uapi.h"
#include "rz_kernel.h"

#define RZ_LIFE_MAX_EVENTS  256
#define RZ_LIFE_MAX_TRACKED 64
#define RZ_LIFE_READ_BATCH  32

struct rz_tracked { pid_t pid; u64 boot; };

static struct rz_lifecycle_event *rz_ring;
static u32 rz_head, rz_tail, rz_count;
static u64 rz_seq;
static DEFINE_SPINLOCK(rz_ring_lock);
static DECLARE_WAIT_QUEUE_HEAD(rz_wait);

static struct rz_tracked rz_tracked[RZ_LIFE_MAX_TRACKED];
static DEFINE_SPINLOCK(rz_tracked_lock);

static struct tracepoint *rz_fork_tp, *rz_exec_tp, *rz_exit_tp;
static bool rz_exit_is_exit, rz_lifecycle_active, rz_reboot_req;
static atomic_t rz_reader_open = ATOMIC_INIT(0);
static atomic64_t rz_fork_ev, rz_exec_ev, rz_exit_ev, rz_dropped, rz_trk_dropped;

bool rz_lifecycle_enabled = true;
module_param_named(lifecycle, rz_lifecycle_enabled, bool, 0600);
static bool rz_track_zygote_forks, rz_emit_exit = true;
module_param_named(track_zygote_forks, rz_track_zygote_forks, bool, 0600);
module_param_named(emit_exit, rz_emit_exit, bool, 0600);

static_assert(sizeof(struct rz_lifecycle_event) == RZ_LIFECYCLE_EVENT_SIZE, "ABI size mismatch");

static void rz_track(pid_t pid, u64 boot) {
	unsigned long flags;
	int i, free_slot = -1;

	if (pid <= 0) return;
	spin_lock_irqsave(&rz_tracked_lock, flags);
	for (i = 0; i < RZ_LIFE_MAX_TRACKED; i++) {
		if (rz_tracked[i].pid == pid) { rz_tracked[i].boot = boot; goto out; }
		if (free_slot < 0 && !rz_tracked[i].pid) free_slot = i;
	}
	if (free_slot < 0) atomic64_inc(&rz_trk_dropped);
	else rz_tracked[free_slot] = (struct rz_tracked){ pid, boot };
out:
	spin_unlock_irqrestore(&rz_tracked_lock, flags);
}

static bool rz_untrack(pid_t pid, u64 boot) {
	unsigned long flags;
	bool rm = false;
	int i;

	spin_lock_irqsave(&rz_tracked_lock, flags);
	for (i = 0; i < RZ_LIFE_MAX_TRACKED; i++) {
		if (rz_tracked[i].pid == pid && (!boot || rz_tracked[i].boot == boot)) {
			rz_tracked[i] = (struct rz_tracked){ 0, 0 };
			rm = true;
			break;
		}
	}
	spin_unlock_irqrestore(&rz_tracked_lock, flags);
	return rm;
}

static inline bool is_stub_zygote(const char *c) {
	return (c[0] == 's' || c[1] == 's' || c[2] == 's' || c[3] == 's' || c[4] == 's') &&
	       strstr(c, "stub_zygote");
}

static bool is_zygote_exec(struct task_struct *t, const char *f) {
	size_t len;

	if (!f || (len = strlen(f)) < 10) return false;
	if (!strcmp(f, "/system/bin/zygote") || !strcmp(f, "/system/bin/zygote64")) return true;
	if (len >= 23 && !memcmp(f, "/system/bin/app_process", 23)) {
		struct task_struct *p;
		bool sp = false;

		rcu_read_lock();
		if ((p = rcu_dereference(t->real_parent))) sp = p->tgid == 1 || is_stub_zygote(p->comm);
		rcu_read_unlock();
		if (sp) return true;
	}
	if (len == 32 && !memcmp(f, "/system_ext/bin/tango_translator", 32)) return true;
	return memchr(f, '_', len) && (strstr(f, "stub_zygote") || strstr(f, "app_zygote"));
}

static void rz_emit(u16 type, struct task_struct *task, struct task_struct *par,
		    u32 old_pid, const char *fname) {
	struct rz_lifecycle_event *s;
	u32 uid = 0, gid = 0;
	u64 ts = ktime_get_ns();
	unsigned long flags;
	bool empty;

	if (type != RZ_LIFECYCLE_EVENT_EXIT) {
		const struct cred *cred;

		rcu_read_lock();
		if ((cred = __task_cred(task))) {
			uid = __kuid_val(cred->uid);
			gid = __kgid_val(cred->gid);
		}
		rcu_read_unlock();
	}

	spin_lock_irqsave(&rz_ring_lock, flags);
	if (!rz_ring) { spin_unlock_irqrestore(&rz_ring_lock, flags); return; }
	if (rz_count == RZ_LIFE_MAX_EVENTS) {
		rz_tail = (rz_tail + 1) % RZ_LIFE_MAX_EVENTS;
		WRITE_ONCE(rz_count, rz_count - 1);
		atomic64_inc(&rz_dropped);
	}
	s = &rz_ring[rz_head];
	s->magic = RZ_LIFECYCLE_ABI_MAGIC; s->version = RZ_LIFECYCLE_ABI_VERSION;
	s->type = type; s->seq = ++rz_seq; s->reserved = 0; s->ts_ns = ts;
	s->start_boottime = task->start_boottime;
	s->pid = task->pid; s->tgid = task->tgid; s->ppid = par ? par->tgid : 0;
	s->old_pid = old_pid; s->uid = uid; s->gid = gid;
	memcpy(s->comm, task->comm, TASK_COMM_LEN);
	s->comm[RZ_LIFECYCLE_COMM_LEN - 1] = '\0';
	if (par) {
		memcpy(s->parent_comm, par->comm, TASK_COMM_LEN);
		s->parent_comm[RZ_LIFECYCLE_COMM_LEN - 1] = '\0';
	} else if (s->parent_comm[0]) {
		memset(s->parent_comm, 0, sizeof(s->parent_comm));
	}
	if (fname) {
		if (s->filename[0]) memset(s->filename, 0, sizeof(s->filename));
		strscpy(s->filename, fname, sizeof(s->filename));
	} else if (s->filename[0]) {
		memset(s->filename, 0, sizeof(s->filename));
	}
	empty = !rz_count;
	rz_head = (rz_head + 1) % RZ_LIFE_MAX_EVENTS;
	WRITE_ONCE(rz_count, rz_count + 1);
	spin_unlock_irqrestore(&rz_ring_lock, flags);
	if (empty) wake_up_interruptible(&rz_wait);
}

static void rz_on_fork(void *d, struct task_struct *par, struct task_struct *child) {
	bool m;

	if (!READ_ONCE(rz_lifecycle_enabled) || child->pid != child->tgid) return;
	m = par->tgid == 1 || is_stub_zygote(par->comm);
	if (!m && READ_ONCE(rz_track_zygote_forks)) {
		unsigned long flags;
		int i;

		spin_lock_irqsave(&rz_tracked_lock, flags);
		for (i = 0; i < RZ_LIFE_MAX_TRACKED; i++)
			if (rz_tracked[i].pid == par->pid &&
			    (!par->start_boottime || !rz_tracked[i].boot || rz_tracked[i].boot == par->start_boottime)) {
				m = true; break;
			}
		spin_unlock_irqrestore(&rz_tracked_lock, flags);
	}
	if (!m) return;
	rz_emit(RZ_LIFECYCLE_EVENT_FORK, child, par, 0, NULL);
	atomic64_inc(&rz_fork_ev);
}

static void rz_on_exec(void *d, struct task_struct *t, pid_t old_pid, struct linux_binprm *bprm) {
	const char *f = bprm ? bprm->filename : NULL;

	if (!READ_ONCE(rz_lifecycle_enabled) || !is_zygote_exec(t, f)) return;
	rz_track(t->pid, t->start_boottime);
	rz_emit(RZ_LIFECYCLE_EVENT_EXEC, t, NULL, (u32)old_pid, f);
	atomic64_inc(&rz_exec_ev);
}

static void rz_on_exit(void *d, struct task_struct *t) {
	if (!t || t->pid != t->tgid) return;
	rz_fd_hide_on_exit(t);
	if (!READ_ONCE(rz_lifecycle_enabled) || !rz_untrack(t->pid, t->start_boottime) ||
	    !READ_ONCE(rz_emit_exit))
		return;
	rz_emit(RZ_LIFECYCLE_EVENT_EXIT, t, NULL, 0, NULL);
	atomic64_inc(&rz_exit_ev);
}

static int reg_tp(struct tracepoint **slot, const char *name, void *probe) {
	char sym[128];
	struct tracepoint *tp;
	int ret;

	scnprintf(sym, sizeof(sym), "__tracepoint_%s", name);
	if (!(tp = (struct tracepoint *)rz_kallsyms_lookup(sym))) return -ENOENT;
	if (!(ret = tracepoint_probe_register(tp, probe, NULL))) *slot = tp;
	return ret;
}

static int unreg_tp(struct tracepoint **slot, void *probe) {
	int ret;

	if (!*slot) return 0;
	if ((ret = tracepoint_probe_unregister(*slot, probe, NULL))) { WRITE_ONCE(rz_reboot_req, true); return ret; }
	*slot = NULL;
	return 0;
}

static int ev_release(struct inode *in, struct file *f) {
	atomic_set(&rz_reader_open, 0);
	rz_module_put();
	return 0;
}

static ssize_t ev_read(struct file *file, char __user *buf, size_t len, loff_t *off) {
	struct rz_lifecycle_event single, *batch;
	size_t wanted = min_t(size_t, len / sizeof(single), RZ_LIFE_READ_BATCH);
	unsigned int copied = 0;
	unsigned long flags;
	ssize_t ret;

	if (!wanted) return -EINVAL;
	batch = wanted == 1 ? &single : kmalloc_array(wanted, sizeof(*batch), GFP_KERNEL);
	if (!batch) return -ENOMEM;

	for (;;) {
		if (!READ_ONCE(rz_count)) {
			if (file->f_flags & O_NONBLOCK) { ret = -EAGAIN; goto out; }
			if (wait_event_interruptible(rz_wait, READ_ONCE(rz_count) != 0)) { ret = -ERESTARTSYS; goto out; }
		}
		spin_lock_irqsave(&rz_ring_lock, flags);
		while (rz_ring && copied < wanted && rz_count) {
			batch[copied++] = rz_ring[rz_tail];
			rz_tail = (rz_tail + 1) % RZ_LIFE_MAX_EVENTS;
			WRITE_ONCE(rz_count, rz_count - 1);
		}
		spin_unlock_irqrestore(&rz_ring_lock, flags);
		if (copied) break;
		if (file->f_flags & O_NONBLOCK) { ret = -EAGAIN; goto out; }
	}
	ret = copy_to_user(buf, batch, copied * sizeof(*batch)) ? -EFAULT : (ssize_t)(copied * sizeof(*batch));
out:
	if (batch != &single) kfree(batch);
	return ret;
}

static __poll_t ev_poll(struct file *f, poll_table *w) {
	poll_wait(f, &rz_wait, w);
	return READ_ONCE(rz_count) ? (EPOLLIN | EPOLLRDNORM) : 0;
}

static const struct file_operations rz_ev_fops = {
	.read = ev_read, .llseek = no_llseek, .poll = ev_poll, .release = ev_release,
};

int rz_lifecycle_open_fd(void) {
	int fd;

	if (!READ_ONCE(rz_lifecycle_active)) return -ENODEV;
	if (atomic_cmpxchg(&rz_reader_open, 0, 1) != 0) return -EBUSY;
	if (!rz_module_get()) { atomic_set(&rz_reader_open, 0); return -ENODEV; }
	fd = rz_compat_anon_inode_getfd("[eventpoll]", &rz_ev_fops, NULL, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) { atomic_set(&rz_reader_open, 0); rz_module_put(); }
	return fd;
}

int rz_lifecycle_handle_cmd(char *cmd) {
	pid_t pid;

	if (!strcmp(cmd, "on")) WRITE_ONCE(rz_lifecycle_enabled, true);
	else if (!strcmp(cmd, "off")) WRITE_ONCE(rz_lifecycle_enabled, false);
	else if (!strcmp(cmd, "emit_exit=1")) WRITE_ONCE(rz_emit_exit, true);
	else if (!strcmp(cmd, "emit_exit=0")) WRITE_ONCE(rz_emit_exit, false);
	else if (!strcmp(cmd, "clear")) {
		unsigned long f;

		spin_lock_irqsave(&rz_ring_lock, f);
		rz_head = rz_tail = 0; WRITE_ONCE(rz_count, 0);
		spin_unlock_irqrestore(&rz_ring_lock, f);
	} else if (sscanf(cmd, "track %d", &pid) == 1) {
		struct task_struct *t;
		u64 boot = 0;
		bool lead = false;

		if (pid <= 1) return -EINVAL;
		rcu_read_lock();
		if ((t = pid_task(find_vpid(pid), PIDTYPE_PID)) && (lead = (t->pid == t->tgid)))
			boot = t->start_boottime;
		rcu_read_unlock();
		if (!t) return -ESRCH;
		if (!lead) return -EINVAL;
		if (boot) rz_track(pid, boot);
	} else if (sscanf(cmd, "untrack %d", &pid) == 1) {
		if (pid <= 0) return -EINVAL;
		rz_untrack(pid, 0);
	} else return -EINVAL;
	return 0;
}

int rz_lifecycle_format_status(struct rz_strbuf *sb) {
	unsigned int i, tot = 0;
	unsigned long flags;

	if (!READ_ONCE(rz_lifecycle_active)) return -ENODEV;
	spin_lock_irqsave(&rz_tracked_lock, flags);
	for (i = 0; i < RZ_LIFE_MAX_TRACKED; i++) if (rz_tracked[i].pid) tot++;
	spin_unlock_irqrestore(&rz_tracked_lock, flags);
	rz_sb_printf(sb,
		     "state=loaded\nenabled=%u\nreboot_required=%u\nreader_open=%d\n"
		     "exit_hook=%s\nfork_events=%llu\nexec_events=%llu\nexit_events=%llu\n"
		     "dropped=%llu\ntrack_dropped=%llu\npending=%u\ntracked=%u\nabi=1\n",
		     READ_ONCE(rz_lifecycle_enabled) ? 1 : 0, READ_ONCE(rz_reboot_req) ? 1 : 0,
		     atomic_read(&rz_reader_open),
		     rz_exit_is_exit ? "sched_process_exit" : (rz_exit_tp ? "sched_process_free" : "none"),
		     atomic64_read(&rz_fork_ev), atomic64_read(&rz_exec_ev), atomic64_read(&rz_exit_ev),
		     atomic64_read(&rz_dropped), atomic64_read(&rz_trk_dropped), READ_ONCE(rz_count), tot);
	return 0;
}

int rz_lifecycle_init(void) {
	int ret;

	if (rz_lifecycle_active) return 0;
	if ((ret = rz_compat_init_mask(RZ_SYM_ANON_FD | RZ_SYM_TP_SRCU))) return ret;
	if (!(rz_ring = kvcalloc(RZ_LIFE_MAX_EVENTS, sizeof(*rz_ring), GFP_KERNEL))) return -ENOMEM;
	rz_head = rz_tail = 0; WRITE_ONCE(rz_count, 0);
	if ((ret = reg_tp(&rz_fork_tp, "sched_process_fork", rz_on_fork))) goto err_ring;
	if ((ret = reg_tp(&rz_exec_tp, "sched_process_exec", rz_on_exec))) goto err_fork;
	rz_exit_is_exit = (reg_tp(&rz_exit_tp, "sched_process_exit", rz_on_exit) == 0);
	if (!rz_exit_is_exit) reg_tp(&rz_exit_tp, "sched_process_free", rz_on_exit);
	rz_lifecycle_active = true;
	return 0;
err_fork:
	unreg_tp(&rz_fork_tp, rz_on_fork);
	rz_compat_tracepoint_synchronize_unregister();
err_ring:
	kvfree(rz_ring); rz_ring = NULL;
	return ret;
}

void rz_lifecycle_exit(void) {
	unsigned long flags;
	struct rz_lifecycle_event *ring;
	bool fail = false;

	if (!rz_lifecycle_active) return;
	fail |= unreg_tp(&rz_exit_tp, rz_on_exit) != 0;
	fail |= unreg_tp(&rz_exec_tp, rz_on_exec) != 0;
	fail |= unreg_tp(&rz_fork_tp, rz_on_fork) != 0;
	rz_compat_tracepoint_synchronize_unregister();
	if (fail) { WRITE_ONCE(rz_lifecycle_enabled, false); rz_lifecycle_active = false; return; }
	spin_lock_irqsave(&rz_ring_lock, flags);
	ring = rz_ring; rz_ring = NULL; rz_head = rz_tail = 0; WRITE_ONCE(rz_count, 0);
	spin_unlock_irqrestore(&rz_ring_lock, flags);
	kvfree(ring);
	rz_exit_is_exit = false;
	rz_lifecycle_active = false;
}
