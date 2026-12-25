// SPDX-License-Identifier: GPL-2.0
/* One-time prctl handshake -> persistent anon_inode ioctl control plane. */

#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kdev_t.h>
#include <linux/kprobes.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "include/rezygisk_ctl_uapi.h"
#include "rz_kernel.h"

#define RZ_CTL_MAX_STATUS_BUF 4096u
#define RZ_CTL_MAX_CMD_BUF    320u
#define RZ_CTL_MAX_INFLIGHT   4
#define RZ_TRAMP_UNMAP_LEN    (2UL * PAGE_SIZE)

enum rz_ctl_pin {
	RZ_PIN_TGID = 1, /* Master / privileged FD: only creating tgid may ioctl */
	RZ_PIN_EXE  = 2, /* CLI FD: only exact creating executable (i_ino, s_dev) */
	RZ_PIN_DIR  = 3, /* Daemon / tracer FD: only binaries in creator's dir */
};

struct rz_ctl_ctx {
	u32 perms;
	u8  pin_mode;
	struct pid *owner_tgid;
	dev_t owner_dev;
	unsigned long owner_ino;
	unsigned long owner_dir_ino;
};

struct rz_ctl_tw { struct callback_head work; struct rz_ctl_handshake __user *uhs; };

static u64 rz_ctl_tok0, rz_ctl_tok1, rz_ctl_exe_dev;
static unsigned long rz_ctl_exe_ino;
static bool rz_ctl_allow_rearm;

module_param_named(ctl_tok0, rz_ctl_tok0, ullong, 0000);
module_param_named(ctl_tok1, rz_ctl_tok1, ullong, 0000);
module_param_named(ctl_ino,  rz_ctl_exe_ino, ulong, 0000);
module_param_named(ctl_dev,  rz_ctl_exe_dev, ullong, 0000);
module_param_named(ctl_rearm, rz_ctl_allow_rearm, bool, 0000);

static atomic_t rz_ctl_inflight = ATOMIC_INIT(0);
static atomic_t rz_ctl_open_fds = ATOMIC_INIT(0);
static atomic_t rz_ctl_claimed  = ATOMIC_INIT(0);
static bool rz_ctl_active, rz_ctl_stopping, rz_ctl_probe_armed;
static DEFINE_MUTEX(rz_ctl_probe_lock);
static struct work_struct rz_ctl_rearm_work;

static int (*const rz_status_fns[])(struct rz_strbuf *) = {
	[RZ_CTL_TARGET_LIFECYCLE] = rz_lifecycle_format_status,
	[RZ_CTL_TARGET_MNT_GUARD] = rz_mnt_guard_format_status,
	[RZ_CTL_TARGET_FD_HIDE]   = rz_fd_hide_format_status,
	[RZ_CTL_TARGET_INJECT]    = rz_inject_format_status,
	[RZ_CTL_TARGET_UID_HIDE]  = rz_uid_hide_format_status,
};
static int (*const rz_cmd_fns[])(char *) = {
	[RZ_CTL_TARGET_LIFECYCLE] = rz_lifecycle_handle_cmd,
	[RZ_CTL_TARGET_MNT_GUARD] = rz_mnt_guard_handle_cmd,
	[RZ_CTL_TARGET_FD_HIDE]   = rz_fd_hide_handle_cmd,
	[RZ_CTL_TARGET_INJECT]    = rz_inject_handle_cmd,
	[RZ_CTL_TARGET_UID_HIDE]  = rz_uid_hide_handle_cmd,
};

#if defined(__aarch64__)
static int prctl_pre(struct kprobe *p, struct pt_regs *regs);
static struct kprobe rz_prctl_kp = {
	.symbol_name = "__arm64_sys_prctl",
	.pre_handler = prctl_pre,
};

static int arm_probe_locked(void) {
	int ret;

	if (rz_ctl_probe_armed) return 0;
	rz_prctl_kp.addr = NULL; rz_prctl_kp.flags = 0;
	if (!(ret = register_kprobe(&rz_prctl_kp))) rz_ctl_probe_armed = true;
	return ret;
}

static void disarm_probe_locked(void) {
	if (!rz_ctl_probe_armed) return;
	unregister_kprobe(&rz_prctl_kp);
	rz_ctl_probe_armed = false;
}
#else
static int arm_probe_locked(void) { return -EOPNOTSUPP; }
static void disarm_probe_locked(void) {}
#endif

static bool capture_current_exe(dev_t *out_dev, unsigned long *out_ino,
				unsigned long *out_dir_ino) {
	bool ok = false;

	*out_dev = 0; *out_ino = 0; *out_dir_ino = 0;
	if (!current->mm) return false;
	rcu_read_lock();
	{
		struct file *ef = rcu_dereference(current->mm->exe_file);

		if (ef) {
			struct inode *in = file_inode(ef);
			struct dentry *par = READ_ONCE(ef->f_path.dentry->d_parent);
			struct inode *pin = par ? READ_ONCE(par->d_inode) : NULL;

			if (in && in->i_sb) {
				*out_dev = in->i_sb->s_dev;
				*out_ino = in->i_ino;
				*out_dir_ino = pin ? pin->i_ino : 0;
				ok = true;
			}
		}
	}
	rcu_read_unlock();
	return ok;
}

static struct rz_ctl_ctx *alloc_ctl_ctx(u32 perms, u8 pin_mode) {
	struct rz_ctl_ctx *ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);

	if (!ctx) return NULL;
	ctx->perms = perms;
	ctx->pin_mode = pin_mode;
	rcu_read_lock();
	ctx->owner_tgid = get_pid(task_tgid(current));
	rcu_read_unlock();
	capture_current_exe(&ctx->owner_dev, &ctx->owner_ino, &ctx->owner_dir_ino);
	return ctx;
}

static void free_ctl_ctx(struct rz_ctl_ctx *ctx) {
	if (!ctx) return;
	if (ctx->owner_tgid) put_pid(ctx->owner_tgid);
	kfree(ctx);
}

static bool ctx_caller_allowed(const struct rz_ctl_ctx *ctx) {
	dev_t dev = 0;
	unsigned long ino = 0, dir_ino = 0;
	bool same_tgid = false;

	if (!ctx) return false;
	if (ctx->pin_mode == RZ_PIN_TGID) {
		rcu_read_lock();
		same_tgid = (ctx->owner_tgid && task_tgid(current) == ctx->owner_tgid);
		rcu_read_unlock();
		if (!same_tgid) return false;
		if (!ctx->owner_ino) return true;
		return capture_current_exe(&dev, &ino, &dir_ino) &&
		       dev == ctx->owner_dev && ino == ctx->owner_ino;
	}
	if (!capture_current_exe(&dev, &ino, &dir_ino)) return false;
	if (ctx->pin_mode == RZ_PIN_EXE)
		return ctx->owner_ino != 0 && dev == ctx->owner_dev && ino == ctx->owner_ino;
	if (ctx->pin_mode == RZ_PIN_DIR)
		return ctx->owner_dir_ino != 0 && dev == ctx->owner_dev && dir_ino == ctx->owner_dir_ino;
	return false;
}

static u8 dup_pin_mode(u32 child_perms) {
	if (child_perms & (RZ_PERM_LOCKDOWN | RZ_PERM_DUP | RZ_PERM_LIFECYCLE))
		return RZ_PIN_TGID;
	if (child_perms & RZ_PERM_CMD_UID)
		return RZ_PIN_EXE;
	return RZ_PIN_DIR;
}

/*
 * Optional crash recovery (ctl_rearm=1): LOCKDOWN disarms the prctl kprobe
 * while any control fd is open; once all holders exit and open_fds drops to 0,
 * clear the claim flag and rearm so a restarted monitor can re-authenticate
 * using the same token + executable binding. Default ctl_rearm=0 makes
 * LOCKDOWN an irreversible one-way gate.
 */
static void rearm_work_fn(struct work_struct *w) {
	if (!READ_ONCE(rz_ctl_allow_rearm) || READ_ONCE(rz_ctl_stopping)) return;
	mutex_lock(&rz_ctl_probe_lock);
	if (READ_ONCE(rz_ctl_allow_rearm) && !READ_ONCE(rz_ctl_stopping) &&
	    !atomic_read(&rz_ctl_open_fds) && !rz_ctl_probe_armed) {
		atomic_set(&rz_ctl_claimed, 0);
		arm_probe_locked();
	}
	mutex_unlock(&rz_ctl_probe_lock);
}

static int ctl_release(struct inode *in, struct file *f) {
	free_ctl_ctx(f->private_data);
	f->private_data = NULL;
	if (atomic_dec_and_test(&rz_ctl_open_fds) &&
	    READ_ONCE(rz_ctl_allow_rearm) &&
	    !READ_ONCE(rz_ctl_stopping))
		schedule_work(&rz_ctl_rearm_work);
	rz_module_put();
	return 0;
}

static int copy_in(const struct rz_ctl_req *r, void *dst, size_t sz) {
	if (!r->buf_ptr || r->buf_len != sz) return -EINVAL;
	return copy_from_user(dst, (const void __user *)(uintptr_t)r->buf_ptr, sz) ? -EFAULT : 0;
}

static u32 target_write_perm(u32 target) {
	switch (target) {
	case RZ_CTL_TARGET_MNT_GUARD: return RZ_PERM_CMD_MNT;
	case RZ_CTL_TARGET_FD_HIDE:   return RZ_PERM_CMD_FD;
	case RZ_CTL_TARGET_UID_HIDE:  return RZ_PERM_CMD_UID;
	default:                      return RZ_PERM_CMD_OTHER;
	}
}

static const struct file_operations rz_ctl_fops;

static long ctl_ioctl(struct file *file, unsigned int cmd, unsigned long arg) {
	const struct rz_ctl_ctx *ctx = file->private_data;
	u32 perms = ctx ? ctx->perms : 0;
	struct rz_ctl_req req;
	int ret, new_fd = -1;

	if (READ_ONCE(rz_ctl_stopping)) return -ENODEV;
	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID) || !capable(CAP_SYS_ADMIN) ||
	    !ctx_caller_allowed(ctx))
		return -EPERM;
	if (cmd == RZ_CTL_IOCTL_LOCKDOWN) {
		if (!(perms & RZ_PERM_LOCKDOWN)) return -EPERM;
		/* Disarm prctl handshake kprobe for the active control session. */
		mutex_lock(&rz_ctl_probe_lock);
		disarm_probe_locked();
		if (!READ_ONCE(rz_ctl_allow_rearm)) {
			WRITE_ONCE(rz_ctl_tok0, 0);
			WRITE_ONCE(rz_ctl_tok1, 0);
		}
		mutex_unlock(&rz_ctl_probe_lock);
		return 0;
	}
	if (!arg) return -EINVAL;
	if (copy_from_user(&req, (const void __user *)arg, sizeof(req))) return -EFAULT;
	if (req.magic != RZ_CTL_MAGIC || req.version != RZ_CTL_ABI_VERSION) return -EINVAL;
	req.result = 0; req.out_len = 0;

	switch (cmd) {
	case RZ_CTL_IOCTL_PING:
		if (!(perms & RZ_PERM_PING)) { ret = -EPERM; break; }
		req.result = (s64)rz_feature_caps(); ret = 0; break;
	case RZ_CTL_IOCTL_OPEN_LIFECYCLE:
		if (!(perms & RZ_PERM_LIFECYCLE)) { ret = -EPERM; break; }
		ret = rz_lifecycle_open_fd();
		if (ret >= 0) { new_fd = ret; req.result = ret; ret = 0; }
		break;
	case RZ_CTL_IOCTL_READ_STATUS: {
		struct rz_strbuf sb = { NULL, RZ_CTL_MAX_STATUS_BUF, 0 };

		if (!(perms & RZ_PERM_STATUS)) { ret = -EPERM; break; }
		if (!req.buf_ptr || !req.buf_len || req.target >= ARRAY_SIZE(rz_status_fns)) { ret = -EINVAL; break; }
		if (!(sb.buf = kmalloc(sb.size, GFP_KERNEL))) { ret = -ENOMEM; break; }
		sb.buf[0] = '\0';
		if (!(ret = rz_status_fns[req.target](&sb))) {
			u32 n = (u32)min_t(size_t, sb.len, req.buf_len);

			if (n && copy_to_user((void __user *)(uintptr_t)req.buf_ptr, sb.buf, n)) ret = -EFAULT;
			else { req.out_len = n; req.result = (s64)sb.len; }
		}
		kfree(sb.buf);
		break;
	}
	case RZ_CTL_IOCTL_WRITE_CMD: {
		char kbuf[RZ_CTL_MAX_CMD_BUF];

		if (req.target >= ARRAY_SIZE(rz_cmd_fns)) { ret = -EINVAL; break; }
		if (!(perms & target_write_perm(req.target))) { ret = -EPERM; break; }
		if (!req.buf_ptr || !req.buf_len || req.buf_len >= sizeof(kbuf)) { ret = -EINVAL; break; }
		if (copy_from_user(kbuf, (const void __user *)(uintptr_t)req.buf_ptr, req.buf_len)) {
			ret = -EFAULT; break;
		}
		kbuf[req.buf_len] = '\0';
		ret = rz_cmd_fns[req.target](strim(kbuf));
		break;
	}
	case RZ_CTL_IOCTL_INJECT_ARM: {
		struct rz_inject_req *ir;

		if (!(perms & RZ_PERM_INJECT)) { ret = -EPERM; break; }
		ir = kmalloc(sizeof(*ir), GFP_KERNEL);
		if (!ir) { ret = -ENOMEM; break; }
		if (!(ret = copy_in(&req, ir, sizeof(*ir)))) {
			/* Probe user buffer writability before arming target process. */
			if (copy_to_user((void __user *)(uintptr_t)req.buf_ptr, ir, sizeof(*ir))) {
				ret = -EFAULT;
			} else {
				ir->lib_path[sizeof(ir->lib_path) - 1] = '\0';
				ir->tmp_path[sizeof(ir->tmp_path) - 1] = '\0';
				ret = rz_inject_arm(ir);
				if (!ret && copy_to_user((void __user *)(uintptr_t)req.buf_ptr, ir, sizeof(*ir))) {
					/* Concurrent unmap/mprotect race: reclaim trampoline mapping. */
					if (ir->state_va) {
						struct rz_inject_unmap_req ur = {
							.pid = ir->pid,
							.len = (u32)RZ_TRAMP_UNMAP_LEN,
							.expected_start_boottime = ir->expected_start_boottime,
							.remote_va = ir->state_va & PAGE_MASK,
						};
						rz_inject_unmap(&ur);
					}
					ret = -EFAULT;
				}
			}
		}
		kfree(ir);
		break;
	}
	case RZ_CTL_IOCTL_P2_READ: {
		struct rz_p2_read_req pr;

		if (!(perms & RZ_PERM_INJECT)) { ret = -EPERM; break; }
		ret = copy_in(&req, &pr, sizeof(pr));
		if (!ret) ret = rz_inject_p2_read(&pr);
		break;
	}
	case RZ_CTL_IOCTL_INJECT_UNMAP: {
		struct rz_inject_unmap_req ur;

		if (!(perms & RZ_PERM_INJECT)) { ret = -EPERM; break; }
		ret = copy_in(&req, &ur, sizeof(ur));
		if (!ret) ret = rz_inject_unmap(&ur);
		break;
	}
	case RZ_CTL_IOCTL_DUP_RESTRICTED: {
		struct rz_ctl_ctx *cctx;
		u32 child = perms & req.target;

		if (!(perms & RZ_PERM_DUP)) { ret = -EPERM; break; }
		if (!child) { ret = -EINVAL; break; }
		if (!(cctx = alloc_ctl_ctx(child, dup_pin_mode(child)))) { ret = -ENOMEM; break; }
		if (!rz_module_get()) { free_ctl_ctx(cctx); ret = -ENODEV; break; }
		/* Increment before getfd so a racing close() can never drop open_fds early. */
		atomic_inc(&rz_ctl_open_fds);
		new_fd = rz_compat_anon_inode_getfd("[eventpoll]", &rz_ctl_fops,
						    cctx, O_RDWR | O_CLOEXEC);
		if (new_fd < 0) {
			atomic_dec(&rz_ctl_open_fds);
			rz_module_put();
			free_ctl_ctx(cctx);
			ret = new_fd;
			break;
		}
		req.result = new_fd;
		ret = 0;
		break;
	}
	default:
		ret = -ENOTTY; break;
	}
	req.status = ret;
	if (copy_to_user((void __user *)arg, &req, sizeof(req))) {
		if (new_fd >= 0) rz_compat_close_fd(new_fd);
		return -EFAULT;
	}
	return ret < 0 ? ret : 0;
}

static const struct file_operations rz_ctl_fops = {
	.llseek = no_llseek, .unlocked_ioctl = ctl_ioctl, .release = ctl_release,
};

#if defined(__aarch64__)
static bool caller_exe_allowed(void) {
	unsigned long target_ino = READ_ONCE(rz_ctl_exe_ino);
	u64 target_dev = READ_ONCE(rz_ctl_exe_dev);
	dev_t dev = 0;
	unsigned long ino = 0, dir_ino = 0;

	if (!target_ino) return true;
	if (!capture_current_exe(&dev, &ino, &dir_ino)) return false;
	return ino == target_ino &&
	       (!target_dev || dev == huge_decode_dev(target_dev));
}

static void handshake_tw(struct callback_head *w) {
	struct rz_ctl_tw *tw = container_of(w, struct rz_ctl_tw, work);
	struct rz_ctl_handshake hs;
	struct rz_ctl_ctx *mctx = NULL;
	u64 t0, t1, diff;
	int fd = -1;
	bool claimed = false;

	if (READ_ONCE(rz_ctl_stopping) || copy_from_user(&hs, tw->uhs, sizeof(hs)))
		goto silent_out;
	if (!capable(CAP_SYS_ADMIN) || !caller_exe_allowed())
		goto silent_out;
	t0 = READ_ONCE(rz_ctl_tok0);
	t1 = READ_ONCE(rz_ctl_tok1);
	diff = (hs.token[0] ^ t0) | (hs.token[1] ^ t1);
	if ((t0 | t1) && diff != 0)
		goto silent_out;

	hs.token[0] = 0; hs.token[1] = 0;
	hs.fd = -1; hs.caps = 0;
	if (hs.magic != RZ_CTL_MAGIC || hs.version != RZ_CTL_ABI_VERSION) {
		hs.status = -EINVAL;
	} else if (atomic_cmpxchg(&rz_ctl_claimed, 0, 1) != 0) {
		goto silent_out;
	} else {
		claimed = true;
		if (!(mctx = alloc_ctl_ctx(RZ_PERM_ALL, RZ_PIN_TGID))) {
			hs.status = -ENOMEM;
			atomic_set(&rz_ctl_claimed, 0);
			claimed = false;
		} else if (!rz_module_get()) {
			free_ctl_ctx(mctx);
			hs.status = -ENODEV;
			atomic_set(&rz_ctl_claimed, 0);
			claimed = false;
		} else {
			/* Increment before getfd so a racing close() can never drop open_fds early. */
			atomic_inc(&rz_ctl_open_fds);
			fd = rz_compat_anon_inode_getfd("[eventpoll]", &rz_ctl_fops,
							mctx, O_RDWR | O_CLOEXEC);
			if (fd < 0) {
				atomic_dec(&rz_ctl_open_fds);
				rz_module_put();
				free_ctl_ctx(mctx);
				hs.status = fd;
				atomic_set(&rz_ctl_claimed, 0);
				claimed = false;
			} else {
				hs.status = 0;
				hs.fd = fd;
				hs.caps = rz_feature_caps();
			}
		}
	}
	if (copy_to_user(tw->uhs, &hs, sizeof(hs)) && fd >= 0) {
		rz_compat_close_fd(fd);
		if (claimed && !READ_ONCE(rz_ctl_stopping) && !atomic_read(&rz_ctl_open_fds))
			atomic_set(&rz_ctl_claimed, 0);
	}
silent_out:
	kfree(tw);
	atomic_dec(&rz_ctl_inflight);
	rz_module_put();
}

static int prctl_pre(struct kprobe *p, struct pt_regs *regs) {
	struct pt_regs *sr = (struct pt_regs *)regs->regs[0];
	struct rz_ctl_tw *tw;

	if (READ_ONCE(rz_ctl_stopping) || atomic_read(&rz_ctl_claimed) || !sr ||
	    (int)sr->regs[0] != RZ_CTL_PRCTL_OPTION ||
	    (unsigned long)sr->regs[1] != (unsigned long)RZ_CTL_PRCTL_MAGIC ||
	    !sr->regs[2] || !uid_eq(current_uid(), GLOBAL_ROOT_UID))
		return 0;
	if (atomic_inc_return(&rz_ctl_inflight) > RZ_CTL_MAX_INFLIGHT) {
		atomic_dec(&rz_ctl_inflight);
		return 0;
	}
	if (!(tw = kzalloc(sizeof(*tw), GFP_ATOMIC))) {
		atomic_dec(&rz_ctl_inflight);
		return 0;
	}
	if (!rz_module_get()) {
		kfree(tw);
		atomic_dec(&rz_ctl_inflight);
		return 0;
	}
	tw->uhs = (struct rz_ctl_handshake __user *)sr->regs[2];
	init_task_work(&tw->work, handshake_tw);
	if (rz_compat_task_work_add(current, &tw->work, TWA_RESUME)) {
		rz_module_put();
		kfree(tw);
		atomic_dec(&rz_ctl_inflight);
	}
	return 0;
}
#endif

int rz_ctl_init(void) {
	int ret;

	if (rz_ctl_active) return 0;
	if ((ret = rz_compat_init_mask(RZ_SYM_CLOSE_FD | RZ_SYM_TW_ADD))) return ret;
	INIT_WORK(&rz_ctl_rearm_work, rearm_work_fn);
	atomic_set(&rz_ctl_claimed, 0);
	atomic_set(&rz_ctl_open_fds, 0);
	WRITE_ONCE(rz_ctl_stopping, false);
	mutex_lock(&rz_ctl_probe_lock); ret = arm_probe_locked(); mutex_unlock(&rz_ctl_probe_lock);
	if (ret) return ret;
	rz_ctl_active = true;
	return 0;
}

void rz_ctl_exit(void) {
	int retries = 100;

	if (!rz_ctl_active) return;
	WRITE_ONCE(rz_ctl_stopping, true); smp_mb();
	mutex_lock(&rz_ctl_probe_lock); disarm_probe_locked(); mutex_unlock(&rz_ctl_probe_lock);
	cancel_work_sync(&rz_ctl_rearm_work);
	rz_ctl_active = false;
	while (atomic_read(&rz_ctl_inflight) > 0 && retries-- > 0) msleep(10);
}
