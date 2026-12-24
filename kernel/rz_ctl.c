// SPDX-License-Identifier: GPL-2.0
/* One-time prctl handshake -> persistent anon_inode ioctl control plane. */

#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "include/rezygisk_ctl_uapi.h"
#include "rz_kernel.h"

#define RZ_CTL_MAX_STATUS_BUF 4096u
#define RZ_CTL_MAX_CMD_BUF    320u

struct rz_ctl_tw { struct callback_head work; struct rz_ctl_handshake __user *uhs; };

static atomic_t rz_ctl_inflight = ATOMIC_INIT(0), rz_ctl_open_fds = ATOMIC_INIT(0);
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

static int prctl_pre(struct kprobe *p, struct pt_regs *regs);
static struct kprobe rz_prctl_kp = {
#if defined(__aarch64__)
	.symbol_name = "__arm64_sys_prctl",
#else
	.symbol_name = "security_task_prctl",
#endif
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

/*
 * Session-scoped crash recovery: LOCKDOWN disarms the prctl kprobe while any
 * control fd is open; if all holders (monitor/zygiskd) exit and open_fds drops
 * to 0, rearm so a restarted monitor can re-establish the control channel.
 */
static void rearm_work_fn(struct work_struct *w) {
	if (READ_ONCE(rz_ctl_stopping)) return;
	mutex_lock(&rz_ctl_probe_lock);
	if (!READ_ONCE(rz_ctl_stopping) && !atomic_read(&rz_ctl_open_fds) && !rz_ctl_probe_armed)
		arm_probe_locked();
	mutex_unlock(&rz_ctl_probe_lock);
}

static int ctl_release(struct inode *in, struct file *f) {
	if (atomic_dec_and_test(&rz_ctl_open_fds) && !READ_ONCE(rz_ctl_stopping))
		schedule_work(&rz_ctl_rearm_work);
	rz_module_put();
	return 0;
}

static int copy_in(const struct rz_ctl_req *r, void *dst, size_t sz) {
	if (!r->buf_ptr || r->buf_len != sz) return -EINVAL;
	return copy_from_user(dst, (const void __user *)(uintptr_t)r->buf_ptr, sz) ? -EFAULT : 0;
}

static long ctl_ioctl(struct file *file, unsigned int cmd, unsigned long arg) {
	struct rz_ctl_req req;
	int ret;

	if (READ_ONCE(rz_ctl_stopping)) return -ENODEV;
	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID)) return -EPERM;
	if (cmd == RZ_CTL_IOCTL_LOCKDOWN) {
		/* Disarm prctl handshake kprobe for the active control session. */
		mutex_lock(&rz_ctl_probe_lock); disarm_probe_locked(); mutex_unlock(&rz_ctl_probe_lock);
		return 0;
	}
	if (!arg) return -EINVAL;
	if (copy_from_user(&req, (const void __user *)arg, sizeof(req))) return -EFAULT;
	if (req.magic != RZ_CTL_MAGIC || req.version != RZ_CTL_ABI_VERSION) return -EINVAL;
	req.result = 0; req.out_len = 0;

	switch (cmd) {
	case RZ_CTL_IOCTL_PING:
		req.result = (s64)rz_feature_caps(); ret = 0; break;
	case RZ_CTL_IOCTL_OPEN_LIFECYCLE:
		ret = rz_lifecycle_open_fd();
		if (ret >= 0) { req.result = ret; ret = 0; }
		break;
	case RZ_CTL_IOCTL_READ_STATUS: {
		struct rz_strbuf sb = { NULL, RZ_CTL_MAX_STATUS_BUF, 0 };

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

		if (!req.buf_ptr || !req.buf_len || req.buf_len >= sizeof(kbuf) ||
		    req.target >= ARRAY_SIZE(rz_cmd_fns)) { ret = -EINVAL; break; }
		if (copy_from_user(kbuf, (const void __user *)(uintptr_t)req.buf_ptr, req.buf_len)) {
			ret = -EFAULT; break;
		}
		kbuf[req.buf_len] = '\0';
		ret = rz_cmd_fns[req.target](strim(kbuf));
		break;
	}
	case RZ_CTL_IOCTL_INJECT_ARM: {
		struct rz_inject_req *ir = kmalloc(sizeof(*ir), GFP_KERNEL);

		if (!ir) { ret = -ENOMEM; break; }
		if (!(ret = copy_in(&req, ir, sizeof(*ir)))) {
			ir->lib_path[sizeof(ir->lib_path) - 1] = '\0';
			ir->tmp_path[sizeof(ir->tmp_path) - 1] = '\0';
			ret = rz_inject_arm(ir);
			if (!ret && copy_to_user((void __user *)(uintptr_t)req.buf_ptr, ir, sizeof(*ir)))
				ret = -EFAULT;
		}
		kfree(ir);
		break;
	}
	case RZ_CTL_IOCTL_P2_READ: {
		struct rz_p2_read_req pr;

		ret = copy_in(&req, &pr, sizeof(pr));
		if (!ret) ret = rz_inject_p2_read(&pr);
		break;
	}
	case RZ_CTL_IOCTL_INJECT_UNMAP: {
		struct rz_inject_unmap_req ur;

		ret = copy_in(&req, &ur, sizeof(ur));
		if (!ret) ret = rz_inject_unmap(&ur);
		break;
	}
	default:
		ret = -ENOTTY; break;
	}
	req.status = ret;
	if (copy_to_user((void __user *)arg, &req, sizeof(req))) return -EFAULT;
	return ret < 0 ? ret : 0;
}

static const struct file_operations rz_ctl_fops = {
	.llseek = no_llseek, .unlocked_ioctl = ctl_ioctl, .release = ctl_release,
};

static void handshake_tw(struct callback_head *w) {
	struct rz_ctl_tw *tw = container_of(w, struct rz_ctl_tw, work);
	struct rz_ctl_handshake hs;
	int fd = -1;

	if (READ_ONCE(rz_ctl_stopping) || copy_from_user(&hs, tw->uhs, sizeof(hs))) goto out;
	hs.fd = -1; hs.caps = 0;
	if (hs.magic != RZ_CTL_MAGIC || hs.version != RZ_CTL_ABI_VERSION) hs.status = -EINVAL;
	else if (!rz_module_get()) hs.status = -ENODEV;
	else {
		fd = rz_compat_anon_inode_getfd("[eventpoll]", &rz_ctl_fops, NULL, O_RDWR | O_CLOEXEC);
		if (fd < 0) { rz_module_put(); hs.status = fd; }
		else { atomic_inc(&rz_ctl_open_fds); hs.status = 0; hs.fd = fd; hs.caps = rz_feature_caps(); }
	}
	if (copy_to_user(tw->uhs, &hs, sizeof(hs)) && fd >= 0) rz_compat_close_fd(fd);
out:
	kfree(tw);
	atomic_dec(&rz_ctl_inflight);
	rz_module_put();
}

static int prctl_pre(struct kprobe *p, struct pt_regs *regs) {
#if defined(__aarch64__)
	struct pt_regs *sr = (struct pt_regs *)regs->regs[0];
	struct rz_ctl_tw *tw;

	if (READ_ONCE(rz_ctl_stopping) || !sr ||
	    (int)sr->regs[0] != RZ_CTL_PRCTL_OPTION ||
	    (unsigned long)sr->regs[1] != (unsigned long)RZ_CTL_PRCTL_MAGIC ||
	    !sr->regs[2] || !uid_eq(current_uid(), GLOBAL_ROOT_UID))
		return 0;
	if (!(tw = kzalloc(sizeof(*tw), GFP_ATOMIC))) return 0;
	if (!rz_module_get()) { kfree(tw); return 0; }
	tw->uhs = (struct rz_ctl_handshake __user *)sr->regs[2];
	init_task_work(&tw->work, handshake_tw);
	atomic_inc(&rz_ctl_inflight);
	if (rz_compat_task_work_add(current, &tw->work, TWA_RESUME)) {
		atomic_dec(&rz_ctl_inflight); rz_module_put(); kfree(tw);
	}
#endif
	return 0;
}

int rz_ctl_init(void) {
	int ret;

	if (rz_ctl_active) return 0;
	if ((ret = rz_compat_init_mask(RZ_SYM_CLOSE_FD | RZ_SYM_TW_ADD))) return ret;
	INIT_WORK(&rz_ctl_rearm_work, rearm_work_fn);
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
