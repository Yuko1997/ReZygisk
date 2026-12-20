// SPDX-License-Identifier: GPL-2.0
/*
 * One-time prctl handshake -> persistent anon_inode ioctl control plane.
 *
 * Steady-state operations run synchronously via unlocked_ioctl on the
 * anon_inode FD without any resident syscall kprobe or GFP_ATOMIC task_work.
 */

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/workqueue.h>

#include "include/rezygisk_ctl_uapi.h"
#include "rz_kernel.h"

#define RZ_CTL_MAX_STATUS_BUF 4096u
#define RZ_CTL_MAX_CMD_BUF    320u

typedef int (*rz_ctl_tw_add_fn)(struct task_struct *task,
                                struct callback_head *twork,
                                enum task_work_notify_mode mode);

struct rz_ctl_handshake_work {
    struct callback_head work;
    struct rz_ctl_handshake __user *uhs;
};

static rz_ctl_tw_add_fn rz_ctl_tw_add;
static atomic_t rz_ctl_inflight = ATOMIC_INIT(0);
static atomic_t rz_ctl_open_fds = ATOMIC_INIT(0);
static bool rz_ctl_active;
static bool rz_ctl_stopping;
static bool rz_ctl_probe_armed;
static DEFINE_MUTEX(rz_ctl_probe_lock);
static struct work_struct rz_ctl_rearm_work;

static int __nocfi rz_ctl_call_tw_add(struct task_struct *task,
                                      struct callback_head *twork,
                                      enum task_work_notify_mode mode) {
    return rz_ctl_tw_add(task, twork, mode);
}

static int rz_ctl_dispatch_status(uint32_t target, struct rz_ctl_req *req) {
    char *kbuf;
    struct rz_strbuf sb;
    int ret;

    if (!req->buf_ptr || req->buf_len == 0) return -EINVAL;

    kbuf = kmalloc(RZ_CTL_MAX_STATUS_BUF, GFP_KERNEL);
    if (!kbuf) return -ENOMEM;

    sb.buf = kbuf;
    sb.size = RZ_CTL_MAX_STATUS_BUF;
    sb.len = 0;
    kbuf[0] = '\0';

    switch (target) {
    case RZ_CTL_TARGET_LIFECYCLE:
        ret = rz_lifecycle_format_status(&sb);
        break;
    case RZ_CTL_TARGET_MNT_GUARD:
        ret = rz_mnt_guard_format_status(&sb);
        break;
    case RZ_CTL_TARGET_FD_HIDE:
        ret = rz_fd_hide_format_status(&sb);
        break;
    case RZ_CTL_TARGET_INJECT:
        ret = rz_inject_format_status(&sb);
        break;
    case RZ_CTL_TARGET_UID_HIDE:
        ret = rz_uid_hide_format_status(&sb);
        break;
    default:
        ret = -EINVAL;
        break;
    }

    if (!ret) {
        uint32_t to_copy = (uint32_t)min_t(size_t, sb.len, req->buf_len);

        if (to_copy > 0 &&
            copy_to_user((void __user *)(uintptr_t)req->buf_ptr, kbuf, to_copy)) {
            ret = -EFAULT;
        } else {
            req->out_len = to_copy;
            req->result = (int64_t)sb.len;
        }
    }

    kfree(kbuf);
    return ret;
}

static int rz_ctl_dispatch_cmd(uint32_t target, struct rz_ctl_req *req) {
    char kbuf[RZ_CTL_MAX_CMD_BUF];
    char *cmd;

    if (!req->buf_ptr || req->buf_len == 0 || req->buf_len >= sizeof(kbuf))
        return -EINVAL;

    if (copy_from_user(kbuf, (const void __user *)(uintptr_t)req->buf_ptr,
                       req->buf_len))
        return -EFAULT;
    kbuf[req->buf_len] = '\0';
    cmd = strim(kbuf);

    switch (target) {
    case RZ_CTL_TARGET_LIFECYCLE:
        return rz_lifecycle_handle_cmd(cmd);
    case RZ_CTL_TARGET_MNT_GUARD:
        return rz_mnt_guard_handle_cmd(cmd);
    case RZ_CTL_TARGET_FD_HIDE:
        return rz_fd_hide_handle_cmd(cmd);
    case RZ_CTL_TARGET_INJECT:
        return rz_inject_handle_cmd(cmd);
    case RZ_CTL_TARGET_UID_HIDE:
        return rz_uid_hide_handle_cmd(cmd);
    default:
        return -EINVAL;
    }
}

static int rz_ctl_prctl_pre(struct kprobe *p, struct pt_regs *regs);

static struct kprobe rz_ctl_prctl_probe = {
#if defined(__aarch64__)
    .symbol_name = "__arm64_sys_prctl",
#else
    .symbol_name = "security_task_prctl",
#endif
    .pre_handler = rz_ctl_prctl_pre,
};

static int rz_ctl_arm_probe_locked(void) {
    int ret;

    if (rz_ctl_probe_armed) return 0;
    rz_ctl_prctl_probe.addr = NULL;
    rz_ctl_prctl_probe.flags = 0;
    ret = register_kprobe(&rz_ctl_prctl_probe);
    if (ret) return ret;
    rz_ctl_probe_armed = true;
    return 0;
}

static void rz_ctl_disarm_probe_locked(void) {
    if (!rz_ctl_probe_armed) return;
    unregister_kprobe(&rz_ctl_prctl_probe);
    rz_ctl_probe_armed = false;
}

static void rz_ctl_rearm_work_fn(struct work_struct *work) {
    (void)work;
    if (READ_ONCE(rz_ctl_stopping)) return;

    mutex_lock(&rz_ctl_probe_lock);
    if (!READ_ONCE(rz_ctl_stopping) && atomic_read(&rz_ctl_open_fds) == 0 &&
        !rz_ctl_probe_armed) {
        if (rz_ctl_arm_probe_locked() == 0)
            rz_pr_info("rezygisk_ctl: handshake probe re-armed\n");
    }
    mutex_unlock(&rz_ctl_probe_lock);
}

static int rz_ctl_fd_release(struct inode *inode, struct file *file) {
    (void)inode;
    (void)file;

    /*
     * LOCKDOWN disarms the prctl kprobe while a daemon holds a control FD for
     * zero steady-state probe overhead. When the last control FD closes (e.g.
     * daemon crash/restart), re-arm the handshake probe so it can reconnect.
     */
    if (atomic_dec_and_test(&rz_ctl_open_fds) && !READ_ONCE(rz_ctl_stopping))
        schedule_work(&rz_ctl_rearm_work);

    rz_module_put();
    return 0;
}

static long rz_ctl_fd_ioctl(struct file *file, unsigned int cmd,
                            unsigned long arg) {
    struct rz_ctl_req req;
    int ret;

    (void)file;

    if (READ_ONCE(rz_ctl_stopping)) return -ENODEV;
    if (!uid_eq(current_uid(), GLOBAL_ROOT_UID)) return -EPERM;

    if (cmd == RZ_CTL_IOCTL_LOCKDOWN) {
        /* Disarm prctl kprobe for this session; re-armed when the last FD closes. */
        mutex_lock(&rz_ctl_probe_lock);
        rz_ctl_disarm_probe_locked();
        mutex_unlock(&rz_ctl_probe_lock);
        rz_pr_info("rezygisk_ctl: prctl handshake kprobe locked down\n");
        return 0;
    }

    if (!arg) return -EINVAL;
    if (copy_from_user(&req, (const void __user *)arg, sizeof(req)))
        return -EFAULT;

    if (req.magic != RZ_CTL_MAGIC || req.version != RZ_CTL_ABI_VERSION)
        return -EINVAL;

    req.result = 0;
    req.out_len = 0;

    switch (cmd) {
    case RZ_CTL_IOCTL_PING:
        req.result = (int64_t)rz_feature_caps();
        ret = 0;
        break;
    case RZ_CTL_IOCTL_OPEN_LIFECYCLE:
        ret = rz_lifecycle_open_fd();
        if (ret >= 0) {
            req.result = ret;
            ret = 0;
        }
        break;
    case RZ_CTL_IOCTL_READ_STATUS:
        ret = rz_ctl_dispatch_status(req.target, &req);
        break;
    case RZ_CTL_IOCTL_WRITE_CMD:
        ret = rz_ctl_dispatch_cmd(req.target, &req);
        break;
    case RZ_CTL_IOCTL_INJECT_ARM: {
        struct rz_inject_req *ireq;

        if (!req.buf_ptr || req.buf_len != sizeof(*ireq)) {
            ret = -EINVAL;
            break;
        }
        ireq = kmalloc(sizeof(*ireq), GFP_KERNEL);
        if (!ireq) {
            ret = -ENOMEM;
            break;
        }
        if (copy_from_user(ireq, (const void __user *)(uintptr_t)req.buf_ptr,
                           sizeof(*ireq))) {
            kfree(ireq);
            ret = -EFAULT;
            break;
        }
        ireq->lib_path[sizeof(ireq->lib_path) - 1] = '\0';
        ireq->tmp_path[sizeof(ireq->tmp_path) - 1] = '\0';
        ret = rz_inject_arm(ireq);
        if (ret == 0 &&
            copy_to_user((void __user *)(uintptr_t)req.buf_ptr, ireq,
                         sizeof(*ireq))) {
            ret = -EFAULT;
        }
        kfree(ireq);
        break;
    }
    case RZ_CTL_IOCTL_P2_READ: {
        struct rz_p2_read_req preq;

        if (!req.buf_ptr || req.buf_len != sizeof(preq)) {
            ret = -EINVAL;
            break;
        }
        if (copy_from_user(&preq, (const void __user *)(uintptr_t)req.buf_ptr,
                           sizeof(preq))) {
            ret = -EFAULT;
            break;
        }
        ret = rz_inject_p2_read(&preq);
        break;
    }
    case RZ_CTL_IOCTL_INJECT_UNMAP: {
        struct rz_inject_unmap_req ureq;

        if (!req.buf_ptr || req.buf_len != sizeof(ureq)) {
            ret = -EINVAL;
            break;
        }
        if (copy_from_user(&ureq, (const void __user *)(uintptr_t)req.buf_ptr,
                           sizeof(ureq))) {
            ret = -EFAULT;
            break;
        }
        ret = rz_inject_unmap(&ureq);
        break;
    }
    default:
        ret = -ENOTTY;
        break;
    }

    req.status = ret;
    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;

    return ret < 0 ? ret : 0;
}

static const struct file_operations rz_ctl_fops = {
    .llseek = no_llseek,
    .unlocked_ioctl = rz_ctl_fd_ioctl,
    .release = rz_ctl_fd_release,
};

static void rz_ctl_handshake_task_work(struct callback_head *work) {
    struct rz_ctl_handshake_work *tw =
        container_of(work, struct rz_ctl_handshake_work, work);
    struct rz_ctl_handshake hs;
    int fd = -1;

    if (READ_ONCE(rz_ctl_stopping)) goto out_free;

    if (copy_from_user(&hs, tw->uhs, sizeof(hs))) goto out_free;

    if (hs.magic != RZ_CTL_MAGIC || hs.version != RZ_CTL_ABI_VERSION) {
        hs.status = -EINVAL;
        hs.fd = -1;
        hs.caps = 0;
        goto out_write;
    }

    if (!rz_module_get()) {
        hs.status = -ENODEV;
        hs.fd = -1;
        hs.caps = 0;
        goto out_write;
    }

    fd = rz_compat_anon_inode_getfd("[eventpoll]", &rz_ctl_fops, NULL,
                                    O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        rz_module_put();
        hs.status = fd;
        hs.fd = -1;
        hs.caps = 0;
    } else {
        atomic_inc(&rz_ctl_open_fds);
        hs.status = 0;
        hs.fd = fd;
        hs.caps = rz_feature_caps();
    }

out_write:
    if (copy_to_user(tw->uhs, &hs, sizeof(hs)) && fd >= 0) {
        /* Reclaim the newly installed FD so a failed handshake never leaks it. */
        rz_compat_close_fd(fd);
    }
out_free:
    kfree(tw);
    atomic_dec(&rz_ctl_inflight);
    rz_module_put();
}

static int rz_ctl_prctl_pre(struct kprobe *p, struct pt_regs *regs) {
    int option;
    unsigned long arg2, arg3;
#if defined(__aarch64__)
    struct pt_regs *syscall_regs;
#endif
    struct rz_ctl_handshake_work *tw;

    (void)p;

    if (READ_ONCE(rz_ctl_stopping)) return 0;

#if defined(__aarch64__)
    syscall_regs = (struct pt_regs *)regs->regs[0];
    if (!syscall_regs) return 0;
    option = (int)syscall_regs->regs[0];
    arg2 = (unsigned long)syscall_regs->regs[1];
    arg3 = (unsigned long)syscall_regs->regs[2];
#elif defined(__x86_64__)
    option = (int)regs->di;
    arg2 = (unsigned long)regs->si;
    arg3 = (unsigned long)regs->dx;
#else
    return 0;
#endif

    if (option != RZ_CTL_PRCTL_OPTION ||
        arg2 != (unsigned long)RZ_CTL_PRCTL_MAGIC || !arg3)
        return 0;

    if (!uid_eq(current_uid(), GLOBAL_ROOT_UID))
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) return 0;

    if (!rz_module_get()) {
        kfree(tw);
        return 0;
    }

    tw->uhs = (struct rz_ctl_handshake __user *)arg3;
    init_task_work(&tw->work, rz_ctl_handshake_task_work);
    atomic_inc(&rz_ctl_inflight);

    if (rz_ctl_call_tw_add(current, &tw->work, TWA_RESUME)) {
        atomic_dec(&rz_ctl_inflight);
        rz_module_put();
        kfree(tw);
    }

    return 0;
}

int rz_ctl_init(void) {
    int ret;

    if (rz_ctl_active) return 0;

    ret = rz_compat_ctl_init();
    if (ret) return ret;

    rz_ctl_tw_add = (rz_ctl_tw_add_fn)rz_kallsyms_lookup("task_work_add");
    if (!rz_ctl_tw_add) {
        rz_pr_err("rezygisk_ctl: task_work_add unavailable\n");
        return -ENOENT;
    }

    INIT_WORK(&rz_ctl_rearm_work, rz_ctl_rearm_work_fn);
    WRITE_ONCE(rz_ctl_stopping, false);

    mutex_lock(&rz_ctl_probe_lock);
    ret = rz_ctl_arm_probe_locked();
    mutex_unlock(&rz_ctl_probe_lock);
    if (ret) {
        rz_pr_err("rezygisk_ctl: prctl handshake kprobe failed: %d\n", ret);
        return ret;
    }

    rz_ctl_active = true;
    rz_pr_info("rezygisk_ctl: handshake ready (anon_inode ioctl)\n");
    return 0;
}

void rz_ctl_exit(void) {
    int retries = 100;

    if (!rz_ctl_active) return;

    WRITE_ONCE(rz_ctl_stopping, true);
    smp_mb();

    mutex_lock(&rz_ctl_probe_lock);
    rz_ctl_disarm_probe_locked();
    mutex_unlock(&rz_ctl_probe_lock);

    cancel_work_sync(&rz_ctl_rearm_work);
    rz_ctl_active = false;

    while (atomic_read(&rz_ctl_inflight) > 0 && retries-- > 0)
        msleep(10);
}
