// SPDX-License-Identifier: GPL-2.0
/* GKI 5.15 / 6.6 symbol compatibility and __nocfi indirect-call wrappers. */

#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/path.h>
#include <linux/srcu.h>
#include <linux/version.h>

#include "rz_kernel.h"

static struct {
	int (*anon_inode_getfd)(const char *, const struct file_operations *, void *, int);
	int (*close_fd)(unsigned int);
	struct srcu_struct *tracepoint_srcu;
	long (*copy_from_kernel_nofault)(void *, const void *, size_t);
	char *(*dentry_path_raw)(struct dentry *, char *, int);
	const struct cred *(*get_task_cred)(struct task_struct *);
	void (*put_cred)(struct cred *);
	void (*path_put)(const struct path *);
	struct socket *(*sock_from_file)(struct file *);
	int (*stop_machine)(int (*)(void *), void *, const struct cpumask *);
	int (*task_work_add)(struct task_struct *, struct callback_head *, enum task_work_notify_mode);
} rz_c;

static DEFINE_MUTEX(rz_compat_lock);

static int rz_need(void *slot, const char *name) {
	unsigned long addr;

	memcpy(&addr, slot, sizeof(addr));
	if (addr) return 0;
	mutex_lock(&rz_compat_lock);
	memcpy(&addr, slot, sizeof(addr));
	if (!addr) { addr = rz_kallsyms_lookup(name); memcpy(slot, &addr, sizeof(addr)); }
	mutex_unlock(&rz_compat_lock);
	return addr ? 0 : -ENOENT;
}

int rz_compat_init_mask(u32 mask) {
	static const struct { u32 bit; void *slot; const char *name; } tbl[] = {
		{ RZ_SYM_ANON_FD, &rz_c.anon_inode_getfd, "anon_inode_getfd" },
		{ RZ_SYM_CLOSE_FD, &rz_c.close_fd, "close_fd" },
		{ RZ_SYM_TP_SRCU, &rz_c.tracepoint_srcu, "tracepoint_srcu" },
		{ RZ_SYM_COPY_NF, &rz_c.copy_from_kernel_nofault, "copy_from_kernel_nofault" },
		{ RZ_SYM_DENTRY_P, &rz_c.dentry_path_raw, "dentry_path_raw" },
		{ RZ_SYM_CRED, &rz_c.get_task_cred, "get_task_cred" },
		{ RZ_SYM_CRED, &rz_c.put_cred, "__put_cred" },
		{ RZ_SYM_PATH_PUT, &rz_c.path_put, "path_put" },
		{ RZ_SYM_SOCK_FILE, &rz_c.sock_from_file, "sock_from_file" },
		{ RZ_SYM_STOP_MACH, &rz_c.stop_machine, "stop_machine" },
		{ RZ_SYM_TW_ADD, &rz_c.task_work_add, "task_work_add" },
	};
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(tbl); i++)
		if ((mask & tbl[i].bit) && (ret = rz_need(tbl[i].slot, tbl[i].name))) return ret;
	return 0;
}

void rz_compat_tracepoint_synchronize_unregister(void) {
	struct srcu_struct *srcu = READ_ONCE(rz_c.tracepoint_srcu);

	if (srcu) synchronize_srcu(srcu);
	synchronize_rcu();
}

int __nocfi rz_compat_close_fd(int fd) {
	return fd < 0 ? -EBADF : (rz_c.close_fd ? rz_c.close_fd((unsigned int)fd) : -ENOENT);
}

int __nocfi rz_compat_anon_inode_getfd(const char *n, const struct file_operations *f, void *p, int fl) {
	if (!READ_ONCE(rz_c.anon_inode_getfd) && rz_need(&rz_c.anon_inode_getfd, "anon_inode_getfd"))
		return -ENOENT;
	return rz_c.anon_inode_getfd(n, f, p, fl);
}

int __nocfi rz_compat_copy_from_kernel_nofault(void *d, const void *s, size_t sz) {
	return rz_c.copy_from_kernel_nofault ? (int)rz_c.copy_from_kernel_nofault(d, s, sz) : -ENOENT;
}

char *__nocfi rz_compat_dentry_path_raw(struct dentry *d, char *b, int n) {
	return rz_c.dentry_path_raw ? rz_c.dentry_path_raw(d, b, n) : ERR_PTR(-ENOENT);
}

const struct cred *__nocfi rz_compat_get_task_cred(struct task_struct *t) {
	return rz_c.get_task_cred ? rz_c.get_task_cred(t) : NULL;
}

void __nocfi rz_compat_put_cred(const struct cred *cred) {
	bool rel;

	if (!cred || WARN_ON_ONCE(!rz_c.put_cred)) return;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0)
	rel = atomic_dec_and_test(&((struct cred *)cred)->usage);
#else
	rel = atomic_long_dec_and_test(&((struct cred *)cred)->usage);
#endif
	if (rel) rz_c.put_cred((struct cred *)cred);
}

void __nocfi rz_compat_path_put(const struct path *p) {
	if (p && rz_c.path_put) rz_c.path_put(p);
}

struct socket *__nocfi rz_compat_sock_from_file(struct file *f) {
	return rz_c.sock_from_file ? rz_c.sock_from_file(f) : NULL;
}

int __nocfi rz_compat_stop_machine(int (*fn)(void *), void *d, const struct cpumask *c) {
	return rz_c.stop_machine ? rz_c.stop_machine(fn, d, c) : -ENOENT;
}

int __nocfi rz_compat_task_work_add(struct task_struct *t, struct callback_head *w,
				    enum task_work_notify_mode m) {
	return rz_c.task_work_add ? rz_c.task_work_add(t, w, m) : -ENOENT;
}
