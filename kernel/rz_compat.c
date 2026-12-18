// SPDX-License-Identifier: GPL-2.0
/*
 * GKI 5.15 / 6.6 symbol compatibility and __nocfi indirect-call wrappers.
 */

#include <linux/anon_inodes.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/path.h>
#include <linux/sched.h>
#include <linux/srcu.h>
#include <linux/stop_machine.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "rz_kernel.h"

typedef int (*rz_anon_inode_getfd_fn)(const char *,
                                      const struct file_operations *, void *,
                                      int);
typedef long (*rz_copy_from_kernel_nofault_fn)(void *, const void *, size_t);
typedef long (*rz_copy_from_user_nofault_fn)(void *, const void __user *,
                                             size_t);
typedef long (*rz_copy_to_user_nofault_fn)(void __user *, const void *, size_t);
typedef char *(*rz_dentry_path_raw_fn)(struct dentry *, char *, int);
typedef const struct cred *(*rz_get_task_cred_fn)(struct task_struct *);
typedef void (*rz_put_cred_fn)(struct cred *);
typedef void (*rz_path_put_fn)(const struct path *);
typedef struct socket *(*rz_sock_from_file_fn)(struct file *);
typedef int (*rz_stop_machine_fn)(int (*)(void *), void *,
                                  const struct cpumask *);

static unsigned long rz_anon_inode_getfd_addr;
static unsigned long rz_tracepoint_srcu_addr;
static unsigned long rz_copy_from_kernel_nofault_addr;
static unsigned long rz_copy_from_user_nofault_addr;
static unsigned long rz_copy_to_user_nofault_addr;
static unsigned long rz_dentry_path_raw_addr;
static unsigned long rz_get_task_cred_addr;
static unsigned long rz_put_cred_addr;
static unsigned long rz_path_put_addr;
static unsigned long rz_sock_from_file_addr;
static unsigned long rz_stop_machine_addr;
static DEFINE_MUTEX(rz_compat_lock);

static int rz_compat_require(unsigned long *addr, const char *symbol) {
    unsigned long resolved;

    if (READ_ONCE(*addr)) return 0;

    mutex_lock(&rz_compat_lock);
    if (!*addr) *addr = rz_kallsyms_lookup(symbol);
    resolved = READ_ONCE(*addr);
    mutex_unlock(&rz_compat_lock);

    if (!resolved) {
        rz_pr_err("rezygisk_compat: cannot resolve %s\n", symbol);
        return -ENOENT;
    }
    return 0;
}

int rz_compat_lifecycle_init(void) {
    int ret;

    ret = rz_compat_require(&rz_anon_inode_getfd_addr, "anon_inode_getfd");
    if (ret) return ret;
    return rz_compat_require(&rz_tracepoint_srcu_addr, "tracepoint_srcu");
}

void rz_compat_tracepoint_synchronize_unregister(void) {
    unsigned long srcu_addr = READ_ONCE(rz_tracepoint_srcu_addr);

    if (srcu_addr) synchronize_srcu((struct srcu_struct *)srcu_addr);
    synchronize_rcu();
}

int rz_compat_mnt_init(void) {
    int ret;

    ret = rz_compat_require(&rz_copy_from_kernel_nofault_addr,
                            "copy_from_kernel_nofault");
    if (ret) return ret;
    ret = rz_compat_require(&rz_dentry_path_raw_addr, "dentry_path_raw");
    if (ret) return ret;
    return rz_compat_require(&rz_stop_machine_addr, "stop_machine");
}

int rz_compat_fd_init(void) {
    int ret;

    ret = rz_compat_require(&rz_path_put_addr, "path_put");
    if (ret) return ret;
    ret = rz_compat_require(&rz_get_task_cred_addr, "get_task_cred");
    if (ret) return ret;
    ret = rz_compat_require(&rz_put_cred_addr, "__put_cred");
    if (ret) return ret;
    return rz_compat_require(&rz_sock_from_file_addr, "sock_from_file");
}

static int __nocfi rz_call_anon_inode_getfd(unsigned long fn_addr,
                                            const char *name,
                                            const struct file_operations *fops,
                                            void *priv, int flags) {
    return ((rz_anon_inode_getfd_fn)fn_addr)(name, fops, priv, flags);
}

int rz_compat_anon_inode_getfd(const char *name,
                               const struct file_operations *fops, void *priv,
                               int flags) {
    unsigned long fn_addr = READ_ONCE(rz_anon_inode_getfd_addr);

    if (!fn_addr) {
        if (rz_compat_require(&rz_anon_inode_getfd_addr, "anon_inode_getfd"))
            return -ENOENT;
        fn_addr = READ_ONCE(rz_anon_inode_getfd_addr);
    }
    return rz_call_anon_inode_getfd(fn_addr, name, fops, priv, flags);
}

static long __nocfi rz_call_copy_from_kernel_nofault(unsigned long fn_addr,
                                                     void *dst, const void *src,
                                                     size_t size) {
    return ((rz_copy_from_kernel_nofault_fn)fn_addr)(dst, src, size);
}

int rz_compat_copy_from_kernel_nofault(void *dst, const void *src,
                                       size_t size) {
    unsigned long fn_addr = READ_ONCE(rz_copy_from_kernel_nofault_addr);

    if (!fn_addr) return -ENOENT;
    return (int)rz_call_copy_from_kernel_nofault(fn_addr, dst, src, size);
}

static long __nocfi rz_call_copy_from_user_nofault(unsigned long fn_addr,
                                                   void *dst,
                                                   const void __user *src,
                                                   size_t size) {
    return ((rz_copy_from_user_nofault_fn)fn_addr)(dst, src, size);
}

int rz_compat_copy_from_user_nofault(void *dst, const void __user *src,
                                     size_t size) {
    unsigned long fn_addr = READ_ONCE(rz_copy_from_user_nofault_addr);

    if (!fn_addr) {
        if (rz_compat_require(&rz_copy_from_user_nofault_addr,
                              "copy_from_user_nofault"))
            return -ENOENT;
        fn_addr = READ_ONCE(rz_copy_from_user_nofault_addr);
    }
    return (int)rz_call_copy_from_user_nofault(fn_addr, dst, src, size);
}

static long __nocfi rz_call_copy_to_user_nofault(unsigned long fn_addr,
                                                 void __user *dst,
                                                 const void *src, size_t size) {
    return ((rz_copy_to_user_nofault_fn)fn_addr)(dst, src, size);
}

int rz_compat_copy_to_user_nofault(void __user *dst, const void *src,
                                   size_t size) {
    unsigned long fn_addr = READ_ONCE(rz_copy_to_user_nofault_addr);

    if (!dst || !src || !size) return -EINVAL;
    if (!fn_addr) {
        if (rz_compat_require(&rz_copy_to_user_nofault_addr,
                              "copy_to_user_nofault"))
            return -ENOENT;
        fn_addr = READ_ONCE(rz_copy_to_user_nofault_addr);
    }
    return (int)rz_call_copy_to_user_nofault(fn_addr, dst, src, size);
}

static char *__nocfi rz_call_dentry_path_raw(unsigned long fn_addr,
                                             struct dentry *dentry, char *buf,
                                             int buflen) {
    return ((rz_dentry_path_raw_fn)fn_addr)(dentry, buf, buflen);
}

char *rz_compat_dentry_path_raw(struct dentry *dentry, char *buf, int buflen) {
    unsigned long fn_addr = READ_ONCE(rz_dentry_path_raw_addr);

    if (!fn_addr) return ERR_PTR(-ENOENT);
    return rz_call_dentry_path_raw(fn_addr, dentry, buf, buflen);
}

static const struct cred *__nocfi rz_call_get_task_cred(unsigned long fn_addr,
                                                        struct task_struct *task) {
    return ((rz_get_task_cred_fn)fn_addr)(task);
}

const struct cred *rz_compat_get_task_cred(struct task_struct *task) {
    unsigned long fn_addr = READ_ONCE(rz_get_task_cred_addr);

    if (!fn_addr) return NULL;
    return rz_call_get_task_cred(fn_addr, task);
}

static void __nocfi rz_call_put_cred(unsigned long fn_addr, struct cred *cred) {
    ((rz_put_cred_fn)fn_addr)(cred);
}

void rz_compat_put_cred(const struct cred *cred) {
    unsigned long fn_addr = READ_ONCE(rz_put_cred_addr);
    bool release;

    if (!cred || WARN_ON_ONCE(!fn_addr)) return;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0)
    release = atomic_dec_and_test(&((struct cred *)cred)->usage);
#else
    release = atomic_long_dec_and_test(&((struct cred *)cred)->usage);
#endif
    if (release) rz_call_put_cred(fn_addr, (struct cred *)cred);
}

static void __nocfi rz_call_path_put(unsigned long fn_addr,
                                     const struct path *path) {
    ((rz_path_put_fn)fn_addr)(path);
}

void rz_compat_path_put(const struct path *path) {
    unsigned long fn_addr = READ_ONCE(rz_path_put_addr);

    if (path && fn_addr) rz_call_path_put(fn_addr, path);
}

static struct socket *__nocfi rz_call_sock_from_file(unsigned long fn_addr,
                                                     struct file *file) {
    return ((rz_sock_from_file_fn)fn_addr)(file);
}

struct socket *rz_compat_sock_from_file(struct file *file) {
    unsigned long fn_addr = READ_ONCE(rz_sock_from_file_addr);

    if (!fn_addr) return NULL;
    return rz_call_sock_from_file(fn_addr, file);
}

static int __nocfi rz_call_stop_machine(unsigned long fn_addr,
                                        int (*fn)(void *), void *data,
                                        const struct cpumask *cpus) {
    return ((rz_stop_machine_fn)fn_addr)(fn, data, cpus);
}

int rz_compat_stop_machine(int (*fn)(void *), void *data,
                           const struct cpumask *cpus) {
    unsigned long fn_addr = READ_ONCE(rz_stop_machine_addr);

    if (!fn_addr) return -ENOENT;
    return rz_call_stop_machine(fn_addr, fn, data, cpus);
}
