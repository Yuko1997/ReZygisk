/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _REZYGISK_KERNEL_H
#define _REZYGISK_KERNEL_H

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/stdarg.h>
#include <linux/string.h>
#include <linux/types.h>

extern bool rz_lifecycle_enabled;
extern bool rz_mnt_guard_enabled;
extern bool rz_fd_hide_enabled;
extern bool rz_inject_enabled;
extern bool rz_uid_hide_enabled;
extern bool rz_hide_module_enabled;
extern bool rz_module_hidden;

struct cred;
struct dentry;
struct file;
struct file_operations;
struct mm_struct;
struct path;
struct socket;
struct task_struct;

struct rz_strbuf {
    char *buf;
    size_t size;
    size_t len;
};

static inline __printf(2, 3) void rz_sb_printf(struct rz_strbuf *sb,
                                               const char *fmt, ...) {
    va_list args;
    int written;

    if (!sb || !sb->buf || sb->len + 1 >= sb->size) return;
    va_start(args, fmt);
    written = vscnprintf(sb->buf + sb->len, sb->size - sb->len, fmt, args);
    va_end(args);
    if (written > 0) sb->len += (size_t)written;
}

#ifdef RZ_STEALTH
#define rz_pr_info(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#define rz_pr_warn(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#define rz_pr_err(fmt, ...)  no_printk(fmt, ##__VA_ARGS__)
#else
#define rz_pr_info(fmt, ...)                   \
    do {                                       \
        if (READ_ONCE(rz_hide_module_enabled)) \
            pr_debug(fmt, ##__VA_ARGS__);      \
        else                                   \
            pr_info(fmt, ##__VA_ARGS__);       \
    } while (0)

#define rz_pr_warn(fmt, ...)                   \
    do {                                       \
        if (READ_ONCE(rz_hide_module_enabled)) \
            pr_debug(fmt, ##__VA_ARGS__);      \
        else                                   \
            pr_warn(fmt, ##__VA_ARGS__);       \
    } while (0)

#define rz_pr_err(fmt, ...)                    \
    do {                                       \
        if (READ_ONCE(rz_hide_module_enabled)) \
            pr_debug(fmt, ##__VA_ARGS__);      \
        else                                   \
            pr_err(fmt, ##__VA_ARGS__);        \
    } while (0)
#endif

int rz_ctl_init(void);
void rz_ctl_exit(void);
u32 rz_feature_caps(void);

int rz_compat_lifecycle_init(void);
void rz_compat_tracepoint_synchronize_unregister(void);
int rz_compat_mnt_init(void);
int rz_compat_fd_init(void);
int rz_compat_anon_inode_getfd(const char *name,
                               const struct file_operations *fops, void *priv,
                               int flags);
int rz_compat_copy_from_kernel_nofault(void *dst, const void *src, size_t size);
int rz_compat_copy_from_user_nofault(void *dst, const void __user *src,
                                     size_t size);
int rz_compat_copy_to_user_nofault(void __user *dst, const void *src,
                                   size_t size);
char *rz_compat_dentry_path_raw(struct dentry *dentry, char *buf, int buflen);
const struct cred *rz_compat_get_task_cred(struct task_struct *task);
void rz_compat_put_cred(const struct cred *cred);
void rz_compat_path_put(const struct path *path);
struct socket *rz_compat_sock_from_file(struct file *file);
int rz_compat_stop_machine(int (*fn)(void *), void *data,
                           const struct cpumask *cpus);

int rz_lifecycle_init(void);
void rz_lifecycle_exit(void);
int rz_lifecycle_open_fd(void);
int rz_lifecycle_format_status(struct rz_strbuf *sb);
int rz_lifecycle_handle_cmd(char *cmd);

int rz_mnt_guard_init(void);
void rz_mnt_guard_exit(void);
int rz_mnt_guard_format_status(struct rz_strbuf *sb);
int rz_mnt_guard_handle_cmd(char *cmd);

int rz_fd_hide_init(void);
void rz_fd_hide_exit(void);
void rz_fd_hide_on_exit(struct task_struct *task);
bool rz_fd_hide_is_probe_active(void);
int rz_fd_hide_format_status(struct rz_strbuf *sb);
int rz_fd_hide_handle_cmd(char *cmd);

struct rz_inject_req;
struct rz_p2_read_req;
struct rz_inject_unmap_req;
int rz_inject_init(void);
void rz_inject_exit(void);
int rz_inject_handle_cmd(char *cmd);
int rz_inject_format_status(struct rz_strbuf *sb);
int rz_inject_arm(struct rz_inject_req *req);
int rz_inject_p2_read(const struct rz_p2_read_req *req);
int rz_inject_unmap(const struct rz_inject_unmap_req *req);

int rz_uid_hide_init(void);
void rz_uid_hide_exit(void);
int rz_uid_hide_format_status(struct rz_strbuf *sb);
int rz_uid_hide_handle_cmd(char *cmd);

int rz_module_hide_prepare(void);
void rz_module_hide_exit(void);
unsigned long rz_kallsyms_lookup(const char *name);

static inline bool rz_module_get(void) {
    if (READ_ONCE(rz_module_hidden)) {
        __module_get(THIS_MODULE);
        return true;
    }

    return try_module_get(THIS_MODULE);
}

static inline void rz_module_put(void) {
    module_put(THIS_MODULE);
}

#endif /* _REZYGISK_KERNEL_H */
