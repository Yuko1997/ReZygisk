/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _REZYGISK_KERNEL_H
#define _REZYGISK_KERNEL_H

#include <asm/barrier.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/stdarg.h>
#include <linux/string.h>
#include <linux/task_work.h>

extern bool rz_lifecycle_enabled, rz_mnt_guard_enabled, rz_fd_hide_enabled;
extern bool rz_inject_enabled, rz_uid_hide_enabled, rz_hide_module_enabled, rz_module_hidden;

struct cred;
struct dentry;
struct file;
struct file_operations;
struct path;
struct socket;
struct task_struct;
struct rz_inject_req;
struct rz_p2_read_req;
struct rz_inject_unmap_req;

struct rz_strbuf { char *buf; size_t size, len; };

static inline __printf(2, 3) void rz_sb_printf(struct rz_strbuf *sb, const char *fmt, ...) {
	va_list args;
	int n;

	if (!sb || !sb->buf || sb->len + 1 >= sb->size) return;
	va_start(args, fmt);
	n = vscnprintf(sb->buf + sb->len, sb->size - sb->len, fmt, args);
	va_end(args);
	if (n > 0) sb->len += (size_t)n;
}

#ifdef RZ_STEALTH
#define rz_pr_info(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#define rz_pr_warn(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#define rz_pr_err(fmt, ...)  no_printk(fmt, ##__VA_ARGS__)
#else
#define _rz_pr(fn, fmt, ...) do { if (READ_ONCE(rz_hide_module_enabled)) pr_debug(fmt, ##__VA_ARGS__); else fn(fmt, ##__VA_ARGS__); } while (0)
#define rz_pr_info(fmt, ...) _rz_pr(pr_info, fmt, ##__VA_ARGS__)
#define rz_pr_warn(fmt, ...) _rz_pr(pr_warn, fmt, ##__VA_ARGS__)
#define rz_pr_err(fmt, ...)  _rz_pr(pr_err, fmt, ##__VA_ARGS__)
#endif

struct rz_sym_entry { void *dst; const char *name; bool optional; };
struct rz_inflight { u64 inc, dec; };

static inline void rz_inflight_inc(struct rz_inflight __percpu *p) { if (likely(p)) this_cpu_inc(p->inc); }
static inline void rz_inflight_dec(struct rz_inflight __percpu *p) { smp_wmb(); if (likely(p)) this_cpu_inc(p->dec); }
static inline long rz_inflight_sum(struct rz_inflight __percpu *p) {
	u64 decs = 0, incs = 0;
	int cpu;

	if (!p) return 0L;
	for_each_possible_cpu(cpu) decs += READ_ONCE(per_cpu_ptr(p, cpu)->dec);
	smp_rmb();
	for_each_possible_cpu(cpu) incs += READ_ONCE(per_cpu_ptr(p, cpu)->inc);
	return incs > decs ? (long)(incs - decs) : 0L;
}

static inline bool rz_module_get(void) {
	if (READ_ONCE(rz_module_hidden)) { __module_get(THIS_MODULE); return true; }
	return try_module_get(THIS_MODULE);
}
static inline void rz_module_put(void) { module_put(THIS_MODULE); }

unsigned long rz_kallsyms_lookup(const char *name);
int rz_resolve_syms(const struct rz_sym_entry *syms, size_t n);
u32 rz_feature_caps(void);

#define RZ_SYM_ANON_FD   BIT(0)
#define RZ_SYM_CLOSE_FD  BIT(1)
#define RZ_SYM_TP_SRCU   BIT(2)
#define RZ_SYM_COPY_NF   BIT(3)
#define RZ_SYM_DENTRY_P  BIT(4)
#define RZ_SYM_CRED      BIT(5)
#define RZ_SYM_PATH_PUT  BIT(6)
#define RZ_SYM_SOCK_FILE BIT(7)
#define RZ_SYM_STOP_MACH BIT(8)
#define RZ_SYM_TW_ADD    BIT(9)

int rz_compat_init_mask(u32 mask);
void rz_compat_tracepoint_synchronize_unregister(void);
int rz_compat_close_fd(int fd);
int rz_compat_anon_inode_getfd(const char *n, const struct file_operations *f, void *p, int fl);
int rz_compat_copy_from_kernel_nofault(void *d, const void *s, size_t sz);
char *rz_compat_dentry_path_raw(struct dentry *d, char *b, int n);
const struct cred *rz_compat_get_task_cred(struct task_struct *t);
void rz_compat_put_cred(const struct cred *c);
void rz_compat_path_put(const struct path *p);
struct socket *rz_compat_sock_from_file(struct file *f);
int rz_compat_stop_machine(int (*fn)(void *), void *d, const struct cpumask *c);
int rz_compat_task_work_add(struct task_struct *t, struct callback_head *w, enum task_work_notify_mode m);

int rz_ctl_init(void); void rz_ctl_exit(void);
int rz_lifecycle_init(void); void rz_lifecycle_exit(void);
int rz_lifecycle_open_fd(void); int rz_lifecycle_format_status(struct rz_strbuf *sb); int rz_lifecycle_handle_cmd(char *cmd);
int rz_mnt_guard_init(void); void rz_mnt_guard_exit(void);
int rz_mnt_guard_format_status(struct rz_strbuf *sb); int rz_mnt_guard_handle_cmd(char *cmd);
int rz_fd_hide_init(void); void rz_fd_hide_exit(void); void rz_fd_hide_on_exit(struct task_struct *t);
int rz_fd_hide_format_status(struct rz_strbuf *sb); int rz_fd_hide_handle_cmd(char *cmd);
int rz_inject_init(void); void rz_inject_exit(void);
int rz_inject_handle_cmd(char *cmd); int rz_inject_format_status(struct rz_strbuf *sb);
int rz_inject_arm(struct rz_inject_req *req); int rz_inject_p2_read(const struct rz_p2_read_req *req);
int rz_inject_unmap(const struct rz_inject_unmap_req *req);
int rz_uid_hide_init(void); void rz_uid_hide_exit(void);
int rz_uid_hide_format_status(struct rz_strbuf *sb); int rz_uid_hide_handle_cmd(char *cmd);
int rz_module_hide_prepare(void); void rz_module_hide_exit(void);

#endif /* _REZYGISK_KERNEL_H */
