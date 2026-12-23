// SPDX-License-Identifier: GPL-2.0
/* ReZygisk runtime kernel module entry point. */

#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/mutex.h>

#include "include/rezygisk_ctl_uapi.h"
#include "rz_kernel.h"

typedef unsigned long (*rz_kallsyms_fn)(const char *);

static struct {
	const char *name;
	bool *enabled;
	u32 cap;
	int (*init)(void);
	void (*exit)(void);
	bool active;
} rz_subs[] = {
	{ "lifecycle", &rz_lifecycle_enabled, RZ_CTL_CAP_LIFECYCLE, rz_lifecycle_init, rz_lifecycle_exit },
	{ "mnt_guard", &rz_mnt_guard_enabled, RZ_CTL_CAP_MNT_GUARD, rz_mnt_guard_init, rz_mnt_guard_exit },
	{ "fd_hide",   &rz_fd_hide_enabled,   RZ_CTL_CAP_FD_HIDE,   rz_fd_hide_init,   rz_fd_hide_exit },
	{ "inject",    &rz_inject_enabled,    RZ_CTL_CAP_INJECT,    rz_inject_init,    rz_inject_exit },
};

static bool rz_uid_hide_active, rz_kallsyms_probed;
bool rz_hide_module_enabled;
module_param_named(hide_module, rz_hide_module_enabled, bool, 0400);

static rz_kallsyms_fn rz_kallsyms_ptr;
static DEFINE_MUTEX(rz_kallsyms_lock);

u32 rz_feature_caps(void) {
	u32 caps = READ_ONCE(rz_uid_hide_active) ? RZ_CTL_CAP_UID_HIDE : 0;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(rz_subs); i++)
		if (READ_ONCE(rz_subs[i].active)) caps |= rz_subs[i].cap;
	return caps;
}

static unsigned long kprobe_addr(const char *name) {
	struct kprobe kp = { .symbol_name = name };
	unsigned long a;

	if (register_kprobe(&kp)) return 0;
	a = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return a;
}

static noinline unsigned long __nocfi call_kallsyms(rz_kallsyms_fn fn, const char *n) {
	return fn(n);
}

unsigned long rz_kallsyms_lookup(const char *name) {
	rz_kallsyms_fn fn;
	unsigned long addr = 0;

	if (!name || !*name) return 0;
	mutex_lock(&rz_kallsyms_lock);
	if (!rz_kallsyms_probed) {
		rz_kallsyms_ptr = (rz_kallsyms_fn)kprobe_addr("kallsyms_lookup_name");
		rz_kallsyms_probed = true;
	}
	fn = READ_ONCE(rz_kallsyms_ptr);
	mutex_unlock(&rz_kallsyms_lock);
	if (fn) addr = call_kallsyms(fn, name);
	return addr ? addr : kprobe_addr(name);
}

int rz_resolve_syms(const struct rz_sym_entry *syms, size_t n) {
	size_t i;

	for (i = 0; i < n; i++) {
		unsigned long a = rz_kallsyms_lookup(syms[i].name);

		memcpy(syms[i].dst, &a, sizeof(a));
		if (!a && !syms[i].optional) return -ENOENT;
	}
	return 0;
}

static void rz_teardown(void) {
	rz_module_hide_exit();
	rz_ctl_exit();
	if (rz_subs[0].active) rz_lifecycle_exit();
	if (rz_subs[3].active) rz_inject_exit();
	if (rz_uid_hide_active) rz_uid_hide_exit();
	if (rz_subs[2].active) rz_fd_hide_exit();
	rz_mnt_guard_exit();
	rz_uid_hide_active = false;
	rz_subs[0].active = rz_subs[1].active = rz_subs[2].active = rz_subs[3].active = false;
}

static int __init rz_kernel_init(void) {
	bool any = false;
	int ret = -EINVAL;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(rz_subs); i++) {
		if (!*rz_subs[i].enabled) continue;
		if (!(ret = rz_subs[i].init())) { rz_subs[i].active = true; any = true; }
		else rz_pr_warn("rezygisk: %s unavailable: %d\n", rz_subs[i].name, ret);
	}
	if (!any && !READ_ONCE(rz_uid_hide_enabled)) { ret = -EINVAL; goto err; }
	if ((ret = rz_ctl_init())) goto err;

	/* Install uid_hide after all other fallible steps so rollback never leaves patched slots. */
	if ((ret = rz_uid_hide_init())) {
		if (!any) goto err;
	} else {
		rz_uid_hide_active = true;
		if (READ_ONCE(rz_uid_hide_enabled)) any = true;
	}
	if (rz_hide_module_enabled) rz_module_hide_prepare();
	rz_pr_info("rezygisk_kernel: loaded caps=0x%x\n", rz_feature_caps());
	return 0;
err:
	rz_teardown();
	return ret ?: -EINVAL;
}

static void __exit rz_kernel_exit(void) { rz_teardown(); }

module_init(rz_kernel_init);
module_exit(rz_kernel_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("ReZygisk Contributors");
MODULE_DESCRIPTION("ReZygisk runtime kernel acceleration and hygiene module");
MODULE_VERSION("1.0");
MODULE_INFO(intree, "Y");
