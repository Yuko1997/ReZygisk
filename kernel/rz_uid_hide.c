// SPDX-License-Identifier: GPL-2.0
/* ReZygisk kernel UID visibility hiding via RO sys_call_table redirection. */

#include <asm/fixmap.h>
#include <asm/pgtable.h>
#include <asm/unistd.h>
#include <linux/cred.h>
#include <linux/hash.h>
#include <linux/ioprio.h>
#include <linux/log2.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/resource.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "rz_kernel.h"

#define RZ_UID_HIDE_ABI       1u
#define RZ_UID_HIDE_MAX_RULES 4096u
#define RZ_UID_HASH_BUCKETS   128u
#define RZ_FAKE_UID_BASE      70001u
#define RZ_USER_UID_STRIDE    100000u
#define RZ_USE_KCFI           (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0))
#define RZ_UID_F_ALL BIT(0)
#define RZ_UID_F_WT  BIT(1)
#define RZ_UID_F_WC  BIT(2)
#define RZ_UID_F_EX  BIT(3)

typedef long (*rz_syscall_fn_t)(const struct pt_regs *);
typedef void (*rz_set_fixmap_fn)(enum fixed_addresses, phys_addr_t, pgprot_t);
typedef long (*rz_copy_to_nf_fn)(void *, const void *, size_t);

bool rz_uid_hide_enabled;
module_param_named(uid_hide, rz_uid_hide_enabled, bool, 0600);

struct rz_uid_rule { uid_t c, t; };
struct rz_uid_slot {
	unsigned int nr;
	rz_syscall_fn_t ours, orig;
	const char *sym64, *sym32;
	unsigned long *slot_addr;
	bool installed;
};
struct rz_patch_ptr_args { unsigned long *slot, new_val, exp_val; int err; };
struct rz_uid_index {
	struct rcu_head rcu;
	struct work_struct free_work;
	u64 bloom, *keys;
	unsigned int mask;
	u8 bits, flags;
};
struct rz_uid_stats { u64 queries, hits; };

static DEFINE_MUTEX(rz_uid_lock);
static struct rz_uid_rule *rz_rules;
static unsigned int rz_rules_count;
static bool rz_rules_dirty, rz_policy_synced, rz_hooks_active, rz_reboot_req, rz_mod_pinned, rz_patch_ready;
static struct rz_uid_index __rcu *rz_index;
static struct workqueue_struct *rz_free_wq;
static struct rz_uid_stats __percpu *rz_stats;
static atomic_t rz_last_err = ATOMIC_INIT(0);
static unsigned long rz_text_start, rz_text_end, rz_fixmap_top;
static unsigned long *rz_kimage_voffset, *rz_sct;
static rz_set_fixmap_fn rz_set_fixmap;
static rz_copy_to_nf_fn rz_copy_to_nf;
#ifdef CONFIG_COMPAT
static unsigned long *rz_csct;
#endif
static unsigned long rz_fake_uids[RZ_UID_HASH_BUCKETS];

static inline unsigned int uid_bkt(unsigned int u) { return ((u >> 7) + u) & (RZ_UID_HASH_BUCKETS - 1u); }
static inline u64 pack_uid(uid_t c, uid_t t) { return ((u64)c << 32) | (u64)t; }

static int uid_patch_init(void) {
	unsigned long vm = 0, vb = 0;
	const struct rz_sym_entry syms[] = {
		{ &rz_text_start, "_stext", false }, { &rz_text_end, "_end", false },
		{ &rz_kimage_voffset, "kimage_voffset", false }, { &rz_set_fixmap, "__set_fixmap", false },
		{ &rz_copy_to_nf, "copy_to_kernel_nofault", false }, { &vm, "vmemmap", true },
	};
	int ret;

	if (rz_patch_ready) return 0;
	if ((ret = rz_compat_init_mask(RZ_SYM_COPY_NF | RZ_SYM_STOP_MACH)) ||
	    (ret = rz_resolve_syms(syms, ARRAY_SIZE(syms))))
		return ret;
	if (rz_text_start >= rz_text_end) return -ENOENT;
	if (vm && !rz_compat_copy_from_kernel_nofault(&vb, (void *)vm, sizeof(vb)) && vb > SZ_32M)
		rz_fixmap_top = vb - SZ_32M;
	rz_patch_ready = true;
	return 0;
}

static noinline int __nocfi write_ro_stopped(void *data) {
	struct rz_patch_ptr_args *a = data;
	unsigned long tgt = (unsigned long)a->slot, cur = 0, voff = 0, chk = 0;
	unsigned long tops[2] = { FIXADDR_TOP, rz_fixmap_top };
	int t, n = (rz_fixmap_top && rz_fixmap_top != FIXADDR_TOP) ? 2 : 1;
	phys_addr_t phys;
	bool ok = false;

	if (tgt < rz_text_start || tgt + sizeof(unsigned long) > rz_text_end) { a->err = -EINVAL; return 0; }
	if (rz_compat_copy_from_kernel_nofault(&cur, a->slot, sizeof(cur)) ||
	    rz_compat_copy_from_kernel_nofault(&voff, rz_kimage_voffset, sizeof(voff))) { a->err = -EFAULT; return 0; }
	if (a->exp_val && cur != a->exp_val) { a->err = -EBUSY; return 0; }
	phys = (phys_addr_t)(tgt - voff);
	for (t = 0; t < n && !ok; t++) {
		void *al = (void *)(tops[t] - ((unsigned long)FIX_TEXT_POKE0 << PAGE_SHIFT) + (tgt & ~PAGE_MASK));
		unsigned long pv = 0;

		rz_set_fixmap(FIX_TEXT_POKE0, phys & PAGE_MASK, PAGE_KERNEL);
		isb();
		if (!rz_compat_copy_from_kernel_nofault(&pv, al, sizeof(pv)) && pv == cur &&
		    !rz_copy_to_nf(al, &a->new_val, sizeof(a->new_val))) {
			dsb(ish); isb(); ok = true;
		}
		rz_set_fixmap(FIX_TEXT_POKE0, 0, __pgprot(0));
	}
	a->err = (ok && !rz_compat_copy_from_kernel_nofault(&chk, a->slot, sizeof(chk)) && chk == a->new_val) ? 0 : -EIO;
	return 0;
}

static int patch_ro_ptr(unsigned long *slot, unsigned long val, unsigned long exp) {
	struct rz_patch_ptr_args a = { slot, val, exp, -EIO };
	int r;

	if (!slot || !rz_patch_ready) return -ENODEV;
	r = rz_compat_stop_machine(write_ro_stopped, &a, NULL);
	return r ? r : a.err;
}

static bool idx_has(const struct rz_uid_index *idx, u64 key) {
	unsigned int slot, step;

	if (!idx->keys || !(idx->bloom & (1ULL << hash_64(key, 6)))) return false;
	slot = hash_64(key, idx->bits);
	for (step = 0; step <= idx->mask; step++) {
		u64 cur = idx->keys[(slot + step) & idx->mask];

		if (!cur) return false;
		if (cur == key) return true;
	}
	return false;
}

static void idx_free_work(struct work_struct *w) {
	struct rz_uid_index *i = container_of(w, struct rz_uid_index, free_work);

	kvfree(i->keys);
	kfree(i);
}

static void idx_rcu_cb(struct rcu_head *r) {
	struct rz_uid_index *i = container_of(r, struct rz_uid_index, rcu);

	INIT_WORK(&i->free_work, idx_free_work);
	if (rz_free_wq) queue_work(rz_free_wq, &i->free_work); else schedule_work(&i->free_work);
}

static int uid_publish_locked(void) {
	struct rz_uid_index *idx = NULL, *old;
	unsigned int i, nz = 0;

	if (rz_rules_count) {
		if (!(idx = kzalloc(sizeof(*idx), GFP_KERNEL))) return -ENOMEM;
		for (i = 0; i < rz_rules_count; i++) if (rz_rules[i].c || rz_rules[i].t) nz++;
		if (nz) {
			unsigned int sl = roundup_pow_of_two(max(nz * 2u, 16u));

			if (!(idx->keys = kvcalloc(sl, sizeof(*idx->keys), GFP_KERNEL))) {
				kfree(idx); return -ENOMEM;
			}
			idx->mask = sl - 1u; idx->bits = (u8)ilog2(sl);
		}
		for (i = 0; i < rz_rules_count; i++) {
			u64 key = pack_uid(rz_rules[i].c, rz_rules[i].t);
			unsigned int slot, step;

			if (!key) { idx->flags |= RZ_UID_F_ALL; continue; }
			idx->flags |= !rz_rules[i].t ? RZ_UID_F_WT : (!rz_rules[i].c ? RZ_UID_F_WC : RZ_UID_F_EX);
			idx->bloom |= 1ULL << hash_64(key, 6);
			slot = hash_64(key, idx->bits);
			for (step = 0; step <= idx->mask; step++) {
				unsigned int pos = (slot + step) & idx->mask;

				if (!idx->keys[pos] || idx->keys[pos] == key) { idx->keys[pos] = key; break; }
			}
		}
	}
	old = rcu_dereference_protected(rz_index, lockdep_is_held(&rz_uid_lock));
	rcu_assign_pointer(rz_index, idx);
	rz_rules_dirty = false;
	if (old) call_rcu(&old->rcu, idx_rcu_cb);
	return 0;
}

static bool uid_should_hide(uid_t caller, uid_t target) {
	const struct rz_uid_index *idx;
	unsigned int app;
	bool hit = false;

	if (!READ_ONCE(rz_uid_hide_enabled) || !READ_ONCE(rz_policy_synced) || target == caller)
		return false;
	app = target % RZ_USER_UID_STRIDE;
	if (!((app >= 10000u && app < 20000u) || (app >= 90000u && app < 100000u)))
		return false;
	if (likely(rz_stats)) this_cpu_inc(rz_stats->queries);

	rcu_read_lock();
	if ((idx = rcu_dereference(rz_index))) {
		u8 f = idx->flags;

		hit = (f & RZ_UID_F_ALL) ||
		      ((f & RZ_UID_F_WT) && idx_has(idx, pack_uid(caller, 0))) ||
		      ((f & RZ_UID_F_WC) && idx_has(idx, pack_uid(0, target))) ||
		      ((f & RZ_UID_F_EX) && idx_has(idx, pack_uid(caller, target)));
	}
	rcu_read_unlock();
	if (hit && likely(rz_stats)) this_cpu_inc(rz_stats->hits);
	return hit;
}

static noinline long __nocfi filter_sys(rz_syscall_fn_t orig, const struct pt_regs *regs, int uw) {
	unsigned int who = (unsigned int)regs->regs[1];

	if (orig && (unsigned int)regs->regs[0] == (unsigned int)uw && who &&
	    uid_should_hide(from_kuid_munged(&init_user_ns, current_uid()), (uid_t)who)) {
		struct pt_regs fake = *regs;

		fake.regs[1] = rz_fake_uids[uid_bkt(who)];
		return orig(&fake);
	}
	return orig ? orig(regs) : -ENOSYS;
}

static struct rz_uid_slot rz_h64[];
#define RZ_W(fn, tbl, i, w) static asmlinkage long fn(const struct pt_regs *r) { return filter_sys(tbl[i].orig, r, w); }
RZ_W(rz_sys_gp, rz_h64, 0, PRIO_USER) RZ_W(rz_sys_sp, rz_h64, 1, PRIO_USER)
RZ_W(rz_sys_ig, rz_h64, 2, IOPRIO_WHO_USER) RZ_W(rz_sys_is, rz_h64, 3, IOPRIO_WHO_USER)
static struct rz_uid_slot rz_h64[] = {
	{ __NR_getpriority, rz_sys_gp, NULL, "__arm64_sys_getpriority", NULL },
	{ __NR_setpriority, rz_sys_sp, NULL, "__arm64_sys_setpriority", NULL },
	{ __NR_ioprio_get,  rz_sys_ig, NULL, "__arm64_sys_ioprio_get",  NULL },
	{ __NR_ioprio_set,  rz_sys_is, NULL, "__arm64_sys_ioprio_set",  NULL },
};
#ifdef CONFIG_COMPAT
static struct rz_uid_slot rz_h32[];
RZ_W(rz_csys_gp, rz_h32, 0, PRIO_USER) RZ_W(rz_csys_sp, rz_h32, 1, PRIO_USER)
RZ_W(rz_csys_ig, rz_h32, 2, IOPRIO_WHO_USER) RZ_W(rz_csys_is, rz_h32, 3, IOPRIO_WHO_USER)
static struct rz_uid_slot rz_h32[] = {
	{ 96,  rz_csys_gp, NULL, "__arm64_sys_getpriority", "__arm64_compat_sys_getpriority" },
	{ 97,  rz_csys_sp, NULL, "__arm64_sys_setpriority", "__arm64_compat_sys_setpriority" },
	{ 315, rz_csys_ig, NULL, "__arm64_sys_ioprio_get",  "__arm64_compat_sys_ioprio_get" },
	{ 314, rz_csys_is, NULL, "__arm64_sys_ioprio_set",  "__arm64_compat_sys_ioprio_set" },
};
#endif

static bool sym_eq(unsigned long val, const char *sym) {
	unsigned long a;
#if !RZ_USE_KCFI
	char jt[64];
#endif
	if (!sym || !val) return false;
	if ((a = rz_kallsyms_lookup(sym)) && val == a) return true;
#if !RZ_USE_KCFI
	snprintf(jt, sizeof(jt), "%s.cfi_jt", sym);
	if ((a = rz_kallsyms_lookup(jt)) && val == a) return true;
#endif
	return false;
}

static int install_slot(unsigned long *tbl, struct rz_uid_slot *h) {
	unsigned long cur = 0;
	int err;

	if (!tbl || h->installed) return 0;
	if (rz_compat_copy_from_kernel_nofault(&cur, &tbl[h->nr], sizeof(cur))) return -EFAULT;
	if (!sym_eq(cur, h->sym64) && !sym_eq(cur, h->sym32)) return -ENOENT;
	h->orig = (rz_syscall_fn_t)cur;
	h->slot_addr = &tbl[h->nr];
	if ((err = patch_ro_ptr(h->slot_addr, (unsigned long)h->ours, cur))) {
		h->orig = NULL; h->slot_addr = NULL; return err;
	}
	h->installed = true;
	return 0;
}

static int restore_tbl(struct rz_uid_slot *tbl, size_t n, bool *left) {
	size_t i;
	int first = 0, err;

	for (i = 0; i < n; i++) {
		if (!tbl[i].installed) continue;
		err = patch_ro_ptr(tbl[i].slot_addr, (unsigned long)tbl[i].orig, (unsigned long)tbl[i].ours);
		if (err) { if (!first) first = err; atomic_set(&rz_last_err, err); *left = true; }
		else { tbl[i].installed = false; tbl[i].slot_addr = NULL; }
	}
	return first;
}

static int restore_all_locked(bool *left) {
	int e1, e2 = 0;

	*left = false;
	e1 = restore_tbl(rz_h64, ARRAY_SIZE(rz_h64), left);
#ifdef CONFIG_COMPAT
	e2 = restore_tbl(rz_h32, ARRAY_SIZE(rz_h32), left);
#endif
	return e1 ? e1 : e2;
}

static int uid_install_locked(void) {
	unsigned int i, n64 = 0;
	bool left = false;
	int err;

	if (rz_hooks_active) return 0;
	if ((err = uid_patch_init())) { atomic_set(&rz_last_err, err); return err; }
	if (!rz_sct && !(rz_sct = (unsigned long *)rz_kallsyms_lookup("sys_call_table"))) {
		atomic_set(&rz_last_err, -ENOENT); return -ENOENT;
	}
	if (!rz_mod_pinned) { __module_get(THIS_MODULE); rz_mod_pinned = true; }
	for (i = 0; i < ARRAY_SIZE(rz_h64); i++) {
		if (!(err = install_slot(rz_sct, &rz_h64[i]))) n64++; else atomic_set(&rz_last_err, err);
	}
#ifdef CONFIG_COMPAT
	if (!rz_csct) rz_csct = (unsigned long *)rz_kallsyms_lookup("compat_sys_call_table");
	if (rz_csct)
		for (i = 0; i < ARRAY_SIZE(rz_h32); i++)
			if ((err = install_slot(rz_csct, &rz_h32[i]))) atomic_set(&rz_last_err, err);
#endif
	if (!n64) {
		err = restore_all_locked(&left);
		if (err || left) { WRITE_ONCE(rz_reboot_req, true); WRITE_ONCE(rz_hooks_active, true); return err ?: -EIO; }
		if (rz_mod_pinned) { module_put(THIS_MODULE); rz_mod_pinned = false; }
		atomic_set(&rz_last_err, -ENOENT);
		return -ENOENT;
	}
	WRITE_ONCE(rz_reboot_req, false);
	WRITE_ONCE(rz_hooks_active, true);
	return 0;
}

static int uid_add_locked(uid_t c, uid_t t) {
	unsigned int i;

	for (i = 0; i < rz_rules_count; i++) if (rz_rules[i].c == c && rz_rules[i].t == t) return 0;
	if (rz_rules_count >= RZ_UID_HIDE_MAX_RULES) return -ENOSPC;
	rz_rules[rz_rules_count++] = (struct rz_uid_rule){ c, t };
	return 0;
}

int rz_uid_hide_init(void) {
	unsigned int b;
	int err = -ENOMEM;

	for (b = 0; b < RZ_UID_HASH_BUCKETS; b++) {
		unsigned int u = RZ_FAKE_UID_BASE;

		while (uid_bkt(u) != b) u++;
		rz_fake_uids[b] = u;
	}
	rz_rules = kvcalloc(RZ_UID_HIDE_MAX_RULES, sizeof(*rz_rules), GFP_KERNEL);
	rz_free_wq = alloc_workqueue("rz_uid_rcu", WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
	rz_stats = alloc_percpu(struct rz_uid_stats);
	if (!rz_rules || !rz_free_wq || !rz_stats) goto err;

	mutex_lock(&rz_uid_lock);
	if (READ_ONCE(rz_uid_hide_enabled) && (err = uid_install_locked())) {
		if (READ_ONCE(rz_hooks_active) || READ_ONCE(rz_reboot_req)) {
			WRITE_ONCE(rz_uid_hide_enabled, false);
			WRITE_ONCE(rz_reboot_req, true);
			mutex_unlock(&rz_uid_lock);
			return 0;
		}
		mutex_unlock(&rz_uid_lock);
		goto err;
	}
	mutex_unlock(&rz_uid_lock);
	return 0;
err:
	if (rz_stats) { free_percpu(rz_stats); rz_stats = NULL; }
	if (rz_free_wq) { destroy_workqueue(rz_free_wq); rz_free_wq = NULL; }
	kvfree(rz_rules); rz_rules = NULL;
	return err;
}

void rz_uid_hide_exit(void) {
	struct rz_uid_index *old;
	bool left = false;
	int err;

	mutex_lock(&rz_uid_lock);
	WRITE_ONCE(rz_uid_hide_enabled, false);
	WRITE_ONCE(rz_policy_synced, false);
	err = restore_all_locked(&left);
	if (err || left) {
		WRITE_ONCE(rz_reboot_req, true); WRITE_ONCE(rz_hooks_active, true);
		mutex_unlock(&rz_uid_lock);
		return;
	}
	WRITE_ONCE(rz_hooks_active, false);
	if (rz_mod_pinned) { module_put(THIS_MODULE); rz_mod_pinned = false; }
	old = rcu_dereference_protected(rz_index, lockdep_is_held(&rz_uid_lock));
	rcu_assign_pointer(rz_index, NULL);
	rz_rules_count = 0; rz_rules_dirty = false;
	if (old) call_rcu(&old->rcu, idx_rcu_cb);
	mutex_unlock(&rz_uid_lock);

	rcu_barrier();
	if (rz_free_wq) { flush_workqueue(rz_free_wq); destroy_workqueue(rz_free_wq); rz_free_wq = NULL; }
	free_percpu(rz_stats); rz_stats = NULL;
	kvfree(rz_rules); rz_rules = NULL;
}

int rz_uid_hide_format_status(struct rz_strbuf *sb) {
	unsigned int i, n64 = 0, n32 = 0, rc;
	u64 q = 0, h = 0;
	int cpu;

	mutex_lock(&rz_uid_lock);
	for (i = 0; i < ARRAY_SIZE(rz_h64); i++) n64 += rz_h64[i].installed;
#ifdef CONFIG_COMPAT
	for (i = 0; i < ARRAY_SIZE(rz_h32); i++) n32 += rz_h32[i].installed;
#endif
	rc = rz_rules_count;
	mutex_unlock(&rz_uid_lock);
	if (rz_stats)
		for_each_possible_cpu(cpu) {
			struct rz_uid_stats *st = per_cpu_ptr(rz_stats, cpu);

			q += READ_ONCE(st->queries); h += READ_ONCE(st->hits);
		}
	rz_sb_printf(sb,
		     "state=loaded\nenabled=%u\nhooks_active=%u\nreboot_required=%u\n"
		     "native_hooks=%u\ncompat_hooks=%u\npolicy_synced=%u\nrules=%u\n"
		     "fake_uid_base=%u\nqueries=%llu\nhits=%llu\nlast_error=%d\nabi=%u\n",
		     READ_ONCE(rz_uid_hide_enabled) ? 1 : 0, READ_ONCE(rz_hooks_active) ? 1 : 0,
		     READ_ONCE(rz_reboot_req) ? 1 : 0, n64, n32, READ_ONCE(rz_policy_synced) ? 1 : 0,
		     rc, RZ_FAKE_UID_BASE, q, h, atomic_read(&rz_last_err), RZ_UID_HIDE_ABI);
	return 0;
}

int rz_uid_hide_handle_cmd(char *cmd) {
	int err = 0;

	if (!rz_rules) return -ENODEV;
	if (!strcmp(cmd, "enable=1") || !strcmp(cmd, "enable on")) {
		bool prev;

		mutex_lock(&rz_uid_lock);
		prev = READ_ONCE(rz_uid_hide_enabled);
		WRITE_ONCE(rz_uid_hide_enabled, true);
		if ((err = uid_install_locked()) && !READ_ONCE(rz_hooks_active))
			WRITE_ONCE(rz_uid_hide_enabled, prev);
		mutex_unlock(&rz_uid_lock);
		return err;
	}
	if (!strcmp(cmd, "enable=0") || !strcmp(cmd, "enable off")) {
		mutex_lock(&rz_uid_lock); WRITE_ONCE(rz_uid_hide_enabled, false); mutex_unlock(&rz_uid_lock);
		return 0;
	}
	if (!strcmp(cmd, "clear")) {
		struct rz_uid_index *old;

		mutex_lock(&rz_uid_lock);
		WRITE_ONCE(rz_policy_synced, false);
		rz_rules_count = 0; rz_rules_dirty = true;
		old = rcu_dereference_protected(rz_index, lockdep_is_held(&rz_uid_lock));
		rcu_assign_pointer(rz_index, NULL);
		if (old) call_rcu(&old->rcu, idx_rcu_cb);
		mutex_unlock(&rz_uid_lock);
		return 0;
	}
	if (!strcmp(cmd, "commit")) {
		mutex_lock(&rz_uid_lock);
		if (rz_rules_dirty || (rz_rules_count && !rcu_dereference_protected(rz_index, lockdep_is_held(&rz_uid_lock))))
			err = uid_publish_locked();
		if (!err) WRITE_ONCE(rz_policy_synced, true);
		mutex_unlock(&rz_uid_lock);
		return err;
	}
	if (!strcmp(cmd, "reset_stats")) {
		int cpu;

		if (rz_stats)
			for_each_possible_cpu(cpu) {
				WRITE_ONCE(per_cpu_ptr(rz_stats, cpu)->queries, 0);
				WRITE_ONCE(per_cpu_ptr(rz_stats, cpu)->hits, 0);
			}
		atomic_set(&rz_last_err, 0);
		return 0;
	}
	if (!strncmp(cmd, "add ", 4) || !strncmp(cmd, "add_multi ", 10)) {
		bool multi = (cmd[3] != ' ');
		char *p = cmd + (multi ? 10 : 4), *sp = strchr(p, ' '), *tok;
		unsigned int c = 0, old_cnt;

		if (!sp || !*p) return -EINVAL;
		*sp++ = '\0';
		if (!*sp || (!multi && strchr(sp, ','))) return -EINVAL;
		if (kstrtouint(p, 10, &c)) return -EINVAL;
		mutex_lock(&rz_uid_lock);
		old_cnt = rz_rules_count;
		while ((tok = strsep(&sp, ","))) {
			unsigned int t = 0;

			if (!*tok || kstrtouint(tok, 10, &t) || (err = uid_add_locked((uid_t)c, (uid_t)t))) {
				err = err ?: -EINVAL; break;
			}
		}
		if (err) rz_rules_count = old_cnt;
		else if (rz_rules_count != old_cnt) {
			rz_rules_dirty = true;
			if (READ_ONCE(rz_policy_synced)) err = uid_publish_locked();
		}
		mutex_unlock(&rz_uid_lock);
		return err;
	}
	return -EINVAL;
}
