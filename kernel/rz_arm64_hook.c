// SPDX-License-Identifier: GPL-2.0
/* Generic ARM64 BTI-aware inline patching engine (4-byte B + 16-byte LDR/BR). */

#include <asm/barrier.h>
#include <linux/bitops.h>
#include <linux/cpumask.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>

#include "rz_arm64_hook.h"
#include "rz_kernel.h"

typedef void (*rz_sync_rcu_tasks_fn)(void);

static DEFINE_MUTEX(rz_hook_ops_lock);
static struct rz_arm64_hook_ops rz_cached_ops;
static rz_sync_rcu_tasks_fn rz_cached_sync_rcu_tasks;
static bool rz_cached_ready, rz_sync_probed;

int rz_arm64_hook_resolve_ops(struct rz_arm64_hook_ops *ops) {
	int ret;

	if (!ops) return -EINVAL;
	if ((ret = rz_compat_init_mask(RZ_SYM_COPY_NF | RZ_SYM_STOP_MACH))) return ret;
	mutex_lock(&rz_hook_ops_lock);
	if (!rz_cached_ready) {
		struct rz_arm64_hook_ops tmp = { 0 };
		const struct rz_sym_entry syms[] = {
			{ &tmp.module_alloc, "module_alloc", false },
			{ &tmp.module_memfree, "module_memfree", false },
			{ &tmp.set_memory_rw, "set_memory_rw", false },
			{ &tmp.set_memory_ro, "set_memory_ro", false },
			{ &tmp.set_memory_x, "set_memory_x", false },
			{ &tmp.set_memory_nx, "set_memory_nx", true },
			{ &tmp.dcache_clean_inval_poc, "dcache_clean_inval_poc", false },
			{ &tmp.icache_inval_pou, "icache_inval_pou", false },
			{ &tmp.patch_text_nosync, "aarch64_insn_patch_text_nosync", false },
			{ &rz_cached_sync_rcu_tasks, "synchronize_rcu_tasks", true },
		};

		rz_sync_probed = true;
		if ((ret = rz_resolve_syms(syms, ARRAY_SIZE(syms)))) {
			mutex_unlock(&rz_hook_ops_lock);
			return ret;
		}
		rz_cached_ops = tmp;
		rz_cached_ready = true;
	}
	*ops = rz_cached_ops;
	mutex_unlock(&rz_hook_ops_lock);
	return 0;
}

void __nocfi rz_arm64_hook_sync_rcu_tasks(void) {
	rz_sync_rcu_tasks_fn fn;

	mutex_lock(&rz_hook_ops_lock);
	if (!rz_sync_probed) {
		rz_cached_sync_rcu_tasks = (rz_sync_rcu_tasks_fn)rz_kallsyms_lookup("synchronize_rcu_tasks");
		rz_sync_probed = true;
	}
	fn = rz_cached_sync_rcu_tasks;
	mutex_unlock(&rz_hook_ops_lock);
	if (fn) fn(); else synchronize_rcu();
}

static bool is_cbz(u32 i)   { return (i & 0x7e000000u) == 0x34000000u; }
static bool is_tbz(u32 i)   { return (i & 0x7e000000u) == 0x36000000u; }
static bool is_bcond(u32 i) { return (i & 0xff000010u) == 0x54000000u; }
static bool is_cond(u32 i)  { return is_cbz(i) || is_tbz(i) || is_bcond(i); }
static bool is_safe_first(u32 i) {
	return (i & 0x7c000000u) != 0x14000000u && (i & 0x1f000000u) != 0x10000000u &&
	       (i & 0x3b000000u) != 0x18000000u && (i & 0xfe000000u) != 0xd6000000u &&
	       (i & 0xff000010u) != 0x54000010u;
}
static bool insn_writes_reg(u32 i, unsigned int r) {
	if ((i & 0xfff00000u) == 0xd5300000u) return (i & 0x1fu) == r;
	if ((i & 0xff000000u) == 0xd5000000u) return false;
	return (i & 0x1fu) == r || ((i >> 10) & 0x1fu) == r;
}

static bool emit_b(u32 *slot, unsigned long from, unsigned long to) {
	s64 d = (s64)to - (s64)from;

	if ((d & 3) || d < -(1LL << 27) || d >= (1LL << 27)) return false;
	*slot = 0x14000000u | ((u32)(d >> 2) & 0x03ffffffu);
	return true;
}

static bool emit_cond(u32 *slot, u32 insn, unsigned long from, unsigned long to) {
	s64 d = (s64)to - (s64)from;

	if (d & 3) return false;
	if (is_tbz(insn)) {
		if (d < -(1LL << 15) || d >= (1LL << 15)) return false;
		*slot = (insn & 0xfff8001fu) | ((((u32)(d >> 2)) & 0x3fffu) << 5);
		return true;
	}
	if (d < -(1LL << 20) || d >= (1LL << 20)) return false;
	*slot = is_cbz(insn)
		? ((insn & 0xff00001fu) | ((((u32)(d >> 2)) & 0x7ffffu) << 5))
		: (0x54000000u | ((((u32)(d >> 2)) & 0x7ffffu) << 5) | (insn & 0xfu));
	return true;
}

static unsigned long cond_target(unsigned long pc, u32 insn) {
	return pc + (is_tbz(insn) ? (sign_extend64((insn >> 5) & 0x3fffu, 13) << 2)
				  : (sign_extend64((insn >> 5) & 0x7ffffu, 18) << 2));
}

static bool cond_target_safe(unsigned long pc, u32 insn, unsigned long bytes) {
	unsigned long t;

	return !is_cond(insn) || (t = cond_target(pc, insn)) < pc || t >= pc + bytes;
}

struct rz_patch_info {
	const struct rz_arm64_hook_ops *ops;
	void *dst;
	const u32 *insns, *rollback;
	int count, ret;
	bool rollback_failed;
	atomic_t cpus;
};

static noinline int __nocfi patch_cb(void *data) {
	struct rz_patch_info *p = data;
	int i, j, ret = 0;

	if (atomic_inc_return(&p->cpus) == (int)num_online_cpus()) {
		for (i = 0; i < p->count; i++) {
			if ((ret = p->ops->patch_text_nosync((char *)p->dst + i * 4, p->insns[i]))) {
				if (p->rollback) {
					for (j = 0; j < i; j++)
						if (p->ops->patch_text_nosync((char *)p->dst + j * 4, p->rollback[j]))
							p->rollback_failed = true;
				}
				break;
			}
		}
		p->ret = ret; smp_wmb(); atomic_inc(&p->cpus);
	} else {
		while (atomic_read(&p->cpus) <= (int)num_online_cpus()) cpu_relax();
		isb();
	}
	return 0;
}

static int write_insns(const struct rz_arm64_hook_ops *ops, void *dst,
		       const u32 *insns, const u32 *rb, int n, bool *rb_failed) {
	struct rz_patch_info info = { ops, dst, insns, rb, n, 0, false, ATOMIC_INIT(0) };
	int ret = rz_compat_stop_machine(patch_cb, &info, cpu_online_mask);

	if (rb_failed) *rb_failed = info.rollback_failed;
	return ret ? ret : info.ret;
}

static noinline void __nocfi free_tramp(const struct rz_arm64_hook_ops *ops, void *code) {
	if (!code || !ops) return;
	if (ops->set_memory_nx) ops->set_memory_nx((unsigned long)code, 1);
	ops->set_memory_rw((unsigned long)code, 1);
	ops->module_memfree(code);
}

static int pick_scratch(const struct rz_inline_hook *h) {
	bool b16 = false, b17 = false;
	int i;

	for (i = 0; i < 4; i++) {
		b16 |= insn_writes_reg(h->orig_insns[i], 16);
		b17 |= insn_writes_reg(h->orig_insns[i], 17);
	}
	return !b16 ? 16 : (!b17 ? 17 : -1);
}

static noinline int __nocfi build_tramp(struct rz_inline_hook *h, bool b16, int *scratch_out) {
	const struct rz_arm64_hook_ops *ops = h->ops;
	u32 *code;
	unsigned long ca, flen;
	bool cond = is_cond(h->orig_insns[0]);
	int ret, reg = 16;

	if (b16 && (reg = pick_scratch(h)) < 0) return -EINVAL;
	if (b16) *scratch_out = reg;
	if (!(code = ops->module_alloc(PAGE_SIZE))) return -ENOMEM;
	ca = (unsigned long)code;
	if ((ret = ops->set_memory_rw(ca, 1))) goto err;

	code[0] = RZ_ARM64_BTI_C;
	if (!b16) {
		if (cond) {
			if (!emit_cond(&code[1], h->orig_insns[0], ca + 4, ca + 12) ||
			    !emit_b(&code[2], ca + 8, h->patch_addr + 4) ||
			    !emit_b(&code[3], ca + 12, cond_target(h->patch_addr, h->orig_insns[0]))) {
				ret = -ERANGE; goto err;
			}
			flen = 16;
		} else {
			code[1] = h->orig_insns[0];
			if (!emit_b(&code[2], ca + 8, h->patch_addr + 4)) { ret = -ERANGE; goto err; }
			flen = 12;
		}
	} else {
		u32 ldr = 0x58000040u | (u32)reg, ret_r = 0xd65f0000u | ((u32)reg << 5);
		u64 tgt = (u64)(h->patch_addr + 16);

		if (cond) {
			if (!emit_cond(&code[1], h->orig_insns[0], ca + 4, ca + 40)) { ret = -ERANGE; goto err; }
		} else code[1] = h->orig_insns[0];
		code[2] = h->orig_insns[1]; code[3] = h->orig_insns[2]; code[4] = h->orig_insns[3];
		code[5] = RZ_ARM64_NOP; code[6] = ldr; code[7] = ret_r;
		memcpy(&code[8], &tgt, sizeof(tgt));
		flen = 40;
		if (cond) {
			tgt = (u64)cond_target(h->patch_addr, h->orig_insns[0]);
			code[10] = ldr; code[11] = ret_r;
			memcpy(&code[12], &tgt, sizeof(tgt));
			flen = 56;
		}
	}
	if ((ret = ops->set_memory_ro(ca, 1)) || (ret = ops->set_memory_x(ca, 1))) goto err;
	ops->dcache_clean_inval_poc(ca, ca + flen);
	ops->icache_inval_pou(ca, ca + flen);
	isb();
	h->trampoline = code;
	return 0;
err:
	free_tramp(ops, code);
	return ret;
}

static int commit_patch(struct rz_inline_hook *h) {
	u32 rb[4];
	bool rb_failed = false;
	int ret = write_insns(h->ops, (void *)h->patch_addr, h->patch_insns,
			      h->orig_insns, h->patch_words, &rb_failed);

	if (!ret && (rz_compat_copy_from_kernel_nofault(rb, (void *)h->patch_addr, h->patch_words * 4) ||
		     memcmp(rb, h->patch_insns, h->patch_words * 4))) {
		if (write_insns(h->ops, (void *)h->patch_addr, h->orig_insns, NULL,
				h->patch_words, NULL))
			rb_failed = true;
		ret = -EFAULT;
	}
	if (ret) {
		if (!rb_failed) free_tramp(h->ops, h->trampoline);
		h->trampoline = NULL;
		return ret;
	}
	h->patched = true;
	return 0;
}

int rz_arm64_hook_install(struct rz_inline_hook *h, const struct rz_arm64_hook_ops *ops,
			  unsigned long func_addr, void *hook_fn, bool force_b16) {
	u32 w0 = 0;
	bool b4_ok, b16_ok;
	int i, reg = 16, ret;

	if (!h || !ops || !ops->module_alloc || !ops->patch_text_nosync) return -EINVAL;
	h->ops = ops; h->func_addr = func_addr; h->hook_fn = hook_fn;
	h->patch_mode = "none"; h->patch_words = 0; h->patched = false;

	if (rz_compat_copy_from_kernel_nofault(&w0, (void *)func_addr, sizeof(w0))) return -EFAULT;
	h->entry_offset = (w0 == RZ_ARM64_BTI_C || w0 == RZ_ARM64_BTI_JC) ? 4 : 0;
	h->patch_addr = func_addr + h->entry_offset;
	if (rz_compat_copy_from_kernel_nofault(h->orig_insns, (void *)h->patch_addr, sizeof(h->orig_insns)))
		return -EFAULT;

	b4_ok = (is_cond(h->orig_insns[0]) || is_safe_first(h->orig_insns[0])) &&
		cond_target_safe(h->patch_addr, h->orig_insns[0], 4) &&
		emit_b(&h->patch_insns[0], h->patch_addr, (unsigned long)hook_fn);
	b16_ok = cond_target_safe(h->patch_addr, h->orig_insns[0], 16) && pick_scratch(h) >= 0;
	for (i = is_cond(h->orig_insns[0]) ? 1 : 0; i < 4 && b16_ok; i++)
		if (!is_safe_first(h->orig_insns[i]) || is_cond(h->orig_insns[i])) b16_ok = false;

	if (!force_b16 && b4_ok) {
		if (!(ret = build_tramp(h, false, NULL))) {
			h->patch_words = RZ_ARM64_PATCH_B4;
			h->patch_mode = h->entry_offset ? "b+bti" : "b";
			return commit_patch(h);
		}
		if (!b16_ok) return ret;
	}
	if (!b16_ok) return -EINVAL;
	if ((ret = build_tramp(h, true, &reg))) return ret;
	{
		u64 tgt = (u64)hook_fn;

		h->patch_insns[0] = 0x58000040u | (u32)reg;
		h->patch_insns[1] = 0xd61f0000u | ((u32)reg << 5);
		memcpy(&h->patch_insns[2], &tgt, sizeof(tgt));
	}
	h->patch_words = RZ_ARM64_PATCH_LDR16;
	h->patch_mode = h->entry_offset ? "ldr+bti" : "ldr";
	return commit_patch(h);
}

int rz_arm64_hook_restore(struct rz_inline_hook *h) {
	int ret;

	if (!h || !h->patched || !h->ops) return 0;
	if (!(ret = write_insns(h->ops, (void *)h->patch_addr, h->orig_insns, NULL,
				h->patch_words, NULL)))
		h->patched = false;
	return ret;
}

void rz_arm64_hook_free(struct rz_inline_hook *h) {
	if (h && h->trampoline) { free_tramp(h->ops, h->trampoline); h->trampoline = NULL; }
}
