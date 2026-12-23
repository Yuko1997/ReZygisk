// SPDX-License-Identifier: GPL-2.0
/* Zero-ptrace, zero-soinfo, zero-memfd ARM64 injection & P2 PTE readback. */

#include <linux/completion.h>
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/ptrace.h>
#include <asm/sigcontext.h>
#include <asm/sysreg.h>
#include <asm/ucontext.h>

#include "include/rezygisk_ctl_uapi.h"
#include "rz_kernel.h"

#define RZ_ARM64_BTI_C         0xd503245fu
#define RZ_ARM64_SVC_0         0xd4000001u
#define RZ_PR_SET_VMA          0x53564d41ULL
#define RZ_TRAMP_PAGES         2u
#define RZ_TRAMP_CODE_MAX      0x300u
#define RZ_SIGFRAME_OFF        0x0b00u
#define RZ_INJECT_MAX_MAP_SIZE (256ULL * 1024ULL * 1024ULL)

enum rz_ctx_state { RZ_CTX_PENDING = 0, RZ_CTX_RUNNING = 1, RZ_CTX_CANCELLED = 2 };

struct rz_rt_sigframe { struct siginfo info; struct ucontext uc; };
struct rz_ifunc_entry { u64 target_va, resolver_va; };
struct rz_tw_base {
	struct callback_head work;
	struct completion done;
	atomic_t state, refcnt;
	int err;
};
struct rz_inject_ctx {
	struct rz_tw_base b;
	int32_t mode;
	u64 dlopen_addr, dlsym_addr, dlclose_addr, min_vaddr, map_size, entry_offset, state_va;
	u32 segs_count, relocs_count;
	struct rz_inject_seg *segs;
	struct rz_inject_reloc *relocs;
	char lib_path[256], tmp_path[256];
};
struct rz_unmap_ctx { struct rz_tw_base b; unsigned long va; size_t len; };

bool rz_inject_enabled = true;
module_param_named(inject, rz_inject_enabled, bool, 0600);

static bool rz_inject_active;
static atomic64_t rz_inj_attempts, rz_inj_armed, rz_inj_fallbacks, rz_inj_sig, rz_inj_res, rz_p2_reads;
static struct {
	unsigned long (*vm_mmap)(struct file *, unsigned long, unsigned long,
				 unsigned long, unsigned long, unsigned long);
	int (*vm_munmap)(unsigned long, size_t);
	int (*do_mprotect)(unsigned long, size_t, unsigned long, int);
	long (*sys_mprotect)(const struct pt_regs *);
	struct file *(*filp_open)(const char *, int, umode_t);
	int (*filp_close)(struct file *, fl_owner_t);
} rz_inj;

static void ctx_put(struct rz_inject_ctx *c) {
	if (c && atomic_dec_and_test(&c->b.refcnt)) { kvfree(c->segs); kvfree(c->relocs); kfree(c); }
}
static void unmap_put(struct rz_unmap_ctx *c) {
	if (c && atomic_dec_and_test(&c->b.refcnt)) kfree(c);
}

#if defined(__aarch64__)
static struct task_struct *find_task_checked(pid_t pid, u64 boot) {
	struct task_struct *t;

	rcu_read_lock();
	t = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (t) {
		if (boot && t->start_boottime != boot) t = NULL;
		else get_task_struct(t);
	}
	rcu_read_unlock();
	return t;
}

static long gup_single(struct mm_struct *mm, unsigned long addr, unsigned int f, struct page **p) {
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
	return get_user_pages_remote(mm, addr, 1, f, p, NULL, NULL);
#else
	return get_user_pages_remote(mm, addr, 1, f, p, NULL);
#endif
}

static int validate_layout(const struct rz_inject_ctx *c) {
	u64 vend, send, fend;
	u32 i, nif = 0;

	if (!c->segs || !c->segs_count || c->segs_count > RZ_INJECT_MAX_SEGS || !c->map_size ||
	    (c->min_vaddr & ~PAGE_MASK) || (c->map_size & ~PAGE_MASK) ||
	    c->map_size > RZ_INJECT_MAX_MAP_SIZE)
		return -EINVAL;
	if (check_add_overflow(c->min_vaddr, c->map_size, &vend)) return -EOVERFLOW;
	if (c->entry_offset < c->min_vaddr || c->entry_offset >= vend) return -EINVAL;
	for (i = 0; i < c->segs_count; i++) {
		const struct rz_inject_seg *s = &c->segs[i];

		if (s->filesz > s->memsz || s->vaddr < c->min_vaddr ||
		    (s->filesz && (s->vaddr & ~PAGE_MASK) != (s->offset & ~PAGE_MASK)) ||
		    (s->prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC)))
			return -EINVAL;
		if (check_add_overflow(s->vaddr, s->memsz, &send) ||
		    check_add_overflow(s->offset, s->filesz, &fend))
			return -EOVERFLOW;
		if (send > vend) return -EINVAL;
	}
	for (i = 0; i < c->relocs_count; i++) {
		const struct rz_inject_reloc *r = &c->relocs[i];

		if (!c->relocs || r->r_offset < c->min_vaddr) return -EINVAL;
		if (check_add_overflow(r->r_offset, (u64)sizeof(u64), &send)) return -EOVERFLOW;
		if (send > vend) return -EINVAL;
		if (r->kind == RZ_RELOC_IRELATIVE) {
			if (++nif > RZ_INJECT_MAX_IFUNCS) return -ENOSPC;
		} else if (r->kind != RZ_RELOC_RELATIVE && r->kind != RZ_RELOC_ABS64) {
			return -EINVAL;
		}
	}
	return 0;
}

static inline u32 a64_imm19(u32 op, u32 rt, size_t cur, size_t tgt) {
	return op | (((u32)(((s32)tgt - (s32)cur) >> 2) & 0x7ffffu) << 5) | (rt & 0x1fu);
}

static noinline int __nocfi map_segments(struct rz_inject_ctx *c, u8 *pbuf,
					 unsigned long *out_base, unsigned long *out_entry,
					 u32 *out_ifuncs) {
	struct file *filp = rz_inj.filp_open(c->lib_path, O_RDONLY, 0);
	unsigned long base, bias;
	struct rz_ifunc_entry *ifuncs = (struct rz_ifunc_entry *)(pbuf + 0x680);
	u32 i, nif = 0;
	int ret;

	if (IS_ERR(filp)) return (int)PTR_ERR(filp);
	base = rz_inj.vm_mmap(NULL, 0x100000000UL, c->map_size, PROT_NONE,
			      MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(base)) { rz_inj.filp_close(filp, NULL); return (int)(long)base; }
	bias = base - (unsigned long)c->min_vaddr;

	for (i = 0; i < c->segs_count; i++) {
		const struct rz_inject_seg *s = &c->segs[i];
		unsigned long sp = ((unsigned long)s->vaddr + bias) & PAGE_MASK;
		unsigned long spe = PAGE_ALIGN((unsigned long)s->vaddr + (unsigned long)s->memsz + bias);
		unsigned long fe = (unsigned long)s->vaddr + (unsigned long)s->filesz + bias;
		unsigned long fpe = s->filesz ? PAGE_ALIGN(fe) : sp, m;

		if (s->filesz) {
			m = rz_inj.vm_mmap(filp, sp, fpe - sp, PROT_READ | PROT_WRITE,
					   MAP_FIXED | MAP_PRIVATE, (unsigned long)s->offset & PAGE_MASK);
			if (IS_ERR_VALUE(m)) { ret = (int)(long)m; goto err; }
			if (fpe > fe) {
				static const u8 zeros[256];
				unsigned long off = 0, tail = fpe - fe;

				while (off < tail) {
					unsigned long chunk = min_t(unsigned long, sizeof(zeros), tail - off);

					if (copy_to_user((void __user *)(fe + off), zeros, chunk)) {
						ret = -EFAULT;
						goto err;
					}
					off += chunk;
				}
			}
		}
		if (spe > fpe) {
			m = rz_inj.vm_mmap(NULL, fpe, spe - fpe, PROT_READ | PROT_WRITE,
					   MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, 0);
			if (IS_ERR_VALUE(m)) { ret = (int)(long)m; goto err; }
		}
	}
	rz_inj.filp_close(filp, NULL);
	filp = NULL;

	for (i = 0; i < c->relocs_count; i++) {
		const struct rz_inject_reloc *r = &c->relocs[i];
		unsigned long tgt = bias + (unsigned long)r->r_offset;
		u64 val;

		if (r->kind == RZ_RELOC_IRELATIVE) {
			ifuncs[nif++] = (struct rz_ifunc_entry){ tgt, (u64)bias + r->value };
			continue;
		}
		val = r->kind == RZ_RELOC_RELATIVE ? ((u64)bias + r->value) : r->value;
		if (copy_to_user((void __user *)tgt, &val, sizeof(val))) { ret = -EFAULT; goto err; }
	}
	for (i = 0; i < c->segs_count; i++) {
		const struct rz_inject_seg *s = &c->segs[i];
		unsigned long sp = ((unsigned long)s->vaddr + bias) & PAGE_MASK;
		unsigned long spe = PAGE_ALIGN((unsigned long)s->vaddr + (unsigned long)s->memsz + bias);
		unsigned long prot = s->prot & (PROT_READ | PROT_WRITE | PROT_EXEC);

		if (spe > sp) {
			if (rz_inj.do_mprotect) {
				ret = rz_inj.do_mprotect(sp, spe - sp, prot, -1);
			} else {
				struct pt_regs r = { .regs = { sp, spe - sp, prot } };

				ret = (int)rz_inj.sys_mprotect(&r);
			}
			if (ret) goto err;
		}
	}
	*out_base = base;
	*out_entry = bias + (unsigned long)c->entry_offset;
	*out_ifuncs = nif;
	return 0;
err:
	if (filp) rz_inj.filp_close(filp, NULL);
	rz_inj.vm_munmap(base, c->map_size);
	return ret;
}

static bool tw_claim(struct rz_tw_base *b) {
	if (atomic_cmpxchg(&b->state, RZ_CTX_PENDING, RZ_CTX_RUNNING) != RZ_CTX_PENDING ||
	    (current->flags & PF_EXITING) || fatal_signal_pending(current)) {
		b->err = -ECANCELED;
		complete(&b->done);
		return false;
	}
	return true;
}

static noinline void __nocfi inj_tw_cb(struct callback_head *head) {
	static const u32 fpsimd_hdr[] = {
		0xf9000274, 0xd53b4434, 0xb9000a74, 0xd53b4414, 0xb9000e74, 0x91004274,
	};
	static const u32 sp_align_prctl[] = {
		0xa9007e9f, 0x910003f4, 0x927cee94, 0x9100029f, 0xd28014e8,
	};
	struct rz_inject_ctx *ctx = container_of(head, struct rz_inject_ctx, b.work);
	struct pt_regs *regs;
	unsigned long map_addr = 0, rbase = 0, entry_fn = 0;
	u32 ifuncs = 0, *insns;
	u8 *pbuf = NULL;
	struct rz_rt_sigframe *sf;
	size_t idx = 0, code_bytes, fpsimd_off, k;
	struct page *page = NULL;
	long pinned;
	int err;

	BUILD_BUG_ON(sizeof(struct siginfo) != 128);
	BUILD_BUG_ON(RZ_SIGFRAME_OFF + sizeof(struct rz_rt_sigframe) > RZ_TRAMP_PAGES * PAGE_SIZE);
	if (!tw_claim(&ctx->b)) goto out_drop;

	regs = task_pt_regs(current);
	if (in_syscall(regs)) {
		long rv = (long)regs->regs[0];

		if (rv == -ERESTART_RESTARTBLOCK) { ctx->b.err = -EAGAIN; goto out_done; }
		if (rv == -ERESTARTNOHAND || rv == -ERESTARTSYS || rv == -ERESTARTNOINTR) {
			regs->regs[0] = regs->orig_x0;
			regs->pc -= 4;
		}
		regs->syscallno = -1;
	}

	map_addr = rz_inj.vm_mmap(NULL, 0, RZ_TRAMP_PAGES * PAGE_SIZE,
				  PROT_READ | PROT_WRITE | PROT_EXEC,
				  MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(map_addr)) { ctx->b.err = (int)(long)map_addr; goto out_done; }
	if (!(pbuf = kzalloc(RZ_TRAMP_PAGES * PAGE_SIZE, GFP_KERNEL))) { err = -ENOMEM; goto err_unmap; }
	if (ctx->mode == RZ_INJECT_MODE_CSOLOADER &&
	    (err = map_segments(ctx, pbuf, &rbase, &entry_fn, &ifuncs)))
		goto err_unmap;

	sf = (struct rz_rt_sigframe *)(pbuf + RZ_SIGFRAME_OFF);
	sf->uc.uc_stack.ss_sp = (void __user *)current->sas_ss_sp;
	sf->uc.uc_stack.ss_flags = current->sas_ss_flags;
	sf->uc.uc_stack.ss_size = current->sas_ss_size;
	memcpy(&sf->uc.uc_sigmask, &current->blocked, sizeof(current->blocked));
	for (k = 0; k < 31; k++) sf->uc.uc_mcontext.regs[k] = regs->regs[k];
	sf->uc.uc_mcontext.sp = regs->sp;
	sf->uc.uc_mcontext.pc = regs->pc;
	sf->uc.uc_mcontext.pstate = regs->pstate;
	fpsimd_off = RZ_SIGFRAME_OFF + offsetof(struct rz_rt_sigframe, uc.uc_mcontext.__reserved);

	insns = (u32 *)pbuf;
#define EMIT_LDR(rt, off) do { insns[idx] = a64_imm19(0x58000000u, (rt), idx * 4, (off)); idx++; } while (0)
#define EMIT_ARR(a) do { memcpy(&insns[idx], (a), sizeof(a)); idx += ARRAY_SIZE(a); } while (0)
	insns[idx++] = RZ_ARM64_BTI_C;
	EMIT_LDR(19, 0x350); EMIT_LDR(20, 0x358);
	EMIT_ARR(fpsimd_hdr);
	for (k = 0; k < 16; k++)
		insns[idx++] = 0xac810000u | ((u32)(2 * k + 1) << 10) | (20u << 5) | (u32)(2 * k);
	EMIT_ARR(sp_align_prctl);
	EMIT_LDR(0, 0x300); insns[idx++] = 0xaa1f03e1;
	EMIT_LDR(2, 0x308); EMIT_LDR(3, 0x360); EMIT_LDR(4, 0x310);
	insns[idx++] = RZ_ARM64_SVC_0;
	EMIT_LDR(19, 0x318);

	if (ctx->mode == RZ_INJECT_MODE_CSOLOADER) {
		size_t lp, done_if, skip;

		if (ifuncs) {
			EMIT_LDR(20, 0x320); EMIT_LDR(21, 0x328);
			lp = idx; done_if = idx++;
			insns[idx++] = 0xa8c14296; insns[idx++] = 0xd63f0200;
			insns[idx++] = 0xf90002c0; insns[idx++] = 0xd10006b5;
			insns[idx] = 0x14000000u | ((u32)(((s32)(lp * 4) - (s32)(idx * 4)) >> 2) & 0x03ffffffu);
			idx++;
			insns[done_if] = a64_imm19(0xb4000000u, 21, done_if * 4, idx * 4);
		}
		EMIT_LDR(0, 0x330); EMIT_LDR(1, 0x338);
		insns[idx++] = 0xf9001260; insns[idx++] = 0xf9001661;
		EMIT_LDR(16, 0x340);
		insns[idx++] = 0xf9000a70; insns[idx++] = 0xaa1f03e2;
		insns[idx++] = 0xaa1f03e3; insns[idx++] = 0xd63f0200;
		skip = idx++;
		insns[idx++] = 0xd2800020; insns[idx++] = 0xf9000e60;
		insns[skip] = a64_imm19(0x35000000u, 0, skip * 4, idx * 4);
	} else {
		size_t c1, c2, cr, fail;

		EMIT_LDR(0, 0x320); insns[idx++] = 0xd2800041; EMIT_LDR(16, 0x328);
		insns[idx++] = 0xd63f0200; insns[idx++] = 0xf9000660; c1 = idx++;
		EMIT_LDR(1, 0x330); EMIT_LDR(16, 0x338);
		insns[idx++] = 0xd63f0200; insns[idx++] = 0xf9000a60; c2 = idx++;
		insns[idx++] = 0xaa0003f0; insns[idx++] = 0xf9400660; EMIT_LDR(1, 0x340);
		insns[idx++] = 0xaa1f03e2; insns[idx++] = 0xd63f0200; cr = idx++;
		insns[idx++] = 0xd2800020; insns[idx++] = 0xf9000e60; fail = idx;
		insns[c1] = a64_imm19(0xb4000000u, 0, c1 * 4, fail * 4);
		insns[c2] = a64_imm19(0xb4000000u, 0, c2 * 4, fail * 4);
		insns[cr] = a64_imm19(0x35000000u, 0, cr * 4, fail * 4);
	}
	insns[idx++] = 0xd2800020; insns[idx++] = 0xd5033bbf; insns[idx++] = 0xf9000260;
	EMIT_LDR(0, 0x348);
	insns[idx++] = 0x9100001f; insns[idx++] = 0xd2801168; insns[idx++] = RZ_ARM64_SVC_0;
#undef EMIT_LDR
#undef EMIT_ARR

	code_bytes = idx * sizeof(u32);
	if (WARN_ON_ONCE(code_bytes > RZ_TRAMP_CODE_MAX)) { err = -ENOSPC; goto err_unmap; }

	*(u64 *)(pbuf + 0x300) = RZ_PR_SET_VMA;
	*(u64 *)(pbuf + 0x308) = map_addr;
	*(u64 *)(pbuf + 0x310) = map_addr + 0x380;
	*(u64 *)(pbuf + 0x318) = map_addr + 0x600;
	if (ctx->mode == RZ_INJECT_MODE_CSOLOADER) {
		*(u64 *)(pbuf + 0x320) = map_addr + 0x680; *(u64 *)(pbuf + 0x328) = ifuncs;
		*(u64 *)(pbuf + 0x330) = rbase; *(u64 *)(pbuf + 0x338) = ctx->map_size;
		*(u64 *)(pbuf + 0x340) = entry_fn;
	} else {
		*(u64 *)(pbuf + 0x320) = map_addr + 0x400; *(u64 *)(pbuf + 0x328) = ctx->dlopen_addr;
		*(u64 *)(pbuf + 0x330) = map_addr + 0x3c0; *(u64 *)(pbuf + 0x338) = ctx->dlsym_addr;
		*(u64 *)(pbuf + 0x340) = ctx->dlclose_addr;
	}
	*(u64 *)(pbuf + 0x348) = map_addr + RZ_SIGFRAME_OFF;
	*(u64 *)(pbuf + 0x350) = map_addr + fpsimd_off;
	*(u64 *)(pbuf + 0x358) = ((u64)sizeof(struct fpsimd_context) << 32) | FPSIMD_MAGIC;
	*(u64 *)(pbuf + 0x360) = (u64)RZ_TRAMP_PAGES * PAGE_SIZE;
	strscpy((char *)(pbuf + 0x380), "dalvik-jit-code-cache", 64);
	strscpy((char *)(pbuf + 0x3c0), "entry_dlopen", 32);
	strscpy((char *)(pbuf + 0x400), ctx->lib_path, 256);
	strscpy((char *)(pbuf + 0x500), ctx->tmp_path, 256);

	err = copy_to_user((void __user *)map_addr, pbuf, RZ_TRAMP_PAGES * PAGE_SIZE) ? -EFAULT : 0;
	kfree(pbuf); pbuf = NULL;
	if (err) goto err_unmap;

	mmap_read_lock(current->mm);
	pinned = gup_single(current->mm, map_addr, 0, &page);
	mmap_read_unlock(current->mm);
	if (pinned != 1 || !page) { err = pinned < 0 ? (int)pinned : -EFAULT; goto err_unmap; }
	{
		unsigned long ka = (unsigned long)kmap_local_page(page);
		unsigned long ln = 4u << ((read_sysreg(ctr_el0) >> 16) & 0xfu);
		unsigned long a, end = round_up(ka + code_bytes, ln);

		for (a = round_down(ka, ln); a < end; a += ln)
			asm volatile("dc cvau, %0" :: "r"(a) : "memory");
		asm volatile("dsb ish; ic ialluis; dsb ish; isb" ::: "memory");
		kunmap_local((void *)ka);
		put_page(page);
	}
	regs->pstate &= ~(3ULL << 10);
	regs->pc = map_addr;
	ctx->state_va = map_addr + 0x600;
	ctx->b.err = 0;
	atomic64_inc(&rz_inj_armed);
	goto out_done;
err_unmap:
	kfree(pbuf);
	if (rbase) rz_inj.vm_munmap(rbase, ctx->map_size);
	rz_inj.vm_munmap(map_addr, RZ_TRAMP_PAGES * PAGE_SIZE);
	ctx->b.err = err;
out_done:
	complete(&ctx->b.done);
out_drop:
	ctx_put(ctx);
	rz_module_put();
}

static noinline void __nocfi unmap_tw_cb(struct callback_head *head) {
	struct rz_unmap_ctx *c = container_of(head, struct rz_unmap_ctx, b.work);
	struct pt_regs *regs;

	if (!tw_claim(&c->b)) goto out;
	regs = task_pt_regs(current);
	c->b.err = (regs->pc >= c->va && regs->pc < c->va + c->len)
		? -EAGAIN : rz_inj.vm_munmap(c->va, c->len);
	complete(&c->b.done);
out:
	unmap_put(c);
	rz_module_put();
}

static int dispatch_tw(struct task_struct *task, struct rz_tw_base *b,
		       task_work_func_t fn, unsigned int ms, bool track) {
	int rc;

	init_completion(&b->done);
	atomic_set(&b->state, RZ_CTX_PENDING);
	atomic_set(&b->refcnt, 1);
	init_task_work(&b->work, fn);
	if (!rz_module_get()) { put_task_struct(task); return -ENODEV; }
	atomic_set(&b->refcnt, 2);
	rc = rz_compat_task_work_add(task, &b->work, TWA_SIGNAL);
	if (!rc) {
		if (track) atomic64_inc(&rz_inj_sig);
	} else if (rc != -ESRCH) {
		rc = rz_compat_task_work_add(task, &b->work, TWA_RESUME);
		if (!rc && track) atomic64_inc(&rz_inj_res);
	}
	put_task_struct(task);
	if (rc) { rz_module_put(); atomic_set(&b->refcnt, 1); return rc; }
	if (!wait_for_completion_timeout(&b->done, msecs_to_jiffies(ms))) {
		if (atomic_cmpxchg(&b->state, RZ_CTX_PENDING, RZ_CTX_CANCELLED) == RZ_CTX_PENDING)
			return -ETIMEDOUT;
		wait_for_completion(&b->done);
	}
	return b->err;
}
#endif

int rz_inject_arm(struct rz_inject_req *req) {
#if !defined(__aarch64__)
	return -EOPNOTSUPP;
#else
	struct task_struct *task;
	struct rz_inject_ctx *ctx;
	int rc;

	if (!READ_ONCE(rz_inject_active) || !READ_ONCE(rz_inject_enabled)) return -ENODEV;
	if (!req || req->pid <= 0 || req->lib_path[0] != '/' || req->tmp_path[0] != '/') return -EINVAL;
	if (req->mode == RZ_INJECT_MODE_CSOLOADER) {
		if (!req->segs_ptr || !req->segs_count || req->segs_count > RZ_INJECT_MAX_SEGS ||
		    req->relocs_count > RZ_INJECT_MAX_RELOCS || !req->map_size)
			return -EINVAL;
	} else if (req->mode != RZ_INJECT_MODE_DLOPEN ||
		   !req->dlopen_addr || !req->dlsym_addr || !req->dlclose_addr) {
		return -EINVAL;
	}

	atomic64_inc(&rz_inj_attempts);
	if (!(task = find_task_checked(req->pid, req->expected_start_boottime))) return -ESRCH;
	if (!(ctx = kzalloc(sizeof(*ctx), GFP_KERNEL))) { put_task_struct(task); return -ENOMEM; }
	atomic_set(&ctx->b.refcnt, 1);
	ctx->mode = req->mode; ctx->dlopen_addr = req->dlopen_addr;
	ctx->dlsym_addr = req->dlsym_addr; ctx->dlclose_addr = req->dlclose_addr;
	ctx->min_vaddr = req->min_vaddr; ctx->map_size = req->map_size;
	ctx->entry_offset = req->entry_offset; ctx->segs_count = req->segs_count;
	ctx->relocs_count = req->relocs_count;
	strscpy(ctx->lib_path, req->lib_path, sizeof(ctx->lib_path));
	strscpy(ctx->tmp_path, req->tmp_path, sizeof(ctx->tmp_path));

	if (ctx->mode == RZ_INJECT_MODE_CSOLOADER) {
		size_t ssz = ctx->segs_count * sizeof(*ctx->segs);

		if (!(ctx->segs = kvzalloc(ssz, GFP_KERNEL))) { rc = -ENOMEM; goto err; }
		if (copy_from_user(ctx->segs, (void __user *)(uintptr_t)req->segs_ptr, ssz)) { rc = -EFAULT; goto err; }
		if (ctx->relocs_count) {
			size_t rsz = ctx->relocs_count * sizeof(*ctx->relocs);

			if (!(ctx->relocs = kvzalloc(rsz, GFP_KERNEL))) { rc = -ENOMEM; goto err; }
			if (copy_from_user(ctx->relocs, (void __user *)(uintptr_t)req->relocs_ptr, rsz)) { rc = -EFAULT; goto err; }
		}
		if ((rc = validate_layout(ctx))) goto err;
	}
	rc = dispatch_tw(task, &ctx->b, inj_tw_cb, 300, true);
	if (!rc) req->state_va = ctx->state_va; else atomic64_inc(&rz_inj_fallbacks);
	ctx_put(ctx);
	return rc;
err:
	put_task_struct(task);
	ctx_put(ctx);
	return rc;
#endif
}

int rz_inject_unmap(const struct rz_inject_unmap_req *req) {
#if !defined(__aarch64__)
	return -EOPNOTSUPP;
#else
	struct task_struct *task;
	struct rz_unmap_ctx *ctx;
	int rc;

	if (!READ_ONCE(rz_inject_active)) return -ENODEV;
	if (!req || req->pid <= 0 || !req->remote_va || !req->len ||
	    (req->remote_va & ~PAGE_MASK) || (req->len & ~PAGE_MASK))
		return -EINVAL;
	if (!(task = find_task_checked(req->pid, req->expected_start_boottime))) return -ESRCH;
	if (!(ctx = kzalloc(sizeof(*ctx), GFP_KERNEL))) { put_task_struct(task); return -ENOMEM; }
	ctx->va = (unsigned long)req->remote_va;
	ctx->len = (size_t)req->len;
	rc = dispatch_tw(task, &ctx->b, unmap_tw_cb, 200, false);
	unmap_put(ctx);
	return rc;
#endif
}

int rz_inject_p2_read(const struct rz_p2_read_req *req) {
#if !defined(__aarch64__)
	return -EOPNOTSUPP;
#else
	struct task_struct *task;
	struct mm_struct *mm;
	struct page *page = NULL;
	unsigned long off;
	void *ka;
	long pinned;
	u8 kbuf[128];

	if (!READ_ONCE(rz_inject_active)) return -ENODEV;
	if (!req || req->pid <= 0 || !req->remote_va || !req->out_buf ||
	    !req->len || req->len > sizeof(kbuf) || ((off = req->remote_va & ~PAGE_MASK) + req->len > PAGE_SIZE))
		return -EINVAL;
	if (!(task = find_task_checked(req->pid, req->expected_start_boottime))) return -ESRCH;
	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm) return -EINVAL;
	mmap_read_lock(mm);
	pinned = gup_single(mm, (unsigned long)req->remote_va, FOLL_FORCE, &page);
	mmap_read_unlock(mm);
	mmput(mm);
	if (pinned != 1 || !page) return pinned < 0 ? (int)pinned : -EFAULT;
	ka = kmap_local_page(page);
	memcpy(kbuf, (const u8 *)ka + off, req->len);
	kunmap_local(ka);
	put_page(page);
	if (copy_to_user((void __user *)(uintptr_t)req->out_buf, kbuf, req->len)) return -EFAULT;
	atomic64_inc(&rz_p2_reads);
	return 0;
#endif
}

int rz_inject_handle_cmd(char *cmd) {
	if (!READ_ONCE(rz_inject_active)) return -ENODEV;
	if (!strcmp(cmd, "on") || !strcmp(cmd, "enable=1")) WRITE_ONCE(rz_inject_enabled, true);
	else if (!strcmp(cmd, "off") || !strcmp(cmd, "enable=0")) WRITE_ONCE(rz_inject_enabled, false);
	else return -EINVAL;
	return 0;
}

int rz_inject_format_status(struct rz_strbuf *sb) {
	if (!READ_ONCE(rz_inject_active)) return -ENODEV;
	rz_sb_printf(sb,
		     "state=loaded\nenabled=%u\nattempts=%llu\narmed=%llu\nfallbacks=%llu\n"
		     "twa_signal=%llu\ntwa_resume=%llu\np2_reads=%llu\nabi=1\n",
		     READ_ONCE(rz_inject_enabled) ? 1 : 0, atomic64_read(&rz_inj_attempts),
		     atomic64_read(&rz_inj_armed), atomic64_read(&rz_inj_fallbacks),
		     atomic64_read(&rz_inj_sig), atomic64_read(&rz_inj_res), atomic64_read(&rz_p2_reads));
	return 0;
}

int rz_inject_init(void) {
	const struct rz_sym_entry syms[] = {
		{ &rz_inj.vm_mmap, "vm_mmap", false }, { &rz_inj.vm_munmap, "vm_munmap", false },
		{ &rz_inj.do_mprotect, "do_mprotect_pkey", true },
		{ &rz_inj.sys_mprotect, "__arm64_sys_mprotect", true },
		{ &rz_inj.filp_open, "filp_open", false }, { &rz_inj.filp_close, "filp_close", false },
	};
	int ret;

	if (rz_inject_active) return 0;
	if ((ret = rz_compat_init_mask(RZ_SYM_TW_ADD)) || (ret = rz_resolve_syms(syms, ARRAY_SIZE(syms))))
		return ret;
	if (!rz_inj.do_mprotect && !rz_inj.sys_mprotect) return -ENOENT;
	WRITE_ONCE(rz_inject_active, true);
	return 0;
}

void rz_inject_exit(void) { WRITE_ONCE(rz_inject_active, false); }
