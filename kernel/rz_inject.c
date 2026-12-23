// SPDX-License-Identifier: GPL-2.0
/*
 * Zero-ptrace, zero-soinfo, zero-memfd ARM64 injection & P2 PTE readback.
 *
 * Uses struct pid * + start_boottime generation check, TWA_SIGNAL task_work
 * (with TWA_RESUME fallback), disk PT_LOAD segment mapping via vm_mmap +
 * EL0 IFUNC resolution + PR_SET_VMA_ANON_NAME disguise + BTI-safe ret x16,
 * and P2 remote readback via get_user_pages_remote() + kmap_local_page().
 */

#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/barrier.h>
#include <asm/ptrace.h>
#include <asm/sigcontext.h>
#include <asm/sysreg.h>
#include <asm/ucontext.h>
#include <asm/unistd.h>

#include "include/rezygisk_ctl_uapi.h"
#include "rz_kernel.h"

#define RZ_ARM64_BTI_C 0xd503245fu
#define RZ_ARM64_SVC_0 0xd4000001u
#define RZ_PR_SET_VMA  0x53564d41ULL
#define RZ_TRAMP_PAGES    2u
#define RZ_TRAMP_CODE_MAX 0x300u
#define RZ_SIGFRAME_OFF   0x0b00u
#define RZ_INJECT_MAX_MAP_SIZE (256ULL * 1024ULL * 1024ULL)

enum rz_inject_ctx_state {
    RZ_CTX_PENDING   = 0,
    RZ_CTX_RUNNING   = 1,
    RZ_CTX_CANCELLED = 2,
};

struct rz_rt_sigframe {
    struct siginfo info;
    struct ucontext uc;
};

bool rz_inject_enabled = true;
module_param_named(inject, rz_inject_enabled, bool, 0600);
MODULE_PARM_DESC(inject,
                 "Enable kernel zero-ptrace injection (default: true)");

static bool rz_inject_active;
static atomic64_t rz_inject_attempts = ATOMIC64_INIT(0);
static atomic64_t rz_inject_armed = ATOMIC64_INIT(0);
static atomic64_t rz_inject_fallbacks = ATOMIC64_INIT(0);
static atomic64_t rz_inject_twa_signal = ATOMIC64_INIT(0);
static atomic64_t rz_inject_twa_resume = ATOMIC64_INIT(0);
static atomic64_t rz_p2_reads = ATOMIC64_INIT(0);

typedef int (*rz_inj_tw_add_fn)(struct task_struct *, struct callback_head *,
                                enum task_work_notify_mode);
typedef unsigned long (*rz_inj_vm_mmap_fn)(struct file *, unsigned long,
                                           unsigned long, unsigned long,
                                           unsigned long, unsigned long);
typedef int (*rz_inj_vm_munmap_fn)(unsigned long, size_t);
typedef int (*rz_inj_mprotect_fn)(unsigned long, size_t, unsigned long, int);
typedef long (*rz_inj_sys_mprotect_fn)(const struct pt_regs *);
typedef struct file *(*rz_inj_filp_open_fn)(const char *, int, umode_t);
typedef int (*rz_inj_filp_close_fn)(struct file *, fl_owner_t);

static rz_inj_tw_add_fn rz_inj_tw_add;
static rz_inj_vm_mmap_fn rz_inj_vm_mmap;
static rz_inj_vm_munmap_fn rz_inj_vm_munmap;
static rz_inj_mprotect_fn rz_inj_do_mprotect;
static rz_inj_sys_mprotect_fn rz_inj_sys_mprotect;
static rz_inj_filp_open_fn rz_inj_filp_open;
static rz_inj_filp_close_fn rz_inj_filp_close;

struct rz_ifunc_entry {
    u64 target_va;
    u64 resolver_va;
};

struct rz_inject_ctx {
    struct callback_head work;
    struct completion done;
    atomic_t state;
    atomic_t refcnt;
    int err;
    int32_t mode;
    uint64_t dlopen_addr;
    uint64_t dlsym_addr;
    uint64_t dlclose_addr;
    uint64_t min_vaddr;
    uint64_t map_size;
    uint64_t entry_offset;
    uint32_t segs_count;
    uint32_t relocs_count;
    struct rz_inject_seg *segs;
    struct rz_inject_reloc *relocs;
    char lib_path[256];
    char tmp_path[256];
    uint64_t state_va;
};

struct rz_unmap_ctx {
    struct callback_head work;
    struct completion done;
    atomic_t state;
    atomic_t refcnt;
    int err;
    unsigned long va;
    size_t len;
};

static void rz_free_ctx(struct rz_inject_ctx *ctx) {
    if (!ctx) return;
    kvfree(ctx->segs);
    kvfree(ctx->relocs);
    kfree(ctx);
}

static void rz_ctx_put(struct rz_inject_ctx *ctx) {
    if (ctx && atomic_dec_and_test(&ctx->refcnt))
        rz_free_ctx(ctx);
}

static void rz_unmap_ctx_put(struct rz_unmap_ctx *ctx) {
    if (ctx && atomic_dec_and_test(&ctx->refcnt))
        kfree(ctx);
}

#if defined(__aarch64__)
static inline unsigned int rz_dcache_line_size(void) {
    u64 ctr = read_sysreg(ctr_el0);

    return 4u << ((ctr >> 16) & 0xfu);
}

static long rz_gup_remote_single(struct mm_struct *mm, unsigned long addr,
                                 unsigned int gup_flags, struct page **page) {
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
    return get_user_pages_remote(mm, addr, 1, gup_flags, page, NULL, NULL);
#else
    return get_user_pages_remote(mm, addr, 1, gup_flags, page, NULL);
#endif
}

static int rz_inject_validate_layout(const struct rz_inject_ctx *ctx) {
    u64 vaddr_end;
    u32 i;
    u32 ifunc_count = 0;

    if (!ctx->segs || ctx->segs_count == 0 ||
        ctx->segs_count > RZ_INJECT_MAX_SEGS || !ctx->map_size)
        return -EINVAL;
    if ((ctx->min_vaddr & ~PAGE_MASK) || (ctx->map_size & ~PAGE_MASK))
        return -EINVAL;
    if (ctx->map_size > RZ_INJECT_MAX_MAP_SIZE)
        return -EINVAL;
    if (check_add_overflow(ctx->min_vaddr, ctx->map_size, &vaddr_end))
        return -EOVERFLOW;
    if (ctx->entry_offset < ctx->min_vaddr || ctx->entry_offset >= vaddr_end)
        return -EINVAL;

    for (i = 0; i < ctx->segs_count; i++) {
        const struct rz_inject_seg *seg = &ctx->segs[i];
        u64 seg_end;
        u64 file_end_off;

        if (seg->filesz > seg->memsz) return -EINVAL;
        if (seg->filesz > 0 &&
            (seg->vaddr & ~PAGE_MASK) != (seg->offset & ~PAGE_MASK))
            return -EINVAL;
        if (seg->vaddr < ctx->min_vaddr) return -EINVAL;
        if (check_add_overflow(seg->vaddr, seg->memsz, &seg_end))
            return -EOVERFLOW;
        if (seg_end > vaddr_end) return -EINVAL;
        if (check_add_overflow(seg->offset, seg->filesz, &file_end_off))
            return -EOVERFLOW;
        if (seg->prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC)) return -EINVAL;
    }

    if (ctx->relocs_count > 0) {
        if (!ctx->relocs) return -EINVAL;
        for (i = 0; i < ctx->relocs_count; i++) {
            const struct rz_inject_reloc *r = &ctx->relocs[i];
            u64 rel_end;

            if (r->r_offset < ctx->min_vaddr) return -EINVAL;
            if (check_add_overflow(r->r_offset, (u64)sizeof(u64), &rel_end))
                return -EOVERFLOW;
            if (rel_end > vaddr_end) return -EINVAL;
            if (r->kind == RZ_RELOC_IRELATIVE) {
                if (++ifunc_count > RZ_INJECT_MAX_IFUNCS) return -ENOSPC;
            } else if (r->kind != RZ_RELOC_RELATIVE &&
                       r->kind != RZ_RELOC_ABS64) {
                return -EINVAL;
            }
        }
    }

    return 0;
}

static int __nocfi rz_inj_call_tw_add(struct task_struct *t,
                                      struct callback_head *w,
                                      enum task_work_notify_mode mode) {
    return rz_inj_tw_add(t, w, mode);
}

static unsigned long __nocfi rz_inj_call_vm_mmap(struct file *file,
                                                 unsigned long addr,
                                                 unsigned long len,
                                                 unsigned long prot,
                                                 unsigned long flags,
                                                 unsigned long pgoff) {
    return rz_inj_vm_mmap(file, addr, len, prot, flags, pgoff);
}

static int __nocfi rz_inj_call_vm_munmap(unsigned long start, size_t len) {
    return rz_inj_vm_munmap(start, len);
}

static int __nocfi rz_inj_call_mprotect(unsigned long start, size_t len,
                                        unsigned long prot) {
    if (rz_inj_do_mprotect)
        return rz_inj_do_mprotect(start, len, prot, -1);
    if (rz_inj_sys_mprotect) {
        struct pt_regs regs = { 0 };

        regs.regs[0] = start;
        regs.regs[1] = len;
        regs.regs[2] = prot;
        return (int)rz_inj_sys_mprotect(&regs);
    }
    return -ENOSYS;
}

static struct file *__nocfi rz_inj_call_filp_open(const char *path, int flags,
                                                  umode_t mode) {
    return rz_inj_filp_open(path, flags, mode);
}

static int __nocfi rz_inj_call_filp_close(struct file *filp, fl_owner_t id) {
    return rz_inj_filp_close(filp, id);
}

static inline u32 rz_arm64_ldr_lit(u32 rt, size_t cur_off, size_t target_off) {
    s32 diff = (s32)target_off - (s32)cur_off;

    return 0x58000000u | (((u32)(diff >> 2) & 0x7ffffu) << 5) | (rt & 0x1fu);
}

static inline u32 rz_arm64_cbz(u32 rt, size_t cur_off, size_t target_off) {
    s32 diff = (s32)target_off - (s32)cur_off;

    return 0xb4000000u | (((u32)(diff >> 2) & 0x7ffffu) << 5) | (rt & 0x1fu);
}

static inline u32 rz_arm64_cbnz_w(u32 rt, size_t cur_off, size_t target_off) {
    s32 diff = (s32)target_off - (s32)cur_off;

    return 0x35000000u | (((u32)(diff >> 2) & 0x7ffffu) << 5) | (rt & 0x1fu);
}

static inline u32 rz_arm64_b(size_t cur_off, size_t target_off) {
    s32 diff = (s32)target_off - (s32)cur_off;

    return 0x14000000u | ((u32)(diff >> 2) & 0x03ffffffu);
}

static int rz_map_segments_in_task(struct rz_inject_ctx *ctx, u8 *page_buf,
                                   unsigned long *out_remote_base,
                                   unsigned long *out_entry_fn,
                                   u32 *out_ifunc_count) {
    struct file *filp;
    unsigned long remote_base;
    unsigned long load_bias;
    struct rz_ifunc_entry *ifuncs = (struct rz_ifunc_entry *)(page_buf + 0x680);
    u32 ifunc_count = 0;
    u32 i;
    int ret = 0;

    ret = rz_inject_validate_layout(ctx);
    if (ret) return ret;

    filp = rz_inj_call_filp_open(ctx->lib_path, O_RDONLY, 0);
    if (IS_ERR(filp)) return (int)PTR_ERR(filp);

    remote_base = rz_inj_call_vm_mmap(NULL, 0x100000000UL, ctx->map_size,
                                      PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS,
                                      0);
    if (IS_ERR_VALUE(remote_base)) {
        ret = (int)(long)remote_base;
        rz_inj_call_filp_close(filp, NULL);
        return ret;
    }

    load_bias = remote_base - (unsigned long)ctx->min_vaddr;

    for (i = 0; i < ctx->segs_count; i++) {
        const struct rz_inject_seg *seg = &ctx->segs[i];
        unsigned long seg_start = (unsigned long)seg->vaddr + load_bias;
        unsigned long seg_page = seg_start & PAGE_MASK;
        unsigned long seg_end =
            (unsigned long)seg->vaddr + (unsigned long)seg->memsz + load_bias;
        unsigned long seg_page_end = PAGE_ALIGN(seg_end);
        unsigned long file_end =
            (unsigned long)seg->vaddr + (unsigned long)seg->filesz + load_bias;
        unsigned long file_page_end =
            seg->filesz > 0 ? PAGE_ALIGN(file_end) : seg_page;
        unsigned long file_page_off = (unsigned long)seg->offset & PAGE_MASK;
        unsigned long mapped;

        if (seg->filesz > 0) {
            unsigned long file_map_len = file_page_end - seg_page;

            mapped = rz_inj_call_vm_mmap(filp, seg_page, file_map_len,
                                         PROT_READ | PROT_WRITE,
                                         MAP_FIXED | MAP_PRIVATE,
                                         file_page_off);
            if (IS_ERR_VALUE(mapped)) {
                ret = (int)(long)mapped;
                goto err_unmap;
            }
            if (file_page_end > file_end) {
                static const u8 zeros[256];
                unsigned long tail = file_page_end - file_end;
                unsigned long off = 0;

                while (off < tail) {
                    unsigned long chunk = min_t(unsigned long, sizeof(zeros),
                                                tail - off);
                    if (copy_to_user((void __user *)(file_end + off), zeros,
                                     chunk) != 0) {
                        ret = -EFAULT;
                        goto err_unmap;
                    }
                    off += chunk;
                }
            }
        }

        if (seg_page_end > file_page_end) {
            mapped = rz_inj_call_vm_mmap(NULL, file_page_end,
                                         seg_page_end - file_page_end,
                                         PROT_READ | PROT_WRITE,
                                         MAP_FIXED | MAP_PRIVATE |
                                             MAP_ANONYMOUS,
                                         0);
            if (IS_ERR_VALUE(mapped)) {
                ret = (int)(long)mapped;
                goto err_unmap;
            }
        }
    }

    rz_inj_call_filp_close(filp, NULL);
    filp = NULL;

    for (i = 0; i < ctx->relocs_count; i++) {
        const struct rz_inject_reloc *r = &ctx->relocs[i];
        unsigned long target = load_bias + (unsigned long)r->r_offset;
        u64 val = 0;

        if (r->kind == RZ_RELOC_RELATIVE) {
            val = (u64)load_bias + r->value;
        } else if (r->kind == RZ_RELOC_ABS64) {
            val = r->value;
        } else if (r->kind == RZ_RELOC_IRELATIVE) {
            if (ifunc_count >= RZ_INJECT_MAX_IFUNCS) {
                ret = -ENOSPC;
                goto err_unmap;
            }
            ifuncs[ifunc_count].target_va = (u64)target;
            ifuncs[ifunc_count].resolver_va = (u64)load_bias + r->value;
            ifunc_count++;
            continue;
        } else {
            ret = -EINVAL;
            goto err_unmap;
        }

        if (copy_to_user((void __user *)target, &val, sizeof(val)) != 0) {
            ret = -EFAULT;
            goto err_unmap;
        }
    }

    for (i = 0; i < ctx->segs_count; i++) {
        const struct rz_inject_seg *seg = &ctx->segs[i];
        unsigned long seg_start = (unsigned long)seg->vaddr + load_bias;
        unsigned long seg_page = seg_start & PAGE_MASK;
        unsigned long seg_end =
            (unsigned long)seg->vaddr + (unsigned long)seg->memsz + load_bias;
        unsigned long seg_page_end = PAGE_ALIGN(seg_end);

        if (seg_page_end > seg_page) {
            unsigned long prot =
                (unsigned long)(seg->prot & (PROT_READ | PROT_WRITE | PROT_EXEC));

            ret = rz_inj_call_mprotect(seg_page, seg_page_end - seg_page, prot);
            if (ret) goto err_unmap;
        }
    }

    *out_remote_base = remote_base;
    *out_entry_fn = load_bias + (unsigned long)ctx->entry_offset;
    *out_ifunc_count = ifunc_count;
    return 0;

err_unmap:
    if (filp) rz_inj_call_filp_close(filp, NULL);
    rz_inj_call_vm_munmap(remote_base, ctx->map_size);
    return ret;
}

static void rz_inj_tw_cb(struct callback_head *head) {
    struct rz_inject_ctx *ctx = container_of(head, struct rz_inject_ctx, work);
    struct pt_regs *regs;
    unsigned long map_addr = 0;
    unsigned long remote_base = 0;
    unsigned long entry_fn = 0;
    u32 ifunc_count = 0;
    u8 *page_buf = NULL;
    struct rz_rt_sigframe *sf;
    u32 *insns;
    size_t idx = 0;
    size_t code_bytes;
    size_t fpsimd_off;
    size_t k;
    int err;

    BUILD_BUG_ON(sizeof(struct siginfo) != 128);
    BUILD_BUG_ON(RZ_SIGFRAME_OFF + sizeof(struct rz_rt_sigframe) >
                 RZ_TRAMP_PAGES * PAGE_SIZE);

    if (atomic_cmpxchg(&ctx->state, RZ_CTX_PENDING, RZ_CTX_RUNNING) !=
            RZ_CTX_PENDING ||
        (current->flags & PF_EXITING) || fatal_signal_pending(current)) {
        ctx->err = -ECANCELED;
        complete(&ctx->done);
        goto out_drop;
    }

    regs = task_pt_regs(current);

    if (in_syscall(regs)) {
        long retval = (long)regs->regs[0];

        if (retval == -ERESTART_RESTARTBLOCK) {
            /* Do not hijack restart_block syscalls: running EL0 code could
               overwrite current->restart_block before rt_sigreturn restarts. */
            ctx->err = -EAGAIN;
            complete(&ctx->done);
            goto out_drop;
        }
        if (retval == -ERESTARTNOHAND || retval == -ERESTARTSYS ||
            retval == -ERESTARTNOINTR) {
            regs->regs[0] = regs->orig_x0;
            regs->pc -= 4;
        }
        regs->syscallno = -1;
    }

    map_addr = rz_inj_call_vm_mmap(NULL, 0, RZ_TRAMP_PAGES * PAGE_SIZE,
                                   PROT_READ | PROT_WRITE | PROT_EXEC,
                                   MAP_PRIVATE | MAP_ANONYMOUS, 0);
    if (IS_ERR_VALUE(map_addr)) {
        ctx->err = (int)(long)map_addr;
        complete(&ctx->done);
        goto out_drop;
    }

    page_buf = kzalloc(RZ_TRAMP_PAGES * PAGE_SIZE, GFP_KERNEL);
    if (!page_buf) {
        rz_inj_call_vm_munmap(map_addr, RZ_TRAMP_PAGES * PAGE_SIZE);
        ctx->err = -ENOMEM;
        complete(&ctx->done);
        goto out_drop;
    }

    if (ctx->mode == RZ_INJECT_MODE_CSOLOADER) {
        err = rz_map_segments_in_task(ctx, page_buf, &remote_base, &entry_fn,
                                      &ifunc_count);
        if (err) {
            kfree(page_buf);
            rz_inj_call_vm_munmap(map_addr, RZ_TRAMP_PAGES * PAGE_SIZE);
            ctx->err = err;
            complete(&ctx->done);
            goto out_drop;
        }
    }

    /*
     * 8KB bootstrap layout (2 pages):
     *   0x0000..0x02ff : ARM64 bootstrap code (BTI C, preserves x18 SCS!)
     *   0x0300..0x037f : 64-bit literal pool
     *   0x0380..0x03bf : VMA anon name ("dalvik-jit-code-cache")
     *   0x03c0..0x03df : "entry_dlopen\0"
     *   0x0400..0x04ff : lib_path
     *   0x0500..0x05ff : tmp_path
     *   0x0600..0x067f : struct rz_inject_state
     *   0x0680..0x0a7f : struct rz_ifunc_entry[64]
     *   0x0b00..0x1fff : struct rz_rt_sigframe for zero-clobber rt_sigreturn
     */
    sf = (struct rz_rt_sigframe *)(page_buf + RZ_SIGFRAME_OFF);
    sf->uc.uc_flags = 0;
    sf->uc.uc_link = NULL;
    sf->uc.uc_stack.ss_sp = (void __user *)current->sas_ss_sp;
    sf->uc.uc_stack.ss_flags = current->sas_ss_flags;
    sf->uc.uc_stack.ss_size = current->sas_ss_size;
    memcpy(&sf->uc.uc_sigmask, &current->blocked, sizeof(current->blocked));
    for (k = 0; k < 31; k++)
        sf->uc.uc_mcontext.regs[k] = regs->regs[k];
    sf->uc.uc_mcontext.sp = regs->sp;
    sf->uc.uc_mcontext.pc = regs->pc;
    sf->uc.uc_mcontext.pstate = regs->pstate;

    fpsimd_off = RZ_SIGFRAME_OFF +
                 offsetof(struct rz_rt_sigframe, uc.uc_mcontext.__reserved);

    insns = (u32 *)page_buf;

    /* 0. BTI C landing pad */
    insns[idx++] = RZ_ARM64_BTI_C;

    /* 1. Save live EL0 FPSIMD state into rt_sigframe.__reserved before calls */
    insns[idx] = rz_arm64_ldr_lit(19, idx * 4, 0x350); idx++; /* fpsimd_va */
    insns[idx] = rz_arm64_ldr_lit(20, idx * 4, 0x358); idx++; /* FPSIMD magic|size */
    insns[idx++] = 0xf9000274; /* str x20, [x19, #0] */
    insns[idx++] = 0xd53b4434; /* mrs x20, fpsr */
    insns[idx++] = 0xb9000a74; /* str w20, [x19, #8] */
    insns[idx++] = 0xd53b4414; /* mrs x20, fpcr */
    insns[idx++] = 0xb9000e74; /* str w20, [x19, #12] */
    insns[idx++] = 0x91004274; /* add x20, x19, #16 */
    for (k = 0; k < 16; k++) {
        u32 q1 = (u32)(2 * k);
        u32 q2 = q1 + 1;

        insns[idx++] = 0xac810000u | (q2 << 10) | (20u << 5) | q1; /* stp q1, q2, [x20], #32 */
    }
    insns[idx++] = 0xa9007e9f; /* stp xzr, xzr, [x20] (_aarch64_ctx terminator) */

    /* Ensure 16-byte stack alignment while running EL0 hooks (rt_sigreturn restores orig sp). */
    insns[idx++] = 0x910003f4; /* mov x20, sp */
    insns[idx++] = 0x927cee94; /* and x20, x20, #~0xf */
    insns[idx++] = 0x9100029f; /* mov sp, x20 */

    /* 2. Disguise trampoline VMA via prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, ...) */
    insns[idx++] = 0xd28014e8; /* mov x8, #167 (__NR_prctl) */
    insns[idx] = rz_arm64_ldr_lit(0, idx * 4, 0x300); idx++; /* PR_SET_VMA */
    insns[idx++] = 0xaa1f03e1; /* mov x1, xzr (PR_SET_VMA_ANON_NAME) */
    insns[idx] = rz_arm64_ldr_lit(2, idx * 4, 0x308); idx++; /* map_addr */
    insns[idx] = rz_arm64_ldr_lit(3, idx * 4, 0x360); idx++; /* RZ_TRAMP_PAGES * PAGE_SIZE */
    insns[idx] = rz_arm64_ldr_lit(4, idx * 4, 0x310); idx++; /* vma_name */
    insns[idx++] = RZ_ARM64_SVC_0;

    /* x19 = state_va (map_addr + 0x600) */
    insns[idx] = rz_arm64_ldr_lit(19, idx * 4, 0x318); idx++;

    if (ctx->mode == RZ_INJECT_MODE_CSOLOADER) {
        size_t loop_idx, done_ifunc_idx, skip_hooked_idx;

        if (ifunc_count > 0) {
            insns[idx] = rz_arm64_ldr_lit(20, idx * 4, 0x320); idx++; /* ifunc_table */
            insns[idx] = rz_arm64_ldr_lit(21, idx * 4, 0x328); idx++; /* ifunc_count */
            loop_idx = idx;
            done_ifunc_idx = idx++; /* cbz x21, done_ifunc */
            insns[idx++] = 0xa8c14296; /* ldp x22, x16, [x20], #16 */
            insns[idx++] = 0xd63f0200; /* blr x16 */
            insns[idx++] = 0xf90002c0; /* str x0, [x22] */
            insns[idx++] = 0xd10006b5; /* sub x21, x21, #1 */
            insns[idx] = rz_arm64_b(idx * 4, loop_idx * 4); idx++;
            insns[done_ifunc_idx] = rz_arm64_cbz(21, done_ifunc_idx * 4, idx * 4);
        }

        /* Publish remote_base, remote_size, entry_fn, and call entry(remote_base, remote_size, 0, 0) */
        insns[idx] = rz_arm64_ldr_lit(0, idx * 4, 0x330); idx++;  /* remote_base */
        insns[idx] = rz_arm64_ldr_lit(1, idx * 4, 0x338); idx++;  /* remote_size */
        insns[idx++] = 0xf9001260; /* str x0, [x19, #32] */
        insns[idx++] = 0xf9001661; /* str x1, [x19, #40] */
        insns[idx] = rz_arm64_ldr_lit(16, idx * 4, 0x340); idx++; /* entry_fn */
        insns[idx++] = 0xf9000a70; /* str x16, [x19, #16] */
        insns[idx++] = 0xaa1f03e2; /* mov x2, xzr */
        insns[idx++] = 0xaa1f03e3; /* mov x3, xzr */
        insns[idx++] = 0xd63f0200; /* blr x16 */
        skip_hooked_idx = idx++;   /* cbnz w0, skip_hooked */
        insns[idx++] = 0xd2800020; /* mov x0, #1 */
        insns[idx++] = 0xf9000e60; /* str x0, [x19, #24] (hooked=1) */
        insns[skip_hooked_idx] = rz_arm64_cbnz_w(0, skip_hooked_idx * 4, idx * 4);
    } else {
        size_t cbz1_idx, cbz2_idx, cbnz_ret_idx, fail_idx;

        /* dlopen(lib_path, RTLD_NOW=2) */
        insns[idx] = rz_arm64_ldr_lit(0, idx * 4, 0x320); idx++;  /* lib_path */
        insns[idx++] = 0xd2800041; /* mov x1, #2 */
        insns[idx] = rz_arm64_ldr_lit(16, idx * 4, 0x328); idx++; /* dlopen */
        insns[idx++] = 0xd63f0200; /* blr x16 */
        insns[idx++] = 0xf9000660; /* str x0, [x19, #8] (handle) */
        cbz1_idx = idx++;

        /* dlsym(handle, "entry_dlopen") */
        insns[idx] = rz_arm64_ldr_lit(1, idx * 4, 0x330); idx++;  /* "entry_dlopen" */
        insns[idx] = rz_arm64_ldr_lit(16, idx * 4, 0x338); idx++; /* dlsym */
        insns[idx++] = 0xd63f0200; /* blr x16 */
        insns[idx++] = 0xf9000a60; /* str x0, [x19, #16] */
        cbz2_idx = idx++;

        /* entry_dlopen(handle, dlclose_addr, 0) */
        insns[idx++] = 0xaa0003f0; /* mov x16, x0 */
        insns[idx++] = 0xf9400660; /* ldr x0, [x19, #8] */
        insns[idx] = rz_arm64_ldr_lit(1, idx * 4, 0x340); idx++;  /* dlclose_addr */
        insns[idx++] = 0xaa1f03e2; /* mov x2, xzr */
        insns[idx++] = 0xd63f0200; /* blr x16 */
        cbnz_ret_idx = idx++;      /* cbnz w0, fail_idx */
        insns[idx++] = 0xd2800020; /* mov x0, #1 */
        insns[idx++] = 0xf9000e60; /* str x0, [x19, #24] */

        fail_idx = idx;
        insns[cbz1_idx] = rz_arm64_cbz(0, cbz1_idx * 4, fail_idx * 4);
        insns[cbz2_idx] = rz_arm64_cbz(0, cbz2_idx * 4, fail_idx * 4);
        insns[cbnz_ret_idx] = rz_arm64_cbnz_w(0, cbnz_ret_idx * 4, fail_idx * 4);
    }

    /* Publish done = 1 */
    insns[idx++] = 0xd2800020; /* mov x0, #1 */
    insns[idx++] = 0xd5033bbf; /* dmb ish */
    insns[idx++] = 0xf9000260; /* str x0, [x19, #0] */

    /* Restore ALL original registers (x0..x30, x16, x18, sp, pc, pstate, fpsimd) via rt_sigreturn */
    insns[idx] = rz_arm64_ldr_lit(0, idx * 4, 0x348); idx++; /* sigframe_va */
    insns[idx++] = 0x9100001f; /* mov sp, x0 */
    insns[idx++] = 0xd2801168; /* mov x8, #139 (__NR_rt_sigreturn) */
    insns[idx++] = RZ_ARM64_SVC_0;

    code_bytes = idx * sizeof(u32);
    if (WARN_ON_ONCE(code_bytes > RZ_TRAMP_CODE_MAX)) {
        kfree(page_buf);
        if (remote_base) rz_inj_call_vm_munmap(remote_base, ctx->map_size);
        rz_inj_call_vm_munmap(map_addr, RZ_TRAMP_PAGES * PAGE_SIZE);
        ctx->err = -ENOSPC;
        complete(&ctx->done);
        goto out_drop;
    }

    /* Literal pool at 0x300 */
    *(u64 *)(page_buf + 0x300) = RZ_PR_SET_VMA;
    *(u64 *)(page_buf + 0x308) = (u64)map_addr;
    *(u64 *)(page_buf + 0x310) = (u64)map_addr + 0x380;
    *(u64 *)(page_buf + 0x318) = (u64)map_addr + 0x600;
    if (ctx->mode == RZ_INJECT_MODE_CSOLOADER) {
        *(u64 *)(page_buf + 0x320) = (u64)map_addr + 0x680;
        *(u64 *)(page_buf + 0x328) = (u64)ifunc_count;
        *(u64 *)(page_buf + 0x330) = (u64)remote_base;
        *(u64 *)(page_buf + 0x338) = (u64)ctx->map_size;
        *(u64 *)(page_buf + 0x340) = (u64)entry_fn;
    } else {
        *(u64 *)(page_buf + 0x320) = (u64)map_addr + 0x400;
        *(u64 *)(page_buf + 0x328) = ctx->dlopen_addr;
        *(u64 *)(page_buf + 0x330) = (u64)map_addr + 0x3c0;
        *(u64 *)(page_buf + 0x338) = ctx->dlsym_addr;
        *(u64 *)(page_buf + 0x340) = ctx->dlclose_addr;
    }
    *(u64 *)(page_buf + 0x348) = (u64)map_addr + RZ_SIGFRAME_OFF;
    *(u64 *)(page_buf + 0x350) = (u64)map_addr + fpsimd_off;
    *(u64 *)(page_buf + 0x358) = ((u64)sizeof(struct fpsimd_context) << 32) |
                                 (u64)FPSIMD_MAGIC;
    *(u64 *)(page_buf + 0x360) = (u64)RZ_TRAMP_PAGES * PAGE_SIZE;

    strscpy((char *)(page_buf + 0x380), "dalvik-jit-code-cache", 64);
    strscpy((char *)(page_buf + 0x3c0), "entry_dlopen", 32);
    strscpy((char *)(page_buf + 0x400), ctx->lib_path, 256);
    strscpy((char *)(page_buf + 0x500), ctx->tmp_path, 256);

    if (copy_to_user((void __user *)map_addr, page_buf,
                     RZ_TRAMP_PAGES * PAGE_SIZE) != 0) {
        kfree(page_buf);
        if (remote_base) rz_inj_call_vm_munmap(remote_base, ctx->map_size);
        rz_inj_call_vm_munmap(map_addr, RZ_TRAMP_PAGES * PAGE_SIZE);
        ctx->err = -EFAULT;
        complete(&ctx->done);
        goto out_drop;
    }
    kfree(page_buf);

    /*
     * Pin the trampoline code page and clean D-cache to PoU via its kernel
     * linear alias (safe under CONFIG_ARM64_PAN), stepping by hardware
     * CTR_EL0.DminLine, then invalidate I-cache across the ISH domain.
     */
    {
        struct page *tramp_page = NULL;
        long pinned;

        mmap_read_lock(current->mm);
        pinned = rz_gup_remote_single(current->mm, map_addr, 0, &tramp_page);
        mmap_read_unlock(current->mm);
        if (pinned != 1 || !tramp_page) {
            if (remote_base) rz_inj_call_vm_munmap(remote_base, ctx->map_size);
            rz_inj_call_vm_munmap(map_addr, RZ_TRAMP_PAGES * PAGE_SIZE);
            ctx->err = (pinned < 0) ? (int)pinned : -EFAULT;
            complete(&ctx->done);
            goto out_drop;
        }
        {
            unsigned long kaddr = (unsigned long)kmap_local_page(tramp_page);
            unsigned long line = rz_dcache_line_size();
            unsigned long start = round_down(kaddr, line);
            unsigned long end = round_up(kaddr + code_bytes, line);
            unsigned long addr;

            for (addr = start; addr < end; addr += line)
                asm volatile("dc cvau, %0" :: "r"(addr) : "memory");
            asm volatile("dsb ish; ic ialluis; dsb ish; isb" ::: "memory");
            kunmap_local((void *)kaddr);
            put_page(tramp_page);
        }
    }

    regs->pstate &= ~(3ULL << 10); /* Clear PSTATE.BTYPE before trampoline jump */
    regs->pc = map_addr;

    ctx->state_va = (uint64_t)map_addr + 0x600;
    ctx->err = 0;
    atomic64_inc(&rz_inject_armed);
    complete(&ctx->done);

out_drop:
    rz_ctx_put(ctx);
    rz_module_put();
}

static void rz_inj_unmap_tw_cb(struct callback_head *head) {
    struct rz_unmap_ctx *ctx = container_of(head, struct rz_unmap_ctx, work);
    struct pt_regs *regs;

    if (atomic_cmpxchg(&ctx->state, RZ_CTX_PENDING, RZ_CTX_RUNNING) !=
            RZ_CTX_PENDING ||
        (current->flags & PF_EXITING) || fatal_signal_pending(current)) {
        ctx->err = -ECANCELED;
        complete(&ctx->done);
        goto out_drop;
    }

    regs = task_pt_regs(current);
    if (regs->pc >= ctx->va && regs->pc < ctx->va + ctx->len) {
        ctx->err = -EAGAIN;
    } else {
        ctx->err = rz_inj_call_vm_munmap(ctx->va, ctx->len);
    }
    complete(&ctx->done);

out_drop:
    rz_unmap_ctx_put(ctx);
    rz_module_put();
}
#endif

int rz_inject_arm(struct rz_inject_req *req) {
#if !defined(__aarch64__)
    (void)req;
    return -EOPNOTSUPP;
#else
    struct pid *pid_struct;
    struct task_struct *task;
    struct rz_inject_ctx *ctx;
    unsigned long rem;
    int rc;

    if (!READ_ONCE(rz_inject_active) || !READ_ONCE(rz_inject_enabled))
        return -ENODEV;
    if (!req || req->pid <= 0 || req->lib_path[0] != '/' ||
        req->tmp_path[0] != '/')
        return -EINVAL;

    if (req->mode == RZ_INJECT_MODE_CSOLOADER) {
        if (!req->segs_ptr || req->segs_count == 0 ||
            req->segs_count > RZ_INJECT_MAX_SEGS ||
            req->relocs_count > RZ_INJECT_MAX_RELOCS || !req->map_size)
            return -EINVAL;
    } else if (req->mode == RZ_INJECT_MODE_DLOPEN) {
        if (!req->dlopen_addr || !req->dlsym_addr || !req->dlclose_addr)
            return -EINVAL;
    } else {
        return -EINVAL;
    }

    atomic64_inc(&rz_inject_attempts);

    rcu_read_lock();
    pid_struct = find_vpid(req->pid);
    task = pid_struct ? pid_task(pid_struct, PIDTYPE_PID) : NULL;
    if (task) {
        if (req->expected_start_boottime &&
            task->start_boottime != req->expected_start_boottime) {
            task = NULL;
        } else {
            get_task_struct(task);
        }
    }
    rcu_read_unlock();

    if (!task) return -ESRCH;

    ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) {
        put_task_struct(task);
        return -ENOMEM;
    }

    init_completion(&ctx->done);
    atomic_set(&ctx->state, RZ_CTX_PENDING);
    atomic_set(&ctx->refcnt, 2); /* 1 caller + 1 task_work callback */
    ctx->mode = req->mode;
    ctx->dlopen_addr = req->dlopen_addr;
    ctx->dlsym_addr = req->dlsym_addr;
    ctx->dlclose_addr = req->dlclose_addr;
    ctx->min_vaddr = req->min_vaddr;
    ctx->map_size = req->map_size;
    ctx->entry_offset = req->entry_offset;
    ctx->segs_count = req->segs_count;
    ctx->relocs_count = req->relocs_count;
    strscpy(ctx->lib_path, req->lib_path, sizeof(ctx->lib_path));
    strscpy(ctx->tmp_path, req->tmp_path, sizeof(ctx->tmp_path));

    if (ctx->mode == RZ_INJECT_MODE_CSOLOADER) {
        size_t segs_sz = ctx->segs_count * sizeof(*ctx->segs);

        ctx->segs = kvzalloc(segs_sz, GFP_KERNEL);
        if (!ctx->segs) {
            rz_free_ctx(ctx);
            put_task_struct(task);
            return -ENOMEM;
        }
        if (copy_from_user(ctx->segs, (const void __user *)(uintptr_t)req->segs_ptr,
                           segs_sz)) {
            rz_free_ctx(ctx);
            put_task_struct(task);
            return -EFAULT;
        }
        if (ctx->relocs_count > 0) {
            size_t rel_sz = ctx->relocs_count * sizeof(*ctx->relocs);

            ctx->relocs = kvzalloc(rel_sz, GFP_KERNEL);
            if (!ctx->relocs) {
                rz_free_ctx(ctx);
                put_task_struct(task);
                return -ENOMEM;
            }
            if (copy_from_user(ctx->relocs,
                               (const void __user *)(uintptr_t)req->relocs_ptr,
                               rel_sz)) {
                rz_free_ctx(ctx);
                put_task_struct(task);
                return -EFAULT;
            }
        }
        rc = rz_inject_validate_layout(ctx);
        if (rc) {
            rz_free_ctx(ctx);
            put_task_struct(task);
            return rc;
        }
    }

    init_task_work(&ctx->work, rz_inj_tw_cb);

    if (!rz_module_get()) {
        rz_free_ctx(ctx);
        put_task_struct(task);
        return -ENODEV;
    }

    rc = rz_inj_call_tw_add(task, &ctx->work, TWA_SIGNAL);
    if (rc == 0) {
        atomic64_inc(&rz_inject_twa_signal);
    } else if (rc != -ESRCH) {
        rc = rz_inj_call_tw_add(task, &ctx->work, TWA_RESUME);
        if (rc == 0) atomic64_inc(&rz_inject_twa_resume);
    }
    put_task_struct(task);

    if (rc) {
        rz_module_put();
        rz_free_ctx(ctx);
        atomic64_inc(&rz_inject_fallbacks);
        return rc;
    }

    rem = wait_for_completion_timeout(&ctx->done, msecs_to_jiffies(300));
    if (rem == 0) {
        int prev = atomic_cmpxchg(&ctx->state, RZ_CTX_PENDING, RZ_CTX_CANCELLED);

        if (prev == RZ_CTX_PENDING) {
            /* Callback has not claimed RUNNING; it will observe CANCELLED and bail without touching regs->pc. */
            atomic64_inc(&rz_inject_fallbacks);
            rz_ctx_put(ctx);
            return -ETIMEDOUT;
        }
        /* Callback is already RUNNING; wait for it to publish err/state_va so we never dual-hijack. */
        wait_for_completion(&ctx->done);
    }

    rc = ctx->err;
    if (rc == 0)
        req->state_va = ctx->state_va;
    else
        atomic64_inc(&rz_inject_fallbacks);

    rz_ctx_put(ctx);
    return rc;
#endif
}

int rz_inject_unmap(const struct rz_inject_unmap_req *req) {
#if !defined(__aarch64__)
    (void)req;
    return -EOPNOTSUPP;
#else
    struct pid *pid_struct;
    struct task_struct *task;
    struct rz_unmap_ctx *ctx;
    unsigned long rem;
    int rc;

    if (!READ_ONCE(rz_inject_active)) return -ENODEV;
    if (!req || req->pid <= 0 || !req->remote_va || !req->len ||
        (req->remote_va & ~PAGE_MASK) || (req->len & ~PAGE_MASK))
        return -EINVAL;

    rcu_read_lock();
    pid_struct = find_vpid(req->pid);
    task = pid_struct ? pid_task(pid_struct, PIDTYPE_PID) : NULL;
    if (task) {
        if (req->expected_start_boottime &&
            task->start_boottime != req->expected_start_boottime) {
            task = NULL;
        } else {
            get_task_struct(task);
        }
    }
    rcu_read_unlock();

    if (!task) return -ESRCH;

    ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) {
        put_task_struct(task);
        return -ENOMEM;
    }

    init_completion(&ctx->done);
    atomic_set(&ctx->state, RZ_CTX_PENDING);
    atomic_set(&ctx->refcnt, 2);
    ctx->va = (unsigned long)req->remote_va;
    ctx->len = (size_t)req->len;
    init_task_work(&ctx->work, rz_inj_unmap_tw_cb);

    if (!rz_module_get()) {
        kfree(ctx);
        put_task_struct(task);
        return -ENODEV;
    }

    rc = rz_inj_call_tw_add(task, &ctx->work, TWA_SIGNAL);
    if (rc != 0 && rc != -ESRCH)
        rc = rz_inj_call_tw_add(task, &ctx->work, TWA_RESUME);
    put_task_struct(task);

    if (rc) {
        rz_module_put();
        kfree(ctx);
        return rc;
    }

    rem = wait_for_completion_timeout(&ctx->done, msecs_to_jiffies(200));
    if (rem == 0) {
        if (atomic_cmpxchg(&ctx->state, RZ_CTX_PENDING, RZ_CTX_CANCELLED) ==
            RZ_CTX_PENDING) {
            rz_unmap_ctx_put(ctx);
            return -ETIMEDOUT;
        }
        wait_for_completion(&ctx->done);
    }

    rc = ctx->err;
    rz_unmap_ctx_put(ctx);
    return rc;
#endif
}

int rz_inject_p2_read(const struct rz_p2_read_req *req) {
#if !defined(__aarch64__)
    (void)req;
    return -EOPNOTSUPP;
#else
    struct pid *pid_struct;
    struct task_struct *task;
    struct mm_struct *mm;
    struct page *page = NULL;
    void *kaddr;
    long pinned;
    unsigned long off;
    u8 kbuf[128];

    if (!READ_ONCE(rz_inject_active)) return -ENODEV;
    if (!req || req->pid <= 0 || !req->remote_va || !req->out_buf ||
        req->len == 0 || req->len > sizeof(kbuf))
        return -EINVAL;

    off = req->remote_va & ~PAGE_MASK;
    if (off + req->len > PAGE_SIZE) return -EINVAL;

    rcu_read_lock();
    pid_struct = find_vpid(req->pid);
    task = pid_struct ? pid_task(pid_struct, PIDTYPE_PID) : NULL;
    if (task) {
        if (req->expected_start_boottime &&
            task->start_boottime != req->expected_start_boottime) {
            task = NULL;
        } else {
            get_task_struct(task);
        }
    }
    rcu_read_unlock();

    if (!task) return -ESRCH;
    mm = get_task_mm(task);
    put_task_struct(task);
    if (!mm) return -EINVAL;

    mmap_read_lock(mm);
    pinned = rz_gup_remote_single(mm, (unsigned long)req->remote_va,
                                  FOLL_FORCE, &page);
    mmap_read_unlock(mm);
    mmput(mm);
    if (pinned != 1 || !page) return (pinned < 0) ? (int)pinned : -EFAULT;

    kaddr = kmap_local_page(page);
    memcpy(kbuf, (const u8 *)kaddr + off, req->len);
    kunmap_local(kaddr);
    put_page(page);

    if (copy_to_user((void __user *)(uintptr_t)req->out_buf, kbuf, req->len))
        return -EFAULT;

    atomic64_inc(&rz_p2_reads);
    return 0;
#endif
}

int rz_inject_handle_cmd(char *cmd) {
    if (!READ_ONCE(rz_inject_active)) return -ENODEV;
    if (!strcmp(cmd, "on") || !strcmp(cmd, "enable=1")) {
        WRITE_ONCE(rz_inject_enabled, true);
    } else if (!strcmp(cmd, "off") || !strcmp(cmd, "enable=0")) {
        WRITE_ONCE(rz_inject_enabled, false);
    } else {
        return -EINVAL;
    }
    return 0;
}

int rz_inject_format_status(struct rz_strbuf *sb) {
    if (!READ_ONCE(rz_inject_active)) return -ENODEV;
    rz_sb_printf(sb, "state=loaded\n");
    rz_sb_printf(sb, "enabled=%u\n", READ_ONCE(rz_inject_enabled) ? 1 : 0);
    rz_sb_printf(sb, "attempts=%llu\n", atomic64_read(&rz_inject_attempts));
    rz_sb_printf(sb, "armed=%llu\n", atomic64_read(&rz_inject_armed));
    rz_sb_printf(sb, "fallbacks=%llu\n", atomic64_read(&rz_inject_fallbacks));
    rz_sb_printf(sb, "twa_signal=%llu\n", atomic64_read(&rz_inject_twa_signal));
    rz_sb_printf(sb, "twa_resume=%llu\n", atomic64_read(&rz_inject_twa_resume));
    rz_sb_printf(sb, "p2_reads=%llu\n", atomic64_read(&rz_p2_reads));
    rz_sb_printf(sb, "abi=1\n");
    return 0;
}

int rz_inject_init(void) {
    if (rz_inject_active) return 0;

    rz_inj_tw_add = (rz_inj_tw_add_fn)rz_kallsyms_lookup("task_work_add");
    rz_inj_vm_mmap = (rz_inj_vm_mmap_fn)rz_kallsyms_lookup("vm_mmap");
    rz_inj_vm_munmap = (rz_inj_vm_munmap_fn)rz_kallsyms_lookup("vm_munmap");
    rz_inj_do_mprotect = (rz_inj_mprotect_fn)rz_kallsyms_lookup("do_mprotect_pkey");
    if (!rz_inj_do_mprotect)
        rz_inj_sys_mprotect =
            (rz_inj_sys_mprotect_fn)rz_kallsyms_lookup("__arm64_sys_mprotect");
    rz_inj_filp_open = (rz_inj_filp_open_fn)rz_kallsyms_lookup("filp_open");
    rz_inj_filp_close = (rz_inj_filp_close_fn)rz_kallsyms_lookup("filp_close");
    if (!rz_inj_tw_add || !rz_inj_vm_mmap || !rz_inj_vm_munmap ||
        (!rz_inj_do_mprotect && !rz_inj_sys_mprotect) ||
        !rz_inj_filp_open || !rz_inj_filp_close)
        return -ENOENT;

    WRITE_ONCE(rz_inject_active, true);
    rz_pr_info("rezygisk_inject: loaded\n");
    return 0;
}

void rz_inject_exit(void) {
    if (!READ_ONCE(rz_inject_active)) return;
    WRITE_ONCE(rz_inject_active, false);
    rz_pr_info("rezygisk_inject: unloaded\n");
}
