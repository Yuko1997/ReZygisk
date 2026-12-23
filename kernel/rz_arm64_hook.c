// SPDX-License-Identifier: GPL-2.0
/*
 * Generic ARM64 BTI-aware inline patching engine.
 *
 * Supports 4-byte B trampoline patching (preserving initial BTI C at +0 when
 * present) with 16-byte LDR/BR fallback using a free x16/x17 scratch register.
 */

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <asm/barrier.h>

#include "rz_arm64_hook.h"
#include "rz_kernel.h"

typedef void (*rz_hook_sync_rcu_tasks_fn)(void);

static DEFINE_MUTEX(rz_hook_ops_lock);
static struct rz_arm64_hook_ops rz_cached_hook_ops;
static rz_hook_sync_rcu_tasks_fn rz_cached_sync_rcu_tasks;
static bool rz_cached_hook_ops_ready;
static bool rz_cached_sync_rcu_tasks_probed;

static unsigned long rz_hook_resolve_sym(const char *name) {
    struct kprobe probe = {
        .symbol_name = name,
    };
    unsigned long addr = rz_kallsyms_lookup(name);

    if (addr) return addr;
    if (register_kprobe(&probe)) return 0;
    addr = (unsigned long)probe.addr;
    unregister_kprobe(&probe);
    return addr;
}

int rz_arm64_hook_resolve_ops(struct rz_arm64_hook_ops *ops) {
    int ret;

    if (!ops) return -EINVAL;

    ret = rz_compat_hook_init();
    if (ret) return ret;

    mutex_lock(&rz_hook_ops_lock);
    if (!rz_cached_hook_ops_ready) {
        struct rz_arm64_hook_ops tmp = { 0 };

        tmp.module_alloc = (void *(*)(unsigned long))rz_hook_resolve_sym(
            "module_alloc");
        tmp.module_memfree = (void (*)(void *))rz_hook_resolve_sym(
            "module_memfree");
        tmp.set_memory_rw = (int (*)(unsigned long, int))rz_hook_resolve_sym(
            "set_memory_rw");
        tmp.set_memory_ro = (int (*)(unsigned long, int))rz_hook_resolve_sym(
            "set_memory_ro");
        tmp.set_memory_x = (int (*)(unsigned long, int))rz_hook_resolve_sym(
            "set_memory_x");
        tmp.set_memory_nx = (int (*)(unsigned long, int))rz_hook_resolve_sym(
            "set_memory_nx");
        tmp.dcache_clean_inval_poc =
            (void (*)(unsigned long, unsigned long))rz_hook_resolve_sym(
                "dcache_clean_inval_poc");
        tmp.icache_inval_pou =
            (void (*)(unsigned long, unsigned long))rz_hook_resolve_sym(
                "icache_inval_pou");
        tmp.patch_text_nosync = (int (*)(void *, u32))rz_hook_resolve_sym(
            "aarch64_insn_patch_text_nosync");
        rz_cached_sync_rcu_tasks =
            (rz_hook_sync_rcu_tasks_fn)rz_hook_resolve_sym(
                "synchronize_rcu_tasks");
        rz_cached_sync_rcu_tasks_probed = true;

        if (!tmp.module_alloc || !tmp.module_memfree || !tmp.set_memory_rw ||
            !tmp.set_memory_ro || !tmp.set_memory_x ||
            !tmp.dcache_clean_inval_poc || !tmp.icache_inval_pou ||
            !tmp.patch_text_nosync) {
            mutex_unlock(&rz_hook_ops_lock);
            return -ENOENT;
        }
        rz_cached_hook_ops = tmp;
        rz_cached_hook_ops_ready = true;
    }
    *ops = rz_cached_hook_ops;
    mutex_unlock(&rz_hook_ops_lock);
    return 0;
}

void __nocfi rz_arm64_hook_sync_rcu_tasks(void) {
    rz_hook_sync_rcu_tasks_fn fn;

    mutex_lock(&rz_hook_ops_lock);
    if (!rz_cached_sync_rcu_tasks_probed) {
        rz_cached_sync_rcu_tasks =
            (rz_hook_sync_rcu_tasks_fn)rz_hook_resolve_sym(
                "synchronize_rcu_tasks");
        rz_cached_sync_rcu_tasks_probed = true;
    }
    fn = rz_cached_sync_rcu_tasks;
    mutex_unlock(&rz_hook_ops_lock);

    if (fn)
        fn();
    else
        synchronize_rcu();
}

static void *__nocfi rz_hook_module_alloc(const struct rz_arm64_hook_ops *ops,
                                          unsigned long size) {
    return ops->module_alloc(size);
}

static void __nocfi rz_hook_module_memfree(const struct rz_arm64_hook_ops *ops,
                                           void *addr) {
    ops->module_memfree(addr);
}

static int __nocfi rz_hook_set_memory_rw(const struct rz_arm64_hook_ops *ops,
                                         unsigned long addr, int numpages) {
    return ops->set_memory_rw(addr, numpages);
}

static int __nocfi rz_hook_set_memory_ro(const struct rz_arm64_hook_ops *ops,
                                         unsigned long addr, int numpages) {
    return ops->set_memory_ro(addr, numpages);
}

static int __nocfi rz_hook_set_memory_x(const struct rz_arm64_hook_ops *ops,
                                        unsigned long addr, int numpages) {
    return ops->set_memory_x(addr, numpages);
}

static int __nocfi rz_hook_set_memory_nx(const struct rz_arm64_hook_ops *ops,
                                         unsigned long addr, int numpages) {
    return ops->set_memory_nx(addr, numpages);
}

static void __nocfi rz_hook_dcache_flush(const struct rz_arm64_hook_ops *ops,
                                         unsigned long start,
                                         unsigned long end) {
    ops->dcache_clean_inval_poc(start, end);
}

static void __nocfi rz_hook_icache_flush(const struct rz_arm64_hook_ops *ops,
                                         unsigned long start,
                                         unsigned long end) {
    ops->icache_inval_pou(start, end);
}

static int __nocfi rz_hook_patch_text_nosync(
    const struct rz_arm64_hook_ops *ops, void *addr, u32 insn) {
    return ops->patch_text_nosync(addr, insn);
}

static bool rz_is_cbz_cbnz(u32 insn) {
    return (insn & 0x7e000000u) == 0x34000000u;
}

static bool rz_is_tbz_tbnz(u32 insn) {
    return (insn & 0x7e000000u) == 0x36000000u;
}

static bool rz_is_bcond(u32 insn) {
    return (insn & 0xff000010u) == 0x54000000u;
}

static bool rz_is_cond_branch(u32 insn) {
    return rz_is_cbz_cbnz(insn) || rz_is_tbz_tbnz(insn) || rz_is_bcond(insn);
}

static bool rz_is_safe_first_insn(u32 insn) {
    if ((insn & 0x7c000000u) == 0x14000000u) return false; /* B / BL */
    if ((insn & 0x1f000000u) == 0x10000000u) return false; /* ADR / ADRP */
    if ((insn & 0x3b000000u) == 0x18000000u) return false; /* LDR literal */
    if ((insn & 0xfe000000u) == 0xd6000000u) return false; /* BR / BLR / RET */
    if ((insn & 0xff000010u) == 0x54000010u) return false; /* BC.cond */
    return true;
}

static bool rz_is_relocatable_insn(u32 insn) {
    return rz_is_safe_first_insn(insn) && !rz_is_cbz_cbnz(insn) &&
           !rz_is_tbz_tbnz(insn) && !rz_is_bcond(insn);
}

static bool rz_insn_may_write_reg(u32 insn, unsigned int reg) {
    /* MRS Xt, <sysreg> (0xd53xxxxx) writes general-purpose register Rt. */
    if ((insn & 0xfff00000u) == 0xd5300000u)
        return (insn & 0x1fu) == reg;
    /* Other 0xd5xxxxxx system/hint/barrier/MSR instructions do not write GPRs. */
    if ((insn & 0xff000000u) == 0xd5000000u) return false;
    if ((insn & 0x1fu) == reg) return true;
    if (((insn >> 10) & 0x1fu) == reg) return true;
    return false;
}

static bool rz_emit_branch(u32 *slot, unsigned long from, unsigned long to) {
    s64 delta = (s64)to - (s64)from;

    if (delta & 3) return false;
    if (delta < -(1LL << 27) || delta >= (1LL << 27)) return false;

    *slot = 0x14000000u | ((u32)(delta >> 2) & 0x03ffffffu);
    return true;
}

static bool rz_emit_cbz_cbnz(u32 *slot, u32 insn, unsigned long from,
                             unsigned long to) {
    s64 delta = (s64)to - (s64)from;
    u32 base = 0x34000000u;

    if (delta & 3) return false;
    if (delta < -(1LL << 20) || delta >= (1LL << 20)) return false;

    if (insn & 0x80000000u) base |= 0x80000000u;
    if (insn & 0x01000000u) base |= 0x01000000u;
    *slot = base | ((((u32)(delta >> 2)) & 0x7ffffu) << 5) | (insn & 0x1fu);
    return true;
}

static bool rz_emit_tbz_tbnz(u32 *slot, u32 insn, unsigned long from,
                             unsigned long to) {
    s64 delta = (s64)to - (s64)from;

    if (delta & 3) return false;
    if (delta < -(1LL << 15) || delta >= (1LL << 15)) return false;

    *slot = 0x36000000u | (insn & 0x80000000u) | (insn & 0x01000000u) |
            (insn & 0x00f80000u) | ((((u32)(delta >> 2)) & 0x3fffu) << 5) |
            (insn & 0x1fu);
    return true;
}

static bool rz_emit_bcond(u32 *slot, u32 insn, unsigned long from,
                          unsigned long to) {
    s64 delta = (s64)to - (s64)from;

    if (delta & 3) return false;
    if (delta < -(1LL << 20) || delta >= (1LL << 20)) return false;

    *slot = 0x54000000u | ((((u32)(delta >> 2)) & 0x7ffffu) << 5) |
            (insn & 0xfu);
    return true;
}

static unsigned long rz_cond_target(unsigned long pc, u32 insn) {
    s64 offset;

    if (rz_is_cbz_cbnz(insn) || rz_is_bcond(insn)) {
        offset = sign_extend64((insn >> 5) & 0x7ffffu, 18) << 2;
        return pc + offset;
    }
    offset = sign_extend64((insn >> 5) & 0x3fffu, 13) << 2;
    return pc + offset;
}

static bool rz_cond_target_safe(unsigned long pc, u32 insn,
                                unsigned long patch_bytes) {
    unsigned long target;

    if (!rz_is_cond_branch(insn)) return true;
    target = rz_cond_target(pc, insn);
    return target < pc || target >= pc + patch_bytes;
}

struct rz_patch_info {
    const struct rz_arm64_hook_ops *ops;
    void *dst;
    const u32 *insns;
    const u32 *rollback;
    int count;
    atomic_t cpu_count;
    int ret;
};

static int rz_patch_cb(void *data) {
    struct rz_patch_info *info = data;
    int i;

    if (atomic_inc_return(&info->cpu_count) == (int)num_online_cpus()) {
        int ret = 0;

        for (i = 0; i < info->count; i++) {
            ret = rz_hook_patch_text_nosync(info->ops,
                                            (char *)info->dst + i * 4,
                                            info->insns[i]);
            if (ret) {
                int j;

                if (info->rollback) {
                    for (j = 0; j < i; j++)
                        rz_hook_patch_text_nosync(info->ops,
                                                  (char *)info->dst + j * 4,
                                                  info->rollback[j]);
                }
                break;
            }
        }
        info->ret = ret;
        smp_wmb();
        atomic_inc(&info->cpu_count);
    } else {
        while (atomic_read(&info->cpu_count) <= (int)num_online_cpus())
            cpu_relax();
        isb();
    }
    return 0;
}

static int rz_write_insns(const struct rz_arm64_hook_ops *ops, void *dst,
                          const u32 *insns, const u32 *rollback, int count) {
    struct rz_patch_info info = {
        .ops = ops,
        .dst = dst,
        .insns = insns,
        .rollback = rollback,
        .count = count,
        .cpu_count = ATOMIC_INIT(0),
        .ret = 0,
    };
    int ret;

    ret = rz_compat_stop_machine(rz_patch_cb, &info, cpu_online_mask);
    if (!ret) ret = info.ret;
    if (ret)
        rz_pr_err("rezygisk_arm64_hook: stop_machine patch failed: %d\n", ret);
    return ret;
}

static bool rz_verify_patched_insns(const void *addr, const u32 *expected,
                                    size_t words) {
    u32 readback[4];

    if (words == 0 || words > ARRAY_SIZE(readback)) return false;
    if (rz_compat_copy_from_kernel_nofault(readback, addr, words * sizeof(u32)))
        return false;
    return memcmp(readback, expected, words * sizeof(u32)) == 0;
}

static void rz_free_trampoline_pages(const struct rz_arm64_hook_ops *ops,
                                     void *code) {
    if (!code || !ops) return;
    /* Drop execute permission before restoring RW, resetting linear-map RO under rodata_full. */
    if (ops->set_memory_nx)
        rz_hook_set_memory_nx(ops, (unsigned long)code, 1);
    rz_hook_set_memory_rw(ops, (unsigned long)code, 1);
    rz_hook_module_memfree(ops, code);
}

static int rz_build_trampoline_b4(struct rz_inline_hook *h) {
    const struct rz_arm64_hook_ops *ops = h->ops;
    u32 *code;
    unsigned long code_addr;
    unsigned long flush_len;
    u32 orig0 = h->orig_insns[0];
    int ret;

    if (!rz_cond_target_safe(h->patch_addr, orig0, 4)) return -EINVAL;

    code = rz_hook_module_alloc(ops, PAGE_SIZE);
    if (!code) return -ENOMEM;

    code_addr = (unsigned long)code;
    ret = rz_hook_set_memory_rw(ops, code_addr, 1);
    if (ret) goto err_free;

    /* BTI C landing pad at trampoline entry. */
    code[0] = RZ_ARM64_BTI_C;

    if (rz_is_cond_branch(orig0)) {
        unsigned long target = rz_cond_target(h->patch_addr, orig0);
        bool ok;

        if (rz_is_cbz_cbnz(orig0))
            ok = rz_emit_cbz_cbnz(&code[1], orig0, code_addr + 4,
                                  code_addr + 12);
        else if (rz_is_tbz_tbnz(orig0))
            ok = rz_emit_tbz_tbnz(&code[1], orig0, code_addr + 4,
                                  code_addr + 12);
        else
            ok = rz_emit_bcond(&code[1], orig0, code_addr + 4,
                               code_addr + 12);

        if (!ok ||
            !rz_emit_branch(&code[2], code_addr + 8, h->patch_addr + 4) ||
            !rz_emit_branch(&code[3], code_addr + 12, target)) {
            ret = -ERANGE;
            goto err_free;
        }
        flush_len = 16;
    } else {
        code[1] = orig0;
        if (!rz_emit_branch(&code[2], code_addr + 8, h->patch_addr + 4)) {
            ret = -ERANGE;
            goto err_free;
        }
        flush_len = 12;
    }

    ret = rz_hook_set_memory_ro(ops, code_addr, 1);
    if (ret) goto err_free;
    ret = rz_hook_set_memory_x(ops, code_addr, 1);
    if (ret) goto err_free;

    rz_hook_dcache_flush(ops, code_addr, code_addr + flush_len);
    rz_hook_icache_flush(ops, code_addr, code_addr + flush_len);
    isb();

    h->trampoline = code;
    return 0;

err_free:
    rz_free_trampoline_pages(ops, code);
    return ret;
}

static int rz_pick_b16_scratch_reg(const struct rz_inline_hook *h) {
    bool x16_busy = false;
    bool x17_busy = false;
    int i;

    for (i = 0; i < 4; i++) {
        if (rz_insn_may_write_reg(h->orig_insns[i], 16)) x16_busy = true;
        if (rz_insn_may_write_reg(h->orig_insns[i], 17)) x17_busy = true;
    }
    if (!x16_busy) return 16;
    if (!x17_busy) return 17;
    return -1;
}

static int rz_build_trampoline_b16(struct rz_inline_hook *h, int *scratch_reg) {
    const struct rz_arm64_hook_ops *ops = h->ops;
    u32 *code;
    unsigned long code_addr;
    u64 target;
    u32 ldr_insn;
    u32 ret_insn;
    bool conditional;
    unsigned long flush_len;
    int reg;
    int ret;

    if (!rz_cond_target_safe(h->patch_addr, h->orig_insns[0], 16))
        return -EINVAL;

    reg = rz_pick_b16_scratch_reg(h);
    if (reg < 0) return -EINVAL;
    *scratch_reg = reg;

    ldr_insn = 0x58000040u | (u32)reg;
    ret_insn = 0xd65f0000u | ((u32)reg << 5);

    code = rz_hook_module_alloc(ops, PAGE_SIZE);
    if (!code) return -ENOMEM;

    code_addr = (unsigned long)code;
    ret = rz_hook_set_memory_rw(ops, code_addr, 1);
    if (ret) goto err_free;

    conditional = rz_is_cond_branch(h->orig_insns[0]);
    code[0] = RZ_ARM64_BTI_C;

    if (conditional) {
        bool ok;

        if (rz_is_cbz_cbnz(h->orig_insns[0]))
            ok = rz_emit_cbz_cbnz(&code[1], h->orig_insns[0], code_addr + 4,
                                  code_addr + 40);
        else if (rz_is_tbz_tbnz(h->orig_insns[0]))
            ok = rz_emit_tbz_tbnz(&code[1], h->orig_insns[0], code_addr + 4,
                                  code_addr + 40);
        else
            ok = rz_emit_bcond(&code[1], h->orig_insns[0], code_addr + 4,
                               code_addr + 40);
        if (!ok) {
            ret = -ERANGE;
            goto err_free;
        }
    } else {
        code[1] = h->orig_insns[0];
    }

    code[2] = h->orig_insns[1];
    code[3] = h->orig_insns[2];
    code[4] = h->orig_insns[3];
    code[5] = RZ_ARM64_NOP;
    code[6] = ldr_insn;
    code[7] = ret_insn;
    target = (u64)(h->patch_addr + 16);
    memcpy(&code[8], &target, sizeof(target));
    flush_len = 40;

    if (conditional) {
        code[10] = ldr_insn;
        code[11] = ret_insn;
        target = (u64)rz_cond_target(h->patch_addr, h->orig_insns[0]);
        memcpy(&code[12], &target, sizeof(target));
        flush_len = 56;
    }

    ret = rz_hook_set_memory_ro(ops, code_addr, 1);
    if (ret) goto err_free;
    ret = rz_hook_set_memory_x(ops, code_addr, 1);
    if (ret) goto err_free;

    rz_hook_dcache_flush(ops, code_addr, code_addr + flush_len);
    rz_hook_icache_flush(ops, code_addr, code_addr + flush_len);
    isb();

    h->trampoline = code;
    return 0;

err_free:
    rz_free_trampoline_pages(ops, code);
    return ret;
}

int rz_arm64_hook_install(struct rz_inline_hook *h,
                          const struct rz_arm64_hook_ops *ops,
                          unsigned long func_addr, void *hook_fn,
                          bool force_b16) {
    u32 first_word = 0;
    bool b4_possible;
    bool b16_possible = true;
    u64 target;
    int i;
    int ret;

    if (!h || !ops || !ops->module_alloc || !ops->module_memfree ||
        !ops->set_memory_rw || !ops->set_memory_ro || !ops->set_memory_x ||
        !ops->dcache_clean_inval_poc || !ops->icache_inval_pou ||
        !ops->patch_text_nosync)
        return -EINVAL;

    h->ops = ops;
    h->func_addr = func_addr;
    h->hook_fn = hook_fn;
    h->patch_mode = "none";
    h->patch_words = 0;
    h->patched = false;

    if (rz_compat_copy_from_kernel_nofault(&first_word, (void *)func_addr,
                                           sizeof(first_word))) {
        rz_pr_err("rezygisk_arm64_hook: cannot read %s entry\n", h->label);
        return -EFAULT;
    }

    /* Preserve initial BTI C/JC at +0 and patch at +4 to keep indirect calls valid.
       Do NOT skip PACIASP/PACIBSP here because they sign LR (x30) in place. */
    h->entry_offset =
        (first_word == RZ_ARM64_BTI_C || first_word == RZ_ARM64_BTI_JC) ? 4 : 0;
    h->patch_addr = func_addr + h->entry_offset;

    if (rz_compat_copy_from_kernel_nofault(h->orig_insns, (void *)h->patch_addr,
                                           sizeof(h->orig_insns))) {
        rz_pr_err("rezygisk_arm64_hook: cannot read %s prologue\n", h->label);
        return -EFAULT;
    }

    b4_possible = (rz_is_cond_branch(h->orig_insns[0]) ||
                   rz_is_safe_first_insn(h->orig_insns[0])) &&
                  rz_cond_target_safe(h->patch_addr, h->orig_insns[0], 4) &&
                  rz_emit_branch(&h->patch_insns[0], h->patch_addr,
                                 (unsigned long)hook_fn);

    if (rz_is_cond_branch(h->orig_insns[0])) {
        if (!rz_cond_target_safe(h->patch_addr, h->orig_insns[0], 16))
            b16_possible = false;
        for (i = 1; i < 4; i++) {
            if (!rz_is_relocatable_insn(h->orig_insns[i]))
                b16_possible = false;
        }
    } else {
        for (i = 0; i < 4; i++) {
            if (!rz_is_relocatable_insn(h->orig_insns[i]))
                b16_possible = false;
        }
    }
    if (rz_pick_b16_scratch_reg(h) < 0) b16_possible = false;

    if (!b4_possible && !b16_possible) {
        rz_pr_err("rezygisk_arm64_hook: no safe hook form for %s\n", h->label);
        return -EINVAL;
    }

    if (!force_b16 && b4_possible) {
        ret = rz_build_trampoline_b4(h);
        if (!ret) {
            h->patch_words = RZ_ARM64_PATCH_B4;
            h->patch_mode = h->entry_offset ? "b+bti" : "b";
            ret = rz_write_insns(ops, (void *)h->patch_addr, h->patch_insns,
                                 h->orig_insns, h->patch_words);
            if (ret || !rz_verify_patched_insns((void *)h->patch_addr,
                                                h->patch_insns,
                                                h->patch_words)) {
                if (!ret) {
                    rz_write_insns(ops, (void *)h->patch_addr, h->orig_insns,
                                   h->patch_insns, h->patch_words);
                    ret = -EFAULT;
                }
                rz_free_trampoline_pages(ops, h->trampoline);
                h->trampoline = NULL;
                return ret;
            }
            h->patched = true;
            return 0;
        }
        if (!b16_possible) return ret;
    }

    if (!b16_possible) return -EINVAL;

    {
        int scratch_reg = 16;

        ret = rz_build_trampoline_b16(h, &scratch_reg);
        if (ret) return ret;

        /* Keep patch-site scratch register aligned with trampoline (BTI-C allows x16/x17). */
        h->patch_insns[0] = 0x58000040u | (u32)scratch_reg;        /* ldr xN, #8 */
        h->patch_insns[1] = 0xd61f0000u | ((u32)scratch_reg << 5); /* br xN */
    }
    target = (u64)hook_fn;
    memcpy(&h->patch_insns[2], &target, sizeof(target));
    h->patch_words = RZ_ARM64_PATCH_LDR16;
    h->patch_mode = h->entry_offset ? "ldr+bti" : "ldr";

    ret = rz_write_insns(ops, (void *)h->patch_addr, h->patch_insns,
                         h->orig_insns, h->patch_words);
    if (ret || !rz_verify_patched_insns((void *)h->patch_addr, h->patch_insns,
                                        h->patch_words)) {
        if (!ret) {
            rz_write_insns(ops, (void *)h->patch_addr, h->orig_insns,
                           h->patch_insns, h->patch_words);
            ret = -EFAULT;
        }
        rz_free_trampoline_pages(ops, h->trampoline);
        h->trampoline = NULL;
        return ret;
    }

    h->patched = true;
    return 0;
}

int rz_arm64_hook_restore(struct rz_inline_hook *h) {
    int ret;

    if (!h || !h->patched || !h->ops) return 0;
    ret = rz_write_insns(h->ops, (void *)h->patch_addr, h->orig_insns, NULL,
                         h->patch_words);
    if (ret) return ret;
    h->patched = false;
    return 0;
}

void rz_arm64_hook_free(struct rz_inline_hook *h) {
    if (h && h->trampoline) {
        rz_free_trampoline_pages(h->ops, h->trampoline);
        h->trampoline = NULL;
    }
}
