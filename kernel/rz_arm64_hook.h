/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _REZYGISK_ARM64_HOOK_H
#define _REZYGISK_ARM64_HOOK_H

#include <linux/types.h>

#define RZ_ARM64_PATCH_B4      1
#define RZ_ARM64_PATCH_LDR16   4
#define RZ_ARM64_BTI_C         0xd503245fu
#define RZ_ARM64_BTI_JC        0xd50324dfu
#define RZ_ARM64_NOP           0xd503201fu

struct rz_arm64_hook_ops {
    void *(*module_alloc)(unsigned long size);
    void (*module_memfree)(void *addr);
    int (*set_memory_rw)(unsigned long addr, int numpages);
    int (*set_memory_ro)(unsigned long addr, int numpages);
    int (*set_memory_x)(unsigned long addr, int numpages);
    int (*set_memory_nx)(unsigned long addr, int numpages); /* optional */
    void (*dcache_clean_inval_poc)(unsigned long start, unsigned long end);
    void (*icache_inval_pou)(unsigned long start, unsigned long end);
    int (*patch_text_nosync)(void *addr, u32 insn);
};

struct rz_inline_hook {
    const char *label;
    const struct rz_arm64_hook_ops *ops;
    unsigned long func_addr;
    unsigned long patch_addr;
    unsigned long entry_offset; /* 0 or 4 (when entry+0 is BTI C) */
    void *hook_fn;
    void *trampoline;
    u32 orig_insns[4];
    u32 patch_insns[4];
    int patch_words;
    const char *patch_mode;
    bool patched;
};

int rz_arm64_hook_resolve_ops(struct rz_arm64_hook_ops *ops);
void rz_arm64_hook_sync_rcu_tasks(void);
int rz_arm64_hook_install(struct rz_inline_hook *h,
                          const struct rz_arm64_hook_ops *ops,
                          unsigned long func_addr, void *hook_fn,
                          bool force_b16);
int rz_arm64_hook_restore(struct rz_inline_hook *h);
void rz_arm64_hook_free(struct rz_inline_hook *h);

#endif /* _REZYGISK_ARM64_HOOK_H */
