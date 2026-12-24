/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _REZYGISK_CTL_UAPI_H
#define _REZYGISK_CTL_UAPI_H

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/ioctl.h>
#include <linux/types.h>
#define RZ_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#include <stdint.h>
#include <sys/ioctl.h>
#if defined(__cplusplus)
#define RZ_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define RZ_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#else
#define RZ_ASSERT_CAT_(a, b) a##b
#define RZ_ASSERT_CAT(a, b)  RZ_ASSERT_CAT_(a, b)
#define RZ_STATIC_ASSERT(cond, msg) \
    extern char RZ_ASSERT_CAT(rz_static_assert_line_, __LINE__)[(cond) ? 1 : -1]
#endif
#endif

#define RZ_CTL_PRCTL_OPTION  0x525A4354  /* 'RZCT' */
#define RZ_CTL_PRCTL_MAGIC   0x525A5F31u /* "RZ_1" */
#define RZ_CTL_MAGIC         0x525A5F43544C5F31ULL /* "RZ_CTL_1" */
#define RZ_CTL_ABI_VERSION   2u
#define RZ_CTL_UNHANDLED     (-0x525A)

#define RZ_CTL_SOCK_NAME     "rz_ctl.sock"

/* Per-FD capability mask stored directly in file->private_data (zero kmalloc). */
#define RZ_PERM_PING       (1u << 0)
#define RZ_PERM_STATUS     (1u << 1)
#define RZ_PERM_LIFECYCLE  (1u << 2)
#define RZ_PERM_INJECT     (1u << 3)
#define RZ_PERM_LOCKDOWN   (1u << 4)
#define RZ_PERM_CMD_MNT    (1u << 5)
#define RZ_PERM_CMD_FD     (1u << 6)
#define RZ_PERM_CMD_UID    (1u << 7)
#define RZ_PERM_CMD_OTHER  (1u << 8)
#define RZ_PERM_DUP        (1u << 9)
#define RZ_PERM_ALL        0x3FFu

enum rz_ctl_cmd {
    RZ_CTL_CMD_PING           = 0,
    RZ_CTL_CMD_OPEN_LIFECYCLE = 1,
    RZ_CTL_CMD_READ_STATUS    = 2,
    RZ_CTL_CMD_WRITE_CMD      = 3,
    RZ_CTL_CMD_INJECT_ARM     = 4,
    RZ_CTL_CMD_P2_READ        = 5,
    RZ_CTL_CMD_LOCKDOWN       = 6,
    RZ_CTL_CMD_INJECT_UNMAP   = 7,
    RZ_CTL_CMD_DUP_RESTRICTED = 8,
};

enum rz_ctl_target {
    RZ_CTL_TARGET_LIFECYCLE = 0,
    RZ_CTL_TARGET_MNT_GUARD = 1,
    RZ_CTL_TARGET_FD_HIDE   = 2,
    RZ_CTL_TARGET_INJECT    = 3,
    RZ_CTL_TARGET_UID_HIDE  = 4,
};

#define RZ_CTL_CAP_LIFECYCLE (1u << 0)
#define RZ_CTL_CAP_MNT_GUARD (1u << 1)
#define RZ_CTL_CAP_FD_HIDE   (1u << 2)
#define RZ_CTL_CAP_INJECT    (1u << 3)
#define RZ_CTL_CAP_UID_HIDE  (1u << 4)

#define RZ_INJECT_MODE_CSOLOADER 0
#define RZ_INJECT_MODE_DLOPEN    1

#define RZ_INJECT_MAX_SEGS    16u
#define RZ_INJECT_MAX_RELOCS  4096u
#define RZ_INJECT_MAX_IFUNCS  64u

enum rz_inject_reloc_kind {
    RZ_RELOC_RELATIVE  = 1, /* target = load_bias + addend */
    RZ_RELOC_ABS64     = 2, /* target = sym_addr + addend */
    RZ_RELOC_IRELATIVE = 3, /* target = EL0_call(load_bias + addend) */
};

struct rz_inject_seg {
    uint64_t vaddr;
    uint64_t offset;
    uint64_t filesz;
    uint64_t memsz;
    uint32_t prot;
    uint32_t reserved;
};

struct rz_inject_reloc {
    uint64_t r_offset; /* relative to load_bias */
    uint64_t value;    /* addend (RELATIVE/IRELATIVE) or sym_addr + addend (ABS64) */
    uint32_t kind;     /* enum rz_inject_reloc_kind */
    uint32_t reserved;
};

struct rz_inject_req {
    int32_t pid;
    int32_t mode;
    uint64_t expected_start_boottime;
    uint64_t dlopen_addr;
    uint64_t dlsym_addr;
    uint64_t dlclose_addr;
    uint64_t min_vaddr;
    uint64_t map_size;
    uint64_t entry_offset;
    uint64_t segs_ptr;
    uint32_t segs_count;
    uint32_t relocs_count;
    uint64_t relocs_ptr;
    uint64_t state_va;
    char lib_path[256];
    char tmp_path[256];
};

struct rz_inject_state {
    uint64_t done;
    uint64_t handle;
    uint64_t entry_fn;
    int64_t hooked;
    uint64_t remote_base;
    uint64_t remote_size;
};

struct rz_p2_read_req {
    int32_t pid;
    uint32_t len;
    uint64_t expected_start_boottime;
    uint64_t remote_va;
    uint64_t out_buf;
};

struct rz_inject_unmap_req {
    int32_t pid;
    uint32_t len;
    uint64_t expected_start_boottime;
    uint64_t remote_va;
};

struct rz_ctl_handshake {
    uint64_t magic;
    uint32_t version;
    int32_t status;
    int32_t fd;
    uint32_t caps;
    uint64_t token[2];
};

struct rz_ctl_req {
    uint64_t magic;
    uint32_t version;
    uint32_t cmd;
    uint32_t target;
    int32_t status;
    int64_t result;
    uint64_t buf_ptr;
    uint32_t buf_len;
    uint32_t out_len;
};

#define RZ_CTL_HANDSHAKE_SIZE 40u
#define RZ_CTL_REQ_SIZE       48u
#define RZ_INJECT_SEG_SIZE    40u
#define RZ_INJECT_RELOC_SIZE  24u
#define RZ_INJECT_STATE_SIZE  48u
#define RZ_P2_READ_REQ_SIZE     32u
#define RZ_INJECT_UNMAP_REQ_SIZE 24u

RZ_STATIC_ASSERT(sizeof(struct rz_ctl_handshake) == RZ_CTL_HANDSHAKE_SIZE,
                 "rz_ctl_handshake size mismatch");
RZ_STATIC_ASSERT(sizeof(struct rz_ctl_req) == RZ_CTL_REQ_SIZE,
                 "rz_ctl_req size mismatch");
RZ_STATIC_ASSERT(sizeof(struct rz_inject_seg) == RZ_INJECT_SEG_SIZE,
                 "rz_inject_seg size mismatch");
RZ_STATIC_ASSERT(sizeof(struct rz_inject_reloc) == RZ_INJECT_RELOC_SIZE,
                 "rz_inject_reloc size mismatch");
RZ_STATIC_ASSERT(sizeof(struct rz_inject_state) == RZ_INJECT_STATE_SIZE,
                 "rz_inject_state size mismatch");
RZ_STATIC_ASSERT(sizeof(struct rz_p2_read_req) == RZ_P2_READ_REQ_SIZE,
                 "rz_p2_read_req size mismatch");
RZ_STATIC_ASSERT(sizeof(struct rz_inject_unmap_req) == RZ_INJECT_UNMAP_REQ_SIZE,
                 "rz_inject_unmap_req size mismatch");

#define RZ_CTL_IOCTL_MAGIC          'R'
#define RZ_CTL_IOCTL_PING           _IOWR(RZ_CTL_IOCTL_MAGIC, 0, struct rz_ctl_req)
#define RZ_CTL_IOCTL_OPEN_LIFECYCLE _IOWR(RZ_CTL_IOCTL_MAGIC, 1, struct rz_ctl_req)
#define RZ_CTL_IOCTL_READ_STATUS    _IOWR(RZ_CTL_IOCTL_MAGIC, 2, struct rz_ctl_req)
#define RZ_CTL_IOCTL_WRITE_CMD      _IOWR(RZ_CTL_IOCTL_MAGIC, 3, struct rz_ctl_req)
#define RZ_CTL_IOCTL_INJECT_ARM     _IOWR(RZ_CTL_IOCTL_MAGIC, 4, struct rz_ctl_req)
#define RZ_CTL_IOCTL_P2_READ        _IOWR(RZ_CTL_IOCTL_MAGIC, 5, struct rz_ctl_req)
#define RZ_CTL_IOCTL_LOCKDOWN       _IO(RZ_CTL_IOCTL_MAGIC, 6)
#define RZ_CTL_IOCTL_INJECT_UNMAP   _IOWR(RZ_CTL_IOCTL_MAGIC, 7, struct rz_ctl_req)
#define RZ_CTL_IOCTL_DUP_RESTRICTED _IOWR(RZ_CTL_IOCTL_MAGIC, 8, struct rz_ctl_req)

#endif /* _REZYGISK_CTL_UAPI_H */
