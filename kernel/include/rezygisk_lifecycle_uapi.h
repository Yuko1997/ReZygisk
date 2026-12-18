/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _REZYGISK_LIFECYCLE_UAPI_H
#define _REZYGISK_LIFECYCLE_UAPI_H

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/types.h>
#define RZ_LIFE_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#include <stdint.h>
#if defined(__cplusplus)
#define RZ_LIFE_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define RZ_LIFE_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#else
#define RZ_LIFE_CAT_(a, b) a##b
#define RZ_LIFE_CAT(a, b)  RZ_LIFE_CAT_(a, b)
#define RZ_LIFE_STATIC_ASSERT(cond, msg) \
    extern char RZ_LIFE_CAT(rz_life_static_assert_line_, __LINE__)[(cond) ? 1 : -1]
#endif
#endif

#define RZ_LIFECYCLE_ABI_MAGIC   0x525a4c45u /* "RZLE" */
#define RZ_LIFECYCLE_ABI_VERSION 1u
#define RZ_LIFECYCLE_EVENT_SIZE  344u
#define RZ_LIFECYCLE_COMM_LEN    16
#define RZ_LIFECYCLE_PATH_LEN    256

enum rz_lifecycle_event_type {
    RZ_LIFECYCLE_EVENT_FORK = 1,
    RZ_LIFECYCLE_EVENT_EXEC = 2,
    RZ_LIFECYCLE_EVENT_EXIT = 3,
};

struct rz_lifecycle_event {
    uint32_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t seq;
    uint32_t reserved;
    uint64_t ts_ns;
    uint64_t start_boottime;
    int32_t pid;
    int32_t tgid;
    int32_t ppid;
    uint32_t old_pid;
    uint32_t uid;
    uint32_t gid;
    char comm[RZ_LIFECYCLE_COMM_LEN];
    char parent_comm[RZ_LIFECYCLE_COMM_LEN];
    char filename[RZ_LIFECYCLE_PATH_LEN];
} __attribute__((packed));

RZ_LIFE_STATIC_ASSERT(sizeof(struct rz_lifecycle_event) == RZ_LIFECYCLE_EVENT_SIZE,
                      "rz_lifecycle_event ABI size mismatch");

#endif /* _REZYGISK_LIFECYCLE_UAPI_H */
