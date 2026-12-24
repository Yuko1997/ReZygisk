#ifndef KERNEL_CTL_H
#define KERNEL_CTL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rezygisk_ctl_uapi.h"

int rz_ctl_acquire_fd(void);
int rz_ctl_acquire_master_fd(uint64_t tok0, uint64_t tok1);
void rz_ctl_close_fd(void);
int rz_ctl_get_fd(void);
int rz_ctl_dup_restricted(uint32_t perm_mask);
void rz_ctl_publish_env_fd(int specific_fd);
void rz_ctl_publish_env(void);

bool rz_ctl_ping(uint32_t *caps_out);
int rz_ctl_open_lifecycle(void);
bool rz_ctl_lockdown(void);
bool rz_ctl_read_status(uint32_t target, char *buf, size_t buf_len);
int rz_ctl_write_cmd(uint32_t target, const char *cmd);
int rz_ctl_inject_arm(struct rz_inject_req *ireq);
int rz_ctl_inject_unmap(int32_t pid, uint64_t expected_start_boottime,
                        uint64_t remote_va, uint32_t len);
int rz_ctl_p2_read(int32_t pid, uint64_t expected_start_boottime,
                   uint64_t remote_va, void *out_buf, uint32_t len);

#endif /* KERNEL_CTL_H */
