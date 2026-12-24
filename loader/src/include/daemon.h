#ifndef DAEMON_H
#define DAEMON_H

#include <stdbool.h>
#include <stdint.h>

#include <unistd.h>

enum rezygiskd_actions {
  ZygoteInjected,
  GetProcessFlags,
  GetInfo,
  ReadModules,
  RequestCompanionSocket,
  GetModuleDir,
  ZygoteRestart,
  UpdateMountNamespace,
  RemoveModule,
  ConfirmFirstProcess
};

#define RZ_MOD_FLAG_HAS_SCOPE   (1u << 0)
#define RZ_MOD_FLAG_SKIP_SERVER (1u << 1)

struct rz_process_flags_resp {
  uint32_t flags;
  uint32_t first_claim_gen;
  uint64_t scope_skip_mask;
};

_Static_assert(sizeof(struct rz_process_flags_resp) == 16u,
               "rz_process_flags_resp must be 16 bytes");

struct zygisk_modules {
  char **modules;
  uint8_t *module_flags;
  size_t modules_count;
};

enum root_impl {
  ROOT_IMPL_NONE,
  ROOT_IMPL_APATCH,
  ROOT_IMPL_KERNELSU,
  ROOT_IMPL_MAGISK
};

struct rezygisk_info {
  struct zygisk_modules modules;
  enum root_impl root_impl;
  pid_t pid;
  bool running;
};

enum mount_namespace_state {
  Clean,
  Mounted
};

#define TMP_PATH "/data/adb/rezygisk"

static inline const char *rezygiskd_get_path() {
  return TMP_PATH;
}

bool rezygiskd_zygote_injected();

bool rezygiskd_get_process_flags(uid_t uid,
                                 const char *const process,
                                 uint32_t *out_flags,
                                 uint32_t *out_first_claim_gen,
                                 uint64_t *out_scope_skip_mask,
                                 int timeout_ms);

void rezygiskd_get_info(struct rezygisk_info *info);

void free_rezygisk_info(struct rezygisk_info *info);

bool rezygiskd_read_modules(struct zygisk_modules *modules);

void free_modules(struct zygisk_modules *modules);

int rezygiskd_connect_companion(size_t index);

int rezygiskd_get_module_dir(size_t index);

void rezygiskd_zygote_restart();

bool rezygiskd_update_mns(enum mount_namespace_state nms_state, bool dry_run, uint32_t req_claim_gen, char *buf, size_t buf_size, uint32_t *out_confirm_gen);

void rezygiskd_confirm_first_process(uint32_t claim_gen, bool ok);

bool rezygiskd_remove_module(size_t index);

#endif /* DAEMON_H */
