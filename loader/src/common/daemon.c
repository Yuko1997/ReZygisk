#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <poll.h>
#include <time.h>

#include <linux/un.h>
#include <sys/socket.h>

#include "logging.h"
#include "misc.h"
#include "socket_utils.h"

#include "daemon.h"

#define SOCKET_FILE_NAME LP_SELECT("cp32", "cp64") ".sock"

static int rezygiskd_connect(uint8_t retry) {
  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };
  /*
    INFO: Application must assume that sun_path can hold _POSIX_PATH_MAX characters.

    Sources:
     - https://pubs.opengroup.org/onlinepubs/009696699/basedefs/sys/un.h.html
  */
  strcpy(addr.sun_path, TMP_PATH "/" SOCKET_FILE_NAME);

  retry++;
  while (--retry) {
    int fd = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd == -1) {
      PLOGE("socket");

      return -1;
    }

    int ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (ret == -1) {
      PLOGE("connect (retry: %d)", retry);

      close(fd);

      if (retry == 1) return -1;

      sleep(1);

      /* INFO: Try again with a new socket; fd is closed here. */
      continue;
    }

    return fd;
  }

  return -1;
}

/* TODO: We should unify all of those */
#define safe_write(fn, name, ret_type)             \
  if (fn == -1) {                                  \
    LOGE("Failed to write " name " to ReZygiskd"); \
                                                   \
    close(fd);                                     \
                                                   \
    ret_type;                                      \
  }

#define safe_read(fn, name, ret_type)               \
  if (fn == -1) {                                   \
    LOGE("Failed to read " name " from ReZygiskd"); \
                                                    \
    close(fd);                                      \
                                                    \
    ret_type;                                       \
  }

bool rezygiskd_zygote_injected() {
  int fd = rezygiskd_connect(5);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)ZygoteInjected), "ZygoteInjected action", return false);

  close(fd);

  return true;
}

#define REZYGISKD_FLAGS_TIMEOUT_MS 150

static int64_t rz_now_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
  return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int rz_remaining_ms(int64_t deadline_ms, int max_timeout_ms) {
  int64_t now = rz_now_ms();
  if (now < 0) return 0;
  int64_t rem = deadline_ms - now;
  if (rem <= 0) return 0;
  if (rem > max_timeout_ms) return max_timeout_ms;
  return (int)rem;
}

static int rezygiskd_connect_timeout(int64_t deadline_ms, int max_timeout_ms) {
  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };
  strcpy(addr.sun_path, TMP_PATH "/" SOCKET_FILE_NAME);

  int fd = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd == -1) {
    PLOGE("socket");
    return -1;
  }

  int ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
  if (ret == 0) return fd;

  if (errno != EINPROGRESS && errno != EAGAIN && errno != EINTR) {
    PLOGE("connect");
    close(fd);
    return -1;
  }

  for (;;) {
    int timeout_ms = rz_remaining_ms(deadline_ms, max_timeout_ms);
    if (timeout_ms <= 0) {
      LOGE("connect timed out");
      close(fd);
      return -1;
    }

    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      PLOGE("poll(connect)");
      close(fd);
      return -1;
    }
    if (pr == 0) {
      LOGE("connect timed out");
      close(fd);
      return -1;
    }

    int so_err = 0;
    socklen_t so_len = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
      if (so_err != 0) errno = so_err;
      PLOGE("connect failed");
      close(fd);
      return -1;
    }
    return fd;
  }
}

static bool rz_write_all_timeout(int fd, const void *buf, size_t count, int64_t deadline_ms, int max_timeout_ms) {
  size_t written = 0;
  while (written < count) {
    ssize_t ret = write(fd, (const char *)buf + written, count - written);
    if (ret > 0) {
      written += (size_t)ret;
      continue;
    }
    if (ret == 0) return false;
    if (errno == EINTR) continue;
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
      PLOGE("write");
      return false;
    }

    int timeout_ms = rz_remaining_ms(deadline_ms, max_timeout_ms);
    if (timeout_ms <= 0) {
      LOGE("write timed out");
      return false;
    }
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      PLOGE("poll(write)");
      return false;
    }
    if (pr == 0) {
      LOGE("write timed out");
      return false;
    }
  }
  return true;
}

static bool rz_read_all_timeout(int fd, void *buf, size_t count, int64_t deadline_ms, int max_timeout_ms) {
  size_t read_bytes = 0;
  while (read_bytes < count) {
    ssize_t ret = read(fd, (char *)buf + read_bytes, count - read_bytes);
    if (ret > 0) {
      read_bytes += (size_t)ret;
      continue;
    }
    if (ret == 0) return false;
    if (errno == EINTR) continue;
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
      PLOGE("read");
      return false;
    }

    int timeout_ms = rz_remaining_ms(deadline_ms, max_timeout_ms);
    if (timeout_ms <= 0) {
      LOGE("read timed out");
      return false;
    }
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      PLOGE("poll(read)");
      return false;
    }
    if (pr == 0) {
      LOGE("read timed out");
      return false;
    }
  }
  return true;
}

bool rezygiskd_get_process_flags(uid_t uid,
                                 const char *const process,
                                 uint32_t *out_flags,
                                 uint32_t *out_first_claim_gen,
                                 uint64_t *out_scope_skip_mask,
                                 int timeout_ms) {
  if (!process || !out_flags) return false;
  if (out_first_claim_gen) *out_first_claim_gen = 0;
  if (out_scope_skip_mask) *out_scope_skip_mask = 0;
  if (timeout_ms <= 0) timeout_ms = REZYGISKD_FLAGS_TIMEOUT_MS;

  int64_t now_ms = rz_now_ms();
  if (now_ms < 0) return false;
  int64_t deadline_ms = now_ms + timeout_ms;

  int fd = rezygiskd_connect_timeout(deadline_ms, timeout_ms);
  if (fd == -1) return false;

  uint8_t action = (uint8_t)GetProcessFlags;
  uint32_t uid32 = (uint32_t)uid;
  size_t str_len = strlen(process);
  size_t total = sizeof(action) + sizeof(uid32) + sizeof(str_len) + str_len;

  uint8_t stack_buf[1 + sizeof(uint32_t) + sizeof(size_t) + 256];
  uint8_t *buf = total <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(total);
  if (!buf) {
    close(fd);
    return false;
  }

  size_t off = 0;
  memcpy(buf + off, &action, sizeof(action)); off += sizeof(action);
  memcpy(buf + off, &uid32, sizeof(uid32)); off += sizeof(uid32);
  memcpy(buf + off, &str_len, sizeof(str_len)); off += sizeof(str_len);
  memcpy(buf + off, process, str_len);

  bool wrote = rz_write_all_timeout(fd, buf, total, deadline_ms, timeout_ms);
  if (buf != stack_buf) free(buf);
  if (!wrote) {
    LOGE("Failed to write GetProcessFlags request");
    close(fd);
    return false;
  }

  struct rz_process_flags_resp resp = { 0 };
  if (!rz_read_all_timeout(fd, &resp, sizeof(resp), deadline_ms, timeout_ms)) {
    LOGE("Failed to read process flags from ReZygiskd");
    close(fd);
    return false;
  }

  close(fd);

  *out_flags = resp.flags;
  if (out_first_claim_gen) *out_first_claim_gen = resp.first_claim_gen;
  if (out_scope_skip_mask) *out_scope_skip_mask = resp.scope_skip_mask;
  return true;
}

void rezygiskd_get_info(struct rezygisk_info *info) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    info->running = false;

    return;
  }

  info->running = true;

  safe_write(write_uint8_t(fd, (uint8_t)GetInfo), "GetInfo action", return);

  uint32_t flags = 0;
  safe_read(read_uint32_t(fd, &flags), "info flags", return);

  if (flags & (1 << 28)) info->root_impl = ROOT_IMPL_APATCH;
  else if (flags & (1 << 29)) info->root_impl = ROOT_IMPL_KERNELSU;
  else if (flags & (1 << 30)) info->root_impl = ROOT_IMPL_MAGISK;
  else info->root_impl = ROOT_IMPL_NONE;

  safe_read(read_uint32_t(fd, (uint32_t *)&info->pid), "pid", return);

  safe_read(read_size_t(fd, &info->modules.modules_count), "modules count", return);
  if (info->modules.modules_count == 0) {
    info->modules.modules = NULL;

    close(fd);

    return;
  }

  info->modules.modules = (char **)malloc(sizeof(char *) * info->modules.modules_count);
  if (!info->modules.modules) {
    PLOGE("allocating modules name memory");

    info->modules.modules_count = 0;

    close(fd);

    return;
  }

  for (size_t i = 0; i < info->modules.modules_count; i++) {
    char *module_name = read_string(fd);
    if (module_name == NULL) {
      PLOGE("reading module name");

      goto info_cleanup;
    }

    char module_path[PATH_MAX];
    snprintf(module_path, sizeof(module_path), "/data/adb/modules/%s/module.prop", module_name);

    free(module_name);

    FILE *module_prop = fopen(module_path, "r");
    if (!module_prop) {
      PLOGE("failed to open module prop file %s", module_path);

      goto info_cleanup;
    }

    info->modules.modules[i] = NULL;

    char line[1024];
    while (fgets(line, sizeof(line), module_prop) != NULL) {
      if (strncmp(line, "name=", strlen("name=")) != 0) continue;

      size_t name_len = strlen(line + strlen("name="));
      if (name_len == 0 || line[name_len + strlen("name=") - 1] != '\n') {
        LOGE("Invalid module name in %s", module_path);

        fclose(module_prop);

        goto info_cleanup;
      }

      info->modules.modules[i] = strndup(line + strlen("name="), name_len - 1);
      if (info->modules.modules[i] == NULL) {
        PLOGE("allocate memory for module name from %s", module_path);

        fclose(module_prop);

        goto info_cleanup;
      }

      break;
    }

    if (info->modules.modules[i] == NULL) {
      PLOGE("failed to read module name from %s", module_path);

      fclose(module_prop);

      goto info_cleanup;
    }

    fclose(module_prop);

    continue;

    info_cleanup:
      info->modules.modules_count = i;
      free_rezygisk_info(info);

      break;
  }

  close(fd);
}

void free_rezygisk_info(struct rezygisk_info *info) {
  for (size_t i = 0; i < info->modules.modules_count; i++) {
    free(info->modules.modules[i]);
  }

  free(info->modules.modules);
  info->modules.modules = NULL;
  info->modules.modules_count = 0;
}

bool rezygiskd_read_modules(struct zygisk_modules *modules) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)ReadModules), "ReadModules action", return false);

  size_t len = 0;
  safe_read(read_size_t(fd, &len), "modules count", return false);

  modules->modules = NULL;
  modules->module_flags = NULL;
  modules->modules_count = 0;

  if (len == 0) {
    close(fd);
    return true;
  }

  modules->modules = malloc(len * sizeof(char *));
  if (!modules->modules) {
    PLOGE("allocating modules name memory");

    close(fd);

    return false;
  }

  modules->module_flags = calloc(len, sizeof(uint8_t));
  if (!modules->module_flags) {
    PLOGE("allocating modules flags memory");

    free(modules->modules);
    modules->modules = NULL;
    close(fd);

    return false;
  }
  modules->modules_count = len;

  for (size_t i = 0; i < len; i++) {
    char *lib_path = read_string(fd);
    if (!lib_path) {
      PLOGE("reading module lib_path");

      modules->modules_count = i;
      free_modules(modules);

      close(fd);

      return false;
    }

    uint8_t mod_flags = 0;
    if (read_uint8_t(fd, &mod_flags) != (ssize_t)sizeof(mod_flags)) {
      PLOGE("reading module flags");

      free(lib_path);
      modules->modules_count = i;
      free_modules(modules);

      close(fd);

      return false;
    }

    modules->modules[i] = lib_path;
    modules->module_flags[i] = mod_flags;
  }

  close(fd);

  return true;
}

void free_modules(struct zygisk_modules *modules) {
  for (size_t i = 0; i < modules->modules_count; i++) {
    free(modules->modules[i]);
  }

  free(modules->modules);
  modules->modules = NULL;
  free(modules->module_flags);
  modules->module_flags = NULL;
  modules->modules_count = 0;
}

int rezygiskd_connect_companion(size_t index) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return -1;

  uint8_t action = (uint8_t)RequestCompanionSocket;
  uint8_t req[sizeof(action) + sizeof(index)];
  memcpy(req, &action, sizeof(action));
  memcpy(req + sizeof(action), &index, sizeof(index));
  safe_write(write_loop(fd, req, sizeof(req)), "RequestCompanionSocket request", return -1);

  uint8_t res = 0;
  safe_read(read_uint8_t(fd, &res), "companion socket result", return -1);

  if (res == 1) return fd;
  else {
    close(fd);

    return -1;
  }
}

int rezygiskd_get_module_dir(size_t index) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return -1;

  uint8_t action = (uint8_t)GetModuleDir;
  uint8_t req[sizeof(action) + sizeof(index)];
  memcpy(req, &action, sizeof(action));
  memcpy(req + sizeof(action), &index, sizeof(index));
  safe_write(write_loop(fd, req, sizeof(req)), "GetModuleDir request", return -1);

  int dirfd = read_fd(fd);

  close(fd);

  return dirfd;
}

void rezygiskd_zygote_restart() {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return;

  safe_write(write_uint8_t(fd, (uint8_t)ZygoteRestart), "ZygoteRestart action", return);

  close(fd);
}

bool rezygiskd_update_mns(enum mount_namespace_state nms_state, bool dry_run, uint32_t req_claim_gen, char *buf, size_t buf_size, uint32_t *out_confirm_gen) {
  if (out_confirm_gen) *out_confirm_gen = 0;

  int fd = rezygiskd_connect(1);
  if (fd == -1) return false;

  uint8_t action = (uint8_t)UpdateMountNamespace;
  uint32_t pid = (uint32_t)getpid();
  uint8_t state = (uint8_t)nms_state;
  uint8_t dry = dry_run ? 1u : 0u;
  uint8_t req[sizeof(action) + sizeof(pid) + sizeof(state) + sizeof(dry) + sizeof(req_claim_gen)];
  size_t off = 0;
  memcpy(req + off, &action, sizeof(action)); off += sizeof(action);
  memcpy(req + off, &pid, sizeof(pid)); off += sizeof(pid);
  memcpy(req + off, &state, sizeof(state)); off += sizeof(state);
  memcpy(req + off, &dry, sizeof(dry)); off += sizeof(dry);
  memcpy(req + off, &req_claim_gen, sizeof(req_claim_gen));
  safe_write(write_loop(fd, req, sizeof(req)), "UpdateMountNamespace request", return false);

  uint32_t target_pid = 0;
  safe_read(read_uint32_t(fd, &target_pid), "target pid", return false);

  uint32_t target_fd = 0;
  safe_read(read_uint32_t(fd, &target_fd), "target fd", return false);

  if (target_fd == 0) {
    LOGE("Failed to get target fd");

    close(fd);

    return false;
  }

  uint32_t confirm_gen = 0;
  safe_read(read_uint32_t(fd, &confirm_gen), "confirm gen", return false);
  if (out_confirm_gen) *out_confirm_gen = confirm_gen;

  snprintf(buf, buf_size, "/proc/%u/fd/%u", target_pid, target_fd);

  close(fd);

  return true;
}

void rezygiskd_confirm_first_process(uint32_t claim_gen, bool ok) {
  if (claim_gen == 0) return;

  int fd = rezygiskd_connect(1);
  if (fd == -1) return;

  uint8_t action = (uint8_t)ConfirmFirstProcess;
  uint8_t result = ok ? 1u : 0u;
  uint8_t req[sizeof(action) + sizeof(claim_gen) + sizeof(result)];
  memcpy(req, &action, sizeof(action));
  memcpy(req + sizeof(action), &claim_gen, sizeof(claim_gen));
  memcpy(req + sizeof(action) + sizeof(claim_gen), &result, sizeof(result));
  safe_write(write_loop(fd, req, sizeof(req)), "ConfirmFirstProcess request", return);

  close(fd);
}

bool rezygiskd_remove_module(size_t index) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)RemoveModule), "RemoveModule action", return false);
  safe_write(write_size_t(fd, index), "module index", return false);

  uint8_t res = 0;
  safe_read(read_uint8_t(fd, &res), "remove module result", return false);

  close(fd);

  return res == 1;
}

#undef safe_read
#undef safe_write
