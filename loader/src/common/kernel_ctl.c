#include "kernel_ctl.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "socket_utils.h"

#define RZ_TMP_PATH "/data/adb/rezygisk"

static int g_rz_ctl_fd = -1;

static void rz_ctl_wipe_mem(void *ptr, size_t len) {
  volatile uint8_t *p = (volatile uint8_t *)ptr;
  while (len-- > 0) *p++ = 0;
}

static int rz_ctl_connect_sock(void) {
  int fd = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;

  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  size_t len = (size_t)snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s",
                                RZ_TMP_PATH, RZ_CTL_SOCK_NAME);
  socklen_t socklen = (socklen_t)(sizeof(sa_family_t) + len);

  if (connect(fd, (struct sockaddr *)&addr, socklen) == -1) {
    close(fd);
    return -1;
  }

  int ctl_fd = read_fd(fd);
  close(fd);
  if (ctl_fd >= 0) {
    fcntl(ctl_fd, F_SETFD, FD_CLOEXEC);
  }
  return ctl_fd;
}

static int rz_ctl_handshake_prctl(uint64_t tok0, uint64_t tok1) {
  struct rz_ctl_handshake hs;
  memset(&hs, 0, sizeof(hs));
  hs.magic = RZ_CTL_MAGIC;
  hs.version = RZ_CTL_ABI_VERSION;
  hs.status = RZ_CTL_UNHANDLED;
  hs.fd = -1;
  hs.caps = 0;
  hs.token[0] = tok0;
  hs.token[1] = tok1;

  prctl(RZ_CTL_PRCTL_OPTION, (unsigned long)RZ_CTL_PRCTL_MAGIC,
        (unsigned long)&hs, 0UL, 0UL);
  rz_ctl_wipe_mem(hs.token, sizeof(hs.token));

  if (hs.status == RZ_CTL_UNHANDLED) {
    errno = ENODEV;
    return -1;
  }
  if (hs.status < 0) {
    errno = -hs.status;
    return -1;
  }
  if (hs.fd < 0) {
    errno = EBADF;
    return -1;
  }
  fcntl(hs.fd, F_SETFD, FD_CLOEXEC);
  return hs.fd;
}

int rz_ctl_acquire_master_fd(uint64_t tok0, uint64_t tok1) {
  if (g_rz_ctl_fd >= 0) return g_rz_ctl_fd;

  int fd_new = rz_ctl_handshake_prctl(tok0, tok1);
  if (fd_new >= 0) g_rz_ctl_fd = fd_new;
  return g_rz_ctl_fd;
}

int rz_ctl_acquire_fd(void) {
  if (g_rz_ctl_fd >= 0) return g_rz_ctl_fd;

  const char *env_fd = getenv("RZ_CTL_FD");
  if (env_fd && *env_fd) {
    char *end = NULL;
    long val = strtol(env_fd, &end, 10);
    bool valid_num = (end && *end == '\0' && val >= 0 && val <= 65535);
    unsetenv("RZ_CTL_FD");
    if (valid_num) {
      int fd = (int)val;
      if (fcntl(fd, F_GETFD) != -1) {
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        g_rz_ctl_fd = fd;
        return g_rz_ctl_fd;
      }
    }
  }

  int fd_new = rz_ctl_connect_sock();
  if (fd_new < 0) fd_new = rz_ctl_handshake_prctl(0, 0);
  if (fd_new >= 0) g_rz_ctl_fd = fd_new;
  return g_rz_ctl_fd;
}

void rz_ctl_close_fd(void) {
  if (g_rz_ctl_fd >= 0) {
    close(g_rz_ctl_fd);
    g_rz_ctl_fd = -1;
  }
}

int rz_ctl_get_fd(void) {
  return g_rz_ctl_fd;
}

void rz_ctl_publish_env_fd(int specific_fd) {
  if (specific_fd < 0) return;

  int dup_fd = dup(specific_fd);
  if (dup_fd < 0) return;
  fcntl(dup_fd, F_SETFD, 0);

  char buf[32];
  snprintf(buf, sizeof(buf), "%d", dup_fd);
  setenv("RZ_CTL_FD", buf, 1);
}

void rz_ctl_publish_env(void) {
  rz_ctl_publish_env_fd(g_rz_ctl_fd);
}

static int rz_ctl_ioctl_req(unsigned long ioctl_cmd, uint32_t uapi_cmd,
                            uint32_t target, void *buf, uint32_t buf_len,
                            struct rz_ctl_req *out_req) {
  int fd = rz_ctl_acquire_fd();
  if (fd < 0) return -1;

  struct rz_ctl_req req;
  memset(&req, 0, sizeof(req));
  req.magic = RZ_CTL_MAGIC;
  req.version = RZ_CTL_ABI_VERSION;
  req.cmd = uapi_cmd;
  req.target = target;
  req.status = RZ_CTL_UNHANDLED;
  req.buf_ptr = (uint64_t)(uintptr_t)buf;
  req.buf_len = buf_len;

  int rc = ioctl(fd, (int)ioctl_cmd, &req);
  if (rc == -1) return -1;
  if (req.status < 0) {
    errno = -req.status;
    return -1;
  }
  if (out_req) *out_req = req;
  return 0;
}

int rz_ctl_dup_restricted(uint32_t perm_mask) {
  struct rz_ctl_req req;
  if (rz_ctl_ioctl_req(RZ_CTL_IOCTL_DUP_RESTRICTED, RZ_CTL_CMD_DUP_RESTRICTED,
                       perm_mask, NULL, 0, &req) != 0)
    return -1;
  int fd = (int)req.result;
  if (fd >= 0) fcntl(fd, F_SETFD, FD_CLOEXEC);
  return fd;
}

bool rz_ctl_ping(uint32_t *caps_out) {
  struct rz_ctl_req req;
  if (rz_ctl_ioctl_req(RZ_CTL_IOCTL_PING, RZ_CTL_CMD_PING, 0, NULL, 0, &req) != 0)
    return false;
  if (caps_out) *caps_out = (uint32_t)req.result;
  return true;
}

int rz_ctl_open_lifecycle(void) {
  struct rz_ctl_req req;
  if (rz_ctl_ioctl_req(RZ_CTL_IOCTL_OPEN_LIFECYCLE, RZ_CTL_CMD_OPEN_LIFECYCLE,
                       RZ_CTL_TARGET_LIFECYCLE, NULL, 0, &req) != 0)
    return -1;
  return (int)req.result;
}

bool rz_ctl_lockdown(void) {
  int fd = rz_ctl_acquire_fd();
  if (fd < 0) return false;
  return ioctl(fd, RZ_CTL_IOCTL_LOCKDOWN, 0) == 0;
}

bool rz_ctl_read_status(uint32_t target, char *buf, size_t buf_len) {
  if (!buf || buf_len < 2) return false;

  struct rz_ctl_req req;
  if (rz_ctl_ioctl_req(RZ_CTL_IOCTL_READ_STATUS, RZ_CTL_CMD_READ_STATUS, target,
                       buf, (uint32_t)(buf_len - 1), &req) != 0)
    return false;

  size_t copied = (size_t)req.out_len;
  if (copied >= buf_len) copied = buf_len - 1;
  buf[copied] = '\0';
  return true;
}

int rz_ctl_write_cmd(uint32_t target, const char *cmd) {
  if (!cmd) {
    errno = EINVAL;
    return -1;
  }
  size_t len = strlen(cmd);
  if (len == 0 || len >= 320) {
    errno = EINVAL;
    return -1;
  }
  return rz_ctl_ioctl_req(RZ_CTL_IOCTL_WRITE_CMD, RZ_CTL_CMD_WRITE_CMD, target,
                          (void *)cmd, (uint32_t)len, NULL);
}

int rz_ctl_inject_arm(struct rz_inject_req *ireq) {
  if (!ireq) {
    errno = EINVAL;
    return -1;
  }
  return rz_ctl_ioctl_req(RZ_CTL_IOCTL_INJECT_ARM, RZ_CTL_CMD_INJECT_ARM,
                          RZ_CTL_TARGET_INJECT, ireq, sizeof(*ireq), NULL);
}

int rz_ctl_inject_unmap(int32_t pid, uint64_t expected_start_boottime,
                        uint64_t remote_va, uint32_t len) {
  if (pid <= 0 || remote_va == 0 || len == 0) {
    errno = EINVAL;
    return -1;
  }
  struct rz_inject_unmap_req ureq;
  memset(&ureq, 0, sizeof(ureq));
  ureq.pid = pid;
  ureq.len = len;
  ureq.expected_start_boottime = expected_start_boottime;
  ureq.remote_va = remote_va;

  return rz_ctl_ioctl_req(RZ_CTL_IOCTL_INJECT_UNMAP, RZ_CTL_CMD_INJECT_UNMAP,
                          RZ_CTL_TARGET_INJECT, &ureq, sizeof(ureq), NULL);
}

int rz_ctl_p2_read(int32_t pid, uint64_t expected_start_boottime,
                   uint64_t remote_va, void *out_buf, uint32_t len) {
  if (!out_buf || len == 0) {
    errno = EINVAL;
    return -1;
  }
  struct rz_p2_read_req preq;
  memset(&preq, 0, sizeof(preq));
  preq.pid = pid;
  preq.len = len;
  preq.expected_start_boottime = expected_start_boottime;
  preq.remote_va = remote_va;
  preq.out_buf = (uint64_t)(uintptr_t)out_buf;

  return rz_ctl_ioctl_req(RZ_CTL_IOCTL_P2_READ, RZ_CTL_CMD_P2_READ,
                          RZ_CTL_TARGET_INJECT, &preq, sizeof(preq), NULL);
}
