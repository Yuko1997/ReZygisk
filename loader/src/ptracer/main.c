#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "daemon.h"
#include "kernel_ctl.h"
#include "monitor.h"
#include "utils.h"

static bool read_token_fd(int fd, uint64_t *tok0_out, uint64_t *tok1_out) {
  char buf[128];
  size_t off = 0;
  bool ok = false;

  memset(buf, 0, sizeof(buf));
  while (off < sizeof(buf) - 1) {
    ssize_t n = read(fd, buf + off, sizeof(buf) - 1 - off);
    if (n > 0) {
      off += (size_t)n;
      continue;
    }
    if (n == -1 && errno == EINTR) continue;
    break;
  }
  close(fd);
  if (fd == STDIN_FILENO) {
    int devnull = open("/dev/null", O_RDONLY);
    if (devnull >= 0 && devnull != STDIN_FILENO) {
      dup2(devnull, STDIN_FILENO);
      close(devnull);
    }
  }

  buf[off] = '\0';
  if (off > 0) {
    char *end1 = NULL;
    char *end2 = NULL;
    errno = 0;
    unsigned long long v0 = strtoull(buf, &end1, 16);
    if (errno == 0 && end1 && end1 != buf) {
      errno = 0;
      unsigned long long v1 = strtoull(end1, &end2, 16);
      if (errno == 0 && end2 && end2 != end1 && (v0 | v1) != 0) {
        *tok0_out = (uint64_t)v0;
        *tok1_out = (uint64_t)v1;
        ok = true;
      }
    }
  }

  volatile char *p = buf;
  for (size_t i = 0; i < sizeof(buf); i++) p[i] = 0;
  return ok;
}

int main(int argc, char **argv) {
  printf("The ReZygisk Tracer %s\n\n", ZKSU_VERSION);

  if (argc >= 2 && strcmp(argv[1], "monitor") == 0) {
    bool has_token = false;
    uint64_t tok0 = 0;
    uint64_t tok1 = 0;

    for (int i = 2; i < argc; i++) {
      if (strcmp(argv[i], "--token-fd") == 0 && i + 1 < argc) {
        char *end = NULL;
        long fd_val = strtol(argv[++i], &end, 10);
        if (end && *end == '\0' && fd_val >= 0 && fd_val <= 65535) {
          has_token = read_token_fd((int)fd_val, &tok0, &tok1);
        }
      }
    }

    init_monitor_ex(has_token, tok0, tok1);
    {
      volatile uint64_t *vt0 = &tok0;
      volatile uint64_t *vt1 = &tok1;
      *vt0 = 0;
      *vt1 = 0;
    }

    return 0;
  } else if (argc >= 3 && strcmp(argv[1], "trace") == 0) {
      bool is_tango = false;
      bool do_restart = false;
      bool post_exec = false;
      uint64_t expected_boottime = 0;

      for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--restart") == 0) do_restart = true;
        else if (strcmp(argv[i], "--tango") == 0) is_tango = true;
        else if (strcmp(argv[i], "--post-exec") == 0) post_exec = true;
        else if (strcmp(argv[i], "--boottime") == 0 && i + 1 < argc) {
          expected_boottime = strtoull(argv[++i], NULL, 10);
        }
      }

      /* INFO: We need to be fast enough to not miss Tango's injection point,
                 so we just delay for Tango Zygote. */
      if (do_restart && !is_tango) rezygiskd_zygote_restart();

      long pid = strtol(argv[2], 0, 0);
      if (!trace_zygote_ex((int)pid, is_tango, expected_boottime, post_exec)) {
        if (verify_pid_boottime((int)pid, expected_boottime)) {
          kill((pid_t)pid, SIGKILL);
        } else {
          LOGW("Skip SIGKILL for pid %ld: boottime mismatch or exited", pid);
        }

        return 1;
      }

      if (do_restart && is_tango) rezygiskd_zygote_restart();

      return 0;
  } else if (argc >= 2 && strcmp(argv[1], "ctl") == 0) {
    enum rezygiskd_command command;

    if (strcmp(argv[2], "start") == 0) command = START;
    else if (strcmp(argv[2], "stop") == 0) command = STOP;
    else if (strcmp(argv[2], "exit") == 0) command = EXIT;
    else {
      printf("[ReZygisk]: Usage: %s ctl <start|stop|exit>\n", argv[0]);

      return 1;
    }

    if (send_control_command(command) == -1) {
      printf("[ReZygisk]: Failed to send the command, is the daemon running?\n");

      return 1;
    }

    printf("[ReZygisk]: command sent\n");

    return 0;
  } else if (argc >= 2 && strcmp(argv[1], "version") == 0) {
    /* INFO: Noop*/

    return 0;
  } else if (argc >= 2 && strcmp(argv[1], "info") == 0) {
    struct rezygisk_info info;
    rezygiskd_get_info(&info);

    printf("Daemon process PID: %d\n", info.pid);

    switch (info.root_impl) {
      case ROOT_IMPL_NONE: {
        printf("Root implementation: none\n");

        break;
      }
      case ROOT_IMPL_APATCH: {
        printf("Root implementation: APatch\n");

        break;
      }
      case ROOT_IMPL_KERNELSU: {
        printf("Root implementation: KernelSU\n");

        break;
      }
      case ROOT_IMPL_MAGISK: {
        printf("Root implementation: Magisk\n");

        break;
      }
    }

    if (info.modules.modules_count != 0) {
      printf("Modules: %zu\n", info.modules.modules_count);

      for (size_t i = 0; i < info.modules.modules_count; i++) {
        printf(" - %s\n", info.modules.modules[i]);
      }
    } else {
      printf("Modules: N/A\n");
    }

    free_rezygisk_info(&info);

    return 0;
  } else if (argc >= 2 && strcmp(argv[1], "kernel-ping") == 0) {
    uint32_t caps = 0;
    if (!rz_ctl_ping(&caps)) {
      printf("kernel: unavailable\n");
      return 1;
    }
    printf("kernel: active caps=0x%x\n", caps);
    return 0;
  } else if (argc >= 2 && strcmp(argv[1], "kernel-status") == 0) {
    uint32_t caps = 0;
    if (!rz_ctl_ping(&caps)) {
      printf("kernel: unavailable\n");
      return 1;
    }
    printf("caps=0x%x\n", caps);
    const struct {
      uint32_t target;
      const char *name;
    } targets[] = {
      { RZ_CTL_TARGET_LIFECYCLE, "lifecycle" },
      { RZ_CTL_TARGET_MNT_GUARD, "mnt_guard" },
      { RZ_CTL_TARGET_FD_HIDE,   "fd_hide" },
      { RZ_CTL_TARGET_INJECT,    "inject" },
      { RZ_CTL_TARGET_UID_HIDE,  "uid_hide" },
    };
    char buf[4096];
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
      if (rz_ctl_read_status(targets[i].target, buf, sizeof(buf))) {
        printf("[%s]\n%s", targets[i].name, buf);
      }
    }
    return 0;
  } else if (argc >= 4 && strcmp(argv[1], "kernel-cmd") == 0) {
    uint32_t target = (uint32_t)strtoul(argv[2], NULL, 0);
    if (rz_ctl_write_cmd(target, argv[3]) != 0) {
      perror("kernel-cmd");
      return 1;
    }
    return 0;
  } else {
    printf(
      "Available commands:\n"
      " - monitor\n"
      " - trace <pid> [--restart] [--tango] [--post-exec] [--boottime <ns>]\n"
      " - ctl <start|stop|exit>\n"
      " - version: Shows the version of ReZygisk.\n"
      " - info: Shows information about the created daemon/injection.\n"
      " - kernel-ping\n"
      " - kernel-status\n"
      " - kernel-cmd <target> <cmd>\n"
      "\n"
      "<...>: Obligatory\n"
      "[...]: Optional\n");

    return 1;
  }
}
