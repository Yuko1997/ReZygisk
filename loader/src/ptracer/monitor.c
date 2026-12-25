#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>

#include <signal.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "daemon.h"
#include "kernel_ctl.h"
#include "rezygisk_lifecycle_uapi.h"
#include "socket_utils.h"
#include "utils.h"

#include "monitor.h"

#define SOCKET_NAME "init_monitor"

#define STOPPED_WITH(sig, event) (WIFSTOPPED(sigchld_status) && (sigchld_status >> 8 == ((sig) | ((event) << 8))))

static bool update_status(const char *message);

const char *monitor_stop_reason = NULL;

struct environment_information {
  char *root_impl;
  char **modules;
  uint32_t modules_len;
};

static struct environment_information environment_information64;
static struct environment_information environment_information32;

enum ptracer_tracing_state {
  TRACING,
  STOPPING,
  STOPPED,
  EXITING
};

enum ptracer_tracing_state tracing_state = TRACING;

struct rezygiskd_status {
  bool supported;
  bool zygote_injected;
  bool daemon_running;
  pid_t daemon_pid;
  char *daemon_info;
  char *daemon_error_info;
};

struct rezygiskd_status status64 = {
  .supported = false,
  .zygote_injected = false,
  .daemon_running = false,
  .daemon_pid = -1,
  .daemon_info = NULL,
  .daemon_error_info = NULL
};
struct rezygiskd_status status32 = {
  .supported = false,
  .zygote_injected = false,
  .daemon_running = false,
  .daemon_pid = -1,
  .daemon_info = NULL,
  .daemon_error_info = NULL
};

int monitor_epoll_fd;
bool monitor_events_running = true;
typedef void (*monitor_event_callback_t)();

static bool kernel_init_skipped = false;
static uint32_t kernel_caps = 0;
static int kernel_lifecycle_fd = -1;
static int kernel_ctl_sock_fd = -1;
static int g_ctl_fd_daemon = -1;
static int g_ctl_fd_tracer = -1;
static int g_ctl_fd_cli = -1;
static struct stat g_self_exe_st;
static bool g_self_exe_valid = false;

static void close_restricted_ctl_fds(void) {
  if (g_ctl_fd_daemon >= 0) { close(g_ctl_fd_daemon); g_ctl_fd_daemon = -1; }
  if (g_ctl_fd_tracer >= 0) { close(g_ctl_fd_tracer); g_ctl_fd_tracer = -1; }
  if (g_ctl_fd_cli >= 0) { close(g_ctl_fd_cli); g_ctl_fd_cli = -1; }
}

pid_t *sigchld_process = NULL;
size_t sigchld_process_count = 0;

static void monitor_fd_hide_cmd(const char *verb, int fd) {
  if (!(kernel_caps & RZ_CTL_CAP_FD_HIDE) || fd < 0) return;

  char cmd[64];
  snprintf(cmd, sizeof(cmd), "%s %d %d", verb, (int)getpid(), fd);
  rz_ctl_write_cmd(RZ_CTL_TARGET_FD_HIDE, cmd);
}

static void monitor_fd_hide_clear_self(void) {
  if (!(kernel_caps & RZ_CTL_CAP_FD_HIDE)) return;

  char cmd[48];
  snprintf(cmd, sizeof(cmd), "clear_pid %d", (int)getpid());
  rz_ctl_write_cmd(RZ_CTL_TARGET_FD_HIDE, cmd);
}

struct handled_exec_rec {
  pid_t pid;
  uint64_t boottime;
};
static struct handled_exec_rec recent_handled[16];
static size_t recent_handled_next = 0;

static void record_exec_handled(pid_t pid, uint64_t boottime) {
  recent_handled[recent_handled_next].pid = pid;
  recent_handled[recent_handled_next].boottime = boottime;
  recent_handled_next = (recent_handled_next + 1) % (sizeof(recent_handled) / sizeof(recent_handled[0]));
}

static bool was_exec_handled(pid_t pid, uint64_t boottime) {
  for (size_t i = 0; i < sizeof(recent_handled) / sizeof(recent_handled[0]); i++) {
    if (recent_handled[i].pid != pid) continue;
    if (boottime && recent_handled[i].boottime && recent_handled[i].boottime != boottime)
      continue;
    return true;
  }
  return false;
}

static void stop_tracing_state(const char *reason) {
  monitor_stop_reason = reason;
  if (kernel_init_skipped) {
    tracing_state = STOPPED;
  } else {
    tracing_state = STOPPING;
    ptrace(PTRACE_INTERRUPT, 1, 0, 0);
  }
}

bool monitor_events_init() {
  monitor_epoll_fd = epoll_create(1);
  if (monitor_epoll_fd == -1) {
    PLOGE("epoll_create");

    return false;
  }

  return true;
}

bool monitor_events_register_event(monitor_event_callback_t event_cb, int fd, uint32_t events) {
  struct epoll_event ev = {
    .data.ptr = (void *)event_cb,
    .events = events
  };

  if (epoll_ctl(monitor_epoll_fd, EPOLL_CTL_ADD, fd, &ev) == -1) {
    PLOGE("epoll_ctl");

    return false;
  }

  return true;
}

void monitor_events_stop() {
  monitor_events_running = false;
}

void monitor_events_loop() {
  struct epoll_event events[4];
  while (monitor_events_running) {
    int nfds = epoll_wait(monitor_epoll_fd, events, 4, -1);
    if (nfds == -1 && errno != EINTR) {
      PLOGE("epoll_wait");

      monitor_events_running = false;

      break;
    }

    for (int i = 0; i < nfds; i++) {
      if (events[i].events & (EPOLLERR | EPOLLHUP)) {
        LOGE("Failed epoll event 0x%x for callback %p", events[i].events, events[i].data.ptr);

        monitor_events_running = false;

        break;
      }

      ((monitor_event_callback_t)events[i].data.ptr)();

      if (!monitor_events_running) break;
    }
  }

  if (monitor_epoll_fd >= 0) close(monitor_epoll_fd);
  monitor_epoll_fd = -1;
}

int monitor_sock_fd;

bool rezygiskd_listener_init() {
  monitor_sock_fd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (monitor_sock_fd == -1) {
    PLOGE("socket create");

    return false;
  }

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };

  size_t sun_path_len = sprintf(addr.sun_path, "%s/%s", rezygiskd_get_path(), SOCKET_NAME);

  socklen_t socklen = sizeof(sa_family_t) + sun_path_len;
  if (bind(monitor_sock_fd, (struct sockaddr *)&addr, socklen) == -1) {
    PLOGE("bind socket");

    return false;
  }

  return true;
}

struct rzd_msg_header {
  uint8_t cmd;
  uint32_t len;
  char data[0];
} __attribute__((packed));

#define LONGEST_ROOT_IMPL_NAME sizeof("KernelSU Next")

struct rzd_info_payload {
  char impl[LONGEST_ROOT_IMPL_NAME];
  uint32_t modules_count;
  char data[0];
} __attribute__((packed));

void rezygiskd_listener_callback() {
  while (1) {
    ssize_t dlen = recv(monitor_sock_fd, NULL, 0, MSG_PEEK | MSG_TRUNC);
    if (dlen == -1) {
      if (errno == EINTR || errno == EWOULDBLOCK) break;

      PLOGE("recv socket size");

      continue;
    }

    if ((size_t)dlen < sizeof(struct rzd_msg_header)) {
      LOGE("Failed to receive header of message, datagram size: %zd", dlen);

      /* INFO: Consume the rest of the datagram to not loop */
      char tmp;
      recv(monitor_sock_fd, &tmp, sizeof(tmp), 0);

      continue;
    }

    struct rzd_msg_header *msg = malloc((size_t)dlen);
    if (msg == NULL) {
      PLOGE("malloc datagram");

      /* INFO: Consume the rest of the datagram to not loop */
      char tmp;
      recv(monitor_sock_fd, &tmp, sizeof(tmp), 0);

      continue;
    }

    ssize_t nread = recv(monitor_sock_fd, msg, (size_t)dlen, 0);
    if (nread == -1) {
      if (errno == EINTR || errno == EWOULDBLOCK) {
        free(msg);

        break;
      }

      PLOGE("recv socket");
      free(msg);

      continue;
    }

    if (nread != dlen) {
      LOGE("Failed to receive full datagram, expected %zd, got %zd", dlen, nread);

      free(msg);

      continue;
    }

    switch (msg->cmd) {
      case START: {
        if (tracing_state == STOPPING) {
          LOGI("Continue tracing init");

          tracing_state = TRACING;
        } else if (tracing_state == STOPPED) {
          LOGI("Start tracing init");

          if (!kernel_init_skipped)
            ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK);

          tracing_state = TRACING;
        }

        update_status(NULL);

        break;
      }
      case STOP: {
        if (tracing_state == TRACING) {
          LOGI("Stop tracing requested");

          stop_tracing_state("user requested");
          update_status(NULL);
        }

        break;
      }
      case EXIT: {
        LOGI("Prepare for exit ...");

        tracing_state = EXITING;
        monitor_stop_reason = "user requested";

        update_status(NULL);
        monitor_events_stop();

        break;
      }
      case ZYGOTE64_INJECTED:
      case ZYGOTE32_INJECTED: {
        LOGI("Received Zygote%s injected command", msg->cmd == ZYGOTE64_INJECTED ? "64" : "32");

        struct rezygiskd_status *status = msg->cmd == ZYGOTE64_INJECTED ? &status64 : &status32;
        status->zygote_injected = true;

        update_status(NULL);

        break;
      }
      case DAEMON64_SET_INFO:
      case DAEMON32_SET_INFO: {
        const char *daemon_name = (msg->cmd == DAEMON64_SET_INFO ? "ReZygiskd64" : "ReZygiskd32");

        LOGD("Received %s info", daemon_name);

        /* INFO: Don't try to parse the data if too small */
        if (msg->len != (size_t)nread - sizeof(struct rzd_msg_header) || msg->len < sizeof(struct rzd_info_payload)) {
          LOGE("truncated %s info", daemon_name);

          break;
        }

        struct environment_information *environment_information = msg->cmd == DAEMON64_SET_INFO ? &environment_information64 : &environment_information32;
        if (environment_information->root_impl) {
          LOGD("freeing old %s root impl", daemon_name);

          free((void *)environment_information->root_impl);
          environment_information->root_impl = NULL;
        }

        struct rzd_info_payload *info = (void *)msg->data;
        environment_information->root_impl = strndup(info->impl, sizeof(info->impl));
        if (environment_information->root_impl == NULL) {
          PLOGE("malloc %s root impl", daemon_name);

          break;
        }

        LOGD("%s root impl: %s", daemon_name, environment_information->root_impl);

        if (environment_information->modules) {
          LOGD("freeing old %s modules", daemon_name);

          for (size_t i = 0; i < environment_information->modules_len; i++) {
            free((void *)environment_information->modules[i]);
          }

          free((void *)environment_information->modules);
          environment_information->modules = NULL;
        }

        environment_information->modules_len = info->modules_count;
        environment_information->modules = info->modules_count > 0 ? malloc(info->modules_count * sizeof(char *)) : NULL;
        if (info->modules_count > 0 && environment_information->modules == NULL) {
          PLOGE("malloc %s modules", daemon_name);

          free((void *)environment_information->root_impl);
          environment_information->root_impl = NULL;

          break;
        }

        char *raw_modules = info->data;
        char *end = (char *)msg + nread;

        /* INFO: Retrieve the list of n NULL-terminated strings, one after the other */
        size_t i;
        for (i = 0; i < environment_information->modules_len; i++) {
          if (raw_modules >= end) {
            LOGE("Found truncated %s modules, expected %u, got %zu", daemon_name, environment_information->modules_len, i);

            goto set_info_modules_cleanup;
          }

          environment_information->modules[i] = strndup(raw_modules, (size_t)(end - raw_modules));
          if (environment_information->modules[i] == NULL) {
            PLOGE("malloc %s module name", daemon_name);

            goto set_info_modules_cleanup;
          }

          LOGD("%s module %zu: %s", daemon_name, i, environment_information->modules[i]);

          raw_modules += strlen(environment_information->modules[i]) + 1;
        }

        update_status(NULL);

        break;

        set_info_modules_cleanup:
          free((void *)environment_information->root_impl);
          environment_information->root_impl = NULL;

          for (size_t j = 0; j < i; j++) {
            free((void *)environment_information->modules[j]);
          }

          free((void *)environment_information->modules);
          environment_information->modules = NULL;

          break;
      }
      case DAEMON64_SET_ERROR_INFO:
      case DAEMON32_SET_ERROR_INFO: {
        const char *daemon_name = (msg->cmd == DAEMON64_SET_ERROR_INFO ? "ReZygiskd64" : "ReZygiskd32");

        LOGD("Received %s error info", daemon_name);

        if (msg->len != (size_t)nread - sizeof(struct rzd_msg_header) || msg->len == 0) {
          LOGE("truncated %s error info", daemon_name);

          break;
        }

        struct rezygiskd_status *status = msg->cmd == DAEMON64_SET_ERROR_INFO ? &status64 : &status32;
        if (status->daemon_error_info) {
          LOGD("freeing old %s error info", daemon_name);

          free(status->daemon_error_info);
          status->daemon_error_info = NULL;
        }

        status->daemon_error_info = strndup(msg->data, msg->len);
        if (status->daemon_error_info == NULL) {
          PLOGE("malloc %s error info", daemon_name);

          break;
        }
        LOGD("%s error info: %s", daemon_name, status->daemon_error_info);

        update_status(NULL);

        break;
      }
    }

    free(msg);
  }
}

void rezygiskd_listener_stop() {
  if (monitor_sock_fd >= 0) close(monitor_sock_fd);
  monitor_sock_fd = -1;
}

#define MAX_RETRY_COUNT 5

#define CREATE_ZYGOTE_START_COUNTER(abi)             \
  struct timespec last_zygote##abi = {               \
    .tv_sec = 0,                                     \
    .tv_nsec = 0                                     \
  };                                                 \
                                                     \
  int count_zygote ## abi = 0;                       \
  bool should_stop_inject ## abi() {                 \
    struct timespec now = {};                        \
    clock_gettime(CLOCK_MONOTONIC, &now);            \
    if (now.tv_sec - last_zygote ## abi.tv_sec < 30) \
      count_zygote ## abi++;                         \
    else                                             \
      count_zygote ## abi = 0;                       \
                                                     \
    last_zygote##abi = now;                          \
                                                     \
    return count_zygote##abi >= MAX_RETRY_COUNT;     \
  }

CREATE_ZYGOTE_START_COUNTER(64)
CREATE_ZYGOTE_START_COUNTER(32)

static bool ensure_daemon_created(bool is_64bit) {
  struct rezygiskd_status *status = is_64bit ? &status64 : &status32;
  if (status->daemon_pid != -1) {
    LOGI("ReZygiskd%s already running", is_64bit ? "64" : "32");

    return status->daemon_running;
  }

  pid_t pid = fork();
  if (pid < 0) {
    PLOGE("create ReZygiskd%s", is_64bit ? "64" : "32");

    return false;
  }

  if (pid == 0) {
    rz_ctl_publish_env_fd(g_ctl_fd_daemon);
    char daemon_name[PATH_MAX] = "./bin/zygiskd";
    strcat(daemon_name, is_64bit ? "64" : "32");

    execl(daemon_name, daemon_name, NULL);

    PLOGE("exec ReZygiskd%s failed", is_64bit ? "64" : "32");

    exit(1);
  }

  status->supported = true;
  status->daemon_pid = pid;
  status->daemon_running = true;

  return true;
}

#define CHECK_DAEMON_EXIT(abi)                                    \
  if (status##abi.supported && pid == status##abi.daemon_pid) {   \
    char status_str[64];                                          \
    parse_status(sigchld_status, status_str, sizeof(status_str)); \
                                                                  \
    LOGW("daemon" #abi " pid %d exited: %s", pid, status_str);    \
    status##abi.daemon_running = false;                           \
                                                                  \
    if (!status##abi.daemon_error_info) {                         \
      status##abi.daemon_error_info = strdup(status_str);         \
      if (!status##abi.daemon_error_info) {                       \
        LOGE("malloc daemon" #abi " error info failed");          \
                                                                  \
        return;                                                   \
      }                                                           \
    }                                                             \
                                                                  \
    continue;                                                     \
  }

#define APP_PROCESS "/system/bin/app_process"
#define APP_PROCESS_64 APP_PROCESS "64"
#define APP_PROCESS_32 APP_PROCESS "32"

static void spawn_zygote_tracer(pid_t pid, const char *program, bool is_64,
                                bool is_tango, uint64_t boottime, bool post_exec) {
  const char *tracer = is_64 ? "./bin/zygisk-ptrace64" : "./bin/zygisk-ptrace32";
  bool do_restart = (is_64 && count_zygote64 > 1) || (!is_64 && count_zygote32 > 1);

  int p = fork_dont_care();
  if (p == 0) {
    rz_ctl_publish_env_fd(g_ctl_fd_tracer);

    char pid_str[32];
    char boot_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d", pid);
    snprintf(boot_str, sizeof(boot_str), "%" PRIu64, boottime);

    const char *argv[10];
    int argc = 0;
    argv[argc++] = basename(tracer);
    argv[argc++] = "trace";
    argv[argc++] = pid_str;
    if (do_restart) argv[argc++] = "--restart";
    if (is_tango) argv[argc++] = "--tango";
    if (post_exec) argv[argc++] = "--post-exec";
    if (boottime != 0) {
      argv[argc++] = "--boottime";
      argv[argc++] = boot_str;
    }
    argv[argc] = NULL;

    LOGI("exec tracer command: %s trace %s%s%s%s", tracer, pid_str,
         do_restart ? " --restart" : "", is_tango ? " --tango" : "",
         post_exec ? " --post-exec" : "");

    execv(tracer, (char *const *)argv);
    PLOGE("exec %s", program);
    kill(pid, SIGKILL);
    exit(1);
  } else if (p == -1) {
    PLOGE("fork");
    kill(pid, SIGKILL);
  }
}

static bool rz_ctl_sock_init(void) {
  char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
  snprintf(path, sizeof(path), "%s/%s", rezygiskd_get_path(), RZ_CTL_SOCK_NAME);
  unlink(path);

  kernel_ctl_sock_fd = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (kernel_ctl_sock_fd == -1) {
    PLOGE("rz_ctl_sock socket");
    return false;
  }

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };
  size_t len = (size_t)snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
  socklen_t socklen = (socklen_t)(sizeof(sa_family_t) + len);

  if (bind(kernel_ctl_sock_fd, (struct sockaddr *)&addr, socklen) == -1) {
    PLOGE("rz_ctl_sock bind");
    close(kernel_ctl_sock_fd);
    kernel_ctl_sock_fd = -1;
    return false;
  }

  chmod(path, 0600);
  if (listen(kernel_ctl_sock_fd, 32) == -1) {
    PLOGE("rz_ctl_sock listen");
    close(kernel_ctl_sock_fd);
    kernel_ctl_sock_fd = -1;
    return false;
  }

  return true;
}

static void rz_ctl_sock_callback(void) {
  while (1) {
    int client = accept4(kernel_ctl_sock_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (client == -1) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      PLOGE("rz_ctl_sock accept4");
      break;
    }

    struct ucred cred;
    socklen_t cred_len = sizeof(cred);
    if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0 &&
        cred.uid == 0 && cred.pid > 0 && g_self_exe_valid && g_ctl_fd_cli >= 0) {
      char exe_path[64];
      snprintf(exe_path, sizeof(exe_path), "/proc/%d/exe", (int)cred.pid);
      struct stat peer_st;
      if (stat(exe_path, &peer_st) == 0 &&
          peer_st.st_dev == g_self_exe_st.st_dev &&
          peer_st.st_ino == g_self_exe_st.st_ino) {
        write_fd(client, g_ctl_fd_cli);
      }
    }
    close(client);
  }
}

static void rz_ctl_sock_stop(void) {
  if (kernel_ctl_sock_fd >= 0) {
    close(kernel_ctl_sock_fd);
    kernel_ctl_sock_fd = -1;
  }
}

static bool classify_zygote_program(const char *program, bool *out_64, bool *out_tango) {
  if (strcmp(program, APP_PROCESS_64) == 0 || strcmp(program, "/system/bin/zygote64") == 0) {
    *out_64 = true;
    *out_tango = false;
    return true;
  }
  if (strcmp(program, APP_PROCESS_32) == 0 || strcmp(program, "/system/bin/zygote") == 0) {
    *out_64 = false;
    *out_tango = false;
    return true;
  }
  if (strcmp(program, "/system_ext/bin/tango_translator") == 0) {
    *out_64 = false;
    *out_tango = true;
    return true;
  }
  return false;
}

static void track_sigchld_pid(pid_t pid) {
  for (size_t i = 0; i < sigchld_process_count; i++) {
    if (sigchld_process[i] == 0) {
      sigchld_process[i] = pid;
      return;
    }
  }
  pid_t *new_arr = (pid_t *)realloc(sigchld_process, sizeof(pid_t) * (sigchld_process_count + 1));
  if (!new_arr) {
    PLOGE("realloc sigchld_process");
    return;
  }
  sigchld_process = new_arr;
  sigchld_process[sigchld_process_count++] = pid;
}

static void lifecycle_listener_callback(void) {
  while (1) {
    struct rz_lifecycle_event ev;
    ssize_t n = read(kernel_lifecycle_fd, &ev, sizeof(ev));
    if (n == -1) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      PLOGE("read lifecycle_fd");
      break;
    }
    if (n == 0) break;
    if (n != (ssize_t)sizeof(ev)) {
      LOGW("short lifecycle read: %zd", n);
      continue;
    }
    if (ev.magic != RZ_LIFECYCLE_ABI_MAGIC || ev.version != RZ_LIFECYCLE_ABI_VERSION)
      continue;

    if (ev.type == RZ_LIFECYCLE_EVENT_FORK) {
      /* If kernel zero-ptrace injection is unavailable, seize init children on
         fork so PTRACE_EVENT_EXEC stops before linker relocates __libc_init. */
      if (tracing_state == TRACING && !(kernel_caps & RZ_CTL_CAP_INJECT) && ev.pid > 1) {
        if (ptrace(PTRACE_SEIZE, ev.pid, 0, PTRACE_O_TRACEEXEC) == 0) {
          char program[PATH_MAX];
          bool is_64 = false, is_tango = false;

          if (!verify_pid_boottime(ev.pid, ev.start_boottime)) {
            ptrace(PTRACE_DETACH, ev.pid, 0, 0);
            continue;
          }

          /* If child already exec'd before PTRACE_SEIZE took effect,
             PTRACE_EVENT_EXEC will never fire; detach and run post-exec. */
          if (get_program(ev.pid, program, sizeof(program)) == 0 &&
              classify_zygote_program(program, &is_64, &is_tango)) {
            LOGW("fork-seize race: pid %d already exec'd %s; detaching for post-exec",
                 ev.pid, program);
            ptrace(PTRACE_DETACH, ev.pid, 0, 0);
            if (!(is_64 ? should_stop_inject64() : should_stop_inject32()) &&
                ensure_daemon_created(is_64)) {
              record_exec_handled(ev.pid, ev.start_boottime);
              spawn_zygote_tracer(ev.pid, program, is_64, is_tango,
                                  ev.start_boottime, true);
            }
          } else {
            track_sigchld_pid(ev.pid);
          }
        }
      }
      continue;
    }

    if (ev.type == RZ_LIFECYCLE_EVENT_EXEC) {
      bool is_64 = false;
      bool is_tango = false;
      if (!classify_zygote_program(ev.filename, &is_64, &is_tango))
        continue;
      if (!is_64 && !is_tango) {
        char exe_path[PATH_MAX];
        if (get_program(ev.pid, exe_path, sizeof(exe_path)) == 0 &&
            strcmp(exe_path, "/system_ext/bin/tango_translator") == 0) {
          is_tango = true;
        }
      }
      if (was_exec_handled(ev.pid, ev.start_boottime))
        continue;

      bool run_post_exec = true;
      size_t seized_slot = (size_t)-1;
      for (size_t i = 0; i < sigchld_process_count; i++) {
        if (sigchld_process[i] == ev.pid) {
          seized_slot = i;
          break;
        }
      }

      if (seized_slot != (size_t)-1) {
        int st = 0;
        int wr = waitpid(ev.pid, &st, __WALL | WNOHANG);
        if (wr == ev.pid && WIFSTOPPED(st) && (st >> 8) == (SIGTRAP | (PTRACE_EVENT_EXEC << 8))) {
          /* Stopped cleanly at PTRACE_EVENT_EXEC: hand off via SIGSTOP + DETACH. */
          kill(ev.pid, SIGSTOP);
          ptrace(PTRACE_CONT, ev.pid, 0, 0);
          waitpid(ev.pid, &st, __WALL);
          if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP) {
            ptrace(PTRACE_DETACH, ev.pid, 0, SIGSTOP);
            sigchld_process[seized_slot] = 0;
            run_post_exec = false;
          } else {
            ptrace(PTRACE_DETACH, ev.pid, 0, 0);
            sigchld_process[seized_slot] = 0;
            run_post_exec = true;
          }
        } else {
          /* Seized after exec point or event missed: detach and recover via post-exec. */
          LOGW("pid %d was seized on fork but missed PTRACE_EVENT_EXEC (wr=%d); falling back to post-exec",
               ev.pid, wr);
          ptrace(PTRACE_DETACH, ev.pid, 0, 0);
          sigchld_process[seized_slot] = 0;
          run_post_exec = true;
        }
      }

      if (tracing_state != TRACING) continue;
      if (!verify_pid_boottime(ev.pid, ev.start_boottime)) continue;

      if (is_64 ? should_stop_inject64() : should_stop_inject32()) {
        LOGW("Zygote%s restarted too many times, stop injecting", is_64 ? "64" : "32");
        stop_tracing_state("Zygote crashed");
        continue;
      }
      if (!ensure_daemon_created(is_64)) {
        LOGW("ReZygiskd %s-bit not running, stop injecting", is_64 ? "64" : "32");
        stop_tracing_state("ReZygiskd not running");
        continue;
      }

      record_exec_handled(ev.pid, ev.start_boottime);
      spawn_zygote_tracer(ev.pid, ev.filename, is_64, is_tango,
                          ev.start_boottime, run_post_exec);
    }
  }
}

static void lifecycle_listener_stop(void) {
  if (kernel_lifecycle_fd >= 0) {
    close(kernel_lifecycle_fd);
    kernel_lifecycle_fd = -1;
  }
}

#define PRE_INJECT(abi, is_64)                                        \
  if (strcmp(program, APP_PROCESS_ ## abi) == 0) {                    \
    tracer = "./bin/zygisk-ptrace" # abi;                             \
    is_tango = false;                                                 \
                                                                      \
    if (should_stop_inject ## abi()) {                                \
      LOGW("Zygote" # abi " restart too much times, stop injecting"); \
                                                                      \
      stop_tracing_state("Zygote crashed");                           \
                                                                      \
      break;                                                          \
    }                                                                 \
                                                                      \
    if (!ensure_daemon_created(is_64)) {                              \
      LOGW("ReZygiskd " #abi "-bit not running, stop injecting");     \
                                                                      \
      stop_tracing_state("ReZygiskd not running");                    \
                                                                      \
      break;                                                          \
    }                                                                 \
  }

#define PRE_INJECT_TANGO                                           \
  if (strcmp(program, "/system_ext/bin/tango_translator") == 0) {  \
    tracer = "./bin/zygisk-ptrace32";                              \
    is_tango = true;                                               \
                                                                   \
    if (should_stop_inject32()) {                                  \
      LOGW("Tango restart too many times, stop injecting");        \
                                                                   \
      stop_tracing_state("Zygote crashed");                        \
                                                                   \
      break;                                                       \
    }                                                              \
                                                                   \
    if (!ensure_daemon_created(false)) {                           \
      LOGW("ReZygiskd 32-bit not running, stop injecting");        \
                                                                   \
      stop_tracing_state("ReZygiskd not running");                 \
                                                                   \
      break;                                                       \
    }                                                              \
  }

int sigchld_signal_fd;
struct signalfd_siginfo sigchld_fdsi;
int sigchld_status;

static bool claim_init_tracer() {
  if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
    /* INFO: In cases where, for example, 2 ReZygisks were executed, the second
               process won't be able to seize init due to limitations of ptrace.
               In this case, we should just exit the second process to avoid
               conflicts. */
    if (errno == EPERM) {
      LOGW("Another process is already tracing init");

      update_status("❌ Multiple Zygisks functioning");
    } else {
      PLOGE("failed to seize init");
    }

    return false;
  }

  return true;
}

bool sigchld_listener_init() {
  sigchld_process = NULL;

  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGCHLD);

  if (sigprocmask(SIG_BLOCK, &mask, NULL) == -1) {
    PLOGE("set sigprocmask");

    return false;
  }

  sigchld_signal_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
  if (sigchld_signal_fd == -1) {
    PLOGE("create signalfd");

    return false;
  }

  return true;
}

void sigchld_listener_callback() {
  while (1) {
    ssize_t s = read(sigchld_signal_fd, &sigchld_fdsi, sizeof(sigchld_fdsi));
    if (s == -1) {
      if (errno == EAGAIN) break;

      PLOGE("read signalfd");

      continue;
    }

    if (s != sizeof(sigchld_fdsi)) {
      LOGE("read %zu != %zu", s, sizeof(sigchld_fdsi));

      continue;
    }

    if (sigchld_fdsi.ssi_signo != SIGCHLD) {
      LOGE("No sigchld received");

      continue;
    }

    int pid;
    while ((pid = waitpid(-1, &sigchld_status, __WALL | WNOHANG)) != 0) {
      if (pid == -1) {
        if (errno == ECHILD) break;
        if (errno == EINTR) continue;
        PLOGE("waitpid");
        break;
      }

      if (pid == 1) {
        if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_FORK)) {
          long child_pid;

          ptrace(PTRACE_GETEVENTMSG, pid, 0, &child_pid);

          LOGV("Forked %ld", child_pid);
        } else if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP) && tracing_state == STOPPING) {
          if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) PLOGE("failed to detach init");

          tracing_state = STOPPED;

          LOGI("Stopped tracing init");

          continue;
        }

        if (WIFSTOPPED(sigchld_status)) {
          if (WPTEVENT(sigchld_status) == 0) {
            if (WSTOPSIG(sigchld_status) != SIGSTOP && WSTOPSIG(sigchld_status) != SIGTSTP && WSTOPSIG(sigchld_status) != SIGTTIN && WSTOPSIG(sigchld_status) != SIGTTOU) {
              LOGW("Injecting signal sent to init: %s %d", sigabbrev_np(WSTOPSIG(sigchld_status)), WSTOPSIG(sigchld_status));

              ptrace(PTRACE_CONT, pid, 0, WSTOPSIG(sigchld_status));

              continue;
            } else {
              LOGW("Suppressing stop signal sent to init: %s %d", sigabbrev_np(WSTOPSIG(sigchld_status)), WSTOPSIG(sigchld_status));
            }
          }

          ptrace(PTRACE_CONT, pid, 0, 0);
        }

        continue;
      }

      CHECK_DAEMON_EXIT(64)
      CHECK_DAEMON_EXIT(32)

      pid_t state = 0;
      for (size_t i = 0; i < sigchld_process_count; i++) {
        if (sigchld_process[i] != pid) continue;

        state = sigchld_process[i];

        break;
      }

      if (state == 0) {
        LOGV("New process %d attached", pid);

        for (size_t i = 0; i < sigchld_process_count; i++) {
          if (sigchld_process[i] != 0) continue;

          sigchld_process[i] = pid;

          goto ptrace_process;
        }

        pid_t *new_sigchld_process = (pid_t *)realloc(sigchld_process, sizeof(pid_t) * (sigchld_process_count + 1));
        if (new_sigchld_process == NULL) {
          PLOGE("realloc sigchld_process");

          continue;
        }
        sigchld_process = new_sigchld_process;

        sigchld_process[sigchld_process_count] = pid;
        sigchld_process_count++;

        ptrace_process:

        ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC);
        ptrace(PTRACE_CONT, pid, 0, 0);

        continue;
      } else {
        if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_EXEC)) {
          char program[PATH_MAX];
          if (get_program(pid, program, sizeof(program)) == -1) {
            LOGW("failed to get program %d", pid);

            continue;
          }

          LOGV("%d program %s", pid, program);

          const char *tracer = NULL;
          bool is_tango = false;

          do {
            if (tracing_state != TRACING) {
              LOGD("Stopped injecting %d because status is not set to tracing", pid);

              break;
            }

            PRE_INJECT(64, true)
            PRE_INJECT(32, false)
            PRE_INJECT_TANGO

            if (tracer != NULL) {
              LOGD("Stopping %d (program: %s, tracer: %s, tango: %s)", pid, program, tracer, is_tango ? "yes" : "no");

              kill(pid, SIGSTOP);
              ptrace(PTRACE_CONT, pid, 0, 0);
              waitpid(pid, &sigchld_status, __WALL);

              if (!STOPPED_WITH(SIGSTOP, 0)) {
                LOGE("Failed to stop process %d", pid);

                break;
              }

              LOGD("Detaching %d", pid);
              ptrace(PTRACE_DETACH, pid, 0, SIGSTOP);
              record_exec_handled(pid, 0);

              {
                sigchld_status = 0;
                int p = fork_dont_care();

                if (p == 0) {
                  rz_ctl_publish_env_fd(g_ctl_fd_tracer);
                  char pid_str[32];
                  sprintf(pid_str, "%d", pid);

                  LOGI("exec tracer command: %s trace %s --restart%s", tracer, pid_str, is_tango ? " --tango" : "");

                  /* INFO: Only restart companions if it's not the first time */
                  if ((strcmp(program, APP_PROCESS_64) == 0 && count_zygote64 > 1) || ((strcmp(program, APP_PROCESS_32) == 0 || is_tango) && count_zygote32 > 1)) {
                    if (is_tango) {
                      execl(tracer, basename(tracer), "trace", pid_str, "--restart", "--tango", NULL);
                    } else {
                      execl(tracer, basename(tracer), "trace", pid_str, "--restart", NULL);
                    }
                  } else {
                    if (is_tango) {
                      execl(tracer, basename(tracer), "trace", pid_str, "--tango", NULL);
                    } else {
                      execl(tracer, basename(tracer), "trace", pid_str, NULL);
                    }
                  }

                  PLOGE("exec");

                  kill(pid, SIGKILL);
                  exit(1);
                } else if (p == -1) {
                  PLOGE("fork");

                  kill(pid, SIGKILL);
                }
              }
            }
          } while (false);
        } else {
          char status_str[64];
          parse_status(sigchld_status, status_str, sizeof(status_str));

          LOGW("process %d received unknown sigchld_status %s", pid, status_str);
        }

        for (size_t i = 0; i < sigchld_process_count; i++) {
          if (sigchld_process[i] != pid) continue;

          sigchld_process[i] = 0;

          break;
        }

        if (WIFSTOPPED(sigchld_status)) {
          LOGV("detach process %d", pid);

          ptrace(PTRACE_DETACH, pid, 0, 0);
        }
      }
    }
  }
}

void sigchld_listener_stop() {
  if (sigchld_signal_fd >= 0) close(sigchld_signal_fd);
  sigchld_signal_fd = -1;

  if (sigchld_process != NULL) free(sigchld_process);
  sigchld_process = NULL;
  sigchld_process_count = 0;
}

static char pre_section[1024];
static char post_section[1024];

#define WRITE_STATUS_ABI(suffix)                                                     \
  if (status ## suffix.supported) {                                                  \
    strcat(status_text, ", ReZygisk " # suffix "-bit: ");                            \
                                                                                     \
    if (tracing_state != TRACING) strcat(status_text, "❌");                         \
    else if (status ## suffix.zygote_injected && status ## suffix.daemon_running)    \
      strcat(status_text, "✅");                                                     \
    else strcat(status_text, "⚠️");                                                  \
                                                                                     \
    if (!status ## suffix.daemon_running) {                                          \
      if (status ## suffix.daemon_error_info) {                                      \
        strcat(status_text, "(ReZygiskd: ");                                         \
        strcat(status_text, status ## suffix.daemon_error_info);                     \
        strcat(status_text, ")");                                                    \
      } else {                                                                       \
        strcat(status_text, "(ReZygiskd: not running)");                             \
      }                                                                              \
    }                                                                                \
  }

static bool update_status(const char *message) {
  FILE *prop = fopen("/data/adb/modules/rezygisk/module.prop", "w");
  if (prop == NULL) {
    PLOGE("failed to open prop");

    return false;
  }

  if (message) {
    fprintf(prop, "%s[%s] %s", pre_section, message, post_section);
    fclose(prop);

    return true;
  }

  char status_text[256] = "Monitor: ";
  switch (tracing_state) {
    case TRACING: {
      strcat(status_text, "✅");

      break;
    }
    case STOPPING: [[fallthrough]];
    case STOPPED: {
      strcat(status_text, "⛔");

      break;
    }
    case EXITING: {
      strcat(status_text, "❌");

      break;
    }
  }

  WRITE_STATUS_ABI(64)
  WRITE_STATUS_ABI(32)

  fprintf(prop, "%s[%s] %s", pre_section, status_text, post_section);
  fclose(prop);

  if (environment_information64.root_impl || environment_information32.root_impl) {
    FILE *json = fopen("/data/adb/rezygisk/state.json", "w");
    if (json == NULL) {
      PLOGE("failed to open state.json");

      return false;
    }

    fprintf(json, "{\n");
    fprintf(json, "  \"root\": \"%s\",\n", environment_information64.root_impl ? environment_information64.root_impl : environment_information32.root_impl);

    fprintf(json, "  \"monitor\": {\n");
    fprintf(json, "    \"state\": \"%d\"", tracing_state);
    if (monitor_stop_reason) fprintf(json, ",\n    \"reason\": \"%s\",\n", monitor_stop_reason);
    else fprintf(json, "\n");

    if (status64.supported || status32.supported)
      fprintf(json, "  },\n");
    else
      fprintf(json, "  }\n");


    if (status64.supported || status32.supported) {
      fprintf(json, "  \"rezygiskd\": {\n");
      if (status64.supported) {
        fprintf(json, "    \"64\": {\n");
        fprintf(json, "      \"state\": %d,\n", status64.daemon_running);
        if (status64.daemon_error_info) fprintf(json, "      \"reason\": \"%s\",\n", status64.daemon_error_info);
        fprintf(json, "      \"modules\": [");

        if (environment_information64.modules) for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
          if (i > 0) fprintf(json, ", ");
          fprintf(json, "\"%s\"", environment_information64.modules[i]);
        }

        fprintf(json, "]\n");
        fprintf(json, "    }");
        if (status32.supported) fprintf(json, ",\n");
        else fprintf(json, "\n");
      }

      if (status32.supported) {
        fprintf(json, "    \"32\": {\n");
        fprintf(json, "      \"state\": %d,\n", status32.daemon_running);
        if (status32.daemon_error_info) fprintf(json, "      \"reason\": \"%s\",\n", status32.daemon_error_info);
        fprintf(json, "      \"modules\": [");

        if (environment_information32.modules) for (uint32_t i = 0; i < environment_information32.modules_len; i++) {
          if (i > 0) fprintf(json, ", ");
          fprintf(json, "\"%s\"", environment_information32.modules[i]);
        }

        fprintf(json, "]\n");
        fprintf(json, "    }\n");
      }

      fprintf(json, "  },\n");

      fprintf(json, "  \"zygote\": {\n");
      if (status64.supported) {
        fprintf(json, "    \"64\": %d", status64.zygote_injected);
        if (status32.supported && status32.zygote_injected) fprintf(json, ",\n");
        else fprintf(json, "\n");
      }
      if (status32.supported && status32.zygote_injected) {
        fprintf(json, "    \"32\": %d\n", status32.zygote_injected);
      }
      fprintf(json, "  }\n");
    }

    fprintf(json, "}\n");

    fclose(json);
  } else {
    if (remove("/data/adb/rezygisk/state.json") == -1) {
      PLOGE("failed to remove state.json");
    }
  }

  LOGI("status updated: %s", status_text);

  return true;
}

static bool append_section(char *dst, size_t cap, size_t *len, const char *src) {
  size_t add = strlen(src);
  if (*len + add >= cap) {
    LOGE("module.prop section buffer overflow (need %zu, cap %zu)", *len + add + 1, cap);
    return false;
  }
  memcpy(dst + *len, src, add + 1);
  *len += add;
  return true;
}

static bool prepare_environment() {
  FILE *orig_prop = fopen("/data/adb/modules/rezygisk/module.prop", "r");
  if (orig_prop == NULL) {
    PLOGE("failed to open orig prop");

    return false;
  }

  pre_section[0] = '\0';
  post_section[0] = '\0';
  size_t pre_len = 0;
  size_t post_len = 0;
  bool after_description = false;
  bool ok = true;

  char line[1024];
  while (fgets(line, sizeof(line), orig_prop) != NULL) {
    if (strncmp(line, "description=", strlen("description=")) == 0) {
      if (!append_section(pre_section, sizeof(pre_section), &pre_len, "description=") ||
          !append_section(post_section, sizeof(post_section), &post_len, line + strlen("description="))) {
        ok = false;
        break;
      }
      after_description = true;

      continue;
    }

    if (after_description) {
      if (!append_section(post_section, sizeof(post_section), &post_len, line)) {
        ok = false;
        break;
      }
    } else {
      if (!append_section(pre_section, sizeof(pre_section), &pre_len, line)) {
        ok = false;
        break;
      }
    }
  }

  fclose(orig_prop);

  return ok;
}

void init_monitor_ex(bool has_token, uint64_t tok0, uint64_t tok1) {
  LOGI("ReZygisk %s", ZKSU_VERSION);

  struct sigaction sa = { .sa_handler = SIG_IGN };
  sigaction(SIGPIPE, &sa, NULL);

  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
  if (stat("/proc/self/exe", &g_self_exe_st) == 0) {
    g_self_exe_valid = true;
  } else {
    PLOGE("stat /proc/self/exe");
  }

  if (!prepare_environment()) exit(1);

  int ctl_fd = has_token ? rz_ctl_acquire_master_fd(tok0, tok1) : rz_ctl_acquire_fd();
  {
    volatile uint64_t *vt0 = &tok0;
    volatile uint64_t *vt1 = &tok1;
    *vt0 = 0;
    *vt1 = 0;
  }

  if (ctl_fd >= 0 && rz_ctl_ping(&kernel_caps)) {
    LOGI("Kernel module active (caps=0x%x)", kernel_caps);
    if (rz_ctl_lockdown()) {
      LOGI("Kernel prctl handshake kprobe locked down");
    }
    g_ctl_fd_daemon = rz_ctl_dup_restricted(
      RZ_PERM_PING | RZ_PERM_STATUS | RZ_PERM_CMD_MNT | RZ_PERM_CMD_FD);
    g_ctl_fd_tracer = rz_ctl_dup_restricted(
      RZ_PERM_PING | RZ_PERM_INJECT);
    g_ctl_fd_cli = rz_ctl_dup_restricted(
      RZ_PERM_PING | RZ_PERM_STATUS | RZ_PERM_CMD_MNT | RZ_PERM_CMD_UID);
    if (g_ctl_fd_daemon < 0 || g_ctl_fd_tracer < 0 || g_ctl_fd_cli < 0) {
      LOGE("Failed to pre-create restricted control FDs (daemon=%d tracer=%d cli=%d)",
           g_ctl_fd_daemon, g_ctl_fd_tracer, g_ctl_fd_cli);
    }
    if (g_ctl_fd_cli >= 0) {
      rz_ctl_sock_init();
    }
    if (kernel_caps & RZ_CTL_CAP_LIFECYCLE) {
      kernel_lifecycle_fd = rz_ctl_open_lifecycle();
      if (kernel_lifecycle_fd >= 0) {
        kernel_init_skipped = true;
        LOGI("Using kernel lifecycle tracepoints (skipping PID 1 ptrace)");
      }
    }
  }

  if (!kernel_init_skipped) {
    if (!claim_init_tracer()) exit(1);
  }

  monitor_events_init();

  if (!rezygiskd_listener_init()) {
    LOGE("failed to create socket");

    lifecycle_listener_stop();
    rz_ctl_sock_stop();
    close(monitor_epoll_fd);

    exit(1);
  }

  monitor_events_register_event(rezygiskd_listener_callback, monitor_sock_fd, EPOLLIN | EPOLLET);

  if (kernel_ctl_sock_fd >= 0) {
    monitor_events_register_event(rz_ctl_sock_callback, kernel_ctl_sock_fd, EPOLLIN);
  }

  if (kernel_lifecycle_fd >= 0) {
    monitor_events_register_event(lifecycle_listener_callback, kernel_lifecycle_fd, EPOLLIN);
  }

  if (sigchld_listener_init() == false) {
    LOGE("failed to create signalfd");

    rezygiskd_listener_stop();
    lifecycle_listener_stop();
    rz_ctl_sock_stop();
    close(monitor_epoll_fd);

    exit(1);
  }

  monitor_events_register_event(sigchld_listener_callback, sigchld_signal_fd, EPOLLIN | EPOLLET);

  monitor_fd_hide_cmd("add", rz_ctl_get_fd());
  monitor_fd_hide_cmd("add", g_ctl_fd_daemon);
  monitor_fd_hide_cmd("add", g_ctl_fd_tracer);
  monitor_fd_hide_cmd("add", g_ctl_fd_cli);
  monitor_fd_hide_cmd("add", kernel_ctl_sock_fd);
  monitor_fd_hide_cmd("add", kernel_lifecycle_fd);
  monitor_fd_hide_cmd("add", monitor_sock_fd);
  monitor_fd_hide_cmd("add", sigchld_signal_fd);
  monitor_fd_hide_cmd("add", monitor_epoll_fd);

  monitor_events_loop();

  monitor_fd_hide_clear_self();

  /* INFO: Once it stops the loop, we cannot access the epool data, so we
             either manually call the stops or save to a structure. */
  rezygiskd_listener_stop();
  lifecycle_listener_stop();
  rz_ctl_sock_stop();
  close_restricted_ctl_fds();
  rz_ctl_close_fd();
  sigchld_listener_stop();

  if (status64.daemon_info) free(status64.daemon_info);
  if (status64.daemon_error_info) free(status64.daemon_error_info);
  if (status32.daemon_info) free(status32.daemon_info);
  if (status32.daemon_error_info) free(status32.daemon_error_info);

  if (environment_information64.root_impl) free((void *)environment_information64.root_impl);
  if (environment_information64.modules) {
    for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
      free((void *)environment_information64.modules[i]);
    }
    free((void *)environment_information64.modules);
  }

  if (environment_information32.root_impl) free((void *)environment_information32.root_impl);
  if (environment_information32.modules) {
    for (uint32_t i = 0; i < environment_information32.modules_len; i++) {
      free((void *)environment_information32.modules[i]);
    }
    free((void *)environment_information32.modules);
  }

  LOGI("Terminating ReZygisk monitor");
}

void init_monitor() {
  init_monitor_ex(false, 0, 0);
}

int send_control_command(enum rezygiskd_command cmd) {
  int sockfd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (sockfd == -1) return -1;

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };

  size_t sun_path_len = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", rezygiskd_get_path(), SOCKET_NAME);

  socklen_t socklen = sizeof(sa_family_t) + sun_path_len;

  struct rzd_msg_header msg = {
    .cmd = cmd,
    .len = 0
  };
  ssize_t nsend = sendto(sockfd, (void *)&msg, sizeof(msg), 0, (struct sockaddr *)&addr, socklen);

  close(sockfd);

  return nsend != (ssize_t)sizeof(struct rzd_msg_header) ? -1 : 0;
}
