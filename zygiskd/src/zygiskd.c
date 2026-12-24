#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>

#include <linux/limits.h>
#include <unistd.h>

#include "constants.h"
#include "kernel_ctl.h"
#include "lsposed_scope.h"
#include "module_scope.h"
#include "root_impl/common.h"
#include "utils.h"

struct Module {
  char *name;
  int lib_fd;
  int companion;
  pthread_mutex_t *companion_lock;
};

struct Context {
  struct Module *modules;
  size_t len;
  pthread_rwlock_t modules_lock;
};

struct rzd_msg_header {
  uint8_t cmd;
  uint32_t len;
  char data[0];
} __attribute__((packed));

struct rzd_info_payload {
  char impl[LONGEST_ROOT_IMPL_NAME];
  uint32_t modules_count;
  char data[0];
} __attribute__((packed));

#define PATH_MODULES_DIR "/data/adb/modules"
#define TMP_PATH "/data/adb/rezygisk"
#define CONTROLLER_SOCKET TMP_PATH "/init_monitor"
#define PATH_CP_NAME TMP_PATH "/" LP_SELECT("cp32.sock", "cp64.sock")
#define ZYGISKD_FILE PATH_MODULES_DIR "/rezygisk/bin/zygiskd" LP_SELECT("32", "64")
#define ZYGISKD_PATH "/data/adb/modules/rezygisk/bin/zygiskd" LP_SELECT("32", "64")
#define KERNEL_CONF_PATH "/data/adb/modules/rezygisk/kernel-modules.conf"
#define PACKAGES_LIST_PATH "/data/system/packages.list"
#define MIN_APP_UID 10000u

#define WORKER_POOL_SIZE 4u
#define WORKER_QUEUE_CAP 128u
#define CLIENT_SOCKET_TIMEOUT_SEC 3

enum mnt_cleanup_policy {
  MNT_POLICY_AUTO = 0,
  MNT_POLICY_USERSPACE = 1,
  MNT_POLICY_KERNEL = 2
};

struct uid_policy_entry {
  uint32_t uid;
  bool exempt;
  bool valid;
};

#define UID_POLICY_CACHE_INIT_CAP 8192u
static pthread_rwlock_t g_uid_cache_lock = PTHREAD_RWLOCK_INITIALIZER;
static struct uid_policy_entry *g_uid_cache_slots = NULL;
static size_t g_uid_cache_cap = 0;
static size_t g_uid_cache_count = 0;
static bool g_setuid_policy_sync = false;
static bool g_kernel_mnt_takeover = false;
static bool g_fd_hide_ready = false;

#ifdef DEBUG
#define RZ_PERF_LOG_INTERVAL 256u
struct __attribute__((aligned(8))) perf_stats {
  uint64_t flags_count;
  uint64_t queue_wait_ns;
  uint64_t root_query_ns;
  uint64_t uid_sync_ns;
  uint64_t lsposed_ns;
  uint64_t mscope_ns;
  uint64_t companion_spawn_count;
  uint64_t companion_spawn_ns;
  uint64_t companion_send_count;
  uint64_t companion_send_ns;
};
static struct perf_stats g_perf;

static uint64_t now_monotonic_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void perf_maybe_log(void) {
  uint64_t cnt = __atomic_add_fetch(&g_perf.flags_count, 1ull, __ATOMIC_RELAXED);
  if ((cnt % RZ_PERF_LOG_INTERVAL) != 0) return;

  uint64_t q = __atomic_exchange_n(&g_perf.queue_wait_ns, 0ull, __ATOMIC_RELAXED);
  uint64_t r = __atomic_exchange_n(&g_perf.root_query_ns, 0ull, __ATOMIC_RELAXED);
  uint64_t u = __atomic_exchange_n(&g_perf.uid_sync_ns, 0ull, __ATOMIC_RELAXED);
  uint64_t l = __atomic_exchange_n(&g_perf.lsposed_ns, 0ull, __ATOMIC_RELAXED);
  uint64_t m = __atomic_exchange_n(&g_perf.mscope_ns, 0ull, __ATOMIC_RELAXED);
  uint64_t sp_c = __atomic_exchange_n(&g_perf.companion_spawn_count, 0ull, __ATOMIC_RELAXED);
  uint64_t sp_n = __atomic_exchange_n(&g_perf.companion_spawn_ns, 0ull, __ATOMIC_RELAXED);
  uint64_t sd_c = __atomic_exchange_n(&g_perf.companion_send_count, 0ull, __ATOMIC_RELAXED);
  uint64_t sd_n = __atomic_exchange_n(&g_perf.companion_send_ns, 0ull, __ATOMIC_RELAXED);

  LOGD("perf(%u flags): avg q=%lluus root=%lluus uid_sync=%lluus lsp=%lluus mscope=%lluus | spawn=%llu(%lluus) send=%llu(%lluus)",
       RZ_PERF_LOG_INTERVAL,
       (unsigned long long)(q / (RZ_PERF_LOG_INTERVAL * 1000ull)),
       (unsigned long long)(r / (RZ_PERF_LOG_INTERVAL * 1000ull)),
       (unsigned long long)(u / (RZ_PERF_LOG_INTERVAL * 1000ull)),
       (unsigned long long)(l / (RZ_PERF_LOG_INTERVAL * 1000ull)),
       (unsigned long long)(m / (RZ_PERF_LOG_INTERVAL * 1000ull)),
       (unsigned long long)sp_c,
       (unsigned long long)(sp_c ? (sp_n / (sp_c * 1000ull)) : 0ull),
       (unsigned long long)sd_c,
       (unsigned long long)(sd_c ? (sd_n / (sd_c * 1000ull)) : 0ull));
}
#else
static uint64_t now_monotonic_ns(void) { return 0; }
#endif

static uint32_t hash_uid(uint32_t x) {
  x ^= x >> 16;
  x *= 0x7feb352du;
  x ^= x >> 15;
  x *= 0x846ca68bu;
  x ^= x >> 16;
  return x;
}

static void fd_hide_init_caps(void) {
  uint32_t caps = 0;
  g_fd_hide_ready = rz_ctl_ping(&caps) && ((caps & RZ_CTL_CAP_FD_HIDE) != 0);
}

static void fd_hide_cmd_pid_fd(const char *verb, pid_t pid, int fd) {
  if (!g_fd_hide_ready || pid <= 0 || fd < 0) return;

  char cmd[64];
  snprintf(cmd, sizeof(cmd), "%s %d %d", verb, (int)pid, fd);
  if (rz_ctl_write_cmd(RZ_CTL_TARGET_FD_HIDE, cmd) != 0) {
    LOGE("fd_hide %s failed (errno=%d)", cmd, errno);
  }
}

static void fd_hide_clear_pid(pid_t pid) {
  if (!g_fd_hide_ready || pid <= 0) return;

  char cmd[48];
  snprintf(cmd, sizeof(cmd), "clear_pid %d", (int)pid);
  rz_ctl_write_cmd(RZ_CTL_TARGET_FD_HIDE, cmd);
}

static bool parse_status_kv(const char *text, const char *key, char *val, size_t val_sz) {
  size_t klen = strlen(key);
  const char *p = text;
  while (*p) {
    const char *nl = strchr(p, '\n');
    size_t llen = nl ? (size_t)(nl - p) : strlen(p);
    if (llen > klen + 1 && strncmp(p, key, klen) == 0 && p[klen] == '=') {
      size_t vlen = llen - (klen + 1);
      if (vlen >= val_sz) vlen = val_sz - 1;
      memcpy(val, p + klen + 1, vlen);
      val[vlen] = '\0';
      return true;
    }
    if (!nl) break;
    p = nl + 1;
  }
  return false;
}

static enum mnt_cleanup_policy parse_cleanup_policy_str(const char *raw) {
  if (!raw) return MNT_POLICY_AUTO;
  if (strcmp(raw, "userspace") == 0 || strcmp(raw, "user") == 0 ||
      strcmp(raw, "on") == 0 || strcmp(raw, "1") == 0)
    return MNT_POLICY_USERSPACE;
  if (strcmp(raw, "kernel") == 0 || strcmp(raw, "lkm") == 0 ||
      strcmp(raw, "off") == 0 || strcmp(raw, "0") == 0)
    return MNT_POLICY_KERNEL;
  return MNT_POLICY_AUTO;
}

static enum mnt_cleanup_policy load_mnt_cleanup_policy(void) {
  const char *env = getenv("RZ_MNT_GUARD_USERSPACE");
  if (env && *env) return parse_cleanup_policy_str(env);

  FILE *fp = fopen(KERNEL_CONF_PATH, "r");
  if (!fp) return MNT_POLICY_AUTO;

  enum mnt_cleanup_policy pol = MNT_POLICY_AUTO;
  char line[256];
  while (fgets(line, sizeof(line), fp) != NULL) {
    char *hash = strchr(line, '#');
    if (hash) *hash = '\0';
    char *eq = strchr(line, '=');
    if (!eq) continue;
    *eq = '\0';
    char *k = line;
    while (*k == ' ' || *k == '\t') k++;
    char *v = eq + 1;
    while (*v == ' ' || *v == '\t') v++;
    size_t vlen = strlen(v);
    while (vlen > 0 && (v[vlen - 1] == '\n' || v[vlen - 1] == '\r' ||
                        v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) {
      v[--vlen] = '\0';
    }
    if (strncmp(k, "userspace_cleanup", 17) == 0) {
      pol = parse_cleanup_policy_str(v);
      break;
    }
  }
  fclose(fp);
  return pol;
}

static void cache_clear_uid_policy_locked(void) {
  if (g_uid_cache_slots && g_uid_cache_cap > 0) {
    memset(g_uid_cache_slots, 0, g_uid_cache_cap * sizeof(*g_uid_cache_slots));
  }
  g_uid_cache_count = 0;
}

static bool cache_ensure_capacity_locked(void) {
  if (g_uid_cache_slots != NULL && g_uid_cache_cap > 0 &&
      (g_uid_cache_count + 1u) * 10u < g_uid_cache_cap * 7u) {
    return true;
  }

  size_t new_cap = (g_uid_cache_cap == 0) ? UID_POLICY_CACHE_INIT_CAP : (g_uid_cache_cap * 2u);
  struct uid_policy_entry *new_slots =
      (struct uid_policy_entry *)calloc(new_cap, sizeof(*new_slots));
  if (!new_slots) return false;

  size_t mask = new_cap - 1u;
  for (size_t i = 0; i < g_uid_cache_cap; i++) {
    if (!g_uid_cache_slots[i].valid) continue;
    size_t idx = (size_t)hash_uid(g_uid_cache_slots[i].uid) & mask;
    while (new_slots[idx].valid) idx = (idx + 1u) & mask;
    new_slots[idx] = g_uid_cache_slots[i];
  }

  free(g_uid_cache_slots);
  g_uid_cache_slots = new_slots;
  g_uid_cache_cap = new_cap;
  return true;
}

static bool cache_set_uid_policy_locked(uint32_t uid, bool exempt) {
  if (!cache_ensure_capacity_locked()) return false;

  size_t mask = g_uid_cache_cap - 1u;
  size_t idx = (size_t)hash_uid(uid) & mask;
  while (g_uid_cache_slots[idx].valid) {
    if (g_uid_cache_slots[idx].uid == uid) {
      g_uid_cache_slots[idx].exempt = exempt;
      return true;
    }
    idx = (idx + 1u) & mask;
  }

  g_uid_cache_slots[idx].uid = uid;
  g_uid_cache_slots[idx].exempt = exempt;
  g_uid_cache_slots[idx].valid = true;
  g_uid_cache_count++;
  return true;
}

static bool cache_lookup_uid_policy_locked(uint32_t uid, bool *out_exempt) {
  if (!g_uid_cache_slots || g_uid_cache_cap == 0) return false;

  size_t mask = g_uid_cache_cap - 1u;
  size_t idx = (size_t)hash_uid(uid) & mask;
  while (g_uid_cache_slots[idx].valid) {
    if (g_uid_cache_slots[idx].uid == uid) {
      *out_exempt = g_uid_cache_slots[idx].exempt;
      return true;
    }
    idx = (idx + 1u) & mask;
  }
  return false;
}

static bool cache_lookup_uid_policy(uint32_t uid, bool *out_exempt) {
  pthread_rwlock_rdlock(&g_uid_cache_lock);
  bool found = cache_lookup_uid_policy_locked(uid, out_exempt);
  pthread_rwlock_unlock(&g_uid_cache_lock);
  return found;
}

static void sync_uid_policy_incremental(uint32_t uid, bool exempt) {
  if (!g_setuid_policy_sync || uid < MIN_APP_UID) return;

  bool cached = false;
  if (cache_lookup_uid_policy(uid, &cached) && cached == exempt) return;

  /* Cold path: serialize kernel command + cache update to prevent TOCTOU drift. */
  pthread_rwlock_wrlock(&g_uid_cache_lock);
  if (cache_lookup_uid_policy_locked(uid, &cached) && cached == exempt) {
    pthread_rwlock_unlock(&g_uid_cache_lock);
    return;
  }

  char cmd[48];
  snprintf(cmd, sizeof(cmd), "%s %u", exempt ? "exempt" : "enforce", uid);
  if (rz_ctl_write_cmd(RZ_CTL_TARGET_MNT_GUARD, cmd) == 0) {
    (void)cache_set_uid_policy_locked(uid, exempt);
  }
  pthread_rwlock_unlock(&g_uid_cache_lock);
}

static void sync_mnt_guard_startup(void) {
  uint32_t caps = 0;
  g_setuid_policy_sync = false;
  g_kernel_mnt_takeover = false;

  if (!rz_ctl_ping(&caps) || (caps & RZ_CTL_CAP_MNT_GUARD) == 0) {
    return;
  }

  char status[4096];
  if (!rz_ctl_read_status(RZ_CTL_TARGET_MNT_GUARD, status, sizeof(status)))
    return;

  char state[32] = { 0 }, enabled[8] = { 0 }, patched[8] = { 0 };
  char umode[32] = { 0 }, app_profile[32] = { 0 }, policy_synced[8] = { 0 };
  parse_status_kv(status, "state", state, sizeof(state));
  parse_status_kv(status, "enabled", enabled, sizeof(enabled));
  parse_status_kv(status, "patched", patched, sizeof(patched));
  parse_status_kv(status, "unmount_mode", umode, sizeof(umode));
  parse_status_kv(status, "app_profile", app_profile, sizeof(app_profile));
  parse_status_kv(status, "policy_synced", policy_synced, sizeof(policy_synced));

  bool active = (strcmp(state, "loaded") == 0 && strcmp(enabled, "1") == 0 &&
                 strcmp(patched, "1") == 0);

  if (active && strcmp(umode, "setuid_task_work") == 0) {
    if (rz_ctl_write_cmd(RZ_CTL_TARGET_MNT_GUARD, "clear_exempt") == 0) {
      pthread_rwlock_wrlock(&g_uid_cache_lock);
      cache_clear_uid_policy_locked();

      bool sync_ok = true;
      FILE *fp = fopen(PACKAGES_LIST_PATH, "r");
      if (!fp) {
        LOGE("kernel mount guard: failed to open %s (%s); skipping policy_ready",
             PACKAGES_LIST_PATH, strerror(errno));
        sync_ok = false;
      } else {
        char line[512];
        while (fgets(line, sizeof(line), fp) != NULL) {
          char pkg[256];
          uint32_t uid = 0;
          if (sscanf(line, "%255s %u", pkg, &uid) == 2 && uid >= MIN_APP_UID) {
            bool dummy = false;
            if (cache_lookup_uid_policy_locked(uid, &dummy)) continue;

            bool exempt = uid_is_manager((uid_t)uid) ||
                          uid_granted_root((uid_t)uid) ||
                          !uid_should_umount((uid_t)uid, "");
            if (exempt) {
              char cmd[48];
              snprintf(cmd, sizeof(cmd), "exempt %u", uid);
              if (rz_ctl_write_cmd(RZ_CTL_TARGET_MNT_GUARD, cmd) != 0) {
                LOGE("kernel mount guard: %s failed (errno=%d); aborting policy sync",
                     cmd, errno);
                sync_ok = false;
                break;
              }
            }
            if (!cache_set_uid_policy_locked(uid, exempt)) {
              LOGE("kernel mount guard: UID policy cache allocation failed; aborting policy sync");
              sync_ok = false;
              break;
            }
          }
        }
        fclose(fp);
      }

      if (sync_ok && rz_ctl_write_cmd(RZ_CTL_TARGET_MNT_GUARD, "policy_ready") == 0) {
        g_setuid_policy_sync = true;
        rz_ctl_read_status(RZ_CTL_TARGET_MNT_GUARD, status, sizeof(status));
        parse_status_kv(status, "app_profile", app_profile, sizeof(app_profile));
        parse_status_kv(status, "policy_synced", policy_synced, sizeof(policy_synced));
      } else {
        rz_ctl_write_cmd(RZ_CTL_TARGET_MNT_GUARD, "policy_reset");
        cache_clear_uid_policy_locked();
        g_setuid_policy_sync = false;
      }
      pthread_rwlock_unlock(&g_uid_cache_lock);
    }
  }

  char normalize[8] = { 0 }, umount_avail[8] = { 0 };
  char req_priv[8] = { 0 }, takeover[8] = { 0 };
  parse_status_kv(status, "normalize", normalize, sizeof(normalize));
  parse_status_kv(status, "unmount_available", umount_avail, sizeof(umount_avail));
  parse_status_kv(status, "require_private_root", req_priv, sizeof(req_priv));
  parse_status_kv(status, "takeover", takeover, sizeof(takeover));

  bool kernel_ready = active &&
                      strcmp(umode, "setuid_task_work") == 0 &&
                      g_setuid_policy_sync &&
                      strcmp(policy_synced, "1") == 0 &&
                      strcmp(app_profile, "kernel_synced") == 0 &&
                      strcmp(normalize, "1") == 0 &&
                      strcmp(umount_avail, "1") == 0 &&
                      strcmp(req_priv, "1") != 0;
  enum mnt_cleanup_policy pol = load_mnt_cleanup_policy();
  if (pol == MNT_POLICY_USERSPACE) {
    g_kernel_mnt_takeover = false;
  } else if (pol == MNT_POLICY_KERNEL) {
    g_kernel_mnt_takeover = kernel_ready;
  } else {
    g_kernel_mnt_takeover = kernel_ready && strcmp(takeover, "1") == 0;
  }

  LOGI("kernel mount guard: active=%d umode=%s profile=%s synced=%s policy=%d takeover=%d\n",
       active ? 1 : 0, umode, app_profile, policy_synced, (int)pol,
       g_kernel_mnt_takeover ? 1 : 0);
}

#ifdef __aarch64__
  #define ARCH_STR "arm64-v8a"
#elif __arm__
  #define ARCH_STR "armeabi-v7a"
#elif __x86_64__
  #define ARCH_STR "x86_64"
#elif __i386__
  #define ARCH_STR "x86"
#else
  #error "Unsupported architecture"
  #define ARCH_STR "unknown"
#endif

static void free_module_fields(struct Module *mod) {
  free(mod->name);
  mod->name = NULL;
  if (mod->companion >= 0) {
    close(mod->companion);
    mod->companion = -1;
  }
  if (mod->lib_fd >= 0) {
    close(mod->lib_fd);
    mod->lib_fd = -1;
  }
  if (mod->companion_lock) {
    pthread_mutex_destroy(mod->companion_lock);
    free(mod->companion_lock);
    mod->companion_lock = NULL;
  }
}

/* WARNING: Dynamic memory based */
static void load_modules(struct Context *restrict context) {
  context->len = 0;
  context->modules = NULL;

  DIR *dir = opendir(PATH_MODULES_DIR);
  if (dir == NULL) {
    LOGE("Failed opening modules directory: %s.", PATH_MODULES_DIR);

    return;
  }

  LOGI("Loading modules for architecture: " ARCH_STR);

  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (entry->d_type != DT_DIR) continue; /* INFO: Only directories */
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0 || strcmp(entry->d_name, "rezygisk") == 0) continue;

    char *name = entry->d_name;
    char so_path[PATH_MAX];
    snprintf(so_path, PATH_MAX, "/data/adb/modules/%s/zygisk/" ARCH_STR ".so", name);

    if (access(so_path, R_OK) == -1) continue;

    char disabled[PATH_MAX];
    snprintf(disabled, PATH_MAX, "/data/adb/modules/%s/disable", name);

    if (access(disabled, F_OK) == 0) continue;

    int lib_fd = open(so_path, O_RDONLY | O_CLOEXEC);
    if (lib_fd == -1) {
      LOGE("Failed loading module \"%s\"", name);

      continue;
    }

    pthread_mutex_t *clock = (pthread_mutex_t *)malloc(sizeof(*clock));
    if (!clock || pthread_mutex_init(clock, NULL) != 0) {
      LOGE("Failed allocating companion lock for module \"%s\"", name);
      free(clock);
      close(lib_fd);
      continue;
    }

    struct Module *tmp_modules = realloc(context->modules, (context->len + 1) * sizeof(struct Module));
    if (tmp_modules == NULL) {
      LOGE("Failed reallocating memory for modules.");

      pthread_mutex_destroy(clock);
      free(clock);
      close(lib_fd);

      for (size_t i = 0; i < context->len; i++) {
        free_module_fields(&context->modules[i]);
      }

      free(context->modules);
      context->modules = NULL;
      context->len = 0;

      closedir(dir);

      return;
    }
    context->modules = tmp_modules;

    context->modules[context->len].name = strdup(name);
    if (context->modules[context->len].name == NULL) {
      LOGE("Failed to strdup for the module \"%s\": %s", name, strerror(errno));

      pthread_mutex_destroy(clock);
      free(clock);
      close(lib_fd);

      for (size_t i = 0; i < context->len; i++) {
        free_module_fields(&context->modules[i]);
      }

      free(context->modules);
      context->modules = NULL;
      context->len = 0;

      closedir(dir);

      return;
    }

    context->modules[context->len].lib_fd = lib_fd;
    context->modules[context->len].companion = -1;
    context->modules[context->len].companion_lock = clock;
    context->len++;
  }

  closedir(dir);
}

static void free_modules(struct Context *restrict context) {
  for (size_t i = 0; i < context->len; i++) {
    free_module_fields(&context->modules[i]);
  }

  free(context->modules);
  context->modules = NULL;
  context->len = 0;
}

static int create_daemon_socket(void) {
  set_socket_create_context("u:r:zygote:s0");

  return unix_listener_from_path(PATH_CP_NAME);
}

static int spawn_companion(char *restrict argv[], char *restrict name, int lib_fd) {
  int sockets[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == -1) {
    LOGE("Failed creating socket pair.");

    return -1;
  }

  int daemon_fd = sockets[0];
  int companion_fd = sockets[1];

  struct timeval tv = {
    .tv_sec = 5,
    .tv_usec = 0
  };
  (void)setsockopt(daemon_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  (void)setsockopt(daemon_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  /* Prepare all exec arguments BEFORE fork() to stay async-signal-safe in child. */
  const char *process = argv[0];
  char nice_name[256];
  const char *last = strrchr(process, '/');
  if (last == NULL) {
    snprintf(nice_name, sizeof(nice_name), "%s", process);
  } else {
    snprintf(nice_name, sizeof(nice_name), "%s", last + 1);
  }

  char process_name[256];
  snprintf(process_name, sizeof(process_name), "%s-%s", nice_name, name);

  char companion_fd_str[32];
  snprintf(companion_fd_str, sizeof(companion_fd_str), "%d", companion_fd);

  char companion[] = "companion";
  char *eargv[] = { process_name, companion, companion_fd_str, NULL };

  pid_t pid = fork();
  if (pid < 0) {
    LOGE("Failed forking companion: %s", strerror(errno));

    close(companion_fd);
    close(daemon_fd);

    return -1;
  }

  if (pid > 0) {
    close(companion_fd);

    int status = 0;
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      LOGE("Exited with status %d", status);

      close(daemon_fd);

      return -1;
    }

    if (write_string(daemon_fd, name) == -1) {
      LOGE("Failed writing module name.");

      close(daemon_fd);

      return -1;
    }

    if (write_fd(daemon_fd, lib_fd) == -1) {
      LOGE("Failed sending library fd.");

      close(daemon_fd);

      return -1;
    }

    uint8_t response = 0;
    ssize_t ret = read_uint8_t(daemon_fd, &response);
    if (ret <= 0) {
      LOGE("Failed reading companion response.");

      close(daemon_fd);

      return -1;
    }

    switch (response) {
      /* INFO: Even without any entry, we should still just deal with it */
      case 0: {
        close(daemon_fd);

        return -2;
      }
      case 1: { return daemon_fd; }
      default: {
        close(daemon_fd);

        return -1;
      }
    }
  }

  /* Child process: ONLY async-signal-safe calls allowed here. */
  close(daemon_fd);

  /* Remove FD_CLOEXEC flag to avoid closing upon exec. */
  if (fcntl(companion_fd, F_SETFD, 0) == -1) {
    close(companion_fd);
    _exit(1);
  }

  if (non_blocking_execv(ZYGISKD_PATH, eargv) == -1) {
    close(companion_fd);
    _exit(1);
  }

  _exit(0);
}

struct work_item {
  int client_fd;
  uint64_t accept_ns;
};

enum first_process_state {
  FIRST_PROC_AVAILABLE = 0,
  FIRST_PROC_CLAIMED = 1,
  FIRST_PROC_DONE = 2
};

#define FIRST_PROC_LEASE_TIMEOUT_NS (5000ULL * 1000000ULL)

static uint64_t monotonic_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

struct server_state {
  struct Context context;
  struct root_impl impl;
  char *restrict *argv;
  int first_process_state;
  pthread_mutex_t first_process_lock;
  uint32_t first_process_claim_gen;
  uint64_t first_process_claim_ns;

  pthread_mutex_t queue_lock;
  pthread_cond_t queue_not_empty;
  pthread_cond_t queue_not_full;
  struct work_item queue[WORKER_QUEUE_CAP];
  size_t q_head;
  size_t q_tail;
  size_t q_count;
  bool stopping;
};

static uint32_t next_first_process_gen_locked(struct server_state *state) {
  state->first_process_claim_gen++;
  if (state->first_process_claim_gen == 0) state->first_process_claim_gen = 1;
  return state->first_process_claim_gen;
}

static bool is_first_process_lease_expired_locked(const struct server_state *state, uint64_t now) {
  return now == 0 || state->first_process_claim_ns == 0 ||
         now < state->first_process_claim_ns ||
         now - state->first_process_claim_ns >= FIRST_PROC_LEASE_TIMEOUT_NS;
}

static uint32_t claim_first_process(struct server_state *state) {
  if (__atomic_load_n(&state->first_process_state, __ATOMIC_ACQUIRE) == FIRST_PROC_DONE) {
    return 0;
  }

  pthread_mutex_lock(&state->first_process_lock);
  if (state->first_process_state == FIRST_PROC_DONE) {
    pthread_mutex_unlock(&state->first_process_lock);
    return 0;
  }

  uint64_t now = monotonic_ns();
  if (state->first_process_state == FIRST_PROC_CLAIMED &&
      !is_first_process_lease_expired_locked(state, now)) {
    pthread_mutex_unlock(&state->first_process_lock);
    return 0;
  }

  uint32_t gen = next_first_process_gen_locked(state);
  state->first_process_claim_ns = now;
  __atomic_store_n(&state->first_process_state, FIRST_PROC_CLAIMED, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&state->first_process_lock);
  return gen;
}

static uint32_t prepare_first_process_confirm(struct server_state *state, uint32_t req_claim_gen) {
  if (__atomic_load_n(&state->first_process_state, __ATOMIC_ACQUIRE) == FIRST_PROC_DONE) {
    return 0;
  }

  pthread_mutex_lock(&state->first_process_lock);
  if (state->first_process_state == FIRST_PROC_DONE) {
    pthread_mutex_unlock(&state->first_process_lock);
    return 0;
  }

  uint64_t now = monotonic_ns();
  if (state->first_process_state == FIRST_PROC_CLAIMED) {
    /* Keep the active lease intact when another process already holds it;
       only the holder (matching req_claim_gen) may refresh and confirm it,
       unless the existing lease has timed out. */
    if (req_claim_gen != 0 && state->first_process_claim_gen == req_claim_gen) {
      state->first_process_claim_ns = now;
      pthread_mutex_unlock(&state->first_process_lock);
      return req_claim_gen;
    }
    if (!is_first_process_lease_expired_locked(state, now)) {
      pthread_mutex_unlock(&state->first_process_lock);
      return 0;
    }
  }

  uint32_t gen = next_first_process_gen_locked(state);
  state->first_process_claim_ns = now;
  __atomic_store_n(&state->first_process_state, FIRST_PROC_CLAIMED, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&state->first_process_lock);
  return gen;
}

static void release_first_process(struct server_state *state, uint32_t gen) {
  if (gen == 0) return;

  pthread_mutex_lock(&state->first_process_lock);
  if (state->first_process_state == FIRST_PROC_CLAIMED &&
      state->first_process_claim_gen == gen) {
    state->first_process_claim_ns = 0;
    __atomic_store_n(&state->first_process_state, FIRST_PROC_AVAILABLE, __ATOMIC_RELEASE);
  }
  pthread_mutex_unlock(&state->first_process_lock);
}

static void finish_first_process(struct server_state *state, uint32_t gen) {
  if (gen == 0) return;

  pthread_mutex_lock(&state->first_process_lock);
  if (state->first_process_state == FIRST_PROC_CLAIMED &&
      state->first_process_claim_gen == gen) {
    state->first_process_claim_ns = 0;
    __atomic_store_n(&state->first_process_state, FIRST_PROC_DONE, __ATOMIC_RELEASE);
  }
  pthread_mutex_unlock(&state->first_process_lock);
}

static void set_client_timeouts(int client_fd) {
  struct timeval tv = {
    .tv_sec = CLIENT_SOCKET_TIMEOUT_SEC,
    .tv_usec = 0
  };
  (void)setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  (void)setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static ssize_t write_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t total = 0;
  while (total < len) {
    ssize_t n = write(fd, p + total, len - total);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) {
      return (ssize_t)total;
    }
    total += (size_t)n;
  }
  return (ssize_t)total;
}

static uint64_t compute_daemon_scope_skip_mask(struct Context *context,
                                                 const char *process,
                                                 bool is_server) {
  if (!module_scope_has_rules()) return 0ULL;

  const char *mod_names[64];
  size_t mod_count = 0;
  size_t total_modules = 0;
  pthread_rwlock_rdlock(&context->modules_lock);
  total_modules = context->len;
  mod_count = (total_modules > 64u) ? 64u : total_modules;
  for (size_t i = 0; i < mod_count; i++) {
    mod_names[i] = context->modules[i].name;
  }
  uint64_t skip_mask = module_scope_compute_skip_mask(
      mod_names, mod_count, process, is_server);
  pthread_rwlock_unlock(&context->modules_lock);

  if (total_modules > 64u) {
    static bool overflow_warned = false;
    if (!__atomic_exchange_n(&overflow_warned, true, __ATOMIC_RELAXED)) {
      LOGW("module_scope: %zu modules loaded (>64); extra modules fail-open", total_modules);
    }
  }
  return skip_mask;
}

static void handle_client(struct server_state *state, int client_fd, uint64_t accept_ns) {
  (void)accept_ns;
  set_client_timeouts(client_fd);

#ifdef DEBUG
  uint64_t worker_start_ns = now_monotonic_ns();
  if (accept_ns != 0 && worker_start_ns >= accept_ns) {
    __atomic_fetch_add(&g_perf.queue_wait_ns, worker_start_ns - accept_ns, __ATOMIC_RELAXED);
  }
#endif

  uint8_t action8 = 0;
  ssize_t len = read_uint8_t(client_fd, &action8);
  if (len <= 0) {
    if (len == -1) LOGD("read action: %s", strerror(errno));
    return;
  }

  struct Context *context = &state->context;
  struct root_impl impl = state->impl;
  enum DaemonSocketAction action = (enum DaemonSocketAction)action8;

  switch (action) {
    case ZygoteInjected: {
      struct rzd_msg_header hdr = {
        .cmd = ZYGOTE_INJECTED,
        .len = 0
      };
      unix_datagram_sendto(CONTROLLER_SOCKET, &hdr, sizeof(hdr));
      break;
    }
    case ZygoteRestart: {
      pthread_rwlock_wrlock(&context->modules_lock);
      for (size_t i = 0; i < context->len; i++) {
        if (context->modules[i].companion <= -1) continue;

        fd_hide_cmd_pid_fd("del", getpid(), context->modules[i].companion);
        close(context->modules[i].companion);
        context->modules[i].companion = -1;
      }
      pthread_rwlock_unlock(&context->modules_lock);
      break;
    }
    case GetProcessFlags: {
      uint32_t uid = 0;
      ssize_t ret = read_uint32_t(client_fd, &uid);
      ASSURE_SIZE_READ("GetProcessFlags", "uid", ret, sizeof(uid), break);

      /* INFO: Only used for Magisk, as it saves process names and not UIDs. */
      char process[PROCESS_NAME_MAX_LEN];
      ret = read_string(client_fd, process, sizeof(process));
      if (ret == -1) {
        LOGE("Failed reading process name.");
        break;
      }

      /* system_server fork refreshes live scope_skip_mask without side effects
         (never claims first_process, syncs uid policy, or skips LSPosed). */
      if (uid == 1000u && strcmp(process, "system_server") == 0) {
        struct rz_process_flags_resp resp = {
          .flags = 0u,
          .first_claim_gen = 0u,
          .scope_skip_mask = compute_daemon_scope_skip_mask(
              context, (const char *)process, true)
        };
        ret = write_all(client_fd, &resp, sizeof(resp));
        if (ret != (ssize_t)sizeof(resp)) {
          ASSURE_SIZE_WRITE("GetProcessFlags", "resp", ret, sizeof(resp), break);
        }
        break;
      }

      uint32_t flags = 0;

#ifdef DEBUG
      uint64_t t0 = now_monotonic_ns();
#endif
      if (uid_is_manager(uid)) {
        flags |= PROCESS_IS_MANAGER;
      } else {
        if (uid_granted_root(uid)) {
          flags |= PROCESS_GRANTED_ROOT;
        }
        if (uid_should_umount(uid, (const char *const)process)) {
          flags |= PROCESS_ON_DENYLIST;
        }
      }
      uint32_t first_claim_gen = 0;
      if (!g_kernel_mnt_takeover && (flags & PROCESS_IS_MANAGER) == 0) {
        first_claim_gen = claim_first_process(state);
        if (first_claim_gen != 0) {
          flags |= PROCESS_IS_FIRST_STARTED;
        }
      }
#ifdef DEBUG
      uint64_t t1 = now_monotonic_ns();
#endif

      {
        bool exempt = ((flags & (PROCESS_IS_MANAGER | PROCESS_GRANTED_ROOT)) != 0) ||
                      ((flags & PROCESS_ON_DENYLIST) == 0);
        sync_uid_policy_incremental(uid, exempt);
      }

#ifdef DEBUG
      uint64_t t2 = now_monotonic_ns();
#endif
      if (g_kernel_mnt_takeover) {
        flags |= PROCESS_KERNEL_MNT_GUARD_TAKEOVER;
      }

      if (lsposed_should_skip_process(uid, (const char *)process)) {
        flags |= PROCESS_SKIP_LSPOSED;
      }
#ifdef DEBUG
      uint64_t t3 = now_monotonic_ns();
#endif

      uint64_t scope_skip_mask = compute_daemon_scope_skip_mask(
          context, (const char *)process, false);
#ifdef DEBUG
      uint64_t t4 = now_monotonic_ns();
      if (t1 >= t0) __atomic_fetch_add(&g_perf.root_query_ns, t1 - t0, __ATOMIC_RELAXED);
      if (t2 >= t1) __atomic_fetch_add(&g_perf.uid_sync_ns, t2 - t1, __ATOMIC_RELAXED);
      if (t3 >= t2) __atomic_fetch_add(&g_perf.lsposed_ns, t3 - t2, __ATOMIC_RELAXED);
      if (t4 >= t3) __atomic_fetch_add(&g_perf.mscope_ns, t4 - t3, __ATOMIC_RELAXED);
      perf_maybe_log();
#endif

      switch (impl.impl) {
        case None: { break; }
        case Multiple: { break; }
        case KernelSU: {
          flags |= PROCESS_ROOT_IS_KSU;
          break;
        }
        case APatch: {
          flags |= PROCESS_ROOT_IS_APATCH;
          break;
        }
        case Magisk: {
          flags |= PROCESS_ROOT_IS_MAGISK;
          break;
        }
      }

      struct rz_process_flags_resp resp = {
        .flags = flags,
        .first_claim_gen = first_claim_gen,
        .scope_skip_mask = scope_skip_mask
      };
      ret = write_all(client_fd, &resp, sizeof(resp));
      if (ret != (ssize_t)sizeof(resp)) {
        release_first_process(state, first_claim_gen);
        ASSURE_SIZE_WRITE("GetProcessFlags", "resp", ret, sizeof(resp), break);
      }
      break;
    }
    case GetInfo: {
      uint32_t flags = 0;

      switch (impl.impl) {
        case None: { break; }
        case Multiple: { break; }
        case KernelSU: {
          flags |= PROCESS_ROOT_IS_KSU;
          break;
        }
        case APatch: {
          flags |= PROCESS_ROOT_IS_APATCH;
          break;
        }
        case Magisk: {
          flags |= PROCESS_ROOT_IS_MAGISK;
          break;
        }
      }

      ssize_t ret = write_uint32_t(client_fd, flags);
      ASSURE_SIZE_WRITE("GetInfo", "flags", ret, sizeof(flags), break);

      /* TODO: Use pid_t */
      uint32_t pid = (uint32_t)getpid();
      ret = write_uint32_t(client_fd, pid);
      ASSURE_SIZE_WRITE("GetInfo", "pid", ret, sizeof(pid), break);

      pthread_rwlock_rdlock(&context->modules_lock);
      size_t modules_len = context->len;
      ret = write_size_t(client_fd, modules_len);
      if (ret != (ssize_t)sizeof(modules_len)) {
        LOGE("Failed to sent modules_len in GetInfo: Expected %zu, got %zd\n", sizeof(modules_len), ret);
        pthread_rwlock_unlock(&context->modules_lock);
        break;
      }

      for (size_t i = 0; i < modules_len; i++) {
        ret = write_string(client_fd, context->modules[i].name);
        if (ret == -1) {
          LOGE("Failed writing module name.");
          break;
        }
      }
      pthread_rwlock_unlock(&context->modules_lock);
      break;
    }
    case ReadModules: {
      pthread_rwlock_rdlock(&context->modules_lock);
      size_t clen = context->len;
      ssize_t ret = write_size_t(client_fd, clen);
      if (ret != (ssize_t)sizeof(clen)) {
        LOGE("Failed to sent len in ReadModules: Expected %zu, got %zd\n", sizeof(clen), ret);
        pthread_rwlock_unlock(&context->modules_lock);
        break;
      }

      for (size_t i = 0; i < clen; i++) {
        const char *mod_name = context->modules[i].name;
        char lib_path[PATH_MAX];
        snprintf(lib_path, PATH_MAX, "/data/adb/modules/%s/zygisk/" ARCH_STR ".so", mod_name);

        if (write_string(client_fd, lib_path) == -1) {
          LOGE("Failed writing module path.");
          break;
        }

        uint8_t mod_flags = module_scope_get_startup_flags(mod_name);

        ret = write_uint8_t(client_fd, mod_flags);
        if (ret != (ssize_t)sizeof(mod_flags)) {
          LOGE("Failed writing module flags.");
          break;
        }
      }
      pthread_rwlock_unlock(&context->modules_lock);
      break;
    }
    case RequestCompanionSocket: {
      size_t index = 0;
      ssize_t ret = read_size_t(client_fd, &index);
      ASSURE_SIZE_READ("RequestCompanionSocket", "index", ret, sizeof(index), break);

      char *mod_name_copy = NULL;
      int lib_fd_dup = -1;
      bool need_spawn = false;

      pthread_rwlock_rdlock(&context->modules_lock);
      if (index >= context->len) {
        pthread_rwlock_unlock(&context->modules_lock);
        LOGE("Invalid module index: %zu", index);

        ret = write_uint8_t(client_fd, 0);
        ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), break);
        break;
      }

      struct Module *module = &context->modules[index];
      pthread_mutex_t *clock = module->companion_lock;
      pthread_mutex_lock(clock);

      if (module->companion >= 0) {
        if (!check_unix_socket(module->companion, false)) {
          LOGE(" - Companion for module \"%s\" crashed", module->name);

          fd_hide_cmd_pid_fd("del", getpid(), module->companion);
          close(module->companion);
          module->companion = -1;
        }
      }

      if (module->companion <= -1) {
        mod_name_copy = strdup(module->name);
        lib_fd_dup = fcntl(module->lib_fd, F_DUPFD_CLOEXEC, 0);
        need_spawn = (mod_name_copy != NULL && lib_fd_dup >= 0);
      }

      pthread_mutex_unlock(clock);
      pthread_rwlock_unlock(&context->modules_lock);

      int spawned_fd = -1;
      if (need_spawn) {
#ifdef DEBUG
        uint64_t sp0 = now_monotonic_ns();
#endif
        spawned_fd = spawn_companion(state->argv, mod_name_copy, lib_fd_dup);
#ifdef DEBUG
        uint64_t sp1 = now_monotonic_ns();
        if (sp1 >= sp0) {
          __atomic_fetch_add(&g_perf.companion_spawn_count, 1ull, __ATOMIC_RELAXED);
          __atomic_fetch_add(&g_perf.companion_spawn_ns, sp1 - sp0, __ATOMIC_RELAXED);
        }
#endif
      }
      if (lib_fd_dup >= 0) close(lib_fd_dup);

      pthread_rwlock_rdlock(&context->modules_lock);
      if (index >= context->len ||
          (mod_name_copy != NULL && strcmp(context->modules[index].name, mod_name_copy) != 0)) {
        pthread_rwlock_unlock(&context->modules_lock);
        free(mod_name_copy);
        if (spawned_fd >= 0) close(spawned_fd);
        ret = write_uint8_t(client_fd, 0);
        (void)ret;
        break;
      }

      module = &context->modules[index];
      clock = module->companion_lock;
      pthread_mutex_lock(clock);

      if (need_spawn) {
        if (module->companion <= -1) {
          module->companion = spawned_fd;
          if (module->companion >= 0) {
            LOGI(" - Spawned companion for \"%s\": %d", module->name, module->companion);
            fd_hide_cmd_pid_fd("add", getpid(), module->companion);
          } else if (module->companion == -2) {
            LOGE(" - No companion spawned for \"%s\" because it has no entry.", module->name);
          } else {
            LOGE(" - Failed to spawn companion for \"%s\": %s", module->name, strerror(errno));
          }
        } else if (spawned_fd >= 0) {
          /* Another worker won the race to spawn this module's companion. */
          close(spawned_fd);
        }
      }

      if (module->companion >= 0) {
        LOGD(" - Sending companion fd socket of module \"%s\"", module->name);

#ifdef DEBUG
        uint64_t sd0 = now_monotonic_ns();
#endif
        if (write_fd(module->companion, client_fd) == -1) {
          LOGE(" - Failed to send companion fd socket of module \"%s\"", module->name);

          ret = write_uint8_t(client_fd, 0);
          (void)ret;

          fd_hide_cmd_pid_fd("del", getpid(), module->companion);
          close(module->companion);
          module->companion = -1;
        }
#ifdef DEBUG
        uint64_t sd1 = now_monotonic_ns();
        if (sd1 >= sd0) {
          __atomic_fetch_add(&g_perf.companion_send_count, 1ull, __ATOMIC_RELAXED);
          __atomic_fetch_add(&g_perf.companion_send_ns, sd1 - sd0, __ATOMIC_RELAXED);
        }
#endif
      } else {
        LOGE(" - Failed to spawn companion for module \"%s\"", module->name);

        ret = write_uint8_t(client_fd, 0);
        (void)ret;
      }

      pthread_mutex_unlock(clock);
      pthread_rwlock_unlock(&context->modules_lock);
      free(mod_name_copy);
      break;
    }
    case GetModuleDir: {
      size_t index = 0;
      ssize_t ret = read_size_t(client_fd, &index);
      ASSURE_SIZE_READ("GetModuleDir", "index", ret, sizeof(index), break);

      char module_dir[PATH_MAX];
      pthread_rwlock_rdlock(&context->modules_lock);
      if (index >= context->len) {
        pthread_rwlock_unlock(&context->modules_lock);
        LOGE("Invalid module index: %zu", index);

        ret = write_uint8_t(client_fd, 0);
        ASSURE_SIZE_WRITE("GetModuleDir", "response", ret, sizeof(uint8_t), break);
        break;
      }
      snprintf(module_dir, PATH_MAX, "%s/%s", PATH_MODULES_DIR, context->modules[index].name);
      pthread_rwlock_unlock(&context->modules_lock);

      int fd = open(module_dir, O_RDONLY);
      if (fd == -1) {
        LOGE("Failed opening module directory \"%s\": %s", module_dir, strerror(errno));
        break;
      }

      if (write_fd(client_fd, fd) == -1) {
        LOGE("Failed sending module directory \"%s\" fd: %s", module_dir, strerror(errno));
        close(fd);
        break;
      }

      close(fd);
      break;
    }
    case UpdateMountNamespace: {
      pid_t pid = 0;
      ssize_t ret = read_uint32_t(client_fd, (uint32_t *)&pid);
      ASSURE_SIZE_READ("UpdateMountNamespace", "pid", ret, sizeof(pid), break);

      uint8_t mns_state = 0;
      ret = read_uint8_t(client_fd, &mns_state);
      ASSURE_SIZE_READ("UpdateMountNamespace", "mns_state", ret, sizeof(mns_state), break);

      uint8_t dry_run = 0;
      ret = read_uint8_t(client_fd, &dry_run);
      ASSURE_SIZE_READ("UpdateMountNamespace", "dry_run", ret, sizeof(dry_run), break);

      uint32_t req_claim_gen = 0;
      ret = read_uint32_t(client_fd, &req_claim_gen);
      ASSURE_SIZE_READ("UpdateMountNamespace", "req_claim_gen", ret, sizeof(req_claim_gen), break);

      uint32_t our_pid = (uint32_t)getpid();
      ret = write_uint32_t(client_fd, our_pid);
      ASSURE_SIZE_WRITE("UpdateMountNamespace", "our_pid", ret, sizeof(our_pid), break);

      if ((enum MountNamespaceState)mns_state == Clean)
        save_mns_fd(pid, Mounted, impl);

      int ns_fd = save_mns_fd(pid, (enum MountNamespaceState)mns_state, impl);
      if (ns_fd == -1) {
        LOGE("Failed to save mount namespace fd for pid %d: %s", pid, strerror(errno));

        ret = write_uint32_t(client_fd, (uint32_t)0);
        ASSURE_SIZE_WRITE("UpdateMountNamespace", "ns_fd", ret, sizeof(ns_fd), break);
        break;
      }

      uint32_t confirm_gen = 0;
      if ((enum MountNamespaceState)mns_state == Clean && !dry_run) {
        /* Only mark first_process DONE after a real Clean namespace switch is
           confirmed by the lease holder via ConfirmFirstProcess(gen, 1). */
        confirm_gen = prepare_first_process_confirm(state, req_claim_gen);
      }

      ret = write_uint32_t(client_fd, (uint32_t)ns_fd);
      if (ret != (ssize_t)sizeof(ns_fd)) {
        release_first_process(state, confirm_gen);
        ASSURE_SIZE_WRITE("UpdateMountNamespace", "ns_fd", ret, sizeof(ns_fd), break);
      }

      ret = write_uint32_t(client_fd, confirm_gen);
      if (ret != (ssize_t)sizeof(confirm_gen)) {
        release_first_process(state, confirm_gen);
        ASSURE_SIZE_WRITE("UpdateMountNamespace", "confirm_gen", ret, sizeof(confirm_gen), break);
      }
      break;
    }
    case ConfirmFirstProcess: {
      uint32_t gen = 0;
      ssize_t ret = read_uint32_t(client_fd, &gen);
      ASSURE_SIZE_READ("ConfirmFirstProcess", "gen", ret, sizeof(gen), break);

      uint8_t ok = 0;
      ret = read_uint8_t(client_fd, &ok);
      ASSURE_SIZE_READ("ConfirmFirstProcess", "ok", ret, sizeof(ok), break);

      if (ok) {
        finish_first_process(state, gen);
      } else {
        release_first_process(state, gen);
      }
      break;
    }
    case RemoveModule: {
      size_t index = 0;
      ssize_t ret = read_size_t(client_fd, &index);
      ASSURE_SIZE_READ("RemoveModule", "index", ret, sizeof(index), break);

      pthread_rwlock_wrlock(&context->modules_lock);
      if (index >= context->len) {
        pthread_rwlock_unlock(&context->modules_lock);
        LOGE("Invalid module index: %zu", index);

        ret = write_uint8_t(client_fd, 0);
        ASSURE_SIZE_WRITE("RemoveModule", "response", ret, sizeof(uint8_t), break);
        break;
      }

      struct Module *module = &context->modules[index];
      if (module->companion >= 0) {
        fd_hide_cmd_pid_fd("del", getpid(), module->companion);
      }
      free_module_fields(module);

      if (index + 1u < context->len) {
        memmove(&context->modules[index], &context->modules[index + 1],
                (context->len - index - 1) * sizeof(struct Module));
      }
      context->len--;
      pthread_rwlock_unlock(&context->modules_lock);

      ret = write_uint8_t(client_fd, 1);
      ASSURE_SIZE_WRITE("RemoveModule", "response", ret, sizeof(uint8_t), break);
      break;
    }
    default: {
      LOGW("Unknown daemon action: %u", (unsigned)action8);
      break;
    }
  }
}

static void *worker_thread_main(void *arg) {
  struct server_state *state = (struct server_state *)arg;

  for (;;) {
    pthread_mutex_lock(&state->queue_lock);
    while (state->q_count == 0 && !state->stopping) {
      pthread_cond_wait(&state->queue_not_empty, &state->queue_lock);
    }

    if (state->q_count == 0 && state->stopping) {
      pthread_mutex_unlock(&state->queue_lock);
      break;
    }

    struct work_item item = state->queue[state->q_head];
    state->q_head = (state->q_head + 1u) % WORKER_QUEUE_CAP;
    state->q_count--;
    pthread_cond_signal(&state->queue_not_full);
    pthread_mutex_unlock(&state->queue_lock);

    handle_client(state, item.client_fd, item.accept_ns);
    close(item.client_fd);
  }

  return NULL;
}

static void enqueue_client(struct server_state *state, int client_fd, uint64_t accept_ns) {
  pthread_mutex_lock(&state->queue_lock);
  while (state->q_count == WORKER_QUEUE_CAP && !state->stopping) {
    pthread_cond_wait(&state->queue_not_full, &state->queue_lock);
  }

  if (state->stopping) {
    pthread_mutex_unlock(&state->queue_lock);
    close(client_fd);
    return;
  }

  state->queue[state->q_tail].client_fd = client_fd;
  state->queue[state->q_tail].accept_ns = accept_ns;
  state->q_tail = (state->q_tail + 1u) % WORKER_QUEUE_CAP;
  state->q_count++;
  pthread_cond_signal(&state->queue_not_empty);
  pthread_mutex_unlock(&state->queue_lock);
}

/* WARNING: Dynamic memory based */
void zygiskd_start(char *restrict argv[]) {
  struct server_state state;
  memset(&state, 0, sizeof(state));
  state.argv = argv;
  state.first_process_state = FIRST_PROC_AVAILABLE;
  pthread_rwlock_init(&state.context.modules_lock, NULL);
  pthread_mutex_init(&state.first_process_lock, NULL);
  pthread_mutex_init(&state.queue_lock, NULL);
  pthread_cond_init(&state.queue_not_empty, NULL);
  pthread_cond_init(&state.queue_not_full, NULL);

  get_impl(&state.impl);
  if (state.impl.impl == None || state.impl.impl == Multiple) {
    const char *msg = NULL;
    if (state.impl.impl == None) msg = "Unsupported environment: Unknown root implementation";
    else msg = "Unsupported environment: Multiple root implementations found";

    LOGE("%s", msg);

    size_t err_len = strlen(msg) + 1;

    struct rzd_msg_header *message = malloc(sizeof(struct rzd_msg_header) + err_len);
    if (message == NULL) {
      LOGE("Failed allocating error info message: %s", strerror(errno));

      exit(EXIT_FAILURE);
    }

    message->cmd = DAEMON_SET_ERROR_INFO;
    message->len = (uint32_t)err_len;
    memcpy(message->data, msg, err_len);

    unix_datagram_sendto(CONTROLLER_SOCKET, message, sizeof(struct rzd_msg_header) + err_len);
    free(message);

    exit(EXIT_FAILURE);
  } else {
    load_modules(&state.context);

    size_t info_len = sizeof(struct rzd_info_payload);
    for (size_t i = 0; i < state.context.len; i++) {
      info_len += strlen(state.context.modules[i].name) + 1;
    }

    struct rzd_msg_header *message = malloc(sizeof(struct rzd_msg_header) + info_len);
    if (message == NULL) {
      LOGE("Failed allocating info message: %s", strerror(errno));

      free_modules(&state.context);
      pthread_rwlock_destroy(&state.context.modules_lock);
      root_impl_cleanup();

      return;
    }

    message->cmd = DAEMON_SET_INFO;
    message->len = (uint32_t)info_len;

    struct rzd_info_payload *info = (void *)message->data;
    stringify_root_impl_name(state.impl, info->impl);
    info->modules_count = (uint32_t)state.context.len;

    char *raw_payload = info->data;
    for (size_t i = 0; i < state.context.len; i++) {
      size_t module_name_len = strlen(state.context.modules[i].name);
      memcpy(raw_payload, state.context.modules[i].name, module_name_len + 1);
      raw_payload += module_name_len + 1;
    }

    unix_datagram_sendto(CONTROLLER_SOCKET, message, sizeof(struct rzd_msg_header) + info_len);
    free(message);

    LOGI("Sent root implementation and modules information to controller socket");
  }

  fd_hide_init_caps();
  sync_mnt_guard_startup();
  lsposed_scope_start();

  int socket_fd = create_daemon_socket();
  if (socket_fd == -1) {
    LOGE("Failed creating daemon socket");

    lsposed_scope_stop();
    free_modules(&state.context);
    pthread_rwlock_destroy(&state.context.modules_lock);
    root_impl_cleanup();

    return;
  }

  fd_hide_cmd_pid_fd("add", getpid(), rz_ctl_get_fd());
  fd_hide_cmd_pid_fd("add", getpid(), socket_fd);
  for (size_t i = 0; i < state.context.len; i++) {
    fd_hide_cmd_pid_fd("add", getpid(), state.context.modules[i].lib_fd);
  }

  struct sigaction sa = { .sa_handler = SIG_IGN };
  sigaction(SIGPIPE, &sa, NULL);

  pthread_t workers[WORKER_POOL_SIZE];
  size_t started_workers = 0;
  for (size_t i = 0; i < WORKER_POOL_SIZE; i++) {
    if (pthread_create(&workers[i], NULL, worker_thread_main, &state) != 0) {
      LOGE("Failed creating worker thread %zu: %s", i, strerror(errno));
      break;
    }
    started_workers++;
  }

  if (started_workers == 0) {
    LOGE("No worker threads started; falling back to inline handling");
  }

  while (1) {
    int client_fd = accept4(socket_fd, NULL, NULL, SOCK_CLOEXEC);
    if (client_fd == -1) {
      if (errno == EINTR) continue;
      LOGE("accept4: %s", strerror(errno));
      break;
    }

    uint64_t accept_ns = now_monotonic_ns();
    if (started_workers > 0) {
      enqueue_client(&state, client_fd, accept_ns);
    } else {
      handle_client(&state, client_fd, accept_ns);
      close(client_fd);
    }
  }

  pthread_mutex_lock(&state.queue_lock);
  state.stopping = true;
  pthread_cond_broadcast(&state.queue_not_empty);
  pthread_cond_broadcast(&state.queue_not_full);
  pthread_mutex_unlock(&state.queue_lock);

  for (size_t i = 0; i < started_workers; i++) {
    pthread_join(workers[i], NULL);
  }

  lsposed_scope_stop();
  fd_hide_clear_pid(getpid());
  close(socket_fd);

  pthread_rwlock_wrlock(&g_uid_cache_lock);
  free(g_uid_cache_slots);
  g_uid_cache_slots = NULL;
  g_uid_cache_cap = 0;
  g_uid_cache_count = 0;
  pthread_rwlock_unlock(&g_uid_cache_lock);

  free_modules(&state.context);
  pthread_rwlock_destroy(&state.context.modules_lock);
  pthread_mutex_destroy(&state.first_process_lock);
  pthread_mutex_destroy(&state.queue_lock);
  pthread_cond_destroy(&state.queue_not_empty);
  pthread_cond_destroy(&state.queue_not_full);
  root_impl_cleanup();
}
