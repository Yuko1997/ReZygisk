#include <stdlib.h>
#include <string.h>

#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

#include "magisk.h"

#include "../utils.h"
#include "common.h"

#define SBIN_MAGISK LP_SELECT("/sbin/magisk32", "/sbin/magisk64")
#define BITLESS_SBIN_MAGISK "/sbin/magisk"
#define DEBUG_RAMDISK_MAGISK LP_SELECT("/debug_ramdisk/magisk32", "/debug_ramdisk/magisk64")
#define BITLESS_DEBUG_RAMDISK_MAGISK "/debug_ramdisk/magisk"

#define MAGISK_POLICY_TTL_SEC 3
#define MAGISK_MANAGER_TTL_SEC 20
#define MAGISK_UID_CACHE_CAP 256u
#define MAGISK_PROC_CACHE_CAP 256u

/* INFO: Longest path */
static char path_to_magisk[sizeof(DEBUG_RAMDISK_MAGISK)] = { 0 };

struct magisk_uid_cache_entry {
  uid_t uid;
  bool granted;
  time_t ts_sec;
  bool valid;
};

struct magisk_proc_cache_entry {
  char process[PROCESS_NAME_MAX_LEN];
  bool should_umount;
  time_t ts_sec;
  bool valid;
};

static pthread_mutex_t g_magisk_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static struct magisk_uid_cache_entry g_uid_cache[MAGISK_UID_CACHE_CAP];
static size_t g_uid_cache_next = 0;
static struct magisk_proc_cache_entry g_proc_cache[MAGISK_PROC_CACHE_CAP];
static size_t g_proc_cache_next = 0;

static time_t magisk_now_sec(void) {
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
  return now.tv_sec;
}

void magisk_get_existence(struct root_impl_state *state) {
  const char *magisk_files[] = {
    SBIN_MAGISK,
    BITLESS_SBIN_MAGISK,
    DEBUG_RAMDISK_MAGISK,
    BITLESS_DEBUG_RAMDISK_MAGISK
  };

  for (size_t i = 0; i < sizeof(magisk_files) / sizeof(magisk_files[0]); i++) {
    if (access(magisk_files[i], F_OK) != 0) continue;

    strcpy(path_to_magisk, magisk_files[i]);

    break;
  }

  if (path_to_magisk[0] == '\0') {
    state->state = Inexistent;

    return;
  }

  const char *argv[] = { "magisk", "-V", NULL };

  char magisk_version[32];
  if (!exec_command(magisk_version, sizeof(magisk_version), (const char *)path_to_magisk, argv)) {
    LOGE("Failed to execute magisk binary: %s", strerror(errno));

    state->state = Abnormal;

    return;
  }

  if (atoi(magisk_version) >= MIN_MAGISK_VERSION) state->state = Supported;
  else state->state = TooOld;
}

bool magisk_uid_granted_root(uid_t uid) {
  time_t now_sec = magisk_now_sec();

  pthread_mutex_lock(&g_magisk_cache_lock);
  for (size_t i = 0; i < MAGISK_UID_CACHE_CAP; i++) {
    if (g_uid_cache[i].valid && g_uid_cache[i].uid == uid &&
        now_sec >= g_uid_cache[i].ts_sec &&
        (now_sec - g_uid_cache[i].ts_sec) < MAGISK_POLICY_TTL_SEC) {
      bool granted = g_uid_cache[i].granted;
      pthread_mutex_unlock(&g_magisk_cache_lock);
      return granted;
    }
  }
  pthread_mutex_unlock(&g_magisk_cache_lock);

  char sqlite_cmd[256];
  snprintf(sqlite_cmd, sizeof(sqlite_cmd), "select 1 from policies where uid=%d and policy=2 limit 1", uid);

  const char *const argv[] = { "magisk", "--sqlite", sqlite_cmd, NULL };

  char result[32];
  if (!exec_command(result, sizeof(result), (const char *)path_to_magisk, argv)) {
    LOGE("Failed to execute magisk binary: %s", strerror(errno));

    return false;
  }

  bool granted = (result[0] != '\0');

  pthread_mutex_lock(&g_magisk_cache_lock);
  size_t slot = g_uid_cache_next;
  for (size_t i = 0; i < MAGISK_UID_CACHE_CAP; i++) {
    if (g_uid_cache[i].valid && g_uid_cache[i].uid == uid) {
      slot = i;
      break;
    }
  }
  g_uid_cache[slot].uid = uid;
  g_uid_cache[slot].granted = granted;
  g_uid_cache[slot].ts_sec = now_sec;
  g_uid_cache[slot].valid = true;
  if (slot == g_uid_cache_next) {
    g_uid_cache_next = (g_uid_cache_next + 1u) % MAGISK_UID_CACHE_CAP;
  }
  pthread_mutex_unlock(&g_magisk_cache_lock);

  return granted;
}

bool magisk_uid_should_umount(const char *const process) {
  time_t now_sec = magisk_now_sec();

  if (process == NULL || process[0] == '\0') {
    return false;
  }

  {
    pthread_mutex_lock(&g_magisk_cache_lock);
    for (size_t i = 0; i < MAGISK_PROC_CACHE_CAP; i++) {
      if (g_proc_cache[i].valid &&
          now_sec >= g_proc_cache[i].ts_sec &&
          (now_sec - g_proc_cache[i].ts_sec) < MAGISK_POLICY_TTL_SEC &&
          strcmp(g_proc_cache[i].process, process) == 0) {
        bool val = g_proc_cache[i].should_umount;
        pthread_mutex_unlock(&g_magisk_cache_lock);
        return val;
      }
    }
    pthread_mutex_unlock(&g_magisk_cache_lock);
  }

  /* Escape single quotes for SQL string literal (' -> ''). */
  char escaped_process[PROCESS_NAME_MAX_LEN * 2];
  size_t out_idx = 0;
  for (size_t i = 0; process[i] != '\0' && out_idx + 2 < sizeof(escaped_process); i++) {
    if (process[i] == '\'') {
      escaped_process[out_idx++] = '\'';
      escaped_process[out_idx++] = '\'';
    } else {
      escaped_process[out_idx++] = process[i];
    }
  }
  escaped_process[out_idx] = '\0';

  char sqlite_cmd[64 + sizeof(escaped_process)];
  /* INFO: Find if process string starts with any data in "process" column */
  snprintf(sqlite_cmd, sizeof(sqlite_cmd), "SELECT 1 FROM denylist WHERE '%s' LIKE process || '%%' LIMIT 1", escaped_process);

  const char *const argv[] = { "magisk", "--sqlite", sqlite_cmd, NULL };

  char result[16];
  if (!exec_command(result, sizeof(result), (const char *)path_to_magisk, argv)) {
    LOGE("Failed to execute magisk binary: %s", strerror(errno));

    return false;
  }

  bool val = (strncmp(result, "1=1", 3) == 0 &&
              (result[3] == '\0' || result[3] == '\n' || result[3] == '\r'));

  if (process != NULL && process[0] != '\0') {
    pthread_mutex_lock(&g_magisk_cache_lock);
    size_t slot = g_proc_cache_next;
    for (size_t i = 0; i < MAGISK_PROC_CACHE_CAP; i++) {
      if (g_proc_cache[i].valid && strcmp(g_proc_cache[i].process, process) == 0) {
        slot = i;
        break;
      }
    }
    snprintf(g_proc_cache[slot].process, sizeof(g_proc_cache[slot].process), "%s", process);
    g_proc_cache[slot].should_umount = val;
    g_proc_cache[slot].ts_sec = now_sec;
    g_proc_cache[slot].valid = true;
    if (slot == g_proc_cache_next) {
      g_proc_cache_next = (g_proc_cache_next + 1u) % MAGISK_PROC_CACHE_CAP;
    }
    pthread_mutex_unlock(&g_magisk_cache_lock);
  }

  return val;
}

bool magisk_uid_is_manager(uid_t uid) {
  static pthread_mutex_t mgr_lock = PTHREAD_MUTEX_INITIALIZER;
  static uid_t cached_mgr_uid = 0;
  static time_t cached_at_sec = 0;

  time_t now_sec = magisk_now_sec();

  pthread_mutex_lock(&mgr_lock);
  if (cached_mgr_uid != 0 && now_sec >= cached_at_sec && (now_sec - cached_at_sec) < MAGISK_MANAGER_TTL_SEC) {
    bool match = (cached_mgr_uid == APP_ID(uid));
    pthread_mutex_unlock(&mgr_lock);
    return match;
  }

  const char *const argv[] = { "magisk", "--sqlite", "select value from strings where key=\"requester\" limit 1", NULL };

  char output[128];
  if (!exec_command(output, sizeof(output), (const char *)path_to_magisk, argv)) {
    LOGE("Failed to execute magisk binary: %s", strerror(errno));
    pthread_mutex_unlock(&mgr_lock);
    return false;
  }

  char pkg[NAME_MAX + 1] = "com.topjohnwu.magisk";
  const char value_prefix[] = "value=";
  if (strncmp(output, value_prefix, sizeof(value_prefix) - 1) == 0 &&
      output[sizeof(value_prefix) - 1] != '\0') {
    snprintf(pkg, sizeof(pkg), "%s", output + (sizeof(value_prefix) - 1));
    pkg[strcspn(pkg, "\r\n")] = '\0';
  }

  uid_t manager_uid = uid_from_pkg(pkg);
  if (!manager_uid) {
    LOGE("Failed to retrieve uid for %s", pkg);
    pthread_mutex_unlock(&mgr_lock);
    return false;
  }

  cached_mgr_uid = manager_uid;
  cached_at_sec = now_sec;
  pthread_mutex_unlock(&mgr_lock);

  return manager_uid == APP_ID(uid);
}
