#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>

#include <sys/stat.h>
#include <unistd.h>

#include "../utils.h"
#include "common.h"

#include "apatch.h"

#define APATCH_PACKAGE_CONFIG_PATH "/data/adb/ap/package_config"

void apatch_get_existence(struct root_impl_state *state) {
  if (access("/data/adb/ap/bin/apd", F_OK) != 0) {
    state->state = Inexistent;

    return;
  }

  const char *PATH = getenv("PATH");
  if (PATH == NULL) {
    LOGE("Failed to get PATH environment variable");

    state->state = Inexistent;

    return;
  }

  if (strstr(PATH, "/data/adb/ap/bin") == NULL) {
    LOGE("APatch's APD binary is not in PATH");

    state->state = Inexistent;

    return;
  }

  char apatch_version[32];
  const char *const argv[] = { "apd", "-V", NULL };

  if (!exec_command(apatch_version, sizeof(apatch_version), "/data/adb/ap/bin/apd", argv)) {
    LOGE("Failed to execute apd binary: %s", strerror(errno));

    state->state = Inexistent;

    return;
  }

  const char prefix[] = "apd ";
  if (strncmp(apatch_version, prefix, sizeof(prefix) - 1) != 0) {
    state->state = Abnormal;

    return;
  }

  int version = atoi(apatch_version + (sizeof(prefix) - 1));

  if (version == 0) state->state = Abnormal;
  else if (version >= MIN_APATCH_VERSION && version <= 999999) state->state = Supported;
  else if (version >= 1 && version <= MIN_APATCH_VERSION - 1) state->state = TooOld;
  else state->state = Abnormal;
}

struct package_config {
  char *process;
  uid_t uid;
  bool root_granted;
  bool umount_needed;
};

struct packages_config {
  struct package_config *configs;
  size_t size;
  size_t cap;
};

struct apatch_file_sig {
  bool valid;
  time_t mtime_sec;
  long mtime_nsec;
  int64_t size;
};

static pthread_rwlock_t g_apatch_cfg_lock = PTHREAD_RWLOCK_INITIALIZER;
static struct packages_config g_apatch_cfg_cache = { 0 };
static struct apatch_file_sig g_apatch_cfg_sig = { 0 };

static void _apatch_free_package_config(struct packages_config *restrict config) {
  for (size_t i = 0; i < config->size; i++) {
    free(config->configs[i].process);
  }

  free(config->configs);
  config->configs = NULL;
  config->size = 0;
  config->cap = 0;
}

static bool _apatch_read_sig(struct apatch_file_sig *out) {
  struct stat st;
  if (stat(APATCH_PACKAGE_CONFIG_PATH, &st) != 0) {
    out->valid = false;
    out->mtime_sec = 0;
    out->mtime_nsec = 0;
    out->size = 0;
    return false;
  }
  out->valid = true;
  out->mtime_sec = st.st_mtim.tv_sec;
  out->mtime_nsec = st.st_mtim.tv_nsec;
  out->size = (int64_t)st.st_size;
  return true;
}

static bool _apatch_sig_equal(const struct apatch_file_sig *a, const struct apatch_file_sig *b) {
  return a->valid == b->valid &&
         a->mtime_sec == b->mtime_sec &&
         a->mtime_nsec == b->mtime_nsec &&
         a->size == b->size;
}

static bool _apatch_load_package_config(struct packages_config *restrict config) {
  config->configs = NULL;
  config->size = 0;
  config->cap = 0;

  FILE *fp = fopen(APATCH_PACKAGE_CONFIG_PATH, "r");
  if (fp == NULL) {
    LOGE("Failed to open APatch's package_config: %s", strerror(errno));

    return false;
  }

  char line[1024];
  /* INFO: Skip the CSV header */
  if (fgets(line, sizeof(line), fp) == NULL) {
    LOGE("Failed to read APatch's package_config header: %s", strerror(errno));

    fclose(fp);

    return false;
  }

  while (fgets(line, sizeof(line), fp) != NULL) {
    char *save_ptr = NULL;
    const char *process_str = strtok_r(line, ",", &save_ptr);
    if (process_str == NULL) continue;

    const char *exclude_str = strtok_r(NULL, ",", &save_ptr);
    if (exclude_str == NULL) continue;

    const char *allow_str = strtok_r(NULL, ",", &save_ptr);
    if (allow_str == NULL) continue;

    const char *uid_str = strtok_r(NULL, ",", &save_ptr);
    if (uid_str == NULL) continue;

    if (config->size == config->cap) {
      size_t new_cap = (config->cap == 0) ? 32u : (config->cap * 2u);
      struct package_config *tmp_configs =
          realloc(config->configs, new_cap * sizeof(struct package_config));
      if (tmp_configs == NULL) {
        LOGE("Failed to realloc APatch config struct: %s", strerror(errno));
        _apatch_free_package_config(config);
        fclose(fp);
        return false;
      }
      config->configs = tmp_configs;
      config->cap = new_cap;
    }

    char *proc_copy = strdup(process_str);
    if (proc_copy == NULL) {
      LOGE("Failed to strdup for the process \"%s\": %s", process_str, strerror(errno));
      _apatch_free_package_config(config);
      fclose(fp);
      return false;
    }

    config->configs[config->size].process = proc_copy;
    config->configs[config->size].uid = (uid_t)atoi(uid_str);
    config->configs[config->size].root_granted = strcmp(allow_str, "1") == 0;
    config->configs[config->size].umount_needed = strcmp(exclude_str, "1") == 0;

    config->size++;
  }

  fclose(fp);

  return true;
}

static bool _apatch_ensure_cache_rdlocked(void) {
  struct apatch_file_sig sig;
  if (!_apatch_read_sig(&sig)) {
    return false;
  }

  pthread_rwlock_rdlock(&g_apatch_cfg_lock);
  if (g_apatch_cfg_sig.valid && _apatch_sig_equal(&sig, &g_apatch_cfg_sig)) {
    return true;
  }
  pthread_rwlock_unlock(&g_apatch_cfg_lock);

  pthread_rwlock_wrlock(&g_apatch_cfg_lock);
  if (!g_apatch_cfg_sig.valid || !_apatch_sig_equal(&sig, &g_apatch_cfg_sig)) {
    struct packages_config fresh = { 0 };
    if (_apatch_load_package_config(&fresh)) {
      _apatch_free_package_config(&g_apatch_cfg_cache);
      g_apatch_cfg_cache = fresh;
      g_apatch_cfg_sig = sig;
    } else if (!g_apatch_cfg_sig.valid) {
      pthread_rwlock_unlock(&g_apatch_cfg_lock);
      return false;
    }
  }
  pthread_rwlock_unlock(&g_apatch_cfg_lock);

  pthread_rwlock_rdlock(&g_apatch_cfg_lock);
  return g_apatch_cfg_sig.valid;
}

bool apatch_uid_granted_root(uid_t uid) {
  if (!_apatch_ensure_cache_rdlocked()) return false;

  bool root_granted = false;
  uid_t app_id = APP_ID(uid);
  for (size_t i = 0; i < g_apatch_cfg_cache.size; i++) {
    if (g_apatch_cfg_cache.configs[i].uid != app_id) continue;
    root_granted = g_apatch_cfg_cache.configs[i].root_granted;
    break;
  }

  pthread_rwlock_unlock(&g_apatch_cfg_lock);
  return root_granted;
}

bool apatch_uid_should_umount(uid_t uid, const char *const process) {
  if (!_apatch_ensure_cache_rdlocked()) return false;

  bool umount_needed = false;
  bool found = false;
  uid_t app_id = APP_ID(uid);
  for (size_t i = 0; i < g_apatch_cfg_cache.size; i++) {
    if (g_apatch_cfg_cache.configs[i].uid != app_id) continue;
    umount_needed = g_apatch_cfg_cache.configs[i].umount_needed;
    found = true;
    break;
  }

  /* INFO: Isolated services have different UIDs than the main app, and
             while libzygisk.so has code to send the UID of the app related
             to the isolated service, we add this so that in case it fails,
             this should avoid it pass through as Mounted.
  */
  if (!found && IS_ISOLATED_SERVICE(uid) && process != NULL) {
    size_t targeted_process_length = strlen(process);

    for (size_t i = 0; i < g_apatch_cfg_cache.size; i++) {
      size_t config_process_length = strlen(g_apatch_cfg_cache.configs[i].process);
      size_t smallest_process_length = targeted_process_length < config_process_length ? targeted_process_length : config_process_length;

      if (strncmp(g_apatch_cfg_cache.configs[i].process, process, smallest_process_length) != 0) continue;

      umount_needed = g_apatch_cfg_cache.configs[i].umount_needed;
      break;
    }
  }

  pthread_rwlock_unlock(&g_apatch_cfg_lock);
  return umount_needed;
}

bool apatch_uid_is_manager(uid_t uid) {
  static pthread_mutex_t mgr_lock = PTHREAD_MUTEX_INITIALIZER;
  static uid_t cached_mgr_uid = 0;
  static time_t cached_at_sec = 0;
  const time_t ttl_sec = 20;

  struct timespec now;
  time_t now_sec = (clock_gettime(CLOCK_MONOTONIC, &now) == 0) ? now.tv_sec : 0;

  pthread_mutex_lock(&mgr_lock);
  if (cached_mgr_uid != 0 && now_sec >= cached_at_sec && (now_sec - cached_at_sec) < ttl_sec) {
    bool match = (cached_mgr_uid == APP_ID(uid));
    pthread_mutex_unlock(&mgr_lock);
    return match;
  }

  uid_t manager_uid = uid_from_pkg("me.bmax.apatch");
  if (!manager_uid) {
    LOGE("Failed to retrieve uid for me.bmax.apatch");
    pthread_mutex_unlock(&mgr_lock);
    return false;
  }

  cached_mgr_uid = manager_uid;
  cached_at_sec = now_sec;
  pthread_mutex_unlock(&mgr_lock);

  return manager_uid == APP_ID(uid);
}
