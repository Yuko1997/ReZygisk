#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "constants.h"
#include "lsposed_scope.h"
#include "utils.h"

#define LSPD_DB_PATH "/data/adb/lspd/config/modules_config.db"
#define LSPD_WAL_PATH "/data/adb/lspd/config/modules_config.db-wal"
#define LSPD_MANAGER_PKG "org.lsposed.manager"
#define LSPD_STAT_INTERVAL_SEC 2
#define LSPD_UID_STRIDE 100000u
#define LSPD_SQLITE_OPEN_READONLY 0x00000001
#define LSPD_SQLITE_OK 0
#define LSPD_SQLITE_ROW 100
#define LSPD_SQLITE_DONE 101

#define LSPD_SCOPE_SQL                                                \
  "SELECT DISTINCT s.app_pkg_name, s.user_id "                        \
  "FROM scope s "                                                     \
  "JOIN modules_state ms "                                            \
  "  ON s.module_pkg_name = ms.module_pkg_name "                      \
  " AND s.user_id = ms.user_id "                                      \
  "WHERE ms.enabled = 1"

struct sqlite3;
struct sqlite3_stmt;

typedef int (*fn_sqlite3_open_v2)(const char *, struct sqlite3 **, int, const char *);
typedef int (*fn_sqlite3_close)(struct sqlite3 *);
typedef int (*fn_sqlite3_prepare_v2)(struct sqlite3 *, const char *, int, struct sqlite3_stmt **, const char **);
typedef int (*fn_sqlite3_step)(struct sqlite3_stmt *);
typedef const unsigned char *(*fn_sqlite3_column_text)(struct sqlite3_stmt *, int);
typedef int (*fn_sqlite3_column_int)(struct sqlite3_stmt *, int);
typedef int (*fn_sqlite3_finalize)(struct sqlite3_stmt *);
typedef int (*fn_sqlite3_busy_timeout)(struct sqlite3 *, int);

struct sqlite_api {
  void *handle;
  bool tried;
  bool ready;
  fn_sqlite3_open_v2 open_v2;
  fn_sqlite3_close close_db;
  fn_sqlite3_prepare_v2 prepare_v2;
  fn_sqlite3_step step;
  fn_sqlite3_column_text column_text;
  fn_sqlite3_column_int column_int;
  fn_sqlite3_finalize finalize;
  fn_sqlite3_busy_timeout busy_timeout;
};

struct scope_entry {
  char *pkg;
  uint32_t user_id;
  uint32_t hash;
};

struct file_sig {
  bool exists;
  time_t mtime_sec;
  long mtime_nsec;
  int64_t size;
};

struct scope_cache {
  struct scope_entry *slots;
  size_t cap;
  size_t count;
  bool loaded;
  time_t last_check_sec;
  struct file_sig db_sig;
  struct file_sig wal_sig;
};

static struct sqlite_api g_sqlite;
static struct scope_cache g_cache;

static uint32_t hash_entry(uint32_t user_id, const char *pkg, size_t len) {
  uint32_t h = 2166136261u;
  h ^= user_id;
  h *= 16777619u;
  for (size_t i = 0; i < len; i++) {
    h ^= (uint8_t)pkg[i];
    h *= 16777619u;
  }
  return h;
}

static bool load_sym(void *handle, const char *name, void *out_fn, size_t fn_size) {
  void *sym = dlsym(handle, name);
  if (!sym) return false;
  memcpy(out_fn, &sym, fn_size);
  return true;
}

static bool ensure_sqlite_api(void) {
  if (g_sqlite.tried) return g_sqlite.ready;
  g_sqlite.tried = true;

  void *h = dlopen("libsqlite.so", RTLD_LAZY);
  if (!h) {
#if defined(__LP64__)
    h = dlopen("/system/lib64/libsqlite.so", RTLD_LAZY);
#else
    h = dlopen("/system/lib/libsqlite.so", RTLD_LAZY);
#endif
  }
  if (!h) {
    LOGW("lsposed_scope: dlopen libsqlite.so failed: %s", dlerror());
    return false;
  }

  bool ok =
      load_sym(h, "sqlite3_open_v2", &g_sqlite.open_v2, sizeof(g_sqlite.open_v2)) &&
      load_sym(h, "sqlite3_close", &g_sqlite.close_db, sizeof(g_sqlite.close_db)) &&
      load_sym(h, "sqlite3_prepare_v2", &g_sqlite.prepare_v2, sizeof(g_sqlite.prepare_v2)) &&
      load_sym(h, "sqlite3_step", &g_sqlite.step, sizeof(g_sqlite.step)) &&
      load_sym(h, "sqlite3_column_text", &g_sqlite.column_text, sizeof(g_sqlite.column_text)) &&
      load_sym(h, "sqlite3_column_int", &g_sqlite.column_int, sizeof(g_sqlite.column_int)) &&
      load_sym(h, "sqlite3_finalize", &g_sqlite.finalize, sizeof(g_sqlite.finalize)) &&
      load_sym(h, "sqlite3_busy_timeout", &g_sqlite.busy_timeout, sizeof(g_sqlite.busy_timeout));

  if (!ok) {
    LOGW("lsposed_scope: missing sqlite3 symbols");
    dlclose(h);
    return false;
  }

  g_sqlite.handle = h;
  g_sqlite.ready = true;
  return true;
}

static void read_file_sig(const char *path, struct file_sig *out) {
  struct stat st;
  if (stat(path, &st) != 0) {
    out->exists = false;
    out->mtime_sec = 0;
    out->mtime_nsec = 0;
    out->size = 0;
    return;
  }
  out->exists = true;
  out->mtime_sec = st.st_mtim.tv_sec;
  out->mtime_nsec = st.st_mtim.tv_nsec;
  out->size = (int64_t)st.st_size;
}

static bool sig_equal(const struct file_sig *a, const struct file_sig *b) {
  return a->exists == b->exists &&
         a->mtime_sec == b->mtime_sec &&
         a->mtime_nsec == b->mtime_nsec &&
         a->size == b->size;
}

static void free_table(struct scope_entry *slots, size_t cap) {
  if (!slots) return;
  for (size_t i = 0; i < cap; i++) {
    free(slots[i].pkg);
  }
  free(slots);
}

static bool table_insert(struct scope_entry **slots_p, size_t *cap_p, size_t *count_p,
                         const char *pkg, size_t pkg_len, uint32_t user_id) {
  if (*cap_p == 0 || (*count_p + 1) * 10 >= (*cap_p) * 7) {
    size_t new_cap = (*cap_p == 0) ? 256u : (*cap_p * 2u);
    struct scope_entry *new_slots = (struct scope_entry *)calloc(new_cap, sizeof(*new_slots));
    if (!new_slots) return false;

    for (size_t i = 0; i < *cap_p; i++) {
      if (!(*slots_p)[i].pkg) continue;
      size_t mask = new_cap - 1u;
      size_t idx = (size_t)(*slots_p)[i].hash & mask;
      while (new_slots[idx].pkg) idx = (idx + 1u) & mask;
      new_slots[idx] = (*slots_p)[i];
    }

    free(*slots_p);
    *slots_p = new_slots;
    *cap_p = new_cap;
  }

  uint32_t h = hash_entry(user_id, pkg, pkg_len);
  size_t mask = (*cap_p) - 1u;
  size_t idx = (size_t)h & mask;
  while ((*slots_p)[idx].pkg) {
    if ((*slots_p)[idx].hash == h &&
        (*slots_p)[idx].user_id == user_id &&
        strlen((*slots_p)[idx].pkg) == pkg_len &&
        memcmp((*slots_p)[idx].pkg, pkg, pkg_len) == 0) {
      return true;
    }
    idx = (idx + 1u) & mask;
  }

  char *copy = (char *)malloc(pkg_len + 1u);
  if (!copy) return false;
  memcpy(copy, pkg, pkg_len);
  copy[pkg_len] = '\0';

  (*slots_p)[idx].pkg = copy;
  (*slots_p)[idx].user_id = user_id;
  (*slots_p)[idx].hash = h;
  (*count_p)++;
  return true;
}

static bool table_contains(const struct scope_cache *c, const char *pkg, size_t pkg_len, uint32_t user_id) {
  if (!c->slots || c->cap == 0) return false;

  uint32_t h = hash_entry(user_id, pkg, pkg_len);
  size_t mask = c->cap - 1u;
  size_t idx = (size_t)h & mask;
  while (c->slots[idx].pkg) {
    if (c->slots[idx].hash == h &&
        c->slots[idx].user_id == user_id &&
        strlen(c->slots[idx].pkg) == pkg_len &&
        memcmp(c->slots[idx].pkg, pkg, pkg_len) == 0) {
      return true;
    }
    idx = (idx + 1u) & mask;
  }
  return false;
}

static void refresh_cache_if_needed(void) {
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
    if (g_cache.last_check_sec != 0 &&
        now.tv_sec >= g_cache.last_check_sec &&
        (now.tv_sec - g_cache.last_check_sec) < LSPD_STAT_INTERVAL_SEC) {
      return;
    }
    g_cache.last_check_sec = now.tv_sec;
  }

  struct file_sig db_sig, wal_sig;
  read_file_sig(LSPD_DB_PATH, &db_sig);
  read_file_sig(LSPD_WAL_PATH, &wal_sig);

  if (!db_sig.exists) {
    if (g_cache.loaded) {
      free_table(g_cache.slots, g_cache.cap);
      g_cache.slots = NULL;
      g_cache.cap = 0;
      g_cache.count = 0;
      g_cache.loaded = false;
    }
    g_cache.db_sig = db_sig;
    g_cache.wal_sig = wal_sig;
    return;
  }

  if (g_cache.loaded &&
      sig_equal(&db_sig, &g_cache.db_sig) &&
      sig_equal(&wal_sig, &g_cache.wal_sig)) {
    return;
  }

  if (!ensure_sqlite_api()) return;

  struct sqlite3 *db = NULL;
  if (g_sqlite.open_v2(LSPD_DB_PATH, &db, LSPD_SQLITE_OPEN_READONLY, NULL) != LSPD_SQLITE_OK || !db) {
    if (db) g_sqlite.close_db(db);
    return;
  }
  g_sqlite.busy_timeout(db, 50);

  struct sqlite3_stmt *stmt = NULL;
  if (g_sqlite.prepare_v2(db, LSPD_SCOPE_SQL, -1, &stmt, NULL) != LSPD_SQLITE_OK || !stmt) {
    g_sqlite.close_db(db);
    return;
  }

  struct scope_entry *new_slots = NULL;
  size_t new_cap = 0;
  size_t new_count = 0;
  bool ok = true;

  int rc;
  while ((rc = g_sqlite.step(stmt)) == LSPD_SQLITE_ROW) {
    const unsigned char *txt = g_sqlite.column_text(stmt, 0);
    int uid_val = g_sqlite.column_int(stmt, 1);
    if (!txt || uid_val < 0) continue;
    const char *pkg = (const char *)txt;
    size_t len = strlen(pkg);
    if (len == 0) continue;
    if (!table_insert(&new_slots, &new_cap, &new_count, pkg, len, (uint32_t)uid_val)) {
      ok = false;
      break;
    }
  }

  g_sqlite.finalize(stmt);
  g_sqlite.close_db(db);

  if (!ok || rc != LSPD_SQLITE_DONE) {
    free_table(new_slots, new_cap);
    return;
  }

  free_table(g_cache.slots, g_cache.cap);
  g_cache.slots = new_slots;
  g_cache.cap = new_cap;
  g_cache.count = new_count;
  g_cache.loaded = true;
  g_cache.db_sig = db_sig;
  g_cache.wal_sig = wal_sig;
  LOGI("lsposed_scope: loaded %zu active scope entries", new_count);
}

bool lsposed_should_skip_process(uint32_t uid, const char *process) {
  if (!process || process[0] == '\0') return false;

  uint32_t app_id = uid % LSPD_UID_STRIDE;
  if (app_id < 10000u || app_id >= 20000u) return false;

  const char *colon = strchr(process, ':');
  size_t pkg_len = colon ? (size_t)(colon - process) : strlen(process);
  if (pkg_len == 0) return false;

  if (pkg_len == (sizeof(LSPD_MANAGER_PKG) - 1u) &&
      memcmp(process, LSPD_MANAGER_PKG, pkg_len) == 0) {
    return false;
  }

  refresh_cache_if_needed();
  if (!g_cache.loaded) return false;

  uint32_t user_id = uid / LSPD_UID_STRIDE;
  return !table_contains(&g_cache, process, pkg_len, user_id);
}
