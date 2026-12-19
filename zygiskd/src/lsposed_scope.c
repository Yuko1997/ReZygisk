#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "constants.h"
#include "lsposed_scope.h"
#include "utils.h"

#define LSPD_DB_PATH "/data/adb/lspd/config/modules_config.db"
#define LSPD_WAL_PATH "/data/adb/lspd/config/modules_config.db-wal"
#define PACKAGES_LIST_PATH "/data/system/packages.list"
#define LSPD_MANAGER_PKG "org.lsposed.manager"
#define LSPD_STAT_INTERVAL_SEC 2
#define PKG_LIST_STAT_INTERVAL_SEC 5
#define LSPD_UID_STRIDE 100000u
#define LSPD_ANY_USER UINT32_MAX
#define LSPD_SQLITE_OPEN_READONLY 0x00000001
#define LSPD_SQLITE_OK 0
#define LSPD_SQLITE_ROW 100
#define LSPD_SQLITE_DONE 101

/* Current LSPosed schema: modules(mid, module_pkg_name, enabled) + scope(mid, app_pkg_name, user_id) */
#define LSPD_SCOPE_SQL_V2                                             \
  "SELECT DISTINCT s.app_pkg_name, s.user_id "                        \
  "FROM scope s "                                                     \
  "JOIN modules m ON s.mid = m.mid "                                  \
  "WHERE m.enabled = 1"

#define LSPD_MODULES_SQL_V2                                           \
  "SELECT DISTINCT module_pkg_name "                                  \
  "FROM modules "                                                     \
  "WHERE enabled = 1"

/* Legacy LSPosed schema fallback: modules_state(module_pkg_name, user_id, enabled) */
#define LSPD_SCOPE_SQL_LEGACY                                         \
  "SELECT DISTINCT s.app_pkg_name, s.user_id "                        \
  "FROM scope s "                                                     \
  "JOIN modules_state ms "                                            \
  "  ON s.module_pkg_name = ms.module_pkg_name "                      \
  " AND s.user_id = ms.user_id "                                      \
  "WHERE ms.enabled = 1"

#define LSPD_MODULES_SQL_LEGACY                                       \
  "SELECT DISTINCT module_pkg_name "                                  \
  "FROM modules_state "                                               \
  "WHERE enabled = 1"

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
typedef const char *(*fn_sqlite3_errmsg)(struct sqlite3 *);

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
  fn_sqlite3_errmsg errmsg;
};

struct scope_entry {
  char *pkg;
  size_t len;
  uint32_t user_id;
  uint32_t hash;
};

struct pkg_node {
  size_t len;
  uint32_t app_id;
  struct pkg_node *next;
  char pkg[];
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
  time_t last_warn_sec;
  struct file_sig db_sig;
  struct file_sig wal_sig;
};

struct pkg_cache {
  struct pkg_node **buckets;
  size_t bucket_count;
  bool loaded;
  time_t last_check_sec;
  struct file_sig sig;
};

static struct sqlite_api g_sqlite;
static struct scope_cache g_cache;
static struct pkg_cache g_pkg_cache;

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
      load_sym(h, "sqlite3_busy_timeout", &g_sqlite.busy_timeout, sizeof(g_sqlite.busy_timeout)) &&
      load_sym(h, "sqlite3_errmsg", &g_sqlite.errmsg, sizeof(g_sqlite.errmsg));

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
        (*slots_p)[idx].len == pkg_len &&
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
  (*slots_p)[idx].len = pkg_len;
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
        c->slots[idx].len == pkg_len &&
        memcmp(c->slots[idx].pkg, pkg, pkg_len) == 0) {
      return true;
    }
    idx = (idx + 1u) & mask;
  }
  return false;
}

static void free_pkg_buckets(struct pkg_node **buckets, size_t bucket_count) {
  if (!buckets) return;
  for (size_t i = 0; i < bucket_count; i++) {
    struct pkg_node *cur = buckets[i];
    while (cur) {
      struct pkg_node *next = cur->next;
      free(cur);
      cur = next;
    }
  }
  free(buckets);
}

static void refresh_pkg_cache_if_needed(time_t now_sec) {
  if (g_pkg_cache.last_check_sec != 0 &&
      now_sec >= g_pkg_cache.last_check_sec &&
      (now_sec - g_pkg_cache.last_check_sec) < PKG_LIST_STAT_INTERVAL_SEC) {
    return;
  }
  g_pkg_cache.last_check_sec = now_sec;

  struct file_sig sig;
  read_file_sig(PACKAGES_LIST_PATH, &sig);
  if (!sig.exists) {
    if (g_pkg_cache.loaded) {
      free_pkg_buckets(g_pkg_cache.buckets, g_pkg_cache.bucket_count);
      g_pkg_cache.buckets = NULL;
      g_pkg_cache.bucket_count = 0;
      g_pkg_cache.loaded = false;
    }
    g_pkg_cache.sig = sig;
    return;
  }

  if (g_pkg_cache.loaded && sig_equal(&sig, &g_pkg_cache.sig)) {
    return;
  }

  FILE *fp = fopen(PACKAGES_LIST_PATH, "r");
  if (!fp) return;

  const size_t bucket_count = 1024u;
  struct pkg_node **new_buckets = (struct pkg_node **)calloc(bucket_count, sizeof(*new_buckets));
  if (!new_buckets) {
    fclose(fp);
    return;
  }

  char line[1024];
  bool ok = true;
  while (fgets(line, sizeof(line), fp)) {
    char *sp = strchr(line, ' ');
    if (!sp) continue;
    size_t pkg_len = (size_t)(sp - line);
    if (pkg_len == 0) continue;

    char *end = NULL;
    unsigned long uid_val = strtoul(sp + 1, &end, 10);
    if (end == sp + 1 || uid_val < 10000ul || uid_val >= 20000ul) continue;

    struct pkg_node *node = (struct pkg_node *)malloc(sizeof(*node) + pkg_len + 1u);
    if (!node) {
      ok = false;
      break;
    }
    memcpy(node->pkg, line, pkg_len);
    node->pkg[pkg_len] = '\0';
    node->len = pkg_len;
    node->app_id = (uint32_t)uid_val;

    size_t bidx = (size_t)node->app_id & (bucket_count - 1u);
    node->next = new_buckets[bidx];
    new_buckets[bidx] = node;
  }
  fclose(fp);

  if (!ok) {
    free_pkg_buckets(new_buckets, bucket_count);
    return;
  }

  free_pkg_buckets(g_pkg_cache.buckets, g_pkg_cache.bucket_count);
  g_pkg_cache.buckets = new_buckets;
  g_pkg_cache.bucket_count = bucket_count;
  g_pkg_cache.loaded = true;
  g_pkg_cache.sig = sig;
}

static bool load_scope_rows(struct sqlite3 *db, const char *sql, bool has_user_id,
                            struct scope_entry **slots_p, size_t *cap_p, size_t *count_p) {
  struct sqlite3_stmt *stmt = NULL;
  if (g_sqlite.prepare_v2(db, sql, -1, &stmt, NULL) != LSPD_SQLITE_OK || !stmt) {
    return false;
  }

  bool ok = true;
  int rc;
  while ((rc = g_sqlite.step(stmt)) == LSPD_SQLITE_ROW) {
    const unsigned char *txt = g_sqlite.column_text(stmt, 0);
    if (!txt) continue;
    uint32_t uid_val = LSPD_ANY_USER;
    if (has_user_id) {
      int raw_uid = g_sqlite.column_int(stmt, 1);
      if (raw_uid < 0) continue;
      uid_val = (uint32_t)raw_uid;
    }
    const char *pkg = (const char *)txt;
    size_t len = strlen(pkg);
    if (len == 0) continue;
    if (!table_insert(slots_p, cap_p, count_p, pkg, len, uid_val)) {
      ok = false;
      break;
    }
  }

  g_sqlite.finalize(stmt);
  return ok && rc == LSPD_SQLITE_DONE;
}

static void refresh_cache_if_needed(time_t now_sec) {
  if (g_cache.last_check_sec != 0 &&
      now_sec >= g_cache.last_check_sec &&
      (now_sec - g_cache.last_check_sec) < LSPD_STAT_INTERVAL_SEC) {
    return;
  }
  g_cache.last_check_sec = now_sec;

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

  struct scope_entry *new_slots = NULL;
  size_t new_cap = 0;
  size_t new_count = 0;
  bool used_legacy = false;

  bool ok = load_scope_rows(db, LSPD_SCOPE_SQL_V2, true, &new_slots, &new_cap, &new_count);
  if (!ok) {
    free_table(new_slots, new_cap);
    new_slots = NULL;
    new_cap = 0;
    new_count = 0;
    used_legacy = true;
    ok = load_scope_rows(db, LSPD_SCOPE_SQL_LEGACY, true, &new_slots, &new_cap, &new_count);
  }

  if (!ok) {
    if (now_sec - g_cache.last_warn_sec >= 30 || g_cache.last_warn_sec == 0) {
      g_cache.last_warn_sec = now_sec;
      LOGW("lsposed_scope: failed to query scope db: %s", g_sqlite.errmsg(db));
    }
    g_sqlite.close_db(db);
    free_table(new_slots, new_cap);
    return;
  }

  /* Also whitelist enabled LSPosed module packages so module processes remain injected. */
  const char *mod_sql = used_legacy ? LSPD_MODULES_SQL_LEGACY : LSPD_MODULES_SQL_V2;
  load_scope_rows(db, mod_sql, false, &new_slots, &new_cap, &new_count);

  g_sqlite.close_db(db);

  free_table(g_cache.slots, g_cache.cap);
  g_cache.slots = new_slots;
  g_cache.cap = new_cap;
  g_cache.count = new_count;
  g_cache.loaded = true;
  g_cache.db_sig = db_sig;
  g_cache.wal_sig = wal_sig;
  LOGI("lsposed_scope: loaded %zu active entries (schema=%s)",
       new_count, used_legacy ? "legacy" : "v2");
}

static bool is_pkg_allowed(const char *pkg, size_t pkg_len, uint32_t user_id) {
  if (pkg_len == (sizeof(LSPD_MANAGER_PKG) - 1u) &&
      memcmp(pkg, LSPD_MANAGER_PKG, pkg_len) == 0) {
    return true;
  }
  if (table_contains(&g_cache, pkg, pkg_len, LSPD_ANY_USER)) {
    return true;
  }
  return table_contains(&g_cache, pkg, pkg_len, user_id);
}

bool lsposed_should_skip_process(uint32_t uid, const char *process) {
  if (!process || process[0] == '\0') return false;

  uint32_t app_id = uid % LSPD_UID_STRIDE;
  if (app_id < 10000u || app_id >= 20000u) return false;

  const char *colon = strchr(process, ':');
  size_t prefix_len = colon ? (size_t)(colon - process) : strlen(process);
  if (prefix_len == 0) return false;

  time_t now_sec = 0;
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
    now_sec = now.tv_sec;
  }

  refresh_cache_if_needed(now_sec);
  if (!g_cache.loaded) return false;

  uint32_t user_id = uid / LSPD_UID_STRIDE;

  refresh_pkg_cache_if_needed(now_sec);
  if (!g_pkg_cache.loaded || !g_pkg_cache.buckets || g_pkg_cache.bucket_count == 0) {
    /* Fall back to exact process prefix when packages.list is unavailable. */
    return !is_pkg_allowed(process, prefix_len, user_id);
  }

  size_t bidx = (size_t)app_id & (g_pkg_cache.bucket_count - 1u);
  size_t pkg_count = 0;
  bool any_allowed = false;

  for (const struct pkg_node *node = g_pkg_cache.buckets[bidx]; node; node = node->next) {
    if (node->app_id != app_id) continue;

    /* Exact match on process prefix avoids leaking scope across shared-UID packages. */
    if (node->len == prefix_len && memcmp(node->pkg, process, prefix_len) == 0) {
      return !is_pkg_allowed(node->pkg, node->len, user_id);
    }

    pkg_count++;
    if (!any_allowed && is_pkg_allowed(node->pkg, node->len, user_id)) {
      any_allowed = true;
    }
  }

  /* Custom android:process name without a matching package prefix:
   * - Single-package UID: exact decision for that package.
   * - Shared UID: ambiguous, so skip only if none of its packages are allowed. */
  if (pkg_count > 0u) {
    return !any_allowed;
  }

  /* app_id not found in packages.list: fail open. */
  return false;
}
