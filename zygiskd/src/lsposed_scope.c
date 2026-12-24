#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "constants.h"
#include "lsposed_scope.h"
#include "module_scope.h"
#include "utils.h"

#define LSPD_CONFIG_DIR "/data/adb/lspd/config"
#define LSPD_DB_PATH LSPD_CONFIG_DIR "/modules_config.db"
#define LSPD_WAL_PATH LSPD_CONFIG_DIR "/modules_config.db-wal"
#define SYSTEM_DIR "/data/system"
#define PACKAGES_LIST_PATH SYSTEM_DIR "/packages.list"
#define MODULE_SCOPE_DIR "/data/adb/modules/rezygisk"
#define MODULE_SCOPE_CONF_NAME "module_scope.conf"
#define LSPD_MANAGER_PKG "org.lsposed.manager"
#define LSPD_FALLBACK_INTERVAL_MS 30000
#define LSPD_DEBOUNCE_MS 150
#define LSPD_WARMUP_WAIT_MS 200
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

struct scope_table {
  struct scope_entry *slots;
  size_t cap;
  size_t count;
  bool loaded;
  uint32_t refcnt;
};

struct pkg_table {
  struct pkg_node **buckets;
  size_t bucket_count;
  bool loaded;
  uint32_t refcnt;
};

struct lsposed_snapshot {
  struct scope_table *scope;
  struct pkg_table *pkg;
  uint32_t refcnt;
  uint64_t generation;
};

static struct sqlite_api g_sqlite;

static pthread_rwlock_t g_snap_lock = PTHREAD_RWLOCK_INITIALIZER;
static struct lsposed_snapshot *g_snapshot = NULL;

/* Background thread state (accessed only by bg thread, except start/stop flags) */
static pthread_t g_bg_thread;
static bool g_bg_started = false;
static bool g_bg_stop = false;
static int g_wake_pipe[2] = { -1, -1 };

static pthread_mutex_t g_warmup_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_warmup_cond;
static pthread_once_t g_warmup_init_once = PTHREAD_ONCE_INIT;
static bool g_warmup_done = false;

static void warmup_cond_init(void) {
  pthread_condattr_t attr;
  pthread_condattr_init(&attr);
  (void)pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
  pthread_cond_init(&g_warmup_cond, &attr);
  pthread_condattr_destroy(&attr);
}

static struct file_sig g_last_db_sig;
static struct file_sig g_last_wal_sig;
static struct file_sig g_last_pkg_sig;
static time_t g_last_warn_sec = 0;
static uint64_t g_next_gen = 1;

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

static void free_scope_slots(struct scope_entry *slots, size_t cap) {
  if (!slots) return;
  for (size_t i = 0; i < cap; i++) {
    free(slots[i].pkg);
  }
  free(slots);
}

static void scope_table_retain(struct scope_table *t) {
  if (t) __atomic_add_fetch(&t->refcnt, 1u, __ATOMIC_RELAXED);
}

static void scope_table_release(struct scope_table *t) {
  if (!t) return;
  if (__atomic_sub_fetch(&t->refcnt, 1u, __ATOMIC_ACQ_REL) == 0u) {
    free_scope_slots(t->slots, t->cap);
    free(t);
  }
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

static void pkg_table_retain(struct pkg_table *t) {
  if (t) __atomic_add_fetch(&t->refcnt, 1u, __ATOMIC_RELAXED);
}

static void pkg_table_release(struct pkg_table *t) {
  if (!t) return;
  if (__atomic_sub_fetch(&t->refcnt, 1u, __ATOMIC_ACQ_REL) == 0u) {
    free_pkg_buckets(t->buckets, t->bucket_count);
    free(t);
  }
}

static void snapshot_retain(struct lsposed_snapshot *s) {
  if (s) __atomic_add_fetch(&s->refcnt, 1u, __ATOMIC_RELAXED);
}

static void snapshot_release(struct lsposed_snapshot *s) {
  if (!s) return;
  if (__atomic_sub_fetch(&s->refcnt, 1u, __ATOMIC_ACQ_REL) == 0u) {
    scope_table_release(s->scope);
    pkg_table_release(s->pkg);
    free(s);
  }
}

static struct lsposed_snapshot *snapshot_acquire(void) {
  pthread_rwlock_rdlock(&g_snap_lock);
  struct lsposed_snapshot *s = g_snapshot;
  if (s) snapshot_retain(s);
  pthread_rwlock_unlock(&g_snap_lock);
  return s;
}

static void snapshot_publish(struct lsposed_snapshot *next) {
  struct lsposed_snapshot *old = NULL;
  pthread_rwlock_wrlock(&g_snap_lock);
  old = g_snapshot;
  g_snapshot = next;
  pthread_rwlock_unlock(&g_snap_lock);
  snapshot_release(old);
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

static bool table_contains(const struct scope_table *t, const char *pkg, size_t pkg_len, uint32_t user_id) {
  if (!t || !t->slots || t->cap == 0) return false;

  uint32_t h = hash_entry(user_id, pkg, pkg_len);
  size_t mask = t->cap - 1u;
  size_t idx = (size_t)h & mask;
  while (t->slots[idx].pkg) {
    if (t->slots[idx].hash == h &&
        t->slots[idx].user_id == user_id &&
        t->slots[idx].len == pkg_len &&
        memcmp(t->slots[idx].pkg, pkg, pkg_len) == 0) {
      return true;
    }
    idx = (idx + 1u) & mask;
  }
  return false;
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

static struct pkg_table *build_pkg_table_if_changed(bool *changed_out) {
  *changed_out = false;

  struct file_sig sig;
  read_file_sig(PACKAGES_LIST_PATH, &sig);

  if (sig_equal(&sig, &g_last_pkg_sig)) {
    return NULL;
  }

  if (!sig.exists) {
    g_last_pkg_sig = sig;
    *changed_out = true;
    return NULL; /* signals cleared/unavailable */
  }

  FILE *fp = fopen(PACKAGES_LIST_PATH, "r");
  if (!fp) return NULL;

  const size_t bucket_count = 1024u;
  struct pkg_node **new_buckets = (struct pkg_node **)calloc(bucket_count, sizeof(*new_buckets));
  if (!new_buckets) {
    fclose(fp);
    return NULL;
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
    return NULL;
  }

  struct pkg_table *t = (struct pkg_table *)calloc(1, sizeof(*t));
  if (!t) {
    free_pkg_buckets(new_buckets, bucket_count);
    return NULL;
  }

  t->buckets = new_buckets;
  t->bucket_count = bucket_count;
  t->loaded = true;
  t->refcnt = 1u;
  g_last_pkg_sig = sig;
  *changed_out = true;
  return t;
}

static struct scope_table *build_scope_table_if_changed(bool *changed_out) {
  *changed_out = false;

  struct file_sig db_sig, wal_sig;
  read_file_sig(LSPD_DB_PATH, &db_sig);
  read_file_sig(LSPD_WAL_PATH, &wal_sig);

  if (sig_equal(&db_sig, &g_last_db_sig) && sig_equal(&wal_sig, &g_last_wal_sig)) {
    return NULL;
  }

  if (!db_sig.exists) {
    g_last_db_sig = db_sig;
    g_last_wal_sig = wal_sig;
    *changed_out = true;
    return NULL; /* signals cleared/unavailable */
  }

  if (!ensure_sqlite_api()) return NULL;

  struct sqlite3 *db = NULL;
  if (g_sqlite.open_v2(LSPD_DB_PATH, &db, LSPD_SQLITE_OPEN_READONLY, NULL) != LSPD_SQLITE_OK || !db) {
    if (db) g_sqlite.close_db(db);
    return NULL;
  }
  g_sqlite.busy_timeout(db, 50);

  struct scope_entry *new_slots = NULL;
  size_t new_cap = 0;
  size_t new_count = 0;
  bool used_legacy = false;

  bool ok = load_scope_rows(db, LSPD_SCOPE_SQL_V2, true, &new_slots, &new_cap, &new_count);
  if (!ok) {
    free_scope_slots(new_slots, new_cap);
    new_slots = NULL;
    new_cap = 0;
    new_count = 0;
    used_legacy = true;
    ok = load_scope_rows(db, LSPD_SCOPE_SQL_LEGACY, true, &new_slots, &new_cap, &new_count);
  }

  if (!ok) {
    struct timespec now;
    time_t now_sec = (clock_gettime(CLOCK_MONOTONIC, &now) == 0) ? now.tv_sec : 0;
    if (now_sec - g_last_warn_sec >= 30 || g_last_warn_sec == 0) {
      g_last_warn_sec = now_sec;
      LOGW("lsposed_scope: failed to query scope db: %s", g_sqlite.errmsg(db));
    }
    g_sqlite.close_db(db);
    free_scope_slots(new_slots, new_cap);
    return NULL;
  }

  /* Also whitelist enabled LSPosed module packages so module processes remain injected. */
  const char *mod_sql = used_legacy ? LSPD_MODULES_SQL_LEGACY : LSPD_MODULES_SQL_V2;
  load_scope_rows(db, mod_sql, false, &new_slots, &new_cap, &new_count);

  g_sqlite.close_db(db);

  struct scope_table *t = (struct scope_table *)calloc(1, sizeof(*t));
  if (!t) {
    free_scope_slots(new_slots, new_cap);
    return NULL;
  }

  t->slots = new_slots;
  t->cap = new_cap;
  t->count = new_count;
  t->loaded = true;
  t->refcnt = 1u;
  g_last_db_sig = db_sig;
  g_last_wal_sig = wal_sig;
  *changed_out = true;
  LOGI("lsposed_scope: loaded %zu active entries (schema=%s)",
       new_count, used_legacy ? "legacy" : "v2");
  return t;
}

static void bg_refresh_once(void) {
  bool scope_changed = false;
  bool pkg_changed = false;

  struct scope_table *new_scope = build_scope_table_if_changed(&scope_changed);
  struct pkg_table *new_pkg = build_pkg_table_if_changed(&pkg_changed);

  if (!scope_changed && !pkg_changed) {
    return;
  }

  struct lsposed_snapshot *cur = snapshot_acquire();
  struct lsposed_snapshot *next = (struct lsposed_snapshot *)calloc(1, sizeof(*next));
  if (!next) {
    scope_table_release(new_scope);
    pkg_table_release(new_pkg);
    snapshot_release(cur);
    return;
  }

  if (scope_changed) {
    next->scope = new_scope;
  } else if (cur && cur->scope) {
    scope_table_retain(cur->scope);
    next->scope = cur->scope;
  }

  if (pkg_changed) {
    next->pkg = new_pkg;
  } else if (cur && cur->pkg) {
    pkg_table_retain(cur->pkg);
    next->pkg = cur->pkg;
  }

  next->refcnt = 1u;
  next->generation = g_next_gen++;

  snapshot_publish(next);
  snapshot_release(cur);
}

static bool drain_inotify(int ifd, int *wd_lspd, int *wd_sys, int *wd_mod_scope,
                          bool *lspd_dirty, bool *mod_scope_dirty) {
  char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
  bool relevant = false;

  for (;;) {
    ssize_t n = read(ifd, buf, sizeof(buf));
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      break;
    }

    const char *p = buf;
    const char *end = buf + n;
    while ((size_t)(end - p) >= sizeof(struct inotify_event)) {
      const struct inotify_event *ev = (const struct inotify_event *)p;
      size_t remain = (size_t)(end - (p + sizeof(*ev)));
      if ((size_t)ev->len > remain) break;

      if ((ev->mask & IN_Q_OVERFLOW) != 0u) {
        *lspd_dirty = true;
        *mod_scope_dirty = true;
        relevant = true;
      } else if (ev->len > 0u) {
        if (*wd_lspd >= 0 && ev->wd == *wd_lspd) {
          if (strncmp(ev->name, "modules_config.db", 17) == 0) {
            *lspd_dirty = true;
            relevant = true;
          }
        } else if (*wd_sys >= 0 && ev->wd == *wd_sys) {
          if (strncmp(ev->name, "packages.list", 13) == 0) {
            *lspd_dirty = true;
            relevant = true;
          }
        } else if (*wd_mod_scope >= 0 && ev->wd == *wd_mod_scope) {
          if (strcmp(ev->name, MODULE_SCOPE_CONF_NAME) == 0) {
            *mod_scope_dirty = true;
            relevant = true;
          }
        }
      }
      if ((ev->mask & (IN_IGNORED | IN_DELETE_SELF | IN_MOVE_SELF)) != 0u) {
        if (*wd_lspd >= 0 && ev->wd == *wd_lspd) {
          *wd_lspd = -1;
          *lspd_dirty = true;
        }
        if (*wd_sys >= 0 && ev->wd == *wd_sys) {
          *wd_sys = -1;
          *lspd_dirty = true;
        }
        if (*wd_mod_scope >= 0 && ev->wd == *wd_mod_scope) {
          *wd_mod_scope = -1;
          *mod_scope_dirty = true;
        }
        relevant = true;
      }
      p += sizeof(*ev) + (size_t)ev->len;
    }
  }

  return relevant;
}

static void *bg_refresh_thread(void *arg) {
  (void)arg;

  int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
  int wd_lspd = -1;
  int wd_sys = -1;
  int wd_mod_scope = -1;
  const uint32_t lspd_mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF;
  const uint32_t mod_mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_CREATE |
                            IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF;

  if (ifd >= 0) {
    wd_lspd = inotify_add_watch(ifd, LSPD_CONFIG_DIR, lspd_mask);
    wd_sys = inotify_add_watch(ifd, SYSTEM_DIR, lspd_mask);
    wd_mod_scope = inotify_add_watch(ifd, MODULE_SCOPE_DIR, mod_mask);
  }

  /* Initial load / warmup after watch registration so early edits aren't missed. */
  bg_refresh_once();
  module_scope_refresh_once();

  pthread_mutex_lock(&g_warmup_lock);
  g_warmup_done = true;
  pthread_cond_broadcast(&g_warmup_cond);
  pthread_mutex_unlock(&g_warmup_lock);

  bool pending_refresh = false;
  bool lspd_dirty = false;
  bool mod_scope_dirty = false;
  while (!__atomic_load_n(&g_bg_stop, __ATOMIC_ACQUIRE)) {
    struct pollfd pfds[2];
    nfds_t nfds = 0;
    int wake_idx = -1;
    int inotify_idx = -1;

    if (g_wake_pipe[0] >= 0) {
      wake_idx = (int)nfds;
      pfds[nfds].fd = g_wake_pipe[0];
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      nfds++;
    }
    if (ifd >= 0) {
      inotify_idx = (int)nfds;
      pfds[nfds].fd = ifd;
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      nfds++;
    }

    int timeout_ms = pending_refresh ? LSPD_DEBOUNCE_MS : LSPD_FALLBACK_INTERVAL_MS;
    int rc = poll(pfds, nfds, timeout_ms);
    if (rc < 0) {
      if (errno == EINTR) continue;
      break;
    }

    if (wake_idx >= 0 && (pfds[wake_idx].revents & POLLIN) != 0) {
      char drain[64];
      (void)read(g_wake_pipe[0], drain, sizeof(drain));
      if (__atomic_load_n(&g_bg_stop, __ATOMIC_ACQUIRE)) break;
    }

    if (inotify_idx >= 0 && (pfds[inotify_idx].revents & POLLIN) != 0) {
      if (drain_inotify(ifd, &wd_lspd, &wd_sys, &wd_mod_scope, &lspd_dirty, &mod_scope_dirty)) {
        pending_refresh = true;
      }
      continue;
    }

    /* Timeout reached: either debounce expired or 30s fallback check */
    if (ifd >= 0) {
      if (wd_lspd < 0) wd_lspd = inotify_add_watch(ifd, LSPD_CONFIG_DIR, lspd_mask);
      if (wd_sys < 0) wd_sys = inotify_add_watch(ifd, SYSTEM_DIR, lspd_mask);
      if (wd_mod_scope < 0) wd_mod_scope = inotify_add_watch(ifd, MODULE_SCOPE_DIR, mod_mask);
    }

    bool do_lspd = !pending_refresh || lspd_dirty;
    bool do_mod_scope = !pending_refresh || mod_scope_dirty;
    pending_refresh = false;
    lspd_dirty = false;
    mod_scope_dirty = false;

    if (do_lspd) bg_refresh_once();
    if (do_mod_scope) module_scope_refresh_once();
  }

  if (ifd >= 0) close(ifd);
  return NULL;
}

void lsposed_scope_start(void) {
  if (g_bg_started) return;

  if (pipe2(g_wake_pipe, O_NONBLOCK | O_CLOEXEC) == -1) {
    g_wake_pipe[0] = -1;
    g_wake_pipe[1] = -1;
  }

  pthread_once(&g_warmup_init_once, warmup_cond_init);
  __atomic_store_n(&g_bg_stop, false, __ATOMIC_RELEASE);
  pthread_mutex_lock(&g_warmup_lock);
  g_warmup_done = false;
  pthread_mutex_unlock(&g_warmup_lock);

  if (pthread_create(&g_bg_thread, NULL, bg_refresh_thread, NULL) != 0) {
    LOGW("lsposed_scope: failed to start background refresh thread");
    if (g_wake_pipe[0] >= 0) close(g_wake_pipe[0]);
    if (g_wake_pipe[1] >= 0) close(g_wake_pipe[1]);
    g_wake_pipe[0] = -1;
    g_wake_pipe[1] = -1;
    return;
  }
  g_bg_started = true;

  /* Brief warmup wait so early processes avoid cold-start parsing. */
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    long nsec = ts.tv_nsec + (long)LSPD_WARMUP_WAIT_MS * 1000000L;
    ts.tv_sec += nsec / 1000000000L;
    ts.tv_nsec = nsec % 1000000000L;
    pthread_mutex_lock(&g_warmup_lock);
    while (!g_warmup_done) {
      if (pthread_cond_timedwait(&g_warmup_cond, &g_warmup_lock, &ts) == ETIMEDOUT) {
        break;
      }
    }
    pthread_mutex_unlock(&g_warmup_lock);
  }
}

void lsposed_scope_stop(void) {
  if (g_bg_started) {
    __atomic_store_n(&g_bg_stop, true, __ATOMIC_RELEASE);
    if (g_wake_pipe[1] >= 0) {
      char b = 1;
      (void)write(g_wake_pipe[1], &b, 1);
    }
    pthread_join(g_bg_thread, NULL);
    g_bg_started = false;
  }

  if (g_wake_pipe[0] >= 0) {
    close(g_wake_pipe[0]);
    g_wake_pipe[0] = -1;
  }
  if (g_wake_pipe[1] >= 0) {
    close(g_wake_pipe[1]);
    g_wake_pipe[1] = -1;
  }

  snapshot_publish(NULL);
  module_scope_clear();
}

static bool is_pkg_allowed(const struct scope_table *scope, const char *pkg, size_t pkg_len, uint32_t user_id) {
  if (pkg_len == (sizeof(LSPD_MANAGER_PKG) - 1u) &&
      memcmp(pkg, LSPD_MANAGER_PKG, pkg_len) == 0) {
    return true;
  }
  if (table_contains(scope, pkg, pkg_len, LSPD_ANY_USER)) {
    return true;
  }
  return table_contains(scope, pkg, pkg_len, user_id);
}

bool lsposed_should_skip_process(uint32_t uid, const char *process) {
  if (!process || process[0] == '\0') return false;

  uint32_t app_id = uid % LSPD_UID_STRIDE;
  if (app_id < 10000u || app_id >= 20000u) return false;

  const char *colon = strchr(process, ':');
  size_t prefix_len = colon ? (size_t)(colon - process) : strlen(process);
  if (prefix_len == 0) return false;

  struct lsposed_snapshot *snap = snapshot_acquire();
  if (!snap || !snap->scope || !snap->scope->loaded) {
    snapshot_release(snap);
    return false;
  }

  uint32_t user_id = uid / LSPD_UID_STRIDE;
  bool skip = false;

  const struct pkg_table *pkg = snap->pkg;
  if (!pkg || !pkg->loaded || !pkg->buckets || pkg->bucket_count == 0) {
    /* Fall back to exact process prefix when packages.list is unavailable. */
    skip = !is_pkg_allowed(snap->scope, process, prefix_len, user_id);
    snapshot_release(snap);
    return skip;
  }

  size_t bidx = (size_t)app_id & (pkg->bucket_count - 1u);
  size_t pkg_count = 0;
  bool any_allowed = false;
  bool exact_matched = false;

  for (const struct pkg_node *node = pkg->buckets[bidx]; node; node = node->next) {
    if (node->app_id != app_id) continue;

    /* Exact match on process prefix avoids leaking scope across shared-UID packages. */
    if (node->len == prefix_len && memcmp(node->pkg, process, prefix_len) == 0) {
      skip = !is_pkg_allowed(snap->scope, node->pkg, node->len, user_id);
      exact_matched = true;
      break;
    }

    pkg_count++;
    if (!any_allowed && is_pkg_allowed(snap->scope, node->pkg, node->len, user_id)) {
      any_allowed = true;
    }
  }

  if (!exact_matched) {
    /* Custom android:process name without a matching package prefix:
     * - Single-package UID: exact decision for that package.
     * - Shared UID: ambiguous, so skip only if none of its packages are allowed. */
    if (pkg_count > 0u) {
      skip = !any_allowed;
    } else {
      /* app_id not found in packages.list: fail open. */
      skip = false;
    }
  }

  snapshot_release(snap);
  return skip;
}
