#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "constants.h"
#include "module_scope.h"
#include "utils.h"

#define RZ_MODULE_SCOPE_DIR "/data/adb/modules/rezygisk"
#define RZ_MODULE_SCOPE_CONF RZ_MODULE_SCOPE_DIR "/module_scope.conf"
#define MODULE_SCOPE_LSPOSED_ID "zygisk_lsposed"

struct module_scope_token {
  size_t offset;
  size_t len;
  bool is_prefix;
};

struct module_scope_entry {
  char *mod_id;
  size_t mod_id_len;
  char *scope_pkgs;
  struct module_scope_token *tokens;
  size_t token_count;
  bool match_all;
  bool match_server;
};

struct module_scope_snapshot {
  uint32_t refcount;
  size_t count;
  struct module_scope_entry *entries;
};

struct module_scope_file_sig {
  bool exists;
  uint64_t dev;
  uint64_t ino;
  int64_t size;
  struct timespec mtim;
};

static pthread_rwlock_t g_snap_lock = PTHREAD_RWLOCK_INITIALIZER;
static struct module_scope_snapshot *g_snapshot = NULL;
static bool g_has_rules = false;

static struct module_scope_file_sig g_last_sig;
static bool g_sig_initialized = false;

static void sig_from_stat(const struct stat *st, struct module_scope_file_sig *out) {
  out->exists = true;
  out->dev = (uint64_t)st->st_dev;
  out->ino = (uint64_t)st->st_ino;
  out->size = (int64_t)st->st_size;
  out->mtim = st->st_mtim;
}

static void sig_clear(struct module_scope_file_sig *out) {
  memset(out, 0, sizeof(*out));
  out->exists = false;
}

enum file_sig_state {
  SIG_OK = 0,
  SIG_ABSENT = 1,
  SIG_ERROR = 2
};

static enum file_sig_state read_file_sig(const char *path, struct module_scope_file_sig *out) {
  struct stat st;
  if (stat(path, &st) != 0) {
    sig_clear(out);
    if (errno == ENOENT) {
      return SIG_ABSENT;
    }
    return SIG_ERROR;
  }
  sig_from_stat(&st, out);
  return SIG_OK;
}

static bool sig_equal(const struct module_scope_file_sig *a,
                      const struct module_scope_file_sig *b) {
  if (a->exists != b->exists) return false;
  if (!a->exists) return true;
  return a->dev == b->dev &&
         a->ino == b->ino &&
         a->size == b->size &&
         a->mtim.tv_sec == b->mtim.tv_sec &&
         a->mtim.tv_nsec == b->mtim.tv_nsec;
}

static void free_entries(struct module_scope_entry *entries, size_t count) {
  if (!entries) return;
  for (size_t i = 0; i < count; i++) {
    free(entries[i].mod_id);
    free(entries[i].scope_pkgs);
    free(entries[i].tokens);
  }
  free(entries);
}

static void snapshot_retain(struct module_scope_snapshot *s) {
  if (s) __atomic_add_fetch(&s->refcount, 1u, __ATOMIC_RELAXED);
}

static void snapshot_release(struct module_scope_snapshot *s) {
  if (!s) return;
  if (__atomic_sub_fetch(&s->refcount, 1u, __ATOMIC_ACQ_REL) == 0u) {
    free_entries(s->entries, s->count);
    free(s);
  }
}

static struct module_scope_snapshot *snapshot_acquire(void) {
  pthread_rwlock_rdlock(&g_snap_lock);
  struct module_scope_snapshot *s = g_snapshot;
  if (s) snapshot_retain(s);
  pthread_rwlock_unlock(&g_snap_lock);
  return s;
}

static void snapshot_publish(struct module_scope_snapshot *next) {
  bool has_rules = (next != NULL && next->count > 0u);
  struct module_scope_snapshot *old = NULL;
  pthread_rwlock_wrlock(&g_snap_lock);
  old = g_snapshot;
  g_snapshot = next;
  __atomic_store_n(&g_has_rules, has_rules, __ATOMIC_RELEASE);
  pthread_rwlock_unlock(&g_snap_lock);
  snapshot_release(old);
}

static bool is_lsposed_mod(const char *mod_id, size_t mod_len) {
  const size_t lsposed_len = sizeof(MODULE_SCOPE_LSPOSED_ID) - 1u;
  return mod_len == lsposed_len &&
         memcmp(mod_id, MODULE_SCOPE_LSPOSED_ID, lsposed_len) == 0;
}

static const struct module_scope_entry *find_entry(
    const struct module_scope_snapshot *snap,
    const char *mod_id,
    size_t mod_len) {
  if (!snap || snap->count == 0u || !snap->entries) return NULL;
  for (size_t i = 0; i < snap->count; i++) {
    const struct module_scope_entry *e = &snap->entries[i];
    if (e->mod_id_len == mod_len && memcmp(e->mod_id, mod_id, mod_len) == 0) {
      return e;
    }
  }
  return NULL;
}

static bool build_entry_tokens(struct module_scope_entry *e) {
  e->tokens = NULL;
  e->token_count = 0u;
  e->match_all = false;
  e->match_server = false;

  if (!e->scope_pkgs || e->scope_pkgs[0] == '\0') {
    e->match_all = true;
    e->match_server = true;
    return true;
  }

  size_t cap = 0u;
  const char *base = e->scope_pkgs;
  const char *p = base;
  while (*p) {
    while (*p == ' ' || *p == '\t' || *p == ',') p++;
    if (!*p) break;

    const char *start = p;
    while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
    size_t len = (size_t)(p - start);
    if (len == 0u) continue;

    if (len == 1u && start[0] == '*') {
      e->match_all = true;
      e->match_server = true;
      free(e->tokens);
      e->tokens = NULL;
      e->token_count = 0u;
      return true;
    }

    if ((len == 13u && memcmp(start, "system_server", 13u) == 0) ||
        (len == 7u && memcmp(start, "android", 7u) == 0)) {
      e->match_server = true;
    }

    bool is_prefix = (start[len - 1u] == '*');
    size_t tok_len = is_prefix ? (len - 1u) : len;

    if (e->token_count == cap) {
      size_t new_cap = cap ? (cap * 2u) : 4u;
      struct module_scope_token *nt =
          (struct module_scope_token *)realloc(e->tokens, new_cap * sizeof(*nt));
      if (!nt) {
        free(e->tokens);
        e->tokens = NULL;
        e->token_count = 0u;
        return false;
      }
      e->tokens = nt;
      cap = new_cap;
    }

    e->tokens[e->token_count].offset = (size_t)(start - base);
    e->tokens[e->token_count].len = tok_len;
    e->tokens[e->token_count].is_prefix = is_prefix;
    e->token_count++;
  }
  return true;
}

static bool entry_matches_process(const struct module_scope_entry *e,
                                  const char *process,
                                  size_t process_len,
                                  bool is_server) {
  if (is_server) return e->match_server;
  if (e->match_all) return true;
  if (!process || process_len == 0u) return false;

  const char *base = e->scope_pkgs;
  for (size_t i = 0; i < e->token_count; i++) {
    const struct module_scope_token *tok = &e->tokens[i];
    if (process_len < tok->len) continue;
    if (tok->is_prefix) {
      if (tok->len == 0u || memcmp(process, base + tok->offset, tok->len) == 0) {
        return true;
      }
      continue;
    }
    /* Exact package match OR sub-process match (<pkg>:<suffix>). */
    if ((process_len == tok->len || process[tok->len] == ':') &&
        memcmp(process, base + tok->offset, tok->len) == 0) {
      return true;
    }
  }
  return false;
}

static struct module_scope_snapshot *parse_config_file(FILE *fp, bool *out_ok) {
  *out_ok = false;

  struct module_scope_entry *entries = NULL;
  size_t count = 0u;
  size_t cap = 0u;

  char *line = NULL;
  size_t line_cap = 0u;
  bool parse_ok = true;
  errno = 0;
  while (getline(&line, &line_cap, fp) != -1) {
    char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '\0' || *p == '\n' || *p == '\r' || *p == '#' || *p == ';') {
      errno = 0;
      continue;
    }

    char *eq = strchr(p, '=');
    if (!eq) {
      errno = 0;
      continue;
    }

    char *key_end = eq;
    while (key_end > p && (key_end[-1] == ' ' || key_end[-1] == '\t')) {
      key_end--;
    }
    size_t key_len = (size_t)(key_end - p);
    if (key_len == 0u) {
      errno = 0;
      continue;
    }

    char *val = eq + 1;
    while (*val == ' ' || *val == '\t') val++;
    size_t vlen = strlen(val);
    while (vlen > 0u && (val[vlen - 1u] == '\n' || val[vlen - 1u] == '\r' ||
                         val[vlen - 1u] == ' ' || val[vlen - 1u] == '\t')) {
      val[--vlen] = '\0';
    }
    if (vlen == 0u) {
      errno = 0;
      continue;
    }

    bool merged = false;
    for (size_t j = 0; j < count; j++) {
      struct module_scope_entry *e = &entries[j];
      if (e->mod_id_len == key_len && memcmp(e->mod_id, p, key_len) == 0) {
        size_t old_len = e->scope_pkgs ? strlen(e->scope_pkgs) : 0u;
        if (old_len == 0u) {
          char *dup = strdup(val);
          if (!dup) {
            parse_ok = false;
            break;
          }
          free(e->scope_pkgs);
          e->scope_pkgs = dup;
        } else if (old_len <= SIZE_MAX - vlen - 2u) {
          char *combined = (char *)malloc(old_len + 1u + vlen + 1u);
          if (!combined) {
            parse_ok = false;
            break;
          }
          memcpy(combined, e->scope_pkgs, old_len);
          combined[old_len] = ',';
          memcpy(combined + old_len + 1u, val, vlen + 1u);
          free(e->scope_pkgs);
          e->scope_pkgs = combined;
        } else {
          parse_ok = false;
          break;
        }
        merged = true;
        break;
      }
    }
    if (!parse_ok) break;
    if (merged) {
      errno = 0;
      continue;
    }

    if (count == cap) {
      size_t new_cap = cap ? (cap * 2u) : 8u;
      struct module_scope_entry *ne = NULL;
      if (new_cap > cap && new_cap <= SIZE_MAX / sizeof(*ne)) {
        ne = (struct module_scope_entry *)realloc(entries, new_cap * sizeof(*ne));
      }
      if (!ne && cap < (SIZE_MAX / sizeof(*ne)) - 1u) {
        new_cap = cap + 1u;
        ne = (struct module_scope_entry *)realloc(entries, new_cap * sizeof(*ne));
      }
      if (!ne) {
        parse_ok = false;
        break;
      }
      entries = ne;
      cap = new_cap;
    }

    char *mod_id = strndup(p, key_len);
    char *scope_pkgs = strdup(val);
    if (!mod_id || !scope_pkgs) {
      free(mod_id);
      free(scope_pkgs);
      parse_ok = false;
      break;
    }
    memset(&entries[count], 0, sizeof(entries[count]));
    entries[count].mod_id = mod_id;
    entries[count].mod_id_len = key_len;
    entries[count].scope_pkgs = scope_pkgs;
    count++;
    errno = 0;
  }

  if (ferror(fp) || !feof(fp)) {
    parse_ok = false;
  }

  free(line);

  if (!parse_ok) {
    free_entries(entries, count);
    return NULL;
  }

  if (count == 0u) {
    free_entries(entries, count);
    *out_ok = true;
    return NULL;
  }

  for (size_t i = 0; i < count; i++) {
    if (!build_entry_tokens(&entries[i])) {
      free_entries(entries, count);
      return NULL;
    }
  }

  struct module_scope_snapshot *snap =
      (struct module_scope_snapshot *)calloc(1, sizeof(*snap));
  if (!snap) {
    free_entries(entries, count);
    return NULL;
  }
  snap->refcount = 1u;
  snap->entries = entries;
  snap->count = count;
  *out_ok = true;
  return snap;
}

void module_scope_refresh_once(void) {
  static bool err_warned = false;
  struct module_scope_file_sig cur_sig;
  enum file_sig_state st_state = read_file_sig(RZ_MODULE_SCOPE_CONF, &cur_sig);

  if (st_state == SIG_ERROR) {
    if (!err_warned) {
      err_warned = true;
      LOGW("module_scope: stat failed (errno=%d); keeping previous snapshot", errno);
    }
    return;
  }

  if (g_sig_initialized && sig_equal(&cur_sig, &g_last_sig)) {
    return;
  }

  if (st_state == SIG_ABSENT) {
    /* If the parent directory itself is missing/unreadable (e.g. deleted and
       being recreated), preserve the last valid snapshot until it stabilizes. */
    if (g_sig_initialized && g_last_sig.exists) {
      struct stat dir_st;
      if (stat(RZ_MODULE_SCOPE_DIR, &dir_st) != 0) {
        if (!err_warned) {
          err_warned = true;
          LOGW("module_scope: config dir unavailable (errno=%d); keeping previous snapshot", errno);
        }
        return;
      }
    }
    err_warned = false;
    snapshot_publish(NULL);
    g_last_sig = cur_sig;
    g_sig_initialized = true;
    LOGI("module_scope: config absent, fail-open (0 rules)");
    return;
  }

  FILE *fp = fopen(RZ_MODULE_SCOPE_CONF, "r");
  if (!fp) {
    /* Even ENOENT here is a stat->fopen TOCTOU race (file vanished mid-replace):
       preserve the last valid snapshot and retry on the next event/poll. */
    if (!err_warned) {
      err_warned = true;
      LOGW("module_scope: fopen failed (errno=%d); keeping previous snapshot", errno);
    }
    return;
  }

  struct stat fst;
  struct module_scope_file_sig opened_sig;
  if (fstat(fileno(fp), &fst) == 0) {
    sig_from_stat(&fst, &opened_sig);
  } else {
    fclose(fp);
    if (!err_warned) {
      err_warned = true;
      LOGW("module_scope: fstat failed (errno=%d); keeping previous snapshot", errno);
    }
    return;
  }

  bool parse_ok = false;
  struct module_scope_snapshot *next = parse_config_file(fp, &parse_ok);
  fclose(fp);

  if (!parse_ok) {
    if (!err_warned) {
      err_warned = true;
      LOGW("module_scope: parse/alloc failed; keeping previous snapshot");
    }
    return;
  }

  err_warned = false;
  size_t loaded_count = next ? next->count : 0u;
  snapshot_publish(next);
  g_last_sig = opened_sig;
  g_sig_initialized = true;
  LOGI("module_scope: loaded %zu rule(s)", loaded_count);
}

void module_scope_clear(void) {
  snapshot_publish(NULL);
  g_sig_initialized = false;
  sig_clear(&g_last_sig);
}

bool module_scope_has_rules(void) {
  return __atomic_load_n(&g_has_rules, __ATOMIC_ACQUIRE);
}

uint8_t module_scope_get_startup_flags(const char *mod_id) {
  if (!mod_id || mod_id[0] == '\0' || !module_scope_has_rules()) {
    return 0u;
  }

  size_t mod_len = strlen(mod_id);
  if (is_lsposed_mod(mod_id, mod_len)) {
    return 0u;
  }

  struct module_scope_snapshot *snap = snapshot_acquire();
  uint8_t flags = 0u;
  if (snap) {
    const struct module_scope_entry *e = find_entry(snap, mod_id, mod_len);
    if (e) {
      flags |= RZ_MOD_FLAG_HAS_SCOPE;
      if (!e->match_server) {
        flags |= RZ_MOD_FLAG_SKIP_SERVER;
      }
    }
  }
  snapshot_release(snap);
  return flags;
}

uint64_t module_scope_compute_skip_mask(const char *const *mod_names,
                                        size_t mod_count,
                                        const char *process,
                                        bool is_server) {
  if (!mod_names || mod_count == 0u || !module_scope_has_rules()) {
    return 0ULL;
  }

  struct module_scope_snapshot *snap = snapshot_acquire();
  if (!snap || snap->count == 0u) {
    snapshot_release(snap);
    return 0ULL;
  }

  size_t process_len = (process && !is_server) ? strlen(process) : 0u;
  uint64_t skip_mask = 0ULL;
  size_t limit = (mod_count < 64u) ? mod_count : 64u;
  for (size_t i = 0; i < limit; i++) {
    const char *mod_id = mod_names[i];
    if (!mod_id || mod_id[0] == '\0') continue;

    size_t mod_len = strlen(mod_id);
    if (is_lsposed_mod(mod_id, mod_len)) continue;

    const struct module_scope_entry *e = find_entry(snap, mod_id, mod_len);
    if (e && !entry_matches_process(e, process, process_len, is_server)) {
      skip_mask |= (1ULL << (unsigned int)i);
    }
  }

  snapshot_release(snap);
  return skip_mask;
}
