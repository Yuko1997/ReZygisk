#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "atexit_isolate.h"
#include "logging.h"

#define RZ_ATEXIT_INIT_CAP 64
#define RZ_ATEXIT_MAX_CAP 8192
#define RZ_ATEXIT_REHOME_MAX_ROUNDS 8

struct rz_atexit_entry {
  void (*fn)(void *);
  void *arg;
  void *dso;
};

#ifdef RZ_ATEXIT_HOST_TEST
int rz_test_real_cxa_atexit(void (*fn)(void *), void *arg, void *dso);
void rz_test_real_cxa_finalize(void *dso);
int rz_test_real_cxa_thread_atexit_impl(void (*fn)(void *), void *arg, void *dso);
void *rz_test_realloc(void *ptr, size_t size);
#define real_cxa_atexit(fn, arg, dso) rz_test_real_cxa_atexit((fn), (arg), (dso))
#define real_cxa_finalize(dso) rz_test_real_cxa_finalize((dso))
#define real_cxa_thread_atexit_impl(fn, arg, dso) rz_test_real_cxa_thread_atexit_impl((fn), (arg), (dso))
#define atexit_realloc(ptr, sz) rz_test_realloc((ptr), (sz))
#else
extern int __cxa_atexit(void (*fn)(void *), void *arg, void *dso);
extern void __cxa_finalize(void *dso);
extern int __cxa_thread_atexit_impl(void (*fn)(void *), void *arg, void *dso) __attribute__((weak));
#define real_cxa_atexit(fn, arg, dso) __cxa_atexit((fn), (arg), (dso))
#define real_cxa_finalize(dso) __cxa_finalize((dso))
#define real_cxa_thread_atexit_impl(fn, arg, dso) \
  (__cxa_thread_atexit_impl ? __cxa_thread_atexit_impl((fn), (arg), (dso)) : -1)
#define atexit_realloc(ptr, sz) realloc((ptr), (sz))
#endif

struct rz_thread_dtor_entry {
  uintptr_t fn;
  size_t refs;
};

struct rz_thread_dtor_node {
  void (*fn)(void *);
  void *arg;
  bool tracked;
};

static bool g_atexit_requires_resident = false;

static struct rz_atexit_entry *g_entries = NULL;
static size_t g_count = 0;
static size_t g_capacity = 0;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t g_atomic_count = 0;

static struct rz_thread_dtor_entry *g_thread_dtor_fns = NULL;
static size_t g_thread_dtor_count = 0;
static size_t g_thread_dtor_capacity = 0;
static size_t g_thread_dtor_atomic_count = 0;
static size_t g_thread_dtor_live_total = 0;
static size_t g_thread_dtor_atomic_live_total = 0;
static bool g_thread_dtor_overflow = false;

static int g_warned_cap = 0;
static int g_warned_oom = 0;
static int g_warned_rehome_rounds = 0;
static int g_warned_rehome_fail = 0;

static inline void rz_atexit_zero_slots(struct rz_atexit_entry *entries, size_t count) {
  if (!entries || count == 0) return;

  memset(entries, 0, count * sizeof(*entries));
  __asm__ volatile("" : : "r"(entries) : "memory");
}

static inline bool addr_in_range(uintptr_t addr, uintptr_t lo, size_t size) {
  return addr >= lo && (addr - lo) < size;
}

static void remove_entry_at_locked(size_t idx, struct rz_atexit_entry *out) {
  *out = g_entries[idx];
  size_t tail = g_count - 1 - idx;
  if (tail > 0) {
    memmove(&g_entries[idx], &g_entries[idx + 1], tail * sizeof(*g_entries));
  }
  g_count--;
  rz_atexit_zero_slots(&g_entries[g_count], 1);
  __atomic_store_n(&g_atomic_count, g_count, __ATOMIC_RELEASE);
}

int rz_cxa_atexit(void (*fn)(void *), void *arg, void *dso) {
  if (!fn) return -1;

  pthread_mutex_lock(&g_lock);

  if (g_count >= g_capacity) {
    if (g_capacity >= RZ_ATEXIT_MAX_CAP) {
      pthread_mutex_unlock(&g_lock);
      if (!__atomic_exchange_n(&g_warned_cap, 1, __ATOMIC_RELAXED)) {
        LOGW("atexit registry reached max capacity (%d), falling back to libc", RZ_ATEXIT_MAX_CAP);
      }
      return real_cxa_atexit(fn, arg, dso);
    }

    size_t new_cap = (g_capacity == 0) ? RZ_ATEXIT_INIT_CAP : g_capacity * 2;
    if (new_cap > RZ_ATEXIT_MAX_CAP) new_cap = RZ_ATEXIT_MAX_CAP;

    struct rz_atexit_entry *new_entries =
        (struct rz_atexit_entry *)atexit_realloc(g_entries, new_cap * sizeof(*new_entries));
    if (!new_entries) {
      pthread_mutex_unlock(&g_lock);
      if (!__atomic_exchange_n(&g_warned_oom, 1, __ATOMIC_RELAXED)) {
        LOGE("atexit registry realloc failed (cap=%zu), falling back to libc", new_cap);
      }
      return real_cxa_atexit(fn, arg, dso);
    }

    rz_atexit_zero_slots(new_entries + g_capacity, new_cap - g_capacity);
    g_entries = new_entries;
    g_capacity = new_cap;
  }

  g_entries[g_count].fn = fn;
  g_entries[g_count].arg = arg;
  g_entries[g_count].dso = dso;
  g_count++;
  __atomic_store_n(&g_atomic_count, g_count, __ATOMIC_RELEASE);

  pthread_mutex_unlock(&g_lock);
  return 0;
}

void rz_cxa_finalize(void *dso) {
  if (__atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) > 0) {
    for (;;) {
      struct rz_atexit_entry entry = { 0 };
      bool found = false;

      pthread_mutex_lock(&g_lock);
      for (size_t i = g_count; i > 0; i--) {
        size_t idx = i - 1;
        if (dso == NULL || g_entries[idx].dso == dso) {
          remove_entry_at_locked(idx, &entry);
          found = true;
          break;
        }
      }
      pthread_mutex_unlock(&g_lock);

      if (!found) break;
      entry.fn(entry.arg);
    }
  }

  real_cxa_finalize(dso);
}

static bool record_thread_dtor_fn(void (*fn)(void *)) {
  uintptr_t addr = (uintptr_t)fn;

  pthread_mutex_lock(&g_lock);
  for (size_t i = 0; i < g_thread_dtor_count; i++) {
    if (g_thread_dtor_fns[i].fn == addr) {
      g_thread_dtor_fns[i].refs++;
      g_thread_dtor_live_total++;
      __atomic_store_n(&g_thread_dtor_atomic_live_total, g_thread_dtor_live_total,
                       __ATOMIC_RELEASE);
      pthread_mutex_unlock(&g_lock);
      return true;
    }
  }
  if (g_thread_dtor_count >= g_thread_dtor_capacity) {
    if (g_thread_dtor_capacity >= RZ_ATEXIT_MAX_CAP) {
      __atomic_store_n(&g_thread_dtor_overflow, true, __ATOMIC_RELEASE);
      pthread_mutex_unlock(&g_lock);
      return false;
    }
    size_t new_cap = (g_thread_dtor_capacity == 0) ? 16 : g_thread_dtor_capacity * 2;
    if (new_cap > RZ_ATEXIT_MAX_CAP) new_cap = RZ_ATEXIT_MAX_CAP;
    struct rz_thread_dtor_entry *next =
        (struct rz_thread_dtor_entry *)atexit_realloc(g_thread_dtor_fns,
                                                      new_cap * sizeof(*next));
    if (!next) {
      __atomic_store_n(&g_thread_dtor_overflow, true, __ATOMIC_RELEASE);
      pthread_mutex_unlock(&g_lock);
      return false;
    }
    g_thread_dtor_fns = next;
    g_thread_dtor_capacity = new_cap;
  }
  g_thread_dtor_fns[g_thread_dtor_count].fn = addr;
  g_thread_dtor_fns[g_thread_dtor_count].refs = 1;
  g_thread_dtor_count++;
  g_thread_dtor_live_total++;
  __atomic_store_n(&g_thread_dtor_atomic_count, g_thread_dtor_count, __ATOMIC_RELEASE);
  __atomic_store_n(&g_thread_dtor_atomic_live_total, g_thread_dtor_live_total,
                   __ATOMIC_RELEASE);
  pthread_mutex_unlock(&g_lock);
  return true;
}

static void release_thread_dtor_fn(uintptr_t addr) {
  pthread_mutex_lock(&g_lock);
  for (size_t i = 0; i < g_thread_dtor_count; i++) {
    if (g_thread_dtor_fns[i].fn == addr) {
      if (g_thread_dtor_fns[i].refs > 0) g_thread_dtor_fns[i].refs--;
      if (g_thread_dtor_live_total > 0) g_thread_dtor_live_total--;
      if (g_thread_dtor_fns[i].refs == 0) {
        size_t last = g_thread_dtor_count - 1;
        if (i != last) g_thread_dtor_fns[i] = g_thread_dtor_fns[last];
        g_thread_dtor_fns[last].fn = 0;
        g_thread_dtor_fns[last].refs = 0;
        g_thread_dtor_count = last;
        __atomic_store_n(&g_thread_dtor_atomic_count, g_thread_dtor_count,
                         __ATOMIC_RELEASE);
      }
      __atomic_store_n(&g_thread_dtor_atomic_live_total, g_thread_dtor_live_total,
                       __ATOMIC_RELEASE);
      break;
    }
  }
  pthread_mutex_unlock(&g_lock);
}

static void rz_thread_dtor_trampoline(void *opaque) {
  struct rz_thread_dtor_node *node = (struct rz_thread_dtor_node *)opaque;
  void (*fn)(void *) = node->fn;
  void *arg = node->arg;
  bool tracked = node->tracked;
  free(node);

  fn(arg);

  /* Decrement after fn(arg) returns so concurrent linker_destroy() cannot
     munmap the module while the destructor is still executing. */
  if (tracked) release_thread_dtor_fn((uintptr_t)fn);
}

int rz_cxa_thread_atexit(void (*fn)(void *), void *arg, void *dso) {
  (void)dso;
  if (!fn) return -1;

#ifndef RZ_ATEXIT_HOST_TEST
  if (!__cxa_thread_atexit_impl) return -1;
#endif

  /* Pass NULL dso_handle so bionic linker64 skips soinfo lookup/abort for
     csoloader-mapped modules that do not exist in the system linker list.
     Wrap the callback so the refcounted address is removed once the thread
     destructor finishes (or immediately if registration fails). */
  struct rz_thread_dtor_node *node = (struct rz_thread_dtor_node *)malloc(sizeof(*node));
  if (!node) return -1;
  node->fn = fn;
  node->arg = arg;
  node->tracked = record_thread_dtor_fn(fn);

  int rc = real_cxa_thread_atexit_impl(rz_thread_dtor_trampoline, node, NULL);
  if (rc != 0) {
    if (node->tracked) release_thread_dtor_fn((uintptr_t)fn);
    free(node);
    return rc;
  }
  return 0;
}

bool rz_atexit_range_has_atexit(void *base, size_t size) {
  if (!base || size == 0) return false;
  if (__atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) == 0) return false;

  uintptr_t lo = (uintptr_t)base;
  bool found = false;

  pthread_mutex_lock(&g_lock);
  for (size_t i = 0; i < g_count; i++) {
    if (addr_in_range((uintptr_t)g_entries[i].dso, lo, size) ||
        addr_in_range((uintptr_t)g_entries[i].fn, lo, size)) {
      found = true;
      break;
    }
  }
  pthread_mutex_unlock(&g_lock);
  return found;
}

bool rz_atexit_range_has_thread_dtor(void *base, size_t size) {
  if (!base || size == 0) return false;
  if (__atomic_load_n(&g_thread_dtor_overflow, __ATOMIC_ACQUIRE)) return true;
  if (__atomic_load_n(&g_thread_dtor_atomic_count, __ATOMIC_ACQUIRE) == 0) return false;

  uintptr_t lo = (uintptr_t)base;
  bool found = false;

  pthread_mutex_lock(&g_lock);
  for (size_t i = 0; i < g_thread_dtor_count; i++) {
    if (g_thread_dtor_fns[i].refs > 0 &&
        addr_in_range(g_thread_dtor_fns[i].fn, lo, size)) {
      found = true;
      break;
    }
  }
  pthread_mutex_unlock(&g_lock);
  return found;
}

bool rz_atexit_range_has_callback(void *base, size_t size) {
  return rz_atexit_range_has_thread_dtor(base, size) ||
         rz_atexit_range_has_atexit(base, size);
}

void csoloader_atexit_mark_resident(void) {
  __atomic_store_n(&g_atexit_requires_resident, true, __ATOMIC_RELEASE);
}

bool csoloader_atexit_requires_resident(void) {
  return __atomic_load_n(&g_atexit_requires_resident, __ATOMIC_ACQUIRE) ||
         __atomic_load_n(&g_thread_dtor_overflow, __ATOMIC_ACQUIRE) ||
         __atomic_load_n(&g_thread_dtor_atomic_live_total, __ATOMIC_ACQUIRE) > 0 ||
         __atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) > 0;
}

void rz_atexit_drop_range(void *base, size_t size) {
  if (!base || size == 0) return;
  if (__atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) == 0) return;

  uintptr_t lo = (uintptr_t)base;

  for (;;) {
    struct rz_atexit_entry entry = { 0 };
    bool found = false;

    pthread_mutex_lock(&g_lock);
    for (size_t i = g_count; i > 0; i--) {
      size_t idx = i - 1;
      if (addr_in_range((uintptr_t)g_entries[idx].dso, lo, size) ||
          addr_in_range((uintptr_t)g_entries[idx].fn, lo, size)) {
        remove_entry_at_locked(idx, &entry);
        found = true;
        break;
      }
    }
    pthread_mutex_unlock(&g_lock);

    if (!found) break;
    entry.fn(entry.arg);
  }
}

void csoloader_atexit_rehome(void) {
  if (__atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) == 0) return;

  for (int round = 0; round < RZ_ATEXIT_REHOME_MAX_ROUNDS; round++) {
    pthread_mutex_lock(&g_lock);
    if (g_count == 0) {
      pthread_mutex_unlock(&g_lock);
      return;
    }

    struct rz_atexit_entry *batch = g_entries;
    size_t count = g_count;
    size_t cap = g_capacity;

    g_entries = NULL;
    g_count = 0;
    g_capacity = 0;
    __atomic_store_n(&g_atomic_count, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_lock);

    for (size_t i = 0; i < count; i++) {
      if (real_cxa_atexit(batch[i].fn, batch[i].arg, batch[i].dso) != 0) {
        if (!__atomic_exchange_n(&g_warned_rehome_fail, 1, __ATOMIC_RELAXED)) {
          LOGW("Failed to rehome atexit callback %p to libc", (void *)(uintptr_t)batch[i].fn);
        }
      }
    }

    rz_atexit_zero_slots(batch, cap);
    free(batch);
  }

  if (__atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) != 0) {
    if (!__atomic_exchange_n(&g_warned_rehome_rounds, 1, __ATOMIC_RELAXED)) {
      LOGW("atexit rehome exceeded %d rounds with pending entries", RZ_ATEXIT_REHOME_MAX_ROUNDS);
    }
  }
}

void csoloader_atexit_deinit(void) {
  if (!g_entries && !g_thread_dtor_fns &&
      __atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) == 0 &&
      __atomic_load_n(&g_thread_dtor_atomic_count, __ATOMIC_ACQUIRE) == 0 &&
      !__atomic_load_n(&g_atexit_requires_resident, __ATOMIC_ACQUIRE) &&
      !__atomic_load_n(&g_thread_dtor_overflow, __ATOMIC_ACQUIRE))
    return;

  pthread_mutex_lock(&g_lock);
  struct rz_atexit_entry *entries = g_entries;
  size_t cap = g_capacity;
  g_entries = NULL;
  g_count = 0;
  g_capacity = 0;
  __atomic_store_n(&g_atomic_count, 0, __ATOMIC_RELEASE);

  struct rz_thread_dtor_entry *dtor_fns = g_thread_dtor_fns;
  g_thread_dtor_fns = NULL;
  g_thread_dtor_count = 0;
  g_thread_dtor_capacity = 0;
  g_thread_dtor_live_total = 0;
  __atomic_store_n(&g_thread_dtor_atomic_count, 0, __ATOMIC_RELEASE);
  __atomic_store_n(&g_thread_dtor_atomic_live_total, 0, __ATOMIC_RELEASE);
  __atomic_store_n(&g_thread_dtor_overflow, false, __ATOMIC_RELEASE);
  __atomic_store_n(&g_atexit_requires_resident, false, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&g_lock);

  if (entries) {
    rz_atexit_zero_slots(entries, cap);
    free(entries);
  }
  free(dtor_fns);
}
