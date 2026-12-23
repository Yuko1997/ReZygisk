#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RZ_ATEXIT_HOST_TEST 1

static int g_mock_real_atexit_calls = 0;
static int g_mock_real_atexit_ret = 0;
static int g_mock_real_finalize_calls = 0;
static void *g_mock_last_finalize_dso = (void *)(uintptr_t)0xdeadbeef;
static bool g_force_realloc_fail = false;

static int g_mock_thread_dtor_ret = 0;
static int g_mock_thread_dtor_calls = 0;

struct mock_atexit_record {
  void (*fn)(void *);
  void *arg;
  void *dso;
};

static struct mock_atexit_record g_mock_rehomed[128];
static size_t g_mock_rehomed_count = 0;
static struct mock_atexit_record g_mock_thread_dtors[128];
static size_t g_mock_thread_dtor_count = 0;

int rz_test_real_cxa_thread_atexit_impl(void (*fn)(void *), void *arg, void *dso) {
  g_mock_thread_dtor_calls++;
  assert(dso == NULL);
  if (g_mock_thread_dtor_ret != 0) return g_mock_thread_dtor_ret;
  assert(g_mock_thread_dtor_count < 128);
  g_mock_thread_dtors[g_mock_thread_dtor_count].fn = fn;
  g_mock_thread_dtors[g_mock_thread_dtor_count].arg = arg;
  g_mock_thread_dtors[g_mock_thread_dtor_count].dso = dso;
  g_mock_thread_dtor_count++;
  return 0;
}

int rz_test_real_cxa_atexit(void (*fn)(void *), void *arg, void *dso) {
  g_mock_real_atexit_calls++;
  if (g_mock_rehomed_count < 128) {
    g_mock_rehomed[g_mock_rehomed_count].fn = fn;
    g_mock_rehomed[g_mock_rehomed_count].arg = arg;
    g_mock_rehomed[g_mock_rehomed_count].dso = dso;
    g_mock_rehomed_count++;
  }
  return g_mock_real_atexit_ret;
}

void rz_test_real_cxa_finalize(void *dso) {
  g_mock_real_finalize_calls++;
  g_mock_last_finalize_dso = dso;
}

void *rz_test_realloc(void *ptr, size_t size) {
  if (g_force_realloc_fail) return NULL;
  return realloc(ptr, size);
}

#include "../src/external/csoloader/src/atexit_isolate.c"

static int g_exec_log[1024];
static size_t g_exec_count = 0;
static pthread_mutex_t g_exec_lock = PTHREAD_MUTEX_INITIALIZER;

static void reset_test_state(void) {
  csoloader_atexit_deinit();
  g_mock_real_atexit_calls = 0;
  g_mock_real_atexit_ret = 0;
  g_mock_real_finalize_calls = 0;
  g_mock_last_finalize_dso = (void *)(uintptr_t)0xdeadbeef;
  g_force_realloc_fail = false;
  g_mock_rehomed_count = 0;
  memset(g_mock_rehomed, 0, sizeof(g_mock_rehomed));
  g_mock_thread_dtor_ret = 0;
  g_mock_thread_dtor_calls = 0;
  g_mock_thread_dtor_count = 0;
  memset(g_mock_thread_dtors, 0, sizeof(g_mock_thread_dtors));
  g_exec_count = 0;
  memset(g_exec_log, 0, sizeof(g_exec_log));
}

static void record_cb(void *arg) {
  int val = (int)(intptr_t)arg;
  pthread_mutex_lock(&g_exec_lock);
  g_exec_log[g_exec_count++] = val;
  pthread_mutex_unlock(&g_exec_lock);
}

static void assert_unused_slots_zeroed(void) {
  for (size_t i = g_count; i < g_capacity; i++) {
    assert(g_entries[i].fn == NULL);
    assert(g_entries[i].arg == NULL);
    assert(g_entries[i].dso == NULL);
  }
}

static void test_zero_one_ten_reverse_order(void) {
  reset_test_state();
  int dso = 0;

  /* 0 entries */
  rz_cxa_finalize(&dso);
  assert(g_exec_count == 0);
  assert(g_mock_real_finalize_calls == 1);
  assert(g_mock_last_finalize_dso == &dso);

  /* 1 entry */
  assert(rz_cxa_atexit(NULL, NULL, &dso) == -1);
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)42, &dso) == 0);
  assert(__atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) == 1);
  rz_cxa_finalize(&dso);
  assert(g_exec_count == 1 && g_exec_log[0] == 42);
  assert(g_count == 0 && __atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) == 0);
  assert_unused_slots_zeroed();

  /* 10 entries */
  reset_test_state();
  for (int i = 0; i < 10; i++) {
    assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)i, &dso) == 0);
  }
  rz_cxa_finalize(&dso);
  assert(g_exec_count == 10);
  for (int i = 0; i < 10; i++) {
    assert(g_exec_log[i] == 9 - i);
  }
  assert(g_count == 0);
  assert_unused_slots_zeroed();
}

static void test_dso_matching_and_null_finalize(void) {
  reset_test_state();
  int dso_a = 1, dso_b = 2;

  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)1, &dso_a) == 0);
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)2, &dso_b) == 0);
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)3, &dso_a) == 0);
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)4, NULL) == 0);

  rz_cxa_finalize(&dso_a);
  assert(g_exec_count == 2);
  assert(g_exec_log[0] == 3 && g_exec_log[1] == 1);
  assert(g_count == 2);
  assert_unused_slots_zeroed();

  /* NULL finalize flushes remaining in reverse order */
  rz_cxa_finalize(NULL);
  assert(g_exec_count == 4);
  assert(g_exec_log[2] == 4 && g_exec_log[3] == 2);
  assert(g_count == 0);
  assert_unused_slots_zeroed();
}

static int g_reentrant_dso = 0;

static void cb_reregister_and_recurse(void *arg) {
  int step = (int)(intptr_t)arg;
  record_cb(arg);
  if (step == 2) {
    assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)99, &g_reentrant_dso) == 0);
  } else if (step == 99) {
    rz_cxa_finalize(&g_reentrant_dso);
  }
}

static void test_reentrant_register_and_finalize(void) {
  reset_test_state();

  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)1, &g_reentrant_dso) == 0);
  assert(rz_cxa_atexit(cb_reregister_and_recurse, (void *)(intptr_t)2, &g_reentrant_dso) == 0);

  rz_cxa_finalize(&g_reentrant_dso);
  /* 2 runs -> registers 99 -> 99 runs -> recursive finalize runs 1 -> outer loop finishes */
  assert(g_exec_count == 3);
  assert(g_exec_log[0] == 2);
  assert(g_exec_log[1] == 99);
  assert(g_exec_log[2] == 1);
  assert(g_count == 0);
}

static void test_rehome_order_and_empty_fastpath(void) {
  reset_test_state();
  int dso = 0;

  /* Empty fast path */
  csoloader_atexit_rehome();
  assert(g_mock_real_atexit_calls == 0);

  for (int i = 0; i < 5; i++) {
    assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)(100 + i), (i == 4) ? NULL : &dso) == 0);
  }

  csoloader_atexit_rehome();
  assert(g_count == 0);
  assert(__atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) == 0);
  assert(g_entries == NULL);
  assert(g_mock_real_atexit_calls == 5);
  assert(g_mock_rehomed_count == 5);
  for (int i = 0; i < 5; i++) {
    assert(g_mock_rehomed[i].fn == record_cb);
    assert(g_mock_rehomed[i].arg == (void *)(intptr_t)(100 + i));
    assert(g_mock_rehomed[i].dso == ((i == 4) ? NULL : &dso));
  }
}

static void range_cb_1(void *arg) { record_cb(arg); }
static void range_cb_2(void *arg) { record_cb(arg); }

static void test_drop_range_dso_and_fn(void) {
  reset_test_state();
  uint8_t fake_dso_buf[256];
  void *other_dso = (void *)(uintptr_t)0x1234;

  /* Hit by dso range */
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)10, &fake_dso_buf[32]) == 0);
  /* Unrelated dso & fn */
  assert(rz_cxa_atexit(range_cb_2, (void *)(intptr_t)20, other_dso) == 0);
  /* Hit by fn range even with dso == NULL */
  uintptr_t fn_addr = (uintptr_t)range_cb_1;
  assert(rz_cxa_atexit(range_cb_1, (void *)(intptr_t)30, NULL) == 0);

  rz_atexit_drop_range(fake_dso_buf, sizeof(fake_dso_buf));
  assert(g_exec_count == 1 && g_exec_log[0] == 10);
  assert(g_count == 2);

  /* Now drop range covering range_cb_1 */
  rz_atexit_drop_range((void *)fn_addr, 16);
  assert(g_exec_count == 2 && g_exec_log[1] == 30);
  assert(g_count == 1);
  assert(g_entries[0].dso == other_dso);
  assert_unused_slots_zeroed();
}

static void *thread_worker(void *arg) {
  int tid = (int)(intptr_t)arg;
  for (int i = 0; i < 200; i++) {
    int val = tid * 1000 + i;
    assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)val, (void *)(intptr_t)(tid + 1)) == 0);
  }
  return NULL;
}

static void test_multithread_registration(void) {
  reset_test_state();
  pthread_t threads[4];

  for (int t = 0; t < 4; t++) {
    assert(pthread_create(&threads[t], NULL, thread_worker, (void *)(intptr_t)t) == 0);
  }
  for (int t = 0; t < 4; t++) {
    assert(pthread_join(threads[t], NULL) == 0);
  }

  assert(g_count == 800);
  assert(__atomic_load_n(&g_atomic_count, __ATOMIC_ACQUIRE) == 800);

  for (int t = 0; t < 4; t++) {
    g_exec_count = 0;
    rz_cxa_finalize((void *)(intptr_t)(t + 1));
    assert(g_exec_count == 200);
  }
  assert(g_count == 0);
  assert_unused_slots_zeroed();
}

static void test_oom_and_capacity_fallback(void) {
  reset_test_state();
  int dso = 0;

  /* OOM on initial allocation */
  g_force_realloc_fail = true;
  g_mock_real_atexit_ret = 0;
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)1, &dso) == 0);
  assert(g_mock_real_atexit_calls == 1);
  assert(g_count == 0);

  /* Max capacity fallback */
  reset_test_state();
  for (int i = 0; i < RZ_ATEXIT_MAX_CAP; i++) {
    assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)i, &dso) == 0);
  }
  assert(g_count == RZ_ATEXIT_MAX_CAP);
  assert(g_mock_real_atexit_calls == 0);
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)99999, &dso) == 0);
  assert(g_mock_real_atexit_calls == 1);
  assert(g_count == RZ_ATEXIT_MAX_CAP);

  csoloader_atexit_deinit();
}

static void test_drop_range_before_rehome_order(void) {
  reset_test_state();
  unsigned char local_map[64] = { 0 };
  unsigned char ext_dso = 0;

  /* Register one callback targeting local_map and one external callback. */
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)10, local_map) == 0);
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)20, &ext_dso) == 0);

  /* Correct order: drop_range executes & removes local_map before rehome. */
  rz_atexit_drop_range(local_map, sizeof(local_map));
  assert(g_exec_count == 1 && g_exec_log[0] == 10);
  csoloader_atexit_rehome();
  assert(g_mock_rehomed_count == 1);
  assert(g_mock_rehomed[0].arg == (void *)(intptr_t)20);
  assert(g_mock_rehomed[0].dso == &ext_dso);

  /* Incorrect order (rehome first) makes drop_range a no-op and leaks local_map. */
  reset_test_state();
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)30, local_map) == 0);
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)40, &ext_dso) == 0);
  csoloader_atexit_rehome();
  rz_atexit_drop_range(local_map, sizeof(local_map));
  assert(g_exec_count == 0);
  assert(g_mock_rehomed_count == 2);
}

static bool g_saw_live_during_dtor = false;

static void thread_dtor_cb(void *arg) {
  uintptr_t fn_addr = (uintptr_t)thread_dtor_cb;
  if (rz_atexit_range_has_thread_dtor((void *)fn_addr, 16) &&
      csoloader_atexit_requires_resident()) {
    g_saw_live_during_dtor = true;
  }
  record_cb(arg);
}

static void test_thread_dtor_refcount_and_resident_reset(void) {
  reset_test_state();
  uintptr_t fn_addr = (uintptr_t)thread_dtor_cb;
  int dummy_dso = 0;

  /* Initially no live thread dtor and not resident. */
  assert(!rz_atexit_range_has_thread_dtor((void *)fn_addr, 16));
  assert(!csoloader_atexit_requires_resident());

  /* Failed registration rolls back refcount and resident state. */
  g_mock_thread_dtor_ret = -1;
  assert(rz_cxa_thread_atexit(thread_dtor_cb, (void *)(intptr_t)1, &dummy_dso) == -1);
  assert(g_mock_thread_dtor_calls == 1);
  assert(g_thread_dtor_count == 0);
  assert(!rz_atexit_range_has_thread_dtor((void *)fn_addr, 16));
  assert(!csoloader_atexit_requires_resident());

  /* Two registrations for the same fn hold refcount 2. */
  g_mock_thread_dtor_ret = 0;
  assert(rz_cxa_thread_atexit(thread_dtor_cb, (void *)(intptr_t)10, &dummy_dso) == 0);
  assert(rz_cxa_thread_atexit(thread_dtor_cb, (void *)(intptr_t)20, &dummy_dso) == 0);
  assert(g_mock_thread_dtor_count == 2);
  assert(g_thread_dtor_count == 1);
  assert(g_thread_dtor_fns[0].refs == 2);
  assert(rz_atexit_range_has_thread_dtor((void *)fn_addr, 16));
  assert(csoloader_atexit_requires_resident());

  /* Completing first dtor keeps entry alive (and active during callback). */
  g_saw_live_during_dtor = false;
  g_mock_thread_dtors[0].fn(g_mock_thread_dtors[0].arg);
  assert(g_saw_live_during_dtor);
  assert(g_exec_count == 1 && g_exec_log[0] == 10);
  assert(g_thread_dtor_count == 1 && g_thread_dtor_fns[0].refs == 1);
  assert(rz_atexit_range_has_thread_dtor((void *)fn_addr, 16));
  assert(csoloader_atexit_requires_resident());

  /* Completing second dtor removes entry and clears resident requirement. */
  g_saw_live_during_dtor = false;
  g_mock_thread_dtors[1].fn(g_mock_thread_dtors[1].arg);
  assert(g_saw_live_during_dtor);
  assert(g_exec_count == 2 && g_exec_log[1] == 20);
  assert(g_thread_dtor_count == 0);
  assert(!rz_atexit_range_has_thread_dtor((void *)fn_addr, 16));
  assert(!csoloader_atexit_requires_resident());

  /* deinit clears explicit resident mark as well. */
  csoloader_atexit_mark_resident();
  assert(csoloader_atexit_requires_resident());
  csoloader_atexit_deinit();
  assert(!csoloader_atexit_requires_resident());
}

static void test_atexit_range_and_resident_check(void) {
  reset_test_state();
  uint8_t mod_buf[128] = { 0 };
  uint8_t other_buf[64] = { 0 };

  assert(!rz_atexit_range_has_atexit(mod_buf, sizeof(mod_buf)));
  assert(!rz_atexit_range_has_callback(mod_buf, sizeof(mod_buf)));
  assert(!csoloader_atexit_requires_resident());

  /* Plain __cxa_atexit entry in mod_buf marks range and resident active. */
  assert(rz_cxa_atexit(record_cb, (void *)(intptr_t)7, &mod_buf[16]) == 0);
  assert(rz_atexit_range_has_atexit(mod_buf, sizeof(mod_buf)));
  assert(rz_atexit_range_has_callback(mod_buf, sizeof(mod_buf)));
  assert(!rz_atexit_range_has_atexit(other_buf, sizeof(other_buf)));
  assert(csoloader_atexit_requires_resident());

  /* fn-address match works even when dso == NULL. */
  assert(rz_cxa_atexit(range_cb_1, (void *)(intptr_t)8, NULL) == 0);
  assert(rz_atexit_range_has_atexit((void *)(uintptr_t)range_cb_1, 16));
  assert(rz_atexit_range_has_callback((void *)(uintptr_t)range_cb_1, 16));

  /* Dropping both entries clears the resident requirement. */
  rz_atexit_drop_range(mod_buf, sizeof(mod_buf));
  assert(!rz_atexit_range_has_atexit(mod_buf, sizeof(mod_buf)));
  assert(csoloader_atexit_requires_resident());
  rz_atexit_drop_range((void *)(uintptr_t)range_cb_1, 16);
  assert(!rz_atexit_range_has_callback((void *)(uintptr_t)range_cb_1, 16));
  assert(!csoloader_atexit_requires_resident());
}

int main(void) {
  test_zero_one_ten_reverse_order();
  test_dso_matching_and_null_finalize();
  test_reentrant_register_and_finalize();
  test_rehome_order_and_empty_fastpath();
  test_drop_range_dso_and_fn();
  test_drop_range_before_rehome_order();
  test_multithread_registration();
  test_oom_and_capacity_fallback();
  test_thread_dtor_refcount_and_resident_reset();
  test_atexit_range_and_resident_check();

  printf("All atexit_isolate host tests passed!\n");
  return 0;
}
