#ifndef CSOLOADER_ATEXIT_ISOLATE_H
#define CSOLOADER_ATEXIT_ISOLATE_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#if (defined(__GNUC__) || defined(__clang__)) && !defined(_WIN32)
#define RZ_ATEXIT_HIDDEN __attribute__((visibility("hidden")))
#else
#define RZ_ATEXIT_HIDDEN
#endif

RZ_ATEXIT_HIDDEN int rz_cxa_atexit(void (*fn)(void *), void *arg, void *dso);
RZ_ATEXIT_HIDDEN void rz_cxa_finalize(void *dso);
RZ_ATEXIT_HIDDEN int rz_cxa_thread_atexit(void (*fn)(void *), void *arg, void *dso);
RZ_ATEXIT_HIDDEN void rz_atexit_drop_range(void *base, size_t size);
RZ_ATEXIT_HIDDEN bool rz_atexit_range_has_atexit(void *base, size_t size);
RZ_ATEXIT_HIDDEN bool rz_atexit_range_has_thread_dtor(void *base, size_t size);
RZ_ATEXIT_HIDDEN bool rz_atexit_range_has_callback(void *base, size_t size);
RZ_ATEXIT_HIDDEN void csoloader_atexit_mark_resident(void);
RZ_ATEXIT_HIDDEN bool csoloader_atexit_requires_resident(void);
RZ_ATEXIT_HIDDEN void csoloader_atexit_rehome(void);
RZ_ATEXIT_HIDDEN void csoloader_atexit_deinit(void);

#ifdef __cplusplus
}
#endif

#endif /* CSOLOADER_ATEXIT_ISOLATE_H */
