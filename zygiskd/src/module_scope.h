#ifndef MODULE_SCOPE_H
#define MODULE_SCOPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Called by lsposed_scope's background thread during warmup, inotify
   debounce, and fallback polling. Uses a file signature cache to skip
   re-parsing when module_scope.conf is unchanged. */
void module_scope_refresh_once(void);

/* Releases cached snapshot and resets signature cache on daemon shutdown. */
void module_scope_clear(void);

/* Lock-free fast check indicating whether any rule is currently loaded.
   Allows GetProcessFlags to skip modules_lock and snapshot lookup completely
   when module_scope.conf is absent or empty. */
bool module_scope_has_rules(void);

/* Returns startup flags (RZ_MOD_FLAG_HAS_SCOPE | RZ_MOD_FLAG_SKIP_SERVER)
   for a single module under one snapshot acquire + one scan.
   Always returns 0 for "zygisk_lsposed" (managed by lsposed_scope). */
uint8_t module_scope_get_startup_flags(const char *mod_id);

/* Computes a 64-bit skip mask for mod_names[0..min(mod_count, 64)-1]
   against the current in-memory snapshot (zero syscalls, non-blocking).
   Set is_server=true for system_server and is_server=false for Apps.
   Skips "zygisk_lsposed" (handled by lsposed_scope). */
uint64_t module_scope_compute_skip_mask(const char *const *mod_names,
                                        size_t mod_count,
                                        const char *process,
                                        bool is_server);

#endif /* MODULE_SCOPE_H */
