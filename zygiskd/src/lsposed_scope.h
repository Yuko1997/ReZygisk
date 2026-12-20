#ifndef LSPOSED_SCOPE_H
#define LSPOSED_SCOPE_H

#include <stdbool.h>
#include <stdint.h>

/* Starts the background inotify + polling refresh thread and performs a
   short warmup wait so early processes avoid cold-start parsing. */
void lsposed_scope_start(void);

/* Stops the background refresh thread and releases cached snapshots. */
void lsposed_scope_stop(void);

/* Returns true if zygisk_lsposed should be skipped for this process.
   Pure in-memory snapshot lookup (zero syscalls, non-blocking).
   Fail-open: returns false whenever the scope DB is unavailable or not yet loaded. */
bool lsposed_should_skip_process(uint32_t uid, const char *process);

#endif /* LSPOSED_SCOPE_H */
