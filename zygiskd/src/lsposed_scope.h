#ifndef LSPOSED_SCOPE_H
#define LSPOSED_SCOPE_H

#include <stdbool.h>
#include <stdint.h>

/* Returns true if zygisk_lsposed should be skipped for this process.
   Fail-open: returns false whenever the scope DB is unavailable or stale-unchecked. */
bool lsposed_should_skip_process(uint32_t uid, const char *process);

#endif /* LSPOSED_SCOPE_H */
