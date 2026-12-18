#ifndef REMOTE_CSOLOADER_H
#define REMOTE_CSOLOADER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rezygisk_ctl_uapi.h"
#include "utils.h"

bool remote_csoloader_load_and_resolve_entry(int pid, struct user_regs_struct *regs,
                                             struct maps_info *remote_map, struct maps_info *local_map,
                                             const char *lib_path, uintptr_t *out_base,
                                             size_t *out_total_size, uintptr_t *out_entry);

bool remote_csoloader_prepare_kernel_inject(struct maps_info *remote_map, struct maps_info *local_map,
                                            const char *lib_path, struct rz_inject_req *req,
                                            struct rz_inject_seg *segs, size_t max_segs,
                                            struct rz_inject_reloc *relocs, size_t max_relocs);

#endif
