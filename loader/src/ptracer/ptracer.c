#include <errno.h>
#include <stdio.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <link.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <elf.h>
#include <unistd.h>

#define LOG_TAG "zygisk-injector" LP_SELECT("32", "64")

#include "daemon.h"
#include "misc.h"
#include "utils.h"

#include "kernel_ctl.h"
#include "monitor.h"
#include "remote_csoloader.h"

bool inject_on_main(int pid, const char *lib_path, uintptr_t libc_init_target, uintptr_t libc_init_got_slot, bool is_tango) {
  LOGI("injecting %s to zygote %d via GOT hook", lib_path, pid);

  uintptr_t break_addr = (uintptr_t)((intptr_t)(-0x0F & ~1) | (intptr_t)(libc_init_target & 1));
  if (!ptrace_poke_uintptr(pid, libc_init_got_slot, break_addr)) {
    LOGE("Failed to patch GOT slot with break_addr");

    return false;
  }

  if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
    PLOGE("Failed to continue to GOT break");

    return false;
  }

  int status = 0;
  wait_for_trace(pid, &status, __WALL);

  if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSEGV) {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("expected SIGSEGV on __libc_init GOT call, got: %s", status_str);

    return false;
  }

  /* INFO: Linux had a bug where in some paths ptrace_message would not be cleared (#191, #171).
             For Linux 5.3+, it can be fixed with a stop + resume. However, older kernels require
             a seccomp filter to be fixed.
            
            However, a seccomp filter can be detected because there's a hardcoded limit for how
              many can be set. So, despite being only made when it cannot be analyzed in /proc/self/status,
              an app can count how many it needs to create to reach the limit to know how many were installed.
              
            So, to not set the filter needlessly, we can just check if the stale message is there, so it does not
              depend on checking versions, since old kernels may have the backported fix. */
  unsigned long ptrace_msg = 0;
  if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &ptrace_msg) == -1) {
    PLOGE("Failed to get ptrace message");

    return false;
  }

  LOGD("ptrace message: %lu", ptrace_msg);

  struct user_regs_struct regs = { 0 };
  if (!get_regs(pid, &regs)) {
    LOGE("Failed to get regs after GOT break");

    return false;
  }

  /* Restore valid __libc_init pointer to RELRO GOT slot via PTRACE_POKEDATA fallback */
  if (!ptrace_poke_uintptr(pid, libc_init_got_slot, libc_init_target)) {
    LOGE("Failed to restore __libc_init GOT slot");

    return false;
  }

  struct user_regs_struct backup;
  memcpy(&backup, &regs, sizeof(regs));

  char pid_str[11];
  snprintf(pid_str, sizeof(pid_str), "%d", pid);

  struct maps_info *map = parse_maps(pid_str);
  if (!map) {
    LOGE("Failed to parse remote maps after GOT break");

    return false;
  }

  struct maps_info *local_map = parse_maps("self");
  if (!local_map) {
    LOGE("Failed to parse local maps");

    free_maps(map);

    return false;
  }

  void *libc_return_addr = find_module_return_addr(map, "libc.so");
  uintptr_t remote_base = 0, injector_entry = 0;
  size_t remote_size = 0;

  if (!remote_csoloader_load_and_resolve_entry(pid, &regs, map, local_map, lib_path, &remote_base, &remote_size, &injector_entry)) {
    LOGE("Remote CSOLoader mapping failed");

    free_maps(local_map);
    free_maps(map);

    return false;
  }

  free_maps(local_map);
  free_maps(map);

  long args[4] = {
    (long)remote_base,
    (long)remote_size,
    is_tango ? 1 : 0,
    /* INFO: Stale ptrace_message, so set for it to be cleared. */
    ptrace_msg != 0 ? 1 : 0
  };
  remote_call(pid, &regs, injector_entry, (uintptr_t)libc_return_addr, args, 4);

  bool injector_ok = false;
  #if defined(__arm__)
    injector_ok = (((uintptr_t)regs.REG_IP & ~1u) == ((uintptr_t)libc_return_addr & ~1u));
  #else
    injector_ok = ((uintptr_t)regs.REG_IP == (uintptr_t)libc_return_addr);
  #endif

  if (!injector_ok) {
    LOGE("injector entry faulted at %p", (void *)regs.REG_IP);

    backup.REG_IP = (long)libc_init_target;
    set_regs(pid, &backup);

    return false;
  }

  backup.REG_IP = (long)libc_init_target;
  if (!set_regs(pid, &backup)) return false;

  LOGD("injection complete, instruction pointer reset to __libc_init (%p)", (void *)libc_init_target);

  return true;
}

#define STOPPED_WITH(sig, event) (WIFSTOPPED(status) && WSTOPSIG(status) == (sig) && (status >> 16) == (event))
#define WAIT_OR_DIE wait_for_trace(pid, &status, __WALL);
#define CONT_OR_DIE                           \
  if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) { \
    PLOGE("cont");                            \
                                              \
    return false;                             \
  }

bool trace_zygote(int pid, bool tango_flag, uint64_t expected_boottime) {
  LOGI("start tracing %d (tracer %d)", pid, getpid());

  if (!verify_pid_boottime(pid, expected_boottime)) {
    LOGW("Abort tracing pid %d: boottime verification failed", pid);
    return false;
  }

  /* INFO: Set value 0 to make compiler happy. */
  int status = 0;

  struct kernel_version version = parse_kversion();
  if (version.major > 3 || (version.major == 3 && version.minor >= 8)) {
    if (ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_EXITKILL | PTRACE_O_TRACESECCOMP) == -1) {
      PLOGE("seize for tango");

      return false;
    }

    if (!verify_pid_boottime(pid, expected_boottime)) {
      LOGW("Abort tracing pid %d after seize: boottime mismatch", pid);
      ptrace(PTRACE_DETACH, pid, 0, 0);
      return false;
    }

    WAIT_OR_DIE;
  } else {
    if (ptrace(PTRACE_SEIZE, pid, 0, 0) == -1) {
      PLOGE("seize");

      return false;
    }

    if (!verify_pid_boottime(pid, expected_boottime)) {
      LOGW("Abort tracing pid %d after seize: boottime mismatch", pid);
      ptrace(PTRACE_DETACH, pid, 0, 0);
      return false;
    }

    WAIT_OR_DIE;
  }

  kill(pid, SIGCONT);
  ptrace(PTRACE_SYSCALL, pid, 0, 0);

  int dummy;
  wait_for_ptrace_syscall_stop(pid, &dummy);

  uintptr_t libc_init_got_slot = 0, libc_init_resolved = 0;
  if (!wait_linker_ready(pid, &libc_init_resolved, &libc_init_got_slot)) {
    LOGE("Failed to wait for linker ready for injection");

    ptrace(PTRACE_DETACH, pid, 0, SIGCONT);

    return false;
  }

  LOGD("Resolved __libc_init at %p (GOT slot %p)", (void *)libc_init_resolved, (void *)libc_init_got_slot);

  if (STOPPED_WITH(SIGSTOP, PTRACE_EVENT_STOP)) {
    char *lib_path = "/data/adb/modules/rezygisk/lib" LP_SELECT("", "64") "/libzygisk.so";
    if (!inject_on_main(pid, lib_path, libc_init_resolved, libc_init_got_slot, tango_flag)) {
      LOGE("failed to inject");

      return false;
    }

    LOGD("inject done, continue process");
    if (kill(pid, SIGCONT)) {
      PLOGE("kill");

      return false;
    }

    CONT_OR_DIE
    WAIT_OR_DIE

    if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP)) {
      CONT_OR_DIE
      WAIT_OR_DIE

      if (STOPPED_WITH(SIGCONT, 0)) {
        LOGD("received SIGCONT");

        /* INFO: Due to kernel bugs, fixed in 5.16+, ptrace_message (msg of
             PTRACE_GETEVENTMSG) may not represent the current state of
             the process. Because we set some options, which alters the
             ptrace_message, we need to call PTRACE_SYSCALL to reset the
             ptrace_message to 0, the default/normal state.
        */
        ptrace(PTRACE_SYSCALL, pid, 0, 0);

        WAIT_OR_DIE

        ptrace(PTRACE_DETACH, pid, 0, SIGCONT);
      }
    } else {
      char status_str[64];
      parse_status(status, status_str, sizeof(status_str));

      LOGE("Expected SIGTRAP (event: EVENT_STOP), found: %s", status_str);

      ptrace(PTRACE_DETACH, pid, 0, 0);

      return false;
    }
  } else {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("Expected SIGSTOP (event: EVENT_STOP), found: %s", status_str);

    ptrace(PTRACE_DETACH, pid, 0, 0);

    return false;
  }

  return true;
}

static const char *find_loaded_module_exec_range(struct maps_info *map, const char *soname,
                                                 uintptr_t *out_rx_start, uintptr_t *out_rx_end) {
  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry *m = &map->maps[i];
    if (!m->path || m->offset != 0) continue;
    const char *filename = position_after(m->path, '/');
    if (strcmp(filename, soname) != 0) continue;

    for (size_t j = i; j < map->length && j < i + 8; j++) {
      const struct map_entry *mj = &map->maps[j];
      if (!mj->path || strcmp(mj->path, m->path) != 0) continue;
      if ((mj->perms & PROT_EXEC) && mj->start >= m->start &&
          (mj->start - m->start) < 0x10000000ULL) {
        if (out_rx_start) *out_rx_start = mj->start;
        if (out_rx_end) *out_rx_end = mj->end;
        return m->path;
      }
    }
  }
  return NULL;
}

static bool find_exe_libc_init_got_slot(struct maps_info *map, uintptr_t *out_slot) {
  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry *m = &map->maps[i];
    if (!m->path || m->offset != 0) continue;
    if (!strstr(m->path, "app_process") && !strstr(m->path, "zygote")) continue;

    uintptr_t bias = 0, got_off = 0;
    if (find_jump_slot_got_offset(m->path, "__libc_init", &bias, &got_off)) {
      *out_slot = (m->start - bias) + got_off;
      return true;
    }
    return false;
  }
  return false;
}

static struct maps_info *wait_for_target_linker_ready(int pid, struct maps_info *local_map) {
  char pid_str[16];
  snprintf(pid_str, sizeof(pid_str), "%d", pid);

  uintptr_t libc_init_slot = 0;
  bool got_slot_checked = false;

  for (int wait_i = 0; wait_i < 1000; wait_i++) {
    struct maps_info *map = parse_maps(pid_str);
    if (map) {
      uintptr_t libc_rx_start = 0, libc_rx_end = 0;
      const char *libc_path = find_loaded_module_exec_range(map, "libc.so", &libc_rx_start, &libc_rx_end);
      bool has_dl = find_loaded_module_exec_range(map, "libdl.so", NULL, NULL) != NULL;
      bool has_log = find_loaded_module_exec_range(map, "liblog.so", NULL, NULL) != NULL;
      bool has_rt = find_loaded_module_exec_range(map, "libandroid_runtime.so", NULL, NULL) != NULL;

      if (libc_path && has_dl && has_log && has_rt) {
        if (!got_slot_checked) {
          find_exe_libc_init_got_slot(map, &libc_init_slot);
          got_slot_checked = true;
        }

        bool got_ok = true;
        if (libc_init_slot != 0) {
          uintptr_t got_val = 0;
          got_ok = read_proc(pid, libc_init_slot, &got_val, sizeof(got_val)) == (ssize_t)sizeof(got_val) &&
                   got_val >= libc_rx_start && got_val < libc_rx_end;
        }

        if (got_ok) {
          bool environ_ok = true;
          void *environ_addr = find_func_addr(local_map, map, libc_path, "environ");
          if (environ_addr) {
            uintptr_t env_ptr = 0;
            environ_ok = read_proc(pid, (uintptr_t)environ_addr, &env_ptr, sizeof(env_ptr)) == (ssize_t)sizeof(env_ptr) &&
                         env_ptr != 0;
          }
          if (environ_ok) return map;
        }
      }

      free_maps(map);
    }
    usleep(500);
  }

  return NULL;
}

enum kernel_inject_result {
  KINJECT_OK = 0,
  KINJECT_FALLBACK_SAFE = 1,
  KINJECT_FATAL_NO_FALLBACK = 2,
};

static enum kernel_inject_result try_kernel_inject(int pid, uint64_t expected_boottime, bool tango_flag) {
  if (!verify_pid_boottime(pid, expected_boottime)) {
    LOGW("kernel_inject: boottime verification failed for pid %d", pid);
    return KINJECT_FATAL_NO_FALLBACK;
  }

#if !defined(__aarch64__)
  (void)pid;
  (void)expected_boottime;
  (void)tango_flag;
  return KINJECT_FALLBACK_SAFE;
#else
  if (tango_flag) return KINJECT_FALLBACK_SAFE;

  uint32_t caps = 0;
  if (!rz_ctl_ping(&caps) || (caps & RZ_CTL_CAP_INJECT) == 0)
    return KINJECT_FALLBACK_SAFE;

  struct maps_info *local_map = parse_maps("self");
  if (!local_map) return KINJECT_FALLBACK_SAFE;

  struct maps_info *map = wait_for_target_linker_ready(pid, local_map);
  if (!map) {
    LOGW("kernel_inject: timed out waiting for linker/maps in pid %d", pid);
    free_maps(local_map);
    return verify_pid_boottime(pid, expected_boottime)
               ? KINJECT_FALLBACK_SAFE
               : KINJECT_FATAL_NO_FALLBACK;
  }

  const char *lib_path = "/data/adb/modules/rezygisk/lib64/libzygisk.so";
  struct rz_inject_req ireq;
  memset(&ireq, 0, sizeof(ireq));
  ireq.pid = pid;
  ireq.expected_start_boottime = expected_boottime;
  snprintf(ireq.lib_path, sizeof(ireq.lib_path), "%s", lib_path);
  snprintf(ireq.tmp_path, sizeof(ireq.tmp_path), "%s", TMP_PATH);

  struct rz_inject_seg *segs = calloc(RZ_INJECT_MAX_SEGS, sizeof(*segs));
  struct rz_inject_reloc *relocs = calloc(RZ_INJECT_MAX_RELOCS, sizeof(*relocs));
  bool armed = false;
  bool arm_fatal = false;

  if (segs && relocs &&
      remote_csoloader_prepare_kernel_inject(map, local_map, lib_path, &ireq,
                                             segs, RZ_INJECT_MAX_SEGS,
                                             relocs, RZ_INJECT_MAX_RELOCS)) {
    ireq.mode = RZ_INJECT_MODE_CSOLOADER;
    if (rz_ctl_inject_arm(&ireq) == 0 && ireq.state_va != 0) {
      armed = true;
    } else {
      int arm_errno = errno;
      LOGW("kernel_inject: csoloader arm failed for pid %d (errno=%d)", pid, arm_errno);
      if (arm_errno == ESRCH) arm_fatal = true;
    }
  }

  if (!armed && !arm_fatal) {
    /* Phase 4.1 fallback: dlopen/dlsym/dlclose via kernel trampoline */
    const char *dl_path = NULL;
    for (size_t i = 0; i < map->length; i++) {
      const struct map_entry *m = &map->maps[i];
      if (!m->path || m->offset != 0) continue;
      const char *fn = position_after(m->path, '/');
      if (strcmp(fn, "libdl.so") == 0) {
        dl_path = m->path;
        break;
      }
    }
    void *dlopen_addr = dl_path ? find_func_addr(local_map, map, dl_path, "dlopen") : NULL;
    void *dlsym_addr = dl_path ? find_func_addr(local_map, map, dl_path, "dlsym") : NULL;
    void *dlclose_addr = dl_path ? find_func_addr(local_map, map, dl_path, "dlclose") : NULL;
    if (dlopen_addr && dlsym_addr && dlclose_addr) {
      memset(&ireq, 0, sizeof(ireq));
      ireq.pid = pid;
      ireq.mode = RZ_INJECT_MODE_DLOPEN;
      ireq.expected_start_boottime = expected_boottime;
      ireq.dlopen_addr = (uint64_t)(uintptr_t)dlopen_addr;
      ireq.dlsym_addr = (uint64_t)(uintptr_t)dlsym_addr;
      ireq.dlclose_addr = (uint64_t)(uintptr_t)dlclose_addr;
      snprintf(ireq.lib_path, sizeof(ireq.lib_path), "%s", lib_path);
      snprintf(ireq.tmp_path, sizeof(ireq.tmp_path), "%s", TMP_PATH);
      if (rz_ctl_inject_arm(&ireq) == 0 && ireq.state_va != 0) {
        armed = true;
      } else {
        int arm_errno = errno;
        LOGW("kernel_inject: dlopen arm failed for pid %d (errno=%d)", pid, arm_errno);
        if (arm_errno == ESRCH) arm_fatal = true;
      }
    } else {
      LOGW("kernel_inject: libdl dlopen/dlsym/dlclose incomplete for pid %d", pid);
    }
  }

  free(segs);
  free(relocs);
  free_maps(local_map);
  free_maps(map);

  if (arm_fatal) return KINJECT_FATAL_NO_FALLBACK;
  if (!armed) {
    return verify_pid_boottime(pid, expected_boottime)
               ? KINJECT_FALLBACK_SAFE
               : KINJECT_FATAL_NO_FALLBACK;
  }

  struct rz_inject_state state;
  bool state_read_ok = false;
  memset(&state, 0, sizeof(state));
  for (int i = 0; i < 200; i++) {
    if (rz_ctl_p2_read(pid, expected_boottime, ireq.state_va, &state, sizeof(state)) == 0) {
      state_read_ok = true;
      if (state.done != 0) break;
    }
    usleep(5000);
  }

  if (state.done != 0) {
    long page_size_long = sysconf(_SC_PAGESIZE);
    uint64_t page_sz = (page_size_long > 0) ? (uint64_t)page_size_long : 4096ULL;
    uint64_t tramp_va = ireq.state_va & ~(page_sz - 1ULL);
    int unmap_rc = -1;

    for (int retry = 0; retry < 50; retry++) {
      unmap_rc = rz_ctl_inject_unmap(pid, expected_boottime, tramp_va, (uint32_t)(2ULL * page_sz));
      if (unmap_rc == 0 || errno != EAGAIN) break;
      usleep(1000);
    }
    if (unmap_rc != 0) {
      LOGW("kernel_inject: trampoline unmap failed for pid %d va=0x%llx (errno=%d)",
           pid, (unsigned long long)tramp_va, errno);
    }
  }

  if (!state_read_ok) {
    LOGW("kernel_inject: pid %d state readback failed after arm; continuing without killing zygote",
         pid);
    return KINJECT_OK;
  }

  if (state.done == 0 || state.entry_fn == 0) {
    LOGW("kernel_inject: pid %d incomplete after arm (done=%llu entry=0x%llx hooked=%lld)",
         pid, (unsigned long long)state.done,
         (unsigned long long)state.entry_fn, (long long)state.hooked);
    return KINJECT_FATAL_NO_FALLBACK;
  }

  if (state.hooked == 0) {
    LOGW("kernel_inject: pid %d entry returned non-zero (hooked=0, base=0x%llx mode=%d); continuing without killing zygote",
         pid, (unsigned long long)state.remote_base, ireq.mode);
  } else {
    LOGI("injected pid %d without ptrace via kernel inject (base=0x%llx mode=%d)",
         pid, (unsigned long long)state.remote_base, ireq.mode);
  }
  return KINJECT_OK;
#endif
}

static bool pc_in_maps(const struct maps_info *map, uintptr_t pc) {
  if (!map || !map->maps) return false;
  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry *e = &map->maps[i];
    if (pc >= e->start && pc < e->end) return true;
  }
  return false;
}

static uint64_t ptracer_now_us(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}

static bool is_safe_post_exec_pc(const struct maps_info *map, uintptr_t pc) {
  if (!map || !map->maps) return false;
  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry *e = &map->maps[i];
    if (pc < e->start || pc >= e->end) continue;
    if (!e->path || e->path[0] == '\0') return false;
    /*
     * Never hijack execution for remote_call_ex() while the target is inside
     * libc, linker, runtime/logging libraries, vdso, or Tango translator code,
     * as it may hold a non-recursive internal lock that injector_entry() will
     * re-enter and self-deadlock.
     */
    if (strstr(e->path, "/libc.so") ||
        strstr(e->path, "/linker") ||
        strstr(e->path, "/libdl.so") ||
        strstr(e->path, "/liblog.so") ||
        strstr(e->path, "/libc++.so") ||
        strstr(e->path, "/tango_translator") ||
        strstr(e->path, "[vdso]")) {
      return false;
    }
    return true;
  }
  return false;
}

static bool trace_zygote_post_exec(int pid, bool tango_flag, uint64_t expected_boottime) {
  if (!verify_pid_boottime(pid, expected_boottime)) {
    LOGW("post-exec: boottime verification failed for pid %d", pid);
    return false;
  }

  struct maps_info *local_map = parse_maps("self");
  if (!local_map) return false;

  uint64_t t_start_us = ptracer_now_us();
  struct maps_info *ready_map = wait_for_target_linker_ready(pid, local_map);
  uint64_t t_ready_us = ptracer_now_us();
  if (!ready_map) {
    LOGW("post-exec: timed out waiting for linker in pid %d", pid);
    free_maps(local_map);
    return false;
  }

  /* Give Tango translator a brief window to finish initial 32-bit libc startup. */
  if (tango_flag) {
    usleep(20000);
  }

  if (!verify_pid_boottime(pid, expected_boottime)) {
    LOGW("post-exec: boottime changed before seize for pid %d", pid);
    free_maps(ready_map);
    free_maps(local_map);
    return false;
  }

  int status = 0;
  if (ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_EXITKILL) == -1) {
    PLOGE("post-exec seize %d", pid);
    free_maps(ready_map);
    free_maps(local_map);
    return false;
  }
  if (!verify_pid_boottime(pid, expected_boottime)) {
    LOGW("post-exec: boottime mismatch after seize for pid %d", pid);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    free_maps(ready_map);
    free_maps(local_map);
    return false;
  }

  char pid_str[16];
  snprintf(pid_str, sizeof(pid_str), "%d", pid);

  struct user_regs_struct regs;
  struct maps_info *map = ready_map;
  bool safe_pc = false;
  int used_attempts = 0;

  for (int attempt = 0; attempt < 150; attempt++) {
    used_attempts = attempt + 1;
    if (ptrace(PTRACE_INTERRUPT, pid, 0, 0) == -1) {
      PLOGE("post-exec interrupt %d", pid);
      if (map) free_maps(map);
      ptrace(PTRACE_DETACH, pid, 0, 0);
      free_maps(local_map);
      return false;
    }
    wait_for_trace(pid, &status, __WALL);
    if (!WIFSTOPPED(status) ||
        (WPTEVENT(status) != PTRACE_EVENT_STOP && WSTOPSIG(status) != SIGSTOP)) {
      char status_str[64];
      parse_status(status, status_str, sizeof(status_str));
      LOGE("post-exec unexpected stop for pid %d: %s", pid, status_str);
      if (map) free_maps(map);
      ptrace(PTRACE_DETACH, pid, 0, 0);
      free_maps(local_map);
      return false;
    }

    memset(&regs, 0, sizeof(regs));
    if (!get_regs(pid, &regs)) {
      if (map) free_maps(map);
      ptrace(PTRACE_DETACH, pid, 0, 0);
      free_maps(local_map);
      return false;
    }

    uintptr_t pc = (uintptr_t)regs.REG_IP;
    /* Only re-parse /proc/<pid>/maps on cache miss or every 10 attempts. */
    if (!map || !pc_in_maps(map, pc) || (attempt > 0 && (attempt % 10) == 0)) {
      struct maps_info *fresh = parse_maps(pid_str);
      if (!fresh) {
        if (map) free_maps(map);
        ptrace(PTRACE_DETACH, pid, 0, 0);
        free_maps(local_map);
        return false;
      }
      if (map) free_maps(map);
      map = fresh;
    }

    if (is_safe_post_exec_pc(map, pc)) {
      /* Refresh maps once on hit and re-verify against the fresh layout. */
      struct maps_info *fresh = parse_maps(pid_str);
      if (fresh) {
        free_maps(map);
        map = fresh;
      }
      if (is_safe_post_exec_pc(map, pc)) {
        safe_pc = true;
        break;
      }
    }

    if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
      PLOGE("post-exec continue waiting for safe PC %d", pid);
      if (map) free_maps(map);
      ptrace(PTRACE_DETACH, pid, 0, 0);
      free_maps(local_map);
      return false;
    }

    if (attempt < 10) {
      usleep(500);
    } else if (attempt < 30) {
      usleep(1000);
    } else {
      usleep(2000);
    }
  }

  uint64_t t_safe_us = ptracer_now_us();
  LOGI("post-exec: pid %d tango=%d linker_wait=%lluus poll_attempts=%d total=%lluus safe=%d",
       pid, tango_flag ? 1 : 0,
       (unsigned long long)(t_ready_us >= t_start_us ? (t_ready_us - t_start_us) : 0ull),
       used_attempts,
       (unsigned long long)(t_safe_us >= t_start_us ? (t_safe_us - t_start_us) : 0ull),
       safe_pc ? 1 : 0);

  if (!safe_pc || !map) {
    LOGW("post-exec: timed out waiting for safe PC in pid %d (last pc=0x%" PRIxPTR "); aborting to avoid deadlock",
         pid, (uintptr_t)regs.REG_IP);
    if (map) free_maps(map);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    free_maps(local_map);
    return false;
  }

  struct user_regs_struct backup = regs;

  const char *lib_path = "/data/adb/modules/rezygisk/lib" LP_SELECT("", "64") "/libzygisk.so";
  void *libc_return_addr = find_module_return_addr(map, "libc.so");
  if (!libc_return_addr) {
    LOGE("post-exec: failed to find libc return address in pid %d", pid);
    free_maps(local_map);
    free_maps(map);
    set_regs(pid, &backup);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    return false;
  }

  uintptr_t syscall_gadget = find_syscall_gadget(pid, map);
  uintptr_t remote_base = 0, injector_entry = 0;
  size_t remote_size = 0;
  bool ok = remote_csoloader_load_and_resolve_entry(
      pid, &regs, map, local_map, lib_path, &remote_base, &remote_size, &injector_entry);
  free_maps(local_map);
  free_maps(map);

  if (!ok) {
    set_regs(pid, &backup);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    return false;
  }

  long args[4] = {
    (long)remote_base,
    (long)remote_size,
    tango_flag ? 1 : 0,
    0
  };
  long entry_ret = -1;
  bool call_ok = remote_call_ex(pid, &regs, injector_entry, (uintptr_t)libc_return_addr,
                                args, 4, &entry_ret);
  if (!call_ok || (int)entry_ret < 0) {
    LOGE("post-exec: entry call failed for pid %d (call_ok=%d ret=%ld)",
         pid, call_ok ? 1 : 0, entry_ret);
    if (syscall_gadget && remote_base && remote_size) {
      struct user_regs_struct unmap_regs = backup;
      long uargs[2] = { (long)remote_base, (long)remote_size };
      remote_syscall(pid, &unmap_regs, syscall_gadget, SYS_munmap, uargs, 2);
    }
    set_regs(pid, &backup);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    return false;
  }

  if ((int)entry_ret > 0) {
    LOGW("post-exec: entry soft-failed for pid %d (ret=%ld); continuing without killing zygote",
         pid, entry_ret);
  }

  set_regs(pid, &backup);
  ptrace(PTRACE_DETACH, pid, 0, 0);
  return true;
}

bool trace_zygote_ex(int pid, bool tango_flag, uint64_t expected_boottime, bool post_exec) {
  if (!verify_pid_boottime(pid, expected_boottime)) {
    LOGW("trace_zygote_ex: boottime verification failed for pid %d", pid);
    return false;
  }

  enum kernel_inject_result kret = try_kernel_inject(pid, expected_boottime, tango_flag);
  if (kret == KINJECT_OK) return true;
  if (kret == KINJECT_FATAL_NO_FALLBACK) return false;

  if (post_exec) {
    return trace_zygote_post_exec(pid, tango_flag, expected_boottime);
  }
  return trace_zygote(pid, tango_flag, expected_boottime);
}
