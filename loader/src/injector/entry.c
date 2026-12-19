#include "daemon.h"
#include "logging.h"
#include "misc.h"

#include <sys/stat.h>
#include <unistd.h>

#include "hook.h"
#include "ptrace_clear.h"

__attribute__((visibility("default")))
int entry(void *addr, size_t size, int tango_flag, int clear_ptrace_msg) {
  LOGD("ReZygisk%s library injected, version %s", tango_flag ? " [TANGO]" : "", ZKSU_VERSION);

  start_addr = addr;
  block_size = size;

  struct stat self_stat;
  if (stat("/data/adb/modules/rezygisk/lib" LP_SELECT("", "64") "/libzygisk.so", &self_stat) != 0) {
    PLOGE("Failed to stat self library");

    return -1;
  }

  self_dev = self_stat.st_dev;
  self_ino = self_stat.st_ino;

  LOGD("start plt hooking");
  hook_functions();

  if (clear_ptrace_msg) {
    LOGD("Stale ptrace_message detected, sending seccomp event");

    perform_ptrace_message_clear();
  }

  bool notified = rezygiskd_zygote_injected();
  for (int i = 0; !notified && i < 10; i++) {
    usleep(20000);
    notified = rezygiskd_zygote_injected();
  }
  if (!notified) {
    LOGE("ReZygiskd is not running; continuing without killing zygote");

    return 1;
  }

  LOGD("Zygisk library execution done, addr: %p, size: %zu", addr, size);
  return 0;
}

__attribute__((visibility("default")))
int entry_dlopen(void *handle, void *dlclose_addr, int tango_flag) {
  dlopen_handle = handle;
  dlclose_fn_ptr = dlclose_addr;
  return entry(NULL, 0, tango_flag, 0);
}
