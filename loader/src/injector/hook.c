#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <dlfcn.h>
#include <link.h>
#include <regex.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mntent.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>

#include <unistd.h>

#include <csoloader.h>
#include <plti.h>

#include "daemon.h"
#include "hook.h"
#include "misc.h"
#include "module.h"

#include "art_method.h"
#include "cpp_strings.h"
#include "registers.h"

void *start_addr = NULL;
size_t block_size = 0;
void *dlopen_handle = NULL;
void *dlclose_fn_ptr = NULL;

dev_t self_dev;
ino_t self_ino;

/* INFO: Flag indices */
enum {
  POST_SPECIALIZE,
  APP_FORK_AND_SPECIALIZE,
  APP_SPECIALIZE,
  SERVER_FORK_AND_SPECIALIZE,
  DO_REVERT_UNMOUNT,
  SKIP_FD_SANITIZATION,

  FLAG_MAX
};

#define MAX_FD_SIZE 1024
#define MAX_REGISTER_INFO 64
#define MAX_IGNORE_INFO 64
#define MAX_EXEMPTED_FDS 128

struct register_info {
  regex_t regex;
  char *symbol;
  void *callback;
  void **backup;
};

struct ignore_info {
  regex_t regex;
  char *symbol;
};

struct zygisk_context {
  JNIEnv *env;
  union {
    void *ptr;
    struct app_specialize_args_v5 *app;
    struct server_specialize_args_v1 *server;
  } args;

  const char *process;

  int pid;
  uint32_t flags;
  uint32_t info_flags;
  uint32_t first_claim_gen;
  bool info_flags_resolved;
  bool skip_child_flags_retry;
  bool ran_any_module;
  bool fds_snapshot_valid;
  uint64_t skip_module_mask;
  uint8_t allowed_fds[MAX_FD_SIZE];
  int exempted_fds[MAX_EXEMPTED_FDS];
  size_t exempted_fds_count;

  pthread_mutex_t hook_info_lock;
  struct register_info register_info[MAX_REGISTER_INFO];
  size_t register_info_count;
  struct ignore_info ignore_info[MAX_IGNORE_INFO];
  size_t ignore_info_count;
};

/* INFO: Current context */
static struct zygisk_context *g_ctx = NULL;

/* INFO: Helper macros for flags */
#define FLAG_SET(ctx, f) ((ctx)->flags |= (1u << (f)))
#define FLAG_GET(ctx, f) (((ctx)->flags & (1u << (f))) != 0)

#define DCL_PRE_POST(name)                                   \
  static void rz_## name ##_pre(struct zygisk_context *ctx); \
  static void rz_## name ##_post(struct zygisk_context *ctx)

/* INFO: Early declarations */
static void rz_init(struct zygisk_context *ctx, JNIEnv *env, void *args);
static void rz_cleanup(struct zygisk_context *ctx);

DCL_PRE_POST(run_modules);
DCL_PRE_POST(fork);
DCL_PRE_POST(app_specialize);
DCL_PRE_POST(nativeForkAndSpecialize);
DCL_PRE_POST(nativeSpecializeAppProcess);
DCL_PRE_POST(nativeForkSystemServer);

#undef DCL_PRE_POST

static inline bool is_zygote_child(struct zygisk_context *ctx) {
  return ctx->pid <= 0;
}

struct plt_hook_entry {
  const char *lib_path;
  const char *symbol;
  void *new_func;
  void **backup;
};

struct jni_hook_entry {
  uintptr_t orig;
  uintptr_t backup;
};

struct plti plti_ctx;

static struct plt_hook_entry *plt_hook_list = NULL;
static size_t plt_hook_list_count = 0;

static struct jni_hook_entry *jni_hook_list = NULL;
static size_t jni_hook_list_count = 0;

struct rezygisk_module *zygisk_modules = NULL;
size_t zygisk_module_length = 0;

static bool should_unmap_zygisk = false;
static bool enable_unloader = false;

/* INFO: Helper function to add to PLT hook list */
static bool plt_hook_list_add(const char *lib_path, const char *symbol, void *new_func, void **backup) {
  struct plt_hook_entry *new_plt_hook_list = realloc(plt_hook_list, (plt_hook_list_count + 1) * sizeof(struct plt_hook_entry));
  if (!new_plt_hook_list) {
    LOGE("Failed to reallocate buffer for PLT hook list");

    return false;
  }
  plt_hook_list = new_plt_hook_list;

  plt_hook_list[plt_hook_list_count].lib_path = lib_path;
  plt_hook_list[plt_hook_list_count].symbol = symbol;
  plt_hook_list[plt_hook_list_count].new_func = new_func;
  plt_hook_list[plt_hook_list_count].backup = backup;
  plt_hook_list_count++;

  return true;
}

static bool update_mnt_ns(enum mount_namespace_state mns_state, bool dry_run, uint32_t *claim_gen) {
  char ns_path[PATH_MAX];
  uint32_t req_claim_gen = claim_gen ? *claim_gen : 0;
  uint32_t confirm_gen = 0;
  if (!rezygiskd_update_mns(mns_state, dry_run, req_claim_gen, ns_path, sizeof(ns_path), &confirm_gen)) {
    PLOGE("Failed to update mount namespace");

    return false;
  }

  /* dry_run only captures/caches the reference namespace snapshot in zygiskd;
     it does not switch the calling process's mount namespace. */
  if (dry_run) return true;

  int updated_ns = open(ns_path, O_RDONLY);
  if (updated_ns == -1) {
    PLOGE("Failed to open mount namespace [%s]", ns_path);

    if (confirm_gen != 0) {
      rezygiskd_confirm_first_process(confirm_gen, false);
      if (claim_gen && *claim_gen == confirm_gen) *claim_gen = 0;
    }

    return false;
  }

  char *mns_state_str = "unknown";
  if (mns_state == Clean) mns_state_str = "clean";
  if (mns_state == Mounted) mns_state_str = "mounted";

  LOGD("set mount namespace to [%s] fd=[%d]: %s", ns_path, updated_ns, mns_state_str);

  if (setns(updated_ns, CLONE_NEWNS) == -1) {
    PLOGE("Failed to set mount namespace [%s]", ns_path);

    close(updated_ns);
    if (confirm_gen != 0) {
      rezygiskd_confirm_first_process(confirm_gen, false);
      if (claim_gen && *claim_gen == confirm_gen) *claim_gen = 0;
    }

    return false;
  }

  close(updated_ns);
  if (confirm_gen != 0) {
    rezygiskd_confirm_first_process(confirm_gen, true);
    if (claim_gen && *claim_gen == confirm_gen) *claim_gen = 0;
  }

  return true;
}

/* INFO: Hook function declarations */
#define DCL_HOOK_FUNC(ret, func, ...) \
  ret (*old_##func)(__VA_ARGS__);     \
  ret new_##func(__VA_ARGS__)

/* INFO: ReZygisk already performs a fork in zygisk_context::fork_pre, because of that,
           we avoid duplicate fork in nativeForkAndSpecialize and nativeForkSystemServer
           by caching the pid in fork_pre function and only performing fork if the pid
           is non-0, or in other words, if we (libzygisk.so) already forked.
*/
static void sync_art_pages(void);
DCL_HOOK_FUNC(int, fork) {
  if (g_ctx && g_ctx->pid >= 0) return g_ctx->pid;

  /* INFO: Sync ART pages so the forked child doesn't inherit stale pages */
  sync_art_pages();

  return old_fork();
}

/* INFO: file_path is a std::string in the actual class. We represent it as opaque bytes. */
#ifdef __LP64__
  #define STD_STRING_SIZE 24
#else
  #define STD_STRING_SIZE 12
#endif

struct FileDescriptorInfo {
  const int fd;
  const struct stat stat;
  /* INFO: std::string, actually */
  char file_path_storage[STD_STRING_SIZE];
  const int open_flags;
  const int fd_flags;
  const int fs_flags;
  const off_t offset;
  const bool is_sock;
};

/* INFO: This hook avoids that umounted overlays made by root modules lead to Zygote
           to Abort its operation as it cannot open anymore.

   SOURCES:
     - https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/core/jni/fd_utils.cpp#346
     - https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/core/jni/fd_utils.cpp#544
     - https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/core/jni/com_android_internal_os_Zygote.cpp#2329
*/
DCL_HOOK_FUNC(void, _ZNK18FileDescriptorInfo14ReopenOrDetach, void *_this, void *fail_fn) {
  const int fd = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, fd));
  const void *file_path_std_string = (const void *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, file_path_storage));
  const char *file_path = read_std_string(file_path_std_string);
  const bool is_sock = *(const bool *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, is_sock));

  if (is_sock)
    goto bypass_fd_check;

  if (strncmp(file_path, "/memfd:/boot-image-methods.art", strlen("/memfd:/boot-image-methods.art")) == 0)
    goto bypass_fd_check;

  if (access(file_path, F_OK) == -1) {
    LOGD("Failed to open file %s, detaching it", file_path);

    close(fd);

    return;
  }

  bypass_fd_check:
    old__ZNK18FileDescriptorInfo14ReopenOrDetach(_this, fail_fn);
}

/* INFO: Android 18 split ReopenOrDetach into ReopenFile (skips O_PATH) and DetachSocket. */
DCL_HOOK_FUNC(void, _ZNK18FileDescriptorInfo10ReopenFile, void *_this, void *fail_fn) {
  const int fd = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, fd));
  const void *file_path_std_string = (const void *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, file_path_storage));
  const char *file_path = read_std_string(file_path_std_string);
  const int open_flags = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, open_flags));

  if (open_flags & O_PATH)
    goto bypass_fd_check;

  if (strncmp(file_path, "/memfd:/boot-image-methods.art", strlen("/memfd:/boot-image-methods.art")) == 0)
    goto bypass_fd_check;

  if (access(file_path, F_OK) == -1) {
    LOGD("Failed to open file %s, detaching it", file_path);

    close(fd);

    return;
  }

  bypass_fd_check:
    old__ZNK18FileDescriptorInfo10ReopenFile(_this, fail_fn);
}

static void unhook_functions(void);
/* INFO: Self-unloading is not a direct task, it requires the utilization of tail
           optimization, which requires the signature to be the same as munmap, or
           else munmap will be executed and will try to reach our code, leading to
           a segmentation fault.

         To counter that, we hook pthread_attr_setstacksize, which is called around
           when the VM daemon starts, to allow this to happen before the app can
           execute code.
*/
DCL_HOOK_FUNC(int, pthread_attr_setstacksize, void *target, size_t size) {
  int res = old_pthread_attr_setstacksize((pthread_attr_t *)target, size);
  LOGV("Call pthread_attr_setstacksize in [tid, pid]: %d, %d", gettid(), getpid());

  if (!enable_unloader) return res;

  /* INFO: Only perform unloading on the main thread */
  if (gettid() != getpid()) return res;

  if (should_unmap_zygisk) {
    unhook_functions();

    csoloader_deinit();

    if (!should_unmap_zygisk) {
      LOGW("Failed to unmap libzygisk.so, skipping munmap");

      enable_unloader = false;

      free(zygisk_modules);
      zygisk_modules = NULL;

      plti_deinit(&plti_ctx);

      return res;
    }

    /* INFO: Modules might use libzygisk.so after postAppSpecialize. We can only
               free it when we are really before our unmap. */
    free(zygisk_modules);
    zygisk_modules = NULL;

    plti_deinit(&plti_ctx);

    LOGD("unmap libzygisk.so loaded at %p with size %zu", start_addr, block_size);

    if (dlopen_handle && dlclose_fn_ptr) {
      int (*close_fn)(void *) = (int (*)(void *))dlclose_fn_ptr;
      return close_fn(dlopen_handle);
    }

    [[clang::musttail]] return munmap(start_addr, block_size);
  }

  return res;
}

static void initialize_jni_hook(void);

DCL_HOOK_FUNC(char *, strdup, const char *str) {
  if (strcmp(str, "com.android.internal.os.ZygoteInit") == 0) {
    LOGV("strdup %s", str);

    initialize_jni_hook();
  }

  return old_strdup(str);
}

static void hook_unloader(void);
/*
  INFO: Our goal is to get called after libart.so is loaded, but before ART actually starts running.
          If we are too early, we won't find libart.so in maps, and if we are too late, we could make other
          threads crash if they try to use the PLT while we are in the process of hooking it.
          For this task, hooking property_get was chosen as there are lots of calls to this, so it's
          relatively unlikely to break.

        After we succeed in getting called at a point where libart.so is already loaded, we will ignore
          the rest of the property_get calls.
  SOURCES:
   - https://github.com/aosp-mirror/platform_frameworks_base/blob/1cdfff555f4a21f71ccc978290e2e212e2f8b168/core/jni/AndroidRuntime.cpp#L1266
   - https://github.com/aosp-mirror/platform_frameworks_base/blob/1cdfff555f4a21f71ccc978290e2e212e2f8b168/core/jni/AndroidRuntime.cpp#L791
*/
DCL_HOOK_FUNC(int, property_get, const char *key, char *value, const char *default_value) {
  hook_unloader();

  return old_property_get(key, value, default_value);
}

#undef DCL_HOOK_FUNC

static void stash_art_page(uintptr_t addr) {
  size_t pagesize = (size_t)getpagesize();
  uintptr_t page = addr & ~(pagesize - 1);

  for (size_t i = 0; i < jni_hook_list_count; i++) {
    if (jni_hook_list[i].orig == page) return;
  }

  struct jni_hook_entry *tmp_jni_hook_list = realloc(jni_hook_list, (jni_hook_list_count + 1) * sizeof(struct jni_hook_entry));
  if (!tmp_jni_hook_list) {
    LOGE("Failed to reallocate buffer for JNI hook list");

    return;
  }
  jni_hook_list = tmp_jni_hook_list;

  /* INFO: Reserve in the highest free address below the stack (past stack_guard_gap)
             so moving the backup VMA back never leaves a VMA gap. */
  void *backup = MAP_FAILED;
  struct rlimit stack_limit;
  if (getrlimit(RLIMIT_STACK, &stack_limit) == 0 && stack_limit.rlim_cur != RLIM_INFINITY) {
    uintptr_t sp_page = (uintptr_t)&stack_limit & ~(pagesize - 1);
    uintptr_t offset = (uintptr_t)stack_limit.rlim_cur + pagesize * 257;

    uintptr_t hint = sp_page > offset ? sp_page - offset : 0;
    uintptr_t lowest = 0;
    while (hint > lowest) {
      void *base = mmap((void *)hint, pagesize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (base == MAP_FAILED) break;

      if ((uintptr_t)base == hint) {
        backup = base;

        break;
      }

      if (!lowest) lowest = (uintptr_t)base;
      munmap(base, pagesize);

      if (hint < pagesize) break;
      hint -= pagesize;
    }
  }

  if (backup == MAP_FAILED) {
    LOGE("Failed to allocate backup page for ART page at %p", (void *)page);

    return;
  }

  if (mremap((void *)page, pagesize, pagesize, MREMAP_FIXED | MREMAP_MAYMOVE, backup) == MAP_FAILED) {
    PLOGE("Failed to move ART page at %p to backup", (void *)page);

    munmap(backup, pagesize);

    return;
  }

  if (mmap((void *)page, pagesize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
    PLOGE("Failed to map anonymous ART page at %p", (void *)page);

    mremap(backup, pagesize, pagesize, MREMAP_FIXED | MREMAP_MAYMOVE, (void *)page);

    return;
  }

  memcpy((void *)page, backup, pagesize);
  jni_hook_list[jni_hook_list_count++] = (struct jni_hook_entry){ .orig = page, .backup = (uintptr_t)backup };
}

static bool can_hook_jni = false;
static jint MODIFIER_NATIVE = 0;
static jmethodID member_getModifiers = NULL;

void hook_jni_methods(JNIEnv *env, const char *clz, JNINativeMethod *methods, int numMethods) {
  if (!can_hook_jni) return;

  jclass clazz = (*env)->FindClass(env, clz);
  if (!clazz) {
    (*env)->ExceptionClear(env);

    memset(methods, 0, numMethods * sizeof(JNINativeMethod));

    return;
  }

  JNINativeMethod hooks[32];
  size_t hooks_count = 0;

  for (int i = 0; i < numMethods; i++) {
    bool is_static = false;

    JNINativeMethod *nm = &methods[i];
    jmethodID mid = (*env)->GetMethodID(env, clazz, nm->name, nm->signature);
    if (!mid) {
      (*env)->ExceptionClear(env);
      mid = (*env)->GetStaticMethodID(env, clazz, nm->name, nm->signature);
      is_static = true;
    }

    if (!mid) {
      (*env)->ExceptionClear(env);
      nm->fnPtr = NULL;

      continue;
    }

    jobject method = (*env)->ToReflectedMethod(env, clazz, mid, is_static);
    jint modifier = (*env)->CallIntMethod(env, method, member_getModifiers);
    if ((*env)->ExceptionCheck(env) || (modifier & MODIFIER_NATIVE) == 0) {
      (*env)->ExceptionClear(env);
      nm->fnPtr = NULL;

      (*env)->DeleteLocalRef(env, method);

      continue;
    }

    void *art_method = amethod_from_reflected_method(env, method);
    stash_art_page((uintptr_t)art_method + data_offset);

    if (hooks_count < 32)
      hooks[hooks_count++] = *nm;

    void *orig = amethod_get_data((uintptr_t)art_method);
    nm->fnPtr = orig;

    LOGV("replaced %s %s orig %p: %s", clz, nm->name, orig, nm->signature);

    (*env)->DeleteLocalRef(env, method);
  }

  if (hooks_count == 0) {
    (*env)->DeleteLocalRef(env, clazz);

    return;
  }

  (*env)->RegisterNatives(env, clazz, hooks, (jint)hooks_count);
  (*env)->DeleteLocalRef(env, clazz);
}

/* INFO: JNI method hook definitions */
#include "jni_hooks.h"

/* INFO: Sync non-ReZygisk ART mutations into backup so forked children/USAPs inherit
           an up-to-date page. */
static void sync_art_pages(void) {
  if (!jni_hook_list_count) return;

  size_t pagesize = (size_t)getpagesize();

  for (size_t i = 0; i < jni_hook_list_count; i++) {
    struct jni_hook_entry *entry = &jni_hook_list[i];

    /* Single-pass word scan: unchanged pages perform zero writes (no CoW) and
       mutated pages are only read once instead of memcmp + rescan. */
    for (size_t offset = 0; offset < pagesize; offset += sizeof(uintptr_t)) {
      uintptr_t orig_val = *(uintptr_t *)(entry->orig + offset);
      uintptr_t backup_val = *(uintptr_t *)(entry->backup + offset);
      if (orig_val == backup_val) continue;

      if (backup_val && (
          backup_val == (uintptr_t)nativeForkAndSpecialize_orig ||
          backup_val == (uintptr_t)nativeSpecializeAppProcess_orig ||
          backup_val == (uintptr_t)nativeForkSystemServer_orig)) {
        continue;
      }

      *(uintptr_t *)(entry->backup + offset) = orig_val;
    }
  }
}

/* INFO: Collect candidate libraries across Bionic, ReZygisk, and loaded modules without procfs */
static int collect_dl_libs(struct dl_phdr_info *info, size_t size, void *data) {
  (void) size;

  struct maps_info *maps = (struct maps_info *)data;
  if (!info->dlpi_name || info->dlpi_name[0] == '\0') return 0;

  for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) *phdr = &info->dlpi_phdr[i];
    if (phdr->p_type != PT_LOAD || phdr->p_offset != 0 || !(phdr->p_flags & PF_R)) continue;

    struct map_entry *new_maps = realloc(maps->maps, (maps->length + 1) * sizeof(struct map_entry));
    if (!new_maps) {
      LOGE("Failed to reallocate memory for maps");

      return 0;
    }

    /* INFO: The device and inode belong to the container when the library lives
               inside of an APK (e.g. /data/app/.../base.apk!/lib/arm64-v8a/x.so). */
    struct stat st;
    dev_t dev = 0;
    ino_t ino = 0;
    char *zip = strstr(info->dlpi_name, "!/");
    if (zip) {
      char *container = strndup(info->dlpi_name, (size_t)(zip - info->dlpi_name));
      if (container) {
        if (stat(container, &st) == 0) {
          dev = st.st_dev;
          ino = st.st_ino;
        }

        free(container);
      }
    } else if (stat(info->dlpi_name, &st) == 0) {
      dev = st.st_dev;
      ino = st.st_ino;
    }

    maps->maps = new_maps;
    maps->maps[maps->length++] = (struct map_entry){
      .start = (uintptr_t)info->dlpi_addr + phdr->p_vaddr,
      .end = (uintptr_t)info->dlpi_addr + phdr->p_vaddr + phdr->p_memsz,
      .offset = 0,
      .dev = dev,
      .inode = ino,
      .perms = PROT_READ,
      .is_private = true,
      .path = strdup(info->dlpi_name)
    };
    if (!maps->maps[maps->length - 1].path) {
      LOGE("Failed to duplicate path for %s", info->dlpi_name);

      return 0;
    }

    break;
  }

  return 0;
}

static struct maps_info *get_loaded_libraries(void) {
  struct maps_info *maps = calloc(1, sizeof(struct maps_info));
  if (!maps) return NULL;

  /* INFO: 1.: Libraries loaded by system linker */
  dl_iterate_phdr(collect_dl_libs, maps);

  /* INFO: 2.: ReZygisk itself (loaded via RCSOLoader) */
  if (start_addr && block_size > 0 && self_dev) {
    struct map_entry *new_maps = realloc(maps->maps, (maps->length + 1) * sizeof(struct map_entry));
    if (!new_maps) {
      LOGE("Failed to reallocate memory for maps");

      free_maps(maps);

      return NULL;
    }

    maps->maps = new_maps;
    maps->maps[maps->length++] = (struct map_entry) {
      .start = (uintptr_t)start_addr,
      .end = (uintptr_t)start_addr + block_size,
      .offset = 0,
      .dev = self_dev,
      .inode = self_ino,
      .perms = PROT_READ,
      .is_private = true,
      .path = strdup("/data/adb/modules/rezygisk/lib" LP_SELECT("", "64") "/libzygisk.so")
    };
    if (!maps->maps[maps->length - 1].path) {
      LOGE("Failed to duplicate path for ReZygisk");

      free_maps(maps);

      return NULL;
    }
  }

  /* INFO: 3.: Zygisk modules loaded via CSOLoader */
  for (size_t i = 0; i < zygisk_module_length; i++) {
    struct rezygisk_module *map = &zygisk_modules[i];
    if (!map->lib.lib_path || !map->lib.img || !map->lib.img->header) continue;

    struct map_entry *new_maps = realloc(maps->maps, (maps->length + 1) * sizeof(struct map_entry));
    if (!new_maps) {
      LOGE("Failed to reallocate memory for maps");

      continue;
    }

    maps->maps = new_maps;
    maps->maps[maps->length++] = (struct map_entry) {
      .start = (uintptr_t)map->lib.img->header,
      .end = (uintptr_t)map->lib.img->header + map->lib.img->size,
      .offset = 0,
      .dev = map->dev,
      .inode = map->ino,
      .perms = PROT_READ,
      .is_private = true,
      .path = strdup(map->lib.lib_path)
    };
  }

  if (maps->length == 0) {
    LOGE("Failed to find any loaded library");

    free_maps(maps);

    return NULL;
  }

  return maps;
}

static void initialize_jni_hook(void) {
  jint (*get_created_java_vms)(JavaVM **, jsize, jsize *) = (jint (*)(JavaVM **, jsize, jsize *))dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs");
  if (!get_created_java_vms) {
    struct maps_info *maps = get_loaded_libraries();
    if (!maps) {
      LOGE("Failed to get loaded libraries for plt_hook_register_v4");

      return;
    }

    for (size_t i = 0; i < maps->length; i++) {
      struct map_entry *map = &maps->maps[i];
      if (map->path && !strstr(map->path, "/libnativehelper.so")) continue;

      /* TODO: Add RTLD_NOLOAD? */
      void *handle = dlopen(map->path, RTLD_LAZY);
      if (!handle) {
        LOGE("Failed to dlopen %s: %s", map->path, dlerror());

        break;
      }

      get_created_java_vms = (jint (*)(JavaVM **, jsize, jsize *))dlsym(handle, "JNI_GetCreatedJavaVMs");
      dlclose(handle);

      break;
    }

    free_maps(maps);

    if (!get_created_java_vms) {
      LOGE("Failed to find JNI_GetCreatedJavaVMs");

      return;
    }
  }

  JavaVM *vm = NULL;
  jsize num = 0;
  jint res = get_created_java_vms(&vm, 1, &num);
  if (res != JNI_OK || !vm) return;

  JNIEnv *env = NULL;
  res = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
  if (res != JNI_OK || !env) return;

  jclass classMember = (*env)->FindClass(env, "java/lang/reflect/Member");
  if (classMember) member_getModifiers = (*env)->GetMethodID(env, classMember, "getModifiers", "()I");

  jclass classModifier = (*env)->FindClass(env, "java/lang/reflect/Modifier");
  if (classModifier) {
    jfieldID fieldId = (*env)->GetStaticFieldID(env, classModifier, "NATIVE", "I");
    if (fieldId) MODIFIER_NATIVE = (*env)->GetStaticIntField(env, classModifier, fieldId);
  }

  (*env)->DeleteLocalRef(env, classMember);
  (*env)->DeleteLocalRef(env, classModifier);

  if (!member_getModifiers || MODIFIER_NATIVE == 0) return;

  if (!amethod_init(env)) {
    LOGE("failed to init amethod");

    return;
  }

  can_hook_jni = true;
  do_hook_zygote(env);

  /* INFO: ART leaks through libc strings from ReZygisk. We immediately
             clear them here. */
  registers_clear();
}

/* INFO: Module registration and API functions */
static void api_plt_hook_register(const char *regex, const char *symbol, void *fn, void **backup) {
  if (!g_ctx || !regex || !symbol || !fn || g_ctx->register_info_count >= MAX_REGISTER_INFO) return;

  regex_t re;
  if (regcomp(&re, regex, REG_NOSUB) != 0) return;

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  g_ctx->register_info[g_ctx->register_info_count].regex = re;
  g_ctx->register_info[g_ctx->register_info_count].symbol = strdup(symbol);
  g_ctx->register_info[g_ctx->register_info_count].callback = fn;
  g_ctx->register_info[g_ctx->register_info_count].backup = backup;
  g_ctx->register_info_count++;

  pthread_mutex_unlock(&g_ctx->hook_info_lock);
}

static void api_plt_hook_exclude(const char *regex, const char *symbol) {
  if (!g_ctx || !regex || g_ctx->ignore_info_count >= MAX_IGNORE_INFO) return;

  regex_t re;
  if (regcomp(&re, regex, REG_NOSUB) != 0) return;

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  g_ctx->ignore_info[g_ctx->ignore_info_count].regex = re;
  g_ctx->ignore_info[g_ctx->ignore_info_count].symbol = symbol ? strdup(symbol) : NULL;
  g_ctx->ignore_info_count++;

  pthread_mutex_unlock(&g_ctx->hook_info_lock);
}

static bool api_plt_hook_commit(void) {
  if (!g_ctx || g_ctx->register_info_count == 0) return false;

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  struct maps_info *map_infos = get_loaded_libraries();
  if (!map_infos) {
    LOGE("Failed to scan maps for self");

    pthread_mutex_unlock(&g_ctx->hook_info_lock);

    return false;
  }

  bool any_failed = false;
  for (size_t i = 0; i < map_infos->length; i++) {
    struct map_entry *map = &map_infos->maps[i];
    if (map->offset != 0 || !map->is_private || !(map->perms & PROT_READ)) continue;

    for (size_t r = 0; r < g_ctx->register_info_count; r++) {
      struct register_info *reg = &g_ctx->register_info[r];
      if (regexec(&reg->regex, map->path, 0, NULL, 0) != 0) continue;

      bool ignored = false;
      for (size_t ig = 0; ig < g_ctx->ignore_info_count; ig++) {
        struct ignore_info *ign = &g_ctx->ignore_info[ig];
        if (regexec(&ign->regex, map->path, 0, NULL, 0) != 0) continue;
        if (ign->symbol && strcmp(ign->symbol, reg->symbol) != 0) continue;

        ignored = true;

        break;
      }

      if (!ignored && !plti_add_hook(&plti_ctx, map->path, reg->symbol, reg->callback, reg->backup)) {
        LOGE("Failed to register PLT hook for %s in %s", reg->symbol, map->path);

        any_failed = true;
      }
    }
  }

  free_maps(map_infos);

  /* INFO: Clear register_info and ignore_info */
  for (size_t i = 0; i < g_ctx->register_info_count; i++) {
    regfree(&g_ctx->register_info[i].regex);
    free(g_ctx->register_info[i].symbol);
  }
  g_ctx->register_info_count = 0;

  for (size_t i = 0; i < g_ctx->ignore_info_count; i++) {
    regfree(&g_ctx->ignore_info[i].regex);
    free(g_ctx->ignore_info[i].symbol);
  }
  g_ctx->ignore_info_count = 0;

  pthread_mutex_unlock(&g_ctx->hook_info_lock);

  return !any_failed;
}

static void api_plt_hook_register_v4(dev_t dev, ino_t inode, const char *symbol, void *fn, void **backup) {
  if (!g_ctx || !symbol || !fn) return;

  struct maps_info *maps = get_loaded_libraries();
  if (!maps) {
    LOGE("Failed to scan maps for plt_hook_register_v4");

    return;
  }

  uintptr_t lib_start = 0;
  const char *lib_path = NULL;
  for (size_t i = 0; i < maps->length; i++) {
    struct map_entry *entry = &maps->maps[i];
    if (entry->dev != dev || entry->inode != inode) continue;

    lib_start = entry->start;
    lib_path = entry->path;

    break;
  }

  if (!lib_path) {
    LOGE("Failed to find library with dev %zu and inode %zu for hook %s", (size_t)dev, (size_t)inode, symbol);

    free_maps(maps);

    return;
  }

  char *lib_path_copy = strdup(lib_path);
  if (!lib_path_copy) {
    LOGE("Failed to duplicate library path for hook %s: %s", symbol, lib_path);

    free_maps(maps);

    return;
  }

  free_maps(maps);

  if (!plti_add_manual_lib(&plti_ctx, lib_path_copy, lib_start)) {
    LOGE("Failed to add manual library for hook %s: %s", symbol, lib_path_copy);

    free(lib_path_copy);

    return;
  }

  char *symbol_copy = strdup(symbol);
  if (!symbol_copy) {
    LOGE("Failed to duplicate symbol name for hook %s in %s", symbol, lib_path_copy);

    free(lib_path_copy);

    return;
  }

  if (!plt_hook_list_add(lib_path_copy, symbol_copy, fn, backup)) {
    LOGE("Failed to add plt_hook entry for %s in %s", symbol, lib_path_copy);

    free(lib_path_copy);
    free(symbol_copy);

    return;
  }
}

static void api_exempt_fd(int fd) {
  if (!g_ctx) return;

  if (FLAG_GET(g_ctx, POST_SPECIALIZE) || FLAG_GET(g_ctx, SKIP_FD_SANITIZATION)) return;
  if (!FLAG_GET(g_ctx, APP_FORK_AND_SPECIALIZE)) return;
  if (g_ctx->exempted_fds_count >= MAX_EXEMPTED_FDS) return;

  g_ctx->exempted_fds[g_ctx->exempted_fds_count++] = fd;

  return;
}

static bool api_plt_hook_commit_v4(void) {
  if (!g_ctx) return false;

  bool any_failed = false;
  for (size_t i = 0; i < plt_hook_list_count; i++) {
    struct plt_hook_entry *entry = &plt_hook_list[i];
    if (!plti_add_hook(&plti_ctx, entry->lib_path, entry->symbol, entry->new_func, entry->backup)) {
      LOGE("Failed to register plt_hook \"%s\" in %s with PLTI", entry->symbol, entry->lib_path);

      any_failed = true;
    }
  }

  if (plt_hook_list) {
    for (size_t i = 0; i < plt_hook_list_count; i++) {
      free((void *)plt_hook_list[i].lib_path);
      free((void *)plt_hook_list[i].symbol);
    }

    free(plt_hook_list);
    plt_hook_list = NULL;
    plt_hook_list_count = 0;
  }

  return !any_failed;
}

/* INFO: Avoid common mistakes of not utilizing implementation member (impl) when calling
           any Zygisk API functions by logging that error. */
#define RZID_MAGIC ('R' + 'Z' + 'I' + 'D')
#define ENCODE_ID(id) ((void *)((size_t)(id) + RZID_MAGIC))
#define DECODE_ID(ptr) ((size_t)(ptr) - RZID_MAGIC)

static int api_connect_companion(void *id) {
  if (!g_ctx) return -1;

  if ((size_t)id < RZID_MAGIC || (size_t)id >= RZID_MAGIC + zygisk_module_length) {
    LOGE("Invalid (encoded) module id %zu", (size_t)id);

    return -1;
  }

  return rezygiskd_connect_companion(zygisk_modules[DECODE_ID(id)].daemon_index);
}

static void api_set_option(void *id, enum rezygisk_options opt) {
  if (!g_ctx) return;

  if ((size_t)id < RZID_MAGIC || (size_t)id >= RZID_MAGIC + zygisk_module_length) {
    LOGE("Invalid (encoded) module id %zu", (size_t)id);

    return;
  }

  switch (opt) {
    case FORCE_DENYLIST_UNMOUNT: {
      FLAG_SET(g_ctx, DO_REVERT_UNMOUNT);

      break;
    }
    case DLCLOSE_MODULE_LIBRARY: {
      struct rezygisk_module *m_lib = &zygisk_modules[DECODE_ID(id)];
      m_lib->unload = true;

      break;
    }
  }
}

static int api_get_module_dir(void *id) {
  if (!g_ctx) return -1;

  if ((size_t)id < RZID_MAGIC || (size_t)id >= RZID_MAGIC + zygisk_module_length) {
    LOGE("Invalid (encoded) module id %zu", (size_t)id);

    return -1;
  }

  return rezygiskd_get_module_dir(zygisk_modules[DECODE_ID(id)].daemon_index);
}

static uint32_t api_get_flags(void) {
  if (!g_ctx) return 0;

  return (g_ctx->info_flags & ~PRIVATE_MASK);
}

bool rezygisk_module_register(struct rezygisk_api *api, struct rezygisk_abi const *target_module) {
  if (!g_ctx || !api || !target_module || target_module->api_version > REZYGISK_API_VERSION) return false;

  LOGD("Registering module with API version %ld", target_module->api_version);

  struct rezygisk_module *m = &zygisk_modules[DECODE_ID(api->impl)];
  m->abi = *target_module;
  m->api = *api;

  api->hook_jni_native_methods = hook_jni_methods;
  if (target_module->api_version >= 4) {
    api->plt_hook_register_v4 = api_plt_hook_register_v4;
    api->exempt_fd = api_exempt_fd;
    api->plt_hook_commit = api_plt_hook_commit_v4;
  } else {
    api->plt_hook_register = api_plt_hook_register;
    api->plt_hook_exclude = api_plt_hook_exclude;
    api->plt_hook_commit = api_plt_hook_commit;
  }

  api->connect_companion = api_connect_companion;
  api->set_option = api_set_option;

  if (target_module->api_version >= 2) {
    api->get_module_dir = api_get_module_dir;
    api->get_flags = api_get_flags;
  }

  return true;
}

/* INFO: Signal mask helper */
static int sigmask(int how, int signum) {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, signum);

  return sigprocmask(how, &set, NULL);
}

static bool load_modules_only(void);

/* INFO: Match mounts that are likely module bind/tmpfs overlays removed in target app
         mount namespaces. Stock read-only partition overlays/erofs stay untouched. */
static bool rz_is_risky_mntent(const struct mntent *ent) {
  if (!ent || !ent->mnt_dir) return true;

  const char *fs = ent->mnt_fsname ? ent->mnt_fsname : "";
  const char *dir = ent->mnt_dir;
  const char *type = ent->mnt_type ? ent->mnt_type : "";

  if (strstr(fs, "/adb/") || strstr(dir, "/adb/")) return true;
  if (strstr(dir, "/cacerts") || strstr(dir, "dex2oat")) return true;
  if (strcmp(dir, "/system/etc/hosts") == 0) return true;

  /* Bind mounts of f2fs/ext4 files from /data onto system-like partitions. */
  if (strcmp(type, "f2fs") == 0 || strcmp(type, "ext4") == 0) {
    if (strncmp(dir, "/system/", 8) == 0 ||
        strncmp(dir, "/system_ext/", 12) == 0 ||
        strncmp(dir, "/product/", 9) == 0 ||
        strncmp(dir, "/vendor/", 8) == 0 ||
        strncmp(dir, "/odm/", 5) == 0 ||
        strncmp(dir, "/my_product/", 12) == 0) {
      return true;
    }
    if (strncmp(dir, "/data/oplus/", 12) == 0) return true;
  }

  return false;
}

/* INFO: Keep zygote's stock EOF mntent TLS sample whenever the tail mount is safe.
         Only rewind to the last safe entry if the tail entry is a risky module mount
         that would disappear after setuid unmounting. Runs only in zygote (zero child IO). */
static void rz_pin_zygote_mntent_tls(bool *done) {
  *done = true;

  FILE *fp = setmntent("/proc/mounts", "r");
  if (!fp) return;

  int idx = 0;
  int last_safe_idx = -1;
  bool last_was_risky = false;
  struct mntent *ent;

  while ((ent = getmntent(fp)) != NULL) {
    if (!rz_is_risky_mntent(ent)) {
      last_safe_idx = idx;
      last_was_risky = false;
    } else {
      last_was_risky = true;
    }
    idx++;
  }

  /* Fast path: tail entry is already stock/safe, keep authentic EOF state. */
  if (!last_was_risky || last_safe_idx < 0) {
    endmntent(fp);
    return;
  }

  /* Slow path: rewind once and land on the last safe entry before EOF. */
  rewind(fp);
  idx = 0;
  while (getmntent(fp) != NULL) {
    if (idx == last_safe_idx) break;
    idx++;
  }
  endmntent(fp);
}

struct rz_linux_dirent64 {
  uint64_t d_ino;
  int64_t d_off;
  unsigned short d_reclen;
  unsigned char d_type;
  char d_name[];
};

static void rz_snapshot_allowed_fds(struct zygisk_context *ctx, bool record_allowed) {
  if (record_allowed) ctx->fds_snapshot_valid = false;

  int dfd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) {
    PLOGE("Failed to open /proc/self/fd");
    return;
  }

  bool ok = true;
  char buf[2048];
  for (;;) {
    long nread = syscall(SYS_getdents64, dfd, buf, sizeof(buf));
    if (nread < 0) {
      if (errno == EINTR) continue;
      PLOGE("Failed to read /proc/self/fd");
      ok = false;
      break;
    }
    if (nread == 0) break;

    for (long pos = 0; pos < nread;) {
      struct rz_linux_dirent64 *d = (struct rz_linux_dirent64 *)(buf + pos);
      if (d->d_reclen == 0 || pos + d->d_reclen > nread) {
        LOGE("Corrupt getdents64 entry while snapshotting fds");
        ok = false;
        break;
      }
      int fd = parse_int(d->d_name);
      if (fd >= 0 && fd != dfd) {
        if (fd >= MAX_FD_SIZE) close(fd);
        else if (record_allowed) ctx->allowed_fds[fd] = 1;
      }
      pos += d->d_reclen;
    }
    if (!ok) break;
  }

  close(dfd);
  if (record_allowed) ctx->fds_snapshot_valid = ok;
}

static bool rz_has_eligible_module(const struct zygisk_context *ctx);

static void rz_fork_pre(struct zygisk_context *ctx) {
  static bool zygote_mntent_pinned = false;
  static bool zygote_app_mntent_pinned = false;

  /* INFO: Do our own fork before loading any 3rd party code.
              First block SIGCHLD, unblock after original fork is done.
  */
  sigmask(SIG_BLOCK, SIGCHLD);
  if (__builtin_expect(!zygote_mntent_pinned, 0)) {
    rz_pin_zygote_mntent_tls(&zygote_mntent_pinned);
  }
  if (__builtin_expect(!zygote_app_mntent_pinned && FLAG_GET(ctx, APP_FORK_AND_SPECIALIZE), 0)) {
    rz_pin_zygote_mntent_tls(&zygote_app_mntent_pinned);
  }
  /* INFO: If flags are resolved and no module can run in this process, skip
              both procfs fd scans completely. */
  if (!FLAG_GET(ctx, SKIP_FD_SANITIZATION) &&
      (ctx->info_flags_resolved || FLAG_GET(ctx, SERVER_FORK_AND_SPECIALIZE)) &&
      !rz_has_eligible_module(ctx)) {
    FLAG_SET(ctx, SKIP_FD_SANITIZATION);
  }
  ctx->pid = new_fork();
  if (ctx->pid != 0) return;

  /* INFO: Even when fd sanitization is skipped (no eligible module), still
              close high fds (>= MAX_FD_SIZE) in the child without recording
              allowed_fds or running the second scan. */
  if (FLAG_GET(ctx, SKIP_FD_SANITIZATION)) {
    rz_snapshot_allowed_fds(ctx, false);
    return;
  }

  /* INFO: Snapshot allowed fds strictly in the child process so zygote's own
              high fds are never closed and no pre-fork fd race exists. */
  rz_snapshot_allowed_fds(ctx, true);
}

static void mark_fds_allowed(struct zygisk_context *ctx, JNIEnv *env, jintArray fdsArray) {
  if (!fdsArray) return;

  jint *arr = (*env)->GetIntArrayElements(env, fdsArray, NULL);
  jint len = (*env)->GetArrayLength(env, fdsArray);

  for (jint i = 0; i < len; ++i) {
    int fd = arr[i];
    if (fd >= 0 && fd < MAX_FD_SIZE) ctx->allowed_fds[fd] = 1;
  }

  (*env)->ReleaseIntArrayElements(env, fdsArray, arr, JNI_ABORT);
}

static void rz_sanitize_fds(struct zygisk_context *ctx) {
  if (FLAG_GET(ctx, SKIP_FD_SANITIZATION)) return;

  if (FLAG_GET(ctx, APP_FORK_AND_SPECIALIZE)) {
    jintArray fdsToIgnore = ctx->args.app->fds_to_ignore ? *ctx->args.app->fds_to_ignore : NULL;
    mark_fds_allowed(ctx, ctx->env, fdsToIgnore);

    if (ctx->exempted_fds_count > 0) {
      jint len = fdsToIgnore ? (*ctx->env)->GetArrayLength(ctx->env, fdsToIgnore) : 0;
      jintArray newArray = (*ctx->env)->NewIntArray(ctx->env, (jsize)(len + ctx->exempted_fds_count));
      if (newArray) {
        if (fdsToIgnore && len > 0) {
          jint *arr = (*ctx->env)->GetIntArrayElements(ctx->env, fdsToIgnore, NULL);
          (*ctx->env)->SetIntArrayRegion(ctx->env, newArray, 0, len, arr);
          (*ctx->env)->ReleaseIntArrayElements(ctx->env, fdsToIgnore, arr, JNI_ABORT);
          (*ctx->env)->DeleteLocalRef(ctx->env, fdsToIgnore);
        }

        (*ctx->env)->SetIntArrayRegion(ctx->env, newArray, len, (jsize)ctx->exempted_fds_count, ctx->exempted_fds);
        for (size_t i = 0; i < ctx->exempted_fds_count; i++) {
          int fd = ctx->exempted_fds[i];
          if (fd >= 0 && fd < MAX_FD_SIZE) ctx->allowed_fds[fd] = 1;
        }

        *ctx->args.app->fds_to_ignore = newArray;
        FLAG_SET(ctx, SKIP_FD_SANITIZATION);
      }
    }
  }

  if (ctx->pid != 0) return;

  /* INFO: If no module executed and no fd was exempted in the child, ReZygisk
              opened no persistent fd after fork (IPC ran pre-fork in zygote). */
  if (ctx->exempted_fds_count == 0 && !ctx->ran_any_module) return;

  /* INFO: Never close child fds against an empty or incomplete allowed_fds table. */
  if (!ctx->fds_snapshot_valid) {
    LOGE("Skipping fd sanitization because allowed_fds snapshot failed");
    return;
  }

  /* INFO: Close all forbidden fds to prevent crashing (stack getdents64, no heap alloc). */
  int dfd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) {
    PLOGE("Failed to open /proc/self/fd");

    return;
  }

  char buf[2048];
  for (;;) {
    long nread = syscall(SYS_getdents64, dfd, buf, sizeof(buf));
    if (nread < 0) {
      if (errno == EINTR) continue;
      PLOGE("Failed to read /proc/self/fd");
      break;
    }
    if (nread == 0) break;

    for (long pos = 0; pos < nread;) {
      struct rz_linux_dirent64 *d = (struct rz_linux_dirent64 *)(buf + pos);
      if (d->d_reclen == 0 || pos + d->d_reclen > nread) break;
      int fd = parse_int(d->d_name);
      if (fd >= 0 && fd < MAX_FD_SIZE && fd != dfd && !ctx->allowed_fds[fd]) {
        close(fd);
        LOGW("Closed leaked fd: %d", fd);
      }
      pos += d->d_reclen;
    }
  }

  close(dfd);
}

static void rz_fork_post(struct zygisk_context *ctx __attribute__((unused))) {
  sigmask(SIG_UNBLOCK, SIGCHLD);
  g_ctx = NULL;
}

static bool rz_module_is_server_only(const char *lib_path) {
  const char *z = strstr(lib_path, "/zygisk/");
  if (!z) return false;

  size_t prefix_len = (size_t)(z - lib_path);
  char pkg_dir[PATH_MAX];
  if (prefix_len + sizeof("/packages") > sizeof(pkg_dir)) return false;

  memcpy(pkg_dir, lib_path, prefix_len);
  memcpy(pkg_dir + prefix_len, "/packages", sizeof("/packages"));

  int dfd = open(pkg_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) return false;

  bool has_android = false;
  bool has_other = false;
  char buf[1024];
  for (;;) {
    long nread = syscall(SYS_getdents64, dfd, buf, sizeof(buf));
    if (nread <= 0) break;

    for (long pos = 0; pos < nread;) {
      struct rz_linux_dirent64 *d = (struct rz_linux_dirent64 *)(buf + pos);
      const char *name = d->d_name;
      if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
        if (strcmp(name, "android") == 0) has_android = true;
        else has_other = true;
      }
      pos += d->d_reclen;
    }
    if (has_other) break;
  }

  close(dfd);
  return has_android && !has_other;
}

#define RZ_MODULE_SCOPE_CONF "/data/adb/modules/rezygisk/module_scope.conf"

struct rz_scope_entry {
  char *mod_id;
  char *scope_pkgs;
};

struct rz_scope_table {
  struct rz_scope_entry *entries;
  size_t count;
};

static void rz_scope_table_load(struct rz_scope_table *tbl) {
  tbl->entries = NULL;
  tbl->count = 0;

  FILE *fp = fopen(RZ_MODULE_SCOPE_CONF, "r");
  if (!fp) return;

  size_t cap = 0;
  char line[1024];
  while (fgets(line, sizeof(line), fp) != NULL) {
    char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '\0' || *p == '\n' || *p == '\r' || *p == '#' || *p == ';')
      continue;

    char *eq = strchr(p, '=');
    if (!eq) continue;

    char *key_end = eq;
    while (key_end > p && (key_end[-1] == ' ' || key_end[-1] == '\t'))
      key_end--;
    size_t key_len = (size_t)(key_end - p);
    if (key_len == 0) continue;

    char *val = eq + 1;
    while (*val == ' ' || *val == '\t') val++;
    size_t vlen = strlen(val);
    while (vlen > 0 && (val[vlen - 1] == '\n' || val[vlen - 1] == '\r' ||
                        val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) {
      val[--vlen] = '\0';
    }
    if (vlen == 0) continue;

    bool merged = false;
    for (size_t j = 0; j < tbl->count; j++) {
      struct rz_scope_entry *e = &tbl->entries[j];
      if (e->mod_id && strlen(e->mod_id) == key_len && memcmp(e->mod_id, p, key_len) == 0) {
        size_t old_len = e->scope_pkgs ? strlen(e->scope_pkgs) : 0;
        if (old_len == 0) {
          char *dup = strdup(val);
          if (dup) {
            free(e->scope_pkgs);
            e->scope_pkgs = dup;
          }
        } else if (old_len <= SIZE_MAX - vlen - 2) {
          char *combined = malloc(old_len + 1 + vlen + 1);
          if (combined) {
            memcpy(combined, e->scope_pkgs, old_len);
            combined[old_len] = ',';
            memcpy(combined + old_len + 1, val, vlen + 1);
            free(e->scope_pkgs);
            e->scope_pkgs = combined;
          } else {
            LOGW("module_scope.conf: failed to merge duplicate scope entry");
          }
        }
        merged = true;
        break;
      }
    }
    if (merged) continue;

    if (tbl->count == cap) {
      size_t new_cap = cap ? cap * 2 : 8;
      struct rz_scope_entry *ne = NULL;
      if (new_cap > cap && new_cap <= SIZE_MAX / sizeof(*ne)) {
        ne = realloc(tbl->entries, new_cap * sizeof(*ne));
      }
      if (!ne && cap < SIZE_MAX / sizeof(*ne) - 1) {
        new_cap = cap + 1;
        ne = realloc(tbl->entries, new_cap * sizeof(*ne));
      }
      if (!ne) {
        LOGW("module_scope.conf: skipping entry due to table realloc failure");
        continue;
      }
      tbl->entries = ne;
      cap = new_cap;
    }

    char *mod_id = strndup(p, key_len);
    char *scope_pkgs = strdup(val);
    if (!mod_id || !scope_pkgs) {
      LOGW("module_scope.conf: skipping entry due to string allocation failure");
      free(mod_id);
      free(scope_pkgs);
      continue;
    }
    tbl->entries[tbl->count].mod_id = mod_id;
    tbl->entries[tbl->count].scope_pkgs = scope_pkgs;
    tbl->count++;
  }

  fclose(fp);
}

static char *rz_scope_table_take(struct rz_scope_table *tbl, const char *lib_path) {
  if (!tbl || tbl->count == 0) return NULL;

  const char *z = strstr(lib_path, "/zygisk/");
  if (!z) return NULL;

  const char *mod_end = z;
  const char *mod_start = mod_end;
  while (mod_start > lib_path && mod_start[-1] != '/') mod_start--;
  size_t mod_len = (size_t)(mod_end - mod_start);
  if (mod_len == 0) return NULL;

  for (size_t i = 0; i < tbl->count; i++) {
    struct rz_scope_entry *e = &tbl->entries[i];
    if (!e->mod_id || !e->scope_pkgs) continue;
    if (strlen(e->mod_id) == mod_len && memcmp(e->mod_id, mod_start, mod_len) == 0) {
      char *res = e->scope_pkgs;
      e->scope_pkgs = NULL;
      return res;
    }
  }
  return NULL;
}

static void rz_scope_table_free(struct rz_scope_table *tbl) {
  for (size_t i = 0; i < tbl->count; i++) {
    free(tbl->entries[i].mod_id);
    free(tbl->entries[i].scope_pkgs);
  }
  free(tbl->entries);
  tbl->entries = NULL;
  tbl->count = 0;
}

static bool rz_scope_matches_process(const char *scope_pkgs,
                                     const char *process,
                                     bool is_server) {
  if (!scope_pkgs || !*scope_pkgs) return true;

  const char *p = scope_pkgs;
  while (*p) {
    while (*p == ' ' || *p == '\t' || *p == ',') p++;
    if (!*p) break;

    const char *start = p;
    while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
    size_t len = (size_t)(p - start);
    if (len == 0) continue;

    if (is_server) {
      if ((len == 13 && memcmp(start, "system_server", 13) == 0) ||
          (len == 7 && memcmp(start, "android", 7) == 0) ||
          (len == 1 && start[0] == '*')) {
        return true;
      }
      continue;
    }

    if (!process || !*process) continue;
    if (len == 1 && start[0] == '*') return true;

    if (start[len - 1] == '*') {
      size_t pfx_len = len - 1;
      if (strncmp(process, start, pfx_len) == 0) return true;
      continue;
    }

    /* Exact package match OR sub-process match (<pkg>:<suffix>). */
    if (strncmp(process, start, len) == 0 &&
        (process[len] == '\0' || process[len] == ':')) {
      return true;
    }
  }
  return false;
}

static bool load_modules_only(void) {
  struct zygisk_modules ms;
  if (!rezygiskd_read_modules(&ms)) {
    LOGE("Failed to read modules from ReZygiskd");

    return false;
  }

  zygisk_modules = (struct rezygisk_module *)malloc(ms.modules_count * sizeof(struct rezygisk_module));
  if (!zygisk_modules) {
    LOGE("Failed to allocate memory for modules");

    free_modules(&ms);

    return false;
  }

  struct rz_scope_table scope_tbl;
  rz_scope_table_load(&scope_tbl);

  size_t daemon_idx = 0;
  for (size_t i = 0; i < ms.modules_count; i++) {
    const char *lib_path = ms.modules[i];
    bool is_lsposed = (strstr(lib_path, "/zygisk_lsposed/") != NULL);
    bool server_only = rz_module_is_server_only(lib_path);

    struct stat st;
    if (stat(lib_path, &st) != 0) {
      PLOGE("Failed to stat module [%s]", lib_path);
      if (!rezygiskd_remove_module(daemon_idx)) {
        LOGW("Failed to remove module [%s] at daemon index %zu", lib_path, daemon_idx);
        daemon_idx++;
      }
      continue;
    }

    struct rezygisk_module *m = &zygisk_modules[zygisk_module_length];
    memset(m, 0, sizeof(*m));
    m->dev = st.st_dev;
    m->ino = st.st_ino;
    m->daemon_index = daemon_idx;
    m->api.register_module = rezygisk_module_register;
    m->api.impl = ENCODE_ID((void *)zygisk_module_length);
    m->unload = false;
    m->is_lsposed = is_lsposed;
    m->server_only = server_only;

    /* INFO: Lazy-load zygisk_lsposed and scope-configured modules in matching
               children only so zygote64 and unrelated apps never map/unmap them. */
    char *scope_pkgs = is_lsposed ? NULL : rz_scope_table_take(&scope_tbl, lib_path);
    if (is_lsposed || scope_pkgs) {
      m->lazy_path = strdup(lib_path);
      if (!m->lazy_path) {
        LOGE("Failed to duplicate lazy path for [%s]", lib_path);
        free(scope_pkgs);
        if (!rezygiskd_remove_module(daemon_idx)) {
          LOGW("Failed to remove module [%s] at daemon index %zu", lib_path, daemon_idx);
          daemon_idx++;
        }
        continue;
      }
      m->scope_pkgs = scope_pkgs;
      m->lazy_load = true;
      m->lazy_loaded = false;
      if (scope_pkgs) {
        LOGD("Deferred module [%s] for lazy load (scope=%s)", lib_path, scope_pkgs);
      } else {
        LOGD("Deferred module [%s] for lazy scoped load", lib_path);
      }
      daemon_idx++;
      zygisk_module_length++;
      continue;
    }

    if (!csoloader_load(&m->lib, lib_path)) {
      LOGE("Failed to load module [%s]", lib_path);
      if (!rezygiskd_remove_module(daemon_idx)) {
        LOGW("Failed to remove module [%s] at daemon index %zu", lib_path, daemon_idx);
        daemon_idx++;
      }
      continue;
    }

    void *entry = csoloader_get_symbol(&m->lib, "zygisk_module_entry");
    if (!entry) {
      LOGE("Failed to find entry point in module [%s]", lib_path);
      csoloader_unload(&m->lib);
      if (!rezygiskd_remove_module(daemon_idx)) {
        LOGW("Failed to remove module [%s] at daemon index %zu", lib_path, daemon_idx);
        daemon_idx++;
      }
      continue;
    }

    if (m->server_only) {
      m->lazy_path = strdup(lib_path);
      if (!m->lazy_path) {
        LOGW("Failed to duplicate reload path for server_only module [%s]", lib_path);
      }
    }

    m->zygisk_module_entry = (void (*)(void *, void *))entry;
    LOGD("Loaded module [%s]. Entry: %p", lib_path, entry);
    if (m->server_only)
      LOGD("Module [%s] marked server_only (packages/android)", lib_path);
    daemon_idx++;
    zygisk_module_length++;
  }

  rz_scope_table_free(&scope_tbl);
  free_modules(&ms);

  return true;
}

static bool rz_ensure_module_loaded(struct rezygisk_module *m) {
  if (!m->lazy_load || m->lazy_loaded) return true;
  if (!m->lazy_path) return false;

#ifndef NDEBUG
  struct timespec t0, t1;
  clock_gettime(CLOCK_MONOTONIC, &t0);
#endif

  if (!csoloader_load(&m->lib, m->lazy_path)) {
    LOGE("Failed to lazy-load module [%s]", m->lazy_path);
    return false;
  }

  void *entry = csoloader_get_symbol(&m->lib, "zygisk_module_entry");
  if (!entry) {
    LOGE("Failed to find entry point in lazy module [%s]", m->lazy_path);
    csoloader_unload(&m->lib);
    return false;
  }

  m->zygisk_module_entry = (void (*)(void *, void *))entry;
  m->lazy_loaded = true;

#ifndef NDEBUG
  clock_gettime(CLOCK_MONOTONIC, &t1);
  long long us = (long long)(t1.tv_sec - t0.tv_sec) * 1000000LL +
                 (long long)(t1.tv_nsec - t0.tv_nsec) / 1000LL;
  LOGD("Lazy-loaded [%s] in %lld us", m->lazy_path, us);
#endif
  return true;
}

static bool rz_has_eligible_module(const struct zygisk_context *ctx) {
  bool skip_lsposed = (ctx->info_flags & PROCESS_SKIP_LSPOSED) != 0;
  bool is_server = FLAG_GET(ctx, SERVER_FORK_AND_SPECIALIZE);
  bool is_app = FLAG_GET(ctx, APP_SPECIALIZE) || FLAG_GET(ctx, APP_FORK_AND_SPECIALIZE);

  for (size_t i = 0; i < zygisk_module_length; i++) {
    const struct rezygisk_module *m = &zygisk_modules[i];
    if ((skip_lsposed && m->is_lsposed) || (is_app && m->server_only) ||
        (m->scope_pkgs && !rz_scope_matches_process(m->scope_pkgs, ctx->process, is_server))) {
      continue;
    }
    return true;
  }
  return false;
}

static void rz_run_modules_pre(struct zygisk_context *ctx) {
  bool skip_lsposed = (ctx->info_flags & PROCESS_SKIP_LSPOSED) != 0;
  bool is_app = FLAG_GET(ctx, APP_SPECIALIZE);
  bool is_server = FLAG_GET(ctx, SERVER_FORK_AND_SPECIALIZE);
  ctx->skip_module_mask = 0;
  for (size_t i = 0; i < zygisk_module_length; i++) {
    struct rezygisk_module *m = &zygisk_modules[i];
    if ((skip_lsposed && m->is_lsposed) || (is_app && m->server_only) ||
        (m->scope_pkgs && !rz_scope_matches_process(m->scope_pkgs, ctx->process, is_server))) {
      if (i < 64) ctx->skip_module_mask |= (1ULL << i);
      m->unload = true;
      continue;
    }

    if (!rz_ensure_module_loaded(m)) {
      m->unload = true;
      continue;
    }

    ctx->ran_any_module = true;
    rz_module_call_on_load(m, ctx->env);

    if (is_app) rz_module_call_pre_app_specialize(m, ctx->args.app);
    else if (is_server) rz_module_call_pre_server_specialize(m, ctx->args.server);
  }
}

static void rz_run_modules_post(struct zygisk_context *ctx) {
  FLAG_SET(ctx, POST_SPECIALIZE);
  bool skip_lsposed = (ctx->info_flags & PROCESS_SKIP_LSPOSED) != 0;
  bool is_app = FLAG_GET(ctx, APP_SPECIALIZE);
  bool is_server = FLAG_GET(ctx, SERVER_FORK_AND_SPECIALIZE);

  size_t modules_unloaded = 0;
  if (is_app && !ctx->info_flags_resolved) {
    /* pre_app_specialize was skipped when flags failed to resolve; abandon
       inherited/loaded modules without running unmatched post callbacks,
       destructors, atexit hooks, or unmapping zygote-initialized mappings. */
    size_t modules_abandoned = 0;
    for (size_t i = 0; i < zygisk_module_length; i++) {
      struct rezygisk_module *m = &zygisk_modules[i];
      if ((m->lazy_load && !m->lazy_loaded) || !m->lib.img) continue;
      if (csoloader_abandon(&m->lib)) modules_abandoned++;
    }
    if (zygisk_module_length > 0)
      LOGD("Flags unresolved; skipped post callbacks and abandoned %zu/%zu modules",
           modules_abandoned, zygisk_module_length);
    return;
  }
  for (size_t i = 0; i < zygisk_module_length; i++) {
    struct rezygisk_module *m = &zygisk_modules[i];
    bool skipped = (i < 64)
                       ? ((ctx->skip_module_mask & (1ULL << i)) != 0)
                       : ((skip_lsposed && m->is_lsposed) || (is_app && m->server_only) ||
                          (m->scope_pkgs && !rz_scope_matches_process(m->scope_pkgs, ctx->process, is_server)));
    if (skipped) {
      if (m->lazy_load && !m->lazy_loaded) continue;
      if (csoloader_unload(&m->lib)) modules_unloaded++;
      continue;
    }
    if (m->lazy_load && !m->lazy_loaded) continue;

    if (is_app) rz_module_call_post_app_specialize(m, ctx->args.app);
    else if (is_server) rz_module_call_post_server_specialize(m, ctx->args.server);

    if (!m->unload) {
      LOGD("Abandoning module library at %p", &m->lib);

      csoloader_abandon(&m->lib);

      continue;
    }

    if (!csoloader_unload(&m->lib)) {
      LOGE("Failed to unload module library");

      continue;
    }

    modules_unloaded++;
  }

  if (zygisk_module_length > 0)
    LOGD("Modules unloaded: %zu/%zu", modules_unloaded, zygisk_module_length);
}

#define RZ_FLAGS_PREFORK_TIMEOUT_MS 50
#define RZ_FLAGS_CHILD_TIMEOUT_MS   150
#define RZ_FLAGS_BACKOFF_MS         2000

static int64_t rz_monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
  return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void rz_resolve_process_flags(struct zygisk_context *ctx, int timeout_ms) {
  if (ctx->info_flags_resolved) return;

  uid_t uid = *ctx->args.app->uid;
  if (IS_ISOLATED_SERVICE(uid) && ctx->args.app->app_data_dir) {
    const char *data_dir = (*ctx->env)->GetStringUTFChars(ctx->env, *ctx->args.app->app_data_dir, NULL);
    if (!data_dir) {
      LOGE("Failed to get app data directory");

      return;
    }

    struct stat st;
    if (stat(data_dir, &st) == -1) {
      PLOGE("Failed to stat app data directory [%s]", data_dir);

      (*ctx->env)->ReleaseStringUTFChars(ctx->env, *ctx->args.app->app_data_dir, data_dir);

      return;
    }

    uid = st.st_uid;
    LOGD("Isolated service being related to UID %d, app data dir: %s", uid, data_dir);

    (*ctx->env)->ReleaseStringUTFChars(ctx->env, *ctx->args.app->app_data_dir, data_dir);
  }

  uint32_t flags = 0;
  uint32_t claim_gen = 0;
  if (!rezygiskd_get_process_flags(uid, ctx->process, &flags, &claim_gen, timeout_ms)) {
    LOGW("Failed to resolve process flags for [%s] (uid=%u); will retry", ctx->process, uid);
    return;
  }

  ctx->info_flags = flags;
  ctx->first_claim_gen = claim_gen;
  ctx->info_flags_resolved = true;
}

static void rz_app_specialize_pre(struct zygisk_context *ctx) {
  FLAG_SET(ctx, APP_SPECIALIZE);

  if (!ctx->info_flags_resolved && !ctx->skip_child_flags_retry) {
    rz_resolve_process_flags(ctx, RZ_FLAGS_CHILD_TIMEOUT_MS);
  }
  if (!ctx->info_flags_resolved) return;
  bool kernel_mnt_takeover = (ctx->info_flags & PROCESS_KERNEL_MNT_GUARD_TAKEOVER) != 0;
  /* INFO: To ensure we are really using a clean mount namespace, we use
              the first process it as reference for clean mount namespace,
              before it even does something, so that it will be clean yet
              with expected mounts.

           To avoid duplication, we will bypass this update_mnt_ns if we
             are going to execute it later, as the app will be in the
             denylist.
  */
  if (!kernel_mnt_takeover &&
      (ctx->info_flags & PROCESS_IS_FIRST_STARTED) == PROCESS_IS_FIRST_STARTED &&
      (ctx->info_flags & PROCESS_ON_DENYLIST) == 0 &&
      (ctx->info_flags & PROCESS_IS_MANAGER) == 0
  ) {
    update_mnt_ns(Clean, true, &ctx->first_claim_gen);
  }

  if ((ctx->info_flags & PROCESS_IS_MANAGER) == PROCESS_IS_MANAGER) {
    LOGD("Manager process detected. Notifying that Zygisk has been enabled.");


    /* INFO: This environment variable is related to Magisk Zygisk/Manager. It
               it used by Magisk's Zygisk to communicate to Magisk Manager whether
               Zygisk is working or not, allowing Zygisk modules to both work properly
               and for the manager to mark Zygisk as enabled.

             However, to enhance capabilities of root managers, it is also set for
               any other supported manager, so that, if they wish, they can recognize
               if Zygisk is enabled.
    */
    setenv("ZYGISK_ENABLED", "1", 1);
  }

  /* INFO: Modules only have two "start off" points from Zygisk, preSpecialize and
             postSpecialize. In preSpecialize, the process still has privileged
             permissions, and therefore can execute mount/umount/setns functions.
             If we update the mount namespace AFTER executing them, any mounts made
             will be lost, and the process will not have access to them anymore.

           In postSpecialize, while still could have its mounts modified with the
             assistance of a Zygisk companion, it will already have the mount
             namespace switched by then, so there won't be issues.

           Knowing this, we update the mns before execution, so that they can still
             make changes to mounts in DenyListed processes without being reverted.
  */
  bool in_denylist = (ctx->info_flags & PROCESS_ON_DENYLIST) == PROCESS_ON_DENYLIST;
  if (in_denylist) {
    FLAG_SET(ctx, DO_REVERT_UNMOUNT);
    if (!kernel_mnt_takeover) update_mnt_ns(Clean, false, &ctx->first_claim_gen);
  }

  /* INFO: Executed after setns to ensure a module can update the mounts of an
              application without worrying about it being overwritten by setns.
  */
  rz_run_modules_pre(ctx);

  /* INFO: The modules may request that although the process is NOT in
              the DenyList, it has its mount namespace switched to the clean
              one.

              So to ensure this behavior happens, we must also check after the
              modules are loaded and executed, so that the modules can have
              the chance to request it.
  */
  if (!in_denylist && FLAG_GET(ctx, DO_REVERT_UNMOUNT) && !kernel_mnt_takeover)
    update_mnt_ns(Clean, false, &ctx->first_claim_gen);
}

static void rz_app_specialize_post(struct zygisk_context *ctx) {
  rz_run_modules_post(ctx);

  /* INFO: Allow the process name string to be released */
  (*ctx->env)->ReleaseStringUTFChars(ctx->env, *ctx->args.app->nice_name, ctx->process);
  g_ctx = NULL;
}

static void rz_nativeSpecializeAppProcess_pre(struct zygisk_context *ctx) {
  ctx->process = (*ctx->env)->GetStringUTFChars(ctx->env, *ctx->args.app->nice_name, NULL);
  LOGV("pre specialize [%s]", ctx->process);

  FLAG_SET(ctx, SKIP_FD_SANITIZATION);
  rz_app_specialize_pre(ctx);
}

static void rz_nativeSpecializeAppProcess_post(struct zygisk_context *ctx) {
  LOGV("post specialize [%s]", ctx->process);
  rz_app_specialize_post(ctx);
}

static void rz_nativeForkSystemServer_pre(struct zygisk_context *ctx) {
  LOGV("pre forkSystemServer");
  FLAG_SET(ctx, SERVER_FORK_AND_SPECIALIZE);

  rz_fork_pre(ctx);
  if (!is_zygote_child(ctx)) return;

  rz_run_modules_pre(ctx);

  rz_sanitize_fds(ctx);
}

static void rz_unload_server_only_in_zygote(void) {
  size_t unloaded = 0;
  for (size_t i = 0; i < zygisk_module_length; i++) {
    struct rezygisk_module *m = &zygisk_modules[i];
    if (!m->server_only || !m->lazy_path || (m->lazy_load && !m->lazy_loaded)) continue;
    /* Keep slot index intact so api.impl IDs for subsequent modules stay
       aligned with rezygiskd's module table (e.g. connect_companion / get_module_dir). */
    if (csoloader_unload(&m->lib)) {
      m->lazy_load = true;
      m->lazy_loaded = false;
      m->zygisk_module_entry = NULL;
      unloaded++;
    }
  }
  if (unloaded > 0)
    LOGD("Unloaded %zu server_only module(s) from zygote after system_server fork", unloaded);
}

static void rz_nativeForkSystemServer_post(struct zygisk_context *ctx) {
  if (ctx->pid == 0) {
    LOGV("post forkSystemServer");

    rz_run_modules_post(ctx);
  } else if (ctx->pid > 0) {
    rz_unload_server_only_in_zygote();
  }

  rz_fork_post(ctx);
}

static void rz_nativeForkAndSpecialize_pre(struct zygisk_context *ctx) {
  static int64_t prefork_backoff_until_ms = 0;
  static bool prefork_first_done = false;

  ctx->process = (*ctx->env)->GetStringUTFChars(ctx->env, *ctx->args.app->nice_name, NULL);
  LOGV("pre forkAndSpecialize [%s]", ctx->process);
  FLAG_SET(ctx, APP_FORK_AND_SPECIALIZE);

  /* INFO: Resolve process flags in zygote before fork() so the child avoids
              blocking Unix socket IPC, with a short timeout and circuit breaker
              when rezygiskd is stalled. Use the longer timeout before the first
              successful pre-fork query so first_process isn't dropped on boot. */
  int64_t now_ms = rz_monotonic_ms();
  if (now_ms >= 0 && now_ms >= prefork_backoff_until_ms) {
    int timeout_ms = prefork_first_done ? RZ_FLAGS_PREFORK_TIMEOUT_MS : RZ_FLAGS_CHILD_TIMEOUT_MS;
    rz_resolve_process_flags(ctx, timeout_ms);
    if (ctx->info_flags_resolved) {
      prefork_backoff_until_ms = 0;
      prefork_first_done = true;
    } else {
      prefork_backoff_until_ms = now_ms + RZ_FLAGS_BACKOFF_MS;
      ctx->skip_child_flags_retry = true;
    }
  } else if (now_ms >= 0) {
    ctx->skip_child_flags_retry = true;
  }

  rz_fork_pre(ctx);
  if (!is_zygote_child(ctx)) {
    (*ctx->env)->ReleaseStringUTFChars(ctx->env, *ctx->args.app->nice_name, ctx->process);
    return;
  }

  rz_app_specialize_pre(ctx);
  rz_sanitize_fds(ctx);
}

static void rz_nativeForkAndSpecialize_post(struct zygisk_context *ctx) {
  if (ctx->pid == 0) {
    LOGV("post forkAndSpecialize [%s]", ctx->process);
    rz_app_specialize_post(ctx);
  }

  rz_fork_post(ctx);
}

static void rz_init(struct zygisk_context *ctx, JNIEnv *env, void *args) {
  memset(ctx, 0, sizeof(struct zygisk_context));

  ctx->env = env;
  ctx->args.ptr = args;
  ctx->pid = -1;
  pthread_mutex_init(&ctx->hook_info_lock, NULL);

  g_ctx = ctx;
}

static void rz_cleanup(struct zygisk_context *ctx) {
  g_ctx = NULL;

  if (!is_zygote_child(ctx)) return;

  should_unmap_zygisk = true;

  /* INFO: Restore all ART pages that were stashed by ReZygisk before restoring the JNI hooks. */
  if (jni_hook_list) {
    sync_art_pages();
    size_t pagesize = (size_t)getpagesize();

    for (size_t i = 0; i < jni_hook_list_count; i++) {
      if (mremap((void *)jni_hook_list[i].backup, pagesize, pagesize, MREMAP_FIXED | MREMAP_MAYMOVE, (void *)jni_hook_list[i].orig) == MAP_FAILED) {
        PLOGE("Failed to restore stashed ART page");

        should_unmap_zygisk = false;
      }
    }

    free(jni_hook_list);
    jni_hook_list = NULL;
    jni_hook_list_count = 0;
  }

  for (size_t i = 0; i < ctx->register_info_count; i++) {
    regfree(&ctx->register_info[i].regex);
    free(ctx->register_info[i].symbol);
  }
  ctx->register_info_count = 0;

  for (size_t i = 0; i < ctx->ignore_info_count; i++) {
    regfree(&ctx->ignore_info[i].regex);
    free(ctx->ignore_info[i].symbol);
  }
  ctx->ignore_info_count = 0;

  if (plt_hook_list) {
    for (size_t i = 0; i < plt_hook_list_count; i++) {
      free((void *)plt_hook_list[i].lib_path);
      free((void *)plt_hook_list[i].symbol);
    }

    free(plt_hook_list);
    plt_hook_list = NULL;
    plt_hook_list_count = 0;
  }

  /* INFO: Strip out all API function pointers */
  for (size_t i = 0; i < zygisk_module_length; i++) {
    if (zygisk_modules[i].lazy_path) {
      free(zygisk_modules[i].lazy_path);
      zygisk_modules[i].lazy_path = NULL;
    }
    if (zygisk_modules[i].scope_pkgs) {
      free(zygisk_modules[i].scope_pkgs);
      zygisk_modules[i].scope_pkgs = NULL;
    }
    memset(&zygisk_modules[i], 0, sizeof(zygisk_modules[i]));
  }

  if (csoloader_atexit_requires_resident()) {
    LOGD("Keeping libzygisk resident because an abandoned module uses __cxa_thread_atexit");
    unhook_functions();
    should_unmap_zygisk = false;
    enable_unloader = false;
  } else {
    enable_unloader = true;
  }
  pthread_mutex_destroy(&ctx->hook_info_lock);
}

/* INFO: PLT hook commit helper */

static bool hook_register(const char *lib_name, const char *symbol, bool is_prefix, void *new_func, void **backup) {
  if (!(is_prefix ? plti_add_hook_by_prefix : plti_add_hook)(&plti_ctx, lib_name, symbol, new_func, backup)) {
    LOGE("Failed to register plt_hook \"%s\" with PLTI", symbol);

    return false;
  }

  LOGD("Registered plt_hook for symbol \"%s\" in library \"%s\"", symbol, lib_name);

  return true;
}

static bool hook_unregister(const char *lib_name, const char *symbol, bool is_prefix, void **backup) {
  if (!(is_prefix ? plti_remove_hook_by_prefix : plti_remove_hook)(&plti_ctx, lib_name, symbol, backup)) {
    LOGE("Failed to unregister plt_hook \"%s\" with PLTI", symbol);

    should_unmap_zygisk = false;

    return false;
  }

  LOGD("Unregistered plt_hook for symbol \"%s\" in library \"%s\"", symbol, lib_name);

  return true;
}

#define PLT_HOOK_REGISTER_SYM(LIB, SYM, NAME, IS_PREFIX)                       \
  hook_register(LIB, SYM, IS_PREFIX, (void *)new_##NAME, (void **)&old_##NAME)

#define PLT_HOOK_REGISTER(LIB, SYM, IS_PREFIX)     \
  PLT_HOOK_REGISTER_SYM(LIB, #SYM, SYM, IS_PREFIX)

#define PLT_HOOK_UNREGISTER_SYM(LIB, SYM, NAME, IS_PREFIX)   \
  hook_unregister(LIB, SYM, IS_PREFIX, (void **)&old_##NAME)

#define PLT_HOOK_UNREGISTER(LIB, SYM, IS_PREFIX)     \
  PLT_HOOK_UNREGISTER_SYM(LIB, #SYM, SYM, IS_PREFIX)

void hook_functions(void) {
  plti_init(&plti_ctx);

  plti_add_lib(&plti_ctx, "libandroid_runtime.so");

  PLT_HOOK_REGISTER("libandroid_runtime.so", fork, false);
  PLT_HOOK_REGISTER("libandroid_runtime.so", strdup, false);
  PLT_HOOK_REGISTER("libandroid_runtime.so", property_get, false);

  if (!PLT_HOOK_REGISTER("libandroid_runtime.so", _ZNK18FileDescriptorInfo14ReopenOrDetach, true))
    PLT_HOOK_REGISTER("libandroid_runtime.so", _ZNK18FileDescriptorInfo10ReopenFile, true);
}

static void hook_unloader(void) {
  if (!plti_add_lib(&plti_ctx, "libart.so")) {
    LOGE("Failed to add libart.so to PLTI");

    return;
  }

  PLT_HOOK_REGISTER("libart.so", pthread_attr_setstacksize, false);

  PLT_HOOK_UNREGISTER("libandroid_runtime.so", property_get, false);

  /* INFO: Load modules early on (before system server fork) to spread through all Zygotes */
  if (!load_modules_only()) {
    LOGE("Failed to load modules in hook_unloader");
  }

  LOGD("ReZygisk unloader hooked successfully");
}

static void unhook_functions(void) {
  PLT_HOOK_UNREGISTER("libandroid_runtime.so", fork, false);
  PLT_HOOK_UNREGISTER("libandroid_runtime.so", strdup, false);
  if (old__ZNK18FileDescriptorInfo14ReopenOrDetach)
    PLT_HOOK_UNREGISTER("libandroid_runtime.so", _ZNK18FileDescriptorInfo14ReopenOrDetach, true);
  else if (old__ZNK18FileDescriptorInfo10ReopenFile)
    PLT_HOOK_UNREGISTER("libandroid_runtime.so", _ZNK18FileDescriptorInfo10ReopenFile, true);
  else {
    LOGE("Failed to unregister _ZNK18FileDescriptorInfo14ReopenOrDetach or _ZNK18FileDescriptorInfo10ReopenFile");

    should_unmap_zygisk = false;
  }
  PLT_HOOK_UNREGISTER("libart.so", pthread_attr_setstacksize, false);
}
