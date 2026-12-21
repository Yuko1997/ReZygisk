#include "probes.h"

#include <jni.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * The table behind a JNIEnv holds one pointer per runtime entry point. A loader
 * that wants to see every native call the app registers replaces one of those
 * pointers, and the replacement lives wherever the loader put it rather than in
 * the image that owns the entry point.
 */

struct jni_slot {
    const char *name;
    uintptr_t addr;
};

static bool runtime_image(const char *path) {
    return rzd_contains_ci(path, "libart.so") ||
           rzd_contains_ci(path, "libopenjdkjvm") ||
           rzd_contains_ci(path, "libnativehelper") ||
           rzd_contains_ci(path, "libberberis") ||
           rzd_contains_ci(path, "libnative_bridge") ||
           rzd_contains_ci(path, "libproxy_arm64_to_x86_64");
}

void rzd_probe_jni(struct rzd_ctx *ctx, void *env_ptr) {
    JNIEnv *env = (JNIEnv *)env_ptr;
    struct jni_slot slots[40];
    size_t n = 0;
    struct rzd_map *maps;
    size_t n_maps = 0;
    size_t i;
    int outside = 0;
    int reported = 0;

#define RZD_SLOT(field)                                                       \
    do {                                                                      \
        slots[n].name = #field;                                               \
        slots[n].addr = (uintptr_t)(*env)->field;                             \
        n++;                                                                  \
    } while (0)

    if (!env) {
        rzd_add(ctx, "jni.table", RZD_INFO, "no JNIEnv is reachable from this thread");
        return;
    }

    RZD_SLOT(GetVersion);
    RZD_SLOT(FindClass);
    RZD_SLOT(Throw);
    RZD_SLOT(ThrowNew);
    RZD_SLOT(ExceptionOccurred);
    RZD_SLOT(ExceptionClear);
    RZD_SLOT(PushLocalFrame);
    RZD_SLOT(PopLocalFrame);
    RZD_SLOT(NewGlobalRef);
    RZD_SLOT(DeleteLocalRef);
    RZD_SLOT(IsSameObject);
    RZD_SLOT(GetObjectClass);
    RZD_SLOT(GetMethodID);
    RZD_SLOT(GetFieldID);
    RZD_SLOT(GetStaticMethodID);
    RZD_SLOT(NewObject);
    RZD_SLOT(CallObjectMethod);
    RZD_SLOT(CallVoidMethod);
    RZD_SLOT(GetStringUTFChars);
    RZD_SLOT(ReleaseStringUTFChars);
    RZD_SLOT(NewStringUTF);
    RZD_SLOT(GetStringLength);
    RZD_SLOT(GetArrayLength);
    RZD_SLOT(NewByteArray);
    RZD_SLOT(SetByteArrayRegion);
    RZD_SLOT(RegisterNatives);
    RZD_SLOT(UnregisterNatives);
    RZD_SLOT(MonitorEnter);
    RZD_SLOT(MonitorExit);
    RZD_SLOT(GetJavaVM);
    RZD_SLOT(GetDirectBufferAddress);
    RZD_SLOT(GetDirectBufferCapacity);

#undef RZD_SLOT

    maps = rzd_maps_snapshot(&n_maps);
    if (!maps) {
        rzd_blocked(ctx, "jni.table", "/proc/self/maps", -errno);
        return;
    }

    for (i = 0; i < n; i++) {
        const struct rzd_map *m = rzd_map_lookup(maps, n_maps, slots[i].addr);
        const char *owner;

        if (m && m->path[0]) owner = m->path;
        else owner = NULL;

        if (m && owner && runtime_image(owner)) continue;

        outside++;
        if (reported < 3) {
            rzd_add(ctx, "jni.table", RZD_STRONG,
                    "JNI entry point %s at 0x%lx resolves into %s instead of the "
                    "runtime image that owns it",
                    slots[i].name, (unsigned long)slots[i].addr,
                    owner ? owner : "[anonymous or unmapped]");
            reported++;
        }
    }

    if (outside == 0)
        rzd_add(ctx, "jni.table", RZD_INFO,
                "%zu of %zu JNI entry point(s) resolve inside the runtime image", 
                n, n);

    free(maps);
}
