#include "probes.h"

#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define RZD_TAG "RZDET"

static const char *level_name(enum rzd_level lv) {
    switch (lv) {
    case RZD_DECISIVE:
        return "DECISIVE";
    case RZD_STRONG:
        return "STRONG";
    case RZD_WEAK:
        return "WEAK";
    default:
        return "INFO";
    }
}

static unsigned int score_of(const struct rzd_ctx *ctx) {
    unsigned int score = 0;
    size_t i;

    for (i = 0; i < ctx->n_findings; i++) score += (unsigned int)ctx->findings[i].level;
    return score;
}

static unsigned int global_score_of(const struct rzd_ctx *ctx) {
    unsigned int score = 0;
    size_t i;

    for (i = 0; i < ctx->n_findings; i++) {
        if (strncmp(ctx->findings[i].probe, "global.", 7) == 0)
            score += (unsigned int)ctx->findings[i].level;
    }
    return score;
}

static const char *scope_of(const struct rzd_ctx *ctx) {
    if (ctx->module_hits > 0) return "INJECTED_NATIVE";
    if (ctx->java_injected) return "INJECTED_JAVA";
    if (ctx->dex_in_memory) return "INJECTED_DEX";
    if (ctx->yuki_matched) return "YUKI_RUNTIME";
    if (ctx->nya_loader) return "NYA_LOADER_TRACE";
    if (ctx->nya_environment) return "NYA_ENVIRONMENT";
    return "OUT_OF_SCOPE";
}

static enum rzd_level java_level(char lv) {
    switch (lv) {
    case 'D':
        return RZD_DECISIVE;
    case 'S':
        return RZD_STRONG;
    case 'W':
        return RZD_WEAK;
    default:
        return RZD_INFO;
    }
}

static const char *java_probe_name(struct rzd_ctx *ctx, const char *name,
                                   size_t len) {
    char *slot;

    if (ctx->java_probe_n >=
        (int)(sizeof(ctx->java_probe) / sizeof(ctx->java_probe[0])))
        return "java.misc";

    if (len >= sizeof(ctx->java_probe[0])) len = sizeof(ctx->java_probe[0]) - 1;

    slot = ctx->java_probe[ctx->java_probe_n++];
    memcpy(slot, name, len);
    slot[len] = '\0';
    return slot;
}

/*
 * JavaProbes hands back "L|probe|detail" lines. Probe names are copied into the
 * context because the JNI string is released before the report is built.
 */
static void collect_java(struct rzd_ctx *ctx, const char *report) {
    const char *p = report;

    while (p && *p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[RZD_DETAIL_MAX];

        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + strlen(p);

        if (len < 4 || line[1] != '|') continue;

        {
            char *probe = line + 2;
            char *sep = strchr(probe, '|');
            enum rzd_level level = java_level(line[0]);
            const char *name;

            if (!sep) continue;
            *sep = '\0';
            name = java_probe_name(ctx, probe, strlen(probe));

            rzd_add(ctx, name, level, "%s", sep + 1);

            if (level >= RZD_STRONG && strncmp(name, "lsposed.", 8) == 0)
                ctx->lsposed_hits++;
            if (level >= RZD_STRONG && strncmp(name, "zygisk.", 7) == 0)
                ctx->zygisk_hits++;

            if (level >= RZD_DECISIVE && (strcmp(name, "java.memdex") == 0 ||
                                          strcmp(name, "java.payload") == 0 ||
                                          strcmp(name, "java.heap") == 0))
                ctx->java_injected = 1;
        }
    }
}

static const char *verdict_of(unsigned int score) {
    if (score >= 100) return "HIGH_RISK";
    if (score >= 40) return "SUSPICIOUS";
    if (score >= 10) return "HINTS_ONLY";
    return "CLEAN";
}

static void run_all(struct rzd_ctx *ctx, int deep) {
    rzd_probe_kernel(ctx);
    rzd_probe_unix(ctx);
    rzd_probe_self(ctx);
    rzd_probe_maps(ctx);
    rzd_probe_module(ctx);
    rzd_probe_mount(ctx);
    rzd_probe_handshake(ctx);
    rzd_probe_zygote(ctx);
    rzd_probe_zygisk(ctx);
    rzd_probe_lsposed(ctx, deep != 0);
    rzd_probe_memory(ctx, deep != 0);
    rzd_probe_global(ctx);
    if (!deep) return;
    rzd_probe_timing(ctx);
    rzd_probe_dexscan(ctx);
}

static void selftest(struct rzd_ctx *ctx, const char *out_path, int deep) {
    int fd;
    void *map;
    int mapped = 0;
    int solist_miss = 0;
    int released = 0;

    (void)out_path;

    fd = (int)syscall(__NR_memfd_create, "st_probe.bin", 0u);
    if (fd < 0) {
        rzd_add(ctx, "selftest", RZD_INFO, "cannot create probe fd: %s",
                strerror(errno));
        return;
    }
    if (ftruncate(fd, 65536) != 0) {
        close(fd);
        return;
    }

    map = mmap(NULL, 65536, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
        rzd_add(ctx, "selftest", RZD_INFO, "cannot map executable page: %s",
                strerror(errno));
        return;
    }

    mapped = rzd_maps_count_path("st_probe.bin", true) > 0;
    solist_miss = !rzd_maps_path_in_solist("/memfd:st_probe.bin");
    munmap(map, 65536);
    released = rzd_maps_count_path("st_probe.bin", true) == 0;

    if (mapped && solist_miss && released)
        rzd_add(ctx, "selftest", RZD_INFO,
                "maps probes respond to a planted mapping (mapped=%d "
                "solist_miss=%d released=%d)",
                mapped, solist_miss, released);
    else
        rzd_add(ctx, "selftest", RZD_STRONG,
                "maps probes did not respond to a planted mapping (mapped=%d "
                "solist_miss=%d released=%d)",
                mapped, solist_miss, released);

    {
        static const char *const inside[] = {
            "/data/adb/modules/zygisk_lsposed/zygisk/arm64-v8a.so",
            "/data/adb/modules/riru-core/lib/arm64/libriru.so",
            "/debug_ramdisk/lib64/libpayload.so",
            "/sbin/.magisk/core/libmagisk.so",
        };
        static const char *const outside[] = {
            "/data/app/~~Kq3rz/app/lib/arm64/librzdetector.so",
            "/data/local/tmp/libpayload.so",
            "/memfd:jit-cache",
            "/apex/com.android.art/lib64/libart.so",
        };
        size_t n_in = sizeof(inside) / sizeof(inside[0]);
        size_t n_out = sizeof(outside) / sizeof(outside[0]);
        int wrong = 0;
        size_t i;

        for (i = 0; i < n_in; i++)
            if (!rzd_module_tree_path(inside[i])) wrong++;
        for (i = 0; i < n_out; i++)
            if (rzd_module_tree_path(outside[i])) wrong++;

        if (wrong == 0)
            rzd_add(ctx, "selftest.module", RZD_INFO,
                    "module-tree predicate accepts %zu root-manager path(s) and "
                    "rejects %zu app-visible path(s)",
                    n_in, n_out);
        else
            rzd_add(ctx, "selftest.module", RZD_STRONG,
                    "module-tree predicate misclassifies %d of %zu sample path(s)",
                    wrong, n_in + n_out);
    }

    if (!deep) return;

    if (rzd_dexscan_selftest())
        rzd_add(ctx, "selftest.dex", RZD_INFO,
                "memory scanner locates a planted dex header");
    else
        rzd_add(ctx, "selftest.dex", RZD_STRONG,
                "memory scanner cannot locate a planted dex header, a negative scan "
                "proves nothing");
}

static char *build_report(struct rzd_ctx *ctx, int deep) {
    size_t cap = 32768;
    size_t off = 0;
    char *out;
    size_t i;
    unsigned int score;
    unsigned int global_score;

    out = calloc(cap, 1);
    if (!out) return NULL;

    global_score = global_score_of(ctx);
    score = score_of(ctx) - global_score;
    off += (size_t)snprintf(out + off, cap - off,
                            "RZDET v4 uid=%u pid=%d ppid=%d stage=%s scope=%s "
                            "module_hits=%d java_injected=%d dex_in_memory=%d "
                            "zygote_hits=%d zygisk_hits=%d lsposed_hits=%d "
                            "memory_hits=%d\n",
                            (unsigned)ctx->uid, (int)ctx->pid, (int)ctx->ppid,
                            deep ? "full" : "quick", scope_of(ctx),
                            ctx->module_hits, ctx->java_injected,
                            ctx->dex_in_memory, ctx->zygote_hits,
                            ctx->zygisk_hits, ctx->lsposed_hits,
                            ctx->memory_hits);
    off += (size_t)snprintf(out + off, cap - off,
                            "self_score=%u global_score=%u self_verdict=%s "
                            "global_verdict=%s\n",
                            score, global_score, verdict_of(score),
                            verdict_of(global_score));
    off += (size_t)snprintf(out + off, cap - off, "findings=%zu blocked=%zu\n",
                            ctx->n_findings, ctx->probes_blocked);

    for (i = 0; i < ctx->n_findings; i++) {
        const struct rzd_finding *f = &ctx->findings[i];
        int n;

        if (off + RZD_DETAIL_MAX + 64 >= cap) break;
        n = snprintf(out + off, cap - off, "[%s] %s: %s\n", level_name(f->level),
                     f->probe, f->detail);
        if (n <= 0) break;
        off += (size_t)n;
    }

    return out;
}

static void log_report(const char *report) {
    const char *p = report;

    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[1024];

        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        __android_log_write(ANDROID_LOG_INFO, RZD_TAG, line);

        p = nl ? nl + 1 : p + strlen(p);
    }
}

static void write_report(const char *path, const char *report) {
    FILE *fp;

    if (!path || !*path) return;
    fp = fopen(path, "we");
    if (!fp) return;
    fputs(report, fp);
    fclose(fp);
}

static jstring native_run(JNIEnv *env, jclass cls, jstring out_path,
                          jstring java_report, jint stage) {
    struct rzd_ctx ctx;
    char *report;
    const char *path = NULL;
    const char *java = NULL;
    int deep = stage != 0;

    (void)cls;
    memset(&ctx, 0, sizeof(ctx));
    ctx.uid = getuid();
    ctx.pid = getpid();
    ctx.ppid = getppid();

    if (out_path) path = (*env)->GetStringUTFChars(env, out_path, NULL);
    if (java_report) java = (*env)->GetStringUTFChars(env, java_report, NULL);

    rzd_history(&ctx);
    rzd_probe_family(&ctx);
    rzd_probe_nya(&ctx);
    selftest(&ctx, path, deep);
    run_all(&ctx, deep);
    if (java) collect_java(&ctx, java);
    if (java_report) (*env)->ReleaseStringUTFChars(env, java_report, java);

    report = build_report(&ctx, deep);
    if (!report) {
        if (path) (*env)->ReleaseStringUTFChars(env, out_path, path);
        return (*env)->NewStringUTF(env, "RZDET allocation failed");
    }

    log_report(report);
    write_report(path, report);

    if (path) (*env)->ReleaseStringUTFChars(env, out_path, path);
    if (ctx.mounts) rzd_free_mountinfo(ctx.mounts);

    {
        jstring ret = (*env)->NewStringUTF(env, report);

        free(report);
        return ret;
    }
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNINativeMethod methods[1];
    JNIEnv *env = NULL;
    jclass cls;

    (void)reserved;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;

    methods[0].name = "nativeRun";
    methods[0].signature = "(Ljava/lang/String;Ljava/lang/String;I)Ljava/lang/String;";
    methods[0].fnPtr = (void *)native_run;

    cls = (*env)->FindClass(env, "dev/rz/detector/MainActivity");
    if (!cls) return JNI_ERR;
    if ((*env)->RegisterNatives(env, cls, methods, 1) != 0) return JNI_ERR;
    rzd_start_family();
    rzd_history_init();
    return JNI_VERSION_1_6;
}
