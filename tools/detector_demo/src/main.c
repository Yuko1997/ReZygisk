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
    if (ctx->module_hits > 0 || ctx->module_anon > 0) return "INJECTED_NATIVE";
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

static void run_all(struct rzd_ctx *ctx, int deep, void *env) {
    /*
     * The page table probe has to read the pages before any byte comparison
     * does, otherwise its own reads hide the entry it is looking for.
     */
    rzd_probe_static(ctx, env);
    rzd_probe_kernel(ctx);
    rzd_probe_unix(ctx);
    rzd_probe_self(ctx);
    rzd_probe_maps(ctx);
    rzd_probe_module(ctx);
    rzd_probe_mount(ctx);
    rzd_probe_page(ctx);
    rzd_probe_jni(ctx, env);
    rzd_probe_handshake(ctx);
    rzd_probe_zygote(ctx);
    rzd_probe_zygisk(ctx);
    rzd_probe_lsposed(ctx, deep != 0);
    rzd_probe_memory(ctx, deep != 0);
    rzd_probe_global(ctx);
    rzd_probe_birth(ctx);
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

    {
        struct rzd_anon_exec planted;
        struct rzd_anon_exec after;
        void *page = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        int scanned = 0;
        int planted_ok = 0;
        int cleared = 0;

        memset(&planted, 0, sizeof(planted));
        memset(&after, 0, sizeof(after));

        if (page == MAP_FAILED) {
            rzd_add(ctx, "selftest.anon", RZD_INFO,
                    "cannot reserve an anonymous page: %s", strerror(errno));
        } else {
            memcpy(page, "\177ELF", 4);
            if (mprotect(page, 65536, PROT_READ | PROT_EXEC) != 0) {
                rzd_add(ctx, "selftest.anon", RZD_INFO,
                        "cannot mark the anonymous page executable: %s",
                        strerror(errno));
            } else {
                scanned = 1;
                planted_ok = rzd_module_anon_scan(&planted) > 0 &&
                             planted.elf > 0;
            }
            munmap(page, 65536);

            if (scanned) {
                cleared = rzd_module_anon_scan(&after) == 0;
                if (planted_ok && cleared)
                    rzd_add(ctx, "selftest.anon", RZD_INFO,
                            "anonymous executable scan flags a planted ELF image "
                            "(total=%d elf=%d) and returns to zero after release",
                            planted.total, planted.elf);
                else
                    rzd_add(ctx, "selftest.anon", RZD_STRONG,
                            "anonymous executable scan did not respond to a "
                            "planted ELF image (planted=%d cleared=%d)",
                            planted_ok, cleared);
            }
        }
    }

    if (rzd_znimage_selftest())
        rzd_add(ctx, "selftest.zygiskimage", RZD_INFO,
                "anonymous image scanner reads a planted dynamic string table "
                "naming the Zygisk loader and returns to zero after release");
    else
        rzd_add(ctx, "selftest.zygiskimage", RZD_STRONG,
                "anonymous image scanner cannot read a planted dynamic string "
                "table naming the Zygisk loader, a negative scan proves nothing");

    if (rzd_relro_selftest())
        rzd_add(ctx, "selftest.relro", RZD_INFO,
                "the private dirty counter reports a planted read only page this "
                "process stored into, and returns to zero after release");
    else
        rzd_add(ctx, "selftest.relro", RZD_STRONG,
                "the private dirty counter cannot see a planted read only page "
                "this process stored into, so a clean reading proves nothing");

    {
        unsigned long long spent_ns = 0;
        unsigned long long spent_us = 0;
        int clock_rc = rzd_birth_selftest(&spent_ns, &spent_us);

        if (clock_rc == 0)
            rzd_add(ctx, "selftest.birth", RZD_INFO,
                    "burning cycles moved the task clock by %llu ns and the "
                    "process clock by %llu ns, so both birth counters advance",
                    spent_ns, spent_us);
        else
            rzd_add(ctx, "selftest.birth", RZD_STRONG,
                    "burning cycles left the task clock at %llu ns and the "
                    "process clock at %llu ns (%d), a birth reading of zero "
                    "proves nothing",
                    spent_ns, spent_us, clock_rc);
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
                            "module_hits=%d module_anon=%d java_injected=%d "
                            "dex_in_memory=%d zygote_hits=%d zygisk_hits=%d "
                            "lsposed_hits=%d memory_hits=%d\n",
                            (unsigned)ctx->uid, (int)ctx->pid, (int)ctx->ppid,
                            deep ? "full" : "quick", scope_of(ctx),
                            ctx->module_hits, ctx->module_anon,
                            ctx->java_injected, ctx->dex_in_memory,
                            ctx->zygote_hits, ctx->zygisk_hits,
                            ctx->lsposed_hits, ctx->memory_hits);
    off += (size_t)snprintf(out + off, cap - off,
                            "self_score=%u global_score=%u self_verdict=%s "
                            "global_verdict=%s\n",
                            score, global_score, verdict_of(score),
                            verdict_of(global_score));
    off += (size_t)snprintf(out + off, cap - off, "findings=%zu blocked=%zu\n",
                            ctx->n_findings, ctx->probes_blocked);
    if (ctx->findings_dropped)
        off += (size_t)snprintf(out + off, cap - off,
                                "findings_dropped=%zu\n", ctx->findings_dropped);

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
    if (!fp) {
        char note[192];

        snprintf(note, sizeof(note), "report not written to %s: %s", path,
                 strerror(errno));
        __android_log_write(ANDROID_LOG_WARN, RZD_TAG, note);
        return;
    }
    fputs(report, fp);
    fclose(fp);
}

static void write_sibling(const char *path, const char *name, const char *text) {
    char file[512];
    char *slash;
    FILE *fp;

    if (!path || !path[0] || !text) return;
    snprintf(file, sizeof(file), "%s", path);
    slash = strrchr(file, '/');
    if (!slash) return;
    snprintf(slash + 1, sizeof(file) - (size_t)(slash + 1 - file), "%s", name);
    fp = fopen(file, "we");
    if (!fp) return;
    fputs(text, fp);
    fclose(fp);
}

/*
 * The preload hook runs in the app zygote, which cannot reach this package's
 * data directory: that directory is mounted into the application's namespace,
 * not into the zygote's. The report therefore stays in this process's memory,
 * and the isolated service forked from the same zygote inherits a copy of it.
 */
static char *preload_report;

static jstring native_preload_report(JNIEnv *env, jclass cls) {
    (void)cls;
    return (*env)->NewStringUTF(env, preload_report ? preload_report : "");
}

/*
 * The preload hook of this app runs in a process the system gave a zygote role
 * on purpose, and that process must not start threads of its own before the
 * system forks a child from it. The role check is therefore exposed to the
 * application class, which skips its watchers there.
 */
static jboolean native_zygote_role(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return rzd_in_zygote_domain() ? JNI_TRUE : JNI_FALSE;
}

static jint native_alpha(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return (jint)rzd_alpha_milli();
}

static jint native_alpha_proc(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return (jint)rzd_alpha_proc_milli();
}

/*
 * The number of pages a non zero digit run ends at, scanning back from the
 * token that follows it. Birth lines carry several figures and the only stable
 * anchor is the unit that follows each one.
 */
static bool figure_before(const char *line, const char *token,
                          unsigned long *out) {
    const char *p = token;
    const char *digits;
    char buf[24];
    size_t len;

    if (!line || !token) return false;
    while (p > line && p[-1] == ' ') p--;
    digits = p;
    while (digits > line && digits[-1] >= '0' && digits[-1] <= '9') digits--;
    len = (size_t)(p - digits);
    if (len == 0 || len >= sizeof(buf)) return false;
    memcpy(buf, digits, len);
    buf[len] = '\0';
    *out = strtoul(buf, NULL, 10);
    return true;
}

/*
 * An app zygote holds nothing but the runtime and this hook, so its birth count
 * prices whatever ran inside it between the fork and the hook. Measured here it
 * did not separate the two states: the loader off read 1017, 1017, 1022 pages on
 * one install and 1114, 1151 on the next, while the loader on read 1186, 1188
 * and 1225 on the first install and 1090 on the second. The band moves with the
 * install state by more than the loader adds, so this reading is reported and
 * never scored.
 */
static void app_zygote_finding(struct rzd_ctx *ctx, const char *text) {
    char line[400];
    const char *p;
    const char *end;
    unsigned long faults = 0;
    unsigned long majflt = 0;
    unsigned long runs = 0;
    size_t len;

    if (!text || !(p = strstr(text, "timing.birth: birth thread"))) {
        rzd_add(ctx, "timing.appzygote", RZD_INFO,
                "the app zygote this package started reported no birth reading");
        return;
    }
    end = strchr(p, '\n');
    len = end ? (size_t)(end - p) : strlen(p);
    if (len >= sizeof(line)) len = sizeof(line) - 1;
    memcpy(line, p, len);
    line[len] = '\0';

    p = strstr(line, " over ");
    if (p) (void)sscanf(p, " over %lu+%lu faults", &faults, &majflt);
    if (faults == 0 ||
        !figure_before(line, strstr(line, "run(s)"), &runs)) {
        rzd_add(ctx, "timing.appzygote", RZD_INFO,
                "the app zygote birth line carries no parsable count: %s", line);
        return;
    }

    rzd_add(ctx, "timing.appzygote", RZD_INFO,
            "the app zygote this package started faulted %lu pages over %lu run(s) "
            "before its own first line; the same reading spanned 1017 to 1225 "
            "pages across two install states on this device with the loader in "
            "either state, so the figure is recorded and does not decide",
            faults, runs);
}

static jstring native_run(JNIEnv *env, jclass cls, jstring out_path,
                          jstring java_report, jint stage,
                          jstring app_zygote, jstring early) {
    struct rzd_ctx ctx;
    char *report;
    const char *path = NULL;
    const char *java = NULL;
    const char *zapp = NULL;
    const char *pre = NULL;
    int deep = stage != 0;

    (void)cls;
    memset(&ctx, 0, sizeof(ctx));
    ctx.uid = getuid();
    ctx.pid = getpid();
    ctx.ppid = getppid();
    ctx.in_app_zygote = rzd_in_zygote_domain();

    if (out_path) path = (*env)->GetStringUTFChars(env, out_path, NULL);
    if (java_report) java = (*env)->GetStringUTFChars(env, java_report, NULL);
    if (app_zygote) zapp = (*env)->GetStringUTFChars(env, app_zygote, NULL);
    if (early) pre = (*env)->GetStringUTFChars(env, early, NULL);

    rzd_prescan_store(pre);
    rzd_birth_state(path);
    write_sibling(path, "lab-early.txt", pre);
    rzd_history(&ctx);
    rzd_probe_family(&ctx);
    rzd_probe_nya(&ctx);
    selftest(&ctx, path, deep);
    run_all(&ctx, deep, env);
    if (!ctx.in_app_zygote) app_zygote_finding(&ctx, zapp);
    if (java) collect_java(&ctx, java);
    if (early) (*env)->ReleaseStringUTFChars(env, early, pre);
    if (app_zygote) (*env)->ReleaseStringUTFChars(env, app_zygote, zapp);
    if (java_report) (*env)->ReleaseStringUTFChars(env, java_report, java);

    report = build_report(&ctx, deep);
    if (!report) {
        if (path) (*env)->ReleaseStringUTFChars(env, out_path, path);
        return (*env)->NewStringUTF(env, "RZDET allocation failed");
    }

    log_report(report);
    write_report(path, report);
    if (path) rzd_lab_dump(path, deep != 0);

    if (ctx.in_app_zygote) {
        free(preload_report);
        preload_report = strdup(report);
    }

    if (path) (*env)->ReleaseStringUTFChars(env, out_path, path);
    if (ctx.mounts) rzd_free_mountinfo(ctx.mounts);

    {
        jstring ret = (*env)->NewStringUTF(env, report);

        free(report);
        return ret;
    }
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNINativeMethod methods[5];
    JNIEnv *env = NULL;
    jclass cls;

    (void)reserved;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;

    methods[0].name = "nativeRun";
    methods[0].signature =
        "(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;"
        "Ljava/lang/String;)Ljava/lang/String;";
    methods[0].fnPtr = (void *)native_run;
    methods[1].name = "nativeIsZygoteRole";
    methods[1].signature = "()Z";
    methods[1].fnPtr = (void *)native_zygote_role;
    methods[2].name = "nativePreloadReport";
    methods[2].signature = "()Ljava/lang/String;";
    methods[2].fnPtr = (void *)native_preload_report;
    methods[3].name = "nativeAlpha";
    methods[3].signature = "()I";
    methods[3].fnPtr = (void *)native_alpha;
    methods[4].name = "nativeAlphaProc";
    methods[4].signature = "()I";
    methods[4].fnPtr = (void *)native_alpha_proc;

    cls = (*env)->FindClass(env, "dev/rz/detector/MainActivity");
    if (!cls) return JNI_ERR;
    if ((*env)->RegisterNatives(env, cls, methods, 5) != 0) return JNI_ERR;

    rzd_birth_capture();
    rzd_signal_capture();
    rzd_start_family();
    rzd_history_init();
    return JNI_VERSION_1_6;
}
