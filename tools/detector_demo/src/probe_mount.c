#include "probes.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/vfs.h>
#include <unistd.h>

static int count_lines(const char *path) {
    FILE *fp;
    char line[1024];
    int n = 0;

    fp = fopen(path, "re");
    if (!fp) return -errno;
    while (fgets(line, sizeof(line), fp)) n++;
    fclose(fp);
    return n;
}

static unsigned long fstype_magic(const char *name) {
    if (strcmp(name, "overlay") == 0) return 0x794C7630ul;
    if (strcmp(name, "ext4") == 0) return 0xEF53ul;
    if (strcmp(name, "f2fs") == 0) return 0xF2F52010ul;
    if (strcmp(name, "tmpfs") == 0) return 0x01021994ul;
    if (strcmp(name, "erofs") == 0) return 0xE0F5E1E2ul;
    if (strcmp(name, "fuse") == 0) return 0x65735546ul;
    if (strcmp(name, "squashfs") == 0) return 0x73717368ul;
    return 0;
}

static void check_fs_magic(struct rzd_ctx *ctx, const struct rzd_mount *m) {
    struct statfs sf;
    unsigned long want;

    if (statfs(m->point, &sf) != 0) return;
    want = fstype_magic(m->fstype);
    if (want == 0) return;
    if ((unsigned long)sf.f_type == want) return;

    rzd_add(ctx, "mount.magic", RZD_STRONG,
            "mountinfo reports '%s' at %s but statfs says 0x%lx", m->fstype,
            m->point, (unsigned long)sf.f_type);
}

static bool id_in_mounts(const struct rzd_ctx *ctx, int id) {
    size_t i;

    for (i = 0; i < ctx->n_mounts; i++)
        if (ctx->mounts[i].id == id) return true;
    return false;
}

static bool fdinfo_mnt_id(int fd, int *out) {
    char path[64];
    char line[256];
    FILE *fp;
    int id = -1;

    snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
    fp = fopen(path, "re");
    if (!fp) return false;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "mnt_id:", 7) == 0) {
            id = atoi(line + 7);
            break;
        }
    }
    fclose(fp);
    if (id < 0) return false;
    *out = id;
    return true;
}

/*
 * Descriptors inherited from zygote were opened before the app process entered
 * its own mount namespace, so their mnt_id rightly names a mount the current
 * namespace does not list. Only descriptors opened by this process have to
 * agree with mountinfo.
 */
static void check_fdinfo(struct rzd_ctx *ctx) {
    static const char *const probes[] = {
        "/", "/system", "/data", "/proc", "/dev", "/apex", "/data/local/tmp",
    };
    char first[160] = "";
    int checked = 0;
    int mismatched = 0;
    int inside = 0;
    int stale = 0;
    size_t i;

    for (i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
        int fd = open(probes[i], O_PATH | O_CLOEXEC);
        int id = -1;

        if (fd < 0) continue;
        if (!fdinfo_mnt_id(fd, &id)) {
            close(fd);
            continue;
        }
        checked++;
        if (!id_in_mounts(ctx, id) && mismatched++ == 0)
            snprintf(first, sizeof(first), "%s reports mnt_id %d", probes[i], id);
        close(fd);
    }

    {
        DIR *d = opendir("/proc/self/fd");

        if (d) {
            struct dirent *de;

            while ((de = readdir(d)) != NULL) {
                char *end = NULL;
                long fd = strtol(de->d_name, &end, 10);
                int id = -1;

                if (!end || *end != '\0' || end == de->d_name) continue;
                if (!fdinfo_mnt_id((int)fd, &id)) continue;
                if (id_in_mounts(ctx, id))
                    inside++;
                else
                    stale++;
            }
            closedir(d);
        }
    }

    if (mismatched)
        rzd_add(ctx, "mount.fdinfo", RZD_STRONG,
                "%d of %d descriptor(s) opened by this process report a mnt_id "
                "absent from mountinfo, first %s",
                mismatched, checked, first);
    else
        rzd_add(ctx, "mount.fdinfo", RZD_INFO,
                "%d freshly opened path(s) agree with mountinfo; %d descriptor(s) "
                "point inside this namespace and %d outside it, the latter being the "
                "normal zygote-descendant baseline",
                checked, inside, stale);
}

static void check_mountstats(struct rzd_ctx *ctx) {
    FILE *fp;
    char line[512];
    int devices = 0;

    fp = fopen("/proc/self/mountstats", "re");
    if (!fp) {
        rzd_blocked(ctx, "mount.stats", "/proc/self/mountstats", -errno);
        return;
    }

    while (fgets(line, sizeof(line), fp))
        if (strncmp(line, "device ", 7) == 0) devices++;
    fclose(fp);

    if (devices != (int)ctx->n_mounts)
        rzd_add(ctx, "mount.stats", RZD_STRONG,
                "mountstats lists %d device entries but mountinfo has %zu", devices,
                ctx->n_mounts);
    else
        rzd_add(ctx, "mount.stats", RZD_INFO,
                "mountstats and mountinfo agree on %d device entries", devices);
}

static void check_all_magic(struct rzd_ctx *ctx) {
    size_t i;
    int checked = 0;
    int bad = 0;
    char first[160] = "";

    for (i = 0; i < ctx->n_mounts && checked < 96; i++) {
        struct statfs sf;
        unsigned long want = fstype_magic(ctx->mounts[i].fstype);

        if (want == 0) continue;
        if (statfs(ctx->mounts[i].point, &sf) != 0) continue;
        checked++;
        if ((unsigned long)sf.f_type == want) continue;
        if (bad++ == 0)
            snprintf(first, sizeof(first), "%s declares %s, statfs 0x%lx",
                     ctx->mounts[i].point, ctx->mounts[i].fstype,
                     (unsigned long)sf.f_type);
    }

    if (bad)
        rzd_add(ctx, "mount.magic", RZD_STRONG,
                "%d of %d mount point(s) disagree with their declared fstype: %s",
                bad, checked, first);
    else
        rzd_add(ctx, "mount.magic", RZD_INFO,
                "%d mount point(s) checked, statfs agrees with mountinfo fstype",
                checked);
}

void rzd_probe_mount(struct rzd_ctx *ctx) {
    int ret;
    int mounts_lines;
    size_t i;
    int master = 0;
    int shared = 0;
    int overlays = 0;
    int datadir = 0;
    int ksu = 0;
    int peer_min = 0;
    int peer_max = 0;
    const struct rzd_mount *cacerts;
    char first_datadir[200] = "";

    ret = rzd_read_mountinfo(-1, &ctx->mounts, &ctx->n_mounts);
    if (ret < 0) {
        rzd_blocked(ctx, "mount.self", "/proc/self/mountinfo", ret);
        return;
    }

    for (i = 0; i < ctx->n_mounts; i++) {
        const struct rzd_mount *m = &ctx->mounts[i];

        if (m->master) master++;
        if (m->shared) shared++;
        if (strcmp(m->fstype, "overlay") == 0) overlays++;

        if (m->master) {
            if (peer_max == 0 || m->master_id > peer_max) peer_max = m->master_id;
            if (peer_min == 0 || m->master_id < peer_min) peer_min = m->master_id;
        }
        if (m->shared) {
            if (peer_max == 0 || m->shared_id > peer_max) peer_max = m->shared_id;
            if (peer_min == 0 || m->shared_id < peer_min) peer_min = m->shared_id;
        }

        if (rzd_contains_ci(m->point, "/data/adb") ||
            rzd_contains_ci(m->source, "/data/adb") ||
            rzd_contains_ci(m->root, "/data/adb") ||
            rzd_contains_ci(m->point, "KSU") ||
            rzd_contains_ci(m->root, "KSU")) {
            if (datadir++ == 0)
                snprintf(first_datadir, sizeof(first_datadir), "%s", m->point);
        }

        if (rzd_contains_ci(m->source, "KSU") || rzd_contains_ci(m->source, "APatch"))
            ksu++;
    }

    if (datadir)
        rzd_add(ctx, "mount.datadir", RZD_DECISIVE,
                "%d mount(s) expose the root-manager data dir, first %s",
                datadir, first_datadir);
    if (ksu)
        rzd_add(ctx, "mount.kernel", RZD_STRONG,
                "%d mount(s) carry a KSU/APatch source string", ksu);

    cacerts = rzd_find_mount(ctx, "/apex/com.android.conscrypt/cacerts");
    if (cacerts)
        rzd_add(ctx, "mount.cacerts", RZD_INFO,
                "cacerts mounted (%s, props %s%s)", cacerts->fstype,
                cacerts->shared ? "shared:" : "", cacerts->master ? "master:" : "");
    else
        rzd_add(ctx, "mount.cacerts", RZD_INFO,
                "cacerts not present in this namespace");

    check_fs_magic(ctx, rzd_find_mount(ctx, "/system"));
    check_fs_magic(ctx, rzd_find_mount(ctx, "/"));
    check_all_magic(ctx);
    check_fdinfo(ctx);
    check_mountstats(ctx);

    if (overlays)
        rzd_add(ctx, "mount.overlay", RZD_INFO,
                "%d overlay mount(s), /system present: %s", overlays,
                rzd_find_mount(ctx, "/system") ? "yes" : "no");

    mounts_lines = count_lines("/proc/self/mounts");
    if (mounts_lines < 0)
        rzd_blocked(ctx, "mount.cross", "/proc/self/mounts", mounts_lines);
    else if (mounts_lines != (int)ctx->n_mounts)
        rzd_add(ctx, "mount.cross", RZD_STRONG,
                "mountinfo has %zu entries but /proc/self/mounts has %d",
                ctx->n_mounts, mounts_lines);
    else
        rzd_add(ctx, "mount.cross", RZD_INFO,
                "mountinfo and mounts agree on %zu entries", ctx->n_mounts);

    rzd_add(ctx, "mount.summary", RZD_INFO,
            "%zu mounts, %d overlay, %d master, %d shared, peer ids %d..%d", 
            ctx->n_mounts, overlays, master, shared, peer_min, peer_max);
}
