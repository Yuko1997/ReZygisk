#ifndef RZD_PROBES_H
#define RZD_PROBES_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define RZD_MAX_FINDINGS 160
#define RZD_DETAIL_MAX 512
#define RZD_PATH_MAX 512

struct rzd_map {
    uintptr_t start;
    uintptr_t end;
    char perms[8];
    uint64_t offset;
    char dev[16];
    uint64_t inode;
    char path[RZD_PATH_MAX];
};

enum rzd_level {
    RZD_INFO = 0,
    RZD_WEAK = 10,
    RZD_STRONG = 40,
    RZD_DECISIVE = 100,
};

struct rzd_finding {
    const char *probe;
    enum rzd_level level;
    char detail[RZD_DETAIL_MAX];
};

struct rzd_mount {
    int id;
    int parent;
    unsigned int major;
    unsigned int minor;
    bool shared;
    bool master;
    int shared_id;
    int master_id;
    char root[192];
    char point[192];
    char fstype[48];
    char source[192];
    char opts[160];
};

struct rzd_anon_exec {
    int total;
    int elf;
    int zn;
    int zn_exec;
    int residue;
    unsigned long scanned;
    unsigned long bytes;
    uintptr_t first_addr;
    unsigned long first_kib;
    uintptr_t first_zn;
    unsigned long first_zn_kib;
    uintptr_t first_residue;
    unsigned long first_residue_kib;
    char first_token[32];
};

struct rzd_ctx {
    struct rzd_finding findings[RZD_MAX_FINDINGS];
    size_t n_findings;
    size_t findings_dropped;
    size_t probes_run;
    size_t probes_blocked;
    uid_t uid;
    pid_t pid;
    pid_t ppid;
    struct rzd_mount *mounts;
    size_t n_mounts;
    int module_hits;
    int module_anon;
    int global_pid_matches;
    int java_injected;
    int dex_in_memory;
    int zygisk_hits;
    bool yuki_matched;
    bool nya_loader;
    bool nya_environment;
    int lsposed_hits;
    int memory_hits;
    int zygote_hits;
    bool in_app_zygote;
    char java_probe[32][48];
    int java_probe_n;
};

typedef bool (*rzd_line_cb)(char *line, void *ud);
typedef bool (*rzd_map_cb)(const struct rzd_map *map, void *ud);

void rzd_add(struct rzd_ctx *ctx, const char *probe, enum rzd_level level,
             const char *fmt, ...);
void rzd_blocked(struct rzd_ctx *ctx, const char *probe, const char *path,
                 int err);

int rzd_scan_lines(const char *path, rzd_line_cb cb, void *ud);
int rzd_slurp(const char *path, char *buf, size_t cap, size_t *out_len);
int rzd_readlink(const char *path, char *buf, size_t cap);
int rzd_self_read(uintptr_t addr, void *out, size_t len);
bool rzd_contains_ci(const char *hay, const char *needle);
bool rzd_contains_ci_n(const char *hay, size_t hay_len, const char *needle);
bool rzd_module_tree_path(const char *path);
bool rzd_restricted_path(const char *path);
bool rzd_loader_keyword(const char *path);
bool rzd_framework_keyword(const char *text);
bool rzd_native_bridge(void);
bool rzd_in_zygote_domain(void);
uint64_t rzd_now_us(void);

int rzd_read_mountinfo(pid_t pid, struct rzd_mount **out, size_t *out_n);
void rzd_free_mountinfo(struct rzd_mount *list);
const struct rzd_mount *rzd_find_mount(const struct rzd_ctx *ctx, const char *point);

int rzd_maps_count_path(const char *needle, bool exec_only);
bool rzd_maps_path_in_solist(const char *path);
struct rzd_map *rzd_maps_snapshot(size_t *out_n);
int rzd_maps_each(rzd_map_cb cb, void *ud);
const struct rzd_map *rzd_map_lookup(const struct rzd_map *list, size_t n,
                                     uintptr_t addr);
bool rzd_map_line_parse(const char *line, struct rzd_map *map);

void rzd_history_init(void);
void rzd_history(struct rzd_ctx *ctx);
void rzd_probe_nya(struct rzd_ctx *ctx);
void rzd_start_family(void);
void rzd_probe_family(struct rzd_ctx *ctx);
void rzd_probe_kernel(struct rzd_ctx *ctx);
void rzd_probe_unix(struct rzd_ctx *ctx);
void rzd_probe_self(struct rzd_ctx *ctx);
void rzd_probe_maps(struct rzd_ctx *ctx);
void rzd_probe_module(struct rzd_ctx *ctx);
int rzd_module_anon_scan(struct rzd_anon_exec *out);
bool rzd_znimage_selftest(void);
void rzd_probe_mount(struct rzd_ctx *ctx);
void rzd_probe_handshake(struct rzd_ctx *ctx);
void rzd_probe_timing(struct rzd_ctx *ctx);
void rzd_probe_birth(struct rzd_ctx *ctx);
void rzd_birth_capture(void);
void rzd_prescan_store(const char *text);
int rzd_birth_selftest(unsigned long long *cpu_ns, unsigned long long *us);
void rzd_probe_global(struct rzd_ctx *ctx);
void rzd_probe_dexscan(struct rzd_ctx *ctx);
void rzd_probe_zygote(struct rzd_ctx *ctx);
void rzd_probe_zygisk(struct rzd_ctx *ctx);
void rzd_probe_lsposed(struct rzd_ctx *ctx, bool deep);
void rzd_probe_memory(struct rzd_ctx *ctx, bool deep);
bool rzd_dexscan_selftest(void);
void rzd_probe_page(struct rzd_ctx *ctx);
void rzd_probe_jni(struct rzd_ctx *ctx, void *env_ptr);
bool rzd_relro_selftest(void);
void rzd_probe_static(struct rzd_ctx *ctx, void *env);
void rzd_signal_capture(void);
void rzd_lab_dump(const char *out_path, bool deep);
int rzd_alpha_milli(void);
int rzd_alpha_proc_milli(void);
void rzd_birth_state(const char *report_path);

#endif
