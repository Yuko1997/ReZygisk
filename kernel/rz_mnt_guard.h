/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _REZYGISK_MNT_GUARD_H
#define _REZYGISK_MNT_GUARD_H

#include <linux/types.h>

#define RZ_DEFAULT_MIN_UID      10000u
#define RZ_AID_WEBVIEW_ZYGOTE   1053u
#define RZ_AID_APP_ZYGOTE_START 90000u
#define RZ_MAX_GAP_IDS          16

enum rz_unmount_mode_kind {
	RZ_UMOUNT_NONE = 0,
	RZ_UMOUNT_COPY_MNT_NS = 1,
	RZ_UMOUNT_SETUID_TW = 2,
};

struct mnt_namespace;
struct rz_strbuf;

extern bool rz_mg_normalize;
extern bool rz_mg_force_b16;
extern bool rz_mg_mountinfo_remap;
extern bool rz_mg_hide_cacerts;
extern bool rz_mg_policy_synced;
extern bool rz_mg_reboot_required;
extern bool rz_mg_state_error;
extern unsigned int rz_mg_unmount_min_uid;
extern enum rz_unmount_mode_kind rz_mg_unmount_mode;

bool rz_mg_uid_is_exempt(uid_t uid);
bool rz_mg_native_ns_supported(void);

void rz_mg_mountinfo_set_native_target(struct mnt_namespace *ns, int root_gid);
unsigned int rz_mg_mountinfo_collect_missing_gids_locked(
	struct mnt_namespace *ns, const int *gids, unsigned int gid_cnt, int *missing_out);
void rz_mg_mountinfo_record_gap_ids_batch(struct mnt_namespace *ns, const int *gids, unsigned int gid_cnt);
void rz_mg_mountinfo_record_gap_ids_force(struct mnt_namespace *ns, const int *gids, unsigned int gid_cnt);
void rz_mg_mountinfo_transfer_ns_gaps(struct mnt_namespace *old_ns, struct mnt_namespace *new_ns);
void rz_mg_mountinfo_clear_all_gaps(void);
void rz_mg_mountinfo_sync_probes(void);
void rz_mg_mountinfo_unregister_probes(void);
bool rz_mg_mountinfo_is_active(void);
bool rz_mg_mountinfo_gap_record_enabled(void);
void rz_mg_mountinfo_format_status(struct rz_strbuf *sb);

#endif /* _REZYGISK_MNT_GUARD_H */
