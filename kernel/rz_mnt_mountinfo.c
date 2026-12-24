// SPDX-License-Identifier: GPL-2.0
/* Mountinfo peer-group gap tracking and show_mountinfo inline remapping. */

#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/hashtable.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/mnt_namespace.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <mount.h>

#include "rz_arm64_hook.h"
#include "rz_kernel.h"
#include "rz_mnt_guard.h"

#define RZ_GAP_HT_BITS   8
#define RZ_MAX_GAP_NODES 1024u
#define RZ_MI_DRAIN_MS   5000

typedef int (*rz_show_mountinfo_fn)(struct seq_file *, struct vfsmount *);

struct rz_gap_node {
	struct hlist_node node;
	struct rcu_head rcu;
	struct mnt_namespace *ns;
	u64 ns_seq;
	unsigned int count;
	int ids[RZ_MAX_GAP_IDS];
};

static DEFINE_SPINLOCK(rz_gap_lock);
static DEFINE_HASHTABLE(rz_gap_ht, RZ_GAP_HT_BITS);
static atomic_t rz_gap_count = ATOMIC_INIT(0);
static atomic64_t rz_gap_reaped, rz_mi_calls, rz_mi_rewrites, rz_mi_collisions;
static struct mnt_namespace *rz_mi_native_ns;
static int rz_mi_native_gid;

static DEFINE_MUTEX(rz_mi_probe_lock);
static struct rz_inflight __percpu *rz_mi_inflight;
static struct rz_inline_hook rz_mi_hook = { .label = "show_mountinfo" };
static struct rz_arm64_hook_ops rz_mi_ops;
static bool rz_mi_active, rz_free_active, rz_gap_rec;
static const char *rz_mi_mode = "none", *rz_free_sym = "none";

void rz_mg_mountinfo_set_native_target(struct mnt_namespace *ns, int gid) {
	WRITE_ONCE(rz_mi_native_ns, ns);
	WRITE_ONCE(rz_mi_native_gid, gid);
}
bool rz_mg_mountinfo_is_active(void) { return READ_ONCE(rz_mi_active); }
bool rz_mg_mountinfo_gap_record_enabled(void) { return READ_ONCE(rz_gap_rec); }

unsigned int rz_mg_mountinfo_collect_missing_gids_locked(
	struct mnt_namespace *ns, const int *gids, unsigned int gcnt, int *out) {
	u32 rem;
	unsigned int mc = 0;
	struct mount *m;

	if (!ns || !gids || !gcnt || !out) return 0;
	if (gcnt > RZ_MAX_GAP_IDS) gcnt = RZ_MAX_GAP_IDS;
	rem = (1u << gcnt) - 1u;
	list_for_each_entry(m, &ns->list, mnt_list) {
		int mg = m->mnt_master ? m->mnt_master->mnt_group_id : m->mnt_group_id;
		u32 p = rem;

		while (p) {
			unsigned int i = __ffs(p);

			p &= p - 1u;
			if (mg == gids[i] || m->mnt_group_id == gids[i]) {
				rem &= ~(1u << i);
				if (!rem) return 0;
			}
		}
	}
	while (rem) {
		unsigned int i = __ffs(rem);

		rem &= rem - 1u;
		if (gids[i] > 1) out[mc++] = gids[i];
	}
	return mc;
}

static bool gap_insert_sorted(int *ids, unsigned int *cnt, int gid) {
	unsigned int i, pos;

	for (i = 0; i < *cnt; i++) if (ids[i] == gid) return false;
	if (*cnt >= RZ_MAX_GAP_IDS) return false;
	for (pos = *cnt; pos > 0 && ids[pos - 1] > gid; pos--) ids[pos] = ids[pos - 1];
	ids[pos] = gid;
	(*cnt)++;
	return true;
}

static struct rz_gap_node *find_gap_locked(struct mnt_namespace *ns, u64 seq) {
	struct rz_gap_node *cur;

	hash_for_each_possible(rz_gap_ht, cur, node, seq)
		if (cur->ns == ns && cur->ns_seq == seq) return cur;
	return NULL;
}

static void gap_upsert(struct mnt_namespace *ns, const int *gids, unsigned int cnt, bool req_rec) {
	struct rz_gap_node *old_n, *new_n;
	unsigned long flags;
	unsigned int i, ins = 0;
	u64 seq;

	if (!ns || !gids || !cnt || !(seq = READ_ONCE(ns->seq))) return;
	if (req_rec && (!READ_ONCE(rz_mg_mountinfo_remap) || !READ_ONCE(rz_gap_rec))) return;
	if (!(new_n = kzalloc(sizeof(*new_n), preemptible() ? GFP_KERNEL : GFP_ATOMIC))) return;

	spin_lock_irqsave(&rz_gap_lock, flags);
	if (req_rec && (!READ_ONCE(rz_mg_mountinfo_remap) || !READ_ONCE(rz_gap_rec))) goto cancel;
	if ((old_n = find_gap_locked(ns, seq))) {
		memcpy(new_n->ids, old_n->ids, old_n->count * sizeof(new_n->ids[0]));
		new_n->count = old_n->count;
	} else if ((unsigned int)atomic_read(&rz_gap_count) >= RZ_MAX_GAP_NODES) {
		goto cancel;
	}
	for (i = 0; i < cnt; i++)
		if (gids[i] > 1 && gap_insert_sorted(new_n->ids, &new_n->count, gids[i])) ins++;
	if (!ins) goto cancel;

	new_n->ns = ns;
	new_n->ns_seq = seq;
	if (old_n) hash_del_rcu(&old_n->node); else atomic_inc(&rz_gap_count);
	hash_add_rcu(rz_gap_ht, &new_n->node, seq);
	spin_unlock_irqrestore(&rz_gap_lock, flags);
	if (old_n) kfree_rcu(old_n, rcu);
	return;
cancel:
	spin_unlock_irqrestore(&rz_gap_lock, flags);
	kfree(new_n);
}

void rz_mg_mountinfo_record_gap_ids_batch(struct mnt_namespace *ns, const int *gids, unsigned int cnt) {
	gap_upsert(ns, gids, cnt, true);
}

void rz_mg_mountinfo_record_gap_ids_force(struct mnt_namespace *ns, const int *gids, unsigned int cnt) {
	gap_upsert(ns, gids, cnt, false);
}

void rz_mg_mountinfo_transfer_ns_gaps(struct mnt_namespace *old_ns, struct mnt_namespace *new_ns) {
	struct rz_gap_node *cur;
	int snap[RZ_MAX_GAP_IDS];
	unsigned int cnt = 0;
	u64 oseq;

	if (!old_ns || !new_ns || old_ns == new_ns || !atomic_read(&rz_gap_count) ||
	    !(oseq = READ_ONCE(old_ns->seq)))
		return;
	rcu_read_lock();
	hash_for_each_possible_rcu(rz_gap_ht, cur, node, oseq) {
		if (cur->ns == old_ns && cur->ns_seq == oseq) {
			cnt = min(cur->count, (unsigned int)RZ_MAX_GAP_IDS);
			memcpy(snap, cur->ids, cnt * sizeof(snap[0]));
			break;
		}
	}
	rcu_read_unlock();
	if (cnt) gap_upsert(new_ns, snap, cnt, false);
}

void rz_mg_mountinfo_clear_all_gaps(void) {
	struct rz_gap_node *cur;
	struct hlist_node *tmp;
	unsigned long flags;
	unsigned int bkt;

	spin_lock_irqsave(&rz_gap_lock, flags);
	hash_for_each_safe(rz_gap_ht, bkt, tmp, cur, node) {
		hash_del_rcu(&cur->node);
		atomic_dec(&rz_gap_count);
		kfree_rcu(cur, rcu);
	}
	spin_unlock_irqrestore(&rz_gap_lock, flags);
}

static int ns_free_pre(struct kprobe *p, struct pt_regs *regs) {
	struct mnt_namespace *ns = (struct mnt_namespace *)regs->regs[0];
	struct rz_gap_node *cur;
	unsigned long flags;
	u64 seq;

	if (!atomic_read(&rz_gap_count) || !ns || !(seq = READ_ONCE(ns->seq))) return 0;
	if (!strcmp(p->symbol_name, "put_mnt_ns") && refcount_read(&ns->ns.count) != 1) return 0;
	spin_lock_irqsave(&rz_gap_lock, flags);
	if ((cur = find_gap_locked(ns, seq))) {
		hash_del_rcu(&cur->node);
		atomic_dec(&rz_gap_count);
	}
	spin_unlock_irqrestore(&rz_gap_lock, flags);
	if (cur) { atomic64_inc(&rz_gap_reaped); kfree_rcu(cur, rcu); }
	return 0;
}

static struct kprobe rz_ns_free_kp = { .pre_handler = ns_free_pre };

static unsigned int mi_prepare(struct seq_file *m, int *out) {
	struct proc_mounts *pm;
	struct mnt_namespace *tns;
	struct rz_gap_node *cur;
	uid_t uid;
	int nat_gid = READ_ONCE(rz_mi_native_gid);
	unsigned int cnt = 0;
	u64 seq;

	if (!READ_ONCE(rz_mg_mountinfo_remap) || !READ_ONCE(rz_mg_normalize) ||
	    !READ_ONCE(rz_mg_policy_synced) || !m || (!atomic_read(&rz_gap_count) && nat_gid <= 1))
		return 0;
	pm = (struct proc_mounts *)READ_ONCE(m->private);
	tns = pm ? READ_ONCE(pm->ns)
		 : (current->nsproxy ? READ_ONCE(current->nsproxy->mnt_ns) : NULL);
	if (!tns) return 0;
	uid = from_kuid_munged(&init_user_ns, current_uid());
	if (!(uid == RZ_AID_WEBVIEW_ZYGOTE ||
	      (uid >= READ_ONCE(rz_mg_unmount_min_uid) && (uid % 100000u) >= RZ_DEFAULT_MIN_UID)) ||
	    rz_mg_uid_is_exempt(uid))
		return 0;

	if ((seq = READ_ONCE(tns->seq)) && atomic_read(&rz_gap_count) > 0) {
		rcu_read_lock();
		hash_for_each_possible_rcu(rz_gap_ht, cur, node, seq) {
			if (cur->ns == tns && cur->ns_seq == seq) {
				cnt = min(cur->count, (unsigned int)RZ_MAX_GAP_IDS);
				memcpy(out, cur->ids, cnt * sizeof(out[0]));
				break;
			}
		}
		rcu_read_unlock();
	}
	if (nat_gid > 1) gap_insert_sorted(out, &cnt, nat_gid);
	return cnt;
}

static noinline void mi_rewrite(struct seq_file *m, size_t spos, const int *gaps, unsigned int gcnt) {
	char *line, nopts[256];
	size_t len, sep = 0, os = 0, i, nl = 0, olen;
	unsigned int sp = 0;
	bool found = false, changed = false;
	ssize_t delta;

	if (!m || !m->buf || seq_has_overflowed(m) || m->count <= spos) return;
	line = m->buf + spos;
	len = m->count - spos;
	if (len < 12) return;
	for (i = 0; i + 2 < len; i++)
		if (line[i] == ' ' && line[i + 1] == '-' && line[i + 2] == ' ') {
			sep = i; found = true; break;
		}
	if (!found) return;
	for (i = 0; i < sep; i++) if (line[i] == ' ' && ++sp == 6) { os = i + 1; break; }
	if (sp < 6 || os >= sep) return;

	atomic64_inc(&rz_mi_calls);
	olen = sep - os;
	for (i = os; i < sep; ) {
		size_t ts = i, tl, pl = 0, k;
		const char *pfx = NULL;
		unsigned long val = 0;
		bool ok = false;

		while (i < sep && line[i] != ' ') i++;
		tl = i - ts;
		if (tl > 7 && !memcmp(line + ts, "shared:", 7)) { pfx = "shared:"; pl = 7; }
		else if (tl > 7 && !memcmp(line + ts, "master:", 7)) { pfx = "master:"; pl = 7; }
		else if (tl > 15 && !memcmp(line + ts, "propagate_from:", 15)) { pfx = "propagate_from:"; pl = 15; }

		if (nl) { if (nl + 1 >= sizeof(nopts)) return; nopts[nl++] = ' '; }
		if (pfx && tl - pl <= 10) {
			ok = true;
			for (k = pl; k < tl; k++) {
				char c = line[ts + k];

				if (c < '0' || c > '9' || (val = val * 10 + (c - '0')) > INT_MAX) {
					ok = false; break;
				}
			}
			ok = ok && val > 0;
		}
		if (ok) {
			unsigned int g;
			int sh = 0;

			for (g = 0; g < gcnt; g++) {
				if ((int)val > gaps[g]) sh++;
				else if ((int)val == gaps[g]) { atomic64_inc(&rz_mi_collisions); return; }
				else break;
			}
			if (sh > 0) {
				int n = snprintf(nopts + nl, sizeof(nopts) - nl, "%s%d", pfx, (int)val - sh);

				if (n <= 0 || (size_t)n >= sizeof(nopts) - nl) return;
				nl += (size_t)n;
				changed = true;
				goto next;
			}
		}
		if (nl + tl >= sizeof(nopts)) return;
		memcpy(nopts + nl, line + ts, tl);
		nl += tl;
next:
		if (i < sep && line[i] == ' ') i++;
	}
	if (!changed || (nl == olen && !memcmp(line + os, nopts, olen))) return;
	delta = (ssize_t)nl - (ssize_t)olen;
	if (delta > 0 && m->count + (size_t)delta >= m->size) return;
	if (delta) {
		memmove(line + os + nl, line + sep, len - sep);
		m->count = (size_t)((ssize_t)m->count + delta);
	}
	memcpy(line + os, nopts, nl);
	atomic64_inc(&rz_mi_rewrites);
}

static noinline int __nocfi rz_show_mi_inline(struct seq_file *m, struct vfsmount *mnt) {
	rz_show_mountinfo_fn orig = (rz_show_mountinfo_fn)rz_mi_hook.trampoline;
	int gaps[RZ_MAX_GAP_IDS];
	unsigned int gcnt;
	size_t spos;
	int ret;

	rz_inflight_inc(rz_mi_inflight);
	gcnt = mi_prepare(m, gaps);
	if (likely(!gcnt)) {
		ret = orig(m, mnt);
		rz_inflight_dec(rz_mi_inflight);
		return ret;
	}
	spos = m->count;
	ret = orig(m, mnt);
	if (!ret) mi_rewrite(m, spos, gaps, gcnt);
	rz_inflight_dec(rz_mi_inflight);
	return ret;
}

static void unreg_show_locked(void) {
	int i;

	if (!rz_mi_active) return;
	if (rz_arm64_hook_restore(&rz_mi_hook)) {
		WRITE_ONCE(rz_mg_reboot_required, true);
		rz_mg_state_error = true;
		return;
	}
	synchronize_rcu();
	for (i = 0; i < RZ_MI_DRAIN_MS && rz_inflight_sum(rz_mi_inflight); i++) msleep(1);
	if (rz_inflight_sum(rz_mi_inflight)) {
		WRITE_ONCE(rz_mg_reboot_required, true);
		rz_mg_state_error = true;
		return;
	}
	rz_arm64_hook_sync_rcu_tasks();
	rz_arm64_hook_free(&rz_mi_hook);
	rz_mi_mode = "none";
	WRITE_ONCE(rz_mi_active, false);
}

void rz_mg_mountinfo_sync_probes(void) {
	unsigned long flags;
	bool hide_ca, remap, can_r, have_g, want_s, want_f;

	mutex_lock(&rz_mi_probe_lock);
	hide_ca = READ_ONCE(rz_mg_hide_cacerts);
	remap = READ_ONCE(rz_mg_mountinfo_remap);
	can_r = rz_mg_unmount_mode != RZ_UMOUNT_NONE && rz_mg_native_ns_supported();
	have_g = atomic_read(&rz_gap_count) > 0;
	want_s = can_r && remap && (hide_ca || READ_ONCE(rz_mi_native_gid) > 1 || have_g);

	if (want_s && !rz_mi_active && !READ_ONCE(rz_mg_reboot_required)) {
		unsigned long addr;
		char nm[128];

		if (!rz_mi_inflight) rz_mi_inflight = alloc_percpu(struct rz_inflight);
		if (rz_mi_inflight && rz_arm64_hook_resolve_ops(&rz_mi_ops) == 0 &&
		    (addr = rz_kallsyms_lookup("show_mountinfo"))) {
			sprint_symbol(nm, addr);
			if (strstr(nm, "show_mountinfo") &&
			    rz_arm64_hook_install(&rz_mi_hook, &rz_mi_ops, addr,
						  rz_show_mi_inline, rz_mg_force_b16) == 0) {
				rz_mi_mode = rz_mi_hook.patch_mode ?: "b";
				WRITE_ONCE(rz_mi_active, true);
			}
		}
	} else if (!want_s && rz_mi_active) {
		spin_lock_irqsave(&rz_gap_lock, flags);
		WRITE_ONCE(rz_gap_rec, false);
		spin_unlock_irqrestore(&rz_gap_lock, flags);
		unreg_show_locked();
	}

	if ((!can_r || !remap) && have_g) {
		spin_lock_irqsave(&rz_gap_lock, flags);
		WRITE_ONCE(rz_gap_rec, false);
		spin_unlock_irqrestore(&rz_gap_lock, flags);
		rz_mg_mountinfo_clear_all_gaps();
		have_g = atomic_read(&rz_gap_count) > 0;
	}

	want_f = can_r && remap && ((hide_ca && rz_mi_active) || have_g);
	if (want_f && !rz_free_active) {
		static const char *const syms[] = { "put_mnt_ns", "free_mnt_ns" };
		int i;

		for (i = 0; i < 2; i++) {
			rz_ns_free_kp.symbol_name = syms[i];
			rz_ns_free_kp.addr = NULL;
			rz_ns_free_kp.flags = 0;
			if (register_kprobe(&rz_ns_free_kp) == 0) {
				spin_lock_irqsave(&rz_gap_lock, flags);
				WRITE_ONCE(rz_free_active, true);
				spin_unlock_irqrestore(&rz_gap_lock, flags);
				rz_free_sym = syms[i];
				break;
			}
		}
	} else if (!want_f && rz_free_active) {
		bool unreg = false;

		spin_lock_irqsave(&rz_gap_lock, flags);
		if (!atomic_read(&rz_gap_count)) {
			WRITE_ONCE(rz_gap_rec, false);
			WRITE_ONCE(rz_free_active, false);
			unreg = true;
		}
		spin_unlock_irqrestore(&rz_gap_lock, flags);
		if (unreg) { unregister_kprobe(&rz_ns_free_kp); rz_free_sym = "none"; }
	}

	spin_lock_irqsave(&rz_gap_lock, flags);
	WRITE_ONCE(rz_gap_rec, can_r && remap && hide_ca && rz_mi_active);
	spin_unlock_irqrestore(&rz_gap_lock, flags);
	mutex_unlock(&rz_mi_probe_lock);
}

void rz_mg_mountinfo_unregister_probes(void) {
	unsigned long flags;
	bool had_f;

	mutex_lock(&rz_mi_probe_lock);
	spin_lock_irqsave(&rz_gap_lock, flags);
	had_f = rz_free_active;
	WRITE_ONCE(rz_gap_rec, false);
	WRITE_ONCE(rz_free_active, false);
	spin_unlock_irqrestore(&rz_gap_lock, flags);
	if (had_f) { unregister_kprobe(&rz_ns_free_kp); rz_free_sym = "none"; }
	unreg_show_locked();
	if (!rz_mi_active && !READ_ONCE(rz_mg_reboot_required) && rz_mi_inflight) {
		free_percpu(rz_mi_inflight);
		rz_mi_inflight = NULL;
	}
	mutex_unlock(&rz_mi_probe_lock);
}

void rz_mg_mountinfo_format_status(struct rz_strbuf *sb) {
	rz_sb_printf(sb,
		     "mountinfo_remap=%u\nmountinfo_remap_active=%u\nmountinfo_hook=%s\n"
		     "mountinfo_remap_calls=%llu\nmountinfo_remap_rewrites=%llu\n"
		     "mountinfo_gap_collisions=%llu\nmountinfo_gap_id=%d\n"
		     "mountinfo_gap_ns=%d\nmountinfo_gap_reaped=%llu\nmountinfo_gap_probe=%s\n",
		     READ_ONCE(rz_mg_mountinfo_remap) ? 1 : 0, READ_ONCE(rz_mi_active) ? 1 : 0,
		     READ_ONCE(rz_mi_mode), atomic64_read(&rz_mi_calls),
		     atomic64_read(&rz_mi_rewrites), atomic64_read(&rz_mi_collisions),
		     READ_ONCE(rz_mi_native_gid), atomic_read(&rz_gap_count),
		     atomic64_read(&rz_gap_reaped), rz_free_sym);
}
