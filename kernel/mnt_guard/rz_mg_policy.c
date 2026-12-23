// SPDX-License-Identifier: GPL-2.0
/*
 * RCU lock-free UID exemption hash table and policy sync state.
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/hashtable.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>

#include "rz_mg_internal.h"

#define RZ_EXEMPT_HASH_BITS 8

struct rz_exempt_node {
    uid_t uid;
    struct hlist_node node;
    struct rcu_head rcu;
};

static DEFINE_HASHTABLE(rz_exempt_ht, RZ_EXEMPT_HASH_BITS);
static atomic_t rz_exempt_count = ATOMIC_INIT(0);
static DEFINE_MUTEX(rz_exempt_write_lock);
bool rz_mg_policy_synced;

/* Lock-free RCU read path for UID exemption checks. */
bool rz_mg_uid_is_exempt(uid_t uid) {
    struct rz_exempt_node *entry;
    bool found = false;

    rcu_read_lock();
    hash_for_each_possible_rcu(rz_exempt_ht, entry, node, uid) {
        if (entry->uid == uid) {
            found = true;
            break;
        }
    }
    rcu_read_unlock();
    return found;
}

int rz_mg_uid_add_exempt(uid_t uid) {
    struct rz_exempt_node *entry;
    int ret = 0;

    mutex_lock(&rz_exempt_write_lock);
    hash_for_each_possible(rz_exempt_ht, entry, node, uid) {
        if (entry->uid == uid) goto out;
    }

    if ((u32)atomic_read(&rz_exempt_count) >= RZ_MAX_EXEMPT_UIDS) {
        ret = -ENOSPC;
        goto out;
    }

    entry = kmalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        ret = -ENOMEM;
        goto out;
    }
    entry->uid = uid;
    hash_add_rcu(rz_exempt_ht, &entry->node, uid);
    atomic_inc(&rz_exempt_count);
out:
    mutex_unlock(&rz_exempt_write_lock);
    return ret;
}

void rz_mg_uid_remove_exempt(uid_t uid) {
    struct rz_exempt_node *entry;
    struct hlist_node *tmp;

    mutex_lock(&rz_exempt_write_lock);
    hash_for_each_possible_safe(rz_exempt_ht, entry, tmp, node, uid) {
        if (entry->uid == uid) {
            hash_del_rcu(&entry->node);
            kfree_rcu(entry, rcu);
            atomic_dec(&rz_exempt_count);
            break;
        }
    }
    mutex_unlock(&rz_exempt_write_lock);
}

void rz_mg_uid_clear_exempt(void) {
    struct rz_exempt_node *entry;
    struct hlist_node *tmp;
    int bkt;

    mutex_lock(&rz_exempt_write_lock);
    hash_for_each_safe(rz_exempt_ht, bkt, tmp, entry, node) {
        hash_del_rcu(&entry->node);
        kfree_rcu(entry, rcu);
    }
    atomic_set(&rz_exempt_count, 0);
    mutex_unlock(&rz_exempt_write_lock);
}

u32 rz_mg_uid_exempt_count(void) {
    return (u32)max(0, atomic_read(&rz_exempt_count));
}

void rz_mg_policy_commit_ready(void) {
    mutex_lock(&rz_exempt_write_lock);
    WRITE_ONCE(rz_mg_policy_synced, true);
    mutex_unlock(&rz_exempt_write_lock);
}

void rz_mg_policy_reset(void) {
    WRITE_ONCE(rz_mg_policy_synced, false);
    rz_mg_uid_clear_exempt();
}
