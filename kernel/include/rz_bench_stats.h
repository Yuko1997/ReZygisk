/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _RZ_BENCH_STATS_H
#define _RZ_BENCH_STATS_H

#ifdef RZ_BENCH_STATS

#include <linux/cpumask.h>
#include <linux/ktime.h>
#include <linux/percpu.h>
#include <linux/types.h>

#define RZ_BENCH_BUCKETS 8
#define RZ_BENCH_SAMPLE_MASK 0x3fu /* sample 1 in 64 calls */

struct rz_bench_cpu_stats {
    u64 calls;
    u64 fast_exits;
    u64 slow_hits;
    u64 sample_count;
    u64 lat_buckets[RZ_BENCH_BUCKETS];
};

static inline unsigned int rz_bench_ns_bucket(u64 ns) {
    if (ns < 100ULL) return 0;
    if (ns < 250ULL) return 1;
    if (ns < 500ULL) return 2;
    if (ns < 1000ULL) return 3;
    if (ns < 2500ULL) return 4;
    if (ns < 10000ULL) return 5;
    if (ns < 50000ULL) return 6;
    return 7;
}

#define RZ_BENCH_DEFINE(name) \
    static DEFINE_PER_CPU(struct rz_bench_cpu_stats, name)

#define RZ_BENCH_INC(name, field) \
    this_cpu_inc((name).field)

#define RZ_BENCH_SAMPLE_START(name, start_ns, do_sample)             \
    do {                                                             \
        u64 __rz_c = this_cpu_inc_return((name).calls);              \
        (do_sample) = ((__rz_c & RZ_BENCH_SAMPLE_MASK) == 0);        \
        (start_ns) = (do_sample) ? ktime_get_mono_fast_ns() : 0;     \
    } while (0)

#define RZ_BENCH_SAMPLE_END(name, start_ns, do_sample)               \
    do {                                                             \
        if (do_sample) {                                             \
            u64 __rz_dt = ktime_get_mono_fast_ns() - (start_ns);     \
            this_cpu_inc((name).sample_count);                       \
            this_cpu_inc((name).lat_buckets[rz_bench_ns_bucket(__rz_dt)]); \
        }                                                            \
    } while (0)

#define RZ_BENCH_FORMAT(sb, label, name)                                     \
    do {                                                                     \
        struct rz_bench_cpu_stats __rz_sum = { 0 };                          \
        int __rz_cpu;                                                        \
        unsigned int __rz_i;                                                 \
        for_each_possible_cpu(__rz_cpu) {                                    \
            const struct rz_bench_cpu_stats *__rz_p = per_cpu_ptr(&(name), __rz_cpu); \
            __rz_sum.calls += READ_ONCE(__rz_p->calls);                      \
            __rz_sum.fast_exits += READ_ONCE(__rz_p->fast_exits);            \
            __rz_sum.slow_hits += READ_ONCE(__rz_p->slow_hits);              \
            __rz_sum.sample_count += READ_ONCE(__rz_p->sample_count);        \
            for (__rz_i = 0; __rz_i < RZ_BENCH_BUCKETS; __rz_i++)            \
                __rz_sum.lat_buckets[__rz_i] += READ_ONCE(__rz_p->lat_buckets[__rz_i]); \
        }                                                                    \
        rz_sb_printf((sb),                                                   \
                     "bench_%s=calls:%llu,fast:%llu,slow:%llu,samples:%llu," \
                     "b:%llu/%llu/%llu/%llu/%llu/%llu/%llu/%llu\n",          \
                     (label),                                                \
                     (unsigned long long)__rz_sum.calls,                     \
                     (unsigned long long)__rz_sum.fast_exits,                \
                     (unsigned long long)__rz_sum.slow_hits,                 \
                     (unsigned long long)__rz_sum.sample_count,              \
                     (unsigned long long)__rz_sum.lat_buckets[0],            \
                     (unsigned long long)__rz_sum.lat_buckets[1],            \
                     (unsigned long long)__rz_sum.lat_buckets[2],            \
                     (unsigned long long)__rz_sum.lat_buckets[3],            \
                     (unsigned long long)__rz_sum.lat_buckets[4],            \
                     (unsigned long long)__rz_sum.lat_buckets[5],            \
                     (unsigned long long)__rz_sum.lat_buckets[6],            \
                     (unsigned long long)__rz_sum.lat_buckets[7]);           \
    } while (0)

#else /* !RZ_BENCH_STATS */

#define RZ_BENCH_DEFINE(name)
#define RZ_BENCH_INC(name, field) do { } while (0)
#define RZ_BENCH_SAMPLE_START(name, start_ns, do_sample) \
    do { (start_ns) = 0; (do_sample) = false; } while (0)
#define RZ_BENCH_SAMPLE_END(name, start_ns, do_sample) do { } while (0)
#define RZ_BENCH_FORMAT(sb, label, name) do { } while (0)

#endif /* RZ_BENCH_STATS */

#endif /* _RZ_BENCH_STATS_H */
