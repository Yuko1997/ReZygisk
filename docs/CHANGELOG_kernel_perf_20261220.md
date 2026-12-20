# ReZygisk 内核模块性能优化 Changelog (2026-12-20)

- **目标版本**：`ReZygiskPrime v1.0.0 (580-b346011-release)`（对照基线：`577-8e2f70d-release`）
- **测试平台**：`CPH2449`（Android 16） / `5.15.180-android13-8-o-01174-ga62350fe1af1`（aarch64）
- **同时构建并校验**：`arm64/5.15-android13-8`、`arm64/6.6-android15-8`

---

## 一、核心改动

### 1. Phase 0：基线与观测建设
- 清理并回滚上一轮负优化与失真微基准改动，统一内核 `.c` 文件为 LF 行尾。
- 新增编译期可控的 per-CPU 轻量观测宏 [`kernel/include/rz_bench_stats.h`](../kernel/include/rz_bench_stats.h)（`Makefile` 支持 `RZ_BENCH_STATS=1`，默认关闭零开销），记录总调用数、快路径早退数、慢路径命中数及 1/64 抽样延迟桶，并通过各子系统 status 接口输出。
- 新增无硬编码 IP/路径的用户态真实系统调用压测程序 [`kernel/tests/rz_kernel_bench.c`](../kernel/tests/rz_kernel_bench.c)，覆盖 `uid_prio`、`uid_ioprio`、`fd_readlink`、`lifecycle_fork`、`mnt_read`、`mnt_unshare`，输出 P50/P95/P99 与吞吐。

### 2. Phase 1：`kernel/rz_uid_hide.c` — 紧凑 RCU 索引与批量异步发布
- **数据结构重构**：
  - 引入 `struct rz_uid_rule_index __rcu *rz_rules_index`，改为按需动态分配的 3 张紧凑开放寻址表（`wildcard_target`、`wildcard_caller`、`exact`）+ `wildcard_all` 快标志，类别为空时直接跳过。
  - 表容量按 `roundup_pow_of_two(max(count * 2, 16))` 动态分配，缓存 `u8 bits` 消除查询路径每次运行时 `ilog2()` 计算。
  - 探测循环严格限制 `for (step = 0; step <= tbl->mask; step++)`，插入失败返回 `-ENOSPC`。
- **读路径无锁化**：
  - 移除 `rz_uid_rules_lock` 与 `<linux/rwlock.h>`，读路径纯 RCU 无锁；`rz_uid_queries` / `rz_uid_hits` 改为 `DEFINE_PER_CPU(u64, ...)`（`this_cpu_inc`），消除多核并发缓存行乒乓。
  - `rz_rules_count == 0` 时直接发布 `NULL` 索引并释放旧表，0 规则路径零堆访问早退。
- **写路径批量异步发布**：
  - `clear` / `add` / `add_multi` 仅在 `rz_uid_hide_lock` 下修改后台数组并标记 `rz_rules_dirty = true`；`add_multi` 失败时回滚 `rz_rules_count` 保持原子性。
  - `commit`（及已 `policy_synced` 态下的零星追加）统一构建新索引并通过 `rcu_assign_pointer()` + `call_rcu()` + 专用 workqueue 调用 `kvfree` 异步回收；卸载时执行 `rcu_barrier()` + `flush_workqueue()` / `destroy_workqueue()`，完整保留 `reboot_required` 保护与回滚语义。

### 3. Phase 2：`kernel/rz_fd_hide.c` — 单源索引、安全解析与按 PID 退出清理
- 以 `rz_fd_ht` 作为唯一读源，桶数由 `64`（`RZ_FD_HT_BITS=6`）扩大到 `512`（`RZ_FD_HT_BITS=9`）。
- `rz_fd_link_entry()` 在 `rcu_read_lock()` 内逐层单次 `READ_ONCE()` 采样并判空，前置 `dir_fd->d_name.len == 2 && memcmp(dir_name, "fd", 2) == 0` 快退，并使用 `rz_fd_parse_uint_name()` 无越界解析数字，保留 `task/<tid>/fd/<fd>` 解析失败回退原 `tgid` 语义。
- 新增 `rz_fd_exit_ring` + `rz_fd_exit_work` 按 `tgid` 精准清理退出规则；同时检查 `!(READ_ONCE(t->flags) & PF_EXITING) && READ_ONCE(t->exit_state) == 0`，避免与 `release_task()` 竞态导致规则滞留。原 `rz_fd_gc_work` 降级为 `30 * HZ` 低频兜底。

### 4. Phase 3：`kernel/rz_mnt_guard.c` — 早退过滤、RCU 快照与无假零在途计数
- `rz_gap_ids` 改造为 RCU 不可变快照 `struct rz_gap_ids_snap __rcu *rz_gap_ids_ptr`（写端 `kzalloc(GFP_ATOMIC)` + `rcu_assign_pointer()` + `kfree_rcu()`，读端纯 RCU 拷贝）。
- `rz_show_mountinfo_entry()` 前置廉价过滤（开关 → namespace → UID/豁免 → `m` → `gap_ids`），确认 `rz_show_mountinfo_return()` 无跳过副作用后，跳过分支直接 **`return 1`** 免除 `return_handler` 挂载。
- 全局 `atomic_t rz_inflight` 改为单调递增的 per-CPU `rz_inflight_inc_pcpu` / `rz_inflight_dec_pcpu`（规避 5.15 GKI 未导出 `percpu_ref_init` 的限制）：
  - `rz_inflight_dec()` 递增前执行 `smp_wmb()`；
  - `rz_inflight_sum()` **先累加所有 CPU 的 `dec` → `smp_rmb()` → 再累加所有 CPU 的 `inc`**，数学上保证 `incs >= decs` 无假零、无负数；
  - `rz_mnt_guard_exit()` 摘钩后先执行 `synchronize_rcu()` 再排空等待。

### 5. Phase 4（阶段 A）：`kernel/rz_lifecycle.c` — 快筛与回绕安全直写
- `rz_comm_is_stub_zygote()` 增加 `comm[0..4]` 首字符 `'s'` 快筛；`rz_is_zygote_exec()` 增加长度与前缀快筛。
- `rz_emit()` 直接写入 `rz_ring[rz_head]` 槽位，避免 344 字节栈上 `memset` + 二次拷贝；回绕复用非空 `parent_comm` / `filename` 槽位时先清空旧字节，杜绝跨事件尾字节残留。
- 保持 `wanted == 1` 栈缓冲零堆分配与 `rz_count == 0 -> 1` 唤醒收敛，并补齐内存序契约注释。
- 新增 `emit_exit=0/1` 控制参数与命令开关（默认 `true` 保持兼容）。

---

## 二、真机实测收益

### A. 干净内核态对照（`base` = HEAD vs `opt` = 优化发布版，含 `uid_hide` 0/64/1024/4096 规则读路径）

两侧均 `uid_hide_enable_ok=1`、`last_error=0`、`rules=4095`、`queries=177900`、`hits=63000`、`errors=0`、`nmissed=0`、`reboot_required=0`。

| 规则数 & 场景 | `base` P50 / P95 / P99 (ns) | `opt` P50 / P95 / P99 (ns) | `base` 吞吐 | `opt` 吞吐 | 主要收益 |
| --- | ---: | ---: | ---: | ---: | --- |
| 64 规则・miss (4T) | 520 / 677 / 781 | **469 / 521 / 625** | 2,939k | **3,433k** | P50 **-9.8%**, 吞吐 **+16.8%** |
| 1024 规则・miss (1T) | 937 / 990 / 1042 | **365 / 417 / 469** | 793k | **1,722k** | P50 **-61.0% (2.57×)**, 吞吐 **2.17×** |
| 1024 规则・hit (1T) | 938 / 990 / 1146 | **520 / 521 / 625** | 808k | 813k | P50 **-44.6% (1.80×)**, P99 **-45.5%** |
| 1024 规则・miss (4T) | 1042 / 1302 / 1354 | **573 / 729 / 938** | 2,464k | **4,065k** | P50 **-45.0% (1.82×)**, 吞吐 **1.65×** |
| 1024 规则・`ioprio` hit (1T) | 1041 / 1094 / 1302 | **625 / 677 / 678** | 798k | **1,321k** | P50 **-40.0%**, 吞吐 **1.65×** |
| **4096 规则・miss (1T)** | **2761 / 3490 / 3698** | **313 / 417 / 417** | 309k | **2,372k** | P50 **-88.7% (8.82×)**, 吞吐 **7.68×** |
| **4096 规则・hit (1T)** | **3073 / 3646 / 4114** | **469 / 521 / 521** | 290k | **1,696k** | P50 **-84.7% (6.55×)**, 吞吐 **5.84×** |
| **4096 规则・miss (4T)** | **2969 / 3906 / 4114** | **417 / 521 / 625** | 911k | **4,521k** | P50 **-86.0% (7.12×)**, 吞吐 **4.96×** |
| **4096 规则・`ioprio` hit (1T)** | **2396 / 3229 / 3282** | **313 / 365 / 365** | 331k | **2,248k** | P50 **-86.9% (7.65×)**, 吞吐 **6.79×** |
| `fd_readlink` 探针激活・miss (4T) | 3490 / 4479 / 5208 | 3646 / 4479 / **5000** | 817.0k | **907.5k** | 吞吐 **+11.1%**, P99 **-4.0%** |
| `mnt_read` post (1T) | 201302 / 208229 / 236979 | **193281 / 204375** / 245938 | 4,549 | **4,716** | P50 **-4.0%**, 吞吐 **+3.7%** |
| `lifecycle_fork` 非 zygote (1T) | 237865 / 619948 / 878542 | **178906 / 298437 / 418646** | 3,024 | **4,819** | P50 **-24.8%**, P99 **-52.3%** |

### B. 真实整机装机运行态对照（`old_live` = `577` vs `new_live` = `580`）

| 压测项 | `old_live` (577) P50 / P95 / P99 (ns) | `new_live` (580) P50 / P95 / P99 (ns) | `old_live` 吞吐 | `new_live` 吞吐 | 主要收益 |
| --- | ---: | ---: | ---: | ---: | --- |
| `uid_prio` 10999 (1T) | 625 / 781 / 782 | **365 / 469 / 469** | 1,226,578 | **1,955,482** | P50 **-41.6%**, P99 **-40.0%**, 吞吐 **+59.4%** |
| `uid_prio` 10999 (4T) | 834 / 2500 / 2813 | **417 / 521 / 573** | 1,976,010 | **3,617,420** | P50 **-50.0%**, P95 **-79.2%**, P99 **-79.6%**, 吞吐 **+83.1%** |
| `uid_ioprio` 10999 (1T) | 261 / 1146 / 1146 | 312 / **365 / 365** | 1,403,709 | **2,534,921** | P95/P99 **-68.2%**, 吞吐 **+80.6%** |
| `fd_readlink` (1T) | 2343 / 3438 / 3594 | **1927 / 2031 / 2084** | 307,087 | **483,667** | P50 **-17.8%**, P95 **-40.9%**, P99 **-42.0%**, 吞吐 **+57.5%** |
| `fd_readlink` (4T) | 3646 / 6823 / 11145 | 3802 / **4688 / 5469** | 718,023 | **839,082** | P95 **-31.3%**, P99 **-50.9%**, 吞吐 **+16.9%** |
| `mnt_read` (1T) | 206,303 / 234,218 / 262,865 | **195,678** / 311,928 / 450,885 | 4,238 | 4,008 | P50 **-5.2%** |
| `mnt_read` (4T) | 374,583 / 450,104 / 486,719 | **372,396** / 460,573 / 837,656 | 8,950 | 8,907 | P50 **-0.6%** |
| `lifecycle_fork` (1T) | 728,229 / 1,036,927 / 1,319,635 | **124,739 / 213,750 / 343,020** | 1,211 | **6,446** | P50 **-82.9%**, P95 **-79.4%**, P99 **-74.0%**, 吞吐 **5.32×** |

---

## 三、构建产物与校验

- 全部经 Ubuntu 虚拟机 `clang-18` / `ld.lld-18` 编译（0 error, 0 warning），并执行 `llvm-strip-18 --strip-debug`（`llvm-readelf-18 -S` 确认无 `.debug_*` 段，无 `^bench_` 字符串）。
- `kernel/tests/verify_build_manifest.ps1` 校验通过：
  - `arm64/5.15-android13-8/rezygisk_kernel.ko`：`465,224` bytes，SHA-256 `825E4EF25E274E187C6F301F2358F06F69CA8F959B3612DF54EC02B73A9159C5`
  - `arm64/6.6-android15-8/rezygisk_kernel.ko`：`305,344` bytes，SHA-256 `CCCE4DB48C0FBF16C6B7FE7F62797C46E519E431C7D8872AEB29AE8659BA382C`
