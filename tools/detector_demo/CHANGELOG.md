# detector_demo 更新日志

## 未发布

### 检测与报告

- `timing.birth` 与 `timing.projection` 改按**同开机最近 3 次启动的中位数**判定：新增 `rzd_birth_state()`，从报告路径派生同目录的 `timing-history.txt`，用 `/proc/sys/kernel/random/boot_id` 分组，按 pid 去重（快速与深度两阶段同进程只记一次），偶数样本取两侧平均。重启后的第一次启动读数比同开机其余轮次低 100–300 页，单次采样会把这一轮判成 `CLEAN`；三次之后中位数把它压掉。实测 emulator-5554：重启首启 3620‰ 判 0 分，第 2 轮起中位 4117‰、连续 80 分；关闭 ZN 侧中位 3405→3680→3781‰、三轮全 0；CPH2449 开 ZN 侧 4647/4566/4530‰、三轮 80 分。
- 修复 `rzd_slurp` 的返回值判断：该函数返回实际读到的字节数，原先与 0 比较导致 `boot_id` 恒为空、历史和当前启动对不上，中位数永远停在 1 个样本。
- `timing.projection` 分斜率：新增 `nativeAlphaProc()` 导出进程总斜率 `+458`，`timing.delta` 的主线程行继续用 `-749`。此前两行都用线程斜率，给进程总减去 `0.749·B` 放大方差。`RoleSamples` 同时改成先按轮算 `L = F + α/1000·B` 再取中位，`probe − az_iso` 改为同轮配对差的中位数，跨轮负载漂移一并消掉。实测两侧仍在 439–467（线程）与 824–845（进程），该通道维持结构观测。
- `control_cost()` 改为跑三次取缺页中位数，丢弃首次冷缓存：`/system/bin/sh` 的 exec 对照在 440–468 页之间浮动，单次取值会把 ±10 页的抖动直接摊到 `L_p / ctrl` 的分母上。
- `page.pte` 三项修正：页大小改 `sysconf(_SC_PAGESIZE)`；按 64 KiB 桶先读桶首页、再读桶内其余页，规避内核对文件映射的 fault-around（此前顺序读会把前一次缺页带进来的 15 页误判为热的）；`before` 复用上一页的 `after`，`getrusage` 调用减半。CPH2449 两侧都读到 660 页全在位、0 缺页。
- `page.shared` 补上最后一个 VMA 的结算：收尾分支此前只累加 `segments`、`total_pd`、`total_sd`，漏掉 `exec_segments`、`exec_sd` 与 `dirty_pd`，最后一段落盘行也不会写出。
- `page.mincore` 报出首个不在位的函数，此前恒打 `hot[n_hot-1]`（`getpriority`），与真实缺页项无关。
- `page.got` 增扫 `DT_RELA`：Full RELRO 下大量函数指针在 `R_AARCH64_GLOB_DAT` 槽里，只走 `DT_JMPREL` 看不到。判定条件为目标指针必须落在某个已映射区，指向任何映射之外才计分；首版按「可执行段」判定，`R_AARCH64_RELATIVE` 指向数据段，真机上直接打出 4 条 `STRONG`、`self_score` 冲到 240。
- `page.artmethod` 在解引用 `art + 16` / `art + 24` 之前校验该指针落在可读映射内，并用自身的 `nativeAlpha` 做偏移校准：CPH2449 上 JNI 槽指向 `librzdetector.so`、quick 槽指向 `libart.so`，两项都成立；`Zygote` 的四个方法在 app 域仍取不到，探针继续报不可观测。
- `README.md` 从 513 行压到 213 行：判据清单按家族合并成四张表，删去逐轮实测流水账，保留判据名、等级、门值与观测边界；尾部加 `Duck-Detector-Refactoring` 致谢。
- 记录判读约定（不写入报告判定）：同一轮 `timing.projection` 与 `timing.birth` 同时 `STRONG` 时，界面标题显示 `检测到注入`。实测单 ZN、关闭 LSPosed 两条都不出现；YukiZygisk 或 ReZygisk + LSPosed 出现同一对；ZN + HMA 偶发单条、按假阳性处理。该对判据可能来自第三方 Zygisk 模块，不指向 ReZygisk；报告的 `self_score` 仍为 80、`self_verdict` 仍为 `SUSPICIOUS`。
- 新增 `timing.faults`：在 `instantiateClassLoader` 与 `JNI_OnLoad` 同时读主线程缺页与进程总缺页，把 runtime 线程已经吃掉的页单独报出。本机两态这段差都落在 425–470 页，主线程计数只是进程总账的一部分。
- 新增 `timing.projection`：在矩形门之外增加 `L = F + α/1000 · B`，再除以同机 `exec` 对照的缺页数。α 由关闭态八轮 `timing.prescan` 样本按 `-Cov(F,B)/Var(B)` 拟合：主线程 `-0.749`、进程总 `+0.458`，符号相反，直接对应主线程阻塞后后台线程接手共享页。门取 **4110**：CPH2449 与 emulator-5554 合起来，关闭态 `L_p / ctrl` 为 3750–4090、开启态为 4149–4553。
- 出生远门从 1900 页降到 **1785** 页：两台设备关闭态主线程缺页 1712–1767、开启态 1811–1942。跨设备验证（同安装态、切换 ZN 后重启）：CPH2449 开启 3/3 双判据、`self_score=80`、标题 `检测到注入`，关闭 3/3 `CLEAN 0`；emulator-5554 开启 3/3 双判据、`self_score=80`、标题 `检测到注入`，关闭 3/3 `CLEAN 0`。
- 新增三进程交错采样：`:probe`（主 zygote 普通子进程）、`:iso`（主 zygote 隔离 uid）、`:az_iso`（本包 app_zygote）各三轮，`timing.delta` 给出 `probe − az_iso`。实测该差值开关两侧重叠（关闭 452–485、开启 460–497），`app_zygote` 自己也付掉大部分 loader 代价（关闭 1041–1063 页、开启 1137–1254 页），因此只作结构观测，不计分。
- 新增 `page.shared`：全量扫 `/system`、`/apex`、`/vendor` 文件映射的 `Private_Dirty` 与 `Shared_Dirty`，可执行段 `Shared_Dirty` 达到 4 KiB 即 `STRONG`。同一安装态、不同开机的 ON/OFF 各 3 轮对照：1603 段、1202 个 `path+perms` 键逐键零差异，两侧都没有可执行段携带 `Shared_Dirty`。
- 新增 `page.pte`：在 `mem.text` 之前按页读取 `libandroid_runtime`、`libselinux`、`libc`、`app_process64` 的 `r-xp`，用 `getrusage(RUSAGE_THREAD).ru_minflt` 判断 PTE 是否在位。启动阶段关闭态读到 8 页、开启态 10 页，深度阶段两侧都归 0；缺的是两侧都存在的冷页，因此该计数只作读数。宿主机对照程序验证探针本身：冷页 `Δ=1`、热页 `0`、`MADV_DONTNEED` 后 `1`。
- 新增 `page.hotpte`：从已加载库的 `.dynsym` 定位 `ForkCommon`、`forkApp`、`set_app_zygote_seccomp_filter`、`selinux_android_setcontext`、`unshare`、`setresuid`、`setresgid`、`setgroups`，只对这些热路径页做 PTE 探针。8 个符号落在 7 个页，关闭态与开启态的启动阶段都是 7/7 在位、0 缺页；该版本没有对热路径页做 `MADV_DONTNEED`。
- 新增 `page.got`：解析 `libandroid_runtime`、`libselinux`、`libart`、`libc` 与主可执行文件的 `DT_JMPREL`，要求每个非零槽落在可执行映射内。本机 4968 槽、5 个对象、0 越界；对照程序注入坏指针后立即报出。
- 新增 `page.artmethod`：按 Android 16 的四个 Zygote native 签名取 ArtMethod，检查偏移 16 与 24 的入口指针。app 域内 `FindClass` 成功且类名正确，但对 `Zygote.main` 与四个 blocked native 方法的 `GetStaticMethodID` 全部返回空，该面在本机不可观测，探针明确报出原因。
- 新增 `inherit.status`、`inherit.fds`、`inherit.signals`：prescan 时读 `SigCgt`/`SigIgn`/`SigBlk`/`Seccomp`/`Seccomp_filters`/`NoNewPrivs`、fd 编号拓扑与 `smaps_rollup` 双字段；`JNI_OnLoad` 时快照 1–64 号 `sigaction` 与 `sigaltstack`。本机两侧 14 个 handler、1 个 ignored、altstack 32 KiB、handler 归属与全部位图一致，fd 只差每开机变化的 socket inode。
- 新增 `lab-smaps.txt`、`lab-pte.txt`、`lab-early.txt` 与 `delta-samples.txt` 落盘，供逐段 diff 与离线复算。
- `RzFactory` 的早期快照增加进程总 `/proc/self/stat`、`smaps_rollup`、fd 拓扑与 `uid`/`pid` 头；`RzApp` 在 `:probe` 角色直接返回，保持轻壳。
- `MainActivity` 在快速阶段前完成三进程采样，`timing.delta` 随两份报告一起输出；`java_probe` 槽位从 16 扩到 32。
- `MainActivity` 保留快速阶段的强判据：深度完成后固定显示 `启动阶段 N 分：probe(LEVEL)…`，深度阶段已不可见的条目另列 `启动期独有` 并给出全文，再展开深度明细。此前深度阶段只保留 `启动阶段曾达 N 分` 一句话，启动期命中的 `page.pte`、`module.anon` 等条目会被覆盖。
- 实测口径：`CPH2449` / Android 16 / arm64，Zygisk Next 1.5.3-880、`zygisk_lsposed` 单模块，三次重装、三个开机世代，关闭 18 轮、开启 19 轮。关闭态 `prescan` 主线程缺页 1413–1453、进程总 1860–1893、阻塞 20–38；开启态 1521–1642、1955–2092、29–61。
- 新增 YukiZygisk 启动堆检测。匹配 YukiLinker 运行时和对应的库记录后，报告 `YUKI_RUNTIME`。
- 新增 NyaZygisk 检测。启动堆中的加载器完整路径计入进程得分，两个抽象套接字的占用情况独立计入全局得分。
- 分开计算并展示进程得分与全局得分。高风险判定从 `REZYGISK_PRESENT` 改为 `HIGH_RISK`，避免将其他实现的命中归到 ReZygisk。
- 新增启动阶段的动态库加载与卸载计数，以及主线程栈、ART 预分配区和运行库首段的驻留内存（RSS）读数。卸载计数和 RSS 仅作为 `INFO` 展示，不参与评分。
- 新增 `module.anon`：取 `/proc/self/maps` 内既无路径又无 `[标签]` 的可执行映射。首个字节为 ELF 魔数时记 `DECISIVE`，其余记 `STRONG`；条数为 0 时输出 `INFO` 阴性读数。该判据覆盖把映像映射进匿名内存、路径键失效的实现（实测 Zygisk Next）。
- 报告首行新增 `module_anon=` 计数，`scope=INJECTED_NATIVE` 同时由 `module_anon>0` 触发。
- 新增 `zygisk.image`：对无路径、可读、不小于 4 KiB 的映射扫描前 64 KiB，命中 `zn_alloc_lob`、`zn_alloc_small_objects`、`zygisk_entry`、`libzygisk.so`、`libzn_loader.so`、`ZNAllocator` 之一即记 `DECISIVE`，并计入 `zygisk_hits`。该判据不依赖模块名与映射名，实测在 zygote64 命中 2 个窗口（`2bfb4b9000 rw-p`、`2bfb4c0000 r-xp`）。
- 新增 `module.residue`：无路径且不可执行的映射若以 ELF 头起始，记 `STRONG`，用于只清理文本段的实现。
- 新增 `selftest.anon` 与 `selftest.zygiskimage`：前者种入一块含 ELF 魔数的匿名可执行映射，要求 `module.anon` 能识别并在释放后归零；后者种入含 `zn_alloc_lob` 的动态串表，要求 `zygisk.image` 能读到并在释放后归零。
- 新增 `timing.birth`：在 `JNI_OnLoad` 第一条语句读出生线程的 `/proc/self/task/<gettid>/schedstat`、按线程计的缺页数与进程级上下文切换次数，以 `fork` 加 `execv` 到 `/system/bin/sh -c "exit 0"` 的全新控制进程作同机对照。判据为缺页数守门、被调度进来的次数与自愿切换次数任一路确认：缺页越过 1770 页且旁证越过 56 次或 48 次记 `STRONG`，缺页越过 1760 页、唤醒越过 50 次、阻塞越过 45 次记 `WEAK`。`fork` 把这些计数清零，因此 loader 在子进程里做的判断留在计数里，清理动作抹不掉。
- `timing.birth` 的判据由「三路取或」改为「缺页守门加单路确认」。两个开机世代共 12 轮实测里，干净侧开机后首次启动的唤醒次数达到 84 与 109，高于注入态多数轮次，三路取或会把这两轮判成注入；缺页数在干净侧五个样本落在 1676–1711 页、注入侧 1797–2083 页，是唯一跨世代不重叠的门。
- 新增 `timing.birthcpu`：同一时刻读 `CLOCK_PROCESS_CPUTIME_ID` 与 `CLOCK_THREAD_CPUTIME_ID`、`/proc/self/status` 的 `voluntary_ctxt_switches`、`VmHWM`、`VmRSS`、`VmPTE`，并用 `/proc/self/stat` 的 `starttime` 对 `CLOCK_BOOTTIME` 算出进程年龄。这些读数只作明细：本线程与其他线程的 cpu 时间、进程年龄在两组之间完全重叠，`VmPTE` 在两组之间重叠且单侧波动达 48 KiB，`VmHWM` 只比当前 `VmRSS` 高 24 KiB。
- 出生采样不再读 `/proc/self/io`：`rchar`、`syscr` 与 `/proc/uptime` 在 `untrusted_app` 域下均被 SELinux 拒绝（`EACCES`），年龄改用 `CLOCK_BOOTTIME` 后可用。
- 新增 `selftest.birth`：按墙钟空转 30 ms，要求任务时钟与进程时钟同时前进；读不出增量记 `STRONG`。空转必须跨过多个调度 tick，短于一个 tick 的循环读出来是零增量。
- 新增 `findings_dropped=` 行：报告条目超出上限时，此前会被静默丢弃，`timing.birth` 的 `STRONG` 曾因此未进入评分。现在超出条数计入该行。
- 新增 `rzd_native_bridge()`：读 `/proc/self/maps`，命中 `native_bridge`、`ndk_translation`、`libnb.so`、`houdini`、`berberis`、`libarm_translation` 之一即认为本进程由桥接执行 guest 指令。该判定只作用于本进程，原生进程恒为假。
- 修正 `mem.text`、`mem.textlibc`、`mem.textart` 的比对对象：原实现取与段地址重叠的第一处可执行映射，打印的却是对象名，于是把邻居映射的字节当作对象文件比较。实测 emulator 上 `/libc.so` 报出的差异页与本机文件逐字节相同。现只比对与对象同 inode 的映射，并在明细里给出映射的路径、权限、地址区间与文件偏移。
- 新增差异二次复核：首次读到差异后重读内存并重读文件，两侧复现同一个字节才计入 `STRONG`，否则计入瞬态并在明细里说明，避免地址空间重映射造成的假差异。
- 修正 `mem.text` 系列在 native bridge 进程中的行为：桥接为 guest 库准备自己的镜像，页 0 放代码而不是 ELF 头，比对必然报差异。现按 ABI 目录（`/lib64/arm64/`、`/bin/arm64/`、`/lib64/x86_64/`、`/lib/arm/` 等）加桥接判定两项同时成立时只报 `INFO`，原生设备不受影响。
- 修正 `mem.vdso`：桥接自带 vDSO 并改写 `AT_SYSINFO_EHDR`，与内核 `[vdso]` 天然不同址。现当该地址落在桥接命名映射内时记 `INFO`；条数不为 1 或 `[vdso]` 可写仍记 `STRONG`。
- `zygisk.env` 维持「配置目录可 stat 即计 `STRONG`」：`/data/system/<name>zygisk` 只由对应实现创建，app 在自身 uid 下能 stat 到它即说明该实现在这台设备上落过配置。emulator 上停用 NeoZygisk 后该目录仍在（`dir=1 mode=0550`），该轮因此计 40 分，属预期行为。
- 修正 `selftest.dex`：自检原先与真实扫描共用 576 MB 预算，区数多时预算在种入页之前耗尽，把能工作的扫描器报成失败。现自检只在「包含种入页」的那一区上跑同一套扫描代码，结果不再依赖地址空间大小。
- `dex.scan` 在预算耗尽时改报已扫区数与剩余区数，此前与其他「扫完未命中」的情形共用一句话。
- 两个通道的实测复测：`91381d21` 上 Zygisk Next 开启态 3 轮 `self_score=40`（缺页 2090–2135、唤醒 59–70），关闭态 3 轮 `self_score=0`（缺页 1693–1708、唤醒 36–51），复原后再测一轮 1810 页仍判 `STRONG`；`emulator-5554`（Android 17、原生桥接、NeoZygisk 停用）由 170 分降到 40 分，剩余分项只有 `zygisk.env` 的配置目录命中。
- 新增 x86_64 ABI：`build.ps1` 用 NDK 的 `x86_64-linux-android34-clang` 多编一份 `librzdetector.so`，与 arm64-v8a 一起打进 APK。此前测试包只带 arm64，在 x86_64 模拟器上由 native bridge 翻译执行，`timing.birth` 被桥接门控关掉，x86_64 的 zygisk 载荷也不可能出现在一个 guest 进程里；现在模拟器上检测器以原生 x86_64 进程运行。
- `emulator-5554` 装上 Zygisk Next 1.5.3 与三个 zygisk 模块后仍报 `CLEAN` 的根因：检测器不在任何模块的作用域内。zygote 里有 `libzygisk.so`、`zygisk-sui`、`zygisk_lsposed`、`zygisk_fusehide` 的载荷，`zygisk-sui` 用 `system_ui`、`settings` 两个名单文件限定注入对象，检测器进程里 `grep -c zygisk` 为 0，ZN 在作用域外把载荷完整 unmap。这是实现按作用域清理的正常行为，不是判据失灵。
- `timing.birth` 增加缺页单路门：缺页越过 1876 页直接判 `STRONG`，不再要求旁证。x86_64 上干净态 1732–1759 页、注入态 1939–1965 页，缺页单独即可分开，而被调度次数在两侧重叠（干净 24–53 对注入 47–93），原先两个注入态样本因为唤醒次数没到门而停在 `INFO`。
- `timing.birth` 的阻塞门从 48 次降到 43 次。`91381d21` 上 ZN 只加载 `zygisk_lsposed` 一个模块的 zygisk 部分时，注入态缺页从 2090–2135 页降到 1758–1810 页，干净态仍是 1693–1748 页，缺页门依旧成立，靠阻塞读数区分；1810 页那轮阻塞 45 次，原门 48 会漏掉。
- 修正 `maps.anon` 与 `mem.maps`：`[anon_shmem:` 是内核命名的共享匿名对象（例如 `dalvik-zygote-jit-code-cache`），每个应用都有，原判按 `[anon` 前缀计入匿名可执行段，在 x86_64 上稳定产生两条 `WEAK` 共 20 分。现按 `[anon_shmem:` 前缀排除。
- 实测：`emulator-5554` 上 ZN 开启态 4 轮 `self_score=40`（缺页 1939–1965、阻塞 18–39），关闭态 5 轮 `self_score=0`（缺页 1732–1759、阻塞 14–45）。
- 新增 `page.cow`：读 `/proc/self/smaps`，对核心库（`libc`、`libm`、`libdl`、`libart`、`libandroid_runtime`、`linker64`、`libc++`）的可执行段取 `Private_Dirty`，超过 4 KiB 记 `STRONG`。写出站时内核把页改成本进程私有并记账到该计数，恢复字节或权限都不能把它改回去。
- 新增 `page.mincore`：调用 `getpid`、`syscall`、`clock_gettime`、`prctl`、`stat`、`access`、`open`、`readlink`、`dlsym`、`malloc`、`getpriority` 各一次，再用 `mincore` 确认这些函数所在的页仍在内存里；读到不在内存记 `STRONG`。阴性读数附带核心库可执行页的 cache 命中率。
- 新增 `page.tlskey`：连续 `pthread_key_create` 24 次，报告分配到的键序列、是否连续、其中已有线程值的个数。bionic 会把删除的键位放回空闲池，分配过又释放的实现因此读出不连续。
- 新增 `jni.table`：对 `JNIEnv` 指向的函数表取 32 个入口地址，要求全部落在 `libart.so` 等 runtime 镜像内；越界记 `STRONG`。
- `page.cow` 只取带执行位的段：模拟器上 `/vendor/lib64/libc++.so` 的 `r--p` 段稳定报 32 KiB 私有脏页，那是本进程 `dlopen` 时链接器写 RELRO 的正常代价。RELRO 从不出现在可执行段里，收缩后该误报消失，代码段改写的检出不变。
- 试过并移除两条通道：`mount.peergap` 与 `timing.ratio`。前者统计挂载 id 与 peer group id 的缺号，真机同一个 boot 连续三次启动的挂载 id 上限分别为 29413、29413、18322，缺号 0 到 3383 不等，读到的是命名空间创建时的编号切片。后者把线程绑到单核、用 `syscall(SYS_getpid)` 作基准取归一化比值，ZN 开启侧 `R(stat)` 为 590% 与 602%，关闭侧同一个 boot 内两轮为 569% 与 441%，相邻两轮就差 128 个百分点，效应小于噪声。
- 实测：真机 `91381d21` 上 ZN 开启态 `self_score=40`（`timing.birth` 1782 页 / 46 唤醒 / 44 阻塞），四条新通道全部为阴性 `INFO`：12 段可执行核心库零私有脏页、11 个刚调用函数全部驻留、24 个键从 2147483674 起连续、32 个 JNI 入口全部落在 runtime 镜像内；关闭态同为零。`emulator-5554` 上 ZN 开启态同为 `self_score=40`，13 段可执行核心库零私有脏页。

- `timing.birth` 判据改为三项合取：缺页越过 1750 页、被调度进来越过 40 次，且阻塞越过 36 次或「缺页 ÷ 对照 exec 缺页」越过 3760‰。判据里删掉了「缺页越过 1876 页即判」的单路门与「唤醒或阻塞任一路确认」的取或结构：模块集收缩到一个之后，开启态样本跌到 1753 与 1768 页，单路门够不着，而干净态在同一台机器上能读到 1869 页，任何单路门都会在其中一侧落错。
- 修正中间实现：曾把「缺页 ÷ 对照 exec 缺页」当作 `STRONG` 的独立见证，`91381d21` 关闭态随后读到 1789–1869 页、3847–4002‰、唤醒 34–35 次，直接误报 40 分。比值现在只在唤醒地板已经开始参与时才作确认。
- 记录重装的影响：同一个包重装一次会把关闭态缺页从 1684–1715 抬到 1789–1869，唤醒从 32–50 压到 32–35，第三次安装又回到 1698–1709。缺页带与比值带因此都跨安装态重叠，挡住抬升那一段的是唤醒地板。这一项写进 README 的对照组与判据取舍，读数不再声明为跨安装态固定。
- 实测：`91381d21`（ZN 1.5.3-880、`inject_state:1`、单模块 `zygisk_lsposed`）开启态四轮 1959、1932、1898、1771 页全部 `self_score=40`（唤醒 48、49、43、62，阻塞 45、44、40、61）；关闭态十四轮全部 `self_score=0`，其中越过缺页门的三轮为 1704、1709、1698 页、唤醒 50、40、32。耗时读数与比值不改判据形状，只随样本更新阈值。
- 交付前复原：`znctl disable-zygisk false` → 重启 → `inject_state:1`、`zygote_states:2`、`hook_mode:255`、`linker:1`、`memory_type:1`。
- 修正 `maps.inode`：`/proc/self/maps` 的 inode 字段按 `%lx` 解析，`3493866` 被读成 `55130214`，`89b9ac28` 上一轮报出 3 条 `STRONG` 假阳性。现按 `%lu` 解析。`91381d21`（40 条）与 `emulator-5554`（38 条）上逐条比对文件映射，十进制解析全部等于 `st_ino`，十六进制全部不等。
- `java.heap` 增加预载 jar 前缀豁免：平台预载的 OEM jar 不在应用 loader 链上，`tcmclient.jar` 提供的 `com.qti.tcmclient.DpmTcmClient` 与 `DpmTcmClient$TcmReceiver` 在 `89b9ac28`（PJZ110）上被判成外部载荷，单条 `DECISIVE` 把未注入的进程推成 `HIGH_RISK`。现对 `com.qti.`、`com.qualcomm.`、`org.codeaurora.`、`com.oplus.`、`com.mediatek.`、`vendor.qti.` 六个前缀只计条目，明细给出条数与名字。
- 新增 `page.relro`：只对 zygote 预加载库（`libc`、`libart`、`libandroid_runtime`、`libnativehelper`、`libbinder`、`linker64`）的 `r--p` 段取 `Private_Dirty`，超过 4 KiB 记 `STRONG`。这些段在 fork 之前就完成重定位，子进程里本该是共享页；谁在这类页上存过指针，内核就把那一页记成本进程私有，用户态没有接口退还。
- 新增 `selftest.relro`：种入一块本进程写过的只读页，要求私有脏页计数读到它、释放后回到零。缺这条自检，一个坏掉的读数与一个真实的阴性读数在报告里无法区分。
- `page.relro` 实测阴性：ZN 1.5.3 开启与关闭两侧都读到 12 段、0 KiB，说明它在作用域外没有回写 PLT/GOT。这条通道保留为「载荷真改写指针表时立刻亮」的哨兵。
- 新增 `app_zygote` 探针通路：清单加 `android:zygotePreloadName`，配一个 `isolatedProcess` + `useAppZygote` 服务。系统为这个包 fork 的 `app_zygote` 在 `doPreload` 里跑同一套 native 探针，读数由它 fork 出的隔离服务经一次原始 binder 事务交回应用进程。该 zygote 看不到本包数据目录（目录挂在应用的挂载命名空间里），文件回传不可行，binder 是唯一通路。
- 修正 zygote 角色的线程约束：`MainActivity` 的静态块原先无条件启动 `rzdet-watch`，而这个类会被 preload 加载，导致 `app_zygote` 多出一条 ART 线程，`Runtime::PreZygoteFork` 的 `tl->Size() == 1` 断言随即失败、隔离服务永远起不来。现在 zygote 角色下不启动监控线程、不做早期快照，隔离服务因此能正常 fork。
- 新增 `timing.appzygote`：解析 `app_zygote` 报告的出生时钟并写进主报告。本机两种状态读数互相包含（关闭 1017–1151 页、开启 1090–1225 页），因此只报 `INFO`、不计分，作为「探针已进入 zygote 作用域」的证据。
- 新增 `timing.birthio`：读 `/proc/self/io` 的 `rchar`/`wchar`/`syscr`/`syscw`。`91381d21` 上 `untrusted_app` 域对该路径返回 `EACCES`，报告为 `blocked`。
- `timing.birth` 的判据改为「远档单路 + 近档三量」：缺页越过 1900 页单独记 `STRONG`；缺页越过 1755 页、被调度进来越过 52 次、阻塞越过 48 次亦记 `STRONG`；三项分别越过 1755 / 44 / 40 记 `WEAK`。比值不再参与判定。
- 判据改动的原因：本应用自己的 dex 与镜像页也计进出生缺页，构建一变基线就移动。同一台设备上关闭态从早期构建的 1684–1715 页抬到重装后的 1789–1882 页，比值从 3614–3692‰ 抬到 3844–4056‰，两端都落进开启态带内；把比值当独立见证时在关闭态上直接误报 40 分，该分支已删除。
- 实测（同一构建内切换，`znctl disable-zygisk` 加重启）：开启态 1805 页 / 44 唤醒 / 42 阻塞与 1760 页 / 54 唤醒 / 52 阻塞，两侧都是 `WEAK`；关闭态 1682 页 / 48 唤醒、1685 页 / 49 唤醒、1698 页 / 35 唤醒，三轮全部 0 分。多模块配置下缺页曾读到 2090–2135 页，仍由 1900 页单路门命中。
- 新增 `timing.prescan`：清单加 `android:appComponentFactory`，在 `instantiateClassLoader` 里用 `android.system.Os` 读 `schedstat`、按线程计的 `stat` 与 `status`，经 `nativeRun` 的第五个参数交给 native 侧解析。这是 App 能执行代码的最早位置：类加载器刚建成，应用对象、内容提供者与本应用的 native 库都还不存在。
- 实测两个采样点的固定差：同一构建上 `timing.prescan` 到 `timing.birth` 只差 273–303 页与 9–16 次被调度，说明这段增量就是本应用自己的载入代价，与 loader 状态无关。
- `timing.prescan` 只报 `INFO`：本机关闭态为 1437–1556 页 / 25–40 次被调度 / 22–36 次自愿切换，开启态为 1488–1520 页 / 36–71 次 / 34–62 次，开启态最低一轮（36 次 / 34 次）落在关闭态最高一轮（40 次 / 36 次）之内。提前采样的收益是摘掉本应用的载入代价，代价是这一步仍带着类加载器创建与清单解析。
- 本轮四开四关对照（同一构建、各含一轮开机后首次冷启动）：开启态 1769–1794 页 / 45–87 次被调度 / 43–73 次阻塞，3 轮 `STRONG`（`self_score=40`，`SUSPICIOUS`）、1 轮 `WEAK`（10 分）；关闭态 1727–1859 页 / 35–51 次 / 22–41 次，4/4 `CLEAN`、`self_score=0`。
- 这一构建上缺页计数反了向：关闭态 1727–1859 页，开启态 1769–1794 页，两侧互相包含。判定由两个调度计数承担，1755 页地板只起守门作用——开机后首次冷启动那轮关闭态缺页 1727、被调度 51 次，正是被这道地板挡下。
- `timing.birth` 的 `STRONG` 门从「缺页 1755 / 被调度 52 / 阻塞 48」收到「缺页 1755 / 被调度 44 / 阻塞 40」，并删除 `WEAK` 档。二十轮样本里不存在介于两档之间的可操作区间：`WEAK` 的唯一作用是给同一批读数换个分数，而它的门与 `STRONG` 门只差 8 次被调度。
- 收紧的原因：上一轮开启态最低一轮是 1779 页 / 45 次被调度 / 43 次阻塞，被 52 / 48 的旧门漏成 `WEAK`；本轮开启态四轮为 1924/48/43、1890/49/48、1873/49/47、1782/70/68，旧门只中两轮。关闭态全部样本里被调度次数越过 44 的只有首启那轮，且它缺页只有 1726 页。
- 实测（同一构建，开启四轮、关闭六轮，每侧各含一轮开机后首次冷启动）：开启态 4/4 `STRONG`、`self_score=40`、`SUSPICIOUS`（1782–1924 页 / 48–70 次被调度 / 43–68 次阻塞）；关闭态 6/6 `CLEAN`、`self_score=0`（1715–1780 页 / 32–57 次 / 30–54 次）。
- 新增 `timing.margin`：缺页介于 1691 与 1755 页之间、且被调度次数已越过 44 次时输出。本机缺页与被调度次数强负相关，这类轮次落在门内外读不出差别，判 `CLEAN` 只说明没有越线。触发样本是关闭态首启那轮 1726 页 / 57 次被调度 / 54 次阻塞，两个调度量都高于开启态最低一轮，只差 29 页没过地板。
- 记录本轮三条新通道的实测结果，全部阴性且都已带自检：`page.relro` 开/关两侧都是 12 段 0 KiB；`/proc/self/io` 在 `untrusted_app` 域下 `EACCES`；`app_zygote` 的出生读数在两侧重叠（关闭 960–1151 页，开启 1030–1132 页）。
- 地址拓扑侦察：Zygisk Next 1.5.3 在 zygote64 里的载荷位于 `0x2fafe31000–0x2fb006c000`（约 2.6 MiB，含一段 1.85 MiB 无路径可执行段与一份额外的 `libandroid_runtime.so`），作用域外进程在 `0x2f00000000–0x3000000000` 整段零映射，说明 `munmap` 把整块连同那份额外库一起摘除。该地址带在关闭态同样为空，因此「洞」本身不构成判据。

### 检测原理

#### 启动快照与扫描范围

[`JNI_OnLoad`](src/main.c) 注册 JNI 方法后，依次调用 `rzd_start_family()` 和 `rzd_history_init()`。快速报告和深度报告复用同一份启动快照，因此同一进程的两份报告只算一次启动样本。

[`probe_family.c`](src/probe_family.c) 从 `/proc/self/maps` 读取本进程的映射。对可执行映射检查路径，对 inode 为 0、权限为 `rw-p` 的 `[heap]`、`[anon:libc_malloc]` 和 Scudo 堆检查内容。每次读取 16 KiB，保留上一块末尾的 4223 字节，使跨块的结构也能完整匹配。全进程最多扫描 32 MiB。报告中的 `capped=1` 表示触及上限，`read failures` 表示读取失败次数。

同一快照中的通用路径标记合并计分。可执行映射路径命中记 40 分，仅堆内残留记 10 分。命中 Nya 完整加载器路径时，跳过同源的目录标记，避免重复计分。

#### YukiZygisk 运行时与模块记录配对

[`yuki.h`](src/yuki.h) 在堆中分别识别运行时对象、库记录和映像记录。报告中四个字段的含义如下。

| 字段 | 校验规则 |
| --- | --- |
| `runtime` | 校验运行时魔数、版本和结构大小，再检查六个函数指针候选值的最低地址与 4 字节对齐 |
| `libraries` | 校验模块路径、4096 字节路径区的零填充和前后状态字段，识别 `LibraryState` |
| `images` | 对同样的路径格式使用另一组状态字段约束，识别 `ImageState` |
| `matched` | 将模块 ID 相同且非零代次编号相同的库记录与映像记录配成一对 |

路径须符合 `/data/adb/modules/<模块 ID>/zygisk/arm64-v8a.so`。探针按模块 ID 和代次编号去重，最多保留 64 组。单独出现模块路径不会触发结构配对。

同时发现运行时对象和至少一对记录时，`zygisk.yuki` 记 100 分。其余情况下，发现运行时对象、至少一对记录、至少两条库记录或至少两条映像记录，任一条件成立记 40 分。各条件只取最高等级。例如本次实测 `runtime=1 libraries=4 images=5 matched=4`，总计 100 分。

#### NyaZygisk 进程与环境证据

**进程证据**　`zygisk.nya` 在启动堆中查找完整的 `/data/system_de/0/.nz/lib64/libzygisk.so`，匹配范围包含结尾的 NUL 字节。命中记进程分 40 分。探针读取本进程已有的路径字符串，无需打开该文件。

**环境证据**　[`probe_nya.c`](src/probe_nya.c) 依据运行目录字符串的 64 位 FNV-1a 哈希生成两个抽象 Unix 套接字名称，分别用流式和数据报套接字检查守护进程与监视器的名称占用情况。抽象名称由内核管理，探针通过临时 `bind()` 检查占用，随后关闭描述符，全程无需发送消息。

每种套接字先尝试绑定同类型的临时对照名。对照成功后，目标名返回 `EADDRINUSE` 记为 1，绑定成功记为 0。对照失败或其他错误记为负错误码，不按占用计分。两个目标均占用时，`global.nya` 记全局分 100 分，仅一个占用记 40 分。名称占用反映当前网络命名空间的状态，无法单独确认占用者身份或当前应用的注入状态。

#### 加载历史与驻留内存

[`probe_history.c`](src/probe_history.c) 在启动和生成报告时分别调用 `dl_iterate_phdr()`。`early` 和 `now` 依次给出累计加载数、累计卸载数和当前枚举到的映像数。探针检查启动时的加载数减卸载数是否等于映像数，并检查累计计数是否回退。计数缺失或不一致时报告不可用。卸载计数不含卸载对象的身份，正常库加载行为也会改变它，因此只作观测。

启动时从 `/proc/self/smaps` 读取各映射的 `Rss`，即采样时驻留在物理内存中的页所占的空间。多个匹配区段相加，缺失值记为 `-1`，与实际读到的 0 区分。

| 报告字段 | 采样范围 |
| --- | --- |
| `stack_rss` | 主线程的 `[stack]` 映射 |
| `prezygote_rss` | ART 的 `[anon:dalvik-Pre-zygote-LinearAlloc]` 映射 |
| `runtime_rss` | `/system/lib64/libandroid_runtime.so` 文件偏移为 0 的只读私有映射，斜线后为映射大小 |

#### 评分与报告解读
#### 匿名可执行映像与 loader 身份（module.anon、zygisk.image）

设备装载 Zygisk Next 1.5.3 后，`zygote64` 在 `0x2bfa539000-0x2bfb598000` 区间内有 7 段无路径可执行映射，路径列完全为空，`module.form` 的路径键在该布局下恒为 0。`module.anon` 因此改按形态取：路径为空、可执行、且不带 `[标签]` 的映射逐条计数，并用 [`rzd_self_read()`](src/util.c) 读首 8 字节判断 ELF 魔数。

`zygisk.image` 在同一窗口内读实现身份。把 `0x2bfb4c0000` 起的 811008 字节取出后，ELF 头为 `ET_DYN EM_AARCH64`，offset 3214 处是 `libzygisk.so`，前 12 KiB 内另有 `zygisk_entry`、`ZNAllocator`、`zn_alloc_small_objects`、`zn_alloc_lob`。该映像的动态段被清成单条 `DT_NULL`，指针链不可用，因此判据取内容扫描。

分辨结果：`zygote64` 命中 2 个窗口（`2bfb4b9000 rw-p`、`2bfb4c0000 r-xp`），`dev.rz.detector` 与 `dev.rz.control` 各扫描 30 与 33 个窗口、命中 0。两者都不在任何 Zygisk 模块的作用域内，Zygisk Next 在 specialize 时把整段清理干净。作用域内的进程保留这段布局：`com.android.systemui` 与 `com.tencent.mobileqq` 各保留 2 段，地址与 zygote 一致。

#### 出生时钟（timing.birth）

[`probe_birth.c`](src/probe_birth.c) 在 `JNI_OnLoad` 的第一条语句读 `/proc/self/task/<gettid>/schedstat`（在 cpu 纳秒、可运行等待纳秒、被调度进来的次数）、`/proc/self/task/<gettid>/stat` 的次缺页与主缺页、`/proc/self/status` 的自愿与非自愿上下文切换，以及 `getrusage` 的进程级双时钟。`/proc/self` 指向线程组长，探测线程不是组长时读到的是别人的账，因此一律走 `task/<gettid>` 路径。

判据读的是 `fork` 清零之后、本库载入之前的区间。内核在 `copy_process` 里把子任务的 `sum_exec_runtime`、`sched_info`、`rusage` 与切换计数归零，模块在子进程里判断该不该保留载荷时读的配置、比的作用域全部落在这个区间内；`munmap` 发生在其后，抹不掉已经记下的数。

同机对照用一条 `fork` 加 `execv("/system/bin/sh", {"-c", "exit 0"})` 的控制进程经 `wait4` 取 `rusage`，给出此刻一条干净启动的价格。自检 `selftest.birth` 按墙钟空转 30 ms 并要求两路计数同时前进。

#### 出生时钟对照（A/B/A/B/A/B）

`znctl disable-zygisk` 切换后重启，每次开机连续 `force-stop` 加 `start` 采样。A 为 loader 在 zygote 内，B 为 `zygote64` 的 `maps` 内载荷波段为空。

| 状态 | 本线程缺页 | 被调度进来的次数 | 阻塞次数 | 判定 |
| :--- | :--- | :--- | :--- | :--- |
| A（7 轮） | 1797–2083 | 53–111 | 52–82 | 7/7 `STRONG`，`self_score=40` |
| B（5 轮） | 1676–1711 | 35–109 | 33–41 | 5/5 `CLEAN`，`self_score=0` |

两世代共 12 轮，两边各含一轮开机后首次冷启动。干净侧首启那轮唤醒次数到 84 与 109，高于注入态多数轮次，因此「三路取或」会把它们判成注入；改为缺页数守门、唤醒或阻塞任一路确认后，两轮都保持 `CLEAN`。缺页数在干净侧五个样本里落在 1676–1711 页，注入侧 1797–2083 页，间隔 86 页，是唯一跨世代不重叠的量。

代价量级为每个作用域外子进程多约 100 到 300 页缺页与 10 到 40 次阻塞唤醒；同一线程的 cpu 时间、其他线程的 cpu 时间与进程年龄在两组之间完全重叠，均不可用。`VmPTE` 在两组之间重叠且单侧波动达 48 KiB，`/proc/self/io` 与 `/proc/uptime` 在 `untrusted_app` 域下被 SELinux 拒绝。判据统计的是「载入本库之前这个进程做过多少事」，分不清 loader 与平台启动逻辑，因此封顶 `STRONG`。

#### 移除的通道

以下通道在 A/B 对照中与注入状态无关，已删除：`zygisk.band`（载荷波段占位，作用域外恒为空）、`sock.bindprobe`（抽象套接字占用探针，只验证通道本身）、`timing.syscall` 与 `timing.isoprocess`（fork 子进程继承同一套 hook，差不出东西）、`proc.visible` 与 `global.pidstat`、`sock.peer` 与 `sock.domains`、`sys.escape` 与 `sys.modules`、`base.*`、`hook.*`（脏位、链接器计数、分配器脚印、TLS 键、信号归属、`RTLD_NOLOAD`、persona、环境继承、属性记录、命名空间映射）、`state.*`（inode、`prctl`、dumpable、上限、nice、cgroup、时间命名空间、io、`VmFlags`、memfd、age），以及配套的 `isolatedProcess` 服务、`zygotePreloadName` 预载类与清单改动。


[`main.c`](src/main.c) 将名称以 `global.` 开头的发现累加到全局分，其余发现累加到进程分。两者分别判定，互不相加。

| 单项等级 | 单项分值 | 累计分区间 | 判定 |
| --- | ---: | ---: | --- |
| `INFO` | 0 | 0–9 | `CLEAN` |
| `WEAK` | 10 | 10–39 | `HINTS_ONLY` |
| `STRONG` | 40 | 40–99 | `SUSPICIOUS` |
| `DECISIVE` | 100 | ≥100 | `HIGH_RISK` |

`scope` 仅展示优先级最高的匹配类别。原生模块、Java 和内存 DEX 证据优先，其后依次为 `YUKI_RUNTIME`、`NYA_LOADER_TRACE`、`NYA_ENVIRONMENT`。例如 Nya 两类证据同时命中时，报告显示 `NYA_LOADER_TRACE`，全局分仍保留 100 分。

### 实机验证

在 CPH2449（Android 16，ARM64）上，使用同源、不同 UID 的两个无权限应用进行 40 次冷启动。每轮每个包启动 4 次，每次最多启用一种 Zygisk 实现。Root 仅用于切换环境和核验状态。

| 环境 | 进程或全局计分命中 | 进程得分 | 全局得分 |
| --- | ---: | ---: | ---: |
| YukiZygisk v0.7.0-10228 | 8/8 | 100 | 0 |
| NyaZygisk v2.7.0 | 8/8 | 40 | 100 |
| ReZygiskPrime v1.0.0-582-cedc4e8-release | 0/16 | 0 | 0 |
| 全部禁用 | 0/8 | 0 | 0 |

#### ReZygiskPrime 的对照结果

通过项目控制通道核验 Prime 运行状态。下表每行包含两个包各 4 次冷启动，同一行的 8 次读数一致，单位为 KiB。

| 环境 | 主线程栈 | ART 预分配区 | 运行库首段 |
| --- | ---: | ---: | ---: |
| 全部禁用 | 68 | 1344 | 256 |
| NyaZygisk | 72 | 1340 | 256 |
| YukiZygisk | 72 | 1340 | 320 |
| Prime 第一轮 | 76 | 1336 | 320 |
| Prime 重启后 | 76 | 1340 | 320 |

Prime 两轮均正常运行，界面显示「未检测到」，因为现有计分项均未命中。运行库首段的 320 KiB 在 Yuki 组同样出现，ART 预分配区在重启后与 Nya、Yuki 两组重叠。只有主线程栈的 76 KiB 在本批样本中区分了 Prime 与全部对照组。

同一轮冷启动共享设备、系统构建和 Zygote 启动环境。16 次 Prime 冷启动覆盖两个开机周期，尚未验证跨设备稳定性。检测器保留原始读数，未将 76 KiB 写成通用阈值。

### 测试

- 新增启动堆标记、YukiZygisk、NyaZygisk 和内存统计解析测试。
- 扩展 [双包冷启动采样脚本](tests/history.ps1)，按包名、轮次和进程 ID 记录启动计数、RSS 和 NyaZygisk 检测结果。

## 初始版本（`aedfc90`）

- 加入普通应用侧的 Zygote、Zygisk、LSPosed 和内存痕迹探针，支持从同一份源码构建不同包名的 APK。
