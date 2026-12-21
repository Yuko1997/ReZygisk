# detector_demo

以普通应用进程为观测点的痕迹检测器，用于评估 Zygisk 类模块在应用侧留下的可观测痕迹：ReZygisk 及其内核模块、以 Zygisk 模块形式加载的 LSPosed、向应用进程注入 Java 载荷的注入器。探针全部运行在 `untrusted_app` 上下文，不申请权限，不访问需要 root 的接口；构建与结果回收走 adb。

同一份源码可产出多个包名的 APK，便于把「被注入」与「未被注入」放在同一台设备上对照。两个包的 native 代码与 Activity 类名相同，只有包名与 uid 不同，读数差异因此可归因于注入状态。

## 结构

| 文件 | 作用 |
| :--- | :--- |
| `AndroidManifest.xml` | 单 Activity，无权限声明，minSdk 29。Activity 与 Application 使用全限定名，便于改包名复用 |
| `build.ps1` | 无 Gradle 构建：NDK clang 编 native、`javac` 加 `d8` 打包 dex、`aapt2` 链接清单、`zipalign` 与 `apksigner` 签名；`-PkgName` 与 `-ApkName` 产出同源异包名 APK。NDK 分别编 arm64-v8a 与 x86_64 两份 `librzdetector.so` 一起打包，物理机按 arm64 运行，x86_64 模拟器按原生 x86_64 运行 |
| `src/dev/rz/detector/RzFactory.java` | `android:appComponentFactory` 指定的工厂。`instantiateClassLoader` 是 App 能执行代码的最早位置：类加载器刚建成，应用对象、内容提供者与本应用的 native 库都还不存在。它在这里读按线程计的 `schedstat` 与 `stat`、进程总 `/proc/self/stat`、`status`、`smaps_rollup` 与 fd 拓扑，经 `nativeRun` 的第五个参数交给 native 侧，报为 `timing.prescan`、`timing.faults` 与 `inherit.*` |
| `src/dev/rz/detector/RzApp.java` | `Application.attachBaseContext` 阶段加载 native 库、启动监控线程，并在 250 ms 后写一份早期 Java 快照 `java-early.txt` |
| `src/dev/rz/detector/RzPreload.java` | `ZygotePreload` 实现，由 `android:zygotePreloadName` 指定。系统为这个包拉起 `app_zygote` 时在这个进程里执行，跑一遍 native 探针并把报告留在本进程内存；进程处于 zygote 角色时不做任何耗时之外的动作，也不创建线程 |
| `src/dev/rz/detector/IsoService.java` | `isolatedProcess` + `useAppZygote` 服务。它由上面那个 `app_zygote` fork 出来，因此继承了探针写下的报告，用一次原始 binder 事务交回应用进程 |
| `src/dev/rz/detector/RoleService.java` | 三种采样角色共用的 binder 服务，返回本进程在 `instantiateClassLoader` 处留下的快照；`:probe` 角色解绑即退出，下一轮重新 fork |
| `src/dev/rz/detector/ProbeService.java` | `:probe` 进程，主 zygote 的普通 untrusted_app 子进程 |
| `src/dev/rz/detector/IsoSampleService.java`、`AzSampleService.java` | 隔离进程采样：前者 `useAppZygote=false`（主 zygote + 隔离 uid），后者 `true`（本包 `app_zygote`） |
| `src/dev/rz/detector/RoleSamples.java` | 三种角色各三轮交错采样，解析线程与进程缺页、被调度次数与阻塞次数，取中位数并给出 `timing.delta` |
| `src/dev/rz/detector/JavaProbes.java` | 类加载器清点、线程栈外来源类、线程本地值、Application 回调、dex 元素清点、载荷类解析、堆转储类名解析 |
| `src/dev/rz/detector/MainActivity.java` | 代码构建界面（状态大标题、阶段提示、关键判据、重新检测按钮），分两段触发检测，分别落盘 `report-quick.txt` 与 `report.txt` |
| `src/main.c` | `JNI_OnLoad` 动态注册入口、自检、评分、报告输出（logcat tag `RZDET`，并按调用方给定的路径落盘） |
| `src/probes.h` | 共享上下文结构、发现条目与等级、探针声明；`module_hits` 与四个家族计数定义在此 |
| `src/util.c` | `/proc` 按行解析、mountinfo 解析、maps 快照、模块树判定谓词、计时原语、native bridge 识别（`rzd_native_bridge`，按映射表里的桥接名判定本进程是否由桥接执行 guest 指令） |
| `src/probe_kernel.c` | `/proc/modules`、`/proc/kallsyms`、`/sys/module`、tainted、vmallocinfo、内核环形缓冲 |
| `src/probe_unix.c` | `/proc/net/unix` 中暴露 root 管理器目录的套接字 |
| `src/probe_self.c` | `TracerPid`、seccomp、environ、线程名、auxv、SELinux 域、自身 FD |
| `src/probe_maps.c` | 幽灵路径、solist 缺失、inode 不符、RWX、匿名可执行段、删除文件映射；模块树与 loader 名路径在此静默跳过，交给 `module.form` |
| `src/probe_module.c` | 通用 Zygisk 形态判据 `module.form`（模块树内的可执行映射）、`module.anon`（既无路径又无标签的可执行映射）、`module.residue`（只清理了文本段的残留 ELF 段）与 `zygisk.image`（匿名窗口内的 loader 身份串），附带实现名与框架名归属 |
| `src/probe_mount.c` | `mountinfo` 与 `mounts` 条目交叉校验、全量 statfs 类型校验、peer group 分布、fd 的 `mnt_id` 归因、root 管理器目录挂载与 KSU/APatch source 字符串 |
| `src/probe_handshake.c` | `prctl` 控制握手、控制套接字连接、`/data/adb` 路径探测、`getpriority` UID 可见性 |
| `src/probe_timing.c` | `mountinfo` 与 `mounts` 按字节归一化的读取耗时对比 |
| `src/probe_birth.c` | 出生时钟：在本库载入的那一刻读出生线程的 `schedstat`、按线程计的缺页数、进程级自愿与非自愿切换次数、`VmHWM`/`VmRSS`/`VmPTE` 与进程年龄，以一条 `fork` 加 `execv` 的全新控制进程作同机对照；判据为 `timing.birth`，明细为 `timing.birthcpu`，自检为 `selftest.birth`；第一个 Java 入口读到的同一组计数报为 `timing.prescan`，把本应用自己的载入代价从 fork 之后别人做的事里分出来；进程由 native bridge 执行时只报读数、不出判定 |
| `src/probe_dexscan.c` | 匿名可读内存段扫描 dex 魔数，命中即 `dex.memory`；`process_vm_readv` 优先、`sigsetjmp` 保护 memcpy 兜底，预算 576 MB、单区 64 MB、块 256 KB；自检在子进程内执行且只扫自己种入的那一页，真实扫描耗尽预算时明写覆盖到第几区 |
| `src/probe_global.c` | 不依赖注入的全局通道：进程名扫描、zygote 的 `comm` 命中后读其 `maps`、`NETLINK_SOCK_DIAG` 枚举、抽象套接字连接、init 视图、`/proc/net` 矩阵、系统属性、`/dev/socket`、root 二进制路径、fork 开销 |
| `src/probe_zygote.c` | zygote 侧痕迹：`[stack]` 尾部的 JNI 定位器 lane 与 java 描述符、`cmdline`、`NSpid`、`Dumpable`、SELinux 域、`memfd` 陷阱描述符跨 fork 存活校验 |
| `src/probe_zygisk.c` | Zygisk 侧痕迹：`/data/system/{neo,nya,kaze}zygisk` 工作目录、`TMP_PATH`、`dl_iterate_phdr` 命名空间与 solist 计数、linker 与 libc 入口归属及字面量跳板、可执行映射路径、线程 `comm`、描述符目标、smaps 脏页、`mallinfo2` 堆形态 |
| `src/probe_lsposed.c` | LSPosed 侧痕迹：映射名签名扫描、dalvik 空间关键字扫描（64 KB 块、128 字节重叠、32 MiB 预算）、`/proc/self/net/unix`、描述符目标 |
| `src/probe_memory.c` | 内存侧痕迹：自有镜像与 `/libc.so`、`/libart.so` 可执行字节对同源文件比对（只认同一 inode 的映射，差异须二次读回复现）、RWX 与匿名可执行段、vDSO 身份、信号处理器归属、`DT_DEBUG` 链、12 个 libc 与 libdl 入口的归属与序言跳转、arm64 间接分支落点扫描 |
| `src/probe_page.c` | 页表侧残影：核心库可执行段的 `Private_Dirty`（写时复制代价）、`mincore` 对刚执行过的页的驻留校验、`pthread_key` 分配位图 |
| `src/probe_jni.c` | `JNIEnv` 函数表 32 个入口的归属校验，要求每一项都落在 runtime 镜像内 |
| `src/probe_static.c` | 静态面与继承面：`page.pte`（整段可执行页的 `Δminflt` 读数）、`page.hotpte`（`ForkCommon`、`forkApp`、`selinux_android_setcontext`、`unshare`、`setresuid` 等热路径页的在位探针）、`page.shared`（`/system`、`/apex`、`/vendor` 全量 `Private_Dirty`/`Shared_Dirty`）、`page.got`（`DT_JMPREL` 槽归属）、`page.artmethod`（Zygote 入口 ArtMethod 指针）、`inherit.signals`（1–64 号 handler 与 `sigaltstack`）；`lab-*.txt` 落盘供逐段 diff |

## 构建与运行

依赖 Android SDK（build-tools、platform android-36、NDK 28.2）与 JDK 17。脚本从 `ANDROID_HOME`、`JAVA_HOME` 取工具路径，未设置时回落到默认安装位置。

```powershell
# 被测样本
.\tools\detector_demo\build.ps1

# 同源对照样本
.\tools\detector_demo\build.ps1 -PkgName dev.rz.control -ApkName rzcontrol.apk

adb install -r --no-incremental .\tools\detector_demo\out\rzdetector.apk
adb install -r --no-incremental .\tools\detector_demo\out\rzcontrol.apk

adb shell am force-stop dev.rz.detector
adb shell am start -n dev.rz.detector/dev.rz.detector.MainActivity
adb shell am force-stop dev.rz.control
adb shell am start -n dev.rz.control/dev.rz.detector.MainActivity

adb shell cat /sdcard/Android/data/dev.rz.detector/files/report-quick.txt
adb shell cat /sdcard/Android/data/dev.rz.detector/files/report.txt
adb shell cat /sdcard/Android/data/dev.rz.detector/files/java-early.txt
```

启动前需要 `am force-stop`：注入发生在 zygote fork 之后，复用旧进程会把上一轮的映射与堆状态带进新一轮读数。报告同时以 `RZDET` 为 tag 输出到 logcat。

包名通过 `aapt2 --rename-manifest-package` 改写，源码目录不变；Java 源码含中文，构建脚本以 `-encoding UTF-8` 调用 `javac`。

## 界面

界面在代码中构建，不依赖资源目录。五类信息：

| 区域 | 内容 |
| :--- | :--- |
| 状态标题 | `检测到注入`（红）对应 `HIGH_RISK`，或 `timing.projection` 与 `timing.birth` 同时 `STRONG`；`可疑迹象` 与 `存在线索`（橙）对应 `SUSPICIOUS` 与 `HINTS_ONLY`；`未检测到注入`（绿）对应 `CLEAN`；快速阶段尚未定性时显示 `初步未发现`（灰） |
| 判据行 | 第一行 `stage`、`scope`、`self`、`global` 分数，深度完成后附 `启动` 分数；第二行 `module`、`zygisk`、`lsposed` 三个命中计数 |
| 进度条 | 快速阶段为不确定态横扫；结论落地时动画推进到 50% 标出阶段边界；深度阶段按固定估算从 50% 匀速爬到 90%，完成时补到 100% 后淡出 |
| 阶段提示 | 左侧为当前阶段说明，右侧为实时耗时（100 ms 刷新）；深度阶段完成后固定注明启动阶段分数，以及深度阶段是否仍能看到这些判据 |
| 关键信息 | 深度完成后先给 `启动阶段 N 分：probe(LEVEL)…` 的条目名清单；深度阶段已不可见的条目在 `启动期独有` 下列全文；随后展开深度阶段的 `DECISIVE`、`STRONG` 与 `WEAK` 明细，文本可长按选中复制 |

采集期间标题显示 `采集中…`，快速阶段一结束按钮即恢复可用，可反复复测。每轮检测带自增代号，只有最新一轮的结果会写回界面，连点不会错配；进度动画的收尾回调同样校验代号，旧一轮不会把新一轮的进度条藏掉。

深度阶段的 90% 上限是刻意的：堆转储耗时随堆大小增长，进度条只表示「还在跑」，不表示「快结束了」。

## 判定语义

等级：`DECISIVE` 100、`STRONG` 40、`WEAK` 10、`INFO` 0。阈值：`>=100` 判 `REZYGISK_PRESENT`，`>=40` 判 `SUSPICIOUS`，`>=10` 判 `HINTS_ONLY`，其余 `CLEAN`。

报告首行给出注入形态与各家族计数，第二行给出 `self_score` 与 `global_score`，第三行给出条目数与被拒绝的观测项数，此后每条判据一行，格式为 `[等级] 判据名: 明细`。

| 字段 | 含义 |
| :--- | :--- |
| `scope=INJECTED_NATIVE` | `/proc/self/maps` 中出现落在模块树内的可执行映射（`module_hits>0`），或出现既无路径又无 `[标签]` 的可执行映射（`module_anon>0`） |
| `scope=INJECTED_JAVA` | 命中 `java.memdex`、`java.payload` 或 `java.heap` 中的任一项 |
| `scope=INJECTED_DEX` | 只在匿名内存中命中 dex 镜像 |
| `scope=OUT_OF_SCOPE` | 以上三类证据均未命中 |

分开统计 `self_*` 与 `global_*` 的原因：`self_*` 在进程被注入时才有判别力，`global_*` 面向未被注入的进程，两者混在一起会让注入态的高分掩盖全局通道的失效。

首行另有六个计数：`module_hits` 是模块树内的可执行映射条数，`module_anon` 是既无路径又无 `[标签]` 的可执行映射条数，`zygote_hits`、`zygisk_hits`、`lsposed_hits`、`memory_hits` 各自统计对应家族中 `STRONG` 及以上等级的条目数。`module.form` 的命中路径带 loader 名时同时计入 `zygisk_hits`，框架名归属由 `lsposed.maps` 按映射名判定。计数只反映命中数目，评分仍由条目等级累加。

`scope` 只由四条进程内证据决定：`module_hits`、`module_anon`、`java_injected`、`dex_in_memory`。另有三条通道参与评分但不改变 `scope`：`mount.datadir`（命名空间内出现 root 管理器目录挂载，`DECISIVE`）、`mount.kernel`（挂载 source 带 KSU 或 APatch 字符串，`STRONG`）、`global.zygote`（zygote 的 `maps` 可读且暴露模块路径时 `DECISIVE`，可读但无模块路径时 `STRONG`）。这三条在命中时才输出条目，阴性结果由 `mount.summary`、`mount.cross` 与 `global.pids` 的读数承担。

自检有六项：创建一块 `memfd` 可执行映射，验证 maps 计数与 `dl_iterate_phdr` 缺失判定确实会触发，随后释放；种入一块含 ELF 魔数的匿名可执行映射，验证 `module.anon` 能识别并在释放后归零；种入含 `zn_alloc_lob` 的匿名映像，验证 `zygisk.image` 能读到动态串表；在子进程内种入 dex 头，验证扫描器能定位魔数；用 4 条 root 管理器路径与 4 条应用可见路径验证模块树谓词的分类；按墙钟空转 30 ms 验证出生计数确实会前进。通过时记 `INFO`，失败记 `STRONG`，避免把探针失效读成未命中。

## 通用判据

`module.form` 是跨实现的判据。判据取的是 zygote 期注入的布局，而非某个实现的命名：载荷由 root 管理器在其自有目录下调入并映射为可执行段，这条路径在应用进程的 `/proc/self/maps` 里原样保留，三个根目录由 root 管理器的引导流程决定，换实现不会换树。

| 项 | 内容 |
| :--- | :--- |
| 命中条件 | `perms[2]` 为 `x`，路径非空，命中 `/data/adb`、`/debug_ramdisk`、`/sbin/.magisk` 三者之一 |
| 覆盖范围 | Magisk、KernelSU、APatch 及其模块目录下的各类 Zygisk 实现：ReZygisk、NeoZygisk、NyaZygisk、KazuZygisk 以及其他同布局实现，含以 Zygisk 模块形式加载的 LSPosed |
| 归属信息 | 路径带 `zygisk`、`magisk`、`riru`、`rezygisk`、`csoloader`、`machikado` 之一时计入 `loader_named`；带 `lsposed`、`xposed`、`edxposed`、`lspd`、`libxposed`、`lsplant`、`lspatch` 之一时计入 `framework_named`。两者只进明细，不进判据 |
| 计分 | 命中 1 条即 `DECISIVE`，明细给出条数、首个路径、inode 与映射大小 |
| 去重 | `zygisk.vmap` 与 `maps.solist` 跳过模块树内的路径，同一映射只由 `module.form` 计一次分 |

同一份 `.so` 在进程内通常有多个映射段，`lsposed.maps` 因此按路径去重：首段计分，其余段只记条数。以 Zygisk 模块形式加载的 hook 框架，其 `.so` 由模块自身的命名空间载入，映射表里有它，`dl_iterate_phdr` 却枚举不到，`zygisk.solist` 与 `maps.solist` 对它无效，`module.form` 是能稳定看见它的进程内判据。

判据的作用面等于模块的注入作用域：进程被某个 Zygisk 模块覆盖时命中，落在作用域外时为零。纯 Java 载荷（`InMemoryDexClassLoader`）不产生模块映射，`module_hits` 保持 0，此时由 Java 侧与内存侧判据接手。

`module.anon` 覆盖把路径藏掉的实现。Zygisk Next 把 loader 与各模块映像映射进匿名内存，映射行既没有路径也没有 `[标签]`，路径键在这种布局上永远为零。这段布局由 zygote 在 fork 前建立，随 fork 进入作用域内的子进程；打包应用自身不会产生这类映射。

| 项 | 内容 |
| :--- | :--- |
| 命中条件 | `perms[2]` 为 `x`，路径字段为空，且不带 `[vdso]`、`[heap]` 这类标签 |
| 判定分级 | 首个字节为 ELF 魔数时 `DECISIVE`，其余 `STRONG`；条数为 0 时输出 `INFO` 作为阴性读数 |
| 明细 | 条数、ELF 命中数、首个映射地址与大小、可执行字节总量 |
| 与 `maps.anon` 的关系 | `maps.anon` 只对 64 KiB 以上的匿名可执行段记 `WEAK` 形态读数；`module.anon` 覆盖全部尺寸，命中即计入 `module_anon` 与 `scope` |

`zygisk.image` 在匿名窗口内读出实现身份。loader 把自身 soname 与分配器入口名保留为字符串，映射时无法改写，因此无论映射名被清空成什么样，映像自身仍自报家门。判据对每个无路径、可读、不小于 4 KiB 的映射扫描前 64 KiB 内容，命中 `zn_alloc_lob`、`zn_alloc_small_objects`、`zygisk_entry`、`libzygisk.so`、`libzn_loader.so`、`ZNAllocator` 之一即可，单轮总预算 8 MiB。

| 项 | 内容 |
| :--- | :--- |
| 命中条件 | 映射路径为空、权限可读、长度不小于 4 KiB，且前 64 KiB 内容含上述身份字符串之一 |
| 判定分级 | 命中即 `DECISIVE`，明细给出命中的字符串、可执行子集条数与首个命中地址；同时计入 `zygisk_hits` |
| 不可执行窗口 | 同样参与扫描。只清理文本段而留下 `r--` 或 `rw-` 段的实现仍会被命中 |
| 自检 | `selftest.zygiskimage` 种入含 `zn_alloc_lob` 的匿名可执行页，要求扫描命中并在释放后归零 |

`module.residue` 取另一类清理不彻底的形态：无路径且不可执行的映射若以 ELF 头起始，说明实现只清理了文本段，记 `STRONG`。

## 两段式采集

界面创建后立即跑 `stage=quick`，约 3.5 s 后再跑 `stage=full`。分段的依据是耗时分布：匿名内存扫描与 dex 扫描自检要几百毫秒到数秒，堆转储在秒级，其余探针合计不到一秒。

| 阶段 | 探针 | 目的 |
| :--- | :--- | :--- |
| `quick` | kernel、unix、self、maps、module、mount、handshake、zygote、zygisk、LSPosed 的映射与描述符扫描、内存的自有镜像与 `/libc.so` 文本比对及 vDSO、信号、hook 检查、global，加一次 Java 探针 | 在载荷 loader 尚可触达时取到时序判据，并立刻给出界面结论 |
| `full` | 追加 timing、dexscan、dex 扫描自检、LSPosed 的 dalvik 空间扫描、`/libart.so` 文本比对与 arm64 间接分支扫描 | 补齐大预算扫描；Java 侧的堆转储由 3 s 门槛自动纳入本阶段 |

报告首行的 `stage=` 字段标识该份结果所属阶段。快速阶段不产生 `timing.mountinfo`、`dex.scan`、`selftest.dex`、`mem.textart`、`mem.jump`、`lsposed.heap` 六类条目，界面在该阶段结束即显示分数与判据，深度阶段完成后覆盖为最终结果。

分两段的核心原因在 Java 载荷的时序。`InMemoryDexClassLoader` 只在注入线程存活期间可从应用侧触达，注入线程退出后 loader 引用随之消失，dex 元素也无从枚举。监控起点因此在 `Application.attachBaseContext`，采样间隔在启动后前 4 s 取 10 ms、之后放宽到 60 ms，并在看到外部 loader 的瞬间把 dex 元素快照成文本。快速阶段落在窗口内时能直接拿到 loader 判据，错过窗口时该轮仍由 `java.foreign` 与深度阶段的 `java.heap` 给出判定。

## 判据清单

等级列给出该判据可触发的最高等级；同一判据在不同条件下输出不同等级，低等级分支见观测内容列。

### 模块形态

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `module.form` | DECISIVE | 模块树内的可执行映射，给出条数、首个路径、inode、大小与实现名归属 |

### 内核与套接字

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `kernel.modules` | DECISIVE | `/proc/modules` 中出现 ReZygisk 符号行；可读但无符号时记 `WEAK` |
| `kernel.kallsyms` | DECISIVE | 可读前缀里出现 ReZygisk 符号 |
| `kernel.sysfs` | DECISIVE | `/sys/module` 下出现 ReZygisk 条目 |
| `kernel.dmesglog` | DECISIVE | 子进程 `klogctl` 读到含符号的内核环形缓冲 |
| `kernel.tainted` | WEAK | 能读到 tainted 值 |
| `kernel.kptr`、`kernel.dmesg`、`kernel.vmalloc` | INFO | `kptr_restrict`、`dmesg_restrict` 与 vmallocinfo 的读数 |
| `unix.table` | DECISIVE | `/proc/net/unix` 中出现暴露 root 管理器目录的套接字；可枚举但无相关条目时记 `WEAK` |

### 自身进程

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `self.environ` | DECISIVE | environ 出现 `RZ_CTL_FD`；`LD_PRELOAD` 记 `STRONG`，`MAGISK` 与 `KSU` 标记记 `WEAK` |
| `self.fd` | DECISIVE | 自身描述符指向 root 管理器树；存活但链接不可读时记 `STRONG` |
| `self.tracerpid` | STRONG | `TracerPid` 非 0 且无调试器 |
| `self.seccomp` | STRONG | 过滤器层数大于 1 |
| `self.tasks` | STRONG | 线程 `comm` 带 `zygisk` 或 `csoloader` |
| `self.ns`、`self.exe`、`self.selinux`、`self.ids`、`self.auxv`、`self.nnp` | INFO | 命名空间、可执行文件、SELinux 域、uid 与 auxv 基线 |

### 映射

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `maps.ghost` | DECISIVE | 可执行映射指向不存在的文件 |
| `maps.solist` | STRONG | 可执行映射不在 `dl_iterate_phdr` 名单内 |
| `maps.inode` | STRONG | 映射记录的 inode 与文件不符 |
| `maps.rwx` | STRONG | 可写可执行映射 |
| `maps.tmpdeleted` | STRONG | 可执行映射指向已删除的非 JIT 文件 |
| `maps.anon` | WEAK | 64 KiB 以上的匿名可执行段；内核命名的 `[anon_shmem:` 段不计 |
| `maps.deleted`、`maps.coverage` | INFO | 已删除 JIT 与 dalvik 映射、整体覆盖读数 |

### 挂载

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `mount.datadir` | DECISIVE | 命名空间内出现 root 管理器目录挂载 |
| `mount.kernel` | STRONG | 挂载 source 带 KSU 或 APatch 字符串 |
| `mount.cross` | STRONG | `mountinfo` 与 `mounts` 的条目数或内容不一致 |
| `mount.magic` | STRONG | statfs 类型与 `mountinfo` 声明的 fstype 不符 |
| `mount.fdinfo` | STRONG | 本进程新开的描述符 `mnt_id` 不在 `mountinfo` 内 |
| `mount.stats` | STRONG | `/proc/self/mountstats` 对应用可读 |
| `mount.overlay`、`mount.summary`、`mount.cacerts` | INFO | overlay 数量、peer group 分布、cacerts 挂载状态 |

### 控制通道

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `ctl.prctl` | DECISIVE | `prctl` 握手被应答且结构体回填 |
| `ctl.socket` | DECISIVE | 能连上控制套接字 |
| `ctl.stat` | STRONG | `/data/adb` 下路径 stat 成功 |
| `ctl.uid` | INFO | `getpriority` 对已知与未知 UID 的可见性 |

### zygote

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `zygote.stack` | STRONG | `[stack]` 尾部的定位器 lane 与 java 描述符同窗出现；只有 lane 时记 `INFO` |
| `zygote.cmdline` | STRONG | `cmdline` 带 zygote 或模块路径；为空时记 `WEAK` |
| `zygote.tracer` | STRONG | `TracerPid` 非 0 |
| `zygote.selinux` | STRONG | SELinux 域不在 `untrusted_app` |
| `zygote.fdtrap` | STRONG | 陷阱描述符跨 fork 丢失或内容被改写；仅链接不可解析时记 `WEAK` |
| `zygote.nspid`、`zygote.dumpable` | INFO | pid 命名空间层数与 dumpable 状态 |

### Zygisk

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `zygisk.env` | STRONG | `/data/system/{neo,nya,kaze}zygisk` 工作目录可 stat |
| `zygisk.tmp` | STRONG | `TMP_PATH` 指向 zygisk 暂存树 |
| `zygisk.solist` | STRONG | `dl_iterate_phdr` 列出应用不会链接的对象；空名对象或 `dlpi_adds` 与 `dlpi_subs` 漂移记 `WEAK` |
| `zygisk.linker` | STRONG | linker 与 libc 入口的归属越界，或 arm64 字面量跳板越界 |
| `zygisk.vmap` | STRONG | 模块树外的可执行映射带 loader 或暂存路径；`jit-cache` inode 漂移记 `WEAK` |
| `zygisk.thread` | STRONG | 线程 `comm` 带 loader 或框架名 |
| `zygisk.fd` | STRONG | 描述符指向 loader 树；目标在 `/data/local/tmp` 时记 `WEAK` |
| `zygisk.smaps` | STRONG | 可执行系统映射的脏页超过 8 KiB |
| `zygisk.namespace` | INFO | 对象枚举数与命名分布 |
| `zygisk.heap` | WEAK | `mallinfo2` 堆形态偏离基线；符号缺失时记 `INFO` |

### LSPosed

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `lsposed.maps` | STRONG | 映射名带框架令牌，按路径去重后首段计分 |
| `lsposed.fd` | STRONG | 描述符目标带框架令牌 |
| `lsposed.unix` | STRONG | 套接字表出现框架名 |
| `lsposed.heap` | STRONG | dalvik 空间内出现框架字符串，跳过带自身标记的窗口 |
| `lsposed.classes` | STRONG | 框架类名经应用 loader 可解析 |
| `lsposed.bridge` | STRONG | 框架桥可解析且暴露 hook 记账字段 |
| `lsposed.chain` | STRONG | loader 链上出现框架 loader；链深异常记 `WEAK` |
| `lsposed.handler` | STRONG | 默认异常处理器为框架类 |
| `lsposed.stack` | STRONG | 线程栈帧出现框架类 |

### 内存

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `mem.maps` | STRONG | RWX 映射或超阈值的匿名可执行段；内核命名的 `[anon_shmem:` 段不计 |
| `mem.vdso` | STRONG | `[vdso]` 条数不为 1，或 `[vdso]` 可写；`AT_SYSINFO_EHDR` 指向桥接自带的 vDSO 时记 `INFO`，指向其它地址记 `WEAK` |
| `mem.signal` | STRONG | `SIGTRAP`、`SIGBUS`、`SIGSEGV`、`SIGILL` 的处理器落在无属主映射 |
| `mem.hook` | STRONG | libc 与 libdl 入口归属越界，或序言跳转越过可执行镜像 |
| `mem.jump` | STRONG | arm64 间接分支落入匿名或 memfd 可执行内存 |
| `mem.text`、`mem.textlibc`、`mem.textart` | STRONG | 同一 inode 的可执行映射里，某个字节两次读回都与文件不同 |
| `mem.relink` | WEAK | `r_debug` 视图与枚举结果不符；`DT_DEBUG` 缺失时记 `INFO` |

`mem.text` 系列共用同一套比对逻辑：以 pipe 读回自身内存，与打开的同一文件逐块比较，绕开 `/proc/self/mem` 对应用的限制。参与比对的映射必须与对象同 inode，仅仅与段地址重叠的邻居映射被跳过，否则比的是别人的字节；首次读到差异后重读内存并重读文件，两侧都复现同一个字节才计分。预算为每个目标 24 MiB，`/libart.so` 只在深度阶段比对；native bridge 进程里的 guest 镜像只报 `INFO`，理由见判据取舍。

### 页表与运行时表

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `page.cow` | STRONG | 核心库可执行段的 `Private_Dirty` 超过 4 KiB，即有人在本进程里向代码页存过指令字节 |
| `page.relro` | STRONG | zygote 预加载库（`libc`、`libart`、`libandroid_runtime`、`libnativehelper`、`libbinder`、`linker64`）的 `r--p` 段私有脏页超过 4 KiB |
| `page.mincore` | STRONG | 刚被调用过的 11 个 libc 函数，其所在页在 `mincore` 里读作不在内存 |
| `page.tlskey` | INFO | 本进程可分配的 `pthread_key` 序列、是否连续、其中已有线程值的个数 |
| `jni.table` | STRONG | `JNIEnv` 函数表里 32 个入口有任何一个落在 runtime 镜像之外 |
| `page.shared` | STRONG | `/system`、`/apex`、`/vendor` 下任一可执行段的 `Shared_Dirty` 超过 4 KiB，即 fork 之前有人写过这段代码 |
| `page.pte` | INFO | 读取 `libandroid_runtime`、`libselinux`、`libc`、`app_process64` 的 `r-xp` 全段时的缺页读数；关闭态本身就有冷页，因此只记录 |
| `page.hotpte` | WEAK | 只读 `ForkCommon`、`forkApp`、`set_app_zygote_seccomp_filter`、`selinux_android_setcontext`、`unshare`、`setresuid`、`setresgid`、`setgroups` 所在页，任一页在首次读取时缺页即计分 |
| `page.got` | STRONG | `libandroid_runtime`、`libselinux`、`libart`、`libc` 与主可执行文件的 `DT_JMPREL` 槽有任何一个指向可执行映射之外 |
| `page.artmethod` | INFO | Zygote 的 `nativeFork*` 与 `nativeSpecializeAppProcess` 的 ArtMethod 入口指针；app 域查不到方法时明确报不可观测 |
| `inherit.status` | INFO | 第一个 Java 入口处的 `SigCgt`/`SigIgn`/`SigBlk`/`Seccomp`/`Seccomp_filters`/`NoNewPrivs` 与 `smaps_rollup` 双字段 |
| `inherit.fds` | INFO | 第一个 Java 入口处的描述符编号区间与目标类别计数 |
| `inherit.signals` | STRONG | 1–64 号信号中非默认 handler 的归属；handler 落在任何映射之外即计分 |
| `selftest.relro` | STRONG | 自检失败：种入一块本进程写过的只读页之后，私有脏页计数读不到它 |
| `timing.appzygote` | INFO | 本包 `app_zygote` 在 `doPreload` 之前的缺页数与唤醒次数 |
| `timing.prescan` | INFO | 第一个 Java 入口（`instantiateClassLoader`）处的同一组计数，附本应用自身载入付出的增量 |

这一组判据购买的是一种**无法在用户态回滚的内核记账**。写出站时内核把页从共享改成本进程私有并记账到 `Private_Dirty`，条目恢复字节或权限都不会把这个计数改回去；`page.shared` 走的是同一记账的 fork 前一侧，父进程写过的页在子进程里记成 `Shared_Dirty`，恢复字节同样不会把它改回去。`page.mincore` 与 `page.hotpte` 走反方向：一个函数刚返回，它所在的页必然已经被换入，读到「不在内存」或读出一次缺页，说明页表与刚执行的代码对不上。`page.got` 检查重定位槽本身，`page.tlskey` 与 `jni.table` 分别覆盖运行时的两张表。

### dex

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `dex.memory` | DECISIVE | 匿名内存中存在完整 dex 镜像，给出地址、映射名、`file_size` 与 `class_defs` |
| `dex.scan` | INFO | 扫描覆盖读数：区数、单区上限与总预算；预算耗尽时明写已扫区数与剩余区数 |
| `selftest.dex` | STRONG | 自检失败：种入的 dex 头没有被扫描命中（自检只扫种入的那一页，预算不参与判定） |

扫描只处理可读的匿名与私有映射，单区不超过 64 MB，逐块校验 dex 头部的 `header_size` 与 `endian_tag`，`class_defs` 落在 1 到 20000 之间才判命中。

### 全局通道

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `global.pids` | DECISIVE | `/proc/<pid>/stat` 暴露 zygisk 命名进程 |
| `global.zygote` | DECISIVE | zygote 的 `maps` 可读且暴露模块路径；可读但无模块路径时记 `STRONG` |
| `global.sockdiag` | DECISIVE | `NETLINK_SOCK_DIAG` 返回带 loader 命名的套接字 |
| `global.socketdir` | DECISIVE | `/dev/socket` 出现 zygisk 命名条目 |
| `global.abstract` | DECISIVE | 抽象套接字名可连接 |
| `global.initview` | STRONG | init 的 `maps` 或 `mountinfo` 对应用可读 |
| `global.props` | STRONG | 系统属性偏离出厂基线 |
| `global.rootfiles` | STRONG | root 管理器二进制路径可 stat |
| `global.procnet` | INFO | `/proc/net` 矩阵的可读性 |
| `global.forkcost` | INFO | fork 与 fork+exec 的中位耗时，缺乏同机型基线时只记录 |

### Java

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `java.memdex` | DECISIVE | dex 元素没有对应文件，给出 loader 类型与元素清单 |
| `java.payload` | DECISIVE | 已知注入器类名在可达 loader 中解析成功 |
| `java.heap` | DECISIVE | 堆转储里的活类名无法经应用 loader 解析 |
| `java.threadlocal` | DECISIVE | 线程本地值来自外部 loader |
| `java.foreign` | STRONG | 栈帧类名无法经应用 loader 解析 |
| `java.threadloaders` | STRONG | 线程 context loader 类型不在基线集合内 |
| `java.apphooks` | STRONG | 已注册的 Application 回调来自外部 loader |
| `java.chain`、`java.dex`、`java.watch` | INFO | loader 链、dex 元素清点、采样计数 |

`java.heap` 不依赖硬编码类名：应用自转储 `hprof`，解析顶层 `LOAD CLASS` 记录得到进程内全部活类名，再用应用 loader 逐个解析，解析失败者即由应用不可达的 loader 定义。数组后缀先剥离再解析元素类型，`Proxy` 生成名排除在统计外。

平台预载的 OEM jar 不进应用 loader 链，其类在堆里常驻而按名解析失败，`89b9ac28`（PJZ110）上 `tcmclient.jar` 的两个类因此被判成外部载荷。现对 `com.qti.`、`com.qualcomm.`、`org.codeaurora.`、`com.oplus.`、`com.mediatek.`、`vendor.qti.` 六个包前缀只计条目不参与评分，明细给出条数与名字，其余不可解析名字仍记 `DECISIVE`。

## 出生时钟

其余各节读的都是当前状态，而 loader 的执行窗口在探测代码跑起来之前就已经关上，`munmap` 又把映射表还原干净。这一节改读在窗口内被内核记下、事后无法回写的账：`fork` 把子任务的 `sum_exec_runtime`、`sched_info`、进程级 `rusage` 与上下文切换计数全部清零，从 fork 到本库载入之间的每一拍都记在这个进程名下，其中包括别的程序插进来的工作。Zygisk Next 在作用域外的子进程里必须判断是否保留载荷，读配置、比对作用域都在这个线程上阻塞过，代价留在计数里，清理发生在其后，抹不掉。

| 项 | 内容 |
| :--- | :--- |
| 判据 | `timing.birth`：缺页越过 1785 页单独即 `STRONG`；缺页越过 1755 页、被调度进来越过 44 次且阻塞越过 40 次亦 `STRONG`；其余 `INFO` 并给出全部读数 |
| 置信度告警 | 缺页介于 1753 与 1785 页之间、被调度次数已越过 44 次时，另出一条 `timing.margin`：这一轮落在门内外读不出差别，判定为 `CLEAN` 也不能当作证据 |
| 采样点 | `JNI_OnLoad` 的第一条语句，早于任何探针与任何自检 |
| 采样路径 | `/proc/self/task/<gettid>/schedstat` 与 `/proc/self/task/<gettid>/stat`。`/proc/self` 指向线程组长，探测线程不是组长时读到的是别人的账 |
| 控制进程 | `fork` 后立刻 `execv` 到 `/system/bin/sh -c "exit 0"`，用 `wait4` 取 `rusage`。`exec` 重建地址空间，这条路径不经过 zygote，给出的是本机此刻一条干净启动的价格 |
| 桥接环境 | 本进程由 native bridge 执行 guest 指令时（映射表出现 `native_bridge`、`ndk_translation`、`houdini`、`berberis`、`libnb` 之一），只输出读数不出判定：桥接把一条 guest 指令展开成多条、把 guest libc 文本搬进翻译缓存，实测同一个应用在没有 loader 参与时也要付 13445 页，而本机一条干净 `exec` 只付 652 页，原生阈值在这里没有意义 |
| 自检 | `selftest.birth` 按墙钟空转 30 ms，要求任务时钟与进程时钟同时前进；读不出增量记 `STRONG`，避免把「读不到」读成「没发生」 |
| 辅助读数 | 同一时刻读 `CLOCK_PROCESS_CPUTIME_ID` 与 `CLOCK_THREAD_CPUTIME_ID`、`/proc/self/status` 的 `voluntary_ctxt_switches`、`VmHWM`、`VmRSS`、`VmPTE`，并用 `/proc/self/stat` 的 `starttime` 对 `CLOCK_BOOTTIME` 得出进程年龄。这几项只进 `timing.birthcpu` 明细，不计分 |
| 早期采样 | `AppComponentFactory.instantiateClassLoader` 里用 `android.system.Os` 读 `schedstat`、按线程计的 `stat`、进程总 `/proc/self/stat`、`status`、`smaps_rollup` 与 fd 拓扑，结果经 `nativeRun` 的第五个参数交给 native 侧解析，报为 `timing.prescan`、`timing.faults` 与 `inherit.*`。这一步早于本应用自己的 dex、native 库和第一条 runtime 线程 |
| 进程总缺页 | `timing.faults` 同时给出主线程与进程总 `minflt`，两者之差是 runtime 线程已经吃掉的页。本机两态都在 425–470 页，主线程计数只是进程总账的一部分 |
| 斜线投影 | `timing.projection` 用 `L = F + α/1000 · B`，再除以同机 `exec` 对照的缺页数。α 由关闭态 `timing.prescan` 样本按 `-Cov(F,B)/Var(B)` 拟合：主线程 `-0.749`、进程总 `+0.458`。两个斜率符号相反，是主线程阻塞后后台线程接手共享页的直接证据 |
| 三进程差分 | `timing.delta` 在同一轮里交错采样 `:probe`、`:iso`、`:az_iso` 各三轮，取 `L` 中位数并给出 `probe − az_iso`。两台上该差值都落在 450–497 页，`az_iso` 自己也付掉大部分 loader 代价，因此只作结构观测 |

空转必须跨过多个 tick：调度器在调度点上才把当前片折进计数，短于一个 tick 的空转读出来是零增量。`selftest.birth` 起初正是因此误报，短循环改成 30 ms 墙钟后通过。

早期采样点的读数在本机两个状态下低端重叠，因此只作观测面。同一构建的四轮对照：关闭态 `timing.prescan` 为 1437–1556 页 / 25–40 次被调度 / 22–36 次自愿切换，开启态为 1488–1520 页 / 36–71 次 / 34–62 次；开启态的最低一轮（36 次 / 34 次）落在关闭态最高一轮（40 次 / 36 次）之内。提前采样的收益是把本应用自己的载入代价摘出去，代价是这一步仍带着类加载器创建与清单解析，绝对量并没有降到「接近裸 fork」的量级。

门的选取来自实测，本机四个构建状态共四十余轮样本：

| 状态 | 缺页 | 唤醒 | 阻塞 | 比值‰ |
| :--- | :--- | :--- | :--- | :--- |
| 关（早期构建） | 1684–1715 | 32–50 | 29–46 | 3614–3692 |
| 关（重装后构建） | 1789–1882 | 30–49 | 29–45 | 3844–4056 |
| 开（早期构建） | 1753–1959 | 43–62 | 40–61 | 3787–4194 |
| 开（本机构建） | 1760–1805 | 44–60 | 42–56 | 3799–3915 |

四个带彼此重叠，缺页与比值都不能单独决定。重装一次同一个包，关闭态缺页从 1684–1715 页抬到 1789–1882 页，比值从 3614–3692‰ 抬到 3844–4056‰，两端全部落进开启态的带内；把比值当独立见证时，本机在关闭态上直接误报过 40 分。挡住抬升那一段的是唤醒次数与阻塞次数：越过缺页门的关闭态样本只被调度进来 30–49 次、阻塞 29–45 次，而开启态本机构建是 44–60 次唤醒与 42–56 次阻塞。当时 1900 页以上的缺页只在多模块配置下出现过（2090–2135 页），因此那一段单独计分，其余样本要三个统计量同时越过才算。

单模块配置在本机构建上的余量很薄：开启态 1760–1805 页、44–60 次唤醒，关闭态 1682–1698 页、35–49 次唤醒，只有阻塞次数（42–56 对 34–45）稳在高侧。因此本机构建下有的开启态轮次落在 `WEAK`（10 分，`HINTS_ONLY`），有的落在 `STRONG`（40 分），关闭态全部 0 分。当时的 1900 页单路门保住的是多模块那一档的检出，不追求单模块每一轮都满分；当前门与跨设备验证见「跨设备阈值与验证」。

**对照实验**：同一台设备，`znctl disable-zygisk true` 与 `false` 各切换后重启，每次开机连续 `am force-stop` 加 `am start` 采样。A 为 loader 在 zygote 内（`inject_state:1`、`zygote_states:2`），B 为关闭态（`inject_state:5`、`zygote_states:0`）。共两个开机世代，A 侧 7 轮、B 侧 5 轮，两边各含一轮开机后首次冷启动。

| 状态 | 本线程缺页 | 被调度进来的次数 | 阻塞次数 | 判定 |
| :--- | :--- | :--- | :--- | :--- |
| A（7 轮） | 1797–2083 | 53–111 | 52–82 | 7/7 `STRONG`，`self_score=40` |
| B（5 轮） | 1676–1711 | 35–109 | 33–41 | 5/5 `CLEAN`，`self_score=0` |

两组缺页区间不重叠，间隔 86 页；阻塞次数间隔 11 次。被调度次数两组重叠，只做旁证。首启那两轮最能说明分离点：A 侧首启 111 次唤醒 / 1839 页 / 82 次阻塞，B 侧首启 84 次唤醒 / 1676 页 / 39 次阻塞，唤醒次数只差 27 次而缺页与阻塞各自差出一个量级。

本轮追加的对照（同一台 CPH2449，`znctl disable-zygisk true` 与 `false` 各切换后重启，每轮 `am force-stop` 加 `am start`）：

| 状态 | 本线程缺页 | 被调度进来的次数 | 判定 |
| :--- | :--- | :--- | :--- |
| A（3 轮，`inject_state:1`） | 2090–2135 | 59–70 | 3/3 `STRONG`，`self_score=40` |
| B（3 轮，`inject_state:5`） | 1693–1708 | 36–51 | 3/3 `CLEAN`，`self_score=0` |

A 侧阻塞次数 58–66 次。复原后再测一轮（开机后首次启动）得 1810 页 / 112 次唤醒 / 71 次阻塞，仍判 `STRONG`。缺页两组不重叠，间隔 382 页；本轮注入态整体比上一世代高约 70 页，门的余量主要来自 B 侧上沿（1748 页）与 1770 页之间的距离。

同机构建换成带早期采样点的版本后重测（各 4 轮，两边都含一轮开机后首次冷启动）：

| 状态 | 本线程缺页 | 被调度进来 | 阻塞 | 早期采样（页 / 被调度 / 自愿切换） | 判定 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| A（4 轮，`inject_state:1`） | 1769–1794 | 45–87 | 43–73 | 1488–1520 / 36–71 / 34–62 | 3 轮 `STRONG`（`self_score=40`，`SUSPICIOUS`）、1 轮 `WEAK`（10 分） |
| B（4 轮，`inject_state:5`） | 1727–1859 | 35–51 | 22–41 | 1437–1556 / 25–40 / 22–36 | 4/4 `CLEAN`，`self_score=0` |

这一构建上缺页计数反了向：关闭态读到 1727–1859 页，开启态 1769–1794 页，两侧互相包含。判定实际由两个调度计数承担，缺页地板 1755 只起守门作用——开机后首次冷启动那轮关闭态缺页 1727、被调度 51 次，正是被这道地板挡下的。

门从 52 / 48 收到 44 / 40 后重测（同一构建，每侧各含一轮开机后首次冷启动）：

| 状态 | 本线程缺页 | 被调度进来 | 阻塞 | 判定 |
| :--- | :--- | :--- | :--- | :--- |
| A（4 轮，`inject_state:1`） | 1782–1924 | 48–70 | 43–68 | 4/4 `STRONG`，`self_score=40` |
| B（6 轮，`inject_state:5`） | 1715–1780 | 32–57 | 30–54 | 6/6 `CLEAN`，`self_score=0` |

两个调度量在两组之间互相穿插。关闭态首启那轮读到 1726 页 / 57 次被调度 / 54 次阻塞，两个调度量都高于开启态最低一轮的 48 次 / 43 次，只有缺页 29 页之差把它挡在门外。这一轮就是 `timing.margin` 要报出来的情形：判定为 `CLEAN` 只说明这一轮没有越线，不说明这一轮干净。

模拟器对照（`emulator-5554`，Android 17 / x86_64，KernelSU，Zygisk Next 1.5.3，作用域内有 `zygisk_lsposed`、`zygisk-sui`、`zygisk_fusehide`，检测器本身不在任何模块的作用域内）：

| 状态 | 本线程缺页 | 被调度进来的次数 | 阻塞次数 | 判定 |
| :--- | :--- | :--- | :--- | :--- |
| A（4 轮，`inject_state:1`） | 1939–1965 | 47–93 | 18–39 | 4/4 `STRONG`，`self_score=40` |
| B（5 轮，`inject_state:5`） | 1732–1759 | 24–53 | 14–45 | 5/5 `CLEAN`，`self_score=0` |

x86_64 上一条干净的 `exec` 只付 436–449 页，而 zygote fork 出来的应用进程付 1732 页以上，基数比 arm64 高一个量级；loader 在作用域外仍然多付 180 到 230 页，两组不重叠。这一侧的被调度次数比 arm64 更不稳（干净态 24–53 对注入态 47–93），因此判定改成缺页单路即可成立。

代价量级：loader 在每个作用域外的子进程里多约 100 到 300 页缺页与 10 到 40 次阻塞唤醒；缺页数随开机世代整体漂移约 250 页，因此页阈值按世代下沿取。同一线程的 cpu 时间、其它线程的 cpu 时间、进程年龄在两组之间完全重叠，均不计分。

测量过但不作判据的读数：`/proc/self/io` 的 `rchar` 与 `syscr` 在 `untrusted_app` 域下被 SELinux 拒绝（`EACCES`），`/proc/uptime` 同样被拒，年龄改用 `CLOCK_BOOTTIME` 后才可用；`VmPTE` 在 A 侧 1036–1048 KiB、B 侧 1020–1068 KiB，两组重叠且单侧波动达 48 KiB；`VmHWM` 只比当前 `VmRSS` 高 24 KiB，说明载荷的匿名页在 `munmap` 之后没有留下峰值。

上限：这些读数统计的是「本进程在载入本库之前做过多少事」，分不清 loader 与平台自身的启动逻辑，因此判 `STRONG` 而不判 `DECISIVE`；页阈值跨机型不可移植，换机型需要重测空带。


## 判据取舍

以下路径看起来可用，实现或测量后改成了其它形式：

- **全量 fd 的 `mnt_id` 统计**：由 zygote 在进入应用命名空间之前打开的描述符，其 `mnt_id` 属于父命名空间，全量统计会把常规形态读成缺失。现只校验本进程新开的路径描述符。
- **`mountinfo` 与 `mounts` 的耗时比值**：`mountinfo` 每条记录的解码量本来就高于 `mounts`，比值缺少跨机型可比基线。现只输出测量值，不计分。
- **另起子进程当计时参照**：从本进程 `fork` 出的子进程继承同一套映射与 hook，用它给本进程的系统调用计时，两者差不出东西。改为读内核在 fork 时就已清零的计数，即 `timing.birth`。
- **单路阈值与三路取或**：出生时钟的读数各自都会随开机世代漂移，任一路单独设阈值都会既漏检又误报；三路取或又会被开机后首次启动推高的唤醒次数带偏，那一轮干净样本的唤醒次数是 84 与 109，比注入态的多数轮次还高。现以缺页数守门，其上由被调度次数与阻塞次数两项同时确认。
- **把缺页与调度当独立见证**：本机二十轮样本里两者强负相关——缺页高的一轮往往被调度得少，被调度得多的一轮缺页反而低。关闭态既有 1859 页 / 41 次 / 34 次的样本，也有 1726 页 / 57 次 / 54 次的样本，后者两个调度量都高过开启态最低一轮。任一项单独作门都会被另一项的抖动带过线，因此门取三量合取；缺页已越过 1691 页且被调度次数已越过 44 次时，另出一条 `timing.margin` 声明这一轮落在门内外读不出差别。
- **早期采样点当判据**：`instantiateClassLoader` 处的读数把本应用自己的载入代价摘了出去，但最低的一轮开启态样本（36 次被调度 / 34 次自愿切换）仍落在关闭态最高样本（40 次 / 36 次）之内，做成阈值就会在关闭态上误报。现只报 `timing.prescan`，用来证明代价发生在探测库载入之前，不参与评分。
- **缺页数除以对照 exec 缺页作门**：比值在本机重装前是干净的分离量，关闭态 3614–3692‰、开启态 3787–4187‰；重装后关闭态升到 3847–4002‰，与开启态重叠。比值因此只作确认项，且只在唤醒地板已经越过时才有意义。
- **单见证判据**：早期版本「缺页门 + 唤醒或阻塞任一」。模块集收缩到一个之后，一轮开启态样本以 1776 页 / 46 次唤醒 / 41 次阻塞落空，另一轮以 1768 页 / 43 次唤醒 / 39 次阻塞停住。现改为缺页门、唤醒地板、阻塞或比值三项合取。
- **`/proc/self/io` 与 `VmPTE`**：前者在 `untrusted_app` 域下被 SELinux 拒绝，`/proc/uptime` 同样被拒；后者两组重叠且单侧波动达 48 KiB。现只把可读的部分留在 `timing.birthcpu` 明细里，不参与判定。
- **loader 实例计数**：多个 `PathClassLoader` 实例属常规形态。现按 loader 类型判定，`PathClassLoader`、`DelegateLastClassLoader`、`BootClassLoader` 视为基线。
- **dex 扫描自检**：自检种入的页会被同进程的扫描命中，报出并不存在的镜像。现把自检放进子进程。
- **堆内类名统计**：数组类名与 `Proxy` 生成名会被判为不可解析。现剥离数组后缀、排除代理名。
- **描述符 readlink 失败**：与应用自身线程关闭描述符存在竞态，失败不代表描述符被隐藏。现对每个失败项补 `fstat` 复核，仍存活才计分。
- **栈尾掩码 lane**：`[stack]` 尾部的掩码序列在普通栈帧里并不罕见。现要求同一窗口内出现 java 描述符才计 `STRONG`。
- **令牌表遍历**：数组需要 `NULL` 结束符才能安全计数，缺结束符会让遍历越过数组并命中文档外内存。
- **同一 `.so` 的多段映射**：一个共享库在进程内有多个可执行段，逐段计分会让单次命中重复加权。`lsposed.maps` 按路径去重，`zygisk.vmap` 与 `maps.solist` 跳过模块树路径，`module.form` 按判据归并。
- **配置目录按存在计分**：`/data/system/<name>zygisk` 只由对应实现创建，app 在自身 uid 下能 stat 到它，就说明该实现在这台设备上落过配置，因此按存在记 `STRONG`。模块停用后目录仍在（emulator 实测 `dir=1 mode=0550`）也照样计分，这一形态本身就是实现落地的证据。
- **跨对象的重叠映射**：`/libc.so` 报出的差异页落在与段地址重叠的另一处映射上，实测该页与本机文件逐字节相同。现只比对与对象同 inode 的映射，重叠但属于别的文件的映射被跳过。
- **单次读到的差异**：地址空间在读取期间会被重映射，一次读到的差异不代表文件被改写。现要求内存与文件各重读一次并复现同一个字节，否则计入「瞬态」并在明细里说明。
- **桥接环境下的 guest 文本比对**：native bridge 为 guest 库准备自己的镜像，页 0 放代码而不是 ELF 头，逐字节比对本该报差异。判定条件取 ABI 目录（`/lib64/arm64/`、`/bin/arm64/` 等）加桥接存在两项同时成立，原生设备上桥接条件为假，比对路径不变。

- **只打包一个 ABI 的检测器**：检测器原先只打包 arm64-v8a，在 x86_64 模拟器上由 native bridge 翻译执行，于是 `timing.birth` 被桥接门控关掉，进程里也从来没有 zygisk 载荷。现同时编 arm64-v8a 与 x86_64，模拟器上以 x86_64 原生进程运行，判据恢复可测。
- **内核命名的共享匿名段**：`[anon_shmem:dalvik-zygote-jit-code-cache]` 带内核给的名字，每个应用都有，原判据按 `[anon` 前缀把它当成无标签匿名可执行段，在 x86_64 上稳定产生 20 分。现按 `[anon_shmem:` 前缀排除。
- **把数据段的私有脏页当作改写**：`page.cow` 起初对核心库所有非可写段计分，模拟器上 `/vendor/lib64/libc++.so` 的 `r--p` 段稳定报 32 KiB 私有脏页。那是本进程 `dlopen` 时链接器写 RELRO 的正常代价，与注入无关。现只取带执行位的段：RELRO 从不出现在可执行段里，而改写指令字节必须落在可执行页上，两者不重叠。
- **`mincore` 与 `smaps` 的交叉校验**：`mincore` 对文件页回答的是「该页在 page cache 里」，`smaps` 的 `Rss` 回答的是「该页在本进程页表里」，两者本来不是同一件事，逐段比较在真机上一次报出 13 个假差异。现只保留单向不变式：刚执行过的页必须存在。
- **挂载拓扑编号断层**：`mount.peergap` 统计挂载 id 与 peer group id 的缺号。真机同一个 boot 的连续三次启动分别读到大 max 29413、29413、18322，缺号数 0 到 3383 不等，说明读到的是每个进程命名空间被创建时的编号切片，不是注入留下的断层。该通道已移除。
- **同核归一化时序比率**：`timing.ratio` 把线程绑到单核，用 `syscall(SYS_getpid)` 作基准，取 9 轮 2000 次调用的中位数比值。真机上 ZN 开启侧 `R(stat)` 为 590% 与 602%，关闭侧同一 boot 内两轮为 569% 与 441%，相邻两轮就差 128 个百分点，跨 boot 又在 451–602% 之间跳动；效应小于噪声。该通道已移除。
- **`r--p` 段的私有脏页**：`page.cow` 只取带执行位的段，`page.relro` 补上 zygote 预加载库的 `r--p` 段。起初把所有非可写段一起算，模拟器上 `/vendor/lib64/libc++.so` 的 `r--p` 段稳定报 32 KiB，那是本进程 `dlopen` 时链接器写 RELRO 的代价；`page.relro` 因此只认 `libc`、`libart`、`libandroid_runtime`、`libnativehelper`、`libbinder`、`linker64` 这六个在 fork 之前就完成重定位的库。
- **RELRO 通道实测阴性**：`selftest.relro` 种入一块本进程写过的只读页，计数能读到 4 KiB 以上、释放后回到 0，说明探针有效；同一探针在 ZN 开启与关闭两侧都读到 12 段、0 KiB。ZN 在作用域外没有回写任何 PLT/GOT，这条通道在当前实现上没有信号。
- **`/proc/self/io`**：Android 16 的 `untrusted_app` 域下 `open` 直接 `EACCES`，`timing.birthio` 只报 `blocked`。Binder 流量走 `ioctl`，本就不计入 `syscr`/`syscw`，这条读数在可用设备上也只能覆盖读写型加载器。
- **把 app_zygote 的出生读数做成判据**：读数随安装态漂移，关闭态 1017–1151 页、开启态 1090–1225 页，两个带互相包含。现降为 `INFO`，只作为「探针能进 zygote 作用域」的证据。
- **`maps.inode` 的 inode 解析**：`/proc/self/maps` 的 inode 字段是十进制，早期版本按 `%lx` 读取，`3493866` 被读成 `55130214`，凡进入非 allowlist 路径比对的映射都必然与 `stat` 不符，`89b9ac28` 上一轮报出 3 条 `STRONG`。现按 `%lu` 解析；真机与模拟器上逐条比对文件映射（40 条与 38 条），十进制解析全部等于 `st_ino`，十六进制全部不等。
- **堆内类名只按应用 loader 判定**：平台预载的 OEM jar 不在应用 loader 链上，其类常驻堆内而按名解析失败，`89b9ac28` 上 `com.qti.tcmclient.DpmTcmClient` 与其 `TcmReceiver` 被判成外部载荷，单条 `DECISIVE` 把没有注入的进程推成 `HIGH_RISK`。现对预载包前缀只计条目并在明细里列出，其余不可解析名字仍记 `DECISIVE`。

## app_zygote

包里声明了 `android:zygotePreloadName` 与一个 `isolatedProcess` + `useAppZygote` 服务，于是每次检测都会让系统为这个包先 fork 一个专属的 `app_zygote`，`doPreload` 在这个进程里跑同一套 native 探针。

| 项 | 内容 |
| :--- | :--- |
| 触发 | `bindService` 到 `IsoService`，系统先 `nativeForkAppZygote` 再 `AppZygoteInit` 调用 `ZygotePreload.doPreload` |
| 采样点 | `doPreload` 内的 `nativeRun`，此时进程只有主线程，ActivityThread 与 `bindApplication` 都未执行 |
| 回传 | `app_zygote` 看不到本包的数据目录（该目录挂在应用的挂载命名空间里），改名换路径都写不进去；由它 fork 出的隔离服务继承报告所在的匿名内存，再用一次原始 binder 事务把字符串交回应用进程，应用写 `appzygote.txt` |
| 单线程约束 | `Runtime::PreZygoteFork` 要求线程表只剩主线程，多一条 ART 线程就 `CHECK` 失败、隔离服务永远起不来。`MainActivity` 的静态块因此在 zygote 角色下不启动监控线程，`RzApp` 也不做早期快照 |
| 判据 | `timing.appzygote` 只报读数。CPH2449 与 emulator-5554 合起来：关闭态 1041–1108 页、开启态 1137–1302 页，本轮样本两侧不重叠；旧构建曾出现关闭 1017–1151、开启 1090–1225 的重叠。读数依赖 `app_zygote` 首次 fork 的时机，仍不计分 |

这条通道的价值不在计分而在观测面：它把探针放进了 ZN 作用域内的进程，进程里只有 runtime 与这个 hook。本机两种状态下 `module.anon`、`maps.coverage`、`zygisk.env` 读数一致，说明 ZN 在 `app_zygote` 里同样做完整清理，没有留下进程内信号。

同一套清单还声明了 `:probe`（主 zygote 的普通子进程）与 `:iso`（主 zygote 的隔离 uid 子进程），三者各三轮交错采样后由 `timing.delta` 给出 `probe − az_iso`。两台设备上这一差值在开关两侧都落在 450–497 页：`app_zygote` 自己也是从主 zygote fork 出来的，经过同一个 per-child 钩子，开启态要多付约 100–200 页，并没有成为零代价对照。因此 `timing.delta` 只作结构观测，不参与评分。

## 观测边界

应用上下文能读到的注入证据集中在自己身上：`/proc/self/*`、自身内存、自身描述符与自身的 Java 运行时。模块树内的可执行映射（`module.form`）落在这一面内，作用面等于模块的注入作用域，落在作用域外的进程没有对应的进程内信号。Java 侧与内存侧把证据转移到堆、匿名内存与文本段，`java.heap`、`dex.memory`、`mem.text` 系列因此在作用域外仍然有效。

`timing.birth` 是唯一在作用域外仍然有效的进程内判据：它读的不是映射、不是指针、不是字符串，而是本进程在载入检测库之前花掉的代价。模块把载荷完整清理掉，代价仍然付过。它的边界同样明确：这个代价里也包含本应用自己的 dex 与镜像页，构建一变基线就跟着动，因此判据只在缺页越过 1785 页、或三个调度统计量同时越过时成立；`timing.projection` 再用同机 `exec` 对照把跨设备基线归一化，门为 4110‰。

页表与运行时表这一组（`page.cow`、`page.mincore`、`page.tlskey`、`jni.table`）的作用面相反：它们要求载荷**已经进到本进程里**。真机上 ZN 开启与关闭两侧读数逐字相同——12 段可执行核心库零私有脏页、11 个刚调用过的函数全部驻留、24 个 `pthread_key` 从同一编号连续分配、32 个 JNI 入口全部落在 runtime 镜像内。作用域外的进程里这些量本来就该是空的，所以它们在 ZN 两侧不产生差别，但也不需要任何基线：一旦有人改过代码字节、换过 JNI 入口或分发过 TLS 键，对应判据直接点亮。

载荷是否留在进程里由模块作用域决定。Zygisk Next 在 zygote 中装载载荷后，对每个子进程判断它是否落在某个模块的作用域内，落在作用域外就把载荷完整 unmap，进程里一条相关映射都不剩。实测 `emulator-5554` 上 zygote 里有 `libzygisk.so`、`zygisk-sui`、`zygisk_lsposed`、`zygisk_fusehide` 的载荷，而检测器进程 `grep -c zygisk` 为 0；`zygisk-sui` 用 `system_ui`、`settings` 两个名单文件限定注入对象，检测器不在名单内。这种情形下进程内信号不存在，判定只能落到 `timing.birth` 的代价读数上。

跨进程与内核侧的通道取决于设备的 SELinux 策略与模块能力位。常见形态是 `/proc` 目录只暴露自身、套接字表与套接字诊断通道被拒绝、init 视图不可读、系统属性未被改写、root 二进制路径不可 stat，`hide` 类能力的作用面正落在这些接口上。`global` 与 `kernel` 系列在这些设备上停在 `INFO`，报告的 `blocked=` 计数记录被拒绝的观测项数，六项自检保证判据失效与未命中在报告里可区分。

`dex.memory` 依赖 dex 头部完整。注入器把内存映射 relabel 并抹掉魔数后，魔数扫描失效，此时判定要落到 Java 侧。

进程由 native bridge 执行 guest 指令时，`timing.birth` 与 `mem.text` 系列降为只报读数，这两组读数与原生进程不可比。检出能力由映射、描述符、堆、smaps 与 Java 侧承担；原生设备上这两条判据的行为与阈值不变。

堆转储判据的代价：`Debug.dumpHprofData` 需写盘与堆同量级的文件，扫描完成后删除；`am dumpheap` 对非 debuggable 应用被拒绝，应用内自转储不受此限；`/proc/self/mem` 对应用返回 EACCES，堆读取只能经由自转储。

两项判据依赖本机符号与调试信息，缺失时输出 `INFO` 说明原因、不计分：`mem.relink` 依赖 `DT_DEBUG`，Bionic 在没有调试器时不写该指针；`zygisk.heap` 依赖 `mallinfo2`，部分 libc 只导出已废弃的 `mallinfo`。

对未被注入的应用，本地自检给出的结论是未发现。设备侧能给出的最强结论止于本进程未见注入痕迹，放行决策需要落到硬件密钥认证、服务端行为模型与设备指纹绑定上。

未移植的判据与方法：`soinfo` 块分配器步长分析（holes 与 reclaimed blocks 对应）、`atexit` 表与 `pthread` 键表的整表遍历、RELRO 备份映射检测、ART `ClassLoader` 双向链表遍历、`ptrace_io` 的 `crash_dump` 协调协议、`system_copy` 与外部 ELF 完整性比对。这些依赖私有结构与跨进程权限，本 demo 的观测点停在应用自身可读的内核接口上。

`page.artmethod` 的边界在 app 域：CPH2449 上能按名拿到 `com.android.internal.os.Zygote` 类对象，但对 `Zygote.main` 与四个 blocked native 方法的 `GetStaticMethodID` 全部返回空。方法指针面因此不可观测，探针保留为哨兵并明确报出原因。

`page.shared`、`page.pte`、`page.got` 与 `inherit.*` 在两台设备的 ON/OFF 对照里全部为阴性：CPH2449 的 1603 段 smaps 逐键零差异，emulator-5554 的 1456 段同样零差异；`page.got` 在两侧都是 0 越界；`page.hotpte` 在 CPH2449 是 7/7 在位、在 emulator-5554 是 6/6 在位；14 个信号 handler 的归属一致。整段 `page.pte` 的缺页数在 CPH2449 关闭态也有 8–10 页冷页，因此只作读数。

