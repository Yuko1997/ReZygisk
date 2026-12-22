# detector_demo

以普通应用进程为观测点的痕迹检测器，用于评估 Zygisk 类模块在应用侧留下的可观测痕迹：ReZygisk 及其内核模块、以 Zygisk 模块形式加载的 LSPosed、向应用进程注入 Java 载荷的注入器。探针全部运行在 `untrusted_app` 上下文，不申请权限，不访问需要 root 的接口；构建与结果回收走 adb。

同一份源码可产出多个包名的 APK，便于把「被注入」与「未被注入」放在同一台设备上对照。两个包的 native 代码与 Activity 类名相同，只有包名与 uid 不同，读数差异因此可归因于注入状态。

## 构建与运行

依赖 Android SDK（build-tools、platform android-36、NDK 28.2）与 JDK 17。脚本从 `ANDROID_HOME`、`JAVA_HOME` 取工具路径，未设置时回落到默认安装位置。native 同时编 arm64-v8a 与 x86_64，物理机按 arm64 运行，x86_64 模拟器按原生进程运行。

```powershell
.\tools\detector_demo\build.ps1
.\tools\detector_demo\build.ps1 -PkgName dev.rz.control -ApkName rzcontrol.apk

adb install -r --no-incremental .\tools\detector_demo\out\rzdetector.apk
adb shell am force-stop dev.rz.detector
adb shell am start -n dev.rz.detector/dev.rz.detector.MainActivity

adb shell cat /sdcard/Android/data/dev.rz.detector/files/report.txt
```

启动前必须 `am force-stop`：注入发生在 zygote fork 之后，复用旧进程会把上一轮的映射与堆状态带进新一轮读数。报告同时以 `RZDET` 为 tag 输出到 logcat；`report-quick.txt` 是快速阶段结果，`java-early.txt`、`appzygote.txt` 与 `lab-*.txt` 是各探针的原始落盘。

包名通过 `aapt2 --rename-manifest-package` 改写，源码目录不变；Java 源码含中文，构建脚本以 `-encoding UTF-8` 调用 `javac`。

## 结构

| 文件 | 作用 |
| :--- | :--- |
| `AndroidManifest.xml` | 单 Activity，无权限声明，minSdk 29；`appComponentFactory`、`zygotePreloadName` 与三个采样服务在此声明 |
| `build.ps1` | 无 Gradle 构建：NDK clang 编 native、`javac` 加 `d8` 打包 dex、`aapt2` 链接清单、`zipalign` 与 `apksigner` 签名 |
| `RzFactory.java` | `instantiateClassLoader` 是应用能执行代码的最早位置，在此读 `schedstat`、按线程与按进程的 `stat`、`status`、`smaps_rollup` 与 fd 拓扑，报为 `timing.prescan`、`timing.faults` 与 `inherit.*` |
| `RzApp.java`、`JavaProbes.java` | 加载 native 库、启动监控线程，清点类加载器、线程栈帧、线程本地值、Application 回调、dex 元素与堆内类名 |
| `RzPreload.java`、`IsoService.java` | `app_zygote` 侧入口：`doPreload` 内跑同一套探针，由它 fork 的隔离服务用一次原始 binder 事务把报告交回应用进程 |
| `RoleSamples.java` 与四个服务类 | `:probe`、`:iso`、`:az_iso` 三种角色各三轮交错采样，给出 `timing.delta` |
| `MainActivity.java` | 代码构建界面，分两段触发检测，落盘并渲染判据明细 |
| `main.c`、`probes.h`、`util.c` | `JNI_OnLoad` 注册、自检、评分与报告输出；`util.c` 提供 `/proc` 解析、maps 快照、计时原语与 native bridge 识别 |
| `probe_*.c` | 按家族划分的探针：kernel、unix、self、maps、module、mount、handshake、timing、birth、dexscan、global、zygote、zygisk、lsposed、memory、page、jni、static |

## 判定语义

等级：`DECISIVE` 100、`STRONG` 40、`WEAK` 10、`INFO` 0。阈值：`>=100` 判 `HIGH_RISK`，`>=40` 判 `SUSPICIOUS`，`>=10` 判 `HINTS_ONLY`，其余 `CLEAN`。

报告首行给出注入形态与各家族计数，第二行给出 `self_score` 与 `global_score`，第三行给出条目数与被拒绝的观测项数，此后每条判据一行，格式为 `[等级] 判据名: 明细`。

| `scope` | 判定条件 |
| :--- | :--- |
| `INJECTED_NATIVE` | `maps` 中出现模块树内的可执行映射（`module_hits>0`）或无路径无标签的可执行映射（`module_anon>0`） |
| `INJECTED_JAVA` | 命中 `java.memdex`、`java.payload` 或 `java.heap` |
| `INJECTED_DEX` | 只在匿名内存中命中 dex 镜像 |
| `OUT_OF_SCOPE` | 以上均未命中 |

`self_*` 在进程被注入时才有判别力，`global_*` 面向未被注入的进程，两者分开统计，避免注入态的高分掩盖全局通道的失效。`module_hits`、`module_anon`、`zygote_hits`、`zygisk_hits`、`lsposed_hits`、`memory_hits` 只统计命中数目，评分仍由条目等级累加。

`scope` 只由四条进程内证据决定：`module_hits`、`module_anon`、`java_injected`、`dex_in_memory`。另有三条通道参与评分而不改变 `scope`：`mount.datadir`（`DECISIVE`）、`mount.kernel`（`STRONG`）、`global.zygote`（`DECISIVE`）。

自检有六项：种入 `memfd` 可执行映射验证 maps 与 solist 判定、种入含 ELF 魔数的匿名映射验证 `module.anon`、种入含 `zn_alloc_lob` 的映像验证 `zygisk.image`、子进程内种入 dex 头验证扫描器、用八条路径验证模块树谓词、按墙钟空转 30 ms 验证出生计数。通过记 `INFO`，失败记 `STRONG`，探针失效与未命中因此在报告里可区分。

## 判据清单

等级列给出该判据可触发的最高等级，低等级分支与纯读数项在各节末尾说明。

### 注入形态与映射

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `module.form` | DECISIVE | `/data/adb`、`/debug_ramdisk`、`/sbin/.magisk` 下的可执行映射，给出条数、首个路径、inode、大小与实现名归属；覆盖 Magisk、KernelSU、APatch 及其模块目录下的各类实现 |
| `module.anon` | DECISIVE | 无路径无标签的可执行映射；首字节为 ELF 魔数记 `DECISIVE`，其余记 `STRONG` |
| `zygisk.image` | DECISIVE | 匿名窗口内容含 `zn_alloc_lob`、`zygisk_entry`、`libzygisk.so` 等 loader 身份串，单轮预算 8 MiB |
| `module.residue` | STRONG | 无路径且不可执行的映射以 ELF 头起始，说明只清理了文本段 |
| `maps.ghost` | DECISIVE | 可执行映射指向不存在的文件 |
| `maps.solist`、`maps.inode`、`maps.rwx`、`maps.tmpdeleted` | STRONG | 映射不在 `dl_iterate_phdr` 名单、inode 与文件不符、可写可执行、指向已删除的非 JIT 文件 |
| `lsposed.maps`、`zygisk.vmap` | STRONG | 映射名带框架或 loader 令牌；同一 `.so` 的多段映射按路径去重 |
| `maps.anon`、`maps.deleted`、`maps.coverage` | WEAK / INFO | 64 KiB 以上匿名可执行段、已删除 JIT 与 dalvik 映射、整体覆盖读数 |

`module.form` 的作用面等于模块的注入作用域，落在作用域外的进程为零。`module.anon` 与 `zygisk.image` 覆盖把路径与映射名一起藏掉的实现：布局由 zygote 在 fork 前建立，随 fork 进入作用域内的子进程。

### 进程、内核与挂载

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `kernel.modules`、`kernel.kallsyms`、`kernel.sysfs`、`kernel.dmesglog` | DECISIVE | 内核符号、`/sys/module` 条目与内核环形缓冲中出现 ReZygisk 符号 |
| `unix.table` | DECISIVE | `/proc/net/unix` 中出现暴露 root 管理器目录的套接字 |
| `self.environ`、`self.fd` | DECISIVE | environ 出现 `RZ_CTL_FD`、描述符指向 root 管理器树 |
| `self.tracerpid`、`self.seccomp`、`self.tasks` | STRONG | 无调试器时 `TracerPid` 非 0、seccomp 层数大于 1、线程名带 loader |
| `mount.datadir` | DECISIVE | 命名空间内出现 root 管理器目录挂载 |
| `mount.kernel`、`mount.cross`、`mount.magic`、`mount.fdinfo`、`mount.stats` | STRONG | 挂载 source 带 KSU/APatch 字符串、两套挂载表不一致、statfs 类型不符、描述符 `mnt_id` 越界、`mountstats` 可读 |
| `ctl.prctl`、`ctl.socket` | DECISIVE | `prctl` 握手被应答、能连上控制套接字 |
| `ctl.stat`、`ctl.uid` | STRONG / INFO | `/data/adb` 下路径 stat 成功；`getpriority` 的 UID 可见性 |
| `zygote.stack`、`zygote.cmdline`、`zygote.fdtrap`、`zygote.tracer`、`zygote.selinux` | STRONG | `[stack]` 尾部的定位器 lane、`cmdline` 带模块路径、陷阱描述符跨 fork 丢失、`TracerPid` 非 0、SELinux 域异常 |
| `zygisk.env`、`zygisk.tmp`、`zygisk.solist`、`zygisk.linker`、`zygisk.thread`、`zygisk.fd`、`zygisk.smaps` | STRONG | `/data/system/*zygisk` 工作目录、`TMP_PATH`、solist 多出对象、入口归属越界、线程名、描述符目标、可执行系统映射脏页超过 8 KiB |
| `lsposed.fd`、`lsposed.unix`、`lsposed.heap`、`lsposed.classes`、`lsposed.bridge`、`lsposed.chain`、`lsposed.handler`、`lsposed.stack` | STRONG | 描述符、套接字、dalvik 空间、loader 链、默认异常处理器与线程栈帧里的框架痕迹 |
| `global.pids`、`global.zygote`、`global.sockdiag`、`global.socketdir`、`global.abstract` | DECISIVE | `/proc/<pid>/stat` 暴露的进程名、zygote 的 `maps`、`NETLINK_SOCK_DIAG`、`/dev/socket` 条目与可连接的抽象套接字 |
| `global.initview`、`global.props`、`global.rootfiles` | STRONG | init 视图可读、系统属性偏离基线、root 二进制路径可 stat |

`global` 与 `kernel` 系列的可读性由设备的 SELinux 策略决定，常见形态是被拒绝后停在 `INFO`，报告的 `blocked=` 计数记录被拒绝的观测项数。

### 内存与页表

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `mem.maps`、`mem.vdso`、`mem.signal`、`mem.hook`、`mem.jump` | STRONG | RWX 或超阈值匿名可执行段、`[vdso]` 异常、信号处理器落在无属主映射、libc 与 libdl 入口归属越界、arm64 间接分支落入匿名可执行内存 |
| `mem.text`、`mem.textlibc`、`mem.textart` | STRONG | 同一 inode 的可执行映射与文件逐块比对，同一字节两次读回都不同才计分；`/libart.so` 只在深度阶段比对 |
| `page.cow` | STRONG | 核心库可执行段 `Private_Dirty` 超过 4 KiB |
| `page.relro` | STRONG | 六个 zygote 预加载库的 `r--p` 段私有脏页超过 4 KiB |
| `page.shared` | STRONG | `/system`、`/apex`、`/vendor` 下可执行段的 `Shared_Dirty` 超过 4 KiB，即 fork 之前有人写过这段代码 |
| `page.mincore`、`page.hotpte` | STRONG / WEAK | 刚调用过的 libc 函数与 fork/specialize 热路径页在 `mincore` 或首次读取时缺页 |
| `page.got` | STRONG | `DT_JMPREL` 与 `DT_RELA` 槽位指向可执行映射之外 |
| `jni.table` | STRONG | `JNIEnv` 函数表 32 个入口有任何一个落在 runtime 镜像之外 |
| `inherit.signals` | STRONG | 1–64 号信号的 handler 落在任何映射之外 |
| `page.pte`、`page.artmethod`、`page.tlskey`、`inherit.status`、`inherit.fds` | INFO | 整段可执行页缺页读数、ArtMethod 指针、`pthread_key` 位图、首个 Java 入口的信号与描述符快照 |

这一组购买的是一种无法在用户态回滚的内核记账：写出站时内核把页记为私有脏页，恢复字节不会把计数改回去；`page.shared` 走 fork 前一侧，同样无法回抹。`page.mincore` 与 `page.hotpte` 走反方向，函数刚返回而页不在内存，说明页表与刚执行的代码对不上。

页表组要求载荷已经进到本进程里，作用域外的进程里这些量本来就该是空的。真机 ON/OFF 两侧读数逐字相同：12 段可执行核心库零私有脏页、11 个刚调用过的函数全部驻留、32 个 JNI 入口全部落在 runtime 镜像内。

### dex 与 Java

| 判据 | 等级 | 观测内容 |
| :--- | :--- | :--- |
| `dex.memory` | DECISIVE | 匿名内存中的完整 dex 镜像，给出地址、`file_size` 与 `class_defs`；单区上限 64 MB，总预算 576 MB |
| `java.memdex`、`java.payload`、`java.heap`、`java.threadlocal` | DECISIVE | dex 元素无对应文件、已知注入器类名可解析、堆内活类名无法经应用 loader 解析、线程本地值来自外部 loader |
| `java.foreign`、`java.threadloaders`、`java.apphooks` | STRONG | 栈帧类名不可解析、线程 context loader 类型异常、Application 回调来自外部 loader |
| `selftest.dex`、`selftest.relro`、`selftest.birth` | STRONG | 自检失败：种入的 dex 头未被命中、写过的只读页读不到私有脏页、空转后计数器不前进 |

`java.heap` 不依赖硬编码类名：应用自转储 `hprof`，解析 `LOAD CLASS` 记录后用应用 loader 逐个解析，失败者即由不可达 loader 定义。平台预载的 OEM jar 类常驻堆内而按名解析失败，对 `com.qti.`、`com.qualcomm.`、`org.codeaurora.`、`com.oplus.`、`com.mediatek.`、`vendor.qti.` 六个前缀只计条目不参与评分。

## 两段式采集

界面创建后立即跑 `stage=quick`，约 3.5 s 后再跑 `stage=full`。分段的依据是耗时分布：匿名内存扫描与 dex 扫描自检要几百毫秒到数秒，堆转储在秒级，其余探针合计不到一秒。

| 阶段 | 追加内容 | 目的 |
| :--- | :--- | :--- |
| `quick` | kernel、unix、self、maps、module、mount、handshake、zygote、zygisk、LSPosed 的映射与描述符扫描、内存文本比对、global、一次 Java 探针 | 在载荷 loader 尚可触达时取到时序判据并给出界面结论 |
| `full` | timing、dexscan、LSPosed 的 dalvik 空间扫描、`/libart.so` 文本比对与 arm64 间接分支扫描 | 补齐大预算扫描 |

分段的核心原因在 Java 载荷的时序：`InMemoryDexClassLoader` 只在注入线程存活期间可从应用侧触达。监控起点在 `Application.attachBaseContext`，采样间隔启动后前 4 s 取 10 ms、之后 60 ms，看到外部 loader 的瞬间把 dex 元素快照成文本。

## 出生时钟

其余各节读的是当前状态，而 loader 的执行窗口在探测代码跑起来之前就已关上。这一节读在窗口内被内核记下、事后无法回写的账：`fork` 把子任务的 `sum_exec_runtime`、`sched_info`、进程级 `rusage` 与上下文切换计数清零，从 fork 到本库载入之间的每一拍都记在这个进程名下，其中包括别的程序插进来的工作。

| 项 | 内容 |
| :--- | :--- |
| 判据 | `timing.birth`：缺页越过 1785 页单独即 `STRONG`；缺页越过 1755 页、被调度进来越过 44 次且阻塞越过 40 次亦 `STRONG` |
| 置信度告警 | 缺页介于 1753 与 1785 页之间、被调度次数已越过 44 次时另出 `timing.margin`，声明这一轮落在门内外读不出差别 |
| 采样点 | `JNI_OnLoad` 第一条语句，早于任何探针与自检；读 `/proc/self/task/<gettid>/schedstat` 与 `stat`，`/proc/self` 指向线程组长，探测线程不是组长时读到的是别人的账 |
| 控制进程 | `fork` 后立刻 `execv` 到 `/system/bin/sh -c "exit 0"`，`wait4` 取 `rusage`，跑三次取中位数；这条路径不经过 zygote，给出本机此刻一条干净启动的价格 |
| 斜线投影 | `timing.projection` 用 `L = F + α/1000 · B` 除以同机 exec 对照的缺页数。α 由关闭态样本拟合：主线程 `-0.749`、进程总 `+0.458`，两个斜率符号相反，是主线程阻塞后后台线程接手共享页的直接证据；门为 4110‰ |
| 三进程差分 | `timing.delta` 在同一轮里交错采样 `:probe`、`:iso`、`:az_iso` 各三轮，逐轮计算 `L` 后取中位数并给出 `probe − az_iso`，只作结构观测 |
| 桥接环境 | 本进程由 native bridge 执行 guest 指令时只输出读数不出判定：桥接把一条 guest 指令展开成多条，原生阈值在这里没有意义 |

同一构建四个状态下四十余轮实测：关闭态缺页 1684–1715、重装后 1789–1882，开启态 1753–1959，四个带互相重叠。重装一次同一个包，关闭态从 1684–1715 抬到 1789–1882，两端全部落进开启态的带内，因此门取三量合取：缺页守门，其上由被调度次数与阻塞次数两项确认。单模块配置的余量很薄，部分开启态轮次落在 `WEAK`，关闭态全部 0 分。跨开机整体漂移约 250 页，页阈值按世代下沿取。

| 设备 | 状态 | 本线程缺页 | 判定 |
| :--- | :--- | :--- | :--- |
| CPH2449 | 开 | 1797–2083 | 7/7 `STRONG` |
| CPH2449 | 关 | 1676–1711 | 5/5 `CLEAN` |
| emulator-5554 | 开 | 1939–1965 | 4/4 `STRONG` |
| emulator-5554 | 关 | 1732–1759 | 5/5 `CLEAN` |

x86_64 上一条干净的 exec 只付 436–449 页，zygote fork 出来的应用进程付 1732 页以上，基数比 arm64 高一个量级；loader 在作用域外仍然多付 180 到 230 页，两组不重叠，因此模拟器侧判定改成缺页单路即可成立。同一线程的 cpu 时间、其它线程的 cpu 时间与进程年龄在两组之间完全重叠，均不计分。

这些读数统计的是「本进程在载入本库之前做过多少事」，分不清 loader 与平台自身的启动逻辑，因此判 `STRONG` 而不判 `DECISIVE`；页阈值跨机型不可移植，换机型需要重测空带。

## 判据取舍

以下路径实现或测量后改成了其它形式：

- **单路阈值**：出生时钟的读数各自随开机世代漂移，任一路单独设阈值都会既漏检又误报；现以缺页守门，其上由被调度次数与阻塞次数同时确认。
- **把缺页与调度当独立见证**：本机样本里两者强负相关，关闭态既有 1859 页 / 41 次的样本，也有 1726 页 / 57 次的样本，后者两个调度量都高过开启态最低一轮，任一项单独作门都会被另一项的抖动带过线。
- **早期采样点当判据**：`instantiateClassLoader` 处的读数把本应用载入代价摘了出去，最低的开启态样本仍落在关闭态最高样本之内，现只报 `timing.prescan`。
- **另起子进程当计时参照**：从本进程 fork 的子进程继承同一套映射与 hook，差不出东西；改为读内核在 fork 时清零的计数。
- **`mountinfo` 与 `mounts` 的耗时比值、同核归一化时序比率、挂载拓扑编号断层**：三者在真机上效应小于噪声，通道已移除。
- **全量 fd 的 `mnt_id` 统计**：由 zygote 在进入应用命名空间之前打开的描述符属于父命名空间，全量统计会把常规形态读成缺失，现只校验本进程新开的路径描述符。
- **把数据段私有脏页当改写**：`dlopen` 时链接器写 RELRO 会在 `r--p` 段留下私有脏页，现 `page.cow` 只取带执行位的段，`page.relro` 只认六个 fork 前完成重定位的库。
- **`mincore` 与 `smaps` 交叉校验**：两者回答的不是同一件事，逐段比较在真机上一次报出 13 个假差异；现只保留「刚执行过的页必须存在」这一条不变式。
- **单次读到的差异**：地址空间在读取期间会被重映射，现要求内存与文件各重读一次并复现同一字节。
- **堆内类名只按应用 loader 判定**：平台预载的 OEM jar 类会被判成外部载荷，现对预载包前缀只计条目。
- **只打包一个 ABI**：arm64 检测器在 x86_64 模拟器上由 native bridge 翻译执行，出生时钟被桥接门控关掉；现同时编两个 ABI。
- **内核命名的共享匿名段**：`[anon_shmem:dalvik-zygote-jit-code-cache]` 每个应用都有，现按前缀排除。

RELRO 通道实测阴性：自检能读到种入的 4 KiB 私有脏页、释放后归零，同一探针在 ON/OFF 两侧都读到 12 段、0 KiB；ZN 在作用域外没有回写任何 PLT/GOT。

## app_zygote

包里声明了 `android:zygotePreloadName` 与一个 `isolatedProcess` + `useAppZygote` 服务，每次检测都会让系统为这个包 fork 一个专属的 `app_zygote`，`doPreload` 在这个进程里跑同一套 native 探针。

`app_zygote` 看不到本包的数据目录，由它 fork 出的隔离服务继承报告所在的匿名内存，再用一次原始 binder 事务把字符串交回应用进程。`Runtime::PreZygoteFork` 要求线程表只剩主线程，因此 `MainActivity` 的静态块在 zygote 角色下不启动监控线程。`timing.appzygote` 只报读数，不计分。

这条通道的价值在观测面：它把探针放进 ZN 作用域内的进程，进程里只有 runtime 与这个 hook。两种状态下 `module.anon`、`maps.coverage`、`zygisk.env` 读数一致，说明 ZN 在 `app_zygote` 里同样做完整清理。

## 观测边界

应用上下文能读到的注入证据集中在自己身上：`/proc/self/*`、自身内存、自身描述符与自身的 Java 运行时。`module.form` 的作用面等于模块的注入作用域，落在作用域外的进程没有对应的进程内信号；Java 侧与内存侧把证据转移到堆、匿名内存与文本段，因此在作用域外仍然有效。

`timing.birth` 是唯一在作用域外仍然有效的进程内判据：它读的是本进程在载入检测库之前花掉的代价，载荷被完整清理后代价仍然付过。它的边界同样明确——这个代价里也包含本应用自己的 dex 与镜像页，构建一变基线就跟着动。

Zygisk Next 在 zygote 中装载载荷后，对每个子进程判断是否落在某个模块的作用域内，落在作用域外就完整 unmap。实测模拟器上 zygote 里有 `libzygisk.so`、`zygisk-sui`、`zygisk_lsposed`、`zygisk_fusehide` 的载荷，而检测器进程 `grep -c zygisk` 为 0；这种情形下进程内信号不存在，判定只能落到出生时钟的代价读数上。

`dex.memory` 依赖 dex 头部完整，注入器把内存映射 relabel 并抹掉魔数后，判定要落到 Java 侧。进程由 native bridge 执行 guest 指令时，`timing.birth` 与 `mem.text` 系列降为只报读数，检出由映射、描述符、堆、smaps 与 Java 侧承担。

堆转储需写盘与堆同量级的文件，扫描后删除；`am dumpheap` 对非 debuggable 应用被拒绝，`/proc/self/mem` 对应用返回 EACCES，堆读取只能经由自转储。两项判据依赖本机符号：`mem.relink` 依赖 `DT_DEBUG`，`zygisk.heap` 依赖 `mallinfo2`，缺失时输出 `INFO` 并说明原因。

`page.artmethod` 的边界在 app 域：能拿到 `com.android.internal.os.Zygote` 类对象，但对 `Zygote.main` 与四个 blocked native 方法的 `GetStaticMethodID` 全部返回空，方法指针面不可观测，探针保留为哨兵并报出原因。`/proc/self/io` 与 `/proc/uptime` 在 `untrusted_app` 域下被 SELinux 拒绝。

`page.shared`、`page.pte`、`page.got` 与 `inherit.*` 在两台设备的 ON/OFF 对照里全部为阴性：CPH2449 的 1603 段 smaps 逐键零差异，emulator-5554 的 1456 段同样零差异；`page.got` 两侧 0 越界；`page.hotpte` 在 CPH2449 是 7/7 在位、在 emulator-5554 是 6/6 在位。整段 `page.pte` 的缺页数在关闭态也有 8–10 页冷页，因此只作读数。

对未被注入的应用，本地自检给出的结论是未发现。设备侧能给出的最强结论止于本进程未见注入痕迹，放行决策需要落到硬件密钥认证、服务端行为模型与设备指纹绑定上。

## 致谢

本 demo 的部分检测方法参考 [Duck-Detector-Refactoring](https://github.com/eltavine/Duck-Detector-Refactoring)，映射、挂载、描述符、堆与页表各组的判据形态源自该项目。
