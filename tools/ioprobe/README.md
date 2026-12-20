# ioprobe

极简冷启动对照 APK（`dev.rz.ioprobe`），用于对比普通应用进程与隔离进程在加载首个原生库瞬间的 `/proc/<pid>/io`（`rchar`/`wchar`/`syscr`/`syscw`）基线差值。

## 结构
- `AndroidManifest.xml`：声明 `MainActivity`、普通进程 `:norm`（`isolatedProcess="false"`）与隔离进程 `:iso`（`isolatedProcess="true"`）。
- `src/dev/rz/ioprobe/*.java`：启动时对称绑定两个空 Service，均仅在 `static {}` 中加载 `libioprobe.so`。
- `ioprobe.c`：在 `.init_array`（constructor）阶段记录进程信息到 `logcat`（tag: `IOPROBE`）。
- `build.ps1`：使用本机 Android SDK / NDK / JDK 一键构建并签名 `out/ioprobe.apk`（16KB 页对齐）。

## 构建与使用
```powershell
.\tools\ioprobe\build.ps1
adb install -r --no-incremental .\tools\ioprobe\out\ioprobe.apk
```

冷启动采样（因 Android 上 `/proc/<pid>/io` 通常为 `0400 root:root`，建议用 `su` 读取）：
```sh
am force-stop dev.rz.ioprobe
am start -n dev.rz.ioprobe/.MainActivity
sleep 1
cat /proc/$(pidof dev.rz.ioprobe:norm)/io
cat /proc/$(pidof dev.rz.ioprobe:iso:dev.rz.ioprobe.IsoService)/io
```
