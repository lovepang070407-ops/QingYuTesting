# 晴雨测试 / QingYuTesting

Android 运行环境一致性与完整性基准检测工具（`qy.android.test`，纯沙盒非 Root，支持 16KB 页对齐）。

用天气状态直观展示每项检测结论：
- **晴 (SUN)**：未发现异常
- **阴 (CLOUD)**：存在可疑迹象或非量产状态
- **雨 (RAIN)**：捕获到明确异常或不一致证据

## 核心探测项
- **裸 `svc #0` vs `libc` 交叉比对**（ARM64 内联汇编）
- **VFS 路径规范化、`openat` 相对路径、`/proc/self/fd` 与 `fstatfs` 分区一致性**
- **挂载表三表比对**（`mountinfo` / `mounts` / `mountstats`）与 **多进程挂载交叉视图**（`Main` / `Isolated` / `AppZygote`）
- **`AppZygote` (`u:r:app_zygote`) SELinux Oracle**（正反对照组、`check_context`、`compute_av` 与原厂权限过度掩码反向检测）
- **非对称系统调用探针矩阵**（500 次采样 `p10/med/p90`：`faccessat` vs `faccessat2`、`fstat`、`statx`、`readlinkat`、`statfs`、`getpriority`、`ioprio_get`）
- **零宽字符行为副作用探测 (`hide_zw`)**
- **Bionic Linker 账本审计**（`dl_iterate_phdr` + `DT_DEBUG → r_debug` + `[anon:linker_alloc]` 步长空洞）
- **属性 `serial` 原始计数、`/proc/self/environ`、`maps` 隐藏 ELF、Native/JNI Inline Hook 扫描**
- **KeyMint 硬件完整性校验**（不限厂商根锚点，验证 `Proof-of-Possession` 与 Android 12+ `PURPOSE_ATTEST_KEY` 批签）
- **ART / Java `ClassLoader` 链与 `Modifier.isNative` 检查**

## 本地编译
依赖：JDK 17、Android SDK (`compileSdk 34`)、NDK `27.2.12479018`、CMake / Ninja。
```bash
./gradlew assembleDebug
```

## License

This project is licensed under the **MIT License**. See [LICENSE](LICENSE) for details.
