# 晴雨测试 / QingYuTesting

Android 设备完整性与内核一致性基准测试工具（`qy.android.test`，纯沙盒免 Root，支持 16KB 页对齐）。

它不搞黑盒打分、不以“是否为 Google 硬件根证书”或“存在 ROM 原生 Overlay”作为一刀切红线，而是基于**内核与系统多视角不变量**，用直观的天气状态反映当前运行环境的健康程度：
- **晴 (SUN)**：一致性与完整性校验正常
- **阴 (CLOUD)**：存在非量产状态或可疑迹象
- **雨 (RAIN)**：捕获到明确的篡改、隐藏残留或自相矛盾证据

## 测试覆盖维度
- **系统调用与 VFS 全链路一致性**：ARM64 裸 `svc #0` 与 `libc` 对照、路径规范化与 280B/420B 长路径边界、`/proc/self/fd` 与 **`/proc/self/fdinfo/<fd>`**（含 16B 分块读）对账、`read`/`preadv2`/`mmap`/`sendfile`/`copy_file_range` 五路数据流、`O_PATH` ABI 与 `*xattr` 交叉验证，以及 10 类路径 syscall × 3B/4B Unicode 可忽略码点（Tag/变体选择符）× Casefold 矩阵
- **挂载树与多进程交叉视图**：`mountinfo` / `mounts` / `mountstats` 三表重读对账、`STATX_MNT_ID` 对账、Linux 6.8+ **`statmount` / `listmount`** 二进制挂载审计（自动捕获 Seccomp `SIGSYS`）、跨线程与跨沙盒（`Main` / `Isolated` / `AppZygote`）挂载一致性（准确识别 ROM 原生 Overlay）
- **SELinux 策略与并发压测**：基于 `AppZygote` 的多接口（`context` / `access` / `validatetrans` / `setxattr` / `status`）逻辑与差分审计；**64 线程并发压测**（同抓 `-EAGAIN` 与 `kretprobe.maxactive` 静默漏勾）及 **70-FD 交错 `getdents64`** 状态槽压测
- **硬件与内核环境基线**：`KeyMint` 密钥真签与 `RootOfTrust`、`Bionic` 属性 `serial` 计数、`uname` 与 `/proc/version`、**`clock_gettime` vs `cntvct_el0`** 硬件时钟自洽、LSM 凭证交叉（`attr`/`SO_PEERSEC`/`SCM_SECURITY`）及 `HWCAP_CPUID` 安全保护下的 `ID_AA64` / `BogoMIPS` 校验
- **进程与运行时完整性**：`/proc/self/maps` 隐藏 ELF（兼容热更新与 GPU/WASM 白名单）、**`smaps_rollup` 对账**、Bionic Linker 多轮重读与空洞、磁盘/内存代码段比对、**严格裸机 / 兼容商业 SDK 双模式**、ART 方法标志与 `ClassLoader`、环境变量、线程与 `LISTEN` 端口审计（无线 ADB 5555 降级为阴）

## 使用与排查文档
- 普通用户遇到「阴 / 雨」怎么处理 → [普通用户排查指南](docs/USER_GUIDE.md)
- 内核 / ROM / 框架开发者源码排查思路 → [开发者排查指南](docs/DEV_GUIDE.md)

## 本地编译
依赖：JDK 17、Android SDK (`compileSdk 34`)、NDK `27.2.12479018`、CMake / Ninja。
```bash
./gradlew assembleDebug
```

## 姊妹项目
- **[模块工具箱 / ModulesToolbox](https://github.com/lovepang070407-ops/ModulesToolbox)** — 姊妹项目（纯 RootShell 模块化与运行时隐身方案；双方以“矛与盾”方式共同迭代打磨内核一致性与侧信道探针）

## License

This project is licensed under the **MIT License**. See [LICENSE](LICENSE) for details.
