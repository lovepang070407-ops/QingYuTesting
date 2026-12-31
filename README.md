# 晴雨测试 / QingYuTesting

Android 设备完整性与内核一致性基准测试工具（`qy.android.test`，纯沙盒免 Root，支持 16KB 页对齐）。

它不搞黑盒打分、不以“是否为 Google 硬件根证书”或“存在 ROM 原生 Overlay”作为一刀切红线，而是基于**内核与系统多视角不变量**，用直观的天气状态反映当前运行环境的健康程度：
- **晴 (SUN)**：一致性与完整性校验正常
- **阴 (CLOUD)**：存在非量产状态或可疑迹象
- **雨 (RAIN)**：捕获到明确的篡改、隐藏残留或自相矛盾证据

## 测试覆盖维度
- **系统调用与 VFS 一致性**：ARM64 裸 `svc #0` 与 `libc` 对照、路径规范化与长路径边界、跨调用错误码/分区特征/`/proc/self/fd` 校验
- **挂载树与多进程交叉视图**：`mountinfo` / `mounts` / `mountstats` 三表对账、`STATX_MNT_ID` 对账、跨线程与跨沙盒（`Main` / `Isolated` / `AppZygote`）挂载一致性
- **SELinux 策略与接口一致性**：基于 `AppZygote` 的多接口（`context` / `access` / `validatetrans` / `setxattr` / `status`）逻辑、并发与差分审计
- **硬件与内核环境基线**：`KeyMint` 密钥真签与 `RootOfTrust`、`Bionic` 属性 `serial` 计数、`uname` 与 `/proc/version`、ARM64 `HWCAP` 与 `ID_AA64` / `cntfrq_el0` 自洽性
- **进程与运行时完整性**：`/proc/self/maps` 隐藏 ELF、Bionic Linker 账本与空洞、磁盘/内存代码段比对、ART 方法标志与 `ClassLoader`、环境变量、线程与端口审计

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
