# 晴雨测试 — 开发者与安全研究员排查指南

> 本指南面向 **Android 内核 / ROM / 系统完整性研发人员及框架开发者**，从代码与系统架构角度分析各项「阴 / 雨」报警的根本成因及工程修正方向。

---

## 1. 硬件完整性与启动链 (`key_attestation` / `prop_integrity`)

* **根因定位**：
  * `key_attestation` 直接解析 TEE/KeyMint 返回的 KeyAttestation DER 扩展（验证 `Proof-of-Possession`、`PURPOSE_ATTEST_KEY` 硬件批签、证书链签名与 `RootOfTrust` 状态），并与 `ro.boot.vbmeta.digest` 比对；
  * `prop_integrity` 读取 Bionic 共享内存属性区原始 `serial` 字段，检测 `ro.*` 只读属性修改计数是否非零，同时检查引导安全属性。
* **工程解决方向**：
  * **测试台 / 工程样机硬件校验**：如果非量产测试板或维修后的样机在正常系统下报 `key_attestation` 异常，应使用专用测试夹具与产线烧录平台检查 RPMB / TrustZone / KeyMint 密钥预置是否完整、AVB 密钥链与 `vbmeta` 摘要是否一致、熔丝及锁状态是否正确，**不要在应用或框架层用非标准软件覆盖来掩盖底层硬件链路缺陷**；
  * **ROM 研发**：确保正式固件 `ro.boot.verifiedbootstate=green`、`ro.boot.flash.locked=1`、`ro.build.type=user`、`ro.build.tags=release-keys`，且只读属性由 `init` 在早期一次性初始化，避免运行期二次写入导致 `serial` 计数异常。

---

## 2. SELinux 策略与接口一致性 (`app_zygote_selinux` / `selinux_xattr` / `selinux_audit`)

* **根因定位**：
  * `AppZygote`（`u:r:app_zygote`）能直接访问部分 `selinuxfs` 节点。如果内核在运行期动态扩展了 `policydb` 或对特定域做了权限修改，常见问题包括：
    1. **状态面不一致**：`/sys/fs/selinux/status` 的 `read` 与 `mmap` 返回不一致、或 `policyload` / `seq` 与 `compute_av` 返回的 `seqno` 矛盾；
    2. **入口覆盖不全**：只拦截了 `SEL_CONTEXT` / `SEL_ACCESS`，漏掉了 `SEL_CREATE` / `SEL_RELABEL` / `SEL_MEMBER` / `SEL_VALIDATE_TRANS` / `SEL_USER` 或 `selinux_inode_setxattr`；
    3. **解析边界差异**：前导/中间/尾部超长空白、`\n` / `\0` / MLS 后缀、固定长度缓冲区截断导致的解析绕过；
    4. **过度掩码 (`OverStripCheck`)**：重写权限掩码时把原厂本就合法的基础权限位（如 `init -> system_lib_file`）误抹成 `0`；
    5. **并发与内存开销破绽**：在请求热路径使用固定并发槽位池（多线程同时查询耗尽后返回 `-EAGAIN`）、或在每次请求中执行大块 `kzalloc(size + 1)` 造成显著长度相关时延、或采用带 `BRK` 陷阱的 `kprobe`/`kretprobe` 导致 `ctx -> av` 出现稳定纳秒级台阶。
* **工程解决方向**：
  * 若开发**纯净/定制 ROM**：所有策略必须在编译期编入预构建策略并保持不可变；
  * 若在**内核模块 / KernelSU / SukiSU / KernelPatch 层修复一致性缺陷**：
    * 避免固定数量阻塞/失败槽位（杜绝向 `selinuxfs` 查询返回非标准的 `-EAGAIN`），改用无锁/RCU 只读快照；
    * 解析路径使用栈上固定小缓冲或原地零分配扫描，避免随输入长度线性执行 `kzalloc` + 清零；
    * 对 `selinuxfs` 各交互面保持一致语义与无陷阱内联/函数指针替换，避免只修 `context`/`access` 而遗漏其余节点或 `validatetrans`；
    * 在做策略差分还原时确保携带精准属性/例外信息（如 `CEXPR_NAMES` 同步与具体规则过滤），防止破坏系统原生基础规则。

---

## 3. VFS、路径规范化与错误处理 (`vfs_canon_fd` / `vfs_edge_cases` / `zw_behavior` / `openat2_audit`)

* **根因定位**：
  * **长度截断绕过**：用户态路径在 hook 层仅拷贝固定缓冲（如 384B），遇到含大量 `./` 的长路径直接跳过处理落回原内核路径，而内核在 `getname_flags` 折叠后仍会命中真实文件；
  * **系统调用族漏钩**：接管了 `openat` / `statx` / `newfstatat` / `faccessat`，却漏了 `__NR_openat2` (437)、`__NR_faccessat2` (439) 或 `__NR_statfs` (43)；
  * **ThinLTO 内联失效**：在 GKI 6.1+ 上挂载 `kretprobe(vfs_statfs)` 表面注册成功，但编译器已将 `vfs_statfs` 内联进 `fd_statfs` / `statfs_by_dentry`，导致 `fstatfs()` 依然暴露真实底层分区（如 `f2fs`）；
  * **错误码吞并 & 权限隔离**：目标文件处于 `0700` 受限目录（如 `/data/adb`）下导致非 root 进程触发 `-EACCES`，若辅助函数统一返回 `-ENOENT`，就会造成 `statx(-2)` 与 `openat(-13)` 矛盾；
  * **句柄与反查泄露**：`/proc/self/fd/*` 或 `O_PATH` `readlinkat` 暴露真实路径。
* **工程解决方向**：
  * 路径校验与折叠需支持到 `PATH_MAX`（先在栈上快速扫描过滤常见路径，仅在需要时走慢路径折叠，避免在正常路径产生堆分配延迟）；
  * 在 `sys_call_table` 接管时保证 `openat`/`openat2`、`faccessat`/`faccessat2`、`newfstatat`/`statx`/`fstat`、`statfs`/`fstatfs` 全族齐备，且严格透传内核真实 `-errno`；
  * 文件属性与分区特征伪造（`kstat`、`kstatfs`、`d_path`）必须在内存结构体层面同步完成，禁止对用户态缓冲区做冗余的二次拷入/拷出。

---

## 4. 挂载树、命名空间与跨进程视图 (`mount_scan` / `cross_proc_mounts` / `mnt_id_audit` / `susfs_mnt_thread`)

* **根因定位**：
  * **多视角分裂**：仅在私有命名空间 `umount`，未覆盖 `Isolated` 或 Android 17 全局命名空间下的 `AppZygote`；或者只过滤了 `mountinfo` 却漏了 `mounts` / `mountstats`（或 `bind mount` 在后两张表中不含可见路径关键字）；
  * **`STATX_MNT_ID` 对账断裂**：从文本隐藏了挂载行，但 `statx(..., STATX_MNT_ID)` 仍返回被隐藏挂载的 ID，或在 `mountinfo` 中留下找不到父节点的孤儿 `parent_id`；
  * **按线程 ID (`current->pid`) 建状态表**：诸如在 `open("/proc/self/mountinfo")` 时按线程 TID 记录伪造映射，导致同进程内跨线程共享 `fd` 读出两套 `mnt_id`，或 `open`/`close` 前后 `statx` 跳变。
* **工程解决方向**：
  * 如需管理挂载可见性，策略必须**以进程 (`tgid`) 或挂载记录本身为维度保持全局一致**，切忌使用绑定单次打开 `fd` 且按 TID (`current->pid`) 索引的临时记录表；
  * 检查所有挂载记录展示路径与 `statx(STATX_MNT_ID)` / `STATX_MNT_ID_UNIQUE` 的联动：隐藏任何挂载节点时，其挂载点下的 `statx` 挂载 ID 必须同步指向最近的可见祖先挂载；
  * 尽量避免在 `seq_file::show` 热路径中逐行分配整页内存或重复全行扫描，控制每行额外开销。

---

## 5. CPU 特征、`uname` 与用户态内存一致性 (`cpu_spoof_audit` / `uname_maps_audit` / `mem_maps_elf` / `linker_audit`)

* **根因定位**：
  * **CPU 元数据割裂**：仅改写内核 `elf_hwcap` 和 `loops_per_jiffy`，未同步模拟寄存器视图（`ID_AA64ISAR0_EL1` / `ID_AA64PFR0_EL1`）及硬件计数器 `cntfrq_el0` 与 `BogoMIPS` 的数学关系（`BogoMIPS ≈ 2.0 * cntfrq_el0 / 1e6`）；
  * **`uname` 割裂**：仅拦截 `uname()` 系统调用而未同步 `/proc/version`；
  * **内存与 Linker 账本不一致**：手动注入匿名可执行 ELF、或从 `solist` 摘链导致 `dl_iterate_phdr`、`r_debug->r_map`、`dlpi_adds - dlpi_subs` 与 `[anon:linker_alloc]` 页内槽位步长互相矛盾。
* **工程解决方向**：
  * 内核或虚拟化层如需修改硬件对外暴露能力，应走标准虚拟化/内核特性裁剪框架保证 `elf_hwcap` 与 `arm64_ftr_regs` 一致；
  * 正常系统组件开发严格遵守标准 Bionic `dlopen`/`dlclose` 生命周期，避免私自修改只读代码段或操作 linker 内部链表。

---

## 6. 系统调用时延与侧信道 (`syscall_matrix` / `stat_sidechannel`)

* **根因定位**：
  * `kprobe` / `kretprobe` 基于 `BRK` 异常中断，单次往返在移动 ARM64 SoC 上通常引入数百至上千纳秒的固定陷阱延迟；
  * 在 `getpriority` / `ioprio_get` / `faccessat` / `statx` / `newfstatat` 等高频调用中引入线性链表遍历、锁竞争或冗余内存分配，会在绑核 A/B 交替测试下显露出稳定偏差。
* **工程解决方向**：
  * 尽量避免在系统调用高频热路径使用调试断点型探针（kprobe/kretprobe）；
  * 必须插桩时优先使用零陷阱直跳/函数表替换、O(1) RCU 哈希表或汇编快路径前缀过滤，保证绝大多数无关 UID / 路径以最小指令数直落原路径。
