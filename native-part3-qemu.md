# native 逆向路3：QEMU user-mode 动态调试 arm64 .so 可行性评估

- 对象：`fanqie.apk`（com.dragon.read 7.4.7.32 / 74732）内 `lib/arm64-v8a/` 共 122 个 .so，全部 arm64-v8a，无其它 ABI。
- 重点库：`libmetasec_ml.so`（4,501,136 B，签名相关）、`libttcrypto.so`（1,250,704 B）、`libEncryptor.so`（83,928 B）、`libdragon_crypt.so`（101,440 B）、`libencrypt.so`（18,424 B）。
- 方法：ELF 静态检查（readelf）+ 沙箱实测 qemu-aarch64 user-mode 加载。只取事实，未抄代码，未发任何网络请求到番茄上游，未用真实账号/Cookie。

## 结论先行

| 路线 | 可行性 | 一句话理由 |
|---|---|---|
| qemu-aarch64 user-mode + glibc sysroot 直接 dlopen 签名库 | **不可行（开箱即失败）** | .so 依赖 bionic（`libc.so` + `LIBC` 符号版本、`liblog.so`、`libandroid.so`），glibc sysroot 里没有这些，实测两层失败见下 |
| qemu-aarch64 + 真 bionic 运行时（设备 /system/lib64 全套 + linker64） | 理论可行、成本高 | 需要从真机/系统镜像提取 bionic 运行时并复刻 Android 进程环境（属性区、/system 路径、TLS、linker 命名空间），且签名入口不在导出表里（见下），还要再伪造 JavaVM/JNIEnv 才能调到签名逻辑 |
| Unicorn 仿真单个纯函数 | **可行（叶子函数级）** | 手工映射 LOAD 段 + 应用 RELATIVE 重定位 + hook 未定义符号，只跑无 JNI/无系统调用依赖的纯计算函数；整库初始化与签名全流程不适合 |
| Frida / 真机或 Android 模拟器动态调试 | **最现实的整库动态路线** | 在真 Android 环境里库的依赖、JNI 注册、环境检查都自然满足，hook JNI_OnLoad/RegisterNatives 与目标 native 方法即可观测输入输出 |

## 实测证据（沙箱，x86_64）

环境：沙箱无预装 qemu（`qemu-aarch64: command not found`），apt 源无候选包且 `apt-get update` 超时；改从 Debian 池下载 `qemu-user-static 1:7.2+dfsg-7+deb12u18+b3` 解包取 `qemu-aarch64-static`（7.2.22），aarch64 glibc 2.39（Ubuntu ports `libc6`/`libc6-dev` arm64 包）组 sysroot，clang 23 + ld.lld 交叉编译 harness。注意 /tmp 仅 512M tmpfs，解包全套 qemu-user-static 会撑爆，只保留 aarch64 二进制。

1. **qemu 本身能跑 aarch64 Linux 程序**：自编 glibc hello（PIE，解释器 `/lib/ld-linux-aarch64.so.1`）在 `qemu-aarch64-static -L <sysroot>` 下正常输出，退出码 42 符合预期。说明障碍不在指令仿真层。
2. **直接 dlopen 签名库第一层失败（缺 bionic 库）**：harness `dlopen(RTLD_NOW|RTLD_GLOBAL)` 结果：
   - `libmetasec_ml.so` / `libEncryptor.so`：`liblog.so: cannot open shared object file`
   - `libttcrypto.so` / `libdragon_crypt.so` / `libencrypt.so`：`libm.so: cannot open shared object file`
   - 把 .so 当程序直接执行也失败（ET_DYN、入口点 0、无 PT_INTERP）。
3. **第二层失败（符号版本）**：把 glibc `libc.so.6` 软链成 `libc.so`/`liblog.so`/`libdl.so`/`libm.so`/`libandroid.so`/`libstdc++.so` 后，五库一致报错：`version 'LIBC' not found (required by ...so)`。即 bionic 的符号版本命名空间（`@LIBC`）与 glibc（`@GLIBC_2.x`）不兼容，软链冒充走不通。

## ELF 事实（为什么难）

### libmetasec_ml.so（签名主库）
- 动态导出**只有 1 个函数**：`JNI_OnLoad`（0x2a5194，820 B）。没有导出的签名函数；签名方法必然在 `JNI_OnLoad` 里经 `RegisterNatives` 动态注册，或经 Java 层反射/动态查找。**即使把库加载起来，也没有可直接 dlsym 的签名入口**，必须先让 JNI_OnLoad 在一个（真或假的）JavaVM 上跑完、截获 RegisterNatives 的方法表，才知道签名函数地址与签名（signature）。
- `DT_NEEDED`：`liblog.so`、`libdl.so`、`libandroid.so`、`libm.so`、`libc.so`（全是 bionic/系统库）。
- 未定义符号 145 个，绝大多数带 `@LIBC` 版本；其中 glibc `libc.so.6` 里**不存在**的只有 7 个：`__strlen_chk`、`__errno`（glibc 名为 `__errno_location`）、`__system_property_get/find/read`、`android_set_abort_message`、`__sF`（bionic 的 stdin/stdout/stderr FILE 数组对象）。其余如 `pthread_*`、`dlopen/dlsym/dl_iterate_phdr`、`socket/connect/bind/sendto/recvfrom`、`fork`、`prctl`、`syscall`、`mmap/mprotect`、`sigaction`、`popen/system`、`getauxval` 等 glibc 都有同名符号——但同名不等于同 ABI：`pthread_mutex_t/cond_t`、`struct stat`、`sigaction`、`FILE`、`dirent` 等结构布局 bionic 与 glibc 不保证一致，`__sF` 更是 bionic 特有对象，转发层稍有偏差就是内存破坏。
- `INIT_ARRAY` 128 B = 16 个构造函数，dlopen 时（RTLD_NOW + BIND_NOW，135 个 JUMP_SLOT 全绑定）就会执行；从导入表看初始化/运行期会碰进程与环境（`fork`、`kill`、`prctl`、`syscall`、`dl_iterate_phdr`、`__system_property_*`、文件与 socket 操作），即存在环境探测面，在非 Android 环境里行为不可预期（可能直接退出/走假路径）。字符串表里除 `ro.arch` 外几乎没有明文路径/属性名（`strings` 扫不到 `/proc/`、`/sys/`、frida/xposed/magisk 等明文），提示字符串被混淆/加密，静态定位环境检查点成本高。
- 重定位：16,891 个 `R_AARCH64_RELATIVE`、104 个 ABS64、135 个 JUMP_SLOT、4 个 GLOB_DAT；无 PT_TLS 段；LOAD 段 16K 页对齐（0x4000）。
- `liblog.so`/`libandroid.so` 在 DT_NEEDED 里，但未定义符号中没有 `__android_log_*` 或 AAsset/ANativeWindow 类符号——大概率运行时 `dlopen/dlsym` 动态取用，静态依赖表低估了真实依赖。

### 其它候选库
- `libttcrypto.so`：导出 2,372 个函数，本质是 BoringSSL/OpenSSL 风格密码库（`AES_encrypt`、`SHA256`、`EVP_*`、`RSA_*`、`SM4_encrypt`、`sm2_encrypt` 等），未定义符号 80 个，glibc 缺 7 个（同上 4 个 + `OPENSSL_memory_alloc/free/get_size`、`sdallocx`）。它有大量可直接调用的纯函数导出，适合 Unicorn 叶子函数仿真或静态对照，但它本身不是请求签名入口。
- `libEncryptor.so`（未定义 14 个）、`libdragon_crypt.so`（15 个）、`libencrypt.so`（4 个）：同样只导出 `JNI_OnLoad`（libencrypt 另有几个 DH/AES token 相关 C++ 导出），依赖面小得多。若要验证「垫片层 + 假 JNIEnv」路线，这几个小库是合适的先行试验对象，metasec 的 145 符号 + 16 构造函数 + 环境探测是量级不同的难度。
- 五库共同点：`FLAGS BIND_NOW` / `FLAGS_1 NOW`，加载即全绑定，缺一个符号就整体失败，没有 lazy binding 的容错空间。

## 障碍清单（qemu user-mode 路线）

1. **bionic 运行时缺失**：qemu user-mode 只仿真 CPU + Linux syscall，不提供 Android 的 libc/liblog/libandroid/linker64。glibc sysroot 与 bionic 在 SONAME、符号版本（`LIBC` vs `GLIBC_*`）、特有符号（`__system_property_*`、`__sF`、`android_set_abort_message`）、结构体布局上都不兼容（实测两层失败为证）。
2. **签名入口不导出**：只有 `JNI_OnLoad`。必须提供 JavaVM/JNIEnv（GetEnv、FindClass、RegisterNatives、字符串/字节数组操作等）让注册流程跑完，才能拿到签名方法指针；调用时还要按其 JNI 签名构造 jstring/jbyteArray 等假对象并处理回调 Java 层方法的可能。
3. **初始化与环境探测**：16 个 init 构造函数 + 进程/文件/socket/属性类导入，脱离 Android 环境（无属性区、无 /system、无应用包名/签名信息）时可能拒绝工作或给出与真机不一致的结果；字符串混淆使静态预判困难。
4. **ABI 细节**：栈保护 canary 位置（tpidr 偏移）、`pthread_*` 对象布局、`stat/sigaction/FILE` 布局、fortify `__*_chk` 语义等，任何垫片转发都要逐项核对，否则是静默数据损坏而非干净报错。
5. **工具链/环境成本**：沙箱无预装 qemu 与 aarch64 交叉工具链（本次靠下载 Debian/Ubuntu 包手工组装），/tmp 空间小；这条路要长期维护需把 qemu + sysroot 固化到 workspace。

## 替代路线评估

### Unicorn（已验证可安装）
- 沙箱 `pip install unicorn capstone` 成功：unicorn 2.1.4、capstone 5.0.9（manylinux x86_64 wheel，经代理下载约 18 MB）。
- 适用：`libttcrypto.so` 这类有纯函数导出的库——手工映射 LOAD 段、应用 RELATIVE 重定位、给未定义符号设 hook/桩、设栈与参数后 `emu_start` 到返回地址，即可对单个算法函数做输入输出对照与差分测试；capstone 可辅助反汇编定位。
- 不适用：整库加载（init 构造函数、pthread、文件/socket、JNI 注册都要逐个模拟，等于自己写一个小型 Android 运行时，即 unidbg 那类工程的量级）；metasec 的签名全流程（含环境探测与状态积累）用 Unicorn 复刻成本最高、保真度最低。
- 本次未实际跑 Unicorn 调用（时间与范围所限），结论基于导出表结构与工具可用性，未验证项如实标注。

### Frida / 真机 / 模拟器
- 在真 Android（Maicy 的 Redmi Note 12 Turbo 或 arm64 模拟器）上，bionic、JNI 注册、属性、包信息全部天然满足；Frida hook `JNI_OnLoad`、`RegisterNatives` 可截获签名方法表，再 hook 目标方法看参数与返回值，是观测签名输入输出最短的路径。
- 代价：需要设备可调试环境（frida-server / Gadget 注入，视设备 root 与应用防护而定）、且 metasec 的环境探测可能对 Frida 本身有反应（导入表含 `dl_iterate_phdr`、`fork`、`prctl`、`syscall` 等，字符串混淆，无法静态确认探测强度）——这是该路线的主要不确定项，需实机验证。
- 合规边界：只观测自己设备上应用的函数输入输出做接口事实研究，不涉及账号凭证与上游请求伪造；后续任何真实请求仍按既有合规校验流程。

### qemu + 真 bionic 运行时（备选）
- 从系统镜像/真机提取 `/system/lib64/{libc,libm,libdl,liblog,libandroid,libstdc++}.so` 与 `linker64`，用 `qemu-aarch64 -L <android-root>` 跑一个 bionic 链接的 harness 再 dlopen 目标库，理论上能跨过障碍 1；但障碍 2（假 JavaVM）、3（环境探测：属性区文件、/system 路径、SELinux 上下文缺失）仍在，且 bionic linker 对 auxv/TLS/命名空间的要求在 qemu user-mode 下需逐项适配。投入产出比低于 Frida 真机路线，仅在「必须离线、必须在沙箱内批量跑」时才值得。

## 建议排序

1. **先 Frida 真机观测**（若设备条件允许）：截获 RegisterNatives 方法表 + 签名方法输入输出，先拿到事实再谈复刻。
2. **Unicorn 做叶子函数差分**：对 libttcrypto 等纯函数、以及静态定位到的签名子算法做离线对照，验证算法猜想。
3. **qemu user-mode 整库路线不推荐投入**：开箱两层失败已实测，跨过去需要自建 bionic 垫片 + 假 JNI + 环境伪造，保真度与维护成本都不划算；小库（libencrypt/libdragon_crypt）可作垫片路线的低成本试金石，但结论不能外推到 metasec。

## 未验证项

- 未实际运行 Unicorn 调用、未在真机/模拟器跑 Frida、未提取真 bionic 运行时试 qemu 加载——以上为基于 ELF 事实与 qemu 实测失败点的评估。
- metasec 环境探测的具体强度与触发条件未确认（字符串混淆，未做反汇编深挖）。
- 签名方法的 JNI 签名与参数构成未知，需 RegisterNatives 截获或 Java 层静态分析（属其它路线范围）。
