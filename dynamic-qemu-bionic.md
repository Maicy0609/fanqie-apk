# 动态调试路线2：QEMU aarch64 user-mode + bionic stub —— 实测成功

- 对象：`fanqie.apk` 内 `lib/arm64-v8a/libmetasec_ml.so` 等 5 个库。
- 前置结论：`native-part3-qemu.md` 判「glibc sysroot 直接 dlopen 不可行」（缺 bionic 库 + `version 'LIBC' not found`）。本轮用**自写 bionic 转发 stub** 绕过，整库 dlopen + 调用导出函数 `JNI_OnLoad` 已实测成功，exit=0。
- 只取事实：未抄外部代码（stub/harness 均为本轮自写），未发任何网络请求到番茄上游，未用真实账号/Cookie/密钥。下载动作仅 HEAD 探测 Google/AOSP 公开文件大小。

## 结论先行

| 目标 | 结果 |
|---|---|
| APK 内提取 bionic libc/libdl/libm | **没有**。APK 内与 libc 相关的只有 `libc++_shared.so`（911,696 B），无 `libc.so/libdl.so/libm.so/liblog.so/libandroid.so/linker64` |
| 真 bionic sysroot（下载 AOSP 预编译） | 未落地（stub 路线已成，不必）。公开源大小实测：NDK r27c zip 663,987,688 B（其 sysroot 为链接期 stub、本轮未验证可运行性）；arm64 google_apis 系统镜像 zip 1,610,393,229 B。`platform/prebuilts/runtime` 仓库存在（gitiles 可列目录），未深挖 APEX 内容 |
| 自写 stub .so 满足 `@@LIBC` 符号版本 + 转发 glibc | **成功**。5 个目标库全部 dlopen 成功（BIND_NOW 全绑定 + init_array 执行） |
| 调用导出函数 | **成功**。`libmetasec_ml.so` 唯一导出 `JNI_OnLoad` 以假 JavaVM 调用，返回 `0x10006`；`libttcrypto.so` 导出 `SHA256("abc")` 摘要与标准值一致 |
| 截获 RegisterNatives 方法表 | 小库成功（见下）；**metasec 不走 RegisterNatives**（0 条），改走 Java 回调 `MS.b/MS.a`（新事实，见下） |

## 方法（可复现）

工作目录 `~/workspace/fanqie-apk/qemu-bionic-work/`（21 MB，含 qemu 二进制、glibc sysroot、stub、harness、日志）：

- `qemu-aarch64-static` 7.2.22（Debian qemu-user-static 包，上一轮下载，本轮从 /tmp 固化到 workspace）；aarch64 glibc 2.39 sysroot（Ubuntu ports，`ld-linux-aarch64.so.1`+`libc.so.6`+`libgcc_s.so.1`）。
- `src/gen.py`：解析 5 个目标库未定义符号并集 **178 个**，生成 154 个汇编跳板（`tramp.S`）：跳板只用 x16、经 `stub_table[i]` 跳转，保全部参数寄存器与 lr；表为空时跳 `stub_missing` 打印符号名并 exit 134。
- `src/stub.c`：同一源码以不同 SONAME 链接成 `stubs/{libc,libm,libdl,liblog,libandroid,libstdc++}.so`，version script `LIBC { global: *; }` 使全部导出带 `@@LIBC` 版本，满足目标库的版本需求；无 DT_NEEDED。
- `src/harness.c`：aarch64 glibc 程序。**先**用 `dlsym(RTLD_DEFAULT)` 解析 164 个 glibc 实现地址（此时作用域里只有 glibc），再逐个 dlopen 6 个 stub 并调用其 `stub_init` 注入函数表 + environ + glibc stdin/stdout/stderr，然后 `dlopen(目标, RTLD_NOW|RTLD_GLOBAL)`，最后以假 JavaVM/JNIEnv（233 槽表，通用槽打日志返回 0，关键槽手写）调用 `JNI_OnLoad`，等 3 秒让异步线程跑，再打印截获的 RegisterNatives。
- 构建与运行：

```bash
cd ~/workspace/fanqie-apk/qemu-bionic-work
./build.sh            # TRACE=1 ./build.sh 可生成带 libc 调用追踪的跳板
W=$PWD
timeout 60 env LD_LIBRARY_PATH=$W/stubs ./qemu-aarch64-static -L $W/sysroot \
  ./harness $W/stubs $W/libs/libmetasec_ml.so jni   # 或 libttcrypto.so sha256
```

## 实测证据

5 个库最终一轮全部 exit=0，日志在 `qemu-bionic-work/logs/`：

| 库 | dlopen | JNI_OnLoad 返回 | RegisterNatives 截获 |
|---|---|---|---|
| libmetasec_ml.so | OK | 0x10006 | 0（走 MS.b/MS.a 回调，见下） |
| libencrypt.so | OK | 0x10004 | 5：`com/bytedance/novel/encrypt/Encrypt` 的 setAesContextInner/getDHPInner/getDHGInner/getDHAESTokenInner/getAESTokenInner |
| libdragon_crypt.so | OK | 0x10006 | 3：`com/dragon/read/crypt/CryptManager` 的 encryptString/decrypt/getMaxMetaKeyVersion |
| libEncryptor.so | OK | 0x10006 | 1：`com/bytedance/frameworks/encryptor/EncryptorUtil.ttEncrypt ([BI)[B` |
| libttcrypto.so | OK | —（sha256 模式） | `SHA256("abc")=ba7816bf…20015ad` 与标准摘要一致 |

metasec 关键日志（`logs/libmetasec_ml.log` 节选）：

```
glibc symbols resolved 164/164, 0 missing
dlopen target .../libmetasec_ml.so ...
[stub] __system_property_get: ro.arch
target dlopen OK handle=0x550008dd00 (deps bound, init_array ran)
dlsym JNI_OnLoad = 0x5502f41194, calling with fake JavaVM...
[jni] FindClass com/bytedance/mobsec/metasec/ml/MS
[jni] GetSuperclass com/bytedance/mobsec/metasec/ml/MS
[jni] GetStaticMethodID com/bytedance/mobsec/metasec/ml/MS.b (IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;
[jni] CallStaticObjectMethodV ... MS.b regs=[268435470,0,0,(nil),(nil)] -> fake Long(0)
[jni] FindClass java/lang/Long ; GetMethodID longValue ()J ; CallLongMethod -> 0
JNI_OnLoad returned 0x10006 (65542)
[jni] GetStaticMethodID com/bytedance/mobsec/metasec/ml/MS.a ()V   (异步线程)
[harness] waited 3s, regs=0
exit=0
```

新事实：metasec 的 JNI_OnLoad **不调用 RegisterNatives**；它查 `MS` 类及其父类，取静态方法 `MS.b(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;` 并以命令码 `268435470 = 0x1000000E`、其余参数 0/null 回调 Java 层，期望返回 `java/lang/Long` 并取 `longValue()`；异步线程随后查 `MS.a()V`。即签名入口大概率是 Java 侧 `MS.b` 调度（native 声明在 Java、或 b 本身是 Java 分发器），要继续离线调用签名逻辑，下一步是给假 JNIEnv 实现可信的 MS.b 语义（或从 dex 静态确认 MS.b/MS.a 的声明与命令码含义），而不是找 RegisterNatives 表。

## 踩过的坑（都有实测证据）

1. **stub 自引用绑定**：第一版 stub 构造器里直接调 `dlsym`，无版本引用绑到了 stub 自己的 dlsym 跳板（表还没填）→ `[stub] MISSING glibc impl called: dlsym`，exit 134。改法：harness 在加载 stub 前解析 glibc 地址并注入（见上）。
2. **bionic signal ABI 与 glibc 不兼容（真崩溃）**：metasec 异步线程跑通 JNI_OnLoad 后崩 `*** stack smashing detected ***`。`TRACE=1` 追踪 + 调用点反汇编（llvm-objdump，只看事实）确认：bionic `sigset_t` 只有 **8 字节**（kernel mask）、`struct sigaction` **32 字节**且字段序为 `{int sa_flags; handler; unsigned long sa_mask; sa_restorer}`；glibc `sigemptyset` 写 128 字节，直接覆盖栈 canary（canary 本身在 `[tpidr_el0,#0x28]`，与 glibc 一致，不是 canary 位置问题）。修法：stub 手写翻译 `sigemptyset/sigaddset/sigprocmask/sigaction`（8B↔128B mask、sigaction 布局转换），并把 glibc 保留的信号 64 重映射到 63（含 `kill` 与 `syscall` 的 kill/tkill/tgkill 拦截；metasec 确实用信号 64 做线程唤醒，strace 见 `rt_sigaction(64,…)`、`tgkill(…,64)`）。修后稳定 exit=0。
3. **GetSuperclass 返回 null 会改变路径**：第一版假 JNIEnv 通用槽返回 0，metasec 查完 MS 就不再查 MS.b；补上返回 `java/lang/Object` 后才走完整回调链。假 JNIEnv 的返回值语义会实质影响被测代码路径，结论需标注假环境条件。
4. 退出 teardown：信号 ABI 修复前，进程在 main 返回后的析构/线程 join 路径崩溃；harness 现以 `_exit(0)` 收尾并明示跳过 libc teardown，该路径的完整干净退出未单独验证。

## 手写 stub 的语义清单（非跳板部分）

- bionic 独有：`__system_property_get`（已知键给假值：sdk=33、release=13、abi=arm64-v8a、ro.arch=arm64 等，未知键返回空并打日志）、`__system_property_find/read`（返回空）、`android_set_abort_message`（打日志）、`__strlen_chk`、`__sF`（3×512B 数组，stdio wrapper 把 `&__sF[slot]` 映射到 glibc stdin/stdout/stderr）、`environ`、`__android_log_write/print/assert`（打日志，运行时 dlsym 兜底）。
- 语义差异：`strerror_r`（bionic XSI 返回 int → 转 glibc `__xpg_strerror_r`）、`__errno`→`__errno_location`、`OPENSSL_memory_alloc/free`→`malloc/free`、`OPENSSL_memory_get_size`→`malloc_usable_size`、`sdallocx`→`free`、signal 家族（见坑 2）。
- 其余 154 个符号（含 pthread_*、socket、fork、mmap、dlopen/dlsym 等）跳板直达 glibc 同名实现，本轮未发现布局冲突；但 `struct stat/uname/sysinfo/dirent/pthread 对象` 等布局一致性只是「未崩」的弱证据，未逐项核对，深入调用前需逐个验证。

## 局限与未验证

- 假 Java 层：MS.b 返回 Long(0)、属性值、包名/签名等 Android 环境均为伪造，metasec 在真机上的完整初始化与签名计算**未**在此复现；本轮证明的是「库能加载、init_array 能跑、JNI_OnLoad 能调用并返回、异步线程能存活」。
- 未调用任何签名函数（入口不在导出表、也不经 RegisterNatives，见 MS.b 事实）；未发任何上游请求。
- 真 bionic sysroot 路线未落地验证（仅大小/存在性探测）；NDK stub 可运行性未验证。
- qemu user-mode 只仿真 Linux syscall：metasec 线程的 prctl/信号/文件探测在假环境下的行为与真机可能不一致（strace 见其读 `/proc/self/exe`、装信号处理、prctl 等环境探测面，与 part3 判断一致）。

## 建议下一步（供主代理决策）

1. dex 静态确认 `MS.b/MS.a` 声明（是否 native、命令码 0x1000000E 含义），据此给假 JNIEnv 补 MS.b 语义，尝试在沙箱内驱动到签名计算入口——这是离线复刻签名最短的新路径。
2. 若只需观测真机输入输出，Frida 真机路线仍最保真（part3 结论不变）；本 stub 路线适合离线批量/差分实验，但每个新触达的 bionic ABI 差异都要像 signal 家族一样逐项翻译。
