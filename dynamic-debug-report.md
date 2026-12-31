# Native 动态调试多路线总报告（com.dragon.read 7.4.7.32）

接续 `native-reverse-report.md`，三路并行实测 + 本轮复核。只取事实、不抄代码、不记录密钥常量；未发上游请求、未用真实账号/Cookie、未运行 APK 本体。
分报告：`dynamic-unicorn.md` / `dynamic-qemu-bionic.md` / `dynamic-frida-emu.md`。

## 结论先行

**沙箱内两条路已跑通，签名主逻辑还没被驱动到；真机 Frida 是保真观测的下一步。**

| 路线 | 结果 | 证据 |
|---|---|---|
| Unicorn 叶子差分 | ✅ 跑通 | libttcrypto SHA256/SHA1/MD5/SHA512/AES 共 35/35 与 hashlib/FIPS-197 逐字节一致，零 fault |
| QEMU aarch64 + 自写 bionic stub | ✅ 跑通（本轮复跑 exit=0） | 5 库全 dlopen 成功；metasec JNI_OnLoad 返回 0x10006；小库 RegisterNatives 截获 5/3/1 条 |
| 沙箱 Android 模拟器 | ❌ 不可行 | 无 KVM/binder、内存不足；arm64 镜像 x86 宿主拒跑，x86_64+ndk_translation TCG 太慢 |
| Frida Gadget 重打包 | ⚠️ 机械可行、未实机 | zip 级最小改动+重签干跑成功；签名必变、须卸载原版丢数据、检测代码存在 |
| 真机 frida-server | ⏳ 待执行（保真最高） | 手机已 root（2026-12-26 Maicy 确认），原版 APK 不动、签名完整 |

## 关键新事实

1. **metasec 不走 RegisterNatives。** JNI_OnLoad 查 `MS` 类，回调 Java 静态方法 `MS.b(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;`，命令码 `0x1000000E`，期望返回 Long；异步线程再查 `MS.a()V`。
2. **Java 层入口形态（本轮 dex 实查）**：`MS`（classes23.dex）只含 clinit/init，继承链 `MS → Lms/bd/c/q2; → Lms/bd/c/k3;`；`k3.a(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;` 是 `public static native`（access 0x109，无 code），`k3.b` 同签名是 Java 分发器（有 code）。native 入口就是 `k3.a`，但 libmetasec_ml.so 无 `Java_*` 导出、JNI_OnLoad 阶段 regs=0——绑定应在后续初始化（经 b 分发/命令码）时发生，离线驱动需先补可信的 MS.b 语义。
3. **签名/解密底座无魔改迹象**：libttcrypto 哈希/AES 为标准软件实现（35/35）；但这不证明 metasec 签名子算法本身，Argus/Ladon 仍在混淆区内未触及。
4. **检测面存在**：Java 层 `SecurityUtils.isFridaExist/isXposedExist/isRoot/isDebug`、`is_official_cert` 遍布 11 个 dex；触发条件与后果静态判不了。手机已 root 本身也是检测面之一，真机观测需对照组。

## 各路线要点

- **Unicorn**：自写 ELF 加载器（映射+5,443 重定位+80 stub+TLS canary）。metasec/dragon_crypt/Encryptor 只导出 JNI_OnLoad，零填充假 JavaVM 在 vtable 解引用处 fault——叶子差分到此为止，要进签名需假 JNIEnv 截获注册表。
- **QEMU stub**：178 个未定义符号、154 汇编跳板转发 glibc，version script 满足 `@@LIBC`。踩坑：bionic sigset_t 8B vs glibc 128B 覆盖 canary、信号 64→63 重映射，均已手写翻译修复。假 Java 层下证明的是「能加载、init_array 能跑、JNI_OnLoad 能返回、异步线程存活」，不是真机完整初始化。
- **模拟器**：沙箱放弃；Maicy 本机 Windows x86_64 google_apis AVD + ndk_translation 可先行（Frida ≥17.26 `--realm=emulated`），但模拟器指纹可能让 metasec 走降级/假路径，结论只能作参考。
- **Gadget**：注入点 `MuteApplicationStub.attachBaseContext`；重签后厂商签名块消失、与原版同包名冲突必须卸载丢数据（allowBackup=false）。已 root 的情况下优先级低于 frida-server。

## 建议下一步（排序）

1. **真机 frida-server（已 root）**：原版不动，spawn 早期注入，hook `k3.a` 入参/出参 + RegisterNatives + 签名头拼装；先无登录观测，真实账号须单独批准。注意 root/Frida 检测触发与否要记录，对照组同操作抓一份。
2. **离线继续**：给 QEMU harness 假 JNIEnv 补 MS.b 命令码语义，尝试驱动到 `k3.a` 绑定与签名计算——适合批量差分，但每个 bionic ABI 差异都要逐项翻译。
3. 本机模拟器仅作零风险预演，不作关键事实依据。

## 未验证

- 签名函数本身未被调用（入口不在导出表、绑定时机未复现）；真机完整初始化与签名头生成未观测。
- Frida 检测触发条件、emulated realm 可用性、Gadget 包实机安装均未验证。
