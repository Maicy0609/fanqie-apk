# 动态调试路线3：Frida Gadget / Android 模拟器 / 真机方案评估

- 对象：`fanqie.apk`（`com.dragon.read` 7.4.7.32 / 74732，153,523,611 B，单 fat APK、无 split）
- 范围：只评估与沙箱干跑；**未连真机、未运行 APK、未发任何上游请求、未用真实账号/Cookie**。真机部分是待 Maicy 批准后才执行的方案。
- 结论先行：**沙箱内跑 Android 模拟器不可行（无 KVM + 资源不够）；最现实的是 Maicy 本机（Windows）x86_64 模拟器 + ndk_translation 先行，或真机 Gadget 重打包。两者都有签名/完整性与反 Frida 检测风险，真机保真度最高但要卸载原版丢数据。**

## 0. 样本事实（本路实测/复核）

| 项 | 事实 | 对动态路线的影响 |
|---|---|---|
| ABI | `lib/` 122 个 .so **全部 arm64-v8a**，无 x86_64/armeabi | x86_64 模拟器必须靠 ARM 翻译层；真机 arm64 天然匹配 |
| dex | 26 个 dex，未加固壳迹象 | Java 层 hook 面大；apktool 全量 smali 化成本高（见 §2.3） |
| Manifest | minSdk 21 / targetSdk 35；`android:name=com.dragon.read.base.mute.MuteApplicationStub`；`extractNativeLibs=true`；`allowBackup=false`；**无 `debuggable` 属性（即 false）**；`largeHeap=true` | extractNativeLibs=true 对 Gadget 有利（.so 会落盘，config/script 同目录可读）；debuggable=false ⇒ JDWP 注入路线不可用；allowBackup=false ⇒ 卸载前 adb backup 救不了数据 |
| Application 入口 | `MuteApplicationStub` 在 `classes26.dex`，有 `<clinit>/attachBaseContext/onCreate/onClear`，且同 dex 有 `com.tencent.tinker.loader.MuteApplication` | Tinker 热修复壳式入口；Gadget 的 `System.loadLibrary` 注入点选在 Stub 的 `attachBaseContext` 最早，但要小心 Tinker 加载顺序 |
| 签名 | v1（`META-INF/BYTESIGN.SF/.RSA`，证书 CN=dragon_read，RSA-2048）+ APK Signing Block：`0x7109871a`(v2)、`0xf05368c0`(v3)、`0x42726577`(dependency info) 及两个未知 id `0x71777777/0x71777775`（疑似厂商自定义块）；`.SF` 明示 `X-Android-APK-Signed: 2, 3` | 任何重打包必然换签名（拿不到原私钥）；未知签名块在重签后消失，本身就是可检测的篡改信号 |
| 反检测代码（Java 层） | `classes14.dex` 有 `com.ss.android.socialbase.appdownloader.util.SecurityUtils`，方法含 `isFridaExist/isXposedExist/isRoot/isSUExist/isDebug/findHookAppFile/findHookAppName/getRoSecureProp/isSecure`（字符串经 `decode` 混淆，dex 内无 frida/27042/gadget 明文串）；`is_official_cert` 出现在 11 个 dex；`getAppSignature` 在 `classes.dex` | **明确存在 Frida/Xposed/root/官方证书检测代码**（至少在下载 SDK 面）。是否在主流程触发、触发后是上报还是杀进程，静态判不了——这是 Gadget/真机路线的头号不确定项 |
| native 层 | `libmetasec_ml.so` 只导出 `JNI_OnLoad`，导入 `fork/kill/prctl/syscall/dl_iterate_phdr/__system_property_*` 等环境探测面，字符串混淆（见 native-part1/3） | 即使 Java 层检测绕过/未触发，metasec 自身的环境检查强度未知 |

## 1. 沙箱内 Android 模拟器：不可行（实测）

### 1.1 沙箱硬件/权限实测（2026-12-26）

- x86_64（AMD EPYC 9D25，带 `hypervisor` flag 即本身是 VM），**`/proc/cpuinfo` 无 `vmx`/`svm`，`/dev/kvm` 不存在，`/sys/module/kvm*` 不存在，`mknod /dev/kvm` 返回 Operation not permitted**——嵌套虚拟化未暴露，KVM 不可用且无法自救。
- 无 `/dev/dri`（无 GPU）、无 `/dev/binder*`/`/dev/ashmem`（Redroid 容器 Android 也跑不了）、无 docker/podman。
- 资源：4 vCPU（共享配额约 1.5 CPU）、内存总 7.8 GiB、实测可用仅约 1.3 GiB、swap 1 GiB；磁盘可用 127 GiB（够）。
- 沙箱预装：无 java/apktool/adb/emulator/frida（本次临时下载了 JRE+apktool+gadget 干跑，见 §2.3）。

### 1.2 三种镜像路线逐项判

| 路线 | 下载体积（实查 Google 仓库索引） | 沙箱可行性 |
|---|---|---|
| arm64-v8a 镜像（`system-images;android-35;google_apis;arm64-v8a`，1.78 GB） | emulator 114 MB + platform-tools 10 MB + cmdline-tools 172 MB + 镜像 1.78 GB ≈ **2.1 GB** | **不行**。现代 Android Emulator（QEMU2 后端）在 x86_64 宿主上直接拒绝 arm64 guest（"Avd's CPU Architecture 'arm64' is not supported"），不是慢的问题，是不让跑。arm64 镜像是给 Apple Silicon / ARM 宿主的 |
| x86_64 镜像 + ndk_translation（`system-images;android-35;google_apis;x86_64`，1.74 GB，`x86_64-35_r09.zip`） | 同上 ≈ **2.1 GB**（API 34 版 1.56 GB） | **理论能装、实际跑不动**。API 30+ 的 google_apis x86_64 镜像自带 `libndk_translation`（NativeBridge），abilist=`x86_64,arm64-v8a`，arm64-only APK 可安装、native 代码被翻译执行（houdini 是旧/第三方环境叫法，官方现行是 ndk_translation）。但无 KVM 时 x86_64 guest 本身只能 TCG 纯软件仿真，再叠一层 ARM→x86 翻译 + SwiftShader 软渲染，且 AVD 需 2–4 GB 内存而沙箱可用约 1.3 GB。预期开机即以十分钟计、番茄这种 largeHeap 重型应用大概率 ANR/OOM/被 metasec 环境检查判死。**不值得投入** |
| default(AOSP) x86_64 镜像（0.78 GB） | ≈1.1 GB | 不行且更差：AOSP default 镜像不带专有的 ndk_translation，arm64-only APK 直接 `INSTALL_FAILED_NO_MATCHING_ABIS`。省体积换不来可用性 |
| Redroid / Waydroid 类容器 Android | 镜像约 1–2 GB 级 | 不行：需要宿主 kernel 的 binder/ashmem 与特权容器，沙箱两者皆无（实测） |

补充：google_apis（userdebug）镜像可 `adb root`，google_apis_playstore 是 user 构建不可 root——若将来在本机跑模拟器，选 google_apis。`_ps16k` 16KB 页镜像避开（metasec/gadget 均为 16K 对齐虽兼容，但没必要引入变量）。

### 1.3 模拟器路线真正的落点：Maicy 本机 Windows

沙箱不行 ≠ 模拟器路线不行。她本机若 CPU 支持虚拟化（WHPX/HAXM），x86_64 google_apis API 35 AVD + ndk_translation 是**不动真机、不丢数据、可快照回滚**的先行方案：

- 装原版 APK（签名不变）→ `adb root` 推 `frida-server-*-android-x86_64`（server 架构跟随 guest OS 是 x86_64，不是跟随 App 的 arm64）→ Frida spawn/attach。
- Java 层 hook（ART 是 x86_64 原生）在 native realm 正常；**arm64 native 代码在翻译层里，普通 x86_64 agent 的 Interceptor 无法直接 patch ARM64 指令**。Frida ≥17.26 起支持 `--realm=emulated`（当前最新 17.32.3），为 native-bridge 场景注入 ARM64 agent——这是新能力，本样本未验证，metasec 在翻译层下是否正常初始化、RegisterNatives 截获是否可用，都要实机试。
- 代价：模拟器指纹明显（goldfish/ranchu 属性、abilist 含 x86_64、native bridge 属性），metasec/SecurityUtils 完全可能判为模拟器环境而走降级/假路径，观测结果保真度存疑；且翻译层性能与兼容性（122 个 arm64 库、含 sscronet/ffmpeg/lynx 等重型库）可能直接崩在某个库的翻译 bug 上。

## 2. Frida Gadget 注入重打包：机械可行，完整性风险高

### 2.1 原理与本样本适配点

Gadget 是把 Frida agent 作为 .so 嵌进 APK、由 App 自己 `System.loadLibrary` 加载，无需 root、无需 frida-server。适配点：单 fat APK 无 split 要处理；`extractNativeLibs=true` 使 `lib/arm64-v8a/` 下 `lib*.so` 文件安装时落盘，Gadget 的 config（`libfrida-gadget.config.so`，JSON 内容）与 script（`libfrida-gadget.script.so`）同目录可被读到——这正是官方要求的文件命名（lib 前缀 + .so 后缀，否则非 debuggable 应用不拷贝）。

两种 interaction：
- **listen**（默认）：Gadget 在 127.0.0.1:27042 监听，`on_load: wait` 时阻塞在加载点等客户端 attach 后 resume——适合交互式探索、早期 hook。缺点：27042 端口本身是经典检测指纹。
- **script**：Gadget 启动即自动跑内嵌脚本，无监听端口、无需客户端连接，适合固化观测脚本（如只记录 RegisterNatives 表与签名方法入参到 logcat/文件）。Frida 17 起 Java bridge 不再内置，脚本用 `Java.perform` 必须 `import Java from 'frida-java-bridge'` 后用 frida-compile 打包成单文件再内嵌；纯 native Interceptor 脚本不受影响。

注入点选择（按早晚）：
1. `MuteApplicationStub.attachBaseContext` 开头插 `System.loadLibrary("frida-gadget")`——最早，赶在 Tinker/业务初始化与 metasec 加载之前，配合 `on_load: wait` 可 hook 一切后续加载。风险：改的是 classes26.dex，Stub 逻辑若有完整性自检最先暴露。
2. 某个早期业务类静态块——晚于 Stub，可能错过 metasec 初始化。
3. 不改 dex、给某个早加载的 .so 加 `DT_NEEDED libfrida-gadget.so`（patchelf/LIEF）——改动面小，但被改的库本身可能被校验，且加载时机取决于该库何时被 load。

工具路线：`objection patchapk` 一键（自动找 Application 类插 loadLibrary、塞 gadget、重签），但对 26 dex / 22874 个 res 文件的体量，其全量 apktool 解包+smali 化在本机也要数分钟级、内存数 GB，且 objection 内置 gadget 版本与 Frida 17 的 bridge 变化要核对。**更可控的是手工最小改动**：只 baksmali `classes26.dex` 改 Stub 一处（或 DT_NEEDED 方案零 dex 改动）→ zip 级替换/添加文件 → zipalign → apksigner/uber-apk-signer 用自备 keystore 重签（v2+v3）。避免全量 apktool 往返对 resources.arsc/res 的无谓重写。

### 2.2 签名/完整性风险清单（按确定性排序）

1. **【确定】签名必变**：原证书私钥不在我们手里，重签后证书指纹、Signing Block（含两个未知厂商块消失）全变。真机上与已装原版同包名不同签名 ⇒ `INSTALL_FAILED_UPDATE_INCOMPATIBLE`，必须先卸载原版，**本地数据/登录态全丢**（allowBackup=false，无 adb backup 退路）。
2. **【确定存在代码、触发条件未知】官方证书检测**：`is_official_cert` 遍布 11 个 dex、`getAppSignature` 存在。可能用途包括上报风控、功能降级、拒绝登录/签名。重打包版即使能启动，签名头是否还生成、生成值是否与原版一致，必须与原版对照验证，不能默认等价。
3. **【确定存在代码、触发条件未知】Frida/Xposed/root 检测**：`SecurityUtils.isFridaExist/isXposedExist/isRoot/isDebug/findHookApp*`。Gadget 的文件名、27042 端口、maps 中的 gadget 映射、Frida 线程名都是常见检测面。改名 gadget 文件（官方支持任意命名，config 同步改名）+ script 模式无端口可降低暴露，但 maps/内存特征消不掉。
4. **【推断】metasec 环境探测**：导入面（fork/prctl/syscall/dl_iterate_phdr/属性读取）与字符串混淆提示其有独立的环境/反调试检查，可能对 Frida 注入、签名不一致、模拟器分别有反应；静态无法定级。
5. **【推断】Tinker 热修复校验**：Stub 入口 + Tinker 存在，patch 包校验通常绑签名；重签后热修复可能失效或走异常路径（不一定影响主流程）。
6. 账号风险：重打包版若登录真实账号，设备指纹/签名不一致可能被风控标记。**先无登录观测，真实账号登录须 Maicy 单独批准**，与既有账号写面合规流程一致。

### 2.3 沙箱干跑实测（机械流水线）

沙箱无 Java/apktool，本次临时下载：Temurin JRE 21（52 MB）、apktool 3.0.3（15.5 MB）、frida-gadget 17.32.3 android-arm64（xz 10.1 MB，解压 39 MB ELF aarch64，LOAD 段 16K 对齐，SONAME `libfrida-gadget-raw.so`）、uber-apk-signer 1.3.0（3.2 MB）。版本均为 2026-12-26 实查最新：frida/frida-tools 17.32.3 / 14.13.2，objection 1.12.5。

| 步骤 | 结果 |
|---|---|
| `apktool d -r -s`（不解 res、不解 smali） | 成功，**1 分 43 秒**，产物 418 MB（raw dex/res/assets/lib 拷贝）。全量解包（smali 化 26 dex + 解 22874 个 res）未试，预计体积数 GB、时间数倍——不推荐走全量路线 |
| 塞入 `libfrida-gadget.so` + `libfrida-gadget.config.so`（listen/on_load=wait）后 `apktool b` | **280 秒超时未完成**（卡在 Importing unknown files，即 22874 个 res 文件逐个导入；CPU user 仅约 31 秒，纯沙箱 IO 慢）。产物为不完整 zip。结论：apktool 全量往返在沙箱不可用，在本机 SSD 上预计分钟级 |
| zip 级最小改动：复制原 APK → 删 `META-INF/BYTESIGN.SF/.RSA/MANIFEST.MF` → 加入 gadget+config | **成功，约 5 秒**，161 MB，条目 23609（原 23610，-3 签名文件 +2 gadget 文件）。证明最小改动路线机械上完全可行，且不动 dex/res |
| uber-apk-signer zipalign + debug 签名 | zipalign 成功（161 MB）；签名（--skipZipAlign 重跑）**成功**：产物 162 MB / 23612 条目，含 gadget+config，Signing Block 含 v2 `0x7109871a` + v3 `0xf05368c0` + dependency info，厂商未知块已消失（与 §2.2 预判一致）。但全程约 11 分钟（user 时间仅 22 秒，纯沙箱 IO 慢），且工具自带 VERIFY 阶段被沙箱 OOM kill——**签名产物结构完整、但未完成独立 apksigner verify**，如实标注。本机 SSD 上这一步预计 1 分钟内 |
| loadLibrary 注入（改 Stub smali） | **未做**。干跑产物里的 gadget 没有任何加载者，装上也不会运行——它只是流水线验证，不是可交付的注入包 |

干跑副产物原在 `.dynamic-scratch/`（约 1.5 GB，含 JRE/apktool/gadget 与中间 APK），报告完成后已清理，避免与样本及可交付注入包混淆；工具版本与下载源已记录在上，复现成本低。

## 3. 真机方案（Redmi Note 12 Turbo，只写方案不执行）

设备事实：骁龙 7+ Gen 2（arm64），出厂 Android 13 / MIUI 14，可升级至 Android 15 / HyperOS（她当前系统版本未知，执行前先确认）。arm64 与 APK 天然匹配，保真度三条路线最高。

### 3.1 路线 A：Gadget 重打包（免 root，推荐先行）

前置（Maicy 本人操作/批准）：开发者选项 → USB 调试 + USB 安装（小米要求登录小米账号+插 SIM，安装时手机端弹窗确认；USB 调试（安全设置）仅在需要 adb 模拟输入/授权时开）。

步骤：
1. 本机准备：platform-tools（adb）、frida-tools（与 gadget 同版本 17.32.3）、手工最小改动重打包（§2.1，注入点 Stub.attachBaseContext + gadget 改名 + script 或 listen 模式二选一，先 listen 便于交互）。
2. **卸载原版番茄**（数据/登录态丢失，先确认书架/进度已云端同步；allowBackup=false 无本地备份）→ `adb install` 重打包版（HyperOS 弹窗点继续安装）。
3. 无登录冷启动观测：logcat + Gadget attach，确认进程存活、metasec 是否加载、SecurityUtils 检测是否触发（先只观测不绕过；若杀进程/闪退，记录时机再决定是否针对性处理）。
4. hook 目标（由浅入深）：`System.loadLibrary` 序列 → `RegisterNatives` 截获 metasec 方法表 → Java 层 MSManager/TTNet 回调的签名入参/出参（头名头值）→ 必要时 native 方法 Interceptor。
5. 对照组：同设备原版（重装官方包）同操作抓一份可比数据（至少确认签名头存在性/代次），重打包版结论才可信。
6. 收尾：卸载重打包版、重装原版、重新登录；关闭 USB 安装/安全设置（保留普通 USB 调试与否由她决定）。

风险：§2.2 全部适用；额外注意 HyperOS 安装拦截（`INSTALL_FAILED_USER_RESTRICTED` 多为 USB 安装未开/未在手机端确认）。

### 3.2 路线 B：frida-server（需 root，不推荐在主力机）

原版 APK 不动、签名完整，frida-server 以 root 注入——保真度最高，但前提是解锁 bootloader + Magisk root：解锁清数据、等待期、Play Integrity/银行类应用受影响、OTA 受影响。**不建议对她的主力机做**；若将来有闲置 arm64 设备，路线 B 是最干净的观测环境（server 用 android-arm64 版，版本与客户端严格一致，`adb forward tcp:27042` 后 spawn 模式早期注入）。

### 3.3 路线 C：本机模拟器（不动真机，见 §1.3）

适合先验证「App 在非真机环境是否还生成签名、Frida emulated realm 能否 hook native」，失败成本最低；成功也只能作参考结论，关键事实仍需真机复核。

## 4. 排序建议

1. **先 C（本机模拟器）**：零真机风险，验证 Frida 17 emulated realm + ndk_translation 下 metasec 行为；若模拟器指纹导致签名不生成/假路径，快速止损。
2. **再 A（真机 Gadget）**：保真度与成本平衡点；执行前需她确认卸载丢数据、系统版本、是否允许无登录观测先行。脚本先 listen 交互、观测优先，不预置绕过。
3. **B（root frida-server）仅限闲置设备**，主力机不做。
4. 沙箱模拟器、沙箱 apktool 全量往返：**放弃**（实测不可行/IO 不可用）；沙箱适合做 zip 级最小改动打包与脚本编写，产物传本机安装。

## 5. 未验证项

- Gadget 注入包未实际构建完成（loadLibrary 注入未做、签名产物未独立 verify）、未在任何设备/模拟器安装运行；SecurityUtils/metasec 检测的触发条件与后果未知。
- Frida `--realm=emulated` 在 ndk_translation + 本样本上的可用性未验证（仅版本与文档层面确认 ≥17.26 支持该场景）。
- 她本机 CPU 虚拟化支持、手机当前系统版本、原版数据云端同步状态，均待执行前确认。
- 模拟器下载体积为仓库索引实查值（API 35 google_apis x86_64 1.74 GB / arm64 1.78 GB / default x86_64 0.78 GB；emulator 114 MB；platform-tools 10 MB；cmdline-tools 172 MB；build-tools 35 为 62 MB），未实际下载镜像。

## 参考

- Frida Gadget 官方文档（config 命名、listen/script、Frida 17 bridge 变化）：https://frida.re/docs/gadget/
- OWASP MASTG Android 安全测试（x86 模拟器 ARM 翻译说明）：https://mas.owasp.org/MASTG/0x05b-Android-Security-Testing/
- OWASP MASTG Frida 工具页（Frida 17 bridge 拆分）：https://mas.owasp.org/MASTG/TOOL-0031/
- Redmi Note 12 Turbo 规格（骁龙 7+ Gen 2 / Android 13 出厂）：https://m.gsmarena.com/xiaomi_redmi_note_12_turbo-12181.php
- 小米 USB 调试/ USB 安装开关说明：https://adbkit.com/zh/blog/xiaomi-usb-debugging-security-settings
