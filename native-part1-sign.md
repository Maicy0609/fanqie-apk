# native 逆向路1：签名相关库静态分析（fanqie.apk 7.4.7.32）

- 对象：`~/workspace/fanqie-apk/fanqie.apk`，`com.dragon.read` 7.4.7.32 / 74732（沿用既有 `apk-reverse-report.md` 的包名/版本核实）。
- 对照：`~/workspace/fanqie-lite-api/repo/crates/fqapi-core/src/sign/`（mod/argus/ladon/gorgon/abogus/v5 等）。
- 方法：zip 清单解出 `lib/` 全部条目后 `file`/`readelf -h,-d,-S`/`nm -D`/`strings` 静态分析；dex 侧只查既有 `all-strings.txt` 的字符串事实。未运行 APK、未反编译、未抄代码、未记录任何密钥常量（我们源码里的硬编码密钥同样不抄录）。
- 标注：【事实】= 工具直接输出；【推断】= 由事实推得、未经运行验证。字符串在二进制中出现 ≠ 每个请求都发送该头。

## 结论先行

1. 【事实】签名主链不在一个叫 argus/ladon/gorgon 的 .so 里：APK 内**没有**独立的 Argus/Ladon/Gorgon 库。请求签名头名字符串（`x-argus`/`x-ladon`/`x-gorgon`/`x-khronos`/`x-ss-stub`/`x-ss-req-ticket`）在全部 122 个 native 条目中**只出现在 `libsscronet.so`**（各 1 次）；真正的签名计算在 **`libmetasec_ml.so`**（4,501,136 B）里，经 sscronet/TTNet 的 security callback / mssdk 异步处理注入。【推断】链路为 dex `MSManager` 初始化 metasec → TTNet 发请求时回调 metasec 生成签名头 → sscronet 拼头发送。
2. 【事实】`libmetasec_ml.so` 高度混淆：动态导出符号只有 1 个 `JNI_OnLoad`（且符号类型被标成 `D` 而非 `T`），无 `argus/ladon/gorgon/khronos/medusa/helios/a_bogus` 明文，无 Java 类名/路径明文。少数明文关键串：`v04.10.03`、`v04.10.03.04-bugfix`、`X-BD-KMSV`、`X-BD-CLIENT-KEY`、`PAYLOAD_MD5`、`mssdk_riskapp_db`、`HTTP_CALLBACK`、`WS_CALLBACK`，及 ByteGuard 标识 `bd_guard_25-BG2.8.2.4…`（后缀哈希不记录）。
3. 【事实/差异】我们主签名 Argus bean field 8 写的是旧串 `v04.04.05-ov-android`（`sign/argus.rs` ArgusBean551/SigMgr），APK metasec 里只有 `v04.10.03`、无 `04.04`/`ov-android` 明文。我们只有短剧 v5 播放签名是 v04.10.03 代（`sign/v5.rs`，画像 7.4.3.32）。【推断】7.4.7 真机主请求签名大概率已是 v04.10.03 代 bean/算法，我们主链仍靠旧 bean 被服务端兼容——这是与 APK 最大的已知签名代差，静态分析无法证伪/证实服务端何时收紧。
4. 【事实/差异】APK 侧还有我们完全不发的头族：`x-bd-kmsv`、`x-bd-client-key`、`x-bd-lanusk`、`x-bd-lanusv`（sscronet 明文，dex 亦有，另有 `x-bd-content-encoding`）、`x-metasec-*` 一族（多为 bypass/耗时标注，见下）、`x-tt-token`/`x-tt-trace-id` 等。是否在普通阅读请求上实际发送，静态无法判定。
5. 【事实】`x-gorgon` 字符串在 7.4.7 的 sscronet 中仍存在，dex 有 `XGorgon`/`xGorgon` 字段名；我们默认关 gorgon（仅设备注册时开）。字符串残留不证明现行请求仍发 gorgon，与我们「legacy/dead」判断不冲突，但也不能据此断言已删除。

## 1. lib/ 清单总览

- 【事实】`lib/` 共 **122** 个条目，全部在 `lib/arm64-v8a/` 下，**无其它 ABI**（无 armeabi-v7a/x86_64）。未压缩总大小 56,691,560 B，APK 内压缩后 26,624,588 B。
- 【事实】121 个是 ELF64 / AArch64 / LSB shared object、stripped；唯一例外 `libhost.so`（7,667,712 B，全库最大）不是 ELF：魔数 `\x7fKOM`、熵 ≈7.997（近乎不可压缩，压缩大小 7,631,975 B 与原大小接近）。dex 字符串有 `HostSoLoader` 与 `ZoinSoCompressAop.loadLibrary`、库中有 `libzoin.so`+`libkomprese-decompressor.so`。【推断】`libhost.so` 是经 zoin 压缩/加密封装的 so 容器，运行时解压加载；本路未解它，签名结论不受影响的依据是签名头/metasec 均在明文 ELF 中（但不能排除 host 内另有业务 native 代码）。
- 大库前五：`libhost.so` 7.67 MB、`libsscronet.so` 6.25 MB、`libttffmpeg.so` 6.03 MB、`liblynx.so` 4.90 MB、`libmetasec_ml.so` 4.50 MB。完整 122 条清单（大小/压缩大小）见附录。
- 按名字粗分（【推断】分类）：媒体/播放（ttffmpeg/ttmplayer/ByteVC1_dec/byteVC2dec/uniplayer/krypton* 等）、Lynx/前端（lynx*/animax*/serval_*/quick）、网络（sscronet/ttboringssl/ttcrypto）、监控/崩溃（npth* 共 15 个、profiler、watson、alog）、hook/优化（shadowhook/bytehook/sliver/turbo/sysoptimizer）、安全/加密（下节）。

## 2. 签名相关库识别

| 库 | 大小 B | 动态导出(defined) | NEEDED 关键项 | 判定 |
|---|---:|---:|---|---|
| `libmetasec_ml.so` | 4,501,136 | 1（仅 `JNI_OnLoad`） | log/dl/android/m/c | **签名主库**（mssdk/metasec） |
| `libsscronet.so` | 6,252,992 | 1,142 | ttboringssl/ttcrypto/z/dl/android/log | TTNet/Cronet 网络栈，拼签名头、回调 metasec |
| `libttcrypto.so` | 1,250,704 | 2,445 | m/dl/c | BoringSSL 风格通用密码库（X509/EVP/ASN1/BN/RSA/EC/AES/HMAC 前缀符号占大头），非业务签名 |
| `libttboringssl.so` | 367,512 | — | — | TLS 密码库（sscronet/ttmverify 等依赖） |
| `libEncryptor.so` | 83,928 | 1 个函数（`JNI_OnLoad`，其余为 bss 标记） | log/stdc++/dl | 明文串 `ttEncrypt`；有 `.mytext` 段（代码混淆迹象）。【推断】TTEncrypt 内容加解密，与我们 `device/crypto.rs` 的 TTEncrypt V5 对应面 |
| `libdragon_crypt.so` | 101,440 | 1（`JNI_OnLoad`） | m/dl/c | ByteGuard 保护（`.comment` 有 ByteGuard for NDK25 字样）、base64 字母表串、导入极少。dex 有 `dragon_crypt` 加载名。【推断】小说内容解密，非请求签名 |
| `libencrypt.so` | 18,424 | 25 | m/dl/c | 符号未混淆：`get_aes_token/set_aes_token/get_dh_aes_token/get_dh_g/get_dh_p`，类名串 `com/bytedance/novel/encrypt/Encrypt`；dex 有 `novel/encrypt/ecdh/ECDH`。【推断】ECDH 协商 AES token 的内容加密面 |
| `libgecko_encrypt.so` | 18,200 | 14 | log/dl | `Java_com_bytedance_geckox_net_RequestExecutor_encrypt` 等，Gecko 资源请求加密，非主签名 |
| `liblynxsecurity.so` | 67,528 | 5 | ttcrypto/c++_shared | `nativeVerifySignBlock`/`nativeUpdateRsaPublicKeys`，Lynx 包 RSA 验签，非请求签名 |
| `libmannorarmor.so` | 72,528 | 1（`JNI_OnLoad`） | log/android/z/dl | dex 类 `com/ss/android/mannor/mannorarmor/MannorArmorCallApi`。【推断】Mannor 加固/风控辅助，非签名头生成 |
| `libsliver.so` | 83,984 | 15 | c++_shared/dl | 导出 `xhook_*`，是 hook 库，与签名无关 |
| `libn.so` | 18,304 | 9 | android/log | `Java_com_bytedance_ad_common_interal_Nano_n`，广告 Nano，与签名无关 |
| `libwatson.so` | 34,640 | 29 | c++_shared/dl | `FileUtils_parse*File` 解析 /proc 类文件，监控面 |
| `libdragoncore.so` | 388,056 | 5 | c++_shared/dl | 仅见 `BookInfo/SaaSBookInfo_isAdFree` JNI，业务逻辑，非签名 |
| `libttmverify(.so/lite)`、`libvcnverify(.so/lite)` | 18,112/34,672、18,184/34,640 | 10/—、9/— | ttffmpeg/ttboringssl/ttcrypto/sscronet（vcnverify 还依赖 APK 内不存在的 `libvcn.so`） | 【推断】媒体/VCN 校验面，非请求签名 |

全库关键词扫描（小写计数，122 条目）：`argus/ladon/gorgon/x-argus/x-ladon/x-gorgon/x-khronos/x-ss-stub/x-ss-req-ticket` 各仅 `libsscronet.so` 命中 1 次；`metasec` 命中 metasec_ml 1 次（即 SONAME）+ sscronet 12 次；`a_bogus/abogus/sec_ts` 全库 0 命中（a_bogus 是网页面，与我们 `sign/abogus.rs` 只用于 fanqienovel.com 一致）。

## 3. libmetasec_ml.so 深挖（事实）

- ELF：DYN、AArch64、stripped、BuildID 存在；节：`.text` 0x24dd54（≈2.42 MB）、`.rodata` 0xc3f90（≈0.80 MB）、`.data` 0x65db8、`.rela.dyn` 0x639a8（重定位表异常大，与混淆/间接跳转相符，【推断】）。
- 导出：`nm -D --defined-only` 只有 `JNI_OnLoad` 一条，地址落在 `.text` 内但符号类型为 `D`。即所有业务入口靠 JNI 动态注册（RegisterNatives），静态符号面无从枚举签名函数。
- 导入 145 个未定义符号，值得注意的类别：动态加载 `dlopen/dlsym/dl_iterate_phdr`；内存 `mmap/mprotect/munmap`；进程 `fork/kill/prctl/syscall/system/popen`；网络 `socket/connect/bind/sendto/recvfrom/setsockopt`；环境 `__system_property_get/find/read`、`uname/sysinfo/getauxval`、`opendir/readdir/readlink/stat/access`；`rand/srand/time/clock_gettime`。不依赖 ttcrypto/sscronet（自带密码实现，【推断】）。这组导入与「设备指纹采集 + 反调试/反篡改 + 自行联网上报（mssdk）」相符，具体行为静态不可证。
- 字符串：`strings -n 4` 共 13,694 条，但可读标识串极少（多为 libc++ demangle 残留与导入名）；无 Java 类名、无 /proc//sys 路径明文、无签名头名。关键明文见结论 2。`v04.10.03` 与 `v04.10.03.04-bugfix` 是全库仅有的 `v04.` 串（其它 121 条目 0 命中）。
- dex 侧入口（`all-strings.txt` 事实）：`com/bytedance/mobsec/metasec/ml/` 下 `MSManager/MSManagerUtils/MSConfig(+Builder 多个回调接口)/MSB/MSC/MS`、`metasec/core/SwitchManager`，加载名 `metasec_ml`，`init_metasec/init_mssdk/pre_init_mssdk`；mssdk 主机组 `mssdk.snssdk.com`/`mssdk.bytedance.com` 替换为 `mssdk.zijieapi.com`；`setAddSecurityFactorProcessCallback`/`setAddOecSecurityFactorProcessCallback`。dex 中 `ladon/medusa` 0 命中，`gorgon` 仅 `XGorgon/xGorgon`，`khronos` 有 `x_khronos/xKhronos`（其余是 OpenGL Khronos 组类名）；`argus` 的 1,116 条命中绝大多数是 Web 容器安全组件 Argus（`ArgusConfigManager` 等）与 `x-security-argus`，**与 x-argus 请求签名不是一回事**，后续逆向勿混。`helios` 命中是 APM 监控 Helios，同样与 x-helios 签名头无关名同物异。

## 4. libsscronet.so 的签名面（事实）

- 导出 1,142 个，多为 `Cronet_*` API；与签名直接相关的导出只有 `Cronet_ClientOpaqueData_do_sign_get/set`（属 Cronet opaque data/证书签名面，**不能**等同 argus 签名入口）。
- 字符串中 `x-` 开头的头名共 132 个。签名/安全相关子集：
  - 经典五头：`x-argus`、`x-ladon`、`x-gorgon`、`x-khronos`、`x-ss-stub`，加 `x-ss-req-ticket`、`x-ss-dp`/`X-SS-DP`、`x-ss-cookie`/`X-SS-Cookie`、`x-ss-tc`/`X-SS-TC`、`x-ss-canary`、`x-ss-etag`。
  - metasec 标注族：`x-metasec-bypass-mssdk`、`x-metasec-bypass-ttnet-features`、`x-metasec-bypass-api-log`、`x-metasec-ttnet-native-drop`、`x-metasec-process-mssdk-cost`、`x-metasec-process-mssdk-async-post-cost`、`x-metasec-process-mssdk-async-mode`、`x-metasec-process-mssdk-async-native-callback`、`x-metasec-security-callback-cost`、`x-metasec-oec-security-callback-cost`、`x-metasec-redirect-location-enabled` 及前缀 `x-metasec-`；配套非头串 `security_callback`、`AsyncProcessMssdk`、`mssdk_post/mssdk_config/mssdk_native/mssdk_mode`、`dns_skip_mssdk`。【推断】这些多是 TTNet 内部标注/开关（bypass=跳过签名、cost=耗时打点），未必上行发送；但证明签名在 TTNet 层以回调方式接入且可被 bypass 标记跳过。
  - bd 族：`x-bd-client-key`、`x-bd-kmsv`、`x-bd-lanusk`、`x-bd-lanusv`（与 metasec 内大写 `X-BD-KMSV`/`X-BD-CLIENT-KEY` 对应）。
  - tt 族节选：`x-tt-token`、`x-tt-trace-id`、`x-tt-trace-log`、`x-tt-s-sign`、`x-tt-s-cert-sign`、`x-tt-encrypt-succ/debug`、`x-tt-request-tag`、`x-tt-store-region(-did/-src/-uid)`、`x-tt-abtest`、`x-vc-bdturing-sdk-version`（图灵风控 SDK 版本头）。
- 无 `x-medusa`/`x-helios`/`a_bogus` 明文（全库亦无）。

## 5. 与我们实现（fanqie-lite-api sign/）的差异

我们现状（源码事实）：`sign/mod.rs` Manager 默认 aid=1967、ArgusBean551，生成 `x-ss-req-ticket`（ms）、`x-khronos`（s）、`x-ladon`、`x-argus`，POST 且 body 非空时加 `x-ss-stub`（body MD5 小写 hex），`x-gorgon` 默认关、仅设备注册开启；`argus.rs` 为 protobuf bean→PKCS7→Simon→framing→AES-CBC→base64，bean field 8=`v04.04.05-ov-android`、field 16 install_id 仅探针 HeaderOpts 可填（生产路径恒空）、field 23 子 bean 机型写死；`ladon.rs` 34 轮 ARX；`gorgon.rs` 8404 方案；`v5.rs` 短剧播放 v04.10.03 代（x-khronos/gorgon/argus/ladon/helios/medusa，stub 大写 hex，画像 7.4.3.32/aid 8662）；`abogus.rs` 网页面。密钥/许可等常量硬编码在源码（此处不抄录）。

| 面 | APK 7.4.7.32（静态事实） | 我们 | 差异/风险 |
|---|---|---|---|
| 签名代次 | metasec 明文 `v04.10.03`(+bugfix 串)，无 v04.04 | 主链 bean v04.04.05 代；仅短剧 v5 是 v04.10.03 | **最大代差**。主链靠服务端兼容旧 bean；若上游按版本收紧（如要求 747 画像必须 v04.10 bean），主链签名先失效。静态无法判定收紧时点，需真实探测（不在本路范围） |
| 头名集合 | 五头+req-ticket 仍在 sscronet；另有 bd 族、metasec 标注族、tt-token/trace 等 | 只发五头（gorgon 默认关）+个别端点 x-ss-dp/x-tt-store-region/x-tt-request-tag | bd 族（kmsv/client-key/lanusk/lanusv）我们从不发；若其为密钥协商/风控必需头，缺失可能表现为特定端点/账号风控而非全量失败。metasec bypass/cost 族大概率内部标注，不建议模仿发送 |
| gorgon | 头名字符串与 dex 字段仍在 | 默认关、注册开 | 无冲突证据；不能据字符串断言真机仍发，也不能断言已删 |
| medusa/helios | native+dex 明文 0 命中（metasec 混淆内不可见） | 仅短剧 v5 发 x-medusa/x-helios | 明文缺失≠真机不发（签名头值在 metasec 内生成、头名在 sscronet 拼装，medusa/helios 头名若存在本应在 sscronet 明文出现——它没有）。【推断】7.4.7 主链大概率不发 medusa/helios，或经 metasec 回调以非常量方式注入；短剧面维持现状 |
| x-ss-stub | sscronet 小写 `x-ss-stub`；dex 有大写 `X-SS-STUB`/`X-SS-REQ-TICKET` | 主链小写名+小写 hex；v5 小写名+大写 hex | 头名大小写 HTTP 层不敏感；hex 大小写差异已在两条链分别实测过（既有结论），静态无新证据 |
| Argus bean 内容 | metasec 混淆，bean 字段不可见 | field16 恒空、field23 机型写死、version_name 取 query | 真机 bean 大概率填真实 iid/机型（【推断】）；我们是「能过服务端校验的最小 bean」，与真机逐字段一致性无从静态核对 |
| 画像版本 | 7.4.7.32/74732、arm64-v8a 单 ABI | 默认画像 6.5.1.32，各端点混用 7.1.3/7.2.4/7.3.9/7.4.3 等 | 画像与签名代次耦合：升画像到 747 而不升 bean 代次，可能比维持旧画像更易被风控识别为不一致（【推断】，需探测验证） |
| 内容加密 | Encryptor(ttEncrypt)/dragon_crypt/encrypt.so(ECDH) 三件套并存 | device/crypto.rs TTEncrypt V5 + 章节解密既有实现 | 本路未深挖三者分工；ECDH/AES token 面（libencrypt.so）我们是否有对应实现需另查，不在签名路结论内 |
| a_bogus | APK 全库 0 命中 | 仅网页 API 使用 | 一致：a_bogus 非 App 签名 |

## 6. 未决/后续建议（仅建议，未执行）

1. 主链 bean 升 v04.10.03 代的可行性评估：静态到此为止（metasec 混淆、仅 JNI_OnLoad），下一步只能是真实探测对照（旧 bean+747 画像 vs 旧 bean+旧画像）或动态抓包真机头集合，确认 bd 族/gorgon/medusa 在阅读请求上到底发不发。
2. `libhost.so`（KOM 容器）未解：若后续要全量 native 盘点，需先过 zoin 解压；签名路可暂缓。
3. libencrypt.so 的 ECDH token 面与我们内容解密链的对应关系，值得单开一路核对（符号未混淆，成本低）。

## 附录：lib/arm64-v8a 全部 122 条（按未压缩大小降序，单位 B）

| 文件 | 大小 | APK 内压缩大小 |
|---|---:|---:|
| `libhost.so` | 7667712 | 7631975 |
| `libsscronet.so` | 6252992 | 2636747 |
| `libttffmpeg.so` | 6030536 | 2667121 |
| `liblynx.so` | 4899672 | 2051217 |
| `libmetasec_ml.so` | 4501136 | 1497823 |
| `libttmplayer.so` | 2988272 | 1085717 |
| `liblivestrategy.so` | 2525304 | 857122 |
| `libquick.so` | 2067016 | 796099 |
| `libkrypton.so` | 1772704 | 828726 |
| `libttcrypto.so` | 1250704 | 468570 |
| `libjato.so` | 1218504 | 439203 |
| `libc++_shared.so` | 911696 | 257660 |
| `libanimax.so` | 723352 | 286443 |
| `libtttext.so` | 592648 | 222603 |
| `libbyteVC2dec.so` | 544136 | 261162 |
| `libttheif_dec.so` | 543000 | 203786 |
| `libserval_markdown.so` | 510184 | 189649 |
| `libuniplayer.so` | 493664 | 184596 |
| `libByteVC1_dec.so` | 478608 | 183931 |
| `libprofiler.so` | 471424 | 147231 |
| `libhdiffpatch.so` | 464568 | 195215 |
| `libsysoptimizer.so` | 445216 | 172021 |
| `libdragoncore.so` | 388056 | 109146 |
| `libttboringssl.so` | 367512 | 144759 |
| `libkryptonaudio.so` | 346328 | 130505 |
| `libmonitorcollector-lib.so` | 313744 | 114419 |
| `libworker.so` | 297016 | 94926 |
| `libnapi.so` | 280672 | 88867 |
| `liblynx_markdown.so` | 265352 | 107220 |
| `libimagepipeline.so` | 264328 | 115744 |
| `libvcbasekit.so` | 264328 | 93259 |
| `libmmkv.so` | 249648 | 104771 |
| `liblynxbase.so` | 248608 | 84607 |
| `libbdzstd.so` | 231248 | 123818 |
| `libnpth_unwind.so` | 221960 | 101848 |
| `libkeva.so` | 215680 | 64913 |
| `libyuv.so` | 211016 | 77146 |
| `libkryptonaurum.so` | 198896 | 71753 |
| `libart_sym.so` | 185216 | 54252 |
| `libnpth.so` | 183360 | 77101 |
| `libreparo.so` | 159184 | 49979 |
| `libserval_svg.so` | 151680 | 57582 |
| `libbdsword.so` | 150352 | 56192 |
| `libbdmpg123.so` | 150136 | 55639 |
| `libbrotlicommon.so` | 149256 | 59278 |
| `libalog.so` | 133544 | 63682 |
| `librelaxui.so` | 133144 | 38891 |
| `libgeckox_bspatch.so` | 119768 | 45337 |
| `liblynx_v8_bridge.so` | 117040 | 31865 |
| `libkryptonaudioaudioeffect.so` | 116824 | 32460 |
| `libkryptonaudioogg.so` | 116752 | 56157 |
| `libnpth_dumper.so` | 106280 | 48623 |
| `libbdheif.so` | 101920 | 37780 |
| `libdragon_crypt.so` | 101440 | 46915 |
| `liblynx_text_service.so` | 100768 | 29454 |
| `libnuwa.so` | 100560 | 37201 |
| `libanimax_napi.so` | 84104 | 19484 |
| `libTTHighlight.so` | 84032 | 33464 |
| `libanimax_textra.so` | 83984 | 21145 |
| `libsliver.so` | 83984 | 34034 |
| `libEncryptor.so` | 83928 | 24691 |
| `libshadowhook.so` | 79440 | 34444 |
| `libmannorarmor.so` | 72528 | 31055 |
| `liblynxgfx.so` | 68872 | 23362 |
| `libtailor.so` | 67664 | 24792 |
| `libTxtParser.so` | 67616 | 30596 |
| `libiesapplogger.so` | 67616 | 23905 |
| `liblynxsecurity.so` | 67528 | 16455 |
| `libtexturerender_native.so` | 67480 | 23219 |
| `libnpth_heap_tracker.so` | 67048 | 29216 |
| `libbytehook.so` | 59064 | 26037 |
| `libnpth_vm_monitor.so` | 55968 | 23966 |
| `libgifimage.so` | 51696 | 15308 |
| `libgodzilla-sysopt.so` | 51320 | 22606 |
| `libturbo.so` | 51312 | 17150 |
| `libbitmapmonitor.so` | 51304 | 18624 |
| `liblynxtrace.so` | 51232 | 3755 |
| `liblynxservice.so` | 51224 | 5353 |
| `libvideodec.so` | 51224 | 17820 |
| `libanimax_bytevc1.so` | 51216 | 7711 |
| `liblynx_service_api.so` | 51216 | 2967 |
| `liblynx_krypton.so` | 51144 | 6961 |
| `libbrotlidec.so` | 50952 | 20965 |
| `libpl_droidsonroids_gif.so` | 42464 | 18805 |
| `libnpth_xasan.so` | 40984 | 18158 |
| `libnpth_fd_tracker.so` | 39472 | 15748 |
| `libwhisper.so` | 38584 | 16825 |
| `libkryptonaudioeffect.so` | 36848 | 11838 |
| `libnative-filters.so` | 34824 | 12126 |
| `libttmverifylite.so` | 34672 | 8599 |
| `libcovode_number.so` | 34640 | 9227 |
| `libvcnverifylite.so` | 34640 | 8414 |
| `libwatson.so` | 34640 | 8202 |
| `libavmdlbase.so` | 34568 | 8049 |
| `libnpth_ref_monitor.so` | 28040 | 11322 |
| `libnpth_repair.so` | 27896 | 10597 |
| `libnpth_dl.so` | 27352 | 12226 |
| `libweibosdkcore.so` | 26136 | 10538 |
| `libnpth_unw.so` | 26016 | 10896 |
| `libcommon-logic.so` | 21560 | 11120 |
| `libzoin.so` | 20208 | 9697 |
| `libart_method_ext.so` | 18560 | 3551 |
| `libencrypt.so` | 18424 | 2971 |
| `libn.so` | 18304 | 1888 |
| `libgecko_encrypt.so` | 18200 | 2817 |
| `libbuffer.so` | 18184 | 3386 |
| `libvcnverify.so` | 18184 | 3426 |
| `libvctfo.so` | 18184 | 1998 |
| `libttmverify.so` | 18112 | 3206 |
| `libcollect_hook.so` | 18024 | 7187 |
| `libnpth_logcat.so` | 16856 | 7439 |
| `libkomprese-decompressor.so` | 16248 | 8814 |
| `libnpth_tls_monitor.so` | 15904 | 7086 |
| `libnslinker.so` | 13824 | 4812 |
| `libinterstellar.so` | 12592 | 4532 |
| `libandroidx.graphics.path.so` | 10096 | 4271 |
| `libTTWebViewSdkFlipped.so` | 8744 | 3240 |
| `libTuringYuvUtils.so` | 8264 | 3379 |
| `libflipped.so` | 7384 | 2882 |
| `libnpth_bt.so` | 7344 | 2822 |
| `libnpth_fp_unw.so` | 6112 | 2403 |
| `libshadowhook_nothing.so` | 1112 | 300 |

注：除 `libhost.so`（非 ELF，见 §1）外，其余 121 条均为 ELF64 AArch64 stripped shared object。
