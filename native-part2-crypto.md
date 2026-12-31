# native 逆向路2：解密 / 媒体相关 .so 静态分析

- 对象：`~/workspace/fanqie-apk/fanqie.apk`，包名 `com.dragon.read`，版本 7.4.7.32 / 74732，SHA256 `46f29f25c1c075e87ca808fbf1a5cf6434023ce4236b35f7e3df2e897e8ed247`（与 `apk-reverse-report.md` 一致，本轮复核一致）
- 对照代码：`~/workspace/fanqie-lite-api/repo`，HEAD `b830faa`，`crates/fqapi-core`
- 方法：`unzip -l` 清单 + 抽取 .so 后 `readelf -h/-d/-S`、`nm -D`、`strings`；dex 侧只查既有 `all-strings.txt` 与 `dex/classes2.dex` 字符串。未运行 APK、未反编译、未抄代码、未记录任何密钥/令牌值（下文凡涉及硬编码字面量只记存在与类型）。
- 范围：章节解密、漫画 AES、视频 CENC/DRM、字体/混淆。签名（metasec 等）不在本路，只在混淆一节带一句。

## 0. 总览

- APK 内共 **122 个 .so，全部 `lib/arm64-v8a/`**，无其它 ABI。
- 其中 **121 个是 ELF64 AArch64 共享库，1 个不是 ELF**：`libhost.so`（7,667,712 B，魔数非 `\x7fELF`，为打包/加密容器形态，见 §5）。
- 解密/媒体面没有单一「全能解密库」，而是四层分工：
  1. **小而专的 JNI 助手库**：`libencrypt.so`（DH/AES token）、`libvideodec.so`（视频 URL 签名/AES-CBC）、`libdragon_crypt.so`（强混淆，动态注册）、`libEncryptor.so`（`ttEncrypt`）、`libgecko_encrypt.so`（Gecko 请求加密，与内容解密无关）。
  2. **通用密码学底座**：`libttcrypto.so`（OpenSSL 系 libcrypto）+ `libttboringssl.so`（其上 libssl），被 cronet/ffmpeg/lynxsecurity 等链接。
  3. **媒体栈**：`libuniplayer.so`（选流/spade 字段）→ `libttmplayer.so`（播放器，MediaCodec 硬解 + ByteVC1/2 软解）→ `libttffmpeg.so`（定制 FFmpeg，含自研 DRM 注册面与 CENC 解析）+ `libByteVC1_dec.so` / `libbyteVC2dec.so`。
  4. **Java/Kotlin 层做实际内容解密**：漫画 GCM、章节 DH 的业务编排都在 dex，native 只供参数/token/底座（证据见 §2、§3）。

相关库清单（大小为 APK 内条目大小）：

| 库 | 大小 | 角色（静态事实） |
|---|---:|---|
| `libdragon_crypt.so` | 101,440 | 仅导出 `JNI_OnLoad`；字符串强混淆（§5） |
| `libencrypt.so` | 18,424 | DH 参数与 AES token 的 JNI 助手（§2） |
| `libEncryptor.so` | 83,928 | 仅导出 `JNI_OnLoad`，含 `ttEncrypt` 字符串与自定义 `.mytext` 节 |
| `libgecko_encrypt.so` | 18,200 | `Java_com_bytedance_geckox_net_RequestExecutor_encrypt`，Gecko 请求面 |
| `libttcrypto.so` | 1,250,704 | OpenSSL 系 libcrypto，2445 个动态符号 |
| `libttboringssl.so` | 367,512 | libssl，`NEEDED libttcrypto.so`，558 个动态符号 |
| `libuniplayer.so` | 493,664 | 选流层，含 `spade`/`spade_a`/`decryption_key` 等字段字符串 |
| `libttmplayer.so` | 2,988,272 | 播放器，链接 ByteVC1/2、ttffmpeg |
| `libttffmpeg.so` | 6,030,536 | 定制 FFmpeg，含自研 DRM/CENC 面（§4） |
| `libvideodec.so` | 51,224 | 视频 URL 解码/签名/AES-CBC128 助手 |
| `libByteVC1_dec.so` | 478,608 | ByteVC1 软解，111 个动态符号 |
| `libbyteVC2dec.so` | 544,136 | ByteVC2 软解，38 个动态符号 |
| `libbdheif.so` / `libttheif_dec.so` | 101,920 / 543,000 | HEIF/动图解码，后者链接 ByteVC1/2 |
| `libimagepipeline.so` | 264,328 | Fresco 图片管线 native 部分，仅 8 个动态符号 |
| `libtttext.so` | 592,648 | 阅读器排版/字体度量（§5） |
| `libTxtParser.so` | 67,616 | 本地 TXT 分章解析 |
| `libdragoncore.so` | 388,056 | 业务 native 胶水（广告/会员判断等），非解密库 |
| `liblynxsecurity.so` | 67,528 | Lynx 签名校验，链接 `libttcrypto.so` |
| `libhost.so` | 7,667,712 | 非 ELF 容器（§5） |
| `libmetasec_ml.so` | 4,501,136 | 签名面（非本路），仅导出 `JNI_OnLoad` |

依赖关系要点（全 122 库 `NEEDED` 扫描）：

- `libttcrypto.so` 的链接者：`libttboringssl.so`、`libsscronet.so`、`libttffmpeg.so`、`liblynxsecurity.so`、`libttmverify*.so`、`libvcnverify*.so`。即通用 crypto 只服务网络/媒体/校验栈，**章节/漫画解密的小库（dragon_crypt/encrypt/Encryptor/videodec）一律只链接 libc/libm/libdl，不链接 ttcrypto**——它们自带实现或回 Java 层借 `javax.crypto`。
- `libttmplayer.so` 链接 `libByteVC1_dec.so`、`libbyteVC2dec.so`、`libttffmpeg.so`、`libvcbasekit.so`；`libuniplayer.so` 链接 `libttmplayer.so`、`libttffmpeg.so`、`libsscronet.so`。
- 个别 `NEEDED` 在 APK 内无对应文件（如 `libvcn.so`、`libskity.so`、`libtttext_lite.so`、`libnapi_v8.so`），应为运行时下发/系统侧提供，静态包内不可见——这是事实记录，不推断其内容。

## 1. 通用密码学底座：libttcrypto / libttboringssl

- `libttcrypto.so` 是 OpenSSL 系 libcrypto 的完整构建：导出 `AES_cbc_encrypt`、`AES_ctr128_encrypt`、`AES_ecb_encrypt`、`AES_cfb128_encrypt`、`AES_ofb128_encrypt`、`AES_CMAC`、`AES_wrap_key` 等，以及 EVP 面 `EVP_aes_{128,192,256}_{cbc,ctr,ecb,gcm,ofb}`、`EVP_des_*`、`EVP_rc4`。本轮 grep 未见 `EVP_chacha*` / `EVP_sm4*` 导出（即此构建未暴露 ChaCha20/SM4 的 EVP 入口；不等于内部无此算法）。
- `libttboringssl.so` 在其上提供 SSL 面（558 个符号，含 `OPENSSL_init_ssl` 等），`libsscronet.so` 同时链接两者——网络栈走自带 BoringSSL/OpenSSL 混搭，而非系统 Conscrypt。
- 对我们的意义：上游客户端的 TLS 与媒体解密共用同一 crypto 底座；我们服务端用 RustCrypto（`aes`/`cbc` 等）是等价替代，无需对齐实现，只需对齐算法/模式/参数。APK dex 字符串中出现的模式全集为 `AES/{CBC,CTR,ECB,GCM}`（含 NoPadding/PKCS5/PKCS7 变体），与我们已用集合一致，未见新模式。

## 2. 章节解密

### 2.1 libencrypt.so：DH 参数与 AES token 的极小助手

- 18,424 B，`.text` 仅 0x374 B，只链接 libc/libm/libdl，导入仅 `strlen` 与栈保护等——**它不做任何加解密运算**，只是存取参数。
- 导出符号（C++ mangled，解码后）：`get_dh_p` / `get_dh_g` / `get_dh_aes_token` / `get_aes_token` / `set_aes_token`，及对应 JNI 包装 `_get_dh_p`、`_get_dh_g`、`_get_dh_aes_token`、`_get_aes_token`、`_set_aes_context`；数据符号 `p`、`q`、`aes_token`、`dh_aes_token`。
- 字符串给出 Java 侧契约：类 `com/bytedance/novel/encrypt/Encrypt`，方法 `setAesContextInner(String,String)`、`getDHPInner`、`getDHGInner`、`getDHAESTokenInner`、`getAESTokenInner`（均为 `Inner` 后缀，说明 Java 层还有一层封装/缓存）。
- dex 侧对应类族：`com/bytedance/novel/encrypt/Encrypt`、`EncryptType`、`EncryptState`、`ecdh/ECDH`，及 `com/bytedance/novel/base/encrypt/EncryptConfig`（含 `useECDH` 配置项）。即章节加密存在 **DH 与 ECDH 两条路线并存**，由配置切换；`EncryptType`/`EncryptState` 是其状态机。另有指标字符串 `reader_chapter_decrypt_duration`、`reader_chapter_decrypt_status`、`decryptChapterInfo()`。
- 结论：DH 的 p/g 与 AES token 以 native 数据形式下发、Java 层完成握手与 AES 运算。这与我们 `upstream/dh.rs` 的形态对应：我们把 DH 素数（3071-bit 级、g=2）与请求密钥写在代码里、共享秘密取前 32 字节作 AES-256-CBC 密钥、IV 前置于密文。APK 侧 p/g 存在 native 数据段这一事实，与「参数固定、非每请求协商」一致；**本轮未读取/未记录 p、g、token 的值**，也未验证与我们常数是否逐字节相同——那需要读数据段，属于取密钥材料，不在本路授权内。差异风险点单列在 §6。

### 2.2 libdragon_crypt.so：强混淆的动态注册库

- 101,440 B，`.text` 约 0xED10 B、`.rodata` 约 0x5704 B，**仅导出 `JNI_OnLoad`**，类名/方法名/算法字符串全部不可见：`strings -n 6` 仅 166 条，过滤 crypto/reader/font 等关键词零命中（除库名与工具链注释）。
- 导入面极小：`malloc/free/memcpy/strlen/strstr/sscanf/strcpy_chk` 与 `rand/srand/time`。`rand/srand/time` 的出现与字符串运行时解混淆/随机填充的常见形态一致（推断，标注为推断）。
- dex 中 `dragon_crypt` 字符串出现在 `classes2.dex`（`System.loadLibrary` 名），但静态字符串无法还原其 Java 类与方法签名——注册表在运行时由混淆数据解出。
- 因此本轮**不能**从静态面确认 dragon_crypt 具体承担章节解密的哪一步（候选：内容解密、字体映射、本地缓存加密）。只能确认：它是阅读业务专属（命名 dragon）、刻意抗静态分析、且不依赖 ttcrypto。任何「dragon_crypt 就是 X 算法」的说法都超出本轮证据。

### 2.3 libEncryptor.so 与 ttEncrypt

- 83,928 B，仅导出 `JNI_OnLoad`，字符串含 `ttEncrypt`；dex 侧有 `com/bytedance/frameworks/encryptor/EncryptorUtil`。节表含自定义可执行节 `.mytext`（0x158 B，AX 标志），导入含 `rand/srand/time`，与 dragon_crypt 同属「字符串/代码混淆」家族。
- 定位推断（标注推断）：`ttEncrypt` 与我们 `device/crypto.rs::tt_encrypt`（设备注册/请求体加密：gzip + SHA-512 派生 AES-128-CBC）同名同域，应为同一协议的客户端实现；本轮未做字节级对照。

### 2.4 libgecko_encrypt.so（非内容解密，排除项）

- 导出 `Java_com_bytedance_geckox_net_RequestExecutor_encrypt` 与 `encrypt_request_params` 等，字符串引用 `com/bytedance/geckox/utils/MD5Utils`；内含一串长 base64 形态字面量（疑似密钥/盐材料，未记录值）。
- 这是 Gecko（资源下发）请求参数加密，与章节/漫画/视频内容解密无关，列此以免误判。

### 2.5 与 fqapi-core 对照（章节）

| 面 | APK 事实 | 我们实现 | 差异 |
|---|---|---|---|
| 旧式章节正文 | dex 有 `AES/CBC/*` 全集；native 只供 token | `crypto::decrypt_upstream`：base64 → `[iv:16][ct]` → AES-128-CBC → 去 pad → 可选 gzip | 形态一致；我们另加 gzip 炸弹上限与严格 unpad 变体，属服务端硬化，非协议差异 |
| DH 章节 | `libencrypt` 供 p/g/token，Java 编排；另有 ECDH 路线与 `useECDH` 开关 | `upstream/dh.rs`：固定素数、g=2、共享秘密前 32 B 作 AES-256-CBC 密钥；`dhcontent.rs` 接线 | **ECDH 路线我们未实现**；若上游对新版本/新设备切 ECDH，DH 路可能被降级或拒绝（风险，未实测） |
| CM/full | dex 未在本轮定位到对应 native 库（应为 Java 层） | `upstream/cm.rs` DH 握手 + AES-128-CBC 包公钥，`full.rs` 逐 item 解密 | 无 native 证据冲突 |
| 设备 ttEncrypt | `libEncryptor.so` + `EncryptorUtil` | `device/crypto.rs::tt_encrypt/tt_decrypt_response` | 同名同域，未字节对照 |

## 3. 漫画 AES

- **没有漫画专用 native 解密库**。dex 证据链完整指向 Java 层 GCM：
  - 日志/指标字符串：`decryptGCMForComic byteArray is null, pageData=%s`、`DECRYPT_COMIC_CHAPTER_CONTENT`、`comic_decrypt_duration`、`comic_image_load_decrypt_error`；
  - 模型类：`com/dragon/read/component/comic/impl/comic/model/EncryptImagePageData`、`EncryptLargeImagePageData`（含 `PicInfosWrapper`）；
  - 字段：`encrypt_key`、`encrypt_key_verion`（上游拼写即如此）、`picInfos`、`encrypt_web_uri`（与我们 manga 模型字段逐一对应）。
- 图片解码 native 面与解密分离：`libimagepipeline.so`（Fresco）仅 8 个动态符号；`libbdheif.so`/`libttheif_dec.so` 做 HEIF/动图帧解码（后者甚至链接 ByteVC1/2 解码器复用其帧解码），字符串中无 AES/decrypt 命中。即顺序为 Java 解密 → Fresco/HEIF 解码。
- 与我们对照：`endpoints/manga.rs` 章节体走 `decrypt_upstream`（AES-128-CBC），图片走手写 AES-256-GCM（12 B nonce 前缀 + 16 B tag 后缀，GHASH 自实现，`decrypt_manga_image`），`manga/download.rs` 有界并发下载解密。APK 的 `decryptGCMForComic` 证实 GCM 路线与字段形态一致；**nonce/tag 的具体布局 APK 静态面未给出**，我们的布局来自既有实测验证（真实密文已验），不因本轮改变。`encrypt_key_verion` 字段我们未建模——若上游升版密钥格式，这是现成的版本信号，值得在 manga 解析里至少透传/记录（候选，见 §6）。
- 附带发现（听书）：dex 建表语句显示听书下载落盘带 `is_encrypt` + `encrypt_key` 列（`t_audio_download_result/status`），另有 `ssreader_local_tts_decrypt_duration` 指标。我们 `audio.rs`/`audio_text.rs` 无 decrypt/encrypt_key 处理——若听书下载文件本身是加密落盘、播放时本地解密，则我们拿到的直链形态可能与 App 落盘形态不同；本轮只有表结构证据，未确认加密算法与密钥来源，列为待核。

## 4. 视频 CENC / DRM

### 4.1 选流层：libuniplayer.so

- 仅导出 `JNI_OnLoad`（+ C++ typeinfo），字符串含字段名全集：`spade`、`spade_a`、`encrypt_info`、`decryption_key`、`decryption_key_not_encoded`、`decryption`、`codec_type`、`is_bytevc1`、`bytevc2`。dex 侧同样有 `spade_a=`、`encrypt_info=`、`decryption_key=`、`decryption_key_not_encoded=` 的日志拼接串。
- 这与我们 `video.rs` 的字段消费一致：`decrypt_spade_url`（spade URL 以 AES-128-CBC 解，密钥/IV 由 key_seed 经双层 SHA-512 派生）、`derive_spade_content_key`（由 `spade_a` 派生 16 B 内容密钥）、`encrypt_info.spade_a` 回退路径。APK 侧 `decryption_key_not_encoded` 的存在提示还有一条「密钥未编码」的直给形态，我们代码中未见对应分支名——是否已覆盖需对照真实响应样本，本轮静态面只能标记。

### 4.2 播放器与定制 FFmpeg：自研 DRM，而非 Widevine

- `libttffmpeg.so` 是深度定制的 FFmpeg：构建串可见 `--enable-drm`、`--enable-protocol=crypto`、`--enable-openssl --enable-boringsslverify`，解码器白名单含 h264/vp8/vp9/aac/opus 等，**不含 hevc 软解**，parser 含 `byte_vc1`，且 `--disable-demuxer=dash --disable-demuxer=bytevc2`。
- 自研 DRM 注册面（导出符号）：`tt_register_drm`、`av_drm_open/decrypt/close`、`av_idrm_open/close`、`av_aes_gcm_256_decrypt`（内部用 `EVP_aes_256_gcm`）、`av_aes_ctr_*`、`av_aes_crypt`。`libttmplayer.so` 导入其中 `tt_register_drm`、`av_aes_gcm_256_decrypt`、`av_aes_alloc/init/crypt`——即播放器把 DRM 回调注册进 FFmpeg，样本解密在 demux/decode 管线内完成。
- CENC 解析证据（字符串）：`CENC-AVC: nal size %d remaining %d`、`Missing schm or tenc`、`invalid default_constant_IV_size in tenc atom`、`Hit EOF while reading senc`、`Ignoring duplicate encryption info in senc`、`Failed to seek for auxiliary info, will only parse senc atoms for encryption info`、配置串 `Configures the encryption scheme, allowed values are none, cenc-aes-ctr`。即 scheme 只认 **cenc-aes-ctr**；本轮在 ttffmpeg/ttmplayer 字符串中**未见 `cbcs`/`cens`**。
- 其它形态：`ff_flv_senc_decrypt_frame`（FLV 容器内 senc 解密）、`Unable to read hls_drm_io file %s` 与 `enable_intertrust_drm`/`drm_type`/`drm_downgrade`（HLS DRM IO 与 Intertrust 选项）、`urn:marlin:kid:%s` 与 `local time decrypt failed`、`<%s,%s,%d>drm open failed`（ttmplayer）。Marlin/Intertrust 是 DRM 体系名，但静态面只见 kid URN 与开关字符串，未见许可证获取流程证据。
- **未见 Widevine/PlayReady/MediaDrm**：ttmplayer/uniplayer/ttffmpeg/videodec 字符串中无 `MediaDrm`/`MediaCrypto`/`widevine`/`pssh`/`provision` 命中；dex 全字符串中 `playready` 仅出现于 MIME 类型串 `video/vnd.ms-playready.media.pyv`（ExoPlayer 通用表），无 Widevine UUID/类名证据。`libttmplayer.so` 用 `AMediaCodec_*` 做硬解，但无 secure codec / MediaCrypto 证据。结论：在此 APK 静态面内，短剧 DRM 是**自研 spade + CENC-CTR + FFmpeg 内解密**，不走 Android 平台 DRM。
- ByteVC 面：`libByteVC1_dec.so`（111 符号，`ByteVC1_dec_create/decode/get_frame` 等）与 `libbyteVC2dec.so`（38 符号）为纯软解库，只链接 libc/liblog；ttffmpeg 只带 byte_vc1 parser、禁用 bytevc2 demuxer——ByteVC2 的解封装/解码全在播放器自有管线。`libanimax_bytevc1.so`（51,216 B）为动效侧 ByteVC1 复用。

### 4.3 libvideodec.so：URL 签名/解码助手

- 51,224 B，仅导出 `JNI_OnLoad`，动态注册类 `com/ss/ttm/ttvideodecode/Native`，方法名明文可见：`_getDecodedStr([B[B)Ljava/lang/String;`、`_getSupportedMethod`、`_getSignature`、`_encryptAesCbc128([B[B)[B`。
- 它通过 JNI 反射回 Java 做 `HmacSHA1`（`javax/crypto/Mac` + `SecretKeySpec` 字符串齐全），自身只做 AES-CBC-128 与字符串变换；内含一串硬编码 hex 字面量（疑似密钥材料，未记录值）与大面积混淆字符串表（与 dragon_crypt 共享同一混淆指纹，见 §5）。
- 定位：视频 URL 的解码/签名助手，与样本级 CENC 解密无关；与我们 spade URL 解密同域但入口不同（我们走 key_seed 派生，它走硬编码材料 + HmacSHA1 签名）。若上游 URL 形态切换到 `_getSignature` 路线，我们现有 spade 路径可能不够——静态面无法确认两条路线的触发条件，列为观察项。

### 4.4 与 fqapi-core 对照（视频）

| 面 | APK 事实 | 我们实现 | 差异 |
|---|---|---|---|
| spade URL/内容密钥 | uniplayer 字段全集含 `decryption_key_not_encoded` | `decrypt_spade_url` + `derive_spade_content_key`（16 B） | 主路一致；`_not_encoded` 直给形态未确认覆盖 |
| CENC scheme | 只认 `cenc-aes-ctr`，解析 `schm/tenc/senc`，含 constant IV 校验 | `video.rs` CENC 索引：解析 `tenc` IV size + `senc` 子样本，AES-CTR 连续 keystream，Range 按需解密，`sinf→free` 头改写 | **一致**：我们同样只做 CTR、无 cbcs pattern 处理，与 APK 能力面吻合；我们另有缓存文件状态机（Encrypted/Clear/Unknown）属服务端增量 |
| 容器形态 | MP4 senc + FLV senc + HLS drm_io 三形态 | 只处理 MP4 CENC（`.ts` 明确不走 CENC 解密） | FLV/HLS 加密形态我们未覆盖；短剧现行下发若仍是 MP4 则无影响，属形态风险 |
| 样本解密位置 | FFmpeg 管线内 `av_drm_decrypt` + AES-256-GCM 助手 | 服务端 Range 解密后回明文 | 等价替代；注意 APK 另有 `av_aes_gcm_256_decrypt`，提示个别形态用 GCM-256 包裹（可能为密钥/元数据，非样本），我们无对应物 |
| 编解码 | h264/vp8/vp9 软解 + MediaCodec 硬解 + ByteVC1/2 软解；无 hevc 软解 | `codec_fallback` 换 AVC、`bytevc2` 门控（声明自带转码才放行） | 与 APK 能力面自洽：ByteVC2 只有自带解码器能播，我们的门控口径正确 |
| 平台 DRM | 无 Widevine/PlayReady/MediaDrm 证据 | 无 | 一致，无需接入 |

## 5. 字体 / 混淆

### 5.1 字体面：排版库与下发字体，无字体解密库

- `libtttext.so`（592,648 B，1163 个符号）是阅读器排版引擎：`Java_com_ttreader_tttext_TTTextLayout_*`、`FontCache_native*`（含 `nativeSetChineseMeasureOpt`）、`JavaFontCalculator`/`JavaShaper`（回 Java 度量字形）、`DrawGlyphs`。字符串中无 decrypt/encrypt/aes 命中——它做布局与字形度量，不做字体解密/映射还原。
- `libTxtParser.so` 做本地 TXT 分章（`nativeAnalyse/nativeGetChapterByIndx/nativeGetContent` 等）与 UTF-8 工具（`ttoffice::U8String`），无加密面。
- `libkrypton.so`（1.7 MB）为 Lynx Canvas/Skity 渲染，含 FontManager/SkityTextLayout 与 `/system/fonts/` 回退，与阅读字体无关。
- APK 内置字体极少且都是 UI 数字/装饰字体（`DouyinNumberJR-Medium123.ttf` 2,440 B、`DouYinFaXianSansBold.ttf`、`cj_pay_number_condensed_medium.otf`、`poiret_one_regular.ttf`、`roboto_regular.ttf`），**没有阅读正文字体包**。正文字体走下发：dex 有 `GET /reading/reader/font/get/` 与 `reader/font/get_font_types/`（与既有报告 P2 #17 一致），`com/dragon/read/kmp/reader/font/*` 类族被混淆为单字母名。
- 本轮未发现「字体文件加密」或「字形映射表 native 还原」的证据：无对应库、无对应字符串。若正文存在字体混淆（PUA 码位映射类），其还原逻辑应在 dex 的 font 类族或 dragon_crypt 内，静态字符串面不可见——明确标为未证实，不下结论。
- 我们对照：fqapi-core 无字体处理（仅 `font_scale=100` 参数与静态文件 MIME 表）。若上游正文下发的是混淆码位 + 下发字体，我们当前直出正文的形态需要字体配套才可读；既有实测正文可读，说明现行路线未启用或已在服务端还原。此为观察项，非已证缺口。

### 5.2 混淆面

- **字符串混淆家族**：`libdragon_crypt.so` 与 `libvideodec.so` 的 `.rodata` 共享同一混淆表指纹（相同的乱序字符表片段在两库中重复出现），`libEncryptor.so` 另有自定义可执行节 `.mytext`。三者共同特征：仅导出 `JNI_OnLoad`、动态注册、导入含 `rand/srand/time`（videodec 除外，其方法名明文、只混淆数据表）、不链接 ttcrypto。推断为同一套 native 保护工具链的不同强度配置（推断）。
- **`libhost.so` 非 ELF**：7.67 MB，魔数非 ELF，`file` 判为 data。它是包内最大的「.so」，静态面无法用 readelf/nm 分析；形态上是打包/加密容器（运行时展开）。其内容与解密/媒体的关系本轮不可证，不推断。
- `libmetasec_ml.so`（签名面）同样仅导出 `JNI_OnLoad` 且符号表为空，与 dragon_crypt 同属抗静态形态；细节归签名路，本路不展开。
- dex 侧混淆：业务类名大面积单字母化（如 `kmp/reader/font/a`…`z`、`a0`…），但接口路径、字段名、指标名明文保留——与既有报告「未加固壳、字符串明文」一致。

## 6. 差异与候选（排序）

1. **ECDH 章节路线未实现（中）**：APK 有 `ecdh/ECDH` + `EncryptConfig.useECDH` 开关与 DH 并存。我们只有 DH（`dh.rs`）与 CM 两路。若上游按版本/设备切 ECDH，章节解密可能失效。静态面给不出触发条件与曲线参数，下一步应是真实探测时留意响应头/字段形态变化，而非盲目实现。
2. **`decryption_key_not_encoded` 形态未确认（中）**：uniplayer/dex 均有此字段，我们 spade 路只处理编码形态。建议拿真实 video 响应样本核对该字段出现条件与我们 `decrypt_variant_entry` 的覆盖。
3. **FLV/HLS 加密形态未覆盖（低-中）**：APK 有 `ff_flv_senc_decrypt_frame` 与 `hls_drm_io`，我们只解 MP4 CENC。现行短剧 MP4 下发下无影响；若出现 `.flv`/HLS 加密源，需另行评估。
4. **漫画 `encrypt_key_verion` 未建模（低）**：现成版本信号，建议 manga 解析至少透传/日志，密钥格式升版时能第一时间察觉。
5. **听书落盘加密未核（低）**：`is_encrypt`+`encrypt_key` 表结构存在，我们 audio 面无对应处理。需先确认直链文件是否即加密形态，再决定是否要解密层。
6. **字体下发/混淆未证实（观察）**：`reader/font/get/` 存在但无字体解密证据；我们无字体面。现行正文可读则不动，上游若启用字体混淆会有明显症状（正文乱码），届时再查 dex font 类族。
7. **dragon_crypt / libhost.so 不可静态还原（边界）**：两者是本轮证据边界。dragon_crypt 的具体职责、libhost 容器内容，均需动态分析或更深逆向，超出「strings/nm/readelf 只取事实」的授权与方法。

## 7. 证据边界

- 本轮全部结论来自静态字符串/符号/节表/依赖关系，未运行、未反编译、未读数据段密钥材料。凡标「推断」处均为形态推断。
- 「未见 X」类结论（如 Widevine、cbcs、ChaCha/SM4 EVP）的范围是本轮实际 grep 的库与 dex 字符串全集，不等于全包绝对不存在（libhost.so 容器与 dragon_crypt 混淆区不可见）。
- 与我们代码的对照基于 HEAD `b830faa` 的 `crates/fqapi-core`；未做真实上游探测验证。
