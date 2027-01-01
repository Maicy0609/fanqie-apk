# ECDH 章节内容加密面 findings

- 对象：番茄小说 Android `com.dragon.read` 7.4.7.32 / 74732，APK SHA256 `46f29f25c1c075e87ca808fbf1a5cf6434023ce4236b35f7e3df2e897e8ed247`
- 方法：dex 静态反汇编（androguard）定位 `com/bytedance/novel/encrypt/*` 与混淆实现类 `fc1/*`，注解解析取 Retrofit 参数名；配方用独立 Python 实现自洽验证（`work/ecdh_recipe_check.py`），并经 fanqie-api-collection 本地服务真实上游请求验证（见 §5）。
- 结论先行：**ECDH 路线完整存在于客户端，曲线 secp256r1，线格式与 DH 路同构**；是否启用由服务端下发配置 `novel_encrypt_config.advanced` 决定，客户端默认关。请求以 query `advanced=1` 向服务端声明。

## 1. 类与开关（已证）

| 类 | 角色 |
|---|---|
| `com/bytedance/novel/encrypt/Encrypt` | DH 实现（native 供 p/g/token，`fc1/d` 接口实现） |
| `com/bytedance/novel/encrypt/ecdh/ECDH` | 只持有 `ecParameterSpec`（lazy）：`ECGenParameterSpec("secp256r1")` |
| `fc1/b`（混淆名） | ECDH 实现（同 `fc1/d` 接口：生成密钥对 / 导出公钥 / 解密） |
| `fc1/a` | AES/CBC/PKCS7Padding 解密助手（key, iv, ct） |
| `fc1/c` | 编排：读响应头 `c`/`y`，`c==1`（EncryptState.NORMAL）时解密正文 |
| `com/bytedance/novel/encrypt/EncryptType` | 枚举 DH / ECDH |
| `com/bytedance/novel/base/encrypt/EncryptConfig` | `a()` 读 `EncryptSetting.useECDH`（lazy 缓存） |
| `com/bytedance/novel/base/encrypt/EncryptSetting` | `@SettingKey(key="novel_encrypt_config")`，字段 `useECDH` 的 Gson 名为 **`advanced`**，`createDefault()` 不赋值 → **默认 false** |

触发条件：`SettingsManager` 里的 `novel_encrypt_config` 配置（服务端下发类设置）`advanced=true` 时走 ECDH，否则 DH。客户端本地无其它触发（版本/设备判断未见）。

## 2. 请求面（已证，`RequestChapterContent.onNext` + 接口注解）

接口 `GetNovelChapterDetailInterface.get`，路径 `api/novel/book/reader/content/v1`，参数：

| 参数 | 位置 | 值 |
|---|---|---|
| `y` | Header | `base64(iv16 ‖ AES-128-CBC-PKCS7(pubkey_bytes, dh_aes_token, iv))`，与 DH 路完全同构 |
| `book_id` / `item_id` | Query | 书/章 id |
| `support_image` | Query | 1 |
| （bool） | `@AddCommonParam` | 公共参数开关，非线格式 |
| `epub_parser_level` | Query | 0 |
| `advanced` | Query | **useECDH 的布尔值**（ECDH 时 1） |

ECDH 时 `pubkey_bytes` = 65 字节未压缩 SEC1 点 `04 ‖ X(32) ‖ Y(32)`（`fc1/b.c()` 拼装，坐标左补零到 32B）；DH 时为 `BigInteger.toByteArray()`。`dh_aes_token` 两路共用（`Encrypt.d()` 解 hex，libencrypt.so 供值）。

## 3. 响应与解密（已证，`fc1/c.a` + `fc1/b.a`）

- 响应头 `c`：EncryptState 值，`1=NORMAL` 才解密（0=NO，2=CLIENT_FAILED，3=SERVER_FAILED，4=PARA_FAILED）；`y`：服务端公钥 base64。
- ECDH 服务端公钥同为 65B 未压缩点，客户端取 `[1..33)`、`[33..65)` 为 X/Y，`KeyAgreement.getInstance("ECDH")` 求共享秘密。
- 密钥切片与 DH 路同一段逻辑：数共享秘密前导零个数 `z`，取 `[z..z+32)`（越界时取尾 32B）作 AES-256 密钥。P-256 秘密恒 32B，前导零极罕见。
- 正文：`data.content` base64，`[0..16)` 为 IV，其余 AES-256-CBC/PKCS7 解密 → UTF-8 正文。

与 registerkey 无关：registerkey 是设备 secret_key 下发面，ECDH 只在章节内容面，不涉及账号/Cookie。

## 4. 与现有实现对照

fanqie-api-collection 的 DH 路（`upstream/dh.rs` + `endpoints/dhcontent.rs`）与上述 DH 分支逐项吻合（y 头格式、c/y 响应头、iv 前置、秘密前 32B）。ECDH 分支此前未实现；本次已在分支 `feat/ecdh-content` 落地：`upstream/ecdh.rs`（P-256，复用 num-bigint 零新依赖，服务端点 on-curve 校验），`FQ_CONTENT_ECDH=1` 开关启用并带 `advanced=1`，失败自动回退 DH。

## 5. 上游启用状态（实测）

（本地服务真实请求结果，见提交记录；此处记录结论）

- 默认（DH，`advanced` 缺省）：code=0，正文解密成功 —— 现行路线仍是 DH。
- `advanced=1` + ECDH y 头：见 §5.1。

### 5.1 advanced=1 实测

2027-01-02 经 fanqie-api-collection 分支 `feat/ecdh-content`
（`FQ_CONTENT_ECDH=1`）真实请求验证：`reader/content/v1` 带
`advanced=1` + ECDH y 头，服务端返回 `c=1` 与 65B 未压缩点，
AES-256-CBC 解密成功，正文完整（《十日终焉》第 1 章，code=0，
连续两次一致，无 DH 回退日志）。

结论：**服务端已支持 ECDH**，只是客户端默认关、靠
`novel_encrypt_config.advanced` 灰度下发；DH 路同时仍可用。
上游若下发 advanced=true 或关停 DH，ECDH 路可直接顶上。

## 6. 证据边界

- 静态面：dex 反汇编 + 注解解析，未运行 APK。混淆类名 `fc1/*` 为该版本 dex（classes23）内命名，跨版本会变，类全名（Encrypt/ECDH/EncryptConfig）稳定。
- `novel_encrypt_config` 的下发通道（哪条 settings 接口、灰度范围）未追；只确认客户端读取点与默认值。
- 主阅读器批量/全本面（full/CM）是否也有 ECDH 变体未查；本 findings 只覆盖 `reader/content/v1` 单章面。
