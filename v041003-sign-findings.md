# libmetasec_ml.so v04.10.03 主链请求签名（0x3000001）实测结果（最终版）

- 对象：`fanqie.apk` 7.4.7.32（com.dragon.read）内 `lib/arm64-v8a/libmetasec_ml.so`。
- 方法：Unicorn（自写 ELF loader + 假 JavaVM/JNIEnv，见 `work/metasec_emu.py`、`work/loader2.py`）。
- 结果：**已能驱动 APK 的真实请求签名入口 `k3.a(0x3000001, 0, handle, url, headers[])`，6 个请求头全部可逐字节复现**（4/4 捕获样本，`work/v041003_repro_full.py`）。
- 补充（第二轮）：X-Medusa 内部 `f13` 20B 请求指纹已解决公共尾字、branch 5/12 两个变体，并定位其余 14 个变体的三族结构与 native VM 入口（详见 §8）。

## 1. 调用链（已实测）

1. `k3.a(0x1000003, 0, 0, null, context)`：传 Android Context。
2. `k3.a(0x4000001, 0, 0, configJson, null)`：配置（17 元素 JSON，appID=`1967`、s[4]=`v04.10.03.04-bugfix`、license 等）。
3. 配置过程中 native 回调 `MS.b(0x2000001/0x2000002, 0, j=安全句柄, ...)`；Java 侧 `d3→b3.i` 会把该 **j 注册为 `NetworkParams.setAddSecurityFactorProcessCallback` 的句柄**（`h5.a(j)`）。这个 j 才是 `0x3000001` 的合法 `handle`（不是 `0x4000002` 返回的句柄）。
4. `k3.a(0xA000003, 0, 0, null, switchManagerObj)`：注册 SwitchManager（native 会回调 `getAppSettings("ms_settings_prefix_1..18")`）。
5. `k3.a(0x5000001, flags, 0, null, pairs)`：`MSB.a(ctx, 1, {http_callback, ws_callback})`（flags=`0x10000002`，返回 0）。
6. `k3.a(0x3000001, 0, securityHandle, url, headersStringArray)` → 返回 `String[]` 键值对。

分支事实：
- URL query 中含 `aid`（如 `?aid=1967...`）→ 返回完整 6 头：`X-Argus / X-Gorgon / X-Helios / X-Khronos / X-Ladon / X-Medusa`。
- query 不含 `aid` → 只返回 `X-Neptune: -8|30:40:47:50:51:59:49:39`（目前只见过这一种值，未细究）。

## 2. 请求头总表

| 头 | 长度 | 状态 | 生成方式（已验证） |
|---|---|---|---|
| `X-Khronos` | 10 字符 | ✅ | 十进制 Unix 秒时间戳 `ts` |
| `X-Argus` | 4 B（base64 8 字符） | ✅ | `base64(LE32(ts))` |
| `X-Gorgon` | 52 hex（26 B） | ✅ | 见 §3 |
| `X-Helios` | 36 B（base64 48 字符） | ✅ | `ladon_encrypt(ts, 1394812046, 1967, random4)`（与项目 ladon 算法一致），`random4 = LE32(rand0)` |
| `X-Ladon` | 4 B（base64 8 字符） | ✅ 结构/公式 | `base64(BE32(((ts & 0x0FFFFFFF) << 4) ^ M))`；M 为 native 每次调用的 32 位熵掩码（见 §5） |
| `X-Medusa` | ~724~740 B（base64） | ✅ 全部 | 见 §4；内层 xmxor 与项目实现一致，但 **fanqie 的 SIGN_KEY 与项目里的 lvguo/hongguoTV 版不同** |

- 全部 6 头 4/4 样本逐字节验证通过：`work/v041003_repro_full.py`。
- 关键常量：**license id = 1394812046**；gorgon 版本常量 `VERSION_CODE = 0x040A0300`；medusa `MAGIC = 2d4b4fca49750d433fb5ae2c226dcc56`。

## 3. X-Gorgon（已验证）

形式：`8404` + `rnd0` + `rnd1` + `0000` + 20 B 密文（hex，共 26 B）。

- `rnd0 = g[2]`, `rnd1 = g[3]`（native 随机，见 §5；algorithm 按给定两字节自洽）。
- 明文 20 B：`md5(query)[0:4] || 00*8 || LE32(0x040A0300) || BE32(ts)`（query 为 `?` 之后的原始字符串；GET 无 body，第二个 4 字节为 0；待 POST 样本确认是否放 body md5）。
- 加密：与项目 `sign/gorgon.rs::generate_v5_gorgon` 同结构（KSA 不交换 + PRGA + rotate4/bitrev 后处理），但 key 为 **`[74, 0, 22, rnd1, 71, 108, 0, rnd0]`**（key[1]=0、key[6]=0），版本常量 `0x040A0300`（不是 67503104）。

## 4. X-Medusa（✅ 全部，含内层 684B xmxor）

### 4.1 关键发现：SIGN_KEY 不同

项目 `sign/v5.rs` 的 32 B `SIGN_KEY`（lvguo/hongguoTV 版）不适用于本 APK。本轮从 native 堆内存中定位到 fanqie v04.10.03 的 32 B `SIGN_KEY`（在 `work/v041003_medusa_full.py` 的 `SIGN_KEY`），并用它验证通过：

- `AES key = md5(SIGN_KEY[:16])`, `iv = md5(SIGN_KEY[16:])`，`AesV5(key, ts)` 与项目实现一致：解密后 `plain[31] == 1`，再加密逐字节等于密文。
- `xmxor` 的密钥 = `sm3(SIGN_KEY || LE32(nonce) || SIGN_KEY)`（与项目 v5 公式一致）。
- 内层 `xmxor`（`work/v041003_medusa_full.py::xmxor`）逐字节匹配：从 native 内存抓到明文 proto，再正向 xmxor 得到与解密链路一致的 684 B 变换体；反向 `xmxor_inv` 还原明文 proto。
- 明文 proto 完整消息已从 native 堆抓到（`medusa_proto_bin.bin` / 由头解密还原），结构为字段 1..24（含 MAGIC、ts、license `"1394812046"`、`"v04.10.03-ml-android"`、environment `v04.10.03.04-bugfix` 等）。

### 4.2 外框与 packed 布局（与项目 v5 一致，marker 除外）

- base64 解码后：
  ```
  [0:4]    LE32(5) ^ LE32(ts)
  [4:20]   MAGIC ^ LE32(ts)
  [20:22]  nonce_lo (LE16)
  [22:24]  00 01
  [24:]    AesV5(key=md5(SIGN_KEY[:16]), iv=md5(SIGN_KEY[16:]), ts).encrypt(packed)
  ```
- `packed` 布局：
  ```
  [0]      marker = 0x99（注意：项目 v5 是 0xca！）
  [1:5]    LE32(packed)    // 实测等于当次 rand()[3]（15-bit）
  [5:9]    LE32(check)     // check = 0x18000001 | ((query_hash[0]&63)<<14) | ((f13[0]&63)<<8)
  [9:-2]   transformed（= FLAGS[8] + xmxor(msg) 的 seedxor+reverse 结果，长度随 msg 变化）
  [-2:]    nonce_hi (LE16，高 16 位；本仿真 rand 只有 15-bit，所以恒 0)
  ```
- 逆向流程：
  1. `transformed = xor_seed(reverse(FLAGS(8 zero) + xmxor(msg, key)))`，`seed = LE32(~seed_word)`，`seed_word = ((high<<11)|(nonce>>24)) ^ (high>>5) ^ high`，`high=(nonce>>16)&0xff`。
  2. `msg = xmxor_inv(X, key)`，`X = transformed[8:]`。
- **验证**：`x_medusa_encode(...)` 对 s0..s3 的 `X-Medusa` 4/4 逐字节相等（`work/v041003_repro_full.py`）。

### 4.3 明文 proto 与项目 v5 的差异（实现升级时需核对）

实测（appID=1967、license="1394812046"、ts=1700000007、首调）字段：
- f1=MAGIC、f2=10（v5 为 5）、f3=entropy.message（每调用变化）、f4="1967"、f5=device_id（空）、f6="1394812046"、f7=version_name（空）、f8="v04.10.03-ml-android"、f9=0x08140600（v5 为 0x040a0300）、f10=8 字节 0（FLAGS）、f12=zigzag(ts)、f13=20B（`hash_f13_v5` 同款，随 query/ts 变）、f14=query_hash 前 6 B、f17=zigzag(ts)、f20="none"、f21=624（v5 为 312）、f23=environment（含 `v04.10.03.04-bugfix`、device 269B、f14 "!notset!" 等）、f24=JSON（字段与项目/仿真环境不同，本仿真多为空）。
- f15 nested：`{f1: 2*call, f2: 1388734, f3: 1388734, f5: 1388734}`（三值相同，随调用/环境变化）。
- 结论：**加密/变换层与 v5.rs 完全同构**，差异集中在 `SIGN_KEY`、`marker=0x99`、若干 proto 常量/字段值（f2/f9/f21/nested/env/JSON）。项目若已有 v5 播放签名实现，替换这些参数即可。

## 5. X-Ladon（✅ 公式确定；M 为 native 熵掩码）

### 5.1 公式（已验证 4/4）

```text
L = (((ts & 0x0FFFFFFF) << 4) ^ M) & 0xFFFFFFFF
X-Ladon = base64( BE_bytes_4(L) )
```

- 对 ts 做单 bit 基向量实验（32 次 fresh 调用）：翻转 ts bit k (0..27) 只翻转 L 的 bit k+4；翻转 ts bit 28..31 无影响 → 线性部分严格是 `(ts & 0x0FFFFFFF) << 4`（XOR mask 形式，非加法）。
- 第一次调用（fresh 进程）固定 M=0x4A56B69F；同一调用序列中 M 每次变化，但同一输入下完全可复现。

### 5.2 M 的来源与结构

- M 不是固定常量，也不是 `rand()`/ts/URL/proto 字段的简单函数：
  - 同一进程内相同 clock/rand/URL 连续调用，M 每次不同；
  - 改变 heap 布局（`ld.heap_ptr += delta`）会确定性改变 M 及 X-Gorgon 的 rnd 字节，但 proto f13/f14、medusa nonce/packed 不变；
  - 调整 URL（追加参数、改 host 长度）也会通过 native 侧堆布局间接改变 M。
  - ⇒ M 与 X-Gorgon 的 2 字节 rnd 一样，来自 native 内部熵源（指针/未初始化状态/内部 PRNG），且**仅 X-Ladon 与 X-Gorgon 前缀共享该熵，不进入任何其他可解密字段**。
- M 的位结构（21 个样本统计）：
  - 仅 19 个自由 bit（M bits4..22）+ 1 个随调用奇偶交替的 bit `p`；
  - `M = (0x55000000 | (V << 4)) ^ (p ? 0x1F00000F : 0)`，其中 `V` 为 19-bit 熵，`p` 随调用序交替（首调 p=1）；
  - 等价约束：M bit31=0, bit30=1, bit29=0, bit23=0；bit24/26/28=~p；bit25/27=p；bit0..3=p。
- **服务端校验含义**：由于 V 来自客户端本地熵（指针/PRNG），无法由 `X-Khronos/Argus/Gorgon/Helios/Medusa` 中任何字段推导；若服务端强校验 M 则只能依赖同一客户端连续性（不可能），故实际请求应只按公式生成或随机化 M（`p` 可保留交替/随机）。实现新代 X-Ladon 时建议按该公式构造随机 V（19-bit）与 p。

## 6. 复现与文件

- `work/v041003_repro_full.py`：6 个头（含 X-Medusa 完整 encode/decode 往返 + X-Ladon 公式）对 s0..s3 全部通过。
- `work/v041003_multi.json`：4 组完整 6 头 + rand 序列 + URL。
- `work/v041003_medusa_full.py`：SIGN_KEY、AesV5/xmxor、decode/parse（含 xmxor 正反向）。
- `work/v041003_repro.py`：Argus/Gorgon/Helios/Khronos 复现。
- `work/one_call*.py`、`probe_M_seq.py`、`probe_ladon_rel*.py`：X-Ladon 基向量/状态实验脚本。
- `work/probe_find_xmxor_key.py`、`probe_find_nonce_ctx.py`：从 heap 中定位 `xmxor key` 与 `SIGN_KEY` 的扫描脚本。

## 7. 对 fanqie-api-collection 的升级要点

1. `sign/v5.rs`（或主链签名器）中针对本 APK 换用 fanqie `SIGN_KEY`（32 B）、license `1394812046`、gorgon `VERSION_CODE=0x040A0300`、gorgon key 旧字节布局 `[74,0,22,rnd1,71,108,0,rnd0]`。
2. X-Medusa：沿用项目 AesV5/xmxor/外框实现，改动 `marker=0x99`、`SIGN_KEY`、proto 字段常量（f2=10, f9=0x08140600, f21=624, f15 nested, env/JSON 等）。
3. X-Argus / X-Khronos / X-Helios：直接按 §2 公式；X-Ladon 按 §5.1 公式并随机生成 M（19-bit V + 交替 p），或者若服务端忽略 X-Ladon 则保留旧 BE32(ts) 兼容待实测。
4. 仍待实机/联网验证：服务端是否接受随机 M 的 X-Ladon；POST body 对 Gorgon 明文第二段 4 字节的影响（以及 X-Ss-Stub 参与方式）。

## 8. 第二轮：X-Medusa 内层 `f13` 求证结果

`f13` 是 X-Medusa protobuf 的 20 字节请求指纹（query SM3 + body MD5 + ts），native 端按
`branch_iv = get_iv(0x20230928, query_sm3) → body_md5 → le32(ts)` 的 `& 15` 选择 16 个变体之一。

### 8.1 已实测确认

- **无 body（GET）时 `body_md5` 是 16 字节全 0**，不是 `md5(b"")`。用全 0 计算分支：s0=12、s1=2、s2=12、s3=11，与之前判断一致。
- **公共尾字 4 字节已解决**：对 head 前 8 字节做 APHash 变体（初始 `0x20220420`，偶/奇索引分别异或/取反移位），再 `out[0] &= 0xdb; out[3] ^= 1`。
  - 4/4 捕获样本尾字全部命中（含 branch 2、11）。
  - 项目 `v5.rs` 目前使用的旧 `sum_md5`（12 字节、`|4 ^ 0x1000000`）是旧代算法，不适用于 v04.10.03。
- **branch 12**：`hash_f13_v5` 的 SHA 骨架，s0/s2 前 16 字节逐字节匹配（seed 低 8 位 194 / `0x9d4a97c2`，调度 `[96,1,3,4,0,6,5,2,0,7,7]`）。
- **branch 5**：MD5 骨架（`f13V5HeadMD5`，常数 IV/FINAL/K/PAD 与旧 branch2/`SV2` 同源），用 native 新采 branch=5 样本验证：head 16B + tail 4B 全部匹配。
- 已保存 16 个分支的 native f13 样本：`work/f13_native_samples.json`。

### 8.2 16 个 selector 的三族结构（通过截获 VM 的 memcpy 常量表确认）

| family | selector | 共享常数表（.rodata 偏移） | 已知变体 |
|---|---|---|---|
| family0（SHA 骨架） | 0,3,6,9,12,15 | INIT 32B @ `0xa6a60`；TT 256B @ `0xa6a80`；64B @ `0xa6b80` | branch 12（seed+调度已知） |
| family1（待解） | 1,4,7,10,13 | 16B @ `0x666a0`；16B @ `0x66780` | 无 |
| family2（MD5 骨架） | 2,5,8,11,14 | FINAL 16B @ `0x666d0`；IV 16B @ `0x66720`；K 256B @ `0xa6920`；64B @ `0xa6a20` | branch 5 |

- VM 入口：`0x102aac34`，参数 `(obj, selector, ts)`；`obj+0x10` 指向输入结构
  `{query_sm3[32], body_md5[16], ts u32, ...}`，输出 20B 写回该结构后部（实测 heap 地址 `0x28016070`）。
- VM 引擎：`0x1017dafc`，f13 字节码从 `0x100a6d20` 开始；常量表由 VM 通过 libc `memcpy` stub 拷到 stack。
- **剩余卡点**：其余 14 个分支的每分支参数（family0 的 seed/轮调度、family1 算法参数、family2 的 order/调度）嵌在混淆 VM 字节码的立即数/解码逻辑中，不在 .rodata 明文中；仅靠黑盒输出无法反推。

### 8.3 对项目升级的实际建议

- 项目 `v5.rs` 至少应修两处已确认 bug：
  1. 无 body 时 `body_md5` 应为 `[0u8;16]`（当前 GET 用 `md5(空)` 会选错分支/算错 f13）。
  2. f13 尾字应换成上述公共 tail 函数。
- 在剩余 14 个分支补齐前，可采用社区方案：把 `_rticket` 毫秒偏移轮询到 `branch ∈ {5,12}`（目前 `v5.rs` 只轮询 12，可扩展为 5/12），同时修正无 body body_md5 与尾字。
- 若必须完全不改 query（主链普通接口），则需继续做 VM 字节码/dynamic trace 提取 16 分支参数（方案 B）。

## 9. 三类剩余问题的实测结论

### 9.1 设备注册：native 没有单独的“注册签名链”

- `0x3000001` 只看 URL 的 scheme 以及 query 是否含 `aid`，不按 host/path 区分注册与普通请求。
- 用本地 Unicorn 对 `device_register` / `app_alert_check` / `registerkey` 三个注册 URL（query 均带 `aid=1967`）实测，返回的是**与普通 API 完全相同的 6 个头**；并且 `work/v041003_verify_registration.py` 对每组样本逐项验证通过：
  - `X-Argus = base64(LE32(ts))`
  - `X-Khronos = ts`
  - `X-Gorgon` 用 1967 的 gorgon 版本/key（`0x040A0300`，`[74,0,22,r1,71,108,0,r0]`）精确匹配
  - `X-Helios` 用 license `1394812046` + aid `1967` 精确匹配
  - `X-Ladon` 满足 `base64(BE32(((ts&0x0FFFFFFF)<<4)^M))` 的位结构
  - `X-Medusa` 用 fanqie 1967 的 `SIGN_KEY` 解出 marker `0x99`、f4=`1967`、f6=`1394812046`、f8=`v04.10.03-ml-android`、f9=`0x08140600`、f21=`624`、env 版本 `v04.10.03.04-bugfix`
- 因此“注册走注册专属 gorgon、不能套新签”不成立：只要注册 URL 带 `aid`，新签可以直接用同一套 6 头；native 接口不接收 body，也不会生成 `x-ss-stub`（需要由调用方按实际发送 body 计算 MD5 大写）。
- 官方新版的无 aid 注册请求（不带 6 头）走的是 X-Neptune + `x-ss-stub` 形态，见 9.3。
- 样本：`work/v041003_registration_samples.json`（含注册 URL、6 头或 X-Neptune、`rand` 序列）。

### 9.2 aid=8662：v5.rs 里的常数就是 8662 的 v04.10.03 app 级常数

- `sign/v5.rs` 的 8662 常量不是“只给播放 profile 用的另一套”，而是 8662 应用本身的 v04.10.03 线格式常数：
  - `SIGN_KEY = b23c2a470a20d105dc3f8c4438f8272ed46d6c89ffdcdedd5108698d26e9489d`
  - helios/medusa license = `646637794`
  - `MAGIC = 2d4b4fca49750d433fb5ae2c226dcc56`
  - gorgon：version `67503104`（`0x04060400`），key `[0x4a,0x40,0x16,hi,0x47,0x6c,1,lo]`
  - medusa：marker `0xca`，f2=`5`，f8=`v04.10.03-ml-android`，f9=`0x040a0300`，f21=`312`（zigzag 624）
- 与 1967 的差异只是 **app profile**（`SIGN_KEY`/license/gorgon 版本与 key 布局/medusa marker 及字段值）；不是“主链 6 头还有另一组没逆过的 SIGN_KEY/license”。
- 主链 6 头处理 `aid=8662` 的 query 时，应切换到 8662 profile（以上常数），`x-argus`/`x-ladon` 沿用 8662 已验证的 `ARGUS_LICENSE=1611921764` 全 bean 形态即可（项目旧信封/播放门都已在用）。
- 版本配对注意：`7.4.3.32`/`7.4.5.32` profile 的 field21 用 312 仍可通；`7.4.7.32` 新版网络抓包中 field21 变为 369（zigzag 738），因此 8662 profile 要按 query 的 `version_name`/`version_code` 选择字段，不应把 1967 的 624/f2=10/f9=`0x08140600` 套到 8662。
- 对 8662 旧 query 袋（如视频详情 `7.1.3.32`、chapter `7.4.5.32`），在未拿到对应版本的 8662 native 字节样本前，保留旧信封作为回退是合理的；但 constants 本身已经齐了，不需要继续逆 `SIGN_KEY`/license。

### 9.3 无 aid 请求：X-Neptune 是配置期生成的确定值，可按 app profile 复现

- `0x3000001` 对合法 scheme 但 query 无 `aid` 的 URL，只返回 `X-Neptune`，不发 6 头；该值与 URL、query、headers、ts、调用次数、`i2` 均无关，在同一 app config 下每次完全一致。
- 本机 fanqie 1967 v04.10.03 lib：
  - 合法 URL 无 aid：`X-Neptune: -8|30:40:47:50:51:59:49:39`
  - 无 scheme：`-7|30:40:47:50:51:59:49:39`
  - config 初始化失败时：`-11|50:51:59`
- 8662 官方抓包（无 aid 的 `device_register`）：`X-Neptune: -8|50:51:59:30:40:47:49:39`。两者 8 个 token 完全相同，只是前 6 个 token 循环移位 3 位。
- 动态追踪确认该后缀在 `0x4000001` config 阶段就已生成（来自 license/config 解析出的 token 池，`.bss` 中在 config 之后才出现 `30/39/40/47/48/49/50/51/59` 等片段），不是 URL 哈希，也不是随机数；因此它是 per-app/profile 的确定常量，可直接按 app profile 表查找。
- 新签名处理方式：
  1. query 有 `aid`：走 6 头（按 aid 选 1967 或 8662 profile）。
  2. query 无 `aid`：返回 `X-Neptune: <profile 常量>`；若有 body，调用方另加 `x-ss-stub = MD5(body).upper()`（native 不做）。
  3. 需要兼容旧接口时，可按 mode 保留 Legacy 回退；但 native 等价行为已可复现，不再需要“只有一个 Neptune 观测值”的猜测。
- 复现脚本：`work/probe_neptune3.py`（变化 URL/header/i2 验证稳定性）、`work/v041003_verify_registration.py`（注册与无 aid 验证）。

## 10. f13 十六分支全解（2027-01-02）

§8 的剩余 14 分支已全部逆出，f13 现可对任意 selector 纯算 byte-exact，
不再需要 ts 轮询到 {5,12}。统一验证：`work/f13_all_branches.py`
对 `work/f13_native_samples.json` 十六样本 **16/16 全 20B 匹配**；
各族另有 oracle 新样本交叉验证（family0 12 例、family1 15 例、
family2 body 非零+不同 ts）。

### family0（SHA 骨架，0/3/6/9/12/15）
结构化穷举（调度结构：r1..r7 为 8 槽排列、r8/r9 由缺失槽决定；
seed 有效低 7 位）+ 静态字节码 seed 提取。参数与完整 seed 见
`work/f13_family0/CONCLUSION.md`，实现 `work/f13_family0.py`。

### family2（MD5 骨架，2/5/8/11/14）
VM trace 轮状态对齐：五分支共享骨架/常数/ORDER，每分支仅旋转参数
R 与消息数组 M[16] 排列两参数（sel2 R=27、5 R=2、8 R=15、11 R=18、
14 R=17；旋转量全由 ts+R 派生）。报告 `work/f13_family2/vm_trace/REPORT.md`，
实现 `work/f13_family2/vm_trace/family2_model.py`。

### family1（Whirlpool 类定制变体，1/4/7/10/13）
512 位状态 8×u64、64B 块大端打包、10 轮、每分支 8 张 256×u64 T 表
（T1..T7 由 T0 经低 3 位下标置换+rol64 导出）、Miyaguchi-Preneel
前馈（消息字 perm 错位）、轮常数异或 key[4]；消息 qh||bm||ts_le32
52B，Whirlpool 式填充 2 块；IV/rc 由 seed（仅低 6 位）与 ts 旋转派生；
输出 head 为状态字小端字节 [1,3,5,6] 两半异或折叠。T0 表动态提取内嵌
（A/B 两表 0x666a0/0x66780 为其生成材料，闭式生成公式未逆）。
结论 `work/f13_family1/CONCLUSION.md`，实现 `work/f13_family1/family1.py`。
