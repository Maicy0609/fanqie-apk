# libmetasec_ml.so v04.10.03 主链请求签名（0x3000001）实测结果（最终版）

- 对象：`fanqie.apk` 7.4.7.32（com.dragon.read）内 `lib/arm64-v8a/libmetasec_ml.so`。
- 方法：Unicorn（自写 ELF loader + 假 JavaVM/JNIEnv，见 `work/metasec_emu.py`、`work/loader2.py`）。
- 结果：**已能驱动 APK 的真实请求签名入口 `k3.a(0x3000001, 0, handle, url, headers[])`，6 个请求头全部可逐字节复现**（4/4 捕获样本，`work/v041003_repro_full.py`）。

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
