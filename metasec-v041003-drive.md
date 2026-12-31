# libmetasec_ml.so（v04.10.03 代签名库）研究续报：Unicorn 驱动到 frameSign

- 对象：`fanqie.apk`（com.dragon.read 7.4.7.32 / 74732）内 `lib/arm64-v8a/libmetasec_ml.so`（4,501,136 B）。
- 接续：`native-part1-sign.md`、`dynamic-qemu-bionic.md`、`dynamic-debug-report.md` 的未决项（签名入口未驱动）。
- 方法变更：Java 反编译不再手写解析，改用 **jadx 1.5.7**（`work/jadx157`）与 androguard 4.1.4（仅作交叉核对）；native 侧沿用自写 Unicorn loader 并补齐假 JavaVM/JNIEnv。全部离线、未发上游请求、未用真实账号/Cookie、未运行 APK 本体、不记录密钥/许可常量（下文 license 仅记长度）。
- 脚本：`work/metasec_emu.py`（假 JNIEnv + JNI 表全 233 槽）、`work/loader2.py`（大堆/真实 TLS key/时钟/SVC 中断/线程队列）、`work/call_native.py`（引导到 `JNI_OnLoad` 并直接调用 native 方法）、`work/probe_strdec.py`、`work/probe_sign2.py`、`work/probe_det.py`；原始输出留在 `work/` 与根目录 `metasec-drive-output.txt`。

## 结论先行

| # | 事实/推断 | 证据 |
|---|---|---|
| 1 | **【事实】metasec Java 层唯一 native 方法**：`ms.bd.c.k3.a(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;`。全 APK 26 个 dex 的 `ms.*`/`mobsec.*` 包中仅此 1 个 native 方法。 | jadx(classes15) + 自写 dex 扫描 |
| 2 | **【事实】JNI 注册链路已复现**：`JNI_OnLoad` → `GetEnv` → `FindClass("com/bytedance/mobsec/metasec/ml/MS")` → `GetSuperclass`×2（MS→q2→k3）→ `RegisterNatives(ms/bd/c/k3, [a])` → `GetStaticMethodID(MS.b)` → `CallStaticObjectMethodV(MS.b, 0x1000000E,0,0,null,null)` → `Long.valueOf(2)` → `longValue=2` → 返回 `0x10006`（JNI 1.6）。 | Unicorn 实测（`probe_va.py` / `metasec_emu.py`） |
| 3 | **【事实】k3.a 的 native 实现地址**：加载基址 0x10000000 下为 `0x10297890`（文件偏移 0x297890），在 `JNI_OnLoad` 内注册，1 条映射。 | Unicorn RegisterNatives 截获 |
| 4 | **【事实】`JNI_OnLoad` 不依赖注册前的 Java 回调能力**：唯一提前回调是 `MS.b(0x1000000E)`，Java 侧 `d3.a` 该 case 直接返回 `MSC.GetABSwitch()`（静态字段默认 2）；把上一轮 QEMU 的 `regs=0` 疑点解释掉了——不是 RegisterNatives 没发生，是假 `GetSuperclass` 把链断在 `Object`，注册分支被跳过。 | jadx(classes15 d3/classes23 MSC) + Unicorn 对比 |
| 5 | **【事实】k3.a 是命令分发器**（cmd 高字节分族）：`0x01xxxxxx` 字符串解密/杂项；`0x02xxxxxx` MSManager 对外 API；`0x03xxxxxx`、`0x04xxxxxx` 配置/句柄/版本；`0x05xxxxxx` 初始化；`0x06/0x08/0x09/0x0A` 内部回调。命令表见 §4。 | jadx 调用点统计（581 处 0x1000001）+ Unicorn 调用 |
| 6 | **【事实】字符串解密命令 `0x1000001(hexKey, byte[])` 已在仿真中跑通**：`"1ab283"+[110]→"."`、`"073fee"+[52,39,76]→"url"`、`"32972d"+[15,20,31]→"MD5"`、`"862895"+…→"xposed"`、`"a3f033"+…→"content"`、`"300fe3"+…→"/sys/devices/system/cpu/"`、`"d5a5d5"+[110,42]→"{}"`；输出与 Java 用途一致（`str3.contains("content")` 等）。 | Unicorn 直接调 `0x10297890` |
| 7 | **【事实】v04.10.03 版本串进入配置**：`ms.bd.c.s4.a` 由 `k3.a(0x1000001,"73dd8b",[19 字节])` 解出，明文为 **`v04.10.03.04-bugfix`**；App 侧 `classes26 com.dragon.read.app.launch.task.e3` 用 `MSConfig.Builder(appID="1967", license, a())` 初始化 metasec，`u2.toNativeValue()` 把它作为 17 元素 JSON 数组的第 5 项传给 `k3.a(0x4000001)`。license 是 `e3.java` 内 368 字符 base64 常量（不抄录）。 | jadx + Unicorn 解密验证 |
| 8 | **【事实】frameSign（cmd `0x200000A`）已在仿真中驱动成功**：入参 `(int i2 签名类型, long j=会话句柄, String str=URL)`，返回 `String[10]`=5 组键值：`frametype=""`、`lid=1394812046 (0x5323248e)`、`signinfo`(192 hex=96 B)、`signvalue`(64 hex=32 B)、`signversion="1.0"`。 | `work/probe_sign2.py` / `probe_det.py` |
| 9 | **【事实】frameSign 输出性质**：`i2=0` 连续两次同 URL 同句柄结果不同（随机/含时变）；`i2=1` 在两次独立仿真会话中输出逐字一致（确定性）；换 URL、换会话句柄、换 `i2` 都会改变输出；句柄 `j=0` 时返回空数组；`signvalue ≠ sha256(signinfo)`、`≠ sha256(signinfo hex)`。 | `probe_det.py` |
| 10 | **【推断】frameSign 与主链五头（x-argus/ladon/gorgon/khronos/ss-stub）不是同一输出面**：返回键名（frametype/lid/signinfo/signvalue/signversion）在全部 dex 与 122 个 .so 明文中 0 命中；`frameSign` 方法名只在 classes15/23（SDK 自身）出现，App 可见 Java 调用只有 `MSManager.report(...)`。它更可能是 metasec 提供给 TTNet native 侧（或未启用的公开 API）的"帧签名"能力，v04.10.03 代干活的入口之一，但尚不能等同于请求头上的 argus/ladon 值。 | 全包字符串扫描 + jadx(classes26) |
| 11 | **【事实】假环境下尚缺的环节**：配置初始化 `0x4000001` 首次调用在假 JNI 回调下返回 null（真实 Java 应返回 `Boolean`），在取到 handle 再调一次返回 `true`；`0x5000001`（Java `r2.a` 的初始化）在假环境返回 Integer `-1`（0xFFFFFFFF）；把 license 换成无效值后同一路径在仿真中 `UC_ERR_FETCH_UNMAPPED`（路径依赖配置/许可校验，具体因假环境未定）。`0x1000022`、`0x10003`、`0x2000001` 等 Java 回调用例（`d3.a` / `b3.i` 的 73 个设备信息命令）目前一律返回 null。 | `probe_sign2.py` / `probe_lic.py` 日志 |

## 1. 方法/工具改动

- 放弃手写 DEX 解析（上一轮临时脚本有 width 表 bug），改用 **jadx 1.5.7**（`work/jadx157`）反编译 `classes15/23/26` 三个 dex 到 `work/out15|out23|out26`；`--single-class` 在 classes2 上路径解析失败时改为整 dex 反编译。
- Unicorn 侧修了 4 个假环境 bug（详见 §7），从"`JNI_OnLoad` 零填充假 VM 直接 fault"推进到"init_array + JNI_OnLoad + 直接调 native k3.a + frameSign 全通"。

## 2. Java↔native 边界（jadx 事实）

- `ms.bd.c.k3`：`static native Object a(int,int,long,String,Object)`；Java 方法 `b(...)` 转发 `d3.a(...)`（`ms.bd.c.d3`）。
- `ms.bd.c.q2 extends k3`（只有占位方法 Louis/Zeoy/Francies）；`com.bytedance.mobsec.metasec.ml.MS extends q2`（仅 clinit），所以 `MS.b` 实际解析到 `k3.b→d3.a`，`MS.a()` 由 native 在异步线程里 `GetStaticMethodID`（QEMU 上一轮已见，Unicorn 线程重放同样复现）。
- `d3.a(cmd,i2,j,str,obj)` 的 Java 侧分发：
  - `0x10000001..0x10000013`（268435457..475）：设备信息（屏幕尺寸 `"W*H"`、`"np"`、IMEI/输入法、模拟器/多开检测、`n1.b(ctx)` 等）；其中 **`0x1000000E` → `Long.valueOf(MSC.GetABSwitch())`（默认 2）**、`0x1000000F` → `GetDelayTime()`（默认 0）。
  - `0x1000001..0x1000059`（16777217..16777289）与 `0x2000000..0x2000002` → `b3.i(...)`（73+ 个设备/环境采集命令，带 Java 加密串解密 `k3.a(0x1000001,"hex",bytes)`）。
  - `0x10001..0x10008`、`0x20000..0x20002`、`0x30000..0x30005` → `j3.d(...)`。
- native 侧对应：`JNI_OnLoad` 先注册 `k3.a` 再轮询 `MS.b`；`i3.b(context,"metasec_ml")` 对应 `k3.a(0x1000003,…,context)`；`i3.c` 依次 `0x2000011(defaultReportHost)`、`0x4000001(nativeValue)→Boolean`、`MSManagerUtils.get()` 取 `0x4000002→Long` 作为会话句柄；`r2.a(context,2,map)` 发 `0x5000001(flags,String[])`。
- `k3.a` 调用点统计（jadx 源）：`0x1000001`×581、`0x2000001`×18、`0x3000003`×18、`0x8000001`×16、`0x200000D`×7、`0x2000013`×3、`0x4000002`/`0x4000004` 各 2、`0x4000001/3`、`0x5000001`、`0x6000002`、`0x9000001`、`0xA000001/3` 等各 1。

## 3. JNI_OnLoad 实测序列（Unicorn，假 JavaVM/JNIEnv）

```
[vm] GetEnv
[jni] FindClass com/bytedance/mobsec/metasec/ml/MS
[jni] GetSuperclass MS -> ms/bd/c/q2
[jni] GetSuperclass q2 -> ms/bd/c/k3
[jni] RegisterNatives class=ms/bd/c/k3 n=1
        ms/bd/c/k3.a(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object; fn=0x10297890
[jni] GetStaticMethodID MS.b (IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;
[jni] CallStaticObjectMethodV MS.b args=[0x1000000e, 0, 0, null, null]
        [java] 依 d3.a case 0x1000000E -> MSC.GetABSwitch()=2 -> Long(2)
[jni] FindClass java/lang/Long ; GetMethodID longValue ()J ; CallLongMethodV -> 2
JNI_OnLoad -> 0x10006
（之后异步线程 gettid/tgkill/sigaction 后 GetStaticMethodID MS.a ()V，与 QEMU 一致）
```

- 与上一轮 QEMU 日志的差异解释：QEMU harness 的 `GetSuperclass` 对任何类都返回同一个非空值（或 Object），假环境把 `MS→q2→k3` 链断掉，`RegisterNatives` 分支未进入，所以只看到 `MS.b/MS.a`。修正继承链后注册出现，且 `GetSuperclass` 返回值语义确实会改变被测代码路径（沿用上一轮坑 3 的结论）。

## 4. k3.a 命令表（cmd = int 第 1 参数，按 dex 调用点/实测）

| cmd（hex） | 十进制 | Java 侧包装 | 输入→输出 | 本轮验证 |
|---|---:|---|---|---|
| 0x1000001 | 16777217 | 解密 Java 加密串（581 处） | (String hexKey, byte[] enc) → String | ✅ 明文全对 |
| 0x1000003 | 16777219 | `i3.b` 传 Application Context | (null, Context) → ? | 未驱动（需 Android Context） |
| 0x1000022 等 | - | `b3.i` 设备信息命令（0x1000001..0x1000059） | (String, Object) → Object | 仅见 native 回调，未实现 |
| 0x2000001 | 33554433 | `f3.report(str,str2)` | → void | 回调日志可见 |
| 0x2000002..0x2000006 | - | setDeviceID/setInstallID/setSessionID/setBDDeviceID/getFeatureHash | - | 未单独测 |
| 0x2000007 | 33554439 | `getToken()` | (handle) → String | 走到 MS.b(0x1000022) 后返回 null（假回调缺失） |
| 0x2000008/9 | - | getReportRaw / setCollectMode | - | 未测 |
| **0x200000A** | **33554442** | **`frameSign(url, int i2)`** | (i2, handle, url) → String[10] | **✅ 输出见 §5** |
| 0x200000B/D/F/11/12/13 | - | postEventMessage / setMsSettingConfig / qurryMsRiskInfo 等 | - | 未测 |
| 0x4000001 | 67108865 | `i3.c` 配置 nativeValue | (JSON字符串, null) → Boolean | ⚠️ 首次 null，二次 true（假回调） |
| 0x4000002 | 67108866 | `i3.a` 取会话句柄 | (String appID或null, null) → Long（值为 native 堆指针，实测 0x28004fb0） | ✅ |
| 0x4000003 | 67108867 | `MSManagerUtils.versionInfo()` | → String | 未测（应为版本串） |
| 0x4000004 | 67108868 | 布尔查询 | → Boolean | 未测 |
| 0x5000001 | 83886081 | `r2.a(context,2,map)` 初始化 | (int flags, null, String[] pairs) → Integer | 返回 -1（假环境） |
| 0x6000002 / 0x8000001/4 / 0x9000001 / 0xA000001/3 | - | 内部事件/错误上报/开关（`SwitchManager`） | - | 未单独测 |

- 配置 JSON（`u2.toNativeValue()`）17 元素顺序：`[appID, subAppID, sdkID, license, s4.a, channel, deviceID, bdDeviceID, installID, sessionID, clientType, ovRegionType, collectMode, fetchedDid, origin, customInfo[pairs], advanceInfo[pairs]]`，全部字符串；fanqie 取值：appID=`"1967"`、s4.a=`"v04.10.03.04-bugfix"`、clientType=0、collectMode=`a()`（普通模式 99999）、license=`e3.java` 内 368 字符常量。

## 5. frameSign 实测（v04.10.03 代签名输出）

- 输入：`i2∈{0,1,2,3}`、`j=0x28004fb0`（0x4000002 返回的 native 句柄）、`str="https://api.fqnovel.com/reading/bookapi/book/"`。
- 输出键值（i2=0 一次样例）：`frametype=""`、`lid="1394812046"`、`signinfo`=192 hex（96 B）、`signvalue`=64 hex（32 B）、`signversion="1.0"`。
- 性质：
  - `i2=0`：同输入连调两次结果不同（时变/随机）。
  - `i2=1`：两次独立进程重启的仿真里 `signinfo`=`f1dea548…`、`signvalue`=`0b4b85ac…` 完全一致 → **确定性**（可能是设备/会话级静态签名）。
  - 换 URL、换会话句柄（新 0x4000002）、换 `i2` 均改变输出；`handle=0` 返回空结果（`{}`）。
  - `signvalue` 与 `sha256(signinfo)`、`sha256(signinfo hex)` 均不等；`signinfo` 长度 96 B（可能 ECDSA P-384 / RSA-768 / AES 多块密文，本轮未定）。
  - 键名 `frametype/lid/signinfo/signvalue/signversion` 在 APK 全部 dex/.so 明文 0 命中 → 由 native 侧加密串或运行时构造，消费方不在 Java 可见层。

## 6. 与主链签名（x-argus/ladon）的关系 / 未决

- 本轮**没有**在 k3.a 命令面上看到 `x-argus`/`x-ladon`/`x-gorgon`/`x-khronos` 这类请求头输出：`k3.a` 的 Java 可见范围是"字符串解密 + MSManager API + 配置/会话 + frameSign"；主链五头的值要么由 metasec 在 TTNet 回调（native→native，不经 Java）里生成，要么由 sscronet 侧拼装，本路线触达不到。
- 未决：`signinfo` 的密码算法与密钥来源（license/会话密钥/内置公钥）、`lid` 的生成规则（本仿真里恒为 1394812046）、`frameSign` 与 `x-tt-s-sign`/`x-bd-kmsv` 等头族的对应关系、i2 参数语义（需找 native 侧调用 frameSign 的 TTNet 回调或真机 hook）。
- 下一步建议（保真度排序）：① 真机 frida 对 `0x10297890`（k3.a 分发）与 `frameSign` 返回值、`x-tt-s-sign`/`X-BD-KMSV` 头打点，确认真机 i2/URL 与头名对应；② 在仿真里补 `b3.i`/`d3.a` 的 Java 回调语义（设备信息、`MS.a()`、`0x10003`），让 `0x4000001` 首次即返回 true、`0x5000001` 不返回 -1，再看 frameSign 输出是否变化；③ 用 i2=1 的确定性输出做离线差分，定位 `signinfo` 是否为 ECDSA/RSA 签名并验证 `signvalue` 的摘要输入。

## 7. 复现与踩坑（假环境）

- 关键假 JNI 语义：`JavaVM` 表只有 **3 个 reserved**（index 3=Destroy,4=Attach,5=Detach,6=GetEnv,7=AttachAsDaemon），不是 4 个；`JNINativeInterface` 233 项按 NDK `jni.h` 顺序（RegisterNatives=215，GetSuperclass=10，GetStaticMethodID=113，CallStaticObjectMethodV=115，NewStringUTF=167，GetByteArrayRegion=200）。
- `GetSuperclass` 必须沿真实 dex 继承链返回（MS→q2→k3→Object），否则 `RegisterNatives` 分支被跳过。
- arm64 `va_list` 布局 `{stack, gr_top, vr_top, gr_int, vr_int}`，首参地址 = `gr_top + gr_offs`（负偏移）。
- `GetByteArrayRegion/SetByteArrayRegion` 参数是 `(env, arr, start, len, buf)`——最初写成 `(env, arr, buf, ...)` 导致解密输出变成固定密钥流前缀（`qb\x13\x14_wcA10…`），修正后明文正确；`GetStringUTFRegion/GetStringRegion` 同理。
- 缺 `calloc` 桩会让解密返回 null；`pthread_key_create/getspecific/setspecific` 必须真存值，否则 libc++ TLS 解引用空指针；`syscall`/`svc` 用 `UC_HOOK_INTR` 接住（PC 已自增，不要再次 +4）；`clock_gettime` 每次自增避免异步线程忙等；`pthread_create` 入队后串行执行线程体才看到 `MS.a()` 回调。
- 假环境未实现（返回 0）：`GetObjectRefType`、部分 `String`/`Long`/`Integer` 方法、`b3.i` 73 个命令的返回值；这些是后续提高保真的清单。
