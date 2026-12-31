# 动态调试路线1：Unicorn 叶子函数差分（实测）

- 对象：`~/workspace/fanqie-apk/fanqie.apk`（`com.dragon.read` 7.4.7.32，SHA256 `46f29f25c1c075e87ca808fbf1a5cf6434023ce4236b35f7e3df2e897e8ed247`，与既有报告一致）。
- 前置：`native-reverse-report.md` 及 part1/2/3。part3 结论为「Unicorn 叶子函数差分可行但未实际跑」，本报告把这条落地实测。
- 边界：只取事实、不抄代码、不记录密钥常量；未发网络请求、未用真实账号/Cookie、未运行 APK 本体。AES 用例为 FIPS-197 公开测试向量。

## 结论先行

1. **跑通了。** `libttcrypto.so`（签名/解密共用的通用密码学底座，part2 §1）的叶子纯函数在 Unicorn 里完整执行，**35/35 差分用例与已知实现逐字节一致**：SHA256/SHA1/MD5/SHA512 one-shot 各 8 组输入对 `hashlib`，AES-128/192/256 加密对 FIPS-197 向量。零内存 fault，外部调用只命中 `memcpy`（765 次）与 `memset`（104 次）两个 stub。
2. **签名主库本身没有可差分的叶子入口（实测卡点）。** `libmetasec_ml.so`、`libdragon_crypt.so`、`libEncryptor.so` 均只导出 `JNI_OnLoad`；用同一加载器喂零填充假 JavaVM 实测，三者都在解引用 JavaVM vtable 处 fault（细节见 §4）。要继续往签名逻辑走，下一步是假 JNIEnv + 截获 `RegisterNatives` 方法表，而不是叶子差分。
3. 本次差分证明的是「加载器（映射+重定位+stub+TLS canary）正确 + 这批密码学原语为标准实现（软件路径）」，**不证明** metasec 签名算法本身；签名子算法仍被混淆与 JNI 注册挡在后面。

## 1. 环境与选型

- 沙箱 x86_64，`python3 -m venv` + pip 安装：`unicorn 2.1.4`、`capstone 5.0.9`（其 `__version__` 自报 5.0.7）、`pyelftools 0.33`。venv 在 `unicorn-work/venv`（约 82 MB，可删后按 §6 重建）。
- 选函数理由【事实】：`libmetasec_ml.so`/`libdragon_crypt.so`/`libEncryptor.so` 动态导出只有 `JNI_OnLoad`（`nm -D --defined-only` 复核，metasec 1 条、dragon_crypt 1 条、Encryptor 除链接器标记外 1 条），无哈希/编码/校验类叶子导出可直接喂输入。`libencrypt.so` 的导出是 DH/AES token 存取器，调用即读密钥材料，不在授权内、未调用。`libttcrypto.so` 有 2445 个定义符号，含 `SHA256/SHA1/MD5/SHA512/AES_encrypt/AES_set_encrypt_key` 等纯计算导出，且被 `libsscronet.so`（签名头拼装栈）与媒体栈链接（part2 §0），是签名/解密相关且可定位的叶子面。
- capstone 反汇编抽查【事实】：这些导出函数体被打散（入口先 `bl` 到远处片段、寄存器在片段里赋值、尾跳到实现变体），`SHA256_Final` 仅 4 B 跳转、`SHA256_Transform` 8 B。但控制流全部在库内，Unicorn 整段执行不受影响——这正是叶子仿真相对静态阅读的优势。

## 2. 加载器做法（脚本 `unicorn_leaf_diff.py`）

脚本直接从 APK zip 读 `lib/arm64-v8a/libttcrypto.so`（1,250,704 B），不落盘解包：

1. **映射**：4 个 `PT_LOAD` 段按原 vaddr 映射到基址 `0x10000000`（段对齐 0x4000，bss 补零）；另映射栈（1 MB）、输入/输出/堆 bump 区（1 MB）、stub 区、哨兵返回地址页、TLS 页。
2. **重定位**：应用全部 5,443 条——`R_AARCH64_RELATIVE` 3,867、`R_AARCH64_JUMP_SLOT` 1,236、`R_AARCH64_ABS64` 235、`R_AARCH64_GLOB_DAT` 105；无 `IRELATIVE`（ifunc），无需 resolver。指向已定义符号的填 `基址+st_value(+addend)`，指向未定义符号的填 stub 槽地址。
3. **stub**：80 个未定义（bionic）符号各占一个 16 B 槽，`UC_HOOK_CODE` 拦截后用 Python 实现语义再跳回 LR。已实现：`memcpy/memmove/memset/memcmp/memchr/strlen/strcmp/strncmp`、bump `malloc/free`、`pthread_once`（跳板执行 init routine，避免嵌套 `emu_start`）、mutex/rwlock/atexit 类返回 0、`getauxval` 返回 0（无 HWCAP → 软件密码路径）、`getenv` 返回 NULL、`sysconf/time/__errno` 等。未实现的一律返回 0 并计数上报（本次叶子差分中为零命中）。
4. **TLS canary**：`TPIDR_EL0` 指向 TLS 页，`+0x28` 放合成 canary 值（bionic 栈保护布局）；`__stack_chk_fail` stub 直接抛错以便暴露问题（未触发）。
5. **调用约定**：参数放 x0..、LR 设哨兵地址、`emu_start(函数地址, 哨兵, count=2_000_000)`，返回值取 x0。**不跑 `INIT_ARRAY` 构造函数、不涉及 JNI**——OPENSSL armcap 状态因此保持全零，走软件实现路径（见 §5 局限）。

## 3. 差分结果（35/35）

输入集（每种哈希 8 组）：空、`abc`、55/56/64/65 字节（填充边界）、1000 字节确定性 pattern、0x00–0xFF 全字节。输出缓冲区预填 `0xEE` 以检出未写满；同时断言 one-shot 返回值等于输出指针。

| 函数 | 用例 | 对照 | 结果 |
|---|---:|---|---|
| `SHA256` | 8 | `hashlib.sha256` | 全一致 |
| `SHA1` | 8 | `hashlib.sha1` | 全一致 |
| `MD5` | 8 | `hashlib.md5` | 全一致 |
| `SHA512` | 8 | `hashlib.sha512` | 全一致 |
| `AES_set_encrypt_key`+`AES_encrypt` | 3（128/192/256） | FIPS-197 向量 | 全一致，`set_key` 返回 0 |

代表性输出（完整 35 条见 `unicorn_leaf_diff_output.txt` 与 `unicorn_leaf_diff_result.json`）：

- `SHA256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- `MD5("abc") = 900150983cd24fb0d6963f7d28e17f72`
- `AES-128` FIPS-197 密文 `69c4e0d86a7b0430d8cdb78070b4c55a`，AES-256 为 `8ea2b7ca516745bfeafc49904b496089`

stub 命中【事实】：`memcpy` 765、`memset` 104，其余 78 个 stub 零命中，未实现 stub 零命中，内存 fault 零。说明这批叶子函数除内存搬运外无外部依赖，是真正的纯函数；加载器与重定位的正确性被 35 条逐字节一致反证。

## 4. metasec 等库的卡点实测（脚本 `unicorn_jni_probe.py`）

同一加载器加载三库（重定位/stub 数：metasec 17,134 条/145 个、dragon_crypt 324/15、Encryptor 38/14），以零填充假 JavaVM 指针调用 `JNI_OnLoad`，指令上限 200,000：

| 库 | 结果【事实】 |
|---|---|
| `libdragon_crypt.so` | 立即 fault：读地址 `0x30`（PC 偏移 `0x8f58`），零 stub 命中 |
| `libEncryptor.so` | 立即 fault：读地址 `0x30`（PC 偏移 `0x1444`），零 stub 命中 |
| `libmetasec_ml.so` | 先跑了一段内部初始化才 fault：`malloc` 40、`memset` 23、`pthread_getspecific/setspecific` 各 11、mutex lock/unlock 各 4、`pthread_once` 2（init routine 经跳板实际执行）、`syscall` 2 次（号码均为 178，即 aarch64 `gettid`）、`clock_gettime` 1；最终读地址 `0x0` fault（PC 偏移 `0x2920bc`） |

解读：读 `0x30` 与「解引用 `*JavaVM` 取 vtable 再读 `GetEnv` 槽（索引 6 × 8 B）」的形态一致【推断】；metasec 的 fault 点在内部初始化之后、同样是空指针解引用，具体是哪一步取 JNI 接口未做反汇编定位，不下断言。stub 保真度说明：`syscall/clock_gettime/pthread_mutex_init/__cxa_thread_atexit_impl` 为通用返回 0，`pthread_getspecific` 恒返回 NULL、`setspecific` 为空操作，执行路径可能与真 bionic 有偏离——但「无假 JNIEnv 就进不去」这一卡点结论不受影响。

下一步若要在此路线继续【建议，未执行】：给加载器加假 JavaVM/JNIEnv——vtable 槽位指向 stub，`GetEnv` 返回假 env，`RegisterNatives` 记录（类名、方法名、签名、函数指针）后返回 0，`FindClass/GetMethodID` 等返回哨兵句柄；先截获 metasec/dragon_crypt/Encryptor 的注册表拿到真实方法入口，再对其中纯计算方法做叶子差分。环境探测（part3 §障碍3）可能在注册前后触发，是该步的主要不确定项。

## 5. 局限

- **软件路径限定**：未跑构造函数、`getauxval` 返回 0，armcap 全零，测的是软件实现；真机硬件加速（SHA/AES 指令）路径未覆盖。两者输出本应一致，但「本应」不是实测。
- **原语 ≠ 签名**：哈希/AES 标准实现只说明底座无魔改迹象（在所测函数/输入范围内）；Argus/Ladon 等签名子算法在 metasec 混淆区内，本次未触及。
- 输入集为边界+确定性 pattern，非随机模糊；35 条一致对标准算法已是强证据，但不构成全输入域证明。
- `AES_KEY` 缓冲区按 300 B 零填充传入（实际结构约 244 B），未校验其内部布局。

## 6. 复现

```bash
cd ~/workspace/fanqie-apk
python3 -m venv unicorn-work/venv   # 已存在可跳过
./unicorn-work/venv/bin/python -m pip install unicorn capstone pyelftools
./unicorn-work/venv/bin/python unicorn_leaf_diff.py fanqie.apk   # 35/35，退出码 0
./unicorn-work/venv/bin/python unicorn_jni_probe.py fanqie.apk   # 三库 JNI_OnLoad 卡点
```

产物：`unicorn_leaf_diff.py`、`unicorn_jni_probe.py`、`unicorn_leaf_diff_output.txt`、`unicorn_leaf_diff_result.json`、`unicorn_jni_probe_output.txt`，均在 `~/workspace/fanqie-apk/`。
