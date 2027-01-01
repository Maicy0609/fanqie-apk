# f13 family1 lift notes

日期：2027-01-02。对象：`work/libmetasec_ml.so`，selector 1/4/7/10/13。
实现：同目录 `family1.py`（纯 Python，不调用 native/oracle，未 push）。
结论标签：已证 = 动态 oracle / VM 模拟 / 穷举拟合直接验证；强推断 = 结构对应；
待实测 = 未完全逆出的生成细节。

## 0. 结论速览

【已证】family1 是 Whirlpool 类定制变体：512 位状态（8×u64）、64B 块、
10 轮、每分支 8 张 256×u64 T 表、Miyaguchi–Preneel 式前馈。
与标准 Whirlpool 的差异：T 表/轮常数定制、IV 与轮常数带 seed+ts 旋转、
初始 data 字序有每分支置换 `perm`、轮常数异或进 key[4] 而非 key[0]、
前馈消息字下标错位、输出只折叠状态字的部分字节。

`family1.py:family1(sel, ts, qh, bm)` 对 5 个 native 样本和
15 个新 oracle 样本（不同 ts/qh/bm，见 §8）全部 byte-exact。

## 1. 消息打包 / 填充 / 长度

【已证】消息为 52 字节：`qh(32B) || bm(16B) || ts(u32 LE)`。
填充为标准 Whirlpool 式：追加 `0x80`，补零到长度 ≡ 32 (mod 64)，
最后 32 字节为消息比特长度（52×8=416）的 256 位大端整数。
52B 消息因此恰好 2 个压缩块：

- 块 1：`qh || bm || ts_le32 || 0x80 || 0x00×11`
- 块 2：`0x00×32 || (416 作为 256 位大端)`

块内 8 个消息字大端打包：`m[i] = BE64(block[8i:8i+8])`。

上下文布局（动态确认，偏移相对 hash context `buf`）：
`buf+0..63` 消息块缓冲，`buf+64..95` 四个 u64 长度计数器，
`buf+96` u32 已缓冲长度，`buf+104..167` 状态 8×u64，
`buf+168..231` 八个 T 表指针，`buf+232..319` 十一个轮常数。
VM 栈上对应 `R29+1408`（buf）、`R29+1512..1567`（状态）、
`R29+1576..1631`（T 指针）、`R29+1640..1727`（轮常数）、
`R29+2176..2239`（打包消息字）。

## 2. 阶段 1：轮常数

【已证】每分支 seed（阶段 1 立即数，见 `bytecode_locate.md` §3）：

| sel | seed | seed 低 6 位 |
|---|---|---|
| 1 | `0xefb07a12` | 18 |
| 4 | `0x9cca31f4` | 52 |
| 7 | `0xac5e15f7` | 55 |
| 10 | `0xb3d768a8` | 40 |
| 13 | `0x946d9b66` | 38 |

轮常数源表在 `.rodata` VA `0x100a6768`（文件偏移 `0xa6768`），
88 字节周期重复，LE u64 词为：

```
0x87aeea5dab37cd6b 0x7ff48becb4f54087 0xb0724c06706bbd5d
0x1fe5dfb1143e328d 0x1a2331d00af4f1f2 0xcaff7131bb1e71ba
0x33385e1042752218 0xff01ed65d4a441fb 0x0adb1ec8828c80e8
0x62475d12f4e06fe7 0x00bd0b238da4fe72
```

【已证】五分支共用同一源表（sel10 亦然；把动态提取的 sel10 轮常数
按旋转量左旋回源表逐词吻合）。生成公式：

```
rc[i] = ror64(src[i], (seed + ts) & 63),  i = 0..10
```

压缩时轮常数指针从 `buf+240`（即 `rc[1]`）起逐轮前进，
故 10 轮实际使用 `rc[1]..rc[10]`，`rc[0]` 生成但不用。

## 3. 阶段 2：状态初值

【已证】八个状态字初值相同：

```
state[i] = ror64(ts, (seed - 1 + ts) & 63),  i = 0..7
```

即源值就是 ts 本身（零扩展到 u64），旋转量 `(seed-1+ts)&63`。
例：sel1 样本 ts=1700000002，旋转量 19，IV 字 `0x7e20400000000caa`。

## 4. T 表：动态提取与表间关系

【已证】T 表不是 .rodata 明文表。每分支有独立 BSS 描述符/指针数组，
静态初始化时 malloc `0x4000` 字节、清零，八个表指针为
`base + 0x000,0x800,...,0x3800`（每表 256×u64=2048B），
先由一个 VM blob（sel1：文件偏移 `0xeda0`，参数 `(T0, 0)`）逐字节填 T0，
再由另一个 VM blob（sel1：`0xee450`）依次以 `(T_i, T_{i+1})` 为参数
生成 T1..T7。表内容只依赖分支，不依赖 ts/qh/bm。

动态提取方法：oracle `snapshot.direct(sel, ts)` 后读 context
`buf+168` 的八个指针，各读 2048B。五分支表 SHA-256 前 12 位：

| sel | T0 | T1 | T2 | T3 | T4 | T5 | T6 | T7 |
|---|---|---|---|---|---|---|---|---|
| 1 | 04b61209fe26 | d3d3cf38c7cf | 8a19bcec03dc | 98137ea6184d | 00bdf1730224 | 6f3092fc8641 | 7244dc218f3d | 428464affeb9 |
| 4 | 058f21e2b28c | 793b7623f2d9 | 603fe7004faf | 1a6f58ba9c4b | f254c04485a9 | 0bdf71684fe1 | 28b292c90be2 | 4bc1247f9c46 |
| 7 | c498361f176a | c6d67304aacb | bb8bacaf94ca | d5eda7976096 | 3149a8eba13f | 1cf948a9d5a1 | 7c77c16940ec | f0e98fc17536 |
| 10 | 6be379ddc20a | a6b22db506ab | b6cc76b00124 | 9ef2a0602f1a | 3bd5a024a25e | d567caefc39e | ae72575a0fa6 | a1dc735e4ffa |
| 13 | 21197016aff1 | 653363e4d860 | c11c07f3b292 | 57b55844b5a5 | dd711014829c | aaf48708b759 | 45eb1a25f2b3 | 00c5739f3c9d |

【已证】八张表之间有精确关系（对每分支、每 b、全部 256 项逐一验证）：

```
T_b[x] = rol64(T_0[(x & ~7) | p_b[x & 7]], total_b)
```

即高 5 位下标不变，低 3 位经置换 `p_b`，整体左旋 `total_b` 位。
`total_b = (step * b) mod 64`，step 每分支固定：
sel1=47，sel4=13，sel7=10，sel10=25，sel13=27。
`p_1` 分别为：

- sel1：`[2,0,5,3,6,1,7,4]`
- sel4：`[1,6,4,5,7,0,3,2]`
- sel7：`[2,0,4,6,7,1,3,5]`（且 T6 = rol60(T0) 同下标）
- sel10：`[7,1,6,0,3,4,5,2]`（且 T7 = rol47(T0) 同下标）
- sel13：`[1,3,0,5,7,4,2,6]`

其余 `p_b` 见 `family1.py` 的 `_BRANCHES[sel]["rel"]`。
因此实现只内嵌每分支 T0（256×u64，base64），T1..T7 由上式导出，
导出结果与动态提取的八张表逐项一致。

### A/B 表角色

A 表 16B 在文件偏移 `0x666a0`（VA `0x100666a0`）：
`23567889572149887680474213985999`；
B 表 16B 在文件偏移 `0x66780`（VA `0x10066780`）：
`8d29589e381a284c853b362587162448`。
运行时两者被 memcpy 到栈上（动态日志：A→`0x200f9120`、B→`0x200f9110`，
各 16B），供 T 表静态初始化使用。

【已证】A、B 都参与 T 表生成：分别把 A 字节 0、B 字节 0 各异或 1 后
重跑 sel1 oracle，八张表的 SHA-256 全部改变、输出改变
（A 改：`d9f1543be0bc3426d9cb8863bbf44119c9449b7f`；
B 改：`ce7213ede761c048601fa5e021a0fc9acb88678f`；
恢复后回到样本值）。

【待实测】T0 由 A/B 生成的闭式公式未逆出（生成在独立 VM blob 内，
逐字节填表）。实现因此内嵌动态提取的 T0 常量；这不影响纯算复现，
因为表内容与 ts/输入无关。T0 内部结构检查：每个字节列都不是
x 的置换（distinct 数约 90..173），`T0[x]^T0[0]` 对 x 不是 GF(2) 仿射，
故不是简单的标准 S 盒 + MDS 线性层明文构造。

## 5. 4 rep 分工

【已证/强推断】B 主体含 4 份同构压缩重复（rep0..rep3），
对应通用流式 hash 的四条路径：

- rep0：已有缓冲数据时补齐首块的路径（子块）；
- rep1：剩余长度 ≥64 时循环处理整块；
- rep2：收尾填充块（写 `0x80`、补零）；
- rep3：长度块压缩 + 输出拼装。

52B 单次输入时缓冲长度为 0，跳板跳过 rep0/rep1，
实际只执行 rep2（填充块）与 rep3（长度块）两次压缩，
与 §1 的两块划分一致。五分支主副本压缩段入口（setup 段，
opcode 序列与 sel1 rep2 对齐）：sel1 idx9794、sel4 idx17301、
sel7 idx27529、sel10 idx20712、sel13 idx24123；
用 `scratch/vm.py` 模拟器从这些入口以已知状态/块/表/轮常数
单独运行，得到的状态与 oracle 中间/最终状态逐字一致。

## 6. 轮函数与查表组合顺序

【已证】`rho` 为标准 Whirlpool 形式（大端字节序）：

```
rho(a)[i] = XOR_{j=0..7} T_j[byte_j(a[(i-j) mod 8])]
```

其中 `byte_j(w) = (w >> (56-8j)) & 0xff`。每轮 key/data 两路
各 64 次查表，共 128 次；10 轮共 1280 次（VM 模拟计数吻合）。

压缩函数（每分支仅 `perm` 不同，其余参数五分支相同）：

```
key[k]  = state[k]
data[k] = state[k] ^ m[perm[k]]            k = 0..7
for r in 1..10:
    key = rho(key);  key[4] ^= rc[r]
    data = rho(data); data[k] ^= key[k]
# 前馈：i = (k+4) mod 8
new_state[i] = data[k] ^ m[(k+5) mod 8] ^ state[i]
```

每分支 `perm`（data 初始消息字序）：

| sel | perm |
|---|---|
| 1 | `[7,2,4,6,1,5,0,3]` |
| 4 | `[2,3,1,4,5,0,7,6]` |
| 7 | `[2,7,3,4,1,5,0,6]` |
| 10 | `[5,6,2,0,3,1,7,4]` |
| 13 | `[5,3,7,4,2,0,6,1]` |

拟合方法：先以 sel1 一轮输出定出 rho 方向/字节序/表序与
`rcpos=4`、前馈移位 4；再对每分支以 oracle 中间状态（块 1 后）
为目标，用 C 穷举全部 `perm`（40320）× rcpos × 前馈移位，
候选间的简并来自块 1 中 m4=m5=m7=0 与 rho 的循环对称性；
最后用 VM 模拟器以随机状态/随机块跑主副本压缩段，
在简并候选中唯一确定上表 `perm`（同时验证 alpha=恒等，
即 key/data 初始状态字序不置换）。

中间状态（块 1 后，默认 qh/bm 与 native 样本 ts）供复核：

- sel1：`5c7f369b57975006 42bf3e51927429f5 af87dde2ad28c2ae a862d76167648f95 61582a83b70f2ed6 6ff618c2354e9354 8698f7e02ee4a709 87fd97c6c60af337`
- sel4：`83f45f9a63e46aca 110e89bcaf3f5d49 e3335d61c8e7c7ff c12479d73716ca5a 92e45f55be703ca 4a87d9cbdb6fe45 17e37cadf9ab5b74 662c67504c6a1e6c`
- sel7：`d584b1e82a03e2f6 3284242ffcec0a13 bf0a96d07eeed7fb db2425f84e09ae0c fab68e017ea5b3c7 d9f333979b4320f2 464a18c8241a3dd0 47f46c1c214301e9`
- sel10：`20dc974ca6bfb2f3 a7d5174672d66a91 f9da348686331956 451e5a5ad3fe35c7 584219c50c876d3c 54087e2d40b4fa78 ec4c4250bb2b3cb9 bac596c8158bbbb0`
- sel13：`b64cb155323878d7 ee069f028f6a0a50 d4b9272cfc4d52e5 f2d682be9d172ebc 94a749ab4436a6eb 8314a08531863cd 1c7d58fd3b7f5720 467ed54dfbd42afe`

## 7. 输出拼装

【已证】最终状态折叠为 16B head：取每个状态字的小端字节下标
`[1,3,5,6]`（即 `(w>>8)&0xff, (w>>24)&0xff, (w>>40)&0xff, (w>>48)&0xff`），

```
A = bytes[1,3,5,6] of state[3], state[2], state[1], state[0]   (16B)
B = bytes[1,3,5,6] of state[7], state[6], state[5], state[4]   (16B)
head = A XOR B
```

最后 4 字节为共享 f13 tail（只依赖 head 前 8 字节，
与 `../f13_v5_full.py:tail` 相同公式，已内嵌进 `family1.py`）。
输出共 20 字节：`head || tail(head)`。

## 8. 验证

native 样本（默认 qh=`b99a120f...df59b11`、bm=16 零字节）：

| sel | ts | f13 | 结果 |
|---|---|---|---|
| 1 | 1700000002 | `3449c28e7245f9fb12c1c4c6a118bd5dd8b1f0de` | 一致 |
| 4 | 1700000012 | `59e1480c94544f54edc856916a6e2a875abcd8b1` | 一致 |
| 7 | 1700000013 | `6be6038bb5b432b357d080c32d1e733c0023500b` | 一致 |
| 10 | 1700000030 | `173b9c8f1071de88379d8e015d310f01493eb852` | 一致 |
| 13 | 1700000010 | `51ecde3d0c48dabd1dfc9eca3798b79bd322bdb0` | 一致 |

新 oracle 样本：3 组不同 qh/bm，每组用 `branch_util.find_ts`
为每分支找 ts，共 15 个，`snapshot.direct` 结果与
`family1()` 全部 byte-exact：

- qh=sha256("family1-test-1")、bm=md5("body-1")，start=1700001000：
  sel1 ts1700001011 `3e9fcbae...dad3c457`；
  sel4 ts1700001003 `5bb4a208...da7a976e`；
  sel7 ts1700001002 `60ee2bca...120211351d534`（完整值见下）；
  sel10 ts1700001007 `3d1e5374...c17`；
  sel13 ts1700001005 `1ded9a32...ca10`。
- qh=sm3("aid=1967&x=1")、bm=00..0f，start=1712345678：
  sel1 ts1712345684、sel4 ts1712345690、sel7 ts1712345691、
  sel10 ts1712345694、sel13 ts1712345692，全部一致。
- qh=0xff×32、bm=0x5a×16，start=1699999000：
  sel1 ts1699999007、sel4 ts1699999019、sel7 ts1699999018、
  sel10 ts1699999023、sel13 ts1699999021，全部一致。

完整 15 个期望值（oracle 输出 = 纯算输出）：

```
case0 sel1  1700001011 3e9fcbae2bb61b536e50e90e497c2575dad3c457
case0 sel4  1700001003 5bb4a20880082fc00d4da33e2db3f9d2da7a976e
case0 sel7  1700001002 60ee2bca87aeef78dcdcf99a900120211351d534
case0 sel10 1700001007 3d1e5374aedbd0dd7a144ec2cc5303e6d1125c17
case0 sel13 1700001005 1ded9a32f9fb3f51b0c10fd8100c6d2410e4ca10
case1 sel1  1712345684 9da0c6027622e4d51f5d72c62b889fc2882f189c
case1 sel4  1712345690 a247002e9631b2f6e211b54129c5f2fb4b3c479a
case1 sel7  1712345691 6cd4e9feac85eaa6cd73e54924bf5658c093c3ad
case1 sel10 1712345694 8326afff374615822d7bd3cad06f22d553db1023
case1 sel13 1712345692 9c3d46a77185c4fc3f9dcbe7bac5aee7921ba9ff
case2 sel1  1699999007 4b5a43e9f812ef2e9f69d65f74282e509ac59cea
case2 sel4  1699999019 1a01aee8118631d8ca609460166c065c40d4c818
case2 sel7  1699999018 3a55d483806cbcc4f895c38448594274185eeea2
case2 sel10 1699999023 9f5f5a635a7594077b69fdedac115fdd881ce5d3
case2 sel13 1699999021 aa68cda071bcf33f0e7ea6fd24fb303392ab3bf7
```

## 9. 未逆出 / 说明

- T0 由 A/B 生成的闭式公式【待实测】，实现内嵌提取的 T0 常量（见 §4）。
- default 分支（selector<0 或 >15，seed `0xfcd8a4c3`）不在本任务范围，
  未实现；其 B 主体 opcode 序列与 sel1 相同，推测同构、参数不同。
- 实现只处理 52B 消息形态（qh32+bm16+ts32），这正是 f13 的输入形态；
  填充公式本身是通用的 Whirlpool 式填充。
