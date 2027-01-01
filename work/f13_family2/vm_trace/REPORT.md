# f13 family2 VM trace 报告（selector 2,5,8,11,14）

结论标签：已证 = trace 实测 + 样本/新输入验证；强推断 = 结构对应未逐指令核。

## 结论（已证，五分支全解）

family2 五分支共享同一 MD5 骨架与同一套常数表，**每分支只有两个参数**：
旋转参数 `R` 与消息数组 `M[16]` 的排列。模型实现 `family2_model.py`，
五分支 native 样本（`f13_native_samples.json`）20 字节全匹配，另以
direct VM 调用验证了 body 非零与不同 ts 两种新输入（见下）。

共享部分：
- 表：IV@`0x66720`、FINAL@`0x666d0`、K@`0xa6920`（256B）、
  64B@`0xa6a20`（前 8B 为 PAD），与 branch5 已知表相同。
- f 顺序标准 MD5（F,G,H,I 按 16 轮分块），shift 为标准 MD5 shift 表，
  state 旋转 `a,b,c,d = d, b+rol(x,shift), b, c`。
- 消息索引 ORDER（对栈上数组 M[16]，五分支相同）：
  ```
  [0,14,13,12,11,10,9,7,8,6,5,4,3,2,1,15,
   0,5,10,1,12,11,15,2,9,14,3,8,6,7,4,13,
   8,5,12,14,1,12,7,13,10,0,2,6,4,11,15,3,
   8,6,15,5,13,9,10,2,2,14,7,12,4,1,11,3]
  ```
- 旋转量全部由 R 派生：
  `iv=ror32(IV,ts+R)`，`k[i]=ror32(K[i],ts+R+1+i//16)`，
  `pad=ror8(PAD,ts+R+5)`，`final=ror32(FINAL,ts+R+6)`；
  head 输出 `(iv[i]+state[i]) ^ final[i]`，尾字为公共 tail。

每分支参数（M 槽名：`w<off>` = 输入 `query_sm3||body_md5||le32(ts)`
在 off 处的 le32；pad0/pad1 为旋转后 PAD 两半；c1a0 = 0x1a0）：

| sel | R | body idx | M[16] |
|---|---|---|---|
| 2 | 27 | 829 | w32 pad1 w20 w40 w8 w12 w28 w16 pad0 w0 w24 w36 w44 w48 w4 c1a0 |
| 5 | 2 | 1585 | w36 w20 w16 w48 c1a0 w8 w4 w44 w0 pad1 w28 w40 w24 pad0 w32 w12 |
| 8 | 15 | 486 | w40 w4 w32 w0 w20 c1a0 w24 pad0 w12 w8 w48 w36 pad1 w28 w44 w16 |
| 11 | 18 | 2204 | w28 w40 w0 w36 w12 w16 w32 pad1 pad0 c1a0 w4 w24 w48 w44 w20 w8 |
| 14 | 17 | 1162 | w20 w4 w44 pad0 w36 c1a0 w28 w48 w40 w0 w8 w16 w24 w12 w32 pad1 |

注：sel5 的 M 与 ORDER 复合后恰为 `f13_v5_full.py` 的 m 排列 + ORDER，
与已解 branch5 一致（交叉验证）。

## 验证（已证）

1. native 样本：sel2/5/8/11/14 各自样本 ts 下 f13 20B 全匹配
   （`python3 family2_model.py`）。
2. direct VM 新输入 body_md5=`00 01 ... 0f`、ts=1700000001：
   五分支模型输出与 VM 输出逐字节相等（此项同时锁定 M 中四个
   body 字槽位，bm=0 时不可区分）。
3. direct VM ts=1700001000、body=0：五分支模型与 VM 输出相等
   （锁定 R 的 ts 派生关系）。

## direct VM 调用（已证）

- license：APK 下载未完成时即可从已下载前缀提取——按 ZIP local
  header 顺序扫描定位 `classes26.dex`（偏移 67105963），dex 字符串表
  中 368 字符 base64 候选唯一，且被 `com/dragon/read/app/launch/task/e3`
  以 const-string 引用。值只存 `/tmp/f13_license.txt`，不入仓不打印
  （`extract_license.py`；/tmp 满时改存他处并改路径）。
- harness（`vm_harness.py`）：boot + init + 一次 full sign call，
  在 VM 入口 `0x102aac34` 处快照全部内存区域/寄存器
  （obj=`0x200fb268`，inpptr=`0x2800f630`，lr=`0x102b3b90`，
  sp=`0x200fa5a0`；入口参数 x3=`0x45ac` 为 sret 相关），之后恢复
  快照、改写输入结构与 (selector, ts) 直接调用 VM，输出在
  `inp+0x40` 20B。sel5/ts=1700000001 输出
  `39a3f9263b3751b9ac4e0f04a9d6f9a383c1bdf4` 与样本一致；
  sel2/8/11/14/12 在各自样本 ts 下亦全匹配。
- 注意 direct 调用执行的不只是 f13：VM 步数 21k–37k，f13 输出在
  约第 14k–30k 步写入，其后为公共尾部（idx 115k 区）。

## trace 采集与对照（已证）

同输入（样本 query_sm3、body=0、ts=1700000001）五分支 trace 在
`traces/sel{2,5,8,11,14}.{json,pkl.gz}`（`trace_selectors.py`）：
memcpy 记录、.rodata 读取、栈/堆写序列、引擎区 native PC 序列。

- **memcpy 五分支完全相同**（295 条，dst/src/n 逐条一致）：前 7 条为
  常数表拷贝 IV→`0x200fa020`、64B→`0x200f9b58`、
  K 四块 64B→`0x200f9f20/9ce0/9c60/9be0`、FINAL→`0x200fa020`，
  lr 均为 `0x101804d8`。即参数差异不在表拷贝。
- **VM PC 轨迹**：VM 上下文在栈上，PC 槽 `0x200fa450` 每条 VM
  指令更新一次（4 字节指令，.rodata 内），寄存器槽
  `0x200fa458+8n`（R1=`0x200fa460` 最活跃）。写轨迹直接给出字节码
  偏移序列：sel5 37165 步、sel2 24817、sel8 24012、sel11 25656、
  sel14 20989；distinct PC 均约 3214。序言相同，约第 317–325 步
  分发到各 body（idx 见上表，与静态分发一致）。
- 每分支程序区不同：如 sel5 主区 idx 45546–48326（d3 页）+
  64907–67320（e6–e8 页，64 轮展开）；sel2 为 42323 区 + de–e0 页；
  sel8 为 40676 区 + ce/da–dd 页；sel11 为 47246 区 + ea–ec 页；
  sel14 为 43965 区 + e2–e4 页。idx 115k 区为五分支公共尾部。
- 64 次循环（K 表逐字节旋转，p55 `R17<64`）：sel5 idx45606、
  sel2 idx42323、sel8 idx40676、sel11 idx47246、sel14 idx43965。
- .rodata 读取：sel2/8/11/14 约 195–209 次，sel5 为 2040 次
  （多出 `0x66478` 917 次与 `0xe65cc/0xe65f0` 各 448 次，原因未查，
  不影响参数结论，待实测）。
- 中间内存写：M 数组组装在 `0x200fa020..0x200fa05c`（sel5 约
  第 9749 步，sel14 约第 3774 步）；每轮新 b 值写入寄存器槽，
  64 轮 state 可从写序列逐轮读出（`solve_rounds.py` 即以此求解：
  已知 state 时枚举 f/order/shift 候选，候选 nb 必须在写序列中
  实际出现；唯一性除 body 零槽外成立，零槽由 body 非零 direct
  调用锁定）。

## 参数编码位置（强推断）

- R 与 M 排列内联在各分支展开的字节码中（body 起始的阶段块 +
  轮展开区 load 偏移），不在 .rodata 明文表：ORDER/SHIFT 明文
  在 .so 中不存在（已查），shift/f 为标准 MD5 由展开代码实现。
- 静态对照：body idx 与 trace 分发点一致；轮展开区每轮约
  18–230 步（分支间展开程度不同，sel5 步数最多）。

## 产物

- `extract_license.py` / `vm_harness.py`：license 提取与 direct 调用
- `trace_selectors.py` / `traces/`：五分支 trace
- `analyze.py`：trace 对照（PC 分歧、memcpy diff、页分布）
- `solve_rounds.py`：逐轮参数求解
- `trace_bm.py`：body 非零 + 异 ts 验证调用
- `family2_model.py`：五分支模型 + 样本验证

未改主报告，未 push。
