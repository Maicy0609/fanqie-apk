# f13 family0（SHA 骨架族）五分支已解
2027-01-02。方法：C 高速搜索（search/search.c）轮数90-110×索引排列模式×seed低位，
每分支 108,380,160 次检查，命中2（sched[6]/[7] 交换对称，majority 函数等价）。
骨架同 branch12（fam0 in test_seed.py，INIT/TT/PAD 常量表不变），仅 seed(有效低7位，
seed与seed+128等价) 与调度不同。head16+公共tail 全20B 与 native 样本 byte-exact。

| branch | seed_mod128 | sched [rounds, idx...] |
|---|---|---|
| 0 | 15 | [100,4,0,2,5,6,3,1,0,7,7] |
| 3 | 13 | [96,0,5,7,2,1,6,3,5,4,2] |
| 6 | 62 | [94,3,7,0,1,2,6,5,5,4,3] |
| 9 | 79 | [97,2,6,1,5,3,7,4,1,0,4] |
| 12 | 66/194 | [96,1,3,4,0,6,5,2,0,7,7]（已知） |
| 15 | 127 | [99,1,6,0,3,5,7,2,5,4,6] |

验证：f13_native_samples.json 六样本全20B逐字节一致（2027-01-02 复核）。
待交叉验证：第二组不同 ts/query native 样本（trace 路进行中）。

## 完整 seed（静态字节码立即数提取，static/REPORT.md）
0:0xee47628f 3:0xfea29f0d 6:0xd48bffbe 9:0xc463604f 12:0x9d4a97c2 15:0xe73bef7f
（模型只依赖 seed&127，低7位与搜索结果一致；sched[6]/[7] 静态序见 REPORT 表）
## 交叉验证（trace/cross_samples.json）
VM 直调新样本 12 例（6分支×2，不同 ts/query/body）calc 全 byte-exact，ALL_MATCH True。
