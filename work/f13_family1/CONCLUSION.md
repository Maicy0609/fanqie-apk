# f13 family1（selector 1/4/7/10/13）已解
2027-01-02。骨架：Whirlpool 类定制变体——512 位状态 8×u64、64B 块大端打包、
10 轮、每分支 8 张 256×u64 T 表（T1..T7 由 T0 经低3位下标置换+rol64 导出）、
Miyaguchi-Preneel 前馈（消息字下标错位）、轮常数异或 key[4]。
消息 qh||bm||ts_le32 共 52B，Whirlpool 式填充（0x80+零+256位比特长）共 2 块。
IV 八个状态字均为 ror64(ts,(seed-1+ts)&63)；轮常数 rc[i]=ror64(src[i],(seed+ts)&63)
（src 表 .rodata 0xa6768 共 11 词，实际用 rc[1..10]）。
每分支参数：seed（sel1 0xefb07a12 / 4 0x9cca31f4 / 7 0xac5e15f7 / 10 0xb3d768a8 /
13 0x946d9b66，仅低6位有效）、data 初始消息字 perm、T 表关系 step/p_b、T0 常量
（动态提取内嵌，A/B 两表 0x666a0/0x66780 是其生成材料，闭式生成公式未逆）。
输出 head = 状态字小端字节[1,3,5,6] 两半异或折叠 + 公共 tail。
实现 family1.py 纯算，5 native 样本 + 15 oracle 新样本（不同 ts/qh/bm）全 byte-exact。
详情 lift_notes.md；骨架判定 bytecode_locate.md；排除记录 fit_notes.md/fit_arx_notes.md；
差分 diff_notes.md。未改主报告，未 push。
