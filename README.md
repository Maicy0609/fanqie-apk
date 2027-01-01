# fanqie-apk

番茄小说 Android APK（`com.dragon.read` 7.4.7.32）native 签名逆向研究记录：报告、仿真 harness 与样本。

## 主要成果

- [`v041003-sign-findings.md`](v041003-sign-findings.md)：metasec v04.10.03 六头签名（x-khronos / x-argus / x-gorgon / x-helios / x-ladon / x-medusa）完整配方，含 aid=1967 / aid=8662 两套常数、设备注册同链、无 aid 的 X-Neptune，以及 medusa f13 指纹的分支结构与已解分支。
- 结论已落地到 [fanqie-api-collection](https://github.com/Maicy0609/fanqie-api-collection) v1.2.0 并切为默认签名，真实请求验证通过。

## 方法

静态分析（jadx / Ghidra）定位 `libmetasec_ml.so`，再用 Unicorn 仿真驱动签名入口做黑盒差分，逐头拆解。过程记录在 `native-*.md`、`dynamic-*.md`、`metasec-v041003-drive.md`；`work/` 是仿真与验证脚本和样本数据。

## 许可

[CC BY-NC-SA 4.0](LICENSE)。研究记录仅供学习交流，与内容提供方无隶属关系。
