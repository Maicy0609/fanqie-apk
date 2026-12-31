# Native 库逆向报告（com.dragon.read 7.4.7.32）

三路并行静态/动态评估，只取事实、不抄代码、不记录密钥常量。分报告：
- native-part1-sign.md（签名）
- native-part2-crypto.md（解密/媒体）
- native-part3-qemu.md（QEMU 动态）

## 总览
122 个 .so 全 arm64-v8a；121 ELF stripped，libhost.so 为非 ELF 压缩/加密容器未解。

## 签名差异
- 签名在 libmetasec_ml.so（v04.10.03 代），经 TTNet 回调注入；头名只在 libsscronet.so。
- 我们主链 Argus bean 仍 v04.04.05，只有短剧 v5 是 v04.10.03——代差最大，靠服务端兼容旧 bean。
- 我们不发 x-bd-kmsv/client-key、x-tt-token 等头族；静态判不了真机是否发送。
- medusa/helios 全库 0 明文，推断主链不发。

## 解密/媒体差异
- 章节 DH 与 ECDH 两路并存，我们只有 DH+CM，ECDH 未实现（中风险）。
- 漫画无 native 解密，Java GCM 与我们字段对应；encrypt_key_verion 未建模。
- 视频自研 DRM 非 Widevine，CENC 只认 cenc-aes-ctr，与我们一致；decryption_key_not_encoded 形态未确认；FLV/HLS 加密未覆盖。
- 听书落盘加密未核；字体无解密证据。

## QEMU 动态
qemu-aarch64 user-mode 整库不可行（bionic 符号版本不兼容，实测失败）；推荐 Frida 真机观测 + Unicorn 叶子函数差分。

## 建议排序
1. 真实探测主链 bean 代次收紧风险 / 747 画像一致性
2. ECDH 章节路线触发条件核查
3. decryption_key_not_encoded 样本核对
