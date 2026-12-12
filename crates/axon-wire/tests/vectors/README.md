# Axon Wire Protocol Golden Test Vectors

本目录与 `../golden_vectors.rs` 共同维护 `docs/05-protocol-spec.md` 第 5 节要求的跨语言确定性测试向量。

- **规则**：协议演进时不得静默覆盖旧向量；不兼容改动必须递增协议主版本号。
- 涵盖：
  1. 16 字节 `OuterHeader` 与完整 `OuterFrame` 十六进制确定性字节流；
  2. 65 字节 `ROUTE_UNICAST` 固定路由头；
  3. 12 字节 `InnerPacket` 与 `TERM_DATA` 原始字节流；
  4. 域分离签名原文（`DeviceCert` 141B、`DeviceRevocation` 69B、`RelayChallenge` 79B、`RelayAuth` 98B、`noise_prologue` 49B）；
  5. 全部负向非法输入（魔数错、版本错、保留标志位非零、超过 16 KiB / 256 KiB 上限、截断、尾随脏字节、畸形 CBOR）。
