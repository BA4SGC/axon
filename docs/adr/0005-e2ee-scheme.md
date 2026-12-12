# ADR-0005: 端到端加密方案（在线显式 Nonce Noise、离线 Noise_X 预密钥封装、群聊 v1 成对加密）

- **状态**：Accepted（在线、离线与 v1 群聊方案均已定稿）
- **日期**：2026-12-12

## 背景（Context）

Axon 覆盖三类明显不同的端到端加密场景：
1. **在线实时流**：客户端与 `axond` 之间的远程终端、Agent 流式事件、在线直连传输，且同一会话内存在 P0~P3 多优先级插队乱序。
2. **异步离线消息**：给当前不在线的好友或设备发消息，密文先暂存在 `axon-relay` 信箱，对端上线后再取回解密。
3. **小规模群聊**：同学、朋友之间（建议 ≤ 64 人）的多人群组通信。

必须遵守“绝不自研密码学构造、只组合经审计的成熟密码学库与标准协议模式”的原则，将三类场景分开决策。

## 备选方案（Options Considered）

### 1. 在线实时流
- **方案**：外层 TLS 1.3（有域名用 WebPKI + 中继 Ed25519 身份签验；无域名用双 SPKI Pinning）+ 内层 Noise 协议（首次 `Noise_XX`，后续 `Noise_IK`，使用 `snow` 库与 `25519_ChaChaPoly_BLAKE2s`）。
- **关键工程补丁**：进入传输态后统一采用 **`snow::StatelessTransportState` + 显式 64-bit Nonce + `session_epoch` + 接收端 RFC 6479 滑动防重放窗口（2048-bit）**。`Noise_IK` 首包禁止承载任何有副作用操作以防首包重放。

### 2. 异步离线消息（Phase 2 专项评审定稿）
- **备选 2A（采纳）：标准单向 Noise 模式 `Noise_X_25519_ChaChaPoly_BLAKE2s` + 签名预密钥（SPK / OTPK）+ Prologue 强绑定 + `msg_id` 幂等去重**
  - 直接复用已引入并经审计的 `snow` 库执行 Noise 标准单向 `X` 模式（`<- s ... -> e, es, s, ss`），零手写密码学原语。
  - **双向认证与发送方身份隐藏**：发送方静态 X25519 公钥 `s` 在 `es` 保护下加密传输并经 `ss` 认证；解密后载荷内嵌 `DeviceCert`，接收方强制核验 `device_cert.device_dh_pub == noise_remote_static_pub`、`device_cert.device_id == route.source_device_id` 及证书有效性与吊销状态。
  - **上下文防篡改与防跨目标重放**：通过 67 字节固定 Prologue（`b"axon-offline-v1" || source_device_id || target_device_id || msg_id || prekey_id`）将路由元数据与 `msg_id` 绑定到 Noise 握手哈希中，中继篡改任意路由字段都将导致 AEAD 验签失败。
  - **前向保密与降级边界（明确声明）**：
    - 每台设备由 `DeviceSignKey`（Ed25519）签署发布 `PreKeyBundle`（包含周期轮换的签名预密钥 `SPK` 与一次性预密钥池 `OTPK[]`）。
    - 发送方优先消费目标设备的未使用 `OTPK`（接收方解密成功后立即销毁该 `OTPK` 私钥，获得单条消息级前向保密）。
    - 当 `OTPK` 耗尽时，降级至当前 `SPK`（提供按轮换周期收敛的前向保密，默认 7 天轮换、旧 `SPK` 保留 14 天宽限期以覆盖离线信箱 TTL 后安全清零销毁）。
    - 当发送方尚未收到对端 `PreKeyBundle` 仅持有对端已验证 `DeviceCert` 时，允许设置 `prekey_id = 0` 使用对端 `device_dh_pub` 完成首包加密；**此降级路径明确不具备前向保密**，客户端应在首次在线交互或 `PREKEY_SYNC` 后立即切换至 `OTPK` / `SPK`。
  - **防重放与幂等**：接收方以 `msg_id`（UUIDv7）为主键在本地加密 SQLite 事务中执行原子去重，提交成功后再向中继发送 `MAILBOX_ACK`。
  - **带宽开销极低**：单向 `Noise_X` 仅增加 96B 密码学开销 + 5B 离线头，完全契合 3Mbps 中继 16 KiB 帧上限。
- **备选 2B**：集成 X3DH + Double Ratchet 实现。安全性（含 Post-Compromise Security）最强，但多设备棘轮分叉恢复、离线乱序跳过键管理与引入额外复杂状态机库的维护审计成本显著高于小团队需求。
- **备选 2C**：仅用静态公钥封装无预密钥轮换。永久缺失离线消息前向保密，不推荐。

### 3. 小规模群聊
- **备选 3A（v1 采纳）：发送端成对加密（Pairwise Fan-out）**
  - 发送方对群内每台目标设备用各自一对一加密通道（在线走 `NOISE_TRANSPORT`，离线走 `OFFLINE_SEALED`）分别封装并单播投递。
  - 优点：零群组共享密钥状态、成员退群/被踢天然立即失效、中继完全不感知群组、审计复杂度极低。
  - 缺点：上行流量随群设备数线性增长（对几十人的文本聊天极小；群大文件在 v1 限额或走内网直连）。
- **备选 3B**：Sender Keys 或 MLS（RFC 9420）。首期复杂度远高于收益，留待未来确有瓶颈时另立 ADR。

## 决策（Decision）

1. **在线交互**：采用 **TLS 1.3 + Noise (`XX` / `IK`) + 显式 64-bit Nonce 与 RFC 6479 滑动防重放窗口**；Ed25519 仅用于设备证书、预密钥包与中继挑战签名，X25519 仅用于 Noise 密钥协商。
2. **异步离线消息**：采纳 **备选 2A（`Noise_X_25519_ChaChaPoly_BLAKE2s` + 签名 `SPK`/`OTPK` 预密钥包 + 67B Prologue 绑定 + `msg_id` 事务去重）**，完整二进制格式冻结于 `docs/05-protocol-spec.md` 附录 B.1。
3. **小规模群聊**：v1 采用 **成对加密（备选 3A）**，不引入群共享密钥，也不在中继引入多播扇出。

## 后果（Consequences）

- **正面**：在线与离线均统一由经审计的 `snow` 库提供 Noise 端到端加密，无自研密码学构造；OTPK 模式下具备单条离线消息前向保密，SPK 模式下具备周期轮换前向保密；防伪造、防篡改、防跨目标重放与幂等去重闭环完整。
- **代价与风险边界**：
  - 不提供 Signal Double Ratchet 的每条消息 Post-Compromise Security（设备长期私钥若被攻破，需依赖 `DeviceRevocation` 及时吊销设备并重新签发）；
  - 首次未同步 `PreKeyBundle` 时回退 `prekey_id = 0` 不具备前向保密，须在建立首次通信后立即通过 `PREKEY_SYNC` 补充 `SPK`/`OTPK`；
  - v1 群聊大文件需受配额限制或走内网直连。
