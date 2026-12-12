# 05 线协议规范（Wire Protocol Specification）

- **状态**：Frozen v1.0
- **最后更新**：2026-12-12
- **适用层**：`L0: axon-wire`

> 本文档是 Axon 网络字节流的权威二进制规范。`axon-wire` 必须是零 IO、纯确定性的编解码器。任何线格式变更必须先更新本文档与 Golden Test Vectors。

## 1. 设计原则

1. **外层与内层彻底分离**：外层帧只放中继路由、分帧、优先级与防重放 Nonce；内层业务包始终处于端到端密文内部，对中继不可见。
2. **显式版本号与前向兼容**：帧头带主版本号；结构化业务载荷采用 **CBOR（RFC 8949，整数键映射）**，支持可选字段平滑扩展；实时字节流（终端数据、文件分块）采用紧凑定长头加原始字节，避免冗余编码。
3. **先校验边界再分配内存**：所有多字节整型采用网络字节序（Big-Endian）；解码前先验证魔数、版本与长度上限，严禁信任未校验的长度字段直接大额分配缓冲区。
4. **语言无关**：严禁使用 `bincode` 等与 Rust 内存布局绑定的格式作为线协议，保证任意语言可按本文档与 Golden Test Vectors 实现字节级互通。

## 2. 第一层：传输外层帧（Outer Transport Frame）

在 TCP + TLS 1.3 连接（节点 ↔ `axon-relay`，或局域网节点 ↔ 节点）上统一使用以下 16 字节定长帧头。

### 2.1 二进制帧头（固定 16 字节，Big-Endian）

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Magic (0x4158 "AX")   |  Version (u8) |   Flags (u8)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  FrameType    |   Priority    |         Reserved (u16)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       CorrelationID (u32)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       PayloadLen (u32)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Payload (0 .. PayloadLen)                   |
|                              ...                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 2.2 字段说明与两级长度上限

| 字段 | 长度 | 说明 |
|---|---|---|
| `Magic` | 2B | 固定魔数 `0x41, 0x58`（ASCII `"AX"`），不匹配立即断开 |
| `Version` | 1B | 当前为 `0x01`；不支持的主版本返回 `GOAWAY(UNSUPPORTED_VERSION)` 并断开 |
| `Flags` | 1B | `bit 0 (0x01)`: `COMPRESSED_ZSTD`（默认关闭，仅限明确安全场景，见 2.5 节）<br>`bit 1 (0x02)`: `STORE_IF_OFFLINE`（允许中继离线暂存）<br>`bit 2 (0x04)`: `ACK_REQUIRED`（需要端到端确认）<br>`bit 3..7 (0xF8)`: 保留，发送方必须置 0；v1 解码器遇到非 0 保留位拒绝解析 |
| `FrameType` | 1B | 见 2.3 节 |
| `Priority` | 1B | `0=P0(Control)`, `1=P1(Terminal)`, `2=P2(IM/Agent)`, `3=P3(Bulk)` |
| `Reserved` | 2B | 置 `0x0000`，接收方当前忽略 |
| `CorrelationID` | 4B | 控制类请求/响应配对 ID（如 `RELAY_HELLO`/`MAILBOX_PULL`）；对非请求响应类转发帧置 `0` |
| `PayloadLen` | 4B | Payload 字节数，受两级硬上限约束 |

**两级帧长度上限**：

- **中继路径上限 `RELAY_MAX_FRAME_PAYLOAD = 16,384`（16 KiB）**：3Mbps 下单帧最大占线约 `44ms`，避免低优先级帧阻塞终端按键。中继收到超限帧立即断开。
- **局域网直连上限 & 解码器全局硬上限 `MAX_FRAME_PAYLOAD = 262,144`（256 KiB）**：用于内网高速直连；任何场景超过 256 KiB 一律拒绝解析。

### 2.3 外层 `FrameType`

| 值 | 名称 | 引入阶段 | 方向 | 说明 |
|---|---|---|---|---|
| `0x01` | `RELAY_HELLO` | Phase 1 | Client → Relay | 声明协议版本、设备 ID、客户端支持能力与帧上限 |
| `0x02` | `RELAY_CHALLENGE` | Phase 1 | Relay → Client | 下发 32 字节随机 Nonce + 中继身份公钥与签名（证明中继身份） |
| `0x03` | `RELAY_AUTH` | Phase 1 | Client → Relay | 提交 `DeviceCert` 与对 Challenge 的 Ed25519 签名（首次注册带邀请码） |
| `0x04` | `RELAY_AUTH_RESP` | Phase 1 | Relay → Client | 鉴权结果、生效的帧上限、配额信息、待拉取离线数 |
| `0x05` | `PING` | Phase 1 | 双向 | 保活探测（8 字节令牌） |
| `0x06` | `PONG` | Phase 1 | 双向 | 保活响应（原样回显 8 字节令牌） |
| `0x07` | `RELAY_REVOKE` | Phase 1 | Client → Relay | 提交由用户主私钥签名的 `DeviceRevocation`，要求中继立即踢出并拉黑目标设备 |
| `0x08` | `RELAY_REVOKE_RESP` | Phase 1 | Relay → Client | 吊销提交响应（成功 / 签名无效 / 序号过期 / 未授权） |
| `0x10` | `ROUTE_UNICAST` | Phase 1 | 双向 | 单播密文路由信封（格式见 2.4 节） |
| `0x12` | `RELAY_RECEIPT` | Phase 1 | Relay → Client | 回执：`FORWARDED` / `STORED_OFFLINE` / `BUSY` / `QUOTA_EXCEEDED` / `TARGET_UNKNOWN` |
| `0x13` | `MAILBOX_PULL` | Phase 2 | Client → Relay | 按游标分页拉取离线密文信箱（中继先流式发送命中的原始 `ROUTE_UNICAST` 帧，再发 `MAILBOX_PULL_DONE`） |
| `0x14` | `MAILBOX_ACK` | Phase 2 | Client → Relay | 通知中继删除已安全落盘的 `msg_id` 列表 |
| `0x15` | `MAILBOX_PULL_DONE` | Phase 2 | Relay → Client | 标记本次 `MAILBOX_PULL` 分页结束并返回 `delivered_count` / `has_more` / `last_seq` / `remaining_count` |
| `0x16` | `MAILBOX_ACK_RESP` | Phase 2 | Relay → Client | 离线信箱删除确认响应（`deleted_count` / `remaining_count`） |
| `0x20` | `LAN_HANDSHAKE` | Phase 3 | LAN 双向 | 局域网直连的 Noise 握手载荷：`session_epoch(4B) \| sender_device_id(16B) \| pattern(1B) \| step(1B) \| noise_handshake_message(...)` |
| `0x21` | `LAN_TRANSPORT` | Phase 3 | LAN 双向 | 局域网直连的 Noise 加密载荷：`session_epoch(4B) \| nonce(8B) \| ciphertext(...)` |
| `0x7F` | `GOAWAY` | Phase 1 | 双向 | 优雅断开通知（携带原因码：重启、被吊销、限流、协议错误） |

> 注：v1 故意不定义 `ROUTE_MULTICAST`。群消息在发送端对群内设备逐一加密并以 `ROUTE_UNICAST` 发送，中继不感知群组。

### 2.4 `ROUTE_UNICAST` 载荷二进制布局（固定 65 字节路由头 + 密文）

为确保接收方无需盲试即可定位发送方会话、区分握手/传输/离线包，并支持多优先级乱序防重放，`ROUTE_UNICAST` 载荷采用固定定长路由头：

```text
+-----------------------------------------------------------------------+
| source_device_id (16B)  |  target_device_id (16B)                     |
+-----------------------------------------------------------------------+
| msg_id (16B, UUIDv7)    |  ttl_sec (4B, u32)   |  enc_mode (1B, u8)   |
+-----------------------------------------------------------------------+
| session_epoch (4B, u32) |  nonce (8B, u64)                            |
+-----------------------------------------------------------------------+
| opaque_ciphertext (0 .. remaining bytes)                              |
+-----------------------------------------------------------------------+
```

- **`source_device_id (16B)`**：客户端发送时填自身 `DeviceID`；**中继转发前必须校验它与当前已鉴权连接绑定的一致（不一致直接断连），或由中继强行覆写为源连接身份**。接收方仅用该字段索引对应会话状态，最终身份认证仍以 Noise 密码学握手公钥为准。
- **`enc_mode (u8)`**：
  - `0x01` = `NOISE_HANDSHAKE`（握手阶段帧，强制走 `P0` 优先级，`nonce` 置 `0`）
  - `0x02` = `NOISE_TRANSPORT`（在线传输密文，携带 `(session_epoch, nonce)`，经 `StatelessTransportState` + RFC 6479 防重放窗口解密）
  - `0x03` = `OFFLINE_SEALED`（离线异步加密包，采用 `Noise_X_25519_ChaChaPoly_BLAKE2s` 单向封装，详见附录 B.1）
- **`ttl_sec (u32)`**：离线信箱最大存活秒数（受中继配额上限裁剪）；在线即时帧（如终端按键）置 `0` 且不设 `STORE_IF_OFFLINE`。

### 2.5 压缩标志安全约束

先压缩再加密在包含“攻击者可控输入 + 机密信息”的混合场景下存在长度侧信道风险。因此 `COMPRESSED_ZSTD` 默认关闭，**禁止**用于鉴权帧与短消息，仅允许用于明确不含混合秘密的大段纯文本终端回放快照或日志文件。

## 3. 第二层：端到端加密内层包（InnerPacket）

无论经由 `ROUTE_UNICAST`（云中继）还是 `LAN_TRANSPORT`（局域网直连），端到端解密后均得到统一的 `InnerPacket`：

```text
+-------------------------------------------------------------------+
| ServiceID (u8) | MsgType (u16) | InnerFlags (u8) | InnerSeq (u64) |
+-------------------------------------------------------------------+
| Body (CBOR 整数键映射 或 紧凑原始字节流)                           |
+-------------------------------------------------------------------+
```

`InnerFlags` 标志位定义：
- `bit 0 (0x01)`：`IS_RESPONSE`（`0` = 请求/通知，`1` = 响应）
- `bit 1 (0x02)`：`IS_ERROR`（置位时 Body 为 CBOR `InnerError`，与 `IS_RESPONSE` 组合表示失败响应）
- `bit 2..7 (0xFC)`：保留，v1 必须置 `0`

### 3.1 `ServiceID` 命名空间

| `ServiceID` | 服务 | 所属 crate | 权限域 |
|---|---|---|---|
| `0x01` | `CoreControl` | `axon-core` | 设备同步、吊销、路径探测、端到端确认、预密钥 |
| `0x02` | `IM` | `axon-svc-im` | 好友、单聊、群聊、回执、受控文件传输 |
| `0x03` | `RemoteTerminal` | `axon-svc-remote` | 终端会话管理、原始字节流、尺寸与接管仲裁 |
| `0x04` | `RemoteAgent` | `axon-svc-remote` | AI Agent 任务、流式事件、审批提问与取消 |
| `0xF0..0xFE` | `CustomExtension` | 外部 SDK | 预留给 C ABI SDK 接入方注册自定义扩展 |

### 3.2 核心消息类型清单

具体每条 CBOR 消息的整数键表（Schema）在进入对应阶段编码前冻结补全进本节附录。

#### `CoreControl (0x01)`
- `0x0001` `E2E_ACK`：端到端送达确认（`acked_msg_ids`）
- `0x0002` `PREKEY_SYNC`：离线预密钥补充与签名声明（详见附录 B.1）
- `0x0003` `DEVICE_CERT_SYNC` / `DEVICE_REVOKE`：己方设备树与吊销同步
- `0x0004` `PATH_PROBE` / `PATH_PROBE_ACK`：切路径前的链路探活与 RTT 测量

#### `RemoteTerminal (0x03)`（Phase 1 优先落地）
- `0x0201` `TERM_LIST_REQ` / `TERM_LIST_RESP`：列出主机常驻会话及当前状态
- `0x0202` `TERM_CREATE_REQ` / `TERM_CREATE_RESP`：创建新终端会话（名称、初始 `cols/rows`、工作目录）
- `0x0203` `TERM_ATTACH_REQ` / `TERM_ATTACH_RESP`：挂载到既有会话（请求 `ReadOnly` 或 `Control`，附带 `last_offset` 请求补发）
- `0x0204` `TERM_DETACH`：断开挂载（主机端会话继续运行）
- `0x0205` `TERM_DATA`：**原始字节流**（非 CBOR）：`session_id(16B) | stream_offset(u64) | raw_pty_bytes(...)`
- `0x0206` `TERM_RESIZE`：更新终端行列数（`cols`, `rows`）
- `0x0207` `TERM_MODE_CHANGE`：请求或通告控制权切换（`ReadOnly` / `HumanControl` / `AgentActive`）
- `0x0208` `TERM_CLOSE`：显式终止并销毁会话

#### `IM (0x02)`（Phase 2 / Phase 3 落地）
- `0x0101` `FRIEND_REQUEST` / `FRIEND_ACCEPT`：好友握手与公钥确认
- `0x0102` `CHAT_MESSAGE`：单聊/群聊消息（文本、Markdown、引用、附件元数据）
- `0x0103` `CHAT_RECEIPT`：已送达 / 已读回执
- `0x0104` `GROUP_EVENT`：建群、邀请、移除、退群、群信息更新
- `0x0105` `FILE_OFFER` / `FILE_CHUNK` / `FILE_ACK` / `FILE_FINISH`：带 BLAKE3 分块与整文件哈希校验、采用滑动窗口流控的可断点续传文件传输

#### `RemoteAgent (0x04)`（Phase 2 落地）
- `0x0301` `AGENT_LIST_REQ` / `AGENT_LIST_RESP`：查询主机可用 Agent 实例及状态
- `0x0302` `AGENT_TASK_SUBMIT`：提交任务（`task_id`, `prompt`, `workspace`, 可选 `session_id`）
- `0x0303` `AGENT_EVENT_STREAM`：流式事件（增量输出、工具调用状态、改动摘要、结束状态）
- `0x0304` `AGENT_PROMPT_ASK`：结构化带选项提问（`ask_id`, `risk_level`, `title`, `detail`, `options[]`, `timeout_sec`）
- `0x0305` `AGENT_PROMPT_REPLY`：用户回复（`ask_id`, `selected_option` / 自定义文本）
- `0x0306` `AGENT_TASK_CANCEL`：取消运行中的任务

## 4. 可靠性、幂等与同步语义

1. **至少一次投递 + 消费端幂等**：需要可靠投递的消息都携带全局唯一 `msg_id`（UUIDv7）。接收端在 SQLite 中以 `msg_id` 做主键去重。
2. **终端流按字节偏移连续回放**：`axond` 为每个会话维护环形输出缓冲（默认 `1 MiB`）与单调递增 `stream_offset`。重连时客户端携带 `last_offset`：缺失部分仍在缓冲内则精准补发，超出缓冲则发送最新快照并提示跳过字节数。
3. **离线信箱清理闭环**：接收端本地事务提交成功后再发 `MAILBOX_ACK`，`axon-relay` 收到确认才删除离线密文。

## 5. Golden Test Vectors

Phase 1 起在 `crates/axon-wire/tests/golden_vectors.rs` 维护标准跨语言测试向量（十六进制字节序列与结构化校验）：

- 每种已启用 `FrameType` 至少一组正例（含 `ROUTE_UNICAST` 65B 路由头与 `InnerPacket`）
- 负例集：错误魔数、不支持版本、超过 `RELAY_MAX_FRAME_PAYLOAD`、超过 `MAX_FRAME_PAYLOAD`、截断帧头、尾随脏字节、畸形 CBOR
- Noise 握手与显式 Nonce 乱序/重放边界测试向量

协议演进时不得静默覆盖旧向量；不兼容改动必须递增协议主版本号。

---

## 附录 A：Phase 1 冻结二进制签名格式与 CBOR 整数键表

本附录冻结 Phase 1 涉及的全部标识编码、签名域分离字节布局、Noise 握手头以及 CBOR 整数键 Schema。

### A.1 标识显示编码

- `UserID`（16B）与 `DeviceID`（16B）在文本配置、CLI 与 mDNS 中采用 **RFC 4648 小写无填充 Base32**（26 字符，解析时大小写不敏感）。

### A.2 规范签名原文布局（大端序、固定域分离前缀）

1. **`DeviceCert` 签名原文（固定 141B，由 `UserRootKey` Ed25519 签名）**：
   `b"axon-device-cert-v1" (19B) || version (u8) || user_id (16B) || device_id (16B) || device_sign_pub (32B) || device_dh_pub (32B) || device_role (u8: 1=Client, 2=HostDaemon, 3=Both) || issued_at (u64 BE) || expires_at (u64 BE) || cert_seq (u64 BE)`
2. **`DeviceRevocation` 签名原文（固定 69B，由 `UserRootKey` Ed25519 签名）**：
   `b"axon-device-revoke-v1" (21B) || user_id (16B) || revoked_device_id (16B) || seq (u64 BE) || timestamp (u64 BE)`
3. **`RelayChallenge` 中继签名原文（固定 79B，由中继长期 Ed25519 身份私钥签名）**：
   `b"axon-relay-challenge-v1" (23B) || challenge_nonce (32B) || client_device_id (16B) || relay_timestamp (u64 BE)`
4. **`RelayAuth` 客户端签名原文（固定 98B，由 `DeviceSignKey` Ed25519 签名）**：
   `b"axon-relay-auth-v1" (18B) || challenge_nonce (32B) || relay_pub_key (32B) || client_device_id (16B)`

### A.3 Noise 握手载荷与 Prologue 绑定

- 套件固定为 `Noise_XX_25519_ChaChaPoly_BLAKE2s`（首次）与 `Noise_IK_25519_ChaChaPoly_BLAKE2s`（已知对端静态 DH 公钥）。
- **Noise Prologue（49B）**：`b"axon-noise-v1" (13B) || session_epoch (u32 BE) || initiator_device_id (16B) || responder_device_id (16B)`。
- **`ROUTE_UNICAST`（`enc_mode = 0x01 NOISE_HANDSHAKE`）载荷格式**：
  `pattern (u8: 1=XX, 2=IK) || step (u8: 1..=3) || noise_handshake_message (...)`
- **握手内嵌身份载荷（CBOR `HandshakeIdentity`）**：
  - `Noise_XX` 第 2 步与第 3 步、`Noise_IK` 第 1 步与第 2 步的加密握手载荷为 CBOR Map：`{ 0: user_pub_key(b32), 1: device_cert(DeviceCert) }`；`Noise_XX` 第 1 步载荷为空。
  - 验证方必须校验：`DeviceCert` 有效、未被吊销，且 `device_cert.device_dh_pub == noise_remote_static_pub`。
  - `Noise_IK` 第 1 步严禁夹带任何业务操作。

### A.4 外层控制帧 CBOR 整数键表

- **`DeviceCert`（复用子结构）**：
  `{ 0: version(u8), 1: user_id(b16), 2: device_id(b16), 3: device_sign_pub(b32), 4: device_dh_pub(b32), 5: device_role(u8), 6: issued_at(u64), 7: expires_at(u64), 8: cert_seq(u64), 9: sig(b64) }`
- **`DeviceRevocation`（复用子结构，用于 `RELAY_REVOKE` 与 `CoreControl::DEVICE_REVOKE`）**：
  `{ 0: user_id(b16), 1: revoked_device_id(b16), 2: seq(u64), 3: timestamp(u64), 4: sig(b64) }`
- **`RELAY_HELLO (0x01)`**：`{ 0: protocol_version(u8), 1: device_id(b16), 2: max_frame_payload(u32), 3: capabilities(u32) }`
- **`RELAY_CHALLENGE (0x02)`**：`{ 0: challenge_nonce(b32), 1: relay_pub_key(b32), 2: relay_timestamp(u64), 3: relay_sig(b64) }`
- **`RELAY_AUTH (0x03)`**：`{ 0: user_pub_key(b32), 1: device_cert(DeviceCert), 2: client_sig(b64), 3?: invite_code(text) }`
- **`RELAY_AUTH_RESP (0x04)`**：`{ 0: status(u16), 1: effective_max_frame_payload(u32), 2: p3_rate_limit_bps(u32), 3: pending_mailbox_count(u32), 4?: message(text) }`
  - `status`：`0=OK, 1=INVALID_INVITE, 2=INVALID_CERT, 3=INVALID_SIG, 4=DEVICE_REVOKED, 5=DEVICE_LIMIT_EXCEEDED, 6=INTERNAL_ERROR`
- **`RELAY_REVOKE_RESP (0x08)`**：`{ 0: status(u16), 1?: message(text) }`
  - `status`：`0=OK, 1=INVALID_SIG, 2=STALE_SEQ, 3=UNAUTHORIZED`
- **`RELAY_RECEIPT (0x12)`**：`{ 0: msg_id(b16), 1: status(u16), 2?: retry_after_ms(u32) }`
  - `status`：`1=FORWARDED, 2=STORED_OFFLINE, 3=BUSY, 4=QUOTA_EXCEEDED, 5=TARGET_UNKNOWN, 6=TARGET_OFFLINE`
- **`GOAWAY (0x7F)`**：`{ 0: reason_code(u16), 1?: message(text) }`
  - `reason_code`：`1=NORMAL_SHUTDOWN, 2=UNSUPPORTED_VERSION, 3=PROTOCOL_ERROR, 4=FRAME_TOO_LARGE, 5=AUTH_FAILED, 6=DEVICE_REVOKED, 7=RATE_LIMITED, 8=SPOOFED_SOURCE, 9=REPLACED_BY_NEW_CONN`

### A.5 内层包 Phase 1 通用错误与 `RemoteTerminal` 整数键表

- **`InnerError`（当 `InnerFlags` 同时置 `IS_RESPONSE | IS_ERROR` 时）**：
  `{ 0: req_seq(u64), 1: code(u16), 2: message(text) }`
  - 错误码：`1=ERR_INVALID_REQUEST, 12=ERR_PERMISSION_DENIED, 40=ERR_SESSION_NOT_FOUND, 41=ERR_SESSION_EXISTS, 42=ERR_WRITE_LOCK_HELD, 43=ERR_READ_ONLY_MODE, 50=ERR_BACKEND_UNAVAILABLE, 99=ERR_INTERNAL`
- **`CoreControl (0x01)`**：
  - `0x0001 E2E_ACK`：`{ 0: acked_msg_ids([b16]) }`
  - `0x0003 DEVICE_REVOKE`：`DeviceRevocation`
  - `0x0004 PATH_PROBE`（req）/ `PATH_PROBE_ACK`（resp）：`{ 0: probe_id(u64), 1: timestamp_ms(u64) }`
- **`RemoteTerminal (0x03)`**：
  - 复用子结构 `TermSessionInfo`：`{ 0: session_id(b16), 1: name(text), 2: backend(u8: 1=Tmux, 2=NativePty), 3: cols(u16), 4: rows(u16), 5: mode(u8: 0=Idle, 1=HumanControl, 2=AgentActive), 6?: writer_device_id(b16), 7: attached_count(u32), 8: current_offset(u64), 9: created_at(u64) }`
  - `0x0201 TERM_LIST_REQ`：`{}`；`TERM_LIST_RESP`：`{ 0: req_seq(u64), 1: sessions([TermSessionInfo]) }`
  - `0x0202 TERM_CREATE_REQ`：`{ 0?: name(text), 1: cols(u16), 2: rows(u16), 3?: cwd(text), 4?: shell(text), 5: attach_mode(u8: 0=ReadOnly, 1=Control) }`
  - `0x0202 TERM_CREATE_RESP`：`{ 0: req_seq(u64), 1: session(TermSessionInfo), 2: granted_mode(u8) }`
  - `0x0203 TERM_ATTACH_REQ`：`{ 0: session_id(b16), 1: requested_mode(u8), 2?: last_offset(u64), 3?: cols(u16), 4?: rows(u16) }`
  - `0x0203 TERM_ATTACH_RESP`：`{ 0: req_seq(u64), 1: session(TermSessionInfo), 2: granted_mode(u8), 3: replay_start_offset(u64), 4: skipped_bytes(u64) }`
  - `0x0204 TERM_DETACH`（req）：`{ 0: session_id(b16) }`；（resp）：`{ 0: req_seq(u64), 1: session_id(b16) }`
  - `0x0205 TERM_DATA`：原始二进制（非 CBOR）：`session_id(16B) || stream_offset(u64 BE) || raw_pty_bytes(...)`
  - `0x0206 TERM_RESIZE`：`{ 0: session_id(b16), 1: cols(u16), 2: rows(u16) }`
  - `0x0207 TERM_MODE_CHANGE`（req）：`{ 0: session_id(b16), 1: action(u8: 0=ReleaseToReadOnly, 1=RequestControl, 2=ForceTakeover) }`
  - `0x0207 TERM_MODE_CHANGE`（resp/通知）：`{ 0: req_seq(u64), 1: session_id(b16), 2: mode(u8), 3?: writer_device_id(b16), 4: your_access(u8) }`
  - `0x0208 TERM_CLOSE`（req）：`{ 0: session_id(b16) }`；（resp）：`{ 0: req_seq(u64), 1: session_id(b16), 2: closed(bool) }`

---

## 附录 B：Phase 2 冻结协议规范（离线封装、信箱、IM 与 RemoteAgent）

### B.1 离线加密封装（`enc_mode = 0x03 OFFLINE_SEALED`）

1. **`ROUTE_UNICAST.ciphertext` 布局（5B 离线头 + `Noise_X` 密文）**：
   `prekey_id (u32 BE) || offline_flags (u8, 置 0) || noise_x_message (...)`
   - `prekey_id = 0`：表示使用目标设备 `DeviceCert.device_dh_pub`（首包降级，无前向保密）；
   - `prekey_id > 0`：表示使用目标设备 `PreKeyBundle` 中对应的 `SPK` 或 `OTPK`（消费 `OTPK` 后接收方立即销毁该私钥）。
2. **`Noise_X_25519_ChaChaPoly_BLAKE2s` Prologue（固定 67B）**：
   `b"axon-offline-v1" (15B) || source_device_id (16B) || target_device_id (16B) || msg_id (16B) || prekey_id (u32 BE)`
3. **`Noise_X` 解密后载荷（CBOR `OfflineInnerEnvelope`）**：
   `{ 0: sender_user_pub_key(b32), 1: sender_device_cert(DeviceCert), 2: inner_packet_bytes(bytes) }`
   - 接收方必须核验：`sender_device_cert` 有效、未被吊销、`sender_device_cert.device_id == route.source_device_id`，且 `sender_device_cert.device_dh_pub == noise_remote_static_pub`。
4. **签名预密钥包（`CoreControl::PREKEY_SYNC 0x0002`）**：
   - `PreKeyRecord`：`{ 0: prekey_id(u32), 1: pub_key(b32), 2: one_time(bool) }`
   - `PreKeyBundle`：`{ 0: device_id(b16), 1: generated_at(u64), 2: signed_prekey(PreKeyRecord), 3: one_time_prekeys([PreKeyRecord]), 4: sig(b64) }`
   - **`PreKeyBundle` 签名原文（由 `DeviceSignKey` Ed25519 签名）**：
     `b"axon-prekey-bundle-v1" (21B) || device_id (16B) || generated_at (u64 BE) || spk_id (u32 BE) || spk_pub (32B) || otpk_count (u32 BE) || (otpk_id (u32 BE) || otpk_pub (32B))*`

### B.2 离线密文信箱外层控制帧

- **`MAILBOX_PULL (0x13)`**：`{ 0: limit(u32), 1?: after_seq(u64) }`
  - 中继按 `seq` 递增顺序将最多 `limit` 条未过期离线密文逐条以原始 `ROUTE_UNICAST (0x10)` 帧流式回发（保留每条原始 `ROUTE_UNICAST` 载荷确保单帧不超过 16 KiB），全部发完后发送一帧 `MAILBOX_PULL_DONE`。
- **`MAILBOX_PULL_DONE (0x15)`**：`{ 0: delivered_count(u32), 1: has_more(bool), 2: last_seq(u64), 3: remaining_count(u32) }`
- **`MAILBOX_ACK (0x14)`**：`{ 0: msg_ids([b16]) }`
- **`MAILBOX_ACK_RESP (0x16)`**：`{ 0: deleted_count(u32), 1: remaining_count(u32) }`

### B.3 `IM (0x02)` 整数键表与安全码派生

- **好友安全码派生（本地确定性，不上线传输）**：
  将双方 32B `UserPubKey` 按字典序排列为 `(pub_lo, pub_hi)`，计算 `h = BLAKE3("axon-safety-v1" || pub_lo || pub_hi)`，取前 30 字节每 5 字节转无符号 40-bit 整数取模 `100_000` 生成 6 组 5 位十进制数字（共 30 位安全码，形如 `12345-67890-...`）。
- **`0x0101 FRIEND_REQUEST`（请求）/ `FRIEND_ACCEPT`（响应，`IS_RESPONSE` 置位）**：
  - `FriendRequest`：`{ 0: user_pub_key(b32), 1: device_cert(DeviceCert), 2: display_name(text), 3?: greeting(text), 4?: prekey_bundle(PreKeyBundle) }`
  - `FriendAccept`：`{ 0: req_seq(u64), 1: accepted(bool), 2: user_pub_key(b32), 3: device_cert(DeviceCert), 4: display_name(text), 5?: prekey_bundle(PreKeyBundle) }`
- **`0x0102 CHAT_MESSAGE`**：
  - `ChatMessage`：`{ 0: msg_id(b16), 1: conversation_kind(u8: 1=Direct, 2=Group), 2?: group_id(b16), 3: sender_user_id(b16), 4: text(text), 5: sent_at_ms(u64), 6?: reply_to(b16) }`
- **`0x0103 CHAT_RECEIPT`**：
  - `ChatReceipt`：`{ 0: msg_ids([b16]), 1: receipt_kind(u8: 1=Delivered, 2=Read), 2: timestamp_ms(u64) }`
- **`0x0104 GROUP_EVENT`**：
  - `GroupMember`：`{ 0: user_id(b16), 1: user_pub_key(b32), 2: device_ids([b16]) }`
  - `GroupEvent`：`{ 0: group_id(b16), 1: event_kind(u8: 1=Create, 2=Invite, 3=Remove, 4=Leave, 5=Rename), 2?: group_name(text), 3: members([GroupMember]), 4: epoch(u64), 5: actor_user_id(b16) }`

### B.4 `RemoteAgent (0x04)` 整数键表

- 扩展通用错误码（补充至 `InnerError.code`）：`60=ERR_AGENT_NOT_FOUND, 61=ERR_TASK_NOT_FOUND, 62=ERR_PROMPT_NOT_FOUND, 63=ERR_PROMPT_EXPIRED, 64=ERR_WORKSPACE_DENIED`
- 复用子结构 `AgentInfo`：`{ 0: agent_id(text), 1: name(text), 2: backend_kind(u8: 1=OpenCodeAcp, 2=OpenCodeCli, 3=Scripted), 3: version(text), 4: available(bool), 5: active_tasks(u32), 6?: models([text]), 7?: default_model(text), 8?: workspaces([text]) }`
  - `6?: models`：主机探测到的可用模型列表（如 `["zhipuai-coding-plan/glm-5.3-flash", ...]`），旧版节点未携带时解码为 `None`；
  - `7?: default_model`：主机为该 Agent 选定的默认模型 ID（未显式指定 `AGENT_TASK_SUBMIT.model` 时使用）；
  - `8?: workspaces`：主机根据工作区白名单（或当前工作目录）枚举的可选工作目录列表，便于客户端下拉点选而无需手输路径。
- **`0x0301 AGENT_LIST_REQ`**：`{}`；**`AGENT_LIST_RESP`**：`{ 0: req_seq(u64), 1: agents([AgentInfo]) }`
- **`0x0302 AGENT_TASK_SUBMIT`**（req）：`{ 0: task_id(b16), 1: agent_id(text), 2: prompt(text), 3?: workspace(text), 4?: session_id(b16), 5?: model(text) }`
  - （resp）：`{ 0: req_seq(u64), 1: task_id(b16), 2: accepted(bool), 3?: session_id(b16), 4?: message(text) }`
- **`0x0303 AGENT_EVENT_STREAM`**（主机 → 客户端流式通知）：
  `{ 0: task_id(b16), 1: event_seq(u64), 2: kind(u8: 1=TextDelta, 2=ThoughtDelta, 3=ToolCall, 4=ToolResult, 5=Completed, 6=Failed, 7=Cancelled, 8=PausedByTakeover), 3: text(text), 4?: tool_name(text), 5: timestamp_ms(u64) }`
- **`0x0304 AGENT_PROMPT_ASK`**（主机 → 高可信客户端，`P0` 优先）：
  - `PromptOption`：`{ 0: option_id(text), 1: label(text), 2: kind(u8: 1=AllowOnce, 2=AllowAlways, 3=RejectOnce, 4=RejectAlways) }`
  - `AgentPromptAsk`：`{ 0: ask_id(b16), 1: task_id(b16), 2: risk_level(u8: 1=Low, 2=Medium, 3=High), 3: title(text), 4: detail(text), 5: options([PromptOption]), 6: timeout_sec(u32), 7: created_at_ms(u64) }`
- **`0x0305 AGENT_PROMPT_REPLY`**（客户端 → 主机，须校验 `host.agent.approve`）：
  - （req）：`{ 0: ask_id(b16), 1: task_id(b16), 2: selected_option_id(text), 3?: custom_text(text) }`
  - （resp / 广播关闭待办）：`{ 0: req_seq(u64), 1: ask_id(b16), 2: applied(bool), 3?: decided_by(b16), 4?: message(text) }`
- **`0x0306 AGENT_TASK_CANCEL`**（req）：`{ 0: task_id(b16) }`；（resp）：`{ 0: req_seq(u64), 1: task_id(b16), 2: cancelled(bool) }`

---

## 附录 C：Phase 3 冻结协议规范（LAN 直连帧、mDNS 发现与混合选路）

### C.1 局域网直连外层帧载荷布局

局域网直连建立在 TCP（`TCP_NODELAY = true`）+ TLS 1.3 之上，单帧载荷上限放宽至全局硬上限 `MAX_FRAME_PAYLOAD = 262,144`（256 KiB）。外层 TLS 1.3 使用节点临时自签名证书（SAN = `"axon.lan"`）用于链路层混淆与防被动嗅探；**所有对端身份认证、证书校验与防中间人攻击均由内层端到端 Noise 握手强制保证**。

1. **`LAN_HANDSHAKE (0x20)` 载荷布局（固定 22B 头 + Noise 握手消息，强制走 `P0`）**：
   `session_epoch (u32 BE, 4B) || sender_device_id (16B) || pattern (u8: 1=XX, 2=IK) || step (u8: 1..=3) || noise_handshake_message (...)`
   - 必须校验：`pattern` 与 `step` 合法（`XX: 1..=3`、`IK: 1..=2`）；
   - Noise Prologue 复用附录 A.3 的固定 49B 绑定格式：`b"axon-noise-v1" || session_epoch || initiator_device_id || responder_device_id`；
   - 握手加密载荷复用附录 A.3 的 `HandshakeIdentity`（`{ 0: user_pub_key, 1: device_cert }`），双方必须校验 `DeviceCert` 签名有效、未过期、未被吊销、`device_cert.device_dh_pub == noise_remote_static_pub` 且 `device_cert.device_id == expected_peer_device_id`；
   - 任意校验失败必须立即发送 `GOAWAY(AUTH_FAILED)` 断开该连接，并将源 `SocketAddr` 加入临时黑名单（默认 `60s`）。

2. **`LAN_TRANSPORT (0x21)` 载荷布局（固定 12B 头 + Noise 密文）**：
   `session_epoch (u32 BE, 4B) || nonce (u64 BE, 8B) || ciphertext (...)`
   - 仅允许在已完成 `LAN_HANDSHAKE` 并绑定经密码学验证 `peer_device_id` 的连接上收发；
   - 解密后得到与 `ROUTE_UNICAST` 完全一致的 `InnerPacket`，且 LAN 路径与 Relay 路径各自维护独立的 `session_epoch` 与 `NoiseTransport`（独立 64-bit Nonce 序列与 RFC 6479 2048-bit 防重放窗口），确保路径切换期间双路径在途帧互不干扰。

3. **LAN 链路心跳与路径切升探活**：
   - 连接级保活直接复用外层 `PING (0x05)` / `PONG (0x06)`（默认间隔 `5s`、超时 `3s`）；
   - `LAN_HANDSHAKE` 完成后，发起方必须经该 LAN 连接发送端到端加密的 `CoreControl::PATH_PROBE (0x0004)`（`P0` 优先），对端经同一 LAN 连接回传 `PATH_PROBE`（`IS_RESPONSE` 置位）后，双方才将出站路径热升级为 `LanDirect` 并记录实测 RTT。

### C.2 mDNS 广播与发现规范（`_axon._tcp.local.`）

- **服务类型**：`_axon._tcp.local.`
- **实例名与主机名**：`<device_id_short>` / `<device_id_short>.local.`（`DeviceID` 小写 Base32 前 8 字符，不泄露系统主机名、用户名或主机权限）
- **TXT 记录键值对**：
  - `v=1`：协议主版本号（仅接受 `v=1`）
  - `did=<device_id_b32>`：26 字符小写无填充 Base32 设备 ID
  - `uidh=<hex(blake3(user_id)[0..8])>`：16 字符小写十六进制用户 ID 截断哈希
- **探测策略**：仅对本地信任设备集合（本人同 `uidh` 设备、已添加好友设备、显式配置的静态 LAN 目标、或正在通信的对端）执行短超时（默认 `400ms`）直连探测；陌生节点广播绝不自动发起连接。
