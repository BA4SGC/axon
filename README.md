# Axon

面向个人与小团队的**客户端为主、云中继兜底、内网直连优先**的端到端加密通信、远程终端与 AI Agent 控制平台。

## 核心定位

- **客户端为主，服务端极薄**：业务逻辑、加密状态、会话与消息主副本均位于用户自己的设备与主机守护进程；公网 3Mbps 云中继（`axon-relay`）只做准入鉴权、按设备 ID 路由密文、优先级限流与有限离线暂存，不接触业务明文。
- **双通道混合组网**：局域网内通过 mDNS（`_axon._tcp.local.`）与静态内网地址发现并优先直连（高带宽、低延迟、不占公网带宽）；跨网自动无缝切换至公网云中继。
- **多用户协同 + 强安全隔离**：支持与同学、朋友进行端到端加密单聊/群聊，同时将「远程终端 / 主机控制 / AI Agent 调度」与「好友聊天权限」彻底隔离（主机侧默认拒绝 ACL）。
- **远程终端 + AI Agent 深度融合**：提供类似 SSH + tmux 的常驻终端会话（断网保活、守护进程重启不丢会话），原生支持向家里主机上的 AI Agent（首期对接 OpenCode）下发任务、流式查看进展、远程审批工具调用，以及在「AI 操作」与「人工接管」间安全切换。
- **一次核心实现，全平台与第三方集成**：以 Rust 实现协议、加密、传输与核心引擎，并通过稳定 **C ABI**（`axon.h`）导出通用 SDK，供 Android（Kotlin/JNI）、Linux/Windows（CLI/TUI/GUI）及任意第三方程序直接集成。

## 仓库状态

当前处于 **Phase 1 ~ Phase 4 已全量验收，Phase 5（Android 客户端与移动网络适配）主体完成并通过真机内网闭环验收（`dev` 分支，待下一轮真机 5G 外网复测后合入 `main`）**：

- **Phase 1**：7 层 Cargo Workspace、分层依赖与零注释 CI 守卫、`axon-wire`（Golden Test Vectors）、`axon-crypto`（显式 Nonce Noise + RFC 6479 防重放）、`axon-relay-core` / `axon-relay`（TLS 1.3 + `--data-dir` 持久化）、`axon-transport`、`axon-core`、`axon-svc-remote`（`tmux` 重启自动重挂 + 原生 PTY 回退）、`axond` 与 `axon` CLI。
- **Phase 2**：`ADR-0005` 离线 `Noise_X` + 签名预密钥（`SPK`/`OTPK`）端到端封装定稿、云中继 SQLite 持久化离线密文信箱（`MAILBOX_PULL`/`MAILBOX_ACK`）、客户端 `ChaCha20-Poly1305` 列级加密 SQLite 与 `msg_id` 幂等去重、`axon-svc-im`（好友安全码、TOFU 防公钥篡改、单聊、成对加密群聊、回执）、`axon-svc-remote` 的 OpenCode v2.5.1（ACP JSON-RPC + CLI JSON，支持动态模型探测、工作目录列表与默认 `glm-5.3-flash` 快速响应）Agent 集成、超时默认拒绝（Fail-Closed）结构化工具审批与人工接管抢占联动。
- **Phase 3**：`LAN_HANDSHAKE (0x20)` / `LAN_TRANSPORT (0x21)` 线协议与测试向量、`_axon._tcp.local.` mDNS 广播与发现、静态内网 IP 回退、`--relay-only` 一键仅中继切换、双路径独立 `session_epoch` 与确定性 Tie-Breaker 热切换（Relay ↔ LAN Direct 无缝切升/降级、伪造 `DeviceID` 握手拒绝并拉黑 60s）、客户端 P3 令牌整形 + `BUSY` 退避（3Mbps 饱和压测下 P1 中位延迟保持顺畅交互），以及跨平台 `ratatui` + `crossterm` 四视图 TUI（`Chat` / `Terminal` / `Agent` / `Approvals`）。
- **Phase 4**：`L5: axon-sdk-ffi` 稳定 C ABI 动态/静态库（`libaxon.so` / `libaxon.a` / `axon.dll` / `axon.lib`）、`cbindgen` 自动生成零注释单一头文件 `sdk/include/axon.h`（带 `./scripts/check-sdk-header.sh` 一致性门禁）、零 Panic 逃逸边界、宿主日志回调、Poll 与专用无锁派发线程 Callback 双模式事件总线、Linux/Windows CI 构建流水线，以及纯 C11（`sdk/examples/c_smoke.c`，经 ASan/LSan 零泄漏实测）与 Python `ctypes`（`sdk/examples/python_smoke.py`）完整接入示例。
- **Phase 5**：纯命令行 Android 工具链构建的 Termux `aarch64` 二进制（`scripts/build-android-termux.sh`）、`L5: axon-android-jni`（`libaxon_android.so`）与 Jetpack Compose 原生 Android App（`apps/android`，`scripts/build-android-apk.sh`），支持 Android Keystore AES-256-GCM 密钥库、前台服务与开机自启保活、Wi-Fi ↔ 5G 快切与取消安全帧读取/会话自愈、多主机管理与 mDNS 发现、VT100 终端与键盘自适应视口、按主机持久化的 OpenCode 模型/工作目录点选与审批卡片。

### 快速构建与验证

```bash
./scripts/check-no-comments.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
./scripts/check-layering.sh
./scripts/check-sdk-header.sh

cargo build --workspace
cargo test --workspace
```

### Android Termux 二进制与原生 APK 构建（纯命令行）

```bash
./scripts/build-android-termux.sh
./scripts/build-android-apk.sh
```

### C ABI SDK（C11 & Python）编译与运行示例

```bash
cargo build --release -p axon-sdk-ffi

gcc -std=c11 -Wall -Wextra -Werror -I sdk/include sdk/examples/c_smoke.c \
  -L target/release -Wl,-rpath,"$(pwd)/target/release" -laxon -o /tmp/axon_c_smoke
/tmp/axon_c_smoke

AXON_LIB_PATH="$(pwd)/target/release/libaxon.so" python3 sdk/examples/python_smoke.py
```

### 本机三端实跑示例

```bash
cargo run --bin axon -- init-user --out ./runtime/user.toml
cargo run --bin axon -- provision-device --user-key ./runtime/user.toml --role host --cert-seq 1 --out ./runtime/host.toml
cargo run --bin axon -- provision-device --user-key ./runtime/user.toml --role client --cert-seq 2 --out ./runtime/client.toml
cargo run --bin axon -- export-contact --identity ./runtime/client.toml --name Alice --out ./runtime/alice.contact.toml

cargo run --bin axon-relay -- --listen 127.0.0.1:7443 --data-dir ./runtime/relay-data --invite AXON-DEV-001

cargo run --bin axond -- \
  --identity ./runtime/host.toml --data-dir ./runtime/axond-data --relay 127.0.0.1:7443 \
  --spki-pin <tls_spki_sha256_hex> --relay-pubkey <relay_pub_key_hex> --invite AXON-DEV-001

cargo run --bin axon -- term new \
  --identity ./runtime/client.toml --relay 127.0.0.1:7443 \
  --spki-pin <tls_spki_sha256_hex> --relay-pubkey <relay_pub_key_hex> --host <HOST_DEVICE_ID>

cargo run --bin axon -- agent list \
  --identity ./runtime/client.toml --relay 127.0.0.1:7443 \
  --spki-pin <tls_spki_sha256_hex> --relay-pubkey <relay_pub_key_hex> --host <HOST_DEVICE_ID>

cargo run --bin axon -- im send \
  --identity ./runtime/client.toml --db ./runtime/client.db --relay 127.0.0.1:7443 \
  --spki-pin <tls_spki_sha256_hex> --relay-pubkey <relay_pub_key_hex> \
  --contact ./runtime/peer.contact.toml --text "hello offline"

cargo run --bin axon -- lan discover \
  --identity ./runtime/client.toml --relay 127.0.0.1:7443 \
  --spki-pin <tls_spki_sha256_hex> --relay-pubkey <relay_pub_key_hex>

cargo run --bin axon -- tui \
  --identity ./runtime/client.toml --db ./runtime/client.db --relay 127.0.0.1:7443 \
  --spki-pin <tls_spki_sha256_hex> --relay-pubkey <relay_pub_key_hex> \
  --host <HOST_DEVICE_ID> --contact ./runtime/peer.contact.toml
```

## 文档导航

完整索引见 [`docs/README.md`](docs/README.md)，建议按顺序阅读：

1. [01 愿景、范围与系统约束](docs/01-vision-and-scope.md)
2. [02 系统架构与分层解耦设计](docs/02-architecture.md)
3. [03 多用户身份体系、端到端加密与权限隔离](docs/03-identity-security-and-acl.md)
4. [04 混合组网：内网 mDNS 发现、云中继与 3Mbps 流量治理](docs/04-network-and-discovery.md)
5. [05 线协议规范（Wire Protocol）](docs/05-protocol-spec.md)
6. [06 远程终端与 AI Agent 集成设计](docs/06-remote-and-agent.md)
7. [07 SDK 架构与稳定 C ABI 规范](docs/07-sdk-and-c-abi.md)
8. [08 工程规范、测试策略与文档治理](docs/08-engineering-standards.md)
9. [09 分阶段演进路线图与验收标准](docs/09-roadmap.md)
10. [架构决策记录（ADR）](docs/adr/README.md)

跨会话 AI 协作与工程红线见 [`AGENTS.md`](AGENTS.md)。
