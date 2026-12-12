# Axon

面向个人与小团队的**客户端为主、云中继兜底、内网直连优先**的端到端加密通信、远程终端与 AI Agent 控制平台。

## 核心定位

- **客户端为主，服务端极薄**：业务逻辑、加密状态、会话与消息主副本均位于用户自己的设备与主机守护进程；公网 3Mbps 云中继（`axon-relay`）只做准入鉴权、按设备 ID 路由密文、优先级限流与有限离线暂存，不接触业务明文。
- **双通道混合组网**：局域网内通过 mDNS（`_axon._tcp.local.`）与静态内网地址发现并优先直连（高带宽、低延迟、不占公网带宽）；跨网自动无缝切换至公网云中继。
- **多用户协同 + 强安全隔离**：支持与同学、朋友进行端到端加密单聊/群聊，同时将「远程终端 / 主机控制 / AI Agent 调度」与「好友聊天权限」彻底隔离（主机侧默认拒绝 ACL）。
- **远程终端 + AI Agent 深度融合**：提供类似 SSH + tmux 的常驻终端会话（断网保活、守护进程重启不丢会话），原生支持向家里主机上的 AI Agent（首期对接 OpenCode）下发任务、流式查看进展、远程审批工具调用，以及在「AI 操作」与「人工接管」间安全切换。
- **一次核心实现，全平台与第三方集成**：以 Rust 实现协议、加密、传输与核心引擎，并通过稳定 **C ABI**（`axon.h`）导出通用 SDK，供 Android（Kotlin/JNI）、Linux/Windows（CLI/TUI/GUI）及任意第三方程序直接集成。

## 仓库状态

当前处于 **Phase 1 已完成本机闭环与全量自动化 E2E 验收（`dev` 分支）**：已完成 7 层 Workspace 与分层守卫 CI、`axon-wire`（Golden Test Vectors）、`axon-crypto`（显式 Nonce Noise + RFC 6479 防重放）、`axon-relay-core` / `axon-relay`、`axon-transport`、`axon-core`、`axon-svc-remote`、`axond` 与 `axon` CLI，本机 40 项单元/向量/E2E 集成测试全绿。

### 快速构建与验证

```bash
# 格式化、Clippy（零警告）与 7 层依赖白名单检查
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
./scripts/check-layering.sh

# 构建 axon-relay、axond、axon 并运行全量单元与端到端集成测试
cargo build --workspace --bins
cargo test --workspace
```

### 本机三端实跑示例

```bash
# 1. 初始化用户主密钥并签发主机与客户端设备证书（0600 权限）
cargo run --bin axon -- init-user --out ./runtime/user.toml
cargo run --bin axon -- provision-device --user-key ./runtime/user.toml --role host --cert-seq 1 --out ./runtime/host.toml
cargo run --bin axon -- provision-device --user-key ./runtime/user.toml --role client --cert-seq 2 --out ./runtime/client.toml

# 2. 启动云中继（打印 relay_pub_key_hex 与 tls_spki_sha256_hex）
cargo run --bin axon-relay -- --listen 127.0.0.1:7443 --invite AXON-DEV-001

# 3. 启动主机守护进程（普通用户运行，禁止 root；默认优先 tmux，未安装自动回退原生 PTY）
cargo run --bin axond -- \
  --identity ./runtime/host.toml --relay 127.0.0.1:7443 \
  --spki-pin <tls_spki_sha256_hex> --relay-pubkey <relay_pub_key_hex> --invite AXON-DEV-001

# 4. 打开交互式加密远程终端（Ctrl+] 脱离保活，Ctrl+\ 接管写锁）
cargo run --bin axon -- term new \
  --identity ./runtime/client.toml --relay 127.0.0.1:7443 \
  --spki-pin <tls_spki_sha256_hex> --relay-pubkey <relay_pub_key_hex> --host <HOST_DEVICE_ID>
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
