# Axon 设计文档索引

本目录存放 Axon 项目的全部架构规范、协议定义、安全模型、工程标准与架构决策记录（ADR）。所有代码实现均以本目录为单一事实来源。

## 文档清单

| 编号 | 文档 | 核心内容 | 状态 |
|---|---|---|---|
| 01 | [01-vision-and-scope.md](01-vision-and-scope.md) | 业务背景、多用户与多端场景、需求基线、3Mbps 约束、非目标与已确认决策 | Frozen v1.0 |
| 02 | [02-architecture.md](02-architecture.md) | 系统拓扑、7 层严格分层与依赖白名单、Workspace 目录蓝图、三份独立契约、核心数据流 | Frozen v1.0 |
| 03 | [03-identity-security-and-acl.md](03-identity-security-and-acl.md) | User/Device 双层身份、账号恢复与吊销、TLS 证书策略、E2EE（显式 Nonce Noise / 离线 Noise_X 预密钥 / 群聊成对加密）、ACL 隔离 | Frozen v1.0 |
| 04 | [04-network-and-discovery.md](04-network-and-discovery.md) | 混合传输架构（无多余双层分帧）、内网 mDNS 发现与回退、公网云中继、选路切换、3Mbps 小帧与四级 QoS | Frozen v1.0 |
| 05 | [05-protocol-spec.md](05-protocol-spec.md) | 二进制线协议帧格式（Magic `AX`）、两级长度上限、单播路由与 LAN 直连帧、显式 Nonce 防重放、内层包与 Phase 1~3 冻结 Schema | Frozen v1.0 |
| 06 | [06-remote-and-agent.md](06-remote-and-agent.md) | 常驻终端会话（tmux 优先 + 原生 PTY 回退）、AI 与人工只读/接管仲裁、OpenCode 集成与工具审批 | Frozen v1.0 |
| 07 | [07-sdk-and-c-abi.md](07-sdk-and-c-abi.md) | Rust 核心导出稳定 C ABI（`axon.h`）、内存与生命周期契约、日志回调、防死锁事件模型、各平台封装 | Frozen v1.0 |
| 08 | [08-engineering-standards.md](08-engineering-standards.md) | Rust stable 规范、分层检查、四层测试金字塔、模糊测试、GitHub/Git 规范与文档治理 | Living v1.0 |
| 09 | [09-roadmap.md](09-roadmap.md) | Phase -1 ~ Phase 6 分阶段实施计划、本机环境基线与量化阶段验收标准 | Living v1.0 |

## 架构决策记录（ADR）

所有不可逆或影响全局的技术权衡均记录在 [`adr/`](adr/README.md)：

- [ADR-0001](adr/0001-rust-core-with-c-abi-sdk.md)：以 Rust 实现协议与核心，通过稳定 C ABI 导出跨语言 SDK
- [ADR-0002](adr/0002-dumb-relay-and-hybrid-transport.md)：哑云中继 + 局域网 mDNS 优先的混合传输架构
- [ADR-0003](adr/0003-multi-user-identity-and-acl-isolation.md)：多用户双层身份体系与 IM/主机控制权限严格隔离
- [ADR-0004](adr/0004-client-centric-layered-architecture.md)：客户端为主的 7 层单向依赖架构与服务插件化
- [ADR-0005](adr/0005-e2ee-scheme.md)：端到端加密方案（在线显式 Nonce Noise、离线 Noise_X 预密钥封装、群聊 v1 成对加密）
- [ADR-0006](adr/0006-terminal-session-backend.md)：主机终端会话托管后端选型（tmux 优先 + 原生 PTY 回退）

## 文档状态约定

- `Draft`：起草与评审中，尚未冻结，可自由修订。
- `Review`：等待项目负责人最终拍板。
- `Frozen`：已冻结进入实现阶段；任何修改必须附带变更记录或新 ADR。
- `Living`：随代码迭代持续维护（如工程规范、路线图）。
