# Axon 架构决策记录（ADR）

本目录记录所有影响全局架构、难以低成本逆转的关键技术选型。

## 状态说明

- **Proposed**：已起草，待项目负责人评审拍板。
- **Accepted**：已采纳并作为开发约束执行。
- **Superseded**：已被更新的 ADR 替代（原文件保留，不删除）。

## 索引

| 编号 | 决策主题 | 状态 | 日期 |
|---|---|---|---|
| [ADR-0001](0001-rust-core-with-c-abi-sdk.md) | 以 Rust 实现协议与核心，通过稳定 C ABI 导出跨语言 SDK | Accepted | 2026-12-12 |
| [ADR-0002](0002-dumb-relay-and-hybrid-transport.md) | 哑云中继 + 局域网 mDNS 优先的混合传输架构 | Accepted | 2026-12-12 |
| [ADR-0003](0003-multi-user-identity-and-acl-isolation.md) | 多用户双层身份体系与 IM/主机控制权限严格隔离 | Accepted | 2026-12-12 |
| [ADR-0004](0004-client-centric-layered-architecture.md) | 客户端为主的 7 层单向依赖架构与服务插件化 | Accepted | 2026-12-12 |
| [ADR-0005](0005-e2ee-scheme.md) | 端到端加密方案（在线显式 Nonce Noise、离线待评审、群聊 v1 成对加密） | Accepted（在线/群聊）；离线待 Phase 2 评审 | 2026-12-12 |
| [ADR-0006](0006-terminal-session-backend.md) | 主机终端会话托管后端选型（tmux 优先 + 原生 PTY 回退） | Accepted | 2026-12-12 |

## ADR 模板

新建 ADR 时复制以下结构：

```markdown
# ADR-XXXX: <简短标题>

- **状态**：Proposed | Accepted | Superseded by ADR-YYYY
- **日期**：YYYY-MM-DD

## 背景（Context）
描述问题、约束条件及为什么需要现在做决策。

## 备选方案（Options Considered）
列出至少两个有意义的备选方案及各自优缺点。

## 决策（Decision）
明确选定方案以及关键边界条件。

## 后果（Consequences）
如实列出正面收益、新增代价和需要防范的风险。
```
