# ADR-0004: 客户端为主的 7 层单向依赖架构与服务插件化

- **状态**：Accepted
- **日期**：2026-12-12

## 背景（Context）

Axon 是长期用于真实工作的多端系统，同时承载 IM、远程终端、AI Agent 控制与对外 SDK 四类需求，且将经历数十次跨 AI 会话的持续迭代。如果没有硬性的模块边界，代码很快会演化成“协议、加密、网络、UI、业务互相调用”的泥球，导致每次改需求都牵一发动全身。

## 备选方案（Options Considered）

### 方案 A：按产品形态竖切（一个大 crate 放公用代码，各自实现客户端与服务端）
- **优点**：初期建仓快。
- **缺点**：极易出现跨层耦合（例如中继不小心引入了业务结构体、终端代码绕过权限校验直接写 socket）；AI 跨会话修改时极难维护边界。

### 方案 B：7 层严格单向依赖 + Crate 级隔离 + CI 依赖检查（推荐）
- **优点**：
  1. 用 Rust crate 边界让编译器直接强制单向依赖（`L0 wire <-- L1 crypto <-- L2 transport <-- L3 core <-- L4 services <-- L5 sdk-ffi <-- L6 apps`）。
  2. IM（`axon-svc-im`）与远程控制（`axon-svc-remote`）作为独立服务挂载在 `axon-core` 上，彼此不直接依赖，且 `ServiceID` 命名空间隔离。
  3. `axon-relay` 仅依赖 `axon-wire` 与极薄的 `axon-relay-core`，在编译层面杜绝中继触碰端到端解密与业务逻辑。
  4. 配合 CI 解析 `cargo metadata` 对照依赖白名单，机械防止架构腐化。
- **缺点**：初期 crate 数量较多，需要为跨层交互设计清晰的 trait 与 DTO。

## 决策（Decision）

拟采纳 **方案 B**，具体层级职责、依赖白名单与三份独立契约（线协议、C ABI、本地存储）以 `docs/02-architecture.md` 为准，并自 Phase 1 起由 `scripts/check-layering.sh` 在 GitHub Actions CI 中强制守卫。

## 后果（Consequences）

- **正面**：支持长期并行演进；任一上层壳（CLI/TUI/Android/Desktop）均可替换而不伤及内核；降低 AI 跨会话修改时的上下文负担与破坏半径。
- **代价**：新增跨层依赖时必须先评估并更新架构文档和白名单，不能随手在 `Cargo.toml` 里拉依赖。
