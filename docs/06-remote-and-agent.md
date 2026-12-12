# 06 远程终端与 AI Agent 集成设计

- **状态**：Frozen v1.0
- **最后更新**：2026-12-12
- **所属模块**：`L4: axon-svc-remote` + `L6: axond`
- **关联 ADR**：[ADR-0006](adr/0006-terminal-session-backend.md)

## 1. 目标

解决出差场景下的两个核心需求：

1. 不依赖商业图形远程桌面，用低延迟、断网不丢现场的远程终端替代。
2. 在家里 Linux 主机上远程驱动 AI Agent（首期为 OpenCode）：派任务、流式看进展、在手机/PC 上批准敏感工具调用、必要时自己接管终端。

## 2. 常驻终端会话管理

### 2.1 核心抽象：会话与连接解耦

终端会话的生命期不绑定到任何网络连接。客户端断开（休眠、切 4G/5G、杀 App）只触发 `Detach`，主机上的 shell、编译任务或 Agent 继续运行；客户端重连后 `Attach` 回同一会话，并凭 `stream_offset` 补齐断线期间的输出。

### 2.2 托管后端的选择与取舍（见 ADR-0006）

| 方案 | 优点 | 硬边界 |
|---|---|---|
| **A. 以 `tmux` 为后端**（推荐用于 Linux 主机） | 1. **`axond` 崩溃、重启或升级时，终端里的任务和 Agent 不死**；<br>2. 出差遇到自研通道故障，经备用 SSH 登上去可直接 `tmux attach` 接管同一个现场 | 依赖本机安装 `tmux`（开发机已安装 `tmux 3.6` 并完成重启恢复验收）；不适用于 Windows 主机 |
| **B. 守护进程自带原生 PTY**（`portable-pty`） | 零外部依赖；Linux/Windows 统一；直接拿到精确原始字节流 | **`axond` 一重启或崩溃，旗下全部 PTY 会话立即终止**；备用 SSH 无法附着同一会话 |

设计上用 `TerminalBackend` trait 抽象隔离，不把上层绑死到某一种实现：

- **Linux 主机**：默认采用 `tmux` 后端，创建命名为 `axon-<SessionID>`（26 字符 Base32）的后台会话；`axond` 重启时自动发现并重新挂接全部存活的 `axon-*` 会话，同时抓取当前窗格内容填充环形缓冲。未安装 `tmux` 时自动回退到原生 PTY，并在启动日志提示“守护进程重启会销毁会话”。
- **未来 Windows 主机**：走原生 ConPTY 后端。

该选择记录在 `01-vision-and-scope.md` 的已确认项 `O-3` 与 [ADR-0006](adr/0006-terminal-session-backend.md)。

## 3. “AI 操作”与“人工操作”的互斥仲裁

在同一终端里，AI 和人同时写输入会把命令搅乱。系统通过显式状态机保证任意时刻**最多只有一个写入者**：

```text
                    +------------------------+
                    |      IDLE / READY      |
                    +-----+------------+-----+
           submit task    |            |   request Control
                          v            v
              +---------------+    +-------------------+
              | AGENT_ACTIVE  |    |   HUMAN_CONTROL   |
              | (Agent writes)|    | (1 device writes) |
              +-------+-------+    +---------^---------+
                      |                      |
                      |   human Takeover     |
                      | 1. pause/cancel agent|
                      | 2. reclaim write lock|
                      +----------------------+
```

### 仲裁规则

1. **默认只读**：打开一个已有会话（尤其是 Agent 正在运行的会话）时，默认进入 `ReadOnly`。可以实时看输出，键盘输入在客户端和主机端**双重拦截**，防止误触。
2. **显式接管**：用户主动触发「接管」发送 `TERM_MODE_CHANGE(RequestControl)`。若当前由 Agent 持有写锁，`axond` 先向 Agent 发送暂停/取消信号并等待释放（支持超时强停），随后将写锁授予该设备并广播状态变更。
3. **单一写入者与失联回收**：任意时刻每个会话最多只有一台设备或一个 Agent 拥有写锁，其余挂载端均为 `ReadOnly`。持锁设备断线超过宽限期（默认 `60s`）后，写锁自动回收到 `IDLE`；同一用户的其他高权限设备也可主动强夺。
4. **窗口尺寸**：以当前持锁设备的 `cols x rows` 为准；无持锁者时保持上次尺寸或默认 `120 x 36`。

## 4. AI Agent（OpenCode）集成

通过 `AgentBackend` trait 隔离具体 Agent 实现，首期对接本机已安装的 **OpenCode**（当前环境盘点版本：`v2.5.1`）：

```rust
// 概念边界，Phase 2 细化具体类型
trait AgentBackend {
    async fn submit_task(&self, req: TaskSubmit) -> Result<TaskHandle>;
    async fn stream_events(&self, task_id: TaskId) -> Result<EventStream>;
    async fn reply_prompt(&self, ask_id: AskId, reply: PromptReply) -> Result<()>;
    async fn cancel_task(&self, task_id: TaskId) -> Result<()>;
}
```

### 4.1 两阶段演进与实机接口探测前置步骤

1. **阶段 A（Phase 2 首发：终端/CLI 桥接）**：在受控终端会话中驱动 `opencode`，转发任务输入和增量输出。不耦合内部服务 API，最快验证“外地发任务、断网保活、随时接管”的完整闭环。
2. **阶段 B（结构化协议接口）**：已完成对本机 `opencode v2.5.1` 的实机接口探测（详见本文档附录 A），优先对接 `opencode acp`（JSON-RPC 2.0 双向流式与 `session/request_permission` 结构化权限回调），并保留 `opencode run --format json` CLI 流式接口作为轻量回退。对接后可把思考过程、工具调用、文件改动摘要与审批询问直接结构化推到移动端和桌面端。

### 4.2 结构化审批交互（带选项的提问）

当 Agent 请求执行敏感操作（运行命令、修改受限路径、外部网络访问）时：

1. `axond` 适配器构造 `AGENT_PROMPT_ASK`，包含 `ask_id`、`risk_level`（低/中/高）、操作摘要、可选项列表（如 `允许本次` / `拒绝`）及超时秒数。
2. **超时默认拒绝（Fail-Closed）**，绝不因超时未响应而自动放行。
3. 提问按 `P0` 最高优先级推送至该用户所有在线高可信设备。
4. 任一持有 `host.agent.approve` 权限的设备提交 `AGENT_PROMPT_REPLY` 后，`axond` 校验权限与幂等性，将决策回填给 Agent，并通知其他设备关闭该待办卡片。

## 5. 主机端安全护栏与逃生通道

1. **非 root 运行**：`axond` 以普通用户运行（Linux 下采用 `systemd --user`）。
2. **工作区限制与审计**：配置文件支持限制 Agent 可访问的工作目录白名单；所有会话创建、接管、任务下发与审批决策写入本地只追加审计日志。
3. **永久保留 SSH 备用通道**：`axond` 不触碰系统 `sshd` 配置与反向 SSH 隧道。自研通道故障时，随时可通过 Phase 0 建立的 SSH 通道登录排障、重启守护进程或直接 `tmux attach`。

---

## 附录 A：本机 `opencode v2.5.1` 实机接口探测记录与桥接契约

于 2026-12-12 对本机 `/home/wanghao/.opencode/bin/opencode`（`opencode v2.5.1`）执行只读实机探测，确认其原生提供三种对接面：

### A.1 探测结果

1. **ACP 双向结构化协议（`opencode acp`）——首选结构化接口**
   - 通信方式：子进程 `stdin` / `stdout` 上的换行分隔 **JSON-RPC 2.0**（Agent Client Protocol v1）。
   - 实机 `initialize` 握手返回确认：
     - `protocolVersion: 1`
     - `agentInfo: { name: "OpenCode", version: "2.5.1" }`
     - `agentCapabilities`: `loadSession: true`、`promptCapabilities: { embeddedContext: true, image: true }`、`sessionCapabilities: { list, resume, fork, close, delete, additionalDirectories }`、`_meta.steering.supported: true`。
   - 核心交互原语：
     - Client → Agent：`initialize`、`session/new`、`session/load`、`session/prompt`、`session/cancel`；
     - Agent → Client 通知：`session/update`（流式输出 `agent_message_chunk`、`agent_thought_chunk`、`tool_call`、`tool_call_update`）；
     - Agent → Client 权限请求：`session/request_permission`（携带 `options[]`，映射为 Axon 的 `AGENT_PROMPT_ASK`，并在收到 `AGENT_PROMPT_REPLY` 或超时后回填 `{ outcome: { outcome: "selected", optionId } }` / `{ outcome: { outcome: "cancelled" } }`）。
2. **CLI 流式接口（`opencode run --format json`）——轻量化回退接口**
   - 命令形态：`opencode run --format json [--thinking] [--session <id>] [--model <provider/model>] [--agent <name>] [--standalone] <prompt>`。
   - 逐行输出 JSON 事件流，无需管理本地 HTTP 认证令牌；适用于单次任务与无交互流式执行。
3. **本地后台 HTTP/OpenAPI v2 服务（`opencode serve` / `opencode service`）**
   - 实测本机后台服务运行于本地环回地址（`/api/v2/*` 默认强制鉴权，返回 `UnauthorizedError`），需由 `opencode` CLI 托管鉴权令牌，因此 `axond` 优先通过 `opencode acp` 与 `opencode run --format json` 接入，不硬编码私有 HTTP 凭据路径。

### A.2 `axon-svc-remote` 的 `AgentBackend` 落地策略

- 抽象 `AgentBackend` trait，内置三类实现：
  1. `OpenCodeAcpBackend`：直接拉起 `opencode acp`，完成 `initialize` → `session/new` →（若指定或配置默认模型则调用 `session/set_config_option(configId="model")`）→ `session/prompt` 完整流程；支持流式增量事件、工具调用摘要、`session/request_permission` → `AGENT_PROMPT_ASK` / `AGENT_PROMPT_REPLY` 超时自动拒绝（Fail-Closed）与 `session/cancel`。
  2. `OpenCodeCliBackend`：拉起 `opencode run --format json --thinking [--model <provider/model>]` 消费结构化 JSON 行输出（区分支撑思考过程 `reasoning`、回答正文 `text` 与工具状态），支持取消子进程与工作区白名单校验。
  3. `ScriptedAgentBackend`（测试与离线验证用）：确定性触发流式输出、高风险工具审批询问与取消信号，用于自动化 E2E 回归验证 Fail-Closed 超时、跨用户审批拒绝与人工接管抢占。
- **模型探测、默认模型与可选工作区**：
  - `axond` 启动时通过 `opencode models` 探测主机可用模型列表，并在 `AgentInfo` 中返回 `models`、`default_model` 与依据 `--workspace-allow` 枚举出的可选目录 `workspaces`。
  - 通过 `--default-model <provider/model>` 可显式设定默认模型；若未显式配置且主机已安装 `zhipuai-coding-plan/glm-5.3-flash`，Axon 远程触发的 OpenCode 会话默认优先选用 `zhipuai-coding-plan/glm-5.3-flash` 以获得移动端低延迟交互体验，客户端亦可按任务覆盖指定任意可用模型。
- **与终端写锁仲裁联动**：提交任务若绑定 `session_id`，`RemoteHostService` 自动将该终端会话置为 `AgentActive`（新挂载端强制只读）；当高可信人类客户端触发 `TERM_MODE_CHANGE(RequestControl / ForceTakeover)` 时，`axond` 自动向关联 Agent 任务下发取消/暂停信号并推送 `PausedByTakeover` 事件，确保 AI 与人工永不冲突写入。
