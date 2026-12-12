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
2. **阶段 B（Phase 2.5：结构化服务接口）**：**进入 Phase 2 编码前，必须先实机探测本机 `opencode v2.5.1` 的服务模式/事件流/权限回调接口并将实测契约补充到本文档附录**，不凭臆测写死 HTTP/RPC 路径。对接后可把思考过程、工具调用、文件改动摘要与审批询问直接结构化推到移动端和桌面端。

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
