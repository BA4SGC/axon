# ADR-0006: 主机终端会话托管后端选型（tmux 优先 + 原生 PTY 回退）

- **状态**：Accepted（2026-12-12 负责人拍板 `O-3`）
- **日期**：2026-12-12

## 背景（Context）

核心使用场景要求远程终端具备“断网、切网络、关掉客户端后会话不死，重连立即续上”的能力；同时，用户出差在外时还必须兼顾“守护进程自身升级/崩溃时现场不丢”以及“必要时通过备用 SSH 通道直接接管同一个终端会话”。

本机环境盘点显示当前主机为 Ubuntu 26.04.1 LTS，尚未安装 `tmux`。

## 备选方案（Options Considered）

### 方案 A：纯原生 PTY（`portable-pty` 直接由 `axond` 托管子进程）
- **优点**：
  1. 零外部命令依赖，Linux 与未来 Windows（ConPTY）代码路径统一。
  2. 直接拿到原始 PTY 字节流，容易精确计算字节偏移与环形缓冲回放。
- **缺点**：
  1. **`axond` 一旦崩溃、重启或更新二进制，旗下所有运行中的终端和 AI Agent 会话会被一并销毁**。
  2. 通过备用 SSH 登回家里主机时，无法附着到 `axond` 内存里托管的 PTY。

### 方案 B：Linux 主机以 `tmux` 为默认托管后端，抽象 `TerminalBackend` trait 并保留原生 PTY 作回退（推荐）
- **优点**：
  1. `tmux server` 与 `axond` 进程分离：**`axond` 重启、崩溃或升级后，终端会话和里面运行的编译/OpenCode 仍然存活**，守护进程重启后可重新发现并挂载回来。
  2. 出差时若自研通道故障，经 Phase 0 的备用 SSH 登上去可以直接 `tmux attach`，看到完全相同的现场。
  3. 仍通过 `TerminalBackend` trait 抽象隔离，无 `tmux` 的机器（及未来 Windows 主机）可无缝回退到原生 PTY。
- **缺点**：
  1. Linux 主机需安装 `tmux`（Ubuntu 下 `sudo apt install tmux` 一行完成）。
  2. 需编写适配层处理 `tmux` 会话发现、尺寸调整与输出捕获。

## 决策（Decision）

拟采纳 **方案 B**：在 `axon-svc-remote` 中定义统一的 `TerminalBackend` trait；Linux 主机默认推荐 `tmux` 后端（配合 Phase 0 一起安装 `tmux`），同时提供原生 PTY 后端作为无 `tmux` 环境和未来 Windows 主机的回退，并在回退模式下明确提示“守护进程重启将终止会话”。

## 后果（Consequences）

- **正面**：把“守护进程本身出 bug 导致正在跑的任务全部白费”的风险降到最低，且与 Phase 0 备用 SSH 通道完美互补。
- **代价**：Phase 1 需要围绕 `tmux` 后端编写额外的集成测试（含“杀掉并重启 `axond`，验证会话依然存活且可重新 attach”用例）。
