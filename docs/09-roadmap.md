# 09 分阶段演进路线图与验收标准

- **状态**：Living v1.0
- **最后更新**：2026-12-13

Axon 按“**先可用、再好用、先打通闭环、再扩平台**”的原则拆分为 8 个阶段。**上一阶段未通过验收标准，不铺开下一阶段的主体编码。**

## 阶段总览

| 阶段 | 名称 | 目标摘要 | 当前状态 |
|---|---|---|---|
| **Phase -1** | 架构设计与契约冻结 | 完成全套设计文档、ADR、工程规范，关联 GitHub，拍板剩余待确认项 | **已完成** |
| **Phase 0** | 备用逃生通道落地 | 建立独立的 SSH 反向隧道 + tmux，立即满足外地连家并永久保留作逃生口 | 按需并行 |
| **Phase 1** | 核心传输与远程终端闭环 | `axon-wire`、`axon-crypto`（显式 Nonce Noise）、`axon-relay`、`axond`、`axon` CLI 跑通加密远程终端 | **已完成验收（本机 + 公网云中继实机闭环全绿，`dev` 分支待合入 `main`）** |
| **Phase 2** | 离线信箱、多用户 IM 与 Agent 桥接 | 关闭 ADR-0005、实测 OpenCode 接口，交付离线信箱、多用户单聊/群聊、OpenCode 任务与审批 | **已完成验收（本机 + 公网云中继实机闭环全绿，`dev` 分支待合入 `main`）** |
| **Phase 3** | 混合组网（mDNS 直连）与 TUI | 内网发现与直连热切换、3Mbps QoS 压测验证、Linux/Windows 双视图 TUI | **已完成验收（本机 + 真实 mDNS + 3Mbps QoS + 公网云中继实机闭环全绿，`dev` 分支待合入 `main`）** |
| **Phase 4** | 稳定 C ABI SDK 交付 | `axon-sdk-ffi`、`axon.h`、Linux/Windows 静态动态库与 C/Python 集成示例 | **已完成验收（本机 + ASan/LSan 零泄漏 + C/Python + 公网云中继实机闭环全绿，`dev` 分支待合入 `main`）** |
| **Phase 5** | Android 客户端 | Termux 命令行验证 + 原生 Kotlin/JNI App（前台服务保活、聊天、多主机终端、AI Agent 模型/目录与审批卡片） | **主体完成（Termux 二进制 + 原生 Android APK + 真机内网闭环验收通过；Wi-Fi ↔ 5G 帧流可取消安全/会话自愈/网络回调修复已合入 `dev`，待下一轮外网复测）** |
| **Phase 6** | 桌面 GUI、文件传输与安全加固 | 桌面图形端、带流控断点续传文件、全面模糊测试、系统密钥库与安全审计 | 未开始 |

---

## 各阶段详细交付物与验收标准

### Phase -1：架构设计与契约冻结（已完成）
- **交付物**：`README.md`、`AGENTS.md`、`docs/01`~`09`、`docs/adr/0001`~`0006`。
- **验收标准**：
  - 项目正式定名 `Axon` 并关联 GitHub 推送基线文档；
  - 负责人拍板 `O-2`（协议语言）、`O-3`（终端托管后端）、`O-4`（云服务器规格与 TLS 策略）；
  - 核心设计文档升级为 `Frozen v1.0`。

### Phase 0：SSH 逃生通道就绪
- **交付物**：家中 Linux 主机到云服务器的反向 SSH 隧道配置（`autossh` + `systemd --user`）及 `tmux` 安装配置（本机已安装 `tmux 3.6`）。
- **验收标准**：
  - 在外网（手机 4G/5G 热点）经云服务器一键 SSH 回家并进入 `tmux` 会话；
  - 断网重连后会话存活；
  - 与后续 Axon 组件零耦合，永久保留。

### Phase 1：协议、中继、守护进程与命令行远程终端闭环（已完成验收）
- **交付物**：
  - Cargo Workspace、`rust-toolchain.toml`（锁定 stable）、`scripts/check-layering.sh`、`.github/workflows/ci.yml`；
  - `axon-wire`（外层帧 Magic `AX`、`ROUTE_UNICAST` 65B 路由头、`RemoteTerminal` 帧、Golden Test Vectors）；
  - `axon-crypto`（用户/设备密钥、DeviceCert、显式 Nonce Noise `XX`/`IK` + RFC 6479 防重放窗口）；
  - `axon-relay-core` + `axon-relay`（TLS 1.3、邀请准入、中继身份签名、来源校验单播路由、16 KiB 帧上限、四级优先级队列）；
  - `axon-transport`（Relay 客户端、心跳、指数退避重连、优先级出站队列）；
  - `axon-core`（身份管理、默认拒绝 ACL）+ `axon-svc-remote`（终端后端管理、只读/接管状态机）；
  - `axond` + `axon`（CLI）。
- **验收标准**：
  1. 本机 E2E 集成测试全绿：自动拉起 `axon-relay` + `axond` + 多个 `axon` 客户端；
  2. 在真实云服务器与家庭主机之间，外网一条命令拿到交互式 shell；
  3. 客户端断网重连后自动附着回同一会话并追平输出；若采用 `tmux` 后端，重启 `axond` 后会话仍存活且可重新附着；
  4. **安全与协议验证**：
     - 跨用户（好友身份）客户端尝试附着终端，必须返回 `ERR_PERMISSION_DENIED`；
     - 伪造他人 `source_device_id` 发包，中继必须立即断开；
     - 同一会话内模拟 P1 插队超过 P3 乱序到达，接收端解密正常；重放旧 `nonce` 被防重放窗口拦截；
     - 中继日志与内存中搜不到终端明文；
     - 吊销某设备后，该设备活跃终端 1 分钟内被切断且无法重连。

### Phase 2：离线消息、多用户 IM 与 OpenCode Agent 集成（已完成验收）
- **前置门槛**：
  1. 完成并冻结 **[ADR-0005](adr/0005-e2ee-scheme.md)** 中的离线加密方案；
  2. 实机探测本机 `opencode v2.5.1` 的接口形态并写入 `docs/06-remote-and-agent.md` 附录。
- **交付物**：
  - `axon-relay` 离线密文信箱（配额 + `MAILBOX_PULL`/`ACK`）；
  - `axon-core` 加密 SQLite 存储与 `msg_id` 幂等去重；
  - `axon-svc-im`（好友添加与安全码核验、单聊、成对加密小群聊、回执）；
  - `axon-svc-remote` 的 `AgentBackend`（先终端/CLI 桥接，再视探测结果对接结构化服务接口）与 `AGENT_PROMPT_ASK/REPLY` 审批闭环。
- **验收标准**：
  1. 设备 A 给离线设备 B 发单聊/群聊消息，B 上线后不丢不重；落盘确认后中继自动清理密文；
  2. 外网通过 `axon` 给家中 OpenCode 提交任务，流式收到输出；遇到敏感工具审批可交互批准/拒绝，超时自动拒绝；
  3. Agent 运行期间新挂载客户端默认只读，显式接管后 Agent 暂停且人工获得写锁。

### Phase 3：局域网 mDNS 发现、混合选路与跨平台 TUI（已完成验收）
- **交付物**：
  - `axon-transport` 的 `_axon._tcp.local.` mDNS 广播/发现、静态内网 IP 回退、LAN 直连 Noise 握手、Path Manager 热切换（Relay ↔ LAN）；
  - 3Mbps 模拟带宽（如 `tc netem`）下的 P0~P3 QoS 压测验证；
  - `axon` 客户端的 TUI 界面（`ratatui` + `crossterm`，Linux & Windows 可用）：聊天、远程终端、Agent 与审批多视图。
- **验收标准**：
  1. 同局域网两台设备自动切至直连，验证流量不再经由云服务器；离开局域网后自动切回中继且活跃终端不断；
  2. 局域网伪造同 `DeviceID` 的恶意 mDNS 节点，客户端直连握手因公钥校验失败拒绝连接；
  3. 3Mbps 模拟环境下 P3 跑满时，P1 终端按键回显中位延迟仍保持顺畅交互。

### Phase 4：稳定 C ABI SDK 交付（已完成验收）
- **交付物**：
  - `axon-sdk-ffi`、`cbindgen` 生成 `sdk/include/axon.h`；
  - Linux 与 Windows 静态/动态库构建流水线；
  - `sdk/examples/c_smoke.c` 与 Python `ctypes` 示例。
- **验收标准**：
  1. 纯 C 示例仅 `#include "axon.h"` 即可完成日志注册、连接、收发事件与销毁；
  2. ASan / LSan 检测零内存泄漏、零越界；空指针与非法参数安全返回错误码；
  3. CI 自动校验 `axon.h` 与代码一致。

### Phase 5：Android 客户端（主体完成，内网真机验收通过，待外网 5G 复测）
- **交付物**：
  - 里程碑 5a：交叉编译 `axon`（`scripts/build-android-termux.sh`，`aarch64-linux-android`）用于 Android Termux 命令行验证；
  - 里程碑 5b：L5 `axon-android-jni`（`libaxon_android.so`）+ 原生 Kotlin / Jetpack Compose Android App（`apps/android`，`scripts/build-android-apk.sh`），包含 Android Keystore AES-256-GCM 密钥保险库、`AxonForegroundService` + `BootCompletedReceiver` 自动保活与息屏降频、QQ 风格四栏界面（消息/单聊/群聊、多主机与 mDNS 发现 + VT100 终端 + IME 自适应视口、按主机持久化的 OpenCode AI 聊天与模型/工作目录点选及结构化审批卡片、我的与安全设置）；
  - 端到端移动网络验收测试 `tests/e2e/tests/phase5_mobile_e2e.rs`（Wi-Fi ↔ 5G 快切恢复、被杀后离线信箱零丢包补齐、主机重启后中继会话自动自愈）与 Android JVM 单元测试。
- **验收标准**：
  - 真机局域网直连（Ubuntu `axond` + ARM64 RK3566 `axond`）、多主机切换、远程终端只读/接管、OpenCode `glm-5.3-flash` 模型与工作目录选择、ACL 默认拒绝与离线信箱已实机通过；
  - Wi-Fi ↔ 5G 切换后 5 秒内恢复会话（已定位并修复 `OuterFrameReader` 非取消安全、Android `onLost` 后吞掉 `onAvailable` 与陈旧中继会话自愈问题，待下一轮真机 5G 复测收口）；
  - 前台服务开启时稳定收到消息与审批提醒；App 被杀后重启可完整拉取离线信箱。

### Phase 6：桌面 GUI、文件传输完善与安全加固
- **交付物**：
  - Linux & Windows 桌面图形端（按 `O-6` 选型执行）；
  - 带 BLAKE3 校验与滑动窗口流控的断点续传文件传输（内网满速、公网限速）；
  - `fuzz/` 长期语料库覆盖 `axon-wire` 与 `axon-relay`；
  - 密钥存储全面接入系统密钥库（Linux Secret Service / Windows DPAPI）并复查全部安全不变量（SI-1 ~ SI-6）。
- **验收标准**：
  - 模糊测试在协议与中继解析入口持续运行无崩溃、无 OOM；
  - 全部安全不变量（`docs/03-identity-security-and-acl.md` 第 1.2 节）逐项通过验收测试。
