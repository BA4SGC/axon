# 02 系统架构与分层解耦设计

- **状态**：Frozen v1.0
- **最后更新**：2026-12-12
- **关联 ADR**：[ADR-0001](adr/0001-rust-core-with-c-abi-sdk.md), [ADR-0002](adr/0002-dumb-relay-and-hybrid-transport.md), [ADR-0004](adr/0004-client-centric-layered-architecture.md)

## 1. 总体架构理念

Axon 遵循 **Client-Centric（客户端为主）+ Dumb Relay（哑中继）+ Layered Core（严格分层核心）** 三大原则：

1. **状态与真相在端侧**：消息历史、好友关系、设备信任列表、会话状态、密钥材料全部由客户端或主机守护进程本地加密存储；中继只做路由与有限密文暂存。
2. **传输与业务解耦**：业务层只面对「逻辑对端（设备）」与「优先级消息/流」，完全感知不到底层正在走局域网直连还是公网云中继。
3. **IM 与远程控制解耦**：聊天服务与远程终端/Agent 服务是挂在同一个内核上的两个独立服务，拥有各自独立的协议命名空间与权限校验器。

## 2. 系统物理拓扑

```text
                    +-------------------------------------------+
                    |      Cloud Relay  (apps/axon-relay)       |
                    |   3 Mbps - TLS 1.3 - admission/quota/QoS  |
                    |   routes opaque ciphertext by DeviceID    |
                    +-------------^-----------------^-----------+
                       outbound   |                 |   outbound
          +-----------------------+                 +-----------------------+
          |                                                                 |
+---------------------+                           +-------------------------------+
| Remote devices      |                           | Home LAN                      |
| - Android app       |                           |  +-------------------------+  |
| - Laptop CLI / TUI  |                           |  | Linux host (axond)      |  |
| - Friends' clients  |                           |  |   |- tmux / PTY         |  |
|                     |                           |  |   '- OpenCode           |  |
+---------------------+                           |  +------------^------------+  |
                                                  |          mDNS | LAN direct    |
                                                  |  +------------+------------+  |
                                                  |  | In-LAN phone / PC       |  |
                                                  |  +-------------------------+  |
                                                  +-------------------------------+
```

所有连接都由节点**主动外连**发起：公网侧连 `axon-relay`，局域网侧直连同网段已信任设备。家庭网络不需要公网 IP，也不需要路由器端口映射。

## 3. 七层严格分层模型

```text
L6  Apps & Platform Shells   axon-relay | axond | axon (CLI/TUI) | android (Kotlin) | desktop
        Rust 应用直接依赖 L3/L4；其他语言与 Android 必须经过 L5
L5  SDK / C ABI Boundary     axon-sdk-ffi   (extern "C" + generated sdk/include/axon.h)
L4  Domain Services          axon-svc-im    |  axon-svc-remote
L3  Core Engine              axon-core      (identity state, ACL, reliable delivery, storage, event bus)
L2  Transport & Path         axon-transport (node side) | axon-relay-core (relay side, depends on L0 only)
L1  Crypto & Trust           axon-crypto    (keys, device certs, Noise stateless transport)
L0  Wire Protocol            axon-wire      (frames, envelopes, codecs; zero IO, deterministic)
```

依赖方向永远**严格向下**，禁止反向依赖和跨层穿透。

### 3.1 各层职责边界

| 层级 | 模块 | 必须做 | 明确禁止 |
|---|---|---|---|
| **L0 Wire** | `axon-wire` | 帧格式、定长与 CBOR 编解码、两级长度上限校验、版本号 | 任何网络/文件 IO、系统时钟、线程与异步运行时、密码学状态 |
| **L1 Crypto** | `axon-crypto` | 密钥生成与派生、设备证书签验、Noise 握手与显式 Nonce 传输、防重放窗口、离线封装 | 直接操作 socket、读写数据库、包含 IM 或终端的业务概念 |
| **L2 Transport** | `axon-transport` | TLS 1.3 连接、mDNS 发现、直连/中继选路与切换、四级优先级发送队列、心跳与重连 | 解密端到端业务载荷；理解用户、好友、会话等业务规则 |
| **L2 Transport** | `axon-relay-core` | 中继侧接入鉴权（仅验签）、路由表、离线信箱、限流与四级优先级转发 | 引入任何端到端会话解密代码；持有端到端密钥 |
| **L3 Core** | `axon-core` | 身份与多设备状态、ACL 决策、端到端会话与乱序/确认/去重、本地加密 SQLite 存储、事件总线 | 依赖 UI 框架；直接启动 shell 进程；假设单一网络路径 |
| **L4 Services** | `axon-svc-im`<br>`axon-svc-remote` | 各自领域的消息模型、状态机、文件滑动窗口流控、终端后端管理、Agent 适配、只读/接管仲裁 | 两个服务之间直接互相依赖；跨层调用 `axon-transport` |
| **L5 SDK FFI** | `axon-sdk-ffi` | 稳定 C ABI、不透明句柄、错误码映射、日志回调、panic 拦截、`axon.h` 自动生成 | 在 FFI 层堆叠业务逻辑；暴露 Rust 内部内存布局 |
| **L6 Apps** | `axon-relay`<br>`axond`<br>`axon-cli`<br>`android`<br>`desktop` | 参数与配置解析、守护进程信号处理、TUI/GUI/Android 界面、系统服务保活 | 自行实现协议解析、加密或权限判断 |

### 3.2 Crate 级依赖白名单（CI 强制检查）

分层边界通过 Cargo crate 边界与自动化脚本解析 `cargo metadata` 强制执行，出现白名单外的内部依赖边即 CI 失败：

| crate | 允许依赖的内部 crate |
|---|---|
| `axon-wire` | 无 |
| `axon-crypto` | 无 |
| `axon-transport` | `axon-wire` |
| `axon-relay-core` | `axon-wire` |
| `axon-core` | `axon-wire`、`axon-crypto`、`axon-transport` |
| `axon-svc-im`、`axon-svc-remote` | `axon-wire`、`axon-crypto`、`axon-core` |
| `axon-sdk-ffi` | `axon-wire`、`axon-core`、`axon-svc-im`、`axon-svc-remote` |
| `axon-android-jni` | `axon-sdk-ffi` |
| `axond`、`axon-cli` | `axon-core`、`axon-svc-im`、`axon-svc-remote` |
| `axon-relay` | `axon-wire`、`axon-relay-core` |

外部依赖同样受守卫：`axon-wire` 传递依赖中不得包含 `tokio`、网络库或密码学库；`axon-relay-core` 仅允许使用 Ed25519 验签与哈希原语，不得引入端到端会话解密库。

### 3.3 强制手段

1. **CI 依赖检查**：`./scripts/check-layering.sh` 解析 workspace 依赖图对照 3.2 白名单。
2. **CI 零注释守卫**：`./scripts/check-no-comments.sh` 强制检查全部源码、测试、脚本与配置无任何注释，所有说明统一沉淀到 `docs/`。
3. **crate 级隔离**：关键边界落到独立 crate，由编译器直接拦截越权访问。
4. **`#![forbid(unsafe_code)]`**：默认全库开启，仅 `axon-sdk-ffi` 与必要的底层系统适配显式例外，安全不变量须记录在 `docs/` 对应文档中。

## 4. 中继的最小依赖切面

公网唯一暴露面是 `axon-relay`，它只依赖 `axon-wire` 与 `axon-relay-core`，不依赖 L3、L4，也没有端到端解密逻辑。即使中继被攻陷，攻击者只能拿到在线路由表、端到端密文离线包和流量元信息，拿不到任何聊天内容、终端击键与输出、Agent 指令、用户私钥或主机控制权。

## 5. 代码仓库目录蓝图

当前 Cargo Workspace 结构与远期规划目录如下：

```text
/home/wanghao/work/axon/
├── Cargo.toml                    # Workspace 根配置
├── rust-toolchain.toml           # 锁定 Rust stable 工具链
├── .github/workflows/ci.yml      # GitHub Actions: no-comments, fmt, clippy, layering check, build, test
├── AGENTS.md
├── README.md
├── docs/                         # 设计文档与 ADR（单一事实来源）
├── crates/
│   ├── axon-wire/                # L0: 线协议编解码与 Golden Test Vectors（已落地，含 Phase 1/2/3 向量）
│   ├── axon-crypto/              # L1: 密钥、DeviceCert、Noise 在线显式 Nonce + 离线 Noise_X + 本地存储 AEAD（已落地）
│   ├── axon-transport/           # L2 (节点侧): TLS 1.3、Relay 客户端、QoS 队列 + P3 整形、mDNS、LAN 直连与 Path Manager（已落地）
│   ├── axon-relay-core/          # L2 (中继侧): 准入、路由表、吊销、配额限流与离线密文信箱（已落地）
│   ├── axon-core/                # L3: 引擎内核、ACL、Relay/LAN 双路径独立会话热切、加密 SQLite 与 msg_id 去重（已落地）
│   ├── axon-svc-im/              # L4: 好友、安全码、单聊、成对群聊与回执（已落地）；文件传输（Phase 6）
│   ├── axon-svc-remote/          # L4: 终端会话(tmux/PTY)、接管仲裁、OpenCode ACP/CLI 与 Fail-Closed 审批（已落地）
│   ├── axon-sdk-ffi/             # L5: 稳定 C ABI (libaxon.so/.a / axon.dll/.lib) + cbindgen 生成 axon.h（已落地）
│   └── axon-android-jni/         # L5: Android JNI 薄适配层 (libaxon_android.so)，仅依赖 axon-sdk-ffi（Phase 5）
├── apps/
│   ├── axon-relay/               # L6: 云中继二进制 (axon-relay，含 SQLite 持久化并已部署云端验证)
│   ├── axond/                    # L6: 主机守护进程二进制 (axond，RemoteTerminal + RemoteAgent + LAN/mDNS 已落地)
│   ├── axon-cli/                 # L6: CLI & 跨平台 ratatui 四视图 TUI 客户端二进制 (axon，已落地)
│   ├── android/                  # L6: 原生 Kotlin + Jetpack Compose + 前台服务 + Keystore 客户端（Phase 5）
│   └── desktop/                  # L6: 桌面 GUI 客户端（Phase 6）
├── sdk/
│   ├── include/                  # 自动生成的零注释 C/C++ 头文件 (axon.h，已落地)
│   └── examples/                 # C11 (c_smoke.c) 与 Python ctypes (python_smoke.py) 接入示例（已落地）
├── scripts/
│   ├── check-layering.sh         # 自动校验 7 层依赖白名单
│   ├── check-no-comments.sh      # 自动校验全仓源码/头文件/测试/脚本零注释
│   ├── gen-sdk-header.sh         # 通过 cbindgen 重新生成 sdk/include/axon.h
│   └── check-sdk-header.sh       # 自动校验 sdk/include/axon.h 与代码一致
├── tests/
│   └── e2e/                      # 本机拉起 axon-relay + axond + axon 的全链路集成测试（已落地）
└── fuzz/                         # cargo-fuzz 目标（Phase 6）
```

## 6. 三份独立演进的契约

将网络、SDK 与本地存储三份契约解耦，避免协议升级破坏 SDK 二进制兼容：

| 契约 | 约束双方 | 规范所在 | 兼容策略 |
|---|---|---|---|
| **线协议** | 节点 ↔ 节点、节点 ↔ 中继 | [05-protocol-spec.md](05-protocol-spec.md) | 外层帧带主版本号；相邻两个发布版本互通；破坏性变更递增主版本 |
| **SDK C ABI** | `libaxon` ↔ 宿主程序 | [07-sdk-and-c-abi.md](07-sdk-and-c-abi.md) | 语义化版本；只增不改；破坏性变更须负责人确认 |
| **本地存储格式** | 单个节点的程序 ↔ 本地数据库 | `axon-core` 内版本化迁移脚本 | 向前自动迁移；不跨节点，不影响网络互通 |

## 7. 关键端到端数据流

### 7.1 远程终端敲击按键
1. 客户端界面调用 `axon-svc-remote`（外部语言经 `axon-sdk-ffi`）发送 `TerminalInput`。
2. 本地 `axon-core` 校验持有目标主机的 `host.terminal.control` 授权且当前处于 `Control` 模式。
3. `axon-crypto` 分配单调递增 64-bit `nonce`，以当前端到端 Noise 会话加密。
4. `axon-transport` 按 `P1` 优先级入队：有局域网直连则直发，否则经 TLS 发往 `axon-relay`，中继按 `P1` 抢占插队转发至 `axond`。
5. `axond` 校验 `nonce` 防重放窗口并解密，`axon-core` 二次校验发送设备的 ACL 与该会话的写锁归属，通过后写入终端后端。
6. 终端输出以 `P1` 回传，并镜像给该会话所有 `ReadOnly` 观察端。

### 7.2 离线发送消息
1. 发送方将明文封装为离线加密包，携带全局唯一 `msg_id`（UUIDv7），帧头置 `STORE_IF_OFFLINE`。
2. 目标设备在线时直接转发并等待端到端确认；离线时 `axon-relay` 落盘至该设备的配额信箱并返回 `STORED_OFFLINE`。
3. 对端上线后拉取信箱、解密、按 `msg_id` 幂等落盘后回复 `MAILBOX_ACK`，中继收到确认才删除密文。

### 7.3 中继与局域网直连互切
1. 两台已信任设备进入同一局域网，mDNS（或静态内网地址）发现候选端点。
2. 发起方建立局域网直连 TLS + 完整端到端 Noise 握手，互发 `PATH_PROBE` 确认可达。
3. 路径管理器将后续包切到直连路径；中继连接保持待命。离开局域网后自动切回中继。
4. 因为终端字节偏移与消息确认属于会话层、且每条物理路径维护独立 Noise `session_epoch`，切换对上层业务与终端现场透明。
