# 08 工程规范、测试策略与文档治理

- **状态**：Living v1.0
- **最后更新**：2026-12-13

Axon 是用于长期日常生产的工程项目，开发过程会跨越大量独立的 AI 会话。本规范将质量底线固化在仓库、Git 工作流与自动化检查里，不依赖记忆或口头约定。

## 1. 开发环境与工具链约束

基于当前开发机盘点（2026-12-12）：

- 项目根目录：`/home/wanghao/work/axon`
- 操作系统：`Ubuntu 26.04.1 LTS (x86_64)`
- Git：`2.53.0`（托管平台：GitHub）
- Rust：本机已安装 `stable`（`rustc 1.100.1` / `cargo 1.100.1`），根目录 `rust-toolchain.toml` 已锁定 `channel = "stable"`
- 本机 OpenCode：`v2.5.1`
- `tmux`：已安装（`tmux 3.6`）
- 本机与公网云测试物理机连接细节：记录在本机私有文件 `.local/physical-env.md`（权限 `0600`，已在 `.gitignore` 中排除，严禁提交至 Git）

**工具链硬约定**：

1. 正式代码统一面向 **Rust stable** 编译，根目录 `rust-toolchain.toml` 锁定 `channel = "stable"`，避免受开发机全局 nightly 影响。
2. 仅 `fuzz/`（`cargo-fuzz`）允许单独使用 nightly 工具链，不得将任何 nightly 特性引入正式 crate。

## 2. Rust 编码与安全规范

1. **零注释硬性规范**：仓库内所有源代码、头文件、测试代码、脚本与配置文件（含 `.rs`、`.c`、`.h`、`.kt`、`.kts`、`.java`、`.xml`、`.py`、`.sh`、`.toml`、`.yml`、`.properties`、`.pro`）均**严禁编写任何注释**（Rust、Kotlin 与 C/H 禁止 `//`、`///`、`//!`、`/* ... */`；XML 禁止 `<!-- ... -->`；CLI 参数与子命令说明统一通过 `clap` 属性 `#[command(about = "...")]` / `#[arg(help = "...")]` 声明；仅允许脚本文件首行 `#!/usr/bin/env ...` 解释器指令）。全部模块说明、设计意图、协议契约、`unsafe` 安全不变量与运维说明统一沉淀在 `docs/` 文档中，由 `./scripts/check-no-comments.sh` 与 CI 机械校验。
2. **零警告基线**：所有提交必须通过 `./scripts/check-no-comments.sh`、`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 与 `./scripts/check-sdk-header.sh`。
3. **`unsafe` 最小化**：除 `axon-sdk-ffi` 与必要的底层系统适配外，所有 crate 在根部启用 `#![forbid(unsafe_code)]`。允许 `unsafe` 的模块必须在 `docs/` 对应文档中完整记录安全不变量。
4. **禁止网络路径崩溃**：正式库与 `axon-relay` 严禁对网络输入、文件 IO 或锁结果使用 `.unwrap()` / `.expect()`。库层使用 `thiserror` 定义结构化错误枚举；仅顶层二进制（`axon`、`axond`、`axon-relay`）可用 `anyhow` 补充上下文。
5. **日志卫生**：统一使用 `tracing` 记录结构化日志。**严禁在任何日志级别输出私钥、会话密钥、邀请码明文、消息明文或终端击键内容**。
6. **依赖克制**：新增第三方 crate 前须核对维护状态、许可证与传递依赖体积；密码学、网络与界面底座只用业界主流且经过审计/广泛验证的成熟库（`tokio`、`rustls`、`snow`、`ed25519-dalek`、`x25519-dalek`、`chacha20poly1305`、`blake3`、`rusqlite`、`zeroize`、`mdns-sd`、`ratatui`）。

## 3. 分层与代码规范的自动化守卫

`docs/02-architecture.md` 第 3.2 节定义了 crate 级依赖白名单。仓库已落地 `scripts/check-layering.sh` 与 `scripts/check-no-comments.sh` 并接入 `.github/workflows/ci.yml`，每次提交与 CI 强制验证：

- 全部源码、测试、脚本与配置无任何注释；
- 任意内部 crate 的依赖边必须在白名单内；
- `axon-wire` 的传递依赖中不包含 `tokio`、网络库或密码学库；
- `axon-relay-core` 与 `axon-relay` 不依赖 `axon-core`、`axon-svc-*` 或 Noise 会话解密代码。

## 4. 四层测试金字塔

“编译通过”不等于“开发完成”。每个模块与阶段必须按四层测试推进：

| 层级 | 覆盖对象 | 工具与方式 | 运行频率 |
|---|---|---|---|
| **L1 单元测试** | 协议编解码、ACL 决策表、显式 Nonce 防重放窗口、状态机（接管仲裁、重连退避、四级 QoS 队列） | `cargo test --workspace` | 每次提交 / CI |
| **L2 协议向量与属性测试** | `axon-wire` 正向/负向 Golden Test Vectors、随机字节流健壮性 | `proptest` + 固定向量文件 | 每次提交 / CI |
| **L3 端到端集成测试** | 本机同时拉起 `axon-relay` + `axond` + 多个 `axon` 实例，实测：鉴权、断线重连、终端会话存活、跨用户越权拦截、多优先级乱序解密、mDNS/直连切换、C SDK 冒烟 | `tests/e2e/`（零外部依赖，全自动启停） | 每次提交 / CI |
| **L4 模糊测试（Fuzzing）** | `axon-wire` 帧解析、CBOR 解码、`axon-relay` 外层输入处理 | `cargo-fuzz`（libFuzzer），每次协议改动跑语料回归 | 协议变更与发版前 |

## 5. Git 与 GitHub 工作流

1. **双主干分支策略（`main` + `dev`）**：
   - **`main`（正式稳定分支）**：只接收经过完整验证、测试全绿且文档同步的里程碑/发布合并；任何时候保持可直接构建与部署，严禁直接提交未验证代码。
   - **`dev`（主开发分支）**：日常持续集成与阶段开发主线，所有已自测通过的增量开发合入此分支。
   - **`feat/*`、`fix/*`、`docs/*`（短期分支）**：较大特性或重构从 `dev` 切出，验证通过后合回 `dev`。
2. **提交信息规范**（Conventional Commits）：
   - `docs(protocol): ...`
   - `feat(wire): ...`
   - `fix(transport): ...`
   - `refactor(core): ...`
   - `test(e2e): ...`
   - `chore(ci): ...`
3. **敏感信息防护**：推送 GitHub 前严格核对 `git status` 与 `.gitignore`，严禁将 `.local/physical-env.md`、真实云服务器 IP/密码/密钥、邀请码、`.pem`/`.key`、`.db` 数据文件或 `runtime/` 本地配置提交进仓库。
4. **CI 自动化**：`.github/workflows/ci.yml` 在 Linux Runner 上自动执行零注释检查、格式化、Clippy、分层检查、`axon.h` 头文件一致性检查、全仓构建以及单元/E2E/C SDK（含 ASan/LSan）/Python `ctypes` 测试；在 Windows Runner 上构建并验证 `axon.dll` / `axon.dll.lib` / `axon.lib` 产物；并运行 Android Kotlin JVM 单元测试（`apps/android` `testDebugUnitTest`）。本机纯命令行 Android 构建由 `./scripts/build-android-termux.sh` 与 `./scripts/build-android-apk.sh` 统一封装。

## 6. 文档同步与跨会话治理

1. **先文档，后契约代码**：改线协议、加密、权限模型或 C ABI 前，先更新 `docs/` 并按需新增 ADR。
2. **提交前强制更新与审查文档**：每次提交前必须逐份核对受影响的 `docs/` 与 `README.md`，消除所有过时状态、错误数据、失效命令与不一致描述。
3. **ADR 保留历史**：被新决策替代的 ADR 不删除，将状态改为 `Superseded by ADR-XXXX`。
4. **文档状态推进**：
   - 核心设计文档已冻结为 `Frozen v1.0`；
   - 后续修改契约必须先更新对应文档与 ADR；
   - 每进入或完成一个阶段，同步更新 `docs/09-roadmap.md`。
