# ADR-0001: 以 Rust 实现协议与核心，通过稳定 C ABI 导出跨语言 SDK

- **状态**：Accepted（2026-12-12 负责人拍板 `O-2`）
- **日期**：2026-12-12

## 背景（Context）

Axon 需要长期用于日常生产，且由 AI 分阶段编写大部分代码；同时需要打包成 SDK，供 Android（Kotlin/JNI）、桌面端及其他语言程序（C/C++/Python/Go 等）集成。项目负责人可以接受 C 与 Rust，希望明确协议层与主逻辑的语言分工。

## 备选方案（Options Considered）

### 方案 A：协议解析与底层用纯 C 实现，上层业务逻辑用 Rust 实现
- **优点**：协议库天然是 C 源码，极端受限嵌入式环境可直接编译。
- **缺点**：
  1. 协议解析直面公网不可信字节流，正是缓冲区溢出、整数溢出和释放后使用的高危区；在大量代码由 AI 编写的前提下，把最危险的一层交给 C 等于放弃 Rust 最大的安全护栏。
  2. 维护双语言构建（CMake/cc + Cargo）、双套测试与双套模糊测试工具链，跨会话协作复杂度高。
  3. Rust 调用 C 解析器反而要在核心最底层引入大量 `unsafe` 边界。

### 方案 B：协议层与核心逻辑全部用 Rust 实现，通过稳定 C ABI 导出 SDK（推荐）
- **优点**：
  1. 协议解析、密码学胶水、并发网络与状态机全部享受 Rust 编译期内存与并发安全检查，且可无缝对接 `cargo-fuzz`。
  2. `axon-sdk-ffi` 用 `extern "C"` 导出静态/动态库并由 `cbindgen` 自动生成标准 C 头文件（`sdk/include/axon.h`），外部 C/C++/Python/Kotlin/Swift/Go 集成体验与原生 C 库无异。
  3. 线协议保持语言无关的二进制规范与 Golden Test Vectors，不堵死未来为极简 MCU 单独写纯 C 轻客户端的可能。
- **缺点**：
  1. 需维护严谨的 FFI 边界（不透明句柄、内存归属、禁止 panic 逃逸、防死锁事件派发与日志回调）。
  2. 编译产物体积比手写极简 C 库大（一般几 MB，对于 Linux/Windows/Android 均可接受）。

## 决策（Decision）

拟采纳 **方案 B**：协议（`axon-wire`）至服务层（`L0`~`L4`）全部使用 **Rust stable** 实现；对外通过 `L5: axon-sdk-ffi` 提供严格版本化的 **稳定 C ABI** 及自动生成的 `axon.h`。Android 端界面与系统生命周期由 Kotlin 编写，经 JNI 调用共享核心。

## 后果（Consequences）

- **正面**：消除网络解析器和多线程状态机中最致命的一类内存/数据竞争漏洞；统一构建、测试与模糊测试体系；第三方程序仍可通过标准 C 头文件与库文件集成。
- **代价**：必须严格遵守 `docs/07-sdk-and-c-abi.md` 的 FFI 边界契约，并在 CI 中用真实 C 编译器 + ASan/LSan 持续验证 SDK。
