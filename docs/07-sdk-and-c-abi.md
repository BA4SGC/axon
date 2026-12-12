# 07 SDK 架构与稳定 C ABI 规范

- **状态**：Frozen v1.0
- **最后更新**：2026-12-12
- **所属模块**：`L5: axon-sdk-ffi`
- **关联 ADR**：[ADR-0001](adr/0001-rust-core-with-c-abi-sdk.md)

## 1. 为什么采用「Rust 核心 + 稳定 C ABI」

外部程序（C/C++、Android Kotlin、Python、Go、Swift、C# 等）需要通过标准 SDK 集成 Axon 的通信、终端与 Agent 控制能力。对此有两条路线：

- **路线 A（不推荐）**：用纯 C 重写协议解析器与加密层，再给 Rust 和其他语言调用。
- **路线 B（推荐，见 ADR-0001）**：协议解析（`axon-wire`）、加密（`axon-crypto`）、传输（`axon-transport`）与核心引擎（`axon-core` + `L4`）全部由 Rust 实现，由 `axon-sdk-ffi` 通过 `extern "C"` 导出稳定的 C ABI，并由 `cbindgen` 自动生成单一头文件 `sdk/include/axon.h`。

选择路线 B 的工程理由：

1. **高危解析层留在安全语言里**：协议解析面对公网不可信字节流，是缓冲区溢出、整数溢出与释放后使用的高发区。用 Rust 实现并接入 `cargo-fuzz` 可以从根源消除这类问题。
2. **一份核心，全平台通用**：Rust 编译产出的原生静态库（`libaxon.a` / `axon.lib`）与动态库（`libaxon.so` / `axon.dll` / `libaxon.dylib`）配合 `axon.h`，对任何调用方而言就是一份标准 C SDK。
3. **保留纯 C 实现互通路径**：线协议规范（`05-protocol-spec.md`）与 Golden Test Vectors 保持语言无关；未来若要在极端受限 MCU 上手写纯 C 轻客户端，可对照规范实现并直接互通。

## 2. C ABI 稳定性铁律

为保证 SDK 长期演进而不破坏既有接入方，FFI 边界必须遵守以下七条硬约束：

### 2.1 不透明句柄（Opaque Handles）
绝不向 C 暴露 Rust 结构体内部布局，所有核心对象以不透明指针传递：

```c
typedef struct axon_client axon_client_t;
```

### 2.2 显式内存归属（谁分配，谁释放）
凡由 SDK 分配并返回的堆内存（字节数组、UTF-8 字符串、事件对象），调用方严禁调用系统 `free()`，必须调用对应释放函数：

```c
typedef struct {
    uint8_t *ptr;
    size_t len;
} axon_bytes_t;

void axon_bytes_free(axon_bytes_t buf);
void axon_string_free(char *str);
```

### 2.3 无隐式全局状态的错误处理
不使用 `errno` 或难以推理的全局错误状态。每个可能失败的函数返回整型错误码 `axon_status_t`（`0` 表示成功），并允许调用方传入可选 `axon_error_t *out_err` 获取可读详情：

```c
typedef int32_t axon_status_t;

enum {
    AXON_OK                     = 0,
    AXON_ERR_INVALID_ARG        = 1,
    AXON_ERR_NULL_POINTER       = 2,
    AXON_ERR_ABI_MISMATCH       = 3,
    AXON_ERR_NOT_CONNECTED      = 10,
    AXON_ERR_AUTH_FAILED        = 11,
    AXON_ERR_PERMISSION_DENIED  = 12,
    AXON_ERR_QUOTA_EXCEEDED     = 13,
    AXON_ERR_TIMEOUT            = 14,
    AXON_ERR_PROTOCOL           = 20,
    AXON_ERR_CRYPTO             = 21,
    AXON_ERR_STORAGE            = 22,
    AXON_ERR_INTERNAL_PANIC     = 99,
};

typedef struct {
    axon_status_t code;
    char *message; /* 由 axon_error_free 释放，无详情时为 NULL */
} axon_error_t;

void axon_error_free(axon_error_t *err);
```

### 2.4 防 ABI 破坏的版本化参数
- 初始化配置结构体必须以 `uint32_t abi_version` 和 `uint32_t struct_size` 开头；复杂且易演进的选项优先以 UTF-8 JSON 或 CBOR 字节切片传入，避免频繁改动 C struct 破坏二进制兼容。
- 导出接口遵循语义化版本：**只新增函数与错误码，不修改既有函数签名和结构体字段偏移**；破坏性变更必须提升主版本号并经负责人确认。

### 2.5 严禁 Panic 跨过 FFI 边界
Rust unwind 跨过 `extern "C"` 属于未定义行为（UB）。所有 FFI 入口必须经过统一保护包装器：

- 使用 `std::panic::catch_unwind(AssertUnwindSafe(|| ...))` 拦截一切 panic；
- 捕获后记入日志、返回 `AXON_ERR_INTERNAL_PANIC` 并在 `out_err` 中填入摘要，避免宿主进程（如 Android App）无声崩溃。

### 2.6 事件模型与防死锁线程契约
1. **SDK 内部自管异步运行时**：`axon_client_create` 内部维护独立后台线程，调用方无需感知或驱动 Rust `tokio`。
2. **同时支持拉取（Poll）与回调（Callback）两种模式**：
   - **拉取模式（适合 C / 嵌入式 / 自定义事件循环）**：SDK 将事件写入有界通道，外部通过 `axon_client_poll_event(client, timeout_ms, &out_event, &err)` 消费。
   - **回调模式（适合 Kotlin / Swift / GUI）**：SDK 在**专用的无锁事件派发线程**上触发外部回调；派发前已释放所有内部锁，允许回调安全重入只读与发送 API（但禁止在回调内调用 `axon_client_destroy` 销毁自身，否则会等待派发线程退出而死锁）。
3. **生命周期安全**：`axon_client_destroy` 先停止派发线程并等待正在执行的回调返回，之后再释放运行时与状态，杜绝野指针回调。

### 2.7 宿主日志接管（适配 Android logcat 与外部守护进程）
SDK 不应只把日志写死到 `stderr`（Android 上直接不可见）。提供全局日志回调注册接口，允许宿主按级别接管（且保证日志内容永远不含密钥和明文载荷）：

```c
typedef void (*axon_log_cb_t)(
    uint8_t level,        /* 1=ERROR, 2=WARN, 3=INFO, 4=DEBUG */
    const char *target,   /* 模块名，UTF-8，仅在回调期间有效 */
    const char *message,  /* 日志消息，UTF-8，仅在回调期间有效 */
    void *user_data
);

axon_status_t axon_set_log_callback(axon_log_cb_t cb, void *user_data);
```

## 3. 核心 C API 原型预览

以下为 Phase 4 冻结前的原型蓝图，用于确认接口风格：

```c
/* 版本查询 */
uint32_t axon_abi_version(void);
const char *axon_version_string(void);

/* 客户端生命周期 */
typedef struct {
    uint32_t abi_version;
    uint32_t struct_size;
    const char *data_dir;      /* 本地数据目录，UTF-8 */
    const char *config_json;   /* 中继地址、TLS 策略、局域网开关等 */
} axon_client_config_t;

axon_status_t axon_client_create(
    const axon_client_config_t *cfg,
    axon_client_t **out_client,
    axon_error_t *out_err
);
axon_status_t axon_client_start(axon_client_t *client, axon_error_t *out_err);
axon_status_t axon_client_stop(axon_client_t *client, axon_error_t *out_err);
void axon_client_destroy(axon_client_t *client);

/* 事件拉取与回调 */
typedef struct {
    uint32_t event_type;       /* 连接状态 / IM消息 / 终端输出 / Agent事件 / 审批提问 */
    axon_bytes_t payload;      /* CBOR 或约定的原始二进制结构 */
} axon_event_t;

void axon_event_free(axon_event_t *ev);

axon_status_t axon_client_poll_event(
    axon_client_t *client,
    uint32_t timeout_ms,
    axon_event_t *out_event,   /* 超时无事件时 out_event->event_type == 0 */
    axon_error_t *out_err
);

typedef void (*axon_event_cb_t)(const axon_event_t *ev, void *user_data);

axon_status_t axon_client_set_event_callback(
    axon_client_t *client,
    axon_event_cb_t cb,
    void *user_data,
    axon_error_t *out_err
);

/* 业务操作示例 */
axon_status_t axon_im_send_text(
    axon_client_t *client,
    const char *target_id,
    const char *utf8_text,
    char **out_msg_id,
    axon_error_t *out_err
);

axon_status_t axon_term_attach(
    axon_client_t *client,
    const char *host_device_id,
    const char *session_id,
    uint8_t mode,              /* 0 = ReadOnly, 1 = Control */
    axon_error_t *out_err
);

axon_status_t axon_term_write(
    axon_client_t *client,
    const char *session_id,
    const uint8_t *data,
    size_t len,
    axon_error_t *out_err
);

axon_status_t axon_agent_reply_prompt(
    axon_client_t *client,
    const char *host_device_id,
    const char *ask_id,
    const char *reply_json,
    axon_error_t *out_err
);
```

## 4. 构建产物与多平台封装策略

| 目标平台 | 构建产物 | 上层集成方式 |
|---|---|---|
| **Linux (`x86_64` / `aarch64`)** | `libaxon.so`、`libaxon.a`、`axon.h` | C/C++ 直接链接；Python 用 `ctypes`/`cffi`；Go 用 `cgo` |
| **Windows (`x86_64`)** | `axon.dll`、`axon.dll.lib`、`axon.h` | C/C++、C# P/Invoke、Python |
| **Android (`arm64-v8a` / `armeabi-v7a`)** | `libaxon_android.so`（通过 `cargo-ndk` 构建） | Kotlin 薄 UI/前台服务壳，经 JNI 调共享核心；Android Keystore 解封与网络切换回调由 Kotlin 注入 |
| **Rust 内部应用** | 直接链接 `axon-core` / `axon-svc-*` | 零 FFI 拷贝开销；但 CI 持续以 `sdk/examples/c_smoke.c` 回归验证 C ABI |

## 5. SDK 验收要求

`axon-sdk-ffi` 每次变更必须通过三项自动化检查：

1. **头文件一致性检查**：`cbindgen` 生成的 `sdk/include/axon.h` 与仓库内已提交版本完全一致，杜绝漏同步头文件。
2. **真实 C 编译器集成测试**：使用 `cc`/`gcc` 编译 `sdk/examples/c_smoke.c` 链接 `libaxon`，拉起测试 `axon-relay` 跑通登录、收发事件与销毁闭环。
3. **内存与健壮性检查**：在 Linux 上对 C 用例运行 AddressSanitizer / LeakSanitizer，确认所有 `axon_*_free` 零泄漏、空指针/非法参数安全返回错误码而非段错误。
