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
typedef struct axon_client_t axon_client_t;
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

#define AXON_ABI_VERSION           1u

#define AXON_OK                    0
#define AXON_ERR_INVALID_ARG       1
#define AXON_ERR_NULL_POINTER      2
#define AXON_ERR_ABI_MISMATCH      3
#define AXON_ERR_INVALID_STATE     4
#define AXON_ERR_NOT_CONNECTED     10
#define AXON_ERR_AUTH_FAILED       11
#define AXON_ERR_PERMISSION_DENIED 12
#define AXON_ERR_QUOTA_EXCEEDED    13
#define AXON_ERR_TIMEOUT           14
#define AXON_ERR_NOT_FOUND         15
#define AXON_ERR_PROTOCOL          20
#define AXON_ERR_CRYPTO            21
#define AXON_ERR_STORAGE           22
#define AXON_ERR_INTERNAL_PANIC    99

typedef struct {
    axon_status_t code;
    char *message;
} axon_error_t;

void axon_error_free(axon_error_t *err);
```

- 每次函数调用在成功时若 `out_err != NULL`，写入 `code = AXON_OK, message = NULL`；失败时写入具体错误码并在 `message` 分配 UTF-8 错误描述。
- 调用方在复用同一个 `axon_error_t` 结构体变量前，必须先调用 `axon_error_free(&err)`（允许对 `NULL` 或已清空结构幂等调用）。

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

## 3. 冻结 v1.0 C ABI 契约（`sdk/include/axon.h`）

`sdk/include/axon.h` 由 `crates/axon-sdk-ffi/cbindgen.toml` 与 `crates/axon-sdk-ffi/examples/gen_header.rs` 调用 `cbindgen` 自动生成，严禁手工修改生成文件，且受 `./scripts/check-sdk-header.sh` 与 `./scripts/check-no-comments.sh` 机械门禁保护。

### 3.1 `unsafe` 安全不变量（FFI 边界）

由于全仓实行零注释规范，所有仅存在于 `L5: axon-sdk-ffi` 的 `unsafe` 块均遵守以下统一不变量：

1. **输入指针校验**：所有 C 传入的非空必需指针（`cfg`、`client`、`out_*`、`const char *`、`const uint8_t *`）在使用前必须校验非 `NULL`；长度为 `0` 的字节切片在 `len == 0` 时不解引用 `data`。
2. **UTF-8 与 NUL 终止**：所有 C 字符串通过 `CStr::from_ptr` 转换为 `&str`，非法 UTF-8 立即返回 `AXON_ERR_INVALID_ARG`；返回给 C 的字符串统一经 `CString::into_raw` 分配（内部 NUL 字节先清理），由 `axon_string_free` 通过 `CString::from_raw` 成对释放。
3. **字节切片精确分配归属**：`axon_bytes_t` 统一通过 `Vec::into_boxed_slice()` + `Box::into_raw` 分配精确长度切片；`axon_bytes_free` 校验 `ptr != NULL && len > 0` 后经 `std::ptr::slice_from_raw_parts_mut` + `Box::from_raw` 成对释放，杜绝容量与长度不匹配的未定义行为。
4. **不透明句柄独占所有权**：`axon_client_create` 通过 `Box::into_raw` 返回 `*mut axon_client_t`，运行期 API 仅借用 `&axon_client_t`（内部线程安全）；`axon_client_destroy` 负责停止所有后台线程及事件派发线程后再经 `Box::from_raw` 唯一一次释放。
5. **零 Panic 逃逸**：所有 `extern "C"` 导出函数（含内存释放与日志回调包装）一律位于 `std::panic::catch_unwind(AssertUnwindSafe(...))` 内，确保绝不跨 FFI 边界 unwind。
6. **无锁回调派发**：事件回调与日志回调触发前均已释放内部 `Mutex`/`RwLock`；回调内禁止调用 `axon_client_destroy` 销毁自身（`axon_client_stop` 检测派发线程自身重入时返回 `AXON_ERR_INVALID_STATE` 防止自锁）。

### 3.2 日志与事件常量

```c
#define AXON_LOG_ERROR 1u
#define AXON_LOG_WARN  2u
#define AXON_LOG_INFO  3u
#define AXON_LOG_DEBUG 4u

#define AXON_EVENT_NONE                0u
#define AXON_EVENT_RELAY_CONNECTED     1u
#define AXON_EVENT_RELAY_DISCONNECTED  2u
#define AXON_EVENT_PEER_AUTHENTICATED  3u
#define AXON_EVENT_DEVICE_REVOKED      4u
#define AXON_EVENT_MAILBOX_PENDING     5u
#define AXON_EVENT_PATH_SWITCHED       6u
#define AXON_EVENT_LAN_PEER_DISCOVERED 7u
#define AXON_EVENT_LAN_AUTH_REJECTED   8u

#define AXON_EVENT_IM_MESSAGE          100u
#define AXON_EVENT_IM_RECEIPT          101u
#define AXON_EVENT_IM_FRIEND_REQUEST   102u
#define AXON_EVENT_IM_FRIEND_ACCEPTED  103u
#define AXON_EVENT_IM_FRIEND_KEY_ALERT 104u
#define AXON_EVENT_IM_GROUP_UPDATED    105u
#define AXON_EVENT_IM_DELIVERY_QUEUED  106u

#define AXON_EVENT_TERM_OUTPUT         200u
#define AXON_EVENT_TERM_MODE_CHANGED   201u
#define AXON_EVENT_TERM_HOST_ERROR     202u

#define AXON_EVENT_AGENT_STREAM        300u
#define AXON_EVENT_AGENT_PROMPT_ASK    301u
#define AXON_EVENT_AGENT_PROMPT_CLOSED 302u
```

所有事件的 `axon_event_t.payload` 统一为 UTF-8 JSON 字节切片（按 `payload.len` 读取，`AXON_EVENT_NONE` 时 `ptr = NULL, len = 0`）：

- `AXON_EVENT_RELAY_CONNECTED`：`{}`
- `AXON_EVENT_RELAY_DISCONNECTED`：`{"reason":"..."}`
- `AXON_EVENT_PEER_AUTHENTICATED`：`{"user_id":"...","device_id":"..."}`
- `AXON_EVENT_DEVICE_REVOKED`：`{"device_id":"..."}`
- `AXON_EVENT_MAILBOX_PENDING`：`{"count":3}`
- `AXON_EVENT_PATH_SWITCHED`：`{"peer_device_id":"...","path_kind":"LanDirect"|"CloudRelay","lan_addr":null|"...","rtt_ms":null|0}`
- `AXON_EVENT_LAN_PEER_DISCOVERED`：`{"device_id":"...","uidh":"...","addrs":["..."]}`
- `AXON_EVENT_LAN_AUTH_REJECTED`：`{"peer_device_id":"...","addr":"...","reason":"..."}`
- `AXON_EVENT_IM_MESSAGE`：`{"msg_id":"...","conversation_kind":1|2,"group_id":null|"...","sender_user_id":"...","from_device_id":"...","via_offline":false,"text":"...","sent_at_ms":0,"reply_to":null|"..."}`
- `AXON_EVENT_IM_RECEIPT`：`{"from_user_id":"...","from_device_id":"...","msg_ids":["..."],"receipt_kind":1|2,"timestamp_ms":0}`
- `AXON_EVENT_IM_FRIEND_REQUEST`：`{"from_user_id":"...","from_device_id":"...","display_name":"...","greeting":null|"...","safety_code":"..."}`
- `AXON_EVENT_IM_FRIEND_ACCEPTED`：`{"user_id":"...","display_name":"...","safety_code":"..."}`
- `AXON_EVENT_IM_FRIEND_KEY_ALERT`：`{"user_id":"..."}`
- `AXON_EVENT_IM_GROUP_UPDATED`：`{"group_id":"...","event_kind":1..5,"epoch":1,"group_name":null|"...","actor_user_id":"..."}`
- `AXON_EVENT_IM_DELIVERY_QUEUED`：`{"msg_id":"...","device_count":1}`
- `AXON_EVENT_TERM_OUTPUT`：`{"session_id":"...","stream_offset":0,"data_hex":"...","data_utf8_lossy":"..."}`
- `AXON_EVENT_TERM_MODE_CHANGED`：`{"session_id":"...","mode":0|1|2,"writer_device_id":null|"...","your_access":0|1}`
- `AXON_EVENT_TERM_HOST_ERROR`：`{"session_id":"...","code":0,"message":"..."}`
- `AXON_EVENT_AGENT_STREAM`：`{"task_id":"...","event_seq":0,"kind":1..8,"text":"...","tool_name":null|"...","timestamp_ms":0}`
- `AXON_EVENT_AGENT_PROMPT_ASK`：`{"ask_id":"...","task_id":"...","risk_level":1|2|3,"title":"...","detail":"...","options":[{"option_id":"...","label":"...","kind":1..4}],"timeout_sec":60,"created_at_ms":0}`
- `AXON_EVENT_AGENT_PROMPT_CLOSED`：`{"ask_id":"...","applied":true,"decided_by":null|"...","message":null|"..."}`

### 3.3 `config_json` 契约

`axon_client_config_t.config_json` 为 UTF-8 JSON 对象：

```json
{
  "identity_path": "/optional/path/to/device.toml",
  "identity_json": { "...": "可选，内联 PersistedDeviceBundle JSON（优先用于 Android Keystore 内存解封）" },
  "relay_addr": "127.0.0.1:7443",
  "server_name": "localhost",
  "spki_pins": ["<64-hex>"],
  "relay_pubkey_hex": "<64-hex>",
  "use_webpki": false,
  "invite_code": null,
  "db_path": null,
  "enable_lan": true,
  "enable_mdns": true,
  "lan_listen_addr": "0.0.0.0:0",
  "static_lan_peers": { "<device_id_b32>": "192.168.1.10:45000" },
  "relay_only": false,
  "request_timeout_ms": 10000,
  "event_queue_capacity": 1024
}
```

- `identity_path` 与 `identity_json` 必须二选一提供（支持 TOML 或 JSON 文件格式）。
- 若未显式指定 `db_path` 且 `cfg->data_dir` 非空，自动在 `<data_dir>/axon.db` 创建加密 SQLite 存储；若二者皆空，使用内存加密存储。
- `use_webpki = false` 时 `spki_pins` 至少提供 1 个合法 32 字节十六进制 SHA-256 SPKI 指纹。

### 3.4 导出函数清单

```c
uint32_t axon_abi_version(void);
const char *axon_version_string(void);

void axon_bytes_free(axon_bytes_t buf);
void axon_string_free(char *str);
void axon_error_free(axon_error_t *err);
void axon_event_free(axon_event_t *ev);

axon_status_t axon_set_log_callback(axon_log_cb_t cb, void *user_data);

axon_status_t axon_identity_generate_user(char **out_user_json, axon_error_t *out_err);
axon_status_t axon_identity_provision_device(
    const char *user_secret_hex,
    uint8_t role,
    uint64_t valid_secs,
    uint64_t cert_seq,
    char **out_device_json,
    axon_error_t *out_err
);
axon_status_t axon_identity_export_contact_card(
    const char *device_json,
    const char *display_name,
    char **out_contact_json,
    axon_error_t *out_err
);
axon_status_t axon_compute_safety_code(
    const char *local_user_pub_hex,
    const char *peer_user_pub_hex,
    char **out_safety_code,
    axon_error_t *out_err
);

axon_status_t axon_client_create(
    const axon_client_config_t *cfg,
    axon_client_t **out_client,
    axon_error_t *out_err
);
axon_status_t axon_client_start(axon_client_t *client, axon_error_t *out_err);
axon_status_t axon_client_stop(axon_client_t *client, axon_error_t *out_err);
void axon_client_destroy(axon_client_t *client);

axon_status_t axon_client_wait_connected(
    axon_client_t *client,
    uint32_t timeout_ms,
    axon_error_t *out_err
);
axon_status_t axon_client_get_status_json(
    axon_client_t *client,
    char **out_json,
    axon_error_t *out_err
);
axon_status_t axon_client_set_relay_only(
    axon_client_t *client,
    uint8_t relay_only,
    axon_error_t *out_err
);
axon_status_t axon_client_add_static_lan_peer(
    axon_client_t *client,
    const char *device_id,
    const char *socket_addr,
    axon_error_t *out_err
);
axon_status_t axon_client_drain_mailbox(
    axon_client_t *client,
    uint32_t timeout_ms,
    uint32_t *out_pulled_count,
    axon_error_t *out_err
);
axon_status_t axon_client_notify_network_changed(
    axon_client_t *client,
    axon_error_t *out_err
);
axon_status_t axon_client_set_heartbeat_interval(
    axon_client_t *client,
    uint32_t interval_secs,
    axon_error_t *out_err
);

axon_status_t axon_client_poll_event(
    axon_client_t *client,
    uint32_t timeout_ms,
    axon_event_t *out_event,
    axon_error_t *out_err
);
axon_status_t axon_client_set_event_callback(
    axon_client_t *client,
    axon_event_cb_t cb,
    void *user_data,
    axon_error_t *out_err
);

axon_status_t axon_im_add_contact_json(
    axon_client_t *client,
    const char *contact_card_json,
    char **out_safety_code,
    axon_error_t *out_err
);
axon_status_t axon_im_verify_friend(
    axon_client_t *client,
    const char *friend_user_id,
    axon_error_t *out_err
);
axon_status_t axon_im_send_text(
    axon_client_t *client,
    const char *target_id,
    const char *utf8_text,
    char **out_msg_id,
    axon_error_t *out_err
);
axon_status_t axon_im_create_group(
    axon_client_t *client,
    const char *group_name,
    const char *member_user_ids_json,
    char **out_group_id,
    axon_error_t *out_err
);
axon_status_t axon_im_send_group_text(
    axon_client_t *client,
    const char *group_id,
    const char *utf8_text,
    char **out_msg_id,
    axon_error_t *out_err
);
axon_status_t axon_im_list_friends_json(
    axon_client_t *client,
    char **out_json,
    axon_error_t *out_err
);
axon_status_t axon_im_list_messages_json(
    axon_client_t *client,
    const char *conversation_id,
    uint32_t limit,
    char **out_json,
    axon_error_t *out_err
);

axon_status_t axon_term_list_json(
    axon_client_t *client,
    const char *host_device_id,
    char **out_json,
    axon_error_t *out_err
);
axon_status_t axon_term_create(
    axon_client_t *client,
    const char *host_device_id,
    const char *create_req_json,
    char **out_session_json,
    axon_error_t *out_err
);
axon_status_t axon_term_attach(
    axon_client_t *client,
    const char *host_device_id,
    const char *session_id,
    uint8_t mode,
    axon_error_t *out_err
);
axon_status_t axon_term_write(
    axon_client_t *client,
    const char *session_id,
    const uint8_t *data,
    size_t len,
    axon_error_t *out_err
);
axon_status_t axon_term_resize(
    axon_client_t *client,
    const char *session_id,
    uint16_t cols,
    uint16_t rows,
    axon_error_t *out_err
);
axon_status_t axon_term_change_mode(
    axon_client_t *client,
    const char *session_id,
    uint8_t action,
    axon_error_t *out_err
);
axon_status_t axon_term_detach(
    axon_client_t *client,
    const char *session_id,
    axon_error_t *out_err
);
axon_status_t axon_term_close(
    axon_client_t *client,
    const char *host_device_id,
    const char *session_id,
    axon_error_t *out_err
);

axon_status_t axon_agent_list_json(
    axon_client_t *client,
    const char *host_device_id,
    char **out_json,
    axon_error_t *out_err
);
axon_status_t axon_agent_submit_task(
    axon_client_t *client,
    const char *host_device_id,
    const char *task_req_json,
    char **out_task_json,
    axon_error_t *out_err
);
axon_status_t axon_agent_reply_prompt(
    axon_client_t *client,
    const char *host_device_id,
    const char *ask_id,
    const char *reply_json,
    axon_error_t *out_err
);
axon_status_t axon_agent_cancel_task(
    axon_client_t *client,
    const char *host_device_id,
    const char *task_id,
    axon_error_t *out_err
);
```

## 4. 构建产物与多平台封装策略

| 目标平台 | 构建产物 | 上层集成方式 |
|---|---|---|
| **Linux (`x86_64` / `aarch64`)** | `libaxon.so`、`libaxon.a`、`sdk/include/axon.h` | C/C++ 直接链接；Python 用 `ctypes`/`cffi`；Go 用 `cgo` |
| **Windows (`x86_64`)** | `axon.dll`、`axon.dll.lib`、`axon.lib`、`sdk/include/axon.h` | C/C++、C# P/Invoke、Python |
| **Android (`arm64-v8a` / `armeabi-v7a` / `x86_64`)** | `libaxon_android.so`（`crates/axon-android-jni`，通过 `cargo-ndk` 构建） | Kotlin + Jetpack Compose 薄 UI / Foreground Service 壳，经 JNI 调共享 `axon-sdk-ffi`；Android Keystore 解封、网络切换（`notifyNetworkChanged`）与息屏省电心跳（`setHeartbeatInterval`）由 Kotlin 注入 |
| **Rust 内部应用** | 直接链接 `axon-core` / `axon-svc-*` | 零 FFI 拷贝开销；但 CI 持续以 `sdk/examples/c_smoke.c` 与 `sdk/examples/python_smoke.py` 回归验证 C ABI |

### 4.1 Android JNI 适配层规范（`L5: axon-android-jni`）

`crates/axon-android-jni` 严格定位于 L5，内部仅允许依赖 `axon-sdk-ffi`，不引入任何业务逻辑或跨层依赖，对外产出 `libaxon_android.so` 供 `apps/android` 中的 `io.axon.app.nativebridge.AxonNative` 调用：

1. **句柄管理与安全不变量**：
   - `createClient` 返回 `jlong` 封装的 `*mut axon_client_t` 指针；所有后续 JNI 调用先在 Rust 侧校验 `handle != 0` 且在 `destroyClient` 之后不得复用；`destroyClient` 原子调用 `axon_client_destroy` 释放底层句柄。
   - 所有 `#[no_mangle] pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_*` 入口均由 `catch_unwind` 兜底，非零 `axon_status_t` 或 panic 均转换为 Java `java/lang/IllegalStateException`（附带 `axon_error_t.message` 与错误码），绝不向 ART/JVM 逃逸 Rust unwind。
2. **事件消费模型**：
   - Android 前台服务通过专用 Kotlin 后台协程循环调用 `pollEventJson(handle, timeoutMs)`（底层调用 `axon_client_poll_event` 并封装为 `{"event_type": N, "payload": ...}` JSON 字符串返回，超时返回 `null`），彻底避免跨线程持有 `JNIEnv` 或泄漏 `GlobalRef`。
3. **Logcat 日志桥接**：
   - `initAndroidLogging()` 通过 `axon_set_log_callback` 注册无锁日志回调：在 `target_os = "android"` 下直接调用 NDK `liblog` 的 `__android_log_write` 输出到 `logcat`（Tag：`AxonNative`），同时保留内存环形缓冲区供设置页查看脱敏诊断日志。

## 5. SDK 验收要求

`axon-sdk-ffi` 每次变更必须通过三项自动化检查（已在 `.github/workflows/ci.yml` 中配置 Linux 与 Windows SDK 构建与校验）：

1. **头文件一致性检查**：运行 `./scripts/check-sdk-header.sh`（调用 `cargo run -p axon-sdk-ffi --example gen_header -- --check`），确认 `cbindgen` 生成的 `sdk/include/axon.h` 与仓库内已提交版本逐字节一致，杜绝漏同步头文件。
2. **真实 C / Python 集成测试**：使用 `cc`/`gcc` 编译 `sdk/examples/c_smoke.c` 链接 `libaxon` 并运行 `sdk/examples/python_smoke.py`（`ctypes` 加载 `libaxon.so`），拉起测试 `axon-relay` 与 `axond` 跑通日志回调、登录连接、事件拉取/回调、E2EE IM、远程终端、Agent 审批与销毁完整闭环。
3. **内存与健壮性检查**：在 Linux 上使用 `-fsanitize=address,leak` 编译 C 用例链接 `libaxon.so` 运行，确认所有 `axon_*_free` 与 `axon_client_destroy` 零泄漏、零越界；空指针、ABI 版本/结构体大小不匹配、非法 UTF-8、未启动调用与非法参数均安全返回对应错误码而非段错误或 panic。
