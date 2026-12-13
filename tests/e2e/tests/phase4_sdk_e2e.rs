use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axon_core::{
    AclPolicy, AxonNode, AxonNodeConfig, DeviceRole, RelayClientConfig, RelayTlsMode, UserIdentity,
};
use axon_relay::{start_relay_server, RelayServerConfig, RunningRelay};
use axon_relay_core::QuotaTemplate;
use axon_svc_im::{ImEvent, ImService};
use axon_svc_remote::{
    AgentBackend, AgentHostConfig, AgentHostService, BackendPreference, RemoteHostConfig,
    RemoteHostService, ScriptedAgentBackend,
};
use data_encoding::HEXLOWER;
use tokio::time::timeout;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn find_libaxon_dir(root: &Path) -> Option<PathBuf> {
    let lib_name = if cfg!(target_os = "windows") {
        "axon.dll"
    } else if cfg!(target_os = "macos") {
        "libaxon.dylib"
    } else {
        "libaxon.so"
    };
    for profile in ["debug", "release"] {
        let dir = root.join("target").join(profile);
        if dir.join(lib_name).is_file() {
            return Some(dir);
        }
    }
    None
}

async fn spawn_test_relay(invites: &[(&str, u32)]) -> RunningRelay {
    let cfg = RelayServerConfig {
        invites: invites
            .iter()
            .map(|(c, u)| ((*c).to_string(), *u, QuotaTemplate::default()))
            .collect(),
        ..Default::default()
    };
    start_relay_server(cfg).await.expect("start test relay")
}

fn node_cfg_for_relay(relay: &RunningRelay, invite: Option<&str>) -> AxonNodeConfig {
    let mut r = RelayClientConfig::new(
        relay.addr.to_string(),
        RelayTlsMode::SpkiPins {
            server_name: "localhost".to_string(),
            spki_sha256_pins: vec![relay.spki_sha256],
        },
    );
    r.expected_relay_pub_key = Some(relay.relay_pub_key);
    r.invite_code = invite.map(str::to_string);
    AxonNodeConfig::new(r)
}

async fn run_c_smoke_binary(bin: &Path, use_asan: bool, invite_code: &str) {
    let relay = spawn_test_relay(&[(invite_code, 10)]).await;

    let alice_user = UserIdentity::generate().unwrap();
    let bob_user = UserIdentity::generate().unwrap();

    let host_dev = Arc::new(
        alice_user
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let alice_ref_dev = alice_user
        .provision_device(DeviceRole::Client, 86_400, 2)
        .unwrap();
    let bob_dev = Arc::new(
        bob_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(alice_user.user_id()),
        node_cfg_for_relay(&relay, Some(invite_code)),
    )
    .unwrap();
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let _term_host = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            ..Default::default()
        },
    );

    let allowed_ws = tempfile::tempdir().unwrap();
    let mut backends: HashMap<String, Arc<dyn AgentBackend>> = HashMap::new();
    backends.insert(
        "scripted".to_string(),
        Arc::new(ScriptedAgentBackend::new("scripted", 5, true, false)),
    );
    let _agent_host = AgentHostService::start_with_backends(
        host_node.clone(),
        AgentHostConfig {
            allowed_workspaces: vec![allowed_ws.path().to_path_buf()],
            default_prompt_timeout_sec: 10,
            default_model: None,
        },
        None,
        backends,
    );

    let bob_node = AxonNode::start(
        Arc::clone(&bob_dev),
        AclPolicy::new_default_deny(bob_user.user_id()),
        node_cfg_for_relay(&relay, Some(invite_code)),
    )
    .unwrap();
    bob_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let bob_im = ImService::start(bob_node.clone()).unwrap();
    let mut bob_events = bob_im.subscribe();
    bob_im
        .add_friend_contact(
            alice_user.public_key_bytes(),
            alice_ref_dev.cert.clone(),
            "Alice".to_string(),
            None,
        )
        .unwrap();

    let bob_card = bob_dev.export_contact_card("Bob").unwrap();
    let bob_card_json = serde_json::to_string(&bob_card).unwrap();
    let alice_secret_hex = HEXLOWER.encode(&*alice_user.secret_bytes());
    let data_dir = tempfile::tempdir().unwrap();

    let bin_path = bin.to_path_buf();
    let relay_addr = relay.addr.to_string();
    let spki_hex = HEXLOWER.encode(&relay.spki_sha256);
    let relay_pub_hex = HEXLOWER.encode(&relay.relay_pub_key);
    let host_id = host_dev.device_id().to_string();
    let bob_uid = bob_user.user_id().to_string();
    let data_dir_str = data_dir.path().to_string_lossy().to_string();
    let invite_owned = invite_code.to_string();

    let output = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(&bin_path);
        cmd.env("AXON_TEST_RELAY_ADDR", relay_addr)
            .env("AXON_TEST_SPKI_PIN", spki_hex)
            .env("AXON_TEST_RELAY_PUBKEY", relay_pub_hex)
            .env("AXON_TEST_INVITE", invite_owned)
            .env("AXON_TEST_USER_SECRET_HEX", alice_secret_hex)
            .env("AXON_TEST_HOST_DEVICE_ID", host_id)
            .env("AXON_TEST_PEER_CONTACT_JSON", bob_card_json)
            .env("AXON_TEST_PEER_USER_ID", bob_uid)
            .env("AXON_TEST_AGENT_ID", "scripted")
            .env("AXON_TEST_DATA_DIR", data_dir_str);
        if use_asan {
            cmd.env("ASAN_OPTIONS", "detect_leaks=1:halt_on_error=1");
        }
        cmd.output().expect("execute c_smoke binary")
    })
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "c_smoke failed (asan={use_asan}):\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let received = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(ImEvent::MessageReceived { message, .. }) = bob_events.recv().await {
                if message.text == "hello-from-c-sdk" {
                    return true;
                }
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        received,
        "Bob did not receive E2EE IM message sent from pure C SDK client"
    );

    bob_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_c_sdk_full_lifecycle_im_terminal_agent_and_callbacks() {
    let root = workspace_root();
    let Some(lib_dir) = find_libaxon_dir(&root) else {
        panic!("libaxon shared library missing; run `cargo build -p axon-sdk-ffi` first");
    };

    let tmp = tempfile::tempdir().unwrap();
    let out_bin = tmp.path().join("c_smoke");
    let compile = Command::new("cc")
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            root.join("sdk/include").to_str().unwrap(),
            root.join("sdk/examples/c_smoke.c").to_str().unwrap(),
            "-L",
            lib_dir.to_str().unwrap(),
            &format!("-Wl,-rpath,{}", lib_dir.display()),
            "-laxon",
            "-o",
            out_bin.to_str().unwrap(),
        ])
        .output()
        .expect("invoke C compiler");
    assert!(
        compile.status.success(),
        "C compile failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    run_c_smoke_binary(&out_bin, false, "INV-P4-CSDK").await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn e2e_c_sdk_asan_lsan_zero_leaks_and_static_link() {
    let root = workspace_root();
    let Some(lib_dir) = find_libaxon_dir(&root) else {
        panic!("libaxon shared library missing; run `cargo build -p axon-sdk-ffi` first");
    };

    let tmp = tempfile::tempdir().unwrap();
    let asan_bin = tmp.path().join("c_smoke_asan");
    let compile_asan = Command::new("gcc")
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,leak",
            "-g",
            "-I",
            root.join("sdk/include").to_str().unwrap(),
            root.join("sdk/examples/c_smoke.c").to_str().unwrap(),
            "-L",
            lib_dir.to_str().unwrap(),
            &format!("-Wl,-rpath,{}", lib_dir.display()),
            "-laxon",
            "-o",
            asan_bin.to_str().unwrap(),
        ])
        .output()
        .expect("invoke gcc with ASan/LSan");
    assert!(
        compile_asan.status.success(),
        "ASan C compile failed:\n{}",
        String::from_utf8_lossy(&compile_asan.stderr)
    );

    run_c_smoke_binary(&asan_bin, true, "INV-P4-ASAN").await;

    let static_lib = lib_dir.join("libaxon.a");
    if static_lib.is_file() {
        let static_bin = tmp.path().join("c_smoke_static");
        let compile_static = Command::new("cc")
            .args([
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                root.join("sdk/include").to_str().unwrap(),
                root.join("sdk/examples/c_smoke.c").to_str().unwrap(),
                static_lib.to_str().unwrap(),
                "-lpthread",
                "-ldl",
                "-lm",
                "-o",
                static_bin.to_str().unwrap(),
            ])
            .output()
            .expect("invoke static link C compiler");
        assert!(
            compile_static.status.success(),
            "Static link C compile failed:\n{}",
            String::from_utf8_lossy(&compile_static.stderr)
        );
        let static_run = Command::new(&static_bin)
            .output()
            .expect("run statically linked c_smoke");
        assert!(
            static_run.status.success(),
            "Static c_smoke failed:\n{}",
            String::from_utf8_lossy(&static_run.stderr)
        );
    }
}

#[tokio::test]
async fn e2e_python_ctypes_sdk_im_and_remote_terminal() {
    let root = workspace_root();
    let Some(lib_dir) = find_libaxon_dir(&root) else {
        panic!("libaxon shared library missing; run `cargo build -p axon-sdk-ffi` first");
    };
    let lib_path = if cfg!(target_os = "windows") {
        lib_dir.join("axon.dll")
    } else if cfg!(target_os = "macos") {
        lib_dir.join("libaxon.dylib")
    } else {
        lib_dir.join("libaxon.so")
    };

    let relay = spawn_test_relay(&[("INV-P4-PY", 10)]).await;
    let alice_user = UserIdentity::generate().unwrap();
    let bob_user = UserIdentity::generate().unwrap();

    let host_dev = Arc::new(
        alice_user
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let alice_ref_dev = alice_user
        .provision_device(DeviceRole::Client, 86_400, 2)
        .unwrap();
    let bob_dev = Arc::new(
        bob_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(alice_user.user_id()),
        node_cfg_for_relay(&relay, Some("INV-P4-PY")),
    )
    .unwrap();
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let _term_host = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            ..Default::default()
        },
    );

    let bob_node = AxonNode::start(
        Arc::clone(&bob_dev),
        AclPolicy::new_default_deny(bob_user.user_id()),
        node_cfg_for_relay(&relay, Some("INV-P4-PY")),
    )
    .unwrap();
    bob_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let bob_im = ImService::start(bob_node.clone()).unwrap();
    let mut bob_events = bob_im.subscribe();
    bob_im
        .add_friend_contact(
            alice_user.public_key_bytes(),
            alice_ref_dev.cert.clone(),
            "Alice".to_string(),
            None,
        )
        .unwrap();

    let bob_card = bob_dev.export_contact_card("Bob").unwrap();
    let bob_card_json = serde_json::to_string(&bob_card).unwrap();
    let alice_secret_hex = HEXLOWER.encode(&*alice_user.secret_bytes());
    let data_dir = tempfile::tempdir().unwrap();

    let script_path = root.join("sdk/examples/python_smoke.py");
    let relay_addr = relay.addr.to_string();
    let spki_hex = HEXLOWER.encode(&relay.spki_sha256);
    let relay_pub_hex = HEXLOWER.encode(&relay.relay_pub_key);
    let host_id = host_dev.device_id().to_string();
    let bob_uid = bob_user.user_id().to_string();
    let data_dir_str = data_dir.path().to_string_lossy().to_string();

    let output = tokio::task::spawn_blocking(move || {
        Command::new("python3")
            .arg(&script_path)
            .env("AXON_LIB_PATH", &lib_path)
            .env("AXON_TEST_RELAY_ADDR", relay_addr)
            .env("AXON_TEST_SPKI_PIN", spki_hex)
            .env("AXON_TEST_RELAY_PUBKEY", relay_pub_hex)
            .env("AXON_TEST_INVITE", "INV-P4-PY")
            .env("AXON_TEST_USER_SECRET_HEX", alice_secret_hex)
            .env("AXON_TEST_HOST_DEVICE_ID", host_id)
            .env("AXON_TEST_PEER_CONTACT_JSON", bob_card_json)
            .env("AXON_TEST_PEER_USER_ID", bob_uid)
            .env("AXON_TEST_DATA_DIR", data_dir_str)
            .output()
            .expect("run python_smoke.py")
    })
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "python_smoke.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let received = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(ImEvent::MessageReceived { message, .. }) = bob_events.recv().await {
                if message.text == "hello-from-python-ctypes" {
                    return true;
                }
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        received,
        "Bob did not receive E2EE IM message sent from Python ctypes SDK"
    );

    bob_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}
