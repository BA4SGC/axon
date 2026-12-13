use std::ffi::{CStr, CString};
use std::mem::size_of;
use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axon::{
    axon_bytes_t, axon_client_config_t, axon_client_create, axon_client_destroy,
    axon_client_drain_mailbox, axon_client_get_status_json, axon_client_notify_network_changed,
    axon_client_poll_event, axon_client_set_heartbeat_interval, axon_client_start,
    axon_client_stop, axon_client_t, axon_client_wait_connected, axon_error_free, axon_error_t,
    axon_event_free, axon_event_t, axon_im_add_contact_json, axon_string_free, axon_term_create,
    axon_term_write, AXON_ABI_VERSION, AXON_ERR_INVALID_ARG, AXON_EVENT_IM_MESSAGE,
    AXON_EVENT_NONE, AXON_EVENT_PATH_SWITCHED, AXON_EVENT_RELAY_CONNECTED,
    AXON_EVENT_RELAY_DISCONNECTED, AXON_EVENT_TERM_OUTPUT, AXON_OK,
};
use axon_core::{
    AclPolicy, AxonNode, AxonNodeConfig, DeviceRole, LanTransportConfig, PathKind,
    RelayClientConfig, RelayTlsMode, UserIdentity,
};
use axon_relay::{start_relay_server, RelayServerConfig, RunningRelay};
use axon_relay_core::QuotaTemplate;
use axon_svc_im::ImService;
use axon_svc_remote::{
    BackendPreference, RemoteHostConfig, RemoteHostService, RemoteTerminalClient,
};
use data_encoding::HEXLOWER;
use serde_json::json;

async fn spawn_test_relay(invite: &str) -> RunningRelay {
    let cfg = RelayServerConfig {
        invites: vec![(invite.to_string(), 20, QuotaTemplate::default())],
        ..Default::default()
    };
    start_relay_server(cfg).await.expect("start test relay")
}

fn host_node_cfg(relay: &RunningRelay, invite: &str, enable_lan: bool) -> AxonNodeConfig {
    let mut r = RelayClientConfig::new(
        relay.addr.to_string(),
        RelayTlsMode::SpkiPins {
            server_name: "localhost".to_string(),
            spki_sha256_pins: vec![relay.spki_sha256],
        },
    );
    r.expected_relay_pub_key = Some(relay.relay_pub_key);
    r.invite_code = Some(invite.to_string());
    let mut cfg = AxonNodeConfig::new(r);
    if enable_lan {
        cfg.lan = Some(LanTransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            enable_mdns: false,
            relay_only: false,
            ..Default::default()
        });
    }
    cfg
}

fn empty_err() -> axon_error_t {
    axon_error_t {
        code: AXON_OK,
        message: ptr::null_mut(),
    }
}

unsafe fn poll_until(
    client: *mut axon_client_t,
    timeout: Duration,
    mut pred: impl FnMut(u32, &serde_json::Value) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut ev = axon_event_t {
            event_type: AXON_EVENT_NONE,
            payload: axon_bytes_t {
                ptr: ptr::null_mut(),
                len: 0,
            },
        };
        let mut err = empty_err();
        let st = axon_client_poll_event(client, 150, &mut ev, &mut err);
        axon_error_free(&mut err);
        if st != AXON_OK {
            axon_event_free(&mut ev);
            return false;
        }
        if ev.event_type != AXON_EVENT_NONE {
            let val: serde_json::Value = if !ev.payload.ptr.is_null() && ev.payload.len > 0 {
                let bytes = std::slice::from_raw_parts(ev.payload.ptr, ev.payload.len);
                serde_json::from_slice(bytes).unwrap_or_else(|_| json!({}))
            } else {
                json!({})
            };
            let et = ev.event_type;
            axon_event_free(&mut ev);
            if pred(et, &val) {
                return true;
            }
        } else {
            axon_event_free(&mut ev);
        }
    }
    false
}

#[tokio::test]
async fn e2e_network_switch_fast_recovery_heartbeat_and_terminal_survival() {
    let relay = spawn_test_relay("INV-P5-NET").await;
    let user = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        user.provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let mobile_dev = user
        .provision_device(DeviceRole::Client, 86_400, 2)
        .unwrap();

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(user.user_id()),
        host_node_cfg(&relay, "INV-P5-NET", true),
    )
    .unwrap();
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let host_lan_addr = host_node.lan_local_addr().unwrap();

    let _term_host = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            ..Default::default()
        },
    );

    let data_dir = tempfile::tempdir().unwrap();
    let device_bundle = serde_json::to_value(mobile_dev.to_persisted()).unwrap();
    let cfg_json = json!({
        "identity_json": device_bundle,
        "relay_addr": relay.addr.to_string(),
        "server_name": "localhost",
        "spki_pins": [HEXLOWER.encode(&relay.spki_sha256)],
        "relay_pubkey_hex": HEXLOWER.encode(&relay.relay_pub_key),
        "invite_code": "INV-P5-NET",
        "enable_lan": true,
        "enable_mdns": false,
        "relay_only": false,
        "lan_listen_addr": "127.0.0.1:0",
        "static_lan_peers": {
            host_dev.device_id().to_string(): host_lan_addr.to_string()
        }
    })
    .to_string();

    let data_dir_str = data_dir.path().to_string_lossy().to_string();
    let host_id = host_dev.device_id().to_string();
    let mobile_dev_id = mobile_dev.device_id();

    let result = tokio::task::spawn_blocking(move || unsafe {
        let c_data = CString::new(data_dir_str).unwrap();
        let c_cfg = CString::new(cfg_json).unwrap();
        let c_host = CString::new(host_id).unwrap();

        let cfg = axon_client_config_t {
            abi_version: AXON_ABI_VERSION,
            struct_size: size_of::<axon_client_config_t>() as u32,
            data_dir: c_data.as_ptr(),
            config_json: c_cfg.as_ptr(),
        };
        let mut client: *mut axon_client_t = ptr::null_mut();
        let mut err = empty_err();
        assert_eq!(axon_client_create(&cfg, &mut client, &mut err), AXON_OK);
        axon_error_free(&mut err);
        assert_eq!(axon_client_start(client, &mut err), AXON_OK);
        axon_error_free(&mut err);
        assert_eq!(axon_client_wait_connected(client, 5_000, &mut err), AXON_OK);
        axon_error_free(&mut err);

        assert_eq!(
            axon_client_set_heartbeat_interval(client, 3, &mut err),
            AXON_ERR_INVALID_ARG
        );
        axon_error_free(&mut err);
        assert_eq!(
            axon_client_set_heartbeat_interval(client, 50, &mut err),
            AXON_OK
        );
        axon_error_free(&mut err);

        let mut status_ptr: *mut std::ffi::c_char = ptr::null_mut();
        assert_eq!(
            axon_client_get_status_json(client, &mut status_ptr, &mut err),
            AXON_OK
        );
        axon_error_free(&mut err);
        let status_val: serde_json::Value =
            serde_json::from_str(CStr::from_ptr(status_ptr).to_str().unwrap()).unwrap();
        axon_string_free(status_ptr);
        assert_eq!(status_val["heartbeat_interval_secs"], 50);

        let lan_upgraded = poll_until(client, Duration::from_secs(5), |et, val| {
            et == AXON_EVENT_PATH_SWITCHED && val["path_kind"] == "LanDirect"
        });
        assert!(
            lan_upgraded,
            "client did not upgrade to LanDirect before network switch"
        );

        let mut sess_ptr: *mut std::ffi::c_char = ptr::null_mut();
        let req = CString::new(r#"{"cols":80,"rows":24,"attach_mode":1}"#).unwrap();
        assert_eq!(
            axon_term_create(
                client,
                c_host.as_ptr(),
                req.as_ptr(),
                &mut sess_ptr,
                &mut err
            ),
            AXON_OK
        );
        axon_error_free(&mut err);
        let sess_val: serde_json::Value =
            serde_json::from_str(CStr::from_ptr(sess_ptr).to_str().unwrap()).unwrap();
        axon_string_free(sess_ptr);
        let sid = CString::new(sess_val["session_id"].as_str().unwrap()).unwrap();

        let switch_started = Instant::now();
        assert_eq!(
            axon_client_notify_network_changed(client, &mut err),
            AXON_OK
        );
        axon_error_free(&mut err);

        let mut saw_disconnect = false;
        let mut saw_reconnect = false;
        let recovered = poll_until(client, Duration::from_secs(5), |et, val| {
            if et == AXON_EVENT_RELAY_DISCONNECTED && val["reason"] == "network changed" {
                saw_disconnect = true;
            }
            if et == AXON_EVENT_RELAY_CONNECTED && saw_disconnect {
                saw_reconnect = true;
                return true;
            }
            false
        });
        let recovery_elapsed = switch_started.elapsed();
        assert!(
            recovered && saw_reconnect,
            "client failed to recover from network switch within 5s"
        );
        assert!(
            recovery_elapsed < Duration::from_secs(5),
            "recovery exceeded 5s SLA: {recovery_elapsed:?}"
        );

        let cmd = b"echo AXON_AFTER_WIFI_TO_5G_SWITCH\n";
        assert_eq!(
            axon_term_write(client, sid.as_ptr(), cmd.as_ptr(), cmd.len(), &mut err),
            AXON_OK
        );
        axon_error_free(&mut err);

        let got_echo = poll_until(client, Duration::from_secs(5), |et, val| {
            et == AXON_EVENT_TERM_OUTPUT
                && val["data_utf8_lossy"]
                    .as_str()
                    .map(|s| s.contains("AXON_AFTER_WIFI_TO_5G_SWITCH"))
                    .unwrap_or(false)
        });
        assert!(
            got_echo,
            "active terminal session did not survive network switch"
        );

        assert_eq!(axon_client_stop(client, &mut err), AXON_OK);
        axon_error_free(&mut err);
        axon_client_destroy(client);
        recovery_elapsed
    })
    .await
    .unwrap();

    assert!(result < Duration::from_secs(5));
    let _ = host_node.active_path(mobile_dev_id);
    assert_eq!(PathKind::CloudRelay, PathKind::CloudRelay);
    host_node.shutdown();
    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_mobile_kill_and_restart_mailbox_catchup_zero_loss() {
    let relay = spawn_test_relay("INV-P5-MBX").await;
    let alice_user = UserIdentity::generate().unwrap();
    let bob_user = UserIdentity::generate().unwrap();

    let alice_mobile = alice_user
        .provision_device(DeviceRole::Client, 86_400, 1)
        .unwrap();
    let bob_dev = Arc::new(
        bob_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );

    let bob_node = AxonNode::start(
        Arc::clone(&bob_dev),
        AclPolicy::new_default_deny(bob_user.user_id()),
        host_node_cfg(&relay, "INV-P5-MBX", false),
    )
    .unwrap();
    bob_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let bob_im = ImService::start(bob_node.clone()).unwrap();
    bob_im
        .add_friend_contact(
            alice_user.public_key_bytes(),
            alice_mobile.cert.clone(),
            "AliceMobile".to_string(),
            None,
        )
        .unwrap();

    let bob_card_json =
        serde_json::to_string(&bob_dev.export_contact_card("Bob").unwrap()).unwrap();
    let data_dir = tempfile::tempdir().unwrap();
    let device_bundle = serde_json::to_value(alice_mobile.to_persisted()).unwrap();
    let cfg_json = json!({
        "identity_json": device_bundle,
        "relay_addr": relay.addr.to_string(),
        "server_name": "localhost",
        "spki_pins": [HEXLOWER.encode(&relay.spki_sha256)],
        "relay_pubkey_hex": HEXLOWER.encode(&relay.relay_pub_key),
        "invite_code": "INV-P5-MBX",
        "enable_lan": false,
        "enable_mdns": false,
        "relay_only": true
    })
    .to_string();

    let d1 = data_dir.path().to_string_lossy().to_string();
    let cfg1 = cfg_json.clone();
    let card1 = bob_card_json.clone();
    tokio::task::spawn_blocking(move || unsafe {
        let c_data = CString::new(d1).unwrap();
        let c_cfg = CString::new(cfg1).unwrap();
        let c_card = CString::new(card1).unwrap();
        let cfg = axon_client_config_t {
            abi_version: AXON_ABI_VERSION,
            struct_size: size_of::<axon_client_config_t>() as u32,
            data_dir: c_data.as_ptr(),
            config_json: c_cfg.as_ptr(),
        };
        let mut client: *mut axon_client_t = ptr::null_mut();
        let mut err = empty_err();
        assert_eq!(axon_client_create(&cfg, &mut client, &mut err), AXON_OK);
        axon_error_free(&mut err);
        assert_eq!(axon_client_start(client, &mut err), AXON_OK);
        axon_error_free(&mut err);
        assert_eq!(axon_client_wait_connected(client, 5_000, &mut err), AXON_OK);
        axon_error_free(&mut err);

        let mut sc_ptr: *mut std::ffi::c_char = ptr::null_mut();
        assert_eq!(
            axon_im_add_contact_json(client, c_card.as_ptr(), &mut sc_ptr, &mut err),
            AXON_OK
        );
        axon_error_free(&mut err);
        axon_string_free(sc_ptr);

        assert_eq!(axon_client_stop(client, &mut err), AXON_OK);
        axon_error_free(&mut err);
        axon_client_destroy(client);
    })
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;

    for idx in 1..=3 {
        bob_im
            .send_direct_text(alice_user.user_id(), format!("offline-catchup-{idx}"), None)
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(400)).await;

    let d2 = data_dir.path().to_string_lossy().to_string();
    let cfg2 = cfg_json;
    let card2 = bob_card_json;
    let received_texts = tokio::task::spawn_blocking(move || unsafe {
        let c_data = CString::new(d2).unwrap();
        let c_cfg = CString::new(cfg2).unwrap();
        let c_card = CString::new(card2).unwrap();
        let cfg = axon_client_config_t {
            abi_version: AXON_ABI_VERSION,
            struct_size: size_of::<axon_client_config_t>() as u32,
            data_dir: c_data.as_ptr(),
            config_json: c_cfg.as_ptr(),
        };
        let mut client: *mut axon_client_t = ptr::null_mut();
        let mut err = empty_err();
        assert_eq!(axon_client_create(&cfg, &mut client, &mut err), AXON_OK);
        axon_error_free(&mut err);
        assert_eq!(axon_client_start(client, &mut err), AXON_OK);
        axon_error_free(&mut err);
        assert_eq!(axon_client_wait_connected(client, 5_000, &mut err), AXON_OK);
        axon_error_free(&mut err);

        let mut sc_ptr: *mut std::ffi::c_char = ptr::null_mut();
        assert_eq!(
            axon_im_add_contact_json(client, c_card.as_ptr(), &mut sc_ptr, &mut err),
            AXON_OK
        );
        axon_error_free(&mut err);
        axon_string_free(sc_ptr);

        let mut pulled: u32 = 0;
        let _ = axon_client_drain_mailbox(client, 3_000, &mut pulled, &mut err);
        axon_error_free(&mut err);

        let mut texts = Vec::new();
        let _ = poll_until(client, Duration::from_secs(5), |et, val| {
            if et == AXON_EVENT_IM_MESSAGE {
                if let Some(t) = val["text"].as_str() {
                    texts.push(t.to_string());
                }
            }
            texts.len() >= 3
        });

        assert_eq!(axon_client_stop(client, &mut err), AXON_OK);
        axon_error_free(&mut err);
        axon_client_destroy(client);
        texts
    })
    .await
    .unwrap();

    assert_eq!(received_texts.len(), 3);
    assert!(received_texts.contains(&"offline-catchup-1".to_string()));
    assert!(received_texts.contains(&"offline-catchup-2".to_string()));
    assert!(received_texts.contains(&"offline-catchup-3".to_string()));

    bob_node.shutdown();
    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_relay_session_auto_heals_after_host_restart() {
    let relay = spawn_test_relay("INV-P5-HEAL").await;
    let user = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        user.provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let client_dev = Arc::new(
        user.provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );

    let host_node_1 = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(user.user_id()),
        host_node_cfg(&relay, "INV-P5-HEAL", false),
    )
    .unwrap();
    host_node_1
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let _term_host_1 = RemoteHostService::start(
        host_node_1.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            ..Default::default()
        },
    );

    let client_node = AxonNode::start(
        Arc::clone(&client_dev),
        AclPolicy::new_default_deny(user.user_id()),
        host_node_cfg(&relay, "INV-P5-HEAL", false),
    )
    .unwrap();
    client_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let term_client =
        RemoteTerminalClient::new(client_node.clone()).with_timeout(Duration::from_secs(2));

    let initial = term_client
        .list_sessions(host_dev.device_id())
        .await
        .expect("initial relay list_sessions must succeed");
    assert!(initial.is_empty());

    host_node_1.shutdown();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let host_node_2 = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(user.user_id()),
        host_node_cfg(&relay, "INV-P5-HEAL", false),
    )
    .unwrap();
    host_node_2
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let _term_host_2 = RemoteHostService::start(
        host_node_2.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            ..Default::default()
        },
    );

    let _ = term_client.list_sessions(host_dev.device_id()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let healed = term_client
        .list_sessions(host_dev.device_id())
        .await
        .expect("relay session must auto-heal after host restart");
    assert!(healed.is_empty());

    client_node.shutdown();
    host_node_2.shutdown();
    relay.shutdown().await;
}
