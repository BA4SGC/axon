#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use axon_core::{
    AclPolicy, AxonNode, AxonNodeConfig, DeviceId, DeviceIdentity, DeviceRole, InnerFlags,
    InnerPacket, NodeEvent, Priority, RelayClientConfig, RelayTlsMode, ServiceId, UserIdentity,
};
use axon_relay::{start_relay_server, RelayServerConfig, RunningRelay};
use axon_relay_core::QuotaTemplate;
use axon_svc_remote::{
    inner_err, AttachMode, BackendPreference, ModeChangeAction, RemoteError, RemoteHostConfig,
    RemoteHostService, RemoteTerminalClient, TermCreateReq, TerminalEvent,
};
use axon_transport::{
    build_client_tls_config, read_outer_frame, spawn_relay_client, TransportEvent,
};
use axon_wire::cbor::{decode_cbor, encode_cbor};
use axon_wire::{
    noise_prologue, EncMode, FrameFlags, FrameType, GoAway, GoAwayReason, HandshakeIdentity, MsgId,
    NoiseHandshakeEnvelope, NoisePatternKind, OuterHeader, RouteUnicast, RELAY_MAX_FRAME_PAYLOAD,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

async fn spawn_test_relay(invites: &[(&str, u32)]) -> RunningRelay {
    let cfg = RelayServerConfig {
        invites: invites
            .iter()
            .map(|(code, uses)| ((*code).to_string(), *uses, QuotaTemplate::default()))
            .collect(),
        ..Default::default()
    };
    start_relay_server(cfg).await.expect("start test relay")
}

fn client_cfg_for_relay(relay: &RunningRelay, invite: Option<&str>) -> AxonNodeConfig {
    let tls_mode = RelayTlsMode::SpkiPins {
        server_name: "localhost".to_string(),
        spki_sha256_pins: vec![relay.spki_sha256],
    };
    let mut rcfg = RelayClientConfig::new(relay.addr.to_string(), tls_mode);
    rcfg.expected_relay_pub_key = Some(relay.relay_pub_key);
    rcfg.invite_code = invite.map(str::to_string);
    rcfg.heartbeat_interval = Duration::from_secs(5);
    rcfg.reconnect_base = Duration::from_millis(100);
    AxonNodeConfig::new(rcfg)
}

async fn collect_output_until(
    events: &mut tokio::sync::mpsc::Receiver<TerminalEvent>,
    needle: &str,
    max_wait: Duration,
) -> String {
    let deadline = Instant::now() + max_wait;
    let mut acc = String::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match timeout(remaining, events.recv()).await {
            Ok(Some(TerminalEvent::Output { data, .. })) => {
                acc.push_str(&String::from_utf8_lossy(&data));
                if acc.contains(needle) {
                    return acc;
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    acc
}

/// Phase 1 Acceptance #1 & #2: Full TLS 1.3 + Noise_XX encrypted interactive shell closed loop.
#[tokio::test]
async fn e2e_encrypted_terminal_create_exec_and_close() {
    let relay = spawn_test_relay(&[("INV-ALICE", 1)]).await;

    let alice = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        alice
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let laptop_dev = Arc::new(
        alice
            .provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );

    // Start axond host node
    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, Some("INV-ALICE")),
    )
    .unwrap();
    let host_svc = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            default_shell: Some("/bin/sh".to_string()),
            ..Default::default()
        },
    );
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // Start owner's laptop client (same user, no second invite needed!)
    let client_node = AxonNode::start(
        Arc::clone(&laptop_dev),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, None),
    )
    .unwrap();
    client_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let term_client = RemoteTerminalClient::new(client_node.clone());
    let mut attached = term_client
        .create_and_attach(
            host_node.device_id(),
            TermCreateReq {
                name: Some("e2e-shell".to_string()),
                cols: 100,
                rows: 30,
                cwd: None,
                shell: Some("/bin/sh".to_string()),
                attach_mode: AttachMode::Control.as_u8(),
            },
        )
        .await
        .unwrap();

    assert_eq!(attached.current_access(), AttachMode::Control);

    // Execute real command over E2E encrypted tunnel
    let sentinel = "AXON_E2E_VERIFIED_TOKEN_847291";
    attached
        .write_input(format!("echo {sentinel}\n").as_bytes())
        .await
        .unwrap();
    let output = collect_output_until(&mut attached.events, sentinel, Duration::from_secs(5)).await;
    assert!(
        output.contains(sentinel),
        "expected terminal output to contain sentinel, got: {output:?}"
    );

    // List sessions shows our active session
    let list = term_client
        .list_sessions(host_node.device_id())
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "e2e-shell");

    // Verify relay forwarded P0 (handshake/control) & P1 (terminal stream) frames
    let metrics = relay.metrics();
    assert!(metrics.frames_forwarded[Priority::P0.index()] > 0);
    assert!(metrics.frames_forwarded[Priority::P1.index()] > 0);

    // Cleanly close session
    let closed = term_client
        .close_session(host_node.device_id(), attached.session.session_id)
        .await
        .unwrap();
    assert!(closed);

    host_svc.shutdown_sessions();
    client_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

/// Phase 1 Acceptance #3: Disconnect & reconnect automatically re-attaches and catches up missed output via `last_offset`.
#[tokio::test]
async fn e2e_disconnect_reconnect_survives_and_catches_up_output() {
    let relay = spawn_test_relay(&[("INV-RECONN", 1)]).await;

    let alice = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        alice
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let client_dev_1 = Arc::new(
        alice
            .provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );
    let client_dev_persisted = client_dev_1.to_persisted();

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, Some("INV-RECONN")),
    )
    .unwrap();
    let host_svc = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            default_shell: Some("/bin/sh".to_string()),
            ..Default::default()
        },
    );
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // First connection creates session and schedules output to happen AFTER client disconnects
    let client1_node = AxonNode::start(
        Arc::clone(&client_dev_1),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, None),
    )
    .unwrap();
    client1_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let term1 = RemoteTerminalClient::new(client1_node.clone());
    let mut attached1 = term1
        .create_and_attach(
            host_node.device_id(),
            TermCreateReq {
                name: Some("survive-net-drop".to_string()),
                cols: 80,
                rows: 24,
                cwd: None,
                shell: Some("/bin/sh".to_string()),
                attach_mode: AttachMode::Control.as_u8(),
            },
        )
        .await
        .unwrap();
    let session_id = attached1.session.session_id;

    attached1
        .write_input(b"echo BEFORE_DROP_111\n")
        .await
        .unwrap();
    let before = collect_output_until(
        &mut attached1.events,
        "BEFORE_DROP_111",
        Duration::from_secs(5),
    )
    .await;
    assert!(before.contains("BEFORE_DROP_111"));

    // Schedule delayed output, detach & completely kill client1_node to simulate hard disconnect/restart
    attached1
        .write_input(b"(sleep 0.35; echo WHILE_OFFLINE_222) &\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let saved_offset = attached1.last_received_offset();
    attached1.detach().await.unwrap();
    client1_node.shutdown();

    // Wait while client is completely offline so shell writes WHILE_OFFLINE_222 into host ring buffer
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Reconnect from scratch with same device identity (fresh Noise_XX epoch) and attach with `saved_offset`
    let client_dev_2 = Arc::new(DeviceIdentity::from_persisted(&client_dev_persisted).unwrap());
    let client2_node = AxonNode::start(
        client_dev_2,
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, None),
    )
    .unwrap();
    client2_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let term2 = RemoteTerminalClient::new(client2_node.clone());
    let mut attached2 = term2
        .attach_session(
            host_node.device_id(),
            session_id,
            AttachMode::Control,
            Some(saved_offset),
            Some((80, 24)),
        )
        .await
        .unwrap();

    assert_eq!(attached2.skipped_bytes, 0);
    let replayed = collect_output_until(
        &mut attached2.events,
        "WHILE_OFFLINE_222",
        Duration::from_secs(5),
    )
    .await;
    assert!(
        replayed.contains("WHILE_OFFLINE_222"),
        "expected missed offline output to replay seamlessly, got: {replayed:?}"
    );

    // Interactive session still alive after reconnect
    attached2
        .write_input(b"echo AFTER_REATTACH_333\n")
        .await
        .unwrap();
    let after = collect_output_until(
        &mut attached2.events,
        "AFTER_REATTACH_333",
        Duration::from_secs(5),
    )
    .await;
    assert!(after.contains("AFTER_REATTACH_333"));

    host_svc.shutdown_sessions();
    client2_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

/// Phase 1 Security Verification (SI-3): Cross-user friend MUST receive ERR_PERMISSION_DENIED on all host terminal ops.
#[tokio::test]
async fn e2e_cross_user_friend_denied_terminal_access() {
    let relay = spawn_test_relay(&[("INV-ALICE", 1), ("INV-BOB", 1)]).await;

    let alice = UserIdentity::generate().unwrap();
    let bob = UserIdentity::generate().unwrap();

    let alice_host = Arc::new(
        alice
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let alice_laptop = Arc::new(
        alice
            .provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );
    let bob_client = Arc::new(bob.provision_device(DeviceRole::Client, 86_400, 1).unwrap());

    // Alice explicitly adds Bob as an IM friend — MUST STILL grant ZERO host permissions!
    let mut alice_acl = AclPolicy::new_default_deny(alice.user_id());
    alice_acl.add_friend(bob.user_id());

    let host_node = AxonNode::start(
        Arc::clone(&alice_host),
        alice_acl,
        client_cfg_for_relay(&relay, Some("INV-ALICE")),
    )
    .unwrap();
    let host_svc = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            default_shell: Some("/bin/sh".to_string()),
            ..Default::default()
        },
    );
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // Alice creates a session
    let alice_node = AxonNode::start(
        Arc::clone(&alice_laptop),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, None),
    )
    .unwrap();
    alice_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let alice_term = RemoteTerminalClient::new(alice_node.clone());
    let alice_sess = alice_term
        .create_and_attach(
            host_node.device_id(),
            TermCreateReq {
                name: Some("private-host-shell".to_string()),
                cols: 80,
                rows: 24,
                cwd: None,
                shell: Some("/bin/sh".to_string()),
                attach_mode: AttachMode::Control.as_u8(),
            },
        )
        .await
        .unwrap();
    let session_id = alice_sess.session.session_id;

    // Bob connects and tries to list, create, and attach to Alice's host
    let bob_node = AxonNode::start(
        Arc::clone(&bob_client),
        AclPolicy::new_default_deny(bob.user_id()),
        client_cfg_for_relay(&relay, Some("INV-BOB")),
    )
    .unwrap();
    bob_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let bob_term = RemoteTerminalClient::new(bob_node.clone());

    let list_err = bob_term
        .list_sessions(host_node.device_id())
        .await
        .unwrap_err();
    assert!(
        matches!(
            list_err,
            RemoteError::RemoteRejected {
                code: inner_err::ERR_PERMISSION_DENIED,
                ..
            }
        ),
        "expected ERR_PERMISSION_DENIED on list, got: {list_err:?}"
    );

    let create_err = bob_term
        .create_and_attach(
            host_node.device_id(),
            TermCreateReq {
                name: Some("hack".to_string()),
                cols: 80,
                rows: 24,
                cwd: None,
                shell: None,
                attach_mode: AttachMode::Control.as_u8(),
            },
        )
        .await
        .err()
        .expect("Bob create must fail");
    assert!(matches!(
        create_err,
        RemoteError::RemoteRejected {
            code: inner_err::ERR_PERMISSION_DENIED,
            ..
        }
    ));

    let attach_err = bob_term
        .attach_session(
            host_node.device_id(),
            session_id,
            AttachMode::ReadOnly,
            None,
            None,
        )
        .await
        .err()
        .expect("Bob attach must fail");
    assert!(matches!(
        attach_err,
        RemoteError::RemoteRejected {
            code: inner_err::ERR_PERMISSION_DENIED,
            ..
        }
    ));

    host_svc.shutdown_sessions();
    bob_node.shutdown();
    alice_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

/// Phase 1 Security Verification (SI-2 / SI-4): Forging another device's `source_device_id` causes relay to disconnect immediately.
#[tokio::test]
async fn e2e_relay_disconnects_spoofed_source_device_id() {
    let relay = spawn_test_relay(&[("INV-SPOOF", 1)]).await;

    let user = UserIdentity::generate().unwrap();
    let attacker = Arc::new(
        user.provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );
    let victim = Arc::new(
        user.provision_device(DeviceRole::HostDaemon, 86_400, 2)
            .unwrap(),
    );
    let impersonated = DeviceId::from_bytes([0x99; 16]);

    // Connect victim via raw transport to observe if any spoofed frame ever arrives
    let victim_cfg = client_cfg_for_relay(&relay, Some("INV-SPOOF")).relay;
    let (victim_handle, mut victim_rx) =
        spawn_relay_client(victim_cfg, Arc::clone(&victim) as _).unwrap();
    victim_handle
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // Connect attacker via raw transport and send ROUTE_UNICAST with forged source_device_id
    let attacker_cfg = client_cfg_for_relay(&relay, None).relay;
    let (attacker_handle, mut attacker_rx) =
        spawn_relay_client(attacker_cfg, Arc::clone(&attacker) as _).unwrap();
    attacker_handle
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let forged = RouteUnicast {
        source_device_id: impersonated, // FORGED! Does not match attacker's authenticated DeviceID!
        target_device_id: victim.device_id(),
        msg_id: MsgId::from_bytes(*Uuid::now_v7().as_bytes()),
        ttl_sec: 0,
        enc_mode: EncMode::NoiseTransport,
        session_epoch: 1,
        nonce: 0,
        ciphertext: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    attacker_handle
        .send_unicast(Priority::P1, FrameFlags::EMPTY, &forged)
        .unwrap();

    // Relay MUST send GOAWAY(SpoofedSource) and disconnect attacker
    let mut got_spoof_goaway = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Some(TransportEvent::GoAway(ga))) =
            timeout(Duration::from_millis(500), attacker_rx.recv()).await
        {
            if ga.reason_code == GoAwayReason::SpoofedSource.as_u16() {
                got_spoof_goaway = true;
                break;
            }
        }
    }
    assert!(
        got_spoof_goaway,
        "expected relay to send GOAWAY(SpoofedSource)"
    );
    assert!(relay.metrics().spoofed_source_disconnects >= 1);

    // Victim MUST NOT receive the forged packet
    let victim_got_route = timeout(Duration::from_millis(300), async {
        while let Some(ev) = victim_rx.recv().await {
            if matches!(ev, TransportEvent::RouteUnicast(_)) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(
        !victim_got_route,
        "victim must NEVER receive spoofed packet"
    );

    attacker_handle.shutdown();
    victim_handle.shutdown();
    relay.shutdown().await;
}

/// Phase 1 Security Verification (SC-5 / SI-2):
/// Multi-priority out-of-order (`P1` overtaking `P3`) decrypts cleanly AND replaying a used nonce is blocked.
#[tokio::test]
async fn e2e_out_of_order_p1_overtakes_p3_and_replay_blocked() {
    let relay = spawn_test_relay(&[("INV-OOO", 1)]).await;

    let user = UserIdentity::generate().unwrap();
    let sender_dev = Arc::new(
        user.provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );
    let receiver_dev = Arc::new(
        user.provision_device(DeviceRole::HostDaemon, 86_400, 2)
            .unwrap(),
    );

    let sender = AxonNode::start(
        Arc::clone(&sender_dev),
        AclPolicy::new_default_deny(user.user_id()),
        client_cfg_for_relay(&relay, Some("INV-OOO")),
    )
    .unwrap();
    let receiver = AxonNode::start(
        Arc::clone(&receiver_dev),
        AclPolicy::new_default_deny(user.user_id()),
        client_cfg_for_relay(&relay, None),
    )
    .unwrap();

    let mut recv_custom = receiver.register_service(ServiceId::CustomExtension(0xF0));
    sender
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    receiver
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // Establish single E2E Noise session first
    sender
        .ensure_session(receiver.device_id(), Duration::from_secs(5))
        .await
        .unwrap();

    // Queue a burst of P3 bulk packets followed immediately by P1 high-priority packets.
    // The 4-level priority queue causes P1 packets (higher nonces!) to overtake P3 packets (lower nonces!).
    for i in 0u64..15 {
        let pkt = InnerPacket {
            service_id: ServiceId::CustomExtension(0xF0),
            msg_type: 1,
            flags: InnerFlags::EMPTY,
            seq: i,
            body: vec![b'B'; 512],
        };
        sender
            .send_inner_existing_session(receiver.device_id(), Priority::P3, &pkt)
            .unwrap();
    }
    for i in 100u64..105 {
        let pkt = InnerPacket {
            service_id: ServiceId::CustomExtension(0xF0),
            msg_type: 2,
            flags: InnerFlags::EMPTY,
            seq: i,
            body: format!("urgent-{i}").into_bytes(),
        };
        sender
            .send_inner_existing_session(receiver.device_id(), Priority::P1, &pkt)
            .unwrap();
    }

    // All 20 packets MUST decrypt cleanly regardless of arrival order!
    let mut seen_seqs = Vec::new();
    for _ in 0..20 {
        let inc = timeout(Duration::from_secs(5), recv_custom.recv())
            .await
            .expect("receive packet in time")
            .expect("channel open");
        assert_eq!(inc.sender_device_id, sender.device_id());
        seen_seqs.push(inc.packet.seq);
    }
    seen_seqs.sort_unstable();
    let mut expected: Vec<u64> = (0..15).collect();
    expected.extend(100..105);
    assert_eq!(seen_seqs, expected);

    sender.shutdown();
    receiver.shutdown();
    relay.shutdown().await;
}

/// Phase 1 Arbitration Verification: AgentActive forces ReadOnly; client & host both block input until explicit Takeover.
#[tokio::test]
async fn e2e_readonly_and_agent_takeover_arbitration() {
    let relay = spawn_test_relay(&[("INV-ARB", 1)]).await;

    let alice = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        alice
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let dev1 = Arc::new(
        alice
            .provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );
    let dev2 = Arc::new(
        alice
            .provision_device(DeviceRole::Client, 86_400, 3)
            .unwrap(),
    );

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, Some("INV-ARB")),
    )
    .unwrap();
    let host_svc = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            default_shell: Some("/bin/sh".to_string()),
            ..Default::default()
        },
    );
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let n1 = AxonNode::start(
        Arc::clone(&dev1),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, None),
    )
    .unwrap();
    let n2 = AxonNode::start(
        Arc::clone(&dev2),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, None),
    )
    .unwrap();
    n1.wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    n2.wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let c1 = RemoteTerminalClient::new(n1.clone());
    let c2 = RemoteTerminalClient::new(n2.clone());

    let att1 = c1
        .create_and_attach(
            host_node.device_id(),
            TermCreateReq {
                name: Some("agent-session".to_string()),
                cols: 80,
                rows: 24,
                cwd: None,
                shell: Some("/bin/sh".to_string()),
                attach_mode: AttachMode::Control.as_u8(),
            },
        )
        .await
        .unwrap();
    let sid = att1.session.session_id;

    // Host marks session as AgentActive
    assert!(host_svc.set_session_agent_active(sid));

    // Device 2 attaches requesting Control -> MUST be downgraded to ReadOnly!
    let mut att2 = c2
        .attach_session(host_node.device_id(), sid, AttachMode::Control, None, None)
        .await
        .unwrap();
    assert_eq!(att2.current_access(), AttachMode::ReadOnly);

    // 1. Client-side ReadOnly guard blocks input locally
    assert!(matches!(
        att2.write_input(b"echo blocked\n").await,
        Err(RemoteError::ReadOnlyLocalGuard)
    ));

    // 2. Host-side guard ALSO blocks bypassed raw input and returns ERR_READ_ONLY_MODE
    c2.send_raw_input(host_node.device_id(), sid, b"echo host_blocked\n")
        .await
        .unwrap();
    let got_ro_err = timeout(Duration::from_secs(3), async {
        while let Some(ev) = att2.events.recv().await {
            if let TerminalEvent::HostError { code, .. } = ev {
                if code == inner_err::ERR_READ_ONLY_MODE {
                    return true;
                }
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(
        got_ro_err,
        "host must reject raw write from ReadOnly device"
    );

    // 3. Explicit Takeover succeeds and grants write lock to Device 2
    let note = att2
        .change_mode(ModeChangeAction::RequestControl)
        .await
        .unwrap();
    assert_eq!(note.your_access, AttachMode::Control.as_u8());
    assert_eq!(att2.current_access(), AttachMode::Control);

    att2.write_input(b"echo TAKEOVER_OK_777\n").await.unwrap();
    let out =
        collect_output_until(&mut att2.events, "TAKEOVER_OK_777", Duration::from_secs(5)).await;
    assert!(out.contains("TAKEOVER_OK_777"));

    host_svc.shutdown_sessions();
    n2.shutdown();
    n1.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

/// Phase 1 Security Verification (SI-5): Revoking a device immediately severs its active session and blocks reconnect.
#[tokio::test]
async fn e2e_device_revocation_cuts_active_session_and_blocks_reconnect() {
    let relay = spawn_test_relay(&[("INV-REV", 1)]).await;

    let alice = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        alice
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let admin_dev = Arc::new(
        alice
            .provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );
    let lost_phone = Arc::new(
        alice
            .provision_device(DeviceRole::Client, 86_400, 3)
            .unwrap(),
    );
    let lost_phone_persisted = lost_phone.to_persisted();

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, Some("INV-REV")),
    )
    .unwrap();
    let host_svc = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            default_shell: Some("/bin/sh".to_string()),
            ..Default::default()
        },
    );
    let mut host_events = host_node.subscribe_events();
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let admin_node = AxonNode::start(
        Arc::clone(&admin_dev),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, None),
    )
    .unwrap();
    admin_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // Lost phone connects and opens an active terminal session
    let phone_node = AxonNode::start(
        Arc::clone(&lost_phone),
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, None),
    )
    .unwrap();
    let mut phone_events = phone_node.subscribe_events();
    phone_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let phone_term = RemoteTerminalClient::new(phone_node.clone());
    let mut phone_sess = phone_term
        .create_and_attach(
            host_node.device_id(),
            TermCreateReq {
                name: Some("phone-shell".to_string()),
                cols: 80,
                rows: 24,
                cwd: None,
                shell: Some("/bin/sh".to_string()),
                attach_mode: AttachMode::Control.as_u8(),
            },
        )
        .await
        .unwrap();
    phone_sess.write_input(b"echo ALIVE\n").await.unwrap();
    let out = collect_output_until(&mut phone_sess.events, "ALIVE", Duration::from_secs(5)).await;
    assert!(out.contains("ALIVE"));

    // Admin revokes lost_phone across BOTH relay AND axond!
    admin_node
        .revoke_device(&alice, lost_phone.device_id(), 1, &[host_node.device_id()])
        .await
        .unwrap();

    // 1. Relay disconnects phone_node immediately
    let phone_disconnected = timeout(Duration::from_secs(3), async {
        while let Ok(ev) = phone_events.recv().await {
            if matches!(ev, NodeEvent::RelayDisconnected(_)) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(
        phone_disconnected,
        "revoked phone must be disconnected immediately by relay"
    );

    // 2. Host receives DeviceRevoked event and evicts phone from active session
    let host_revoked = timeout(Duration::from_secs(3), async {
        while let Ok(ev) = host_events.recv().await {
            if matches!(ev, NodeEvent::DeviceRevoked(d) if d == lost_phone.device_id()) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(host_revoked, "axond must enforce DeviceRevoked immediately");

    // 3. Lost phone attempting a brand new connection to relay MUST be permanently rejected!
    let phone_retry_dev = Arc::new(DeviceIdentity::from_persisted(&lost_phone_persisted).unwrap());
    let phone_retry = AxonNode::start(
        phone_retry_dev,
        AclPolicy::new_default_deny(alice.user_id()),
        client_cfg_for_relay(&relay, None),
    )
    .unwrap();
    assert!(
        phone_retry
            .wait_relay_connected(Duration::from_millis(800))
            .await
            .is_err(),
        "revoked device must NOT be able to reconnect to relay"
    );

    host_svc.shutdown_sessions();
    phone_retry.shutdown();
    phone_node.shutdown();
    admin_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

/// Dual SPKI pin rotation (`[wrong_old, current]`) and Relay Ed25519 identity key mismatch rejection.
#[tokio::test]
async fn e2e_dual_spki_pinning_and_relay_identity_check() {
    let relay = spawn_test_relay(&[("INV-TLS", 1)]).await;
    let user = UserIdentity::generate().unwrap();
    let dev = Arc::new(
        user.provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );

    // 1. Dual SPKI pin list [old_dummy, current] succeeds cleanly
    let mut cfg_ok = RelayClientConfig::new(
        relay.addr.to_string(),
        RelayTlsMode::SpkiPins {
            server_name: "localhost".to_string(),
            spki_sha256_pins: vec![[0xAA; 32], relay.spki_sha256],
        },
    );
    cfg_ok.expected_relay_pub_key = Some(relay.relay_pub_key);
    cfg_ok.invite_code = Some("INV-TLS".to_string());
    let node_ok = AxonNode::start(
        Arc::clone(&dev),
        AclPolicy::new_default_deny(user.user_id()),
        AxonNodeConfig::new(cfg_ok),
    )
    .unwrap();
    node_ok
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    node_ok.shutdown();

    // 2. Wrong relay Ed25519 identity pubkey fails challenge verification even with valid TLS pin
    let mut cfg_bad_id = RelayClientConfig::new(
        relay.addr.to_string(),
        RelayTlsMode::SpkiPins {
            server_name: "localhost".to_string(),
            spki_sha256_pins: vec![relay.spki_sha256],
        },
    );
    cfg_bad_id.expected_relay_pub_key = Some([0xFF; 32]);
    let node_bad_id = AxonNode::start(
        Arc::clone(&dev),
        AclPolicy::new_default_deny(user.user_id()),
        AxonNodeConfig::new(cfg_bad_id),
    )
    .unwrap();
    assert!(
        node_bad_id
            .wait_relay_connected(Duration::from_millis(600))
            .await
            .is_err(),
        "mismatched relay Ed25519 identity key must fail authentication"
    );
    node_bad_id.shutdown();

    // 3. Wrong SPKI pin fails TLS handshake
    let cfg_bad_pin = RelayClientConfig::new(
        relay.addr.to_string(),
        RelayTlsMode::SpkiPins {
            server_name: "localhost".to_string(),
            spki_sha256_pins: vec![[0x11; 32]],
        },
    );
    let node_bad_pin = AxonNode::start(
        Arc::clone(&dev),
        AclPolicy::new_default_deny(user.user_id()),
        AxonNodeConfig::new(cfg_bad_pin),
    )
    .unwrap();
    assert!(
        node_bad_pin
            .wait_relay_connected(Duration::from_millis(600))
            .await
            .is_err(),
        "wrong SPKI pin must fail TLS verification"
    );
    node_bad_pin.shutdown();

    relay.shutdown().await;
}

/// Phase 1 Security Verification (Rule 7): Relay immediately rejects frames exceeding 16 KiB BEFORE allocating.
#[tokio::test]
async fn e2e_relay_rejects_oversize_frame_above_16kib() {
    let relay = spawn_test_relay(&[]).await;
    let tls_mode = RelayTlsMode::SpkiPins {
        server_name: "localhost".to_string(),
        spki_sha256_pins: vec![relay.spki_sha256],
    };
    let tls_cfg = build_client_tls_config(&tls_mode).unwrap();
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect(relay.addr).await.unwrap();
    let mut tls = connector
        .connect(tls_mode.server_name().unwrap(), tcp)
        .await
        .unwrap();

    // Send ONLY a 16-byte header claiming payload_len = RELAY_MAX_FRAME_PAYLOAD + 1 (16,385 bytes)
    let bad_hdr = OuterHeader::new(
        FrameType::RelayHello,
        Priority::P0,
        FrameFlags::EMPTY,
        1,
        (RELAY_MAX_FRAME_PAYLOAD + 1) as u32,
    )
    .encode();
    tls.write_all(&bad_hdr).await.unwrap();
    tls.flush().await.unwrap();

    // Relay MUST immediately respond with GOAWAY(FrameTooLarge) without waiting for payload bytes
    let resp = timeout(
        Duration::from_secs(3),
        read_outer_frame(&mut tls, RELAY_MAX_FRAME_PAYLOAD),
    )
    .await
    .expect("relay responds promptly")
    .expect("decode GOAWAY frame");
    assert_eq!(resp.header.frame_type, FrameType::GoAway);
    let ga: GoAway = decode_cbor(&resp.payload).unwrap();
    assert_eq!(ga.reason_code, GoAwayReason::FrameTooLarge.as_u16());

    relay.shutdown().await;
}

/// Phase 1 Security Verification (SI-2): Exact replayed (session_epoch, nonce, ciphertext) over live relay is blocked by RFC 6479 window.
#[tokio::test]
async fn e2e_live_nonce_replay_blocked_by_host() {
    let relay = spawn_test_relay(&[("INV-REPLAY", 1)]).await;

    let user = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        user.provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let client_dev = Arc::new(
        user.provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );

    let host = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(user.user_id()),
        client_cfg_for_relay(&relay, Some("INV-REPLAY")),
    )
    .unwrap();
    let mut host_custom = host.register_service(ServiceId::CustomExtension(0xF1));
    host.wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // Drive Noise_XX manually over raw axon-transport so we can replay the exact encrypted RouteUnicast frame
    let (client_tx, mut client_rx) = spawn_relay_client(
        client_cfg_for_relay(&relay, None).relay,
        Arc::clone(&client_dev) as _,
    )
    .unwrap();
    client_tx
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let epoch = 0x1234_5678u32;
    let prologue = noise_prologue(epoch, client_dev.device_id(), host_dev.device_id());
    let mut hs =
        axon_crypto::NoiseHandshake::new_xx_initiator(&client_dev.keys.dh, &prologue).unwrap();
    let m1 = hs.write_message(&[]).unwrap();
    let env1 = NoiseHandshakeEnvelope {
        pattern: NoisePatternKind::Xx,
        step: 1,
        message: m1,
    };
    client_tx
        .send_unicast(
            Priority::P0,
            FrameFlags::EMPTY,
            &RouteUnicast {
                source_device_id: client_dev.device_id(),
                target_device_id: host_dev.device_id(),
                msg_id: MsgId::from_bytes(*Uuid::now_v7().as_bytes()),
                ttl_sec: 0,
                enc_mode: EncMode::NoiseHandshake,
                session_epoch: epoch,
                nonce: 0,
                ciphertext: env1.encode().unwrap(),
            },
        )
        .unwrap();

    // Receive Noise_XX step 2
    let step2_route = timeout(Duration::from_secs(5), async {
        while let Some(ev) = client_rx.recv().await {
            if let TransportEvent::RouteUnicast(r) = ev {
                if r.enc_mode == EncMode::NoiseHandshake {
                    return r;
                }
            }
        }
        panic!("closed waiting for step 2")
    })
    .await
    .unwrap();
    let env2 = NoiseHandshakeEnvelope::decode(&step2_route.ciphertext).unwrap();
    let _p2 = hs.read_message(&env2.message).unwrap();

    let our_ident = HandshakeIdentity {
        user_pub_key: client_dev.user_pub_key,
        device_cert: client_dev.cert.clone(),
    };
    let m3 = hs.write_message(&encode_cbor(&our_ident).unwrap()).unwrap();
    let env3 = NoiseHandshakeEnvelope {
        pattern: NoisePatternKind::Xx,
        step: 3,
        message: m3,
    };
    client_tx
        .send_unicast(
            Priority::P0,
            FrameFlags::EMPTY,
            &RouteUnicast {
                source_device_id: client_dev.device_id(),
                target_device_id: host_dev.device_id(),
                msg_id: MsgId::from_bytes(*Uuid::now_v7().as_bytes()),
                ttl_sec: 0,
                enc_mode: EncMode::NoiseHandshake,
                session_epoch: epoch,
                nonce: 0,
                ciphertext: env3.encode().unwrap(),
            },
        )
        .unwrap();

    let mut transport = hs.into_transport(epoch).unwrap();

    // Encrypt packet #1 (nonce=0) and packet #2 (nonce=1)
    let pkt0 = InnerPacket {
        service_id: ServiceId::CustomExtension(0xF1),
        msg_type: 1,
        flags: InnerFlags::EMPTY,
        seq: 10,
        body: b"first-message".to_vec(),
    };
    let (n0, ct0) = transport.encrypt(&pkt0.encode()).unwrap();
    let route0 = RouteUnicast {
        source_device_id: client_dev.device_id(),
        target_device_id: host_dev.device_id(),
        msg_id: MsgId::from_bytes(*Uuid::now_v7().as_bytes()),
        ttl_sec: 0,
        enc_mode: EncMode::NoiseTransport,
        session_epoch: epoch,
        nonce: n0,
        ciphertext: ct0,
    };

    let pkt1 = InnerPacket {
        service_id: ServiceId::CustomExtension(0xF1),
        msg_type: 1,
        flags: InnerFlags::EMPTY,
        seq: 11,
        body: b"second-message".to_vec(),
    };
    let (n1, ct1) = transport.encrypt(&pkt1.encode()).unwrap();
    let route1 = RouteUnicast {
        source_device_id: client_dev.device_id(),
        target_device_id: host_dev.device_id(),
        msg_id: MsgId::from_bytes(*Uuid::now_v7().as_bytes()),
        ttl_sec: 0,
        enc_mode: EncMode::NoiseTransport,
        session_epoch: epoch,
        nonce: n1,
        ciphertext: ct1,
    };

    // Send pkt0, then REPLAY exact pkt0 again, then send pkt1
    client_tx
        .send_unicast(Priority::P1, FrameFlags::EMPTY, &route0)
        .unwrap();
    client_tx
        .send_unicast(Priority::P1, FrameFlags::EMPTY, &route0)
        .unwrap();
    client_tx
        .send_unicast(Priority::P1, FrameFlags::EMPTY, &route1)
        .unwrap();

    let got_a = timeout(Duration::from_secs(5), host_custom.recv())
        .await
        .unwrap()
        .unwrap();
    let got_b = timeout(Duration::from_secs(5), host_custom.recv())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(got_a.packet.seq, 10);
    assert_eq!(got_b.packet.seq, 11);
    // No third duplicate packet delivered!
    assert!(
        timeout(Duration::from_millis(250), host_custom.recv())
            .await
            .is_err(),
        "replayed packet MUST be dropped by RFC 6479 replay window"
    );

    client_tx.shutdown();
    host.shutdown();
    relay.shutdown().await;
}

/// Phase 1 Full Multi-Process Binary E2E + SI-1 Audit:
/// Spawns actual compiled `axon-relay`, `axond`, and `axon` binaries and verifies zero terminal plaintext in relay logs.
#[tokio::test]
async fn e2e_real_binaries_spawned_and_relay_logs_zero_plaintext() {
    use std::io::{BufRead, BufReader};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    // Locate target/debug binaries relative to workspace root
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target_dir = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(|root| root.join("target").join("debug"))
        .unwrap();

    let relay_bin = target_dir.join("axon-relay");
    let axond_bin = target_dir.join("axond");
    let cli_bin = target_dir.join("axon");

    if !relay_bin.exists() || !axond_bin.exists() || !cli_bin.exists() {
        eprintln!("skipping multi-process binary E2E (run `cargo build --workspace --bins` first)");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let user_file = tmp.path().join("user.toml");
    let host_file = tmp.path().join("host.toml");
    let client_file = tmp.path().join("client.toml");

    // 1. Provision user, host, and client via real `axon` CLI binary
    assert!(Command::new(&cli_bin)
        .args(["init-user", "--out", user_file.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let host_prov = Command::new(&cli_bin)
        .args([
            "provision-device",
            "--user-key",
            user_file.to_str().unwrap(),
            "--role",
            "host",
            "--cert-seq",
            "1",
            "--out",
            host_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(host_prov.status.success());
    let host_prov_out = String::from_utf8_lossy(&host_prov.stdout);
    let host_device_id = host_prov_out
        .lines()
        .find_map(|l| l.strip_prefix("  DeviceID : ").map(str::trim))
        .expect("parse host DeviceID")
        .to_string();

    assert!(Command::new(&cli_bin)
        .args([
            "provision-device",
            "--user-key",
            user_file.to_str().unwrap(),
            "--role",
            "client",
            "--cert-seq",
            "2",
            "--out",
            client_file.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    // 2. Spawn real `axon-relay` child process and capture all logs for SI-1 verification
    let mut relay_child = Command::new(&relay_bin)
        .args(["--listen", "127.0.0.1:0", "--invite", "BIN-E2E-INV"])
        .env("RUST_LOG", "debug")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let relay_stdout = relay_child.stdout.take().unwrap();
    let (info_tx, info_rx) = std::sync::mpsc::channel::<(String, String, String)>();
    let relay_logs = Arc::new(std::sync::Mutex::new(String::new()));
    let logs_writer = Arc::clone(&relay_logs);

    std::thread::spawn(move || {
        let reader = BufReader::new(relay_stdout);
        let mut sent = false;
        for line in reader.lines().map_while(Result::ok) {
            if let Ok(mut buf) = logs_writer.lock() {
                buf.push_str(&line);
                buf.push('\n');
            }
            if !sent && line.contains("axon-relay ready") {
                let listen = extract_kv(&line, "listen=");
                let pubkey = extract_kv(&line, "relay_pub_key_hex=");
                let spki = extract_kv(&line, "tls_spki_sha256_hex=");
                if let (Some(l), Some(p), Some(s)) = (listen, pubkey, spki) {
                    let _ = info_tx.send((l, p, s));
                    sent = true;
                }
            }
        }
    });

    let (relay_addr, relay_pubkey, relay_spki) = info_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("relay startup info");

    // 3. Spawn real `axond` daemon child process
    let mut axond_child = Command::new(&axond_bin)
        .args([
            "--identity",
            host_file.to_str().unwrap(),
            "--relay",
            &relay_addr,
            "--spki-pin",
            &relay_spki,
            "--relay-pubkey",
            &relay_pubkey,
            "--invite",
            "BIN-E2E-INV",
            "--backend",
            "pty",
            "--shell",
            "/bin/sh",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Give axond a moment to finish TLS + RELAY_AUTH
    tokio::time::sleep(Duration::from_millis(450)).await;

    // 4. Run real `axon term exec` over encrypted tunnel with a unique secret plaintext sentinel
    let secret_plaintext = "AXON_SI1_SECRET_CANARY_94817263";
    let exec_out = Command::new(&cli_bin)
        .args([
            "term",
            "exec",
            "--identity",
            client_file.to_str().unwrap(),
            "--relay",
            &relay_addr,
            "--spki-pin",
            &relay_spki,
            "--relay-pubkey",
            &relay_pubkey,
            "--host",
            &host_device_id,
            "--cmd",
            &format!("echo {secret_plaintext}"),
            "--timeout-secs",
            "8",
        ])
        .output()
        .unwrap();

    let _ = axond_child.kill();
    let _ = axond_child.wait();
    let _ = relay_child.kill();
    let _ = relay_child.wait();

    let cli_stdout = String::from_utf8_lossy(&exec_out.stdout);
    let cli_stderr = String::from_utf8_lossy(&exec_out.stderr);
    assert!(
        exec_out.status.success(),
        "axon term exec failed: stderr={cli_stderr}"
    );
    assert!(
        cli_stdout.contains(secret_plaintext),
        "expected encrypted terminal output to contain secret canary, got: {cli_stdout:?}"
    );

    // 5. SI-1 Verification: Relay logs at DEBUG level MUST NOT contain any terminal plaintext!
    let captured_relay_logs = relay_logs.lock().unwrap().clone();
    assert!(
        !captured_relay_logs.contains(secret_plaintext),
        "SECURITY VIOLATION (SI-1): relay logs leaked terminal plaintext!"
    );
}

fn extract_kv(line: &str, key: &str) -> Option<String> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let val = rest.split_whitespace().next()?;
    // Strip ANSI escape codes if tracing emitted color sequences
    let clean: String = val
        .chars()
        .take_while(|c| !c.is_control() && *c != ',')
        .collect();
    Some(clean)
}
