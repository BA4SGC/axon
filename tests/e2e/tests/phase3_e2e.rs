use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axon_core::{
    AclPolicy, AxonNode, AxonNodeConfig, DeviceIdentity, DeviceRole, InnerFlags, InnerPacket,
    LanTransportConfig, NodeEvent, PathKind, Priority, RelayClientConfig, RelayTlsMode, ServiceId,
    UserIdentity,
};
use axon_crypto::NoiseHandshake;
use axon_relay::{start_relay_server, RelayServerConfig, RunningRelay};
use axon_relay_core::QuotaTemplate;
use axon_svc_remote::{
    AttachMode, BackendPreference, RemoteHostConfig, RemoteHostService, RemoteTerminalClient,
    TermCreateReq, TerminalEvent,
};
use axon_transport::{spawn_lan_transport, LanTransportEvent};
use axon_wire::cbor::encode_cbor;
use axon_wire::{noise_prologue, HandshakeIdentity, LanHandshake, NoisePatternKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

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

fn node_cfg_for_addr(
    relay_addr: SocketAddr,
    relay: &RunningRelay,
    invite: Option<&str>,
    lan: Option<LanTransportConfig>,
) -> AxonNodeConfig {
    let mut r = RelayClientConfig::new(
        relay_addr.to_string(),
        RelayTlsMode::SpkiPins {
            server_name: "localhost".to_string(),
            spki_sha256_pins: vec![relay.spki_sha256],
        },
    );
    r.expected_relay_pub_key = Some(relay.relay_pub_key);
    r.invite_code = invite.map(str::to_string);
    let mut cfg = AxonNodeConfig::new(r);
    cfg.lan = lan;
    cfg
}

async fn read_until_token(
    events: &mut tokio::sync::mpsc::Receiver<TerminalEvent>,
    token: &str,
    max_wait: Duration,
) -> String {
    let deadline = tokio::time::Instant::now() + max_wait;
    let mut acc = String::new();
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match timeout(rem, events.recv()).await {
            Ok(Some(TerminalEvent::Output { data, .. })) => {
                acc.push_str(&String::from_utf8_lossy(&data));
                if acc.contains(token) {
                    return acc;
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    acc
}

fn total_relay_forwarded(relay: &RunningRelay) -> u64 {
    relay.metrics().frames_forwarded.iter().sum()
}

#[tokio::test]
async fn e2e_lan_direct_hot_upgrade_zero_relay_traffic_and_fallback_keeps_terminal_alive() {
    let relay = spawn_test_relay(&[("INV-P3-LAN", 5)]).await;
    let user = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        user.provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let client_dev = Arc::new(
        user.provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );

    let host_lan = LanTransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        enable_mdns: false,
        ..Default::default()
    };
    let client_lan = LanTransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        enable_mdns: false,
        ..Default::default()
    };

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(user.user_id()),
        node_cfg_for_addr(relay.addr, &relay, Some("INV-P3-LAN"), Some(host_lan)),
    )
    .unwrap();
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let host_svc = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            default_shell: Some("/bin/sh".to_string()),
            ..Default::default()
        },
    );

    let client_node = AxonNode::start(
        Arc::clone(&client_dev),
        AclPolicy::new_default_deny(user.user_id()),
        node_cfg_for_addr(relay.addr, &relay, None, Some(client_lan)),
    )
    .unwrap();
    client_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let client_term = RemoteTerminalClient::new(client_node.clone());

    let mut attached = client_term
        .create_and_attach(
            host_dev.device_id(),
            TermCreateReq {
                name: Some("hybrid-term".to_string()),
                cols: 100,
                rows: 30,
                cwd: None,
                shell: Some("/bin/sh".to_string()),
                attach_mode: AttachMode::Control.as_u8(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        client_node.active_path(host_dev.device_id()).kind,
        PathKind::CloudRelay
    );

    attached
        .write_input(
            b"export AXON_STATE=STAY_ALIVE_P3; printf 'PHASE_RELAY_%s\\n' \"$AXON_STATE\"\n",
        )
        .await
        .unwrap();
    let out1 = read_until_token(
        &mut attached.events,
        "PHASE_RELAY_STAY_ALIVE_P3",
        Duration::from_secs(5),
    )
    .await;
    assert!(out1.contains("PHASE_RELAY_STAY_ALIVE_P3"));

    let host_lan_addr = host_node.lan_local_addr().expect("host LAN addr");
    client_node.add_static_lan_peer(host_dev.device_id(), host_lan_addr);

    let upgraded = client_node
        .wait_path_kind(
            host_dev.device_id(),
            PathKind::LanDirect,
            Duration::from_secs(5),
        )
        .await
        .expect("client upgrades to LAN Direct");
    assert_eq!(upgraded.kind, PathKind::LanDirect);
    assert_eq!(upgraded.lan_addr, Some(host_lan_addr));

    let host_upgraded = host_node
        .wait_path_kind(
            client_dev.device_id(),
            PathKind::LanDirect,
            Duration::from_secs(5),
        )
        .await
        .expect("host upgrades to LAN Direct");
    assert_eq!(host_upgraded.kind, PathKind::LanDirect);

    tokio::time::sleep(Duration::from_millis(100)).await;
    let relay_count_before_lan_traffic = total_relay_forwarded(&relay);

    for idx in 1..=3 {
        let marker = format!("LAN_DIRECT_RUN_{idx}_STAY_ALIVE_P3");
        let cmd = format!("printf 'LAN_DIRECT_RUN_{idx}_%s\\n' \"$AXON_STATE\"\n");
        attached.write_input(cmd.as_bytes()).await.unwrap();
        let out = read_until_token(&mut attached.events, &marker, Duration::from_secs(5)).await;
        assert!(out.contains(&marker), "expected {marker}, got {out:?}");
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    let relay_count_after_lan_traffic = total_relay_forwarded(&relay);
    assert_eq!(
        relay_count_after_lan_traffic, relay_count_before_lan_traffic,
        "LAN Direct traffic must NOT traverse the cloud relay"
    );

    client_node.close_lan_connection_for_peer(host_dev.device_id());
    let demoted = client_node
        .wait_path_kind(
            host_dev.device_id(),
            PathKind::CloudRelay,
            Duration::from_secs(5),
        )
        .await
        .expect("client falls back to Cloud Relay");
    assert_eq!(demoted.kind, PathKind::CloudRelay);

    let host_demoted = host_node
        .wait_path_kind(
            client_dev.device_id(),
            PathKind::CloudRelay,
            Duration::from_secs(5),
        )
        .await
        .expect("host falls back to Cloud Relay");
    assert_eq!(host_demoted.kind, PathKind::CloudRelay);

    attached
        .write_input(b"printf 'FALLBACK_RELAY_%s\\n' \"$AXON_STATE\"\n")
        .await
        .unwrap();
    let out_back = read_until_token(
        &mut attached.events,
        "FALLBACK_RELAY_STAY_ALIVE_P3",
        Duration::from_secs(5),
    )
    .await;
    assert!(
        out_back.contains("FALLBACK_RELAY_STAY_ALIVE_P3"),
        "active terminal session must survive LAN->Relay fallback, got {out_back:?}"
    );
    assert!(total_relay_forwarded(&relay) > relay_count_after_lan_traffic);

    let _ = attached.detach().await;
    host_svc.shutdown_sessions();
    client_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_mdns_real_lan_discovery_and_direct_upgrade() {
    let relay = spawn_test_relay(&[("INV-P3-MDNS", 5)]).await;
    let user = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        user.provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let client_dev = Arc::new(
        user.provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );

    let host_lan = LanTransportConfig {
        listen_addr: "0.0.0.0:0".parse().unwrap(),
        enable_mdns: true,
        ..Default::default()
    };
    let client_lan = LanTransportConfig {
        listen_addr: "0.0.0.0:0".parse().unwrap(),
        enable_mdns: true,
        ..Default::default()
    };

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(user.user_id()),
        node_cfg_for_addr(relay.addr, &relay, Some("INV-P3-MDNS"), Some(host_lan)),
    )
    .unwrap();
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let client_node = AxonNode::start(
        Arc::clone(&client_dev),
        AclPolicy::new_default_deny(user.user_id()),
        node_cfg_for_addr(relay.addr, &relay, None, Some(client_lan)),
    )
    .unwrap();
    client_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    match client_node
        .wait_path_kind(
            host_dev.device_id(),
            PathKind::LanDirect,
            Duration::from_secs(6),
        )
        .await
    {
        Ok(path) => {
            assert_eq!(path.kind, PathKind::LanDirect);
            let rtt = client_node
                .ping_peer_rtt(host_dev.device_id(), Priority::P0, Duration::from_secs(3))
                .await
                .unwrap();
            assert!(rtt < Duration::from_secs(2));
        }
        Err(_) => {
            assert!(
                client_node.discovered_lan_peers().is_empty(),
                "mDNS peer was discovered but failed to upgrade to LAN Direct"
            );
        }
    }

    client_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_lan_spoofed_device_id_impersonation_rejected_and_blacklisted() {
    let relay = spawn_test_relay(&[("INV-P3-SPOOF", 5)]).await;
    let alice = UserIdentity::generate().unwrap();
    let real_host_dev = Arc::new(
        alice
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let client_dev = Arc::new(
        alice
            .provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );

    let mallory = UserIdentity::generate().unwrap();
    let mallory_dev = Arc::new(
        mallory
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );

    let host_node = AxonNode::start(
        Arc::clone(&real_host_dev),
        AclPolicy::new_default_deny(alice.user_id()),
        node_cfg_for_addr(relay.addr, &relay, Some("INV-P3-SPOOF"), None),
    )
    .unwrap();
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let host_svc = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            default_shell: Some("/bin/sh".to_string()),
            ..Default::default()
        },
    );

    let spoof_cfg = LanTransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        enable_mdns: false,
        ..Default::default()
    };
    let (evil_lan, mut evil_rx) = spawn_lan_transport(
        real_host_dev.device_id(),
        "0000000000000000".to_string(),
        spoof_cfg,
    )
    .unwrap();
    let evil_addr = evil_lan.local_addr().unwrap();

    let spoofed_id = real_host_dev.device_id();
    let evil_lan_clone = evil_lan.clone();
    let mallory_dev_clone = Arc::clone(&mallory_dev);
    let evil_task = tokio::spawn(async move {
        while let Some(ev) = evil_rx.recv().await {
            if let LanTransportEvent::HandshakeFrame {
                conn_id, handshake, ..
            } = ev
            {
                if handshake.step == 1 {
                    let prologue = noise_prologue(
                        handshake.session_epoch,
                        handshake.sender_device_id,
                        spoofed_id,
                    );
                    let mut hs =
                        NoiseHandshake::new_xx_responder(&mallory_dev_clone.keys.dh, &prologue)
                            .unwrap();
                    let _ = hs.read_message(&handshake.message).unwrap();
                    let evil_ident = HandshakeIdentity {
                        user_pub_key: mallory_dev_clone.user_pub_key,
                        device_cert: mallory_dev_clone.cert.clone(),
                    };
                    let msg2 = hs
                        .write_message(&encode_cbor(&evil_ident).unwrap())
                        .unwrap();
                    let reply = LanHandshake {
                        session_epoch: handshake.session_epoch,
                        sender_device_id: spoofed_id,
                        pattern: NoisePatternKind::Xx,
                        step: 2,
                        message: msg2,
                    };
                    let _ = evil_lan_clone.send_handshake(conn_id, &reply);
                }
            }
        }
    });

    let client_lan = LanTransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        enable_mdns: false,
        ..Default::default()
    };
    let client_node = AxonNode::start(
        Arc::clone(&client_dev),
        AclPolicy::new_default_deny(alice.user_id()),
        node_cfg_for_addr(relay.addr, &relay, None, Some(client_lan)),
    )
    .unwrap();
    client_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let mut client_events = client_node.subscribe_events();

    client_node.add_static_lan_peer(real_host_dev.device_id(), evil_addr);

    let rejected = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(NodeEvent::LanAuthRejected { peer, addr, .. }) = client_events.recv().await {
                if peer == real_host_dev.device_id() && addr == evil_addr {
                    return true;
                }
            }
        }
    })
    .await
    .expect("spoofed LAN node must trigger LanAuthRejected");
    assert!(rejected);

    assert!(client_node.is_lan_addr_blacklisted(evil_addr));
    assert_eq!(
        client_node.active_path(real_host_dev.device_id()).kind,
        PathKind::CloudRelay
    );

    let term = RemoteTerminalClient::new(client_node.clone());
    let sessions = term.list_sessions(real_host_dev.device_id()).await.unwrap();
    assert!(sessions.is_empty());

    evil_lan.shutdown();
    evil_task.abort();
    host_svc.shutdown_sessions();
    client_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_relay_only_mode_blocks_lan_and_forces_relay() {
    let relay = spawn_test_relay(&[("INV-P3-RO", 5)]).await;
    let user = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        user.provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let client_dev = Arc::new(
        user.provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(user.user_id()),
        node_cfg_for_addr(
            relay.addr,
            &relay,
            Some("INV-P3-RO"),
            Some(LanTransportConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                enable_mdns: false,
                ..Default::default()
            }),
        ),
    )
    .unwrap();
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let client_node = AxonNode::start(
        Arc::clone(&client_dev),
        AclPolicy::new_default_deny(user.user_id()),
        node_cfg_for_addr(
            relay.addr,
            &relay,
            None,
            Some(LanTransportConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                enable_mdns: false,
                ..Default::default()
            }),
        ),
    )
    .unwrap();
    client_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    client_node.add_static_lan_peer(host_dev.device_id(), host_node.lan_local_addr().unwrap());
    client_node
        .wait_path_kind(
            host_dev.device_id(),
            PathKind::LanDirect,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    client_node.set_relay_only(true);
    assert!(client_node.is_relay_only());
    assert_eq!(
        client_node.active_path(host_dev.device_id()).kind,
        PathKind::CloudRelay
    );

    client_node.trigger_lan_probe(host_dev.device_id());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        client_node.active_path(host_dev.device_id()).kind,
        PathKind::CloudRelay
    );

    client_node.set_relay_only(false);
    client_node
        .wait_path_kind(
            host_dev.device_id(),
            PathKind::LanDirect,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    client_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

async fn spawn_3mbps_throttled_proxy(
    upstream: SocketAddr,
    bytes_per_sec: f64,
    one_way_delay: Duration,
) -> (SocketAddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);

    tokio::spawn(async move {
        while !stop_loop.load(Ordering::Acquire) {
            let Ok(Ok((inbound, _))) = timeout(Duration::from_millis(100), listener.accept()).await
            else {
                continue;
            };
            let _ = inbound.set_nodelay(true);
            let Ok(outbound) = TcpStream::connect(upstream).await else {
                continue;
            };
            let _ = outbound.set_nodelay(true);

            let (mut in_r, mut in_w) = inbound.into_split();
            let (mut out_r, mut out_w) = outbound.into_split();

            tokio::spawn(async move {
                throttle_copy(&mut in_r, &mut out_w, bytes_per_sec, one_way_delay).await;
            });
            tokio::spawn(async move {
                throttle_copy(&mut out_r, &mut in_w, bytes_per_sec, one_way_delay).await;
            });
        }
    });

    (local, stop)
}

async fn throttle_copy<R, W>(
    reader: &mut R,
    writer: &mut W,
    bytes_per_sec: f64,
    one_way_delay: Duration,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = [0u8; 4096];
    let mut next_allowed = tokio::time::Instant::now();
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let now = tokio::time::Instant::now();
        if next_allowed > now {
            tokio::time::sleep_until(next_allowed).await;
        }
        if !one_way_delay.is_zero() {
            tokio::time::sleep(one_way_delay).await;
        }
        if writer.write_all(&buf[..n]).await.is_err() {
            break;
        }
        let dur = Duration::from_secs_f64(n as f64 / bytes_per_sec);
        next_allowed = tokio::time::Instant::now().max(next_allowed) + dur;
    }
}

#[tokio::test]
async fn e2e_3mbps_qos_p1_terminal_latency_under_saturated_p3_bulk_load() {
    let relay = spawn_test_relay(&[("INV-P3-QOS", 5)]).await;
    let (proxy_addr, proxy_stop) =
        spawn_3mbps_throttled_proxy(relay.addr, 375_000.0, Duration::from_millis(5)).await;

    let user = UserIdentity::generate().unwrap();
    let host_dev: Arc<DeviceIdentity> = Arc::new(
        user.provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let client_dev: Arc<DeviceIdentity> = Arc::new(
        user.provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(user.user_id()),
        node_cfg_for_addr(proxy_addr, &relay, Some("INV-P3-QOS"), None),
    )
    .unwrap();
    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let mut host_bulk_rx = host_node.register_service(ServiceId::CustomExtension(0xF1));

    let client_node = AxonNode::start(
        Arc::clone(&client_dev),
        AclPolicy::new_default_deny(user.user_id()),
        node_cfg_for_addr(proxy_addr, &relay, None, None),
    )
    .unwrap();
    client_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    client_node
        .ensure_session(host_dev.device_id(), Duration::from_secs(5))
        .await
        .unwrap();

    let bulk_received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let bulk_rx_counter = Arc::clone(&bulk_received);
    let sink_task = tokio::spawn(async move {
        while let Some(_pkt) = host_bulk_rx.recv().await {
            bulk_rx_counter.fetch_add(1, Ordering::Relaxed);
        }
    });

    let stop_bulk = Arc::new(AtomicBool::new(false));
    let stop_bulk_bg = Arc::clone(&stop_bulk);
    let bulk_node = client_node.clone();
    let host_id = host_dev.device_id();
    let bulk_sender = tokio::spawn(async move {
        let payload = vec![0x5Au8; 12_288];
        let mut seq = 1u64;
        while !stop_bulk_bg.load(Ordering::Acquire) {
            let pkt = InnerPacket {
                service_id: ServiceId::CustomExtension(0xF1),
                msg_type: 0x0001,
                flags: InnerFlags::EMPTY,
                seq,
                body: payload.clone(),
            };
            seq += 1;
            let _ = bulk_node.send_inner_existing_session(host_id, Priority::P3, &pkt);
            tokio::time::sleep(Duration::from_millis(8)).await;
        }
    });

    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut rtts_ms = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let rtt = client_node
            .ping_peer_rtt(host_id, Priority::P1, Duration::from_secs(3))
            .await
            .expect("P1 interactive probe must succeed under saturated P3 load");
        let elapsed_ms = t0.elapsed().as_millis().max(rtt.as_millis()) as u64;
        rtts_ms.push(elapsed_ms);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    stop_bulk.store(true, Ordering::Release);
    let _ = bulk_sender.await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    rtts_ms.sort_unstable();
    let median_ms = rtts_ms[rtts_ms.len() / 2];
    let p95_ms = rtts_ms[(rtts_ms.len() * 95) / 100];
    let p3_forwarded = relay.metrics().frames_forwarded[Priority::P3.index()];
    let p3_decrypted = bulk_received.load(Ordering::Relaxed);

    assert!(
        p3_forwarded >= 10 && p3_decrypted >= 10,
        "expected sustained P3 bulk load, got forwarded={p3_forwarded} decrypted={p3_decrypted}"
    );
    eprintln!(
        "[3Mbps QoS] P1 median={}ms p95={}ms max={}ms | P3 forwarded={} decrypted={}",
        median_ms,
        p95_ms,
        rtts_ms[rtts_ms.len() - 1],
        p3_forwarded,
        p3_decrypted
    );
    assert!(
        median_ms <= 200,
        "P1 median RTT under saturated 3Mbps P3 load too high: median={median_ms}ms p95={p95_ms}ms samples={rtts_ms:?}"
    );

    sink_task.abort();
    proxy_stop.store(true, Ordering::Release);
    client_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_mdns_untrusted_stranger_never_auto_probed() {
    let relay = spawn_test_relay(&[("INV-P3-STR", 5)]).await;
    let alice = UserIdentity::generate().unwrap();
    let stranger = UserIdentity::generate().unwrap();
    let alice_dev = Arc::new(
        alice
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );
    let stranger_dev = Arc::new(
        stranger
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );

    let stranger_node = AxonNode::start(
        Arc::clone(&stranger_dev),
        AclPolicy::new_default_deny(stranger.user_id()),
        node_cfg_for_addr(
            relay.addr,
            &relay,
            Some("INV-P3-STR"),
            Some(LanTransportConfig {
                listen_addr: "0.0.0.0:0".parse().unwrap(),
                enable_mdns: true,
                ..Default::default()
            }),
        ),
    )
    .unwrap();
    stranger_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let alice_node = AxonNode::start(
        Arc::clone(&alice_dev),
        AclPolicy::new_default_deny(alice.user_id()),
        node_cfg_for_addr(
            relay.addr,
            &relay,
            Some("INV-P3-STR"),
            Some(LanTransportConfig {
                listen_addr: "0.0.0.0:0".parse().unwrap(),
                enable_mdns: true,
                ..Default::default()
            }),
        ),
    )
    .unwrap();
    alice_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        alice_node.active_path(stranger_dev.device_id()).kind,
        PathKind::CloudRelay
    );
    assert_eq!(
        stranger_node.active_path(alice_dev.device_id()).kind,
        PathKind::CloudRelay
    );

    alice_node.shutdown();
    stranger_node.shutdown();
    relay.shutdown().await;
}
