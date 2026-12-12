use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axon_core::{
    AclPolicy, AxonNode, AxonNodeConfig, DeviceRole, RelayClientConfig, RelayTlsMode, UserIdentity,
};
use axon_relay::{start_relay_server, RelayServerConfig, RunningRelay};
use axon_relay_core::QuotaTemplate;
use axon_svc_im::{ImEvent, ImService};
use axon_svc_remote::{
    inner_err, AgentBackend, AgentClientEvent, AgentEventKind, AgentHostConfig, AgentHostService,
    AgentTaskSubmitReq, AttachMode, BackendPreference, ModeChangeAction, OpenCodeAcpBackend,
    RemoteAgentClient, RemoteError, RemoteHostConfig, RemoteHostService, RemoteTerminalClient,
    ScriptedAgentBackend, TaskId, TermCreateReq,
};
use tokio::time::timeout;
use uuid::Uuid;

async fn spawn_test_relay(
    invites: &[(&str, u32)],
    db_path: Option<std::path::PathBuf>,
) -> RunningRelay {
    let cfg = RelayServerConfig {
        invites: invites
            .iter()
            .map(|(c, u)| ((*c).to_string(), *u, QuotaTemplate::default()))
            .collect(),
        persistence_db_path: db_path,
        ..Default::default()
    };
    start_relay_server(cfg).await.expect("start test relay")
}

fn node_cfg_for_relay(
    relay: &RunningRelay,
    invite: Option<&str>,
    storage_path: Option<std::path::PathBuf>,
) -> AxonNodeConfig {
    let mut r = RelayClientConfig::new(
        relay.addr.to_string(),
        RelayTlsMode::SpkiPins {
            server_name: "localhost".to_string(),
            spki_sha256_pins: vec![relay.spki_sha256],
        },
    );
    r.expected_relay_pub_key = Some(relay.relay_pub_key);
    r.invite_code = invite.map(str::to_string);
    let mut cfg = AxonNodeConfig::new(r);
    cfg.storage_path = storage_path;
    cfg
}

#[tokio::test]
async fn e2e_offline_dm_otpk_encrypted_sqlite_and_relay_mailbox_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let relay_db = tmp.path().join("relay.db");
    let bob_db = tmp.path().join("bob.db");
    let relay = spawn_test_relay(&[("INV-P2", 5)], Some(relay_db.clone())).await;

    let alice_user = UserIdentity::generate().unwrap();
    let bob_user = UserIdentity::generate().unwrap();
    let alice_dev = Arc::new(
        alice_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );
    let bob_dev = Arc::new(
        bob_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );

    let alice_node = AxonNode::start(
        Arc::clone(&alice_dev),
        AclPolicy::new_default_deny(alice_user.user_id()),
        node_cfg_for_relay(&relay, Some("INV-P2"), None),
    )
    .unwrap();
    alice_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let alice_im = ImService::start(alice_node.clone()).unwrap();

    let bob_node_init = AxonNode::start(
        Arc::clone(&bob_dev),
        AclPolicy::new_default_deny(bob_user.user_id()),
        node_cfg_for_relay(&relay, Some("INV-P2"), Some(bob_db.clone())),
    )
    .unwrap();
    bob_node_init
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let bob_prekeys = bob_node_init.local_prekey_bundle().unwrap();
    let bob_im_init = ImService::start(bob_node_init.clone()).unwrap();

    assert_eq!(
        alice_im.safety_code_with(&bob_user.public_key_bytes()),
        bob_im_init.safety_code_with(&alice_user.public_key_bytes())
    );

    alice_im
        .add_friend_contact(
            bob_user.public_key_bytes(),
            bob_dev.cert.clone(),
            "Bob".to_string(),
            Some(bob_prekeys.clone()),
        )
        .unwrap();
    bob_im_init
        .add_friend_contact(
            alice_user.public_key_bytes(),
            alice_dev.cert.clone(),
            "Alice".to_string(),
            None,
        )
        .unwrap();

    let initial_otpks = bob_node_init.remaining_otpk_count();
    bob_node_init.shutdown();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let secret1 = "OFFLINE_DM_CANARY_ONE_991122";
    let secret2 = "OFFLINE_DM_CANARY_TWO_883344";
    alice_im
        .send_direct_text(bob_user.user_id(), secret1.to_string(), None)
        .unwrap();
    alice_im
        .send_direct_text(bob_user.user_id(), secret2.to_string(), None)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(relay.metrics().mailbox_stored, 2);
    let raw_relay_db = std::fs::read(&relay_db).unwrap();
    assert!(!raw_relay_db
        .windows(secret1.len())
        .any(|w| w == secret1.as_bytes()));
    assert!(!raw_relay_db
        .windows(secret2.len())
        .any(|w| w == secret2.as_bytes()));

    let mut bob_cfg2 = node_cfg_for_relay(&relay, None, Some(bob_db.clone()));
    bob_cfg2.auto_pull_mailbox = true;
    bob_cfg2.auto_ack_mailbox = true;
    let bob_node2 = AxonNode::start(
        Arc::clone(&bob_dev),
        AclPolicy::new_default_deny(bob_user.user_id()),
        bob_cfg2,
    )
    .unwrap();
    let bob_im2 = ImService::start(bob_node2.clone()).unwrap();
    let mut bob_events = bob_im2.subscribe();
    bob_node2
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let mut received_texts = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while received_texts.len() < 2 && tokio::time::Instant::now() < deadline {
        if let Ok(Ok(ImEvent::MessageReceived { message, .. })) =
            timeout(Duration::from_millis(500), bob_events.recv()).await
        {
            received_texts.push(message.text);
        }
    }
    assert_eq!(
        received_texts,
        vec![secret1.to_string(), secret2.to_string()]
    );
    assert_eq!(bob_node2.remaining_otpk_count(), initial_otpks - 2);

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(relay.metrics().mailbox_acked, 2);

    let stored_msgs = bob_im2.list_messages(None, 20).unwrap();
    assert!(stored_msgs.iter().any(|m| m.text == secret1));
    assert!(stored_msgs.iter().any(|m| m.text == secret2));

    bob_node2.shutdown();
    alice_node.shutdown();

    let raw_bob_db = std::fs::read(&bob_db).unwrap();
    assert!(!raw_bob_db
        .windows(secret1.len())
        .any(|w| w == secret1.as_bytes()));
    assert!(!raw_bob_db
        .windows(secret2.len())
        .any(|w| w == secret2.as_bytes()));

    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_mailbox_redelivery_before_ack_is_deduplicated_by_msg_id() {
    let relay = spawn_test_relay(&[("INV-DEDUP", 5)], None).await;
    let alice_user = UserIdentity::generate().unwrap();
    let bob_user = UserIdentity::generate().unwrap();
    let alice_dev = Arc::new(
        alice_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );
    let bob_dev = Arc::new(
        bob_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );

    let alice_node = AxonNode::start(
        Arc::clone(&alice_dev),
        AclPolicy::new_default_deny(alice_user.user_id()),
        node_cfg_for_relay(&relay, Some("INV-DEDUP"), None),
    )
    .unwrap();
    alice_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let alice_im = ImService::start(alice_node.clone()).unwrap();
    alice_im
        .add_friend_contact(
            bob_user.public_key_bytes(),
            bob_dev.cert.clone(),
            "Bob".to_string(),
            None,
        )
        .unwrap();

    let msg_id = alice_im
        .send_direct_text(bob_user.user_id(), "ONCE_ONLY_MESSAGE".to_string(), None)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(relay.metrics().mailbox_stored, 1);

    let mut bob_cfg = node_cfg_for_relay(&relay, Some("INV-DEDUP"), None);
    bob_cfg.auto_pull_mailbox = false;
    bob_cfg.auto_ack_mailbox = false;
    let bob_node = AxonNode::start(
        Arc::clone(&bob_dev),
        AclPolicy::new_default_deny(bob_user.user_id()),
        bob_cfg,
    )
    .unwrap();
    let bob_im = ImService::start(bob_node.clone()).unwrap();
    bob_im
        .add_friend_contact(
            alice_user.public_key_bytes(),
            alice_dev.cert.clone(),
            "Alice".to_string(),
            None,
        )
        .unwrap();
    let mut bob_ev = bob_im.subscribe();
    bob_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let pull1 = bob_node
        .pull_mailbox_once(10, None, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(pull1.delivered_count, 1);
    assert_eq!(pull1.remaining_count, 1);

    let first = timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(ImEvent::MessageReceived { message, .. }) = bob_ev.recv().await {
                return message;
            }
        }
    })
    .await
    .expect("first delivery");
    assert_eq!(first.msg_id, msg_id);

    let pull2 = bob_node
        .pull_mailbox_once(10, None, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(pull2.delivered_count, 1);
    assert_eq!(pull2.remaining_count, 1);

    assert!(
        timeout(Duration::from_millis(300), async {
            loop {
                if let Ok(ImEvent::MessageReceived { .. }) = bob_ev.recv().await {
                    return;
                }
            }
        })
        .await
        .is_err(),
        "duplicate redelivery before ACK must be suppressed by SQLite msg_id dedup"
    );

    let ack = bob_node
        .ack_mailbox(vec![msg_id], Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(ack.deleted_count, 1);
    assert_eq!(ack.remaining_count, 0);

    bob_node.shutdown();
    alice_node.shutdown();
    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_pairwise_group_chat_offline_member_and_removal_isolation() {
    let relay = spawn_test_relay(&[("INV-GRP", 5)], None).await;

    let alice_user = UserIdentity::generate().unwrap();
    let bob_user = UserIdentity::generate().unwrap();
    let charlie_user = UserIdentity::generate().unwrap();

    let alice_dev = Arc::new(
        alice_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );
    let bob_dev = Arc::new(
        bob_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );
    let charlie_dev = Arc::new(
        charlie_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );

    let alice_node = AxonNode::start(
        Arc::clone(&alice_dev),
        AclPolicy::new_default_deny(alice_user.user_id()),
        node_cfg_for_relay(&relay, Some("INV-GRP"), None),
    )
    .unwrap();
    let bob_node = AxonNode::start(
        Arc::clone(&bob_dev),
        AclPolicy::new_default_deny(bob_user.user_id()),
        node_cfg_for_relay(&relay, Some("INV-GRP"), None),
    )
    .unwrap();
    alice_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    bob_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let alice_im = ImService::start(alice_node.clone()).unwrap();
    let bob_im = ImService::start(bob_node.clone()).unwrap();
    let mut bob_ev = bob_im.subscribe();

    alice_im
        .add_friend_contact(
            bob_user.public_key_bytes(),
            bob_dev.cert.clone(),
            "Bob".to_string(),
            None,
        )
        .unwrap();
    alice_im
        .add_friend_contact(
            charlie_user.public_key_bytes(),
            charlie_dev.cert.clone(),
            "Charlie".to_string(),
            None,
        )
        .unwrap();
    bob_im
        .add_friend_contact(
            alice_user.public_key_bytes(),
            alice_dev.cert.clone(),
            "Alice".to_string(),
            None,
        )
        .unwrap();

    let group = alice_im
        .create_group(
            "Lab".to_string(),
            vec![bob_user.user_id(), charlie_user.user_id()],
        )
        .unwrap();
    let gid = group.group_id().unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    alice_im
        .send_group_text(gid, "GROUP_HELLO_1".to_string(), None)
        .unwrap();

    let bob_got1 = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(ImEvent::MessageReceived { message, .. }) = bob_ev.recv().await {
                if message.text == "GROUP_HELLO_1" {
                    return message;
                }
            }
        }
    })
    .await
    .expect("bob receives group hello");
    assert_eq!(bob_got1.group_id, Some(gid));

    let charlie_node = AxonNode::start(
        Arc::clone(&charlie_dev),
        AclPolicy::new_default_deny(charlie_user.user_id()),
        node_cfg_for_relay(&relay, Some("INV-GRP"), None),
    )
    .unwrap();
    let charlie_im = ImService::start(charlie_node.clone()).unwrap();
    charlie_im
        .add_friend_contact(
            alice_user.public_key_bytes(),
            alice_dev.cert.clone(),
            "Alice".to_string(),
            None,
        )
        .unwrap();
    let mut charlie_ev = charlie_im.subscribe();
    charlie_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let charlie_got1 = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(ImEvent::MessageReceived { message, .. }) = charlie_ev.recv().await {
                if message.text == "GROUP_HELLO_1" {
                    return message;
                }
            }
        }
    })
    .await
    .expect("offline charlie catches up group message on reconnect");
    assert_eq!(charlie_got1.group_id, Some(gid));

    alice_im
        .remove_group_member(gid, charlie_user.user_id())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    alice_im
        .send_group_text(gid, "AFTER_REMOVAL_SECRET".to_string(), None)
        .unwrap();

    let bob_got2 = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(ImEvent::MessageReceived { message, .. }) = bob_ev.recv().await {
                if message.text == "AFTER_REMOVAL_SECRET" {
                    return message;
                }
            }
        }
    })
    .await
    .expect("bob still receives post-removal group msg");
    assert_eq!(bob_got2.group_id, Some(gid));

    assert!(
        timeout(Duration::from_millis(350), async {
            loop {
                if let Ok(ImEvent::MessageReceived { message, .. }) = charlie_ev.recv().await {
                    if message.text == "AFTER_REMOVAL_SECRET" {
                        return;
                    }
                }
            }
        })
        .await
        .is_err(),
        "removed member Charlie must NEVER receive post-removal group messages"
    );

    charlie_node.shutdown();
    bob_node.shutdown();
    alice_node.shutdown();
    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_friend_denied_agent_control_and_fail_closed_prompt_approval() {
    let relay = spawn_test_relay(&[("INV-AGT", 5)], None).await;
    let owner_user = UserIdentity::generate().unwrap();
    let friend_user = UserIdentity::generate().unwrap();

    let host_dev = Arc::new(
        owner_user
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let owner_dev = Arc::new(
        owner_user
            .provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );
    let friend_dev = Arc::new(
        friend_user
            .provision_device(DeviceRole::Client, 86_400, 1)
            .unwrap(),
    );

    let mut host_acl = AclPolicy::new_default_deny(owner_user.user_id());
    host_acl.add_friend(friend_user.user_id());

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        host_acl,
        node_cfg_for_relay(&relay, Some("INV-AGT"), None),
    )
    .unwrap();
    let allowed_ws = tempfile::tempdir().unwrap();
    let mut backends: HashMap<String, Arc<dyn AgentBackend>> = HashMap::new();
    backends.insert(
        "scripted".to_string(),
        Arc::new(ScriptedAgentBackend::new("scripted", 2, true, false)),
    );
    let _agent_host = AgentHostService::start_with_backends(
        host_node.clone(),
        AgentHostConfig {
            allowed_workspaces: vec![allowed_ws.path().to_path_buf()],
            default_prompt_timeout_sec: 2,
            default_model: None,
        },
        None,
        backends,
    );

    let owner_node = AxonNode::start(
        Arc::clone(&owner_dev),
        AclPolicy::new_default_deny(owner_user.user_id()),
        node_cfg_for_relay(&relay, None, None),
    )
    .unwrap();
    let friend_node = AxonNode::start(
        Arc::clone(&friend_dev),
        AclPolicy::new_default_deny(friend_user.user_id()),
        node_cfg_for_relay(&relay, Some("INV-AGT"), None),
    )
    .unwrap();

    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    owner_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    friend_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let friend_client = RemoteAgentClient::new(friend_node.clone());
    let friend_err = friend_client
        .list_agents(host_dev.device_id())
        .await
        .expect_err("friend must be denied agent:list");
    assert!(matches!(
        friend_err,
        RemoteError::RemoteRejected {
            code: inner_err::ERR_PERMISSION_DENIED,
            ..
        }
    ));

    let owner_client = RemoteAgentClient::new(owner_node.clone());
    let mut owner_ev = owner_client.subscribe();
    let agents = owner_client
        .list_agents(host_dev.device_id())
        .await
        .unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].agent_id, "scripted");

    let denied_ws_err = owner_client
        .submit_task(
            host_dev.device_id(),
            AgentTaskSubmitReq {
                task_id: TaskId::from_bytes(*Uuid::now_v7().as_bytes()),
                agent_id: "scripted".to_string(),
                prompt: "bad workspace".to_string(),
                workspace: Some("/etc".to_string()),
                session_id: None,
                model: None,
            },
        )
        .await
        .expect_err("disallowed workspace must be rejected");
    assert!(matches!(
        denied_ws_err,
        RemoteError::RemoteRejected {
            code: inner_err::ERR_WORKSPACE_DENIED,
            ..
        }
    ));

    let t1 = TaskId::from_bytes(*Uuid::now_v7().as_bytes());
    owner_client
        .submit_task(
            host_dev.device_id(),
            AgentTaskSubmitReq {
                task_id: t1,
                agent_id: "scripted".to_string(),
                prompt: "run approved build".to_string(),
                workspace: Some(allowed_ws.path().to_string_lossy().into_owned()),
                session_id: None,
                model: None,
            },
        )
        .await
        .unwrap();

    let ask1 = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(AgentClientEvent::PromptAsk(a)) = owner_ev.recv().await {
                if a.task_id == t1 {
                    return a;
                }
            }
        }
    })
    .await
    .expect("owner receives PromptAsk");

    let friend_approve_err = friend_client
        .reply_prompt(
            host_dev.device_id(),
            ask1.ask_id,
            t1,
            "allow_once".to_string(),
            None,
        )
        .await
        .expect_err("friend must NEVER approve host agent prompts");
    assert!(matches!(
        friend_approve_err,
        RemoteError::RemoteRejected {
            code: inner_err::ERR_PERMISSION_DENIED,
            ..
        }
    ));

    let reply_resp = owner_client
        .reply_prompt(
            host_dev.device_id(),
            ask1.ask_id,
            t1,
            "allow_once".to_string(),
            None,
        )
        .await
        .unwrap();
    assert!(reply_resp.applied);

    let completed = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(AgentClientEvent::StreamEvent(ev)) = owner_ev.recv().await {
                if ev.task_id == t1 && ev.kind == AgentEventKind::Completed.as_u8() {
                    return ev;
                }
            }
        }
    })
    .await
    .expect("approved task completes");
    assert!(completed.text.contains("run approved build"));

    let t2 = TaskId::from_bytes(*Uuid::now_v7().as_bytes());
    owner_client
        .submit_task(
            host_dev.device_id(),
            AgentTaskSubmitReq {
                task_id: t2,
                agent_id: "scripted".to_string(),
                prompt: "unanswered risky command".to_string(),
                workspace: Some(allowed_ws.path().to_string_lossy().into_owned()),
                session_id: None,
                model: None,
            },
        )
        .await
        .unwrap();

    let failed = timeout(Duration::from_secs(6), async {
        loop {
            if let Ok(AgentClientEvent::StreamEvent(ev)) = owner_ev.recv().await {
                if ev.task_id == t2 && ev.kind == AgentEventKind::Failed.as_u8() {
                    return ev;
                }
            }
        }
    })
    .await
    .expect("unanswered prompt must fail closed on timeout");
    assert!(failed.text.contains("fail-closed"));

    friend_node.shutdown();
    owner_node.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

#[tokio::test]
async fn e2e_human_takeover_preempts_active_agent_bound_to_terminal() {
    let relay = spawn_test_relay(&[("INV-TKO", 5)], None).await;
    let owner = UserIdentity::generate().unwrap();
    let host_dev = Arc::new(
        owner
            .provision_device(DeviceRole::HostDaemon, 86_400, 1)
            .unwrap(),
    );
    let dev_a = Arc::new(
        owner
            .provision_device(DeviceRole::Client, 86_400, 2)
            .unwrap(),
    );
    let dev_b = Arc::new(
        owner
            .provision_device(DeviceRole::Client, 86_400, 3)
            .unwrap(),
    );

    let host_node = AxonNode::start(
        Arc::clone(&host_dev),
        AclPolicy::new_default_deny(owner.user_id()),
        node_cfg_for_relay(&relay, Some("INV-TKO"), None),
    )
    .unwrap();
    let remote_host = RemoteHostService::start(
        host_node.clone(),
        RemoteHostConfig {
            backend_preference: BackendPreference::NativePtyOnly,
            default_shell: Some("/bin/sh".to_string()),
            ..Default::default()
        },
    );
    let mut backends: HashMap<String, Arc<dyn AgentBackend>> = HashMap::new();
    backends.insert(
        "long-agent".to_string(),
        Arc::new(ScriptedAgentBackend::new("long-agent", 10, false, true)),
    );
    let _agent_host = AgentHostService::start_with_backends(
        host_node.clone(),
        AgentHostConfig::default(),
        Some(remote_host.clone()),
        backends,
    );

    let node_a = AxonNode::start(
        Arc::clone(&dev_a),
        AclPolicy::new_default_deny(owner.user_id()),
        node_cfg_for_relay(&relay, None, None),
    )
    .unwrap();
    let node_b = AxonNode::start(
        Arc::clone(&dev_b),
        AclPolicy::new_default_deny(owner.user_id()),
        node_cfg_for_relay(&relay, None, None),
    )
    .unwrap();

    host_node
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    node_a
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();
    node_b
        .wait_relay_connected(Duration::from_secs(5))
        .await
        .unwrap();

    let term_a = RemoteTerminalClient::new(node_a.clone());
    let agent_a = RemoteAgentClient::new(node_a.clone());
    let mut agent_ev = agent_a.subscribe();
    let term_b = RemoteTerminalClient::new(node_b.clone());

    let sess_a = term_a
        .create_and_attach(
            host_dev.device_id(),
            TermCreateReq {
                name: Some("agent-term".to_string()),
                cols: 100,
                rows: 30,
                cwd: None,
                shell: Some("/bin/sh".to_string()),
                attach_mode: AttachMode::Control.as_u8(),
            },
        )
        .await
        .unwrap();
    let sid = sess_a.session.session_id;

    let task_id = TaskId::from_bytes(*Uuid::now_v7().as_bytes());
    agent_a
        .submit_task(
            host_dev.device_id(),
            AgentTaskSubmitReq {
                task_id,
                agent_id: "long-agent".to_string(),
                prompt: "work inside terminal".to_string(),
                workspace: None,
                session_id: Some(sid),
                model: None,
            },
        )
        .await
        .unwrap();

    timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(AgentClientEvent::StreamEvent(ev)) = agent_ev.recv().await {
                if ev.task_id == task_id && ev.kind == AgentEventKind::TextDelta.as_u8() {
                    return;
                }
            }
        }
    })
    .await
    .expect("agent started in terminal");

    let sess_b = term_b
        .attach_session(
            host_dev.device_id(),
            sid,
            AttachMode::Control,
            Some(0),
            None,
        )
        .await
        .unwrap();
    assert_eq!(sess_b.current_access(), AttachMode::ReadOnly);

    let note = sess_b
        .change_mode(ModeChangeAction::RequestControl)
        .await
        .unwrap();
    assert_eq!(note.your_access, AttachMode::Control.as_u8());

    let paused = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(AgentClientEvent::StreamEvent(ev)) = agent_ev.recv().await {
                if ev.task_id == task_id && ev.kind == AgentEventKind::PausedByTakeover.as_u8() {
                    return ev;
                }
            }
        }
    })
    .await
    .expect("human takeover must preempt and notify active agent task");
    assert!(paused.text.contains("takeover"));

    remote_host.shutdown_sessions();
    node_b.shutdown();
    node_a.shutdown();
    host_node.shutdown();
    relay.shutdown().await;
}

#[test]
fn opencode_acp_backend_detects_installed_binary_if_present() {
    let backend = OpenCodeAcpBackend::detect(30);
    let info = backend.info();
    assert_eq!(info.agent_id, "opencode-acp");
    if info.available {
        assert!(!info.version.is_empty());
    }
}
