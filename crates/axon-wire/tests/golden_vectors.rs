use axon_wire::cbor::{decode_cbor, encode_cbor};
use axon_wire::*;
use data_encoding::HEXLOWER;
use proptest::prelude::*;

#[test]
fn golden_ping_outer_frame_exact_bytes() {
    let payload = encode_ping_token(0x0102_0304_0506_0708);
    let frame = OuterFrame::new(
        FrameType::Ping,
        Priority::P0,
        FrameFlags::EMPTY,
        0x1122_3344,
        payload,
    )
    .unwrap();
    let encoded = frame.encode(RELAY_MAX_FRAME_PAYLOAD).unwrap();

    let expected_hex = "415801000500000011223344000000080102030405060708";
    assert_eq!(HEXLOWER.encode(&encoded), expected_hex);

    let decoded = OuterFrame::decode(&encoded, RELAY_MAX_FRAME_PAYLOAD).unwrap();
    assert_eq!(decoded, frame);
    assert_eq!(
        decode_ping_token(&decoded.payload).unwrap(),
        0x0102_0304_0506_0708
    );
}

#[test]
fn golden_route_unicast_65b_header_exact_bytes() {
    let route = RouteUnicast {
        source_device_id: DeviceId::from_bytes([0x11; 16]),
        target_device_id: DeviceId::from_bytes([0x22; 16]),
        msg_id: MsgId::from_bytes([0x33; 16]),
        ttl_sec: 3600,
        enc_mode: EncMode::NoiseTransport,
        session_epoch: 0xAABB_CCDD,
        nonce: 0x0000_0000_0000_002A,
        ciphertext: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let payload = route.encode();
    assert_eq!(payload.len(), ROUTE_UNICAST_HEADER_LEN + 4);

    let expected_hex = concat!(
        "11111111111111111111111111111111",
        "22222222222222222222222222222222",
        "33333333333333333333333333333333",
        "00000e10",
        "02",
        "aabbccdd",
        "000000000000002a",
        "deadbeef"
    );
    assert_eq!(HEXLOWER.encode(&payload), expected_hex);

    let decoded = RouteUnicast::decode(&payload).unwrap();
    assert_eq!(decoded, route);

    let frame = OuterFrame::new(
        FrameType::RouteUnicast,
        Priority::P1,
        FrameFlags::STORE_IF_OFFLINE.union(FrameFlags::ACK_REQUIRED),
        0,
        payload,
    )
    .unwrap();
    let wire = frame.encode(RELAY_MAX_FRAME_PAYLOAD).unwrap();
    let parsed = OuterFrame::decode(&wire, RELAY_MAX_FRAME_PAYLOAD).unwrap();
    assert_eq!(parsed, frame);
}

#[test]
fn golden_inner_packet_and_term_data_exact_bytes() {
    let term_data = TermData {
        session_id: SessionId::from_bytes([0x55; 16]),
        stream_offset: 1024,
        data: b"ls -la\n".to_vec(),
    };
    let body = term_data.encode();
    let inner = InnerPacket {
        service_id: ServiceId::RemoteTerminal,
        msg_type: term_msg::TERM_DATA,
        flags: InnerFlags::EMPTY,
        seq: 7,
        body,
    };
    let encoded = inner.encode();
    let expected_hex = concat!(
        "03",
        "0205",
        "00",
        "0000000000000007",
        "55555555555555555555555555555555",
        "0000000000000400",
        "6c73202d6c610a"
    );
    assert_eq!(HEXLOWER.encode(&encoded), expected_hex);

    let decoded_inner = InnerPacket::decode(&encoded).unwrap();
    assert_eq!(decoded_inner, inner);
    let decoded_term = TermData::decode(&decoded_inner.body).unwrap();
    assert_eq!(decoded_term, term_data);
}

#[test]
fn golden_all_control_and_terminal_cbor_roundtrips() {
    let user_id = UserId::from_bytes([0x01; 16]);
    let dev_id = DeviceId::from_bytes([0x02; 16]);
    let cert = DeviceCert {
        version: DEVICE_CERT_VERSION,
        user_id,
        device_id: dev_id,
        device_sign_pub: [0x03; 32],
        device_dh_pub: [0x04; 32],
        device_role: DeviceRole::HostDaemon.as_u8(),
        issued_at: 1_700_000_000,
        expires_at: 1_800_000_000,
        cert_seq: 1,
        sig: [0x05; 64],
    };
    assert_eq!(cert.signing_bytes().len(), 141);
    assert_eq!(&cert.signing_bytes()[0..19], b"axon-device-cert-v1");

    let revoke = DeviceRevocation {
        user_id,
        revoked_device_id: dev_id,
        seq: 2,
        timestamp: 1_700_000_123,
        sig: [0x06; 64],
    };
    assert_eq!(revoke.signing_bytes().len(), 69);
    assert_eq!(&revoke.signing_bytes()[0..21], b"axon-device-revoke-v1");

    assert_eq!(
        relay_challenge_signing_bytes(&[0x07; 32], dev_id, 12345).len(),
        79
    );
    assert_eq!(
        relay_auth_signing_bytes(&[0x07; 32], &[0x08; 32], dev_id).len(),
        98
    );
    assert_eq!(
        noise_prologue(42, dev_id, DeviceId::from_bytes([0x09; 16])).len(),
        49
    );

    let hello = RelayHello {
        protocol_version: PROTOCOL_VERSION,
        device_id: dev_id,
        max_frame_payload: RELAY_MAX_FRAME_PAYLOAD as u32,
        capabilities: 0,
    };
    assert_eq!(
        decode_cbor::<RelayHello>(&encode_cbor(&hello).unwrap()).unwrap(),
        hello
    );

    let challenge = RelayChallenge {
        challenge_nonce: [0xAA; 32],
        relay_pub_key: [0xBB; 32],
        relay_timestamp: 1_700_000_999,
        relay_sig: [0xCC; 64],
    };
    assert_eq!(
        decode_cbor::<RelayChallenge>(&encode_cbor(&challenge).unwrap()).unwrap(),
        challenge
    );

    let auth = RelayAuth {
        user_pub_key: [0xDD; 32],
        device_cert: cert.clone(),
        client_sig: [0xEE; 64],
        invite_code: Some("AXON-INVITE-001".to_string()),
    };
    assert_eq!(
        decode_cbor::<RelayAuth>(&encode_cbor(&auth).unwrap()).unwrap(),
        auth
    );

    let auth_resp = RelayAuthResp {
        status: RelayAuthStatus::Ok.as_u16(),
        effective_max_frame_payload: RELAY_MAX_FRAME_PAYLOAD as u32,
        p3_rate_limit_bps: 120_000,
        pending_mailbox_count: 0,
        message: None,
    };
    assert_eq!(
        decode_cbor::<RelayAuthResp>(&encode_cbor(&auth_resp).unwrap()).unwrap(),
        auth_resp
    );

    let rev_resp = RelayRevokeResp {
        status: RelayRevokeStatus::Ok.as_u16(),
        message: Some("revoked".to_string()),
    };
    assert_eq!(
        decode_cbor::<RelayRevokeResp>(&encode_cbor(&rev_resp).unwrap()).unwrap(),
        rev_resp
    );

    let receipt = RelayReceipt {
        msg_id: MsgId::from_bytes([0x44; 16]),
        status: RelayReceiptStatus::Busy.as_u16(),
        retry_after_ms: Some(250),
    };
    assert_eq!(
        decode_cbor::<RelayReceipt>(&encode_cbor(&receipt).unwrap()).unwrap(),
        receipt
    );

    let goaway = GoAway {
        reason_code: GoAwayReason::SpoofedSource.as_u16(),
        message: Some("source_device_id mismatch".to_string()),
    };
    assert_eq!(
        decode_cbor::<GoAway>(&encode_cbor(&goaway).unwrap()).unwrap(),
        goaway
    );

    let hs_id = HandshakeIdentity {
        user_pub_key: [0x12; 32],
        device_cert: cert,
    };
    assert_eq!(
        decode_cbor::<HandshakeIdentity>(&encode_cbor(&hs_id).unwrap()).unwrap(),
        hs_id
    );

    let session = TermSessionInfo {
        session_id: SessionId::from_bytes([0x77; 16]),
        name: "work".to_string(),
        backend: TermBackendKind::NativePty.as_u8(),
        cols: 120,
        rows: 36,
        mode: TermMode::HumanControl.as_u8(),
        writer_device_id: Some(dev_id),
        attached_count: 1,
        current_offset: 4096,
        created_at: 1_700_000_000,
    };
    let list_resp = TermListResp {
        req_seq: 1,
        sessions: vec![session],
    };
    assert_eq!(
        decode_cbor::<TermListResp>(&encode_cbor(&list_resp).unwrap()).unwrap(),
        list_resp
    );
}

#[test]
fn golden_negative_vectors_rejected() {
    let mut bad_magic =
        OuterHeader::new(FrameType::Ping, Priority::P0, FrameFlags::EMPTY, 0, 0).encode();
    bad_magic[0] = 0x42;
    assert_eq!(
        OuterHeader::decode(&bad_magic, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::InvalidMagic(0x42, 0x58))
    );

    let mut bad_ver =
        OuterHeader::new(FrameType::Ping, Priority::P0, FrameFlags::EMPTY, 0, 0).encode();
    bad_ver[2] = 0x02;
    assert_eq!(
        OuterHeader::decode(&bad_ver, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::UnsupportedVersion(0x02))
    );

    let mut bad_flags =
        OuterHeader::new(FrameType::Ping, Priority::P0, FrameFlags::EMPTY, 0, 0).encode();
    bad_flags[3] = 0x80;
    assert_eq!(
        OuterHeader::decode(&bad_flags, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::InvalidFlags(0x80))
    );

    let mut bad_ft =
        OuterHeader::new(FrameType::Ping, Priority::P0, FrameFlags::EMPTY, 0, 0).encode();
    bad_ft[4] = 0x99;
    assert_eq!(
        OuterHeader::decode(&bad_ft, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::UnknownFrameType(0x99))
    );

    let mut bad_prio =
        OuterHeader::new(FrameType::Ping, Priority::P0, FrameFlags::EMPTY, 0, 0).encode();
    bad_prio[5] = 4;
    assert_eq!(
        OuterHeader::decode(&bad_prio, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::InvalidPriority(4))
    );

    let too_big_relay = OuterHeader::new(
        FrameType::RouteUnicast,
        Priority::P3,
        FrameFlags::EMPTY,
        0,
        (RELAY_MAX_FRAME_PAYLOAD + 1) as u32,
    )
    .encode();
    assert_eq!(
        OuterHeader::decode(&too_big_relay, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::PayloadTooLarge {
            actual: RELAY_MAX_FRAME_PAYLOAD + 1,
            limit: RELAY_MAX_FRAME_PAYLOAD,
        })
    );

    assert!(OuterHeader::decode(&too_big_relay, MAX_FRAME_PAYLOAD).is_ok());

    let too_big_global = OuterHeader::new(
        FrameType::LanTransport,
        Priority::P3,
        FrameFlags::EMPTY,
        0,
        (MAX_FRAME_PAYLOAD + 1) as u32,
    )
    .encode();
    assert_eq!(
        OuterHeader::decode(&too_big_global, MAX_FRAME_PAYLOAD * 4),
        Err(WireError::PayloadTooLarge {
            actual: MAX_FRAME_PAYLOAD + 1,
            limit: MAX_FRAME_PAYLOAD,
        })
    );

    assert!(matches!(
        OuterFrame::decode(&[0x41, 0x58, 0x01], RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::Truncated {
            expected: 16,
            actual: 3
        })
    ));

    let mut frame_bytes = OuterFrame::new(
        FrameType::Ping,
        Priority::P0,
        FrameFlags::EMPTY,
        0,
        encode_ping_token(1),
    )
    .unwrap()
    .encode(RELAY_MAX_FRAME_PAYLOAD)
    .unwrap();
    frame_bytes.push(0xFF);
    assert_eq!(
        OuterFrame::decode(&frame_bytes, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::TrailingBytes(1))
    );

    assert!(matches!(
        decode_cbor::<RelayHello>(&[0xFF, 0x00, 0x01]),
        Err(WireError::CborDecode(_))
    ));
}

#[test]
fn id_base32_roundtrip_and_case_insensitivity() {
    let raw = [
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let id = DeviceId::from_bytes(raw);
    let s = id.to_string();
    assert_eq!(s.len(), 26);
    assert_eq!(s, s.to_ascii_lowercase());
    assert_eq!(s.parse::<DeviceId>().unwrap(), id);
    assert_eq!(s.to_ascii_uppercase().parse::<DeviceId>().unwrap(), id);
    assert_eq!(id.short_id().len(), 8);
}

#[test]
fn golden_phase2_offline_mailbox_im_and_agent_vectors() {
    let src = DeviceId::from_bytes([0x11; 16]);
    let dst = DeviceId::from_bytes([0x22; 16]);
    let msg_id = MsgId::from_bytes([0x33; 16]);

    let prologue = offline_noise_prologue(src, dst, msg_id, 42);
    assert_eq!(prologue.len(), 67);
    assert_eq!(&prologue[0..15], b"axon-offline-v1");
    assert_eq!(&prologue[15..31], &[0x11; 16]);
    assert_eq!(&prologue[31..47], &[0x22; 16]);
    assert_eq!(&prologue[47..63], &[0x33; 16]);
    assert_eq!(&prologue[63..67], &42u32.to_be_bytes());

    let wire_env = OfflineWireEnvelope {
        prekey_id: 7,
        flags: 0,
        noise_x_message: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let wire_bytes = wire_env.encode().unwrap();
    assert_eq!(wire_bytes, vec![0, 0, 0, 7, 0, 0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(OfflineWireEnvelope::decode(&wire_bytes).unwrap(), wire_env);

    let bundle = PreKeyBundle {
        device_id: src,
        generated_at: 1_700_000_000,
        signed_prekey: PreKeyRecord {
            prekey_id: 1,
            pub_key: [0x55; 32],
            one_time: false,
        },
        one_time_prekeys: vec![PreKeyRecord {
            prekey_id: 2,
            pub_key: [0x66; 32],
            one_time: true,
        }],
        sig: [0x77; 64],
    };
    let sign_bytes = bundle.signing_bytes();
    assert_eq!(&sign_bytes[0..21], b"axon-prekey-bundle-v1");
    assert_eq!(sign_bytes.len(), 21 + 16 + 8 + 4 + 32 + 4 + 36);
    assert_eq!(
        decode_cbor::<PreKeyBundle>(&encode_cbor(&bundle).unwrap()).unwrap(),
        bundle
    );

    let pull = MailboxPull {
        limit: 50,
        after_seq: Some(10),
    };
    assert_eq!(
        decode_cbor::<MailboxPull>(&encode_cbor(&pull).unwrap()).unwrap(),
        pull
    );
    let pull_done = MailboxPullDone {
        delivered_count: 2,
        has_more: false,
        last_seq: 12,
        remaining_count: 2,
    };
    assert_eq!(
        decode_cbor::<MailboxPullDone>(&encode_cbor(&pull_done).unwrap()).unwrap(),
        pull_done
    );
    let ack = MailboxAck {
        msg_ids: vec![msg_id],
    };
    assert_eq!(
        decode_cbor::<MailboxAck>(&encode_cbor(&ack).unwrap()).unwrap(),
        ack
    );
    let ack_resp = MailboxAckResp {
        deleted_count: 1,
        remaining_count: 0,
    };
    assert_eq!(
        decode_cbor::<MailboxAckResp>(&encode_cbor(&ack_resp).unwrap()).unwrap(),
        ack_resp
    );

    let chat = ChatMessage {
        msg_id,
        conversation_kind: ConversationKind::Group.as_u8(),
        group_id: Some(GroupId::from_bytes([0x88; 16])),
        sender_user_id: UserId::from_bytes([0x99; 16]),
        text: "hello group".to_string(),
        sent_at_ms: 1_700_000_000_000,
        reply_to: None,
    };
    assert_eq!(
        decode_cbor::<ChatMessage>(&encode_cbor(&chat).unwrap()).unwrap(),
        chat
    );

    let ask = AgentPromptAsk {
        ask_id: AskId::from_bytes([0xAA; 16]),
        task_id: TaskId::from_bytes([0xBB; 16]),
        risk_level: RiskLevel::High.as_u8(),
        title: "Run shell command".to_string(),
        detail: "rm -rf /tmp/test".to_string(),
        options: vec![
            PromptOption {
                option_id: "allow".to_string(),
                label: "Allow once".to_string(),
                kind: PromptOptionKind::AllowOnce.as_u8(),
            },
            PromptOption {
                option_id: "reject".to_string(),
                label: "Reject".to_string(),
                kind: PromptOptionKind::RejectOnce.as_u8(),
            },
        ],
        timeout_sec: 30,
        created_at_ms: 1_700_000_000_000,
    };
    assert_eq!(
        decode_cbor::<AgentPromptAsk>(&encode_cbor(&ask).unwrap()).unwrap(),
        ask
    );

    let agent_info = AgentInfo {
        agent_id: "opencode-acp".to_string(),
        name: "OpenCode (ACP)".to_string(),
        backend_kind: AgentBackendKind::OpenCodeAcp.as_u8(),
        version: "opencode v2.5.1".to_string(),
        available: true,
        active_tasks: 0,
        models: Some(vec![
            "zhipuai-coding-plan/glm-5.3-flash".to_string(),
            "zhipuai-coding-plan/glm-5.4".to_string(),
        ]),
        default_model: Some("zhipuai-coding-plan/glm-5.3-flash".to_string()),
        workspaces: Some(vec!["/home/user/work/axon".to_string()]),
    };
    assert_eq!(
        decode_cbor::<AgentInfo>(&encode_cbor(&agent_info).unwrap()).unwrap(),
        agent_info
    );

    let legacy_agent_info = AgentInfo {
        agent_id: "opencode-cli".to_string(),
        name: "OpenCode (CLI JSON)".to_string(),
        backend_kind: AgentBackendKind::OpenCodeCli.as_u8(),
        version: "opencode v2.5.1".to_string(),
        available: true,
        active_tasks: 1,
        models: None,
        default_model: None,
        workspaces: None,
    };
    assert_eq!(
        decode_cbor::<AgentInfo>(&encode_cbor(&legacy_agent_info).unwrap()).unwrap(),
        legacy_agent_info
    );
}

#[test]
fn golden_phase3_lan_handshake_transport_and_path_probe_vectors() {
    let hs = LanHandshake {
        session_epoch: 0x0102_0304,
        sender_device_id: DeviceId::from_bytes([0xAA; 16]),
        pattern: NoisePatternKind::Xx,
        step: 1,
        message: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let hs_bytes = hs.encode().unwrap();
    assert_eq!(hs_bytes.len(), LAN_HANDSHAKE_HEADER_LEN + 4);
    let expected_hs_hex = concat!(
        "01020304",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "01",
        "01",
        "deadbeef"
    );
    assert_eq!(HEXLOWER.encode(&hs_bytes), expected_hs_hex);
    assert_eq!(LanHandshake::decode(&hs_bytes).unwrap(), hs);

    let hs_frame = OuterFrame::new(
        FrameType::LanHandshake,
        Priority::P0,
        FrameFlags::EMPTY,
        0,
        hs_bytes,
    )
    .unwrap();
    let wire_hs = hs_frame.encode(MAX_FRAME_PAYLOAD).unwrap();
    assert_eq!(
        OuterFrame::decode(&wire_hs, MAX_FRAME_PAYLOAD).unwrap(),
        hs_frame
    );

    let tr = LanTransport {
        session_epoch: 0xAABB_CCDD,
        nonce: 0x0000_0000_0000_002A,
        ciphertext: vec![0xCA, 0xFE, 0xBA, 0xBE],
    };
    let tr_bytes = tr.encode();
    assert_eq!(tr_bytes.len(), LAN_TRANSPORT_HEADER_LEN + 4);
    let expected_tr_hex = concat!("aabbccdd", "000000000000002a", "cafebabe");
    assert_eq!(HEXLOWER.encode(&tr_bytes), expected_tr_hex);
    assert_eq!(LanTransport::decode(&tr_bytes).unwrap(), tr);

    let tr_frame = OuterFrame::new(
        FrameType::LanTransport,
        Priority::P1,
        FrameFlags::EMPTY,
        0,
        vec![0x55; 64 * 1024],
    )
    .unwrap();
    assert!(tr_frame.encode(RELAY_MAX_FRAME_PAYLOAD).is_err());
    let wire_tr = tr_frame.encode(MAX_FRAME_PAYLOAD).unwrap();
    assert_eq!(
        OuterFrame::decode(&wire_tr, MAX_FRAME_PAYLOAD).unwrap(),
        tr_frame
    );

    assert!(matches!(
        LanHandshake::decode(&[0u8; 21]),
        Err(WireError::Truncated {
            expected: 22,
            actual: 21
        })
    ));
    let mut bad_step = hs.encode().unwrap();
    bad_step[21] = 4;
    assert_eq!(
        LanHandshake::decode(&bad_step),
        Err(WireError::InvalidNoiseHandshakeHeader {
            pattern: 1,
            step: 4
        })
    );
    assert!(matches!(
        LanTransport::decode(&[0u8; 11]),
        Err(WireError::Truncated {
            expected: 12,
            actual: 11
        })
    ));

    let probe = PathProbe {
        probe_id: 99,
        timestamp_ms: 1_700_000_000_123,
    };
    assert_eq!(
        decode_cbor::<PathProbe>(&encode_cbor(&probe).unwrap()).unwrap(),
        probe
    );
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let _ = OuterFrame::decode(&data, MAX_FRAME_PAYLOAD);
        let _ = RouteUnicast::decode(&data);
        let _ = LanHandshake::decode(&data);
        let _ = LanTransport::decode(&data);
        let _ = NoiseHandshakeEnvelope::decode(&data);
        let _ = OfflineWireEnvelope::decode(&data);
        let _ = InnerPacket::decode(&data);
        let _ = TermData::decode(&data);
        let _ = decode_cbor::<RelayAuth>(&data);
        let _ = decode_cbor::<TermCreateReq>(&data);
        let _ = decode_cbor::<ChatMessage>(&data);
        let _ = decode_cbor::<AgentPromptAsk>(&data);
    }
}
