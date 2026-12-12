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

    // Exact 24-byte wire representation:
    // Magic "AX" (4158) | Ver (01) | Flags (00) | Type Ping (05) | Prio P0 (00) | Reserved (0000)
    // CorrelationID (11223344) | PayloadLen (00000008) | Token (0102030405060708)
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
        ttl_sec: 3600, // 0x00000e10
        enc_mode: EncMode::NoiseTransport,
        session_epoch: 0xAABB_CCDD,
        nonce: 0x0000_0000_0000_002A,
        ciphertext: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let payload = route.encode();
    assert_eq!(payload.len(), ROUTE_UNICAST_HEADER_LEN + 4);

    let expected_hex = concat!(
        "11111111111111111111111111111111", // source_device_id (16B)
        "22222222222222222222222222222222", // target_device_id (16B)
        "33333333333333333333333333333333", // msg_id (16B)
        "00000e10",                         // ttl_sec (4B)
        "02",                               // enc_mode = NoiseTransport (1B)
        "aabbccdd",                         // session_epoch (4B)
        "000000000000002a",                 // nonce (8B)
        "deadbeef"                          // ciphertext (4B)
    );
    assert_eq!(HEXLOWER.encode(&payload), expected_hex);

    let decoded = RouteUnicast::decode(&payload).unwrap();
    assert_eq!(decoded, route);

    // Wrap into outer frame with STORE_IF_OFFLINE | ACK_REQUIRED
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
        stream_offset: 1024, // 0x0000000000000400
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
        "03",                               // ServiceID = RemoteTerminal
        "0205",                             // MsgType = TERM_DATA
        "00",                               // InnerFlags
        "0000000000000007",                 // InnerSeq = 7
        "55555555555555555555555555555555", // session_id
        "0000000000000400",                 // stream_offset = 1024
        "6c73202d6c610a"                    // "ls -la\n"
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
    // 1. Bad magic
    let mut bad_magic =
        OuterHeader::new(FrameType::Ping, Priority::P0, FrameFlags::EMPTY, 0, 0).encode();
    bad_magic[0] = 0x42;
    assert_eq!(
        OuterHeader::decode(&bad_magic, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::InvalidMagic(0x42, 0x58))
    );

    // 2. Unsupported version
    let mut bad_ver =
        OuterHeader::new(FrameType::Ping, Priority::P0, FrameFlags::EMPTY, 0, 0).encode();
    bad_ver[2] = 0x02;
    assert_eq!(
        OuterHeader::decode(&bad_ver, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::UnsupportedVersion(0x02))
    );

    // 3. Reserved flags set
    let mut bad_flags =
        OuterHeader::new(FrameType::Ping, Priority::P0, FrameFlags::EMPTY, 0, 0).encode();
    bad_flags[3] = 0x80;
    assert_eq!(
        OuterHeader::decode(&bad_flags, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::InvalidFlags(0x80))
    );

    // 4. Unknown frame type
    let mut bad_ft =
        OuterHeader::new(FrameType::Ping, Priority::P0, FrameFlags::EMPTY, 0, 0).encode();
    bad_ft[4] = 0x99;
    assert_eq!(
        OuterHeader::decode(&bad_ft, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::UnknownFrameType(0x99))
    );

    // 5. Invalid priority
    let mut bad_prio =
        OuterHeader::new(FrameType::Ping, Priority::P0, FrameFlags::EMPTY, 0, 0).encode();
    bad_prio[5] = 4;
    assert_eq!(
        OuterHeader::decode(&bad_prio, RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::InvalidPriority(4))
    );

    // 6. Exceeds RELAY_MAX_FRAME_PAYLOAD (16 KiB)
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
    // Allowed on LAN up to 256 KiB
    assert!(OuterHeader::decode(&too_big_relay, MAX_FRAME_PAYLOAD).is_ok());

    // 7. Exceeds global MAX_FRAME_PAYLOAD (256 KiB)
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

    // 8. Truncated header
    assert!(matches!(
        OuterFrame::decode(&[0x41, 0x58, 0x01], RELAY_MAX_FRAME_PAYLOAD),
        Err(WireError::Truncated {
            expected: 16,
            actual: 3
        })
    ));

    // 9. Trailing garbage bytes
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

    // 10. Malformed CBOR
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

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let _ = OuterFrame::decode(&data, MAX_FRAME_PAYLOAD);
        let _ = RouteUnicast::decode(&data);
        let _ = NoiseHandshakeEnvelope::decode(&data);
        let _ = InnerPacket::decode(&data);
        let _ = TermData::decode(&data);
        let _ = decode_cbor::<RelayAuth>(&data);
        let _ = decode_cbor::<TermCreateReq>(&data);
    }
}
