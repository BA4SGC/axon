use minicbor::{Decode, Encode};

use crate::cbor::fixed_bytes;
use crate::{DeviceId, MsgId, UserId, WireError};

pub const DEVICE_CERT_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DeviceRole {
    Client = 1,
    HostDaemon = 2,
    Both = 3,
}

impl DeviceRole {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Client),
            2 => Ok(Self::HostDaemon),
            3 => Ok(Self::Both),
            other => Err(WireError::InvalidEnumValue {
                field: "DeviceRole",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct DeviceCert {
    #[n(0)]
    pub version: u8,
    #[n(1)]
    pub user_id: UserId,
    #[n(2)]
    pub device_id: DeviceId,
    #[n(3)]
    #[cbor(with = "fixed_bytes")]
    pub device_sign_pub: [u8; 32],
    #[n(4)]
    #[cbor(with = "fixed_bytes")]
    pub device_dh_pub: [u8; 32],
    #[n(5)]
    pub device_role: u8,
    #[n(6)]
    pub issued_at: u64,
    #[n(7)]
    pub expires_at: u64,
    #[n(8)]
    pub cert_seq: u64,
    #[n(9)]
    #[cbor(with = "fixed_bytes")]
    pub sig: [u8; 64],
}

impl DeviceCert {
    pub fn signing_bytes(&self) -> [u8; 141] {
        device_cert_signing_bytes(
            self.version,
            self.user_id,
            self.device_id,
            &self.device_sign_pub,
            &self.device_dh_pub,
            self.device_role,
            self.issued_at,
            self.expires_at,
            self.cert_seq,
        )
    }

    pub fn role(&self) -> Result<DeviceRole, WireError> {
        DeviceRole::try_from_u8(self.device_role)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn device_cert_signing_bytes(
    version: u8,
    user_id: UserId,
    device_id: DeviceId,
    device_sign_pub: &[u8; 32],
    device_dh_pub: &[u8; 32],
    device_role: u8,
    issued_at: u64,
    expires_at: u64,
    cert_seq: u64,
) -> [u8; 141] {
    let mut out = [0u8; 141];
    out[0..19].copy_from_slice(b"axon-device-cert-v1");
    out[19] = version;
    out[20..36].copy_from_slice(user_id.as_bytes());
    out[36..52].copy_from_slice(device_id.as_bytes());
    out[52..84].copy_from_slice(device_sign_pub);
    out[84..116].copy_from_slice(device_dh_pub);
    out[116] = device_role;
    out[117..125].copy_from_slice(&issued_at.to_be_bytes());
    out[125..133].copy_from_slice(&expires_at.to_be_bytes());
    out[133..141].copy_from_slice(&cert_seq.to_be_bytes());
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct DeviceRevocation {
    #[n(0)]
    pub user_id: UserId,
    #[n(1)]
    pub revoked_device_id: DeviceId,
    #[n(2)]
    pub seq: u64,
    #[n(3)]
    pub timestamp: u64,
    #[n(4)]
    #[cbor(with = "fixed_bytes")]
    pub sig: [u8; 64],
}

impl DeviceRevocation {
    pub fn signing_bytes(&self) -> [u8; 69] {
        device_revocation_signing_bytes(
            self.user_id,
            self.revoked_device_id,
            self.seq,
            self.timestamp,
        )
    }
}

pub fn device_revocation_signing_bytes(
    user_id: UserId,
    revoked_device_id: DeviceId,
    seq: u64,
    timestamp: u64,
) -> [u8; 69] {
    let mut out = [0u8; 69];
    out[0..21].copy_from_slice(b"axon-device-revoke-v1");
    out[21..37].copy_from_slice(user_id.as_bytes());
    out[37..53].copy_from_slice(revoked_device_id.as_bytes());
    out[53..61].copy_from_slice(&seq.to_be_bytes());
    out[61..69].copy_from_slice(&timestamp.to_be_bytes());
    out
}

pub fn relay_challenge_signing_bytes(
    challenge_nonce: &[u8; 32],
    client_device_id: DeviceId,
    relay_timestamp: u64,
) -> [u8; 79] {
    let mut out = [0u8; 79];
    out[0..23].copy_from_slice(b"axon-relay-challenge-v1");
    out[23..55].copy_from_slice(challenge_nonce);
    out[55..71].copy_from_slice(client_device_id.as_bytes());
    out[71..79].copy_from_slice(&relay_timestamp.to_be_bytes());
    out
}

pub fn relay_auth_signing_bytes(
    challenge_nonce: &[u8; 32],
    relay_pub_key: &[u8; 32],
    client_device_id: DeviceId,
) -> [u8; 98] {
    let mut out = [0u8; 98];
    out[0..18].copy_from_slice(b"axon-relay-auth-v1");
    out[18..50].copy_from_slice(challenge_nonce);
    out[50..82].copy_from_slice(relay_pub_key);
    out[82..98].copy_from_slice(client_device_id.as_bytes());
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct HandshakeIdentity {
    #[n(0)]
    #[cbor(with = "fixed_bytes")]
    pub user_pub_key: [u8; 32],
    #[n(1)]
    pub device_cert: DeviceCert,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RelayHello {
    #[n(0)]
    pub protocol_version: u8,
    #[n(1)]
    pub device_id: DeviceId,
    #[n(2)]
    pub max_frame_payload: u32,
    #[n(3)]
    pub capabilities: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RelayChallenge {
    #[n(0)]
    #[cbor(with = "fixed_bytes")]
    pub challenge_nonce: [u8; 32],
    #[n(1)]
    #[cbor(with = "fixed_bytes")]
    pub relay_pub_key: [u8; 32],
    #[n(2)]
    pub relay_timestamp: u64,
    #[n(3)]
    #[cbor(with = "fixed_bytes")]
    pub relay_sig: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RelayAuth {
    #[n(0)]
    #[cbor(with = "fixed_bytes")]
    pub user_pub_key: [u8; 32],
    #[n(1)]
    pub device_cert: DeviceCert,
    #[n(2)]
    #[cbor(with = "fixed_bytes")]
    pub client_sig: [u8; 64],
    #[n(3)]
    pub invite_code: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum RelayAuthStatus {
    Ok = 0,
    InvalidInvite = 1,
    InvalidCert = 2,
    InvalidSig = 3,
    DeviceRevoked = 4,
    DeviceLimitExceeded = 5,
    InternalError = 6,
}

impl RelayAuthStatus {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn try_from_u16(v: u16) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::InvalidInvite),
            2 => Ok(Self::InvalidCert),
            3 => Ok(Self::InvalidSig),
            4 => Ok(Self::DeviceRevoked),
            5 => Ok(Self::DeviceLimitExceeded),
            6 => Ok(Self::InternalError),
            other => Err(WireError::InvalidEnumValue {
                field: "RelayAuthStatus",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RelayAuthResp {
    #[n(0)]
    pub status: u16,
    #[n(1)]
    pub effective_max_frame_payload: u32,
    #[n(2)]
    pub p3_rate_limit_bps: u32,
    #[n(3)]
    pub pending_mailbox_count: u32,
    #[n(4)]
    pub message: Option<String>,
}

impl RelayAuthResp {
    pub fn status_enum(&self) -> Result<RelayAuthStatus, WireError> {
        RelayAuthStatus::try_from_u16(self.status)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum RelayRevokeStatus {
    Ok = 0,
    InvalidSig = 1,
    StaleSeq = 2,
    Unauthorized = 3,
}

impl RelayRevokeStatus {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn try_from_u16(v: u16) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::InvalidSig),
            2 => Ok(Self::StaleSeq),
            3 => Ok(Self::Unauthorized),
            other => Err(WireError::InvalidEnumValue {
                field: "RelayRevokeStatus",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RelayRevokeResp {
    #[n(0)]
    pub status: u16,
    #[n(1)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum RelayReceiptStatus {
    Forwarded = 1,
    StoredOffline = 2,
    Busy = 3,
    QuotaExceeded = 4,
    TargetUnknown = 5,
    TargetOffline = 6,
}

impl RelayReceiptStatus {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn try_from_u16(v: u16) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Forwarded),
            2 => Ok(Self::StoredOffline),
            3 => Ok(Self::Busy),
            4 => Ok(Self::QuotaExceeded),
            5 => Ok(Self::TargetUnknown),
            6 => Ok(Self::TargetOffline),
            other => Err(WireError::InvalidEnumValue {
                field: "RelayReceiptStatus",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RelayReceipt {
    #[n(0)]
    pub msg_id: MsgId,
    #[n(1)]
    pub status: u16,
    #[n(2)]
    pub retry_after_ms: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum GoAwayReason {
    NormalShutdown = 1,
    UnsupportedVersion = 2,
    ProtocolError = 3,
    FrameTooLarge = 4,
    AuthFailed = 5,
    DeviceRevoked = 6,
    RateLimited = 7,
    SpoofedSource = 8,
    ReplacedByNewConn = 9,
}

impl GoAwayReason {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn try_from_u16(v: u16) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::NormalShutdown),
            2 => Ok(Self::UnsupportedVersion),
            3 => Ok(Self::ProtocolError),
            4 => Ok(Self::FrameTooLarge),
            5 => Ok(Self::AuthFailed),
            6 => Ok(Self::DeviceRevoked),
            7 => Ok(Self::RateLimited),
            8 => Ok(Self::SpoofedSource),
            9 => Ok(Self::ReplacedByNewConn),
            other => Err(WireError::InvalidEnumValue {
                field: "GoAwayReason",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct GoAway {
    #[n(0)]
    pub reason_code: u16,
    #[n(1)]
    pub message: Option<String>,
}

pub fn encode_ping_token(token: u64) -> Vec<u8> {
    token.to_be_bytes().to_vec()
}

pub fn decode_ping_token(bytes: &[u8]) -> Result<u64, WireError> {
    if bytes.len() < 8 {
        return Err(WireError::Truncated {
            expected: 8,
            actual: bytes.len(),
        });
    }
    if bytes.len() > 8 {
        return Err(WireError::TrailingBytes(bytes.len() - 8));
    }
    Ok(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct MailboxPull {
    #[n(0)]
    pub limit: u32,
    #[n(1)]
    pub after_seq: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct MailboxPullDone {
    #[n(0)]
    pub delivered_count: u32,
    #[n(1)]
    pub has_more: bool,
    #[n(2)]
    pub last_seq: u64,
    #[n(3)]
    pub remaining_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct MailboxAck {
    #[n(0)]
    pub msg_ids: Vec<MsgId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct MailboxAckResp {
    #[n(0)]
    pub deleted_count: u32,
    #[n(1)]
    pub remaining_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PreKeyRecord {
    #[n(0)]
    pub prekey_id: u32,
    #[n(1)]
    #[cbor(with = "fixed_bytes")]
    pub pub_key: [u8; 32],
    #[n(2)]
    pub one_time: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PreKeyBundle {
    #[n(0)]
    pub device_id: DeviceId,
    #[n(1)]
    pub generated_at: u64,
    #[n(2)]
    pub signed_prekey: PreKeyRecord,
    #[n(3)]
    pub one_time_prekeys: Vec<PreKeyRecord>,
    #[n(4)]
    #[cbor(with = "fixed_bytes")]
    pub sig: [u8; 64],
}

impl PreKeyBundle {
    pub fn signing_bytes(&self) -> Vec<u8> {
        prekey_bundle_signing_bytes(
            self.device_id,
            self.generated_at,
            &self.signed_prekey,
            &self.one_time_prekeys,
        )
    }
}

pub fn prekey_bundle_signing_bytes(
    device_id: DeviceId,
    generated_at: u64,
    signed_prekey: &PreKeyRecord,
    one_time_prekeys: &[PreKeyRecord],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(21 + 16 + 8 + 4 + 32 + 4 + one_time_prekeys.len() * 36);
    out.extend_from_slice(b"axon-prekey-bundle-v1");
    out.extend_from_slice(device_id.as_bytes());
    out.extend_from_slice(&generated_at.to_be_bytes());
    out.extend_from_slice(&signed_prekey.prekey_id.to_be_bytes());
    out.extend_from_slice(&signed_prekey.pub_key);
    out.extend_from_slice(&(one_time_prekeys.len() as u32).to_be_bytes());
    for otpk in one_time_prekeys {
        out.extend_from_slice(&otpk.prekey_id.to_be_bytes());
        out.extend_from_slice(&otpk.pub_key);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct OfflineInnerEnvelope {
    #[n(0)]
    #[cbor(with = "fixed_bytes")]
    pub sender_user_pub_key: [u8; 32],
    #[n(1)]
    pub sender_device_cert: DeviceCert,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    pub inner_packet_bytes: Vec<u8>,
}
