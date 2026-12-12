use snow::{Builder, HandshakeState, StatelessTransportState};

use crate::{CryptoError, DeviceDhKey, ReplayWindow};

/// Initial mutual-auth Noise handshake suite (`docs/03-identity-security-and-acl.md` §3.3).
pub const NOISE_XX_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// Known-responder-key Noise handshake suite (first message MUST NOT carry side-effectful ops).
pub const NOISE_IK_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// Noise protocol specification maximum message size (65535 bytes).
const NOISE_MAX_MSG_LEN: usize = 65_535;
const NOISE_TAG_LEN: usize = 16;

/// Soft threshold well below `u64::MAX` to force rekeying before nonce exhaustion.
const MAX_SEND_NONCE: u64 = 1u64 << 60;

/// Interactive Noise handshake state (`XX` or `IK`).
pub struct NoiseHandshake {
    state: HandshakeState,
}

impl NoiseHandshake {
    pub fn new_xx_initiator(local_dh: &DeviceDhKey, prologue: &[u8]) -> Result<Self, CryptoError> {
        let params = NOISE_XX_PARAMS
            .parse()
            .map_err(|e: snow::Error| CryptoError::Noise(e.to_string()))?;
        let secret = local_dh.secret_bytes();
        let state = Builder::new(params)
            .local_private_key(&*secret)
            .map_err(|e| CryptoError::Noise(e.to_string()))?
            .prologue(prologue)
            .map_err(|e| CryptoError::Noise(e.to_string()))?
            .build_initiator()
            .map_err(|e| CryptoError::Noise(e.to_string()))?;
        Ok(Self { state })
    }

    pub fn new_xx_responder(local_dh: &DeviceDhKey, prologue: &[u8]) -> Result<Self, CryptoError> {
        let params = NOISE_XX_PARAMS
            .parse()
            .map_err(|e: snow::Error| CryptoError::Noise(e.to_string()))?;
        let secret = local_dh.secret_bytes();
        let state = Builder::new(params)
            .local_private_key(&*secret)
            .map_err(|e| CryptoError::Noise(e.to_string()))?
            .prologue(prologue)
            .map_err(|e| CryptoError::Noise(e.to_string()))?
            .build_responder()
            .map_err(|e| CryptoError::Noise(e.to_string()))?;
        Ok(Self { state })
    }

    pub fn new_ik_initiator(
        local_dh: &DeviceDhKey,
        remote_dh_pub: &[u8; 32],
        prologue: &[u8],
    ) -> Result<Self, CryptoError> {
        let params = NOISE_IK_PARAMS
            .parse()
            .map_err(|e: snow::Error| CryptoError::Noise(e.to_string()))?;
        let secret = local_dh.secret_bytes();
        let state = Builder::new(params)
            .local_private_key(&*secret)
            .map_err(|e| CryptoError::Noise(e.to_string()))?
            .remote_public_key(remote_dh_pub)
            .map_err(|e| CryptoError::Noise(e.to_string()))?
            .prologue(prologue)
            .map_err(|e| CryptoError::Noise(e.to_string()))?
            .build_initiator()
            .map_err(|e| CryptoError::Noise(e.to_string()))?;
        Ok(Self { state })
    }

    pub fn new_ik_responder(local_dh: &DeviceDhKey, prologue: &[u8]) -> Result<Self, CryptoError> {
        let params = NOISE_IK_PARAMS
            .parse()
            .map_err(|e: snow::Error| CryptoError::Noise(e.to_string()))?;
        let secret = local_dh.secret_bytes();
        let state = Builder::new(params)
            .local_private_key(&*secret)
            .map_err(|e| CryptoError::Noise(e.to_string()))?
            .prologue(prologue)
            .map_err(|e| CryptoError::Noise(e.to_string()))?
            .build_responder()
            .map_err(|e| CryptoError::Noise(e.to_string()))?;
        Ok(Self { state })
    }

    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if payload.len() + 256 > NOISE_MAX_MSG_LEN {
            return Err(CryptoError::NoiseMessageTooLarge);
        }
        let mut out = vec![0u8; payload.len() + 256];
        let len = self
            .state
            .write_message(payload, &mut out)
            .map_err(|e| CryptoError::Noise(e.to_string()))?;
        out.truncate(len);
        Ok(out)
    }

    pub fn read_message(&mut self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if msg.len() > NOISE_MAX_MSG_LEN {
            return Err(CryptoError::NoiseMessageTooLarge);
        }
        let mut out = vec![0u8; msg.len()];
        let len = self
            .state
            .read_message(msg, &mut out)
            .map_err(|e| CryptoError::Noise(e.to_string()))?;
        out.truncate(len);
        Ok(out)
    }

    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    pub fn remote_static_dh_pub(&self) -> Option<[u8; 32]> {
        self.state
            .get_remote_static()
            .and_then(|s| s.try_into().ok())
    }

    /// Transition completed handshake into explicit-nonce stateless transport mode.
    pub fn into_transport(self, session_epoch: u32) -> Result<NoiseTransport, CryptoError> {
        if !self.state.is_handshake_finished() {
            return Err(CryptoError::HandshakeIncomplete);
        }
        let remote_static = self
            .remote_static_dh_pub()
            .ok_or(CryptoError::MissingRemoteStaticKey)?;
        let stateless = self
            .state
            .into_stateless_transport_mode()
            .map_err(|e| CryptoError::Noise(e.to_string()))?;
        Ok(NoiseTransport {
            session_epoch,
            remote_static,
            transport: stateless,
            next_send_nonce: 0,
            replay_window: ReplayWindow::new(),
        })
    }
}

/// Explicit 64-bit nonce Noise transport with RFC 6479 sliding anti-replay window.
///
/// Safe under multi-priority packet reordering (`P0`/`P1` overtaking `P3`).
pub struct NoiseTransport {
    session_epoch: u32,
    remote_static: [u8; 32],
    transport: StatelessTransportState,
    next_send_nonce: u64,
    replay_window: ReplayWindow,
}

impl NoiseTransport {
    pub const fn session_epoch(&self) -> u32 {
        self.session_epoch
    }

    pub const fn remote_static_dh_pub(&self) -> [u8; 32] {
        self.remote_static
    }

    pub const fn needs_rekey(&self) -> bool {
        self.next_send_nonce >= MAX_SEND_NONCE
    }

    /// Encrypt `plaintext` using the next strictly monotonic 64-bit nonce.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<(u64, Vec<u8>), CryptoError> {
        if self.next_send_nonce >= MAX_SEND_NONCE {
            return Err(CryptoError::NonceExhausted);
        }
        if plaintext.len() + NOISE_TAG_LEN > NOISE_MAX_MSG_LEN {
            return Err(CryptoError::NoiseMessageTooLarge);
        }
        let nonce = self.next_send_nonce;
        self.next_send_nonce += 1;

        let mut out = vec![0u8; plaintext.len() + NOISE_TAG_LEN];
        let len = self
            .transport
            .write_message(nonce, plaintext, &mut out)
            .map_err(|e| CryptoError::Noise(e.to_string()))?;
        out.truncate(len);
        Ok((nonce, out))
    }

    /// Decrypt `ciphertext` under explicit `nonce` with anti-replay protection.
    ///
    /// Window state is updated ONLY AFTER AEAD authentication succeeds.
    pub fn decrypt(&mut self, nonce: u64, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() < NOISE_TAG_LEN || ciphertext.len() > NOISE_MAX_MSG_LEN {
            return Err(CryptoError::Noise("invalid ciphertext length".to_string()));
        }
        self.replay_window.check(nonce)?;

        let mut out = vec![0u8; ciphertext.len()];
        let len = self
            .transport
            .read_message(nonce, ciphertext, &mut out)
            .map_err(|e| CryptoError::Noise(e.to_string()))?;
        out.truncate(len);

        // Advance replay window strictly AFTER authentication passes.
        self.replay_window.accept(nonce)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete_xx_pair(epoch: u32) -> (NoiseTransport, NoiseTransport) {
        let init_dh = DeviceDhKey::generate().unwrap();
        let resp_dh = DeviceDhKey::generate().unwrap();
        let prologue = b"axon-noise-v1-test-prologue";

        let mut init = NoiseHandshake::new_xx_initiator(&init_dh, prologue).unwrap();
        let mut resp = NoiseHandshake::new_xx_responder(&resp_dh, prologue).unwrap();

        let m1 = init.write_message(&[]).unwrap();
        let p1 = resp.read_message(&m1).unwrap();
        assert!(p1.is_empty());

        let m2 = resp.write_message(b"resp-identity").unwrap();
        let p2 = init.read_message(&m2).unwrap();
        assert_eq!(p2, b"resp-identity");

        let m3 = init.write_message(b"init-identity").unwrap();
        let p3 = resp.read_message(&m3).unwrap();
        assert_eq!(p3, b"init-identity");

        assert!(init.is_finished());
        assert!(resp.is_finished());
        assert_eq!(
            init.remote_static_dh_pub(),
            Some(resp_dh.public_key_bytes())
        );
        assert_eq!(
            resp.remote_static_dh_pub(),
            Some(init_dh.public_key_bytes())
        );

        (
            init.into_transport(epoch).unwrap(),
            resp.into_transport(epoch).unwrap(),
        )
    }

    #[test]
    fn noise_xx_out_of_order_p1_overtaking_p3_and_replay_blocked() {
        let (mut client, mut host) = complete_xx_pair(42);

        // Simulate 20 P3 bulk chunks encrypted first, followed by 5 P1 terminal keystrokes
        let mut packets = Vec::new();
        for i in 0u32..25 {
            let msg = format!("packet-{i}").into_bytes();
            let (nonce, ct) = client.encrypt(&msg).unwrap();
            packets.push((nonce, ct, msg));
        }

        // Deliver P1 packets (nonces 20..25) BEFORE P3 packets (nonces 0..20)
        for &(nonce, ref ct, ref expected) in &packets[20..25] {
            let pt = host.decrypt(nonce, ct).unwrap();
            assert_eq!(&pt, expected);
        }
        // Now deliver earlier P3 packets in reverse order
        for &(nonce, ref ct, ref expected) in packets[0..20].iter().rev() {
            let pt = host.decrypt(nonce, ct).unwrap();
            assert_eq!(&pt, expected);
        }

        // Replaying any packet MUST fail
        let (nonce, ref ct, _) = packets[10];
        assert!(matches!(
            host.decrypt(nonce, ct),
            Err(CryptoError::ReplayDetected(10))
        ));
    }

    #[test]
    fn forged_high_nonce_does_not_poison_replay_window() {
        let (mut client, mut host) = complete_xx_pair(99);
        let (n0, ct0) = client.encrypt(b"hello").unwrap();
        assert_eq!(host.decrypt(n0, &ct0).unwrap(), b"hello");

        // Attacker injects forged packet with huge nonce 100_000
        let forged_ct = vec![0xAA; 32];
        assert!(host.decrypt(100_000, &forged_ct).is_err());

        // Legitimate packet nonce 1 must STILL decrypt cleanly
        let (n1, ct1) = client.encrypt(b"still-alive").unwrap();
        assert_eq!(n1, 1);
        assert_eq!(host.decrypt(n1, &ct1).unwrap(), b"still-alive");
    }

    #[test]
    fn noise_ik_handshake_works() {
        let init_dh = DeviceDhKey::generate().unwrap();
        let resp_dh = DeviceDhKey::generate().unwrap();
        let prologue = b"axon-noise-ik-prologue";

        let mut init =
            NoiseHandshake::new_ik_initiator(&init_dh, &resp_dh.public_key_bytes(), prologue)
                .unwrap();
        let mut resp = NoiseHandshake::new_ik_responder(&resp_dh, prologue).unwrap();

        let m1 = init.write_message(b"init-cert-only").unwrap();
        let p1 = resp.read_message(&m1).unwrap();
        assert_eq!(p1, b"init-cert-only");

        let m2 = resp.write_message(b"resp-cert-only").unwrap();
        let p2 = init.read_message(&m2).unwrap();
        assert_eq!(p2, b"resp-cert-only");

        let mut t_init = init.into_transport(7).unwrap();
        let mut t_resp = resp.into_transport(7).unwrap();

        let (n, ct) = t_init.encrypt(b"ik-payload").unwrap();
        assert_eq!(t_resp.decrypt(n, &ct).unwrap(), b"ik-payload");
    }
}
