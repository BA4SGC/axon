use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use x509_parser::prelude::FromDer;

use crate::TransportError;

#[derive(Debug, Clone)]
pub enum RelayTlsMode {
    WebPki {
        server_name: String,
        custom_ca_pem: Option<Vec<u8>>,
    },

    SpkiPins {
        server_name: String,
        spki_sha256_pins: Vec<[u8; 32]>,
    },
}

impl RelayTlsMode {
    pub fn server_name(&self) -> Result<ServerName<'static>, TransportError> {
        let name = match self {
            Self::WebPki { server_name, .. } => server_name,
            Self::SpkiPins { server_name, .. } => server_name,
        };
        ServerName::try_from(name.clone())
            .map_err(|e| TransportError::Tls(format!("invalid TLS server name '{name}': {e}")))
    }
}

pub fn extract_spki_sha256(cert_der: &[u8]) -> Result<[u8; 32], TransportError> {
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| TransportError::Tls(format!("X.509 parse failed: {e}")))?;
    let spki_der = cert.public_key().raw;
    let digest = Sha256::digest(spki_der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

#[derive(Debug)]
struct SpkiPinVerifier {
    pins: Vec<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let hash = extract_spki_sha256(end_entity.as_ref())
            .map_err(|e| RustlsError::General(e.to_string()))?;
        if self.pins.iter().any(|p| p == &hash) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::General(
                "server certificate SPKI SHA-256 does not match any configured pin".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub fn build_client_tls_config(mode: &RelayTlsMode) -> Result<Arc<ClientConfig>, TransportError> {
    let provider = tls_crypto_provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?;

    let config = match mode {
        RelayTlsMode::WebPki { custom_ca_pem, .. } => {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            if let Some(pem) = custom_ca_pem {
                let mut cursor = std::io::Cursor::new(pem);
                let certs = rustls_pemfile::certs(&mut cursor)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| TransportError::Tls(format!("invalid custom CA PEM: {e}")))?;
                for c in certs {
                    roots
                        .add(c)
                        .map_err(|e| TransportError::Tls(format!("failed adding CA cert: {e}")))?;
                }
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        RelayTlsMode::SpkiPins {
            spki_sha256_pins, ..
        } => {
            if spki_sha256_pins.is_empty() {
                return Err(TransportError::Tls(
                    "SpkiPins mode requires at least one SPKI SHA-256 pin".to_string(),
                ));
            }
            let verifier = Arc::new(SpkiPinVerifier {
                pins: spki_sha256_pins.clone(),
                provider,
            });
            builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        }
    };

    Ok(Arc::new(config))
}

pub fn build_server_tls_config(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, TransportError> {
    let provider = tls_crypto_provider();
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    Ok(Arc::new(cfg))
}

pub struct GeneratedTlsCert {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
    pub cert_pem: String,
    pub key_pem: String,
    pub spki_sha256: [u8; 32],
}

pub fn generate_self_signed_tls_cert(
    subject_alt_names: &[String],
) -> Result<GeneratedTlsCert, TransportError> {
    let certified = rcgen::generate_simple_self_signed(subject_alt_names.to_vec())
        .map_err(|e| TransportError::Tls(format!("rcgen failed: {e}")))?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let spki_sha256 = extract_spki_sha256(cert_der.as_ref())?;
    Ok(GeneratedTlsCert {
        cert_der,
        key_der,
        cert_pem,
        key_pem,
        spki_sha256,
    })
}

#[derive(Debug)]
struct LanOpportunisticCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for LanOpportunisticCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_lan_opportunistic_client_tls_config() -> Result<Arc<ClientConfig>, TransportError> {
    let provider = tls_crypto_provider();
    let verifier = Arc::new(LanOpportunisticCertVerifier {
        provider: Arc::clone(&provider),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub fn build_lan_server_tls_config() -> Result<Arc<ServerConfig>, TransportError> {
    let generated = generate_self_signed_tls_cert(&["axon.lan".to_string()])?;
    build_server_tls_config(vec![generated.cert_der], generated.key_der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_pin_generation_and_dual_pin_config() {
        let cert1 = generate_self_signed_tls_cert(&["localhost".to_string()]).unwrap();
        let cert2 = generate_self_signed_tls_cert(&["localhost".to_string()]).unwrap();
        assert_ne!(cert1.spki_sha256, cert2.spki_sha256);

        let mode = RelayTlsMode::SpkiPins {
            server_name: "localhost".to_string(),
            spki_sha256_pins: vec![cert1.spki_sha256, cert2.spki_sha256],
        };
        assert!(build_client_tls_config(&mode).is_ok());
        assert!(build_server_tls_config(vec![cert1.cert_der], cert1.key_der).is_ok());
    }
}
