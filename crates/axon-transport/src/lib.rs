#![forbid(unsafe_code)]

pub mod error;
pub mod framing;
pub mod priority;
pub mod relay_client;
pub mod tls;

pub use error::TransportError;
pub use framing::{read_outer_frame, write_outer_frame};
pub use priority::{priority_channel, PriorityReceiver, PrioritySender};
pub use relay_client::{
    spawn_relay_client, RelayAuthSigner, RelayClientConfig, RelayClientHandle, TransportEvent,
};
pub use tls::{
    build_client_tls_config, build_server_tls_config, extract_spki_sha256,
    generate_self_signed_tls_cert, GeneratedTlsCert, RelayTlsMode,
};
