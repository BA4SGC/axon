#![forbid(unsafe_code)]

pub mod error;
pub mod framing;
pub mod lan;
pub mod mdns;
pub mod path;
pub mod priority;
pub mod relay_client;
pub mod tls;

pub use error::TransportError;
pub use framing::{read_outer_frame, write_outer_frame};
pub use lan::{spawn_lan_transport, LanTransportConfig, LanTransportEvent, LanTransportHandle};
pub use mdns::{
    parse_mdns_txt_fields, MdnsAdvertisement, MdnsDiscoveredPeer, MdnsEvent, MdnsHandle,
    MDNS_SERVICE_TYPE,
};
pub use path::{ActivePathInfo, PathKind, PathManager};
pub use priority::{priority_channel, PriorityReceiver, PrioritySender};
pub use relay_client::{
    spawn_relay_client, RelayAuthSigner, RelayClientConfig, RelayClientHandle, TransportEvent,
    MAX_HEARTBEAT_INTERVAL, MIN_HEARTBEAT_INTERVAL,
};
pub use tls::{
    build_client_tls_config, build_lan_opportunistic_client_tls_config,
    build_lan_server_tls_config, build_server_tls_config, extract_spki_sha256,
    generate_self_signed_tls_cert, GeneratedTlsCert, RelayTlsMode,
};
