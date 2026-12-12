#![forbid(unsafe_code)]

pub mod persist;
pub mod server;

pub use server::{
    generate_self_signed_tls_pem, start_relay_server, RelayServerConfig, RunningRelay,
};
