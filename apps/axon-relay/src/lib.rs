#![forbid(unsafe_code)]

//! `axon-relay` — Zero-trust dumb cloud relay for Axon.
//!
//! Strictly depends ONLY on `axon-wire` and `axon-relay-core`. Contains ZERO end-to-end
//! decryption logic and ZERO business logic.

pub mod server;

pub use server::{start_relay_server, RelayServerConfig, RunningRelay};
