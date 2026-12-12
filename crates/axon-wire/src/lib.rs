#![forbid(unsafe_code)]

//! L0 Wire Protocol codec for Axon.
//!
//! Strictly pure, deterministic, zero-IO, and zero-crypto.
//! Authoritative specification: `docs/05-protocol-spec.md`.

pub mod cbor;
pub mod control;
pub mod error;
pub mod frame;
pub mod id;
pub mod inner;
pub mod route;
pub mod terminal;

pub use control::*;
pub use error::WireError;
pub use frame::*;
pub use id::{DeviceId, MsgId, SessionId, UserId};
pub use inner::*;
pub use route::*;
pub use terminal::*;
