use axon_core::CoreError;
use axon_wire::WireError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RemoteError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("wire error: {0}")]
    Wire(#[from] WireError),

    #[error("remote host returned error (code={code}): {message}")]
    RemoteRejected { code: u16, message: String },

    #[error("terminal backend error: {0}")]
    Backend(String),

    #[error("session is currently in ReadOnly mode (client-side guard blocked input)")]
    ReadOnlyLocalGuard,

    #[error("request timed out waiting for host response")]
    Timeout,

    #[error("remote service closed")]
    Closed,
}
