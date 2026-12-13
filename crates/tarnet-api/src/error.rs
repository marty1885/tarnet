#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApiError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("service error: {0}")]
    Service(String),
    #[error("not found")]
    NotFound,
    #[error("not connected")]
    NotConnected,
    #[error("timeout")]
    Timeout,
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The other side doesn't offer this (an older daemon, a build without
    /// the feature). Applications can fall back.
    #[error("unsupported: {0}")]
    Unsupported(String),
}

pub type ApiResult<T> = std::result::Result<T, ApiError>;
