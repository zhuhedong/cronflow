pub mod linux;
pub mod macos;
pub mod router;
pub mod stack;
pub mod traits;
pub mod windows;

pub use router::*;
pub use stack::*;
pub use traits::*;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DivertError {
    #[error("interceptor requires elevated privileges: {0}")]
    PrivilegeRequired(String),
    #[error("platform feature unavailable: {0}")]
    Unavailable(String),
    #[error("unsupported feature: {0}")]
    Unsupported(String),
    #[error("network configuration error: {0}")]
    NetworkConfig(String),
    #[error("socks5 relay error: {0}")]
    Socks5(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, DivertError>;
