pub mod i18n;
pub mod ipc;
pub mod model;
pub mod reverse;
pub mod storage;
pub mod subscription;
pub mod uri;
pub mod vault;
#[cfg(windows)]
pub mod winsec;

pub use ipc::*;
pub use model::*;
pub use reverse::*;
pub use storage::*;
pub use subscription::*;
pub use uri::*;
pub use vault::*;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum IrError {
    #[error("invalid share link: {0}")]
    InvalidShareLink(String),
    #[error("chain validation failed: {0}")]
    InvalidChain(String),
    #[error("vault error: {0}")]
    Vault(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
}

pub type Result<T> = std::result::Result<T, IrError>;
