pub mod audit;
pub mod compat;
pub mod compiler;
pub mod config_policy;
pub mod ip_intel;
pub mod mitm_ca;
pub mod override_engine;
pub mod probe;
pub mod sidecar;
pub mod sub_sync;
pub mod telemetry;
pub mod update_check;

pub use audit::*;
pub use compat::*;
pub use compiler::*;
pub use config_policy::enforce_privileged_policy;
pub use ip_intel::*;
pub use mitm_ca::*;
pub use override_engine::*;
pub use probe::*;
pub use sidecar::*;
pub use sub_sync::*;
pub use telemetry::*;
pub use update_check::{check_app_update, is_semver_newer};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("compatibility check blocked compilation: {0}")]
    Incompatible(String),
    #[error("compilation failed: {0}")]
    Compile(String),
    #[error("sidecar process error: {0}")]
    Sidecar(String),
    #[error("probe failed: {0}")]
    Probe(String),
    #[error("telemetry error: {0}")]
    Telemetry(String),
    #[error("operation unsupported: {0}")]
    Unsupported(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, AdapterError>;
