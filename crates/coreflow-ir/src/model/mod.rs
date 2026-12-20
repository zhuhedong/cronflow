pub mod chain;
pub mod config;
pub mod group;
pub mod node;
pub mod rule;

pub use chain::*;
pub use config::*;
pub use group::*;
pub use node::*;
pub use rule::*;

pub(crate) const fn default_true() -> bool {
    true
}

pub(crate) const fn is_false(v: &bool) -> bool {
    !*v
}

pub(crate) const fn is_true(v: &bool) -> bool {
    *v
}

