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

/// Returns `true` iff the host's physical upstream interface (`primary_iface`, or the active
/// default physical interface when `None`) has usable global IPv6 internet connectivity:
/// 1. `primary_iface` is NOT a virtual/tunnel/link-only interface (`utun*`, `tun*`, `awdl*`, `CoreFlowTun`, etc.),
/// 2. The physical interface holds at least one **global unicast IPv6 address** (`2000::/3`,
///    strictly excluding `fe80::/10` link-local and `fc00::/7` ULA), AND
/// 3. The OS routing table has a valid non-tunnel default IPv6 gateway on that physical interface.
pub fn host_has_usable_ipv6(primary_iface: Option<&str>) -> bool {
    let clean_iface = primary_iface.map(str::trim).filter(|s| !s.is_empty());
    if clean_iface.is_some_and(is_virtual_or_tunnel_interface) {
        return false;
    }

    let interfaces = macos::enumerate_active_interfaces();
    if !interface_has_global_unicast_ipv6(&interfaces, clean_iface) {
        return false;
    }

    #[cfg(target_os = "macos")]
    {
        macos::utun_split::detect_primary_ipv6_gateway_with_snapshots(clean_iface, &interfaces)
            .is_some()
    }
    #[cfg(target_os = "windows")]
    {
        windows::win_net::detect_windows_primary_ipv6_gateway_with_snapshots(
            clean_iface,
            &interfaces,
        )
        .is_some()
    }
    #[cfg(target_os = "linux")]
    {
        linux::detect_linux_primary_ipv6_gateway_with_snapshots(clean_iface, &interfaces).is_some()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        false
    }
}
