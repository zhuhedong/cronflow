pub mod ne_bridge;
pub mod process;
pub mod system_proxy;
pub mod utun_split;
pub mod wifi_env;

pub use ne_bridge::MacNeAppProxyBackend;
pub use process::*;
pub use system_proxy::{MacSystemProxyBackend, PreApplyServiceHook};
#[cfg(target_os = "macos")]
pub use utun_split::point_network_services_dns_at_tun_sentinel;
pub use utun_split::{
    InstalledRoute, MacUtunSplitBackend, compute_macos_vps_route_diff, detect_primary_ipv6_gateway,
    detect_primary_ipv6_gateway_for_interface, parse_macos_route_get_ipv6_gateway,
    resolve_host_ips, resolve_host_ips_batch,
};
pub use wifi_env::*;
