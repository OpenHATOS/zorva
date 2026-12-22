//! Network-layer enforcement engines (`nftables` IP/CIDR blocking and local DNS FQDN sinkhole).

pub mod attribution;
pub mod dns;
pub mod nftables;
pub mod windows_firewall;
