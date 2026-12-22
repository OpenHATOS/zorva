//! Network settings of the guest.

use std::path::Path;
use std::process::Command;

use crate::init::GUEST_PATH;
use crate::protocol::GuestNetwork;

const CA_FILE: &str = "/etc/pki/ca-trust/source/anchors/zorva-run.pem";
/// All trusted certificates of the guest, with the CA of the run.
const CA_BUNDLE: &str = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";
const INTERFACE: &str = "eth0";

/// Sets the address, the DNS server and the CA of the run.
///
/// # Errors
///
/// Returns the step that failed.
pub fn configure(network: &GuestNetwork) -> Result<(), String> {
    // The host has no IPv6 address, so IPv6 only causes delays.
    let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1");
    let address = format!("{}/{}", network.address, network.prefix);
    let gateway = network.gateway.to_string();
    for arguments in [
        &["address", "add", &address, "dev", INTERFACE][..],
        &["link", "set", "lo", "up"],
        &["link", "set", INTERFACE, "up"],
        &["route", "add", "default", "via", &gateway],
    ] {
        run("ip", arguments)?;
    }
    write("/etc/resolv.conf", &format!("nameserver {gateway}\n"))?;
    write(CA_FILE, &network.ca_certificate_pem)?;
    run("update-ca-trust", &[])
}

/// Returns the variables that programs use to find the proxy and the CA.
#[must_use]
pub fn environment(network: &GuestNetwork) -> Vec<(&'static str, String)> {
    let mut variables: Vec<(&str, String)> = [
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    ]
    .map(|name| (name, CA_BUNDLE.to_owned()))
    .into();
    if let Some(proxy) = &network.proxy_url {
        for name in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"] {
            variables.push((name, proxy.clone()));
        }
    }
    variables
}

fn write(path: &str, content: &str) -> Result<(), String> {
    if let Some(parent) = Path::new(path).parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("cannot make {path}: {error}"))?;
    }
    std::fs::write(path, content).map_err(|error| format!("cannot write {path}: {error}"))
}

fn run(program: &str, arguments: &[&str]) -> Result<(), String> {
    let output = Command::new(program)
        .args(arguments)
        .env_clear()
        .env("PATH", GUEST_PATH)
        .output()
        .map_err(|error| format!("cannot start {program}: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{program} {}: {}",
        arguments.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}
