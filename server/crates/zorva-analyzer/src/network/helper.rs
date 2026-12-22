//! Code of the helper process.
//!
//! `unshare` starts the helper as root in a new network namespace. The helper
//! makes the tap device and opens its sockets. Then it removes all its
//! privileges, and only after that it reads data from the guest.

use std::fs::File;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::SystemTime;

use rustix::net::{AddressFamily, Protocol, SocketFlags, SocketType, socket_with};
use rustix::process::{Gid, Uid};
use rustix::thread::{
    LinkNameSpaceType, move_into_link_name_space, set_no_new_privs, set_thread_groups,
    set_thread_res_gid, set_thread_res_uid,
};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt as _;

use super::address::is_public;
use super::ca::RunCa;
use super::capture::{MAX_FRAME_BYTES, PcapWriter};
use super::proxy::{Proxy, ProxyLimits, ProxySettings};
use super::{NetworkError, Recorder, simulated};

/// Tap device in the namespace.
pub(super) const TAP: &str = "tap0";
/// Address of the helper for the guest.
pub(super) const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
pub(super) const PREFIX: u8 = 30;
pub(super) const PROXY_PORT: u16 = 3128;
/// File names in the directory of the helper.
pub(super) const CAPTURE_FILE: &str = "network.pcap";
pub(super) const RECORD_FILE: &str = "network.json";
pub(super) const DOWNLOADS_DIR: &str = "downloads";

pub(super) const PATH_VARIABLE: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const MAX_CAPTURE_BYTES: u64 = 64 * 1024 * 1024;
const ETH_P_ALL: u16 = 0x0003;

/// Settings of the helper.
#[derive(Debug, Clone, clap::Args)]
pub struct HelperOptions {
    /// UID and GID of the helper after its start.
    #[arg(long)]
    pub uid: u32,
    /// Network namespace with the internet connection. With this value, the
    /// helper is a proxy. Without it, the helper simulates the internet.
    #[arg(long)]
    pub host_namespace: Option<PathBuf>,
}

/// First line of the output.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Start {
    Ready {
        /// File descriptor of the namespace in the helper.
        namespace_fd: i32,
        ca_certificate_pem: String,
    },
    Failed(String),
}

struct Sockets {
    capture: OwnedFd,
    dns: UdpSocket,
    /// HTTP, HTTPS and mail, or the proxy.
    tcp: Vec<(u16, TcpListener)>,
}

/// Runs the helper in its current directory until the input closes.
///
/// The caller must not have other threads, because Linux keeps the privileges
/// for each thread.
///
/// # Errors
///
/// Returns [`NetworkError`] when the network cannot be made. The first output
/// line also contains the reason.
pub fn run(options: &HelperOptions) -> Result<(), NetworkError> {
    let prepared = prepare(options);
    let (namespace, sockets, own_addresses) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            let _ = print(&Start::Failed(error.to_string()));
            return Err(error);
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(io_error("start the runtime"))?;
    let proxied = options.host_namespace.is_some();
    let result = runtime.block_on(async {
        let recorder = Recorder::default();
        let result = async {
            let ca = Arc::new(RunCa::new()?);
            serve(sockets, proxied, &own_addresses, &ca, &recorder)?;
            print(&Start::Ready {
                namespace_fd: namespace.as_raw_fd(),
                ca_certificate_pem: ca.certificate_pem().to_owned(),
            })
        }
        .await;
        if let Err(error) = result {
            let _ = print(&Start::Failed(error.to_string()));
            return Err(error);
        }
        // The input also closes when the service stops without a cleanup.
        let _ = tokio::io::stdin().read_to_end(&mut Vec::new()).await;
        let record = serde_json::to_vec(&recorder.snapshot())
            .map_err(io::Error::other)
            .map_err(io_error("write the record"))?;
        std::fs::write(RECORD_FILE, record).map_err(io_error("write the record"))
    });
    // A search for a name can still wait for its server.
    runtime.shutdown_background();
    result
}

fn print(start: &Start) -> Result<(), NetworkError> {
    let line = serde_json::to_string(start)
        .map_err(io::Error::other)
        .map_err(io_error("write the output"))?;
    let mut output = io::stdout();
    writeln!(output, "{line}")
        .and_then(|()| output.flush())
        .map_err(io_error("write the output"))
}

/// Does all work that needs privileges.
fn prepare(options: &HelperOptions) -> Result<(File, Sockets, Vec<IpAddr>), NetworkError> {
    let proxied = options.host_namespace.is_some();
    // Open this file first. If it is not there, no network is necessary.
    let host = options
        .host_namespace
        .as_deref()
        .map(File::open)
        .transpose()
        .map_err(io_error("open the network namespace of the host"))?;
    configure(proxied)?;
    let sockets = open_sockets(proxied).map_err(io_error("open the sockets"))?;
    let namespace =
        File::open("/proc/self/ns/net").map_err(io_error("open the network namespace"))?;
    let mut own_addresses = Vec::new();
    if let Some(host) = host {
        move_into_link_name_space(host.as_fd(), Some(LinkNameSpaceType::Network))
            .map_err(io::Error::from)
            .map_err(io_error("enter the network namespace of the host"))?;
        own_addresses = addresses()?;
    }
    drop_privileges(options.uid)
        .map_err(io::Error::from)
        .map_err(io_error("remove the privileges"))?;
    Ok((namespace, sockets, own_addresses))
}

fn configure(proxied: bool) -> Result<(), NetworkError> {
    let address = format!("{GATEWAY}/{PREFIX}");
    ip(&["tuntap", "add", "dev", TAP, "mode", "tap"])?;
    ip(&["address", "add", &address, "dev", TAP])?;
    ip(&["link", "set", TAP, "up"])?;
    ip(&["link", "set", "lo", "up"])?;
    if !proxied {
        // Each destination address is then an address of the helper.
        ip(&["route", "add", "local", "0.0.0.0/0", "dev", "lo"])?;
    }
    Ok(())
}

fn ip(arguments: &[&str]) -> Result<Vec<u8>, NetworkError> {
    let step = || format!("ip {}", arguments.join(" "));
    let output = Command::new("ip")
        .args(arguments)
        .env_clear()
        .env("PATH", PATH_VARIABLE)
        .output()
        .map_err(io_error(step()))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let text = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(io_error(step())(io::Error::other(text)))
    }
}

/// Returns the addresses of the host. A service of the host can trust a
/// connection from the host itself.
fn addresses() -> Result<Vec<IpAddr>, NetworkError> {
    #[derive(Deserialize)]
    struct Link {
        #[serde(default)]
        addr_info: Vec<Address>,
    }
    #[derive(Deserialize)]
    struct Address {
        local: Option<IpAddr>,
    }
    let output = ip(&["-json", "address", "show"])?;
    let links: Vec<Link> = serde_json::from_slice(&output)
        .map_err(io::Error::other)
        .map_err(io_error("read the addresses of the host"))?;
    Ok(links
        .into_iter()
        .flat_map(|link| link.addr_info)
        .filter_map(|address| address.local)
        .collect())
}

fn open_sockets(proxied: bool) -> io::Result<Sockets> {
    let protocol = NonZeroU32::new(u32::from(ETH_P_ALL.to_be())).map(Protocol::from_raw);
    let capture = socket_with(
        AddressFamily::PACKET,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        protocol,
    )?;
    let ports: &[u16] = if proxied {
        &[PROXY_PORT]
    } else {
        &[80, 443, 25, 587]
    };
    let tcp = ports
        .iter()
        .map(|port| {
            let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, *port))?;
            listener.set_nonblocking(true)?;
            Ok((*port, listener))
        })
        .collect::<io::Result<_>>()?;
    let dns = UdpSocket::bind((GATEWAY, 53))?;
    dns.set_nonblocking(true)?;
    Ok(Sockets { capture, dns, tcp })
}

fn drop_privileges(uid: u32) -> rustix::io::Result<()> {
    let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(uid));
    set_thread_groups(&[])?;
    set_thread_res_gid(gid, gid, gid)?;
    // Linux removes all capabilities when no UID is root.
    set_thread_res_uid(uid, uid, uid)?;
    set_no_new_privs(true)
}

fn serve(
    sockets: Sockets,
    proxied: bool,
    own_addresses: &[IpAddr],
    ca: &Arc<RunCa>,
    recorder: &Recorder,
) -> Result<(), NetworkError> {
    let file = File::create_new(CAPTURE_FILE).map_err(io_error("make the capture file"))?;
    let writer =
        PcapWriter::new(file, MAX_CAPTURE_BYTES).map_err(io_error("write the capture file"))?;
    let capture_recorder = recorder.clone();
    // The thread starts without privileges and stops with the process.
    std::thread::spawn(move || capture(&sockets.capture, writer, &capture_recorder));

    let listen = io_error("open a listener");
    let dns = tokio::net::UdpSocket::from_std(sockets.dns).map_err(&listen)?;
    tokio::spawn(simulated::dns(
        dns,
        (!proxied).then_some(GATEWAY),
        recorder.clone(),
    ));
    let downloads = Path::new(DOWNLOADS_DIR);
    std::fs::create_dir(downloads).map_err(io_error("make the download directory"))?;
    for (port, listener) in sockets.tcp {
        let listener = tokio::net::TcpListener::from_std(listener).map_err(&listen)?;
        let (ca, recorder) = (Arc::clone(ca), recorder.clone());
        match port {
            PROXY_PORT => {
                let own_addresses = own_addresses.to_vec();
                let settings = ProxySettings {
                    limits: ProxyLimits::default(),
                    permits: Arc::new(move |address: IpAddr| {
                        is_public(address) && !own_addresses.contains(&address.to_canonical())
                    }),
                    extra_ports: Vec::new(),
                    extra_roots: Vec::new(),
                };
                let proxy = Proxy::new(settings, ca, recorder, downloads.to_owned())?;
                tokio::spawn(proxy.serve(listener));
            }
            443 => {
                tokio::spawn(simulated::https(listener, ca, recorder));
            }
            80 => {
                tokio::spawn(simulated::http(listener, recorder));
            }
            _ => {
                tokio::spawn(simulated::smtp(listener, recorder));
            }
        }
    }
    Ok(())
}

/// Saves all packets in the namespace.
fn capture(socket: &OwnedFd, mut writer: PcapWriter<File>, recorder: &Recorder) {
    let mut frame = vec![0; MAX_FRAME_BYTES as usize];
    loop {
        let length = match rustix::io::read(socket, &mut frame[..]) {
            Ok(length) => length,
            // The device can go down and come back.
            Err(error) => {
                tracing::debug!(%error, "cannot read a packet");
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
        };
        match writer.packet(SystemTime::now(), &frame[..length]) {
            Ok(true) => {}
            Ok(false) => {
                recorder.limit("capture_bytes", CAPTURE_FILE);
                return;
            }
            Err(error) => {
                tracing::warn!(%error, "cannot write the packet capture");
                recorder.limit("capture_file", CAPTURE_FILE);
                return;
            }
        }
    }
}

pub(super) fn io_error(step: impl Into<String>) -> impl Fn(io::Error) -> NetworkError {
    let step = step.into();
    move |source| NetworkError::Io {
        step: format!("cannot {step}"),
        source,
    }
}
