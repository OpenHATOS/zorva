//! The helper process in real network namespaces.
//!
//! The tests need root, or a user namespace with many UIDs:
//! `unshare --map-root-user --map-auto --net cargo test ... -- --ignored`

#[path = "common/origin.rs"]
mod origin;

use std::fs;
use std::path::{Path, PathBuf};

use origin::{HOST, ORIGIN, Origin, run_in};
use uuid::Uuid;
use zorva_analyzer::network::{NetworkResult, RunNetwork};
use zorva_core::deep_scan::NetworkProfile;

const HELPER_UID: u32 = 4321;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("zorva-helper-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn start(profile: NetworkProfile, dir: &Path) -> RunNetwork {
    let program = Path::new(env!("CARGO_BIN_EXE_zorva-analyzer"));
    RunNetwork::start(program, profile, &dir.join("network"), HELPER_UID)
        .await
        .unwrap()
}

/// The process that has the namespace open.
fn helper_pid(network: &RunNetwork) -> u32 {
    let path = network.attachment.namespace.to_str().unwrap();
    path.split('/').nth(2).unwrap().parse().unwrap()
}

fn assert_no_privileges(pid: u32) {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let field = |name: &str| {
        let line = status.lines().find(|line| line.starts_with(name)).unwrap();
        line.split_once(':').unwrap().1.trim().to_owned()
    };
    let ids = [HELPER_UID.to_string(), HELPER_UID.to_string()].join("\t");
    let ids = format!("{ids}\t{ids}");
    assert_eq!(field("Uid"), ids);
    assert_eq!(field("Gid"), ids);
    assert_eq!(field("Groups"), "");
    for set in ["CapPrm", "CapEff", "CapInh", "CapAmb"] {
        assert_eq!(field(set), "0000000000000000", "{set}");
    }
    assert_eq!(field("NoNewPrivs"), "1");
}

fn host_namespace(pid: u32) -> bool {
    fs::read_link(format!("/proc/{pid}/ns/net")).unwrap()
        == fs::read_link("/proc/self/ns/net").unwrap()
}

fn assert_capture(result: &NetworkResult) {
    let capture = fs::read(&result.capture).unwrap();
    assert_eq!(capture[..4], [0xd4, 0xc3, 0xb2, 0xa1]);
    assert!(capture.len() > 200, "{} bytes", capture.len());
}

#[tokio::test]
#[ignore = "needs root or a user namespace"]
async fn simulated_network_answers_each_address_and_has_no_way_out() {
    let dir = TempDir::new();
    let network = start(NetworkProfile::Simulated, &dir.0).await;
    let pid = helper_pid(&network);
    assert_no_privileges(pid);
    assert!(!host_namespace(pid), "the helper cannot reach the network");
    assert_eq!(network.guest.proxy_url, None);

    let namespace = network.attachment.namespace.clone();
    let ca = dir.0.join("ca.pem");
    fs::write(&ca, &network.guest.ca_certificate_pem).unwrap();
    let (links, text) = run_in(&namespace, "ip -o link show | cut -d: -f2");
    assert!(links);
    assert_eq!(text.split_whitespace().collect::<Vec<_>>(), ["lo", "tap0"]);
    for url in ["http://198.51.100.7/a", "https://198.51.100.8/b"] {
        let command = format!("curl -sS -m 10 --cacert {} {url}", ca.display());
        let (success, text) = run_in(&namespace, &command);
        assert!(success, "{url}: {text}");
    }
    let result = network.finish().await.unwrap();
    let urls: Vec<&str> = result
        .record
        .requests
        .iter()
        .map(|r| r.url.as_str())
        .collect();
    assert_eq!(urls, ["http://198.51.100.7/a", "https://198.51.100.8/b"]);
    assert_capture(&result);
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

#[tokio::test]
#[ignore = "needs root or a user namespace"]
async fn proxied_network_downloads_from_public_addresses_only() {
    let dir = TempDir::new();
    let _origin = Origin::start(&dir.0).await;

    let network = start(NetworkProfile::Proxied, &dir.0).await;
    let pid = helper_pid(&network);
    assert_no_privileges(pid);
    assert!(host_namespace(pid));
    let proxy = network.guest.proxy_url.clone().unwrap();
    let namespace = network.attachment.namespace.clone();

    let code = |url: &str| {
        let format = "%{http_code}";
        let command = format!("curl -sS -m 10 -o /dev/null -w '{format}' -x {proxy} {url}");
        run_in(&namespace, &command).1
    };
    assert_eq!(code(&format!("http://{ORIGIN}/tool")), "200");
    assert_eq!(
        code(&format!("http://{HOST}/")),
        "403",
        "an address of the host"
    );
    assert_eq!(code("http://127.0.0.1/"), "403");
    // Only the proxy leads out of the namespace.
    let direct = format!("curl -sS -m 5 http://{ORIGIN}/tool");
    let (success, text) = run_in(&namespace, &direct);
    assert!(!success, "{text}");

    let result = network.finish().await.unwrap();
    let requests: Vec<_> = result
        .record
        .requests
        .iter()
        .map(|r| (r.status, r.size))
        .collect();
    assert_eq!(requests, [(Some(200), 5), (Some(403), 0), (Some(403), 0)]);
    assert_eq!(result.downloads.len(), 1);
    assert_eq!(fs::read(&result.downloads[0]).unwrap(), b"tool\n");
    assert_capture(&result);
}

/// The test needs its own mount namespace.
#[tokio::test]
#[ignore = "needs root or a user namespace"]
async fn helper_stops_while_a_name_server_does_not_answer() {
    let dir = TempDir::new();
    let _origin = Origin::start(&dir.0).await;
    let _silent = tokio::net::UdpSocket::bind((HOST, 53)).await.unwrap();
    for (name, text) in [
        (
            "resolv.conf",
            format!("nameserver {HOST}\noptions timeout:30 attempts:3\n"),
        ),
        ("nsswitch.conf", "hosts: dns\n".to_owned()),
    ] {
        let source = dir.0.join(name);
        fs::write(&source, text).unwrap();
        let status = std::process::Command::new("mount")
            .arg("--bind")
            .arg(&source)
            .arg(fs::canonicalize(Path::new("/etc").join(name)).unwrap())
            .status()
            .unwrap();
        assert!(status.success());
    }
    let network = start(NetworkProfile::Proxied, &dir.0).await;
    let proxy = network.guest.proxy_url.clone().unwrap();
    let request = format!("curl -sS -m 1 -x {proxy} http://slow.example.com/");
    let (success, text) = run_in(&network.attachment.namespace, &request);
    assert!(!success, "{text}");
    let started = std::time::Instant::now();
    let result = network.finish().await;
    for name in ["resolv.conf", "nsswitch.conf"] {
        let path = fs::canonicalize(Path::new("/etc").join(name)).unwrap();
        let _ = std::process::Command::new("umount").arg(path).status();
    }
    result.unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[tokio::test]
#[ignore = "needs root or a user namespace"]
async fn helper_stops_with_the_service_and_reports_a_bad_start() {
    let dir = TempDir::new();
    let network = start(NetworkProfile::Simulated, &dir.0).await;
    let pid = helper_pid(&network);
    drop(network);
    for _ in 0..100 {
        if !Path::new(&format!("/proc/{pid}/exe")).exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(fs::read_link(format!("/proc/{pid}/exe")).is_err());

    let program = Path::new(env!("CARGO_BIN_EXE_zorva-analyzer"));
    let dir = dir.0.join("network");
    let error = RunNetwork::start(program, NetworkProfile::Simulated, &dir, HELPER_UID)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("exists"), "{error}");
}
