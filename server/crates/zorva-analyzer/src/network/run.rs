//! Helper process of one run.

use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt as _, chown};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader};
use tokio::process::{Child, Command};
use zorva_analyzer_guest::protocol::GuestNetwork;
use zorva_core::deep_scan::NetworkProfile;

use super::helper::{
    CAPTURE_FILE, DOWNLOADS_DIR, GATEWAY, PATH_VARIABLE, PREFIX, PROXY_PORT, RECORD_FILE, Start,
    TAP, io_error,
};
use super::{NetworkError, NetworkRecord};
use crate::sandbox::NetworkAttachment;

const GUEST_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const START_TIMEOUT: Duration = Duration::from_secs(15);
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_START_LINE: u64 = 64 * 1024;
const MAX_RECORD_BYTES: u64 = 32 * 1024 * 1024;

/// Network of one run. A drop stops the helper and deletes the namespace.
#[derive(Debug)]
pub struct RunNetwork {
    /// Network for the VM monitor.
    pub attachment: NetworkAttachment,
    /// Network settings for the guest.
    pub guest: GuestNetwork,
    child: Child,
    dir: PathBuf,
}

/// Traffic and files of one run.
#[derive(Debug)]
pub struct NetworkResult {
    /// Traffic.
    pub record: NetworkRecord,
    /// Packet capture.
    pub capture: PathBuf,
    /// Downloaded files. Each name is the SHA-256 of the file.
    pub downloads: Vec<PathBuf>,
}

impl RunNetwork {
    /// Starts the helper `program` and waits until its services are ready.
    ///
    /// The helper writes its files in the new directory `dir`. After its start,
    /// it runs with the UID and GID `uid`.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError`] when the network cannot be made.
    pub async fn start(
        program: &Path,
        profile: NetworkProfile,
        dir: &Path,
        uid: u32,
    ) -> Result<Self, NetworkError> {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .and_then(|()| chown(dir, Some(uid), Some(uid)))
            .map_err(io_error(format!("make {}", dir.display())))?;
        let proxied = match profile {
            NetworkProfile::None => {
                return Err(NetworkError::Helper(
                    "the profile has no network".to_owned(),
                ));
            }
            NetworkProfile::Simulated => false,
            NetworkProfile::Proxied => true,
        };
        let mut command = Command::new("unshare");
        command
            .args(["--net", "--"])
            .arg(program)
            .arg("network-helper")
            .args(["--uid", &uid.to_string()]);
        if proxied {
            let namespace = format!("/proc/{}/ns/net", std::process::id());
            command.args(["--host-namespace", &namespace]);
        }
        let mut child = command
            .current_dir(dir)
            .env_clear()
            .env("PATH", PATH_VARIABLE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .map_err(io_error("start the helper"))?;
        let (namespace_fd, ca_certificate_pem) =
            match tokio::time::timeout(START_TIMEOUT, first_line(&mut child)).await {
                Ok(Ok(Start::Ready {
                    namespace_fd,
                    ca_certificate_pem,
                })) => (namespace_fd, ca_certificate_pem),
                Ok(Ok(Start::Failed(reason))) => return Err(NetworkError::Helper(reason)),
                Ok(Err(error)) => return Err(NetworkError::Helper(error.to_string())),
                Err(_) => return Err(NetworkError::Helper("it did not become ready".to_owned())),
            };
        let pid = child
            .id()
            .ok_or_else(|| NetworkError::Helper("it stopped".to_owned()))?;
        Ok(Self {
            attachment: NetworkAttachment {
                namespace: PathBuf::from(format!("/proc/{pid}/fd/{namespace_fd}")),
                tap: TAP.to_owned(),
            },
            guest: GuestNetwork {
                address: GUEST_ADDRESS,
                prefix: PREFIX,
                gateway: GATEWAY,
                ca_certificate_pem,
                proxy_url: proxied.then(|| format!("http://{GATEWAY}:{PROXY_PORT}")),
            },
            child,
            dir: dir.to_owned(),
        })
    }

    /// Stops the helper and returns the record.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError`] when the helper failed.
    pub async fn finish(mut self) -> Result<NetworkResult, NetworkError> {
        drop(self.child.stdin.take());
        let status = tokio::time::timeout(STOP_TIMEOUT, self.child.wait())
            .await
            .map_err(|_| NetworkError::Helper("it did not stop".to_owned()))?
            .map_err(io_error("wait for the helper"))?;
        if !status.success() {
            return Err(NetworkError::Helper(status.to_string()));
        }
        let path = self.dir.join(RECORD_FILE);
        let record = regular_file(&path)
            .filter(|size| *size <= MAX_RECORD_BYTES)
            .ok_or_else(|| NetworkError::Helper("it has no valid record".to_owned()))
            .and_then(|_| fs::read(&path).map_err(io_error("read the record")))?;
        let record = serde_json::from_slice(&record)
            .map_err(io::Error::other)
            .map_err(io_error("read the record"))?;
        let mut downloads: Vec<PathBuf> = fs::read_dir(self.dir.join(DOWNLOADS_DIR))
            .map_err(io_error("read the downloads"))?
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|path| is_download(path))
            .collect();
        downloads.sort();
        Ok(NetworkResult {
            record,
            capture: self.dir.join(CAPTURE_FILE),
            downloads,
        })
    }
}

async fn first_line(child: &mut Child) -> io::Result<Start> {
    let output = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("it has no output"))?;
    let mut line = String::new();
    BufReader::new(output.take(MAX_START_LINE))
        .read_line(&mut line)
        .await?;
    if line.is_empty() {
        let status = child.wait().await?;
        return Err(io::Error::other(format!("it stopped: {status}")));
    }
    serde_json::from_str(&line).map_err(io::Error::other)
}

/// Returns the size of a regular file. The helper reads data from the guest, so
/// the service does not follow its links.
fn regular_file(path: &Path) -> Option<u64> {
    let metadata = fs::symlink_metadata(path).ok()?;
    metadata.is_file().then_some(metadata.len())
}

/// A stopped download has a different name.
fn is_download(path: &Path) -> bool {
    let is_hash = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()));
    is_hash && regular_file(path).is_some()
}
