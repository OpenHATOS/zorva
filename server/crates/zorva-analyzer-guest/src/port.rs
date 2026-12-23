//! Connection to the host.
//!
//! Firecracker gives the guest a vsock device. QEMU gives it a virtio serial port, because its
//! vsock addresses are common to the full host. The kernel arguments select the port.

use std::fs::OpenOptions;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_vsock::{VMADDR_CID_HOST, VsockAddr, VsockStream};

use crate::protocol::{AGENT_PORT, AGENT_PORT_NAME, SERIAL_AGENT_ARGUMENT};

const PORTS_DIR: &str = "/sys/class/virtio-ports";
/// The kernel can find the port after the start of init.
const ATTEMPTS: u32 = 100;
const DELAY: Duration = Duration::from_millis(100);

/// Connection of the agent.
pub(crate) trait Connection: AsyncRead + AsyncWrite + Unpin {}

impl<T: AsyncRead + AsyncWrite + Unpin> Connection for T {}

/// Connects to the host.
pub(crate) async fn connect() -> io::Result<Box<dyn Connection>> {
    if !uses_serial_port(&std::fs::read_to_string("/proc/cmdline")?) {
        let address = VsockAddr::new(VMADDR_CID_HOST, AGENT_PORT);
        return Ok(Box::new(VsockStream::connect(address).await?));
    }
    let mut port = None;
    for _ in 0..ATTEMPTS {
        if port.is_none() {
            port = find_port(Path::new(PORTS_DIR))
                .map(|device| open_port(&device))
                .transpose()?;
        }
        // The name of the port is there before the connection of the host. A read in that time
        // gives the end of the file.
        if let Some(open) = port.take_if(|port| has_host(port).unwrap_or(true)) {
            return Ok(Box::new(File::from_std(open)));
        }
        tokio::time::sleep(DELAY).await;
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("the host did not connect to the serial port {AGENT_PORT_NAME}"),
    ))
}

fn uses_serial_port(arguments: &str) -> bool {
    arguments
        .split_ascii_whitespace()
        .any(|argument| argument == SERIAL_AGENT_ARGUMENT)
}

/// Finds the device by the name of the port. The number of the device can change.
fn find_port(ports: &Path) -> Option<PathBuf> {
    std::fs::read_dir(ports).ok()?.flatten().find_map(|port| {
        let name = std::fs::read_to_string(port.path().join("name")).ok()?;
        (name.trim_end() == AGENT_PORT_NAME).then(|| Path::new("/dev").join(port.file_name()))
    })
}

/// Opens the port for blocking operations.
///
/// Do not use epoll here. When the kernel does a poll for the write direction, it can take a new
/// message out of the queue of the device. Then the read direction gets no event, and the agent
/// waits without an end. The host and the guest send in turns, so one blocking file is sufficient.
fn open_port(device: &Path) -> io::Result<std::fs::File> {
    OpenOptions::new().read(true).write(true).open(device)
}

/// Tells whether the host is connected to the port.
fn has_host(port: &std::fs::File) -> io::Result<bool> {
    let mut ports = [PollFd::new(port, PollFlags::empty())];
    poll(&mut ports, Some(&Timespec::default()))?;
    Ok(!ports[0].revents().contains(PollFlags::HUP))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[test]
    fn the_agent_finds_the_port_by_its_name() {
        let dir = std::env::temp_dir().join(format!("zorva-ports-{}", uuid::Uuid::new_v4()));
        for (device, name) in [
            ("vport0p1", "com.example.other"),
            ("vport3p1", AGENT_PORT_NAME),
        ] {
            std::fs::create_dir_all(dir.join(device)).unwrap();
            std::fs::write(dir.join(device).join("name"), format!("{name}\n")).unwrap();
        }
        std::fs::create_dir_all(dir.join("vport1p0")).unwrap();
        assert_eq!(find_port(&dir), Some("/dev/vport3p1".into()));
        std::fs::remove_dir_all(dir.join("vport3p1")).unwrap();
        assert_eq!(find_port(&dir), None);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(find_port(&dir), None);
    }

    #[test]
    fn without_the_argument_the_agent_uses_vsock() {
        assert!(uses_serial_port(&format!(
            "console=ttyS0 {SERIAL_AGENT_ARGUMENT}\n"
        )));
        for other in ["", "console=ttyS0 pci=off", "zorva.agent=serial2"] {
            assert!(!uses_serial_port(other), "{other}");
        }
    }

    /// A pseudo-terminal is a character device like the port.
    #[tokio::test]
    async fn the_port_carries_data_in_the_two_directions() {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        use rustix::termios::{OptionalActions, tcgetattr, tcsetattr};

        let host = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&host).unwrap();
        unlockpt(&host).unwrap();
        let mut mode = tcgetattr(&host).unwrap();
        mode.make_raw();
        tcsetattr(&host, OptionalActions::Now, &mode).unwrap();
        let path = ptsname(&host, Vec::new()).unwrap();
        let port = open_port(Path::new(path.to_str().unwrap())).unwrap();
        assert!(has_host(&port).unwrap());
        let mut port = File::from_std(port);
        let mut host = std::fs::File::from(host);

        // The agent waits before the host writes, and the data is larger than the buffer of
        // the device.
        let sent = vec![b'x'; 200_000];
        let expected = sent.clone();
        let host = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            host.write_all(b"hello").unwrap();
            let mut received = vec![0; 200_000];
            host.read_exact(&mut received).unwrap();
            (host, received)
        });
        let mut hello = [0; 5];
        port.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"hello");
        port.write_all(&sent).await.unwrap();
        port.flush().await.unwrap();
        let (host, received) = host.join().unwrap();
        assert!(received == expected);
        drop(host);
        assert!(!has_host(&port.into_std().await).unwrap());
    }
}
