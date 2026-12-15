//! Linux kernel USB uevents trigger prompt sysfs rescans.

use nix::{
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::socket::{self, AddressFamily, NetlinkAddr, SockFlag, SockProtocol, SockType},
};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use tokio::sync::{mpsc, watch};

fn usb_event(message: &[u8]) -> bool {
    message
        .split(|byte| *byte == 0)
        .any(|part| part == b"SUBSYSTEM=usb")
}

fn open_socket() -> std::io::Result<OwnedFd> {
    let fd = socket::socket(
        AddressFamily::Netlink,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        SockProtocol::NetlinkKObjectUEvent,
    )?;
    socket::bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 1))?;
    Ok(fd)
}

pub(super) fn start(shutdown: watch::Receiver<bool>) -> Option<mpsc::Receiver<()>> {
    let socket = match open_socket() {
        Ok(socket) => socket,
        Err(error) => {
            tracing::warn!(%error, "USB hotplug subscription unavailable; periodic scans remain active");
            return None;
        }
    };
    let (sender, receiver) = mpsc::channel(1);
    tokio::task::spawn_blocking(move || {
        let mut buffer = [0_u8; 8192];
        while !*shutdown.borrow() && !sender.is_closed() {
            let mut descriptors = [PollFd::new(socket.as_fd(), PollFlags::POLLIN)];
            match poll(&mut descriptors, PollTimeout::from(500_u16)) {
                Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
                Err(error) => {
                    tracing::warn!(%error, "USB hotplug subscription stopped; periodic scans remain active");
                    break;
                }
                Ok(_) => {}
            }
            let flags = descriptors[0].revents().unwrap_or_else(PollFlags::empty);
            if flags.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL) {
                tracing::warn!("USB hotplug socket closed; periodic scans remain active");
                break;
            }
            if !flags.contains(PollFlags::POLLIN) {
                continue;
            }
            match socket::recvfrom::<NetlinkAddr>(socket.as_raw_fd(), &mut buffer) {
                Ok((size, Some(source))) if source.pid() == 0 && usb_event(&buffer[..size]) => {
                    let _ = sender.try_send(());
                }
                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => {}
                Err(error) => {
                    tracing::warn!(%error, "USB hotplug subscription stopped; periodic scans remain active");
                    break;
                }
                _ => {}
            }
        }
    });
    Some(receiver)
}

#[cfg(test)]
mod tests {
    use super::usb_event;

    #[test]
    fn recognizes_usb_subsystem_only() {
        assert!(usb_event(
            b"add@/devices/foo\0ACTION=add\0SUBSYSTEM=usb\0DEVTYPE=usb_device\0"
        ));
        assert!(!usb_event(b"add@/devices/foo\0SUBSYSTEM=block\0"));
        assert!(!usb_event(b"SUBSYSTEM=usb_fake\0"));
    }
}
