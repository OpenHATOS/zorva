//! Minimal local health probe for the distroless OpenObserve container.
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

fn main() {
    if probe().is_err() {
        std::process::exit(1);
    }
}

fn probe() -> std::io::Result<()> {
    let address = SocketAddr::from(([127, 0, 0, 1], 5080));
    let timeout = Some(Duration::from_secs(2));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut line = String::new();
    std::io::Read::take(BufReader::new(stream), 128).read_line(&mut line)?;
    if line.starts_with("HTTP/1.1 200 ") || line.starts_with("HTTP/1.0 200 ") {
        Ok(())
    } else {
        Err(std::io::Error::other("OpenObserve health endpoint is not ready"))
    }
}
