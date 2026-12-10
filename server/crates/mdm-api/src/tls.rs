//! TLS listener that derives device identity from the verified peer certificate.

use axum::extract::connect_info::Connected;
use axum::serve::{IncomingStream, Listener};
use std::{io, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const MAX_HANDSHAKES: usize = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Default)]
pub(crate) struct TlsPeer {
    pub(crate) fingerprint: Option<String>,
}

impl Connected<IncomingStream<'_, TlsListener>> for TlsPeer {
    fn connect_info(incoming: IncomingStream<'_, TlsListener>) -> Self {
        incoming.remote_addr().clone()
    }
}

pub(crate) struct TlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    pending: JoinSet<Option<TlsStream<TcpStream>>>,
}

impl TlsListener {
    pub(crate) fn new(listener: TcpListener, config: rustls::ServerConfig) -> Self {
        Self {
            listener,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            pending: JoinSet::new(),
        }
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = TlsPeer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                (tcp, addr) = Listener::accept(&mut self.listener), if self.pending.len() < MAX_HANDSHAKES => {
                    let acceptor = self.acceptor.clone();
                    self.pending.spawn(async move {
                        match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                            Ok(Ok(tls)) => Some(tls),
                            Ok(Err(err)) => {
                                tracing::debug!(%addr, %err, "TLS handshake failed");
                                None
                            }
                            Err(_) => {
                                tracing::debug!(%addr, "TLS handshake timed out");
                                None
                            }
                        }
                    });
                }
                result = self.pending.join_next(), if !self.pending.is_empty() => {
                    if let Some(Ok(Some(tls))) = result {
                        let fingerprint = tls.get_ref().1.peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|cert| zorva_core::sha256_fingerprint_hex(cert.as_ref()));
                        return (tls, TlsPeer { fingerprint });
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()?;
        Ok(TlsPeer::default())
    }
}
