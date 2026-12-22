//! HTTP and TLS server functions for the guest.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, channel::Channel};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, http};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

use super::ca::RunCa;

/// Connections of one service at the same time.
const MAX_CONNECTIONS: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// Response body.
pub(super) type Body = BoxBody<Bytes, io::Error>;

pub(super) fn text(status: StatusCode, text: &str) -> Response<Body> {
    let body = Full::new(Bytes::copy_from_slice(text.as_bytes()))
        .map_err(|never: Infallible| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

pub(super) fn from_channel(channel: Channel<Bytes, io::Error>) -> Body {
    channel.boxed()
}

/// Reads and drops a body until its end, `limit` or the end of `time`.
pub(super) async fn discard<B>(body: B, limit: usize, time: Duration)
where
    B: hyper::body::Body<Data = Bytes>,
{
    let mut body = std::pin::pin!(body);
    let read = async {
        let mut bytes = 0;
        while let Some(Ok(frame)) = body.frame().await {
            bytes += frame.data_ref().map_or(0, Bytes::len);
            if bytes > limit {
                return;
            }
        }
    };
    let _ = tokio::time::timeout(time, read).await;
}

/// Accepts connections and limits their number.
pub(super) async fn accept<F>(listener: TcpListener, serve: impl Fn(TcpStream) -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    while let Ok(slot) = Arc::clone(&slots).acquire_owned().await {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "cannot accept a connection of the guest");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let connection = serve(stream);
        tokio::spawn(async move {
            connection.await;
            drop(slot);
        });
    }
}

/// Serves HTTP/1 on a connection. The guest can stop at any time, so an error
/// is normal.
pub(super) async fn serve_http<F>(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    handle: impl Fn(Request<Incoming>) -> F,
) where
    F: Future<Output = Response<Body>> + Send,
{
    let service = service_fn(|request| {
        let response = handle(request);
        async move { Ok::<_, Infallible>(response.await) }
    });
    let result = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
    if let Err(error) = result {
        tracing::debug!(%error, "an HTTP connection of the guest failed");
    }
}

/// Failed TLS connection of the guest.
pub(super) struct TlsFailure {
    /// Requested host, when the guest sent one.
    pub(super) host: Option<String>,
}

/// Accepts TLS with a certificate for the requested host, or for `address` when
/// the guest does not send a name.
pub(super) async fn accept_tls<S>(
    stream: S,
    ca: &RunCa,
    address: &str,
) -> Result<(TlsStream<S>, String), TlsFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
    let Ok(Ok(start)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, start).await else {
        return Err(TlsFailure { host: None });
    };
    let host = start
        .client_hello()
        .server_name()
        .unwrap_or(address)
        .to_owned();
    let failure = |host| TlsFailure { host: Some(host) };
    let Ok(config) = ca.server_config(&host) else {
        return Err(failure(host));
    };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, start.into_stream(config)).await {
        Ok(Ok(stream)) => Ok((stream, host)),
        _ => Err(failure(host)),
    }
}

/// Returns `host:port`, without the default port of the scheme.
pub(super) fn authority(host: &str, port: u16, default_port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default_port {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Returns the path and the query of a request.
pub(super) fn path(uri: &http::Uri) -> &str {
    uri.path_and_query().map_or("/", |path| path.as_str())
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use hyper::body::Frame;

    use super::*;

    /// Gives `frames` blocks of 1 KiB and then no data and no end.
    struct Stalled {
        frames: usize,
        live: Arc<AtomicUsize>,
        most: Arc<AtomicUsize>,
    }

    struct Block(Arc<AtomicUsize>, [u8; 1024]);

    impl AsRef<[u8]> for Block {
        fn as_ref(&self) -> &[u8] {
            &self.1
        }
    }

    impl Drop for Block {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }

    impl hyper::body::Body for Stalled {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            if self.frames == 0 {
                return Poll::Pending;
            }
            self.frames -= 1;
            let live = self.live.fetch_add(1, Ordering::Relaxed) + 1;
            self.most.fetch_max(live, Ordering::Relaxed);
            let block = Block(self.live.clone(), [0; 1024]);
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_owner(block)))))
        }
    }

    #[tokio::test]
    async fn an_upload_does_not_stay_in_memory_and_has_a_time_limit() {
        let most = Arc::new(AtomicUsize::new(0));
        let body = Stalled {
            frames: 100,
            live: Arc::default(),
            most: most.clone(),
        };
        let discard = discard(body, 1 << 20, Duration::from_millis(50));
        let ended = tokio::time::timeout(Duration::from_secs(5), discard).await;
        assert!(ended.is_ok(), "the time limit has no effect");
        assert!(most.load(Ordering::Relaxed) <= 2, "{most:?}");
    }
}
