//! Stop of the server with a time limit for open requests.

use std::io;
use std::time::Duration;

/// Time for open requests after the stop signal. Each enrolled agent has a command stream that
/// never ends, so the server cannot wait for all requests.
pub(crate) const LIMIT: Duration = Duration::from_secs(5);

/// Runs `server` until it ends, or until `limit` after `signal`.
///
/// The server must also get the signal, to refuse new connections and to finish open requests.
pub(crate) async fn with_limit(
    server: impl Future<Output = io::Result<()>>,
    signal: impl Future<Output = ()>,
    limit: Duration,
) -> io::Result<()> {
    tokio::select! {
        result = server => result,
        () = async { signal.await; tokio::time::sleep(limit).await } => {
            tracing::info!("the server closes the open connections and stops");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, routing::get};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::sync::watch;

    /// Starts a server with a stream that never ends and a slow request.
    async fn start(
        limit: Duration,
    ) -> (
        std::net::SocketAddr,
        watch::Sender<bool>,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let endless = || async {
            let (mut writer, reader) = tokio::io::duplex(16);
            tokio::spawn(async move {
                writer.write_all(b"start").await.unwrap();
                std::future::pending::<()>().await;
            });
            Body::new(tower_http::services::fs::AsyncReadBody::with_capacity(
                reader, 16,
            ))
        };
        let slow = || async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            "finished"
        };
        let app = Router::new()
            .route("/endless", get(endless))
            .route("/slow", get(slow));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = watch::channel(false);
        let signal = |mut stopped: watch::Receiver<bool>| async move {
            stopped.wait_for(|stop| *stop).await.unwrap();
        };
        let server = axum::serve(listener, app).with_graceful_shutdown(signal(stopped.clone()));
        let task = tokio::spawn(with_limit(server.into_future(), signal(stopped), limit));
        (address, stop, task)
    }

    async fn request(address: std::net::SocketAddr, path: &str) -> tokio::net::TcpStream {
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        client
    }

    #[tokio::test]
    async fn a_stream_that_never_ends_does_not_stop_the_shutdown() {
        let (address, stop, task) = start(Duration::from_millis(100)).await;
        let mut client = request(address, "/endless").await;
        client.read_u8().await.unwrap();
        stop.send_replace(true);
        let result = tokio::time::timeout(Duration::from_secs(5), task).await;
        result.expect("the server stops").unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_open_request_can_finish_after_the_stop_signal() {
        let (address, stop, task) = start(Duration::from_secs(20)).await;
        let mut client = request(address, "/slow").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send_replace(true);
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert!(answer.ends_with("finished"), "{answer}");
        let result = tokio::time::timeout(Duration::from_secs(5), task).await;
        result
            .expect("the server does not wait for the limit")
            .unwrap()
            .unwrap();
    }
}
