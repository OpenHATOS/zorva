//! Verify the real server starts while its optional telemetry store is down.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn server_is_ready_when_telemetry_store_is_unreachable() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let child = Command::new(env!("CARGO_BIN_EXE_zorva-server"))
        .env("MDM_API_BIND", address.to_string())
        .env("ZORVA_O2_URL", "http://127.0.0.1:0")
        .env("ZORVA_O2_USER", "test-user")
        .env("ZORVA_O2_PASSWORD", "test-password")
        .env_remove("DATABASE_URL")
        .env_remove("ZORVA_PUBLIC_ENROLL_BIND")
        .env_remove("ZORVA_TLS_CERT_PATH")
        .env_remove("ZORVA_TLS_KEY_PATH")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server(child);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(response) = client.get(format!("http://{address}/readyz")).send().await {
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            break;
        }
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "server exited before it became ready"
        );
        assert!(Instant::now() < deadline, "server did not become ready");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
