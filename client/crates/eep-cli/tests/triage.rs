#![cfg(target_os = "linux")]

use axum::{Json, Router, routing::get};
use std::fs;
use std::process::Command;

#[tokio::test]
async fn standalone_cli_collects_a_verified_archive() {
    let empty = || async { Json(serde_json::json!([])) };
    let app = Router::new()
        .route("/api/v1/events", get(empty))
        .route("/api/v1/persistence", get(empty))
        .route("/api/v1/quarantine", get(empty));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    let dir = tempfile::tempdir().expect("tempdir");
    let archive = dir.path().join("eep-triage.tar.gz");
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_eep-cli"))
        .arg("--socket")
        .arg(format!("http://{address}"))
        .args(["triage", "--output"])
        .arg(&archive)
        .output()
        .await
        .expect("run triage");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let extracted = dir.path().join("extracted");
    fs::create_dir(&extracted).expect("extract directory");
    assert!(
        Command::new("tar")
            .args(["-xzf"])
            .arg(&archive)
            .arg("-C")
            .arg(&extracted)
            .status()
            .expect("tar")
            .success()
    );
    assert!(
        Command::new("sha256sum")
            .args(["-c", "SHA256SUMS"])
            .current_dir(&extracted)
            .output()
            .expect("sha256sum")
            .status
            .success()
    );
    for artifact in [
        "processes.jsonl",
        "network-sockets.txt",
        "kernel-modules.txt",
        "persistence.json",
        "nftables.txt",
        "protection-events.json",
        "quarantine.json",
        "agent-journal.txt",
        "collection-errors.txt",
    ] {
        assert!(extracted.join(artifact).is_file(), "{artifact} missing");
    }
    server.abort();
}
