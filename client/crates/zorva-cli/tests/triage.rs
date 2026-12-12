#![cfg(target_os = "linux")]

#[path = "../src/proc_snapshot.rs"]
mod proc_snapshot;

use axum::{Json, Router, routing::get};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn process_snapshot_tolerates_missing_and_unreadable_entries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let proc_root = dir.path().join("proc");
    fs::create_dir_all(proc_root.join("42")).expect("process directory");
    fs::write(proc_root.join("42/status"), "Name:\tfixture\nPPid:\t7\n").expect("status");
    fs::write(proc_root.join("42/cmdline"), b"fixture\0--option\0").expect("cmdline");
    fs::create_dir_all(proc_root.join("43/cmdline")).expect("unreadable cmdline");
    fs::create_dir(proc_root.join("not-a-pid")).expect("nonprocess entry");

    let mut output = Vec::new();
    proc_snapshot::write_processes(&proc_root, &mut output).expect("snapshot");
    let records: Vec<serde_json::Value> = String::from_utf8(output)
        .expect("UTF-8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("process JSON"))
        .collect();
    let valid = records
        .iter()
        .find(|entry| entry["pid"] == 42)
        .expect("valid process");
    assert_eq!(valid["ppid"], 7);
    assert_eq!(valid["command"], "fixture --option");
    let unavailable = records
        .iter()
        .find(|entry| entry["pid"] == 43)
        .expect("other process");
    assert!(unavailable["command"].is_null());
    assert!(proc_snapshot::write_processes(&dir.path().join("missing"), Vec::new()).is_err());
}

#[tokio::test]
async fn cli_creates_private_verified_archive_without_overwriting() {
    let empty = || async { Json(serde_json::json!([])) };
    let app = Router::new()
        .route("/v1/protect/events", get(empty))
        .route("/v1/protect/persistence", get(empty))
        .route("/v1/protect/quarantine", get(empty));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });

    let dir = tempfile::tempdir().expect("tempdir");
    let output = dir.path().join("triage.tar.gz");
    let invoke = || {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_zorva-cli"));
        command
            .arg("--service-url")
            .arg(format!("http://{address}"))
            .arg("--json")
            .args(["triage", "--output"])
            .arg(&output);
        command
    };
    let result = invoke().output().await.expect("run triage");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).expect("report");
    assert_eq!(
        report["output"].as_str().expect("output"),
        output.display().to_string()
    );
    assert_eq!(
        fs::metadata(&output).expect("archive").permissions().mode() & 0o777,
        0o600
    );

    let extracted = dir.path().join("extracted");
    fs::create_dir(&extracted).expect("extract directory");
    assert!(
        Command::new("tar")
            .args(["-xzf"])
            .arg(&output)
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
    assert_eq!(
        fs::read_to_string(extracted.join("protection-events.json")).expect("events"),
        "[]"
    );

    let before = fs::read(&output).expect("archive before");
    let second = invoke().output().await.expect("repeat triage");
    assert!(!second.status.success());
    assert_eq!(fs::read(&output).expect("archive after"), before);
    server.abort();
}
