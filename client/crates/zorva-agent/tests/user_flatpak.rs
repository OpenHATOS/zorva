//! Exercises the user collector binary against a real Unix socket.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use zorva_agent::{ServiceConfig, ServiceState, auth::PeerConnectInfo, build_router};

#[tokio::test]
async fn user_collector_reports_over_authenticated_unix_socket() {
    let directory =
        std::env::temp_dir().join(format!("zorva-user-binary-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let executable = directory.join("flatpak");
    std::fs::write(&executable, r#"#!/bin/sh
[ "$1" = list ] && [ "$2" = --user ] || exit 7
case "$3" in
 --app) printf 'org.example.User\tApp\t1\tstable\tremote\tuser\t\n' ;;
 --runtime) [ "$4" = --all ] || exit 8; printf 'org.example.Runtime\tRuntime\t2\tstable\tremote\tuser\n' ;;
 *) exit 9 ;;
esac
"#).unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = directory.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let router = build_router(ServiceState::new(&ServiceConfig::default()));
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<PeerConnectInfo>(),
        )
        .await
        .unwrap();
    });
    let status = tokio::process::Command::new(env!("CARGO_BIN_EXE_zorvad"))
        .arg("--report-user-flatpaks")
        .env("PATH", &directory)
        .env("ZORVA_USER_FLATPAK_SOCKET", &socket)
        .status()
        .await
        .unwrap();
    assert!(status.success());
    let client = zorva_ipc::LocalServiceClient::new(socket.to_str().unwrap()).unwrap();
    let inventory = client.flatpaks().await.unwrap();
    assert_eq!(inventory.user_inventories.len(), 1);
    let user = &inventory.user_inventories[0];
    assert!(user.apps_collected && user.runtimes_collected);
    assert_eq!(user.apps[0].app_id, "org.example.User");
    assert_eq!(user.runtimes[0].runtime_id, "org.example.Runtime");
    server.abort();
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
#[ignore = "requires a prepared isolated real Flatpak installation"]
async fn real_user_flatpak_inventory_matches_local_advisory() {
    let user_dir =
        std::env::var_os("ZORVA_TEST_FLATPAK_USER_DIR").expect("prepared Flatpak installation");
    let directory =
        std::env::temp_dir().join(format!("zorva-real-user-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let cache = directory.join("osv.json");
    std::fs::write(&cache, r#"[{"id":"CVE-2026-12345","affected":[{"package":{"name":"org.example.ZorvaTest","ecosystem":"Flatpak"},"versions":["1.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]},{"id":"CVE-2026-12346","affected":[{"package":{"name":"org.example.ZorvaUnversioned","ecosystem":"Flatpak"},"versions":["1.0"]}]}]"#).unwrap();
    let socket = directory.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let state = ServiceState::new(&ServiceConfig {
        advisory_cache_path: cache,
        ..ServiceConfig::default()
    });
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<PeerConnectInfo>(),
        )
        .await
        .unwrap();
    });
    let status = tokio::process::Command::new(env!("CARGO_BIN_EXE_zorvad"))
        .arg("--report-user-flatpaks")
        .env("FLATPAK_USER_DIR", user_dir)
        .env("ZORVA_USER_FLATPAK_SOCKET", &socket)
        .status()
        .await
        .unwrap();
    assert!(status.success());
    let client = zorva_ipc::LocalServiceClient::new(socket.to_str().unwrap()).unwrap();
    let inventory = client.flatpaks().await.unwrap();
    let report = &inventory.user_inventories[0];
    assert!(report.apps_collected && report.runtimes_collected);
    assert!(
        report
            .apps
            .iter()
            .any(|app| app.app_id == "org.example.ZorvaTest" && app.version == "1.0")
    );
    assert!(
        report
            .apps
            .iter()
            .any(|app| { app.app_id == "org.example.ZorvaUnversioned" && app.version.is_empty() })
    );
    assert!(
        report.runtimes.iter().any(
            |runtime| runtime.runtime_id == "org.example.Platform" && runtime.version.is_none()
        )
    );
    let vulnerabilities = client.vulnerabilities().await.unwrap();
    assert!(
        vulnerabilities
            .findings
            .iter()
            .any(|finding| finding.package == "org.example.ZorvaTest"
                && finding
                    .advisory
                    .cves
                    .iter()
                    .any(|cve| cve == "CVE-2026-12345")),
        "vulnerability report: {vulnerabilities:?}"
    );
    assert_eq!(
        vulnerabilities.user_flatpak_coverage[0].apps_unversioned,
        Some(1)
    );
    assert!(
        vulnerabilities
            .findings
            .iter()
            .all(|finding| finding.package != "org.example.ZorvaUnversioned")
    );
    assert_eq!(
        vulnerabilities.user_flatpak_coverage[0].runtimes_unversioned,
        Some(1)
    );
    assert_eq!(
        vulnerabilities.unsupported_range_advisories,
        ["CVE-2026-12345:org.example.ZorvaTest"]
    );
    server.abort();
    std::fs::remove_dir_all(directory).unwrap();
}
