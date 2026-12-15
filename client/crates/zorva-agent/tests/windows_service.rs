//! End-to-end test of the Windows agent service.
//!
//! The test installs the real `zorvad` binary as a service, starts and stops it
//! with bounded waits, and reads the applied policy from the local status
//! interface. It runs only on an elevated Windows host, so it is ignored by
//! default. The Windows CI job runs it with `--ignored`.

#![cfg(windows)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use windows_service::service::ServiceState;
use zorva_agent::windows_host;

const POLICY_KEY: &str = "ci.offline-marker";
const STATUS_URL: &str = "http://127.0.0.1:47821/v1/status";
const STATUS_TIMEOUT: Duration = Duration::from_secs(60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Must be set to this exact value. It confirms that the job runs on a dedicated, elevated runner.
const OPT_IN_VALUE: &str = "dedicated-elevated-runner";
const OPT_IN_VARIABLE: &str = "ZORVA_WINDOWS_SERVICE_TEST";

fn run_zorvad(argument: &str) {
    let status = Command::new(env!("CARGO_BIN_EXE_zorvad"))
        .arg(argument)
        .stdin(Stdio::null())
        .status()
        .expect("run zorvad");
    assert!(status.success(), "zorvad {argument} failed: {status}");
}

/// Polls the status endpoint until it answers or the timeout expires.
async fn status_policy_value() -> Result<serde_json::Value, String> {
    let deadline = Instant::now() + STATUS_TIMEOUT;
    let client = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .build()
        .map_err(|error| error.to_string())?;
    loop {
        match client.get(STATUS_URL).send().await {
            Ok(response) if response.status().is_success() => {
                return response.json().await.map_err(|error| error.to_string());
            }
            Ok(response) => return Err(format!("status returned {}", response.status())),
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(error) => return Err(format!("status not reachable in time: {error}")),
        }
    }
}

async fn assert_offline_policy_is_applied() {
    let status = status_policy_value().await.expect("status endpoint");
    assert_eq!(status["device"]["enrollment"], "standalone", "{status}");
    assert_eq!(
        status["device"]["spec"]["policies"][POLICY_KEY], "local",
        "the local policy file must be applied without enrolment: {status}"
    );
}

struct Installation(std::path::PathBuf);

impl Drop for Installation {
    fn drop(&mut self) {
        if windows_host::current_state().is_ok() && windows_host::uninstall().is_err() {
            return;
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
#[ignore = "installs and runs the Windows service; run only by the elevated Windows CI job"]
async fn service_applies_local_policy_offline_and_after_restart() {
    assert_eq!(
        std::env::var(OPT_IN_VARIABLE).as_deref(),
        Ok(OPT_IN_VALUE),
        "set {OPT_IN_VARIABLE}={OPT_IN_VALUE} on a dedicated elevated runner to run this test"
    );
    // Abort rather than touch an existing installation. The test never removes a
    // registration or data folder that it did not create.
    let folder = windows_host::program_data_dir();
    assert!(
        std::fs::symlink_metadata(&folder).is_err(),
        "{} already exists; remove it on this dedicated runner before the test",
        folder.display()
    );
    assert!(
        windows_host::current_state().is_err(),
        "the Zorva agent service is already registered; remove it before the test"
    );

    run_zorvad("--install-service");
    let _cleanup = Installation(folder.clone());
    std::fs::write(
        folder.join("agent-policy.json"),
        format!("{{\"policies\":{{\"{POLICY_KEY}\":\"local\"}}}}"),
    )
    .expect("write local policy");

    if let Err(error) = windows_host::start() {
        let diagnostic =
            std::fs::read_to_string(folder.join("service-last-error.txt")).unwrap_or_default();
        panic!("service start failed: {error}, {diagnostic}");
    }
    assert_offline_policy_is_applied().await;
    windows_host::stop().expect("service stops within its bounded wait");
    assert_eq!(
        windows_host::current_state().expect("state"),
        ServiceState::Stopped
    );

    // A restart without any network reads the same policy from disk.
    windows_host::start().expect("service restarts");
    assert_offline_policy_is_applied().await;
    windows_host::stop().expect("service stops again");

    assert_eq!(
        windows_host::start_type().expect("start type"),
        windows_service::service::ServiceStartType::AutoStart
    );
    // Request removal immediately, without waiting for Running.
    let start = Command::new(
        std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("sc.exe"),
    )
    .args(["start", windows_host::SERVICE_NAME])
    .status()
    .expect("request asynchronous service start");
    assert!(start.success());
    run_zorvad("--uninstall-service");
    assert!(
        windows_host::current_state().is_err(),
        "service must be removed"
    );
}
