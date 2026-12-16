//! End-to-end test of the Windows agent service.
//!
//! The test installs the real `zorvad` binary as a service, starts and stops it
//! with bounded waits, and reads the sanitized status snapshot from the local
//! status pipe. It also checks the sign-in view text and its registration. It runs
//! only on an elevated Windows host, so it is ignored by default. The Windows CI
//! job runs it with `--ignored`.

#![cfg(windows)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tokio::net::windows::named_pipe::ClientOptions;
use windows_service::service::{ServiceStartType, ServiceState};
use zorva_agent::{windows_host, windows_sign_in};
use zorva_core::{CheckStatus, DeviceState, EnrollmentState};
use zorva_ipc::windows_status::{
    WINDOWS_STATUS_PIPE_NAME, WindowsStatusError, WindowsStatusSnapshot, read_windows_status,
};

const POLICY_KEY: &str = "ci.offline-marker";
/// The two service tests install the same service, so they must not run at the same time.
static SERVICE_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// The four built-in Windows checks that the agent applies without a policy file.
const BASELINE_CHECKS: [&str; 4] = [
    "windows.firewall.enabled",
    "windows.defender.realtime",
    "windows.disk.protected",
    "windows.update.restart",
];
/// Bound for the first read after start. The pipe exists before the service reports running.
const FIRST_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound for the pipe to disappear after a stop.
const DOWNTIME_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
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

/// Reads the status snapshot. Retries while the pipe is not yet published, up to `timeout`.
async fn read_status_within(
    timeout: Duration,
) -> Result<WindowsStatusSnapshot, WindowsStatusError> {
    let deadline = Instant::now() + timeout;
    loop {
        match read_windows_status(WINDOWS_STATUS_PIPE_NAME).await {
            Err(WindowsStatusError::Unavailable) if Instant::now() < deadline => {
                tokio::time::sleep(POLL_INTERVAL).await;
            }
            result => return result,
        }
    }
}

/// Waits until the status pipe disappears, which is the observable effect of a stopped service.
async fn wait_until_unavailable(timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        match read_windows_status(WINDOWS_STATUS_PIPE_NAME).await {
            Err(WindowsStatusError::Unavailable) => return,
            Ok(_) if Instant::now() < deadline => tokio::time::sleep(POLL_INTERVAL).await,
            Err(error)
                if Instant::now() < deadline && !matches!(error, WindowsStatusError::Denied) =>
            {
                tokio::time::sleep(POLL_INTERVAL).await;
            }
            other => panic!("status pipe still answers after the stop: {other:?}"),
        }
    }
}

fn assert_offline_policy_is_applied(snapshot: &WindowsStatusSnapshot) {
    assert_eq!(snapshot.schema_version, 1, "{snapshot:?}");
    assert_eq!(
        snapshot.manager.enrollment,
        EnrollmentState::Standalone,
        "{snapshot:?}"
    );
    assert_eq!(snapshot.manager.host, None, "{snapshot:?}");
    assert!(
        snapshot.data_shared.is_empty(),
        "nothing is shared without a manager: {snapshot:?}"
    );
    assert_eq!(
        snapshot.policy.source,
        zorva_ipc::windows_status::PolicySource::LocalFile,
        "the local policy file must be applied without enrolment: {snapshot:?}"
    );
    // The marker is not a known boolean setting, so its value must be redacted.
    let setting = snapshot
        .settings
        .items
        .iter()
        .find(|setting| setting.name == POLICY_KEY);
    assert!(
        setting.is_some_and(|setting| setting.value.is_none()),
        "{POLICY_KEY} must be listed with its value redacted: {snapshot:?}"
    );
    assert!(!snapshot.settings.truncated, "{snapshot:?}");
}

/// Checks the built-in baseline that starts without a policy file.
///
/// The dedicated CI runner is Windows Server, which the baseline excludes. The native
/// reader reads the edition, so every baseline check is `NotApplicable`. None of them
/// is a pass, and the device is not compliant.
fn assert_builtin_baseline_is_applied(snapshot: &WindowsStatusSnapshot) {
    assert_eq!(snapshot.schema_version, 1, "{snapshot:?}");
    assert_eq!(
        snapshot.manager.enrollment,
        EnrollmentState::Standalone,
        "{snapshot:?}"
    );
    assert_eq!(
        snapshot.policy.source,
        zorva_ipc::windows_status::PolicySource::BuiltInBaseline,
        "the baseline must be applied on startup without a file: {snapshot:?}"
    );
    assert!(snapshot.results.evaluated, "{snapshot:?}");
    assert_eq!(snapshot.results.checks.total, 4, "{snapshot:?}");
    for id in BASELINE_CHECKS {
        let line = snapshot
            .results
            .checks
            .items
            .iter()
            .find(|line| line.check_id.as_str() == id)
            .unwrap_or_else(|| panic!("missing {id}: {snapshot:?}"));
        assert_eq!(
            line.status,
            CheckStatus::NotApplicable,
            "the Server runner must be excluded: {id}: {snapshot:?}"
        );
        assert!(line.summary.is_some(), "{id}: {snapshot:?}");
        assert!(line.next_step.is_some(), "{id}: {snapshot:?}");
    }
    assert_eq!(snapshot.results.state, DeviceState::AtRisk, "{snapshot:?}");
    assert_eq!(snapshot.results.score, 0, "{snapshot:?}");
    assert_eq!(snapshot.results.pass, 0, "{snapshot:?}");
}

/// Checks that the snapshot exposes only the documented fields and no private data.
fn assert_sanitized(snapshot: &WindowsStatusSnapshot, folder: &std::path::Path) {
    let json = serde_json::to_string(snapshot).expect("encode");
    let value: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    let mut keys: Vec<&str> = value
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "agent_version",
            "data_shared",
            "generated_at",
            "manager",
            "policy",
            "report_queue",
            "results",
            "schema_version",
            "settings",
        ],
        "unexpected top-level fields"
    );
    let queue = &snapshot.report_queue;
    assert_eq!(
        value["report_queue"],
        serde_json::json!({
            "queued": queue.queued,
            "dropped_total": queue.dropped_total,
            "oldest_observed_at": queue.oldest_observed_at,
            "next_attempt_at": queue.next_attempt_at,
        }),
        "only queue counts and times are public"
    );
    let folder_text = folder.display().to_string();
    for private in [
        folder_text.as_str(),
        "enrollment_token",
        "agent-policy.json",
        "state.json",
        "BEGIN",
        "PRIVATE",
    ] {
        assert!(!json.contains(private), "status leaked {private:?}: {json}");
    }
}

struct Installation(std::path::PathBuf);

impl Drop for Installation {
    fn drop(&mut self) {
        if windows_host::current_state().is_ok() && windows_host::uninstall().is_err() {
            return;
        }
        let _ = windows_sign_in::unregister();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The Windows CI build places the CLI next to the agent.
fn check_standard_user() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        return;
    }
    let cli = std::path::Path::new(env!("CARGO_BIN_EXE_zorvad")).with_file_name("zorva-cli.exe");
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/windows_standard_user.ps1");
    let result = Command::new("powershell.exe")
        .env_remove("PSModulePath")
        .args(["-NoProfile", "-NonInteractive", "-File"])
        .arg(script)
        .arg("-Cli")
        .arg(cli)
        .status()
        .expect("start the standard account test");
    assert!(result.success(), "standard account test failed: {result}");
}

#[tokio::test]
#[ignore = "installs and runs the Windows service; run only by the elevated Windows CI job"]
async fn service_publishes_sanitized_status_offline_and_after_restart() {
    let _serial = SERVICE_SERIAL.lock().await;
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
    assert!(
        !windows_sign_in::is_registered().expect("query sign-in entry"),
        "the sign-in status entry already exists; remove it before the test"
    );

    run_zorvad("--install-service");
    let _cleanup = Installation(folder.clone());
    assert!(
        windows_sign_in::is_registered().expect("query sign-in entry"),
        "installation must register the sign-in status view"
    );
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
    let first = read_status_within(FIRST_READ_TIMEOUT)
        .await
        .expect("status pipe after start");
    assert_offline_policy_is_applied(&first);
    assert_sanitized(&first, &folder);
    check_standard_user();

    // Several sessions read at once. Each receives the same sanitized view.
    let (a, b, c) = tokio::join!(
        read_windows_status(WINDOWS_STATUS_PIPE_NAME),
        read_windows_status(WINDOWS_STATUS_PIPE_NAME),
        read_windows_status(WINDOWS_STATUS_PIPE_NAME),
    );
    for snapshot in [
        a.expect("session a"),
        b.expect("session b"),
        c.expect("session c"),
    ] {
        assert_offline_policy_is_applied(&snapshot);
    }

    // The pipe is read-only for clients: a write-capable open is refused.
    let write = ClientOptions::new()
        .read(false)
        .write(true)
        .open(WINDOWS_STATUS_PIPE_NAME);
    assert!(write.is_err(), "the status pipe must refuse write access");

    // The sign-in view shows the same sanitized text that the CLI reads.
    let text = windows_sign_in::status_text().await;
    assert!(text.contains("Policy source: local policy file"), "{text}");
    assert!(
        text.contains(&format!("{POLICY_KEY}: value not shown")),
        "{text}"
    );
    assert!(
        !text.contains(folder.display().to_string().as_str()),
        "{text}"
    );

    windows_host::stop().expect("service stops within its bounded wait");
    assert_eq!(
        windows_host::current_state().expect("state"),
        ServiceState::Stopped
    );

    // Service downtime: the pipe is gone, and the sign-in view says so.
    wait_until_unavailable(DOWNTIME_TIMEOUT).await;
    let downtime = windows_sign_in::status_text().await;
    assert!(
        downtime.contains("the Zorva agent is not running"),
        "{downtime}"
    );

    // A restart without any network reads the same local policy from disk.
    windows_host::start().expect("service restarts");
    let restarted = read_status_within(FIRST_READ_TIMEOUT)
        .await
        .expect("status pipe after restart");
    assert_offline_policy_is_applied(&restarted);
    windows_host::stop().expect("service stops again");

    assert_eq!(
        windows_host::start_type().expect("start type"),
        ServiceStartType::AutoStart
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
    assert!(
        !windows_sign_in::is_registered().expect("query sign-in entry"),
        "removal must remove the sign-in status view"
    );
    // Retry cleanup after a partial uninstall left only the Run entry.
    windows_sign_in::register(std::path::Path::new(env!("CARGO_BIN_EXE_zorvad"))).unwrap();
    run_zorvad("--uninstall-service");
    assert!(!windows_sign_in::is_registered().unwrap());
}

#[tokio::test]
#[ignore = "installs and runs the Windows service; run only by the elevated Windows CI job"]
async fn service_applies_the_windows_baseline_on_startup_without_a_policy_file() {
    let _serial = SERVICE_SERIAL.lock().await;
    assert_eq!(
        std::env::var(OPT_IN_VARIABLE).as_deref(),
        Ok(OPT_IN_VALUE),
        "set {OPT_IN_VARIABLE}={OPT_IN_VALUE} on a dedicated elevated runner to run this test"
    );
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
    assert!(
        !windows_sign_in::is_registered().expect("query sign-in entry"),
        "the sign-in status entry already exists; remove it before the test"
    );

    run_zorvad("--install-service");
    let _cleanup = Installation(folder.clone());
    // No policy file is written, so the agent must start with its built-in baseline.
    assert!(
        !folder.join("agent-policy.json").exists(),
        "the test must start without a local policy file"
    );

    if let Err(error) = windows_host::start() {
        let diagnostic =
            std::fs::read_to_string(folder.join("service-last-error.txt")).unwrap_or_default();
        panic!("service start failed: {error}, {diagnostic}");
    }
    // The agent can publish a pending snapshot before the first evaluation.
    let first = tokio::time::timeout(FIRST_READ_TIMEOUT, async {
        loop {
            let status = read_status_within(FIRST_READ_TIMEOUT)
                .await
                .expect("status pipe after start");
            if status.results.evaluated {
                break status;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
    .await
    .expect("initial baseline evaluation");
    assert_builtin_baseline_is_applied(&first);
    assert_sanitized(&first, &folder);

    // The sign-in view shows each check, its status and the built-in policy source.
    let text = windows_sign_in::status_text().await;
    assert!(
        text.contains("Policy source: built-in Windows baseline (report mode)"),
        "{text}"
    );
    assert!(text.contains("windows.firewall.enabled"), "{text}");
    assert!(
        !text.contains(folder.display().to_string().as_str()),
        "{text}"
    );

    windows_host::stop().expect("service stops within its bounded wait");
    assert_eq!(
        windows_host::current_state().expect("state"),
        ServiceState::Stopped
    );
    run_zorvad("--uninstall-service");
    assert!(
        windows_host::current_state().is_err(),
        "service must be removed"
    );
    assert!(
        !windows_sign_in::is_registered().expect("query sign-in entry"),
        "removal must remove the sign-in status view"
    );
}
