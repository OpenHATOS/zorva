//! Publishes the sanitized device status on a local, outbound-only named pipe.
//!
//! The pipe only sends. The agent never reads from a client, so there is no
//! request to parse and no operation that can change state. Each client receives
//! one snapshot and then the connection closes. The pipe rejects remote clients.
//! Its access control is the default for a pipe created by this service.

#[cfg(windows)]
use std::future::Future;
#[cfg(windows)]
use std::io;

use chrono::Utc;
use zorva_core::{CheckResult, CheckStatus, EnrollmentState, Platform};
use zorva_ipc::windows_status::{
    CheckLine, ListView, MAX_STATUS_CHECK_LINES, MAX_STATUS_FAILING_CHECKS, MAX_STATUS_NAME_CHARS,
    MAX_STATUS_SETTINGS, ManagerStatus, PolicySource, PolicyStatus, ResultsStatus, SettingStatus,
    SyncStatus, WINDOWS_STATUS_SCHEMA_VERSION, WindowsStatusSnapshot,
};

use crate::host;
use crate::{InnerState, ServiceState, local_checks_from_state, windows_baseline};

/// Policy settings whose value is safe to show. Every other setting shows only its name.
const KNOWN_BOOLEAN_SETTINGS: [&str; 2] = ["patches.auto_apply", "patches.offline_update"];

/// Most client sessions the status pipe serves at once.
pub const MAX_STATUS_SESSIONS: usize = 8;
/// Pipe instances: one per session, plus one listener that is always reserved.
pub const MAX_STATUS_INSTANCES: usize = MAX_STATUS_SESSIONS + 1;

const _: () = assert!(MAX_STATUS_INSTANCES == MAX_STATUS_SESSIONS + 1);

/// Returns the shown value of a setting. Only known boolean settings expose a value.
fn setting_value(name: &str, raw: &str) -> Option<bool> {
    if !KNOWN_BOOLEAN_SETTINGS.contains(&name) {
        return None;
    }
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// Caps a list and records how many items the agent had.
fn capped_list<T>(mut items: Vec<T>, total: usize, cap: usize) -> ListView<T> {
    items.truncate(cap);
    let truncated = items.len() < total;
    ListView {
        items,
        total: u32::try_from(total).unwrap_or(u32::MAX),
        truncated,
    }
}

/// Lists the categories that a sync sends on this platform, for an enrolled device.
///
/// Packages, firmware and Flatpak data come from Linux collectors, so they are
/// listed only where those collectors run and only when data was collected.
fn shared_categories(state: &ServiceState, guard: &InnerState) -> Vec<String> {
    let mut shared = vec![
        "device status and facts".to_owned(),
        "check results".to_owned(),
    ];
    if guard.device.platform == zorva_core::Platform::Windows {
        shared.push("Windows edition, build, architecture and agent capabilities".to_owned());
    }
    if host::runs_linux_providers(host::detect_platform()) {
        if guard.packages.is_some() {
            shared.push("package inventory".to_owned());
        }
        if guard.firmware.is_some() {
            shared.push("firmware inventory".to_owned());
        }
        if guard.flatpak.is_some() {
            shared.push("Flatpak inventory".to_owned());
        }
        if state.protection_event_sync {
            shared.push("protection events".to_owned());
        }
    }
    if !guard.device.status.tamper_events.is_empty() {
        shared.push("tamper events".to_owned());
    }
    shared
}

/// Builds one check line for the status view.
///
/// Built-in checks show their fixed summary. Other checks show none, because their
/// summaries can hold engine text. The next step is the built-in hint, or a fixed text for the status.
fn check_line(result: &CheckResult) -> CheckLine {
    let built_in = windows_baseline::is_baseline_check(&result.check_id);
    let hint = if built_in {
        result.remediation_hint.clone()
    } else {
        None
    };
    CheckLine {
        check_id: result.check_id.clone(),
        status: result.status,
        summary: built_in.then(|| result.summary.clone()),
        next_step: hint.or_else(|| generic_next_step(result.status).map(str::to_owned)),
    }
}

const fn generic_next_step(status: CheckStatus) -> Option<&'static str> {
    match status {
        CheckStatus::Pass | CheckStatus::NotApplicable => None,
        CheckStatus::Fail => Some("Review this setting in the policy."),
        CheckStatus::Unknown => {
            Some("This agent does not run this check. Check the setting by hand.")
        }
        CheckStatus::Error => {
            Some("Run the check again. If the error repeats, contact the administrator.")
        }
    }
}

fn policy_source(state: &ServiceState, guard: &InnerState) -> PolicySource {
    // Report the source of the policy that is enforced, not of the configured file.
    if guard.active_bundle.is_some() {
        PolicySource::SignedBundle
    } else if state
        .local_policy
        .as_ref()
        .is_some_and(|local| *local == guard.device.spec)
    {
        PolicySource::LocalFile
    } else if guard.device.platform == Platform::Windows
        && state.local_policy.is_none()
        && !guard.device.spec.checks.is_empty()
        && guard.device.spec == windows_baseline::standalone_spec(None, guard.device.platform)
    {
        PolicySource::BuiltInBaseline
    } else {
        PolicySource::None
    }
}

/// Builds the snapshot from the live agent state. It contains no secrets, paths or identifiers.
pub async fn snapshot(state: &ServiceState) -> WindowsStatusSnapshot {
    let now = Utc::now();
    // Read the queue before the state lock, so no lock is held across the file read.
    let report_queue = crate::report_queue::status_for(state.state_path.as_deref()).await;
    let guard = state.inner.read().await;

    let checks = local_checks_from_state(state, &guard);
    let enrollment = guard.device.enrollment;
    // Keep the host name only. Credentials, paths, ports and query strings stay on the agent.
    let host = guard
        .api_url
        .as_deref()
        .and_then(|url| reqwest::Url::parse(url).ok())
        .and_then(|url| url.host_str().map(str::to_owned));
    let sync = match (enrollment, guard.last_sync) {
        (EnrollmentState::Standalone, _) => SyncStatus::NotApplicable,
        (_, None) => SyncStatus::Never,
        (_, Some(at)) if now.signed_duration_since(at) <= chrono::Duration::hours(24) => {
            SyncStatus::Recent
        }
        (_, Some(_)) => SyncStatus::Stale,
    };

    let source = policy_source(state, &guard);
    let policy_total = guard.device.spec.policies.len();
    let settings = capped_list(
        guard
            .device
            .spec
            .policies
            .iter()
            .filter(|(name, _)| {
                name.chars().count() <= MAX_STATUS_NAME_CHARS && !name.chars().any(char::is_control)
            })
            .map(|(name, raw)| SettingStatus {
                name: name.clone(),
                value: setting_value(name, raw),
            })
            .collect(),
        policy_total,
        MAX_STATUS_SETTINGS,
    );

    let (mut pass, mut fail, mut error, mut not_applicable) = (0_u32, 0_u32, 0_u32, 0_u32);
    let mut failing = Vec::new();
    for result in &checks.results {
        match result.status {
            CheckStatus::Pass => pass = pass.saturating_add(1),
            CheckStatus::Fail => {
                fail = fail.saturating_add(1);
                if result.check_id.as_str().chars().count() <= MAX_STATUS_NAME_CHARS {
                    failing.push(result.check_id.clone());
                }
            }
            CheckStatus::Error | CheckStatus::Unknown => error = error.saturating_add(1),
            CheckStatus::NotApplicable => not_applicable = not_applicable.saturating_add(1),
        }
    }
    let failing_checks = capped_list(
        failing,
        usize::try_from(fail).unwrap_or(usize::MAX),
        MAX_STATUS_FAILING_CHECKS,
    );

    let all_lines: Vec<CheckLine> = checks.results.iter().map(check_line).collect();
    let line_total = all_lines.len();
    let check_lines = capped_list(all_lines, line_total, MAX_STATUS_CHECK_LINES);

    let data_shared = if enrollment == EnrollmentState::Enrolled {
        shared_categories(state, &guard)
    } else {
        Vec::new()
    };

    WindowsStatusSnapshot {
        schema_version: WINDOWS_STATUS_SCHEMA_VERSION,
        generated_at: now,
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        manager: ManagerStatus {
            enrollment,
            host,
            last_sync: guard.last_sync,
            sync,
        },
        policy: PolicyStatus {
            source,
            applied_sequence: guard.device.status.applied_policy_sequence,
        },
        settings,
        results: ResultsStatus {
            evaluated: !checks.results.is_empty(),
            state: checks.state,
            score: checks.score,
            pass,
            fail,
            error,
            not_applicable,
            failing_checks,
            checks: check_lines,
        },
        data_shared,
        report_queue,
    }
}

/// Publishes snapshots on the named pipe until `shutdown` completes.
///
/// The first listener is created before `shutdown` is polled for the first time.
/// The service host reports the service as running at that first poll, so the
/// status pipe is ready at that point.
///
/// # Errors
///
/// Returns an [`io::Error`] if the first listener cannot be created, for example
/// because another process already owns the pipe name.
#[cfg(windows)]
pub async fn serve_status_pipe<F>(
    pipe_name: &str,
    state: ServiceState,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_status_pipe_with_sessions(pipe_name, state, shutdown, MAX_STATUS_SESSIONS).await
}

/// Serves at most `sessions` clients at once. The pipe keeps one listener reserved, so
/// a burst of clients cannot stop the accept loop.
#[cfg(windows)]
async fn serve_status_pipe_with_sessions<F>(
    pipe_name: &str,
    state: ServiceState,
    shutdown: F,
    sessions: usize,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use tokio::sync::Semaphore;

    const PUBLISH_TIMEOUT: Duration = Duration::from_secs(5);
    const RETRY_DELAY: Duration = Duration::from_millis(250);

    let instances = sessions + 1;
    let create = |first: bool| -> io::Result<NamedPipeServer> {
        ServerOptions::new()
            .first_pipe_instance(first)
            // Outbound only: the server never reads from a client.
            .access_inbound(false)
            .reject_remote_clients(true)
            .max_instances(instances)
            .create(pipe_name)
    };

    let slots = Arc::new(Semaphore::new(sessions));
    let mut reserved = Some(create(true)?);
    tracing::info!(
        pipe = pipe_name,
        "publishing the device status on a local named pipe"
    );
    tokio::pin!(shutdown);
    loop {
        // Wait for a free session before waiting for a client. Every instance then
        // belongs to a session or to the one reserved listener, so creating the next
        // listener cannot fail because the pipe is saturated.
        let permit = tokio::select! {
            biased;
            () = &mut shutdown => return Ok(()),
            permit = Arc::clone(&slots).acquire_owned() => permit.map_err(io::Error::other)?,
        };
        let listener = match reserved.take() {
            Some(listener) => listener,
            None => match create(false) {
                Ok(listener) => listener,
                Err(error) => {
                    tracing::warn!(%error, "status pipe listener unavailable; retrying");
                    tokio::select! {
                        biased;
                        () = &mut shutdown => return Ok(()),
                        () = tokio::time::sleep(RETRY_DELAY) => continue,
                    }
                }
            },
        };
        // `biased` polls the shutdown future first on every pass, so its first poll
        // happens after the listener exists and before any client is served.
        let accepted = tokio::select! {
            biased;
            () = &mut shutdown => return Ok(()),
            result = listener.connect() => result,
        };
        // Keep a listener reserved for the next client. If this fails, the next pass retries.
        match create(false) {
            Ok(next) => reserved = Some(next),
            Err(error) => tracing::warn!(%error, "status pipe listener unavailable; retrying"),
        }
        match accepted {
            Ok(()) => {
                let state = state.clone();
                tokio::spawn(async move {
                    // The permit is held until this session ends.
                    let _permit = permit;
                    publish(listener, &state, PUBLISH_TIMEOUT).await;
                });
            }
            Err(error) => tracing::warn!(%error, "status pipe connection failed"),
        }
    }
}

/// Writes one snapshot to a connected client, bounded by `timeout`.
#[cfg(windows)]
async fn publish(
    mut connected: tokio::net::windows::named_pipe::NamedPipeServer,
    state: &ServiceState,
    timeout: std::time::Duration,
) {
    use tokio::io::AsyncWriteExt as _;

    let snapshot = snapshot(state).await;
    let Ok(bytes) = serde_json::to_vec(&snapshot) else {
        return;
    };
    // A client that stops reading must not hold the session open.
    let _ = tokio::time::timeout(timeout, connected.write_all(&bytes)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ServiceConfig;
    use std::collections::BTreeMap;
    use zorva_core::DeviceSpec;

    fn local_policy(policies: &[(&str, &str)]) -> ServiceConfig {
        ServiceConfig {
            local_policy: Some(DeviceSpec {
                policies: policies
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect::<BTreeMap<_, _>>(),
                ..DeviceSpec::default()
            }),
            ..ServiceConfig::default()
        }
    }

    #[tokio::test]
    async fn standalone_snapshot_lists_setting_names_and_the_local_policy_source() {
        let state = ServiceState::new(&local_policy(&[("ci.offline-marker", "secret-value")]));

        let snapshot = snapshot(&state).await;
        assert_eq!(snapshot.schema_version, WINDOWS_STATUS_SCHEMA_VERSION);
        assert_eq!(snapshot.manager.enrollment, EnrollmentState::Standalone);
        assert_eq!(snapshot.manager.host, None);
        assert_eq!(snapshot.manager.sync, SyncStatus::NotApplicable);
        assert_eq!(snapshot.policy.source, PolicySource::LocalFile);
        assert_eq!(snapshot.settings.items.len(), 1);
        assert_eq!(snapshot.settings.items[0].name, "ci.offline-marker");
        assert!(!snapshot.settings.truncated);
        assert_eq!(snapshot.data_shared, Vec::<String>::new());
        assert!(!snapshot.results.evaluated);
        let json = serde_json::to_string(&snapshot).expect("encode");
        assert!(!json.contains("secret-value"));
    }

    #[tokio::test]
    async fn known_boolean_settings_show_values_and_arbitrary_settings_are_redacted() {
        let state = ServiceState::new(&local_policy(&[
            ("patches.auto_apply", "true"),
            ("patches.offline_update", "0"),
            ("patches.min_severity", "critical-only-value"),
            ("ci.offline-marker", "local"),
        ]));

        let snapshot = snapshot(&state).await;
        let shown: Vec<(&str, Option<bool>)> = snapshot
            .settings
            .items
            .iter()
            .map(|setting| (setting.name.as_str(), setting.value))
            .collect();
        assert_eq!(
            shown,
            [
                ("ci.offline-marker", None),
                ("patches.auto_apply", Some(true)),
                ("patches.min_severity", None),
                ("patches.offline_update", Some(false)),
            ]
        );
        let json = serde_json::to_string(&snapshot).expect("encode");
        assert!(!json.contains("critical-only-value"));
        assert!(!json.contains("\"local\""));
    }

    #[test]
    fn unknown_boolean_text_is_redacted_for_a_known_setting() {
        assert_eq!(setting_value("patches.auto_apply", "maybe"), None);
        assert_eq!(setting_value("patches.auto_apply", " TRUE "), None);
        assert_eq!(setting_value("ci.offline-marker", "true"), None);
    }

    #[tokio::test]
    async fn settings_with_control_characters_are_omitted() {
        let state = ServiceState::new(&local_policy(&[("bad\0name", "x"), ("bad\nname", "x")]));
        let settings = snapshot(&state).await.settings;
        assert_eq!(settings.items.len(), 0);
        assert!(settings.truncated);
    }

    #[tokio::test]
    async fn long_settings_list_reports_how_many_were_left_out() {
        let names: Vec<String> = (0..MAX_STATUS_SETTINGS + 6)
            .map(|index| format!("ci.bulk-{index:03}"))
            .collect();
        let policies: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "x")).collect();
        let state = ServiceState::new(&local_policy(&policies));

        let snapshot = snapshot(&state).await;
        assert_eq!(snapshot.settings.items.len(), MAX_STATUS_SETTINGS);
        assert_eq!(snapshot.settings.total as usize, MAX_STATUS_SETTINGS + 6);
        assert!(snapshot.settings.truncated);
    }

    #[test]
    fn capped_list_marks_truncation_when_items_are_dropped() {
        let within = capped_list(vec![1, 2], 2, 4);
        assert!(!within.truncated);
        let capped = capped_list(vec![1, 2, 3, 4], 4, 2);
        assert_eq!(capped.items, [1, 2]);
        assert_eq!(capped.total, 4);
        assert!(capped.truncated);
        // Items dropped by a length filter still count as left out.
        let filtered = capped_list(vec![1], 3, 4);
        assert!(filtered.truncated);
    }

    #[tokio::test]
    async fn snapshot_keeps_only_the_manager_host_and_no_credentials() {
        let state = ServiceState::new(&ServiceConfig {
            api_url: Some(
                "https://deploy:pw-secret@mgmt.example.test:8443/api?token=url-secret".to_owned(),
            ),
            enrollment_token: Some("enrol-secret".to_owned()),
            ..ServiceConfig::default()
        });

        let snapshot = snapshot(&state).await;
        assert_eq!(snapshot.manager.host.as_deref(), Some("mgmt.example.test"));
        assert_eq!(snapshot.manager.enrollment, EnrollmentState::Pending);
        assert_eq!(snapshot.manager.sync, SyncStatus::Never);
        assert_eq!(snapshot.data_shared, Vec::<String>::new());

        let json = serde_json::to_string(&snapshot).expect("encode");
        for secret in [
            "deploy",
            "pw-secret",
            // A timestamp can contain the same four digits in its fractional seconds.
            ":8443",
            "\"8443\"",
            "/api",
            "url-secret",
            "enrol-secret",
        ] {
            assert!(!json.contains(secret), "snapshot included a private field");
        }
    }

    #[tokio::test]
    async fn pending_manager_without_a_signed_bundle_reports_no_policy_source() {
        // The local policy file applies only without a management URL, so this device reports no policy.
        let state = ServiceState::new(&ServiceConfig {
            api_url: Some("https://mgmt.example.test".to_owned()),
            ..local_policy(&[("ci.offline-marker", "local")])
        });

        let snapshot = snapshot(&state).await;
        assert_eq!(snapshot.manager.sync, SyncStatus::Never);
        assert_eq!(snapshot.policy.source, PolicySource::None);
        assert_eq!(snapshot.settings.items.len(), 0);
    }

    #[tokio::test]
    async fn enrolled_snapshot_lists_the_base_categories_and_no_uncollected_inventory() {
        let state = ServiceState::new(&ServiceConfig {
            api_url: Some("https://mgmt.example.test".to_owned()),
            ..ServiceConfig::default()
        });
        state.inner.write().await.device.enrollment = EnrollmentState::Enrolled;

        let snapshot = snapshot(&state).await;
        assert!(
            snapshot
                .data_shared
                .contains(&"device status and facts".to_owned())
        );
        assert!(snapshot.data_shared.contains(&"check results".to_owned()));
        // Nothing was collected in this test, so no inventory is reported.
        assert!(
            !snapshot
                .data_shared
                .iter()
                .any(|item| item.contains("inventory"))
        );
    }

    #[cfg(windows)]
    mod pipe {
        use super::*;
        use std::time::{Duration, Instant};
        use tokio::net::windows::named_pipe::ClientOptions;
        use zorva_ipc::windows_status::{WindowsStatusError, read_windows_status};

        const WAIT: Duration = Duration::from_secs(10);

        async fn read_when_published(name: &str) -> WindowsStatusSnapshot {
            let deadline = Instant::now() + WAIT;
            loop {
                match read_windows_status(name).await {
                    Ok(snapshot) => return snapshot,
                    Err(WindowsStatusError::Unavailable) if Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Err(error) => panic!("status not published: {error}"),
                }
            }
        }

        fn test_pipe_name() -> String {
            format!(r"\\.\pipe\zorva-status-test-{}", uuid::Uuid::new_v4())
        }

        #[tokio::test]
        async fn readers_receive_the_snapshot_and_no_client_can_write() {
            let name = test_pipe_name();
            assert!(matches!(
                read_windows_status(&name).await,
                Err(WindowsStatusError::Unavailable)
            ));

            let state = ServiceState::new(&local_policy(&[("ci.pipe-marker", "local")]));
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn({
                let name = name.clone();
                async move {
                    serve_status_pipe(&name, state, async {
                        let _ = stopped.await;
                    })
                    .await
                }
            });

            // Several readers at once: each receives the same policy view.
            let first = read_when_published(&name).await;
            let (a, b) = tokio::join!(read_windows_status(&name), read_windows_status(&name));
            for snapshot in [a.expect("reader a"), b.expect("reader b"), first] {
                assert_eq!(snapshot.settings.items[0].name, "ci.pipe-marker");
                assert_eq!(snapshot.policy.source, PolicySource::LocalFile);
            }

            // The pipe grants read access only, so a write-capable open is refused.
            let write = ClientOptions::new().read(false).write(true).open(&name);
            assert!(write.is_err(), "the status pipe must refuse write access");

            stop.send(()).expect("server still running");
            server
                .await
                .expect("server task")
                .expect("server stops after shutdown");
        }

        #[tokio::test]
        async fn a_burst_beyond_the_session_limit_keeps_the_pipe_serving() {
            let name = test_pipe_name();
            let state = ServiceState::new(&local_policy(&[("ci.burst-marker", "local")]));
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn({
                let name = name.clone();
                async move {
                    serve_status_pipe_with_sessions(
                        &name,
                        state,
                        async {
                            let _ = stopped.await;
                        },
                        2,
                    )
                    .await
                }
            });
            // Wait for the first listener before the burst.
            let _ = read_when_published(&name).await;

            // Far more clients than sessions, each on its own task.
            let clients: Vec<_> = (0..12)
                .map(|_| {
                    let name = name.clone();
                    tokio::spawn(async move { read_windows_status(&name).await })
                })
                .collect();
            let mut any_served = false;
            for client in clients {
                any_served |= client.await.expect("client task").is_ok();
            }
            assert!(any_served, "at least one client must receive the snapshot");
            assert!(
                !server.is_finished(),
                "saturation must not stop the status pipe"
            );

            // After the burst, a new client is served again.
            let after = read_when_published(&name).await;
            assert_eq!(after.settings.items[0].name, "ci.burst-marker");

            stop.send(()).expect("server still running");
            server
                .await
                .expect("server task")
                .expect("server stops after shutdown");
        }
    }
}
