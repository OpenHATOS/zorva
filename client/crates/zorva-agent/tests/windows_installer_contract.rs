//! Keeps the MSI source in step with the names that the agent uses.
//!
//! Behavior is checked by the Windows lifecycle tests on Windows CI. This file
//! only guards the names, so a rename in `windows_host` or `windows_sign_in`
//! cannot silently leave the installer registering the old name.

use std::path::PathBuf;

fn installer_source() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/windows/zorva.wxs");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("missing installer source {}: {error}", path.display()))
}

#[test]
fn installer_names_match_the_agent_service_and_sign_in_value() {
    // Literal copies of windows_host::SERVICE_NAME and windows_sign_in::SIGN_IN_VALUE_NAME.
    // Those modules compile only on Windows, and the lifecycle test checks the real constants.
    let source = installer_source();
    assert!(
        source.contains(r#"Name="ZorvaAgent""#),
        "the MSI must register the service name the agent uses"
    );
    assert!(
        source.contains(r#"Name="ZorvaDeviceStatus""#),
        "the MSI must write the sign-in Run value the agent uses"
    );
    assert!(
        source.contains(r#"Arguments="--service""#),
        "the MSI must pass the service argument the agent expects"
    );
}

#[test]
fn prepare_data_folder_runs_only_before_services_are_installed() {
    let source = installer_source();
    let schedule = source
        .lines()
        .find(|line| line.contains(r#"<Custom Action="PrepareDataFolder""#))
        .expect("the protected-folder step must be scheduled");
    assert!(
        schedule.contains(r#"Before="InstallServices""#),
        "{schedule}"
    );
    assert!(
        !schedule.contains("After="),
        "a Custom element takes only one of Before or After: {schedule}"
    );
}
