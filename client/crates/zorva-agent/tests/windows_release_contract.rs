//! Keeps the Windows release workflow in step with the pilot publication rules.
//!
//! The workflow runs only for a Windows release tag, so its behavior is checked
//! on Windows CI when a tag is pushed. These checks read its text on every run.
//! They stop a change that removes a gate or marks a pilot build as the latest
//! release. Each job is read as text, because the workflow uses no YAML parser
//! dependency in this workspace.

use std::path::PathBuf;

fn workflow() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../.github/workflows/windows-release.yml");
    let source = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("missing release workflow {}: {error}", path.display()));
    normalize_line_endings(&source)
}

fn normalize_line_endings(source: &str) -> String {
    source.replace("\r\n", "\n")
}

#[test]
fn workflow_checks_accept_windows_line_endings() {
    let source = workflow();
    let windows_source = source.replace('\n', "\r\n");
    assert_eq!(normalize_line_endings(&windows_source), source);
}

/// Returns the text of one job, from its key to the key of the next job.
fn job<'a>(source: &'a str, name: &str, next: Option<&str>) -> &'a str {
    let heading = format!("\n  {name}:\n");
    let start = source
        .find(&heading)
        .unwrap_or_else(|| panic!("the workflow must define the {name} job"));
    let rest = &source[start..];
    let end = match next {
        Some(next) => rest
            .find(&format!("\n  {next}:\n"))
            .unwrap_or_else(|| panic!("the {name} job must be followed by {next}")),
        None => rest.len(),
    };
    &rest[..end]
}

#[test]
fn the_workflow_runs_only_for_windows_release_tags_and_grants_no_default_rights() {
    let source = workflow();
    assert!(
        source.contains("- 'windows-v[0-9]+.[0-9]+.[0-9]+'"),
        "the tag filter must match windows-v0.2.0 and no other tag"
    );
    assert!(
        source.contains("\npermissions: {}\n"),
        "the workflow must grant no permissions by default"
    );
}

#[test]
fn the_pilot_build_is_published_as_a_prerelease_that_is_not_latest() {
    let source = workflow();
    let publish = job(&source, "publish", None);
    let create = publish
        .split("gh release create")
        .nth(1)
        .expect("the publish job must create the release");
    assert!(
        create.contains("--prerelease \\"),
        "the release must be marked as a prerelease: {create}"
    );
    assert!(
        create.contains("--latest=false \\"),
        "the release must not be marked as the latest release: {create}"
    );
    assert!(
        !create.contains("--latest=true") && !create.contains("--draft"),
        "the release must not be the latest release or a draft: {create}"
    );
    assert!(
        create.contains("--verify-tag \\"),
        "the release must fail when its tag is missing"
    );
    assert!(
        create.contains("General availability is on hold"),
        "the release notes must say that general availability is on hold"
    );
}

#[test]
fn the_publish_job_waits_for_every_gate_and_uploads_the_tested_files() {
    let source = workflow();
    let publish = job(&source, "publish", None);
    assert!(
        publish.contains("needs: [build, lifecycle-test, verify]"),
        "publication must wait for the build, the lifecycle test and the attestation check"
    );
    assert!(
        publish.contains("name: release-files") && publish.contains("path: dist"),
        "the publish job must upload the files that the gates checked"
    );
    assert!(
        publish.contains("dist/zorva-device-agent-*-x64.msi")
            && publish.contains("dist/zorvad.exe")
            && publish.contains("dist/zorva-cli.exe"),
        "the release must contain the MSI and both executables"
    );
}

#[test]
fn the_release_gates_stay_in_the_workflow() {
    let source = workflow();

    let lifecycle = job(&source, "lifecycle-test", Some("attest"));
    assert!(
        lifecycle.contains("needs: build"),
        "the lifecycle test must follow the build"
    );
    assert!(
        lifecycle.contains("deploy/windows/tests/Test-ZorvaMsi.ps1"),
        "the lifecycle test must run the MSI lifecycle script"
    );

    let attest = job(&source, "attest", Some("verify"));
    assert!(
        attest.contains("needs: [build, lifecycle-test]"),
        "the attestation must wait for the build and the lifecycle test"
    );
    for subject in [
        "dist/zorva-device-agent-*-x64.msi",
        "dist/zorvad.exe",
        "dist/zorva-cli.exe",
    ] {
        assert!(
            attest.contains(subject),
            "the attestation must cover {subject}"
        );
    }

    let verify = job(&source, "verify", Some("publish"));
    assert!(
        verify.contains("needs: attest"),
        "the verification must follow the attestation"
    );
    assert!(
        verify.contains(
            "for file in dist/zorva-device-agent-*-x64.msi dist/zorvad.exe dist/zorva-cli.exe; do"
        ),
        "the verification must check all three files"
    );
    assert!(
        verify.contains("--deny-self-hosted-runners")
            && verify.contains(r#"--source-ref "refs/tags/$GITHUB_REF_NAME""#)
            && verify.contains("--signer-workflow"),
        "each file must be pinned to this workflow and this tag"
    );
}
