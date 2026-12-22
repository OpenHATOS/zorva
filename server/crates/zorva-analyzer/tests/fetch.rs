//! Tests for the sample fetch against a local HTTP server.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use common::{TestServer, encrypt, job_for, sha256_hex};
use uuid::Uuid;
use zorva_analyzer::fetch::{
    FetchError, ObjectClient, RunDir, fetch_and_prepare, reject_and_delete,
};

#[tokio::test]
async fn fetch_writes_the_plaintext_to_a_private_disk() {
    let server = TestServer::start().await;
    let plain = b"#!/bin/sh\necho hello\n".repeat(10_000);
    let job = server.add_sample(&plain, |_| {});
    let run = RunDir::create(server.state_dir(), job.job_id, 1).unwrap();
    let sample = fetch_and_prepare(
        &server.api(),
        &server.objects(),
        server.identity(),
        &job,
        &run,
    )
    .await
    .unwrap();

    assert_eq!(sample.size, plain.len() as u64);
    assert_eq!(fs::read(&sample.disk).unwrap(), plain);
    let mode = |path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(sample.disk.as_path()), 0o600);
    assert_eq!(mode(run.path()), 0o700);
    assert_eq!(
        fs::read_dir(run.path()).unwrap().count(),
        1,
        "the encrypted file is removed"
    );

    let path = run.path().to_path_buf();
    drop(run);
    assert!(!path.exists());
}

#[tokio::test]
async fn fetch_rejects_samples_that_do_not_match_the_job() {
    let server = TestServer::start().await;
    let plain = b"real content".to_vec();
    let other = sha256_hex(b"other content").parse().unwrap();
    let run = |job: &zorva_core::deep_scan::AnalysisJob| {
        RunDir::create(server.state_dir(), job.job_id, 1).unwrap()
    };
    let fetch = async |job: &zorva_core::deep_scan::AnalysisJob| {
        let run = run(job);
        let error = fetch_and_prepare(
            &server.api(),
            &server.objects(),
            server.identity(),
            job,
            &run,
        )
        .await
        .unwrap_err();
        assert_eq!(
            fs::read_dir(run.path()).unwrap().count(),
            0,
            "no file stays after {error}"
        );
        error
    };

    let job = server.add_sample(&plain, |job| job.sample_sha256 = other);
    let error = fetch(&job).await;
    assert!(
        matches!(&error, FetchError::IntegrityMismatch { actual_size: 12, actual_hash, .. }
            if *actual_hash == sha256_hex(&plain)),
        "{error}"
    );
    assert!(error.rejects_sample(1));

    let job = server.add_sample(&plain, |job| job.sample_size = 13);
    let error = fetch(&job).await;
    assert!(
        matches!(error, FetchError::IntegrityMismatch { .. }),
        "{error}"
    );

    // The plaintext is larger than the job says.
    let job = server.add_sample(&plain, |job| job.sample_size = 11);
    let error = fetch(&job).await;
    assert!(
        matches!(error, FetchError::TooLarge { limit: 11 }),
        "{error}"
    );

    // The object is larger than the job says.
    let job = server.add_sample(&plain, |job| job.encrypted_size -= 1);
    let error = fetch(&job).await;
    assert!(matches!(error, FetchError::TooLarge { .. }), "{error}");
    assert!(error.rejects_sample(1));
}

#[tokio::test]
async fn fetch_separates_retries_from_rejections() {
    let server = TestServer::start().await;
    let fetch = async |job: &zorva_core::deep_scan::AnalysisJob| {
        let run = RunDir::create(server.state_dir(), job.job_id, 1).unwrap();
        fetch_and_prepare(
            &server.api(),
            &server.objects(),
            server.identity(),
            job,
            &run,
        )
        .await
        .unwrap_err()
    };

    // Bytes that are not an age file never decrypt.
    let job = server.add_object(b"not an age file".to_vec(), b"x", |_| {});
    let error = fetch(&job).await;
    assert!(matches!(error, FetchError::Decrypt(_)), "{error}");
    assert!(error.rejects_sample(1));

    // An age file with a damaged last chunk.
    let mut damaged = encrypt(server.identity().age_recipient(), b"x");
    *damaged.last_mut().unwrap() ^= 1;
    let job = server.add_object(damaged, b"x", |_| {});
    let error = fetch(&job).await;
    assert!(matches!(error, FetchError::Decrypt(_)), "{error}");

    // Another service can have the key.
    let other = zorva_analyzer::GeneratedIdentity::generate().unwrap();
    let job = server.add_object(encrypt(other.age_recipient(), b"x"), b"x", |_| {});
    let error = fetch(&job).await;
    assert!(matches!(error, FetchError::WrongRecipient), "{error}");
    assert!(!error.rejects_sample(1));
    assert!(error.rejects_sample(3));

    // A damaged transfer, and a URL that the store refuses.
    let job = server.add_sample(b"x", |job| {
        job.encrypted_sha256 = sha256_hex(b"other").parse().unwrap();
    });
    let error = fetch(&job).await;
    assert!(matches!(error, FetchError::Transport(_)), "{error}");
    assert!(!error.rejects_sample(3));

    // The object store has no object. The submitter must upload it again.
    let job = job_for(b"missing", &encrypt(other.age_recipient(), b"missing"));
    let error = fetch(&job).await;
    assert!(matches!(error, FetchError::Missing), "{error}");
    assert!(!error.rejects_sample(1));
    assert!(error.rejects_sample(3));

    server.shared.lock().unwrap().refuse_downloads = true;
    let job = job_for(b"missing", &encrypt(other.age_recipient(), b"missing"));
    let error = fetch(&job).await;
    assert!(matches!(error, FetchError::Transport(_)), "{error}");
    assert!(
        !error.to_string().contains("signature"),
        "the presigned URL is a secret: {error}"
    );
}

#[tokio::test]
async fn reject_deletes_the_object_and_accepts_a_failed_delete() {
    let server = TestServer::start().await;
    let job = server.add_sample(b"x", |_| {});
    reject_and_delete(
        &server.api(),
        &server.objects(),
        job.job_id,
        "hash mismatch",
    )
    .await
    .unwrap();
    assert!(!server.has_object(&job));
    assert_eq!(server.calls("reject-sample")[0]["reason"], "hash mismatch");

    // The object is gone, so the store returns an error for the second delete.
    reject_and_delete(&server.api(), &server.objects(), job.job_id, "again")
        .await
        .unwrap();
}

#[test]
fn stale_run_directories_are_removed() {
    let state = std::env::temp_dir().join(format!("zorva-stale-{}", Uuid::new_v4()));
    let run = RunDir::create(&state, Uuid::new_v4(), 1).unwrap();
    fs::write(run.path().join("sample.raw"), b"plaintext").unwrap();
    let path = run.path().to_path_buf();
    std::mem::forget(run);
    RunDir::remove_stale(&state).unwrap();
    assert!(!path.exists());
    RunDir::remove_stale(&state).unwrap();
    fs::remove_dir_all(state).unwrap();
}

#[test]
fn object_client_reports_a_missing_ca_file() {
    let config = zorva_analyzer::Config::from_toml(
        "[server]\nurl = \"https://zorva.example.org\"\nca_file = \"/missing/ca.pem\"\n",
    )
    .unwrap();
    assert!(matches!(
        ObjectClient::new(&config),
        Err(FetchError::Io { .. })
    ));
}
