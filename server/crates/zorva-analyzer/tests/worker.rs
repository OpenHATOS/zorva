//! Tests for the queue worker.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use common::{TestServer, job_for};
use tokio::sync::watch;
use zorva_analyzer::config::AiConfig;
use zorva_analyzer::pipeline::{JobOutcome, JobRunner};
use zorva_analyzer::sandbox::HostState;
use zorva_analyzer::worker::ai_models;
use zorva_analyzer::worker::{Worker, WorkerTimes, static_status};
use zorva_core::deep_scan::{AnalysisJob, AnalysisServiceStatus};

/// Runs until the shutdown, or for a short time.
struct FakeRunner {
    active: AtomicU32,
    most: AtomicU32,
    done: AtomicU32,
    wait_for_shutdown: bool,
    panics: bool,
}

#[async_trait]
impl JobRunner for FakeRunner {
    async fn run(&self, _job: AnalysisJob, mut shutdown: watch::Receiver<bool>) -> JobOutcome {
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(active, Ordering::SeqCst);
        if self.wait_for_shutdown {
            let _ = shutdown.wait_for(|stop| *stop).await;
        }
        // The cleanup of a VM needs some time.
        tokio::time::sleep(Duration::from_millis(30)).await;
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.done.fetch_add(1, Ordering::SeqCst);
        assert!(!self.panics, "test panic");
        JobOutcome::Interrupted
    }
}

struct Fixture {
    server: TestServer,
    runner: Arc<FakeRunner>,
    stop: watch::Sender<bool>,
    worker: tokio::task::JoinHandle<()>,
}

async fn start(jobs: usize, capacity: u32, wait_for_shutdown: bool, panics: bool) -> Fixture {
    let server = TestServer::start().await;
    for _ in 0..jobs {
        let job = job_for(b"x", b"y");
        server.shared.lock().unwrap().queue.push_back(job);
    }
    let runner = Arc::new(FakeRunner {
        active: AtomicU32::new(0),
        most: AtomicU32::new(0),
        done: AtomicU32::new(0),
        wait_for_shutdown,
        panics,
    });
    let host = HostState {
        cpu_set: Some("2-3".to_owned()),
        cpu_set_isolated: true,
        smt_exposure: vec!["l1tf: SMT vulnerable".to_owned()],
    };
    let (stop, shutdown) = watch::channel(false);
    let worker = Worker {
        api: Arc::new(server.api()),
        runner: runner.clone(),
        status: Arc::new(move || static_status("firecracker", "1.19.0", &host)),
        capacity,
        times: WorkerTimes {
            status_interval: Duration::from_millis(50),
            idle_delay: Duration::from_millis(5),
            first_retry: Duration::from_millis(20),
            max_retry: Duration::from_millis(40),
        },
    };
    Fixture {
        server,
        runner,
        stop,
        worker: tokio::spawn(worker.run(shutdown)),
    }
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    for _ in 0..500 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what} did not occur");
}

fn queued(fixture: &Fixture) -> usize {
    fixture.server.shared.lock().unwrap().queue.len()
}

#[tokio::test]
async fn worker_does_not_lease_over_capacity() {
    let fixture = start(5, 2, true, false).await;
    eventually("two runs", || {
        fixture.runner.active.load(Ordering::SeqCst) == 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(queued(&fixture), 3, "the other jobs stay in the queue");

    let fixture = start(5, 2, false, false).await;
    eventually("all runs", || {
        fixture.runner.done.load(Ordering::SeqCst) == 5
    })
    .await;
    assert_eq!(fixture.runner.most.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn worker_shutdown_waits_for_the_cleanup_of_all_runs() {
    let fixture = start(3, 2, true, false).await;
    eventually("two runs", || {
        fixture.runner.active.load(Ordering::SeqCst) == 2
    })
    .await;
    fixture.stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), fixture.worker)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fixture.runner.active.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.runner.done.load(Ordering::SeqCst), 2);
    let left = fixture.server.shared.lock().unwrap().queue.len();
    assert_eq!(left, 1, "no lease after the shutdown");
}

#[tokio::test]
async fn worker_continues_after_a_failed_lease_and_a_panic() {
    let fixture = start(2, 1, false, true).await;
    fixture.server.shared.lock().unwrap().failed_leases = 2;
    eventually("both runs", || {
        fixture.runner.done.load(Ordering::SeqCst) == 2
    })
    .await;
    // The slot of a failed task is free again.
    let status = || -> AnalysisServiceStatus {
        let last = fixture.server.calls("status").pop().unwrap();
        serde_json::from_value(last).unwrap()
    };
    eventually("an idle status", || status().running == 0).await;
}

#[tokio::test]
async fn status_reports_backend_and_side_channels() {
    let fixture = start(1, 2, true, false).await;
    let statuses = || -> Vec<AnalysisServiceStatus> {
        fixture
            .server
            .calls("status")
            .into_iter()
            .map(|body| serde_json::from_value(body).unwrap())
            .collect()
    };
    eventually("a status with a run", || {
        statuses().last().is_some_and(|status| status.running == 1)
    })
    .await;
    assert_eq!(
        statuses().last().unwrap(),
        &AnalysisServiceStatus {
            backend: "firecracker".to_owned(),
            backend_version: "1.19.0".to_owned(),
            cpu_set: Some("2-3".to_owned()),
            cpu_set_isolated: true,
            smt_exposure: vec!["l1tf: SMT vulnerable".to_owned()],
            dynamic_runs_enabled: false,
            capacity: 2,
            running: 1,
            ai_models: Vec::new(),
        }
    );
    let count = statuses().len();
    eventually("the next status", || statuses().len() > count).await;
}

#[test]
fn the_service_status_names_the_ai_models() {
    assert_eq!(ai_models(None), [] as [&str; 0]);
    let config = AiConfig {
        api_key_file: "/k".into(),
        classifier_model: "a/classifier".to_owned(),
        explainer_model: "x".repeat(200),
        deny_data_collection: true,
        base_url: "https://a.example".to_owned(),
    };
    let models = ai_models(Some(&config));
    assert_eq!(models, ["a/classifier".to_owned(), "x".repeat(128)]);
}

#[test]
fn status_stays_in_the_limits_of_the_server() {
    let host = HostState {
        cpu_set: Some("1,".repeat(100)),
        cpu_set_isolated: false,
        smt_exposure: vec![format!("{}é", "x".repeat(127)); 20],
    };
    let status = static_status("firecracker", "1", &host);
    assert_eq!(status.smt_exposure.len(), 16);
    assert_eq!(status.smt_exposure[0], "x".repeat(127));
    assert_eq!(status.cpu_set.unwrap().len(), 128);
}

/// A second process must not remove the runs of the first one.
#[tokio::test]
async fn service_refuses_a_state_directory_that_is_in_use() {
    let server = TestServer::start().await;
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let first = tokio::spawn({
        let (config, shutdown) = (server.config.clone(), shutdown.clone());
        async move {
            zorva_analyzer::run_cmd::serve(config, shutdown)
                .await
                .map_err(|error| error.to_string())
        }
    });
    while server.calls("status").is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let run = server.state_dir().join("runs/live");
    std::fs::create_dir_all(&run).unwrap();
    let second = zorva_analyzer::run_cmd::serve(server.config.clone(), shutdown);
    let second = tokio::time::timeout(std::time::Duration::from_secs(2), second).await;
    assert!(run.exists(), "the run of the first process stays");
    let error = second.expect("an immediate error").unwrap_err().to_string();
    assert!(error.contains("another process"), "{error}");
    stop.send_replace(true);
    assert_eq!(first.await.unwrap(), Ok(()));
}

/// The service must show its problem to the administrator and must not lease
/// jobs. Plaintext of an earlier process must go before all other steps.
#[tokio::test]
async fn service_that_cannot_run_vms_reports_the_reason() {
    let server = TestServer::start().await;
    let stale = server.state_dir().join("runs/old");
    std::fs::create_dir_all(&stale).unwrap();
    let job = server.add_sample(b"x", |_| {});
    server.shared.lock().unwrap().queue.push_back(job);
    // There is no guest image.
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let service = tokio::spawn({
        let config = server.config.clone();
        async move {
            zorva_analyzer::run_cmd::serve(config, shutdown)
                .await
                .map_err(|error| error.to_string())
        }
    });
    for _ in 0..200 {
        if server.calls("status").len() > 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let status = server.calls("status").last().cloned().expect("a status");
    assert_eq!(status["backend"], "unavailable");
    assert_eq!(status["capacity"], 0);
    let reason = status["backend_version"].as_str().unwrap();
    assert!(reason.contains("image"), "{reason}");
    assert!(!stale.exists());
    assert_eq!(server.shared.lock().unwrap().queue.len(), 1);
    stop.send_replace(true);
    assert_eq!(service.await.unwrap(), Ok(()));
}
