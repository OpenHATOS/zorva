//! The `zorva-analyzer run` command.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

use crate::client::ApiClient;
use crate::config::Config;
use crate::fetch::{ObjectClient, RunDir};
use crate::identity::Identity;
use crate::images::ImageStore;
use crate::pipeline::{PipelineParts, StaticPipeline, stopped};
use crate::sandbox::{BackendOptions, FirecrackerBackend, HostPaths, detect_backend, host_state};
use crate::signatures::{SignatureTools, Signatures};
use crate::worker::{Worker, WorkerTimes, static_status};

/// Time between two checks for old signatures. It is also the delay after a
/// failed update.
const SIGNATURE_CHECK: Duration = Duration::from_hours(1);

/// Runs the analysis service until `SIGTERM` or `SIGINT`.
///
/// # Errors
///
/// Returns an error when the service cannot start.
pub async fn run(config: Config) -> Result<(), Box<dyn Error>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let (stop, shutdown) = watch::channel(false);
    let service = serve(config, shutdown);
    tokio::pin!(service);
    tokio::select! {
        result = &mut service => return result,
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    stop.send_replace(true);
    service.await
}

/// Runs the analysis service until `shutdown` changes to `true`.
///
/// # Errors
///
/// Returns an error when the service cannot start.
pub async fn serve(
    config: Config,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error>> {
    let state_dir = &config.server.state_dir;
    let identity = Arc::new(Identity::load(state_dir)?);
    // A start with an image that cannot run would fail each job.
    let images = ImageStore::new(&config.images)?;
    let image = images.load_verified().await?;
    let paths = HostPaths::default();
    let binaries = detect_backend(&config.sandbox, &paths).await?;
    if let Some(note) = binaries.version_note() {
        tracing::warn!("{note}");
    }
    let version = binaries.version.clone();
    let backend = FirecrackerBackend::new(
        binaries,
        BackendOptions {
            jail_base: state_dir.join("jail"),
            cgroup_root: paths.cgroup_root.clone(),
            uid_base: config.sandbox.uid_base,
            slots: config.sandbox.max_parallel_runs,
        },
    )?;
    RunDir::remove_stale(state_dir)?;

    let api = Arc::new(ApiClient::new(&config, &identity)?);
    let signatures = Arc::new(Signatures::new(
        config.signatures.clone(),
        SignatureTools::default(),
    )?);
    if signatures.is_stale() {
        tokio::select! {
            () = update_signatures(&signatures) => {}
            () = stopped(&mut shutdown) => return Ok(()),
        }
    }
    let updates = tokio::spawn({
        let signatures = signatures.clone();
        async move {
            loop {
                tokio::time::sleep(SIGNATURE_CHECK).await;
                if signatures.is_stale() {
                    update_signatures(&signatures).await;
                }
            }
        }
    });
    let pipeline = StaticPipeline::new(PipelineParts {
        api: api.clone(),
        objects: ObjectClient::new(&config)?,
        identity,
        images,
        signatures,
        backend: Arc::new(backend),
        config: config.clone(),
    });
    let sandbox = config.sandbox.clone();
    let capacity = sandbox.max_parallel_runs;
    tracing::info!(
        image = image.version,
        firecracker = version,
        capacity,
        "the service is ready"
    );
    Worker {
        api,
        runner: Arc::new(pipeline),
        status: Arc::new(move || {
            static_status("firecracker", &version, &host_state(&sandbox, &paths))
        }),
        capacity,
        times: WorkerTimes::default(),
    }
    .run(shutdown)
    .await;
    updates.abort();
    Ok(())
}

/// A failed update is not fatal: the last good signatures stay in use.
async fn update_signatures(signatures: &Signatures) {
    tracing::info!("the signature update starts");
    match signatures.update().await {
        Ok(()) => tracing::info!("the signatures are up to date"),
        Err(error) => tracing::error!(%error, "the signature update failed"),
    }
}
