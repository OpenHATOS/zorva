//! The `zorva-analyzer run` command.

use std::error::Error;
use std::fs::{File, TryLockError};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use zorva_core::deep_scan::AnalysisServiceStatus;

use crate::ai::Ai;
use crate::client::{AnalyzerApi, ApiClient};
use crate::config::Config;
use crate::fetch::{ObjectClient, RunDir};
use crate::identity::Identity;
use crate::images::{ImageName, ImageStore};
use crate::pipeline::{DynamicSettings, PipelineParts, StaticPipeline, stopped};
use crate::sandbox::{
    BackendOptions, HostPaths, SandboxBackend, detect_backend, dynamic_gate, host_state,
    isolate_cpu_set, remove_stale_runs,
};
use crate::signatures::{SignatureTools, Signatures};
use crate::worker::{
    Worker, WorkerTimes, ai_models, report_while, static_status, unavailable_status,
};

/// Time between two checks for old signatures. It is also the delay after a
/// failed update.
const SIGNATURE_CHECK: Duration = Duration::from_hours(1);
/// First delay after a failed start. Each failure doubles it.
const FIRST_RETRY: Duration = Duration::from_mins(1);
const JAIL_DIR: &str = "jail";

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
/// A host without KVM, Firecracker, a guest image or a `ClamAV` database cannot
/// run jobs. The service then reports the reason to the server and tries again.
///
/// # Errors
///
/// Returns an error when the service has no valid identity or configuration.
pub async fn serve(
    config: Config,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error>> {
    // A wrong API key file is an error of the configuration, so the service does not start.
    let ai = config.ai.as_ref().map(Ai::new).transpose()?;
    if let Some(settings) = &config.ai {
        tracing::warn!(
            classifier = %settings.classifier_model,
            explainer = %settings.explainer_model,
            address = %settings.base_url,
            "AI is on: a part of each report goes to the AI provider"
        );
    }
    let state_dir = &config.server.state_dir;
    let paths = HostPaths::default();
    let _lock = lock_state_dir(state_dir)?;
    // An earlier process can leave plaintext and VMs. Their removal must not
    // depend on a step that can fail.
    remove_stale_runs(&state_dir.join(JAIL_DIR), &paths.cgroup_root)?;
    RunDir::remove_stale(state_dir)?;

    let identity = Arc::new(Identity::load(state_dir)?);
    let api = Arc::new(ApiClient::new(&config, &identity)?);
    let objects = ObjectClient::new(&config)?;
    let signatures = Arc::new(Signatures::new(
        config.signatures.clone(),
        SignatureTools::default(),
    )?);
    // Static runs do not need the reservation, so a failure is not fatal. The
    // gate for dynamic runs reads the real state of the host.
    if let Err(error) = isolate_cpu_set(&config.sandbox, &paths) {
        tracing::warn!(%error, "cannot reserve the CPUs for the analysis VMs");
    }
    let ready = tokio::select! {
        ready = wait_until_ready(&config, &paths, &signatures, api.as_ref()) => ready,
        () = stopped(&mut shutdown) => return Ok(()),
    };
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
    let has_dynamic_image = ready.has_dynamic_image;
    let pipeline = StaticPipeline::new(PipelineParts {
        api: api.clone(),
        objects,
        identity,
        images: ready.images,
        signatures,
        backend: ready.backend,
        dynamic: DynamicSettings {
            gate: Arc::new({
                let (sandbox, paths) = (config.sandbox.clone(), paths.clone());
                move || dynamic_gate(&sandbox, &host_state(&sandbox, &paths))
            }),
            helper: std::env::current_exe()?,
        },
        config: config.clone(),
    })
    .with_ai(ai);
    if let Err(reason) = dynamic_gate(&config.sandbox, &host_state(&config.sandbox, &paths)) {
        tracing::warn!("{reason}");
    }
    let sandbox = config.sandbox.clone();
    let capacity = sandbox.max_parallel_runs;
    let models = ai_models(config.ai.as_ref());
    let (monitor, version) = (ready.monitor, ready.version);
    tracing::info!(
        image = ready.image_version,
        backend = monitor,
        version,
        capacity,
        "the service is ready"
    );
    Worker {
        api,
        runner: Arc::new(pipeline),
        status: Arc::new(move || {
            let host = host_state(&sandbox, &paths);
            AnalysisServiceStatus {
                dynamic_runs_enabled: has_dynamic_image && dynamic_gate(&sandbox, &host).is_ok(),
                ai_models: models.clone(),
                ..static_status(monitor, &version, &host)
            }
        }),
        capacity,
        times: WorkerTimes::default(),
    }
    .run(shutdown)
    .await;
    updates.abort();
    Ok(())
}

/// Makes sure that only one service uses the state directory. The lock ends when the file closes.
fn lock_state_dir(state_dir: &Path) -> Result<File, String> {
    let path = state_dir.join("lock");
    let file = File::create(&path)
        .map_err(|error| format!("cannot access {}: {error}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(format!(
            "another process uses the state directory {}",
            state_dir.display()
        )),
        Err(TryLockError::Error(error)) => Err(format!("cannot lock {}: {error}", path.display())),
    }
}

/// Parts that a host needs to run jobs.
struct Ready {
    images: ImageStore,
    image_version: String,
    has_dynamic_image: bool,
    backend: Arc<dyn SandboxBackend>,
    monitor: &'static str,
    version: String,
}

async fn wait_until_ready(
    config: &Config,
    paths: &HostPaths,
    signatures: &Signatures,
    api: &dyn AnalyzerApi,
) -> Ready {
    let interval = WorkerTimes::default().status_interval;
    let mut delay = FIRST_RETRY;
    let mut status = unavailable_status("the service starts");
    loop {
        let result = report_while(api, &status, interval, prepare(config, paths, signatures)).await;
        match result {
            Ok(ready) => return ready,
            Err(error) => {
                tracing::error!(%error, ?delay, "the service cannot run jobs");
                status = unavailable_status(&error.to_string());
            }
        }
        report_while(api, &status, interval, tokio::time::sleep(delay)).await;
        delay = (delay * 2).min(SIGNATURE_CHECK);
    }
}

async fn prepare(
    config: &Config,
    paths: &HostPaths,
    signatures: &Signatures,
) -> Result<Ready, Box<dyn Error + Send + Sync>> {
    // A start with an image that cannot run would fail each job.
    let images = ImageStore::new(&config.images)?;
    let image = images.load_verified(ImageName::Static).await?;
    // Static runs continue without this image.
    let has_dynamic_image = match images.load_verified(ImageName::Dynamic).await {
        Ok(_) => true,
        Err(error) => {
            tracing::warn!(%error, "no dynamic image, so the service does not start samples");
            false
        }
    };
    let monitor = detect_backend(&config.sandbox, paths).await?;
    if let Some(note) = monitor.note() {
        tracing::warn!("{note}");
    }
    let (name, version) = (monitor.name(), monitor.version().to_owned());
    let options = BackendOptions {
        jail_base: config.server.state_dir.join(JAIL_DIR),
        cgroup_root: paths.cgroup_root.clone(),
        uid_base: config.sandbox.uid_base,
        slots: config.sandbox.max_parallel_runs,
    };
    let backend = monitor.into_backend(options, std::env::current_exe()?)?;
    if signatures.is_stale() {
        update_signatures(signatures).await;
    }
    // Without a database, each job would get the verdict `unknown`, and the
    // server would keep it for the hash.
    if !signatures.image().await?.has_clamav {
        return Err("there is no ClamAV database, refer to the service log".into());
    }
    Ok(Ready {
        images,
        image_version: image.version,
        has_dynamic_image,
        backend,
        monitor: name,
        version,
    })
}

/// A failed update is not fatal: the last good signatures stay in use.
async fn update_signatures(signatures: &Signatures) {
    tracing::info!("the signature update starts");
    match signatures.update().await {
        Ok(()) => tracing::info!("the signatures are up to date"),
        Err(error) => tracing::error!(%error, "the signature update failed"),
    }
}
