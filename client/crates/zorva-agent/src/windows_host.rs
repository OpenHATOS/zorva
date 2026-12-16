//! Runs `zorvad` under the Windows Service Control Manager (SCM).
//!
//! The service is registered to start at boot, before any user logs on. It
//! runs as `NT AUTHORITY\LocalService`, a built-in account with no
//! administrative rights. Its DPAPI keys are tied to that account. A stop or
//! shutdown request from the SCM stops the agent, and the stop is reported.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::oneshot::{self, Receiver};

use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{Error as ServiceError, define_windows_service};

/// Name the SCM uses for the agent service.
pub const SERVICE_NAME: &str = "ZorvaAgent";
/// Argument the registered binary path passes to the agent to run as a service.
pub const SERVICE_ARGUMENT: &str = "--service";
const DISPLAY_NAME: &str = "Zorva Device Agent";
const DESCRIPTION: &str =
    "Enforces the local Zorva policy and reports device status without a user session.";
/// Built-in account with least privilege. It is used instead of `LocalSystem`.
const SERVICE_ACCOUNT: &str = "NT AUTHORITY\\LocalService";
const STOP_WAIT_HINT: Duration = Duration::from_secs(30);
const STATE_TIMEOUT: Duration = Duration::from_secs(60);

/// Notify the service manager after the listener is bound.
pub type Ready = Box<dyn FnOnce() + Send>;
type Body = Box<dyn FnOnce(Receiver<()>, Ready) -> u32 + Send>;

enum Event {
    Ready,
    Stop,
    Finished(u32),
}
static BODY: Mutex<Option<Body>> = Mutex::new(None);

define_windows_service!(ffi_service_main, service_main);

/// Hands the process to the SCM. Returns when the service has stopped.
///
/// `body` runs the agent. It receives a channel that yields once when the SCM
/// asks for a stop, and it returns an exit code (0 for success).
///
/// # Errors
///
/// Returns a [`windows_service::Error`] if the process was not started by the
/// SCM. Running from a console gives an error here.
pub fn run_as_service<F>(body: F) -> Result<(), ServiceError>
where
    F: FnOnce(Receiver<()>, Ready) -> u32 + Send + 'static,
{
    *BODY.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(body));
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_arguments: Vec<OsString>) {
    let body = BODY.lock().unwrap_or_else(PoisonError::into_inner).take();
    let Some(body) = body else {
        return;
    };
    let (events, receiver) = mpsc::channel();
    let stop = events.clone();
    let handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.send(Event::Stop);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    });
    let Ok(handle) = handle else { return };
    let _ = report(
        &handle,
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        1,
        STATE_TIMEOUT,
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let ready = events.clone();
    std::thread::spawn(move || {
        let notify = Box::new(move || {
            let _ = ready.send(Event::Ready);
        });
        let code =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(shutdown_rx, notify)))
                .unwrap_or(1);
        let _ = events.send(Event::Finished(code));
    });
    let first = receiver.recv_timeout(STATE_TIMEOUT);
    let next = if matches!(first, Ok(Event::Ready)) {
        let _ = report(
            &handle,
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            ServiceExitCode::Win32(0),
            0,
            Duration::ZERO,
        );
        receiver.recv().ok()
    } else {
        first.ok()
    };
    let code = match next {
        Some(Event::Finished(code)) => code,
        _ => {
            let _ = report(
                &handle,
                ServiceState::StopPending,
                ServiceControlAccept::empty(),
                ServiceExitCode::Win32(0),
                1,
                STOP_WAIT_HINT,
            );
            let _ = shutdown_tx.send(());
            let deadline = Instant::now() + STOP_WAIT_HINT;
            loop {
                match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    Ok(Event::Finished(code)) => break if next.is_none() { 1 } else { code },
                    Ok(_) if Instant::now() < deadline => continue,
                    Ok(_) | Err(_) => break 1,
                }
            }
        }
    };
    let exit_code = if code == 0 {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::ServiceSpecific(code)
    };
    let _ = report(
        &handle,
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
        0,
        Duration::ZERO,
    );
}

fn report(
    handle: &ServiceStatusHandle,
    state: ServiceState,
    accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    checkpoint: u32,
    wait_hint: Duration,
) -> Result<(), ServiceError> {
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted,
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    })
}

/// Returns `%ProgramData%\Zorva`, the machine-wide folder for agent state.
#[must_use]
pub fn program_data_dir() -> PathBuf {
    std::env::var_os("PROGRAMDATA")
        .filter(|dir| !dir.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from)
        .join("Zorva")
}

/// Registers the agent as an automatic service that runs as `LocalService`.
///
/// # Errors
///
/// Returns a [`ServiceError`] if the SCM refuses the registration, for
/// example when the process is not elevated or the service already exists.
pub fn install(executable: &Path) -> Result<(), ServiceError> {
    let manager =
        ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CREATE_SERVICE)?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: executable.to_path_buf(),
        launch_arguments: vec![OsString::from(SERVICE_ARGUMENT)],
        dependencies: vec![],
        account_name: Some(OsString::from(SERVICE_ACCOUNT)),
        account_password: None,
    };
    let service = manager.create_service(&info, ServiceAccess::CHANGE_CONFIG)?;
    service.set_description(DESCRIPTION)
}

/// Stops and removes the agent service.
///
/// # Errors
///
/// Returns a [`ServiceError`] if the service cannot be stopped or deleted.
pub fn uninstall() -> Result<(), ServiceError> {
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)?;
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    let service = match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Err(ServiceError::Winapi(err))
            if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
        {
            return Ok(());
        }
        result => result?,
    };
    stop_if_necessary(&service)?;
    service.delete()
}

/// Starts the agent service and waits until it reports running.
///
/// # Errors
///
/// Returns a [`ServiceError`] if the service cannot start or does not run in time.
pub fn start() -> Result<(), ServiceError> {
    let service = open_for(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    service.start::<&OsStr>(&[])?;
    wait_for_state(&service, ServiceState::Running)
}

/// Stops the agent service and waits until it reports stopped.
///
/// # Errors
///
/// Returns a [`ServiceError`] if the service cannot stop in time.
pub fn stop() -> Result<(), ServiceError> {
    let service = open_for(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    stop_if_necessary(&service)
}

fn stop_if_necessary(service: &windows_service::service::Service) -> Result<(), ServiceError> {
    // The SCM does not accept STOP until initialization finishes.
    let deadline = Instant::now() + STATE_TIMEOUT;
    let mut state = service.query_status()?.current_state;
    while state == ServiceState::StartPending {
        if Instant::now() >= deadline {
            return Err(ServiceError::Winapi(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the service is still starting",
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
        state = service.query_status()?.current_state;
    }
    match state {
        ServiceState::Stopped => return Ok(()),
        ServiceState::StopPending => (),
        _ => {
            if let Err(error) = service.stop()
                && !matches!(
                    service.query_status()?.current_state,
                    ServiceState::Stopped | ServiceState::StopPending
                )
            {
                return Err(error);
            }
        }
    }
    wait_for_state(service, ServiceState::Stopped)
}

/// Returns the start type that the SCM has recorded for the service.
///
/// # Errors
///
/// Returns a [`ServiceError`] if the service configuration cannot be read.
pub fn start_type() -> Result<ServiceStartType, ServiceError> {
    Ok(open_for(ServiceAccess::QUERY_CONFIG)?
        .query_config()?
        .start_type)
}

/// Returns the current state of the service.
///
/// # Errors
///
/// Returns a [`ServiceError`] if the service status cannot be read.
pub fn current_state() -> Result<ServiceState, ServiceError> {
    Ok(open_for(ServiceAccess::QUERY_STATUS)?
        .query_status()?
        .current_state)
}

fn open_for(access: ServiceAccess) -> Result<windows_service::service::Service, ServiceError> {
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)?;
    manager.open_service(SERVICE_NAME, access)
}

fn wait_for_state(
    service: &windows_service::service::Service,
    wanted: ServiceState,
) -> Result<(), ServiceError> {
    let deadline = Instant::now() + STATE_TIMEOUT;
    loop {
        let status = service.query_status()?;
        if status.current_state == wanted {
            return Ok(());
        }
        if wanted == ServiceState::Running && status.current_state == ServiceState::Stopped {
            return Err(ServiceError::Winapi(std::io::Error::other(format!(
                "startup failed: {:?}",
                status.exit_code
            ))));
        }
        if Instant::now() >= deadline {
            return Err(ServiceError::Winapi(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("service did not reach {wanted:?} in time"),
            )));
        }
        std::thread::sleep(
            status
                .wait_hint
                .clamp(Duration::from_millis(100), Duration::from_secs(2)),
        );
    }
}

/// Writes the reason a service start failed to `service-last-error.txt` in the data folder.
///
/// Service output has no console, so this file is where an administrator reads the reason.
pub fn record_startup_failure(message: &str) {
    let folder = program_data_dir();
    let _ = crate::secrets::write_atomically(
        &folder.join("service-last-error.txt"),
        message.as_bytes(),
    );
}
