//! Start of a script that the user or the policy permitted.

use std::ffi::OsString;
use std::fs::{OpenOptions, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::PathBuf;

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use tokio::process::Command;
use tokio::signal::unix::{SignalKind, signal};

/// Writes the script to a private file, starts it, and deletes the file. Returns the exit code.
pub(super) async fn start(
    interpreter: &[String],
    name: &str,
    content: &[u8],
    args: &[OsString],
) -> std::io::Result<u8> {
    let (program, options) = interpreter
        .split_first()
        .ok_or_else(|| std::io::Error::other("no interpreter"))?;
    // From here, a signal does not stop this process, because it must delete the file. The
    // terminal sends an interrupt to the script also, so the script decides what to do.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut quit = signal(SignalKind::quit())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;

    let parent = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute() && dir.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = tempfile::Builder::new()
        .prefix("zorva-script-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let path = dir.path().join(name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(content)?;
    drop(file);

    let mut child = Command::new(program)
        .args(options)
        .arg(&path)
        .args(args)
        .spawn()?;
    let pid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .map(Pid::from_raw);
    let status = loop {
        let forward = tokio::select! {
            status = child.wait() => break status?,
            _ = interrupt.recv() => None,
            _ = quit.recv() => None,
            _ = terminate.recv() => Some(Signal::SIGTERM),
            _ = hangup.recv() => Some(Signal::SIGHUP),
        };
        if let (Some(signal), Some(pid)) = (forward, pid) {
            // An error means that the script ended.
            let _ = kill(pid, signal);
        }
    };
    // The script did start, so a problem with the folder does not change the result.
    let path = dir.path().to_owned();
    if let Err(error) = dir.close()
        && path.exists()
    {
        super::show(&format!("Could not delete {}: {error}", path.display()));
    }
    // A shell uses the same number for a program that a signal stopped.
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or_default());
    Ok(u8::try_from(code).unwrap_or(1))
}
