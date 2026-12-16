//! Shows the device status to the signed-in user, and registers that view at startup.
//!
//! The installer adds a per-machine `Run` entry. At each interactive sign-in, the
//! entry runs `zorvad --sign-in`. That command reads the same sanitized snapshot as
//! the CLI and shows it in a Windows message box. The view only reads. It does not
//! change the agent or the device.

use std::io;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zorva_ipc::windows_status::{
    WINDOWS_STATUS_PIPE_NAME, read_windows_status, render_text, render_unavailable,
};

/// Registry key whose values start for every user at interactive sign-in.
pub const SIGN_IN_RUN_KEY: &str = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run";
/// Name of the `Run` value that starts the sign-in view.
pub const SIGN_IN_VALUE_NAME: &str = "ZorvaDeviceStatus";
/// Environment variable that carries the dialog text. The text is data, never script.
const TEXT_VARIABLE: &str = "ZORVA_SIGN_IN_TEXT";
/// `CREATE_NO_WINDOW`: the helper process gets no console window.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const DIALOG_SCRIPT: &str = "Add-Type -AssemblyName System.Windows.Forms; \
[void][System.Windows.Forms.MessageBox]::Show($env:ZORVA_SIGN_IN_TEXT, \
'Zorva device status', 'OK', 'Information')";

/// Returns the status text that the sign-in view shows, or the reason it cannot be read.
pub async fn status_text() -> String {
    match read_windows_status(WINDOWS_STATUS_PIPE_NAME).await {
        Ok(snapshot) => render_text(&snapshot),
        Err(error) => render_unavailable(&error),
    }
}

/// Starts a Windows message box with `text` and returns without waiting for the user.
///
/// The dialog keeps running after this process exits, so the sign-in command does not
/// leave a console window open while the message is shown.
///
/// # Errors
///
/// Returns an [`io::Error`] if the dialog helper cannot be started.
pub fn show_dialog(text: &str) -> io::Result<()> {
    powershell_command(DIALOG_SCRIPT)
        .env(TEXT_VARIABLE, text)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

/// Builds the PowerShell command line. `PSModulePath` is removed, as in the ACL helper.
fn powershell_command(script: &str) -> Command {
    let mut command = Command::new(system_tool(&[
        "WindowsPowerShell",
        "v1.0",
        "powershell.exe",
    ]));
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-STA",
            "-Command",
            script,
        ])
        .env_remove("PSModulePath")
        .creation_flags(CREATE_NO_WINDOW);
    command
}

/// Adds the sign-in `Run` entry for `executable`. Requires an elevated process.
///
/// # Errors
///
/// Returns an [`io::Error`] if the path cannot be written safely to the entry or the registry write fails.
pub fn register(executable: &Path) -> io::Result<()> {
    let value = run_value(executable)?;
    reg(&[
        "add",
        SIGN_IN_RUN_KEY,
        "/v",
        SIGN_IN_VALUE_NAME,
        "/t",
        "REG_SZ",
        "/d",
        &value,
        "/f",
    ])
}

/// Removes the sign-in `Run` entry. A missing entry is not an error.
///
/// # Errors
///
/// Returns an [`io::Error`] if the registry cannot be queried or changed.
pub fn unregister() -> io::Result<()> {
    if !is_registered()? {
        return Ok(());
    }
    reg(&["delete", SIGN_IN_RUN_KEY, "/v", SIGN_IN_VALUE_NAME, "/f"])
}

/// Reports whether the sign-in `Run` entry exists.
///
/// # Errors
///
/// Returns an [`io::Error`] if the registry query cannot run.
pub fn is_registered() -> io::Result<bool> {
    let output = Command::new(system_tool(&["reg.exe"]))
        .args(["query", SIGN_IN_RUN_KEY, "/v", SIGN_IN_VALUE_NAME])
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    Ok(output.status.success())
}

/// Builds the `Run` value: the quoted agent path and the sign-in argument.
fn run_value(executable: &Path) -> io::Result<String> {
    let path = executable
        .to_str()
        .filter(|path| !path.contains('"'))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the agent path must be UTF-8 and must not contain a double quote",
            )
        })?;
    Ok(format!("\"{path}\" --sign-in"))
}

fn reg(args: &[&str]) -> io::Result<()> {
    let output = Command::new(system_tool(&["reg.exe"]))
        .args(args)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "reg {} failed: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Resolves a tool under the system folder, so the command never depends on `PATH`.
fn system_tool(parts: &[&str]) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|root| !root.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    parts
        .iter()
        .fold(root.join("System32"), |path, part| path.join(part))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_value_quotes_the_agent_path_and_passes_the_sign_in_flag() {
        let value = run_value(Path::new(r"C:\Program Files\Zorva\zorvad.exe")).expect("value");
        assert_eq!(value, r#""C:\Program Files\Zorva\zorvad.exe" --sign-in"#);
    }

    #[test]
    fn run_value_refuses_paths_that_could_break_the_quoting() {
        assert!(run_value(Path::new("C:\\Zorva\"x\\zorvad.exe")).is_err());
    }

    #[test]
    fn powershell_launches_with_psmodulepath_removed() {
        let command = powershell_command("exit 0");
        assert!(
            command
                .get_envs()
                .any(|(key, value)| key == "PSModulePath" && value.is_none()),
            "PowerShell must not inherit PSModulePath"
        );
    }
}
