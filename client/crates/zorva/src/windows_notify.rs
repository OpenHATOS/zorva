//! Windows desktop notification helper (`--notifier`) for the `zorva` application (`#93`).
//!
//! Escapes XML safely and displays Windows Toast notifications through `WinRT`
//! `Windows.UI.Notifications.ToastNotificationManager` using a fixed System32 PowerShell
//! script with environment-variable inputs (zero `unsafe`, zero string interpolation).

/// Escapes special XML characters so untrusted text cannot alter Toast XML structure.
#[must_use]
pub fn escape_toast_xml(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            c if c.is_control() => escaped.push(' '),
            c => escaped.push(c),
        }
    }
    escaped
}

/// Builds a minimal Windows Toast XML payload with escaped `title` and `body`.
#[must_use]
pub fn build_toast_xml(title: &str, body: &str) -> String {
    format!(
        "<toast><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual></toast>",
        escape_toast_xml(title),
        escape_toast_xml(body),
    )
}

/// Sends one Windows Toast notification with `title` and `body`.
///
/// # Errors
///
/// Returns an error if Windows PowerShell cannot be launched or WinRT rejects the toast.
#[cfg(windows)]
pub fn show_toast(title: &str, body: &str) -> Result<(), String> {
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    let xml = build_toast_xml(title, body);
    let script = r"
$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$doc = [Windows.Data.Xml.Dom.XmlDocument]::new()
$doc.LoadXml($env:ZORVA_TOAST_XML)
$toast = [Windows.UI.Notifications.ToastNotification]::new($doc)
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('OpenHATOS.Zorva')
$notifier.Show($toast)
";
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let ps_path = root
        .join("System32")
        .join(r"WindowsPowerShell\v1.0\powershell.exe");
    let output = Command::new(ps_path)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .env("ZORVA_TOAST_XML", xml)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| format!("failed to launch PowerShell for toast notification: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

/// Runs the Windows notifier loop (`zorva --notifier`), emitting a startup status toast.
///
/// # Errors
///
/// Returns an error if the status toast cannot be displayed.
#[cfg(windows)]
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let summary = match runtime.block_on(zorva_ipc::windows_status::read_windows_status(
        zorva_ipc::windows_status::WINDOWS_STATUS_PIPE_NAME,
    )) {
        Ok(snapshot) => format!(
            "Zorva {} ({:?}) — {} pass, {} fail",
            snapshot.agent_version,
            snapshot.results.state,
            snapshot.results.pass,
            snapshot.results.fail
        ),
        Err(_) => "ZorvaAgent status is currently unavailable.".to_owned(),
    };
    show_toast("Zorva Device Protection", &summary).map_err(std::io::Error::other)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toast_xml_escapes_special_and_control_characters() {
        let xml = build_toast_xml("Alert <High>", "Check & \"fix\"\nnow");
        assert!(xml.contains("Alert &lt;High&gt;"));
        assert!(xml.contains("Check &amp; &quot;fix&quot; now"));
        assert!(!xml.contains('\n'));
    }
}
