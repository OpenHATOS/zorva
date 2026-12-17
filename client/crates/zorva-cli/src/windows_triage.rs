//! On-demand local incident triage archive for Windows (`#93`).
//!
//! Collects bounded, redacted local diagnostic snapshots (status, processes, network sockets,
//! services, firewall profiles) into a staging directory with `SHA256SUMS` and writes a
//! gzip-compressed tar archive via `%SystemRoot%\System32\tar.exe` without clobbering
//! existing files.

#[cfg(any(windows, test))]
use std::fs;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
#[cfg(windows)]
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};

#[cfg(windows)]
use crate::CliError;

/// Artifact files included in every Windows triage archive.
pub const WINDOWS_ARTIFACTS: &[&str] = &[
    "status.json",
    "processes.txt",
    "network-sockets.txt",
    "services.txt",
    "firewall.txt",
    "collection-errors.txt",
];

/// Collects a local Windows triage archive at `output` (must not already exist).
///
/// # Errors
///
/// Returns [`CliError`] if `output` already exists or archive creation fails.
#[cfg(windows)]
pub(crate) async fn collect(output: PathBuf, json: bool) -> Result<String, CliError> {
    let status_result = zorva_ipc::windows_status::read_windows_status(
        zorva_ipc::windows_status::WINDOWS_STATUS_PIPE_NAME,
    )
    .await
    .map_err(|err| err.to_string());
    let target = output.clone();
    let warnings =
        tokio::task::spawn_blocking(move || create_windows_archive(&target, status_result))
            .await??;
    if json {
        Ok(serde_json::json!({
            "output": output,
            "collection_errors": warnings,
        })
        .to_string())
    } else if warnings == 0 {
        Ok(format!("Triage archive written to {}", output.display()))
    } else {
        Ok(format!(
            "Triage archive written to {}; {warnings} collection errors are listed in collection-errors.txt",
            output.display()
        ))
    }
}

/// Writes `SHA256SUMS` for all [`WINDOWS_ARTIFACTS`] in `dir`.
///
/// # Errors
///
/// Returns an [`io::Error`] if any artifact cannot be read or the manifest cannot be written.
pub fn write_manifest(dir: &Path) -> io::Result<()> {
    let mut manifest = File::create(dir.join("SHA256SUMS"))?;
    let mut buffer = [0_u8; 8192];
    for name in WINDOWS_ARTIFACTS {
        let mut file = BufReader::new(File::open(dir.join(name))?);
        let mut digest = Sha256::new();
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
        }
        for byte in digest.finalize() {
            write!(manifest, "{byte:02x}")?;
        }
        writeln!(manifest, "  {name}")?;
    }
    manifest.flush()
}

#[cfg(windows)]
fn system32_binary(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    root.join("System32").join(name)
}

#[cfg(windows)]
fn collect_windows_command(
    dir: &Path,
    file: &str,
    binary: &str,
    args: &[&str],
    errors: &mut Vec<String>,
) -> io::Result<()> {
    let dest = File::create(dir.join(file))?;
    let path = system32_binary(binary);
    match Command::new(&path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(dest))
        .stderr(Stdio::piped())
        .output()
    {
        Ok(output) => {
            if !output.status.success() {
                errors.push(format!(
                    "{binary}: {} ({})",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
        }
        Err(err) => {
            errors.push(format!("{binary}: {err}"));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn create_windows_archive(
    output: &Path,
    status_result: Result<zorva_ipc::windows_status::WindowsStatusSnapshot, String>,
) -> io::Result<usize> {
    if output.try_exists()? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("triage output already exists: {}", output.display()),
        ));
    }
    let stage = tempfile::tempdir()?;
    let mut errors = Vec::new();

    // Redacted local status snapshot over the named pipe (never contains secrets).
    match status_result {
        Ok(snapshot) => {
            let bytes = serde_json::to_vec_pretty(&snapshot).map_err(io::Error::other)?;
            fs::write(stage.path().join("status.json"), bytes)?;
        }
        Err(err) => {
            fs::write(stage.path().join("status.json"), b"{}\n")?;
            errors.push(format!("status pipe: {err}"));
        }
    }

    collect_windows_command(
        stage.path(),
        "processes.txt",
        "tasklist.exe",
        &["/v", "/fo", "csv"],
        &mut errors,
    )?;
    collect_windows_command(
        stage.path(),
        "network-sockets.txt",
        "netstat.exe",
        &["-ano"],
        &mut errors,
    )?;
    collect_windows_command(
        stage.path(),
        "services.txt",
        "sc.exe",
        &["query", "state=", "all"],
        &mut errors,
    )?;
    collect_windows_command(
        stage.path(),
        "firewall.txt",
        "netsh.exe",
        &["advfirewall", "show", "allprofiles"],
        &mut errors,
    )?;

    let error_text = if errors.is_empty() {
        String::new()
    } else {
        format!("{}\n", errors.join("\n"))
    };
    fs::write(stage.path().join("collection-errors.txt"), error_text)?;
    write_manifest(stage.path())?;

    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temp = tempfile::NamedTempFile::new_in(parent)?;
    let tar_path = system32_binary("tar.exe");
    let tar_output = Command::new(&tar_path)
        .arg("-C")
        .arg(stage.path())
        .arg("-czf")
        .arg(temp.path())
        .args(WINDOWS_ARTIFACTS)
        .arg("SHA256SUMS")
        .stdin(Stdio::null())
        .output()?;
    if !tar_output.status.success() {
        return Err(io::Error::other(format!(
            "tar.exe failed: {}",
            String::from_utf8_lossy(&tar_output.stderr).trim()
        )));
    }
    temp.as_file().sync_all()?;
    temp.persist_noclobber(output).map_err(|e| e.error)?;
    Ok(errors.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_hashes_every_windows_triage_artifact() {
        let dir = tempfile::tempdir().unwrap();
        for name in WINDOWS_ARTIFACTS {
            fs::write(dir.path().join(name), format!("sample {name}\n")).unwrap();
        }
        write_manifest(dir.path()).unwrap();
        let manifest = fs::read_to_string(dir.path().join("SHA256SUMS")).unwrap();
        let lines: Vec<&str> = manifest.lines().collect();
        assert_eq!(lines.len(), WINDOWS_ARTIFACTS.len());
        for (line, name) in lines.iter().zip(WINDOWS_ARTIFACTS) {
            assert!(line.ends_with(&format!("  {name}")));
            assert_eq!(line.split("  ").next().unwrap().len(), 64);
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_triage_creates_archive_and_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("triage.tar.gz");
        let msg = collect(out.clone(), false).await.expect("collect triage");
        assert!(msg.contains("Triage archive written"));
        assert!(out.is_file());
        assert!(collect(out, false).await.is_err());
    }
}
