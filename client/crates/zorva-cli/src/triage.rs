//! On-demand local incident triage archive.

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};
use zorva_core::protection::{PersistenceEntry, QuarantineEntry, SecurityEvent};
use zorva_ipc::LocalServiceClient;

use crate::CliError;

pub const ARTIFACTS: &[&str] = &[
    "processes.jsonl",
    "network-sockets.txt",
    "kernel-modules.txt",
    "persistence.json",
    "nftables.txt",
    "protection-events.json",
    "quarantine.json",
    "agent-journal.txt",
    "collection-errors.txt",
];

/// Agent whose journal is included in a triage archive.
#[derive(Debug, Clone, Copy)]
pub enum TriageService {
    /// The unified Zorva agent.
    Zorva,
    /// The standalone EEP compatibility agent.
    Eep,
}

impl TriageService {
    const fn unit(self) -> &'static str {
        match self {
            Self::Zorva => "zorvad.service",
            Self::Eep => "eep-service.service",
        }
    }
}

pub(crate) async fn collect(
    client: &LocalServiceClient,
    output: PathBuf,
    json: bool,
) -> Result<String, CliError> {
    let (events, persistence, quarantine) = tokio::try_join!(
        client.protection_events(1000),
        client.protection_persistence(),
        client.protection_quarantine(),
    )?;
    write_triage_archive(
        output,
        &events,
        &persistence,
        &quarantine,
        TriageService::Zorva,
        json,
    )
    .await
}

/// Writes a private triage archive from local protection snapshots.
///
/// The output path must not exist. Collection runs on a blocking task
/// because it reads `/proc` and starts system commands.
///
/// # Errors
///
/// Returns an error if the snapshot cannot be serialized or the archive cannot be written.
pub async fn write_triage_archive(
    output: PathBuf,
    events: &[SecurityEvent],
    persistence: &[PersistenceEntry],
    quarantine: &[QuarantineEntry],
    service: TriageService,
    json: bool,
) -> Result<String, CliError> {
    let snapshots = [
        serde_json::to_vec_pretty(events)?,
        serde_json::to_vec_pretty(persistence)?,
        serde_json::to_vec_pretty(quarantine)?,
    ];
    let target = output.clone();
    let warnings = tokio::task::spawn_blocking(move || {
        create_archive(&target, Path::new("/proc"), &snapshots, service)
    })
    .await??;
    if json {
        Ok(serde_json::json!({"output": output, "collection_errors": warnings}).to_string())
    } else if warnings == 0 {
        Ok(format!("Triage archive written to {}", output.display()))
    } else {
        Ok(format!(
            "Triage archive written to {}; {warnings} collection errors are listed in collection-errors.txt",
            output.display()
        ))
    }
}

fn create_archive(
    output: &Path,
    proc_root: &Path,
    snapshots: &[Vec<u8>; 3],
    service: TriageService,
) -> io::Result<usize> {
    if output.symlink_metadata().is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists", output.display()),
        ));
    }
    let stage = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let dir = stage.path();
    fs::write(dir.join("protection-events.json"), &snapshots[0])?;
    fs::write(dir.join("persistence.json"), &snapshots[1])?;
    fs::write(dir.join("quarantine.json"), &snapshots[2])?;
    let errors = collect_sources(dir, proc_root, service)?;
    fs::write(dir.join("collection-errors.txt"), errors.join("\n"))?;
    write_manifest(dir)?;
    create_tarball(output, dir)?;
    Ok(errors.len())
}

fn collect_sources(
    dir: &Path,
    proc_root: &Path,
    service: TriageService,
) -> io::Result<Vec<String>> {
    let mut errors = Vec::new();
    let processes = File::create(dir.join("processes.jsonl"))?;
    let mut processes = io::BufWriter::new(processes);
    if let Err(error) = crate::proc_snapshot::write_processes(proc_root, &mut processes) {
        errors.push(format!("process inventory: {error}"));
    }
    processes.flush()?;
    match fs::copy(proc_root.join("modules"), dir.join("kernel-modules.txt")) {
        Ok(_) => {}
        Err(error) => {
            errors.push(format!("kernel modules: {error}"));
            fs::write(dir.join("kernel-modules.txt"), b"")?;
        }
    }
    collect_command(
        dir,
        "network-sockets.txt",
        "/usr/sbin/ss",
        &["-tunap"],
        &mut errors,
    )?;
    collect_command(
        dir,
        "nftables.txt",
        "/usr/sbin/nft",
        &["list", "ruleset"],
        &mut errors,
    )?;
    collect_command(
        dir,
        "agent-journal.txt",
        "/usr/sbin/journalctl",
        &[
            "-u",
            service.unit(),
            "-n",
            "1000",
            "--no-pager",
            "-o",
            "short-iso",
        ],
        &mut errors,
    )?;
    Ok(errors)
}

fn write_manifest(dir: &Path) -> io::Result<()> {
    let mut manifest = io::BufWriter::new(File::create(dir.join("SHA256SUMS"))?);
    for name in ARTIFACTS {
        let mut file = BufReader::new(File::open(dir.join(name))?);
        let mut digest = Sha256::new();
        let mut buffer = [0_u8; 16 * 1024];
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

fn create_tarball(output: &Path, dir: &Path) -> io::Result<()> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let archive = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(parent)?;
    let result = Command::new("/usr/bin/tar")
        .env_clear()
        .arg("-C")
        .arg(dir)
        .args(["-czf", "-", "--"])
        .args(ARTIFACTS)
        .arg("SHA256SUMS")
        .stdin(Stdio::null())
        .stdout(Stdio::from(archive.reopen()?))
        .output()?;
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "tar failed: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        )));
    }
    archive.as_file().sync_all()?;
    archive
        .persist_noclobber(output)
        .map_err(|error| error.error)?;
    File::open(parent)?.sync_all()
}

fn collect_command(
    directory: &Path,
    file: &str,
    program: &str,
    args: &[&str],
    errors: &mut Vec<String>,
) -> io::Result<()> {
    let destination = File::create(directory.join(file))?;
    match Command::new(program)
        .env_clear()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(destination))
        .output()
    {
        Ok(output) => {
            if !output.status.success() {
                errors.push(format!(
                    "{program}: {} ({})",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
        }
        Err(error) => {
            errors.push(format!("{program}: {error}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_the_journal_unit_for_each_agent() {
        assert_eq!(TriageService::Zorva.unit(), "zorvad.service");
        assert_eq!(TriageService::Eep.unit(), "eep-service.service");
    }
}
