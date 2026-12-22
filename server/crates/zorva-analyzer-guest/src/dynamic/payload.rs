//! Files of a package.

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Read};
use std::path::Path;
use std::process::{ChildStdout, Command, Stdio};

use super::results::{DynamicRunResult, SampleKind};
use super::run::tool_error;
use crate::init::GUEST_PATH;

/// Lists the files in a package. Their installation is normal.
pub(super) fn list(
    kind: SampleKind,
    sample: &Path,
    result: &mut DynamicRunResult,
) -> BTreeSet<String> {
    let (program, arguments, read): (_, &[&str], fn(ChildStdout) -> _) = match kind {
        SampleKind::Rpm => (
            "rpm",
            &[
                "--query",
                "--nosignature",
                "--queryformat",
                "[%{FILEFLAGS:fflags}\\t%{FILENAMES}\\n]",
                "--package",
            ],
            |output| rpm_names(output),
        ),
        SampleKind::Deb => ("dpkg-deb", &["--fsys-tarfile"], |output| tar_names(output)),
        _ => return BTreeSet::new(),
    };
    list_payload(program, arguments, sample, read).unwrap_or_else(|error| {
        result
            .tool_errors
            .push(tool_error(program, error.to_string()));
        BTreeSet::new()
    })
}

fn list_payload(
    program: &str,
    arguments: &[&str],
    sample: &Path,
    read: fn(ChildStdout) -> std::io::Result<BTreeSet<String>>,
) -> std::io::Result<BTreeSet<String>> {
    let mut child = Command::new(program)
        .args(arguments)
        .arg(sample)
        .env_clear()
        .env("PATH", GUEST_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let output = child.stdout.take().map(read);
    let status = child.wait()?;
    let names = output.unwrap_or_else(|| Ok(BTreeSet::new()))?;
    if status.success() {
        Ok(names)
    } else {
        Err(std::io::Error::other(format!("{status}")))
    }
}

/// Reads lines with the flags and the name of a file. A file with the flag `g`
/// (`%ghost`) is not in the package. A script or a program makes it later.
fn rpm_names(output: impl Read) -> std::io::Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for line in BufReader::new(output).lines() {
        let line = line?;
        if let Some((flags, name)) = line.split_once('\t')
            && !flags.contains('g')
        {
            names.insert(real_path(name));
        }
    }
    Ok(names)
}

/// Reads the names of a tar archive as absolute paths.
fn tar_names(archive: impl Read) -> std::io::Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for entry in tar::Archive::new(archive).entries()? {
        let entry = entry?;
        let path = entry.path()?;
        let name = path.to_string_lossy();
        let name = name.trim_start_matches("./").trim_end_matches('/');
        if !name.is_empty() {
            names.insert(real_path(&format!("/{name}")));
        }
    }
    Ok(names)
}

/// Returns `true` when the package has the file at `path`.
pub(super) fn contains(payload: &BTreeSet<String>, path: &str) -> bool {
    payload.contains(&real_path(path))
}

/// Fedora has links from `/lib` and `/bin` to `/usr`.
fn real_path(path: &str) -> String {
    let in_usr = ["/bin/", "/sbin/", "/lib/", "/lib64/"]
        .iter()
        .any(|dir| path.starts_with(dir));
    if in_usr {
        format!("/usr{path}")
    } else {
        path.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_of_a_debian_package_are_absolute() {
        let mut archive = tar_archive(&["./", "./usr/bin/tool", "./lib/systemd/system/x.service"]);
        archive.extend([0; 1024]);
        let names = tar_names(archive.as_slice()).unwrap();
        for name in [
            "/usr/bin/tool",
            "/lib/systemd/system/x.service",
            "/usr/lib/systemd/system/x.service",
        ] {
            assert!(contains(&names, name), "{name}: {names:?}");
        }
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn the_names_of_an_rpm_package_have_no_ghost_files() {
        let list = "\t/lib/systemd/system/x.service\nc\t/etc/x.conf\ncg\t/etc/cron.d/x\n";
        let names = rpm_names(list.as_bytes()).unwrap();
        assert!(contains(&names, "/usr/lib/systemd/system/x.service"));
        assert!(contains(&names, "/etc/x.conf"));
        assert!(!contains(&names, "/etc/cron.d/x"));
    }

    fn tar_archive(names: &[&str]) -> Vec<u8> {
        names
            .iter()
            .flat_map(|name| {
                let mut header = [0u8; 512];
                header[..name.len()].copy_from_slice(name.as_bytes());
                header[100..107].copy_from_slice(b"0000644");
                header[124..135].copy_from_slice(b"00000000000");
                header[156] = b'0';
                header[257..263].copy_from_slice(b"ustar\0");
                header[148..156].fill(b' ');
                let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
                header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
                header
            })
            .collect()
    }
}
