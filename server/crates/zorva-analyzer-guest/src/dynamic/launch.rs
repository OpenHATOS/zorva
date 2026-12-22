//! Command that starts the sample.

use std::io::Read as _;
use std::path::Path;

use super::results::SampleKind;
use crate::protocol::DynamicRequest;

const MAX_SHEBANG_BYTES: u64 = 256;

/// Command for a sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleCommand {
    /// Program and arguments.
    pub argv: Vec<String>,
    /// The command installs a package, so it needs root.
    pub root: bool,
}

/// Returns the command for the sample at `path`.
///
/// # Errors
///
/// Returns the reason when the guest has no interpreter for the script.
pub fn command(request: &DynamicRequest, path: &Path) -> Result<SampleCommand, String> {
    let path_text = path.display().to_string();
    let words = |words: &[&str]| words.iter().map(|word| (*word).to_owned()).collect();
    let (argv, root) = match request.kind {
        SampleKind::Elf | SampleKind::AppImage => (vec![path_text], false),
        // The package manager must not stop because of a missing key or a
        // missing dependency. The static run checks the signature.
        SampleKind::Rpm => (
            words(&[
                "rpm",
                "--install",
                "--nodeps",
                "--nosignature",
                "--force",
                &path_text,
            ]),
            true,
        ),
        SampleKind::Deb => (
            words(&["dpkg", "--force-depends", "--install", &path_text]),
            true,
        ),
        SampleKind::Script => {
            let mut argv = interpreter(request.interpreter.as_deref(), path)?;
            argv.push(path_text);
            (argv, false)
        }
    };
    Ok(SampleCommand { argv, root })
}

/// Finds the interpreter in the job, then in the shebang line. `sh` is the
/// default, as in `zorva-cli run-script`.
fn interpreter(from_job: Option<&str>, path: &Path) -> Result<Vec<String>, String> {
    let argv: Vec<String> = match from_job {
        Some(name) => {
            // The value comes from the submitter, so it must be one program.
            let valid = !name.is_empty()
                && !name.starts_with('-')
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._+-/".contains(c));
            if !valid {
                return Err(format!("`{name}` is not an interpreter name"));
            }
            vec![name.to_owned()]
        }
        None => shebang(path)?.unwrap_or_else(|| vec!["sh".to_owned()]),
    };
    // `env` starts the program that its first argument names.
    let program = match argv.as_slice() {
        [env, name, ..] if env.ends_with("/env") && !name.starts_with('-') => name,
        [program, ..] => program,
        [] => return Err("the shebang line has no interpreter".to_owned()),
    };
    if is_installed(program) {
        Ok(argv)
    } else {
        Err(format!("the VM has no interpreter `{program}`"))
    }
}

fn shebang(path: &Path) -> Result<Option<Vec<String>>, String> {
    let mut start = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_SHEBANG_BYTES).read_to_end(&mut start))
        .map_err(|error| format!("cannot read the sample: {error}"))?;
    let Some(line) = start.strip_prefix(b"#!") else {
        return Ok(None);
    };
    let line = line.split(|byte| *byte == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    // The kernel gives all text after the program as one argument.
    let mut words = line.trim().splitn(2, char::is_whitespace);
    Ok(Some(
        words
            .by_ref()
            .map(|word| word.trim().to_owned())
            .filter(|word| !word.is_empty())
            .collect(),
    ))
}

fn is_installed(program: &str) -> bool {
    if program.contains('/') {
        return Path::new(program).is_file();
    }
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .any(|dir| dir.join(program).is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Script(PathBuf);

    impl Script {
        fn new(text: &str) -> Self {
            use std::sync::atomic::{AtomicU32, Ordering};
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "zorva-launch-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, text).unwrap();
            Self(path)
        }
    }

    impl Drop for Script {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn argv(
        kind: SampleKind,
        interpreter: Option<&str>,
        path: &Path,
    ) -> Result<Vec<String>, String> {
        let request = DynamicRequest {
            job_id: String::new(),
            sample_size: 1,
            sample_device: PathBuf::new(),
            kind,
            interpreter: interpreter.map(str::to_owned),
            time_limit_secs: 1,
            network: None,
        };
        let result = command(&request, path)?;
        assert_eq!(
            result.root,
            matches!(kind, SampleKind::Rpm | SampleKind::Deb)
        );
        Ok(result.argv)
    }

    #[test]
    fn programs_start_directly_and_packages_are_installed() {
        let path = Path::new("/home/sample/sample");
        for kind in [SampleKind::Elf, SampleKind::AppImage] {
            assert_eq!(argv(kind, None, path).unwrap(), ["/home/sample/sample"]);
        }
        let rpm = argv(SampleKind::Rpm, None, path).unwrap();
        assert_eq!(rpm[0], "rpm");
        assert!(rpm.contains(&"--nodeps".to_owned()), "{rpm:?}");
        let deb = argv(SampleKind::Deb, None, path).unwrap();
        assert_eq!(deb[0], "dpkg");
        assert!(deb.contains(&"--force-depends".to_owned()), "{deb:?}");
    }

    #[test]
    fn a_script_uses_the_interpreter_of_the_job_first() {
        let script = Script::new("#!/usr/bin/env python3\n");
        let path = script.0.display().to_string();
        let start = |interpreter| argv(SampleKind::Script, interpreter, &script.0);
        assert_eq!(start(Some("bash")).unwrap(), ["bash", &path]);
        assert_eq!(start(None).unwrap(), ["/usr/bin/env", "python3", &path]);
        assert!(start(Some("bash -c x")).unwrap_err().contains("bash -c x"));
        assert!(
            start(Some("no-such-shell"))
                .unwrap_err()
                .contains("no-such-shell")
        );
        assert!(start(Some("-c")).is_err());
    }

    #[test]
    fn a_script_without_a_shebang_line_uses_sh() {
        let script = Script::new("echo hello\n");
        let path = script.0.display().to_string();
        assert_eq!(
            argv(SampleKind::Script, None, &script.0).unwrap(),
            ["sh", &path]
        );
        let missing = Script::new("#!/opt/none/ruby -w\n");
        assert!(
            argv(SampleKind::Script, None, &missing.0)
                .unwrap_err()
                .contains("/opt/none/ruby")
        );
        let option = Script::new("#!/bin/bash -e\n");
        let path = option.0.display().to_string();
        assert_eq!(
            argv(SampleKind::Script, None, &option.0).unwrap(),
            ["/bin/bash", "-e", &path]
        );
    }
}
