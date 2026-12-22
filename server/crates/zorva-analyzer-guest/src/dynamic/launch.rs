//! Command that starts the sample.

use std::io::Read as _;
use std::path::Path;

use zorva_script::interpreter::{MAX_FIRST_LINE, program, select};

use super::results::SampleKind;
use crate::protocol::DynamicRequest;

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

/// Finds the interpreter in the job, then in the first line, as `zorva-cli run-script`.
fn interpreter(from_job: Option<&str>, path: &Path) -> Result<Vec<String>, String> {
    let mut start = Vec::new();
    // `select` counts the bytes after `#!`.
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_FIRST_LINE as u64 + 2).read_to_end(&mut start))
        .map_err(|error| format!("cannot read the sample: {error}"))?;
    let argv = select(from_job, &start)?;
    let program = program(&argv);
    if is_installed(program) {
        Ok(argv)
    } else {
        Err(format!("the VM has no interpreter `{program}`"))
    }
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

    /// `zorva-cli run-script` has the complete script in memory. Both must use the same program.
    #[test]
    fn a_long_first_line_gives_the_same_interpreter_as_the_command_line() {
        for length in 250..262 {
            let line = format!("#!/bin/sh {}", "x".repeat(length - 10));
            let script = Script::new(&format!("{line}\necho\n"));
            let expected = select(None, line.as_bytes()).unwrap();
            assert_eq!(interpreter(None, &script.0).unwrap(), expected, "{length}");
        }
    }
}
