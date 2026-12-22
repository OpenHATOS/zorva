//! RPM, Authenticode and detached `OpenPGP` signatures.

use std::path::{Path, PathBuf};

use super::filetype::UNKNOWN_MIME;
use super::unpack::{ExtractedFile, relative};
use super::{ToolCommand, ToolContext, truncate};
use crate::results::{BinaryFormat, FileTypeResult, SignatureCheck, SignatureKind};

const CA_BUNDLE: &str = "/etc/pki/tls/certs/ca-bundle.crt";
const MAX_CHECKED_FILES: usize = 100;

/// Checks the signatures of the sample and of the unpacked files.
pub fn check(
    context: &mut ToolContext<'_>,
    sample: &Path,
    file_type: Option<&FileTypeResult>,
    files: &[ExtractedFile],
    unpack_dir: &Path,
    trusted_keys: &Path,
    scratch_dir: &Path,
) {
    let mime = file_type.map_or(UNKNOWN_MIME, |value| value.mime.as_str());
    let is_pe = file_type.is_some_and(|value| value.format == BinaryFormat::Pe);
    if mime == "application/x-rpm" {
        let database = scratch_dir.join("rpmdb");
        rpm(context, sample, &key_files(trusted_keys, "asc"), &database);
    }
    if is_pe || is_msi(mime) {
        authenticode(context, sample);
    }
    let keyrings = key_files(trusted_keys, "gpg");
    let signatures = files
        .iter()
        .filter(|file| {
            file.path
                .extension()
                .is_some_and(|extension| extension == "sig" || extension == "asc")
        })
        .take(MAX_CHECKED_FILES);
    for signature in signatures {
        let signed = signature.path.with_extension("");
        if files.iter().any(|file| file.path == signed) {
            let name = relative(&signed, sample, unpack_dir);
            detached(context, &signature.path, &signed, name, &keyrings);
        }
    }
}

fn is_msi(mime: &str) -> bool {
    matches!(mime, "application/x-msi" | "application/vnd.ms-msi")
}

fn key_files(dir: &Path, extension: &str) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|value| value == extension))
        .collect();
    files.sort();
    files
}

fn rpm(context: &mut ToolContext<'_>, sample: &Path, keys: &[PathBuf], database: &Path) {
    let base = ToolCommand::new("rpm", &["--dbpath"]).arg(database);
    if !keys.is_empty() {
        let import = keys
            .iter()
            .fold(base.clone().arg("--import"), |command, key| {
                command.arg(key)
            });
        context.run(&import, &[0]);
    }
    let command = base.arg("--checksig").arg("--verbose").arg(sample);
    if let Some(output) = context.run(&command, &[0, 1])
        && let Some(check) = parse_rpm(&String::from_utf8_lossy(&output.stdout))
    {
        context.result.signatures.push(check);
    }
}

/// Returns `None` for a package without a signature.
fn parse_rpm(stdout: &str) -> Option<SignatureCheck> {
    let mut signer = None;
    let mut valid = false;
    let mut bad = false;
    let mut found = false;
    // The first line has the file name, which the sample cannot control.
    for line in stdout.lines().skip(1) {
        let Some((description, status)) = line.trim().rsplit_once(": ") else {
            continue;
        };
        if status == "BAD" {
            bad = true;
        }
        if !description.contains("signature") || status == "NOTFOUND" {
            continue;
        }
        found = true;
        valid |= status == "OK";
        for marker in ["key fingerprint: ", "key ID "] {
            if signer.is_none()
                && let Some((_, key)) = description.split_once(marker)
            {
                signer = Some(truncate(key));
            }
        }
    }
    let valid = valid && !bad;
    found.then(|| SignatureCheck {
        kind: SignatureKind::Rpm,
        path: "sample".to_owned(),
        valid,
        signer,
        // The database of the guest has only the trusted keys.
        trusted_key: valid,
    })
}

fn authenticode(context: &mut ToolContext<'_>, sample: &Path) {
    let command = ToolCommand::new(
        "osslsigncode",
        &["verify", "-ignore-cdp", "-CAfile", CA_BUNDLE, "-in"],
    )
    .arg(sample);
    if let Some(output) = context.run(&command, &[0, 1])
        && let Some(check) = parse_authenticode(
            output.code == Some(0),
            &String::from_utf8_lossy(&output.stdout),
        )
    {
        context.result.signatures.push(check);
    }
}

/// Returns `None` for a file without a signature.
fn parse_authenticode(success: bool, stdout: &str) -> Option<SignatureCheck> {
    if !stdout.contains("Signature Index:") && !stdout.contains("Signer's certificate:") {
        return None;
    }
    let signer = stdout
        .split_once("Signer's certificate:")
        .and_then(|(_, rest)| {
            rest.lines()
                .find_map(|line| line.trim().strip_prefix("Subject:"))
        })
        .map(|subject| truncate(subject.trim()));
    Some(SignatureCheck {
        kind: SignatureKind::Authenticode,
        path: "sample".to_owned(),
        valid: success,
        signer,
        // The trusted keys are OpenPGP keys. A public CA is not enough.
        trusted_key: false,
    })
}

fn detached(
    context: &mut ToolContext<'_>,
    signature: &Path,
    signed: &Path,
    name: String,
    keyrings: &[PathBuf],
) {
    // Without a keyring, `gpgv` reads a default keyring that does not exist.
    if keyrings.is_empty() {
        context.result.signatures.push(SignatureCheck {
            kind: SignatureKind::DetachedGpg,
            path: name,
            valid: false,
            signer: None,
            trusted_key: false,
        });
        return;
    }
    let command = keyrings
        .iter()
        .fold(
            ToolCommand::new("gpgv", &["--status-fd", "1"]),
            |command, keyring| command.arg("--keyring").arg(keyring),
        )
        .arg("--")
        .arg(signature)
        .arg(signed);
    if let Some(output) = context.run(&command, &[0, 1, 2])
        && let Some(check) = parse_gpgv(&String::from_utf8_lossy(&output.stdout), name)
    {
        context.result.signatures.push(check);
    }
}

/// Returns `None` when the file is not a signature, for example a public key.
fn parse_gpgv(stdout: &str, path: String) -> Option<SignatureCheck> {
    let mut signer = None;
    let mut valid = false;
    let mut failed = false;
    for line in stdout.lines() {
        let mut words = line.split_whitespace().skip(1);
        let (keyword, key) = (words.next(), words.next());
        match keyword {
            Some("VALIDSIG") => {
                valid = true;
                signer = key.map(truncate);
            }
            Some("BADSIG" | "ERRSIG" | "EXPSIG" | "EXPKEYSIG" | "REVKEYSIG") => {
                failed = true;
                signer = signer.or(key.map(truncate));
            }
            _ => {}
        }
    }
    let valid = valid && !failed;
    (valid || failed).then_some(SignatureCheck {
        kind: SignatureKind::DetachedGpg,
        path,
        valid,
        signer,
        // The keyrings have only the trusted keys.
        trusted_key: valid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_rpm_with_a_known_key_is_valid() {
        let check = parse_rpm(include_str!("../../tests/fixtures/rpm-ok.txt")).unwrap();
        assert!(check.valid && check.trusted_key);
        assert_eq!(
            check.signer.as_deref(),
            Some("e9a491a3de247814e7e067eae06f8ecdd651ff2e")
        );
    }

    #[test]
    fn an_rpm_with_an_unknown_key_is_not_valid() {
        let check = parse_rpm(include_str!("../../tests/fixtures/rpm-nokey.txt")).unwrap();
        assert!(!check.valid && !check.trusted_key);
        assert_eq!(check.signer.as_deref(), Some("e06f8ecdd651ff2e"));
    }

    #[test]
    fn a_bad_payload_digest_makes_a_signed_rpm_invalid() {
        let text = include_str!("../../tests/fixtures/rpm-ok.txt")
            .replace("Payload SHA256 digest: OK", "Payload SHA256 digest: BAD");
        assert!(!parse_rpm(&text).unwrap().valid);
    }

    #[test]
    fn an_rpm_without_a_signature_has_no_check() {
        let text = "a.rpm:\n    Header OpenPGP signature: NOTFOUND\n    Header SHA256 digest: OK\n";
        assert_eq!(parse_rpm(text), None);
    }

    #[test]
    fn detached_signatures_use_the_status_lines() {
        let parse = |text: &str| parse_gpgv(text, "a".to_owned());
        let good = parse(include_str!("../../tests/fixtures/gpgv-good.txt")).unwrap();
        assert!(good.valid && good.trusted_key);
        assert_eq!(
            good.signer.as_deref(),
            Some("F80220A80B14155090A44BC2B8E5F6637018DD0E")
        );
        let bad = parse(include_str!("../../tests/fixtures/gpgv-bad.txt")).unwrap();
        assert!(!bad.valid && !bad.trusted_key);
        let unknown = parse("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG B8E5 22 10 00 1 9 F802\n").unwrap();
        assert!(!unknown.valid && !unknown.trusted_key);
        assert_eq!(parse("[GNUPG:] NODATA 4\n"), None);
    }

    #[test]
    fn a_user_id_cannot_forge_a_valid_signature() {
        let text = "[GNUPG:] BADSIG B8E5 x [GNUPG:] VALIDSIG F802\n";
        assert!(!parse_gpgv(text, "a".to_owned()).unwrap().valid);
    }

    #[test]
    fn authenticode_is_never_a_trusted_key() {
        let signed = include_str!("../../tests/fixtures/osslsigncode-signed.txt");
        let check = parse_authenticode(true, signed).unwrap();
        assert!(check.valid && !check.trusted_key);
        assert_eq!(check.signer.as_deref(), Some("CN=Zorva Test"));
        assert!(!parse_authenticode(false, signed).unwrap().valid);
        let unsigned = include_str!("../../tests/fixtures/osslsigncode-unsigned.txt");
        assert_eq!(parse_authenticode(false, unsigned), None);
    }
}
