//! Protects the machine-wide Zorva data folder on Windows.
//!
//! State and key files are readable and writable only by SYSTEM, Administrators
//! and the `LocalService` account that runs the agent. No other principal gets
//! access, including `Users`. Users see the applied policy through the local
//! status interface, not by reading the files.
//!
//! Before the folder is changed, installation rejects symbolic links and
//! junctions in it, and it rejects explicit access grants to any other principal.

use std::io;
use std::os::windows::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Access rules applied to the folder and everything under it, in `icacls` syntax.
///
/// Principals are given by SID, so the rules work in every Windows language.
/// SYSTEM is `S-1-5-18`, Administrators is `S-1-5-32-544` and LocalService is `S-1-5-19`.
const PRIVATE_GRANTS: [&str; 3] = [
    "*S-1-5-18:(OI)(CI)F",
    "*S-1-5-32-544:(OI)(CI)F",
    "*S-1-5-19:(OI)(CI)M",
];

// Compare SIDs, independent of the computer's display language.
const ALLOWED_PRINCIPALS: [&str; 3] = ["S-1-5-18", "S-1-5-32-544", "S-1-5-19"];

/// Restricts `root` and everything under it to [`PRIVATE_GRANTS`].
///
/// The folder must not contain reparse points or explicit grants to other
/// principals. Inherited access from the parent folder is removed.
///
/// # Errors
///
/// Returns an [`io::Error`] if the folder fails the checks, or if `icacls`
/// cannot run or refuses the change.
pub fn restrict_directory(root: &Path) -> io::Result<()> {
    reject_reparse_points(root)?;
    reject_foreign_grants(root, false)?;
    let mut command = Command::new(icacls_path());
    command
        .arg(root)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .args(PRIVATE_GRANTS)
        .arg("/T");
    let output = command.stdin(Stdio::null()).output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "icacls could not restrict {}: {}",
            root.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    verify_private_folder(root)
}

/// Checks that `root` is still private. The agent runs this at startup.
///
/// The check fails on reparse points, on any inherited or explicit grant to a
/// principal outside the allowed set, and when a required principal has no
/// explicit grant on `root`.
///
/// # Errors
///
/// Returns an [`io::Error`] describing the first failed check.
pub fn verify_private_folder(root: &Path) -> io::Result<()> {
    reject_reparse_points(root)?;
    reject_foreign_grants(root, true)?;
    let explicit = grants(root)?;
    for required in ALLOWED_PRINCIPALS {
        if !explicit
            .iter()
            .any(|grant| grant.principal.eq_ignore_ascii_case(required))
        {
            return Err(io::Error::other(format!(
                "{} has no explicit access for {required}",
                root.display()
            )));
        }
    }
    Ok(())
}

/// Rejects symbolic links and junctions in `root`, including `root` itself.
///
/// # Errors
///
/// Returns an [`io::Error`] for the first reparse point found, or if a
/// directory cannot be read.
pub fn reject_reparse_points(root: &Path) -> io::Result<()> {
    for path in collect_tree(root)? {
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(io::Error::other(format!(
                "{} is a symbolic link or junction; refusing to use the data folder",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Rejects grants to principals outside [`ALLOWED_PRINCIPALS`] on `root` and everything under it.
///
/// Inherited grants are checked only when `include_inherited` is `true`.
/// Installation removes inherited grants, so it checks explicit grants only.
///
/// # Errors
///
/// Returns an [`io::Error`] for the first foreign grant found.
pub fn reject_foreign_grants(root: &Path, include_inherited: bool) -> io::Result<()> {
    for path in collect_tree(root)? {
        for grant in grants(&path)? {
            if grant.inherited && !include_inherited {
                continue;
            }
            if !ALLOWED_PRINCIPALS
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&grant.principal))
            {
                return Err(io::Error::other(format!(
                    "{} grants access to {}; remove that access before installing",
                    path.display(),
                    grant.principal
                )));
            }
        }
    }
    Ok(())
}

#[derive(Debug)]
struct Grant {
    principal: String,
    inherited: bool,
}

/// Read security identifiers directly, without localized account names.
/// Pass the path as data so it cannot become part of the command text.
fn grants(path: &Path) -> io::Result<Vec<Grant>> {
    const READ_RULES: &str = r"
$ErrorActionPreference = 'Stop'
$target = $env:ZORVA_ACL_TARGET
$acl = if ([IO.Directory]::Exists($target)) {
    [IO.Directory]::GetAccessControl($target)
} else {
    [IO.File]::GetAccessControl($target)
}
$sid = [System.Security.Principal.SecurityIdentifier]
# Owners retain the right to change the DACL. Check them independently.
$owner = $acl.GetOwner($sid).Value
if ($owner -notin @('S-1-5-18', 'S-1-5-19', 'S-1-5-32-544')) {
    $admins = Get-LocalGroupMember -SID 'S-1-5-32-544'
    if ($owner -notin $admins.SID.Value) { throw 'Unexpected owner of the Zorva data' }
}
foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
    if ($rule.AccessControlType -eq 'Allow') {
        [Console]::WriteLine(('{0} {1}' -f $rule.IdentityReference.Value, [int]$rule.IsInherited))
    }
}
";
    let shell = icacls_path()
        .with_file_name("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let output = Command::new(shell)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            READ_RULES,
        ])
        .env_remove("PSModulePath")
        .env("ZORVA_ACL_TARGET", path)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "cannot verify ownership and access rules for {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let mut entries = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some((principal, inherited @ ("0" | "1"))) = line.split_once(' ') else {
            return Err(io::Error::other("invalid access rule"));
        };
        entries.push(Grant {
            principal: principal.to_owned(),
            inherited: inherited == "1",
        });
    }
    Ok(entries)
}

/// Returns `root` and every path under it. Reparse points are not followed.
fn collect_tree(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = std::fs::symlink_metadata(&path)?;
        let is_reparse = metadata.file_type().is_symlink()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        found.push(path.clone());
        if metadata.is_dir() && !is_reparse {
            for entry in std::fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        }
    }
    Ok(found)
}

fn icacls_path() -> PathBuf {
    std::env::var_os("SystemRoot")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
        .join("System32")
        .join("icacls.exe")
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn scratch_folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zorva-acl-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create scratch folder");
        dir
    }

    #[test]
    fn symbolic_link_inside_the_folder_is_rejected() {
        let dir = scratch_folder("link");
        let target = scratch_folder("link-target");
        std::os::windows::fs::symlink_dir(&target, dir.join("linked"))
            .expect("create symbolic link for the test");

        let error = reject_reparse_points(&dir).expect_err("reparse point must be rejected");

        assert!(error.to_string().contains("symbolic link or junction"));
        std::fs::remove_dir_all(dir).ok();
        std::fs::remove_dir_all(target).ok();
    }

    #[test]
    fn explicit_grant_to_users_blocks_installation() {
        let dir = scratch_folder("foreign");
        let status = Command::new(icacls_path())
            .arg(&dir)
            .arg("/grant")
            .arg("*S-1-5-32-545:(OI)(CI)(R)")
            .stdin(Stdio::null())
            .status()
            .expect("run icacls for the test");
        assert!(status.success(), "test setup could not grant Users read");

        let error = reject_foreign_grants(&dir, false).expect_err("Users grant must be rejected");

        assert!(
            error
                .to_string()
                .contains("remove that access before installing")
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn restricted_folder_gives_no_access_to_users_and_passes_verification() {
        let dir = scratch_folder("restrict");
        std::fs::write(dir.join("state.json"), "{}").expect("create child file");

        restrict_directory(&dir).expect("restrict folder");

        verify_private_folder(&dir).expect("restricted folder verifies");
        let remaining = grants(&dir).expect("read access");
        assert!(
            !remaining
                .iter()
                .any(|grant| grant.principal == "S-1-5-32-545"),
            "Users must have no access: {remaining:?}"
        );
        for child in collect_tree(&dir).expect("tree") {
            for grant in grants(&child).expect("child access") {
                assert!(
                    ALLOWED_PRINCIPALS
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(&grant.principal)),
                    "{} grants {}",
                    child.display(),
                    grant.principal
                );
            }
        }
        std::fs::remove_dir_all(dir).ok();
    }
}
