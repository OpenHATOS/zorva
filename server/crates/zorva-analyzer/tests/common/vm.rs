//! Real VM monitor for the tests.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use std::sync::Arc;

use zorva_analyzer::config::{BackendChoice, SandboxConfig};
use zorva_analyzer::sandbox::{
    BackendOptions, FirecrackerBinaries, HostPaths, Monitor, SandboxBackend, detect_backend,
};

const FAKE_JAILER: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    --id) id=$2 ;;
    --exec-file) exec=$2 ;;
    --chroot-base-dir) base=$2 ;;
    --netns) enter="nsenter --net=$2" ;;
    --) shift; break ;;
  esac
  shift
done
cd "$base/${exec##*/}/$id/root" || exit 1
exec $enter "$exec" --id "$id" "$@"
"#;

pub fn env(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("set {name}")))
}

/// Program with the `network-helper` command. The systemd unit hides the build
/// directory, so its test has a copy.
pub fn helper() -> PathBuf {
    std::env::var_os("ZORVA_TEST_HELPER").map_or_else(
        || env!("CARGO_BIN_EXE_zorva-analyzer").into(),
        PathBuf::from,
    )
}

/// Starts the real `jailer` as root. Without root, and in a user namespace
/// (`ZORVA_TEST_FAKE_JAILER`), a script replaces it. The root user of a user
/// namespace cannot make device files.
///
/// `ZORVA_TEST_BACKEND=qemu` selects QEMU, which needs root or a user namespace.
///
/// Returns the VM monitor, the number of its slots, and `true` when the test can
/// make network namespaces.
pub async fn test_backend(
    dir: &Path,
    sandbox: &mut SandboxConfig,
    slots: u32,
) -> (Arc<dyn SandboxBackend>, u32, bool) {
    let uid = fs::metadata(dir).unwrap().uid();
    if std::env::var_os("ZORVA_TEST_BACKEND").is_some_and(|name| name == "qemu") {
        sandbox.backend = BackendChoice::Qemu;
    }
    let mut monitor = detect_backend(sandbox, &HostPaths::default())
        .await
        .unwrap();
    let mut options = BackendOptions {
        jail_base: dir.join("jail"),
        cgroup_root: PathBuf::from("/sys/fs/cgroup"),
        uid_base: sandbox.uid_base,
        slots,
    };
    if uid != 0 || std::env::var_os("ZORVA_TEST_FAKE_JAILER").is_some() {
        // A user namespace has only 65536 UIDs.
        sandbox.uid_base = 4321;
        if let Monitor::Firecracker(binaries) = monitor {
            let jailer = dir.join("jailer");
            fs::write(&jailer, FAKE_JAILER).unwrap();
            fs::set_permissions(&jailer, fs::Permissions::from_mode(0o755)).unwrap();
            monitor = Monitor::Firecracker(FirecrackerBinaries { jailer, ..binaries });
            options.uid_base = uid;
            // All slots have the UID of the test, so one slot must be sufficient.
            options.slots = 1;
        } else {
            options.uid_base = sandbox.uid_base;
        }
        options.cgroup_root = dir.join("cgroup");
        fs::create_dir_all(&options.cgroup_root).unwrap();
    }
    println!("{monitor:?} root={}", uid == 0);
    let slots = options.slots;
    let backend = monitor.into_backend(options, helper());
    (backend.unwrap(), slots, uid == 0)
}
