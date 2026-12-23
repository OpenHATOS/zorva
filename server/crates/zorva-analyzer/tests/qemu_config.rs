//! Tests for the QEMU backend with a fake QEMU program.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::time::Duration;

use uuid::Uuid;
use zorva_analyzer::sandbox::jailer::JailPaths;
use zorva_analyzer::sandbox::qemu::qemu_args;
use zorva_analyzer::sandbox::{
    BackendOptions, NetworkAttachment, PreparedImage, QemuBackend, QemuBinary, RunOutcome, RunSpec,
    SandboxBackend as _, SandboxError, remove_stale_runs,
};
use zorva_analyzer_guest::protocol::AGENT_PORT;
use zorva_core::deep_scan::Sha256Hex;

/// Writes its limits, and starts a second process.
const FAKE_QEMU: &str = r#"#!/bin/sh
dir=${0%/*}
ulimit -f > "$dir/limits"; ulimit -n >> "$dir/limits"; ulimit -c >> "$dir/limits"
env > "$dir/environment"
/bin/sleep 300 &
echo $! > "$dir/helper.pid"
wait
"#;

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("zqm-{:08x}", Uuid::new_v4().as_fields().0));
        fs::create_dir_all(root.join("cgroup")).unwrap();
        let fixture = Self { root };
        fixture.script(FAKE_QEMU);
        for name in ["vmlinux", "rootfs.ext4", "sigs"] {
            fs::write(fixture.path(name), name).unwrap();
            fs::set_permissions(fixture.path(name), fs::Permissions::from_mode(0o444)).unwrap();
        }
        fs::write(fixture.path("sample.raw"), b"#!/bin/sh\n").unwrap();
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn script(&self, text: &str) {
        fs::write(self.path("qemu"), text).unwrap();
        fs::set_permissions(self.path("qemu"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn qemu(&self) -> QemuBinary {
        QemuBinary {
            path: self.path("qemu"),
            version: "10.1.2".to_owned(),
        }
    }

    fn backend(&self) -> QemuBackend {
        let options = BackendOptions {
            jail_base: self.path("jail"),
            cgroup_root: self.path("cgroup"),
            uid_base: fs::metadata(&self.root).unwrap().uid(),
            slots: 1,
        };
        let helper = env!("CARGO_BIN_EXE_zorva-analyzer").into();
        QemuBackend::new(self.qemu(), helper, options).unwrap()
    }

    fn spec(&self) -> RunSpec {
        RunSpec {
            run_id: Uuid::new_v4(),
            image: PreparedImage {
                kernel: self.path("vmlinux"),
                rootfs: self.path("rootfs.ext4"),
                version: "test".to_owned(),
                manifest_sha256: Sha256Hex::from_str(&"a".repeat(64)).unwrap(),
            },
            sample_disk: self.path("sample.raw"),
            sample_size: 10,
            signatures_disk: Some(self.path("sigs")),
            scratch_bytes: 1 << 20,
            vcpus: 2,
            memory_mib: 1024,
            cpu_set: Some("2-3".to_owned()),
            network: None,
            vsock_port: AGENT_PORT,
        }
    }

    fn args(&self, spec: &RunSpec) -> Vec<String> {
        qemu_args(&self.qemu(), spec, &jail(), 90_000).unwrap()
    }

    fn runs(&self) -> usize {
        fs::read_dir(self.path("jail/qemu")).unwrap().count()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn jail() -> JailPaths {
    JailPaths::new(Path::new("/jail"), "qemu", Uuid::nil())
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    for _ in 0..250 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timeout: {what}");
}

/// Values of all options with this name.
fn values<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    args.windows(2)
        .filter(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
        .collect()
}

#[test]
fn the_arguments_have_only_the_necessary_devices() {
    let fixture = Fixture::new();
    let mut spec = fixture.spec();
    let args = fixture.args(&spec);
    assert_eq!(
        values(&args, "-device"),
        [
            "virtio-blk-device,drive=rootfs",
            "virtio-blk-device,drive=sample",
            "virtio-blk-device,drive=signatures",
            "virtio-blk-device,drive=scratch",
            "virtio-serial-device",
            "virtserialport,chardev=agent,name=org.openhatos.zorva.agent",
        ]
    );
    assert_eq!(values(&args, "-netdev"), [] as [&str; 0]);
    let machine = values(&args, "-machine")[0];
    for part in ["microvm", "accel=kvm", "pcie=off", "usb=off"] {
        assert!(machine.split(',').any(|p| p == part), "{part}");
    }
    assert!(args.contains(&"-nodefaults".to_owned()));
    assert!(args.contains(&"-no-user-config".to_owned()));

    spec.network = Some(NetworkAttachment {
        namespace: "/proc/7/fd/3".into(),
        tap: "tap0".to_owned(),
    });
    let args = fixture.args(&spec);
    assert_eq!(
        values(&args, "-netdev"),
        ["tap,id=net,ifname=tap0,script=no,downscript=no"]
    );
    let network = values(&args, "-device")
        .into_iter()
        .filter(|device| device.starts_with("virtio-net"))
        .count();
    assert_eq!(network, 1);
}

#[test]
fn the_disks_have_the_order_of_firecracker() {
    let fixture = Fixture::new();
    let mut spec = fixture.spec();
    let disks = |spec: &RunSpec| -> Vec<(String, bool)> {
        values(&fixture.args(spec), "-blockdev")
            .into_iter()
            .map(|disk| {
                let (_, path) = disk.split_once("file.filename=").unwrap();
                (path.to_owned(), disk.contains("read-only=on"))
            })
            .collect()
    };
    let root = jail().root;
    let disk = |name: &str, read_only| (root.join(name).display().to_string(), read_only);
    let (rootfs, sample) = (disk("rootfs.ext4", true), disk("sample.raw", true));
    let scratch = disk("scratch.raw", false);
    assert_eq!(
        disks(&spec),
        [
            rootfs.clone(),
            sample.clone(),
            disk("signatures.ext4", true),
            scratch.clone()
        ]
    );
    spec.signatures_disk = None;
    assert_eq!(disks(&spec), [rootfs, sample, scratch]);
}

#[test]
fn qemu_removes_its_privileges() {
    let fixture = Fixture::new();
    let args = |version: &str| {
        let qemu = QemuBinary {
            version: version.to_owned(),
            ..fixture.qemu()
        };
        qemu_args(&qemu, &fixture.spec(), &jail(), 90_000).unwrap()
    };
    let empty = format!("chroot={}/empty", jail().run_dir.display());
    for version in ["9.1.0", "10.1.2", "11.1.3"] {
        let args = args(version);
        assert_eq!(
            values(&args, "-run-with"),
            [empty.as_str(), "user=90000:90000"]
        );
        assert_eq!(values(&args, "-runas"), [] as [&str; 0]);
    }
    let old = args("8.2.2");
    assert_eq!(values(&old, "-run-with"), [empty.as_str()]);
    assert_eq!(values(&old, "-runas"), ["90000:90000"]);
    let filter = values(&old, "-sandbox")[0];
    assert!(filter.starts_with("on,"));
    for part in ["obsolete=deny", "spawn=deny", "resourcecontrol=deny"] {
        assert!(filter.split(',').any(|p| p == part), "{part}");
    }
}

#[test]
fn a_comma_in_a_path_adds_no_option() {
    let fixture = Fixture::new();
    let jail = JailPaths::new(Path::new("/a,readonly=off"), "qemu", Uuid::nil());
    let args = qemu_args(&fixture.qemu(), &fixture.spec(), &jail, 90_000).unwrap();
    for disk in values(&args, "-blockdev") {
        assert!(disk.contains("/a,,readonly=off/"), "{disk}");
    }
}

#[tokio::test]
async fn the_control_group_has_the_limits_of_firecracker() {
    let fixture = Fixture::new();
    let backend = fixture.backend();
    let mut spec = fixture.spec();
    // QEMU shows only full sectors to the guest, and the guest can write all of them.
    spec.scratch_bytes = (1 << 20) - 1000;
    let handle = backend.start(spec).await.unwrap();
    let scratch = fs::metadata(handle.run_dir().join("root/scratch.raw")).unwrap();
    assert_eq!(scratch.len(), 1 << 20);
    let limits = fixture.path("limits");
    eventually("QEMU starts", || fixture.path("helper.pid").exists()).await;
    let id = handle.run_dir().file_name().unwrap().to_owned();
    let group = fixture.path("cgroup/zorva-analyzer").join(id);
    for (name, value) in [
        ("memory.max", ((1024 + 256) * 1024 * 1024).to_string()),
        ("memory.swap.max", "0".to_owned()),
        ("pids.max", "128".to_owned()),
        ("cpu.max", "200000 100000".to_owned()),
        ("cpuset.cpus", "2-3".to_owned()),
        // The helper joins the group before it starts QEMU.
        ("cgroup.procs", "0".to_owned()),
    ] {
        assert_eq!(fs::read_to_string(group.join(name)).unwrap(), value);
    }
    // The shell shows the file size in blocks of 512 or 1024 bytes.
    let limits = fs::read_to_string(limits).unwrap();
    let limits: Vec<&str> = limits.lines().collect();
    assert!(["1024", "2048"].contains(&limits[0]), "{limits:?}");
    assert_eq!(limits[1..], ["256", "0"]);
    let environment = fs::read_to_string(fixture.path("environment")).unwrap();
    assert!(!environment.contains("HOME="), "{environment}");

    let helper: u32 = fs::read_to_string(fixture.path("helper.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(matches!(
        backend.start(fixture.spec()).await,
        Err(SandboxError::NoFreeSlot)
    ));
    backend.destroy(handle).await;
    assert_eq!(fixture.runs(), 0);
    eventually("the second process stops", || {
        !Path::new(&format!("/proc/{helper}")).exists()
    })
    .await;
}

#[tokio::test]
async fn a_failed_start_leaves_no_files() {
    let fixture = Fixture::new();
    let backend = fixture.backend();
    let mut spec = fixture.spec();
    spec.image.kernel = fixture.path("missing");
    assert!(backend.start(spec).await.is_err());
    let mut spec = fixture.spec();
    spec.vcpus = 0;
    assert!(matches!(
        backend.start(spec).await,
        Err(SandboxError::InvalidSpec(_))
    ));
    assert_eq!(fixture.runs(), 0);

    fixture.script("#!/bin/sh\necho 'bad option' >&2\nexit 1\n");
    let mut handle = backend.start(fixture.spec()).await.unwrap();
    let outcome = backend
        .wait(&mut handle, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(outcome, RunOutcome::Exited { success: false });
    eventually("the error is saved", || {
        handle.monitor_log() == "bad option"
    })
    .await;
    backend.destroy(handle).await;
}

#[tokio::test]
async fn a_failed_limit_does_not_start_qemu() {
    let fixture = Fixture::new();
    let backend = fixture.backend();
    let mut spec = fixture.spec();
    spec.network = Some(NetworkAttachment {
        namespace: fixture.path("missing"),
        tap: "tap0".to_owned(),
    });
    let mut handle = backend.start(spec).await.unwrap();
    let outcome = backend
        .wait(&mut handle, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(outcome, RunOutcome::Exited { success: false });
    eventually("the error is saved", || {
        handle.monitor_log().contains("network namespace")
    })
    .await;
    assert!(!fixture.path("limits").exists());
    backend.destroy(handle).await;
}

#[test]
fn stale_runs_of_qemu_are_removed() {
    let fixture = Fixture::new();
    let run = JailPaths::new(&fixture.path("jail"), "qemu", Uuid::new_v4()).run_dir;
    fs::create_dir_all(run.join("root")).unwrap();
    fs::write(run.join("root/sample.raw"), b"plaintext").unwrap();
    remove_stale_runs(&fixture.path("jail"), &fixture.path("cgroup")).unwrap();
    assert_eq!(fixture.runs(), 0);
}
