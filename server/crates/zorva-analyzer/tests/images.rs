use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr as _;

use base64::Engine as _;
use ring::digest::{SHA256, digest};
use uuid::Uuid;
use zorva_analyzer::config::ImagesConfig;
use zorva_analyzer::images::manifest::{ImageManifest, public_key_from_seed, sign_manifest_bytes};
use zorva_analyzer::images::{ImageError, ImageName, ImageStore, verify_image};
use zorva_core::deep_scan::Sha256Hex;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("zorva-images-{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hash_hex(bytes: &[u8]) -> String {
    let digest = digest(&SHA256, bytes);
    let mut out = String::with_capacity(64);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn sha(bytes: &[u8]) -> Sha256Hex {
    Sha256Hex::from_str(&hash_hex(bytes)).unwrap()
}

fn manifest_for(kernel: &[u8], rootfs: &[u8]) -> ImageManifest {
    let mut tools = BTreeMap::new();
    tools.insert("file".to_owned(), "5.4".to_owned());
    ImageManifest {
        schema_version: 1,
        name: ImageName::Static,
        version: "2026-12-18".to_owned(),
        kernel: "vmlinux".to_owned(),
        kernel_sha256: sha(kernel),
        rootfs: "static-rootfs.ext4".to_owned(),
        rootfs_sha256: sha(rootfs),
        guest_agent_sha256: sha(b"guest-agent"),
        tools,
    }
}

fn write_signed_image(
    dir: &Path,
    seed: &[u8; 32],
    kernel: &[u8],
    rootfs: &[u8],
    edit: impl FnOnce(&mut ImageManifest),
) -> ([u8; 32], ImageManifest) {
    fs::create_dir_all(dir).unwrap();
    let mut manifest = manifest_for(kernel, rootfs);
    edit(&mut manifest);
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let signature = sign_manifest_bytes(&manifest_bytes, seed).unwrap();
    fs::write(dir.join(ImageName::Static.manifest_file()), &manifest_bytes).unwrap();
    fs::write(dir.join(ImageName::Static.signature_file()), signature).unwrap();
    fs::write(dir.join("vmlinux"), kernel).unwrap();
    fs::write(dir.join("static-rootfs.ext4"), rootfs).unwrap();
    (public_key_from_seed(seed).unwrap(), manifest)
}

fn write_public_key(path: &Path, public_key: &[u8; 32]) {
    fs::write(
        path,
        base64::engine::general_purpose::STANDARD.encode(public_key),
    )
    .unwrap();
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn verify_image_succeeds_and_sets_read_only_modes() {
    let root = TempDir::new("verify-ok");
    let dir = root.path().join("image");
    let seed = [11u8; 32];
    let kernel = b"fake kernel image";
    let rootfs = b"fake root file system";
    let (public_key, manifest) = write_signed_image(&dir, &seed, kernel, rootfs, |_| {});
    let verified = verify_image(&dir, ImageName::Static, &public_key).unwrap();
    assert_eq!(verified.name, ImageName::Static);
    assert_eq!(verified.version, manifest.version);
    assert_eq!(verified.dir, dir);
    assert_eq!(verified.kernel, dir.join("vmlinux"));
    assert_eq!(verified.rootfs, dir.join("static-rootfs.ext4"));
    let expected_manifest_sha =
        sha(&fs::read(dir.join(ImageName::Static.manifest_file())).unwrap());
    assert_eq!(verified.manifest_sha256, expected_manifest_sha);
    for name in [
        ImageName::Static.manifest_file(),
        ImageName::Static.signature_file(),
        "vmlinux".to_owned(),
        "static-rootfs.ext4".to_owned(),
    ] {
        assert_eq!(mode(&dir.join(&name)), 0o444, "{name}");
    }
}

#[test]
fn changed_manifest_byte_breaks_the_signature() {
    let root = TempDir::new("changed-manifest");
    let dir = root.path().join("image");
    let (public_key, _) = write_signed_image(&dir, &[12u8; 32], b"kernel", b"rootfs", |_| {});
    let manifest_path = dir.join(ImageName::Static.manifest_file());
    let mut bytes = fs::read(&manifest_path).unwrap();
    bytes.push(b'\n');
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&manifest_path, bytes).unwrap();
    assert!(matches!(
        verify_image(&dir, ImageName::Static, &public_key).unwrap_err(),
        ImageError::InvalidSignature
    ));
}

#[test]
fn changed_image_byte_fails_the_hash_check() {
    let root = TempDir::new("changed-image");
    let dir = root.path().join("image");
    let (public_key, _) = write_signed_image(&dir, &[13u8; 32], b"kernel", b"rootfs", |_| {});
    let rootfs_path = dir.join("static-rootfs.ext4");
    fs::set_permissions(&rootfs_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&rootfs_path, b"rootfS").unwrap();
    let error = verify_image(&dir, ImageName::Static, &public_key).unwrap_err();
    assert!(matches!(error, ImageError::HashMismatch { .. }));
}

#[test]
fn wrong_key_is_rejected() {
    let root = TempDir::new("wrong-key");
    let dir = root.path().join("image");
    let (public_key, _) = write_signed_image(&dir, &[14u8; 32], b"kernel", b"rootfs", |_| {});
    let other = public_key_from_seed(&[15u8; 32]).unwrap();
    assert_ne!(public_key, other);
    assert!(matches!(
        verify_image(&dir, ImageName::Static, &other).unwrap_err(),
        ImageError::InvalidSignature
    ));
}

#[test]
fn symlinks_and_missing_files_are_rejected() {
    let root = TempDir::new("symlink-missing");
    let dir = root.path().join("image");
    let (public_key, _) = write_signed_image(&dir, &[16u8; 32], b"kernel", b"rootfs", |_| {});
    let rootfs_path = dir.join("static-rootfs.ext4");
    let target = dir.join("real-rootfs");
    fs::write(&target, b"rootfs").unwrap();
    fs::remove_file(&rootfs_path).unwrap();
    std::os::unix::fs::symlink(&target, &rootfs_path).unwrap();
    assert!(matches!(
        verify_image(&dir, ImageName::Static, &public_key).unwrap_err(),
        ImageError::InvalidFileType(_)
    ));
    fs::remove_file(&rootfs_path).unwrap();
    fs::write(&rootfs_path, b"rootfs").unwrap();
    fs::remove_file(dir.join(ImageName::Static.manifest_file())).unwrap();
    assert!(matches!(
        verify_image(&dir, ImageName::Static, &public_key).unwrap_err(),
        ImageError::MissingFile(_)
    ));

    let dir2 = root.path().join("image-missing-sig");
    let (public_key2, _) = write_signed_image(&dir2, &[17u8; 32], b"kernel", b"rootfs", |_| {});
    fs::remove_file(dir2.join(ImageName::Static.signature_file())).unwrap();
    assert!(matches!(
        verify_image(&dir2, ImageName::Static, &public_key2).unwrap_err(),
        ImageError::MissingFile(_)
    ));
}

#[test]
fn path_traversal_and_unknown_manifest_fields_are_rejected() {
    let root = TempDir::new("bad-manifest");
    let dir = root.path().join("image");
    let (public_key, _) = write_signed_image(&dir, &[18u8; 32], b"kernel", b"rootfs", |m| {
        m.kernel = "../vmlinux".to_owned();
    });
    assert!(matches!(
        verify_image(&dir, ImageName::Static, &public_key).unwrap_err(),
        ImageError::InvalidManifest(_)
    ));

    let dir2 = root.path().join("image-url-field");
    let seed = [19u8; 32];
    fs::create_dir_all(&dir2).unwrap();
    let manifest = manifest_for(b"kernel", b"rootfs");
    let mut value = serde_json::to_value(&manifest).unwrap();
    value["url"] = serde_json::Value::String("https://evil.example/image.tar.gz".to_owned());
    let bytes = serde_json::to_vec(&value).unwrap();
    let signature = sign_manifest_bytes(&bytes, &seed).unwrap();
    fs::write(dir2.join(ImageName::Static.manifest_file()), bytes).unwrap();
    fs::write(dir2.join(ImageName::Static.signature_file()), signature).unwrap();
    fs::write(dir2.join("vmlinux"), b"kernel").unwrap();
    fs::write(dir2.join("static-rootfs.ext4"), b"rootfs").unwrap();
    let public_key2 = public_key_from_seed(&seed).unwrap();
    assert!(matches!(
        verify_image(&dir2, ImageName::Static, &public_key2).unwrap_err(),
        ImageError::InvalidManifest(_)
    ));
}

#[tokio::test]
async fn image_store_loads_a_local_verified_image() {
    let root = TempDir::new("store-local");
    let dir = root.path().join("images");
    let seed = [20u8; 32];
    let (public_key, _) = write_signed_image(&dir, &seed, b"kernel", b"rootfs", |_| {});
    let key_path = root.path().join("image.pub");
    write_public_key(&key_path, &public_key);
    let store = ImageStore::new(&ImagesConfig {
        dir: dir.clone(),
        public_key_file: Some(key_path),
        release_tag: None,
    })
    .unwrap();
    let verified = store.load_verified(ImageName::Static).await.unwrap();
    assert_eq!(verified.version, "2026-12-18");
    assert_eq!(mode(&dir.join("vmlinux")), 0o444);
}

#[tokio::test]
async fn image_store_keeps_the_static_and_the_dynamic_image_apart() {
    let root = TempDir::new("store-two");
    let dir = root.path().join("images");
    let seed = [22u8; 32];
    let (public_key, _) = write_signed_image(&dir, &seed, b"kernel", b"rootfs", |_| {});
    let key_path = root.path().join("image.pub");
    write_public_key(&key_path, &public_key);
    let store = ImageStore::new(&ImagesConfig {
        dir: dir.clone(),
        public_key_file: Some(key_path),
        release_tag: None,
    })
    .unwrap();
    // The service can work without the dynamic image.
    let error = store.load_verified(ImageName::Dynamic).await.unwrap_err();
    assert!(matches!(error, ImageError::ImageNotConfigured), "{error}");

    // A signed static image must not replace the dynamic image.
    for (from, to) in [
        (
            ImageName::Static.manifest_file(),
            ImageName::Dynamic.manifest_file(),
        ),
        (
            ImageName::Static.signature_file(),
            ImageName::Dynamic.signature_file(),
        ),
    ] {
        fs::copy(dir.join(from), dir.join(&to)).unwrap();
        fs::set_permissions(dir.join(to), fs::Permissions::from_mode(0o644)).unwrap();
    }
    let error = store.load_verified(ImageName::Dynamic).await.unwrap_err();
    assert!(error.to_string().contains("static"), "{error}");

    let mut manifest = manifest_for(b"kernel", b"dynamic rootfs");
    manifest.name = ImageName::Dynamic;
    manifest.rootfs = "dynamic-rootfs.ext4".to_owned();
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let signature = sign_manifest_bytes(&bytes, &seed).unwrap();
    fs::write(dir.join(ImageName::Dynamic.manifest_file()), bytes).unwrap();
    fs::write(dir.join(ImageName::Dynamic.signature_file()), signature).unwrap();
    fs::write(dir.join("dynamic-rootfs.ext4"), b"dynamic rootfs").unwrap();
    for name in [ImageName::Static, ImageName::Dynamic] {
        assert_eq!(store.load_verified(name).await.unwrap().name, name);
    }
}

#[test]
fn image_store_without_public_key_fails_closed() {
    let root = TempDir::new("store-no-key");
    let error = ImageStore::new(&ImagesConfig {
        dir: root.path().join("images"),
        public_key_file: None,
        release_tag: None,
    })
    .unwrap_err();
    assert!(matches!(error, ImageError::NoReleasePublicKey));
}

#[tokio::test]
async fn image_store_without_local_image_or_release_tag_is_not_configured() {
    let root = TempDir::new("store-unconfigured");
    let key_path = root.path().join("image.pub");
    let public_key = public_key_from_seed(&[21u8; 32]).unwrap();
    write_public_key(&key_path, &public_key);
    let store = ImageStore::new(&ImagesConfig {
        dir: root.path().join("images"),
        public_key_file: Some(key_path),
        release_tag: None,
    })
    .unwrap();
    let error = store.load_verified(ImageName::Static).await.unwrap_err();
    assert!(matches!(error, ImageError::ImageNotConfigured));
}

#[test]
fn image_store_rejects_an_untrusted_release_tag() {
    let root = TempDir::new("store-bad-tag");
    let key_path = root.path().join("image.pub");
    let public_key = public_key_from_seed(&[22u8; 32]).unwrap();
    write_public_key(&key_path, &public_key);
    for tag in ["../evil", "v1/2", ".hidden", ""] {
        let error = ImageStore::new(&ImagesConfig {
            dir: root.path().join("images"),
            public_key_file: Some(key_path.clone()),
            release_tag: Some(tag.to_owned()),
        })
        .unwrap_err();
        assert!(matches!(error, ImageError::InvalidReleaseTag(_)), "{tag}");
    }
}

#[test]
fn recipes_are_present_and_build_script_has_valid_shell_syntax() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/analyzer-images");
    for name in [
        "Containerfile.kernel",
        "Containerfile.rootfs",
        "kernel-zorva.fragment",
        "build.sh",
        "versions.lock.json",
        "README.md",
    ] {
        assert!(dir.join(name).is_file(), "missing {name}");
    }
    let mode = fs::metadata(dir.join("build.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_ne!(mode & 0o111, 0, "build.sh must be executable");
    let status = Command::new("bash")
        .arg("-n")
        .arg(dir.join("build.sh"))
        .status()
        .unwrap();
    assert!(status.success(), "build.sh has a shell syntax error");

    let lock: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("versions.lock.json")).unwrap()).unwrap();
    let firecracker = &lock["firecracker"];
    assert_eq!(firecracker["ref"], "v1.19.0");
    for field in ["guest_config_sha256", "ftrace_config_sha256"] {
        let value = firecracker[field].as_str().unwrap();
        assert_eq!(value.len(), 64, "{field}");
        assert!(value.bytes().all(|b| b.is_ascii_hexdigit()), "{field}");
    }
    let external = lock["external"].as_array().unwrap();
    for name in ["capa", "floss", "unblob", "yara-x"] {
        let entry = external
            .iter()
            .find(|item| item["name"] == name)
            .unwrap_or_else(|| panic!("missing external entry {name}"));
        assert_ne!(entry["version"].as_str().unwrap(), "");
        assert!(entry["url"].as_str().unwrap().starts_with("https://"));
        let sha = entry["sha256"].as_str().unwrap();
        assert_eq!(sha.len(), 64, "{name}");
        assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()), "{name}");
    }
}

#[test]
#[ignore = "requires ZORVA_TEST_IMAGE_BUILD=1, podman, network and ZORVA_TEST_GUEST_AGENT_BIN"]
fn static_image_build_script_builds_and_verifies() {
    if std::env::var("ZORVA_TEST_IMAGE_BUILD").as_deref() != Ok("1") {
        return;
    }
    let guest_agent = std::env::var_os("ZORVA_TEST_GUEST_AGENT_BIN")
        .expect("set ZORVA_TEST_GUEST_AGENT_BIN to a static zorva-analyzer-guest binary");
    let root = TempDir::new("build-script");
    let output = root.path().join("out");
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/analyzer-images/build.sh");
    let status = Command::new(script)
        .arg("--output")
        .arg(&output)
        .arg("--version")
        .arg("test")
        .arg("--guest-agent")
        .arg(guest_agent)
        .arg("--skip-sign")
        .status()
        .unwrap();
    assert!(status.success(), "build.sh failed");
    for name in ["vmlinux", "static-rootfs.ext4", "static.manifest.json"] {
        assert!(output.join(name).is_file(), "missing built {name}");
    }
}
