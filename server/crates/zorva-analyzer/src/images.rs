//! Guest image verification and the local image store.
//!
//! An image directory holds the static and the dynamic image. Each image has a
//! manifest, for example `static.manifest.json`, its detached Ed25519 signature
//! `static.manifest.json.sig`, a kernel and a root file system.
//! The manifest signature is verified before any field or image file is used.

pub mod manifest;

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr as _;
use std::time::Duration;

use base64::Engine as _;
use flate2::read::GzDecoder;
use ring::digest::{Context, SHA256};
use thiserror::Error;
use uuid::Uuid;
use zorva_core::deep_scan::Sha256Hex;

use crate::config::ImagesConfig;
pub use manifest::ImageName;
use manifest::{ImageManifest, parse_manifest, verify_manifest_signature};

/// Fixed base URL for release image archives.
pub const RELEASE_BASE_URL: &str = "https://github.com/OpenHATOS/zorva/releases/download";

const ALLOWED_RELEASE_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
const MAX_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 16;
const MAX_REDIRECTS: usize = 5;

/// Image error.
#[derive(Debug, Error)]
pub enum ImageError {
    /// File system access failed.
    #[error("cannot access {path}: {source}")]
    Io {
        /// Path of the failed operation.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// An image file is missing.
    #[error("image file is missing: {0}")]
    MissingFile(PathBuf),
    /// A path is a symlink or wrong file type.
    #[error("image path has an invalid file type: {0}")]
    InvalidFileType(PathBuf),
    /// The image directory is not a real directory.
    #[error("image path is not a real directory: {0}")]
    InvalidDirectory(PathBuf),
    /// The public key is invalid.
    #[error("invalid image public key: {0}")]
    InvalidPublicKey(String),
    /// The signing key is invalid.
    #[error("invalid image signing key: {0}")]
    InvalidSigningKey(String),
    /// The Ed25519 signature is missing, has a wrong length or is invalid.
    #[error("image manifest signature is invalid")]
    InvalidSignature,
    /// The manifest JSON or one of its fields is invalid.
    #[error("invalid image manifest: {0}")]
    InvalidManifest(String),
    /// The manifest schema version is not supported.
    #[error("unsupported image manifest schema version {0}")]
    UnsupportedSchema(u32),
    /// A file hash differs from the manifest.
    #[error("hash mismatch for {path}: expected {expected}, got {actual}")]
    HashMismatch {
        /// File with the mismatch.
        path: PathBuf,
        /// Expected lowercase hex hash.
        expected: String,
        /// Actual lowercase hex hash.
        actual: String,
    },
    /// No release public key is configured for image verification.
    #[error("no image public key is configured; set images.public_key_file")]
    NoReleasePublicKey,
    /// No local image exists and no release tag is configured.
    #[error("no local image exists and images.release_tag is not configured")]
    ImageNotConfigured,
    /// The release tag is invalid.
    #[error("invalid images.release_tag: {0}")]
    InvalidReleaseTag(String),
    /// The release archive URL is invalid.
    #[error("invalid image release URL: {0}")]
    InvalidReleaseUrl(String),
    /// The HTTP download failed.
    #[error("image download failed: {0}")]
    Download(#[from] reqwest::Error),
    /// The release server returned a non-success status.
    #[error("image download returned HTTP {0}")]
    HttpStatus(u16),
    /// The release archive is invalid.
    #[error("invalid image archive: {0}")]
    Archive(String),
    /// A destination image directory is not empty.
    #[error("image destination already contains files: {0}")]
    DestinationNotEmpty(PathBuf),
}

/// A guest image whose signature and file hashes were verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedImage {
    /// Image name.
    pub name: ImageName,
    /// Image version.
    pub version: String,
    /// Image directory.
    pub dir: PathBuf,
    /// Verified kernel path.
    pub kernel: PathBuf,
    /// Verified root file system path.
    pub rootfs: PathBuf,
    /// SHA-256 of the exact manifest bytes.
    pub manifest_sha256: Sha256Hex,
}

/// Verifies the image `name` in `dir` against `public_key`.
///
/// The function checks the manifest signature over the exact manifest bytes
/// before it parses the manifest, rejects symlinks and path separators, checks
/// the SHA-256 of the kernel and rootfs, and sets the verified files to mode
/// `0444`. The images are public, and the unprivileged VM monitors must read
/// them.
///
/// # Errors
///
/// Returns [`ImageError`] when a file is missing, a path is a symlink, the
/// signature is invalid, the manifest is invalid, or a hash differs.
pub fn verify_image(
    dir: &Path,
    name: ImageName,
    public_key: &[u8],
) -> Result<VerifiedImage, ImageError> {
    if public_key.len() != 32 {
        return Err(ImageError::InvalidPublicKey(
            "public key must be 32 bytes".to_owned(),
        ));
    }
    let dir_metadata = fs::symlink_metadata(dir).map_err(|error| image_io(dir, error))?;
    if dir_metadata.file_type().is_symlink() || !dir_metadata.is_dir() {
        return Err(ImageError::InvalidDirectory(dir.to_path_buf()));
    }

    let manifest_path = dir.join(name.manifest_file());
    let signature_path = dir.join(name.signature_file());
    let manifest_bytes = read_regular_file(&manifest_path)?;
    let signature = read_regular_file(&signature_path)?;
    verify_manifest_signature(&manifest_bytes, public_key, &signature)?;
    let manifest = parse_manifest(&manifest_bytes)?;
    if manifest.name != name {
        return Err(ImageError::InvalidManifest(format!(
            "it is for the image `{}`, not `{name}`",
            manifest.name
        )));
    }

    let kernel_path = dir.join(&manifest.kernel);
    let rootfs_path = dir.join(&manifest.rootfs);
    let kernel_actual = hash_regular_file(&kernel_path)?;
    if kernel_actual != manifest.kernel_sha256 {
        return Err(ImageError::HashMismatch {
            path: kernel_path,
            expected: manifest.kernel_sha256.to_string(),
            actual: kernel_actual.to_string(),
        });
    }
    let rootfs_actual = hash_regular_file(&rootfs_path)?;
    if rootfs_actual != manifest.rootfs_sha256 {
        return Err(ImageError::HashMismatch {
            path: rootfs_path,
            expected: manifest.rootfs_sha256.to_string(),
            actual: rootfs_actual.to_string(),
        });
    }

    for path in [&manifest_path, &signature_path, &kernel_path, &rootfs_path] {
        match fs::set_permissions(path, fs::Permissions::from_mode(0o444)) {
            // The systemd unit makes all directories read-only, except the
            // state directory. The sandbox copies a file that it cannot share.
            Err(error) if error.kind() == io::ErrorKind::ReadOnlyFilesystem => {}
            result => result.map_err(|error| image_io(path, error))?,
        }
    }

    let manifest_digest = sha256_hex(&manifest_bytes);
    let manifest_sha256 = Sha256Hex::from_str(&manifest_digest)
        .map_err(|error| ImageError::InvalidManifest(error.to_string()))?;
    Ok(VerifiedImage {
        name: manifest.name,
        version: manifest.version,
        dir: dir.to_path_buf(),
        kernel: kernel_path,
        rootfs: rootfs_path,
        manifest_sha256,
    })
}

/// Manages local guest images and the fixed release download.
pub struct ImageStore {
    dir: PathBuf,
    public_key: Vec<u8>,
    release_tag: Option<String>,
    client: reqwest::Client,
}

impl std::fmt::Debug for ImageStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageStore")
            .field("dir", &self.dir)
            .field("release_tag", &self.release_tag)
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

impl ImageStore {
    /// Builds an image store from the `[images]` configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError`] when the public key file is invalid or the
    /// release tag has an invalid value.
    pub fn new(config: &ImagesConfig) -> Result<Self, ImageError> {
        let Some(key_path) = &config.public_key_file else {
            return Err(ImageError::NoReleasePublicKey);
        };
        let public_key = parse_public_key(&read_regular_file(key_path)?)?;
        if let Some(tag) = &config.release_tag {
            validate_release_tag(tag)?;
        }
        let client = build_release_client()?;
        Ok(Self {
            dir: config.dir.clone(),
            public_key: public_key.to_vec(),
            release_tag: config.release_tag.clone(),
            client,
        })
    }

    /// Returns a verified local image, or downloads and verifies the configured
    /// release archive when the image directory is empty.
    ///
    /// Image bytes come only from `images.dir` or the fixed release URL built
    /// from `images.release_tag`. The manifest signature and all hashes are
    /// checked in a temporary directory before files move into `images.dir`.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError`] when verification fails, no image is configured
    /// or the download cannot be verified.
    pub async fn load_verified(&self, name: ImageName) -> Result<VerifiedImage, ImageError> {
        let manifest_path = self.dir.join(name.manifest_file());
        match fs::symlink_metadata(&manifest_path) {
            Ok(_) => return verify_image(&self.dir, name, &self.public_key),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(image_io(&manifest_path, error)),
        }
        let dir_empty = match fs::symlink_metadata(&self.dir) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(ImageError::InvalidDirectory(self.dir.clone()));
            }
            Ok(_) => fs::read_dir(&self.dir)
                .map_err(|error| image_io(&self.dir, error))?
                .next()
                .is_none(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => true,
            Err(error) => return Err(image_io(&self.dir, error)),
        };
        // The static image can be there without the dynamic image.
        if !dir_empty && name == ImageName::Static {
            return verify_image(&self.dir, name, &self.public_key);
        }
        let Some(tag) = self.release_tag.as_deref() else {
            return Err(ImageError::ImageNotConfigured);
        };
        self.download_release(name, tag).await?;
        verify_image(&self.dir, name, &self.public_key)
    }

    async fn download_release(&self, name: ImageName, tag: &str) -> Result<(), ImageError> {
        let url = release_archive_url(name, tag)?;
        let parent = self
            .dir
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|error| image_io(parent, error))?;
        let temp_path = parent.join(format!(".zorva-images-download-{}", Uuid::new_v4()));
        fs::create_dir(&temp_path).map_err(|error| image_io(&temp_path, error))?;
        fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o700))
            .map_err(|error| image_io(&temp_path, error))?;
        let temp = TempGuard(temp_path);

        let mut response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(ImageError::Download)?;
        let status = response.status();
        if !status.is_success() {
            return Err(ImageError::HttpStatus(status.as_u16()));
        }
        if !redirect_url_allowed(response.url()) {
            return Err(ImageError::InvalidReleaseUrl(format!(
                "final response URL {} is not an allowed HTTPS image host",
                response.url()
            )));
        }
        let archive_path = temp.0.join("archive.tar.gz");
        let mut archive_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&archive_path)
            .map_err(|error| image_io(&archive_path, error))?;
        let mut downloaded = 0u64;
        while let Some(chunk) = response.chunk().await.map_err(ImageError::Download)? {
            downloaded = downloaded.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            if downloaded > MAX_ARCHIVE_BYTES {
                return Err(ImageError::Archive(
                    "release archive exceeds the size limit".to_owned(),
                ));
            }
            archive_file
                .write_all(&chunk)
                .map_err(|error| image_io(&archive_path, error))?;
        }
        drop(archive_file);
        extract_release_archive(&archive_path, &temp.0)?;

        verify_image(&temp.0, name, &self.public_key)?;
        let manifest_bytes = read_regular_file(&temp.0.join(name.manifest_file()))?;
        let manifest = parse_manifest(&manifest_bytes)?;
        create_image_dir(&self.dir)?;
        move_verified_files(&temp.0, &self.dir, &manifest)?;
        Ok(())
    }
}

struct TempGuard(PathBuf);

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_image_dir(dir: &Path) -> Result<(), ImageError> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(ImageError::InvalidDirectory(dir.to_path_buf()))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|error| image_io(dir, error))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|error| image_io(dir, error))
        }
        Err(error) => Err(image_io(dir, error)),
    }
}

fn move_verified_files(
    source_dir: &Path,
    dest_dir: &Path,
    manifest: &ImageManifest,
) -> Result<(), ImageError> {
    let (manifest_file, signature_file) = (
        manifest.name.manifest_file(),
        manifest.name.signature_file(),
    );
    let names = [
        manifest_file.as_str(),
        signature_file.as_str(),
        manifest.kernel.as_str(),
        manifest.rootfs.as_str(),
    ];
    let mut moved = Vec::with_capacity(names.len());
    for name in names {
        let source = source_dir.join(name);
        let dest = dest_dir.join(name);
        let result = if fs::symlink_metadata(&dest).is_ok() {
            Err(ImageError::DestinationNotEmpty(dest.clone()))
        } else {
            fs::rename(&source, &dest).map_err(|error| image_io(&source, error))
        };
        if let Err(error) = result {
            for path in moved {
                let _ = fs::remove_file(path);
            }
            return Err(error);
        }
        moved.push(dest);
    }
    Ok(())
}

fn extract_release_archive(archive_path: &Path, dest_dir: &Path) -> Result<(), ImageError> {
    let archive_file = File::open(archive_path).map_err(|error| image_io(archive_path, error))?;
    let decoder = GzDecoder::new(BufReader::new(archive_file));
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|error| ImageError::Archive(error.to_string()))?
        // Raw iteration returns PAX and GNU metadata as entries, which the type
        // check rejects. Without it, `tar` buffers metadata of any size and
        // applies PAX size overrides that the header size check does not see.
        .raw(true);
    let mut total_bytes = 0u64;
    let mut entry_count = 0usize;
    for entry in entries {
        let mut entry = entry.map_err(|error| ImageError::Archive(error.to_string()))?;
        entry_count += 1;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(ImageError::Archive(
                "archive contains too many entries".to_owned(),
            ));
        }
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            // The iterator would decompress the data to skip it.
            if entry.header().size().ok() != Some(0) {
                return Err(ImageError::Archive(
                    "archive directory entry contains data".to_owned(),
                ));
            }
            continue;
        }
        if !entry_type.is_file() {
            return Err(ImageError::Archive(
                "archive contains a non-regular file".to_owned(),
            ));
        }
        let path = entry
            .path()
            .map_err(|error| ImageError::Archive(error.to_string()))?;
        let name = flat_archive_name(&path)?;
        let size = entry
            .header()
            .size()
            .map_err(|error| ImageError::Archive(error.to_string()))?;
        total_bytes = total_bytes
            .checked_add(size)
            .ok_or_else(|| ImageError::Archive("archive size overflow".to_owned()))?;
        if total_bytes > MAX_EXTRACTED_BYTES {
            return Err(ImageError::Archive(
                "archive exceeds the extracted size limit".to_owned(),
            ));
        }
        let dest = dest_dir.join(&name);
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&dest)
            .map_err(|error| image_io(&dest, error))?;
        let copied = io::copy(&mut entry, &mut output).map_err(|error| image_io(&dest, error))?;
        if copied != size {
            return Err(ImageError::Archive(format!(
                "archive entry {name} has an unexpected size"
            )));
        }
    }
    Ok(())
}

fn flat_archive_name(path: &Path) -> Result<String, ImageError> {
    let mut name: Option<String> = None;
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(value) => {
                if name.is_some() {
                    return Err(ImageError::Archive(
                        "archive entry has a nested path".to_owned(),
                    ));
                }
                let text = value
                    .to_str()
                    .ok_or_else(|| ImageError::Archive("archive entry is not UTF-8".to_owned()))?;
                if text.is_empty() || text.contains('\0') {
                    return Err(ImageError::Archive(
                        "archive entry has an invalid name".to_owned(),
                    ));
                }
                name = Some(text.to_owned());
            }
            _ => {
                return Err(ImageError::Archive(
                    "archive entry has an unsafe path".to_owned(),
                ));
            }
        }
    }
    name.ok_or_else(|| ImageError::Archive("archive entry has no file name".to_owned()))
}

fn build_release_client() -> Result<reqwest::Client, ImageError> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many image download redirects");
        }
        if !redirect_url_allowed(attempt.url()) {
            return attempt.error("redirect to an untrusted image host");
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .redirect(policy)
        .user_agent(concat!("zorva-analyzer/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(ImageError::Download)
}

fn redirect_url_allowed(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && url
            .host_str()
            .is_some_and(|host| ALLOWED_RELEASE_HOSTS.contains(&host))
}

fn validate_release_tag(tag: &str) -> Result<(), ImageError> {
    let valid = !tag.is_empty()
        && tag.len() <= 128
        && tag != "."
        && tag != ".."
        && !tag.starts_with('.')
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid {
        return Err(ImageError::InvalidReleaseTag(
            "tag must be 1 to 128 characters of [A-Za-z0-9._-] and must not start with a dot"
                .to_owned(),
        ));
    }
    Ok(())
}

fn release_archive_url(name: ImageName, tag: &str) -> Result<String, ImageError> {
    validate_release_tag(tag)?;
    let url = format!("{RELEASE_BASE_URL}/{tag}/zorva-analyzer-{name}-{tag}.tar.gz");
    let parsed = reqwest::Url::parse(&url)
        .map_err(|error| ImageError::InvalidReleaseUrl(error.to_string()))?;
    if !redirect_url_allowed(&parsed) {
        return Err(ImageError::InvalidReleaseUrl(
            "release URL must use HTTPS and github.com".to_owned(),
        ));
    }
    Ok(url)
}

fn parse_public_key(bytes: &[u8]) -> Result<[u8; 32], ImageError> {
    if bytes.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(bytes);
        return Ok(key);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        ImageError::InvalidPublicKey("public key is not UTF-8 or 32 raw bytes".to_owned())
    })?;
    let trimmed: String = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed.as_bytes())
        .map_err(|error| ImageError::InvalidPublicKey(format!("Base64 public key: {error}")))?;
    let key: [u8; 32] = decoded
        .try_into()
        .map_err(|_| ImageError::InvalidPublicKey("public key must be 32 bytes".to_owned()))?;
    Ok(key)
}

fn read_regular_file(path: &Path) -> Result<Vec<u8>, ImageError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ImageError::MissingFile(path.to_path_buf()));
        }
        Err(error) => return Err(image_io(path, error)),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(ImageError::InvalidFileType(path.to_path_buf()));
    }
    fs::read(path).map_err(|error| image_io(path, error))
}

fn hash_regular_file(path: &Path) -> Result<Sha256Hex, ImageError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ImageError::MissingFile(path.to_path_buf()));
        }
        Err(error) => return Err(image_io(path, error)),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(ImageError::InvalidFileType(path.to_path_buf()));
    }
    let mut file = File::open(path).map_err(|error| image_io(path, error))?;
    let mut context = Context::new(&SHA256);
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| image_io(path, error))?;
        if read == 0 {
            break;
        }
        context.update(&buffer[..read]);
    }
    let digest = context.finish();
    let hex = hex_digest(digest.as_ref());
    Sha256Hex::from_str(&hex).map_err(|error| ImageError::InvalidManifest(error.to_string()))
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = ring::digest::digest(&SHA256, data);
    hex_digest(digest.as_ref())
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn image_io(path: &Path, source: io::Error) -> ImageError {
    ImageError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_url_is_fixed_to_github_and_rejects_bad_tags() {
        let url = release_archive_url(ImageName::Static, "v1.2.3").unwrap();
        assert_eq!(
            url,
            "https://github.com/OpenHATOS/zorva/releases/download/v1.2.3/zorva-analyzer-static-v1.2.3.tar.gz"
        );
        for tag in ["", ".", "..", ".hidden", "v1/2", "v1?x", "a b", "../x"] {
            assert!(
                matches!(
                    release_archive_url(ImageName::Static, tag).unwrap_err(),
                    ImageError::InvalidReleaseTag(_)
                ),
                "{tag}"
            );
        }
    }

    #[test]
    fn redirect_urls_must_be_https_and_on_the_allow_list() {
        let allowed = reqwest::Url::parse("https://github.com/a/b").unwrap();
        assert!(redirect_url_allowed(&allowed));
        let release_asset =
            reqwest::Url::parse("https://release-assets.githubusercontent.com/a").unwrap();
        assert!(redirect_url_allowed(&release_asset));
        for url in [
            "https://evil.example/file",
            "http://github.com/file",
            "https://github.com.evil.example/file",
        ] {
            assert!(
                !redirect_url_allowed(&reqwest::Url::parse(url).unwrap()),
                "{url}"
            );
        }
    }

    #[test]
    fn public_key_accepts_base64_and_raw_bytes() {
        let raw = [9u8; 32];
        assert_eq!(parse_public_key(&raw).unwrap(), raw);
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        assert_eq!(
            parse_public_key(format!("{b64}\n").as_bytes()).unwrap(),
            raw
        );
        assert!(matches!(
            parse_public_key(b"short").unwrap_err(),
            ImageError::InvalidPublicKey(_)
        ));
    }

    fn unit_dir(label: &str) -> TempGuard {
        let path =
            std::env::temp_dir().join(format!("zorva-images-unit-{label}-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        TempGuard(path)
    }

    fn write_archive(path: &Path, build: impl FnOnce(&mut tar::Builder<Vec<u8>>)) {
        let mut builder = tar::Builder::new(Vec::new());
        build(&mut builder);
        let bytes = builder.into_inner().unwrap();
        let file = File::create(path).unwrap();
        let mut encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        encoder.write_all(&bytes).unwrap();
        encoder.finish().unwrap();
    }

    fn append(builder: &mut tar::Builder<Vec<u8>>, kind: tar::EntryType, name: &str, data: &[u8]) {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(kind);
        header.set_size(u64::try_from(data.len()).unwrap());
        header.set_mode(0o600);
        builder.append_data(&mut header, name, data).unwrap();
    }

    #[test]
    fn archive_with_extension_metadata_is_rejected() {
        for kind in [
            tar::EntryType::XHeader,
            tar::EntryType::GNULongName,
            tar::EntryType::XGlobalHeader,
        ] {
            let dir = unit_dir("metadata");
            let archive = dir.0.join("archive.tar.gz");
            write_archive(&archive, |builder| {
                append(builder, kind, "meta", b"12 size=100\n");
                append(builder, tar::EntryType::Regular, "vmlinux", b"kernel");
            });
            let error = extract_release_archive(&archive, &dir.0).unwrap_err();
            assert!(
                error.to_string().contains("non-regular file"),
                "{kind:?}: {error}"
            );
            assert!(!dir.0.join("vmlinux").exists());
        }
    }

    #[test]
    fn archive_directory_with_data_is_rejected() {
        let dir = unit_dir("directory-data");
        let archive = dir.0.join("archive.tar.gz");
        write_archive(&archive, |builder| {
            append(builder, tar::EntryType::Directory, "dir", b"hidden data");
        });
        let error = extract_release_archive(&archive, &dir.0).unwrap_err();
        assert!(error.to_string().contains("directory"), "{error}");
    }

    #[test]
    fn archive_directories_count_toward_the_entry_limit() {
        let dir = unit_dir("directories");
        let archive = dir.0.join("archive.tar.gz");
        write_archive(&archive, |builder| {
            for index in 0..=MAX_ARCHIVE_ENTRIES {
                append(
                    builder,
                    tar::EntryType::Directory,
                    &format!("d{index}"),
                    b"",
                );
            }
        });
        let error = extract_release_archive(&archive, &dir.0).unwrap_err();
        assert!(error.to_string().contains("too many"), "{error}");
    }

    #[test]
    fn failed_install_removes_the_files_it_moved() {
        let source = unit_dir("source");
        let dest = unit_dir("dest");
        let hash = "0".repeat(64);
        let manifest: ImageManifest = serde_json::from_value(serde_json::json!({
            "schema_version": 1, "name": "static", "version": "1",
            "kernel": "vmlinux", "kernel_sha256": hash,
            "rootfs": "rootfs.ext4", "rootfs_sha256": hash,
            "guest_agent_sha256": hash, "tools": {}
        }))
        .unwrap();
        let manifest_file = ImageName::Static.manifest_file();
        let signature_file = ImageName::Static.signature_file();
        for name in [&manifest_file, &signature_file, "vmlinux", "rootfs.ext4"] {
            fs::write(source.0.join(name), b"new").unwrap();
        }
        fs::write(dest.0.join("vmlinux"), b"old").unwrap();
        assert!(matches!(
            move_verified_files(&source.0, &dest.0, &manifest).unwrap_err(),
            ImageError::DestinationNotEmpty(_)
        ));
        assert!(!dest.0.join(&manifest_file).exists());
        assert!(!dest.0.join(&signature_file).exists());
        assert_eq!(fs::read(dest.0.join("vmlinux")).unwrap(), b"old");
    }
}
