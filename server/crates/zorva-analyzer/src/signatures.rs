//! Signature files for the scanners and the disk image with these files.
//!
//! The directory `signatures.dir` has these subdirectories:
//!
//! - `clamav`: the `ClamAV` databases from `freshclam`.
//! - `yara/<source>`: one directory for each YARA rule source.
//! - `trusted-keys`: public keys (`*.asc` for RPM, `*.gpg` keyrings) that the
//!   administrator trusts.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime};

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::config::SignaturesConfig;
use crate::fetch::hex;

const CLAMAV_DIR: &str = "clamav";
const YARA_DIR: &str = "yara";
const KEYS_DIR: &str = "trusted-keys";
const STAGING_DIR: &str = "staging";
const FRESHCLAM_CONFIG: &str = "freshclam.conf";
/// File name of a rule file from a URL. Other names belong to the
/// administrator.
const DOWNLOADED_RULES: &str = "downloaded.yar";
const DATABASE_EXTENSIONS: &[&str] = &[
    "cvd", "cld", "ndb", "ldb", "hdb", "hsb", "mdb", "msb", "db", "cud",
];
const MAX_RULES_BYTES: u64 = 64 * 1024 * 1024;
const MAX_NAME_CHARS: usize = 40;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_mins(5);
const FRESHCLAM_TIMEOUT: Duration = Duration::from_mins(30);
const MKFS_TIMEOUT: Duration = Duration::from_mins(5);
const MAX_REDIRECTS: usize = 10;
const BLOCK_BYTES: u64 = 4096;
/// Free space for the file system structures.
const MARGIN_BYTES: u64 = 16 * 1024 * 1024;

/// Signature update error.
#[derive(Debug, Error)]
pub enum SignatureError {
    /// One or more sources failed. The last good files of a failed source stay
    /// in use.
    #[error("signature update failed: {}", .0.join("; "))]
    Update(Vec<String>),
    /// A program failed.
    #[error("{program} failed: {message}")]
    Program {
        /// Program name.
        program: String,
        /// Reason for the failure.
        message: String,
    },
    /// File system access failed.
    #[error("cannot access {path}: {source}")]
    Io {
        /// Path of the failed operation.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}

/// One YARA rule source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSource {
    /// Name of the source. It is the namespace in the report.
    pub name: String,
    /// Download URL.
    pub url: reqwest::Url,
    /// Expected SHA-256 from the URL fragment `#sha256=<hex>`.
    pub sha256: Option<String>,
}

impl RuleSource {
    /// Parses a rule URL from the configuration.
    ///
    /// # Errors
    ///
    /// Returns a message when the URL is not valid, or when a plain HTTP URL
    /// has no hash.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut url = reqwest::Url::parse(text).map_err(|error| error.to_string())?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err("must be an HTTP or HTTPS URL".to_owned());
        }
        let sha256 = match url.fragment() {
            None => None,
            Some(fragment) => Some(
                fragment
                    .strip_prefix("sha256=")
                    .filter(|hash| {
                        hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
                    .ok_or("the part after `#` must be `sha256=` and 64 hexadecimal digits")?
                    .to_ascii_lowercase(),
            ),
        };
        if url.scheme() == "http" && sha256.is_none() {
            return Err("an HTTP URL must end with `#sha256=<hash>`".to_owned());
        }
        url.set_fragment(None);
        let file = url
            .path_segments()
            .and_then(|mut parts| parts.next_back())
            .unwrap_or_default();
        let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
        let name: String = stem
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .take(MAX_NAME_CHARS)
            .collect();
        Ok(Self {
            name: if name.is_empty() {
                "rules".to_owned()
            } else {
                name
            },
            url,
            sha256,
        })
    }
}

/// Programs that this module starts. They never get the path of a sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureTools {
    /// `freshclam` program.
    pub freshclam: PathBuf,
    /// `mkfs.ext4` program.
    pub mkfs: PathBuf,
}

impl Default for SignatureTools {
    fn default() -> Self {
        Self {
            freshclam: "freshclam".into(),
            mkfs: "mkfs.ext4".into(),
        }
    }
}

/// Signatures disk image for a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturesImage {
    /// Path of the read-only `ext4` image.
    pub path: PathBuf,
    /// A `ClamAV` database is available.
    pub has_clamav: bool,
    /// YARA rules are available.
    pub has_yara: bool,
    /// Rules of a configured source are missing, because no download worked.
    pub yara_incomplete: bool,
}

/// Signatures in the disk image. The files in `signatures.dir` can be newer.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Contents {
    clamav: bool,
    yara: bool,
    /// Names of the sources with downloaded rules.
    downloaded: BTreeSet<String>,
}

impl Contents {
    /// Reads the files that go into the disk image.
    fn of(staging: &Path) -> Self {
        let yara = staging.join(YARA_DIR);
        Self {
            clamav: has_database(&staging.join(CLAMAV_DIR)),
            yara: files_below(&yara).next().is_some(),
            downloaded: files_below(&yara)
                .filter_map(|path| {
                    let source = path.strip_prefix(&yara).ok()?.parent()?.to_str()?;
                    (path.file_name()? == DOWNLOADED_RULES).then(|| source.to_owned())
                })
                .collect(),
        }
    }
}

/// Manages the signature files and their disk image.
#[derive(Debug)]
pub struct Signatures {
    config: SignaturesConfig,
    tools: SignatureTools,
    http: reqwest::Client,
    /// Only one task can change the files.
    lock: Mutex<()>,
}

impl Signatures {
    /// Makes the manager.
    ///
    /// # Errors
    ///
    /// Returns [`SignatureError`] when the HTTP client cannot be configured.
    pub fn new(config: SignaturesConfig, tools: SignatureTools) -> Result<Self, SignatureError> {
        let http = reqwest::Client::builder()
            .timeout(DOWNLOAD_TIMEOUT)
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if redirect_is_permitted(attempt.previous(), attempt.url()) {
                    attempt.follow()
                } else {
                    attempt.error("the redirect is not permitted")
                }
            }))
            .user_agent(concat!("zorva-analyzer/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| SignatureError::Update(vec![error.to_string()]))?;
        Ok(Self {
            config,
            tools,
            http,
            lock: Mutex::new(()),
        })
    }

    /// Returns `true` when the last update without an error is older than
    /// `signatures.update_hours`, or when the disk image is missing.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        let limit = Duration::from_secs(self.config.update_hours.saturating_mul(3600));
        !self.config.image_path.exists()
            || fs::metadata(self.stamp())
                .and_then(|metadata| metadata.modified())
                .map_or(true, |modified| {
                    SystemTime::now()
                        .duration_since(modified)
                        .is_ok_and(|age| age >= limit)
                })
    }

    /// File with the time of the last update without an error. The time of the
    /// disk image is not sufficient, because a partial update also changes it.
    fn stamp(&self) -> PathBuf {
        self.config.image_path.with_extension("updated")
    }

    /// File with the [`Contents`] of the disk image.
    fn contents_path(&self) -> PathBuf {
        self.config.image_path.with_extension("contents")
    }

    fn contents(&self) -> Option<Contents> {
        if !self.config.image_path.exists() {
            return None;
        }
        serde_json::from_slice(&fs::read(self.contents_path()).ok()?).ok()
    }

    /// Waits until no other process changes the files. The lock ends when the file closes.
    async fn lock_files(&self) -> Result<fs::File, SignatureError> {
        let path = self.config.image_path.with_extension("lock");
        if let Some(parent) = path.parent() {
            create_dir(parent)?;
        }
        tokio::task::spawn_blocking(move || {
            fs::File::create(&path)
                .and_then(|file| file.lock().map(|()| file))
                .map_err(|error| io_error(&path, error))
        })
        .await
        .map_err(|error| SignatureError::Update(vec![error.to_string()]))?
    }

    /// Configured rule sources with different names.
    fn sources(&self) -> Vec<(&str, Result<RuleSource, String>)> {
        let mut names = BTreeSet::new();
        self.config
            .yara_urls
            .iter()
            .map(|text| {
                let source = RuleSource::parse(text).map(|mut source| {
                    let base = source.name.clone();
                    let mut number = 2;
                    while !names.insert(source.name.clone()) {
                        source.name = format!("{base}-{number}");
                        number += 1;
                    }
                    source
                });
                (text.as_str(), source)
            })
            .collect()
    }

    /// Downloads all signatures and builds the disk image again.
    ///
    /// # Errors
    ///
    /// Returns [`SignatureError::Update`] when a source failed. The other
    /// sources are updated.
    pub async fn update(&self) -> Result<(), SignatureError> {
        let _guard = self.lock.lock().await;
        let _file = self.lock_files().await?;
        create_dir(&self.config.dir)?;
        let mut errors = Vec::new();
        let mut updated = false;
        match self.update_clamav().await {
            Ok(()) => updated = true,
            Err(error) => errors.push(format!("ClamAV: {error}")),
        }
        let mut names = BTreeSet::new();
        for (text, source) in self.sources() {
            let source = match source {
                Ok(source) => source,
                Err(error) => {
                    errors.push(format!("{text}: {error}"));
                    continue;
                }
            };
            names.insert(source.name.clone());
            match self.download_rules(&source).await {
                Ok(()) => updated = true,
                Err(error) => errors.push(format!("{}: {error}", source.url)),
            }
        }
        updated |= self.remove_old_rules(&names)?;
        if updated || self.contents().is_none() {
            self.build_image().await?;
        }
        if errors.is_empty() {
            let stamp = self.stamp();
            fs::write(&stamp, "").map_err(|error| io_error(&stamp, error))
        } else {
            Err(SignatureError::Update(errors))
        }
    }

    /// Returns the disk image. When there is no image, this builds one from
    /// the local files without a download.
    ///
    /// # Errors
    ///
    /// Returns [`SignatureError`] when the image cannot be built.
    pub async fn image(&self) -> Result<SignaturesImage, SignatureError> {
        let contents = if let Some(contents) = self.contents() {
            contents
        } else {
            let _guard = self.lock.lock().await;
            let _file = self.lock_files().await?;
            if let Some(contents) = self.contents() {
                contents
            } else {
                create_dir(&self.config.dir)?;
                self.build_image().await?
            }
        };
        Ok(SignaturesImage {
            path: self.config.image_path.clone(),
            has_clamav: contents.clamav,
            has_yara: contents.yara,
            yara_incomplete: self.sources().iter().any(|(_, source)| {
                source
                    .as_ref()
                    .map_or(true, |source| !contents.downloaded.contains(&source.name))
            }),
        })
    }

    async fn update_clamav(&self) -> Result<(), SignatureError> {
        let dir = &self.config.dir;
        let current = dir.join(CLAMAV_DIR);
        let old = dir.join("clamav.old");
        let new = dir.join("clamav.new");
        // A crash between the two rename operations below leaves only `old`.
        if old.exists() && !current.exists() {
            fs::rename(&old, &current).map_err(|error| io_error(&old, error))?;
        }
        remove_dir(&old)?;
        remove_dir(&new)?;
        create_dir(&new)?;
        if current.exists() {
            // `freshclam` downloads only the difference to these files.
            copy_tree(&current, &new)?;
        }
        let config = dir.join(FRESHCLAM_CONFIG);
        fs::write(
            &config,
            "# Zorva writes this file.\nDatabaseMirror database.clamav.net\nDatabaseOwner root\n",
        )
        .map_err(|error| io_error(&config, error))?;
        let mut command = Command::new(&self.tools.freshclam);
        command
            .arg(format!("--config-file={}", config.display()))
            .arg(format!("--datadir={}", new.display()))
            .arg("--stdout");
        let result = run_program(&mut command, "freshclam", FRESHCLAM_TIMEOUT).await;
        if result.is_ok() && !has_database(&new) {
            remove_dir(&new)?;
            return Err(program_error(
                "freshclam",
                "there is no database".to_owned(),
            ));
        }
        if let Err(error) = result {
            remove_dir(&new)?;
            return Err(error);
        }
        if current.exists() {
            fs::rename(&current, &old).map_err(|error| io_error(&current, error))?;
        }
        fs::rename(&new, &current).map_err(|error| io_error(&new, error))?;
        remove_dir(&old)
    }

    async fn download_rules(&self, source: &RuleSource) -> Result<(), SignatureError> {
        let failed = |message: String| SignatureError::Update(vec![message]);
        let mut response = self
            .http
            .get(source.url.clone())
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|error| failed(error.without_url().to_string()))?;
        let mut rules = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| failed(error.without_url().to_string()))?
        {
            if (rules.len() + chunk.len()) as u64 > MAX_RULES_BYTES {
                return Err(failed(format!("larger than {MAX_RULES_BYTES} bytes")));
            }
            rules.extend_from_slice(&chunk);
        }
        if let Some(expected) = &source.sha256 {
            let actual = hex(digest(&SHA256, &rules).as_ref());
            if actual != *expected {
                return Err(failed(format!("the SHA-256 is {actual}, not {expected}")));
            }
        }
        // A rule file that `yr` cannot compile stops all scans of the source.
        // This finds archives and web pages before they replace good rules.
        if !std::str::from_utf8(&rules).is_ok_and(|text| {
            text.contains("rule ") && text.contains("condition") && !text.contains("<html")
        }) {
            return Err(failed("not a YARA rule file in text format".to_owned()));
        }
        let dir = self.config.dir.join(YARA_DIR).join(&source.name);
        create_dir(&dir)?;
        let temp = self.config.dir.join("rules.new");
        fs::write(&temp, &rules).map_err(|error| io_error(&temp, error))?;
        let path = dir.join(DOWNLOADED_RULES);
        fs::rename(&temp, &path).map_err(|error| io_error(&path, error))
    }

    /// Removes downloaded rules whose URL is not in the configuration.
    fn remove_old_rules(&self, names: &BTreeSet<String>) -> Result<bool, SignatureError> {
        let mut removed = false;
        let dir = self.config.dir.join(YARA_DIR);
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            if names.contains(entry.file_name().to_string_lossy().as_ref()) {
                continue;
            }
            let path = entry.path().join(DOWNLOADED_RULES);
            if path.exists() {
                fs::remove_file(&path).map_err(|error| io_error(&path, error))?;
                // This fails when the administrator has other files there.
                let _ = fs::remove_dir(entry.path());
                removed = true;
            }
        }
        Ok(removed)
    }

    async fn build_image(&self) -> Result<Contents, SignatureError> {
        let staging = self.config.dir.join(STAGING_DIR);
        let source = self.config.dir.clone();
        let target = staging.clone();
        let (size, contents) = tokio::task::spawn_blocking(move || {
            remove_dir(&target)?;
            for name in [CLAMAV_DIR, YARA_DIR, KEYS_DIR] {
                create_dir(&target.join(name))?;
                if source.join(name).exists() {
                    copy_tree(&source.join(name), &target.join(name))?;
                }
            }
            Ok((image_size(&target), Contents::of(&target)))
        })
        .await
        .map_err(|error| SignatureError::Update(vec![error.to_string()]))??;

        let image = &self.config.image_path;
        if let Some(parent) = image.parent() {
            create_dir(parent)?;
        }
        let mut temp = image.clone().into_os_string();
        temp.push(".new");
        let temp = PathBuf::from(temp);
        match fs::remove_file(&temp) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(io_error(&temp, error));
            }
            _ => {}
        }
        let mut command = Command::new(&self.tools.mkfs);
        command
            .args(["-q", "-F", "-m", "0", "-O", "^has_journal", "-d"])
            .arg(&staging)
            .arg(&temp)
            .arg(format!("{}k", size / 1024));
        let result = run_program(&mut command, "mkfs.ext4", MKFS_TIMEOUT).await;
        remove_dir(&staging)?;
        if let Err(error) = result {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        // The VM monitor process reads the file with its own UID.
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o444))
            .map_err(|error| io_error(&temp, error))?;
        // A crash after this step leaves no contents, so the next start builds the image again.
        let contents_path = self.contents_path();
        match fs::remove_file(&contents_path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(io_error(&contents_path, error));
            }
            _ => {}
        }
        // Running VMs keep the old file.
        fs::rename(&temp, image).map_err(|error| io_error(image, error))?;
        let text = serde_json::to_vec(&contents)
            .map_err(|error| SignatureError::Update(vec![error.to_string()]))?;
        fs::write(&contents_path, text).map_err(|error| io_error(&contents_path, error))?;
        Ok(contents)
    }
}

/// Tells if a download can follow a redirect. A source with HTTPS can have no hash, so
/// each later address must have HTTPS too.
fn redirect_is_permitted(previous: &[reqwest::Url], next: &reqwest::Url) -> bool {
    let was_secure = previous.iter().any(|url| url.scheme() == "https");
    previous.len() <= MAX_REDIRECTS && (!was_secure || next.scheme() == "https")
}

async fn run_program(
    command: &mut Command,
    program: &str,
    limit: Duration,
) -> Result<(), SignatureError> {
    let output = command.stdin(Stdio::null()).kill_on_drop(true).output();
    let output = tokio::time::timeout(limit, output)
        .await
        .map_err(|_| program_error(program, "it did not stop".to_owned()))?
        .map_err(|error| program_error(program, format!("cannot start: {error}")))?;
    if output.status.success() {
        return Ok(());
    }
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text);
    let last = text.trim().lines().last().unwrap_or_default();
    Err(program_error(program, format!("{}: {last}", output.status)))
}

fn program_error(program: &str, message: String) -> SignatureError {
    SignatureError::Program {
        program: program.to_owned(),
        message,
    }
}

fn has_database(dir: &Path) -> bool {
    files_below(dir).any(|path| {
        path.extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| DATABASE_EXTENSIONS.contains(&extension))
    })
}

/// Returns all regular files below `dir`. It ignores symbolic links.
fn files_below(dir: &Path) -> impl Iterator<Item = PathBuf> {
    let mut pending = vec![dir.to_path_buf()];
    let mut files = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(entry.path()),
                Ok(kind) if kind.is_file() => files.push(entry.path()),
                _ => {}
            }
        }
    }
    files.into_iter()
}

fn image_size(dir: &Path) -> u64 {
    let content: u64 = files_below(dir)
        .filter_map(|path| fs::metadata(path).ok())
        .map(|metadata| metadata.len().next_multiple_of(BLOCK_BYTES) + BLOCK_BYTES)
        .sum();
    (content + content / 20 + MARGIN_BYTES).next_multiple_of(BLOCK_BYTES)
}

/// Copies regular files and directories. All users can read the copies.
fn copy_tree(from: &Path, to: &Path) -> Result<(), SignatureError> {
    for path in files_below(from) {
        let target = to.join(path.strip_prefix(from).unwrap_or(&path));
        if let Some(parent) = target.parent() {
            create_dir(parent)?;
        }
        fs::copy(&path, &target).map_err(|error| io_error(&path, error))?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644))
            .map_err(|error| io_error(&target, error))?;
    }
    Ok(())
}

fn create_dir(path: &Path) -> Result<(), SignatureError> {
    fs::create_dir_all(path).map_err(|error| io_error(path, error))
}

fn remove_dir(path: &Path) -> Result<(), SignatureError> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(io_error(path, error)),
        _ => Ok(()),
    }
}

fn io_error(path: &Path, source: io::Error) -> SignatureError {
    SignatureError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_redirect_cannot_go_from_https_to_http() {
        let url = |text: &str| reqwest::Url::parse(text).unwrap();
        let (secure, plain) = (url("https://a.example/r"), url("http://b.example/r"));
        assert!(redirect_is_permitted(
            std::slice::from_ref(&secure),
            &url("https://b.example/r")
        ));
        assert!(!redirect_is_permitted(
            std::slice::from_ref(&secure),
            &plain
        ));
        // This source has a hash.
        assert!(redirect_is_permitted(std::slice::from_ref(&plain), &plain));
        assert!(!redirect_is_permitted(&vec![secure.clone(); 11], &secure));
    }
}
