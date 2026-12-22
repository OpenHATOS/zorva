//! Download, decryption and integrity check of a sample.
//!
//! This is the only host code that handles sample bytes. It writes them to a
//! raw disk image and calculates their hash. It does not parse them.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use age::x25519;
use ring::digest::{Context, SHA256};
use thiserror::Error;
use uuid::Uuid;
use zorva_core::deep_scan::{AnalysisJob, MAX_ATTEMPTS, PresignedRequest};

use crate::client::{AnalyzerApi, ApiError};
use crate::config::Config;
use crate::identity::{Identity, IdentityError};

/// File name of the plaintext disk image in the run directory.
pub const SAMPLE_FILE: &str = "sample.raw";
const ENCRYPTED_FILE: &str = "sample.age";
const RUNS_DIR: &str = "runs";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_mins(1);

/// Sample fetch error.
#[derive(Debug, Error)]
pub enum FetchError {
    /// The server refused the request for the sample URL.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The download failed.
    #[error("sample download failed: {0}")]
    Transport(String),
    /// The object store has no object for the sample.
    #[error("the object store does not have the sample")]
    Missing,
    /// The object or the plaintext is larger than the job says.
    #[error("the sample is larger than {limit} bytes")]
    TooLarge {
        /// Limit in bytes.
        limit: u64,
    },
    /// The sample is not encrypted for this service.
    #[error("the sample is not encrypted for this analysis service")]
    WrongRecipient,
    /// The encrypted data is not valid.
    #[error("sample decryption failed: {0}")]
    Decrypt(String),
    /// The plaintext does not match the job.
    #[error(
        "sample mismatch: expected {expected_size} bytes with SHA-256 {expected_hash}, got {actual_size} bytes with SHA-256 {actual_hash}"
    )]
    IntegrityMismatch {
        /// Hash in the job.
        expected_hash: String,
        /// Hash of the plaintext.
        actual_hash: String,
        /// Size in the job.
        expected_size: u64,
        /// Size of the plaintext.
        actual_size: u64,
    },
    /// The identity of the service is not valid.
    #[error(transparent)]
    Identity(#[from] IdentityError),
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

impl FetchError {
    /// Returns `true` when a retry cannot help, so the service must reject the
    /// sample.
    ///
    /// A different service can have the correct key, so a wrong recipient
    /// rejects the sample only at the last attempt. The same is true for a
    /// missing object, because the store can have a short failure. After a rejection, the
    /// submitter can upload the sample again for the current keys.
    #[must_use]
    pub fn rejects_sample(&self, attempt: u32) -> bool {
        match self {
            Self::TooLarge { .. } | Self::Decrypt(_) | Self::IntegrityMismatch { .. } => true,
            Self::WrongRecipient | Self::Missing => attempt >= MAX_ATTEMPTS,
            Self::Api(_) | Self::Transport(_) | Self::Identity(_) | Self::Io { .. } => false,
        }
    }
}

/// Private directory of one run. The directory is removed when the value is
/// dropped, so no error path can keep plaintext.
#[derive(Debug)]
pub struct RunDir(PathBuf);

impl RunDir {
    /// Makes the directory `<state_dir>/runs/<job_id>-<attempt>`.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::Io`] when the directory exists or cannot be made.
    pub fn create(state_dir: &Path, job_id: Uuid, attempt: u32) -> Result<Self, FetchError> {
        let runs = state_dir.join(RUNS_DIR);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&runs)
            .map_err(|error| io_error(&runs, error))?;
        let path = runs.join(format!("{job_id}-{attempt}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| io_error(&path, error))?;
        Ok(Self(path))
    }

    /// Removes the directories that an earlier process left.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::Io`] when a directory cannot be removed.
    pub fn remove_stale(state_dir: &Path) -> Result<(), FetchError> {
        let runs = state_dir.join(RUNS_DIR);
        match fs::remove_dir_all(&runs) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(io_error(&runs, error)),
            _ => Ok(()),
        }
    }

    /// Path of the directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            tracing::error!(path = %self.0.display(), %error, "cannot remove a run directory");
        }
    }
}

/// Plaintext disk image of a sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSample {
    /// Path of the raw disk image.
    pub disk: PathBuf,
    /// Exact plaintext size.
    pub size: u64,
}

/// HTTP client for presigned object store requests.
#[derive(Debug, Clone)]
pub struct ObjectClient(reqwest::Client);

impl ObjectClient {
    /// Builds the client.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::Transport`] when the CA file is not valid.
    pub fn new(config: &Config) -> Result<Self, FetchError> {
        let transport = |error: reqwest::Error| FetchError::Transport(error.to_string());
        let mut builder = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(path) = &config.server.ca_file {
            let pem = fs::read(path).map_err(|error| io_error(path, error))?;
            builder = builder
                .add_root_certificate(reqwest::Certificate::from_pem(&pem).map_err(transport)?);
        }
        Ok(Self(builder.build().map_err(transport)?))
    }

    /// Sends a presigned request with a body.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::Missing`] when there is no object, and
    /// [`FetchError::Transport`] when the store does not accept the request.
    pub async fn send(
        &self,
        request: &PresignedRequest,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, FetchError> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|error| FetchError::Transport(error.to_string()))?;
        let mut builder = self.0.request(method, &request.url).body(body);
        for (name, value) in &request.headers {
            // The HTTP client sets the length from the body.
            if !name.eq_ignore_ascii_case("content-length") {
                builder = builder.header(name, value);
            }
        }
        // The URL has a signature, so it must not go into an error message.
        let response = builder
            .send()
            .await
            .map_err(|error| FetchError::Transport(error.without_url().to_string()))?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(FetchError::Missing);
        }
        if !status.is_success() {
            return Err(FetchError::Transport(format!(
                "the object store returned HTTP {status}"
            )));
        }
        Ok(response)
    }
}

/// Downloads, decrypts and checks the sample of a job.
///
/// # Errors
///
/// Returns [`FetchError`] when a step fails. No plaintext file stays after an
/// error.
pub async fn fetch_and_prepare(
    api: &dyn AnalyzerApi,
    objects: &ObjectClient,
    identity: &Identity,
    job: &AnalysisJob,
    run_dir: &RunDir,
) -> Result<PreparedSample, FetchError> {
    let encrypted = TempFile(run_dir.path().join(ENCRYPTED_FILE));
    let request = api.sample_url(job.job_id).await?;
    download(objects, &request, job, &encrypted.0).await?;

    let key = identity.age_identity()?;
    let disk = run_dir.path().join(SAMPLE_FILE);
    let (expected_hash, expected_size) = (job.sample_sha256.to_string(), job.sample_size);
    tokio::task::spawn_blocking(move || {
        let result = decrypt(&encrypted.0, &disk, &key, expected_size).and_then(
            |(actual_hash, actual_size)| {
                if actual_hash == expected_hash && actual_size == expected_size {
                    Ok(PreparedSample {
                        disk: disk.clone(),
                        size: actual_size,
                    })
                } else {
                    Err(FetchError::IntegrityMismatch {
                        expected_hash,
                        actual_hash,
                        expected_size,
                        actual_size,
                    })
                }
            },
        );
        if result.is_err() {
            let _ = fs::remove_file(&disk);
        }
        result
    })
    .await
    .map_err(|error| FetchError::Decrypt(error.to_string()))?
}

/// Rejects the sample at the server and deletes its object.
///
/// # Errors
///
/// Returns [`ApiError`] when the server does not accept the rejection. A failed
/// delete is only a warning, because the server marked the sample as deleted.
pub async fn reject_and_delete(
    api: &dyn AnalyzerApi,
    objects: &ObjectClient,
    job_id: Uuid,
    reason: &str,
) -> Result<(), ApiError> {
    let request = api.reject_sample(job_id, reason).await?;
    if let Err(error) = objects.send(&request, Vec::new()).await {
        tracing::warn!(%job_id, %error, "the object store did not delete a rejected sample");
    }
    Ok(())
}

struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

async fn download(
    objects: &ObjectClient,
    request: &PresignedRequest,
    job: &AnalysisJob,
    path: &Path,
) -> Result<(), FetchError> {
    let mut response = objects.send(request, Vec::new()).await?;
    let mut file = create_private_file(path)?;
    let mut hash = Context::new(&SHA256);
    let mut size = 0_u64;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| FetchError::Transport(error.without_url().to_string()))?
    {
        size = size.saturating_add(chunk.len() as u64);
        if size > job.encrypted_size {
            return Err(FetchError::TooLarge {
                limit: job.encrypted_size,
            });
        }
        hash.update(&chunk);
        file.write_all(&chunk)
            .map_err(|error| io_error(path, error))?;
    }
    // The store checked this hash at the upload, so a difference is a transfer
    // error and a retry can help.
    if hex(hash.finish().as_ref()) != job.encrypted_sha256.as_str() {
        return Err(FetchError::Transport(format!(
            "the encrypted object is damaged: got {size} of {} bytes",
            job.encrypted_size
        )));
    }
    Ok(())
}

/// Decrypts `source` to `dest` and returns the hash and size of the plaintext.
fn decrypt(
    source: &Path,
    dest: &Path,
    key: &x25519::Identity,
    limit: u64,
) -> Result<(String, u64), FetchError> {
    let input = File::open(source).map_err(|error| io_error(source, error))?;
    let decryptor = age::Decryptor::new_buffered(BufReader::new(input)).map_err(decrypt_error)?;
    let mut reader = decryptor
        .decrypt(std::iter::once(key as &dyn age::Identity))
        .map_err(decrypt_error)?;
    let mut output = BufWriter::new(create_private_file(dest)?);
    let mut hash = Context::new(&SHA256);
    let mut size = 0_u64;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(FetchError::Decrypt(error.to_string())),
        };
        size += count as u64;
        if size > limit {
            return Err(FetchError::TooLarge { limit });
        }
        hash.update(&buffer[..count]);
        output
            .write_all(&buffer[..count])
            .map_err(|error| io_error(dest, error))?;
    }
    output.flush().map_err(|error| io_error(dest, error))?;
    Ok((hex(hash.finish().as_ref()), size))
}

fn decrypt_error(error: age::DecryptError) -> FetchError {
    match error {
        age::DecryptError::NoMatchingKeys => FetchError::WrongRecipient,
        other => FetchError::Decrypt(other.to_string()),
    }
}

fn create_private_file(path: &Path) -> Result<File, FetchError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| io_error(path, error))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn io_error(path: &Path, source: io::Error) -> FetchError {
    FetchError::Io {
        path: path.to_path_buf(),
        source,
    }
}
