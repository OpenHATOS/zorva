//! Encrypted artifacts of a run.

use std::borrow::Cow;
use std::fs;
use std::io::{self, Write as _};
use std::path::PathBuf;

use thiserror::Error;
use uuid::Uuid;

use crate::client::{AnalyzerApi, ApiError};
use crate::fetch::{FetchError, ObjectClient};

/// Maximum plaintext size of one artifact.
pub const MAX_ARTIFACT_BYTES: usize = 1024 * 1024;
/// Maximum plaintext size of one artifact from a file. It is the size limit of
/// the packet capture.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Artifact error.
#[derive(Debug, Error)]
pub enum ArtifactError {
    /// The artifact is larger than permitted.
    #[error("the artifact {name} has {size} bytes, but the limit is {limit}")]
    TooLarge {
        /// Artifact name.
        name: String,
        /// Size in bytes.
        size: u64,
        /// Limit in bytes.
        limit: u64,
    },
    /// A file of the run is not readable.
    #[error("cannot read an artifact: {0}")]
    Read(#[source] io::Error),
    /// The encryption failed.
    #[error("artifact encryption failed: {0}")]
    Encrypt(String),
    /// The server did not give the upload URLs.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The upload failed.
    #[error("artifact upload failed: {0}")]
    Upload(#[from] FetchError),
    /// The server gave no URL for an artifact.
    #[error("the server gave no upload URL for {0}")]
    MissingUrl(String),
}

/// One artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    /// Name without the `.age` suffix.
    pub name: String,
    /// Plaintext content.
    pub content: Content,
}

/// Plaintext content of an artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// Data in memory.
    Bytes(Vec<u8>),
    /// File of the run. The upload reads one file at a time.
    File(PathBuf),
}

impl Content {
    fn read(&self, name: &str) -> Result<Cow<'_, [u8]>, ArtifactError> {
        let (size, limit) = match self {
            Self::Bytes(bytes) => (bytes.len() as u64, MAX_ARTIFACT_BYTES as u64),
            Self::File(path) => {
                let metadata = fs::symlink_metadata(path).map_err(ArtifactError::Read)?;
                if !metadata.is_file() {
                    return Err(ArtifactError::Read(io::ErrorKind::InvalidInput.into()));
                }
                (metadata.len(), MAX_FILE_BYTES)
            }
        };
        if size > limit {
            return Err(ArtifactError::TooLarge {
                name: name.to_owned(),
                size,
                limit,
            });
        }
        match self {
            Self::Bytes(bytes) => Ok(Cow::Borrowed(bytes)),
            Self::File(path) => fs::read(path).map(Cow::Owned).map_err(ArtifactError::Read),
        }
    }
}

/// Encrypts the artifacts for `recipient` and uploads them.
///
/// # Errors
///
/// Returns [`ArtifactError`] when a step fails.
pub async fn upload(
    api: &dyn AnalyzerApi,
    objects: &ObjectClient,
    recipient: &str,
    job_id: Uuid,
    artifacts: &[Artifact],
) -> Result<(), ArtifactError> {
    let remote_name = |artifact: &Artifact| format!("{}.age", artifact.name);
    let names: Vec<String> = artifacts.iter().map(remote_name).collect();
    let urls = api.artifact_urls(job_id, &names).await?;
    for artifact in artifacts {
        let name = remote_name(artifact);
        let request = urls
            .get(&name)
            .ok_or_else(|| ArtifactError::MissingUrl(name.clone()))?;
        let content = encrypt(recipient, &artifact.content.read(&artifact.name)?)?;
        objects.send(request, content).await?;
    }
    Ok(())
}

#[expect(deprecated, reason = "RFC-0010 section 6.4 uses age X25519 recipients")]
fn encrypt(recipient: &str, content: &[u8]) -> Result<Vec<u8>, ArtifactError> {
    let recipient: age::x25519::Recipient = recipient
        .parse()
        .map_err(|error: &str| ArtifactError::Encrypt(error.to_owned()))?;
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|error| ArtifactError::Encrypt(error.to_string()))?;
    let mut encrypted = Vec::with_capacity(content.len() + 512);
    let write = |output: &mut Vec<u8>| -> std::io::Result<()> {
        let mut writer = encryptor.wrap_output(output)?;
        writer.write_all(content)?;
        writer.finish()?;
        Ok(())
    };
    write(&mut encrypted).map_err(|error| ArtifactError::Encrypt(error.to_string()))?;
    Ok(encrypted)
}
