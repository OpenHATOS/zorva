//! Encrypted artifacts of a run.

use std::io::Write as _;

use thiserror::Error;
use uuid::Uuid;

use crate::client::{AnalyzerApi, ApiError};
use crate::fetch::{FetchError, ObjectClient};

/// Maximum plaintext size of one artifact.
pub const MAX_ARTIFACT_BYTES: usize = 1024 * 1024;

/// Artifact error.
#[derive(Debug, Error)]
pub enum ArtifactError {
    /// The artifact is larger than permitted.
    #[error("the artifact {name} has {size} bytes, but the limit is {MAX_ARTIFACT_BYTES}")]
    TooLarge {
        /// Artifact name.
        name: String,
        /// Size in bytes.
        size: usize,
    },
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
    pub name: &'static str,
    /// Plaintext content.
    pub content: Vec<u8>,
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
    let mut encrypted = Vec::with_capacity(artifacts.len());
    for artifact in artifacts {
        if artifact.content.len() > MAX_ARTIFACT_BYTES {
            return Err(ArtifactError::TooLarge {
                name: artifact.name.to_owned(),
                size: artifact.content.len(),
            });
        }
        let content = encrypt(recipient, &artifact.content)?;
        encrypted.push((format!("{}.age", artifact.name), content));
    }
    let names: Vec<String> = encrypted.iter().map(|(name, _)| name.clone()).collect();
    let urls = api.artifact_urls(job_id, &names).await?;
    for (name, content) in encrypted {
        let request = urls
            .get(&name)
            .ok_or_else(|| ArtifactError::MissingUrl(name.clone()))?;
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
