//! Encryption of a sample and its upload to the object store.

use std::fs::File;
use std::io::{self, BufWriter, Read as _, Seek as _, Write};
use std::path::Path;
use std::time::Duration;

use reqwest::{Certificate, Client, Url, header};
use sha2::{Digest as _, Sha256};
use tempfile::NamedTempFile;
use zorva_core::deep_scan::{PRESIGN_TTL_SECS, PresignedRequest, Sha256Hex};

/// Public key of an analysis service.
#[expect(
    deprecated,
    reason = "analysis services enrol with X25519 keys, and a different key type cannot read the sample"
)]
pub(super) type Recipient = age::x25519::Recipient;

/// Errors that stop an upload.
#[derive(Debug, thiserror::Error)]
pub(super) enum UploadError {
    /// Reading or writing a file failed.
    #[error("file error: {0}")]
    Io(#[from] io::Error),
    /// The content is not the content that the agent examined.
    #[error("the file does not agree with its recorded hash")]
    HashMismatch,
    /// Encryption failed.
    #[error("encryption failed: {0}")]
    Encrypt(String),
    /// The server sent an upload address that the agent does not accept.
    #[error("the server sent an upload address that is not permitted")]
    Address,
    /// The object store did not accept the file.
    #[error("the object store did not accept the file: {0}")]
    Store(String),
}

/// An encrypted sample in a temporary file. The file is deleted when this value is dropped.
pub(super) struct EncryptedSample {
    file: NamedTempFile,
    pub(super) sha256: Sha256Hex,
    pub(super) size: u64,
}

/// Calculates the hash and the size of the bytes that go to the file.
struct HashWriter<W> {
    inner: W,
    hasher: Sha256,
    size: u64,
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.hasher.update(&buffer[..written]);
        self.size += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Encrypts `source` for the analysis services into a private file in `dir`.
pub(super) fn encrypt(
    source: &Path,
    sha256: &str,
    recipients: &[Recipient],
    dir: &Path,
) -> Result<EncryptedSample, UploadError> {
    let mut input = File::open(source)?;
    let encryptor = age::Encryptor::with_recipients(
        recipients
            .iter()
            .map(|recipient| recipient as &dyn age::Recipient),
    )
    .map_err(|error| UploadError::Encrypt(error.to_string()))?;
    let file = tempfile::Builder::new().suffix(".age").tempfile_in(dir)?;
    let mut output = encryptor.wrap_output(HashWriter {
        inner: BufWriter::new(file),
        hasher: Sha256::new(),
        size: 0,
    })?;
    let mut plain = Sha256::new();
    let mut buffer = vec![0; 65_536];
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        plain.update(&buffer[..read]);
        output.write_all(&buffer[..read])?;
    }
    if hex::encode(plain.finalize()) != sha256 {
        return Err(UploadError::HashMismatch);
    }
    let HashWriter {
        inner,
        hasher,
        size,
    } = output.finish()?;
    let file = inner.into_inner().map_err(io::IntoInnerError::into_error)?;
    Ok(EncryptedSample {
        file,
        sha256: hex::encode(hasher.finalize())
            .parse()
            .map_err(|_| UploadError::Encrypt("invalid hash".to_owned()))?,
        size,
    })
}

/// Accepts HTTPS, and HTTP only to this computer.
fn permitted(url: &Url) -> bool {
    let loopback = match url.host() {
        Some(url_host) => {
            let host = url_host.to_string();
            host == "localhost"
                || host == "[::1]"
                || host.starts_with("127.") && {
                    host.parse::<std::net::Ipv4Addr>()
                        .is_ok_and(|address| address.is_loopback())
                }
        }
        None => false,
    };
    url.scheme() == "https" || url.scheme() == "http" && loopback
}

/// Sends an encrypted sample to the address that the server signed. The request has no
/// device certificate, and the agent does not follow a redirect.
pub(super) async fn put(
    sample: &EncryptedSample,
    request: &PresignedRequest,
    ca: Option<&Certificate>,
) -> Result<(), UploadError> {
    let url: Url = request.url.parse().map_err(|_| UploadError::Address)?;
    if !permitted(&url) || request.method != "PUT" {
        return Err(UploadError::Address);
    }
    let mut builder = Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(PRESIGN_TTL_SECS));
    if let Some(ca) = ca {
        // A self-hosted object store can use the certificate authority of the server.
        builder = builder.add_root_certificate(ca.clone());
    }
    // An error message must not contain the address, because the address permits the upload.
    let failed = |error: reqwest::Error| UploadError::Store(error.without_url().to_string());
    let client = builder.build().map_err(failed)?;
    let mut file = sample.file.reopen()?;
    file.rewind()?;
    let mut put = client.put(url);
    for (name, value) in &request.headers {
        if !name.eq_ignore_ascii_case("host") && !name.eq_ignore_ascii_case("content-length") {
            put = put.header(name, value);
        }
    }
    let response = put
        .header(header::CONTENT_LENGTH, sample.size)
        .body(tokio::fs::File::from_std(file))
        .send()
        .await
        .map_err(failed)?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(UploadError::Store(response.status().to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_only_for_this_computer() {
        for (url, expected) in [
            ("https://bucket.example.org/a", true),
            ("http://127.0.0.1:9000/a", true),
            ("http://[::1]:9000/a", true),
            ("http://localhost:9000/a", true),
            ("http://bucket.example.org/a", false),
            ("http://127.example.org/a", false),
            ("http://localhost.example.org/a", false),
            ("file:///etc/passwd", false),
        ] {
            assert_eq!(permitted(&url.parse().unwrap()), expected, "{url}");
        }
    }
}
