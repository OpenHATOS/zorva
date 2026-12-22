//! Enrolment of the analyzer with the Zorva server.
//!
//! Enrolment generates the age X25519 identity and the Ed25519 TLS key pair,
//! sends the public values and the one-time code to
//! `POST /api/v1/analysis/enroll`, and saves the identity files only after a
//! successful response.

use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;
use zorva_core::deep_scan::{AnalyzerEnrollRequest, AnalyzerEnrollResponse};

use crate::config::{Config, transport_is_protected};
use crate::identity::{GeneratedIdentity, Identity, IdentityError};

/// Enrolment error.
#[derive(Debug, Error)]
pub enum EnrollError {
    /// Identity generation or file access failed.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// The server URL is invalid.
    #[error("invalid server URL: {0}")]
    InvalidServerUrl(String),
    /// The enrolment code is empty.
    #[error("the enrolment code must not be empty")]
    EmptyCode,
    /// The CA file cannot be read.
    #[error("cannot read CA file {path}: {source}")]
    CaFile {
        /// Path of the CA file.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The CA certificate is not valid PEM.
    #[error("invalid CA certificate: {0}")]
    CaCertificate(String),
    /// The HTTP request failed.
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// The server rejected the request.
    #[error("server returned HTTP {status}: {message}")]
    Rejected {
        /// HTTP status code.
        status: u16,
        /// Response body, limited to 512 characters.
        message: String,
    },
    /// The success response is missing required values.
    #[error("invalid server response: {0}")]
    InvalidResponse(String),
}

/// Generates keys and enrols a new analysis service with `code`.
///
/// The identity files are saved to `config.server.state_dir` only after the
/// server returns a successful response. The function never prints or logs a
/// private key.
///
/// # Errors
///
/// Returns [`EnrollError`] when the URL is invalid, an identity already
/// exists, the request fails, the server rejects the code, or the response is
/// invalid.
pub async fn enroll(
    config: &Config,
    server_override: Option<&str>,
    code: &str,
) -> Result<AnalyzerEnrollResponse, EnrollError> {
    let state_dir = &config.server.state_dir;
    if Identity::exists(state_dir) {
        return Err(IdentityError::AlreadyExists(state_dir.clone()).into());
    }
    let code = code.trim();
    if code.is_empty() {
        return Err(EnrollError::EmptyCode);
    }
    let server = server_override.unwrap_or(&config.server.url);
    let origin = validate_server_origin(server)?;
    let generated = GeneratedIdentity::generate()?;
    let client = build_http_client(config)?;
    // The code works only one time, so find local problems before its use.
    Identity::check_destination(state_dir)?;
    let request = AnalyzerEnrollRequest {
        code: code.to_owned(),
        name: service_name(),
        public_key_b64: generated.public_key_b64().to_owned(),
        age_recipient: generated.age_recipient().to_owned(),
    };

    let response = client
        .post(format!("{origin}/api/v1/analysis/enroll"))
        .json(&request)
        .send()
        .await?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        let message = limit_message(body.trim(), 512);
        let message = if message.is_empty() {
            "(empty response body)".to_owned()
        } else {
            message
        };
        return Err(EnrollError::Rejected {
            status: status.as_u16(),
            message,
        });
    }
    let response: AnalyzerEnrollResponse = response
        .json()
        .await
        .map_err(|error| EnrollError::InvalidResponse(error.to_string()))?;
    if response.client_cert_pem.trim().is_empty() || response.ca_pem.trim().is_empty() {
        return Err(EnrollError::InvalidResponse(
            "client_cert_pem and ca_pem must not be empty".to_owned(),
        ));
    }
    Identity::write_new(
        state_dir,
        &generated,
        &response.client_cert_pem,
        &response.ca_pem,
    )?;
    Ok(response)
}

fn build_http_client(config: &Config) -> Result<reqwest::Client, EnrollError> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("zorva-analyzer/", env!("CARGO_PKG_VERSION")));
    if let Some(path) = &config.server.ca_file {
        let bytes = std::fs::read(path).map_err(|source| EnrollError::CaFile {
            path: path.clone(),
            source,
        })?;
        let certificate = reqwest::Certificate::from_pem(&bytes)
            .map_err(|error| EnrollError::CaCertificate(error.to_string()))?;
        builder = builder.add_root_certificate(certificate);
    }
    builder.build().map_err(EnrollError::Http)
}

fn validate_server_origin(value: &str) -> Result<String, EnrollError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(EnrollError::InvalidServerUrl(
            "the server URL must not be empty".to_owned(),
        ));
    }
    let url = reqwest::Url::parse(trimmed)
        .map_err(|error| EnrollError::InvalidServerUrl(error.to_string()))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err(EnrollError::InvalidServerUrl(
            "the server URL must be an HTTP or HTTPS origin without a path, query, fragment or credentials"
                .to_owned(),
        ));
    }
    if !transport_is_protected(&url) {
        return Err(EnrollError::InvalidServerUrl(
            "the server URL must use HTTPS unless the host is a loopback address".to_owned(),
        ));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

fn service_name() -> String {
    let raw = std::fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_default();
    normalize_service_name(&raw)
}

fn normalize_service_name(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    if cleaned.is_empty() {
        return "zorva-analyzer".to_owned();
    }
    let mut name = cleaned;
    if name.len() > 64 {
        let mut end = 64;
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name.truncate(end);
    }
    if name.trim().is_empty() {
        "zorva-analyzer".to_owned()
    } else {
        name
    }
}

fn limit_message(message: &str, max_chars: usize) -> String {
    if message.chars().count() <= max_chars {
        return message.to_owned();
    }
    message.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_truncates_a_multibyte_hostname_to_64_bytes() {
        let raw = format!("{}{}", "a".repeat(63), "é".repeat(8));
        let name = normalize_service_name(&raw);
        assert!(name.len() <= 64);
        assert_eq!(name.len(), 63);
        assert_eq!(name, "a".repeat(63));
    }

    #[test]
    fn service_name_removes_control_characters_and_has_a_fallback() {
        assert_eq!(normalize_service_name("host\nname\x07"), "hostname");
        assert_eq!(normalize_service_name(" \n\t"), "zorva-analyzer");
    }

    #[test]
    fn limit_message_counts_characters_not_bytes() {
        assert_eq!(limit_message("ééé", 2), "éé");
        assert_eq!(limit_message("abc", 2), "ab");
    }

    #[test]
    fn plain_http_is_accepted_only_for_loopback() {
        for url in [
            "https://zorva.example.org",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://localhost:8080",
        ] {
            assert!(validate_server_origin(url).is_ok(), "{url}");
        }
        for url in [
            "http://zorva.example.org",
            "http://192.0.2.1",
            "http://localhost.example.org",
        ] {
            assert!(
                matches!(
                    validate_server_origin(url).unwrap_err(),
                    EnrollError::InvalidServerUrl(_)
                ),
                "{url}"
            );
        }
    }
}
