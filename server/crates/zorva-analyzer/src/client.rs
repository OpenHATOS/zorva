//! Client for the analysis API of the Zorva server.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::{Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zorva_core::deep_scan::{
    AnalysisJob, AnalysisReport, AnalysisServiceStatus, JobFailure, LONG_POLL_SECS,
    PresignedRequest, RejectSampleRequest,
};

use crate::config::Config;
use crate::identity::Identity;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// The server holds an empty lease call for less than [`LONG_POLL_SECS`].
const LEASE_TIMEOUT: Duration = Duration::from_secs(LONG_POLL_SECS + 15);
const MAX_ERROR_CHARS: usize = 512;

/// Analysis API error.
#[derive(Debug, Error)]
pub enum ApiError {
    /// The service does not hold a live lease for the job.
    #[error("the job lease is lost")]
    LeaseLost,
    /// The server returned an error status.
    #[error("server returned HTTP {status}: {message}")]
    Status {
        /// HTTP status code.
        status: u16,
        /// Start of the response body.
        message: String,
    },
    /// The request failed or the response is not valid.
    #[error("request to the server failed: {0}")]
    Transport(#[from] reqwest::Error),
    /// The client cannot be configured.
    #[error("cannot configure the API client: {0}")]
    Setup(String),
}

/// Calls of the analysis API. Tests replace the server.
#[async_trait]
pub trait AnalyzerApi: Send + Sync {
    /// Leases a job. Waits for a short time when the queue is empty.
    async fn lease(&self) -> Result<Option<AnalysisJob>, ApiError>;
    /// Extends the lease and returns its new end.
    async fn extend(&self, job_id: Uuid) -> Result<DateTime<Utc>, ApiError>;
    /// Returns a `GET` request for the encrypted sample.
    async fn sample_url(&self, job_id: Uuid) -> Result<PresignedRequest, ApiError>;
    /// Returns a `PUT` request for each artifact name.
    async fn artifact_urls(
        &self,
        job_id: Uuid,
        names: &[String],
    ) -> Result<BTreeMap<String, PresignedRequest>, ApiError>;
    /// Sends the report and finishes the job.
    async fn report(&self, job_id: Uuid, report: &AnalysisReport) -> Result<(), ApiError>;
    /// Reports a failed attempt.
    async fn fail(&self, job_id: Uuid, reason: &str) -> Result<(), ApiError>;
    /// Fails the job without a retry and returns a `DELETE` request for the
    /// sample.
    async fn reject_sample(&self, job_id: Uuid, reason: &str)
    -> Result<PresignedRequest, ApiError>;
    /// Reports the status of the service.
    async fn status(&self, status: &AnalysisServiceStatus) -> Result<(), ApiError>;
}

/// HTTP client with the client certificate of the service.
#[derive(Debug, Clone)]
pub struct ApiClient {
    client: reqwest::Client,
    base_url: String,
}

#[derive(Serialize)]
struct ArtifactNames<'a> {
    names: &'a [String],
}

#[derive(Deserialize)]
struct Extended {
    lease_expires_at: DateTime<Utc>,
}

impl ApiClient {
    /// Builds the client from the configuration and the enrolled identity.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Setup`] when a certificate or key is not valid.
    pub fn new(config: &Config, identity: &Identity) -> Result<Self, ApiError> {
        let setup = |error: reqwest::Error| ApiError::Setup(error.to_string());
        let pem = format!(
            "{}\n{}",
            identity.client_cert_pem(),
            identity.client_key_pem()
        );
        let mut builder = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent(concat!("zorva-analyzer/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .identity(reqwest::Identity::from_pem(pem.as_bytes()).map_err(setup)?)
            .add_root_certificate(
                reqwest::Certificate::from_pem(identity.ca_pem().as_bytes()).map_err(setup)?,
            );
        if let Some(path) = &config.server.ca_file {
            let bytes = std::fs::read(path)
                .map_err(|error| ApiError::Setup(format!("{}: {error}", path.display())))?;
            builder = builder
                .add_root_certificate(reqwest::Certificate::from_pem(&bytes).map_err(setup)?);
        }
        Ok(Self {
            client: builder.build().map_err(setup)?,
            base_url: config.server.url.clone(),
        })
    }

    async fn post(
        &self,
        path: &str,
        body: Option<&(impl Serialize + Sync)>,
        timeout: Duration,
    ) -> Result<Response, ApiError> {
        let mut request = self
            .client
            .post(format!("{}/api/v1/analysis/{path}", self.base_url))
            .timeout(timeout);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        if status == StatusCode::CONFLICT {
            return Err(ApiError::LeaseLost);
        }
        let message = response.text().await.unwrap_or_default();
        Err(ApiError::Status {
            status: status.as_u16(),
            message: message.trim().chars().take(MAX_ERROR_CHARS).collect(),
        })
    }

    async fn job<T: DeserializeOwned>(
        &self,
        job_id: Uuid,
        action: &str,
        body: Option<&(impl Serialize + Sync)>,
    ) -> Result<T, ApiError> {
        let path = format!("jobs/{job_id}/{action}");
        Ok(self
            .post(&path, body, REQUEST_TIMEOUT)
            .await?
            .json()
            .await?)
    }
}

const NO_BODY: Option<&()> = None;

#[async_trait]
impl AnalyzerApi for ApiClient {
    async fn lease(&self) -> Result<Option<AnalysisJob>, ApiError> {
        let response = self.post("jobs/lease", NO_BODY, LEASE_TIMEOUT).await?;
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        Ok(Some(response.json().await?))
    }

    async fn extend(&self, job_id: Uuid) -> Result<DateTime<Utc>, ApiError> {
        let extended: Extended = self.job(job_id, "extend", NO_BODY).await?;
        Ok(extended.lease_expires_at)
    }

    async fn sample_url(&self, job_id: Uuid) -> Result<PresignedRequest, ApiError> {
        self.job(job_id, "sample-url", NO_BODY).await
    }

    async fn artifact_urls(
        &self,
        job_id: Uuid,
        names: &[String],
    ) -> Result<BTreeMap<String, PresignedRequest>, ApiError> {
        self.job(job_id, "artifact-urls", Some(&ArtifactNames { names }))
            .await
    }

    async fn report(&self, job_id: Uuid, report: &AnalysisReport) -> Result<(), ApiError> {
        self.job::<serde_json::Value>(job_id, "report", Some(report))
            .await
            .map(drop)
    }

    async fn fail(&self, job_id: Uuid, reason: &str) -> Result<(), ApiError> {
        let failure = JobFailure {
            reason: limit_reason(reason),
        };
        self.job::<serde_json::Value>(job_id, "fail", Some(&failure))
            .await
            .map(drop)
    }

    async fn reject_sample(
        &self,
        job_id: Uuid,
        reason: &str,
    ) -> Result<PresignedRequest, ApiError> {
        let rejection = RejectSampleRequest {
            reason: limit_reason(reason),
        };
        self.job(job_id, "reject-sample", Some(&rejection)).await
    }

    async fn status(&self, status: &AnalysisServiceStatus) -> Result<(), ApiError> {
        self.post("status", Some(status), REQUEST_TIMEOUT)
            .await
            .map(drop)
    }
}

/// The server limits a failure reason to 1024 bytes and a rejection reason to
/// 512 characters.
fn limit_reason(reason: &str) -> String {
    let mut end = reason
        .len()
        .min(zorva_core::deep_scan::MAX_REJECT_REASON_CHARS);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_reason_is_cut_at_a_character() {
        assert_eq!(limit_reason("short"), "short");
        let reason = limit_reason(&format!("{}é", "a".repeat(511)));
        assert_eq!(reason, "a".repeat(511));
    }
}
