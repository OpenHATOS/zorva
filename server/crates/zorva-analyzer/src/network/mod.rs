//! Network of a dynamic run.
//!
//! Each run has its own network namespace with one tap device. A helper process
//! gives services to the guest and records the traffic. The helper has no
//! privileges when it reads data from the guest.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use zorva_core::deep_scan::{ReportLimit, ReportRequest};

pub mod address;
pub mod ca;
pub mod capture;
pub mod helper;
pub mod proxy;
mod run;
pub mod simulated;
mod web;

pub use run::{NetworkResult, RunNetwork};

const MAX_DNS_NAMES: usize = 1000;
const MAX_REQUESTS: usize = 1000;
const MAX_URL_BYTES: usize = 2048;

/// Failure of the run network.
#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    /// An operation failed.
    #[error("{step}: {source}")]
    Io {
        /// Failed step.
        step: String,
        /// Cause.
        #[source]
        source: io::Error,
    },
    /// The CA cannot make a certificate.
    #[error("cannot make a certificate: {0}")]
    Certificate(String),
    /// The HTTP client of the proxy is not usable.
    #[error("cannot make the HTTP client: {0}")]
    HttpClient(#[from] reqwest::Error),
    /// The helper process did not start.
    #[error("the network helper failed: {0}")]
    Helper(String),
}

/// Traffic of one run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRecord {
    /// Names that the guest asked for, each one time.
    pub dns_names: Vec<String>,
    /// HTTP requests, connections with content that is not readable, and mail.
    pub requests: Vec<ReportRequest>,
    /// Limits that the traffic reached.
    pub limits: Vec<ReportLimit>,
}

/// Collects the traffic of one run.
#[derive(Debug, Clone, Default)]
pub struct Recorder(Arc<Mutex<NetworkRecord>>);

impl Recorder {
    /// Adds a DNS name.
    pub fn dns(&self, name: &str) {
        let name = truncate(&name.to_ascii_lowercase());
        let mut record = self.lock();
        if record.dns_names.contains(&name) {
            return;
        }
        if record.dns_names.len() < MAX_DNS_NAMES {
            record.dns_names.push(name);
        } else {
            add_limit(&mut record, "dns_names", "dns");
        }
    }

    /// Adds a request.
    pub fn request(
        &self,
        method: &str,
        url: &str,
        status: Option<u16>,
        size: u64,
        sha256: Option<String>,
    ) {
        let mut record = self.lock();
        if record.requests.len() < MAX_REQUESTS {
            record.requests.push(ReportRequest {
                method: truncate(method),
                url: truncate(url),
                status,
                size,
                sha256,
            });
        } else {
            add_limit(&mut record, "requests", "http");
        }
    }

    /// Adds a limit one time.
    pub fn limit(&self, limit: &str, subject: &str) {
        add_limit(&mut self.lock(), limit, subject);
    }

    /// Returns a copy of the record.
    #[must_use]
    pub fn snapshot(&self) -> NetworkRecord {
        self.lock().clone()
    }

    fn lock(&self) -> MutexGuard<'_, NetworkRecord> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn add_limit(record: &mut NetworkRecord, limit: &str, subject: &str) {
    if record.limits.iter().all(|known| known.limit != limit) {
        record.limits.push(ReportLimit {
            limit: limit.to_owned(),
            subject: truncate(subject),
        });
    }
}

/// Limits a text from the guest.
fn truncate(text: &str) -> String {
    if text.len() <= MAX_URL_BYTES {
        return text.to_owned();
    }
    let mut end = MAX_URL_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}
