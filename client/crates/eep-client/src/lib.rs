//! Compatibility exports for the legacy `OpenHATOS` EEP clients.

pub use zorva_ipc::legacy_protection::*;

mod vulnerabilities;
pub use vulnerabilities::{VulnerabilityReports, fetch_vulnerability_reports};
pub use zorva_ipc::DEFAULT_SERVICE_URL as DEFAULT_AGENT_URL;
