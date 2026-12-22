//! Private `OpenObserve` integration for telemetry storage.

pub(crate) mod browser;
pub(crate) mod ingest;
pub(crate) mod policy;
pub(crate) mod query;

pub(crate) mod log_search;

#[expect(
    dead_code,
    reason = "ingest and search are used by the following telemetry issues"
)]
pub(crate) mod o2;
