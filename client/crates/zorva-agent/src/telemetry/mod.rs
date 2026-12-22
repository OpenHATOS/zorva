//! Host metrics conversion. This module does not start a collector.

pub mod metrics;
pub mod windows_eventlog;

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod capture;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod driver;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod exporter;
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod fs_private;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod journal;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod journal_stream;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod lifecycle;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod runtime;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod spool;
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod status;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod worker;
