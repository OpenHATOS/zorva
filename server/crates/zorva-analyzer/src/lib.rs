//! Zorva deep scan analysis service.
//!
//! The service leases jobs from the Zorva server, decrypts each sample and runs
//! the static tools in a virtual machine without a network. The host code does
//! not parse the sample.

pub mod ai;
pub mod artifacts;
pub mod client;
pub mod config;
pub mod enroll;
pub mod fetch;
pub mod identity;
pub mod images;
pub mod network;
pub mod pipeline;
pub mod report;
pub mod run_cmd;
pub mod sandbox;
pub mod signatures;
pub mod verdict;
pub mod worker;

pub use config::{BackendChoice, Config, ConfigError};
pub use enroll::{EnrollError, enroll};
pub use identity::{GeneratedIdentity, Identity, IdentityError};
pub use images::{ImageError, ImageStore, VerifiedImage, verify_image};
