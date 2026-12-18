//! Zorva deep scan analysis service.
//!
//! Phase 2 task 1 provides the configuration, the identity files and the
//! enrolment client. Later tasks add the queue worker, sandbox backend and
//! static analysis pipeline.

pub mod config;
pub mod enroll;
pub mod identity;
pub mod images;

pub use config::{BackendChoice, Config, ConfigError};
pub use enroll::{EnrollError, enroll};
pub use identity::{GeneratedIdentity, Identity, IdentityError};
pub use images::{ImageError, ImageStore, VerifiedImage, verify_image};
