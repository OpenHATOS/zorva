//! Zorva deep scan analysis service.
//!
//! The crate has the configuration, the identity files, the enrolment client,
//! the signed guest images and the sandbox backend. Later tasks add the queue
//! worker and the static analysis pipeline.

pub mod config;
pub mod enroll;
pub mod identity;
pub mod images;
pub mod sandbox;

pub use config::{BackendChoice, Config, ConfigError};
pub use enroll::{EnrollError, enroll};
pub use identity::{GeneratedIdentity, Identity, IdentityError};
pub use images::{ImageError, ImageStore, VerifiedImage, verify_image};
