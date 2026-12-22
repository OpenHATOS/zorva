//! Checks of install scripts that `zorva-cli run-script` and the analysis service share.
//!
//! The crate has no dependencies, because the guest agent of the analysis service uses it.

pub mod interpreter;
pub mod rules;
