//! Optional opinion of AI models about a report (RFC-0010 section 6.11).
//!
//! The service never sends sample bytes. It sends a reduced document with the fields that
//! [`document`] permits.

mod document;

pub use document::document;
