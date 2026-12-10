//! Ed25519 signing and strict verification for policy and threat feed bundles.

pub use ed25519_dalek::{SignatureError, Signer, SigningKey, VerifyingKey};

/// Verifies a detached signature over the exact bytes supplied by the caller.
///
/// # Errors
///
/// Returns a signature error for malformed signatures, weak keys, or mismatches.
pub fn verify(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
    key.verify_strict(message, &ed25519_dalek::Signature::from_slice(signature)?)
}
