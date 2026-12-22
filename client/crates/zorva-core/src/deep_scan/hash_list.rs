//! Signed hash lists that a server sends to the agents of a tenant.

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::Sha256Hex;
use crate::{PolicyBundleError, PolicyKeyRing, PolicySigningKey};

/// Version of the hash list document.
pub const HASH_LIST_SCHEMA_VERSION: u32 = 1;
/// Maximum number of entries in one hash list document.
pub const MAX_HASH_LIST_ENTRIES: usize = 50_000;
/// Text before the signed payload. Thus the signature of a list is not valid for a policy
/// bundle or a remote command, which use the same key.
const DOMAIN: &[u8] = b"zorva-hash-list-v1\n";

/// Effect of a hash list entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    /// The file can start.
    Allow,
    /// The file cannot start.
    Deny,
}

/// Origin of a hash list entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListSource {
    /// An administrator of the tenant.
    Admin,
    /// A verdict of the analysis service.
    Analysis,
    /// A public hash source.
    Lookup,
    /// A local file on the device.
    Local,
}

/// One hash in a list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashListEntry {
    /// SHA-256 of the file.
    pub sha256: Sha256Hex,
    /// Effect of the entry.
    pub kind: ListKind,
    /// Origin of the entry.
    pub source: ListSource,
    /// The entry has no effect after this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Note of the administrator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Content of a hash list document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashListPayload {
    /// Must be [`HASH_LIST_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Tenant of the entries.
    pub tenant_id: String,
    /// Increases with each change of the entries.
    pub version: u64,
    /// Time of the signature.
    pub issued_at: DateTime<Utc>,
    /// All entries of the tenant.
    pub entries: Vec<HashListEntry>,
}

/// Hash list document with an Ed25519 signature of the policy key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHashList {
    /// Identifier of the signing key.
    pub key_id: String,
    /// Base64 form of the JSON of [`HashListPayload`].
    pub payload_b64: String,
    /// Base64 form of the signature.
    pub signature_b64: String,
}

fn signed_bytes(payload: &[u8]) -> Vec<u8> {
    [DOMAIN, payload].concat()
}

/// Signs a hash list document.
///
/// # Errors
///
/// Returns [`PolicyBundleError::SigningFailed`] if the payload cannot be serialized.
pub fn sign_hash_list(
    key: &PolicySigningKey,
    payload: &HashListPayload,
) -> Result<SignedHashList, PolicyBundleError> {
    let bytes = serde_json::to_vec(payload).map_err(|_| PolicyBundleError::SigningFailed)?;
    Ok(SignedHashList {
        key_id: key.key_id().to_owned(),
        payload_b64: BASE64_STANDARD.encode(&bytes),
        signature_b64: key.sign_raw(&signed_bytes(&bytes)),
    })
}

/// Verifies a hash list document. `last_version` is the version that the agent has.
///
/// The same version is accepted, because an agent reads its stored document again after a
/// restart.
///
/// # Errors
///
/// Returns [`PolicyBundleError`] if the key is unknown, the signature is not valid, the
/// document cannot be read, or its version is lower than `last_version`.
pub fn verify_hash_list(
    keyring: &PolicyKeyRing,
    list: &SignedHashList,
    last_version: u64,
) -> Result<HashListPayload, PolicyBundleError> {
    let bytes = BASE64_STANDARD
        .decode(&list.payload_b64)
        .map_err(|_| PolicyBundleError::InvalidEncoding("payload_b64".to_owned()))?;
    keyring.verify_raw(&list.key_id, &signed_bytes(&bytes), &list.signature_b64)?;
    let payload: HashListPayload = serde_json::from_slice(&bytes)
        .map_err(|error| PolicyBundleError::InvalidPayload(error.to_string()))?;
    if payload.schema_version != HASH_LIST_SCHEMA_VERSION {
        return Err(PolicyBundleError::UnsupportedVersion(
            payload.schema_version,
        ));
    }
    if payload.entries.len() > MAX_HASH_LIST_ENTRIES {
        return Err(PolicyBundleError::InvalidPayload(format!(
            "more than {MAX_HASH_LIST_ENTRIES} entries"
        )));
    }
    if payload.version < last_version {
        return Err(PolicyBundleError::ReplayedSequence {
            sequence: payload.version,
            last_accepted: last_version,
        });
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> (PolicySigningKey, PolicyKeyRing) {
        let key = PolicySigningKey::generate("test").unwrap();
        let ring = PolicyKeyRing::from_keys(&[key.public_key()]).unwrap();
        (key, ring)
    }

    fn payload(version: u64) -> HashListPayload {
        HashListPayload {
            schema_version: HASH_LIST_SCHEMA_VERSION,
            tenant_id: "default".to_owned(),
            version,
            issued_at: Utc::now(),
            entries: vec![HashListEntry {
                sha256: "a".repeat(64).parse().unwrap(),
                kind: ListKind::Deny,
                source: ListSource::Analysis,
                expires_at: None,
                note: None,
            }],
        }
    }

    #[test]
    fn an_older_hash_list_version_is_refused_and_the_same_version_is_accepted() {
        let (key, ring) = keys();
        let list = sign_hash_list(&key, &payload(5)).unwrap();
        assert_eq!(verify_hash_list(&ring, &list, 5).unwrap().version, 5);
        assert_eq!(
            verify_hash_list(&ring, &list, 6),
            Err(PolicyBundleError::ReplayedSequence {
                sequence: 5,
                last_accepted: 6
            })
        );
    }

    #[test]
    fn a_changed_hash_list_is_refused() {
        let (key, ring) = keys();
        let mut list = sign_hash_list(&key, &payload(1)).unwrap();
        list.payload_b64 = BASE64_STANDARD.encode(serde_json::to_vec(&payload(9)).unwrap());
        assert_eq!(
            verify_hash_list(&ring, &list, 0),
            Err(PolicyBundleError::InvalidSignature)
        );
    }

    #[test]
    fn hash_list_signature_is_not_valid_as_policy_bundle_or_command() {
        let (key, ring) = keys();
        let list = sign_hash_list(&key, &payload(1)).unwrap();
        let bytes = BASE64_STANDARD.decode(&list.payload_b64).unwrap();
        // Policy bundles and commands sign their payload without a prefix of their type.
        assert_eq!(
            ring.verify_raw(&list.key_id, &bytes, &list.signature_b64),
            Err(PolicyBundleError::InvalidSignature)
        );
        let other = SignedHashList {
            signature_b64: key.sign_raw(&bytes),
            ..list
        };
        assert_eq!(
            verify_hash_list(&ring, &other, 0),
            Err(PolicyBundleError::InvalidSignature)
        );
    }
}
