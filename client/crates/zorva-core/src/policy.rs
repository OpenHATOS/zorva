//! Ed25519-signed policy bundles and reconciliation status types.

use crate::protection::bundle_signature::{self, Signer as _, SigningKey, VerifyingKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

use crate::{DeviceId, DeviceSpec};

/// Current schema version for [`PolicyBundlePayload`].
pub const POLICY_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix included in every Ed25519 policy bundle signature.
const SIGNATURE_DOMAIN_SEPARATOR: &[u8] = b"openhatos-mdm-policy-bundle-v1\0";

/// Expected byte length of an Ed25519 public key or seed.
const ED25519_KEY_LEN: usize = 32;

/// Convergence state of a single reconciled policy item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReconciliationState {
    /// Device state matches the desired policy value.
    Converged,
    /// Device state differs from the desired policy value.
    Drifted,
    /// Reconciler encountered an error evaluating or applying the policy.
    Failed,
    /// Required telemetry or prerequisites are not yet available.
    Pending,
}

/// Per-policy reconciliation status reported in [`crate::DeviceStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReconciliationStatus {
    /// Policy domain name (e.g., `os-version`, `policies`, `packages`).
    pub domain: String,
    /// Specific policy key or identifier within `domain`.
    pub key: String,
    /// Observed convergence state.
    pub state: ReconciliationState,
    /// Whether this policy item is currently drifted from desired state.
    pub drifted: bool,
    /// Human-readable explanation of the evaluation result.
    pub message: String,
    /// Timestamp when this policy item was last evaluated.
    pub evaluated_at: DateTime<Utc>,
}

/// Unsigned policy bundle payload serialized and signed by `mdm-api`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundlePayload {
    /// Schema version (`POLICY_BUNDLE_SCHEMA_VERSION`).
    pub version: u32,
    /// Target device bound to this bundle.
    pub device_id: DeviceId,
    /// Strictly increasing monotonic sequence number for anti-replay.
    pub sequence: u64,
    /// Timestamp when the bundle was signed.
    pub issued_at: DateTime<Utc>,
    /// Optional expiration timestamp after which the bundle must be rejected.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Desired declarative specification to enforce on the device.
    pub spec: DeviceSpec,
}

/// Ed25519-signed policy bundle envelope transmitted in [`crate::SyncResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyBundle {
    /// Identifier of the signing key used to produce `signature_b64`.
    pub key_id: String,
    /// Standard base64-encoded JSON serialization of [`PolicyBundlePayload`].
    pub payload_b64: String,
    /// Standard base64-encoded Ed25519 signature over domain separator + payload bytes.
    pub signature_b64: String,
}

/// Public Ed25519 verification key trusted by `mdm-serviced`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPolicyKey {
    /// Unique identifier for this signing key.
    pub key_id: String,
    /// Standard base64-encoded 32-byte Ed25519 public key.
    pub public_key_b64: String,
}

impl TrustedPolicyKey {
    /// Parses a comma-separated list of `key_id:base64_pubkey` entries.
    ///
    /// Empty segments are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyBundleError::InvalidKey`] if any entry is malformed, has an empty
    /// key ID, or does not decode to a 32-byte Ed25519 public key.
    pub fn parse_list(raw: &str) -> Result<Vec<Self>, PolicyBundleError> {
        let mut keys = Vec::new();
        for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let Some((key_id, pub_b64)) = entry.split_once(':') else {
                return Err(PolicyBundleError::InvalidKey(
                    "expected '<key_id>:<base64_pubkey>'".to_owned(),
                ));
            };
            let key_id = key_id.trim();
            let pub_b64 = pub_b64.trim();
            if key_id.is_empty() {
                return Err(PolicyBundleError::InvalidKey(
                    "key_id must not be empty".to_owned(),
                ));
            }
            let candidate = Self {
                key_id: key_id.to_owned(),
                public_key_b64: pub_b64.to_owned(),
            };
            decode_ed25519_public_key(&candidate.public_key_b64)?;
            keys.push(candidate);
        }
        Ok(keys)
    }
}

/// Errors produced when constructing, signing, or verifying policy bundles.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyBundleError {
    /// Signing or verification key material is malformed.
    #[error("invalid policy key: {0}")]
    InvalidKey(String),

    /// Signing or serializing a policy bundle failed.
    #[error("failed to sign policy bundle")]
    SigningFailed,

    /// Bundle references a `key_id` not present in the [`PolicyKeyRing`].
    #[error("unknown policy signing key id '{0}'")]
    UnknownKeyId(String),

    /// Base64 decoding of payload or signature failed.
    #[error("invalid base64 encoding in {0}")]
    InvalidEncoding(String),

    /// Ed25519 signature verification failed.
    #[error("invalid policy bundle signature")]
    InvalidSignature,

    /// Verified payload bytes could not be parsed as [`PolicyBundlePayload`].
    #[error("invalid policy bundle payload: {0}")]
    InvalidPayload(String),

    /// Payload schema version is not supported.
    #[error("unsupported policy bundle version {0}")]
    UnsupportedVersion(u32),

    /// Payload `device_id` does not match the local device.
    #[error("policy bundle device mismatch: expected {expected}, got {actual}")]
    DeviceMismatch {
        /// Local device ID expected by the verifier.
        expected: DeviceId,
        /// Device ID encoded inside the bundle.
        actual: DeviceId,
    },

    /// Payload sequence number is not strictly greater than the last accepted sequence.
    #[error("replayed or stale policy bundle sequence {sequence} (last accepted {last_accepted})")]
    ReplayedSequence {
        /// Sequence number carried by the candidate bundle.
        sequence: u64,
        /// Highest sequence number already accepted.
        last_accepted: u64,
    },

    /// Bundle `expires_at` timestamp is in the past.
    #[error("policy bundle has expired")]
    Expired,
}

/// Ed25519 signing key used by `mdm-api` to sign [`PolicyBundlePayload`]s.
pub struct PolicySigningKey {
    key_id: String,
    key_pair: SigningKey,
}

impl fmt::Debug for PolicySigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicySigningKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl PolicySigningKey {
    /// Generates a fresh random Ed25519 signing key with the given `key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyBundleError::InvalidKey`] if `key_id` is empty or key generation fails.
    pub fn generate(key_id: impl Into<String>) -> Result<Self, PolicyBundleError> {
        let key_id = validate_key_id(&key_id.into())?;
        let mut seed = Zeroizing::new([0; ED25519_KEY_LEN]);
        SystemRandom::new()
            .fill(seed.as_mut())
            .map_err(|_| PolicyBundleError::InvalidKey("key generation failed".to_owned()))?;
        let key_pair = SigningKey::from_bytes(&seed);
        Ok(Self { key_id, key_pair })
    }

    /// Constructs a signing key from a raw 32-byte Ed25519 seed.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyBundleError::InvalidKey`] if `key_id` is empty.
    pub fn from_seed_bytes(
        key_id: impl Into<String>,
        seed: &[u8; ED25519_KEY_LEN],
    ) -> Result<Self, PolicyBundleError> {
        let key_id = validate_key_id(&key_id.into())?;
        let key_pair = SigningKey::from_bytes(seed);
        Ok(Self { key_id, key_pair })
    }

    /// Constructs a signing key from a base64-encoded 32-byte Ed25519 seed.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyBundleError::InvalidKey`] if `key_id` is empty or `seed_b64` does not
    /// decode to 32 bytes.
    pub fn from_seed_base64(
        key_id: impl Into<String>,
        seed_b64: &str,
    ) -> Result<Self, PolicyBundleError> {
        let decoded = BASE64_STANDARD
            .decode(seed_b64.trim())
            .map_err(|e| PolicyBundleError::InvalidKey(format!("invalid base64 seed: {e}")))?;
        let seed: [u8; ED25519_KEY_LEN] = decoded.try_into().map_err(|_| {
            PolicyBundleError::InvalidKey(format!("Ed25519 seed must be {ED25519_KEY_LEN} bytes"))
        })?;
        Self::from_seed_bytes(key_id, &seed)
    }

    /// Parses a `<key_id>:<base64_seed>` specification (e.g., from `MDM_POLICY_SIGNING_KEY`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyBundleError::InvalidKey`] if the format or seed is invalid.
    pub fn parse_env_spec(raw: &str) -> Result<Self, PolicyBundleError> {
        let Some((key_id, seed_b64)) = raw.trim().split_once(':') else {
            return Err(PolicyBundleError::InvalidKey(
                "expected '<key_id>:<base64_seed>'".to_owned(),
            ));
        };
        Self::from_seed_base64(key_id, seed_b64)
    }

    /// Returns this key's identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the public [`TrustedPolicyKey`] corresponding to this signing key.
    #[must_use]
    pub fn public_key(&self) -> TrustedPolicyKey {
        TrustedPolicyKey {
            key_id: self.key_id.clone(),
            public_key_b64: BASE64_STANDARD.encode(self.key_pair.verifying_key().as_bytes()),
        }
    }

    /// Signs arbitrary canonical payload bytes and returns Base64 Ed25519 signature.
    #[must_use]
    pub fn sign_raw(&self, payload_bytes: &[u8]) -> String {
        let message = build_signed_message(payload_bytes);
        BASE64_STANDARD.encode(self.key_pair.sign(&message).to_bytes())
    }

    /// Signs a [`PolicyBundlePayload`] and produces a [`SignedPolicyBundle`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyBundleError::SigningFailed`] if payload serialization fails.
    pub fn sign(
        &self,
        payload: &PolicyBundlePayload,
    ) -> Result<SignedPolicyBundle, PolicyBundleError> {
        let payload_bytes =
            serde_json::to_vec(payload).map_err(|_| PolicyBundleError::SigningFailed)?;
        Ok(SignedPolicyBundle {
            key_id: self.key_id.clone(),
            payload_b64: BASE64_STANDARD.encode(&payload_bytes),
            signature_b64: self.sign_raw(&payload_bytes),
        })
    }
}

/// Set of trusted Ed25519 public keys used to verify [`SignedPolicyBundle`]s.
#[derive(Debug, Clone, Default)]
pub struct PolicyKeyRing {
    keys: BTreeMap<String, [u8; ED25519_KEY_LEN]>,
}

impl PolicyKeyRing {
    /// Creates an empty [`PolicyKeyRing`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a [`PolicyKeyRing`] from a slice of [`TrustedPolicyKey`]s.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyBundleError::InvalidKey`] if any key is malformed.
    pub fn from_keys(keys: &[TrustedPolicyKey]) -> Result<Self, PolicyBundleError> {
        let mut ring = Self::new();
        for key in keys {
            ring.add_key(key)?;
        }
        Ok(ring)
    }

    /// Inserts or updates a trusted public key in the keyring.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyBundleError::InvalidKey`] if `key.key_id` is empty or the public key
    /// is not a valid base64-encoded 32-byte Ed25519 key.
    pub fn add_key(&mut self, key: &TrustedPolicyKey) -> Result<(), PolicyBundleError> {
        let key_id = validate_key_id(&key.key_id)?;
        let raw_key = decode_ed25519_public_key(&key.public_key_b64)?;
        self.keys.insert(key_id, raw_key);
        Ok(())
    }

    /// Returns `true` if the keyring contains no trusted keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Exports all trusted public keys in deterministic `key_id` order.
    #[must_use]
    pub fn keys(&self) -> Vec<TrustedPolicyKey> {
        self.keys
            .iter()
            .map(|(key_id, bytes)| TrustedPolicyKey {
                key_id: key_id.clone(),
                public_key_b64: BASE64_STANDARD.encode(bytes),
            })
            .collect()
    }

    /// Verifies a raw Base64 Ed25519 signature produced by [`PolicySigningKey::sign_raw`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyBundleError::UnknownKeyId`], [`PolicyBundleError::InvalidEncoding`], or
    /// [`PolicyBundleError::InvalidSignature`] if verification fails.
    pub fn verify_raw(
        &self,
        key_id: &str,
        payload_bytes: &[u8],
        signature_b64: &str,
    ) -> Result<(), PolicyBundleError> {
        let Some(pubkey_bytes) = self.keys.get(key_id) else {
            return Err(PolicyBundleError::UnknownKeyId(key_id.to_owned()));
        };
        let signature_bytes = BASE64_STANDARD
            .decode(signature_b64.trim())
            .map_err(|_| PolicyBundleError::InvalidEncoding("signature_b64".to_owned()))?;
        let message = build_signed_message(payload_bytes);
        let public_key = VerifyingKey::from_bytes(pubkey_bytes)
            .map_err(|_| PolicyBundleError::InvalidSignature)?;
        bundle_signature::verify(&public_key, &message, &signature_bytes)
            .map_err(|_| PolicyBundleError::InvalidSignature)
    }

    /// Verifies a [`SignedPolicyBundle`] against trusted keys, device binding, sequence
    /// monotonicity, and optional expiration.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyBundleError`] if the key ID is unknown, encoding or signature is invalid,
    /// schema version is unsupported, device ID does not match, sequence is replayed/stale, or
    /// the bundle is expired.
    pub fn verify(
        &self,
        bundle: &SignedPolicyBundle,
        expected_device: DeviceId,
        last_accepted_sequence: u64,
        now: DateTime<Utc>,
    ) -> Result<PolicyBundlePayload, PolicyBundleError> {
        if !self.keys.contains_key(&bundle.key_id) {
            return Err(PolicyBundleError::UnknownKeyId(bundle.key_id.clone()));
        }
        let payload_bytes = BASE64_STANDARD
            .decode(bundle.payload_b64.trim())
            .map_err(|_| PolicyBundleError::InvalidEncoding("payload_b64".to_owned()))?;
        self.verify_raw(&bundle.key_id, &payload_bytes, &bundle.signature_b64)?;

        let payload: PolicyBundlePayload = serde_json::from_slice(&payload_bytes)
            .map_err(|e| PolicyBundleError::InvalidPayload(e.to_string()))?;

        if payload.version != POLICY_BUNDLE_SCHEMA_VERSION {
            return Err(PolicyBundleError::UnsupportedVersion(payload.version));
        }

        if payload.device_id != expected_device {
            return Err(PolicyBundleError::DeviceMismatch {
                expected: expected_device,
                actual: payload.device_id,
            });
        }

        if payload.sequence <= last_accepted_sequence {
            return Err(PolicyBundleError::ReplayedSequence {
                sequence: payload.sequence,
                last_accepted: last_accepted_sequence,
            });
        }

        if payload.expires_at.is_some_and(|exp| now > exp) {
            return Err(PolicyBundleError::Expired);
        }

        Ok(payload)
    }
}

fn validate_key_id(key_id: &str) -> Result<String, PolicyBundleError> {
    let trimmed = key_id.trim();
    if trimmed.is_empty() {
        return Err(PolicyBundleError::InvalidKey(
            "key_id must not be empty".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn decode_ed25519_public_key(pub_b64: &str) -> Result<[u8; ED25519_KEY_LEN], PolicyBundleError> {
    let decoded = BASE64_STANDARD
        .decode(pub_b64.trim())
        .map_err(|e| PolicyBundleError::InvalidKey(format!("invalid base64 public key: {e}")))?;
    decoded.try_into().map_err(|bytes: Vec<u8>| {
        PolicyBundleError::InvalidKey(format!(
            "Ed25519 public key must be {ED25519_KEY_LEN} bytes, got {}",
            bytes.len()
        ))
    })
}

/// Generates a 32-byte cryptographically random URL-safe base64 token.
///
/// # Errors
///
/// Returns [`PolicyBundleError::SigningFailed`] if the system CSPRNG fails.
pub fn generate_random_token() -> Result<String, PolicyBundleError> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| PolicyBundleError::SigningFailed)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// Computes a lowercase hexadecimal SHA-256 digest of a secret token for safe storage.
#[must_use]
pub fn hash_token_hex(token: &str) -> String {
    use std::fmt::Write as _;
    let sum = digest(&SHA256, token.as_bytes());
    let mut out = String::with_capacity(sum.as_ref().len() * 2);
    for byte in sum.as_ref() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn build_signed_message(payload_bytes: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNATURE_DOMAIN_SEPARATOR.len() + payload_bytes.len());
    message.extend_from_slice(SIGNATURE_DOMAIN_SEPARATOR);
    message.extend_from_slice(payload_bytes);
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn sample_payload(device_id: DeviceId, sequence: u64) -> PolicyBundlePayload {
        PolicyBundlePayload {
            version: POLICY_BUNDLE_SCHEMA_VERSION,
            device_id,
            sequence,
            issued_at: Utc::now(),
            expires_at: None,
            spec: DeviceSpec {
                target_os_version: Some("fedora-45".to_owned()),
                policies: BTreeMap::from([("firewall".to_owned(), "enabled".to_owned())]),
                packages: vec!["mdm-service".to_owned()],
                managed_repos: Vec::new(),
                flatpak: None,
                require_disk_encryption: false,
                checks: Vec::new(),
                protection: None,
                host_isolation: None,
                telemetry: None,
                deep_scan: None,
            },
        }
    }

    #[test]
    fn policy_signature_matches_previous_implementation() {
        use ring::signature::{Ed25519KeyPair, KeyPair as _};

        let seed = [7; 32];
        let payload = br#"{"version":1}"#;
        let previous = Ed25519KeyPair::from_seed_unchecked(&seed).expect("valid seed");
        let signer = PolicySigningKey::from_seed_bytes("migration", &seed).expect("valid key");
        let previous_sig =
            BASE64_STANDARD.encode(previous.sign(&build_signed_message(payload)).as_ref());
        assert_eq!(
            signer.public_key().public_key_b64,
            BASE64_STANDARD.encode(previous.public_key().as_ref())
        );
        assert_eq!(signer.sign_raw(payload), previous_sig);
        PolicyKeyRing::from_keys(&[signer.public_key()])
            .expect("keyring")
            .verify_raw("migration", payload, &previous_sig)
            .expect("legacy signature");
    }

    #[test]
    fn legacy_signed_payload_bytes_verify_and_parse_unchanged() {
        // A bundle signed before device status gained agent details. Its bytes must still verify.
        let seed = [9; 32];
        let signer = PolicySigningKey::from_seed_bytes("legacy", &seed).expect("valid key");
        let payload = br#"{"version":1,"device_id":"00000000-0000-4000-8000-000000000058","sequence":7,"issued_at":"2026-12-16T09:00:00Z","spec":{"target_os_version":"windows-11","policies":{},"packages":[],"managed_repos":[],"flatpak":null,"require_disk_encryption":true,"checks":[],"protection":null,"host_isolation":null}}"#;
        let bundle = SignedPolicyBundle {
            key_id: "legacy".to_owned(),
            payload_b64: BASE64_STANDARD.encode(payload),
            signature_b64: signer.sign_raw(payload),
        };
        let ring = PolicyKeyRing::from_keys(&[signer.public_key()]).expect("keyring");
        let device_id = DeviceId::from_uuid(
            uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000058").expect("uuid"),
        );

        // Fixed verification time: the fixture is dated 2026-12-16 and must not expire later.
        let verified_at = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 16, 9, 30, 0)
            .single()
            .expect("valid fixed time");
        let verified = ring
            .verify(&bundle, device_id, 0, verified_at)
            .expect("legacy bundle verifies");

        assert_eq!(verified.sequence, 7);
        assert!(verified.spec.require_disk_encryption);
    }

    #[test]
    fn policy_payload_serialization_gains_no_agent_fields() {
        let payload = sample_payload(DeviceId::new(), 3);
        let wire = serde_json::to_value(&payload).expect("serialize");

        assert!(wire["spec"].get("agent").is_none(), "{wire}");
        assert!(wire.get("agent").is_none(), "{wire}");
        assert_eq!(payload.version, POLICY_BUNDLE_SCHEMA_VERSION);
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let key = PolicySigningKey::generate("k1").expect("generate key");
        let ring = PolicyKeyRing::from_keys(&[key.public_key()]).expect("build keyring");
        let device_id = DeviceId::new();
        let payload = sample_payload(device_id, 1);

        let bundle = key.sign(&payload).expect("sign payload");
        let verified = ring
            .verify(&bundle, device_id, 0, Utc::now())
            .expect("verify bundle");
        assert_eq!(verified, payload);
    }

    #[test]
    fn key_rotation_allows_verifying_with_multiple_keys() {
        let key1 = PolicySigningKey::generate("k1").expect("generate key1");
        let key2 = PolicySigningKey::generate("k2").expect("generate key2");
        let ring = PolicyKeyRing::from_keys(&[key1.public_key(), key2.public_key()])
            .expect("build keyring");

        let device_id = DeviceId::new();
        let b1 = key1
            .sign(&sample_payload(device_id, 1))
            .expect("sign with k1");
        let b2 = key2
            .sign(&sample_payload(device_id, 2))
            .expect("sign with k2");

        assert_eq!(
            ring.verify(&b1, device_id, 0, Utc::now())
                .expect("verify k1")
                .sequence,
            1
        );
        assert_eq!(
            ring.verify(&b2, device_id, 1, Utc::now())
                .expect("verify k2")
                .sequence,
            2
        );
    }

    #[test]
    fn rejects_tampered_payload_and_tampered_signature() {
        let key = PolicySigningKey::generate("k1").expect("generate key");
        let ring = PolicyKeyRing::from_keys(&[key.public_key()]).expect("build keyring");
        let device_id = DeviceId::new();
        let bundle = key
            .sign(&sample_payload(device_id, 1))
            .expect("sign payload");

        let mut tampered_payload = bundle.clone();
        let mut altered = sample_payload(device_id, 99);
        altered.spec.packages.push("evil-pkg".to_owned());
        tampered_payload.payload_b64 =
            BASE64_STANDARD.encode(serde_json::to_vec(&altered).expect("serialize"));
        assert_eq!(
            ring.verify(&tampered_payload, device_id, 0, Utc::now()),
            Err(PolicyBundleError::InvalidSignature)
        );

        let mut tampered_sig = bundle;
        let mut sig_bytes = BASE64_STANDARD
            .decode(&tampered_sig.signature_b64)
            .expect("decode sig");
        sig_bytes[0] ^= 0xff;
        tampered_sig.signature_b64 = BASE64_STANDARD.encode(sig_bytes);
        assert_eq!(
            ring.verify(&tampered_sig, device_id, 0, Utc::now()),
            Err(PolicyBundleError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_unknown_key_wrong_device_replay_and_expiry() {
        let key = PolicySigningKey::generate("k1").expect("generate key");
        let other_key = PolicySigningKey::generate("k2").expect("generate key2");
        let ring = PolicyKeyRing::from_keys(&[key.public_key()]).expect("build keyring");
        let device_id = DeviceId::new();
        let other_device = DeviceId::new();

        let unknown_bundle = other_key
            .sign(&sample_payload(device_id, 1))
            .expect("sign with k2");
        assert_eq!(
            ring.verify(&unknown_bundle, device_id, 0, Utc::now()),
            Err(PolicyBundleError::UnknownKeyId("k2".to_owned()))
        );

        let valid_bundle = key.sign(&sample_payload(device_id, 5)).expect("sign seq 5");
        assert_eq!(
            ring.verify(&valid_bundle, other_device, 0, Utc::now()),
            Err(PolicyBundleError::DeviceMismatch {
                expected: other_device,
                actual: device_id
            })
        );
        assert_eq!(
            ring.verify(&valid_bundle, device_id, 5, Utc::now()),
            Err(PolicyBundleError::ReplayedSequence {
                sequence: 5,
                last_accepted: 5
            })
        );
        assert_eq!(
            ring.verify(&valid_bundle, device_id, 6, Utc::now()),
            Err(PolicyBundleError::ReplayedSequence {
                sequence: 5,
                last_accepted: 6
            })
        );

        let mut expired_payload = sample_payload(device_id, 6);
        let now = Utc::now();
        expired_payload.expires_at = Some(now - Duration::seconds(1));
        let expired_bundle = key.sign(&expired_payload).expect("sign expired");
        assert_eq!(
            ring.verify(&expired_bundle, device_id, 5, now),
            Err(PolicyBundleError::Expired)
        );
    }

    #[test]
    fn parses_trusted_key_list_and_seed_env_spec() {
        let seed_b64 = BASE64_STANDARD.encode([7u8; 32]);
        let signing = PolicySigningKey::parse_env_spec(&format!("prod-2026:{seed_b64}"))
            .expect("parse env spec");
        let pub_key = signing.public_key();
        let list = format!("{}:{}", pub_key.key_id, pub_key.public_key_b64);
        let parsed = TrustedPolicyKey::parse_list(&list).expect("parse trusted key list");
        assert_eq!(parsed, vec![pub_key]);

        assert!(TrustedPolicyKey::parse_list("missing-colon").is_err());
        assert!(TrustedPolicyKey::parse_list("k1:not-base64!").is_err());
        assert!(
            TrustedPolicyKey::parse_list(&format!("k1:{}", BASE64_STANDARD.encode([1u8; 16])))
                .is_err()
        );
    }

    #[test]
    fn modifying_checks_without_resigning_fails_verification() {
        let key = PolicySigningKey::generate("k1").expect("generate key");
        let ring = PolicyKeyRing::from_keys(&[key.public_key()]).expect("build keyring");
        let device_id = DeviceId::new();
        let mut bundle = key
            .sign(&sample_payload(device_id, 1))
            .expect("sign payload");

        let mut altered = sample_payload(device_id, 1);
        altered.spec.checks.push(crate::ResolvedCheck {
            check_id: crate::CheckId::parse("disk.luks_enabled").expect("id"),
            mode: crate::CheckMode::Enforce,
            params: BTreeMap::new(),
            auto_confirm: false,
            confirmed: false,
            opt_in_fix: false,
            settings_key: None,
            excepted_until: None,
        });
        bundle.payload_b64 =
            BASE64_STANDARD.encode(serde_json::to_vec(&altered).expect("serialize"));

        let err = ring
            .verify(&bundle, device_id, 0, Utc::now())
            .expect_err("tampered checks must fail verification");
        assert_eq!(err, PolicyBundleError::InvalidSignature);
    }

    #[test]
    fn signed_bundle_round_trips_telemetry_policy() {
        let key = PolicySigningKey::generate("telemetry").unwrap();
        let ring = PolicyKeyRing::from_keys(&[key.public_key()]).unwrap();
        let id = DeviceId::new();
        let mut payload = sample_payload(id, 1);
        payload.spec.telemetry = Some(crate::TelemetryPolicy {
            metrics: Some(crate::MetricsPolicy::default()),
            logs: None,
        });
        let signed = key.sign(&payload).unwrap();
        let verified = ring.verify(&signed, id, 0, Utc::now()).unwrap();
        assert_eq!(verified.spec.telemetry, payload.spec.telemetry);
    }
}
