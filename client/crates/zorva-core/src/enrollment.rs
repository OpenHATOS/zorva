use crate::{DeviceId, TrustedPolicyKey, sha256_fingerprint_hex};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Prefix identifying compact `OpenHATOS` MDM enrollment codes.
pub const ENROLLMENT_CODE_PREFIX: &str = "mdm-enroll:";

/// Self-contained enrollment bundle shared via `mdm enroll <code>` or QR code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentCodeBundle {
    /// Control-plane base URL.
    pub api_url: String,
    /// Pinned SHA-256 fingerprint (lowercase hex) of the server's root CA DER.
    pub ca_fingerprint_sha256: String,
    /// Trusted Ed25519 policy verification keys.
    #[serde(default)]
    pub trusted_policy_keys: Vec<TrustedPolicyKey>,
    /// Single- or multi-use opaque enrollment secret.
    pub token: String,
}

impl EnrollmentCodeBundle {
    /// Encodes this bundle into a compact `mdm-enroll:<base64url>` string.
    ///
    /// # Errors
    ///
    /// Returns an error string if JSON serialization fails.
    pub fn encode_compact(&self) -> Result<String, String> {
        let json = serde_json::to_vec(self).map_err(|e| format!("encode enrollment code: {e}"))?;
        Ok(format!(
            "{ENROLLMENT_CODE_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(json)
        ))
    }

    /// Decodes a compact `mdm-enroll:<base64url>` string.
    ///
    /// # Errors
    ///
    /// Returns an error string if the prefix, base64url encoding, or JSON payload is invalid.
    pub fn decode_compact(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let encoded = trimmed
            .strip_prefix(ENROLLMENT_CODE_PREFIX)
            .ok_or_else(|| format!("enrollment code must start with '{ENROLLMENT_CODE_PREFIX}'"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| format!("invalid enrollment code base64: {e}"))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid enrollment code payload: {e}"))
    }
}

/// Admin request to create a single-use or multi-use enrollment code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateEnrollmentCodeRequest {
    /// Maximum allowed enrollments (`default = 1`, must be >= 1).
    #[serde(default)]
    pub max_uses: Option<u32>,
    /// Required validity duration in hours (`1..=720`, defaults to 24h if omitted).
    #[serde(default)]
    pub expires_in_hours: Option<i64>,
    /// Optional default check pack ID assigned automatically to newly enrolled devices.
    #[serde(default)]
    pub default_pack_id: Option<String>,
    /// Optional explicit public API URL embedded in `compact_code`.
    #[serde(default)]
    pub api_url: Option<String>,
}

/// Public view of an enrollment code (raw `compact_code` is only returned on creation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentCodeView {
    /// Unique code identifier.
    pub code_id: String,
    /// Maximum number of enrollments permitted.
    pub max_uses: u32,
    /// Number of times this code has been redeemed.
    pub used_count: u32,
    /// Default check pack ID assigned on enrollment.
    #[serde(default)]
    pub default_pack_id: Option<String>,
    /// Admin who issued the code.
    pub created_by: String,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Expiration timestamp (UTC).
    pub expires_at: DateTime<Utc>,
    /// Optional revocation timestamp (UTC).
    #[serde(default)]
    pub revoked_at: Option<DateTime<Utc>>,
    /// Compact `mdm-enroll:...` bundle string (present only immediately upon creation).
    #[serde(default)]
    pub compact_code: Option<String>,
}

/// Device request redeeming an enrollment code token at `POST /api/v1/enroll/code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeEnrollRequest {
    /// Enrolling device identifier.
    pub device_id: DeviceId,
    /// Device hostname.
    pub hostname: String,
    /// Enrollment token extracted from the code bundle.
    pub token: String,
    /// Optional pinned CA fingerprint verified by the server before enrollment completes.
    #[serde(default)]
    pub ca_fingerprint_sha256: Option<String>,
}

/// Verifies a DER certificate against an expected lowercase hex SHA-256 fingerprint.
///
/// # Errors
///
/// Returns an error message explaining the mismatch if the pinned fingerprint differs.
pub fn verify_ca_pin_sha256(ca_der: &[u8], expected_hex: &str) -> Result<(), String> {
    let actual = sha256_fingerprint_hex(ca_der);
    let normalized = expected_hex.trim().to_ascii_lowercase().replace(':', "");
    if actual != normalized {
        return Err(format!(
            "CA fingerprint mismatch: expected {normalized}, got {actual}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceCa, PolicySigningKey};

    #[test]
    fn compact_enrollment_code_round_trip_and_ca_pin_check() {
        let ca = DeviceCa::generate().expect("ca");
        let fp = sha256_fingerprint_hex(ca.ca_cert_der());
        let pk = PolicySigningKey::generate("k1").expect("key").public_key();
        let bundle = EnrollmentCodeBundle {
            api_url: "https://mdm.example.com".to_owned(),
            ca_fingerprint_sha256: fp.clone(),
            trusted_policy_keys: vec![pk],
            token: "tok-abc123".to_owned(),
        };
        let encoded = bundle.encode_compact().expect("encode");
        assert!(encoded.starts_with(ENROLLMENT_CODE_PREFIX));
        let decoded = EnrollmentCodeBundle::decode_compact(&encoded).expect("decode");
        assert_eq!(decoded, bundle);

        assert!(verify_ca_pin_sha256(ca.ca_cert_der(), &fp).is_ok());
        assert!(verify_ca_pin_sha256(ca.ca_cert_der(), "0000").is_err());
    }
}
