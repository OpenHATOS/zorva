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
    /// Prefer the server's public enrollment origin over `api_url` when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_public_origin: Option<bool>,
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

/// `WireGuard` peer settings issued with an enrollment code.
///
/// The server signs this payload with its policy signing key, so the agent can
/// verify it with the keys carried in the enrollment code before it changes any
/// network configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardBootstrap {
    /// Device the peer belongs to.
    pub device_id: DeviceId,
    /// Device `WireGuard` public key, Base64 encoded.
    pub device_public_key_b64: String,
    /// Assigned tunnel address in CIDR form, for example `100.64.0.2/32`.
    pub address: String,
    /// Server `WireGuard` public key, Base64 encoded.
    pub server_public_key_b64: String,
    /// Server UDP endpoint, for example `203.0.113.5:51820`.
    pub endpoint: String,
    /// Private HTTPS origin used for sync after the tunnel is up.
    pub private_management_url: String,
    /// Issue time of this payload.
    pub issued_at: DateTime<Utc>,
}

/// Signed [`WireGuardBootstrap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedWireGuardBootstrap {
    /// Bootstrap payload.
    pub payload: WireGuardBootstrap,
    /// Signing key identifier.
    pub key_id: String,
    /// Base64-encoded Ed25519 signature over the canonical JSON payload.
    pub signature_b64: String,
}

/// Returns the deterministic mesh slot for a device.
///
/// This hash does not reserve an address and different devices can have the same slot.
/// Do not use it as a uniqueness guarantee for peer provisioning.
#[must_use]
pub fn mesh_slot(device_id: DeviceId) -> u32 {
    let uuid = device_id.as_uuid();
    let bytes = uuid.as_bytes();
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) % 65_534
}

/// Signs a [`WireGuardBootstrap`].
///
/// # Errors
///
/// Returns [`crate::PolicyBundleError::SigningFailed`] if serialization fails.
pub fn sign_wireguard_bootstrap(
    signing_key: &crate::PolicySigningKey,
    payload: WireGuardBootstrap,
) -> Result<SignedWireGuardBootstrap, crate::PolicyBundleError> {
    let bytes =
        serde_json::to_vec(&payload).map_err(|_| crate::PolicyBundleError::SigningFailed)?;
    Ok(SignedWireGuardBootstrap {
        signature_b64: signing_key.sign_raw(&bytes),
        key_id: signing_key.key_id().to_owned(),
        payload,
    })
}

/// Verifies a [`SignedWireGuardBootstrap`] against a key ring.
///
/// # Errors
///
/// Returns [`crate::PolicyBundleError`] if the signature does not verify.
pub fn verify_wireguard_bootstrap(
    keyring: &crate::PolicyKeyRing,
    bootstrap: &SignedWireGuardBootstrap,
) -> Result<(), crate::PolicyBundleError> {
    let bytes = serde_json::to_vec(&bootstrap.payload)
        .map_err(|err| crate::PolicyBundleError::InvalidPayload(err.to_string()))?;
    keyring.verify_raw(&bootstrap.key_id, &bytes, &bootstrap.signature_b64)
}

/// Maximum number of check lines a preview lists. The full pack stays on the server.
pub const ENROLLMENT_PREVIEW_MAX_CHECKS: usize = 64;

/// One check that the default pack assigns to a newly enrolled device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentPreviewCheck {
    /// Effective check mode.
    pub mode: crate::CheckMode,
    /// Effective check parameters.
    pub params: std::collections::BTreeMap<String, crate::ParamValue>,
    /// Stable check identifier, for example `windows.firewall.enabled`.
    pub check_id: String,
    /// Short title shown to the administrator who reviews the policy.
    pub title: String,
}

/// Check pack that a code assigns to newly enrolled devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentPreviewPack {
    /// Fingerprint of every resolved check, including settings beyond the display limit.
    pub fingerprint: String,
    /// Pack identifier.
    pub pack_id: String,
    /// Pack version.
    pub pack_version: String,
    /// Number of checks in the pack.
    pub check_count: u32,
    /// First checks of the pack, capped at [`ENROLLMENT_PREVIEW_MAX_CHECKS`].
    pub checks: Vec<EnrollmentPreviewCheck>,
}

/// What an enrollment code will do, shown to an administrator before anything is changed.
///
/// The server builds this view without redeeming the code. The agent shows it and
/// binds the administrator's confirmation to its [`EnrollmentPreview::digest_sha256`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentPreview {
    /// Management server origin that the device will trust, for example `https://mdm.example.com`.
    pub manager_origin: String,
    /// Lowercase hex SHA-256 fingerprint of the pinned management CA.
    pub ca_fingerprint_sha256: String,
    /// Key identifiers of the Ed25519 keys that verify signed policy.
    pub policy_key_ids: Vec<String>,
    /// Default check pack, when the code assigns one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_pack: Option<EnrollmentPreviewPack>,
    /// When the code stops being accepted.
    pub expires_at: DateTime<Utc>,
    /// Number of redemptions that remain for the code.
    pub uses_remaining: u32,
}

impl EnrollmentPreview {
    /// Returns the lowercase hex SHA-256 digest of the canonical JSON form.
    ///
    /// Two previews have the same digest only when every field matches. The agent
    /// compares the digest that the administrator confirmed with a fresh preview.
    #[must_use]
    pub fn digest_sha256(&self) -> String {
        // Serializing this plain struct cannot fail, so an empty input is never a valid digest.
        let json = serde_json::to_vec(self).unwrap_or_default();
        sha256_fingerprint_hex(&json)
    }
}

/// Request body for `POST /api/v1/enroll/preview`. The request never redeems the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentPreviewRequest {
    /// Enrollment token from the code bundle.
    pub token: String,
    /// Pinned CA fingerprint, verified by the server before it answers.
    pub ca_fingerprint_sha256: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceCa, PolicySigningKey};

    fn sample_preview() -> EnrollmentPreview {
        EnrollmentPreview {
            manager_origin: "https://mdm.example.com".to_owned(),
            ca_fingerprint_sha256: "ab".repeat(32),
            policy_key_ids: vec!["policy-1".to_owned()],
            default_pack: Some(EnrollmentPreviewPack {
                fingerprint: "aa".repeat(32),
                pack_id: "home-baseline".to_owned(),
                pack_version: "1.0.0".to_owned(),
                check_count: 1,
                checks: vec![EnrollmentPreviewCheck {
                    mode: crate::CheckMode::Report,
                    params: std::collections::BTreeMap::new(),
                    check_id: "windows.firewall.enabled".to_owned(),
                    title: "Firewall is on".to_owned(),
                }],
            }),
            expires_at: DateTime::parse_from_rfc3339("2026-12-31T00:00:00Z")
                .expect("time")
                .with_timezone(&Utc),
            uses_remaining: 1,
        }
    }

    #[test]
    fn preview_digest_is_stable_for_an_identical_preview() {
        assert_eq!(
            sample_preview().digest_sha256(),
            sample_preview().digest_sha256()
        );
    }

    #[test]
    fn preview_digest_changes_when_the_manager_or_policy_changes() {
        let base = sample_preview().digest_sha256();

        let mut changed = sample_preview();
        let check = &mut changed.default_pack.as_mut().unwrap().checks[0];
        check.mode = crate::CheckMode::Enforce;
        assert_ne!(changed.digest_sha256(), base);
        let mut changed = sample_preview();
        changed.default_pack.as_mut().unwrap().checks[0]
            .params
            .insert("days".into(), crate::ParamValue::Int(7));
        assert_ne!(changed.digest_sha256(), base);
        let mut other_manager = sample_preview();
        other_manager.manager_origin = "https://mdm.attacker.example".to_owned();
        assert_ne!(other_manager.digest_sha256(), base);

        let mut other_policy = sample_preview();
        other_policy.default_pack = None;
        assert_ne!(other_policy.digest_sha256(), base);

        let mut other_check = sample_preview();
        other_check.default_pack.as_mut().expect("pack").checks[0].check_id =
            "windows.defender.realtime".to_owned();
        assert_ne!(other_check.digest_sha256(), base);
    }

    #[test]
    fn preview_round_trips_and_omits_an_absent_pack() {
        let mut preview = sample_preview();
        preview.default_pack = None;
        let json = serde_json::to_string(&preview).expect("serialize");
        assert!(!json.contains("default_pack"));
        let back: EnrollmentPreview = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, preview);
    }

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

    #[test]
    fn wireguard_bootstrap_signature_binds_the_peer() {
        let key = PolicySigningKey::generate("wg-1").expect("key");
        let ring = crate::PolicyKeyRing::from_keys(&[key.public_key()]).expect("ring");
        let device = DeviceId::new();
        let payload = WireGuardBootstrap {
            device_id: device,
            device_public_key_b64: "ZGV2aWNlLWtleQ==".to_owned(),
            address: "100.64.0.2/32".to_owned(),
            server_public_key_b64: "c2VydmVyLWtleQ==".to_owned(),
            endpoint: "203.0.113.5:51820".to_owned(),
            private_management_url: "https://zorva.internal".to_owned(),
            issued_at: Utc::now(),
        };
        let mut signed = sign_wireguard_bootstrap(&key, payload.clone()).expect("sign");
        assert_eq!(signed.key_id, "wg-1");
        verify_wireguard_bootstrap(&ring, &signed).expect("verify");

        signed.payload.address = "100.64.9.9/32".to_owned();
        assert!(verify_wireguard_bootstrap(&ring, &signed).is_err());
    }

    #[test]
    fn mesh_slot_is_stable_per_device() {
        let device = DeviceId::new();
        assert_eq!(mesh_slot(device), mesh_slot(device));
        assert!(mesh_slot(device) < 65_534);
        assert_ne!(mesh_slot(device), mesh_slot(DeviceId::new()));
    }
}
