use crate::DeviceId;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Nonce length in bytes for AES-256-GCM recovery key sealing.
const AES_GCM_NONCE_LEN: usize = 12;

/// Error returned when sealing or opening an escrowed recovery key fails.
#[derive(Debug, Error)]
pub enum EscrowCryptoError {
    /// AEAD sealing, decryption, or nonce generation error.
    #[error("escrow crypto error: {0}")]
    Crypto(String),
}

/// Disk encryption backend detected for a mounted filesystem or block volume.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionBackend {
    /// Standard Linux Unified Key Setup v2 (`cryptsetup`).
    Luks2,
    /// Fedora 45 Stratis encrypted storage pool (`stratis`).
    Stratis,
    /// No block-level encryption detected.
    Unencrypted,
    /// Backend could not be determined cleanly.
    #[default]
    Unknown,
}

/// Encryption posture of a single volume or mount point (e.g., `/` or `/home`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeEncryptionStatus {
    /// Target mount point (e.g., `/`, `/home`).
    pub mount_point: String,
    /// Underlying block device or mapper path.
    pub device_path: String,
    /// Detected encryption backend.
    pub backend: EncryptionBackend,
    /// Whether the volume is encrypted at rest.
    pub encrypted: bool,
    /// Active cipher suite when known (e.g., `aes-xts-plain64`).
    #[serde(default)]
    pub cipher: Option<String>,
    /// Number of active keyslots on the encrypted volume, if known.
    #[serde(default)]
    pub keyslot_count: Option<u32>,
    /// Whether a TPM 2.0 auto-unlock token/keyslot (`systemd-cryptenroll` / `clevis`) is present.
    #[serde(default)]
    pub tpm2_bound: bool,
    /// Whether Clevis Tang/TPM binding is present.
    #[serde(default)]
    pub clevis_bound: bool,
    /// Stratis pool name when [`EncryptionBackend::Stratis`] is used.
    #[serde(default)]
    pub stratis_pool: Option<String>,
}

/// Fleet-reportable full-disk encryption posture across LUKS2 and Stratis volumes.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent disk encryption posture flags serialized as JSON booleans"
)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskEncryptionPosture {
    /// Whether the root filesystem (`/`) is encrypted.
    #[serde(default)]
    pub root_encrypted: bool,
    /// Whether `/home` (explicit mount or inheriting encrypted `/`) is encrypted.
    #[serde(default)]
    pub home_encrypted: bool,
    /// Whether at least one encrypted volume has TPM 2.0 auto-unlock bound.
    #[serde(default)]
    pub tpm2_auto_unlock: bool,
    /// Whether disk encryption policy requirements are satisfied.
    #[serde(default)]
    pub compliant: bool,
    /// Per-volume encryption inspection details.
    #[serde(default)]
    pub volumes: Vec<VolumeEncryptionStatus>,
    /// Human-readable diagnostic or compliance notes.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Request submitted by a device agent to escrow a LUKS2 or Stratis recovery key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowRecoveryKeyRequest {
    /// Logical keyslot or Stratis key description (e.g., `mdm-recovery-2026`).
    pub key_id: String,
    /// Target volume or pool identifier (e.g., `/dev/nvme0n1p3` or `pool-main`).
    pub volume_path: String,
    /// Encryption backend (`luks2` or `stratis`).
    pub backend: EncryptionBackend,
    /// Plaintext recovery key material (encrypted at rest by `mdm-api`).
    pub recovery_key: String,
}

/// Confirmation returned after escrowing a recovery key in `mdm-api`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowRecoveryKeyResponse {
    /// Unique escrow record identifier.
    pub escrow_id: String,
    /// Device owning the escrowed key.
    pub device_id: DeviceId,
    /// Logical keyslot or key description.
    pub key_id: String,
    /// Target volume or pool identifier.
    pub volume_path: String,
    /// Encryption backend.
    pub backend: EncryptionBackend,
    /// UTC timestamp when the key was escrowed.
    pub created_at: DateTime<Utc>,
}

/// Administrative request to reveal an escrowed recovery key with mandatory audit context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealRecoveryKeyRequest {
    /// Legacy caller-provided identity. The server records the authenticated session identity.
    pub actor: String,
    /// Ticket or incident justification recorded in the audit log.
    pub reason: String,
}

/// Revealed recovery key returned to an authorized administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealRecoveryKeyResponse {
    /// Escrow record identifier.
    pub escrow_id: String,
    /// Device owning the escrowed key.
    pub device_id: DeviceId,
    /// Logical keyslot or key description.
    pub key_id: String,
    /// Decrypted recovery key material.
    pub recovery_key: String,
    /// UTC timestamp when the reveal event occurred.
    pub revealed_at: DateTime<Utc>,
}

/// Immutable audit log entry recorded whenever an escrowed recovery key is revealed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKeyAuditEvent {
    /// Unique audit event identifier.
    pub event_id: String,
    /// Escrow record identifier.
    pub escrow_id: String,
    /// Device owning the escrowed key.
    pub device_id: DeviceId,
    /// Administrator or service identity that revealed the key.
    pub actor: String,
    /// Justification recorded at reveal time.
    pub reason: String,
    /// UTC timestamp of the reveal event.
    pub revealed_at: DateTime<Utc>,
}

/// Generates a random 256-bit AES-GCM master key for recovery key escrow.
#[must_use]
pub fn generate_escrow_master_key() -> [u8; 32] {
    let mut key = [0_u8; 32];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut key);
    key
}

/// Seals a plaintext recovery key with AES-256-GCM using `master_key` and associated `aad`.
///
/// The returned string is standard Base64 of `nonce (12 bytes) || ciphertext || tag`.
///
/// # Errors
///
/// Returns [`EscrowCryptoError::Crypto`] if random nonce generation or AEAD sealing fails.
pub fn seal_recovery_key(
    master_key: &[u8; 32],
    aad: &[u8],
    plaintext: &str,
) -> Result<String, EscrowCryptoError> {
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0_u8; AES_GCM_NONCE_LEN];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| EscrowCryptoError::Crypto("failed to generate AES-GCM nonce".to_owned()))?;

    let unbound = UnboundKey::new(&AES_256_GCM, master_key)
        .map_err(|_| EscrowCryptoError::Crypto("invalid AES-256-GCM escrow key".to_owned()))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext.as_bytes().to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| EscrowCryptoError::Crypto("AES-256-GCM seal failed".to_owned()))?;

    let mut combined = Vec::with_capacity(AES_GCM_NONCE_LEN + in_out.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&in_out);
    Ok(STANDARD.encode(combined))
}

/// Decrypts a recovery key sealed with [`seal_recovery_key`].
///
/// # Errors
///
/// Returns [`EscrowCryptoError::Crypto`] if Base64 decoding, AEAD authentication, or UTF-8 validation fails.
pub fn open_recovery_key(
    master_key: &[u8; 32],
    aad: &[u8],
    sealed: &str,
) -> Result<String, EscrowCryptoError> {
    let decoded = STANDARD
        .decode(sealed.trim())
        .map_err(|err| EscrowCryptoError::Crypto(format!("invalid escrow base64: {err}")))?;
    if decoded.len() <= AES_GCM_NONCE_LEN {
        return Err(EscrowCryptoError::Crypto(
            "sealed recovery key is truncated".to_owned(),
        ));
    }

    let (nonce_bytes, cipher_slice) = decoded.split_at(AES_GCM_NONCE_LEN);
    let nonce_arr: [u8; AES_GCM_NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| EscrowCryptoError::Crypto("invalid nonce length".to_owned()))?;

    let unbound = UnboundKey::new(&AES_256_GCM, master_key)
        .map_err(|_| EscrowCryptoError::Crypto("invalid AES-256-GCM escrow key".to_owned()))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_arr);

    let mut in_out = cipher_slice.to_vec();
    let plain = key
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| {
            EscrowCryptoError::Crypto("recovery key authentication/decryption failed".to_owned())
        })?;
    let plain_str = std::str::from_utf8(plain).map_err(|err| {
        EscrowCryptoError::Crypto(format!("decrypted recovery key is not UTF-8: {err}"))
    })?;
    Ok(plain_str.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_key_seal_and_open_round_trip() {
        let master_key = [0x42_u8; 32];
        let aad = b"device-123:/dev/nvme0n1p3";
        let secret = "123456-789012-345678-901234-567890";
        let sealed = seal_recovery_key(&master_key, aad, secret).expect("seal should succeed");
        assert_ne!(sealed, secret);
        let opened = open_recovery_key(&master_key, aad, &sealed).expect("open should succeed");
        assert_eq!(opened, secret);
        assert!(open_recovery_key(&master_key, b"wrong-aad", &sealed).is_err());
    }
}
