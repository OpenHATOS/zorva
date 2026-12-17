//! Pure-Rust TPM 2.0 / software device identity keys, Ed25519 CSRs, and X.509v3 mTLS PKI.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Datelike as _, Duration as ChronoDuration, Timelike as _, Utc};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::fmt;

use crate::{DeviceId, EnrollmentState, FormFactor, Platform};

const ED25519_SEED_LEN: usize = 32;
/// Longest validity of a device client certificate (30 days).
const MAX_DEVICE_CERT_SECS: u64 = 86_400 * 30;
/// Longest validity of an analysis service client certificate (366 days).
const MAX_SERVICE_CERT_SECS: u64 = 86_400 * 366;
const CSR_DOMAIN_SEPARATOR: &[u8] = b"openhatos-mdm-device-csr-v1\0";
const WIREGUARD_BINDING_DOMAIN: &[u8] = b"zorva-wireguard-bootstrap-v1\0";

/// OID `1.3.101.112` (`id-Ed25519`) encoded as DER OID content bytes.
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// OID `2.5.4.3` (`commonName`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.29.15` (`keyUsage`).
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// OID `2.5.29.17` (`subjectAltName`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// OID `2.5.29.19` (`basicConstraints`).
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// OID `2.5.29.37` (`extKeyUsage`).
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
/// OID `1.3.6.1.5.5.7.3.1` (`id-kp-serverAuth`).
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// OID `1.3.6.1.5.5.7.3.2` (`id-kp-clientAuth`).
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// Errors produced by device identity, CSR verification, or X.509 certificate issuance.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MtlsError {
    /// Key material is malformed or generation failed.
    #[error("invalid identity key: {0}")]
    InvalidKey(String),

    /// Base64 or PEM decoding failed.
    #[error("invalid encoding: {0}")]
    InvalidEncoding(String),

    /// CSR proof-of-possession signature failed verification.
    #[error("invalid device CSR signature")]
    InvalidCsrSignature,

    /// CSR `device_id` does not match the expected device.
    #[error("CSR device mismatch: expected {expected}, got {actual}")]
    DeviceMismatch {
        /// Expected device identifier.
        expected: DeviceId,
        /// Device identifier in the CSR.
        actual: DeviceId,
    },
}

/// Signed device Certificate Signing Request (CSR) proving possession of [`DeviceIdentityKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCsr {
    /// Device requesting certificate issuance or rotation.
    pub device_id: DeviceId,
    /// Base64-encoded 32-byte Ed25519 public key.
    pub public_key_b64: String,
    /// Whether the private key is sealed by hardware TPM 2.0.
    pub tpm_backed: bool,
    /// Base64-encoded Ed25519 signature over `CSR_DOMAIN_SEPARATOR || device_id || public_key || tpm_backed`.
    pub signature_b64: String,
}

/// Request sent by `mdm-serviced` to `POST /api/v1/enroll/csr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsrEnrollRequest {
    /// Device hostname.
    pub hostname: String,
    /// Operating system platform.
    pub platform: Platform,
    /// Physical form factor.
    pub form_factor: FormFactor,
    /// Signed proof-of-possession CSR.
    pub csr: DeviceCsr,
    /// `WireGuard` public key the agent generated before enrollment.
    #[serde(default)]
    pub wireguard_pubkey_b64: Option<String>,
    /// Identity signature over the device ID and `WireGuard` public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard_key_signature_b64: Option<String>,
}

/// Response returned by `POST /api/v1/enroll/csr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsrEnrollResponse {
    /// Confirmed enrollment state.
    pub enrollment: EnrollmentState,
    /// Issued short-lived mTLS client certificate bundle.
    pub certificate: ClientCertBundle,
    /// Signed `WireGuard` peer settings for the first tunnel.
    #[serde(default)]
    pub wireguard_bootstrap: Option<crate::enrollment::SignedWireGuardBootstrap>,
}

/// Request sent by `mdm-serviced` to `POST /api/v1/enroll/renew`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertRenewRequest {
    /// Fingerprint of the currently active client certificate being rotated.
    pub current_fingerprint_sha256: String,
    /// Signed CSR for the new/current device key.
    pub csr: DeviceCsr,
}

/// Response returned by `POST /api/v1/enroll/renew`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertRenewResponse {
    /// Confirmed enrollment state.
    pub enrollment: EnrollmentState,
    /// Newly issued short-lived mTLS client certificate bundle.
    pub certificate: ClientCertBundle,
}

/// Response returned by `POST /api/v1/devices/{id}/revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeDeviceResponse {
    /// Revoked device identifier.
    pub device_id: DeviceId,
    /// Updated enrollment state (`EnrollmentState::Revoked`).
    pub enrollment: EnrollmentState,
    /// Timestamp when revocation took effect.
    pub revoked_at: DateTime<Utc>,
}

/// Issued X.509v3 client certificate and trust anchor returned to `mdm-serviced`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCertBundle {
    /// Hex-encoded X.509 serial number.
    pub serial_hex: String,
    /// Lowercase hex SHA-256 fingerprint of the DER-encoded leaf certificate.
    pub fingerprint_sha256: String,
    /// PEM-encoded X.509v3 client certificate.
    pub cert_pem: String,
    /// PEM-encoded X.509v3 CA trust anchor certificate.
    pub ca_cert_pem: String,
    /// Certificate validity start timestamp.
    pub not_before: DateTime<Utc>,
    /// Certificate validity end timestamp.
    pub not_after: DateTime<Utc>,
}

impl ClientCertBundle {
    /// Returns `true` when the certificate is expired or within 25% of its lifetime from expiry.
    #[must_use]
    pub fn needs_renewal(&self, now: DateTime<Utc>) -> bool {
        if now >= self.not_after {
            return true;
        }
        let total = self.not_after.signed_duration_since(self.not_before);
        let remaining = self.not_after.signed_duration_since(now);
        remaining <= total / 4
    }
}

/// Per-device Ed25519 identity keypair (TPM 2.0-sealed or software fallback).
pub struct DeviceIdentityKey {
    seed: [u8; ED25519_SEED_LEN],
    key_pair: Ed25519KeyPair,
    tpm_backed: bool,
}

impl fmt::Debug for DeviceIdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentityKey")
            .field("tpm_backed", &self.tpm_backed)
            .finish_non_exhaustive()
    }
}

impl DeviceIdentityKey {
    /// Generates a fresh random Ed25519 device identity keypair.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::InvalidKey`] if the system CSPRNG fails.
    pub fn generate(tpm_backed: bool) -> Result<Self, MtlsError> {
        let mut seed = [0u8; ED25519_SEED_LEN];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| MtlsError::InvalidKey("CSPRNG failure".to_owned()))?;
        Self::from_seed_bytes(&seed, tpm_backed)
    }

    /// Restores a [`DeviceIdentityKey`] from a 32-byte Ed25519 seed.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::InvalidKey`] if `seed` is rejected by `ring`.
    pub fn from_seed_bytes(
        seed: &[u8; ED25519_SEED_LEN],
        tpm_backed: bool,
    ) -> Result<Self, MtlsError> {
        let key_pair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| MtlsError::InvalidKey("invalid Ed25519 seed".to_owned()))?;
        Ok(Self {
            seed: *seed,
            key_pair,
            tpm_backed,
        })
    }

    /// Restores a [`DeviceIdentityKey`] from a base64-encoded 32-byte Ed25519 seed.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::InvalidKey`] if `seed_b64` is malformed.
    pub fn from_seed_base64(seed_b64: &str, tpm_backed: bool) -> Result<Self, MtlsError> {
        let decoded = BASE64_STANDARD
            .decode(seed_b64.trim())
            .map_err(|e| MtlsError::InvalidKey(format!("invalid base64 seed: {e}")))?;
        let seed: [u8; ED25519_SEED_LEN] = decoded
            .try_into()
            .map_err(|_| MtlsError::InvalidKey("Ed25519 seed must be 32 bytes".to_owned()))?;
        Self::from_seed_bytes(&seed, tpm_backed)
    }

    /// Exports the 32-byte seed as base64 for sealed storage (`systemd-creds` / `0600` envelope).
    #[must_use]
    pub fn seed_base64(&self) -> String {
        BASE64_STANDARD.encode(self.seed)
    }

    /// Returns whether this identity key is sealed by hardware TPM 2.0.
    #[must_use]
    pub const fn is_tpm_backed(&self) -> bool {
        self.tpm_backed
    }

    /// Exports the private key in PKCS#8 v1 PEM format (`-----BEGIN PRIVATE KEY-----`).
    #[must_use]
    pub fn pkcs8_pem(&self) -> String {
        let mut inner = Vec::with_capacity(2 + ED25519_SEED_LEN);
        inner.push(0x04);
        inner.push(0x20);
        inner.extend_from_slice(&self.seed);

        let alg_id = der_alg_ed25519();
        let version = der_integer(&[0x00]);
        let pk_octet = der_octet_string(&inner);

        let mut seq_body = Vec::new();
        seq_body.extend_from_slice(&version);
        seq_body.extend_from_slice(&alg_id);
        seq_body.extend_from_slice(&pk_octet);
        let pkcs8_der = der_sequence(&seq_body);

        encode_pem("PRIVATE KEY", &pkcs8_der)
    }

    /// Returns the base64-encoded 32-byte Ed25519 public key.
    #[must_use]
    pub fn public_key_b64(&self) -> String {
        BASE64_STANDARD.encode(self.key_pair.public_key().as_ref())
    }

    /// Signs `message` with this Ed25519 identity key and returns standard base64.
    #[must_use]
    pub fn sign_b64(&self, message: &[u8]) -> String {
        BASE64_STANDARD.encode(self.key_pair.sign(message).as_ref())
    }

    /// Signs the `WireGuard` key for this device's bootstrap request.
    ///
    /// # Errors
    /// Returns an error if the `WireGuard` public key is malformed.
    pub fn sign_wireguard_binding(
        &self,
        device_id: DeviceId,
        public_key: &str,
    ) -> Result<String, MtlsError> {
        let message = wireguard_binding_message(device_id, public_key)?;
        Ok(self.sign_b64(&message))
    }

    /// Signs a [`DeviceCsr`] proving possession of this device identity key.
    #[must_use]
    pub fn sign_csr(&self, device_id: DeviceId) -> DeviceCsr {
        let pub_bytes = self.key_pair.public_key().as_ref();
        let msg = build_csr_message(device_id, pub_bytes, self.tpm_backed);
        let sig = self.key_pair.sign(&msg);
        DeviceCsr {
            device_id,
            public_key_b64: BASE64_STANDARD.encode(pub_bytes),
            tpm_backed: self.tpm_backed,
            signature_b64: BASE64_STANDARD.encode(sig.as_ref()),
        }
    }
}

/// Verifies a [`DeviceCsr`] signature and returns the decoded 32-byte Ed25519 public key.
///
/// # Errors
///
/// Returns [`MtlsError`] if encoding, key length, or signature verification fails.
pub fn verify_device_csr(csr: &DeviceCsr) -> Result<Vec<u8>, MtlsError> {
    let pub_bytes = BASE64_STANDARD
        .decode(csr.public_key_b64.trim())
        .map_err(|e| MtlsError::InvalidEncoding(format!("public_key_b64: {e}")))?;
    if pub_bytes.len() != ED25519_SEED_LEN {
        return Err(MtlsError::InvalidKey(format!(
            "Ed25519 public key must be {ED25519_SEED_LEN} bytes"
        )));
    }
    let sig_bytes = BASE64_STANDARD
        .decode(csr.signature_b64.trim())
        .map_err(|e| MtlsError::InvalidEncoding(format!("signature_b64: {e}")))?;

    let msg = build_csr_message(csr.device_id, &pub_bytes, csr.tpm_backed);
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(&msg, &sig_bytes)
        .map_err(|_| MtlsError::InvalidCsrSignature)?;

    Ok(pub_bytes)
}

/// Verifies that the device identity signed the requested `WireGuard` public key.
///
/// # Errors
/// Returns an error if the CSR, `WireGuard` key, or binding signature is invalid.
pub fn verify_wireguard_binding(
    csr: &DeviceCsr,
    public_key: &str,
    signature: &str,
) -> Result<(), MtlsError> {
    let identity_key = verify_device_csr(csr)?;
    let message = wireguard_binding_message(csr.device_id, public_key)?;
    let signature = BASE64_STANDARD
        .decode(signature)
        .map_err(|error| MtlsError::InvalidEncoding(format!("wireguard binding: {error}")))?;
    UnparsedPublicKey::new(&ED25519, identity_key)
        .verify(&message, &signature)
        .map_err(|_| MtlsError::InvalidCsrSignature)
}

fn wireguard_binding_message(device_id: DeviceId, public_key: &str) -> Result<Vec<u8>, MtlsError> {
    let key = BASE64_STANDARD
        .decode(public_key)
        .map_err(|error| MtlsError::InvalidEncoding(format!("WireGuard public key: {error}")))?;
    if key.len() != 32 || key.iter().all(|byte| *byte == 0) {
        return Err(MtlsError::InvalidKey(
            "WireGuard public key must be 32 bytes and not all zero".to_owned(),
        ));
    }
    let mut message = Vec::with_capacity(WIREGUARD_BINDING_DOMAIN.len() + 16 + key.len());
    message.extend_from_slice(WIREGUARD_BINDING_DOMAIN);
    message.extend_from_slice(device_id.as_uuid().as_bytes());
    message.extend_from_slice(&key);
    Ok(message)
}

/// Internal Ed25519 X.509v3 Certificate Authority used by `mdm-api` for mTLS device certificates.
pub struct DeviceCa {
    key_pair: Ed25519KeyPair,
    ca_cert_der: Vec<u8>,
    ca_cert_pem: String,
    ca_subject_der: Vec<u8>,
}

impl fmt::Debug for DeviceCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCa")
            .field("ca_cert_der_len", &self.ca_cert_der.len())
            .finish_non_exhaustive()
    }
}

impl DeviceCa {
    /// Generates a fresh Ed25519 [`DeviceCa`] with a 10-year self-signed root certificate.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::InvalidKey`] if key generation fails.
    pub fn generate() -> Result<Self, MtlsError> {
        let mut seed = [0u8; ED25519_SEED_LEN];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| MtlsError::InvalidKey("CSPRNG failure".to_owned()))?;
        Self::from_seed_bytes(&seed)
    }

    /// Constructs a [`DeviceCa`] from a base64-encoded 32-byte Ed25519 seed.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::InvalidKey`] if the seed is invalid.
    pub fn from_seed_base64(seed_b64: &str) -> Result<Self, MtlsError> {
        let decoded = BASE64_STANDARD
            .decode(seed_b64.trim())
            .map_err(|e| MtlsError::InvalidKey(format!("invalid CA seed base64: {e}")))?;
        let seed: [u8; ED25519_SEED_LEN] = decoded
            .try_into()
            .map_err(|_| MtlsError::InvalidKey("CA Ed25519 seed must be 32 bytes".to_owned()))?;
        Self::from_seed_bytes(&seed)
    }

    /// Constructs a [`DeviceCa`] from a 32-byte Ed25519 seed.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::InvalidKey`] if `ring` rejects the seed.
    pub fn from_seed_bytes(seed: &[u8; ED25519_SEED_LEN]) -> Result<Self, MtlsError> {
        let key_pair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| MtlsError::InvalidKey("invalid CA Ed25519 seed".to_owned()))?;
        let now = Utc::now() - ChronoDuration::minutes(5);
        let not_after = now + ChronoDuration::days(3650);
        let ca_subject_der = der_name_cn("OpenHATOS MDM Device CA");
        let serial = random_serial_bytes()?;
        let ca_cert_der = build_x509_cert(
            &key_pair,
            &serial,
            &ca_subject_der,
            &ca_subject_der,
            now,
            not_after,
            key_pair.public_key().as_ref(),
            CertProfile::Ca,
        );
        let ca_cert_pem = encode_pem("CERTIFICATE", &ca_cert_der);
        Ok(Self {
            key_pair,
            ca_cert_der,
            ca_cert_pem,
            ca_subject_der,
        })
    }

    /// Returns the CA certificate in PEM format.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Returns the CA certificate in DER format.
    #[must_use]
    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    /// Issues a short-lived X.509v3 client authentication certificate for `device_id`.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError`] if `public_key_bytes` is not 32 bytes or serial generation fails.
    pub fn issue_client_cert(
        &self,
        device_id: DeviceId,
        public_key_bytes: &[u8],
        validity_secs: u64,
    ) -> Result<ClientCertBundle, MtlsError> {
        self.issue_capped_client_cert(
            device_id,
            public_key_bytes,
            validity_secs,
            MAX_DEVICE_CERT_SECS,
        )
    }

    /// Issues a client authentication certificate for a sample analysis service.
    ///
    /// The subject is `service_id`. A service certificate may live up to 366 days,
    /// because the analysis service has no unattended renewal in version 1.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError`] if `public_key_bytes` is not 32 bytes or serial generation fails.
    pub fn issue_service_cert(
        &self,
        service_id: uuid::Uuid,
        public_key_bytes: &[u8],
        validity_secs: u64,
    ) -> Result<ClientCertBundle, MtlsError> {
        self.issue_capped_client_cert(
            DeviceId::from_uuid(service_id),
            public_key_bytes,
            validity_secs,
            MAX_SERVICE_CERT_SECS,
        )
    }

    fn issue_capped_client_cert(
        &self,
        device_id: DeviceId,
        public_key_bytes: &[u8],
        validity_secs: u64,
        max_secs: u64,
    ) -> Result<ClientCertBundle, MtlsError> {
        if public_key_bytes.len() != ED25519_SEED_LEN {
            return Err(MtlsError::InvalidKey(
                "client public key must be 32 bytes".to_owned(),
            ));
        }

        let not_before = Utc::now() - ChronoDuration::seconds(30);
        let clamped_secs = i64::try_from(validity_secs.clamp(60, max_secs)).unwrap_or(86_400);
        let not_after = Utc::now() + ChronoDuration::seconds(clamped_secs);

        let serial = random_serial_bytes()?;
        let serial_hex = to_hex(&serial);
        let subject_der = der_name_cn(&device_id.to_string());
        let cert_der = build_x509_cert(
            &self.key_pair,
            &serial,
            &self.ca_subject_der,
            &subject_der,
            not_before,
            not_after,
            public_key_bytes,
            CertProfile::Client,
        );

        let fingerprint_sha256 = to_hex(digest(&SHA256, &cert_der).as_ref());
        let cert_pem = encode_pem("CERTIFICATE", &cert_der);

        Ok(ClientCertBundle {
            serial_hex,
            fingerprint_sha256,
            cert_pem,
            ca_cert_pem: self.ca_cert_pem.clone(),
            not_before,
            not_after,
        })
    }

    /// Issues an X.509v3 server TLS certificate for `localhost` / `127.0.0.1` (for tests/dev).
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError`] if `public_key_bytes` is not 32 bytes or serial generation fails.
    pub fn issue_localhost_server_cert(
        &self,
        public_key_bytes: &[u8],
    ) -> Result<String, MtlsError> {
        if public_key_bytes.len() != ED25519_SEED_LEN {
            return Err(MtlsError::InvalidKey(
                "server public key must be 32 bytes".to_owned(),
            ));
        }
        let not_before = Utc::now() - ChronoDuration::seconds(30);
        let not_after = Utc::now() + ChronoDuration::days(30);
        let serial = random_serial_bytes()?;
        let subject_der = der_name_cn("localhost");
        let der = build_x509_cert(
            &self.key_pair,
            &serial,
            &self.ca_subject_der,
            &subject_der,
            not_before,
            not_after,
            public_key_bytes,
            CertProfile::LocalhostServer,
        );
        Ok(encode_pem("CERTIFICATE", &der))
    }

    /// Issues a short-lived internal TLS leaf certificate from a Base64-encoded public key.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::InvalidEncoding`] or [`MtlsError::InvalidKey`] on invalid input.
    pub fn issue_dns_server_cert_b64(
        &self,
        fqdn: &str,
        public_key_b64: &str,
        ttl_hours: i64,
    ) -> Result<(String, DateTime<Utc>), MtlsError> {
        let bytes = BASE64_STANDARD
            .decode(public_key_b64.trim())
            .map_err(|err| MtlsError::InvalidEncoding(err.to_string()))?;
        self.issue_dns_server_cert(fqdn, &bytes, ttl_hours)
    }

    /// Issues a short-lived internal TLS leaf certificate for a `MagicDNS` FQDN.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::InvalidKey`] if `public_key_bytes` is not 32 bytes.
    pub fn issue_dns_server_cert(
        &self,
        fqdn: &str,
        public_key_bytes: &[u8],
        ttl_hours: i64,
    ) -> Result<(String, DateTime<Utc>), MtlsError> {
        if public_key_bytes.len() != ED25519_SEED_LEN {
            return Err(MtlsError::InvalidKey(
                "server public key must be 32 bytes".to_owned(),
            ));
        }
        let clamped_hours = ttl_hours.clamp(1, 24 * 7);
        let not_before = Utc::now() - ChronoDuration::seconds(30);
        let not_after = Utc::now() + ChronoDuration::hours(clamped_hours);
        let serial = random_serial_bytes()?;
        let subject_der = der_name_cn(fqdn);
        let der = build_x509_cert(
            &self.key_pair,
            &serial,
            &self.ca_subject_der,
            &subject_der,
            not_before,
            not_after,
            public_key_bytes,
            CertProfile::DnsServer(fqdn.to_owned()),
        );
        Ok((encode_pem("CERTIFICATE", &der), not_after))
    }
}

/// Verifies a Base64-encoded Ed25519 signature over `message` using a Base64 public key.
///
/// # Errors
///
/// Returns [`MtlsError`] if decoding or signature verification fails.
pub fn verify_ed25519_b64(
    public_key_b64: &str,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), MtlsError> {
    let pub_bytes = BASE64_STANDARD
        .decode(public_key_b64.trim())
        .map_err(|err| MtlsError::InvalidEncoding(err.to_string()))?;
    if pub_bytes.len() != ED25519_SEED_LEN {
        return Err(MtlsError::InvalidKey(
            "Ed25519 public key must be 32 bytes".to_owned(),
        ));
    }
    let sig_bytes = BASE64_STANDARD
        .decode(signature_b64.trim())
        .map_err(|err| MtlsError::InvalidEncoding(err.to_string()))?;
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(message, &sig_bytes)
        .map_err(|_| MtlsError::InvalidCsrSignature)
}

/// Generates `len` cryptographically random bytes encoded as standard Base64.
#[must_use]
pub fn generate_random_b64(len: usize) -> String {
    let mut buf = vec![0_u8; len];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut buf);
    BASE64_STANDARD.encode(buf)
}

/// Computes the lowercase hex SHA-256 fingerprint of a DER-encoded certificate.
#[must_use]
pub fn sha256_fingerprint_hex(der: &[u8]) -> String {
    to_hex(digest(&SHA256, der).as_ref())
}

#[derive(Clone)]
enum CertProfile {
    Ca,
    Client,
    LocalhostServer,
    DnsServer(String),
}

#[expect(
    clippy::too_many_arguments,
    reason = "X.509 TBS certificate builder takes distinct standard fields"
)]
fn build_x509_cert(
    issuer_key: &Ed25519KeyPair,
    serial: &[u8],
    issuer_der: &[u8],
    subject_der: &[u8],
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    subject_public_key: &[u8],
    profile: CertProfile,
) -> Vec<u8> {
    let mut tbs = Vec::new();
    // [0] EXPLICIT Version = v3 (2)
    tbs.extend_from_slice(&der_explicit_tag(0, &der_integer(&[0x02])));
    // serialNumber
    tbs.extend_from_slice(&der_integer(serial));
    // signature AlgorithmIdentifier (Ed25519)
    tbs.extend_from_slice(&der_alg_ed25519());
    // issuer
    tbs.extend_from_slice(issuer_der);
    // validity
    let mut validity_body = Vec::new();
    validity_body.extend_from_slice(&der_time(not_before));
    validity_body.extend_from_slice(&der_time(not_after));
    tbs.extend_from_slice(&der_sequence(&validity_body));
    // subject
    tbs.extend_from_slice(subject_der);
    // subjectPublicKeyInfo
    let mut spki_body = Vec::new();
    spki_body.extend_from_slice(&der_alg_ed25519());
    spki_body.extend_from_slice(&der_bit_string(0, subject_public_key));
    tbs.extend_from_slice(&der_sequence(&spki_body));
    // [3] EXPLICIT Extensions
    let extensions = build_extensions(profile);
    tbs.extend_from_slice(&der_explicit_tag(3, &extensions));

    let tbs_der = der_sequence(&tbs);
    let sig = issuer_key.sign(&tbs_der);

    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs_der);
    cert_body.extend_from_slice(&der_alg_ed25519());
    cert_body.extend_from_slice(&der_bit_string(0, sig.as_ref()));
    der_sequence(&cert_body)
}

fn build_extensions(profile: CertProfile) -> Vec<u8> {
    let mut exts = Vec::new();
    match profile {
        CertProfile::Ca => {
            // basicConstraints: cA = TRUE (critical)
            exts.extend_from_slice(&der_extension(
                OID_BASIC_CONSTRAINTS,
                true,
                &der_sequence(&[0x01, 0x01, 0xff]),
            ));
            // keyUsage: keyCertSign (5), cRLSign (6) -> 0x06 with 1 unused bit (critical)
            exts.extend_from_slice(&der_extension(
                OID_KEY_USAGE,
                true,
                &der_bit_string(1, &[0x06]),
            ));
        }
        CertProfile::Client => {
            // basicConstraints: cA = FALSE (critical)
            exts.extend_from_slice(&der_extension(
                OID_BASIC_CONSTRAINTS,
                true,
                &der_sequence(&[]),
            ));
            // keyUsage: digitalSignature (0) -> 0x80 with 7 unused bits (critical)
            exts.extend_from_slice(&der_extension(
                OID_KEY_USAGE,
                true,
                &der_bit_string(7, &[0x80]),
            ));
            // extKeyUsage: id-kp-clientAuth
            exts.extend_from_slice(&der_extension(
                OID_EXT_KEY_USAGE,
                false,
                &der_sequence(&der_oid(OID_EKU_CLIENT_AUTH)),
            ));
        }
        CertProfile::LocalhostServer => {
            exts.extend_from_slice(&der_extension(
                OID_BASIC_CONSTRAINTS,
                true,
                &der_sequence(&[]),
            ));
            exts.extend_from_slice(&der_extension(
                OID_KEY_USAGE,
                true,
                &der_bit_string(7, &[0x80]),
            ));
            exts.extend_from_slice(&der_extension(
                OID_EXT_KEY_USAGE,
                false,
                &der_sequence(&der_oid(OID_EKU_SERVER_AUTH)),
            ));
            // SAN: dNSName "localhost" ([2]) + iPAddress 127.0.0.1 ([7])
            let mut san_body = Vec::new();
            san_body.extend_from_slice(&der_tlv(0x82, b"localhost"));
            san_body.extend_from_slice(&der_tlv(0x87, &[127, 0, 0, 1]));
            exts.extend_from_slice(&der_extension(
                OID_SUBJECT_ALT_NAME,
                false,
                &der_sequence(&san_body),
            ));
        }
        CertProfile::DnsServer(fqdn) => {
            exts.extend_from_slice(&der_extension(
                OID_BASIC_CONSTRAINTS,
                true,
                &der_sequence(&[]),
            ));
            exts.extend_from_slice(&der_extension(
                OID_KEY_USAGE,
                true,
                &der_bit_string(7, &[0x80]),
            ));
            exts.extend_from_slice(&der_extension(
                OID_EXT_KEY_USAGE,
                false,
                &der_sequence(&der_oid(OID_EKU_SERVER_AUTH)),
            ));
            let san_body = der_tlv(0x82, fqdn.as_bytes());
            exts.extend_from_slice(&der_extension(
                OID_SUBJECT_ALT_NAME,
                false,
                &der_sequence(&san_body),
            ));
        }
    }
    der_sequence(&exts)
}

fn der_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&der_oid(oid));
    if critical {
        body.extend_from_slice(&[0x01, 0x01, 0xff]);
    }
    body.extend_from_slice(&der_octet_string(value_der));
    der_sequence(&body)
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let mut atv = Vec::new();
    atv.extend_from_slice(&der_oid(OID_COMMON_NAME));
    atv.extend_from_slice(&der_tlv(0x0c, cn.as_bytes()));
    let rdn = der_tlv(0x31, &der_sequence(&atv));
    der_sequence(&rdn)
}

fn der_alg_ed25519() -> Vec<u8> {
    der_sequence(&der_oid(OID_ED25519))
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_sequence(content: &[u8]) -> Vec<u8> {
    der_tlv(0x30, content)
}

fn der_octet_string(content: &[u8]) -> Vec<u8> {
    der_tlv(0x04, content)
}

fn der_bit_string(unused_bits: u8, content: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + content.len());
    buf.push(unused_bits);
    buf.extend_from_slice(content);
    der_tlv(0x03, &buf)
}

fn der_explicit_tag(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, inner)
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    let trimmed = bytes
        .iter()
        .position(|&b| b != 0)
        .map_or(&[0x00][..], |idx| &bytes[idx..]);
    let mut buf = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] >= 0x80 {
        buf.push(0x00);
    }
    buf.extend_from_slice(trimmed);
    der_tlv(0x02, &buf)
}

fn der_time(dt: DateTime<Utc>) -> Vec<u8> {
    if (1950..2050).contains(&dt.year()) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            dt.year() % 100,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x18, s.as_bytes())
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "len < 0x80 guarantees single-byte DER length"
        )]
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "len <= 0xff guarantees 1-byte extended DER length"
        )]
        out.push(len as u8);
    } else {
        out.push(0x82);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "DER lengths in this module fit in u16"
        )]
        {
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
    }
    out.extend_from_slice(content);
    out
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    use std::fmt::Write as _;
    let b64 = BASE64_STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

fn random_serial_bytes() -> Result<Vec<u8>, MtlsError> {
    let mut buf = [0u8; 16];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| MtlsError::InvalidKey("CSPRNG failure".to_owned()))?;
    buf[0] &= 0x7f;
    if buf[0] == 0 {
        buf[0] = 0x01;
    }
    Ok(buf.to_vec())
}

fn build_csr_message(device_id: DeviceId, public_key: &[u8], tpm_backed: bool) -> Vec<u8> {
    let mut msg = Vec::with_capacity(CSR_DOMAIN_SEPARATOR.len() + 16 + public_key.len() + 1);
    msg.extend_from_slice(CSR_DOMAIN_SEPARATOR);
    msg.extend_from_slice(device_id.as_uuid().as_bytes());
    msg.extend_from_slice(public_key);
    msg.push(u8::from(tpm_backed));
    msg
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_binding_rejects_changed_key_device_and_signer() {
        let identity = DeviceIdentityKey::generate(false).unwrap();
        let other = DeviceIdentityKey::generate(false).unwrap();
        let device = DeviceId::new();
        let key = BASE64_STANDARD.encode([1_u8; 32]);
        let proof = identity.sign_wireguard_binding(device, &key).unwrap();
        let csr = identity.sign_csr(device);
        verify_wireguard_binding(&csr, &key, &proof).unwrap();
        assert!(
            verify_wireguard_binding(&csr, &BASE64_STANDARD.encode([2_u8; 32]), &proof).is_err()
        );
        assert!(
            verify_wireguard_binding(&identity.sign_csr(DeviceId::new()), &key, &proof).is_err()
        );
        assert!(verify_wireguard_binding(&other.sign_csr(device), &key, &proof).is_err());
        assert!(
            identity
                .sign_wireguard_binding(device, &BASE64_STANDARD.encode([0_u8; 32]))
                .is_err()
        );
    }

    #[test]
    fn csr_sign_and_verify_round_trip() {
        let key = DeviceIdentityKey::generate(true).expect("generate identity key");
        let device_id = DeviceId::new();
        let csr = key.sign_csr(device_id);
        let pubkey = verify_device_csr(&csr).expect("verify CSR");
        assert_eq!(pubkey.len(), 32);

        let mut tampered = csr;
        tampered.tpm_backed = false;
        assert_eq!(
            verify_device_csr(&tampered),
            Err(MtlsError::InvalidCsrSignature)
        );
    }

    #[test]
    fn ca_issues_valid_client_cert_and_detects_renewal_window() {
        let ca = DeviceCa::generate().expect("generate CA");
        let key = DeviceIdentityKey::generate(false).expect("generate key");
        let device_id = DeviceId::new();
        let csr = key.sign_csr(device_id);
        let pubkey = verify_device_csr(&csr).expect("verify CSR");

        let bundle = ca
            .issue_client_cert(device_id, &pubkey, 3600)
            .expect("issue client cert");
        assert!(bundle.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(bundle.ca_cert_pem.contains("BEGIN CERTIFICATE"));
        assert_eq!(bundle.fingerprint_sha256.len(), 64);

        let now = Utc::now();
        assert!(!bundle.needs_renewal(now));
        assert!(bundle.needs_renewal(bundle.not_after - ChronoDuration::seconds(60)));
        assert!(bundle.needs_renewal(bundle.not_after + ChronoDuration::seconds(1)));
    }

    #[test]
    fn service_certificates_may_live_a_year_and_device_certificates_only_thirty_days() {
        let ca = DeviceCa::generate().expect("generate CA");
        let key = DeviceIdentityKey::generate(false).expect("generate key");
        let id = DeviceId::new();
        let pubkey = verify_device_csr(&key.sign_csr(id)).expect("verify CSR");
        let year = 365 * 86_400;

        let service = ca
            .issue_service_cert(id.as_uuid(), &pubkey, year)
            .expect("issue service cert");
        let device = ca
            .issue_client_cert(id, &pubkey, year)
            .expect("issue device cert");
        let days = |bundle: &ClientCertBundle| (bundle.not_after - Utc::now()).num_days();
        assert!(days(&service) >= 364, "{}", days(&service));
        assert!(days(&device) <= 30, "{}", days(&device));
        let capped = ca
            .issue_service_cert(id.as_uuid(), &pubkey, 10 * year)
            .expect("issue capped cert");
        assert!(days(&capped) <= 366);
    }
}
