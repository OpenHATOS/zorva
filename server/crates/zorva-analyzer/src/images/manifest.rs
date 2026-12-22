//! Guest image manifest types and Ed25519 signature helpers.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use zorva_core::deep_scan::Sha256Hex;

use super::ImageError;

/// Current guest image manifest schema version.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Guest image of a run type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageName {
    /// Image with the static tools. It never starts a sample.
    Static,
    /// Image that starts the sample.
    Dynamic,
}

impl ImageName {
    /// Name in the manifest and in file names.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Dynamic => "dynamic",
        }
    }

    /// Manifest file name in the image directory.
    #[must_use]
    pub fn manifest_file(self) -> String {
        format!("{}.manifest.json", self.as_str())
    }

    /// Name of the detached signature file in the image directory.
    #[must_use]
    pub fn signature_file(self) -> String {
        format!("{}.manifest.json.sig", self.as_str())
    }
}

impl std::fmt::Display for ImageName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Guest image manifest. The Ed25519 signature covers the exact manifest bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageManifest {
    /// Manifest schema version.
    pub schema_version: u32,
    /// Image name.
    pub name: ImageName,
    /// Image version, for example a build date.
    pub version: String,
    /// Kernel file name inside the image directory.
    pub kernel: String,
    /// SHA-256 of the kernel file.
    pub kernel_sha256: Sha256Hex,
    /// Root file system file name inside the image directory.
    pub rootfs: String,
    /// SHA-256 of the root file system file.
    pub rootfs_sha256: Sha256Hex,
    /// SHA-256 of the guest agent binary.
    pub guest_agent_sha256: Sha256Hex,
    /// Pinned tool versions.
    pub tools: BTreeMap<String, String>,
}

impl ImageManifest {
    /// Validates schema version, names and file fields.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError`] when the schema version or a field is invalid.
    pub fn validate(&self) -> Result<(), ImageError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(ImageError::UnsupportedSchema(self.schema_version));
        }
        if self.version.trim().is_empty()
            || self.version.len() > 128
            || self.version.chars().any(char::is_control)
        {
            return Err(ImageError::InvalidManifest(
                "version must be 1 to 128 characters without control characters".to_owned(),
            ));
        }
        validate_file_name("kernel", &self.kernel)?;
        validate_file_name("rootfs", &self.rootfs)?;
        if self.kernel == self.rootfs {
            return Err(ImageError::InvalidManifest(
                "kernel and rootfs must be different files".to_owned(),
            ));
        }
        for (index, name) in self.tools.keys().enumerate() {
            if name.trim().is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
                return Err(ImageError::InvalidManifest(format!(
                    "tools key {index} is invalid"
                )));
            }
        }
        Ok(())
    }
}

fn validate_file_name(field: &str, value: &str) -> Result<(), ImageError> {
    if value.is_empty()
        || value.len() > 128
        || value.contains(['/', '\\', '\0'])
        || value == "."
        || value == ".."
    {
        return Err(ImageError::InvalidManifest(format!(
            "{field} must be a single file name without a path"
        )));
    }
    let mut components = Path::new(value).components();
    let valid =
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none();
    if !valid {
        return Err(ImageError::InvalidManifest(format!(
            "{field} must be a single file name without a path"
        )));
    }
    Ok(())
}

/// Parses and validates manifest JSON bytes.
///
/// # Errors
///
/// Returns [`ImageError`] when the JSON is invalid, has unknown fields, or
/// fails validation.
pub fn parse_manifest(bytes: &[u8]) -> Result<ImageManifest, ImageError> {
    let manifest: ImageManifest = serde_json::from_slice(bytes)
        .map_err(|error| ImageError::InvalidManifest(error.to_string()))?;
    manifest.validate()?;
    Ok(manifest)
}

/// Verifies a detached Ed25519 signature over the exact manifest bytes.
///
/// # Errors
///
/// Returns [`ImageError`] when the key or signature has the wrong length or the
/// signature is not valid.
pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), ImageError> {
    let key: [u8; 32] = public_key
        .try_into()
        .map_err(|_| ImageError::InvalidPublicKey("public key must be 32 bytes".to_owned()))?;
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| ImageError::InvalidSignature)?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(manifest_bytes, &signature)
        .map_err(|_| ImageError::InvalidSignature)
}

/// Signs manifest bytes with a 32-byte Ed25519 seed. Used by tests and local builds.
///
/// # Errors
///
/// Returns [`ImageError`] when the seed is rejected by `ring`.
pub fn sign_manifest_bytes(
    manifest_bytes: &[u8],
    signing_seed: &[u8; 32],
) -> Result<[u8; 64], ImageError> {
    let key = Ed25519KeyPair::from_seed_unchecked(signing_seed)
        .map_err(|error| ImageError::InvalidSigningKey(error.to_string()))?;
    let signature = key.sign(manifest_bytes);
    let mut output = [0u8; 64];
    output.copy_from_slice(signature.as_ref());
    Ok(output)
}

/// Derives the raw 32-byte Ed25519 public key from a 32-byte seed.
///
/// # Errors
///
/// Returns [`ImageError`] when the seed is rejected by `ring`.
pub fn public_key_from_seed(signing_seed: &[u8; 32]) -> Result<[u8; 32], ImageError> {
    let key = Ed25519KeyPair::from_seed_unchecked(signing_seed)
        .map_err(|error| ImageError::InvalidSigningKey(error.to_string()))?;
    let mut output = [0u8; 32];
    output.copy_from_slice(key.public_key().as_ref());
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr as _;

    fn manifest() -> ImageManifest {
        ImageManifest {
            schema_version: 1,
            name: ImageName::Static,
            version: "2026-12-18".to_owned(),
            kernel: "vmlinux".to_owned(),
            kernel_sha256: Sha256Hex::from_str(&"a".repeat(64)).unwrap(),
            rootfs: "static-rootfs.ext4".to_owned(),
            rootfs_sha256: Sha256Hex::from_str(&"b".repeat(64)).unwrap(),
            guest_agent_sha256: Sha256Hex::from_str(&"c".repeat(64)).unwrap(),
            tools: BTreeMap::new(),
        }
    }

    #[test]
    fn manifest_rejects_unknown_fields_and_path_traversal() {
        let mut m = manifest();
        m.kernel = "../vmlinux".to_owned();
        assert!(matches!(
            m.validate().unwrap_err(),
            ImageError::InvalidManifest(_)
        ));
        m.kernel = "dir/vmlinux".to_owned();
        assert!(matches!(
            m.validate().unwrap_err(),
            ImageError::InvalidManifest(_)
        ));
        let mut json = serde_json::to_value(manifest()).unwrap();
        json["url"] = serde_json::Value::String("https://evil.example/image".to_owned());
        assert!(matches!(
            parse_manifest(&serde_json::to_vec(&json).unwrap()).unwrap_err(),
            ImageError::InvalidManifest(_)
        ));
    }

    #[test]
    fn manifest_rejects_wrong_schema_version() {
        let mut m = manifest();
        m.schema_version = 2;
        assert!(matches!(
            m.validate().unwrap_err(),
            ImageError::UnsupportedSchema(2)
        ));
    }

    #[test]
    fn signature_round_trips() {
        let seed = [7u8; 32];
        let public = public_key_from_seed(&seed).unwrap();
        let bytes = serde_json::to_vec(&manifest()).unwrap();
        let signature = sign_manifest_bytes(&bytes, &seed).unwrap();
        verify_manifest_signature(&bytes, &public, &signature).unwrap();
        let mut changed = bytes.clone();
        changed.push(b' ');
        assert!(matches!(
            verify_manifest_signature(&changed, &public, &signature).unwrap_err(),
            ImageError::InvalidSignature
        ));
        assert!(matches!(
            verify_manifest_signature(&bytes, &public, &signature[..63]).unwrap_err(),
            ImageError::InvalidSignature
        ));
    }
}
