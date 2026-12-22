//! Analysis service identity files: age X25519 key and Ed25519 mTLS key.
//!
//! The identity directory has mode `0700`. The private files `age-identity.txt`
//! and `client.key`, and the certificate files `client.crt` and `ca.pem`, have
//! mode `0600`. [`Identity::load`] rejects a missing file, a symlink or a wrong
//! mode.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret as _;
use age::x25519;
use thiserror::Error;
use zorva_core::DeviceIdentityKey;

/// File name of the age X25519 secret identity.
pub const AGE_IDENTITY_FILE: &str = "age-identity.txt";
/// File name of the Ed25519 TLS client private key in PKCS#8 PEM.
pub const CLIENT_KEY_FILE: &str = "client.key";
/// File name of the TLS client certificate in PEM.
pub const CLIENT_CERT_FILE: &str = "client.crt";
/// File name of the server CA certificate in PEM.
pub const CA_FILE: &str = "ca.pem";

const IDENTITY_FILES: [&str; 4] = [
    AGE_IDENTITY_FILE,
    CLIENT_KEY_FILE,
    CLIENT_CERT_FILE,
    CA_FILE,
];
const STATE_DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// Identity error.
#[derive(Debug, Error)]
pub enum IdentityError {
    /// An identity file is missing.
    #[error("identity file is missing: {0}")]
    MissingFile(PathBuf),
    /// A path has the wrong file type.
    #[error("identity path has an invalid file type: {0}")]
    InvalidFileType(PathBuf),
    /// The state directory is not a real directory.
    #[error("identity directory is not a real directory: {0}")]
    InvalidDirectory(PathBuf),
    /// A directory or file has the wrong permissions.
    #[error("permissions of {path} are {actual:04o}, expected {expected:04o}")]
    InvalidPermissions {
        /// Path with the wrong mode.
        path: PathBuf,
        /// Actual permission bits.
        actual: u32,
        /// Expected permission bits.
        expected: u32,
    },
    /// The age identity cannot be parsed.
    #[error("invalid age identity: {0}")]
    InvalidAgeIdentity(String),
    /// An identity field is empty.
    #[error("identity field is empty: {0}")]
    EmptyField(&'static str),
    /// The identity already exists.
    #[error("identity already exists in {0}")]
    AlreadyExists(PathBuf),
    /// Key generation failed.
    #[error("cannot generate identity key: {0}")]
    KeyGeneration(String),
    /// File system access failed.
    #[error("cannot access {path}: {source}")]
    Io {
        /// Path of the failed operation.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

fn io_error(path: &Path, source: std::io::Error) -> IdentityError {
    IdentityError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// A generated analysis service identity, not yet saved.
pub struct GeneratedIdentity {
    age_secret: String,
    age_recipient: String,
    public_key_b64: String,
    client_key_pem: String,
}

impl fmt::Debug for GeneratedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedIdentity")
            .field("age_recipient", &self.age_recipient)
            .field("age_secret", &"[REDACTED]")
            .field("public_key_b64", &self.public_key_b64)
            .field("client_key_pem", &"[REDACTED]")
            .finish()
    }
}

#[expect(
    deprecated,
    reason = "RFC-0010 section 6.4 uses age X25519 recipients for sample encryption"
)]
fn generate_age_identity() -> x25519::Identity {
    x25519::Identity::generate()
}

impl GeneratedIdentity {
    /// Generates a new age X25519 identity and Ed25519 TLS key pair.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::KeyGeneration`] when key generation fails.
    pub fn generate() -> Result<Self, IdentityError> {
        let age_identity = generate_age_identity();
        let age_secret = age_identity.to_string().expose_secret().to_owned();
        let age_recipient = age_identity.to_public().to_string();
        let client_key = DeviceIdentityKey::generate(false)
            .map_err(|error| IdentityError::KeyGeneration(error.to_string()))?;
        Ok(Self {
            age_secret,
            age_recipient,
            public_key_b64: client_key.public_key_b64(),
            client_key_pem: client_key.pkcs8_pem(),
        })
    }

    /// Returns the age secret identity string.
    #[must_use]
    pub fn age_secret(&self) -> &str {
        &self.age_secret
    }

    /// Returns the age public recipient (`age1...`).
    #[must_use]
    pub fn age_recipient(&self) -> &str {
        &self.age_recipient
    }

    /// Returns the Base64 Ed25519 public key for `public_key_b64`.
    #[must_use]
    pub fn public_key_b64(&self) -> &str {
        &self.public_key_b64
    }

    /// Returns the Ed25519 private key in PKCS#8 PEM.
    #[must_use]
    pub fn client_key_pem(&self) -> &str {
        &self.client_key_pem
    }
}

/// A loaded analysis service identity.
pub struct Identity {
    age_secret: String,
    age_recipient: String,
    client_key_pem: String,
    client_cert_pem: String,
    ca_pem: String,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("age_recipient", &self.age_recipient)
            .field("age_secret", &"[REDACTED]")
            .field("client_key_pem", &"[REDACTED]")
            .field("client_cert_pem_len", &self.client_cert_pem.len())
            .field("ca_pem_len", &self.ca_pem.len())
            .finish()
    }
}

impl Identity {
    /// Returns `true` when any identity file exists in `state_dir`.
    #[must_use]
    pub fn exists(state_dir: &Path) -> bool {
        IDENTITY_FILES
            .iter()
            .any(|name| fs::symlink_metadata(state_dir.join(name)).is_ok())
    }

    /// Saves a generated identity and the certificate response to `state_dir`.
    ///
    /// This creates the state directory with mode `0700` and refuses to
    /// overwrite an existing identity.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError`] when an identity exists, the directory cannot
    /// be created, or a file cannot be written.
    pub fn write_new(
        state_dir: &Path,
        generated: &GeneratedIdentity,
        client_cert_pem: &str,
        ca_pem: &str,
    ) -> Result<Self, IdentityError> {
        if Self::exists(state_dir) {
            return Err(IdentityError::AlreadyExists(state_dir.to_path_buf()));
        }
        if generated.age_secret().is_empty() {
            return Err(IdentityError::EmptyField("age_identity"));
        }
        if generated.client_key_pem().is_empty() {
            return Err(IdentityError::EmptyField("client_key"));
        }
        if client_cert_pem.trim().is_empty() {
            return Err(IdentityError::EmptyField("client_cert"));
        }
        if ca_pem.trim().is_empty() {
            return Err(IdentityError::EmptyField("ca_cert"));
        }
        prepare_state_dir(state_dir)?;

        let entries = [
            (AGE_IDENTITY_FILE, generated.age_secret()),
            (CLIENT_KEY_FILE, generated.client_key_pem()),
            (CLIENT_CERT_FILE, client_cert_pem),
            (CA_FILE, ca_pem),
        ];
        let mut created = Vec::with_capacity(entries.len());
        for (name, data) in entries {
            let path = state_dir.join(name);
            if let Err(error) = write_file_new(&path, data.as_bytes()) {
                for path in created {
                    let _ = fs::remove_file(path);
                }
                return Err(error);
            }
            created.push(path);
        }
        let loaded = Self::load(state_dir);
        if loaded.is_err() {
            for path in created {
                let _ = fs::remove_file(path);
            }
        }
        loaded
    }

    /// Makes sure that `state_dir` is, or can become, a writable directory. The
    /// check leaves no files.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError`] when the path is not a directory or a file
    /// cannot be written.
    pub fn check_destination(state_dir: &Path) -> Result<(), IdentityError> {
        let mut existing = state_dir;
        loop {
            match fs::symlink_metadata(existing) {
                Ok(metadata) => {
                    // A parent directory can be a link, the state directory not.
                    let is_dir = metadata.is_dir() || (existing != state_dir && existing.is_dir());
                    if !is_dir {
                        return Err(IdentityError::InvalidDirectory(existing.to_path_buf()));
                    }
                    break;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    existing = match existing.parent() {
                        Some(parent) if !parent.as_os_str().is_empty() => parent,
                        _ => Path::new("."),
                    };
                }
                Err(error) => return Err(io_error(existing, error)),
            }
        }
        let probe = existing.join(format!(".zorva-analyzer-{}", std::process::id()));
        write_file_new(&probe, b"")?;
        fs::remove_file(&probe).map_err(|error| io_error(&probe, error))
    }

    /// Loads and validates the identity in `state_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError`] when a file is missing, a path is a symlink or
    /// wrong file type, a permission mode is wrong, or the age identity cannot
    /// be parsed.
    pub fn load(state_dir: &Path) -> Result<Self, IdentityError> {
        check_state_dir(state_dir)?;
        let age_identity = read_identity_file(state_dir, AGE_IDENTITY_FILE)?;
        let client_key_pem = read_identity_file(state_dir, CLIENT_KEY_FILE)?;
        let client_cert_pem = read_identity_file(state_dir, CLIENT_CERT_FILE)?;
        let ca_pem = read_identity_file(state_dir, CA_FILE)?;
        let parsed_age: x25519::Identity = age_identity
            .trim()
            .parse()
            .map_err(|error: &str| IdentityError::InvalidAgeIdentity(error.to_owned()))?;
        let age_recipient = parsed_age.to_public().to_string();
        Ok(Self {
            age_secret: age_identity,
            age_recipient,
            client_key_pem,
            client_cert_pem,
            ca_pem,
        })
    }

    /// Returns the age public recipient (`age1...`).
    #[must_use]
    pub fn age_recipient(&self) -> &str {
        &self.age_recipient
    }

    /// Returns the age secret identity string.
    #[must_use]
    pub fn age_identity_secret(&self) -> &str {
        &self.age_secret
    }

    /// Parses the stored age identity for decryption.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::InvalidAgeIdentity`] when the stored value is invalid.
    pub fn age_identity(&self) -> Result<x25519::Identity, IdentityError> {
        self.age_secret
            .trim()
            .parse()
            .map_err(|error: &str| IdentityError::InvalidAgeIdentity(error.to_owned()))
    }

    /// Returns the Ed25519 private key in PKCS#8 PEM.
    #[must_use]
    pub fn client_key_pem(&self) -> &str {
        &self.client_key_pem
    }

    /// Returns the TLS client certificate in PEM.
    #[must_use]
    pub fn client_cert_pem(&self) -> &str {
        &self.client_cert_pem
    }

    /// Returns the server CA certificate in PEM.
    #[must_use]
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }
}

fn prepare_state_dir(state_dir: &Path) -> Result<(), IdentityError> {
    match fs::symlink_metadata(state_dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(IdentityError::InvalidDirectory(state_dir.to_path_buf()));
            }
            fs::set_permissions(state_dir, fs::Permissions::from_mode(STATE_DIR_MODE))
                .map_err(|error| io_error(state_dir, error))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(state_dir).map_err(|error| io_error(state_dir, error))?;
            fs::set_permissions(state_dir, fs::Permissions::from_mode(STATE_DIR_MODE))
                .map_err(|error| io_error(state_dir, error))?;
        }
        Err(error) => return Err(io_error(state_dir, error)),
    }
    Ok(())
}

fn check_state_dir(state_dir: &Path) -> Result<(), IdentityError> {
    let metadata = fs::symlink_metadata(state_dir).map_err(|error| io_error(state_dir, error))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(IdentityError::InvalidDirectory(state_dir.to_path_buf()));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode != STATE_DIR_MODE {
        return Err(IdentityError::InvalidPermissions {
            path: state_dir.to_path_buf(),
            actual: mode,
            expected: STATE_DIR_MODE,
        });
    }
    Ok(())
}

fn read_identity_file(state_dir: &Path, name: &str) -> Result<String, IdentityError> {
    let path = state_dir.join(name);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(IdentityError::MissingFile(path));
        }
        Err(error) => return Err(io_error(&path, error)),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(IdentityError::InvalidFileType(path));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode != FILE_MODE {
        return Err(IdentityError::InvalidPermissions {
            path,
            actual: mode,
            expected: FILE_MODE,
        });
    }
    let content = fs::read_to_string(&path).map_err(|error| io_error(&path, error))?;
    if content.trim().is_empty() {
        return Err(IdentityError::EmptyField(name_to_static(name)));
    }
    Ok(content)
}

fn name_to_static(name: &str) -> &'static str {
    match name {
        AGE_IDENTITY_FILE => "age_identity",
        CLIENT_KEY_FILE => "client_key",
        CLIENT_CERT_FILE => "client_cert",
        CA_FILE => "ca_cert",
        _ => "identity",
    }
}

fn write_file_new(path: &Path, data: &[u8]) -> Result<(), IdentityError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)
        .map_err(|error| io_error(path, error))?;
    file.set_permissions(fs::Permissions::from_mode(FILE_MODE))
        .and_then(|()| file.write_all(data))
        .and_then(|()| file.sync_all())
        .map_err(|error| {
            // This call created the file, so a partial file is safe to remove.
            let _ = fs::remove_file(path);
            io_error(path, error)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nTEST CERT\n-----END CERTIFICATE-----\n";
    const CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nTEST CA\n-----END CERTIFICATE-----\n";

    fn temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("zorva-analyzer-{label}-{}", uuid::Uuid::new_v4()))
    }

    fn saved_identity(state_dir: &Path) -> (GeneratedIdentity, Identity) {
        let generated = GeneratedIdentity::generate().unwrap();
        let identity = Identity::write_new(state_dir, &generated, CERT_PEM, CA_PEM).unwrap();
        (generated, identity)
    }

    #[test]
    #[expect(deprecated, reason = "RFC-0010 section 6.4 uses age X25519 recipients")]
    fn generated_identity_round_trips_through_files() {
        let state_dir = temp_dir("identity-roundtrip");
        let (generated, identity) = saved_identity(&state_dir);
        assert!(generated.age_recipient().starts_with("age1"));
        assert_eq!(generated.age_recipient().len(), 62);
        let recipient: age::x25519::Recipient = generated.age_recipient().parse().unwrap();
        assert_eq!(recipient.to_string(), generated.age_recipient());
        assert_eq!(generated.age_recipient(), identity.age_recipient());
        assert_eq!(identity.client_cert_pem(), CERT_PEM);
        assert_eq!(identity.ca_pem(), CA_PEM);
        assert!(
            identity
                .client_key_pem()
                .starts_with("-----BEGIN PRIVATE KEY-----")
        );
        assert!(identity.age_identity().is_ok());
        let public = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            generated.public_key_b64(),
        )
        .unwrap();
        assert_eq!(public.len(), 32);

        let dir_mode = fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        for name in IDENTITY_FILES {
            let mode = fs::metadata(state_dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name}");
        }

        let loaded = Identity::load(&state_dir).unwrap();
        assert_eq!(loaded.age_recipient(), generated.age_recipient());
        assert_eq!(loaded.client_key_pem(), generated.client_key_pem());
        assert_eq!(loaded.client_cert_pem(), CERT_PEM);
        assert_eq!(loaded.ca_pem(), CA_PEM);
        assert!(!format!("{loaded:?}").contains(generated.age_secret()));
        std::fs::remove_dir_all(state_dir).unwrap();
    }

    #[test]
    fn write_new_does_not_overwrite_an_existing_identity() {
        let state_dir = temp_dir("identity-no-overwrite");
        let (_generated, _identity) = saved_identity(&state_dir);
        let before = fs::read(state_dir.join(AGE_IDENTITY_FILE)).unwrap();
        let generated = GeneratedIdentity::generate().unwrap();
        let error = Identity::write_new(&state_dir, &generated, CERT_PEM, CA_PEM).unwrap_err();
        assert!(matches!(error, IdentityError::AlreadyExists(_)));
        assert_eq!(fs::read(state_dir.join(AGE_IDENTITY_FILE)).unwrap(), before);
        std::fs::remove_dir_all(state_dir).unwrap();
    }

    #[test]
    fn load_rejects_missing_files_and_wrong_modes() {
        let state_dir = temp_dir("identity-load-errors");
        let (_generated, _identity) = saved_identity(&state_dir);

        fs::set_permissions(
            state_dir.join(CLIENT_KEY_FILE),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let error = Identity::load(&state_dir).unwrap_err();
        assert!(matches!(
            error,
            IdentityError::InvalidPermissions {
                actual: 0o644,
                expected: 0o600,
                ..
            }
        ));
        fs::set_permissions(
            state_dir.join(CLIENT_KEY_FILE),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let error = Identity::load(&state_dir).unwrap_err();
        assert!(matches!(error, IdentityError::InvalidPermissions { .. }));
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let cert_path = state_dir.join(CLIENT_CERT_FILE);
        let target = state_dir.join("real-cert.pem");
        fs::write(&target, CERT_PEM).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&cert_path).unwrap();
        std::os::unix::fs::symlink(&target, &cert_path).unwrap();
        let error = Identity::load(&state_dir).unwrap_err();
        assert!(matches!(error, IdentityError::InvalidFileType(_)));
        fs::remove_file(&cert_path).unwrap();
        fs::write(&cert_path, CERT_PEM).unwrap();
        fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o600)).unwrap();

        fs::remove_file(state_dir.join(CA_FILE)).unwrap();
        let error = Identity::load(&state_dir).unwrap_err();
        assert!(matches!(error, IdentityError::MissingFile(_)));
        std::fs::remove_dir_all(state_dir).unwrap();
    }

    #[test]
    fn load_rejects_an_invalid_age_identity() {
        let state_dir = temp_dir("identity-bad-age");
        let (_generated, _identity) = saved_identity(&state_dir);
        let path = state_dir.join(AGE_IDENTITY_FILE);
        fs::write(&path, "NOT-AN-AGE-IDENTITY\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let error = Identity::load(&state_dir).unwrap_err();
        assert!(matches!(error, IdentityError::InvalidAgeIdentity(_)));
        std::fs::remove_dir_all(state_dir).unwrap();
    }

    #[test]
    fn saved_tls_key_and_cert_form_a_reqwest_identity() {
        let generated = GeneratedIdentity::generate().unwrap();
        let public = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            generated.public_key_b64(),
        )
        .unwrap();
        let ca = zorva_core::DeviceCa::generate().unwrap();
        let bundle = ca
            .issue_service_cert(uuid::Uuid::new_v4(), &public, 3600)
            .unwrap();
        let pem = format!("{}\n{}", bundle.cert_pem, generated.client_key_pem());
        reqwest::Identity::from_pem(pem.as_bytes()).unwrap();
    }

    #[test]
    fn empty_state_dir_has_no_identity() {
        let state_dir = temp_dir("identity-empty");
        assert!(!Identity::exists(&state_dir));
        assert!(matches!(
            Identity::load(&state_dir).unwrap_err(),
            IdentityError::Io { .. }
        ));
    }
}
