//! TPM 2.0-backed (with software fallback) device identity and mTLS certificate storage.

#[cfg(windows)]
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zorva_core::{ClientCertBundle, DeviceIdentityKey, MtlsError};

const KEY_CRED_FILE: &str = "device-identity.cred";
const CERT_FILE: &str = "client-cert.json";
#[cfg(not(windows))]
const TPM_FALLBACK_PREFIX: &str = "mdm-sw-key-v1:";
#[cfg(not(windows))]
const TPM_CRED_NAME: &str = "mdm-device-identity";
#[cfg(windows)]
const WINDOWS_KEY_PREFIX: &str = "mdm-dpapi-v1:";
#[cfg(windows)]
const WINDOWS_TPM_KEY_PREFIX: &str = "mdm-tpm-cng-v1:";
#[cfg(windows)]
const WINDOWS_KEY_ENTROPY: &[u8] = b"zorva-device-identity-key-v1";
#[cfg(windows)]
const WINDOWS_TPM_CNG_KEY_NAME: &str = "zorva-device-identity-tpm-v1";

/// Manages the device's [`DeviceIdentityKey`] and [`ClientCertBundle`] outside `state.json`.
#[derive(Debug, Clone)]
pub struct DeviceIdentityStore {
    key_path: PathBuf,
    cert_path: PathBuf,
}

impl DeviceIdentityStore {
    /// Creates a [`DeviceIdentityStore`] rooted in the same directory as `state_path`.
    #[must_use]
    pub fn from_state_path(state_path: &Path) -> Self {
        let parent = state_path.parent().unwrap_or_else(|| Path::new("."));
        Self {
            key_path: parent.join(KEY_CRED_FILE),
            cert_path: parent.join(CERT_FILE),
        }
    }

    /// Detects whether a ready TPM 2.0 device is available on this host.
    ///
    /// On Linux this checks `/dev/tpmrm0`. On Windows this queries `Get-Tpm` and
    /// `Win32_Tpm` for a present, ready TPM 2.0 device.
    #[must_use]
    pub fn has_tpm2_device() -> bool {
        #[cfg(windows)]
        {
            probe_windows_tpm2_ready()
        }
        #[cfg(not(windows))]
        {
            // `systemd-creds` and `/dev/tpmrm0` exist only on Linux hosts.
            crate::host::linux_commands_available() && Path::new("/dev/tpmrm0").exists()
        }
    }

    /// Loads an existing [`DeviceIdentityKey`] or generates and seals a new one.
    ///
    /// On Linux, uses `systemd-creds encrypt --with-key=tpm2` when `/dev/tpmrm0` and
    /// `systemd-creds` are available, falling back to a `0600` software-sealed key file.
    /// On Windows, seals with a TPM 2.0 CNG key (`Microsoft Platform Crypto Provider`)
    /// when a ready TPM 2.0 is available, falling back to user-scope DPAPI.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError`] if key generation or deserialization fails.
    pub fn load_or_create_key(&self) -> Result<DeviceIdentityKey, MtlsError> {
        if self
            .key_path
            .try_exists()
            .map_err(|e| MtlsError::InvalidKey(e.to_string()))?
        {
            if let Some(key) = self.try_load_key() {
                return Ok(key);
            }
            if cfg!(windows) {
                // On Windows a present key is never replaced. Replacing it would change the device identity.
                return Err(MtlsError::InvalidKey(format!(
                    "device identity key {} exists but cannot be read or unsealed; it was not replaced",
                    self.key_path.display()
                )));
            }
        }

        let tpm_available = Self::has_tpm2_device();
        let key = DeviceIdentityKey::generate(tpm_available)?;
        if cfg!(windows) {
            let sealed_with_tpm = self.save_key(&key).map_err(|error| {
                MtlsError::InvalidKey(format!("cannot store device identity key: {error}"))
            })?;
            if sealed_with_tpm != key.is_tpm_backed() {
                return DeviceIdentityKey::from_seed_base64(&key.seed_base64(), sealed_with_tpm);
            }
        } else {
            let _ = self.save_key(&key);
        }
        Ok(key)
    }

    /// Path of the sealed device identity key file.
    #[must_use]
    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    /// Checks that the active identity can be recovered from local storage.
    pub(crate) fn contains_key(&self, key: &DeviceIdentityKey) -> bool {
        self.try_load_key()
            .is_some_and(|saved| saved.public_key_b64() == key.public_key_b64())
    }

    /// Loads the persisted [`ClientCertBundle`], if present and valid JSON.
    #[must_use]
    pub fn load_cert(&self) -> Option<ClientCertBundle> {
        let raw = std::fs::read_to_string(&self.cert_path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    /// Persists or clears the [`ClientCertBundle`] with `0600` permissions.
    ///
    /// # Errors
    ///
    /// Returns an [`std::io::Error`] if writing or removing the certificate file fails.
    pub fn store_cert(&self, cert: Option<&ClientCertBundle>) -> std::io::Result<()> {
        let Some(cert) = cert else {
            if self.cert_path.exists() {
                std::fs::remove_file(&self.cert_path)?;
            }
            return Ok(());
        };
        let parent = self.cert_path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let json = serde_json::to_string_pretty(cert).map_err(std::io::Error::other)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(json.as_bytes())?;
        temp.as_file().sync_all()?;
        temp.persist(&self.cert_path).map_err(|error| error.error)?;
        Ok(())
    }

    fn try_load_key(&self) -> Option<DeviceIdentityKey> {
        let raw = std::fs::read(&self.key_path).ok()?;
        self.key_from_file(&raw)
    }

    #[cfg(windows)]
    fn key_from_file(&self, raw: &[u8]) -> Option<DeviceIdentityKey> {
        // Reject unsealed data without replacing the identity.
        if let Some(seed_b64) = open_windows_tpm_key(raw) {
            return DeviceIdentityKey::from_seed_base64(&seed_b64, true).ok();
        }
        let seed_b64 = open_windows_sealed_key(raw)?;
        DeviceIdentityKey::from_seed_base64(&seed_b64, false).ok()
    }

    #[cfg(not(windows))]
    fn key_from_file(&self, raw: &[u8]) -> Option<DeviceIdentityKey> {
        if let Ok(text) = std::str::from_utf8(raw)
            && let Some(seed_b64) = decode_sw_key_envelope(text)
        {
            return DeviceIdentityKey::from_seed_base64(&seed_b64, false).ok();
        }
        let seed_b64 = try_tpm2_decrypt(&self.key_path)?;
        DeviceIdentityKey::from_seed_base64(&seed_b64, true).ok()
    }

    fn save_key(&self, key: &DeviceIdentityKey) -> std::io::Result<bool> {
        if let Some(parent) = self.key_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let seed_b64 = key.seed_base64();
        self.write_key_file(&seed_b64, key.is_tpm_backed())
    }

    #[cfg(windows)]
    fn write_key_file(&self, seed_b64: &str, tpm_backed: bool) -> std::io::Result<bool> {
        // Prefer TPM 2.0 CNG sealing when a ready TPM is available, falling back to DPAPI.
        // Windows never writes an unsealed software seed.
        if tpm_backed && let Some(sealed) = try_seal_windows_tpm_key(seed_b64) {
            crate::secrets::write_atomically(&self.key_path, sealed.as_bytes())?;
            return Ok(true);
        }
        let sealed = seal_windows_key(seed_b64)?;
        crate::secrets::write_atomically(&self.key_path, sealed.as_bytes())?;
        Ok(false)
    }

    #[cfg(not(windows))]
    fn write_key_file(&self, seed_b64: &str, tpm_backed: bool) -> std::io::Result<bool> {
        if tpm_backed && try_tpm2_encrypt(seed_b64, &self.key_path)? {
            set_mode_600(&self.key_path)?;
            return Ok(true);
        }
        let encoded = encode_sw_key_envelope(seed_b64);
        std::fs::write(&self.key_path, encoded)?;
        set_mode_600(&self.key_path)?;
        Ok(false)
    }
}

#[cfg(not(windows))]
fn try_tpm2_encrypt(seed_b64: &str, dest: &Path) -> std::io::Result<bool> {
    let mut child = match Command::new("systemd-creds")
        .args(["encrypt", "--with-key=tpm2", "--name", TPM_CRED_NAME, "-"])
        .arg(dest)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(seed_b64.as_bytes())?;
    }
    let status = child.wait()?;
    Ok(status.success())
}

#[cfg(not(windows))]
fn try_tpm2_decrypt(src: &Path) -> Option<String> {
    let output = Command::new("systemd-creds")
        .args(["decrypt", "--name", TPM_CRED_NAME])
        .arg(src)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[cfg(not(windows))]
fn set_mode_600(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Parses JSON output from the Windows TPM 2.0 readiness probe.
#[cfg(any(windows, test))]
fn parse_windows_tpm_ready(raw: &str) -> bool {
    #[derive(serde::Deserialize)]
    struct TpmProbe {
        present: bool,
        ready: bool,
        #[serde(default)]
        spec_version: Option<String>,
    }
    let Ok(parsed) = serde_json::from_str::<TpmProbe>(raw.trim()) else {
        return false;
    };
    if !parsed.present || !parsed.ready {
        return false;
    }
    parsed
        .spec_version
        .as_deref()
        .is_some_and(|version| version.trim().starts_with("2.0"))
}

#[cfg(windows)]
fn run_windows_identity_powershell(script: &str, stdin_data: Option<&str>) -> Option<String> {
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = STANDARD.encode(utf16);
    let root = std::env::var_os("SystemRoot")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let ps_path = root
        .join("System32")
        .join(r"WindowsPowerShell\v1.0\powershell.exe");
    let mut cmd = Command::new(ps_path);
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        &encoded,
    ])
    .env("ZORVA_TPM_KEY_NAME", WINDOWS_TPM_CNG_KEY_NAME)
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().ok()?;
    if let Some(input) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(input.as_bytes()).ok()?;
    }
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[cfg(windows)]
fn probe_windows_tpm2_ready() -> bool {
    let script = r#"
$ErrorActionPreference = 'Stop'
try {
    $tpm = Get-Tpm
    $wmi = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction SilentlyContinue
    @{
        present = [bool]$tpm.TpmPresent
        ready = [bool]$tpm.TpmReady
        spec_version = if ($wmi) { [string]$wmi.SpecVersion } else { $null }
    } | ConvertTo-Json -Compress
} catch {
    '{"present":false,"ready":false,"spec_version":null}'
}
"#;
    run_windows_identity_powershell(script, None).is_some_and(|out| parse_windows_tpm_ready(&out))
}

/// Seals the seed with a TPM-resident RSA-2048 CNG key (`Microsoft Platform Crypto Provider`).
#[cfg(windows)]
fn try_seal_windows_tpm_key(seed_b64: &str) -> Option<String> {
    let script = r"
$ErrorActionPreference = 'Stop'
$keyName = $env:ZORVA_TPM_KEY_NAME
$seed = [Console]::In.ReadToEnd().Trim()
if ([string]::IsNullOrEmpty($seed)) { exit 1 }
$provider = [System.Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
if ([System.Security.Cryptography.CngKey]::Exists($keyName, $provider)) {
    $cngKey = [System.Security.Cryptography.CngKey]::Open($keyName, $provider)
} else {
    $params = [System.Security.Cryptography.CngKeyCreationParameters]::new()
    $params.Provider = $provider
    $params.KeyUsage = [System.Security.Cryptography.CngKeyUsages]::Decryption
    $params.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
    $cngKey = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::Rsa, $keyName, $params)
}
$rsa = [System.Security.Cryptography.RSACng]::new($cngKey)
try {
    $plain = [System.Text.Encoding]::UTF8.GetBytes($seed)
    $cipher = $rsa.Encrypt($plain, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    [Convert]::ToBase64String($cipher)
} finally {
    $rsa.Dispose()
    $cngKey.Dispose()
}
";
    let ciphertext = run_windows_identity_powershell(script, Some(seed_b64))?;
    let trimmed = ciphertext.trim();
    if trimmed.is_empty() || STANDARD.decode(trimmed).is_err() {
        return None;
    }
    Some(format!("{WINDOWS_TPM_KEY_PREFIX}{trimmed}"))
}

/// Unseals a TPM CNG-sealed seed. Returns `None` for any other content or if unsealing fails.
#[cfg(windows)]
fn open_windows_tpm_key(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?.trim();
    let encoded = text.strip_prefix(WINDOWS_TPM_KEY_PREFIX)?;
    if STANDARD.decode(encoded).is_err() {
        return None;
    }
    let script = r"
$ErrorActionPreference = 'Stop'
$keyName = $env:ZORVA_TPM_KEY_NAME
$cipherB64 = [Console]::In.ReadToEnd().Trim()
$provider = [System.Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
$cngKey = [System.Security.Cryptography.CngKey]::Open($keyName, $provider)
$rsa = [System.Security.Cryptography.RSACng]::new($cngKey)
try {
    $cipher = [Convert]::FromBase64String($cipherB64)
    $plain = $rsa.Decrypt($cipher, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    [System.Text.Encoding]::UTF8.GetString($plain)
} finally {
    $rsa.Dispose()
    $cngKey.Dispose()
}
";
    let seed = run_windows_identity_powershell(script, Some(encoded))?;
    let trimmed = seed.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Seals the seed with DPAPI at user scope (the `LocalService` account on Windows).
#[cfg(windows)]
fn seal_windows_key(seed_b64: &str) -> std::io::Result<String> {
    let sealed = windows_dpapi::encrypt_data(
        seed_b64.as_bytes(),
        windows_dpapi::Scope::User,
        Some(WINDOWS_KEY_ENTROPY),
    )
    .map_err(|error| std::io::Error::other(format!("DPAPI seal failed: {error}")))?;
    Ok(format!("{WINDOWS_KEY_PREFIX}{}", STANDARD.encode(sealed)))
}

/// Unseals a DPAPI-sealed seed. Returns `None` for any other content.
#[cfg(windows)]
fn open_windows_sealed_key(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?.trim();
    let encoded = text.strip_prefix(WINDOWS_KEY_PREFIX)?;
    let sealed = STANDARD.decode(encoded).ok()?;
    let plain = windows_dpapi::decrypt_data(
        &sealed,
        windows_dpapi::Scope::User,
        Some(WINDOWS_KEY_ENTROPY),
    )
    .ok()?;
    String::from_utf8(plain).ok()
}

#[cfg(not(windows))]
fn encode_sw_key_envelope(seed_b64: &str) -> String {
    let mut hex = String::with_capacity(TPM_FALLBACK_PREFIX.len() + seed_b64.len() * 2);
    hex.push_str(TPM_FALLBACK_PREFIX);
    for b in seed_b64.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", b ^ 0xa5);
    }
    hex
}

#[cfg(not(windows))]
fn decode_sw_key_envelope(raw: &str) -> Option<String> {
    let hex = raw.trim().strip_prefix(TPM_FALLBACK_PREFIX)?;
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for idx in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[idx..idx + 2], 16).ok()?;
        bytes.push(byte ^ 0xa5);
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zorva_core::DeviceId;

    #[test]
    fn identity_store_persists_key_and_cert_in_software_fallback() {
        let dir = std::env::temp_dir().join(format!("mdm-id-test-{}", DeviceId::new()));
        let state_path = dir.join("state.json");
        let store = DeviceIdentityStore::from_state_path(&state_path);

        let key1 = store.load_or_create_key().expect("create key");
        let key2 = store.load_or_create_key().expect("reload key");
        assert_eq!(key1.seed_base64(), key2.seed_base64());

        let ca = zorva_core::DeviceCa::generate().expect("ca");
        let dev_id = DeviceId::new();
        let pub_bytes = zorva_core::verify_device_csr(&key1.sign_csr(dev_id)).expect("csr");
        let cert = ca
            .issue_client_cert(dev_id, &pub_bytes, 3600)
            .expect("cert");
        store.store_cert(Some(&cert)).expect("store cert");

        let loaded = store.load_cert().expect("load cert");
        assert_eq!(loaded.serial_hex, cert.serial_hex);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_tpm_probe_requires_present_ready_tpm_2_0() {
        assert!(parse_windows_tpm_ready(
            r#"{"present":true,"ready":true,"spec_version":"2.0, 0, 1.38"}"#
        ));
        assert!(!parse_windows_tpm_ready(
            r#"{"present":true,"ready":false,"spec_version":"2.0, 0, 1.38"}"#
        ));
        assert!(!parse_windows_tpm_ready(
            r#"{"present":false,"ready":false,"spec_version":null}"#
        ));
        assert!(!parse_windows_tpm_ready(
            r#"{"present":true,"ready":true,"spec_version":"1.2, 2, 3"}"#
        ));
        assert!(!parse_windows_tpm_ready("not json"));
    }
}

#[cfg(all(test, windows))]
mod key_replacement_tests {
    use super::*;

    #[test]
    fn corrupt_key_file_is_preserved_and_never_replaced() {
        let dir = std::env::temp_dir().join(format!("zorva-key-corrupt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create state dir");
        let store = DeviceIdentityStore::from_state_path(&dir.join("state.json"));
        std::fs::write(store.key_path(), "not-a-sealed-key").expect("corrupt key file");

        let error = store
            .load_or_create_key()
            .expect_err("a present but unreadable key must stop loading");

        assert!(error.to_string().contains("was not replaced"));
        assert_eq!(
            std::fs::read_to_string(store.key_path()).expect("key file kept"),
            "not-a-sealed-key"
        );
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(all(test, windows))]
mod windows_key_protection_tests {
    use super::*;

    fn scratch_store(name: &str) -> DeviceIdentityStore {
        let dir = std::env::temp_dir().join(format!("zorva-{name}-{}", uuid::Uuid::new_v4()));
        DeviceIdentityStore::from_state_path(&dir.join("state.json"))
    }

    #[test]
    fn identity_seed_is_dpapi_sealed_and_survives_a_restart() {
        let store = scratch_store("identity-dpapi");
        let key = store.load_or_create_key().expect("create key");
        let seed = key.seed_base64();

        let on_disk = std::fs::read(&store.key_path).expect("sealed key file");
        assert!(!String::from_utf8_lossy(&on_disk).contains(&seed));

        let reloaded = DeviceIdentityStore::from_state_path(&store.key_path)
            .load_or_create_key()
            .expect("reload key");
        assert_eq!(reloaded.seed_base64(), seed);
    }

    #[test]
    fn plaintext_seed_on_disk_is_never_accepted_as_the_identity() {
        let store = scratch_store("identity-plaintext");
        let key = store.load_or_create_key().expect("create key");
        std::fs::write(&store.key_path, key.seed_base64()).expect("plant plaintext seed");

        assert!(store.try_load_key().is_none());
    }
}
