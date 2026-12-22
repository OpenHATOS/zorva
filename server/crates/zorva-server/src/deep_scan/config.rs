//! Environment configuration for the deep scan object store.

use zorva_core::deep_scan::DEFAULT_MAX_UPLOAD_BYTES;

use super::presign::{Addressing, S3Target};

const SECRET_FILE_VAR: &str = "ZORVA_DEEP_SCAN_S3_SECRET_ACCESS_KEY_FILE";

/// Configuration for deep scan sample storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepScanConfig {
    /// Object store target used for presigned URLs.
    pub target: S3Target,
    /// Maximum encrypted upload size in bytes.
    pub max_upload_bytes: u64,
}

/// Checks the origin of an object store and removes a slash at its end.
pub(super) fn parse_endpoint(value: &str) -> Result<String, String> {
    let endpoint = value.trim().trim_end_matches('/').to_owned();
    let url = reqwest::Url::parse(&endpoint).map_err(|error| format!("is not a URL: {error}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err("must be an http:// or https:// origin".to_owned());
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err("must not contain a path, query or fragment".to_owned());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain a user name or a password".to_owned());
    }
    Ok(endpoint)
}

impl DeepScanConfig {
    /// Reads deep scan settings from the environment.
    ///
    /// Deep scan is off when `ZORVA_DEEP_SCAN_S3_ENDPOINT` is not set.
    ///
    /// # Errors
    ///
    /// Returns a message naming the missing or invalid variable.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let Some(endpoint) =
            get("ZORVA_DEEP_SCAN_S3_ENDPOINT").filter(|value| !value.trim().is_empty())
        else {
            return Ok(None);
        };
        let endpoint = parse_endpoint(&endpoint)
            .map_err(|error| format!("ZORVA_DEEP_SCAN_S3_ENDPOINT {error}"))?;

        let required = |name: &str| {
            get(name)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    format!("{name} is required when ZORVA_DEEP_SCAN_S3_ENDPOINT is set")
                })
        };
        let region = get("ZORVA_DEEP_SCAN_S3_REGION")
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "auto".to_owned());
        let bucket = required("ZORVA_DEEP_SCAN_S3_BUCKET")?;
        let access_key_id = required("ZORVA_DEEP_SCAN_S3_ACCESS_KEY_ID")?;
        let secret_path = required(SECRET_FILE_VAR)?;
        let secret_access_key = std::fs::read_to_string(secret_path.trim())
            .map_err(|err| format!("{SECRET_FILE_VAR}: {err}"))?
            .trim()
            .to_owned();
        if secret_access_key.is_empty() {
            return Err(format!("{SECRET_FILE_VAR} is empty"));
        }
        let addressing = match get("ZORVA_DEEP_SCAN_S3_ADDRESSING")
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            None | Some("path") => Addressing::Path,
            Some("virtual-host") => Addressing::VirtualHost,
            Some(other) => {
                return Err(format!(
                    "ZORVA_DEEP_SCAN_S3_ADDRESSING must be path or virtual-host, got {other}"
                ));
            }
        };
        let max_upload_bytes = match get("ZORVA_DEEP_SCAN_MAX_UPLOAD_MIB")
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            None => DEFAULT_MAX_UPLOAD_BYTES,
            Some(value) => {
                let mib: u64 = value.parse().map_err(|_| {
                    "ZORVA_DEEP_SCAN_MAX_UPLOAD_MIB must be a positive integer".to_owned()
                })?;
                if mib == 0 {
                    return Err(
                        "ZORVA_DEEP_SCAN_MAX_UPLOAD_MIB must be greater than zero".to_owned()
                    );
                }
                mib.checked_mul(1024 * 1024)
                    .ok_or_else(|| "ZORVA_DEEP_SCAN_MAX_UPLOAD_MIB is too large".to_owned())?
            }
        };

        Ok(Some(Self {
            target: S3Target {
                endpoint,
                region: region.trim().to_owned(),
                bucket: bucket.trim().to_owned(),
                addressing,
                access_key_id: access_key_id.trim().to_owned(),
                secret_access_key,
            },
            max_upload_bytes,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use super::*;

    struct SecretFile(PathBuf);

    impl SecretFile {
        fn new(contents: &str) -> Self {
            let path = std::env::temp_dir().join(format!("zorva-secret-{}", uuid::Uuid::new_v4()));
            std::fs::write(&path, contents).unwrap();
            Self(path)
        }

        fn path(&self) -> &str {
            self.0.to_str().unwrap()
        }
    }

    impl Drop for SecretFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn no_endpoint_turns_deep_scan_off() {
        let values = env(&[]);
        assert_eq!(
            DeepScanConfig::from_env(|key| values.get(key).cloned()),
            Ok(None)
        );
    }

    #[test]
    fn all_values_build_the_target_and_read_the_secret_file() {
        let file = SecretFile::new("  SECRET-KEY\n");
        let values = env(&[
            ("ZORVA_DEEP_SCAN_S3_ENDPOINT", "http://127.0.0.1:39000/"),
            ("ZORVA_DEEP_SCAN_S3_BUCKET", "deep-scan"),
            ("ZORVA_DEEP_SCAN_S3_ACCESS_KEY_ID", "ACCESS"),
            (SECRET_FILE_VAR, file.path()),
            ("ZORVA_DEEP_SCAN_S3_ADDRESSING", "virtual-host"),
            ("ZORVA_DEEP_SCAN_MAX_UPLOAD_MIB", "10"),
        ]);
        let config = DeepScanConfig::from_env(|key| values.get(key).cloned())
            .unwrap()
            .unwrap();
        assert_eq!(config.target.endpoint, "http://127.0.0.1:39000");
        assert_eq!(config.target.region, "auto");
        assert_eq!(config.target.bucket, "deep-scan");
        assert_eq!(config.target.access_key_id, "ACCESS");
        assert_eq!(config.target.secret_access_key, "SECRET-KEY");
        assert_eq!(config.target.addressing, Addressing::VirtualHost);
        assert_eq!(config.max_upload_bytes, 10 * 1024 * 1024);
    }

    #[test]
    fn missing_bucket_is_named_in_the_error() {
        let file = SecretFile::new("SECRET");
        let values = env(&[
            ("ZORVA_DEEP_SCAN_S3_ENDPOINT", "https://s3.example.org"),
            ("ZORVA_DEEP_SCAN_S3_ACCESS_KEY_ID", "ACCESS"),
            (SECRET_FILE_VAR, file.path()),
        ]);
        let error = DeepScanConfig::from_env(|key| values.get(key).cloned()).unwrap_err();
        assert!(error.contains("ZORVA_DEEP_SCAN_S3_BUCKET"), "{error}");
    }

    #[test]
    fn zero_max_upload_is_rejected() {
        let file = SecretFile::new("SECRET");
        let values = env(&[
            ("ZORVA_DEEP_SCAN_S3_ENDPOINT", "https://s3.example.org"),
            ("ZORVA_DEEP_SCAN_S3_BUCKET", "bucket"),
            ("ZORVA_DEEP_SCAN_S3_ACCESS_KEY_ID", "ACCESS"),
            (SECRET_FILE_VAR, file.path()),
            ("ZORVA_DEEP_SCAN_MAX_UPLOAD_MIB", "0"),
        ]);
        let error = DeepScanConfig::from_env(|key| values.get(key).cloned()).unwrap_err();
        assert!(error.contains("ZORVA_DEEP_SCAN_MAX_UPLOAD_MIB"), "{error}");
    }
}
