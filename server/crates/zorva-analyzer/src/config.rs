//! Configuration for the `zorva-analyzer` service.
//!
//! The service reads `/etc/zorva-analyzer/config.toml` by default. Section
//! values have the defaults from RFC-0010 section 5.1. Without the `[ai]`
//! section, the service does not use AI.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

use crate::signatures::RuleSource;

/// Default path of the analyzer configuration file.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/zorva-analyzer/config.toml";
/// Default state directory of the analyzer service.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/zorva-analyzer";

/// Default first UID and GID for the VM monitor processes. The range is above
/// the system and `systemd` users and below the usual subordinate IDs.
pub const DEFAULT_UID_BASE: u32 = 90_000;
const MIN_UID_BASE: u32 = 1000;

/// Configuration error.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The file cannot be read.
    #[error("cannot read configuration {path}: {source}")]
    Io {
        /// Path of the configuration file.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The TOML syntax or a field type is invalid.
    #[error("invalid configuration: {0}")]
    Parse(#[from] toml::de::Error),
    /// A value is present but not valid.
    #[error("invalid configuration value: {0}")]
    Invalid(String),
}

/// Resolved analyzer configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// Server endpoint and state directory.
    pub server: ServerConfig,
    /// Sandbox backend and run limits.
    pub sandbox: SandboxConfig,
    /// Guest image settings.
    pub images: ImagesConfig,
    /// Signature update settings.
    pub signatures: SignaturesConfig,
    /// AI settings. Without them, no data goes to an AI provider.
    pub ai: Option<AiConfig>,
}

/// AI section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiConfig {
    /// File with the `OpenRouter` API key. Only its owner can have access.
    pub api_key_file: PathBuf,
    /// Model that gives a verdict through the Decisions API.
    pub classifier_model: String,
    /// Model that writes the explanation.
    pub explainer_model: String,
    /// Use only providers that do not collect the data.
    pub deny_data_collection: bool,
    /// Address of the API without a trailing slash.
    pub base_url: String,
}

/// Server section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Server origin without a trailing slash.
    pub url: String,
    /// Optional CA certificate file for the server TLS connection.
    pub ca_file: Option<PathBuf>,
    /// Directory for identity files, images and run directories.
    pub state_dir: PathBuf,
}

/// Sandbox backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackendChoice {
    /// Use Firecracker. Without a Firecracker program, use QEMU.
    Auto,
    /// Require the Firecracker backend.
    Firecracker,
    /// Require the QEMU backend.
    Qemu,
}

/// Sandbox section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    /// Backend selection.
    pub backend: BackendChoice,
    /// Optional CPU set for analysis VMs, for example `36-39`.
    pub cpus: Option<String>,
    /// Maximum number of analysis VMs that run at the same time.
    pub max_parallel_runs: u32,
    /// Memory of each analysis VM in MiB. `ClamAV` alone uses about 1 GiB.
    pub vm_memory_mib: u32,
    /// vCPU count of each analysis VM.
    pub vm_vcpus: u32,
    /// Time limit of each analysis run in seconds.
    pub run_time_limit_secs: u64,
    /// First UID and GID for the VM monitors and the network helpers. Each
    /// parallel run uses one of its own for each of the two.
    pub uid_base: u32,
    /// Accept the SMT side-channel risk for dynamic runs.
    pub accept_smt_risk: bool,
    /// Optional path to the Firecracker binary.
    pub firecracker_path: Option<PathBuf>,
    /// Optional path to the jailer binary.
    pub jailer_path: Option<PathBuf>,
    /// Optional path to the QEMU binary.
    pub qemu_path: Option<PathBuf>,
}

/// Images section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImagesConfig {
    /// Directory with verified guest images.
    pub dir: PathBuf,
    /// Ed25519 public key file for image manifest signatures. `ImageStore` requires this value.
    pub public_key_file: Option<PathBuf>,
    /// Optional release tag for guest image downloads.
    pub release_tag: Option<String>,
}

/// Signatures section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturesConfig {
    /// Directory with downloaded signature files.
    pub dir: PathBuf,
    /// Path of the generated read-only signatures disk image.
    pub image_path: PathBuf,
    /// Update interval in hours.
    pub update_hours: u64,
    /// URLs of YARA rule files. A URL can end with `#sha256=<hash>`.
    pub yara_urls: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawConfig {
    server: RawServer,
    sandbox: RawSandbox,
    images: RawImages,
    signatures: RawSignatures,
    ai: Option<RawAi>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAi {
    openrouter_api_key_file: PathBuf,
    #[serde(default = "default_classifier")]
    classifier_model: String,
    #[serde(default = "default_explainer")]
    explainer_model: String,
    #[serde(default = "default_true")]
    deny_provider_data_collection: bool,
    #[serde(default = "default_ai_url")]
    base_url: String,
}

fn default_classifier() -> String {
    "typesafe/jev-1.13".to_owned()
}

fn default_explainer() -> String {
    "deepseek/deepseek-v4.1-flash".to_owned()
}

fn default_ai_url() -> String {
    "https://openrouter.ai/api/v1".to_owned()
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawServer {
    url: String,
    ca_file: Option<PathBuf>,
    state_dir: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawSandbox {
    backend: BackendChoice,
    cpus: Option<String>,
    max_parallel_runs: u32,
    vm_memory_mib: u32,
    vm_vcpus: u32,
    run_time_limit_secs: u64,
    uid_base: u32,
    accept_smt_risk: bool,
    firecracker_path: Option<PathBuf>,
    jailer_path: Option<PathBuf>,
    qemu_path: Option<PathBuf>,
}

impl Default for RawSandbox {
    fn default() -> Self {
        Self {
            backend: BackendChoice::Auto,
            cpus: None,
            max_parallel_runs: 2,
            vm_memory_mib: 2048,
            vm_vcpus: 2,
            run_time_limit_secs: 180,
            uid_base: DEFAULT_UID_BASE,
            accept_smt_risk: false,
            firecracker_path: None,
            jailer_path: None,
            qemu_path: None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawImages {
    dir: Option<PathBuf>,
    public_key_file: Option<PathBuf>,
    release_tag: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawSignatures {
    dir: Option<PathBuf>,
    image_path: Option<PathBuf>,
    update_hours: u64,
    yara_urls: Vec<String>,
}

impl Default for RawSignatures {
    fn default() -> Self {
        Self {
            dir: None,
            image_path: None,
            update_hours: 24,
            yara_urls: Vec::new(),
        }
    }
}

impl Config {
    /// Loads and validates a configuration file.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the file cannot be read, has invalid TOML,
    /// or contains an invalid value.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml(&text)
    }

    /// Parses and validates a TOML configuration string.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the TOML is invalid or a value fails
    /// validation.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;
        Self::resolve(raw)
    }

    fn resolve(raw: RawConfig) -> Result<Self, ConfigError> {
        let url = normalize_server_url(&raw.server.url)?;
        let state_dir = match raw.server.state_dir {
            Some(path) => non_empty_path(path, "server.state_dir")?,
            None => PathBuf::from(DEFAULT_STATE_DIR),
        };
        let ca_file = raw
            .server
            .ca_file
            .map(|path| non_empty_path(path, "server.ca_file"))
            .transpose()?;

        let sandbox = resolve_sandbox(raw.sandbox)?;
        let images = resolve_images(raw.images, &state_dir)?;
        let signatures = resolve_signatures(raw.signatures, &state_dir)?;
        Ok(Self {
            server: ServerConfig {
                url,
                ca_file,
                state_dir,
            },
            sandbox,
            images,
            signatures,
            ai: raw.ai.map(resolve_ai).transpose()?,
        })
    }
}

fn resolve_sandbox(raw: RawSandbox) -> Result<SandboxConfig, ConfigError> {
    if raw.max_parallel_runs == 0 {
        return Err(ConfigError::Invalid(
            "sandbox.max_parallel_runs must be greater than zero".to_owned(),
        ));
    }
    if raw.vm_memory_mib < 64 {
        return Err(ConfigError::Invalid(
            "sandbox.vm_memory_mib must be at least 64".to_owned(),
        ));
    }
    if raw.vm_vcpus == 0 {
        return Err(ConfigError::Invalid(
            "sandbox.vm_vcpus must be greater than zero".to_owned(),
        ));
    }
    if raw.run_time_limit_secs == 0 {
        return Err(ConfigError::Invalid(
            "sandbox.run_time_limit_secs must be greater than zero".to_owned(),
        ));
    }
    if raw.uid_base < MIN_UID_BASE
        || raw
            .max_parallel_runs
            .checked_mul(2)
            .and_then(|uids| raw.uid_base.checked_add(uids))
            .is_none()
    {
        return Err(ConfigError::Invalid(format!(
            "sandbox.uid_base must be at least {MIN_UID_BASE} and leave room for all parallel runs"
        )));
    }
    if let Some(cpus) = &raw.cpus
        && cpus.trim().is_empty()
    {
        return Err(ConfigError::Invalid(
            "sandbox.cpus must not be empty when set".to_owned(),
        ));
    }
    Ok(SandboxConfig {
        backend: raw.backend,
        cpus: raw.cpus.map(|cpus| cpus.trim().to_owned()),
        max_parallel_runs: raw.max_parallel_runs,
        vm_memory_mib: raw.vm_memory_mib,
        vm_vcpus: raw.vm_vcpus,
        run_time_limit_secs: raw.run_time_limit_secs,
        uid_base: raw.uid_base,
        accept_smt_risk: raw.accept_smt_risk,
        firecracker_path: raw.firecracker_path,
        jailer_path: raw.jailer_path,
        qemu_path: raw.qemu_path,
    })
}

fn resolve_images(raw: RawImages, state_dir: &Path) -> Result<ImagesConfig, ConfigError> {
    let dir = match raw.dir {
        Some(path) => non_empty_path(path, "images.dir")?,
        None => state_dir.join("images"),
    };
    let public_key_file = raw
        .public_key_file
        .map(|path| non_empty_path(path, "images.public_key_file"))
        .transpose()?;
    let release_tag = raw
        .release_tag
        .map(|tag| tag.trim().to_owned())
        .filter(|tag| !tag.is_empty());
    Ok(ImagesConfig {
        dir,
        public_key_file,
        release_tag,
    })
}

fn resolve_signatures(
    raw: RawSignatures,
    state_dir: &Path,
) -> Result<SignaturesConfig, ConfigError> {
    if raw.update_hours == 0 {
        return Err(ConfigError::Invalid(
            "signatures.update_hours must be greater than zero".to_owned(),
        ));
    }
    let dir = match raw.dir {
        Some(path) => non_empty_path(path, "signatures.dir")?,
        None => state_dir.join("signatures"),
    };
    let image_path = match raw.image_path {
        Some(path) => non_empty_path(path, "signatures.image_path")?,
        None => state_dir.join("signatures.img"),
    };
    for (index, url) in raw.yara_urls.iter().enumerate() {
        RuleSource::parse(url).map_err(|error| {
            ConfigError::Invalid(format!("signatures.yara_urls[{index}]: {error}"))
        })?;
    }
    Ok(SignaturesConfig {
        dir,
        image_path,
        update_hours: raw.update_hours,
        yara_urls: raw.yara_urls,
    })
}

fn resolve_ai(raw: RawAi) -> Result<AiConfig, ConfigError> {
    let model = |name: &str, field: &str| {
        let name = name.trim();
        if name.is_empty() {
            Err(ConfigError::Invalid(format!(
                "ai.{field} must not be empty"
            )))
        } else {
            Ok(name.to_owned())
        }
    };
    let url = reqwest::Url::parse(raw.base_url.trim())
        .map_err(|error| ConfigError::Invalid(format!("ai.base_url: {error}")))?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ConfigError::Invalid(
            "ai.base_url must be an HTTPS address without a query, fragment or credentials"
                .to_owned(),
        ));
    }
    if !transport_is_protected(&url) {
        return Err(ConfigError::Invalid(
            "ai.base_url must use HTTPS unless the host is a loopback address".to_owned(),
        ));
    }
    Ok(AiConfig {
        api_key_file: non_empty_path(raw.openrouter_api_key_file, "ai.openrouter_api_key_file")?,
        classifier_model: model(&raw.classifier_model, "classifier_model")?,
        explainer_model: model(&raw.explainer_model, "explainer_model")?,
        deny_data_collection: raw.deny_provider_data_collection,
        base_url: url.as_str().trim_end_matches('/').to_owned(),
    })
}

impl AiConfig {
    /// Reads the API key.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the file cannot be read, is empty, or other
    /// accounts can read it.
    pub fn read_key(&self) -> Result<ApiKey, ConfigError> {
        use std::io::Read as _;
        use std::os::unix::fs::PermissionsExt as _;

        let path = &self.api_key_file;
        let io = |source| ConfigError::Io {
            path: path.clone(),
            source,
        };
        let mut file = std::fs::File::open(path).map_err(io)?;
        let mode = file.metadata().map_err(io)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ConfigError::Invalid(format!(
                "other accounts can use {} (mode {mode:o}). Set its mode to 600",
                path.display()
            )));
        }
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(io)?;
        let key = text.trim();
        if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(ConfigError::Invalid(format!(
                "{} has no valid API key",
                path.display()
            )));
        }
        Ok(ApiKey(key.to_owned()))
    }
}

/// API key that does not show its value.
#[derive(Clone)]
pub struct ApiKey(String);

impl ApiKey {
    /// Returns the value for the request header.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiKey(…)")
    }
}

fn non_empty_path(path: PathBuf, field: &str) -> Result<PathBuf, ConfigError> {
    if path.as_os_str().is_empty() {
        return Err(ConfigError::Invalid(format!("{field} must not be empty")));
    }
    Ok(path)
}

/// Returns `true` when `url` uses HTTPS or points to the local host.
///
/// The enrolment code and the analysis API must not cross a network in clear
/// text. Plain HTTP is only for a server on the same host.
pub(crate) fn transport_is_protected(url: &reqwest::Url) -> bool {
    if url.scheme() == "https" {
        return true;
    }
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    })
}

fn normalize_server_url(value: &str) -> Result<String, ConfigError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::Invalid(
            "server.url must not be empty".to_owned(),
        ));
    }
    let url = reqwest::Url::parse(trimmed)
        .map_err(|error| ConfigError::Invalid(format!("server.url: {error}")))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err(ConfigError::Invalid(
            "server.url must be an HTTP or HTTPS origin without a path, query, fragment or credentials"
                .to_owned(),
        ));
    }
    if !transport_is_protected(&url) {
        return Err(ConfigError::Invalid(
            "server.url must use HTTPS unless the host is a loopback address".to_owned(),
        ));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_phase_two_plan() {
        let config = Config::from_toml(
            r#"
            [server]
            url = "https://zorva.example.org/"
            "#,
        )
        .unwrap();
        assert_eq!(config.server.url, "https://zorva.example.org");
        assert_eq!(config.server.ca_file, None);
        assert_eq!(config.server.state_dir, PathBuf::from(DEFAULT_STATE_DIR));
        assert_eq!(config.sandbox.backend, BackendChoice::Auto);
        assert_eq!(config.sandbox.cpus, None);
        assert_eq!(config.sandbox.max_parallel_runs, 2);
        assert_eq!(config.sandbox.vm_memory_mib, 2048);
        assert_eq!(config.sandbox.vm_vcpus, 2);
        assert_eq!(config.sandbox.run_time_limit_secs, 180);
        assert_eq!(config.sandbox.uid_base, 90_000);
        assert!(!config.sandbox.accept_smt_risk);
        assert_eq!(config.sandbox.firecracker_path, None);
        assert_eq!(config.sandbox.jailer_path, None);
        assert_eq!(
            config.images.dir,
            PathBuf::from(DEFAULT_STATE_DIR).join("images")
        );
        assert_eq!(config.images.public_key_file, None);
        assert_eq!(config.images.release_tag, None);
        assert_eq!(
            config.signatures.dir,
            PathBuf::from(DEFAULT_STATE_DIR).join("signatures")
        );
        assert_eq!(
            config.signatures.image_path,
            PathBuf::from(DEFAULT_STATE_DIR).join("signatures.img")
        );
        assert_eq!(config.signatures.update_hours, 24);
        assert_eq!(config.signatures.yara_urls, Vec::<String>::new());
        assert_eq!(config.ai, None);
    }

    #[test]
    fn custom_values_resolve_paths_and_accept_ai() {
        let config = Config::from_toml(
            r#"
            [server]
            url = "http://127.0.0.1:8080"
            ca_file = "/etc/zorva-analyzer/ca.pem"
            state_dir = "/srv/zorva-analyzer"

            [sandbox]
            backend = "firecracker"
            cpus = "36-39"
            max_parallel_runs = 4
            vm_memory_mib = 2048
            vm_vcpus = 4
            run_time_limit_secs = 300
            accept_smt_risk = true
            firecracker_path = "/usr/local/bin/firecracker"
            jailer_path = "/usr/local/bin/jailer"

            [images]
            public_key_file = "/etc/zorva-analyzer/image.pub"
            release_tag = "v1.2.3"

            [signatures]
            update_hours = 12
            yara_urls = ["https://rules.example.org/bundle.zip"]

            [ai]
            openrouter_api_key_file = "/etc/zorva-analyzer/openrouter.key"
            classifier_model = "a/b"
            deny_provider_data_collection = false
            base_url = "http://127.0.0.1:9/v1/"
            "#,
        )
        .unwrap();
        assert_eq!(config.server.url, "http://127.0.0.1:8080");
        assert_eq!(
            config.server.ca_file,
            Some(PathBuf::from("/etc/zorva-analyzer/ca.pem"))
        );
        assert_eq!(
            config.server.state_dir,
            PathBuf::from("/srv/zorva-analyzer")
        );
        assert_eq!(config.sandbox.backend, BackendChoice::Firecracker);
        assert_eq!(config.sandbox.cpus.as_deref(), Some("36-39"));
        assert_eq!(config.sandbox.max_parallel_runs, 4);
        assert_eq!(config.sandbox.vm_memory_mib, 2048);
        assert_eq!(config.sandbox.vm_vcpus, 4);
        assert_eq!(config.sandbox.run_time_limit_secs, 300);
        assert!(config.sandbox.accept_smt_risk);
        assert_eq!(
            config.sandbox.firecracker_path,
            Some(PathBuf::from("/usr/local/bin/firecracker"))
        );
        assert_eq!(
            config.images.dir,
            PathBuf::from("/srv/zorva-analyzer/images")
        );
        assert_eq!(
            config.signatures.dir,
            PathBuf::from("/srv/zorva-analyzer/signatures")
        );
        assert_eq!(
            config.signatures.image_path,
            PathBuf::from("/srv/zorva-analyzer/signatures.img")
        );
        assert_eq!(config.signatures.update_hours, 12);
        assert_eq!(
            config.signatures.yara_urls,
            vec!["https://rules.example.org/bundle.zip".to_owned()]
        );
        assert_eq!(
            config.ai,
            Some(AiConfig {
                api_key_file: PathBuf::from("/etc/zorva-analyzer/openrouter.key"),
                classifier_model: "a/b".to_owned(),
                explainer_model: "deepseek/deepseek-v4.1-flash".to_owned(),
                deny_data_collection: false,
                base_url: "http://127.0.0.1:9/v1".to_owned(),
            })
        );
    }

    fn with_ai(lines: &str) -> Result<AiConfig, ConfigError> {
        let text = format!("[server]\nurl = \"https://z.example\"\n[ai]\n{lines}");
        Config::from_toml(&text).map(|config| config.ai.unwrap())
    }

    #[test]
    fn ai_values_have_safe_defaults_and_bad_values_are_refused() {
        let key = "openrouter_api_key_file = \"/k\"\n";
        let ai = with_ai(key).unwrap();
        assert!(ai.deny_data_collection);
        assert_eq!(ai.classifier_model, "typesafe/jev-1.13");
        assert_eq!(ai.base_url, "https://openrouter.ai/api/v1");
        for (lines, expected) in [
            ("", "openrouter_api_key_file"),
            ("openrouter_api_key_file = \"\"", "openrouter_api_key_file"),
            (&format!("{key}api_key = \"x\""), "unknown field"),
            (
                &format!("{key}classifier_model = \" \""),
                "classifier_model",
            ),
            (&format!("{key}explainer_model = \"\""), "explainer_model"),
            (&format!("{key}base_url = \"http://a.example/v1\""), "HTTPS"),
            (
                &format!("{key}base_url = \"https://u:p@a.example\""),
                "base_url",
            ),
            (&format!("{key}base_url = \"file:///x\""), "base_url"),
        ] {
            let error = with_ai(lines).unwrap_err().to_string();
            assert!(error.contains(expected), "{lines}: {error}");
        }
    }

    #[test]
    fn the_key_file_must_be_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = std::env::temp_dir().join(format!("zorva-ai-key-{}", std::process::id()));
        let ai = with_ai(&format!("openrouter_api_key_file = {path:?}")).unwrap();
        assert!(ai.read_key().is_err());
        std::fs::write(&path, "sk-secret\n").unwrap();
        let results = [0o644, 0o640, 0o600, 0o400].map(|mode| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            ai.read_key()
        });
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, " \n").unwrap();
        let empty = ai.read_key();
        std::fs::remove_file(&path).unwrap();
        assert!(results[0].is_err() && results[1].is_err() && empty.is_err());
        let key = results[2].as_ref().unwrap();
        assert_eq!(key.expose(), "sk-secret");
        assert!(!format!("{key:?}").contains("secret"));
        assert_eq!(results[3].as_ref().unwrap().expose(), "sk-secret");
    }

    #[test]
    fn invalid_values_are_rejected() {
        let cases = [
            ("[server]\nurl = \"\"\n", "server.url must not be empty"),
            (
                "[server]\nurl = \"https://zorva.example.org/api\"\n",
                "server.url must be an HTTP or HTTPS origin",
            ),
            (
                "[server]\nurl = \"http://zorva.example.org\"\n",
                "server.url must use HTTPS",
            ),
            (
                "[server]\nurl = \"ftp://zorva.example.org\"\n",
                "server.url must be an HTTP or HTTPS origin",
            ),
            (
                "[server]\nurl = \"https://user:pass@zorva.example.org\"\n",
                "server.url must be an HTTP or HTTPS origin",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[sandbox]\nbackend = \"xen\"\n",
                "unknown variant",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[sandbox]\nmax_parallel_runs = 0\n",
                "max_parallel_runs",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[sandbox]\nvm_memory_mib = 32\n",
                "vm_memory_mib",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[sandbox]\nvm_vcpus = 0\n",
                "vm_vcpus",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[sandbox]\nrun_time_limit_secs = 0\n",
                "run_time_limit_secs",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[sandbox]\ncpus = \"  \"\n",
                "sandbox.cpus",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[sandbox]\nuid_base = 0\n",
                "uid_base",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[sandbox]\nuid_base = 4294967295\n",
                "uid_base",
            ),
            (
                // The network helper needs the second UID.
                "[server]\nurl = \"https://zorva.example.org\"\n[sandbox]\nuid_base = 4294967294\nmax_parallel_runs = 1\n",
                "uid_base",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[signatures]\nupdate_hours = 0\n",
                "update_hours",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[signatures]\nyara_urls = [\"file:///rules\"]\n",
                "yara_urls[0]",
            ),
            (
                "[server]\nurl = \"https://zorva.example.org\"\n[sandbox]\nunknown_key = 1\n",
                "unknown field",
            ),
        ];
        for (text, needle) in cases {
            let error = Config::from_toml(text).unwrap_err().to_string();
            assert!(error.contains(needle), "{error} does not contain {needle}");
        }
    }

    #[test]
    fn load_reads_a_file_and_reports_missing_files() {
        let dir =
            std::env::temp_dir().join(format!("zorva-analyzer-config-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            "[server]\nurl = \"https://zorva.example.org\"\nstate_dir = \"/tmp/state\"\n",
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.server.state_dir, PathBuf::from("/tmp/state"));
        let missing = dir.join("missing.toml");
        let error = Config::load(&missing).unwrap_err().to_string();
        assert!(error.contains("cannot read configuration"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
