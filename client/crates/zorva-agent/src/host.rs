//! Detects the platform and hostname of the machine that runs `zorvad`.
//!
//! Linux-only providers, mesh services, protection engines and command-line
//! tools must not run on Windows. Callers check these predicates before they
//! start such work.

use zorva_core::{Platform, validate_hostname};

/// Hostname used only when the operating system reports no valid name.
pub const FALLBACK_HOSTNAME: &str = "zorva-device";

/// Returns the platform of the machine that runs this process.
///
/// Windows hosts report [`Platform::Windows`]. Other hosts report
/// [`Platform::Fedora`], the only Linux platform with built-in checks.
#[must_use]
pub const fn detect_platform() -> Platform {
    if cfg!(windows) {
        Platform::Windows
    } else {
        Platform::Fedora
    }
}

/// Whether Linux-only providers, mesh and protection services may run for `platform`.
///
/// Both the host operating system and the configured platform must be Linux.
/// Configuration alone cannot enable Linux providers on another host.
#[must_use]
pub const fn runs_linux_providers(platform: Platform) -> bool {
    cfg!(target_os = "linux") && matches!(platform, Platform::Fedora | Platform::Hatos)
}

/// Whether the built-in Windows baseline checks may run for `platform`.
///
/// Both the host operating system and the configured platform must be Windows.
#[must_use]
pub const fn runs_windows_baseline(platform: Platform) -> bool {
    cfg!(windows) && matches!(platform, Platform::Windows)
}

/// Whether the host operating system can run Linux command-line tools.
///
/// Commands such as `systemctl`, `loginctl` and `systemd-creds` are only
/// spawned when this returns `true`.
#[must_use]
pub const fn linux_commands_available() -> bool {
    cfg!(target_os = "linux")
}

/// Returns the hostname of this machine.
///
/// Windows reads `COMPUTERNAME`. Other systems read `/etc/hostname`.
#[must_use]
pub fn detect_hostname() -> String {
    let reported = if cfg!(windows) {
        std::env::var("COMPUTERNAME").ok()
    } else {
        std::fs::read_to_string("/etc/hostname").ok()
    };
    select_hostname(reported.as_deref())
}

/// Returns the trimmed `candidate` if it is a valid hostname, else [`FALLBACK_HOSTNAME`].
#[must_use]
pub fn select_hostname(candidate: Option<&str>) -> String {
    candidate
        .map(str::trim)
        .filter(|name| validate_hostname(name).is_ok())
        .unwrap_or(FALLBACK_HOSTNAME)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_hostname_trims_a_valid_name() {
        assert_eq!(select_hostname(Some("  ws-01\n")), "ws-01");
    }

    #[test]
    fn select_hostname_uses_fallback_when_missing_or_blank() {
        assert_eq!(select_hostname(None), FALLBACK_HOSTNAME);
        assert_eq!(select_hostname(Some("   \n")), FALLBACK_HOSTNAME);
    }

    #[test]
    fn detect_hostname_is_always_a_valid_name() {
        let name = detect_hostname();
        assert!(
            validate_hostname(&name).is_ok(),
            "invalid hostname {name:?}"
        );
    }

    #[test]
    fn detected_platform_matches_the_host_operating_system() {
        if cfg!(windows) {
            assert_eq!(detect_platform(), Platform::Windows);
        } else {
            assert_eq!(detect_platform(), Platform::Fedora);
        }
    }

    #[test]
    fn linux_platform_needs_a_linux_host() {
        assert_eq!(
            runs_linux_providers(Platform::Fedora),
            cfg!(target_os = "linux")
        );
        assert_eq!(
            runs_linux_providers(Platform::Hatos),
            cfg!(target_os = "linux")
        );
    }

    #[test]
    fn windows_platform_never_enables_linux_providers() {
        assert!(!runs_linux_providers(Platform::Windows));
        assert!(!runs_linux_providers(Platform::MacOs));
        assert!(!runs_linux_providers(Platform::Android));
    }
}
