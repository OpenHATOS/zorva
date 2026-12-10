use crate::{CheckId, CheckMode, CheckPack, PackEntry, ParamValue, StoredCheckPack};
use std::collections::BTreeMap;

fn entry(id: &str, mode: CheckMode, params: BTreeMap<String, ParamValue>) -> PackEntry {
    PackEntry {
        check_id: CheckId::parse(id).expect("valid builtin check id"),
        mode,
        params,
    }
}

fn int_param(k: &str, v: i64) -> BTreeMap<String, ParamValue> {
    BTreeMap::from([(k.to_owned(), ParamValue::Int(v))])
}

fn str_param(k: &str, v: &str) -> BTreeMap<String, ParamValue> {
    BTreeMap::from([(k.to_owned(), ParamValue::String(v.to_owned()))])
}

/// Returns the three built-in RFC-0002 § 10 security baseline packs (`essentials`, `recommended`, `strict`).
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "Declarative definitions for Essentials, Recommended, and Strict built-in check packs"
)]
pub fn builtin_check_packs() -> Vec<StoredCheckPack> {
    let essentials = StoredCheckPack {
        pack: CheckPack {
            id: "essentials".to_owned(),
            name: "Essentials".to_owned(),
            description: "Safe, invisible baseline protections for home devices.".to_owned(),
            version: "1.0.0".to_owned(),
            entries: vec![
                entry(
                    "updates.automatic_enabled",
                    CheckMode::Enforce,
                    str_param("scope", "security"),
                ),
                entry("selinux.enforcing", CheckMode::Enforce, BTreeMap::new()),
                entry("firewall.enabled", CheckMode::Enforce, BTreeMap::new()),
                entry(
                    "desktop.screen_lock",
                    CheckMode::Enforce,
                    int_param("idle_delay_minutes", 15),
                ),
                entry(
                    "desktop.lock_on_suspend",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry("desktop.no_autologin", CheckMode::Enforce, BTreeMap::new()),
                entry(
                    "logging.journal_persistent",
                    CheckMode::Enforce,
                    int_param("min_size_mb", 500),
                ),
                entry(
                    "time.sync",
                    CheckMode::Enforce,
                    int_param("max_offset_seconds", 1),
                ),
                entry(
                    "accounts.no_empty_passwords",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry(
                    "updates.security_pending",
                    CheckMode::Report,
                    int_param("max_age_days", 7),
                ),
                entry("updates.reboot_pending", CheckMode::Report, BTreeMap::new()),
                entry(
                    "firmware.updates_pending",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry("disk.root_encrypted", CheckMode::Report, BTreeMap::new()),
                entry("disk.home_encrypted", CheckMode::Report, BTreeMap::new()),
                entry("boot.secure_boot", CheckMode::Report, BTreeMap::new()),
                entry(
                    "backup.recent",
                    CheckMode::Report,
                    int_param("max_age_days", 7),
                ),
                entry(
                    "network.no_open_wifi_autoconnect",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
            ],
        },
        builtin: true,
    };

    let recommended = StoredCheckPack {
        pack: CheckPack {
            id: "recommended".to_owned(),
            name: "Recommended".to_owned(),
            description: "Balanced baseline for small businesses and managed workstations."
                .to_owned(),
            version: "1.0.0".to_owned(),
            entries: vec![
                entry(
                    "updates.automatic_enabled",
                    CheckMode::Enforce,
                    str_param("scope", "security"),
                ),
                entry(
                    "updates.security_pending",
                    CheckMode::Enforce,
                    int_param("max_age_days", 7),
                ),
                entry("updates.reboot_pending", CheckMode::Report, BTreeMap::new()),
                entry(
                    "packages.repo_signatures",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry(
                    "flatpak.remotes_allowed",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry(
                    "firmware.updates_pending",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry(
                    "firmware.hsi_level",
                    CheckMode::Report,
                    int_param("min_hsi_level", 1),
                ),
                entry("disk.root_encrypted", CheckMode::Report, BTreeMap::new()),
                entry("disk.home_encrypted", CheckMode::Report, BTreeMap::new()),
                entry(
                    "disk.recovery_key_escrowed",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry("boot.secure_boot", CheckMode::Report, BTreeMap::new()),
                entry("selinux.enforcing", CheckMode::Enforce, BTreeMap::new()),
                entry(
                    "kernel.hardening_sysctl",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry("firewall.enabled", CheckMode::Enforce, BTreeMap::new()),
                entry("firewall.open_ports", CheckMode::Report, BTreeMap::new()),
                entry(
                    "desktop.screen_lock",
                    CheckMode::Enforce,
                    int_param("idle_delay_minutes", 15),
                ),
                entry(
                    "desktop.lock_on_suspend",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry("desktop.no_autologin", CheckMode::Enforce, BTreeMap::new()),
                entry(
                    "network.no_open_wifi_autoconnect",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry("dns.encrypted", CheckMode::Report, str_param("mode", "yes")),
                entry("trust.unmanaged_cas", CheckMode::Report, BTreeMap::new()),
                entry("browser.managed_policy", CheckMode::Report, BTreeMap::new()),
                entry(
                    "accounts.unauthorized_admins",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry(
                    "accounts.no_empty_passwords",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry(
                    "accounts.password_quality",
                    CheckMode::Enforce,
                    int_param("minlen", 12),
                ),
                entry("accounts.lockout", CheckMode::Report, int_param("deny", 5)),
                entry(
                    "crypto.system_policy",
                    CheckMode::Report,
                    str_param("minimum", "DEFAULT"),
                ),
                entry(
                    "logging.journal_persistent",
                    CheckMode::Enforce,
                    int_param("min_size_mb", 500),
                ),
                entry(
                    "time.sync",
                    CheckMode::Enforce,
                    int_param("max_offset_seconds", 1),
                ),
                entry(
                    "surface.unneeded_services",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry("surface.core_dumps", CheckMode::Enforce, BTreeMap::new()),
                entry(
                    "backup.recent",
                    CheckMode::Report,
                    int_param("max_age_days", 3),
                ),
            ],
        },
        builtin: true,
    };

    let strict = StoredCheckPack {
        pack: CheckPack {
            id: "strict".to_owned(),
            name: "Strict".to_owned(),
            description: "High-assurance baseline derived from DISA STIG/SRG guidance.".to_owned(),
            version: "1.0.0".to_owned(),
            entries: vec![
                entry(
                    "updates.automatic_enabled",
                    CheckMode::Enforce,
                    str_param("scope", "security"),
                ),
                entry(
                    "updates.security_pending",
                    CheckMode::Enforce,
                    int_param("max_age_days", 3),
                ),
                entry("updates.reboot_pending", CheckMode::Report, BTreeMap::new()),
                entry(
                    "packages.repo_signatures",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry(
                    "flatpak.remotes_allowed",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry(
                    "firmware.updates_pending",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry(
                    "firmware.hsi_level",
                    CheckMode::Report,
                    int_param("min_hsi_level", 2),
                ),
                entry("disk.root_encrypted", CheckMode::Report, BTreeMap::new()),
                entry("disk.home_encrypted", CheckMode::Report, BTreeMap::new()),
                entry(
                    "disk.recovery_key_escrowed",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry("disk.tpm_unlock", CheckMode::Report, BTreeMap::new()),
                entry("boot.secure_boot", CheckMode::Report, BTreeMap::new()),
                entry("selinux.enforcing", CheckMode::Enforce, BTreeMap::new()),
                entry(
                    "kernel.hardening_sysctl",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry("kernel.lockdown", CheckMode::Report, BTreeMap::new()),
                entry("firewall.enabled", CheckMode::Enforce, BTreeMap::new()),
                entry("firewall.open_ports", CheckMode::Report, BTreeMap::new()),
                entry(
                    "usb.mass_storage_blocked",
                    CheckMode::Report,
                    str_param("preset", "block-mass-storage"),
                ),
                entry(
                    "desktop.screen_lock",
                    CheckMode::Enforce,
                    int_param("idle_delay_minutes", 10),
                ),
                entry(
                    "desktop.lock_on_suspend",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry("desktop.no_autologin", CheckMode::Enforce, BTreeMap::new()),
                entry(
                    "network.no_open_wifi_autoconnect",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry(
                    "dns.encrypted",
                    CheckMode::Enforce,
                    str_param("mode", "yes"),
                ),
                entry("trust.unmanaged_cas", CheckMode::Report, BTreeMap::new()),
                entry(
                    "browser.managed_policy",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry(
                    "accounts.unauthorized_admins",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry(
                    "accounts.no_empty_passwords",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry(
                    "accounts.password_quality",
                    CheckMode::Enforce,
                    int_param("minlen", 15),
                ),
                entry("accounts.lockout", CheckMode::Enforce, int_param("deny", 3)),
                entry(
                    "crypto.system_policy",
                    CheckMode::Report,
                    str_param("minimum", "FUTURE"),
                ),
                entry("ssh.server_hardened", CheckMode::Enforce, BTreeMap::new()),
                entry(
                    "logging.journal_persistent",
                    CheckMode::Enforce,
                    int_param("min_size_mb", 1000),
                ),
                entry("logging.auditd", CheckMode::Enforce, BTreeMap::new()),
                entry(
                    "time.sync",
                    CheckMode::Enforce,
                    int_param("max_offset_seconds", 1),
                ),
                entry(
                    "surface.unneeded_services",
                    CheckMode::Report,
                    BTreeMap::new(),
                ),
                entry(
                    "surface.kernel_modules",
                    CheckMode::Enforce,
                    BTreeMap::new(),
                ),
                entry("surface.core_dumps", CheckMode::Enforce, BTreeMap::new()),
                entry(
                    "backup.recent",
                    CheckMode::Report,
                    int_param("max_age_days", 1),
                ),
                entry("integrity.aide", CheckMode::Report, BTreeMap::new()),
                entry("integrity.fapolicyd", CheckMode::Report, BTreeMap::new()),
            ],
        },
        builtin: true,
    };

    vec![essentials, recommended, strict]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_packs_are_well_formed_and_strict_disclaims_stig_compliance() {
        let packs = builtin_check_packs();
        assert_eq!(packs.len(), 3);
        let strict = packs
            .iter()
            .find(|p| p.pack.id == "strict")
            .expect("strict");
        assert!(
            strict
                .pack
                .description
                .contains("derived from DISA STIG/SRG")
        );
        assert!(!strict.pack.description.contains("STIG compliant"));
    }
}
