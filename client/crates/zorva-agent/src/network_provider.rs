use crate::checks::{CheckContext, CheckFuture, CheckProvider};
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamValue,
    Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for `NetworkManager` Wi-Fi profile security (`#28`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NetworkCheckProvider;

impl CheckProvider for NetworkCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![CheckDefinition {
            id: CheckId::parse("network.no_open_wifi_autoconnect").expect("valid id"),
            title: "No autoconnect on open or weak Wi-Fi networks".to_owned(),
            description: "Flags saved NetworkManager Wi-Fi profiles that use open, WEP, or WPA1 security with autoconnect enabled.".to_owned(),
            area: "network".to_owned(),
            severity: Severity::Medium,
            default_mode: CheckMode::Report,
            remediation_kind: RemediationKind::Manual,
            remediation_hint: "Disable autoconnect or remove open/WEP/WPA1 Wi-Fi connections in NetworkManager.".to_owned(),
            requires_confirmation: false,
            reboot_required: false,
            params: Vec::new(),
            references: vec![Reference {
                framework: "NIST SP 800-53".to_owned(),
                id: "AC-18".to_owned(),
                title: Some("Wireless Access".to_owned()),
                url: None,
            }],
        }]
    }

    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        _params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        Box::pin(async move {
            let now = ctx.now();
            if check_id.as_str() != "network.no_open_wifi_autoconnect" {
                return Err(format!("unknown check id: {check_id}"));
            }
            let dir = ctx.resolve_path("/etc/NetworkManager/system-connections");
            let Ok(entries) = std::fs::read_dir(&dir) else {
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::Pass,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "No unsafe Wi-Fi autoconnect profiles found".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                });
            };

            let mut unsafe_profiles = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("nmconnection") {
                    continue;
                }
                let Ok(content) = std::fs::read_to_string(&path) else {
                    continue;
                };
                if !content.contains("type=wifi") {
                    continue;
                }
                let autoconnect_disabled = content.contains("autoconnect=false");
                let has_strong_security = content.contains("key-mgmt=wpa-psk")
                    || content.contains("key-mgmt=sae")
                    || content.contains("key-mgmt=wpa-eap");
                if !autoconnect_disabled && !has_strong_security {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("unknown")
                        .to_owned();
                    unsafe_profiles.push(name);
                }
            }

            let ok = unsafe_profiles.is_empty();
            Ok(CheckResult {
                check_id: check_id.clone(),
                status: if ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                mode: CheckMode::Report,
                enforcement: EnforcementOutcome::NotAttempted,
                summary: if ok {
                    "All saved Wi-Fi autoconnect profiles use strong encryption".to_owned()
                } else {
                    format!(
                        "{} Wi-Fi profile(s) allow autoconnect without WPA2/WPA3",
                        unsafe_profiles.len()
                    )
                },
                details: (!unsafe_profiles.is_empty()).then(|| unsafe_profiles.join(", ")),
                remediation_hint: (!ok)
                    .then(|| "Set `autoconnect=false` or switch to WPA2/WPA3/802.1X.".to_owned()),
                evaluated_at: now,
                duration_ms: 0,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn network_provider_flags_open_wifi_autoconnect() {
        let dir = std::env::temp_dir().join(format!("mdm-nm-test-{}", zorva_core::DeviceId::new()));
        let sc = dir.join("etc/NetworkManager/system-connections");
        std::fs::create_dir_all(&sc).expect("mkdir");
        std::fs::write(
            sc.join("CafeGuest.nmconnection"),
            "[connection]\nid=CafeGuest\ntype=wifi\n\n[wifi]\nssid=CafeGuest\n",
        )
        .expect("write");

        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(crate::checks::SystemCommandRunner),
        };
        let provider = NetworkCheckProvider;
        let id = CheckId::parse("network.no_open_wifi_autoconnect").expect("id");

        let fail = provider
            .evaluate(&id, &BTreeMap::new(), &ctx)
            .await
            .expect("eval");
        assert_eq!(fail.status, CheckStatus::Fail);

        std::fs::write(
            sc.join("CafeGuest.nmconnection"),
            "[connection]\nid=CafeGuest\ntype=wifi\nautoconnect=false\n",
        )
        .expect("update");
        let pass = provider
            .evaluate(&id, &BTreeMap::new(), &ctx)
            .await
            .expect("eval");
        assert_eq!(pass.status, CheckStatus::Pass);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
