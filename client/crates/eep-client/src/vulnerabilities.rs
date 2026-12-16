//! Local vulnerability inventory for the EEP interfaces.

use serde::Serialize;
use zorva_ipc::{LocalPackageAdvisories, LocalServiceClient, LocalVulnerabilities};

/// Independent results from the OSV cache and Fedora advisory inventory.
#[derive(Debug, Clone, Serialize)]
pub struct VulnerabilityReports {
    /// OSV matches or a reason why they are unavailable.
    pub osv: Result<LocalVulnerabilities, String>,
    /// Fedora package advisories or a reason why they are unavailable.
    pub fedora: Result<LocalPackageAdvisories, String>,
}

/// Fetches both local reports. No management server connection is required.
pub async fn fetch_vulnerability_reports(target: &str) -> VulnerabilityReports {
    match LocalServiceClient::new(target) {
        Ok(client) => {
            let (osv, fedora) = tokio::join!(client.vulnerabilities(), client.package_advisories());
            VulnerabilityReports {
                osv: osv.map_err(|error| error.to_string()),
                fedora: fedora.map_err(|error| error.to_string()),
            }
        }
        Err(error) => {
            let error = error.to_string();
            VulnerabilityReports {
                osv: Err(error.clone()),
                fedora: Err(error),
            }
        }
    }
}

fn append_ecosystem_warnings(lines: &mut Vec<String>, report: &LocalVulnerabilities) {
    if report.unscoped_advisories > 0 {
        lines.push(format!(
            "{} advisories lack ecosystem information; matches are uncertain.",
            report.unscoped_advisories
        ));
    }
    match &report.sources_without_scoped_advisories {
        Some(sources) if !sources.is_empty() => lines.push(format!(
            "The feed has no scoped advisory records for {sources:?}; coverage is unknown."
        )),
        None => {
            lines
                .push("The agent did not report whether the feed covers available sources.".into());
        }
        _ => {}
    }
    if !report.ignored_ecosystems.is_empty() {
        lines.push(format!(
            "{} feed ecosystem(s) did not match the inventory.",
            report.ignored_ecosystems.len()
        ));
    }
}

impl VulnerabilityReports {
    /// Formats findings and coverage limitations for an administrator.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        match &self.osv {
            Err(error) => lines.push(format!("OSV vulnerability report unavailable: {error}")),
            Ok(report) => {
                lines.push(format!(
                    "OSV vulnerability matches: {} (cache updated {})",
                    report.findings.len(),
                    report.cache_updated_at
                ));
                if let Some(warning) = report.cache_freshness.warning("OSV cache file") {
                    lines.push(warning);
                }
                if report.kev_updated_at.is_some()
                    && let Some(warning) =
                        report.kev_freshness.warning("Known-exploited catalog file")
                {
                    lines.push(warning);
                }
                match report.rpm_inventory_last_refresh_ok {
                    Some(true) => {},
                    Some(false) => lines.push("RPM inventory refresh failed; matches may be incomplete or based on an older inventory.".into()),
                    None => lines.push("RPM inventory refresh status is unknown.".into()),
                }
                if let Some(updated) = report.rpm_inventory_collected_at {
                    lines.push(format!("RPM inventory collected {updated}"));
                }
                if report.kev_updated_at.is_none() {
                    lines.push(
                        "Known-exploited catalog unavailable; exploitation status is unknown."
                            .into(),
                    );
                }
                if !report.flatpak_included {
                    lines.push("Flatpak inventory unavailable for this report.".into());
                }
                if report.flatpak_included {
                    lines.push("On enrolled devices, recent user Flatpak reports are sent to the management server.".into());
                    lines.push(
                        "Other users’ private Flatpak installations may not be included.".into(),
                    );
                }
                for user in &report.user_flatpak_coverage {
                    lines.push(format!("User {} Flatpak inventory received {} (applications without versions: {}; runtimes without versions: {}).", user.uid, user.received_at,
                        user.apps_unversioned.map_or_else(|| "unknown".into(), |count| count.to_string()),
                        user.runtimes_unversioned.map_or_else(|| "unknown".into(), |count| count.to_string())));
                }
                if report.flatpak_included && report.flatpak_apps_unversioned.is_none() {
                    lines.push("Flatpak application inventory unavailable or not reported.".into());
                }
                if let Some(count) = report.flatpak_apps_unversioned.filter(|count| *count > 0) {
                    lines.push(format!(
                        "{count} Flatpak application(s) lack versions and were not checked."
                    ));
                }
                if !report.flatpak_runtimes_included {
                    lines.push("Flatpak runtime inventory unavailable for this report.".into());
                } else if report.flatpak_runtimes_unversioned > 0 {
                    lines.push(format!(
                        "{} Flatpak runtime(s) lack versions and were not checked.",
                        report.flatpak_runtimes_unversioned
                    ));
                }
                if let Some(warning) =
                    zorva_ipc::zorva_core::protection::advisories::unsupported_range_warning(
                        &report.unsupported_range_advisories,
                    )
                {
                    lines.push(warning);
                }
                append_ecosystem_warnings(&mut lines, report);
                for finding in &report.findings {
                    let cves = if finding.advisory.cves.is_empty() {
                        String::new()
                    } else {
                        format!(" (CVEs: {})", finding.advisory.cves.join(", "))
                    };
                    lines.push(format!(
                        "{} {}: {}{}{} — {}",
                        finding.package,
                        finding.installed,
                        finding.advisory.id,
                        cves,
                        if !finding.advisory.known_exploited_cves.is_empty() {
                            format!(
                                " [known exploitation: {}]",
                                finding.advisory.known_exploited_cves.join(", ")
                            )
                        } else if finding.advisory.known_exploited {
                            " [known exploitation]".to_owned()
                        } else {
                            String::new()
                        },
                        finding.remediation()
                    ));
                }
            }
        }
        append_fedora_lines(&mut lines, &self.fedora);
        lines
    }
}

fn append_fedora_lines(lines: &mut Vec<String>, fedora: &Result<LocalPackageAdvisories, String>) {
    match fedora {
        Err(error) => lines.push(format!("Fedora security advisories unavailable: {error}")),
        Ok(report) if report.status != zorva_ipc::zorva_core::PackageDataStatus::Available => {
            lines.push("Fedora security advisories: unknown (data unavailable).".into());
        }
        Ok(report) => {
            lines.push(format!(
                "Fedora security advisories: {} (collected {})",
                report.advisories.len(),
                report.collected_at
            ));
            if let Some(warning) = report
                .inventory_freshness
                .warning("Fedora advisory inventory")
            {
                lines.push(warning);
            }
            if report.kev_updated_at.is_some()
                && let Some(warning) = report.kev_freshness.warning("Known-exploited catalog file")
            {
                lines.push(warning);
            }
            if report.kev_updated_at.is_none() {
                lines.push(
                    "Known-exploited catalog unavailable; exploitation status is unknown.".into(),
                );
            }
            for entry in &report.advisories {
                lines.push(format!(
                    "{} [{}]: {} | {}{}",
                    entry.advisory.id,
                    entry.advisory.severity,
                    entry.advisory.title,
                    entry.advisory.cves.join(", "),
                    if entry.known_exploited_cves.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " [known exploitation: {}]",
                            entry.known_exploited_cves.join(", ")
                        )
                    }
                ));
            }
            if !report.advisories.is_empty() {
                lines.push("Review available security updates, then run sudo dnf upgrade.".into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, http::StatusCode, routing::get};

    #[test]
    fn displays_osv_cve_aliases_and_known_exploitation() {
        let report = serde_json::from_value(serde_json::json!({
            "cache_updated_at":"2026-01-01T00:00:00Z", "flatpak_included":false,
            "findings":[{
                "package":"example", "installed":"1.0", "advisory":{
                    "id":"GHSA-example", "package":"example", "fixed_version":"2.0",
                    "cves":["CVE-2026-1234", "CVE-2026-5678"], "known_exploited":true,
                    "known_exploited_cves":["CVE-2026-5678"]
                }
            }]
        }))
        .unwrap();
        let lines = VulnerabilityReports {
            osv: Ok(report),
            fedora: Err("unavailable".into()),
        }
        .lines();
        assert!(lines.iter().any(|line| {
            line.contains("GHSA-example (CVEs: CVE-2026-1234, CVE-2026-5678) [known exploitation: CVE-2026-5678]")
        }));
    }

    #[tokio::test]
    async fn keeps_fedora_results_when_osv_cache_is_unavailable() {
        let app = Router::new()
            .route("/v1/vulnerabilities", get(|| async { StatusCode::SERVICE_UNAVAILABLE }))
            .route("/v1/package-advisories", get(|| async { Json(serde_json::json!({
                "collected_at": "2026-01-01T00:00:00Z", "status": "available", "kev_updated_at": null, "advisories": []
            })) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let reports = fetch_vulnerability_reports(&format!("http://{address}")).await;
        assert!(reports.osv.is_err());
        assert!(reports.fedora.is_ok());
        let lines = reports.lines().join("\n");
        assert!(lines.contains("OSV vulnerability report unavailable"));
        assert!(lines.contains("Fedora security advisories: 0"));
        assert!(lines.contains("exploitation status is unknown"));
        task.abort();
    }

    #[test]
    fn reports_failed_or_unknown_rpm_refresh_without_calling_results_clean() {
        let mut report: zorva_ipc::LocalVulnerabilities =
            serde_json::from_value(serde_json::json!({
                "cache_updated_at":"2026-01-01T00:00:00Z", "flatpak_included":true, "findings":[]
            }))
            .unwrap();
        let results = |report| VulnerabilityReports {
            osv: Ok(report),
            fedora: Err("unavailable".into()),
        };
        assert!(
            results(report.clone())
                .lines()
                .join("\n")
                .contains("The agent did not report whether the feed covers available sources.")
        );
        report.sources_without_scoped_advisories = Some(vec!["Fedora 45".into()]);
        assert!(results(report.clone()).lines().join("\n").contains(
            "The feed has no scoped advisory records for [\"Fedora 45\"]; coverage is unknown."
        ));
        assert!(
            results(report.clone())
                .lines()
                .join("\n")
                .contains("RPM inventory refresh status is unknown")
        );
        assert!(
            results(report.clone())
                .lines()
                .join("\n")
                .contains("Other users’ private Flatpak installations may not be included.")
        );
        assert!(results(report.clone()).lines().join("\n").contains(
            "On enrolled devices, recent user Flatpak reports are sent to the management server."
        ));
        report.rpm_inventory_last_refresh_ok = Some(false);
        assert!(
            results(report)
                .lines()
                .join("\n")
                .contains("RPM inventory refresh failed")
        );
    }

    #[test]
    fn warns_for_stale_future_and_legacy_freshness() {
        use zorva_ipc::AdvisoryFreshness;
        let mut report: zorva_ipc::LocalVulnerabilities =
            serde_json::from_value(serde_json::json!({
                "cache_updated_at":"2026-01-01T00:00:00Z", "flatpak_included":false, "findings":[]
            }))
            .unwrap();
        let lines = |report| {
            VulnerabilityReports {
                osv: Ok(report),
                fedora: Err("unavailable".into()),
            }
            .lines()
            .join("\n")
        };
        assert!(lines(report.clone()).contains("OSV cache file freshness is unknown"));
        report.cache_freshness = AdvisoryFreshness::Stale;
        assert!(lines(report.clone()).contains("OSV cache file is older than 48 hours"));
        report.cache_freshness = AdvisoryFreshness::Future;
        assert!(lines(report).contains("OSV cache file has a future timestamp"));
    }

    #[tokio::test]
    async fn missing_agent_never_appears_as_a_clean_report() {
        let reports = fetch_vulnerability_reports("unix:///nonexistent/zorva.sock").await;
        assert!(reports.osv.is_err());
        assert!(reports.fedora.is_err());
        assert!(reports.lines().join("\n").contains("unavailable"));
    }
}
