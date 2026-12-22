//! Modular declarative policy reconciliation engine for `mdm-serviced`.

use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use zorva_core::{DeviceSpec, PackageInventory, PolicyReconciliationStatus, ReconciliationState};

/// Read-only device telemetry snapshot passed into each [`PolicyReconciler`].
#[derive(Debug, Clone)]
pub struct ReconcileContext {
    /// Observed OS version string.
    pub os_version: String,
    /// Observed key/value system facts.
    pub facts: BTreeMap<String, String>,
    /// Latest package inventory, if collected.
    pub packages: Option<PackageInventory>,
    /// Evaluation timestamp.
    pub now: DateTime<Utc>,
}

/// Aggregated result of running all registered [`PolicyReconciler`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationReport {
    /// Per-policy evaluation statuses across all domains.
    pub statuses: Vec<PolicyReconciliationStatus>,
    /// `true` when no policy item is in [`ReconciliationState::Drifted`] or
    /// [`ReconciliationState::Failed`].
    pub all_converged: bool,
    /// Number of drifted or failed policy items.
    pub drifted_count: usize,
}

/// Pluggable policy domain reconciler evaluated against a verified [`DeviceSpec`].
pub trait PolicyReconciler: Send + Sync + std::fmt::Debug {
    /// Returns the policy domain name owned by this reconciler.
    fn domain(&self) -> &'static str;

    /// Evaluates `spec` against `ctx` and returns per-item reconciliation statuses.
    fn reconcile(
        &self,
        spec: &DeviceSpec,
        ctx: &ReconcileContext,
    ) -> Vec<PolicyReconciliationStatus>;
}

/// Reconciles `DeviceSpec::target_os_version` against the observed OS version.
#[derive(Debug, Default)]
pub struct OsVersionReconciler;

impl PolicyReconciler for OsVersionReconciler {
    fn domain(&self) -> &'static str {
        "os-version"
    }

    fn reconcile(
        &self,
        spec: &DeviceSpec,
        ctx: &ReconcileContext,
    ) -> Vec<PolicyReconciliationStatus> {
        let Some(target) = spec.target_os_version.as_deref() else {
            return Vec::new();
        };
        let target_trimmed = target.trim();
        let observed = ctx.os_version.trim();
        let converged = !target_trimmed.is_empty()
            && (observed.eq_ignore_ascii_case(target_trimmed)
                || observed
                    .to_ascii_lowercase()
                    .contains(&target_trimmed.to_ascii_lowercase()));

        let (state, drifted, message) = if converged {
            (
                ReconciliationState::Converged,
                false,
                format!("OS version '{observed}' satisfies target '{target_trimmed}'"),
            )
        } else {
            (
                ReconciliationState::Drifted,
                true,
                format!("OS version '{observed}' does not match target '{target_trimmed}'"),
            )
        };

        vec![PolicyReconciliationStatus {
            domain: self.domain().to_owned(),
            key: "target_os_version".to_owned(),
            state,
            drifted,
            message,
            evaluated_at: ctx.now,
        }]
    }
}

/// Reconciles `DeviceSpec::policies` key/value pairs against observed `facts`.
#[derive(Debug, Default)]
pub struct DeclarativePolicyReconciler;

impl PolicyReconciler for DeclarativePolicyReconciler {
    fn domain(&self) -> &'static str {
        "policies"
    }

    fn reconcile(
        &self,
        spec: &DeviceSpec,
        ctx: &ReconcileContext,
    ) -> Vec<PolicyReconciliationStatus> {
        spec.policies
            .iter()
            .map(|(key, desired)| {
                let (state, drifted, message) = match ctx.facts.get(key) {
                    Some(actual) if actual == desired => (
                        ReconciliationState::Converged,
                        false,
                        format!("policy '{key}' converged at '{desired}'"),
                    ),
                    Some(actual) => (
                        ReconciliationState::Drifted,
                        true,
                        format!(
                            "policy '{key}' drifted: expected '{desired}', observed '{actual}'"
                        ),
                    ),
                    None => (
                        ReconciliationState::Drifted,
                        true,
                        format!("policy '{key}' drifted: expected '{desired}', no observed value"),
                    ),
                };

                PolicyReconciliationStatus {
                    domain: self.domain().to_owned(),
                    key: key.clone(),
                    state,
                    drifted,
                    message,
                    evaluated_at: ctx.now,
                }
            })
            .collect()
    }
}

/// Reconciles `DeviceSpec::packages` against the collected [`PackageInventory`].
#[derive(Debug, Default)]
pub struct PackagePolicyReconciler;

impl PolicyReconciler for PackagePolicyReconciler {
    fn domain(&self) -> &'static str {
        "packages"
    }

    fn reconcile(
        &self,
        spec: &DeviceSpec,
        ctx: &ReconcileContext,
    ) -> Vec<PolicyReconciliationStatus> {
        spec.packages
            .iter()
            .map(|pkg| {
                let (state, drifted, message) = match &ctx.packages {
                    None => (
                        ReconciliationState::Pending,
                        false,
                        format!("package '{pkg}' pending initial inventory collection"),
                    ),
                    Some(inv) if inv.installed.iter().any(|p| p.name == *pkg) => (
                        ReconciliationState::Converged,
                        false,
                        format!("required package '{pkg}' is installed"),
                    ),
                    Some(_) => (
                        ReconciliationState::Drifted,
                        true,
                        format!("required package '{pkg}' is not installed"),
                    ),
                };

                PolicyReconciliationStatus {
                    domain: self.domain().to_owned(),
                    key: pkg.clone(),
                    state,
                    drifted,
                    message,
                    evaluated_at: ctx.now,
                }
            })
            .collect()
    }
}

/// Orchestrates one or more [`PolicyReconciler`] implementations over a [`DeviceSpec`].
#[derive(Debug)]
pub struct ReconciliationEngine {
    reconcilers: Vec<Box<dyn PolicyReconciler>>,
}

impl Default for ReconciliationEngine {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl ReconciliationEngine {
    /// Creates a [`ReconciliationEngine`] with the built-in OS, policy, and package reconcilers.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::with_reconcilers(vec![
            Box::new(OsVersionReconciler),
            Box::new(DeclarativePolicyReconciler),
            Box::new(PackagePolicyReconciler),
            Box::new(crate::repo_audit::RepoPolicyReconciler),
        ])
    }

    /// Creates a [`ReconciliationEngine`] from a custom list of reconcilers.
    #[must_use]
    pub fn with_reconcilers(reconcilers: Vec<Box<dyn PolicyReconciler>>) -> Self {
        Self { reconcilers }
    }

    /// Evaluates all registered reconcilers against `spec` and `ctx`.
    #[must_use]
    pub fn reconcile(&self, spec: &DeviceSpec, ctx: &ReconcileContext) -> ReconciliationReport {
        let mut statuses = Vec::new();
        for reconciler in &self.reconcilers {
            statuses.extend(reconciler.reconcile(spec, ctx));
        }
        let drifted_count = statuses
            .iter()
            .filter(|s| {
                matches!(
                    s.state,
                    ReconciliationState::Drifted | ReconciliationState::Failed
                )
            })
            .count();
        ReconciliationReport {
            statuses,
            all_converged: drifted_count == 0,
            drifted_count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zorva_core::InstalledPackage;

    #[test]
    fn engine_detects_convergence_and_drift_across_domains() {
        let engine = ReconciliationEngine::with_defaults();
        let spec = DeviceSpec {
            deep_scan: None,
            target_os_version: Some("Fedora Linux 45".to_owned()),
            policies: BTreeMap::from([
                ("firewall".to_owned(), "enabled".to_owned()),
                ("selinux".to_owned(), "enforcing".to_owned()),
            ]),
            packages: vec!["mdm-service".to_owned(), "missing-pkg".to_owned()],
            managed_repos: Vec::new(),
            flatpak: None,
            require_disk_encryption: false,
            checks: Vec::new(),
            protection: None,
            host_isolation: None,
            telemetry: None,
        };

        let ctx = ReconcileContext {
            os_version: "Fedora Linux 45 (Workstation Edition)".to_owned(),
            facts: BTreeMap::from([
                ("firewall".to_owned(), "enabled".to_owned()),
                ("selinux".to_owned(), "permissive".to_owned()),
            ]),
            packages: Some(PackageInventory::from_parts(
                Utc::now(),
                vec![InstalledPackage {
                    name: "mdm-service".to_owned(),
                    epoch: 0,
                    version: "0.1.0".to_owned(),
                    release: "1.fc45".to_owned(),
                    arch: "x86_64".to_owned(),
                }],
                Vec::new(),
                Vec::new(),
            )),
            now: Utc::now(),
        };

        let report = engine.reconcile(&spec, &ctx);
        assert!(!report.all_converged);
        assert_eq!(report.drifted_count, 2);
        assert_eq!(report.statuses.len(), 5);
    }
}
