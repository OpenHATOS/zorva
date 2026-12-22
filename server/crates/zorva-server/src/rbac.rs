//! Fine-grained RFC-0008 RBAC route permission matrix (RFC-0008-R2, R10).
//!
//! Enforces explicit fail-closed authorization across all five RFC-0008 roles:
//! `ReadOnly`, `TriageAnalyst`, `ReverseEngineer`, `IncidentResponder`, and `GlobalAdmin`
//! (with non-destructive migration mapping from legacy `Owner`, `Admin`, and `Viewer`).
//! Any unmapped route or unknown role is denied with RFC 9457 `403 Forbidden`.

use crate::ApiError;
use axum::http::Method;
use zorva_core::{AdminRole, RemoteCommandKind};

/// Logical operator action groups defined in RFC-0008 section 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionGroup {
    /// Operator's own session, sign-in keys, tenant switching, and browser diagnostics.
    SelfService,
    /// Read device inventory, check status, packs, groups, exceptions, and compliance reports.
    ReadFleetInventory,
    /// Read protection events, tamper events, log search, command history, and deep-scan status.
    ReadTriageData,
    /// Submit or inspect reverse-engineering/deep-scan samples and analysis jobs.
    ReverseEngineeringAnalysis,
    /// Change host network isolation state (`isolate`, `isolate/release`).
    ChangeIsolation,
    /// Enqueue signed remote commands (further checked per [`RemoteCommandKind`]).
    CreateRemoteCommand,
    /// Read or reveal device secrets and disk recovery keys.
    ReadDeviceSecrets,
    /// Modify packs, device assignments, specs, groups, rollouts, exceptions, or settings.
    ManagePoliciesAndFleet,
    /// Manage enrollment codes, admin accounts/roles, tenants, mesh grants, alerts, and sinks.
    ManageEnrollmentUsersMeshDestinations,
    /// Read or verify administrator and fleet audit logs.
    ReadAuditRecords,
}

/// Evaluates whether `role` is permitted to perform `action` (RFC-0008-R2, R10).
#[must_use]
pub const fn role_allows(role: AdminRole, action: ActionGroup) -> bool {
    let canonical = role.canonical_rfc0008();
    match action {
        ActionGroup::SelfService | ActionGroup::ReadFleetInventory => true,
        ActionGroup::ReadTriageData => matches!(
            canonical,
            AdminRole::TriageAnalyst
                | AdminRole::ReverseEngineer
                | AdminRole::IncidentResponder
                | AdminRole::GlobalAdmin
        ),
        ActionGroup::ReverseEngineeringAnalysis => matches!(
            canonical,
            AdminRole::ReverseEngineer | AdminRole::IncidentResponder | AdminRole::GlobalAdmin
        ),
        ActionGroup::ChangeIsolation | ActionGroup::CreateRemoteCommand => matches!(
            canonical,
            AdminRole::IncidentResponder | AdminRole::GlobalAdmin
        ),
        ActionGroup::ReadDeviceSecrets
        | ActionGroup::ManagePoliciesAndFleet
        | ActionGroup::ManageEnrollmentUsersMeshDestinations
        | ActionGroup::ReadAuditRecords => matches!(canonical, AdminRole::GlobalAdmin),
    }
}

/// Evaluates whether `role` is permitted to enqueue a specific [`RemoteCommandKind`].
///
/// Incident Responders may issue containment and triage commands (`Lock`, `IsolateHost`,
/// `ReleaseIsolation`, `RerunChecks`, `RequestSample`). Destructive or host-disruptive commands
/// (`Reboot`, `VtLockdown`, `CryptographicWipe`) require `GlobalAdmin`.
#[must_use]
pub const fn role_allows_command(role: AdminRole, kind: RemoteCommandKind) -> bool {
    match role.canonical_rfc0008() {
        AdminRole::GlobalAdmin => true,
        AdminRole::IncidentResponder => matches!(
            kind,
            RemoteCommandKind::Lock
                | RemoteCommandKind::IsolateHost
                | RemoteCommandKind::ReleaseIsolation
                | RemoteCommandKind::RerunChecks
                | RemoteCommandKind::RequestSample
        ),
        _ => false,
    }
}

/// Maps an HTTP `(method, path)` on the admin router to its [`ActionGroup`].
///
/// Returns `None` for any unmapped route or method so callers fail closed (`403 Forbidden`).
#[must_use]
pub fn classify_admin_action(method: &Method, path: &str) -> Option<ActionGroup> {
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segments.len() < 3 || segments[0] != "api" || segments[1] != "v1" {
        return None;
    }
    let tail = &segments[2..];
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        classify_read_action(tail)
    } else {
        classify_write_action(method, tail)
    }
}

fn classify_read_action(tail: &[&str]) -> Option<ActionGroup> {
    match tail {
        ["auth", "me"]
        | ["auth", "oidc", "link", "pending"]
        | ["auth", "oidc", "identities"]
        | ["tenants"] => Some(ActionGroup::SelfService),
        ["admin", "deep-scan", "settings"]
        | ["admin", "deep-scan", "settings", "bucket-rules" | "lookups"]
        | ["admin", "users"]
        | ["audit", "sinks"]
        | ["alerts", "channels"]
        | ["enrollment-codes"] => Some(ActionGroup::ManageEnrollmentUsersMeshDestinations),
        ["admin", "audit"] | ["admin", "audit", "verify"] | ["audit"] => {
            Some(ActionGroup::ReadAuditRecords)
        }
        ["telemetry", "status"]
        | ["telemetry", "browser", "settings"]
        | ["checks" | "packs" | "groups" | "rollouts" | "exceptions" | "devices"]
        | ["packs" | "devices", _]
        | ["fleet", "compliance"]
        | ["reports", "compliance" | "questionnaire"]
        | ["groups", _, "assignment-preview"]
        | ["exceptions", "expiring"]
        | ["mesh", "nodes" | "resources" | "grants" | "certs"]
        | [
            "devices",
            _,
            "packages" | "flatpaks" | "firmware" | "checks" | "assignment" | "reports",
        ]
        | ["devices", _, "checks", _, "history"]
        | ["devices", _, "telemetry", "summary" | "metrics"] => {
            Some(ActionGroup::ReadFleetInventory)
        }
        [
            "admin",
            "deep-scan",
            "jobs" | "recipients" | "services" | "lists" | "submissions" | "status",
        ]
        | ["admin", "deep-scan", "jobs" | "verdicts", _]
        | ["telemetry", "browser", "events"]
        | ["alerts", "deliveries"]
        | ["protection", "events", "ocsf"]
        | ["protection", "webhook-dead-letters"]
        | ["devices", _, "protection", "events"]
        | ["devices", _, "tamper-events" | "commands"] => Some(ActionGroup::ReadTriageData),
        ["devices", _, "recovery-keys"] | ["devices", _, "recovery-keys", "audit"] => {
            Some(ActionGroup::ReadDeviceSecrets)
        }
        _ => None,
    }
}

fn classify_write_action(method: &Method, tail: &[&str]) -> Option<ActionGroup> {
    match tail {
        ["auth", "logout"]
        | ["auth", "passkey", "register", "start" | "finish"]
        | ["auth", "oidc", "link", "start" | "challenge" | "confirm"]
        | ["tenants", "select"]
        | ["telemetry", "browser"]
            if *method == Method::POST =>
        {
            Some(ActionGroup::SelfService)
        }
        ["auth", "oidc", "identities"] if *method == Method::DELETE => {
            Some(ActionGroup::SelfService)
        }
        ["devices", _, "logs", "search"] if *method == Method::POST => {
            Some(ActionGroup::ReadTriageData)
        }
        ["admin", "deep-scan", "submissions"]
        | ["admin", "deep-scan", "submissions", _, "uploaded"]
            if *method == Method::POST =>
        {
            Some(ActionGroup::ReverseEngineeringAnalysis)
        }
        ["devices", _, "isolate" | "isolate/release"] | ["devices", _, "isolate", "release"]
            if *method == Method::POST =>
        {
            Some(ActionGroup::ChangeIsolation)
        }
        ["devices", _, "commands"] | ["admin", "deep-scan", "requests"]
            if *method == Method::POST =>
        {
            Some(ActionGroup::CreateRemoteCommand)
        }
        ["devices", _, "recovery-keys"] | ["devices", _, "recovery-keys", _, "reveal"]
            if *method == Method::POST =>
        {
            Some(ActionGroup::ReadDeviceSecrets)
        }
        ["packs" | "groups" | "rollouts" | "exceptions"]
        | ["rollouts", _, "advance"]
        | ["devices", _, "assignment", "preview"]
        | ["devices", _, "firewall", "authorize"]
        | ["devices", _, "checks", _, "confirm-enforcement"]
            if *method == Method::POST =>
        {
            Some(ActionGroup::ManagePoliciesAndFleet)
        }
        ["telemetry", "browser", "settings"]
        | [
            "devices",
            _,
            "spec" | "telemetry-policy" | "deep-scan-policy",
        ]
        | ["admin", "deep-scan", "verdicts", _]
            if *method == Method::PUT =>
        {
            Some(ActionGroup::ManagePoliciesAndFleet)
        }
        ["packs" | "groups" | "exceptions", _] if *method == Method::DELETE => {
            Some(ActionGroup::ManagePoliciesAndFleet)
        }
        ["packs", _] | ["devices", _, "assignment"] | ["admin", "deep-scan", "lists", _]
            if matches!(*method, Method::PUT | Method::DELETE) =>
        {
            Some(ActionGroup::ManagePoliciesAndFleet)
        }
        ["tenants" | "enrollment-codes"]
        | ["tenants", _, "members"]
        | ["admin", "users", _, "role" | "oidc-identities"]
        | ["audit", "sinks"]
        | ["admin", "deep-scan", "services", "codes"]
        | ["admin", "deep-scan", "services", _, "revoke"]
        | ["protection", "webhook-dead-letters", _, "retry"]
        | ["alerts", "channels"]
        | ["alerts", "channels", _, "test"]
        | ["mesh", "nodes", _, "approve-routes"]
        | ["mesh", "resources" | "grants"]
        | ["devices", _, "unenroll-token" | "revoke"]
            if *method == Method::POST =>
        {
            Some(ActionGroup::ManageEnrollmentUsersMeshDestinations)
        }
        ["admin", "deep-scan", "settings"] if matches!(*method, Method::PUT | Method::DELETE) => {
            Some(ActionGroup::ManageEnrollmentUsersMeshDestinations)
        }
        ["admin", "deep-scan", "settings", "lookups"] if *method == Method::PUT => {
            Some(ActionGroup::ManageEnrollmentUsersMeshDestinations)
        }
        ["alerts", "channels", _]
        | ["enrollment-codes", _]
        | ["mesh", "resources" | "grants", _]
            if *method == Method::DELETE =>
        {
            Some(ActionGroup::ManageEnrollmentUsersMeshDestinations)
        }
        _ => None,
    }
}

/// Authorizes an admin request against the RFC-0008 role permission matrix, failing closed
/// with RFC 9457 `403 Forbidden` for unmapped routes or insufficient permissions (RFC-0008-R2, R10).
///
/// # Errors
///
/// Returns [`ApiError::Forbidden`] if the route is unmapped or the role lacks permission.
pub fn authorize_admin_request(
    role: AdminRole,
    method: &Method,
    path: &str,
) -> Result<ActionGroup, ApiError> {
    let action = classify_admin_action(method, path).ok_or_else(|| {
        ApiError::Forbidden(format!(
            "unmapped operator action '{method} {path}' denied by fail-closed RBAC policy"
        ))
    })?;
    let is_mutation = !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if role == AdminRole::Viewer && is_mutation && action != ActionGroup::SelfService {
        return Err(ApiError::Forbidden(
            "viewer role cannot perform state-changing actions".to_owned(),
        ));
    }
    if !role_allows(role, action) {
        return Err(ApiError::Forbidden(format!(
            "role '{}' does not have permission for {action:?}",
            role.as_str()
        )));
    }
    Ok(action)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RouteZone, route_classification};

    #[test]
    fn every_classified_admin_route_is_mapped_in_rbac_matrix() {
        for (template, zone) in route_classification() {
            if *zone != RouteZone::Admin {
                continue;
            }
            let sample_path = template
                .replace("{id}", "00000000-0000-0000-0000-000000000001")
                .replace("{check}", "disk.root_encrypted")
                .replace("{escrow_id}", "escrow-1")
                .replace("{group_id}", "grp-1")
                .replace("{rollout_id}", "roll-1")
                .replace("{exception_id}", "exc-1")
                .replace("{channel_id}", "ch-1")
                .replace("{code_id}", "code-1")
                .replace("{sha256}", &"a".repeat(64));
            let mapped = [Method::GET, Method::POST, Method::PUT, Method::DELETE]
                .iter()
                .any(|m| classify_admin_action(m, &sample_path).is_some());
            assert!(
                mapped,
                "classified Admin route {template} ({sample_path}) is missing from RBAC matrix"
            );
        }
    }

    #[test]
    fn unknown_actions_fail_closed_even_for_global_admin() {
        assert!(
            authorize_admin_request(
                AdminRole::GlobalAdmin,
                &Method::GET,
                "/api/v1/unknown/endpoint"
            )
            .is_err()
        );
        assert!(
            authorize_admin_request(AdminRole::Owner, &Method::DELETE, "/api/v1/devices").is_err()
        );
        assert_eq!(AdminRole::from_str_name("superuser"), None);
    }

    #[test]
    fn role_matrix_enforces_five_rfc0008_roles_and_command_scope() {
        assert!(role_allows(
            AdminRole::ReadOnly,
            ActionGroup::ReadFleetInventory
        ));
        assert!(!role_allows(
            AdminRole::ReadOnly,
            ActionGroup::ReadTriageData
        ));
        assert!(role_allows(
            AdminRole::TriageAnalyst,
            ActionGroup::ReadTriageData
        ));
        assert!(!role_allows(
            AdminRole::TriageAnalyst,
            ActionGroup::ReverseEngineeringAnalysis
        ));
        assert!(role_allows(
            AdminRole::ReverseEngineer,
            ActionGroup::ReverseEngineeringAnalysis
        ));
        assert!(!role_allows(
            AdminRole::ReverseEngineer,
            ActionGroup::ChangeIsolation
        ));
        assert!(role_allows(
            AdminRole::IncidentResponder,
            ActionGroup::ChangeIsolation
        ));
        assert!(!role_allows(
            AdminRole::IncidentResponder,
            ActionGroup::ManagePoliciesAndFleet
        ));
        assert!(!role_allows(
            AdminRole::IncidentResponder,
            ActionGroup::ReadDeviceSecrets
        ));
        assert!(!role_allows(
            AdminRole::IncidentResponder,
            ActionGroup::ReadAuditRecords
        ));
        assert!(role_allows_command(
            AdminRole::IncidentResponder,
            RemoteCommandKind::IsolateHost
        ));
        assert!(!role_allows_command(
            AdminRole::IncidentResponder,
            RemoteCommandKind::CryptographicWipe
        ));
        assert!(role_allows_command(
            AdminRole::GlobalAdmin,
            RemoteCommandKind::CryptographicWipe
        ));
    }
}
