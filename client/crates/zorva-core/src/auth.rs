use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Privileged console role for an authenticated MDM administrator.
///
/// Includes the five RFC-0008 fine-grained roles (`ReadOnly`, `TriageAnalyst`,
/// `ReverseEngineer`, `IncidentResponder`, `GlobalAdmin`) alongside the legacy
/// `Owner`, `Admin`, and `Viewer` roles for non-destructive upgrade compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    /// Legacy full-control role (maps non-destructively to [`Self::GlobalAdmin`]).
    Owner,
    /// Legacy fleet administrator role (maps non-destructively to [`Self::GlobalAdmin`]).
    Admin,
    /// Legacy read-only/triage viewer role (maps non-destructively to [`Self::TriageAnalyst`]).
    Viewer,
    /// Strict read-only access to device inventory, check status, and compliance reports.
    ReadOnly,
    /// Read inventory/compliance plus protection events and triage telemetry.
    TriageAnalyst,
    /// Triage access plus deep-scan sample submission and analysis inspection.
    ReverseEngineer,
    /// Triage/analysis access plus host isolation and approved remote response commands.
    IncidentResponder,
    /// Full tenant and platform administration including policies, roles, secrets, and audit logs.
    GlobalAdmin,
}

impl AdminRole {
    /// Returns the normalized RFC-0008 role without removing existing access on upgrade.
    #[must_use]
    pub const fn canonical_rfc0008(self) -> Self {
        match self {
            Self::Owner | Self::Admin | Self::GlobalAdmin => Self::GlobalAdmin,
            Self::Viewer | Self::TriageAnalyst => Self::TriageAnalyst,
            Self::ReadOnly => Self::ReadOnly,
            Self::ReverseEngineer => Self::ReverseEngineer,
            Self::IncidentResponder => Self::IncidentResponder,
        }
    }

    /// Returns true if this role has full global-administrator privileges.
    #[must_use]
    pub const fn is_global_admin(self) -> bool {
        matches!(self.canonical_rfc0008(), Self::GlobalAdmin)
    }

    /// Returns true if this role may invoke state-changing admin endpoints.
    #[must_use]
    pub const fn can_mutate(self) -> bool {
        matches!(
            self.canonical_rfc0008(),
            Self::GlobalAdmin | Self::IncidentResponder | Self::ReverseEngineer
        )
    }

    /// Returns the canonical snake-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Viewer => "viewer",
            Self::ReadOnly => "read_only",
            Self::TriageAnalyst => "triage_analyst",
            Self::ReverseEngineer => "reverse_engineer",
            Self::IncidentResponder => "incident_responder",
            Self::GlobalAdmin => "global_admin",
        }
    }

    /// Parses a role from its snake-case string representation (returns `None` for unknown roles).
    #[must_use]
    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "viewer" => Some(Self::Viewer),
            "read_only" => Some(Self::ReadOnly),
            "triage_analyst" => Some(Self::TriageAnalyst),
            "reverse_engineer" => Some(Self::ReverseEngineer),
            "incident_responder" => Some(Self::IncidentResponder),
            "global_admin" => Some(Self::GlobalAdmin),
            _ => None,
        }
    }
}

/// Authenticated console administrator record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminUser {
    /// Unique administrator ID.
    pub id: Uuid,
    /// Primary email / login identifier.
    pub email: String,
    /// Display name shown in UI and audit logs.
    pub display_name: String,
    /// Assigned RBAC role.
    pub role: AdminRole,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Active admin session metadata returned by `/api/v1/auth/me` and login handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSessionInfo {
    /// Authenticated administrator.
    pub user: AdminUser,
    /// CSRF token required in `X-CSRF-Token` on state-changing requests.
    pub csrf_token: String,
    /// Session expiration timestamp (extended on activity).
    pub expires_at: DateTime<Utc>,
}

/// Registered passkey (`WebAuthn` / Ed25519) credential associated with an [`AdminUser`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredentialRecord {
    /// Unique credential identifier.
    pub credential_id: String,
    /// Base64-encoded Ed25519 public key bytes (32 bytes).
    pub public_key_b64: String,
    /// Monotonic signature counter for clone detection.
    pub sign_count: u32,
    /// User-assigned passkey label.
    pub label: String,
}

/// Request to complete first-admin bootstrap using the one-time setup token and a passkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapCompleteRequest {
    /// Single-use bootstrap setup token printed by `mdm-api` on startup.
    pub token: String,
    /// Owner email address.
    pub email: String,
    /// Owner display name.
    pub display_name: String,
    /// Passkey credential identifier.
    pub credential_id: String,
    /// Base64-encoded Ed25519 public key (32 bytes).
    pub public_key_b64: String,
    /// Optional passkey label.
    #[serde(default)]
    pub label: Option<String>,
}

/// Challenge issued for passkey registration or sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyChallengeResponse {
    /// Opaque challenge ID.
    pub challenge_id: String,
    /// Base64-encoded random challenge bytes.
    pub challenge_b64: String,
    /// Relying party ID.
    pub rp_id: String,
    /// Challenge expiration timestamp.
    pub expires_at: DateTime<Utc>,
}

/// Request to register an additional passkey for the authenticated admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyRegisterFinishRequest {
    /// Challenge ID returned by `/api/v1/auth/passkey/register/start`.
    pub challenge_id: String,
    /// New credential ID.
    pub credential_id: String,
    /// Base64-encoded Ed25519 public key (32 bytes).
    pub public_key_b64: String,
    /// Passkey label.
    pub label: String,
    /// Base64 Ed25519 signature over the challenge bytes proving key possession.
    pub signature_b64: String,
}

/// Request to complete passkey sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertionRequest {
    /// Challenge ID returned by `/api/v1/auth/passkey/login/start`.
    pub challenge_id: String,
    /// Credential ID signing the challenge.
    pub credential_id: String,
    /// Base64 Ed25519 signature over the challenge bytes.
    pub signature_b64: String,
    /// Authenticator signature counter (must strictly advance when non-zero).
    #[serde(default)]
    pub sign_count: u32,
}

/// Query parameters received at the OIDC callback endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcCallbackQuery {
    /// Authorization code from the OIDC provider.
    pub code: String,
    /// State nonce matching the login initiation.
    pub state: String,
}

/// Request to update an administrator's role (`Owner` only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRoleUpdateRequest {
    /// New role assignment.
    pub role: AdminRole,
}

/// Structured audit event for authentication, bootstrap, failed sign-ins, and role changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAuditEvent {
    /// Unique event identifier.
    pub event_id: String,
    /// Actor email/ID if known.
    #[serde(default)]
    pub actor: Option<String>,
    /// Event action (`bootstrap`, `passkey_register`, `passkey_login`, `oidc_login`, `login_failed`, `role_change`, `logout`).
    pub action: String,
    /// Outcome (`success` or `failure`).
    pub outcome: String,
    /// Human-readable detail string.
    pub detail: String,
    /// UTC timestamp when recorded.
    pub occurred_at: DateTime<Utc>,
}
