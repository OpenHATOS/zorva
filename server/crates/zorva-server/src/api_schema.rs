//! `OpenAPI` representations of shared device-enrollment wire types.
//!
//! These types live on the server so the permissively licensed client does not
//! need to depend on `OpenAPI` tooling. Tests compare their fields to wire types.

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes unenrollment token issuance")]
pub(crate) struct UnenrollTokenIssueSchema {
    /// Defaults to 300 seconds, clamped to 30–3600 seconds.
    ttl_secs: Option<u64>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes unenrollment token issuance")]
pub(crate) struct UnenrollTokenResponseSchema {
    #[schema(format = "uuid")]
    device_id: String,
    #[schema(format = Password)]
    token: String,
    #[schema(format = DateTime)]
    expires_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes unenrollment token redemption")]
pub(crate) struct UnenrollVerifyRequestSchema {
    #[schema(format = Password)]
    token: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes unenrollment token redemption")]
pub(crate) struct UnenrollVerifyResponseSchema {
    #[schema(format = "uuid")]
    device_id: String,
    enrollment: SyncEnrollmentSchema,
    #[schema(format = DateTime)]
    unenrolled_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device revocation")]
pub(crate) struct RevokeDeviceResponseSchema {
    #[schema(format = "uuid")]
    device_id: String,
    enrollment: SyncEnrollmentSchema,
    #[schema(format = DateTime)]
    revoked_at: String,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "describes device tamper events")]
pub(crate) enum TamperEventKindSchema {
    InvalidUnenrollToken,
    ExpiredUnenrollToken,
    UnauthorizedUnenrollAttempt,
    PolicyBundleTampered,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device tamper events")]
pub(crate) struct TamperEventSchema {
    #[schema(format = "uuid")]
    id: String,
    kind: TamperEventKindSchema,
    detail: String,
    #[schema(format = DateTime)]
    occurred_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device tamper events")]
pub(crate) struct TamperEventsResponseSchema {
    events: Vec<TamperEventSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes recovery key escrow")]
pub(crate) struct EscrowRecoveryKeyRequestSchema {
    key_id: String,
    volume_path: String,
    backend: SyncEncryptionBackendSchema,
    #[schema(format = Password)]
    recovery_key: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes recovery key escrow")]
pub(crate) struct EscrowRecoveryKeyResponseSchema {
    escrow_id: String,
    #[schema(format = "uuid")]
    device_id: String,
    key_id: String,
    volume_path: String,
    backend: SyncEncryptionBackendSchema,
    #[schema(format = DateTime)]
    created_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes recovery key reveal")]
pub(crate) struct RevealRecoveryKeyRequestSchema {
    /// Legacy field; the audit identity comes from the authenticated session.
    actor: String,
    reason: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes recovery key reveal")]
pub(crate) struct RevealRecoveryKeyResponseSchema {
    escrow_id: String,
    #[schema(format = "uuid")]
    device_id: String,
    key_id: String,
    #[schema(format = Password)]
    recovery_key: String,
    #[schema(format = DateTime)]
    revealed_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes recovery key audit events")]
pub(crate) struct RecoveryKeyAuditEventSchema {
    event_id: String,
    escrow_id: String,
    #[schema(format = "uuid")]
    device_id: String,
    actor: String,
    reason: String,
    #[schema(format = DateTime)]
    revealed_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct DeviceCsrSchema {
    #[schema(format = "uuid")]
    device_id: String,
    public_key_b64: String,
    tpm_backed: bool,
    signature_b64: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct CsrEnrollRequestSchema {
    hostname: String,
    /// Platform, such as `fedora`.
    platform: String,
    /// Form factor, such as `desktop`.
    form_factor: String,
    csr: DeviceCsrSchema,
    /// Required on the public enrollment listener; base64 of a nonzero 32-byte key.
    wireguard_pubkey_b64: Option<String>,
    /// Required with a `WireGuard` key when bootstrap is configured; signed by the device identity.
    wireguard_key_signature_b64: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the enrollment preview API")]
pub(crate) struct EnrollmentPreviewRequestSchema {
    /// Enrollment token from the code bundle. The request does not use the code.
    token: String,
    /// Pinned CA SHA-256 fingerprint, lowercase hex.
    ca_fingerprint_sha256: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the enrollment preview API")]
pub(crate) struct EnrollmentPreviewCheckSchema {
    mode: CheckModeSchema,
    params: std::collections::BTreeMap<String, ParamValueSchema>,
    check_id: String,
    title: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the enrollment preview API")]
pub(crate) struct EnrollmentPreviewPackSchema {
    fingerprint: String,
    pack_id: String,
    pack_version: String,
    check_count: u32,
    /// First checks of the pack, at most 64.
    checks: Vec<EnrollmentPreviewCheckSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the enrollment preview API")]
pub(crate) struct EnrollmentPreviewSchema {
    /// Set by the device from the code it was given; empty when the server does not know its origin.
    manager_origin: String,
    ca_fingerprint_sha256: String,
    policy_key_ids: Vec<String>,
    default_pack: Option<EnrollmentPreviewPackSchema>,
    #[schema(format = DateTime)]
    expires_at: String,
    uses_remaining: u32,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct ClientCertBundleSchema {
    serial_hex: String,
    fingerprint_sha256: String,
    cert_pem: String,
    ca_cert_pem: String,
    #[schema(format = DateTime)]
    not_before: String,
    #[schema(format = DateTime)]
    not_after: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct WireGuardBootstrapSchema {
    #[schema(format = "uuid")]
    device_id: String,
    device_public_key_b64: String,
    address: String,
    server_public_key_b64: String,
    endpoint: String,
    private_management_url: String,
    #[schema(format = DateTime)]
    issued_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct SignedWireGuardBootstrapSchema {
    payload: WireGuardBootstrapSchema,
    key_id: String,
    signature_b64: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct CsrEnrollResponseSchema {
    enrollment: String,
    certificate: ClientCertBundleSchema,
    wireguard_bootstrap: Option<SignedWireGuardBootstrapSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct CertRenewRequestSchema {
    current_fingerprint_sha256: String,
    csr: DeviceCsrSchema,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct CertRenewResponseSchema {
    enrollment: String,
    certificate: ClientCertBundleSchema,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the policy verification API")]
pub(crate) struct TrustedPolicyKeySchema {
    key_id: String,
    /// Base64-encoded Ed25519 public key.
    public_key_b64: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the policy verification API")]
pub(crate) struct PolicyKeysSchema {
    keys: Vec<TrustedPolicyKeySchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the protection events API")]
pub(crate) struct ProcessNodeSchema {
    pid: u32,
    ppid: u32,
    uid: Option<u32>,
    comm: String,
    exe: Option<String>,
    cmdline: Option<String>,
    sha256: Option<String>,
    #[schema(format = DateTime)]
    started_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the protection events API")]
pub(crate) struct ProcessContextSchema {
    process: ProcessNodeSchema,
    ancestors: Vec<ProcessNodeSchema>,
    lineage: String,
    /// Whether the observed lineage reached a process with no parent.
    lineage_complete: Option<bool>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the protection events API")]
pub(crate) struct ProtectionEventSchema {
    #[schema(format = "uuid")]
    id: String,
    kind: String,
    severity: String,
    summary: String,
    target: String,
    rule_name: Option<String>,
    #[schema(format = DateTime)]
    occurred_at: String,
    process: Option<ProcessContextSchema>,
    mitre_techniques: Option<Vec<String>>,
    execution_outcome: Option<ExecutionOutcomeSchema>,
    file_sha256: Option<String>,
    network_src_ip: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the insurance questionnaire response")]
pub(crate) struct InsuranceQuestionResultSchema {
    question_id: String,
    question: String,
    mapped_checks: Vec<String>,
    answer: InsuranceAnswerSchema,
    passing_devices: usize,
    total_devices: usize,
    failing_hostnames: Vec<String>,
    unknown_hostnames: Vec<String>,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes the insurance questionnaire response")]
pub(crate) enum InsuranceAnswerSchema {
    Yes,
    Partly,
    No,
    Unknown,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes execution policy outcomes")]
pub(crate) enum ExecutionOutcomeSchema {
    Blocked,
    Audited,
    Unconfirmed,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes check exception scope")]
pub(crate) enum ExceptionScopeSchema {
    Fleet,
    Device,
    Group,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the check exception API")]
pub(crate) struct CreateExceptionSchema {
    check_id: String,
    scope_kind: ExceptionScopeSchema,
    /// Required for device and group scopes.
    scope_target_id: Option<String>,
    reason: String,
    /// Must be in the future and at most 365 days away.
    #[schema(format = DateTime)]
    expires_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the check exception API")]
pub(crate) struct CheckExceptionSchema {
    exception_id: String,
    check_id: String,
    scope_kind: ExceptionScopeSchema,
    scope_target_id: Option<String>,
    reason: String,
    created_by: String,
    #[schema(format = DateTime)]
    created_at: String,
    #[schema(format = DateTime)]
    expires_at: String,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes check pack modes")]
pub(crate) enum CheckModeSchema {
    Off,
    Report,
    Enforce,
}

#[derive(utoipa::ToSchema)]
#[serde(untagged)]
#[expect(dead_code, reason = "describes check pack parameters")]
pub(crate) enum ParamValueSchema {
    Bool(bool),
    Int(i64),
    String(String),
    List(Vec<String>),
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes check pack entries")]
pub(crate) struct PackEntrySchema {
    check_id: String,
    mode: CheckModeSchema,
    #[serde(default)]
    params: std::collections::BTreeMap<String, ParamValueSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes check pack requests")]
pub(crate) struct UpsertCheckPackSchema {
    /// Required for creation; ignored on update.
    #[serde(default)]
    id: String,
    name: String,
    description: String,
    version: String,
    copy_from: Option<String>,
    #[serde(default)]
    entries: Vec<PackEntrySchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes stored check packs")]
pub(crate) struct StoredCheckPackSchema {
    id: String,
    name: String,
    description: String,
    version: String,
    entries: Vec<PackEntrySchema>,
    /// Built-in packs are read-only.
    builtin: bool,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes check severity overrides")]
pub(crate) enum CheckSeveritySchema {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes check assignment overrides")]
pub(crate) struct CheckOverrideSchema {
    check_id: String,
    mode: Option<CheckModeSchema>,
    severity: Option<CheckSeveritySchema>,
    #[serde(default)]
    params: std::collections::BTreeMap<String, ParamValueSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a device assignment request")]
pub(crate) struct DeviceAssignmentRequestSchema {
    pack_id: String,
    #[serde(default)]
    overrides: Vec<CheckOverrideSchema>,
    maintenance_window_utc: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes resolved assigned checks")]
pub(crate) struct ResolvedCheckSchema {
    check_id: String,
    mode: CheckModeSchema,
    params: std::collections::BTreeMap<String, ParamValueSchema>,
    auto_confirm: bool,
    confirmed: bool,
    opt_in_fix: bool,
    settings_key: Option<String>,
    #[schema(format = DateTime)]
    excepted_until: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a saved device assignment")]
pub(crate) struct DeviceAssignmentSchema {
    #[schema(format = "uuid")]
    device_id: String,
    pack_id: String,
    pack_version: String,
    overrides: Vec<CheckOverrideSchema>,
    maintenance_window_utc: Option<String>,
    resolved_checks: Vec<ResolvedCheckSchema>,
    /// Checks that this device does not receive, with the reasons. Recomputed on each read.
    #[serde(default)]
    excluded_checks: Vec<ExclusionSchema>,
    #[schema(format = DateTime)]
    updated_at: String,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(
    dead_code,
    reason = "describes why a check is not assigned to a device"
)]
pub(crate) enum ExclusionReasonSchema {
    PlatformMismatch,
    LinuxOnlyControl,
    UnknownCheck,
    CapabilityMissing,
    UnknownBuildIdentity,
    UnqualifiedEdition,
    UnqualifiedBuild,
    EnforcementUnsupported,
}

#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "describes one check that a device does not receive"
)]
pub(crate) struct ExclusionSchema {
    check_id: String,
    reason: ExclusionReasonSchema,
}

#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "describes what an assignment would give one device"
)]
pub(crate) struct AssignmentPreviewSchema {
    #[schema(format = "uuid")]
    device_id: String,
    /// Platform label that the server used, for example `windows`.
    platform: String,
    pack_id: String,
    pack_version: String,
    compatible_checks: Vec<ResolvedCheckSchema>,
    excluded_checks: Vec<ExclusionSchema>,
    /// Fingerprint of the compatible checks, for comparison with the agent.
    policy_fingerprint: String,
}

#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "describes the effect of a group pack on one member"
)]
pub(crate) struct GroupMemberPreviewSchema {
    #[schema(format = "uuid")]
    device_id: String,
    platform: String,
    compatible_check_count: u64,
    excluded_checks: Vec<ExclusionSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "describes the effect of a group pack on every member"
)]
pub(crate) struct GroupAssignmentPreviewSchema {
    group_id: String,
    pack_id: Option<String>,
    members: Vec<GroupMemberPreviewSchema>,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes administrator alert channels")]
pub(crate) enum AlertChannelKindSchema {
    Smtp,
    Ntfy,
    Webhook,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes administrator alert filters")]
pub(crate) enum AlertEventKindSchema {
    CriticalHighCheckFailed,
    DeviceNonCompliantOrStale,
    TamperEvent,
    EnforcementCircuitBreakerTripped,
    ExceptionExpiringSoon,
    CertOrTokenExpiring,
    TestAlert,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes administrator alert channel creation")]
pub(crate) struct CreateAlertChannelSchema {
    name: String,
    kind: AlertChannelKindSchema,
    target: String,
    recipient: Option<String>,
    secret: Option<String>,
    #[serde(default)]
    event_filters: Vec<AlertEventKindSchema>,
    #[serde(default)]
    daily_digest: bool,
    quiet_start_hour: Option<u8>,
    quiet_end_hour: Option<u8>,
    dedup_window_secs: Option<i64>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes administrator alert channel responses")]
pub(crate) struct AlertChannelSchema {
    channel_id: String,
    name: String,
    kind: AlertChannelKindSchema,
    target: String,
    recipient: Option<String>,
    has_secret: bool,
    event_filters: Vec<AlertEventKindSchema>,
    daily_digest: bool,
    quiet_start_hour: Option<u8>,
    quiet_end_hour: Option<u8>,
    dedup_window_secs: i64,
    enabled: bool,
    #[schema(format = DateTime)]
    created_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes administrator alert test responses")]
pub(crate) struct AlertTestResultSchema {
    status: String,
    channel_id: String,
    event_id: String,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes check catalog remediation")]
pub(crate) enum RemediationKindSchema {
    Automatic,
    AutomaticOptIn,
    Manual,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes check catalog parameters")]
pub(crate) enum ParamTypeSchema {
    Bool,
    Int,
    String,
    List,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes check catalog parameters")]
pub(crate) struct ParamSpecSchema {
    name: String,
    description: String,
    kind: ParamTypeSchema,
    default: ParamValueSchema,
    min: Option<i64>,
    max: Option<i64>,
    #[serde(default)]
    allowed_values: Vec<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes check catalog references")]
pub(crate) struct CheckReferenceSchema {
    framework: String,
    id: String,
    title: Option<String>,
    url: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes check catalog definitions")]
pub(crate) struct CheckDefinitionSchema {
    id: String,
    title: String,
    description: String,
    area: String,
    severity: CheckSeveritySchema,
    default_mode: CheckModeSchema,
    remediation_kind: RemediationKindSchema,
    remediation_hint: String,
    requires_confirmation: bool,
    reboot_required: bool,
    params: Vec<ParamSpecSchema>,
    references: Vec<CheckReferenceSchema>,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes check results and history")]
pub(crate) enum CheckStatusSchema {
    Pass,
    Fail,
    Error,
    NotApplicable,
    Unknown,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes check enforcement outcomes")]
pub(crate) enum EnforcementOutcomeSchema {
    NotAttempted,
    Previewed { changes: Vec<String> },
    Applied,
    Fixed,
    DryRun,
    Blocked,
    Suspended,
    Failed,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes device compliance states")]
pub(crate) enum DeviceStateSchema {
    Compliant,
    AtRisk,
    NonCompliant,
    Stale,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device check results")]
pub(crate) struct CheckResultSchema {
    check_id: String,
    status: CheckStatusSchema,
    mode: CheckModeSchema,
    enforcement: EnforcementOutcomeSchema,
    summary: String,
    details: Option<String>,
    remediation_hint: Option<String>,
    #[schema(format = DateTime)]
    evaluated_at: String,
    duration_ms: u64,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device check summaries")]
pub(crate) struct DeviceChecksSchema {
    #[schema(format = "uuid")]
    device_id: String,
    state: DeviceStateSchema,
    score: u8,
    results: Vec<CheckResultSchema>,
    excepted_checks: Vec<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device check history")]
pub(crate) struct CheckHistorySchema {
    check_id: String,
    previous_status: Option<CheckStatusSchema>,
    new_status: CheckStatusSchema,
    summary: String,
    #[schema(format = DateTime)]
    changed_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes fleet compliance counts")]
pub(crate) struct FleetStateCountsSchema {
    compliant: usize,
    at_risk: usize,
    non_compliant: usize,
    stale: usize,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes fleet failing checks")]
pub(crate) struct FailingCheckSchema {
    check_id: String,
    title: String,
    severity: CheckSeveritySchema,
    failing_devices: usize,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes fleet compliance")]
pub(crate) struct FleetComplianceSchema {
    fleet_score: u8,
    fleet_score_current: bool,
    total_devices: usize,
    counts_by_state: FleetStateCountsSchema,
    top_failing_checks: Vec<FailingCheckSchema>,
}

/// A page of endpoint events delivered during device sync.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device synchronization")]
pub(crate) struct SyncProtectionEventPageSchema {
    events: Vec<ProtectionEventSchema>,
    next_cursor: u64,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "describes device synchronization")]
pub(crate) enum SyncPlatformSchema {
    Hatos,
    Fedora,
    Windows,
    MacOs,
    Ios,
    Android,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "describes device synchronization")]
pub(crate) enum SyncFormFactorSchema {
    Mobile,
    Iot,
    Desktop,
    Server,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "describes device synchronization")]
pub(crate) enum SyncEnrollmentSchema {
    Standalone,
    Pending,
    Enrolled,
    Revoked,
}

/// Device sync request, with inventory and status from the shared protocol.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device synchronization")]
pub(crate) struct SyncRequestSchema {
    #[schema(format = "uuid")]
    device_id: String,
    hostname: String,
    /// Device platform as defined by the shared protocol.
    platform: SyncPlatformSchema,
    /// Device form factor as defined by the shared protocol.
    form_factor: SyncFormFactorSchema,
    /// Observed device state.
    status: SyncDeviceStatusSchema,
    #[serde(default)]
    check_catalog: Vec<CheckDefinitionSchema>,
    /// Full package inventory.
    packages: Option<SyncPackageInventorySchema>,
    /// Tamper event records.
    #[serde(default)]
    tamper_events: Vec<SyncTamperEventSchema>,
    /// Flatpak inventory.
    flatpak: Option<SyncFlatpakInventorySchema>,
    /// Firmware inventory.
    firmware: Option<SyncFirmwareInventorySchema>,
    protection_events: Option<SyncProtectionEventPageSchema>,
    /// Version of the hash list on the device.
    hash_list_version: Option<u64>,
}

/// A signed policy bundle returned to the device.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device synchronization")]
pub(crate) struct SignedPolicyBundleSchema {
    key_id: String,
    payload_b64: String,
    signature_b64: String,
}

/// Signed hash lists of the tenant.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes signed hash lists")]
pub(crate) struct SyncSignedHashListSchema {
    key_id: String,
    /// Base64 form of the JSON payload.
    payload_b64: String,
    /// Base64 form of the Ed25519 signature.
    signature_b64: String,
}

/// Device sync response, with policy and command data from the shared protocol.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device synchronization")]
pub(crate) struct SyncResponseSchema {
    enrollment: SyncEnrollmentSchema,
    /// Desired device policy.
    spec: SyncDeviceSpecSchema,
    #[schema(format = DateTime)]
    synced_at: String,
    signed_bundle: Option<SignedPolicyBundleSchema>,
    /// Signed command envelopes.
    #[serde(default)]
    pending_commands: Vec<SyncSignedCommandSchema>,
    protection_events_ack: Option<u64>,
    /// Signed hash lists, when the version on the device is not the current version.
    hash_list: Option<SyncSignedHashListSchema>,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
#[expect(dead_code, reason = "describes package summary")]
pub(crate) enum SyncAdvisorySeveritySchema {
    Unknown,
    Low,
    Moderate,
    Important,
    Critical,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes package summary")]
pub(crate) enum SyncPackageDataStatusSchema {
    Available,
    Unavailable,
    Unknown,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes package summary")]
pub(crate) struct SyncPackageSummarySchema {
    installed_count: usize,
    updates_available_count: usize,
    security_updates_count: usize,
    highest_severity: Option<SyncAdvisorySeveritySchema>,
    #[serde(default)]
    updates_status: SyncPackageDataStatusSchema,
    #[serde(default)]
    security_advisories_status: SyncPackageDataStatusSchema,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "describes device policy reconciliation")]
pub(crate) enum SyncReconciliationStateSchema {
    Converged,
    Drifted,
    Failed,
    Pending,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device policy reconciliation")]
pub(crate) struct SyncPolicyStatusSchema {
    domain: String,
    key: String,
    state: SyncReconciliationStateSchema,
    drifted: bool,
    message: String,
    #[schema(format = DateTime)]
    evaluated_at: String,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "describes tamper events")]
pub(crate) enum SyncTamperEventKindSchema {
    InvalidUnenrollToken,
    ExpiredUnenrollToken,
    UnauthorizedUnenrollAttempt,
    PolicyBundleTampered,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes tamper events")]
pub(crate) struct SyncTamperEventSchema {
    #[schema(format = "uuid")]
    id: String,
    kind: SyncTamperEventKindSchema,
    detail: String,
    #[schema(format = DateTime)]
    occurred_at: String,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes protection and mesh state")]
pub(crate) enum SyncProtectionStatusSchema {
    Protected,
    Degraded,
    Isolated,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes protection and mesh state")]
pub(crate) enum SyncMeshStateSchema {
    Disabled,
    Pending,
    Configured,
    Error,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes protection summary")]
pub(crate) struct SyncProtectionSummarySchema {
    quarantined_count: usize,
    signed_feed_version: Option<u64>,
}

/// Device status reported by the client.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device synchronization")]
pub(crate) struct SyncDeviceStatusSchema {
    os_version: String,
    compliant: bool,
    #[schema(format = DateTime)]
    last_seen: String,
    /// Time of the last full sync on the server. The server ignores values from the client.
    #[schema(format = DateTime, read_only)]
    last_contact: Option<String>,
    #[serde(default)]
    package_summary: SyncPackageSummarySchema,
    #[serde(default)]
    facts: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    policy_statuses: Vec<SyncPolicyStatusSchema>,
    applied_policy_sequence: Option<u64>,
    #[serde(default)]
    tamper_events: Vec<SyncTamperEventSchema>,
    #[serde(default)]
    reboot_required: bool,
    /// Repository audit report.
    repo_audit: Option<SyncRepoAuditSchema>,
    /// Flatpak summary.
    flatpak_summary: Option<SyncFlatpakSummarySchema>,
    /// Firmware summary.
    firmware_summary: Option<SyncFirmwareSummarySchema>,
    /// Disk encryption posture.
    disk_encryption: Option<SyncDiskEncryptionSchema>,
    #[serde(default)]
    check_results: Vec<CheckResultSchema>,
    /// True when check results cover the current policy; false when evaluation is pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check_results_complete: Option<bool>,
    /// Fingerprint of the check settings used for the evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check_policy_fingerprint: Option<String>,
    protection_state: Option<SyncProtectionStatusSchema>,
    protection_summary: Option<SyncProtectionSummarySchema>,
    mesh_state: Option<SyncMeshStateSchema>,
    /// Agent build identity and capability declarations. Absent on older agents.
    agent: Option<SyncAgentDetailsSchema>,
    /// Telemetry collector status, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    telemetry: Option<SyncTelemetryStatusSchema>,
    #[serde(default)]
    state: DeviceStateSchema,
}

/// Agent build identity and capability declarations (`#58`).
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes agent details in device status")]
pub(crate) struct SyncAgentDetailsSchema {
    /// Sync protocol revision that the agent speaks. Required. Revisions this server does not
    /// know grant no capabilities.
    protocol_version: u32,
    /// When the agent observed these facts. Required.
    #[schema(format = DateTime)]
    observed_at: String,
    /// Operating system edition label.
    edition: Option<String>,
    /// Operating system build number; non-zero when present.
    build: Option<u32>,
    /// Operating system revision within the build.
    revision: Option<u32>,
    /// Processor architecture label.
    architecture: Option<String>,
    /// Capability tokens for evaluating and reporting checks.
    #[serde(default)]
    report_capabilities: Vec<String>,
    /// Capability tokens for remote enforcement. Windows devices never receive enforcement.
    #[serde(default)]
    enforcement_capabilities: Vec<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes managed repository policy")]
pub(crate) struct SyncManagedRepoSchema {
    id: String,
    name: String,
    baseurl: String,
    gpgkey: String,
    enabled: bool,
    gpgcheck: bool,
    repo_gpgcheck: bool,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes Flatpak policy")]
pub(crate) struct SyncFlatpakPolicySchema {
    #[serde(default)]
    allowed_remotes: Vec<String>,
    #[serde(default)]
    blocked_remotes: Vec<String>,
    #[serde(default)]
    required_apps: Vec<String>,
    #[serde(default)]
    prohibited_apps: Vec<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes endpoint protection policy")]
pub(crate) struct SyncProtectionPolicySchema {
    dns_bypass: Option<bool>,
    report_events: Option<bool>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes host isolation policy")]
pub(crate) struct SyncIsolationSchema {
    #[serde(default)]
    isolated: bool,
    previous_default_zone: Option<String>,
    control_plane_host: Option<String>,
    control_plane_port: Option<u16>,
    #[schema(format = DateTime)]
    isolated_at: Option<String>,
    reason: Option<String>,
}

/// Desired device policy returned by sync.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device synchronization")]
pub(crate) struct SyncDeviceSpecSchema {
    target_os_version: Option<String>,
    #[serde(default)]
    policies: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    managed_repos: Vec<SyncManagedRepoSchema>,
    flatpak: Option<SyncFlatpakPolicySchema>,
    #[serde(default)]
    require_disk_encryption: bool,
    #[serde(default)]
    checks: Vec<ResolvedCheckSchema>,
    protection: Option<SyncProtectionPolicySchema>,
    host_isolation: Option<SyncIsolationSchema>,
    /// Optional telemetry settings. Missing settings leave telemetry off unless inherited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    telemetry: Option<SyncTelemetryPolicySchema>,
    /// Deep scan settings. Without them, the agent uploads no file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deep_scan: Option<SyncDeepScanPolicySchema>,
}

/// Deep scan settings of a device. Missing values have their default.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the deep scan policy")]
pub(crate) struct SyncDeepScanPolicySchema {
    /// `off`, `ask_admin` or `auto`. The default is `off`.
    upload_quarantined: Option<String>,
    /// The default is `false`.
    upload_unknown_executables: Option<bool>,
    /// The default is 200.
    max_upload_mib: Option<u32>,
    /// Permits the upload of scripts that `zorva-cli run-script` checks. The default is `false`.
    upload_scripts: Option<bool>,
    /// `allow`, `ask_user` or `block`. The default is `ask_user`.
    unknown_script: Option<String>,
    /// The default is 300.
    script_verdict_wait_secs: Option<u32>,
}

/// Optional metrics and log settings.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes telemetry policy")]
pub(crate) struct SyncTelemetryPolicySchema {
    metrics: Option<SyncMetricsPolicySchema>,
    logs: Option<SyncLogsPolicySchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes telemetry policy")]
pub(crate) struct SyncMetricsPolicySchema {
    /// Sample interval in seconds. Valid values are 15 through 3600.
    #[schema(minimum = 15, maximum = 3600)]
    interval_secs: u32,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes telemetry policy")]
pub(crate) struct SyncLogsPolicySchema {
    min_priority: SyncJournalPrioritySchema,
    include_user_sessions: bool,
    #[schema(max_items = 64)]
    exclude_units: Vec<String>,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
#[expect(dead_code, reason = "describes journal priority")]
pub(crate) enum SyncJournalPrioritySchema {
    Emerg,
    Alert,
    Crit,
    Err,
    Warning,
    Notice,
    Info,
    Debug,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes telemetry status")]
pub(crate) struct SyncTelemetryStatusSchema {
    metrics_on: bool,
    logs_on: bool,
    #[schema(format = DateTime)]
    last_upload_at: Option<String>,
    spool_bytes: u64,
    dropped_records: u64,
    last_error: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes RPM package inventory")]
pub(crate) struct SyncInstalledPackageSchema {
    name: String,
    epoch: u32,
    version: String,
    release: String,
    arch: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes RPM package inventory")]
pub(crate) struct SyncAvailableUpdateSchema {
    name: String,
    current_version: Option<String>,
    available_version: String,
    arch: String,
    repository: String,
    advisory_id: Option<String>,
    severity: Option<SyncAdvisorySeveritySchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes RPM package inventory")]
pub(crate) struct SyncSecurityAdvisorySchema {
    id: String,
    title: String,
    severity: SyncAdvisorySeveritySchema,
    #[serde(default)]
    cves: Vec<String>,
    #[serde(default)]
    packages: Vec<String>,
    #[schema(format = DateTime)]
    issued_at: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes RPM package inventory")]
pub(crate) struct SyncPackageInventorySchema {
    #[schema(format = DateTime)]
    collected_at: String,
    summary: SyncPackageSummarySchema,
    #[serde(default)]
    installed: Vec<SyncInstalledPackageSchema>,
    #[serde(default)]
    updates: Vec<SyncAvailableUpdateSchema>,
    #[serde(default)]
    security_advisories: Vec<SyncSecurityAdvisorySchema>,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
#[expect(dead_code, reason = "describes Flatpak inventory")]
pub(crate) enum SyncFlatpakInstallationSchema {
    System,
    User,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes Flatpak inventory")]
pub(crate) struct SyncFlatpakAppSchema {
    app_id: String,
    name: String,
    version: String,
    branch: String,
    origin: String,
    installation: SyncFlatpakInstallationSchema,
    runtime: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes Flatpak inventory")]
pub(crate) struct SyncFlatpakRuntimeSchema {
    runtime_id: String,
    name: String,
    version: Option<String>,
    branch: String,
    origin: String,
    installation: SyncFlatpakInstallationSchema,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes Flatpak inventory")]
pub(crate) struct SyncFlatpakRemoteSchema {
    name: String,
    url: String,
    installation: SyncFlatpakInstallationSchema,
    filtered: bool,
    disabled: bool,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes Flatpak inventory")]
pub(crate) struct SyncFlatpakUpdateSchema {
    app_id: String,
    branch: String,
    origin: String,
    version: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes Flatpak inventory")]
#[expect(
    clippy::struct_field_names,
    reason = "matches shared protocol field names"
)]
pub(crate) struct SyncFlatpakSummarySchema {
    installed_count: usize,
    remotes_count: usize,
    updates_available_count: usize,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a user-session Flatpak inventory")]
pub(crate) struct SyncUserFlatpakInventorySchema {
    uid: u32,
    #[schema(format = DateTime)]
    received_at: String,
    apps_collected: bool,
    apps: Vec<SyncFlatpakAppSchema>,
    runtimes_collected: bool,
    runtimes: Vec<SyncFlatpakRuntimeSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes Flatpak inventory")]
pub(crate) struct SyncFlatpakInventorySchema {
    #[schema(format = DateTime)]
    collected_at: String,
    summary: SyncFlatpakSummarySchema,
    #[serde(default)]
    apps: Vec<SyncFlatpakAppSchema>,
    #[serde(default)]
    apps_collected: bool,
    #[serde(default)]
    runtimes: Vec<SyncFlatpakRuntimeSchema>,
    #[serde(default)]
    runtimes_collected: bool,
    #[serde(default)]
    remotes: Vec<SyncFlatpakRemoteSchema>,
    #[serde(default)]
    remotes_collected: Option<bool>,
    #[serde(default)]
    updates: Vec<SyncFlatpakUpdateSchema>,
    #[serde(default)]
    updates_collected: Option<bool>,
    #[serde(default)]
    user_inventories: Vec<SyncUserFlatpakInventorySchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes firmware inventory")]
pub(crate) struct SyncFirmwareDeviceSchema {
    device_id: String,
    name: String,
    vendor: String,
    current_version: String,
    available_version: Option<String>,
    security_update: bool,
    embargoed: bool,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes firmware inventory")]
pub(crate) struct SyncFirmwareSummarySchema {
    hsi_level: Option<String>,
    device_count: usize,
    pending_updates: usize,
    pending_security_updates: usize,
    devices_collected: Option<bool>,
    updates_collected: Option<bool>,
    hsi_collected: Option<bool>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes firmware inventory")]
pub(crate) struct SyncFirmwareInventorySchema {
    #[schema(format = DateTime)]
    collected_at: String,
    summary: SyncFirmwareSummarySchema,
    #[serde(default)]
    devices: Vec<SyncFirmwareDeviceSchema>,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes signed remote command payloads")]
pub(crate) enum SyncCommandKindSchema {
    Lock,
    Reboot,
    VtLockdown,
    CryptographicWipe,
    IsolateHost,
    ReleaseIsolation,
    RerunChecks,
    RequestSample,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes signed remote command lifecycle")]
pub(crate) enum SyncCommandLifecycleSchema {
    Queued,
    Delivered,
    Running,
    Succeeded,
    Failed,
    Expired,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes signed remote command payloads")]
pub(crate) struct SyncCommandPayloadSchema {
    command_id: String,
    #[schema(format = "uuid")]
    device_id: String,
    kind: SyncCommandKindSchema,
    sequence: u64,
    #[schema(format = DateTime)]
    issued_at: String,
    #[schema(format = DateTime)]
    expires_at: String,
    wipe_target_device: Option<String>,
    /// SHA-256 of the file for `request_sample`.
    sample_sha256: Option<String>,
    issued_by_admin_id: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes signed remote command envelopes")]
pub(crate) struct SyncSignedCommandSchema {
    payload: SyncCommandPayloadSchema,
    key_id: String,
    signature_b64: String,
    #[serde(default)]
    lifecycle: SyncCommandLifecycleSchema,
    result_message: Option<String>,
    #[schema(format = DateTime)]
    updated_at: String,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
#[expect(dead_code, reason = "describes RPM repository audit data")]
pub(crate) enum SyncRepoSourceSchema {
    Usr,
    Etc,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes RPM repository audit data")]
pub(crate) struct SyncRepoDefinitionSchema {
    id: String,
    name: Option<String>,
    baseurl: Option<String>,
    metalink: Option<String>,
    enabled: bool,
    gpgcheck: bool,
    repo_gpgcheck: bool,
    gpgkey: Option<String>,
    source: SyncRepoSourceSchema,
    file_path: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes RPM repository audit data")]
pub(crate) struct SyncTrustedPgpKeySchema {
    rpm_name: String,
    key_id: String,
    summary: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes RPM repository audit data")]
pub(crate) struct SyncRepoAuditSchema {
    #[serde(default)]
    repos: Vec<SyncRepoDefinitionSchema>,
    #[serde(default)]
    trusted_keys: Vec<SyncTrustedPgpKeySchema>,
    #[serde(default)]
    unsigned_packages: Vec<String>,
    #[serde(default)]
    violations: Vec<String>,
    compliant: bool,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes disk encryption posture")]
pub(crate) enum SyncEncryptionBackendSchema {
    Luks2,
    Stratis,
    Unencrypted,
    Unknown,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes disk encryption posture")]
pub(crate) struct SyncVolumeEncryptionSchema {
    mount_point: String,
    device_path: String,
    backend: SyncEncryptionBackendSchema,
    encrypted: bool,
    cipher: Option<String>,
    keyslot_count: Option<u32>,
    #[serde(default)]
    tpm2_bound: bool,
    #[serde(default)]
    clevis_bound: bool,
    stratis_pool: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes disk encryption posture")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "matches independent shared protocol flags"
)]
pub(crate) struct SyncDiskEncryptionSchema {
    #[serde(default)]
    root_encrypted: bool,
    #[serde(default)]
    home_encrypted: bool,
    #[serde(default)]
    tpm2_auto_unlock: bool,
    #[serde(default)]
    compliant: bool,
    #[serde(default)]
    volumes: Vec<SyncVolumeEncryptionSchema>,
    #[serde(default)]
    notes: Vec<String>,
}

/// A managed device and its desired and observed state.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device inventory endpoints")]
pub(crate) struct DeviceRecordSchema {
    #[schema(format = "uuid")]
    id: String,
    hostname: String,
    platform: SyncPlatformSchema,
    form_factor: SyncFormFactorSchema,
    enrollment: SyncEnrollmentSchema,
    spec: SyncDeviceSpecSchema,
    status: SyncDeviceStatusSchema,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device inventory endpoints")]
pub(crate) struct DeviceListResponseSchema {
    devices: Vec<DeviceRecordSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes group management")]
pub(crate) struct GroupCreateSchema {
    name: String,
    /// Defaults to 100 when omitted.
    priority: Option<i32>,
    #[serde(default)]
    tags: Vec<String>,
    spec: SyncDeviceSpecSchema,
    pack_id: Option<String>,
    pack_version: Option<u32>,
    #[serde(default)]
    check_overrides: Vec<CheckOverrideSchema>,
    #[serde(default)]
    device_ids: Vec<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes group management")]
pub(crate) struct DeviceGroupSchema {
    group_id: String,
    name: String,
    #[serde(default)]
    priority: i32,
    #[serde(default)]
    tags: Vec<String>,
    spec: SyncDeviceSpecSchema,
    pack_id: Option<String>,
    pack_version: Option<u32>,
    #[serde(default)]
    check_overrides: Vec<CheckOverrideSchema>,
    #[serde(default)]
    device_ids: Vec<String>,
    #[schema(format = DateTime)]
    created_at: String,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes staged rollout management")]
pub(crate) enum RolloutStageSchema {
    Canary,
    Pilot,
    Broad,
    Halted,
    Completed,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes staged rollout management")]
pub(crate) struct RolloutCreateSchema {
    name: String,
    group_id: String,
    pack_id: Option<String>,
    from_pack_version: Option<u32>,
    to_pack_version: Option<u32>,
    /// Values are clamped to the range 1 through 100.
    failure_threshold_percent: u8,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes staged rollout management")]
pub(crate) struct RolloutRingSchema {
    rollout_id: String,
    name: String,
    group_id: String,
    pack_id: Option<String>,
    from_pack_version: Option<u32>,
    to_pack_version: Option<u32>,
    stage: RolloutStageSchema,
    failure_threshold_percent: u8,
    evaluated_count: u32,
    failed_count: u32,
    #[schema(format = DateTime)]
    updated_at: String,
}

#[derive(utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(dead_code, reason = "describes fleet audit sinks")]
pub(crate) enum FleetAuditSinkKindSchema {
    Rfc5425Syslog,
    Webhook,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes fleet audit sinks")]
pub(crate) struct FleetAuditSinkCreateSchema {
    kind: FleetAuditSinkKindSchema,
    target_url: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes fleet audit sinks")]
pub(crate) struct FleetAuditSinkSchema {
    sink_id: String,
    kind: FleetAuditSinkKindSchema,
    target_url: String,
    #[serde(default)]
    enabled: bool,
    #[schema(format = DateTime)]
    created_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes fleet audit events")]
pub(crate) struct FleetAuditEventSchema {
    event_id: String,
    #[schema(format = "uuid")]
    device_id: Option<String>,
    category: String,
    actor: String,
    summary: String,
    #[schema(format = DateTime)]
    occurred_at: String,
}

/// A package inventory response and its report availability.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device inventory response")]
pub(crate) struct ReportedPackageInventorySchema {
    #[serde(flatten)]
    inventory: SyncPackageInventorySchema,
    /// True only when the device sent this inventory.
    inventory_reported: bool,
}

/// A Flatpak inventory response and its report availability.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device inventory response")]
pub(crate) struct ReportedFlatpakInventorySchema {
    #[serde(flatten)]
    inventory: SyncFlatpakInventorySchema,
    /// True only when the device sent this inventory.
    inventory_reported: bool,
}

/// A firmware inventory response and its report availability.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes device inventory response")]
pub(crate) struct ReportedFirmwareInventorySchema {
    #[serde(flatten)]
    inventory: SyncFirmwareInventorySchema,
    /// True only when the device sent this inventory.
    inventory_reported: bool,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes enforcement confirmation")]
pub(crate) struct ConfirmEnforcementRequestSchema {
    #[serde(default)]
    opt_in_fix: bool,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes enforcement confirmation")]
pub(crate) struct ConfirmEnforcementResponseSchema {
    #[schema(format = "uuid")]
    device_id: String,
    check_id: String,
    confirmed: bool,
    opt_in_fix: bool,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a batch of queued device reports")]
pub(crate) struct DeviceReportBatchSchema {
    #[schema(format = "uuid")]
    device_id: String,
    /// Oldest report first. At most 32 reports.
    reports: Vec<DeviceReportSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes one queued device report")]
pub(crate) struct DeviceReportSchema {
    #[schema(format = "uuid")]
    report_id: String,
    /// Device clock time of the observation.
    #[schema(format = DateTime)]
    observed_at: String,
    state: DeviceStateSchema,
    compliant: bool,
    applied_policy_sequence: Option<u64>,
    check_results_complete: Option<bool>,
    check_policy_fingerprint: Option<String>,
    /// Check results without diagnostic details. At most 512 results.
    check_results: Vec<CheckResultSchema>,
    /// Reports the device dropped from its queue before this one was queued.
    dropped_before: Option<u64>,
}

#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "describes the acknowledgement of a device report batch"
)]
pub(crate) struct DeviceReportAckSchema {
    acks: Vec<ReportAckSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the outcome for one device report")]
pub(crate) struct ReportAckSchema {
    #[schema(format = "uuid")]
    report_id: String,
    /// `applied` changed the current state. `recorded` was kept in history only. `duplicate` was already stored.
    outcome: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes one entry in the device report history")]
pub(crate) struct DeviceReportHistorySchema {
    #[schema(format = "uuid")]
    report_id: String,
    #[schema(format = DateTime)]
    observed_at: String,
    #[schema(format = DateTime)]
    received_at: String,
    applied: bool,
    report: DeviceReportSchema,
}
