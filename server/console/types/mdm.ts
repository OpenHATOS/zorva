import type { DeepScanPolicy } from '../utils/deepScan'

export type Platform = 'hatos' | 'fedora' | 'windows' | 'macos' | 'ios' | 'android'
export type FormFactor = 'mobile' | 'iot' | 'desktop' | 'server'
export type EnrollmentState = 'standalone' | 'pending' | 'enrolled' | 'revoked'
export type AdvisorySeverity = 'critical' | 'important' | 'moderate' | 'low' | 'unknown'

export interface InstalledPackage {
  name: string
  epoch: number
  version: string
  release: string
  arch: string
}

export interface AvailableUpdate {
  name: string
  current_version: string | null
  available_version: string
  arch: string
  repository: string
  advisory_id: string | null
  severity: AdvisorySeverity | null
}

export interface SecurityAdvisory {
  id: string
  title: string
  severity: AdvisorySeverity
  cves: string[]
  packages: string[]
  issued_at: string | null
}

export interface PackageSummary {
  installed_count: number
  updates_available_count: number
  security_updates_count: number
  highest_severity: AdvisorySeverity | null
  updates_status?: 'available' | 'unavailable' | 'unknown'
  security_advisories_status?: 'available' | 'unavailable' | 'unknown'
}

export interface PackageInventory {
  inventory_reported?: boolean
  collected_at: string
  summary: PackageSummary
  installed: InstalledPackage[]
  updates: AvailableUpdate[]
  security_advisories: SecurityAdvisory[]
}

export type JournalPriority = 'emerg' | 'alert' | 'crit' | 'err' | 'warning' | 'notice' | 'info' | 'debug'

export interface MetricsPolicy { interval_secs: number }
export interface LogsPolicy { min_priority: JournalPriority; include_user_sessions: boolean; exclude_units: string[] }
export interface TelemetryPolicy { metrics: MetricsPolicy | null; logs: LogsPolicy | null }
export interface TelemetryStoreStatus { configured: boolean; reachable: boolean; retention_days: number | null }
export interface TelemetrySummary { last_data_at: string | null; values: Record<string, { value: number; labels: Record<string, string> }> }
export interface TelemetrySeries { metric: string; unit: string; step_secs: number; series: { labels: Record<string, string>; points: [number, number][] }[] }
export type TelemetryRange = '1h' | '24h' | '7d'

export interface TelemetryStatus {
  metrics_on: boolean
  logs_on: boolean
  last_upload_at: string | null
  spool_bytes: number
  dropped_records: number
  last_error: string | null
}

export interface LogSearchQuery {
  text?: string
  from?: string
  to?: string
  min_priority?: JournalPriority
  unit?: string
  limit?: number
  cursor?: string | null
}

export interface LogRecord {
  time: string
  priority: string | null
  unit: string | null
  identifier: string | null
  pid: string | null
  message: string
}

export interface LogPage {
  records: LogRecord[]
  next_cursor: string | null
}

export interface BrowserTelemetrySettings {
  enabled: boolean
  updated_at: string | null
  updated_by: string | null
}

export interface BrowserTelemetryEventView {
  time: string
  kind: string
  message: string | null
  route: string | null
  method: string | null
  status: number | null
  duration_ms: number | null
  request_id: string | null
  name: string | null
  value: number | null
  unit: string | null
  stack: string | null
  build: string | null
}

export interface BrowserTelemetryEventsResponse {
  events: BrowserTelemetryEventView[]
}

export interface DeviceSpec {
  telemetry?: TelemetryPolicy | null
  deep_scan?: DeepScanPolicy | null
  target_os_version: string | null
  policies: Record<string, string>
  packages: string[]
}

export interface FlatpakApp {
  app_id: string
  name: string
  version: string
  branch: string
  origin: string
  installation: 'system' | 'user'
  runtime: string | null
}

export interface FlatpakRemote {
  name: string
  url: string
  installation: 'system' | 'user'
  filtered: boolean
  disabled: boolean
}

export interface FlatpakUpdate {
  app_id: string
  branch: string
  origin: string
  version: string | null
}

export interface UserFlatpakInventory {
  uid: number
  received_at: string
  apps_collected: boolean
  apps: FlatpakApp[]
  runtimes_collected: boolean
  runtimes: Array<{ runtime_id: string; name: string; version: string | null; branch: string; origin: string; installation: 'system' | 'user' }>
}

export interface FlatpakSummary {
  installed_count: number
  remotes_count: number
  updates_available_count: number
}

export interface FlatpakInventory {
  inventory_reported?: boolean
  apps_collected?: boolean
  runtimes_collected?: boolean
  user_inventories?: UserFlatpakInventory[]
  remotes_collected?: boolean | null
  updates_collected?: boolean | null
  collected_at: string
  summary: FlatpakSummary
  apps: FlatpakApp[]
  remotes: FlatpakRemote[]
  updates: FlatpakUpdate[]
}

export interface FirmwareDevice {
  device_id: string
  name: string
  vendor: string
  current_version: string
  available_version: string | null
  security_update: boolean
  embargoed: boolean
}

export interface FirmwareSummary {
  hsi_level: string | null
  device_count: number
  pending_updates: number
  pending_security_updates: number
  devices_collected?: boolean | null
  updates_collected?: boolean | null
  hsi_collected?: boolean | null
}

export interface FirmwareInventory {
  inventory_reported?: boolean
  collected_at: string
  summary: FirmwareSummary
  devices: FirmwareDevice[]
}

export interface VolumeEncryptionStatus {
  mount_point: string
  device_path: string
  backend: 'luks2' | 'stratis' | 'unencrypted' | 'unknown'
  encrypted: boolean
  cipher?: string | null
  keyslot_count?: number | null
  tpm2_bound: boolean
  clevis_bound: boolean
  stratis_pool?: string | null
}

export interface DiskEncryptionPosture {
  root_encrypted: boolean
  home_encrypted: boolean
  tpm2_auto_unlock: boolean
  compliant: boolean
  volumes: VolumeEncryptionStatus[]
  notes: string[]
}

export interface DeviceStatus {
  telemetry?: TelemetryStatus | null
  os_version: string
  compliant: boolean
  state?: 'compliant' | 'at_risk' | 'non_compliant' | 'stale'
  protection_state?: 'protected' | 'degraded' | 'isolated'
  protection_summary?: { quarantined_count: number; signed_feed_version?: number }
  mesh_state?: 'disabled' | 'pending' | 'configured' | 'error'
  last_seen: string
  package_summary: PackageSummary
  facts: Record<string, string>
  reboot_required?: boolean
  flatpak_summary?: FlatpakSummary | null
  firmware_summary?: FirmwareSummary | null
  disk_encryption?: DiskEncryptionPosture | null
  check_results?: CheckResult[]
  check_results_complete?: boolean | null
  /** Last full sync measured by the server. Offline replay does not change it. Absent on older servers. */
  last_contact?: string | null
  /** Per-policy reconciliation results from the last sync. */
  policy_statuses?: PolicyReconciliationStatusView[]
  /** Agent build identity reported at the last sync. Absent on older agents. */
  agent?: AgentDetailsView | null
}

export interface PolicyReconciliationStatusView {
  domain: string
  key: string
  state: string
  drifted: boolean
  message: string
  evaluated_at: string
}

export interface AgentDetailsView {
  protocol_version: number
  observed_at: string
  edition?: string | null
  build?: number | null
  revision?: number | null
  architecture?: string | null
}

export interface ExclusionView {
  check_id: string
  reason: string
}

export interface AssignmentPreview {
  device_id: string
  platform: Platform
  pack_id: string
  pack_version: string
  compatible_checks: { check_id: string; mode: CheckMode; params: Record<string, unknown> }[]
  excluded_checks: ExclusionView[]
  policy_fingerprint: string
}

export interface GroupMemberPreview {
  device_id: string
  platform: Platform
  compatible_check_count: number
  excluded_checks: ExclusionView[]
}

export interface GroupAssignmentPreview {
  group_id: string
  pack_id: string | null
  members: GroupMemberPreview[]
}

export type CheckStatus = 'pass' | 'fail' | 'error' | 'not_applicable' | 'unknown'
export type CheckMode = 'off' | 'report' | 'enforce'
export type CheckSeverity = 'critical' | 'high' | 'medium' | 'low'

export interface CheckDefinition {
  id: string
  title: string
  description: string
  area: string
  severity: CheckSeverity
  default_mode: CheckMode
  remediation_hint: string
}

export interface CheckResult {
  check_id: string
  status: CheckStatus
  mode: CheckMode
  summary: string
  details?: string | null
  remediation_hint?: string | null
  evaluated_at: string
  duration_ms: number
}

export interface DeviceChecksResponse {
  device_id: string
  state: 'compliant' | 'at_risk' | 'non_compliant' | 'stale'
  score: number
  results: CheckResult[]
  excepted_checks: string[]
}

export interface FleetComplianceReport {
  fleet_score: number
  fleet_score_current?: boolean
  total_devices: number
  counts_by_state: {
    compliant: number
    at_risk: number
    non_compliant: number
    stale: number
  }
  top_failing_checks: {
    check_id: string
    title: string
    severity: CheckSeverity
    failing_devices: number
  }[]
}

export interface DeviceRecord {
  id: string
  hostname: string
  platform: Platform
  form_factor: FormFactor
  enrollment: EnrollmentState
  spec: DeviceSpec
  status: DeviceStatus
}

export interface DeviceListResponse {
  devices: DeviceRecord[]
}

export type AdminRole =
  | 'owner'
  | 'admin'
  | 'viewer'
  | 'read_only'
  | 'triage_analyst'
  | 'reverse_engineer'
  | 'incident_responder'
  | 'global_admin'

export interface AdminUser {
  id: string
  email: string
  display_name: string
  role: AdminRole
  created_at: string
}

export interface AdminSessionInfo {
  user: AdminUser
  csrf_token: string
  expires_at: string
}

export interface TenantMembershipSummary {
  id: string
  slug: string
  display_name: string
  role: AdminRole
}

export interface TenantListResponse {
  active_tenant_id: string
  tenants: TenantMembershipSummary[]
}

export interface PendingOidcLinkView {
  link_id: string
  issuer: string
  subject: string
  email?: string | null
  expires_at: string
}

export interface OidcIdentityView {
  issuer: string
  subject: string
  email_at_link?: string | null
  created_at: string
}

export interface BootstrapCompleteRequest {
  token: string
  email: string
  display_name: string
  credential_id: string
  public_key_b64: string
  label?: string | null
}

export interface PasskeyChallengeResponse {
  challenge_id: string
  challenge_b64: string
  rp_id: string
  expires_at: string
}

export interface PasskeyAssertionRequest {
  challenge_id: string
  credential_id: string
  signature_b64: string
  sign_count?: number
}

export interface PackEntry {
  check_id: string
  mode: CheckMode
  params: Record<string, unknown>
}

export interface StoredCheckPack {
  id: string
  name: string
  description: string
  version: string
  builtin: boolean
  entries: PackEntry[]
}

export interface CheckOverride {
  check_id: string
  mode?: CheckMode | null
  severity?: CheckSeverity | null
  params: Record<string, unknown>
}

export interface DeviceAssignmentRequest {
  pack_id: string
  overrides: CheckOverride[]
  maintenance_window_utc?: string | null
}

export interface DeviceAssignment {
  device_id: string
  pack_id: string
  pack_version: string
  overrides: CheckOverride[]
  maintenance_window_utc?: string | null
  updated_at: string
}

export interface DeviceGroup {
  group_id: string
  name: string
  priority: number
  tags: string[]
  spec: Record<string, unknown>
  pack_id?: string | null
  pack_version?: number | null
  check_overrides: CheckOverride[]
  device_ids: string[]
  created_at: string
}

export interface UpsertGroupRequest {
  name: string
  priority?: number
  tags: string[]
  spec: Record<string, unknown>
  pack_id?: string | null
  pack_version?: number | null
  check_overrides?: CheckOverride[]
  device_ids: string[]
}

export type RolloutStage = 'canary' | 'pilot' | 'broad' | 'halted' | 'completed'

export interface RolloutRing {
  rollout_id: string
  name: string
  group_id: string
  pack_id?: string | null
  from_pack_version?: number | null
  to_pack_version?: number | null
  stage: RolloutStage
  failure_threshold_percent: number
  evaluated_count: number
  failed_count: number
  updated_at: string
}

export interface CreateRolloutRequest {
  name: string
  group_id: string
  pack_id?: string | null
  from_pack_version?: number | null
  to_pack_version?: number | null
  failure_threshold_percent: number
}

export interface FleetAuditEvent {
  event_id: string
  device_id?: string | null
  category: string
  actor: string
  summary: string
  occurred_at: string
}

export type RemoteCommandKind =
  | 'lock'
  | 'reboot'
  | 'vt_lockdown'
  | 'cryptographic_wipe'
  | 'isolate_host'
  | 'release_isolation'
  | 'rerun_checks'

export interface SignedRemoteCommand {
  payload: {
    command_id: string
    device_id: string
    kind: RemoteCommandKind
    sequence: number
    issued_at: string
    expires_at: string
    wipe_target_device?: string | null
    issued_by_admin_id?: string | null
  }
  lifecycle: 'queued' | 'delivered' | 'running' | 'succeeded' | 'failed' | 'expired'
  result_message?: string | null
  updated_at: string
  delivered_at?: string | null
  accepted_at?: string | null
  executed_at?: string | null
}

export interface EnqueueCommandRequest {
  kind: RemoteCommandKind
  expires_in_secs?: number
  wipe_confirm_hostname?: string
  wipe_target_device?: string
  wipe_passkey_assertion?: PasskeyAssertionRequest
}

export type ExceptionScope = 'fleet' | 'device' | 'group'

export interface CheckException {
  exception_id: string
  check_id: string
  scope_kind: ExceptionScope
  scope_target_id?: string | null
  reason: string
  created_by: string
  created_at: string
  expires_at: string
}

export interface CreateExceptionRequest {
  check_id: string
  scope_kind: ExceptionScope
  scope_target_id?: string | null
  reason: string
  expires_at: string
}

export type AlertChannelKind = 'smtp' | 'ntfy' | 'webhook'

export interface AlertChannelView {
  channel_id: string
  name: string
  kind: AlertChannelKind
  target: string
  recipient?: string | null
  has_secret: boolean
  daily_digest: boolean
  dedup_window_secs: number
  enabled: boolean
  created_at: string
}

export interface CreateAlertChannelRequest {
  name: string
  kind: AlertChannelKind
  target: string
  recipient?: string | null
  secret?: string | null
}

export type InsuranceAnswer = 'yes' | 'partly' | 'no' | 'unknown'

export interface InsuranceQuestionResult {
  question_id: string
  question: string
  mapped_checks: string[]
  answer: InsuranceAnswer
  passing_devices: number
  total_devices: number
  failing_hostnames: string[]
  unknown_hostnames?: string[]
}

export interface CreateEnrollmentCodeRequest {
  max_uses?: number
  expires_in_hours?: number
  default_pack_id?: string | null
  api_url?: string | null
  prefer_public_origin?: boolean | null
}

export interface EnrollmentCodeView {
  code_id: string
  max_uses: number
  used_count: number
  default_pack_id?: string | null
  created_by: string
  created_at: string
  expires_at: string
  revoked_at?: string | null
  compact_code?: string | null
}

export type PrivateResourceKind = 'node' | 'subnet_cidr' | 'dns_alias'
export type RequiredMeshState = 'compliant' | 'at_risk'

export interface MeshNodeConfig {
  device_id: string
  ipv4_cgnat: string
  ipv6_ula?: string | null
  wireguard_pubkey: string
  endpoints: string[]
  advertised_subnets: string[]
  magic_dns_label: string
}

export interface PrivateResource {
  resource_id: string
  name: string
  kind: PrivateResourceKind
  target: string
  dns_alias?: string | null
}

export interface PosturePredicate {
  require_state?: RequiredMeshState | null
  require_checks: string[]
  allow_excepted: boolean
  max_result_age_secs?: number | null
}

export interface AccessGrant {
  grant_id: string
  name: string
  source_groups: string[]
  destination_resources: string[]
  ports: string[]
  posture: PosturePredicate
  expires_at?: string | null
}

export interface MeshCertResponse {
  cert_id: string
  device_id: string
  fqdn: string
  cert_pem: string
  ca_pem: string
  expires_at: string
}

/** Event received through authenticated device sync. */
export interface ProtectionEvent {
  id: string
  kind: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  summary: string
  target: string
  rule_name?: string | null
  file_sha256?: string | null
  network_src_ip?: string | null
  occurred_at: string
}
