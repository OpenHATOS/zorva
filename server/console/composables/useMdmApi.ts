import type { BrowserTelemetryEvent } from '~/utils/browserTelemetry'
import type {
  AnalysisServiceSummary,
  DeepScanJob,
  DeepScanJobDetail,
  DeepScanPolicy,
  DeepScanRecipient,
  DeepScanSettingsUpdate,
  DeepScanSettingsView,
  DeepScanStatus,
  DeepScanVerdict,
  HashLists,
  LookupSettingsUpdate,
  LookupSettingsView,
  SubmissionRequest,
  SubmissionResponse,
  WaitingSubmission,
} from '~/utils/deepScan'
import type {
  AccessGrant,
  AdminSessionInfo,
  AlertChannelView,
  AssignmentPreview,
  GroupAssignmentPreview,
  BootstrapCompleteRequest,
  BrowserTelemetryEventsResponse,
  BrowserTelemetrySettings,
  CheckDefinition,
  CheckException,
  CreateAlertChannelRequest,
  CreateEnrollmentCodeRequest,
  CreateExceptionRequest,
  CreateRolloutRequest,
  DeviceAssignment,
  DeviceAssignmentRequest,
  DeviceChecksResponse,
  DeviceGroup,
  DeviceListResponse,
  DeviceRecord,
  DeviceSpec,
  EnqueueCommandRequest,
  EnrollmentCodeView,
  FirmwareInventory,
  FlatpakInventory,
  FleetAuditEvent,
  FleetComplianceReport,
  InsuranceQuestionResult,
  MeshCertResponse,
  MeshNodeConfig,
  OidcIdentityView,
  PackageInventory,
  PasskeyAssertionRequest,
  PasskeyChallengeResponse,
  PendingOidcLinkView,
  PrivateResource,
  ProtectionEvent,
  RolloutRing,
  SignedRemoteCommand,
  StoredCheckPack,
  TenantListResponse,
  TenantMembershipSummary,
  LogPage,
  LogSearchQuery,
  TelemetryPolicy,
  TelemetryStoreStatus,
  TelemetrySummary,
  TelemetrySeries,
  TelemetryRange,
  UpsertGroupRequest,
} from '~/types/mdm'

export function useMdmApi() {
  const config = useRuntimeConfig()
  const baseUrl = String(config.public.apiBase).replace(/\/$/, '')
  const csrfToken = useState<string | null>('mdm_csrf_token', () => null)
  const session = useState<AdminSessionInfo | null>('mdm_session', () => null)
  const tenants = useState<TenantMembershipSummary[]>('mdm_tenants', () => [])
  const activeTenantId = useState<string | null>('mdm_active_tenant_id', () => null)

  function updateSessionCsrf(info: AdminSessionInfo | null) {
    csrfToken.value = info?.csrf_token ?? null
    session.value = info
    if (!info) {
      tenants.value = []
      activeTenantId.value = null
    }
  }

  async function refreshTenants(): Promise<TenantListResponse | null> {
    try {
      const res = await apiFetch<TenantListResponse>('/api/v1/tenants')
      tenants.value = res.tenants
      activeTenantId.value = res.active_tenant_id
      return res
    } catch {
      return null
    }
  }

  async function selectTenant(tenantId: string): Promise<TenantMembershipSummary> {
    const selected = await apiFetch<TenantMembershipSummary>('/api/v1/tenants/select', {
      method: 'POST',
      body: { tenant_id: tenantId },
    })
    activeTenantId.value = selected.id
    return selected
  }

  async function apiFetch<T>(path: string, init: Record<string, unknown> = {}): Promise<T> {
    const method = String(init.method ?? 'GET').toUpperCase()
    const headers: Record<string, string> = {
      ...(init.headers as Record<string, string> | undefined),
    }
    if (
      activeTenantId.value
      && path !== '/api/v1/auth/me'
      && path !== '/api/v1/tenants'
      && path !== '/api/v1/tenants/select'
      && !('X-Zorva-Tenant-Id' in headers)
    ) {
      headers['X-Zorva-Tenant-Id'] = activeTenantId.value
    }
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && csrfToken.value) {
      headers['X-CSRF-Token'] = csrfToken.value
    }
    return $fetch<T>(`${baseUrl}${path}`, {
      credentials: 'include',
      ...init,
      headers,
    })
  }

  async function getAuthMe(): Promise<AdminSessionInfo> {
    try {
      const info = await apiFetch<AdminSessionInfo>('/api/v1/auth/me')
      updateSessionCsrf(info)
      await refreshTenants()
      return info
    } catch (error) {
      updateSessionCsrf(null)
      throw error
    }
  }

  async function completeBootstrap(payload: BootstrapCompleteRequest): Promise<AdminSessionInfo> {
    const info = await apiFetch<AdminSessionInfo>('/api/v1/auth/bootstrap', {
      method: 'POST',
      body: payload,
    })
    updateSessionCsrf(info)
    return info
  }

  async function startPasskeyLogin(): Promise<PasskeyChallengeResponse> {
    return apiFetch<PasskeyChallengeResponse>('/api/v1/auth/passkey/login/start', {
      method: 'POST',
    })
  }

  async function finishPasskeyLogin(payload: PasskeyAssertionRequest): Promise<AdminSessionInfo> {
    const info = await apiFetch<AdminSessionInfo>('/api/v1/auth/passkey/login/finish', {
      method: 'POST',
      body: payload,
    })
    updateSessionCsrf(info)
    return info
  }

  async function startOidcLogin(): Promise<{ authorize_url: string; state: string }> {
    return apiFetch<{ authorize_url: string; state: string }>('/api/v1/auth/oidc/login')
  }

  async function logout(): Promise<void> {
    await apiFetch('/api/v1/auth/logout', { method: 'POST' })
    updateSessionCsrf(null)
  }

  async function listDevices(needsSecurityPatches = false): Promise<DeviceRecord[]> {
    const query = needsSecurityPatches ? '?needs_security_patches=true' : ''
    const res = await apiFetch<DeviceListResponse>(`/api/v1/devices${query}`)
    return res.devices
  }

  async function getDevice(id: string): Promise<DeviceRecord> {
    return apiFetch<DeviceRecord>(`/api/v1/devices/${encodeURIComponent(id)}`)
  }

  async function getTelemetryStoreStatus(): Promise<TelemetryStoreStatus> {
    return apiFetch<TelemetryStoreStatus>('/api/v1/telemetry/status')
  }

  async function getTelemetrySummary(id: string): Promise<TelemetrySummary> {
    return apiFetch(`/api/v1/devices/${encodeURIComponent(id)}/telemetry/summary`)
  }

  async function getTelemetrySeries(id: string, metric: string, range: TelemetryRange): Promise<TelemetrySeries> {
    const query = new URLSearchParams({ metric, range })
    return apiFetch(`/api/v1/devices/${encodeURIComponent(id)}/telemetry/metrics?${query}`)
  }

  async function updateTelemetryPolicy(id: string, policy: TelemetryPolicy | null): Promise<DeviceSpec> {
    return apiFetch<DeviceSpec>(`/api/v1/devices/${encodeURIComponent(id)}/telemetry-policy`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(policy),
    })
  }

  async function searchDeviceLogs(id: string, query: LogSearchQuery): Promise<LogPage> {
    return apiFetch<LogPage>(`/api/v1/devices/${encodeURIComponent(id)}/logs/search`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(query),
    })
  }

  async function getBrowserTelemetrySettings(): Promise<BrowserTelemetrySettings> {
    return apiFetch<BrowserTelemetrySettings>('/api/v1/telemetry/browser/settings')
  }

  async function updateBrowserTelemetrySettings(enabled: boolean): Promise<BrowserTelemetrySettings> {
    return apiFetch<BrowserTelemetrySettings>('/api/v1/telemetry/browser/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    })
  }

  async function sendBrowserTelemetry(events: BrowserTelemetryEvent[]): Promise<{ accepted: number }> {
    return apiFetch<{ accepted: number }>('/api/v1/telemetry/browser', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ events }),
    })
  }

  async function getBrowserTelemetryEvents(limit = 50): Promise<BrowserTelemetryEventsResponse> {
    const query = new URLSearchParams({ limit: String(limit) })
    return apiFetch<BrowserTelemetryEventsResponse>(`/api/v1/telemetry/browser/events?${query}`)
  }

  async function getDeviceProtectionEvents(id: string): Promise<ProtectionEvent[]> {
    return apiFetch<ProtectionEvent[]>(`/api/v1/devices/${encodeURIComponent(id)}/protection/events`)
  }

  async function getDevicePackages(
    id: string,
    opts?: { securityOnly?: boolean; search?: string },
  ): Promise<PackageInventory> {
    const params = new URLSearchParams()
    if (opts?.securityOnly) params.set('security_only', 'true')
    if (opts?.search?.trim()) params.set('search', opts.search.trim())
    const qs = params.toString() ? `?${params.toString()}` : ''
    return apiFetch<PackageInventory>(`/api/v1/devices/${encodeURIComponent(id)}/packages${qs}`)
  }

  async function getDeviceFlatpaks(id: string): Promise<FlatpakInventory> {
    return apiFetch<FlatpakInventory>(`/api/v1/devices/${encodeURIComponent(id)}/flatpaks`)
  }

  async function getDeviceFirmware(id: string): Promise<FirmwareInventory> {
    return apiFetch<FirmwareInventory>(`/api/v1/devices/${encodeURIComponent(id)}/firmware`)
  }

  async function listCheckCatalog(): Promise<CheckDefinition[]> {
    return apiFetch<CheckDefinition[]>('/api/v1/checks')
  }

  async function getDeviceChecks(id: string): Promise<DeviceChecksResponse> {
    return apiFetch<DeviceChecksResponse>(`/api/v1/devices/${encodeURIComponent(id)}/checks`)
  }

  async function getFleetCompliance(): Promise<FleetComplianceReport> {
    return apiFetch<FleetComplianceReport>('/api/v1/fleet/compliance')
  }

  async function listPacks(): Promise<StoredCheckPack[]> {
    return apiFetch<StoredCheckPack[]>('/api/v1/packs')
  }

  async function getDeviceAssignment(id: string): Promise<DeviceAssignment | null> {
    return apiFetch<DeviceAssignment | null>(`/api/v1/devices/${encodeURIComponent(id)}/assignment`)
  }

  async function assignDevicePack(
    id: string,
    payload: DeviceAssignmentRequest,
  ): Promise<DeviceAssignment> {
    return apiFetch<DeviceAssignment>(`/api/v1/devices/${encodeURIComponent(id)}/assignment`, {
      method: 'PUT',
      body: payload,
    })
  }

  /** Previews the checks a device would receive. Nothing is saved. */
  async function previewDeviceAssignment(
    id: string,
    payload: DeviceAssignmentRequest,
  ): Promise<AssignmentPreview> {
    return apiFetch<AssignmentPreview>(
      `/api/v1/devices/${encodeURIComponent(id)}/assignment/preview`,
      { method: 'POST', body: payload },
    )
  }

  /** Previews the checks each member of a group would receive. Nothing is saved. */
  async function previewGroupAssignment(groupId: string): Promise<GroupAssignmentPreview> {
    return apiFetch<GroupAssignmentPreview>(
      `/api/v1/groups/${encodeURIComponent(groupId)}/assignment-preview`,
    )
  }

  async function listGroups(): Promise<DeviceGroup[]> {
    return apiFetch<DeviceGroup[]>('/api/v1/groups')
  }

  async function createGroup(payload: UpsertGroupRequest): Promise<DeviceGroup> {
    return apiFetch<DeviceGroup>('/api/v1/groups', {
      method: 'POST',
      body: payload,
    })
  }

  async function listRollouts(): Promise<RolloutRing[]> {
    return apiFetch<RolloutRing[]>('/api/v1/rollouts')
  }

  async function createRollout(payload: CreateRolloutRequest): Promise<RolloutRing> {
    return apiFetch<RolloutRing>('/api/v1/rollouts', {
      method: 'POST',
      body: payload,
    })
  }

  async function advanceRollout(id: string): Promise<RolloutRing> {
    return apiFetch<RolloutRing>(`/api/v1/rollouts/${encodeURIComponent(id)}/advance`, {
      method: 'POST',
    })
  }

  async function listAuditEvents(): Promise<FleetAuditEvent[]> {
    return apiFetch<FleetAuditEvent[]>('/api/v1/audit')
  }

  async function listDeviceCommands(id: string): Promise<SignedRemoteCommand[]> {
    return apiFetch<SignedRemoteCommand[]>(`/api/v1/devices/${encodeURIComponent(id)}/commands`)
  }

  async function enqueueDeviceCommand(
    id: string,
    payload: EnqueueCommandRequest,
  ): Promise<SignedRemoteCommand> {
    return apiFetch<SignedRemoteCommand>(`/api/v1/devices/${encodeURIComponent(id)}/commands`, {
      method: 'POST',
      body: payload,
    })
  }

  async function listExceptions(): Promise<CheckException[]> {
    return apiFetch<CheckException[]>('/api/v1/exceptions')
  }

  async function createException(payload: CreateExceptionRequest): Promise<CheckException> {
    return apiFetch<CheckException>('/api/v1/exceptions', {
      method: 'POST',
      body: payload,
    })
  }

  async function deleteException(exceptionId: string): Promise<void> {
    return apiFetch<void>(`/api/v1/exceptions/${encodeURIComponent(exceptionId)}`, {
      method: 'DELETE',
    })
  }

  async function listAlertChannels(): Promise<AlertChannelView[]> {
    return apiFetch<AlertChannelView[]>('/api/v1/alerts/channels')
  }

  async function createAlertChannel(payload: CreateAlertChannelRequest): Promise<AlertChannelView> {
    return apiFetch<AlertChannelView>('/api/v1/alerts/channels', {
      method: 'POST',
      body: payload,
    })
  }

  async function testAlertChannel(channelId: string): Promise<void> {
    await apiFetch(`/api/v1/alerts/channels/${encodeURIComponent(channelId)}/test`, {
      method: 'POST',
    })
  }

  async function getInsuranceQuestionnaire(): Promise<InsuranceQuestionResult[]> {
    return apiFetch<InsuranceQuestionResult[]>('/api/v1/reports/questionnaire')
  }

  async function listEnrollmentCodes(): Promise<EnrollmentCodeView[]> {
    return apiFetch<EnrollmentCodeView[]>('/api/v1/enrollment-codes')
  }

  async function createEnrollmentCode(
    payload: CreateEnrollmentCodeRequest,
  ): Promise<EnrollmentCodeView> {
    return apiFetch<EnrollmentCodeView>('/api/v1/enrollment-codes', {
      method: 'POST',
      body: payload,
    })
  }

  async function revokeEnrollmentCode(codeId: string): Promise<void> {
    return apiFetch<void>(`/api/v1/enrollment-codes/${encodeURIComponent(codeId)}`, {
      method: 'DELETE',
    })
  }

  async function listMeshNodes(): Promise<MeshNodeConfig[]> {
    return apiFetch<MeshNodeConfig[]>('/api/v1/mesh/nodes')
  }

  async function approveMeshSubnets(deviceId: string, subnets: string[]): Promise<MeshNodeConfig> {
    return apiFetch<MeshNodeConfig>(`/api/v1/mesh/nodes/${encodeURIComponent(deviceId)}/approve-routes`, {
      method: 'POST',
      body: { subnets },
    })
  }

  async function listMeshResources(): Promise<PrivateResource[]> {
    return apiFetch<PrivateResource[]>('/api/v1/mesh/resources')
  }

  async function upsertMeshResource(payload: PrivateResource): Promise<PrivateResource> {
    return apiFetch<PrivateResource>('/api/v1/mesh/resources', {
      method: 'POST',
      body: payload,
    })
  }

  async function deleteMeshResource(id: string): Promise<void> {
    return apiFetch<void>(`/api/v1/mesh/resources/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  }

  async function listMeshGrants(): Promise<AccessGrant[]> {
    return apiFetch<AccessGrant[]>('/api/v1/mesh/grants')
  }

  async function upsertMeshGrant(payload: AccessGrant): Promise<AccessGrant> {
    return apiFetch<AccessGrant>('/api/v1/mesh/grants', {
      method: 'POST',
      body: payload,
    })
  }

  async function deleteMeshGrant(id: string): Promise<void> {
    return apiFetch<void>(`/api/v1/mesh/grants/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  }

  async function listMeshCerts(): Promise<MeshCertResponse[]> {
    return apiFetch<MeshCertResponse[]>('/api/v1/mesh/certs')
  }

  async function startOidcLink(): Promise<{ authorize_url: string; state: string }> {
    return apiFetch('/api/v1/auth/oidc/link/start', { method: 'POST' })
  }

  async function listPendingOidcLinks(): Promise<PendingOidcLinkView[]> {
    return apiFetch('/api/v1/auth/oidc/link/pending')
  }

  async function createOidcLinkChallenge(linkId: string): Promise<PasskeyChallengeResponse> {
    return apiFetch('/api/v1/auth/oidc/link/challenge', {
      method: 'POST',
      body: { link_id: linkId },
    })
  }

  async function confirmOidcLink(
    linkId: string,
    assertion: PasskeyAssertionRequest,
  ): Promise<OidcIdentityView> {
    return apiFetch('/api/v1/auth/oidc/link/confirm', {
      method: 'POST',
      body: { link_id: linkId, assertion },
    })
  }

  async function listOidcIdentities(): Promise<OidcIdentityView[]> {
    return apiFetch('/api/v1/auth/oidc/identities')
  }

  async function unlinkOidcIdentity(issuer: string, subject: string): Promise<void> {
    await apiFetch('/api/v1/auth/oidc/identities', {
      method: 'DELETE',
      body: { issuer, subject },
    })
  }

  const deepScanPath = '/api/v1/admin/deep-scan'

  const deepScan = {
    deepScanStatus: () => apiFetch<DeepScanStatus>(`${deepScanPath}/status`),
    async deepScanVerdict(sha256: string): Promise<{ verdict: DeepScanVerdict } | null> {
      try {
        return await apiFetch<{ verdict: DeepScanVerdict }>(`${deepScanPath}/verdicts/${encodeURIComponent(sha256)}`)
      } catch (error) {
        if ((error as { statusCode?: number }).statusCode === 404) return null
        throw error
      }
    },
    deepScanRecipients: () => apiFetch<DeepScanRecipient[]>(`${deepScanPath}/recipients`),
    submitDeepScan: (body: SubmissionRequest) =>
      apiFetch<SubmissionResponse>(`${deepScanPath}/submissions`, { method: 'POST', body }),
    confirmDeepScanUpload: (id: string) =>
      apiFetch<{ job_id: string }>(`${deepScanPath}/submissions/${encodeURIComponent(id)}/uploaded`, { method: 'POST' }),
    listDeepScanJobs: () => apiFetch<DeepScanJob[]>(`${deepScanPath}/jobs`),
    getDeepScanJob: (id: string) => apiFetch<DeepScanJobDetail>(`${deepScanPath}/jobs/${encodeURIComponent(id)}`),
    listWaitingSubmissions: (approval: 'pending' | 'requested') =>
      apiFetch<WaitingSubmission[]>(`${deepScanPath}/submissions?approval=${approval}&limit=${WAITING_LIMIT}`),
    requestSample: (submissionId: string) =>
      apiFetch<{ expires_at: string }>(`${deepScanPath}/requests`, {
        method: 'POST',
        body: { submission_id: submissionId },
      }),
    changeVerdict: (sha256: string, verdict: DeepScanVerdict, reason: string) =>
      apiFetch<{ previous_verdict: DeepScanVerdict }>(`${deepScanPath}/verdicts/${encodeURIComponent(sha256)}`, {
        method: 'PUT',
        body: { verdict, reason },
      }),
    getHashLists: () => apiFetch<HashLists>(`${deepScanPath}/lists`),
    putHashListEntry: (sha256: string, entry: { kind: 'allow' | 'deny'; expires_at: string | null; note: string | null }) =>
      apiFetch<void>(`${deepScanPath}/lists/${encodeURIComponent(sha256)}`, { method: 'PUT', body: entry }),
    deleteHashListEntry: (sha256: string) =>
      apiFetch<void>(`${deepScanPath}/lists/${encodeURIComponent(sha256)}`, { method: 'DELETE' }),
    getDeepScanSettings: () => apiFetch<DeepScanSettingsView>(`${deepScanPath}/settings`),
    putDeepScanSettings: (body: DeepScanSettingsUpdate) =>
      apiFetch<DeepScanSettingsView>(`${deepScanPath}/settings`, { method: 'PUT', body }),
    deleteDeepScanSettings: () => apiFetch<void>(`${deepScanPath}/settings`, { method: 'DELETE' }),
    getLookupSettings: () => apiFetch<LookupSettingsView>(`${deepScanPath}/settings/lookups`),
    putLookupSettings: (body: LookupSettingsUpdate) =>
      apiFetch<LookupSettingsView>(`${deepScanPath}/settings/lookups`, { method: 'PUT', body }),
    getBucketRules: (origin: string) =>
      apiFetch<{ lifecycle: unknown; cors: unknown }>(
        `${deepScanPath}/settings/bucket-rules?origin=${encodeURIComponent(origin)}`,
      ),
    listAnalysisServices: () => apiFetch<AnalysisServiceSummary[]>(`${deepScanPath}/services`),
    createServiceCode: () =>
      apiFetch<{ code: string; expires_at: string }>(`${deepScanPath}/services/codes`, { method: 'POST' }),
    revokeAnalysisService: (id: string) =>
      apiFetch<void>(`${deepScanPath}/services/${encodeURIComponent(id)}/revoke`, { method: 'POST' }),
    updateDeepScanPolicy: (deviceId: string, policy: DeepScanPolicy | null) =>
      apiFetch<DeviceSpec>(`/api/v1/devices/${encodeURIComponent(deviceId)}/deep-scan-policy`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(policy),
      }),
  }

  /** Role in the active organization. */
  const role = computed(() =>
    tenants.value.find(tenant => tenant.id === activeTenantId.value)?.role ?? session.value?.user.role ?? null,
  )

  async function checkHealth(): Promise<string> {
    return $fetch<string>(`${baseUrl}/healthz`, { responseType: 'text' })
  }

  return {
    baseUrl,
    csrfToken,
    session,
    getAuthMe,
    completeBootstrap,
    startPasskeyLogin,
    finishPasskeyLogin,
    startOidcLogin,
    startOidcLink,
    listPendingOidcLinks,
    createOidcLinkChallenge,
    confirmOidcLink,
    listOidcIdentities,
    unlinkOidcIdentity,
    logout,
    listDevices,
    getDevice,
    getTelemetryStoreStatus,
    getTelemetrySummary,
    getTelemetrySeries,
    updateTelemetryPolicy,
    searchDeviceLogs,
    getBrowserTelemetrySettings,
    updateBrowserTelemetrySettings,
    sendBrowserTelemetry,
    getBrowserTelemetryEvents,
    getDevicePackages,
    getDeviceProtectionEvents,
    getDeviceFlatpaks,
    getDeviceFirmware,
    listCheckCatalog,
    getDeviceChecks,
    getFleetCompliance,
    listPacks,
    getDeviceAssignment,
    assignDevicePack,
    previewDeviceAssignment,
    authorizeFirewall: (id: string, review: object, confirmation: string) =>
      apiFetch<object>(`/api/v1/devices/${encodeURIComponent(id)}/firewall/authorize`, {
        method: "POST", body: { review, confirmation },
      }),
    previewGroupAssignment,
    listGroups,
    createGroup,
    listRollouts,
    createRollout,
    advanceRollout,
    listAuditEvents,
    listDeviceCommands,
    enqueueDeviceCommand,
    listExceptions,
    createException,
    deleteException,
    listAlertChannels,
    createAlertChannel,
    testAlertChannel,
    getInsuranceQuestionnaire,
    listEnrollmentCodes,
    createEnrollmentCode,
    revokeEnrollmentCode,
    listMeshNodes,
    approveMeshSubnets,
    listMeshResources,
    upsertMeshResource,
    deleteMeshResource,
    listMeshGrants,
    upsertMeshGrant,
    deleteMeshGrant,
    listMeshCerts,
    checkHealth,
    ...deepScan,
    role,
    tenants,
    activeTenantId,
    refreshTenants,
    selectTenant,
  }
}
