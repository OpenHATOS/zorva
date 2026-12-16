import type { DeviceGroup, DeviceSpec } from '../types/mdm'

/**
 * Windows fleet helpers for the console (#62).
 *
 * The helpers read only the device fields that the REST API already returns, plus the optional
 * `last_contact` field. `last_contact` is the last full sync that the server measured. Offline
 * replay of queued reports does not change it, so the console never presents replay as a sync.
 */

/** A sync, policy result or check evaluation older than this is stale. */
export const STALE_AFTER_MS = 24 * 3_600_000

/** Windows 10 version 22H2 is the last Windows 10 release (build 19045). */
export const WINDOWS_10_22H2_BUILD = 19045

/** Date that Microsoft ended standard support for Windows 10 22H2 (mainstream editions). */
export const WINDOWS_10_22H2_STANDARD_END = '14 October 2025'

/** Fixed English explanations for the server's assignment exclusion reasons. */
export const EXCLUSION_REASON_TEXT: Record<string, string> = {
  platform_mismatch: 'The check is for another operating system.',
  linux_only_control: 'The control exists only on Linux.',
  unknown_check: 'This Zorva version does not know the check.',
  capability_missing: 'The device does not report that it can evaluate checks.',
  unknown_build_identity: 'The device did not report its Windows edition and build.',
  unqualified_edition: 'This Windows edition is not qualified for the check.',
  unqualified_build: 'This Windows build is not qualified for the check.',
  enforcement_unsupported: 'Windows baseline checks report only. Enforcement is not available.',
}

/** Next step for each exclusion reason. */
export const EXCLUSION_NEXT_STEP: Record<string, string> = {
  platform_mismatch: 'Assign a pack for this operating system.',
  linux_only_control: 'Keep this control on Linux devices only.',
  unknown_check: 'Update Zorva on the server so it knows this check.',
  capability_missing: 'Update the agent on the device to a version that reports checks.',
  unknown_build_identity: 'Update the agent so it reports the Windows edition and build.',
  unqualified_edition: 'Use a qualified edition, or accept that this device is not assessed.',
  unqualified_build: 'Upgrade the device to a qualified build, or accept the exclusion.',
  enforcement_unsupported: 'Set the check to report mode.',
}

export type SupportWarningKind =
  | 'standard_support_ended'
  | 'windows_10_other_build'
  | 'ltsc_separate_lifecycle'
  | 'none'
  | 'unknown'

export interface SupportWarning {
  kind: SupportWarningKind
  message: string
}

export interface WindowsHostIdentity {
  edition?: string | null
  build?: number | null
}

/** Returns `true` for LTSC and IoT LTSC editions, which follow their own lifecycle dates. */
export function isLtscEdition(edition: string | null | undefined): boolean {
  return typeof edition === 'string' && /^(IoT)?EnterpriseS$/.test(edition)
}

/**
 * Explains the Windows support position of one computer.
 *
 * Standard support for Windows 10 22H2 ended on 14 October 2025. The console never claims ESU
 * coverage from a build number, because a build alone cannot prove the entitlement.
 */
export function windowsSupportWarning(host: WindowsHostIdentity, _now: number): SupportWarning {
  if (isLtscEdition(host.edition)) {
    return {
      kind: 'ltsc_separate_lifecycle',
      message:
        'This LTSC edition follows its own lifecycle, not the Windows 10 22H2 date. Check the lifecycle date for this LTSC release separately. ESU coverage is not assumed.',
    }
  }
  if (host.build === null || host.build === undefined) {
    return {
      kind: 'unknown',
      message: 'The Windows build is unknown, so the support position cannot be checked.',
    }
  }
  if (host.build === WINDOWS_10_22H2_BUILD) {
    return {
      kind: 'standard_support_ended',
      message: `Windows 10 22H2 reached the end of standard support on ${WINDOWS_10_22H2_STANDARD_END}. Security updates need Extended Security Updates (ESU). ESU coverage is unknown until an administrator verifies it. Verify ESU enrolment or plan an upgrade.`,
    }
  }
  if (host.build >= 10240 && host.build < WINDOWS_10_22H2_BUILD) {
    return {
      kind: 'windows_10_other_build',
      message: `Windows 10 build ${host.build} is not 22H2. 22H2 is the last Windows 10 release. Verify the support status of this build before you rely on it.`,
    }
  }
  if (host.build >= 22000) {
    return { kind: 'none', message: '' }
  }
  return {
    kind: 'unknown',
    message: `Windows build ${host.build} is not a known release, so the support position cannot be checked.`,
  }
}

export type FreshnessState = 'current' | 'stale' | 'unknown'

export interface Freshness {
  at: string | null
  state: FreshnessState
}

export interface DeviceFreshness {
  /** Last full sync measured by the server (`last_contact`). */
  lastFullSync: Freshness & { label: string }
  /** Newest policy reconciliation evaluation (`policy_statuses[].evaluated_at`). */
  policyCheck: Freshness
  /** Age of the oldest check evaluation, or of the agent observation when no checks exist. */
  evidence: Freshness & { source: 'check_results' | 'agent_observation' | 'none' }
}

interface TimedStatus {
  evaluated_at: string
}

interface CheckLike extends TimedStatus {
  check_id: string
  status: 'pass' | 'fail' | 'error' | 'not_applicable' | 'unknown'
}

interface PolicyLike extends TimedStatus {
  drifted?: boolean
}

/** Fields of one device status that the helpers read. */
export interface DeviceStatusLike {
  last_contact?: string | null
  state?: 'compliant' | 'at_risk' | 'non_compliant' | 'stale'
  compliant?: boolean
  policy_statuses?: PolicyLike[]
  check_results?: CheckLike[]
  check_results_complete?: boolean | null
  agent?: { observed_at?: string; edition?: string | null; build?: number | null } | null
}

/** A timestamp this far ahead of the server clock is not trusted as evidence. */
export const CLOCK_SKEW_MS = 5 * 60_000

function ageState(timestamp: number, now: number): FreshnessState {
  // A future time cannot be judged. It is unknown, never current.
  if (timestamp > now + CLOCK_SKEW_MS) return 'unknown'
  return now - timestamp > STALE_AFTER_MS ? 'stale' : 'current'
}

function parseTime(value: string | null | undefined): number | null {
  if (!value) return null
  const parsed = Date.parse(value)
  return Number.isNaN(parsed) ? null : parsed
}

/** Splits the three timestamps apart: sync, policy check and evidence age. */
export function deviceFreshness(status: DeviceStatusLike, now: number): DeviceFreshness {
  const syncTime = parseTime(status.last_contact)
  const syncState: FreshnessState = syncTime === null ? 'unknown' : ageState(syncTime, now)
  const lastFullSync = {
    at: syncTime === null ? null : (status.last_contact ?? null),
    state: syncState,
    label: syncState === 'unknown' ? 'Unknown' : '',
  }

  let newestPolicy: number | null = null
  let newestPolicyAt: string | null = null
  for (const entry of status.policy_statuses ?? []) {
    const time = parseTime(entry.evaluated_at)
    if (time !== null && (newestPolicy === null || time > newestPolicy)) {
      newestPolicy = time
      newestPolicyAt = entry.evaluated_at
    }
  }
  const policyCheck: Freshness =
    newestPolicy === null
      ? { at: null, state: 'unknown' }
      : { at: newestPolicyAt, state: ageState(newestPolicy, now) }

  let oldestCheck: number | null = null
  let oldestCheckAt: string | null = null
  for (const check of status.check_results ?? []) {
    const time = parseTime(check.evaluated_at)
    if (time !== null && (oldestCheck === null || time < oldestCheck)) {
      oldestCheck = time
      oldestCheckAt = check.evaluated_at
    }
  }
  let evidence: DeviceFreshness['evidence']
  if (oldestCheck !== null) {
    evidence = { at: oldestCheckAt, state: ageState(oldestCheck, now), source: 'check_results' }
  } else {
    const observed = parseTime(status.agent?.observed_at)
    evidence =
      observed === null
        ? { at: null, state: 'unknown', source: 'none' }
        : { at: status.agent?.observed_at ?? null, state: ageState(observed, now), source: 'agent_observation' }
  }

  return { lastFullSync, policyCheck, evidence }
}

export type HealthKind = 'failed' | 'non_compliant' | 'stale' | 'at_risk' | 'incomplete' | 'healthy'

export interface DeviceHealth {
  kind: HealthKind
  nextStep: string
}

/** Returns `true` when any timestamp of the device is ahead of the server clock. */
function hasFutureTimestamp(status: DeviceStatusLike, now: number): boolean {
  const limit = now + CLOCK_SKEW_MS
  const times = [
    parseTime(status.last_contact),
    parseTime(status.agent?.observed_at),
    ...(status.policy_statuses ?? []).map(entry => parseTime(entry.evaluated_at)),
    ...(status.check_results ?? []).map(check => parseTime(check.evaluated_at)),
  ]
  return times.some(time => time !== null && time > limit)
}

/**
 * Classifies a device for the fleet view. The rules are conservative: a device is healthy only
 * when every item below holds. Any gap or doubt gives a non-healthy kind.
 *
 * 1. A failed or errored check comes first.
 * 2. A non-compliant status or flag is non-compliant.
 * 3. Stale server state or a stale sync, policy or evidence time is stale.
 * 4. An at-risk server state is at risk.
 * 5. A future timestamp, or a missing or unknown sync, policy or evidence time is incomplete.
 * 6. Missing completeness, empty results, all results not applicable or unknown is incomplete.
 * 7. Only confirmed compliance with at least one passing check is healthy.
 */
export function classifyDeviceHealth(status: DeviceStatusLike, now: number, isChecksOnly = false): DeviceHealth {
  const checks = status.check_results ?? []
  const failed = checks.filter(check => check.status === 'fail' || check.status === 'error')
  if (failed.length > 0) {
    const ids = failed.slice(0, 2).map(check => check.check_id).join(', ')
    return {
      kind: 'failed',
      nextStep: `Fix ${ids} on the device. Follow the remediation hint for each check.`,
    }
  }
  if (status.state === 'non_compliant' || (status.compliant === false && status.state !== 'stale' && status.state !== 'at_risk')) {
    return {
      kind: 'non_compliant',
      nextStep: 'The server reports this computer as non-compliant. Review its checks and the policy that applies to it.',
    }
  }
  const freshness = deviceFreshness(status, now)
  const staleTime =
    freshness.lastFullSync.state === 'stale' ||
    freshness.policyCheck.state === 'stale' ||
    freshness.evidence.state === 'stale'
  if (status.state === 'stale' || staleTime) {
    return {
      kind: 'stale',
      nextStep: 'Bring the device online so it runs a full sync and new checks.',
    }
  }
  if (status.state === 'at_risk') {
    return {
      kind: 'at_risk',
      nextStep: 'Review the checks that the server reports for this computer.',
    }
  }
  if (hasFutureTimestamp(status, now)) {
    return {
      kind: 'incomplete',
      nextStep: 'A timestamp is ahead of the server clock. Check the clock on the device and the server.',
    }
  }
  const timeUnknown =
    freshness.lastFullSync.state !== 'current' ||
    (freshness.policyCheck.state !== 'current' && !isChecksOnly) ||
    freshness.evidence.state !== 'current'
  if (timeUnknown) {
    return {
      kind: 'incomplete',
      nextStep: 'The server has no current sync, policy or evidence time for this computer. Wait for the next full sync.',
    }
  }
  const assessed = checks.filter(check => check.status === 'pass').length
  const unknownCheck = checks.some(check => check.status === 'unknown')
  if (
    status.check_results_complete !== true ||
    checks.length === 0 ||
    assessed === 0 ||
    unknownCheck
  ) {
    return {
      kind: 'incomplete',
      nextStep: 'Wait for the next full sync to finish the checks, or run the checks on the device.',
    }
  }
  if (status.compliant !== true || (status.state !== undefined && status.state !== 'compliant')) {
    return {
      kind: 'incomplete',
      nextStep: 'Compliance is not confirmed. Wait for the next full sync.',
    }
  }
  return { kind: 'healthy', nextStep: 'No action needed.' }
}

export interface WindowsFilter {
  edition: string
  build: number | null
}

interface FleetDeviceLike {
  platform: string
  status: { agent?: { edition?: string | null; build?: number | null } | null }
}

/**
 * Keeps Windows devices that match the edition and build filters. A filter that is set excludes
 * devices that did not report that value, so an unknown identity never passes a filter.
 */
export function filterWindowsDevices<T extends FleetDeviceLike>(devices: T[], filter: WindowsFilter): T[] {
  return devices.filter(device => {
    if (device.platform !== 'windows') return false
    if (filter.edition && device.status.agent?.edition !== filter.edition) return false
    if (filter.build !== null && device.status.agent?.build !== filter.build) return false
    return true
  })
}

/** Explains a failed preview request without exposing server details. */
export function previewErrorMessage(status: number): string {
  if (status === 401) return 'Your administrator session has ended. Sign in again to preview assignments.'
  if (status === 403) return 'Your role does not have permission to preview assignments. Ask an owner or administrator for access.'
  return 'Could not load the preview. Try again. If the problem continues, check the server log.'
}

function noSettings(spec: Partial<DeviceSpec> | undefined): boolean {
  return !!spec && spec.target_os_version === null && spec.packages?.length === 0 &&
    !!spec.policies && Object.keys(spec.policies).length === 0 &&
    Object.entries(spec).every(([key, value]) =>
      key === 'checks' || key === 'policies' || value == null || value === false ||
      (Array.isArray(value) && value.length === 0)
    )
}

/** Require a known empty configuration on the device and every group it belongs to. */
export function checksOnly(
  device: { id: string, spec: DeviceSpec, status: DeviceStatusLike },
  groups?: DeviceGroup[] | null,
): boolean {
  const { status } = device
  return !!groups && noSettings(device.spec) &&
    groups.every(group => Array.isArray(group.device_ids) &&
      (!group.device_ids.includes(device.id) || noSettings(group.spec))) &&
    status.policy_statuses?.length === 0 && status.check_results_complete === true &&
    !!status.check_results?.length
}
