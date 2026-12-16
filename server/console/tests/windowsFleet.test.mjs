import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  EXCLUSION_REASON_TEXT,
  checksOnly,
  classifyDeviceHealth,
  deviceFreshness,
  filterWindowsDevices,
  previewErrorMessage,
  windowsSupportWarning,
} from '../utils/windowsFleet.ts'

const NOW = Date.parse('2026-12-16T12:00:00Z')
const HOUR = 3_600_000

test('Windows 10 22H2 shows the standard support end date and unknown ESU coverage', () => {
  const warning = windowsSupportWarning({ edition: 'Professional', build: 19045 }, NOW)
  assert.equal(warning.kind, 'standard_support_ended')
  assert.match(warning.message, /14 October 2025/)
  assert.match(warning.message, /ESU coverage is unknown/)
  assert.doesNotMatch(warning.message, /ESU (is|are) (active|covered|enrolled)/)
})

test('Windows 10 builds other than 22H2 are called out as unverified support', () => {
  const warning = windowsSupportWarning({ edition: 'Professional', build: 19044 }, NOW)
  assert.equal(warning.kind, 'windows_10_other_build')
  assert.match(warning.message, /22H2/)
})

test('LTSC editions are handled apart from the standard Windows 10 end date', () => {
  const warning = windowsSupportWarning({ edition: 'EnterpriseS', build: 19044 }, NOW)
  assert.equal(warning.kind, 'ltsc_separate_lifecycle')
  assert.doesNotMatch(warning.message, /14 October 2025/)
  assert.match(warning.message, /lifecycle date for this LTSC release/)
})

test('Windows 11 has no Windows 10 support warning and an unknown build has no date claim', () => {
  assert.equal(windowsSupportWarning({ edition: 'Professional', build: 26100 }, NOW).kind, 'none')
  const unknown = windowsSupportWarning({ edition: undefined, build: undefined }, NOW)
  assert.equal(unknown.kind, 'unknown')
})

test('a missing last full sync is shown as unknown, not as a fresh contact', () => {
  const freshness = deviceFreshness(
    { last_contact: null, policy_statuses: [], check_results: [], agent: null },
    NOW,
  )
  assert.equal(freshness.lastFullSync.state, 'unknown')
  assert.equal(freshness.lastFullSync.label, 'Unknown')
})

test('last full sync turns stale after 24 hours and is recent within that window', () => {
  const recent = deviceFreshness({ last_contact: new Date(NOW - 2 * HOUR).toISOString() }, NOW)
  assert.equal(recent.lastFullSync.state, 'current')
  const old = deviceFreshness({ last_contact: new Date(NOW - 25 * HOUR).toISOString() }, NOW)
  assert.equal(old.lastFullSync.state, 'stale')
})

test('policy check time comes from the newest policy status evaluation', () => {
  const freshness = deviceFreshness(
    {
      last_contact: new Date(NOW - HOUR).toISOString(),
      policy_statuses: [
        { domain: 'firewall', key: 'a', state: 'converged', drifted: false, evaluated_at: new Date(NOW - 5 * HOUR).toISOString() },
        { domain: 'defender', key: 'b', state: 'converged', drifted: false, evaluated_at: new Date(NOW - 2 * HOUR).toISOString() },
      ],
    },
    NOW,
  )
  assert.equal(freshness.policyCheck.state, 'current')
  assert.equal(freshness.policyCheck.at, new Date(NOW - 2 * HOUR).toISOString())
})

test('no policy status gives an unknown policy check', () => {
  assert.equal(deviceFreshness({ policy_statuses: [] }, NOW).policyCheck.state, 'unknown')
})

test('offline replay does not change the last full sync label', () => {
  const syncedAt = new Date(NOW - 30 * HOUR).toISOString()
  const replayed = deviceFreshness(
    {
      last_contact: syncedAt,
      policy_statuses: [
        { domain: 'defender', key: 'b', state: 'converged', drifted: false, evaluated_at: new Date(NOW - HOUR).toISOString() },
      ],
    },
    NOW,
  )
  assert.equal(replayed.lastFullSync.at, syncedAt)
  assert.equal(replayed.lastFullSync.state, 'stale')
})

test('evidence age uses the oldest check evaluation and falls back to the agent observation time', () => {
  const withChecks = deviceFreshness(
    {
      check_results: [
        { check_id: 'windows.firewall.enabled', status: 'pass', evaluated_at: new Date(NOW - 3 * HOUR).toISOString() },
        { check_id: 'windows.defender.realtime', status: 'pass', evaluated_at: new Date(NOW - 30 * HOUR).toISOString() },
      ],
    },
    NOW,
  )
  assert.equal(withChecks.evidence.state, 'stale')
  assert.equal(withChecks.evidence.at, new Date(NOW - 30 * HOUR).toISOString())

  const fallback = deviceFreshness(
    { check_results: [], agent: { observed_at: new Date(NOW - HOUR).toISOString() } },
    NOW,
  )
  assert.equal(fallback.evidence.source, 'agent_observation')
  assert.equal(fallback.evidence.state, 'current')
})

test('any failed or errored check classifies the device as failed', () => {
  const health = classifyDeviceHealth(
    {
      last_contact: new Date(NOW - HOUR).toISOString(),
      check_results_complete: false,
      check_results: [
        { check_id: 'windows.firewall.enabled', status: 'fail', evaluated_at: new Date(NOW - HOUR).toISOString() },
      ],
    },
    NOW,
  )
  assert.equal(health.kind, 'failed')
  assert.match(health.nextStep, /firewall/i)
})

test('missing check results or incomplete evaluation classify the device as incomplete', () => {
  const none = classifyDeviceHealth({ last_contact: new Date(NOW - HOUR).toISOString(), check_results: [] }, NOW)
  assert.equal(none.kind, 'incomplete')
  const partial = classifyDeviceHealth(
    {
      last_contact: new Date(NOW - HOUR).toISOString(),
      check_results_complete: false,
      check_results: [{ check_id: 'windows.disk.protected', status: 'pass', evaluated_at: new Date(NOW - HOUR).toISOString() }],
    },
    NOW,
  )
  assert.equal(partial.kind, 'incomplete')
})

test('an old sync classifies the device as stale with a sync next step', () => {
  const health = classifyDeviceHealth(
    {
      last_contact: new Date(NOW - 48 * HOUR).toISOString(),
      check_results_complete: true,
      check_results: [{ check_id: 'windows.disk.protected', status: 'pass', evaluated_at: new Date(NOW - HOUR).toISOString() }],
    },
    NOW,
  )
  assert.equal(health.kind, 'stale')
  assert.match(health.nextStep, /full sync/i)
})

const current = () => new Date(NOW - HOUR).toISOString()
const healthyStatus = () => ({
  last_contact: current(),
  state: 'compliant',
  compliant: true,
  check_results_complete: true,
  policy_statuses: [{ domain: 'windows', key: 'baseline', state: 'converged', drifted: false, evaluated_at: current() }],
  check_results: [{ check_id: 'windows.disk.protected', status: 'pass', evaluated_at: current() }],
})

test('a device with complete, current, compliant evidence is healthy', () => {
  assert.equal(classifyDeviceHealth(healthyStatus(), NOW).kind, 'healthy')
})

test('a missing last full sync timestamp is never healthy', () => {
  const status = healthyStatus()
  delete status.last_contact
  assert.notEqual(classifyDeviceHealth(status, NOW).kind, 'healthy')
  assert.equal(classifyDeviceHealth(status, NOW).kind, 'incomplete')
})

test('all checks not applicable is never healthy', () => {
  const status = healthyStatus()
  status.check_results = [
    { check_id: 'windows.disk.protected', status: 'not_applicable', evaluated_at: current() },
    { check_id: 'windows.firewall.enabled', status: 'not_applicable', evaluated_at: current() },
  ]
  assert.equal(classifyDeviceHealth(status, NOW).kind, 'incomplete')
})

test('a missing check_results_complete flag is never healthy', () => {
  const status = healthyStatus()
  delete status.check_results_complete
  assert.notEqual(classifyDeviceHealth(status, NOW).kind, 'healthy')
  const nullFlag = { ...healthyStatus(), check_results_complete: null }
  assert.notEqual(classifyDeviceHealth(nullFlag, NOW).kind, 'healthy')
})

test('a non-compliant status is never healthy even without a failing check', () => {
  const byState = { ...healthyStatus(), state: 'non_compliant' }
  assert.equal(classifyDeviceHealth(byState, NOW).kind, 'non_compliant')
  const byFlag = { ...healthyStatus(), compliant: false }
  assert.equal(classifyDeviceHealth(byFlag, NOW).kind, 'non_compliant')
})

test('an at-risk server state is never healthy', () => {
  assert.equal(classifyDeviceHealth({ ...healthyStatus(), state: 'at_risk', compliant: false }, NOW).kind, 'at_risk')
})

test('a stale server state is stale even when the timestamps look current', () => {
  assert.equal(classifyDeviceHealth({ ...healthyStatus(), state: 'stale', compliant: false }, NOW).kind, 'stale')
})

test('a future timestamp on any field is never healthy', () => {
  const future = new Date(NOW + 2 * HOUR).toISOString()
  const syncFuture = { ...healthyStatus(), last_contact: future }
  assert.notEqual(classifyDeviceHealth(syncFuture, NOW).kind, 'healthy')
  const policyFuture = healthyStatus()
  policyFuture.policy_statuses[0].evaluated_at = future
  assert.notEqual(classifyDeviceHealth(policyFuture, NOW).kind, 'healthy')
  const evidenceFuture = healthyStatus()
  evidenceFuture.check_results[0].evaluated_at = future
  assert.notEqual(classifyDeviceHealth(evidenceFuture, NOW).kind, 'healthy')
})

test('a device without any policy status is never healthy', () => {
  const status = healthyStatus()
  status.policy_statuses = []
  assert.notEqual(classifyDeviceHealth(status, NOW).kind, 'healthy')
})

test('a device with only unknown check results is never healthy', () => {
  const status = healthyStatus()
  status.check_results = [{ check_id: 'windows.disk.protected', status: 'unknown', evaluated_at: current() }]
  assert.notEqual(classifyDeviceHealth(status, NOW).kind, 'healthy')
})

test('filters Windows devices by edition and build and keeps unknown identities out of a filtered view', () => {
  const devices = [
    { id: '1', platform: 'windows', status: { agent: { edition: 'Professional', build: 26100 } } },
    { id: '2', platform: 'windows', status: { agent: { edition: 'Professional', build: 19045 } } },
    { id: '3', platform: 'windows', status: { agent: undefined } },
    { id: '4', platform: 'fedora', status: { agent: { edition: 'Professional', build: 26100 } } },
  ]
  assert.deepEqual(
    filterWindowsDevices(devices, { edition: 'Professional', build: 19045 }).map(d => d.id),
    ['2'],
  )
  assert.deepEqual(
    filterWindowsDevices(devices, { edition: '', build: null }).map(d => d.id),
    ['1', '2', '3'],
  )
})

test('every server exclusion reason has a fixed explanation', () => {
  const reasons = [
    'platform_mismatch',
    'linux_only_control',
    'unknown_check',
    'capability_missing',
    'unknown_build_identity',
    'unqualified_edition',
    'unqualified_build',
    'enforcement_unsupported',
  ]
  for (const reason of reasons) {
    assert.ok(EXCLUSION_REASON_TEXT[reason], `missing text for ${reason}`)
  }
})

test('preview errors explain missing permission and a lost session', () => {
  assert.match(previewErrorMessage(403), /permission/i)
  assert.match(previewErrorMessage(401), /sign in/i)
  assert.match(previewErrorMessage(500), /could not/i)
})

test('checks only requires no device or inherited settings and complete results', () => {
  const status = { ...healthyStatus(), policy_statuses: [] }
  const spec = { target_os_version: null, policies: {}, packages: [] }
  const device = { id: 'pc', status, spec }
  const group = { device_ids: ['pc'], spec: { ...spec, policies: { firewall: 'on' } } }
  const health = groups => classifyDeviceHealth(status, NOW, checksOnly(device, groups)).kind
  assert.equal(health([]), 'healthy')
  assert.equal(health([{ ...group, spec }]), 'healthy')
  assert.equal(health([{ ...group, device_ids: ['other'] }]), 'healthy')
  assert.equal(health([group]), 'incomplete')
  assert.equal(health(null), 'incomplete')
  assert.equal(health([{}]), 'incomplete')
  assert.equal(checksOnly({ ...device, spec: group.spec }, []), false)
  assert.equal(checksOnly({ ...device, spec: { ...spec, protection: { report_events: true } } }, []), false)
  assert.equal(checksOnly({ ...device, status: { ...status, check_results_complete: false } }, []), false)
})
