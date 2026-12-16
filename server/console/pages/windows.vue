<script setup lang="ts">
import type { DeviceRecord, GroupMemberPreview } from '~/types/mdm'
import {
  EXCLUSION_NEXT_STEP,
  EXCLUSION_REASON_TEXT,
  checksOnly,
  classifyDeviceHealth,
  deviceFreshness,
  filterWindowsDevices,
  previewErrorMessage,
  windowsSupportWarning,
} from '~/utils/windowsFleet'

const {
  listDevices,
  listGroups,
  getAuthMe,
  previewGroupAssignment,
  previewDeviceAssignment,
} = useMdmApi()

const { data: devices, pending, error, refresh } = await useAsyncData('windows-devices', () => listDevices(false))
const { data: groups, refresh: refreshGroups, error: groupsError } = await useAsyncData('windows-groups', listGroups)
const { data: session, refresh: refreshRole } = await useAsyncData('windows-role', getAuthMe)
const canPreview = computed(() => session.value?.user.role === 'owner' || session.value?.user.role === 'admin')
let clock: ReturnType<typeof setInterval>
onMounted(() => { clock = setInterval(() => { now.value = Date.now() }, 60000) })
onUnmounted(() => clearInterval(clock))

const now = ref(Date.now())
const editionFilter = ref('')
const buildFilter = ref<number | null>(null)

const windowsDevices = computed<DeviceRecord[]>(() =>
  (devices.value ?? []).filter(device => device.platform === 'windows'),
)

const editionOptions = computed(() =>
  [...new Set(windowsDevices.value.map(d => d.status.agent?.edition).filter((e): e is string => !!e))].sort(),
)

const buildOptions = computed(() =>
  [...new Set(windowsDevices.value.map(d => d.status.agent?.build).filter((b): b is number => typeof b === 'number'))]
    .sort((a, b) => b - a),
)

const filteredDevices = computed(() =>
  filterWindowsDevices(windowsDevices.value, { edition: editionFilter.value, build: buildFilter.value }),
)

const rows = computed(() =>
  filteredDevices.value.map(device => {
    const isChecksOnly = checksOnly(device, groupsError.value ? null : groups.value)
    const host = { edition: device.status.agent?.edition, build: device.status.agent?.build }
    return {
      device,
      support: windowsSupportWarning(host, now.value),
      checksOnly: isChecksOnly,
      health: classifyDeviceHealth(device.status, now.value, isChecksOnly),
      freshness: deviceFreshness(device.status, now.value),
    }
  }),
)

const standardEndedCount = computed(() => rows.value.filter(r => r.support.kind === 'standard_support_ended').length)
const ltscCount = computed(() => rows.value.filter(r => r.support.kind === 'ltsc_separate_lifecycle').length)

const devicesById = computed(() => new Map((devices.value ?? []).map(d => [d.id, d])))

const healthLabels: Record<string, string> = {
  healthy: 'Healthy',
  failed: 'Failed',
  non_compliant: 'Non-compliant',
  at_risk: 'At risk',
  stale: 'Stale',
  incomplete: 'Incomplete',
}

const healthClass: Record<string, string> = {
  healthy: 'badge-ok',
  failed: 'sev-critical',
  non_compliant: 'sev-critical',
  at_risk: 'sev-important',
  stale: 'sev-moderate',
  incomplete: 'sev-low',
}

function formatTime(value: string | null): string {
  if (!value) return 'Unknown'
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? 'Unknown' : parsed.toLocaleString()
}

function stateLabel(state: string): string {
  if (state === 'current') return 'Current'
  if (state === 'stale') return 'Stale'
  return 'Unknown'
}

function supportClass(kind: string): string {
  if (kind === 'standard_support_ended' || kind === 'windows_10_other_build') return 'sev-important'
  if (kind === 'ltsc_separate_lifecycle') return 'sev-low'
  if (kind === 'none') return 'badge-ok'
  return 'sev-unknown'
}

function editionLabel(id?: string | null) {
  const labels: Record<string, string> = { Core: 'Home', Professional: 'Pro', EnterpriseS: 'Enterprise LTSC' }
  return id ? labels[id] ?? id : 'Unknown'
}

function age(value: string | null) {
  if (!value) return 'Unknown'
  const minutes = Math.max(0, Math.floor((now.value - Date.parse(value)) / 60000))
  if (minutes < 1) return 'Just now'
  if (minutes < 60) return minutes + ' min ago'
  if (minutes < 1440) return Math.floor(minutes / 60) + ' h ago'
  return Math.floor(minutes / 1440) + ' d ago'
}

const selectedGroupId = ref('')
const preview = ref<{pack: string | null, members: GroupMemberPreview[]} | null>(null)
const groupPending = ref(false)
const groupError = ref('')
let generation = 0
function clearPreview() {
  generation++
  groupPending.value = false
  preview.value = null
  groupError.value = ''
}
watch([editionFilter, buildFilter, selectedGroupId, canPreview], clearPreview, { flush: 'sync' })

async function loadPreview() {
  clearPreview()
  const current = generation
  groupPending.value = true
  try {
    if (selectedGroupId.value) {
      const saved = await previewGroupAssignment(selectedGroupId.value)
      if (current === generation) preview.value = { pack: saved.pack_id, members: saved.members }
      return
    }
    if (!canPreview.value) return
    const targets = filteredDevices.value
    const members: GroupMemberPreview[] = []
    // Limit concurrent requests on small self-hosted servers.
    for (let i = 0; i < targets.length && current === generation; i += 4) {
      const batch = await Promise.all(targets.slice(i, i + 4).map(device =>
        previewDeviceAssignment(device.id, { pack_id: 'windows-baseline', overrides: [] }),
      ))
      for (const entry of batch) members.push({
        device_id: entry.device_id,
        platform: entry.platform,
        compatible_check_count: entry.compatible_checks.length,
        excluded_checks: entry.excluded_checks,
      })
    }
    if (current === generation) preview.value = { pack: 'windows-baseline', members }
  } catch (err) {
    if (current === generation) groupError.value = previewErrorMessage(statusOf(err))
  } finally {
    if (current === generation) groupPending.value = false
  }
}

const groupWindowsMembers = computed(() =>
  (preview.value?.members ?? [])
    .filter(member => member.platform === 'windows')
    .map(member => ({
      member,
      device: devicesById.value.get(member.device_id),
      included: member.compatible_check_count > 0,
      reasons: [...new Set(member.excluded_checks.map(item => item.reason))].map(reason => ({
        reason,
        checks: member.excluded_checks.filter(item => item.reason === reason).map(item => item.check_id),
      })),
    })),
)

function statusOf(err: unknown): number {
  if (typeof err === 'object' && err !== null) {
    const candidate = (err as { statusCode?: unknown; status?: unknown }).statusCode
      ?? (err as { status?: unknown }).status
    if (typeof candidate === 'number') return candidate
  }
  return 500
}

async function onRefresh() {
  now.value = Date.now()
  clearPreview()
  await Promise.all([refresh(), refreshGroups(), refreshRole()])
}
</script>

<template>
  <section>
    <div class="header-row">
      <h1>Windows Fleet</h1>
      <div class="actions">
        <NuxtLink to="/" class="button-link">Back to Fleet</NuxtLink>
        <button type="button" :disabled="pending" @click="onRefresh">
          {{ pending ? 'Refreshing...' : 'Refresh' }}
        </button>
      </div>
    </div>

    <p v-if="error" class="error" role="alert">Unable to load devices: {{ error.message }}</p>

    <div v-if="standardEndedCount > 0" class="notice notice-warning" role="status">
      <strong>{{ standardEndedCount }} Windows 10 22H2 {{ standardEndedCount === 1 ? 'computer is' : 'computers are' }} past standard support.</strong>
      Standard support ended on 14 October 2025. ESU coverage is unknown until an administrator verifies it.
    </div>
    <div v-if="ltscCount > 0" class="notice" role="status">
      <strong>{{ ltscCount }} LTSC {{ ltscCount === 1 ? 'computer' : 'computers' }}.</strong>
      LTSC editions follow their own lifecycle dates. Check those dates separately.
    </div>

    <div class="card">
      <h2>Filter by edition and build</h2>
      <div class="filter-row">
        <label>
          Edition
          <select v-model="editionFilter" aria-label="Filter by Windows edition">
            <option value="">All editions</option>
            <option v-for="edition in editionOptions" :key="edition" :value="edition">{{ editionLabel(edition) }}</option>
          </select>
        </label>
        <label>
          Build
          <select v-model="buildFilter" aria-label="Filter by Windows build">
            <option :value="null">All builds</option>
            <option v-for="build in buildOptions" :key="build" :value="build">{{ build }}</option>
          </select>
        </label>
      </div>
      <p class="muted">{{ filteredDevices.length }} of {{ windowsDevices.length }} Windows devices shown.</p>
      <h2>Windows baseline</h2>
      <p class="muted">Check firewall, Defender, disk protection and pending restarts. This preview saves nothing.</p>
      <div class="filter-row">
        <label>
          Preview scope
          <select v-model="selectedGroupId" aria-label="Preview scope">
            <option value="">Windows baseline · filtered computers</option>
            <option v-for="g in groups || []" :key="g.group_id" :value="g.group_id">Saved group · {{ g.name }}</option>
          </select>
        </label>
        <button type="button" class="primary" :disabled="pending || groupPending || (!selectedGroupId && (!canPreview || !rows.length))" @click="loadPreview">
          {{ selectedGroupId ? 'Preview saved pack' : 'Preview baseline' }}
        </button>
      </div>
      <p v-if="groupsError" class="error" role="alert">Could not load saved groups. Refresh to try again.</p>
      <p v-if="selectedGroupId" class="muted">Shows the saved pack for all Windows members of this group. Edition and build filters do not apply.</p>
      <p v-else-if="!canPreview" class="muted">An owner or administrator can preview the baseline. Viewers can review saved groups.</p>
      <p v-if="groupPending" role="status">Loading preview…</p>
      <p v-else-if="groupError" class="error" role="alert">{{ groupError }}</p>
      <template v-else-if="preview">
        <p v-if="!preview.pack">This group has no saved pack.</p>
        <p v-else>
          Pack: <code>{{ preview.pack || 'none' }}</code>.
          {{ groupWindowsMembers.filter(m => m.included).length }} included,
          {{ groupWindowsMembers.filter(m => !m.included).length }} excluded.
        </p>
        <div v-if="preview.pack" class="table-wrap">
          <table class="fleet-table">
            <thead>
              <tr>
                <th>Computer</th>
                <th>Edition / build</th>
                <th>Result</th>
                <th>Reasons and next steps</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in groupWindowsMembers" :key="row.member.device_id">
                <td data-label="Computer">
                  <NuxtLink v-if="row.device" :to="`/devices/${row.device.id}#assignment`">{{ row.device.hostname }}</NuxtLink>
                  <span v-else>{{ row.member.device_id }}</span>
                </td>
                <td data-label="Edition / build">
                  {{ editionLabel(row.device?.status.agent?.edition) }} / {{ row.device?.status.agent?.build ?? 'unknown' }}
                </td>
                <td data-label="Result">
                  <span class="badge" :class="row.included ? 'badge-ok' : 'sev-important'">
                    {{ row.included ? `Included (${row.member.compatible_check_count})` : 'Excluded' }}
                  </span>
                </td>
                <td data-label="Reasons and next steps">
                  <ul v-if="row.member.excluded_checks.length" class="reason-list">
                    <li v-for="ex in row.reasons" :key="ex.reason">
                      <code>{{ ex.checks.join(', ') }}</code><br>{{ EXCLUSION_REASON_TEXT[ex.reason] ?? 'Reason not known to this console.' }}
                      <span class="muted">{{ EXCLUSION_NEXT_STEP[ex.reason] ?? 'Check the server log.' }}</span>
                    </li>
                  </ul>
                  <span v-else class="muted">No exclusions.</span>
                </td>
              </tr>
              <tr v-if="groupWindowsMembers.length === 0">
                <td colspan="4" class="muted">No Windows computers are in this group.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </div>

    <FirewallApproval v-if="canPreview && !pending && !error" :devices="windowsDevices" :now="now" />

    <div class="card table-card">
      <h2>Computer status</h2>
      <p class="muted">
        <strong>Last full sync</strong> is measured by the server. Queued offline reports do not change it.
        Policy check and evidence age come from the server data. Unknown times include missing values and clocks over five minutes ahead.
      </p>
      <p v-if="pending">Loading computers…</p>
      <p v-else-if="rows.length === 0" class="empty">No Windows computers match these filters.</p>
      <div v-else class="table-wrap">
        <table class="fleet-table">
          <thead>
            <tr>
              <th>Computer</th>
              <th>Edition / build and support</th>
              <th>Last full sync</th>
              <th>Policy check</th>
              <th>Evidence age</th>
              <th>Health and next step</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in rows" :key="row.device.id">
              <td data-label="Computer">
                <NuxtLink :to="`/devices/${row.device.id}`" class="device-link">{{ row.device.hostname }}</NuxtLink>
              </td>
              <td data-label="Edition / build and support">
                <div>{{ editionLabel(row.device.status.agent?.edition) }} / {{ row.device.status.agent?.build ?? 'unknown' }}</div>
                <span v-if="row.support.kind !== 'none'" class="badge" :class="supportClass(row.support.kind)">
                  {{ row.support.kind.replace(/_/g, ' ') }}
                </span>
                <small v-if="row.support.message && !['standard_support_ended', 'ltsc_separate_lifecycle'].includes(row.support.kind)" class="muted support-note">{{ row.support.message }}</small>
              </td>
              <td data-label="Last full sync">
                <span class="badge" :class="row.freshness.lastFullSync.state === 'current' ? 'badge-ok' : 'sev-moderate'">
                  {{ stateLabel(row.freshness.lastFullSync.state) }}
                </span>
                <div class="muted">{{ formatTime(row.freshness.lastFullSync.at) }}</div>
              </td>
              <td data-label="Policy check">
                <span v-if="row.checksOnly">Checks only</span>
                <template v-else>
                  <span class="badge" :class="row.freshness.policyCheck.state === 'current' ? 'badge-ok' : 'sev-moderate'">
                    {{ stateLabel(row.freshness.policyCheck.state) }}
                  </span>
                  <div class="muted">{{ formatTime(row.freshness.policyCheck.at) }}</div>
                </template>
              </td>
              <td data-label="Evidence age">
                <span class="badge" :class="row.freshness.evidence.state === 'current' ? 'badge-ok' : 'sev-moderate'">
                  {{ row.freshness.evidence.state === 'unknown' ? 'Unknown' : age(row.freshness.evidence.at) }}
                </span>
                <div class="muted">
                  {{ row.freshness.evidence.source === 'agent_observation' ? 'Agent observation' : 'Check evaluation' }}:
                  {{ formatTime(row.freshness.evidence.at) }}
                </div>
              </td>
              <td data-label="Health and next step">
                <span class="badge" :class="healthClass[row.health.kind] ?? 'sev-unknown'">
                  {{ healthLabels[row.health.kind] ?? 'Unknown' }}
                </span>
                <div class="muted">{{ row.health.nextStep }}</div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<style scoped>
* { box-sizing: border-box; }
h1 { font-size: 1.75rem; margin: 0; }
h2 { font-size: 1.12rem; margin: 0 0 .8rem; }
p { line-height: 1.45; margin: .65rem 0; }
h2:not(:first-child) { margin-top: 1rem; padding-top: 1rem; border-top: 1px solid #e5e7eb; }
a { color: #1e4f99; }
button, .filter-row select {
  min-height: 2.4rem;
  background: white;
  color: #1f2937;
  font: inherit;
  border: 1px solid #b8c4d3;
  border-radius: .35rem;
  padding: .45rem .9rem;
}
button { cursor: pointer; font-weight: 600; }
button.primary { background: #1d4ed8; border-color: #1d4ed8; color: white; }
button:disabled { opacity: .55; cursor: default; }
.filter-row { align-items: end; }
.fleet-table { font-size: .89rem; }
.fleet-table td { overflow-wrap: break-word; }
@media (min-width: 721px) {
  .fleet-table td:first-child { min-width: 8rem; max-width: 12rem; overflow-wrap: anywhere; }
  .fleet-table td:nth-child(2) { min-width: 10rem; }
  .fleet-table td:nth-child(3) { min-width: 8rem; }
  .fleet-table td:nth-child(4), .fleet-table td:nth-child(5) { min-width: 8rem; }
}
.fleet-table th { background: #f3f6fa; }
.fleet-table .muted { margin-top: .35rem; line-height: 1.45; }

.header-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  margin-bottom: 1rem;
}

.actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.75rem;
}

.card {
  background: #ffffff;
  border: 1px solid #e5e7eb;
  border-radius: 6px;
  padding: 1.25rem;
  margin-bottom: 1.25rem;
}

.table-card {
  overflow-x: auto;
}

.notice {
  background: #eff6ff;
  border: 1px solid #bfdbfe;
  border-radius: 6px;
  padding: 0.75rem 1rem;
  margin-bottom: 1rem;
}

.notice-warning {
  background: #fff7ed;
  border-color: #fdba74;
}

.filter-row {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 0.75rem;
  margin-bottom: 0.75rem;
}

.filter-row label {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  min-width: 0;
  max-width: 100%;
}

.filter-row select {
  max-width: 100%;
  padding: 0.4rem 0.6rem;
  border: 1px solid #d1d5db;
  border-radius: 4px;
}

.table-wrap {
  width: 100%;
  overflow-x: auto;
}

.fleet-table {
  width: 100%;
  border-collapse: collapse;
  background: #ffffff;
}

.fleet-table th,
.fleet-table td {
  text-align: left;
  padding: 0.6rem 0.75rem;
  border-bottom: 1px solid #e5e7eb;
  vertical-align: top;
}

.device-link {
  font-weight: 600;
  color: #1d4ed8;
  text-decoration: none;
}

.reason-list {
  margin: 0;
  padding-left: 1.1rem;
}

.support-note {
  display: block;
  margin-top: 0.35rem;
  max-width: 42ch;
}

.muted {
  color: #475569;
}

.empty {
  color: #4b5563;
}

.error {
  color: #b91c1c;
}

.badge {
  display: inline-block;
  padding: 0.2rem 0.55rem;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 600;
  overflow-wrap: normal;
}

.badge-ok {
  background: #dcfce7;
  color: #166534;
}

.sev-critical {
  background: #fee2e2;
  color: #991b1b;
}

.sev-important {
  background: #ffedd5;
  color: #9a3412;
}

.sev-moderate {
  background: #fef3c7;
  color: #92400e;
}

.sev-low,
.sev-unknown {
  background: #dbeafe;
  color: #1e40af;
}

/* Narrow screens: each row becomes a stacked block with its labels. */
@media (max-width: 720px) {
  .fleet-table thead {
    display: none;
  }

  .fleet-table,
  .fleet-table tbody,
  .fleet-table tr,
  .fleet-table td {
    display: block;
    width: 100%;
  }

  .fleet-table tr {
    border: 1px solid #e5e7eb;
    border-radius: 6px;
    margin-bottom: 0.75rem;
    padding: 0.5rem 0;
    background: #ffffff;
  }

  .fleet-table td {
    border-bottom: none;
    padding: 0.35rem 0.75rem;
    overflow-wrap: anywhere;
  }

  .fleet-table td::before {
    content: attr(data-label);
    display: block;
    font-size: 0.75rem;
    font-weight: 600;
    color: #4b5563;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .filter-row {
    flex-direction: column;
    align-items: stretch;
  }
}
</style>
