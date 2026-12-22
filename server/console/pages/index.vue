<template>
  <section>
    <div class="header-row">
      <h1>Managed Fleet</h1>
      <div class="actions">
        <NuxtLink to="/fleet" class="button-link">
          Fleet Ops (Groups, Rollouts &amp; Audit)
        </NuxtLink>
        <NuxtLink to="/windows" class="button-link">
          Windows Fleet
        </NuxtLink>
        <NuxtLink to="/mesh" class="button-link">
          Private Access Mesh
        </NuxtLink>
        <label class="toggle">
          <input v-model="securityOnlyFilter" type="checkbox">
          Unapplied security patches only
        </label>
        <button type="button" :disabled="pending || savingTelemetry" @click="refresh()">
          {{ pending ? 'Refreshing...' : 'Refresh' }}
        </button>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card" :class="{ 'kpi-alert': compliance?.fleet_score_current === true && compliance.fleet_score < 80 }">
        <span class="kpi-label">Fleet Compliance Score</span>
        <strong class="kpi-value">{{ compliance?.fleet_score_current === true ? `${compliance.fleet_score}%` : 'Unavailable' }}</strong>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Registered Devices</span>
        <strong class="kpi-value">{{ totalDevices }}</strong>
      </div>
      <div class="kpi-card" :class="{ 'kpi-alert': (compliance?.counts_by_state.non_compliant ?? 0) > 0 }">
        <span class="kpi-label">Non-Compliant / At Risk</span>
        <strong class="kpi-value">
          {{ compliance?.counts_by_state.non_compliant ?? 0 }} / {{ compliance?.counts_by_state.at_risk ?? 0 }}
        </strong>
      </div>
      <div class="kpi-card" :class="{ 'kpi-alert': devicesNeedingPatches > 0 }">
        <span class="kpi-label">Devices with Known Security Patches</span>
        <strong class="kpi-value">{{ devicesNeedingPatches }}</strong>
        <small v-if="devicesWithUnknownAdvisories">{{ devicesWithUnknownAdvisories }} device(s) have unknown advisory status</small>
      </div>
      <div class="kpi-card" :class="{ 'kpi-alert': totalSecurityAdvisories > 0 }">
        <span class="kpi-label">Known Unapplied Security Advisories</span>
        <strong class="kpi-value">{{ totalSecurityAdvisories }}</strong>
      </div>
    </div>

    <div v-if="compliance && compliance.top_failing_checks.length > 0" class="card" style="margin-bottom: 1rem;">
      <h2>Top Failing Checks</h2>
      <ul>
        <li v-for="item in compliance.top_failing_checks" :key="item.check_id">
          <strong>{{ item.title }}</strong> (<code>{{ item.check_id }}</code>) —
          {{ item.failing_devices }} device(s) ({{ item.severity }})
        </li>
      </ul>
    </div>

    <p v-if="error" class="error">
      Unable to load devices from {{ baseUrl }}: {{ error.message }}
    </p>

    <p v-else-if="filteredDevices.length === 0" class="empty">
      No matching devices found. Create an enrollment code in <NuxtLink to="/fleet">Fleet Operations</NuxtLink>.
    </p>

    <div v-if="!error && canEditTelemetry && (selectedDevices.length || telemetryMessage)" class="card bulk-telemetry" aria-labelledby="bulk-telemetry-title">
      <h2 id="bulk-telemetry-title">Telemetry settings<span v-if="selectedDevices.length"> for {{ selectedDevices.length }} selected device(s)</span></h2>
      <TelemetrySettings v-if="selectedDevices.length"
        bulk
        :store="telemetryStore"
        :store-error="!!telemetryStoreError"
        :can-edit="canEditTelemetry"
        :busy="savingTelemetry"
        submit-label="Apply to selected devices"
        @save="saveBulkTelemetry"
      />
      <p v-if="telemetryMessage" :class="{ error: failedTelemetry.length > 0 }" :role="failedTelemetry.length ? 'alert' : 'status'">{{ telemetryMessage }}</p>
      <ul v-if="failedTelemetry.length"><li v-for="item in failedTelemetry" :key="item.id">{{ item.name }}</li></ul>
    </div>

    <div v-if="!error && filteredDevices.length > 0" class="table-scroll" role="region" aria-label="Managed devices" tabindex="0">
    <table class="device-table">
      <thead>
        <tr>
          <th v-if="canEditTelemetry"><input type="checkbox" :checked="allVisibleSelected" :indeterminate.prop="someVisibleSelected && !allVisibleSelected" :disabled="savingTelemetry" aria-label="Select all visible devices" @change="toggleVisible"></th>
          <th>Hostname</th>
          <th>State</th>
          <th>OS / Platform</th>
          <th>Enrollment</th>
          <th>Packages</th>
          <th>Security Patches</th>
          <th>Last Seen</th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="device in filteredDevices"
          :key="device.id"
          :class="{ 'row-security-alert': device.status.package_summary.security_updates_count > 0 }"
        >
          <td v-if="canEditTelemetry"><input v-model="selectedIds" type="checkbox" :value="device.id" :disabled="savingTelemetry" :aria-label="`Select ${device.hostname}`"></td>
          <td>
            <NuxtLink :to="`/devices/${device.id}`" class="device-link">
              {{ device.hostname }}
            </NuxtLink>
          </td>
          <td>
            <span class="badge" :class="device.status.state === 'compliant' ? 'badge-ok' : 'sev-important'">
              {{ device.status.state ?? (device.status.compliant ? 'compliant' : 'at_risk') }}
            </span>
            <div v-if="device.status.protection_state">
              <small class="muted">Protection: {{ device.status.protection_state }}</small>
            </div>
            <div v-if="device.status.protection_summary?.quarantined_count">
              <small class="muted">{{ device.status.protection_summary.quarantined_count }} in quarantine</small>
            </div>
            <div v-if="highTelemetryUsage(device.id)">
              <NuxtLink
                :to="`/devices/${device.id}#device-health-title`"
                class="badge sev-important warning-link"
                title="Disk or memory use is 85% or higher"
              >
                Warning: disk/memory ≥ 85%
              </NuxtLink>
            </div>
            <div v-if="telemetryWaiting(device)">
              <NuxtLink
                :to="`/devices/${device.id}#device-health-title`"
                class="warning-note"
              >
                Telemetry waiting: {{ waitingMiB(device) }} MiB
              </NuxtLink>
            </div>
          </td>
          <td>
            <div>{{ device.status.os_version }}</div>
            <small class="muted">{{ device.platform }} / {{ device.form_factor }}</small>
          </td>
          <td>{{ device.enrollment }}</td>
          <td>
            <div>{{ device.status.package_summary.installed_count }} installed</div>
            <small class="muted">{{ device.status.package_summary.updates_status === 'available' ? `${device.status.package_summary.updates_available_count} updates available` : 'Update availability unknown' }}</small>
          </td>
          <td>
            <span
              v-if="device.status.package_summary.security_updates_count > 0"
              class="badge"
              :class="`sev-${device.status.package_summary.highest_severity ?? 'unknown'}`"
            >
              {{ device.status.package_summary.security_updates_count }} unapplied
              ({{ device.status.package_summary.highest_severity ?? 'unknown' }})
            </span>
            <span v-else-if="device.status.package_summary.security_advisories_status === 'available'" class="badge badge-ok">No pending advisories reported</span>
            <span v-else class="badge sev-unknown">Advisory status unknown</span>
            <span v-if="device.status.reboot_required" class="badge sev-important">Reboot required</span>
          </td>
          <td>{{ device.status.last_seen }}</td>
        </tr>
      </tbody>
    </table>
    </div>
  </section>
</template>

<script setup lang="ts">
import type { DeviceRecord, TelemetryPolicy, TelemetrySummary } from '~/types/mdm'
const { baseUrl, listDevices, getFleetCompliance, getTelemetryStoreStatus, getTelemetrySummary, updateTelemetryPolicy, session } = useMdmApi()
const securityOnlyFilter = ref(false)
const { data: devices, pending, error, refresh } = await useAsyncData('devices', () => listDevices(false))
const { data: compliance } = await useAsyncData('fleet-compliance', () => getFleetCompliance())
const { data: telemetryStore, error: telemetryStoreError } = await useLazyAsyncData('telemetry-store-status', getTelemetryStoreStatus)
const canEditTelemetry = computed(() => session.value?.user.role === 'owner' || session.value?.user.role === 'admin')
const selectedIds = ref<string[]>([])
const savingTelemetry = ref(false)
const telemetryMessage = ref('')
const failedTelemetry = ref<{ id: string; name: string }[]>([])

const telemetrySummaries = reactive<Record<string, TelemetrySummary | null>>({})
let telemetryRequest = 0
watch(devices, (list) => {
  const request = ++telemetryRequest
  for (const key of Object.keys(telemetrySummaries)) delete telemetrySummaries[key]
  if (!list || import.meta.server) return
  for (const device of list) {
    if (!device.status.telemetry) continue
    void getTelemetrySummary(device.id)
      .then((summary) => { if (request === telemetryRequest) telemetrySummaries[device.id] = summary })
      .catch(() => { if (request === telemetryRequest) telemetrySummaries[device.id] = null })
  }
}, { immediate: true })

function highTelemetryUsage(id: string) {
  const values = telemetrySummaries[id]?.values
  const memory = values?.['system.memory.utilization']?.value
  const disk = values?.['system.filesystem.utilization']?.value
  return (typeof memory === 'number' && memory >= 0.85) || (typeof disk === 'number' && disk >= 0.85)
}
function telemetryWaiting(device: DeviceRecord) {
  return (device.status.telemetry?.spool_bytes ?? 0) > 16 * 1024 * 1024
}
function waitingMiB(device: DeviceRecord) {
  const value = (device.status.telemetry?.spool_bytes ?? 0) / (1024 * 1024)
  return value.toFixed(1).replace(/\.0$/, '')
}

const allDevices = computed(() => devices.value ?? [])
const totalDevices = computed(() => allDevices.value.length)
const devicesNeedingPatches = computed(
  () => allDevices.value.filter(d => d.status.package_summary.security_updates_count > 0).length,
)
const devicesWithUnknownAdvisories = computed(
  () => allDevices.value.filter(d => d.status.package_summary.security_advisories_status !== 'available').length,
)
const totalSecurityAdvisories = computed(
  () => allDevices.value.reduce((sum, d) => sum + d.status.package_summary.security_updates_count, 0),
)
const filteredDevices = computed(() =>
  securityOnlyFilter.value
    ? allDevices.value.filter(d => d.status.package_summary.security_updates_count > 0)
    : allDevices.value,
)
const selectedDevices = computed(() => allDevices.value.filter(device => selectedIds.value.includes(device.id)))
const allVisibleSelected = computed(() => filteredDevices.value.length > 0 && filteredDevices.value.every(device => selectedIds.value.includes(device.id)))
const someVisibleSelected = computed(() => filteredDevices.value.some(device => selectedIds.value.includes(device.id)))

function toggleVisible(event: Event) {
  const selected = (event.target as HTMLInputElement).checked
  const visible = new Set(filteredDevices.value.map(device => device.id))
  selectedIds.value = selected
    ? [...new Set([...selectedIds.value, ...visible])]
    : selectedIds.value.filter(id => !visible.has(id))
}

async function saveBulkTelemetry(policy: TelemetryPolicy | null) {
  const targets = [...selectedDevices.value]
  if (!canEditTelemetry.value || savingTelemetry.value || !targets.length) return
  savingTelemetry.value = true
  telemetryMessage.value = ''
  failedTelemetry.value = []
  const failedIds: string[] = []
  for (const target of targets) {
    try {
      target.spec = await updateTelemetryPolicy(target.id, policy)
    } catch {
      failedIds.push(target.id)
      failedTelemetry.value.push({ id: target.id, name: target.hostname })
    }
  }
  selectedIds.value = failedIds
  const saved = targets.length - failedIds.length
  telemetryMessage.value = failedIds.length
    ? `Saved ${saved} of ${targets.length}. Could not confirm the remaining saves; check those devices before retrying.`
    : `Telemetry settings saved for ${saved} device(s). They receive them at the next sync.`
  savingTelemetry.value = false
}
</script>

<style scoped>
.header-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 1rem;
  gap: 1rem;
}

.actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 1rem;
}

@media (max-width: 700px) {
  .header-row { align-items: flex-start; flex-direction: column; }
}

.toggle {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.9rem;
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 1rem;
  margin-bottom: 1.25rem;
}

.kpi-card {
  background: #ffffff;
  border: 1px solid #e5e7eb;
  border-radius: 6px;
  padding: 1rem;
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
}

.bulk-telemetry {
  background: #fff;
  border: 1px solid #e5e7eb;
  border-radius: 6px;
  padding: 1.5rem;
  margin-bottom: 1rem;
}

.kpi-card.kpi-alert {
  border-color: #dc2626;
  background: #fef2f2;
}

.kpi-label {
  font-size: 0.85rem;
  color: #4b5563;
}

.kpi-value {
  font-size: 1.75rem;
}

.device-table {
  width: 100%;
  border-collapse: collapse;
  background: #ffffff;
  border: 1px solid #e5e7eb;
}

.table-scroll { overflow-x: auto; }

.device-table th,
.device-table td {
  text-align: left;
  padding: 0.75rem 1rem;
  border-bottom: 1px solid #e5e7eb;
  vertical-align: top;
}

.row-security-alert {
  background: #fff7ed;
}

.device-link {
  font-weight: 600;
  color: #1d4ed8;
  text-decoration: none;
}

.muted {
  color: #6b7280;
}

.warning-link {
  text-decoration: none;
  margin-top: 0.35rem;
}

.warning-note {
  display: block;
  margin-top: 0.35rem;
  color: #9a3412;
  font-size: 0.85rem;
}

.badge {
  display: inline-block;
  padding: 0.2rem 0.55rem;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 600;
  text-transform: capitalize;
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

.error {
  color: #b91c1c;
}

.empty {
  color: #4b5563;
}
</style>
