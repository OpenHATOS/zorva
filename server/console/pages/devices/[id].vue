<template>
  <section>
    <p><NuxtLink to="/">&larr; Back to Fleet</NuxtLink></p>

    <p v-if="pending">Loading device...</p>
    <p v-else-if="error" class="error">Failed to load device: {{ error.message }}</p>

    <div v-else-if="device" class="stack">
      <div class="card">
        <div class="title-row">
          <h1>{{ device.hostname }}</h1>
          <span
            v-if="deviceChecks"
            class="badge"
            :class="deviceChecks.state === 'compliant' ? 'badge-ok' : 'sev-important'"
          >
            {{ deviceChecks.state }} ({{ deviceChecks.score }}%)
          </span>
          <span
            v-if="device.status.package_summary.security_updates_count > 0"
            class="badge"
            :class="`sev-${device.status.package_summary.highest_severity ?? 'unknown'}`"
          >
            {{ device.status.package_summary.security_updates_count }} Unapplied Security Patch(es)
          </span>
          <span v-else-if="device.status.package_summary.security_advisories_status === 'available'" class="badge badge-ok">No pending advisories reported</span>
          <span v-else class="badge sev-unknown">Advisory status unknown</span>
        </div>

        <dl>
          <dt>Device ID</dt>
          <dd><code>{{ device.id }}</code></dd>
          <dt>OS Version</dt>
          <dd>{{ device.status.os_version }}</dd>
          <dt>Platform</dt>
          <dd>{{ device.platform }} / {{ device.form_factor }}</dd>
          <dt>Enrollment</dt>
          <dd>{{ device.enrollment }}</dd>
          <dt>Packages</dt>
          <dd>
            <template v-if="packages?.inventory_reported === true">
              {{ device.status.package_summary.installed_count }} installed,
              {{ device.status.package_summary.updates_status === 'available' ? `${device.status.package_summary.updates_available_count} updates available` : 'update availability unknown' }}
            </template>
            <template v-else>Inventory not reported or availability unknown</template>
          </dd>
          <dt>Endpoint protection</dt>
          <dd>{{ device.status.protection_state ? protectionLabels[device.status.protection_state] : 'Not reported' }}</dd>
          <dt>Private mesh</dt>
          <dd>{{ device.status.mesh_state ? meshLabels[device.status.mesh_state] : 'Not reported' }}</dd>
          <dt>Last Seen</dt>
          <dd>{{ device.status.last_seen }}</dd>
        </dl>
      </div>

      <DeviceHealth :device-id="device.id" />

      <DeviceLogs v-if="canSearchLogs" :device-id="device.id" />

      <div class="card" aria-labelledby="telemetry-settings-title">
        <h2 id="telemetry-settings-title">Telemetry settings</h2>
        <TelemetrySettings
          :policy="device.spec.telemetry ?? null"
          :store="telemetryStore"
          :store-error="!!telemetryStoreError"
          :can-edit="canEditTelemetry"
          :busy="savingTelemetry"
          @save="saveTelemetry"
        />
        <p v-if="telemetryMessage" :class="{ error: telemetryFailed }" :role="telemetryFailed ? 'alert' : 'status'">{{ telemetryMessage }}</p>
      </div>

      <div class="card" aria-labelledby="deep-scan-policy-title">
        <h2 id="deep-scan-policy-title">Deep scan</h2>
        <DeepScanPolicy :device-id="device.id" :policy="device.spec.deep_scan ?? null" :can-edit="canEditTelemetry" @saved="spec => { if (device) device.spec = spec }" />
      </div>

      <div class="card" aria-labelledby="protection-events-title">
        <div class="title-row">
          <h2 id="protection-events-title">Protection events</h2>
          <button type="button" :disabled="protectionPending" @click="refreshProtectionEvents()">
            Refresh events
          </button>
        </div>
        <dl v-if="device.status.protection_summary">
          <dt>Files in quarantine</dt>
          <dd>{{ device.status.protection_summary.quarantined_count }}</dd>
          <dt>Signed threat feed</dt>
          <dd v-if="device.status.protection_summary.signed_feed_version !== undefined">
            Version {{ device.status.protection_summary.signed_feed_version }}
          </dd>
          <dd v-else>No signed feed loaded</dd>
        </dl>
        <p v-if="protectionPending" role="status">Loading protection events…</p>
        <p v-else-if="protectionError" class="error" role="alert">
          Could not load protection events. Refresh to try again.
        </p>
        <p v-else-if="!protectionEvents?.length">No protection events reported.</p>
        <ul v-else class="protection-events">
          <li v-for="event in protectionEvents" :key="event.id">
            <strong>{{ event.summary }}</strong>
            <div class="event-metadata">
              <span>{{ event.severity }}</span>
              <span>{{ event.kind.replaceAll('_', ' ') }}</span>
              <time :datetime="event.occurred_at">{{ new Date(event.occurred_at).toLocaleString() }}</time>
            </div>
            <code v-if="event.target">{{ event.target }}</code>
            <div v-if="event.file_sha256">File SHA-256: <code>{{ event.file_sha256 }}</code></div>
            <div v-if="event.network_src_ip">DNS source IP: <code>{{ event.network_src_ip }}</code></div>
          </li>
        </ul>
      </div>

      <div v-if="packs && packs.length > 0" class="card table-card" id="assignment" role="region" aria-label="Check pack assignment" tabindex="0">
        <h2>Check Pack Assignment</h2>
        <div class="pack-controls">
          <label>
            Selected Pack
            <select v-model="selectedPackId" :disabled="!assignmentReady" @change="onPackChange">
              <option v-for="p in packs" :key="p.id" :value="p.id">
                {{ p.name }} (v{{ p.version }}){{ p.builtin ? ' [Built-in]' : ' [Custom]' }}
              </option>
            </select>
          </label>
          <label>
            Maintenance Window (UTC)
            <input v-model="maintenanceWindow" type="text" placeholder="02:00-04:00" :disabled="!assignmentReady">
          </label>
        </div>

        <table v-if="selectedPack" class="data-table assignment-table" style="margin-top: 0.75rem;">
          <thead>
            <tr>
              <th>Check</th>
              <th>Pack Default</th>
              <th>Override Mode</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="entry in selectedPack.entries" :key="entry.check_id">
              <td><code>{{ entry.check_id }}</code></td>
              <td>{{ entry.mode }}</td>
              <td>
                <select v-model="modeOverrides[entry.check_id]" :disabled="!assignmentReady" :aria-label="`Override mode for ${entry.check_id}`">
                  <option :value="undefined">default</option>
                  <option value="off">off</option>
                  <option value="report">report</option>
                  <option value="enforce">enforce</option>
                </select>
              </td>
            </tr>
          </tbody>
        </table>

        <div v-if="pendingDiff.length > 0" style="margin-top: 0.75rem;">
          <strong>What changes:</strong>
          <ul>
            <li v-for="line in pendingDiff" :key="line">{{ line }}</li>
          </ul>
        </div>

        <p v-if="assignmentError" class="error" role="alert">Could not load the current assignment. Reload before saving.</p>
        <p v-else-if="assignmentReady && !selectedPack" class="error" role="alert">The assigned pack is unavailable. Select an available pack before saving.</p>
        <p v-if="assignMessage" style="margin-top: 0.5rem;">{{ assignMessage }}</p>
        <button type="button" :disabled="savingAssignment || !assignmentReady || !selectedPack" style="margin-top: 0.75rem;" @click="saveAssignment">
          {{ savingAssignment ? 'Saving...' : 'Save Pack Assignment' }}
        </button>
      </div>

      <div class="card table-card" role="region" aria-labelledby="security-checks-title" tabindex="0">
        <h2 id="security-checks-title">Security checks</h2>
        <p v-if="device.status.check_results_complete === false" role="status">
          The device has not reported a complete evaluation of its current policy. Any results shown are from an earlier evaluation.
        </p>
        <p v-if="checksPending" role="status">Loading security checks…</p>
        <p v-else-if="checksError" class="error" role="alert">
          Could not load security checks. Reload the page to try again.
        </p>
        <p v-else-if="!deviceChecks?.results.length">No security checks reported.</p>
        <table v-else class="data-table">
          <thead>
            <tr>
              <th>Check</th>
              <th>Status</th>
              <th>Summary</th>
              <th>How to Fix</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="chk in deviceChecks.results" :key="chk.check_id">
              <td>
                <strong>{{ checkTitle(chk.check_id) }}</strong>
                <div><small><code>{{ chk.check_id }}</code></small></div>
              </td>
              <td>{{ chk.status }} ({{ chk.mode }})</td>
              <td>{{ chk.summary }}</td>
              <td>{{ chk.remediation_hint || checkFix(chk.check_id) }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div
        v-if="packages && packages.security_advisories.length > 0"
        class="card security-card"
      >
        <h2>Unapplied Security Patches ({{ packages.security_advisories.length }})</h2>
        <table class="data-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Advisory ID</th>
              <th>Title</th>
              <th>CVEs</th>
              <th>Affected Packages</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="adv in packages.security_advisories" :key="adv.id">
              <td>
                <span class="badge" :class="`sev-${adv.severity}`">{{ adv.severity }}</span>
              </td>
              <td><code>{{ adv.id }}</code></td>
              <td>{{ adv.title }}</td>
              <td>{{ adv.cves.length ? adv.cves.join(', ') : '—' }}</td>
              <td><code>{{ adv.packages.join(', ') }}</code></td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="packages && packages.inventory_reported !== true" class="card">
        <h2>DNF / RPM Packages</h2>
        <p>Package inventory was not reported or its availability is unknown.</p>
      </div>
      <div v-if="packages && packages.inventory_reported === true" class="card">
        <div class="title-row">
          <h2>DNF / RPM Packages</h2>
          <div class="filter-bar">
            <input
              v-model="searchQuery"
              type="search"
              placeholder="Filter packages or CVEs..."
              class="search-input"
            >
            <select v-model="viewMode" class="mode-select">
              <option value="updates">Available Updates ({{ packages.updates.length }})</option>
              <option value="security">Security Updates Only</option>
              <option value="installed">All Installed ({{ packages.installed.length }})</option>
            </select>
          </div>
        </div>

        <table v-if="viewMode !== 'installed'" class="data-table">
          <thead>
            <tr>
              <th>Package</th>
              <th>Installed Version</th>
              <th>Available Version</th>
              <th>Repository</th>
              <th>Security Advisory</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="upd in filteredUpdates"
              :key="`${upd.name}-${upd.arch}`"
              :class="{ 'row-security': upd.advisory_id !== null }"
            >
              <td><code>{{ upd.name }}.{{ upd.arch }}</code></td>
              <td><code>{{ upd.current_version ?? '—' }}</code></td>
              <td><code>{{ upd.available_version }}</code></td>
              <td>{{ upd.repository }}</td>
              <td>
                <span
                  v-if="upd.advisory_id"
                  class="badge"
                  :class="`sev-${upd.severity ?? 'unknown'}`"
                >
                  {{ upd.advisory_id }} ({{ upd.severity ?? 'unknown' }})
                </span>
                <span v-else class="muted">Bugfix / Enhancement</span>
              </td>
            </tr>
            <tr v-if="filteredUpdates.length === 0">
              <td colspan="5" class="muted">{{ packages.summary.updates_status === 'available' && (viewMode !== 'security' || packages.summary.security_advisories_status === 'available') ? 'No matching updates.' : 'Update availability is unknown.' }}</td>
            </tr>
          </tbody>
        </table>

        <table v-else class="data-table">
          <thead>
            <tr>
              <th>Package</th>
              <th>Version</th>
              <th>Release</th>
              <th>Arch</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="pkg in filteredInstalled" :key="`${pkg.name}-${pkg.arch}-${pkg.version}`">
              <td><code>{{ pkg.name }}</code></td>
              <td><code>{{ pkg.epoch > 0 ? `${pkg.epoch}:${pkg.version}` : pkg.version }}</code></td>
              <td><code>{{ pkg.release }}</code></td>
              <td>{{ pkg.arch }}</td>
            </tr>
            <tr v-if="filteredInstalled.length === 0">
              <td colspan="4" class="muted">No matching installed packages.</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="flatpaks && flatpaks.inventory_reported !== true" class="card">
        <h2>Flatpak Applications</h2>
        <p>Flatpak inventory was not reported or its availability is unknown.</p>
      </div>
      <div v-if="flatpaks && flatpaks.inventory_reported === true && flatpaks.apps_collected !== true" class="card">
        <h2>Flatpak Applications</h2>
        <p>Application collection was unavailable or not reported.</p>
      </div>
      <div v-if="flatpaks && flatpaks.inventory_reported === true && flatpaks.apps.length > 0" class="card">
        <h2>Flatpak Applications ({{ flatpaks.apps.length }})</h2>
        <table class="data-table">
          <thead>
            <tr>
              <th>App ID</th>
              <th>Name</th>
              <th>Version</th>
              <th>Remote</th>
              <th>Scope</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="app in flatpaks.apps" :key="`${app.installation}-${app.app_id}`">
              <td><code>{{ app.app_id }}</code></td>
              <td>{{ app.name }}</td>
              <td>{{ app.version }}</td>
              <td>{{ app.origin }}</td>
              <td>{{ app.installation }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="flatpaks && flatpaks.inventory_reported === true && flatpaks.user_inventories?.length" class="card">
        <h2>User Flatpak inventories</h2>
        <p>Reports come from user sessions and may not include users who have not reported recently.</p>
        <div v-for="user in flatpaks.user_inventories" :key="user.uid">
          <h3>User {{ user.uid }}</h3>
          <p>Received {{ user.received_at }}. Applications: {{ user.apps_collected ? user.apps.length : 'unknown' }}. Runtimes: {{ user.runtimes_collected ? user.runtimes.length : 'unknown' }}.</p>
          <ul><li v-for="app in user.apps" :key="`${app.app_id}-${app.branch}`"><code>{{ app.app_id }}</code> {{ app.version }}</li></ul>
        </div>
      </div>

      <div v-if="firmware && firmware.inventory_reported !== true" class="card">
        <h2>Hardware Firmware (fwupd)</h2>
        <p>Firmware inventory was not reported or its availability is unknown.</p>
      </div>
      <div v-if="firmware && firmware.inventory_reported === true && (firmware.summary.devices_collected !== true || firmware.summary.updates_collected !== true)" class="card">
        <h2>Hardware Firmware (fwupd)</h2>
        <p>Firmware device or update collection was unavailable or not reported; update status is unknown.</p>
      </div>
      <div v-if="firmware && firmware.inventory_reported === true && firmware.summary.hsi_collected !== true && !firmware.summary.hsi_level" class="card">
        <h2>Host Security ID</h2>
        <p>HSI collection was unavailable or not reported.</p>
      </div>
      <div v-if="firmware && firmware.inventory_reported === true && (firmware.devices.length > 0 || firmware.summary.hsi_level)" class="card">
        <div class="title-row">
          <h2>Hardware Firmware (fwupd)</h2>
          <span v-if="firmware.summary.hsi_level" class="badge">{{ firmware.summary.hsi_level }}</span>
        </div>
        <table v-if="firmware.devices.length > 0" class="data-table">
          <thead>
            <tr>
              <th>Device</th>
              <th>Vendor</th>
              <th>Current</th>
              <th>Available</th>
              <th>Security</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="fw in firmware.devices" :key="fw.device_id">
              <td>{{ fw.name }}</td>
              <td>{{ fw.vendor }}</td>
              <td>{{ fw.current_version }}</td>
              <td>{{ fw.available_version ?? '—' }}</td>
              <td>{{ fw.security_update ? 'Security Update' : '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="device.status.disk_encryption" class="card">
        <div class="title-row">
          <h2>Disk Encryption (LUKS2 / Stratis)</h2>
          <span
            class="badge"
            :class="device.status.disk_encryption.compliant ? 'badge-ok' : 'badge-warn'"
          >
            {{ device.status.disk_encryption.compliant ? 'Encrypted' : 'Non-compliant' }}
          </span>
        </div>
        <p class="subtitle">
          Root: {{ device.status.disk_encryption.root_encrypted ? 'Yes' : 'No' }} ·
          /home: {{ device.status.disk_encryption.home_encrypted ? 'Yes' : 'No' }} ·
          TPM 2.0 auto-unlock: {{ device.status.disk_encryption.tpm2_auto_unlock ? 'Bound' : 'Not bound' }}
        </p>
        <table v-if="device.status.disk_encryption.volumes.length > 0" class="data-table">
          <thead>
            <tr>
              <th>Mount</th>
              <th>Device</th>
              <th>Backend</th>
              <th>Cipher</th>
              <th>Auto-Unlock</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="vol in device.status.disk_encryption.volumes" :key="`${vol.mount_point}-${vol.device_path}`">
              <td><code>{{ vol.mount_point }}</code></td>
              <td><code>{{ vol.device_path }}</code></td>
              <td>{{ vol.backend }}</td>
              <td>{{ vol.cipher ?? '—' }}</td>
              <td>{{ vol.tpm2_bound ? 'TPM2' : vol.clevis_bound ? 'Clevis' : 'Passphrase' }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="Object.keys(device.status.facts || {}).length > 0" class="card">
        <div class="title-row">
          <h2>Hardware &amp; Runtime Facts</h2>
          <span
            v-if="device.status.facts['systemd.failed_units']"
            class="badge badge-warn"
          >
            Failed Units: {{ device.status.facts['systemd.failed_units'] }}
          </span>
        </div>
        <table class="data-table">
          <thead>
            <tr>
              <th>Fact</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(val, key) in device.status.facts" :key="key">
              <td><code>{{ key }}</code></td>
              <td>{{ val }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { buildAssignmentOverrides } from '~/utils/assignment'
import type { CheckMode, TelemetryPolicy } from '~/types/mdm'
const route = useRoute()
const id = computed(() => String(route.params.id))
const {
  getDevice,
  getDevicePackages,
  getDeviceProtectionEvents,
  getDeviceFlatpaks,
  getDeviceFirmware,
  getDeviceChecks,
  listCheckCatalog,
  listPacks,
  getDeviceAssignment,
  assignDevicePack,
  session,
  getTelemetryStoreStatus,
  updateTelemetryPolicy,
} = useMdmApi()

const protectionLabels = { protected: 'Protected', degraded: 'Degraded', isolated: 'Isolated' }
const meshLabels = { disabled: 'Disabled', pending: 'Awaiting configuration', configured: 'Configured', error: 'Configuration failed' }

const searchQuery = ref('')
const viewMode = ref<'updates' | 'security' | 'installed'>('updates')

const { data: device, pending, error } = await useAsyncData(
  () => `device-${id.value}`,
  () => getDevice(id.value),
)
const { data: telemetryStore, error: telemetryStoreError } = await useLazyAsyncData('telemetry-store-status', getTelemetryStoreStatus)
const canEditTelemetry = computed(() => session.value?.user.role === 'owner' || session.value?.user.role === 'admin')
const canSearchLogs = computed(() => session.value?.user.role === 'owner' || session.value?.user.role === 'admin')
const savingTelemetry = ref(false)
const telemetryMessage = ref('')
const telemetryFailed = ref(false)
watch(id, () => { telemetryMessage.value = ''; telemetryFailed.value = false })

async function saveTelemetry(policy: TelemetryPolicy | null) {
  if (savingTelemetry.value || !canEditTelemetry.value) return
  const targetId = id.value
  savingTelemetry.value = true
  telemetryMessage.value = ''
  telemetryFailed.value = false
  try {
    const saved = await updateTelemetryPolicy(targetId, policy)
    if (id.value === targetId && device.value?.id === targetId) {
      device.value.spec = saved
      telemetryMessage.value = 'Telemetry settings saved. The device receives them at its next sync.'
    }
  } catch {
    if (id.value === targetId) {
      telemetryFailed.value = true
      telemetryMessage.value = 'Could not confirm the save. Check the device settings before retrying.'
    }
  } finally {
    savingTelemetry.value = false
  }
}

const {
  data: protectionEvents,
  pending: protectionPending,
  error: protectionError,
  refresh: refreshProtectionEvents,
} = useLazyAsyncData(
  () => `device-protection-events-${id.value}`,
  () => getDeviceProtectionEvents(id.value),
)

const { data: packages } = await useAsyncData(
  () => `device-packages-${id.value}`,
  () => getDevicePackages(id.value),
)

const { data: flatpaks } = await useAsyncData(
  () => `device-flatpaks-${id.value}`,
  () => getDeviceFlatpaks(id.value),
)

const { data: firmware } = await useAsyncData(
  () => `device-firmware-${id.value}`,
  () => getDeviceFirmware(id.value),
)

const { data: deviceChecks, pending: checksPending, error: checksError } = await useAsyncData(
  () => `device-checks-${id.value}`,
  () => getDeviceChecks(id.value),
)

const { data: checkCatalog } = await useAsyncData(
  'check-catalog',
  () => listCheckCatalog(),
)

const { data: packs } = await useAsyncData('check-packs', () => listPacks())
const { data: assignmentData, pending: assignmentPending, error: assignmentError } = await useAsyncData(
  () => `device-assignment-${id.value}`,
  async () => {
    const deviceId = id.value
    return { deviceId, assignment: await getDeviceAssignment(deviceId) }
  },
)
const selectedPackId = ref('')
const maintenanceWindow = ref('')
const modeOverrides = reactive<Record<string, CheckMode | undefined>>({})
const assignmentReady = computed(() => !assignmentPending.value && !assignmentError.value && assignmentData.value?.deviceId === id.value)

function loadModes() {
  for (const key of Object.keys(modeOverrides)) delete modeOverrides[key]
  const assignment = assignmentData.value?.assignment
  if (assignment?.pack_id === selectedPackId.value) {
    for (const item of assignment.overrides) {
      if (item.mode) modeOverrides[item.check_id] = item.mode
    }
  }
}
function onPackChange() { loadModes() }
watch(assignmentData, value => {
  if (!value || value.deviceId !== id.value) return
  selectedPackId.value = value.assignment?.pack_id ?? (packs.value?.find(p => p.id === 'recommended')?.id ?? packs.value?.[0]?.id ?? '')
  maintenanceWindow.value = value.assignment ? (value.assignment.maintenance_window_utc ?? '') : (device.value?.spec.policies['patches.maintenance_window_utc'] ?? '')
  loadModes()
}, { immediate: true })
const savingAssignment = ref(false)
const assignMessage = ref<string | null>(null)

const selectedPack = computed(() =>
  (packs.value ?? []).find(p => p.id === selectedPackId.value) ?? null,
)

const pendingDiff = computed(() => {
  if (!selectedPack.value) return []
  const changes: string[] = [`Pack: ${selectedPack.value.name} (${selectedPack.value.version})`]
  for (const entry of selectedPack.value.entries) {
    const nextMode = modeOverrides[entry.check_id]
    if (nextMode && nextMode !== entry.mode) {
      changes.push(`${entry.check_id}: ${entry.mode} -> ${nextMode}`)
    }
  }
  return changes
})

async function saveAssignment() {
  if (!selectedPack.value || !assignmentReady.value) return
  savingAssignment.value = true
  assignMessage.value = null
  try {
    const overrides = buildAssignmentOverrides(selectedPack.value, assignmentData.value?.assignment ?? null, modeOverrides)
    const deviceId = id.value
    const saved = await assignDevicePack(deviceId, {
      pack_id: selectedPack.value.id,
      overrides,
      maintenance_window_utc: maintenanceWindow.value.trim() || null,
    })
    if (id.value !== deviceId) return
    assignmentData.value = { deviceId, assignment: saved }
    assignMessage.value = 'Assignment saved. Next sync will deliver the signed bundle.'
  } catch (err: unknown) {
    assignMessage.value = err instanceof Error ? err.message : 'Failed to save assignment.'
  } finally {
    savingAssignment.value = false
  }
}

function checkTitle(checkId: string): string {
  return checkCatalog.value?.find(c => c.id === checkId)?.title ?? checkId
}

function checkFix(checkId: string): string {
  return checkCatalog.value?.find(c => c.id === checkId)?.remediation_hint || 'No fix steps reported.'
}

const filteredUpdates = computed(() => {
  const list = packages.value?.updates ?? []
  const q = searchQuery.value.trim().toLowerCase()
  return list.filter((u) => {
    if (viewMode.value === 'security' && !u.advisory_id) return false
    if (!q) return true
    return (
      u.name.toLowerCase().includes(q)
      || (u.advisory_id?.toLowerCase().includes(q) ?? false)
    )
  })
})

const filteredInstalled = computed(() => {
  const list = packages.value?.installed ?? []
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return list.slice(0, 200)
  return list.filter(p => p.name.toLowerCase().includes(q)).slice(0, 200)
})
</script>

<style scoped>
.stack {
  display: flex;
  flex-direction: column;
  gap: 1.25rem;
}

.card {
  background: #ffffff;
  border: 1px solid #e5e7eb;
  border-radius: 6px;
  padding: 1.5rem;
}

.security-card {
  border-color: #dc2626;
  background: #fef2f2;
}

.table-card {
  overflow-x: auto;
}

.title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  margin-bottom: 1rem;
}

.filter-bar {
  display: flex;
  gap: 0.5rem;
}

.search-input,
.mode-select {
  padding: 0.4rem 0.6rem;
  border: 1px solid #d1d5db;
  border-radius: 4px;
}

dl {
  display: grid;
  grid-template-columns: 160px 1fr;
  gap: 0.5rem 1rem;
}

dt {
  font-weight: 600;
  color: #374151;
}

dd {
  margin: 0;
}

.data-table {
  width: 100%;
  border-collapse: collapse;
  background: #ffffff;
}

.data-table th,
.data-table td {
  text-align: left;
  padding: 0.6rem 0.75rem;
  border-bottom: 1px solid #e5e7eb;
}

@media (max-width: 600px) {
  .pack-controls {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
  }

  .pack-controls label {
    display: flex;
    flex-direction: column;
  }

  .assignment-table {
    table-layout: fixed;
    font-size: 0.85rem;
  }

  .assignment-table th,
  .assignment-table td {
    padding: 0.5rem 0.25rem;
  }

  .assignment-table td {
    overflow-wrap: anywhere;
  }

  .assignment-table th:first-child {
    width: 40%;
  }

  .assignment-table th:nth-child(2) {
    width: 24%;
  }

  .assignment-table select {
    max-width: 100%;
    font-size: 0.8rem;
  }
}

.row-security {
  background: #fff7ed;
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

.muted {
  color: #6b7280;
}

.error {
  color: #b91c1c;
}
.protection-events {
  list-style: none;
  margin: 0;
  padding: 0;
}
.protection-events li {
  border-top: 1px solid #e5e7eb;
  padding: 0.75rem 0;
  overflow-wrap: anywhere;
}
.event-metadata {
  color: #4b5563;
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem 0.85rem;
  margin: 0.25rem 0;
}
</style>
