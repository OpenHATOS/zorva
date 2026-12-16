<script setup lang="ts">
import type { JournalPriority, TelemetryPolicy, TelemetryStoreStatus } from '~/types/mdm'

const props = withDefaults(defineProps<{
  policy?: TelemetryPolicy | null
  store?: TelemetryStoreStatus | null
  storeError?: boolean
  canEdit: boolean
  busy?: boolean
  bulk?: boolean
  submitLabel?: string
}>(), { policy: null, store: null, storeError: false, busy: false, bulk: false, submitLabel: 'Save telemetry settings' })
const emit = defineEmits<{ save: [policy: TelemetryPolicy | null] }>()

const mode = ref<'choose' | 'inherit' | 'override'>('inherit')
const metrics = ref(false)
const interval = ref(60)
const logs = ref(false)
const priority = ref<JournalPriority>('info')
const includeUsers = ref(false)
const excluded = ref('')

watch(() => props.policy, (policy) => {
  mode.value = props.bulk ? 'choose' : policy ? 'override' : 'inherit'
  metrics.value = policy?.metrics != null
  interval.value = policy?.metrics?.interval_secs ?? 60
  logs.value = policy?.logs != null
  priority.value = policy?.logs?.min_priority ?? 'info'
  includeUsers.value = policy?.logs?.include_user_sessions ?? false
  excluded.value = policy?.logs?.exclude_units.join('\n') ?? ''
}, { immediate: true, deep: true })

const units = computed(() => excluded.value.split('\n').map(unit => unit.trim()).filter(Boolean))
const validation = computed(() => {
  if (mode.value === 'choose') return 'Select a policy action.'
  if (mode.value === 'inherit') return ''
  if (metrics.value && (!Number.isInteger(interval.value) || interval.value < 15 || interval.value > 3600)) return 'The metrics interval must be 15 to 3600 seconds.'
  if (logs.value && (units.value.length > 64 || units.value.some(unit => unit.length > 256 || !/^[A-Za-z0-9@._:-]+$/.test(unit)))) return 'Use at most 64 valid system unit names, one per line.'
  return ''
})

function save() {
  if (!props.canEdit || props.busy || validation.value) return
  emit('save', mode.value === 'inherit' ? null : {
    metrics: metrics.value ? { interval_secs: interval.value } : null,
    logs: logs.value ? { min_priority: priority.value, include_user_sessions: includeUsers.value, exclude_units: units.value } : null,
  })
}
</script>

<template>
  <form class="telemetry-settings" @submit.prevent="save">
    <p v-if="storeError" class="error" role="alert">Could not check the telemetry store. Changes can still be saved.</p>
    <p v-else-if="store && !store.configured" role="status">Telemetry is not available. The server has no telemetry store. See <a href="https://openhatos.github.io/zorva/admin/telemetry/">Set up the telemetry store</a>.</p>
    <p v-else-if="store && !store.reachable" role="status">The telemetry store is configured but is not reachable. Devices can queue data until it is available.</p>
    <p v-if="!canEdit">Only an Owner or Admin can change these settings.</p>
    <fieldset :disabled="!canEdit || busy">
      <legend>Device telemetry policy</legend>
      <label>Policy source
        <select v-model="mode">
          <option v-if="bulk" value="choose" disabled>Select an action</option>
          <option value="inherit">Use group settings (remove device override)</option>
          <option value="override">Use device settings</option>
        </select>
      </label>
      <p class="muted">Removing a device override can enable telemetry from its group policy.</p>
      <template v-if="mode === 'override'">
        <label><input v-model="metrics" type="checkbox"> Send health metrics</label>
        <label v-if="metrics">Metrics interval (seconds)
          <input v-model.number="interval" type="number" min="15" max="3600" step="1">
        </label>
        <label><input v-model="logs" type="checkbox"> Send system logs</label>
        <p>System logs can contain user names and file names. Zorva does not send logs from user sessions unless you turn on “Include user session logs”. The device user can see these settings.</p>
        <p class="muted">System log collection is not yet available. The setting will apply when a supported agent is installed.</p>
        <template v-if="logs">
          <label>Minimum log priority
            <select v-model="priority">
              <option v-for="value in ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']" :key="value" :value="value">{{ value }}</option>
            </select>
          </label>
          <label><input v-model="includeUsers" type="checkbox"> Include user session logs</label>
          <label>Excluded system units (one per line)
            <textarea v-model="excluded" rows="3" />
          </label>
        </template>
      </template>
      <p v-if="mode === 'choose'" class="muted">Select a policy action to continue.</p>
      <p v-else-if="validation" class="error" role="alert">{{ validation }}</p>
      <button type="submit" :disabled="!!validation">{{ busy ? 'Saving…' : submitLabel }}</button>
    </fieldset>
  </form>
</template>

<style scoped>
fieldset { border: 0; padding: 0; display: grid; gap: 0.75rem; }
label { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
textarea { width: min(100%, 32rem); }
p { margin: 0; }
button { justify-self: start; padding: 0.55rem 0.9rem; border: 1px solid #1d4ed8; border-radius: 4px; background: #1d4ed8; color: #fff; cursor: pointer; }
button:disabled { background: #e5e7eb; border-color: #d1d5db; color: #4b5563; cursor: not-allowed; }
</style>
