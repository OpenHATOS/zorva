<template>
  <section class="card logs" aria-labelledby="device-logs-title">
    <div class="heading">
      <h2 id="device-logs-title">Logs</h2>
    </div>
    <p class="audit-note">Each log search is recorded in the audit log.</p>

    <form class="filters" @submit.prevent="search">
      <label>Search
        <input v-model="text" type="search" maxlength="200" placeholder="Text to find">
      </label>
      <label>Priority
        <select v-model="priority">
          <option value="any">any</option>
          <option v-for="value in priorities" :key="value" :value="value">{{ value }}</option>
        </select>
      </label>
      <label>Unit
        <input v-model="unit" type="text" maxlength="256" placeholder="any">
      </label>
      <label>From
        <input v-model="from" type="datetime-local">
      </label>
      <label>To
        <input v-model="to" type="datetime-local">
      </label>
      <button type="submit" :disabled="loading || loadingMore || !!validation">
        {{ loading ? 'Searching…' : 'Search' }}
      </button>
    </form>

    <p v-if="validation" class="error" role="alert">{{ validation }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-else-if="loading" role="status">Searching logs…</p>
    <p v-else-if="!searched" class="muted">Select Search to find device logs.</p>
    <p v-else-if="!records.length" class="muted">No matching log records.</p>

    <template v-else>
      <div class="table-scroll" role="region" aria-label="Device log records" tabindex="0">
        <table class="data-table log-table">
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Priority</th>
              <th scope="col">Unit</th>
              <th scope="col">Message</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(record, index) in records" :key="`${record.time}-${index}`">
              <td class="time">
                <time :datetime="record.time" :title="record.time">{{ formatTime(record.time) }}</time>
              </td>
              <td>{{ record.priority ?? '—' }}</td>
              <td>
                <code v-if="record.unit">{{ record.unit }}</code>
                <span v-else>—</span>
                <div v-if="record.identifier || record.pid" class="muted metadata">
                  {{ record.identifier ?? '' }}<span v-if="record.identifier && record.pid"> · </span><span v-if="record.pid">pid {{ record.pid }}</span>
                </div>
              </td>
              <td class="message">{{ record.message }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <button v-if="nextCursor" type="button" :disabled="loadingMore" @click="loadMore">
        {{ loadingMore ? 'Loading…' : 'Load more' }}
      </button>
    </template>
  </section>
</template>

<script setup lang="ts">
import type { JournalPriority, LogSearchQuery, LogRecord } from '~/types/mdm'

const props = defineProps<{ deviceId: string }>()
const api = useMdmApi()
const priorities: JournalPriority[] = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']
const text = ref('')
const priority = ref<'any' | JournalPriority>('any')
const unit = ref('')
const from = ref('')
const to = ref('')
const records = ref<LogRecord[]>([])
const nextCursor = ref<string | null>(null)
const loading = ref(false)
const loadingMore = ref(false)
const searched = ref(false)
const error = ref('')
let request = 0
let lastQuery: LogSearchQuery | null = null

function localDateTime(value: Date) {
  const pad = (part: number) => String(part).padStart(2, '0')
  return `${value.getFullYear()}-${pad(value.getMonth() + 1)}-${pad(value.getDate())}T${pad(value.getHours())}:${pad(value.getMinutes())}`
}
function setDefaultRange() {
  const now = new Date()
  from.value = localDateTime(new Date(now.getTime() - 86_400_000))
  to.value = localDateTime(now)
}
function reset() {
  ++request
  records.value = []
  nextCursor.value = null
  loading.value = false
  loadingMore.value = false
  searched.value = false
  error.value = ''
  lastQuery = null
  setDefaultRange()
}
setDefaultRange()

const validation = computed(() => {
  const searchText = text.value.trim()
  if (searchText.length > 200) return 'Search text must be 200 characters or fewer.'
  if (/[\u0000-\u001f\u007f]/.test(searchText)) return 'Search text cannot contain control characters.'
  const unitValue = unit.value.trim()
  if (unitValue && (unitValue.length > 256 || !/^[A-Za-z0-9@._:-]+$/.test(unitValue))) {
    return 'Use a valid system unit name with letters, digits, @, ., _, :, or -.'
  }
  if (from.value && to.value) {
    const fromMs = Date.parse(from.value)
    const toMs = Date.parse(to.value)
    if (!Number.isFinite(fromMs) || !Number.isFinite(toMs)) return 'Enter a valid from and to time.'
    if (fromMs >= toMs) return 'The from time must be earlier than the to time.'
    if (toMs - fromMs > 7 * 86_400_000) return 'The search range cannot exceed 7 days.'
  }
  return ''
})

function buildQuery(cursor?: string | null): LogSearchQuery | null {
  const query: LogSearchQuery = { limit: 100 }
  const searchText = text.value.trim()
  if (searchText) query.text = searchText
  if (priority.value !== 'any') query.min_priority = priority.value
  const unitValue = unit.value.trim()
  if (unitValue) query.unit = unitValue
  if (from.value) query.from = new Date(from.value).toISOString()
  if (to.value) query.to = new Date(to.value).toISOString()
  if (cursor) query.cursor = cursor
  return query
}

function errorMessage(err: unknown) {
  if (err && typeof err === 'object') {
    const value = err as { statusCode?: number; data?: { detail?: string; title?: string; message?: string }; message?: string }
    const detail = value.data?.detail || value.data?.message || value.data?.title
    if (detail) return detail
    if (value.statusCode === 403) return 'You do not have permission to search device logs.'
    if (value.statusCode === 503) return 'The telemetry store is unavailable. Try again later.'
  }
  return err instanceof Error ? err.message : 'Could not search device logs.'
}

function formatTime(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

async function search() {
  if (loading.value || loadingMore.value || validation.value) return
  const query = buildQuery()
  if (!query) return
  const ticket = ++request
  const deviceId = props.deviceId
  loading.value = true
  loadingMore.value = false
  error.value = ''
  searched.value = true
  try {
    const page = await api.searchDeviceLogs(deviceId, query)
    if (ticket !== request || deviceId !== props.deviceId) return
    records.value = page.records
    nextCursor.value = page.next_cursor
    lastQuery = query
  } catch (err) {
    if (ticket !== request || deviceId !== props.deviceId) return
    records.value = []
    nextCursor.value = null
    error.value = errorMessage(err)
  } finally {
    if (ticket === request) loading.value = false
  }
}

async function loadMore() {
  if (!nextCursor.value || !lastQuery || loading.value || loadingMore.value) return
  const cursor = nextCursor.value
  const query: LogSearchQuery = { ...lastQuery, cursor }
  const ticket = request
  const deviceId = props.deviceId
  loadingMore.value = true
  error.value = ''
  try {
    const page = await api.searchDeviceLogs(deviceId, query)
    if (ticket !== request || deviceId !== props.deviceId) return
    records.value.push(...page.records)
    nextCursor.value = page.next_cursor
    lastQuery = query
  } catch (err) {
    if (ticket !== request || deviceId !== props.deviceId) return
    error.value = errorMessage(err)
  } finally {
    if (ticket === request) loadingMore.value = false
  }
}

watch(() => props.deviceId, reset)
onBeforeUnmount(() => { ++request })
</script>

<style scoped>
.heading { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: .75rem; }
.audit-note { margin: 0 0 .75rem; color: #4b5563; }
.filters { display: flex; flex-wrap: wrap; align-items: end; gap: .65rem; margin-bottom: .75rem; }
label { display: flex; flex-direction: column; gap: .25rem; font-size: .9rem; }
input, select { padding: .4rem .55rem; border: 1px solid #d1d5db; border-radius: 4px; }
button { padding: .45rem .8rem; border: 1px solid #1d4ed8; border-radius: 4px; background: #1d4ed8; color: #fff; cursor: pointer; }
button:disabled { background: #e5e7eb; border-color: #d1d5db; color: #4b5563; cursor: not-allowed; }
.table-scroll { overflow-x: auto; }
.log-table { width: 100%; border-collapse: collapse; }
.log-table th, .log-table td { text-align: left; padding: .5rem; border-bottom: 1px solid #e5e7eb; vertical-align: top; }
.log-table .time { white-space: nowrap; }
.log-table .message { white-space: pre-wrap; overflow-wrap: anywhere; }
.metadata { font-size: .8rem; margin-top: .2rem; }
.muted { color: #6b7280; }
.error { color: #991b1b; }
</style>
