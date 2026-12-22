<template>
  <section>
    <div class="title-row">
      <h1>Deep scan</h1>
      <NuxtLink to="/deep-scan/lists">Hash lists</NuxtLink>
    </div>
    <p v-if="status && !status.configured" role="status">
      Deep scan is off on this server. An Owner of the default organization can turn it on in
      <NuxtLink to="/settings">Settings</NuxtLink>.
    </p>

    <div v-if="canSubmit && status?.configured" class="card" aria-labelledby="submit-title">
      <h2 id="submit-title">Submit a file</h2>
      <p>
        The browser encrypts the file and sends it to the object store. Only the analysis service can read it. The
        largest file is {{ status.max_upload_mib }} MiB.
      </p>
      <form @submit.prevent="submit">
        <label>File <input ref="input" type="file" required :disabled="!!state" @change="chosen = input?.files?.[0] ?? null"></label>
        <button type="submit" :disabled="!!state || !chosen">Submit file</button>
      </form>
      <p v-if="state" role="status">{{ STATES[state] }}</p>
      <p v-if="submitError" class="error" role="alert">{{ submitError }}</p>
      <p v-else-if="result" role="status">
        <template v-if="result.kind === 'known'">This file has a verdict already: <strong>{{ result.verdict }}</strong>.</template>
        <template v-else-if="result.kind === 'pending'">Another upload or analysis of this file is in progress.</template>
        <template v-else>The file is in the queue. <NuxtLink :to="`/deep-scan/${result.jobId}`">Open the job</NuxtLink></template>
      </p>
    </div>

    <div class="card" aria-labelledby="waiting-title">
      <h2 id="waiting-title">Files that wait for a request</h2>
      <p>These devices sent only the hash and the path of a file. A device sends the file after you request it.</p>
      <p v-if="requestMessage" :class="{ error: requestFailed }" :role="requestFailed ? 'alert' : 'status'">{{ requestMessage }}</p>
      <p v-if="!waiting.length" class="muted">No files wait.</p>
      <p v-if="moreWaiting" role="status">More files wait. The table shows the newest {{ WAITING_LIMIT }} of each state.</p>
      <div v-else class="table-scroll" role="region" aria-label="Files that wait for a request" tabindex="0">
        <table>
          <thead><tr><th scope="col">File</th><th scope="col">Device</th><th scope="col">Size</th><th scope="col">Time</th><th scope="col">Action</th></tr></thead>
          <tbody>
            <tr v-for="item in waiting" :key="item.submission_id">
              <td>{{ item.path ?? '—' }}<br><code>{{ item.sha256 }}</code></td>
              <td><NuxtLink :to="`/devices/${item.device_id}`">{{ names[item.device_id] ?? item.device_id }}</NuxtLink></td>
              <td>{{ formatSize(item.size) }}</td>
              <td>{{ localTime(item.created_at) }}</td>
              <td>
                <p v-if="item.approval === 'requested' || !canRequest">{{ requestText(item) }}</p>
                <button v-if="canRequest && canRequestAgain(item)" type="button" :disabled="requesting" @click="request(item)">
                  {{ item.approval === 'requested' ? 'Request again' : 'Request sample' }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card" aria-labelledby="jobs-title">
      <div class="title-row">
        <h2 id="jobs-title">Jobs</h2>
        <button type="button" @click="load">Refresh</button>
      </div>
      <p v-if="loadError" class="error" role="alert">{{ loadError }}</p>
      <p v-if="!jobs.length" class="muted">There are no jobs.</p>
      <div v-else class="table-scroll" role="region" aria-label="Jobs" tabindex="0">
        <table>
          <thead><tr><th scope="col">SHA-256</th><th scope="col">Source</th><th scope="col">State</th><th scope="col">Verdict</th><th scope="col">Time</th></tr></thead>
          <tbody>
            <tr v-for="job in jobs" :key="job.job_id">
              <td><NuxtLink :to="`/deep-scan/${job.job_id}`"><code>{{ job.sha256 }}</code></NuxtLink></td>
              <td>{{ sourceLabel(job.source) }}</td>
              <td>{{ stateLabel(job.state) }}</td>
              <td>{{ job.verdict ?? '—' }}</td>
              <td>{{ localTime(job.created_at) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import type {
  DeepScanJob,
  DeepScanStatus,
  SubmitResult,
  SubmitState,
  WaitingSubmission,
} from '~/utils/deepScan'

const STATES: Record<SubmitState, string> = {
  hashing: 'Calculating the hash…',
  encrypting: 'Encrypting the file…',
  uploading: 'Uploading the encrypted file…',
}
const REFRESH_MS = 10_000

const api = useMdmApi()
const status = ref<DeepScanStatus | null>(null)
const jobs = ref<DeepScanJob[]>([])
const moreWaiting = ref(false)
const names = ref<Record<string, string>>({})
const waiting = ref<WaitingSubmission[]>([])
const loadError = ref('')
const input = ref<HTMLInputElement | null>(null)
const chosen = ref<File | null>(null)
const state = ref<SubmitState | null>(null)
const result = ref<SubmitResult | null>(null)
const submitError = ref('')
const requesting = ref(false)
const requestMessage = ref('')
const requestFailed = ref(false)

const role = api.role
const isAdmin = computed(() => ['owner', 'admin', 'global_admin'].includes(role.value ?? ''))
const canRequest = computed(() => isAdmin.value || role.value === 'incident_responder')
const canSubmit = computed(() => canRequest.value || role.value === 'reverse_engineer')

async function load() {
  try {
    const [newStatus, newJobs, pending, requested] = await Promise.all([
      api.deepScanStatus(),
      api.listDeepScanJobs(),
      api.listWaitingSubmissions('pending'),
      api.listWaitingSubmissions('requested'),
    ])
    status.value = newStatus
    jobs.value = newJobs
    waiting.value = [...pending, ...requested]
    moreWaiting.value = [pending, requested].some(list => list.length >= WAITING_LIMIT)
    if (waiting.value.some(item => !names.value[item.device_id])) names.value = await hostNames(api)
    loadError.value = ''
  } catch (error) {
    loadError.value = errorText(error, 'Could not load the deep scan data.')
  }
}

async function submit() {
  if (!chosen.value || state.value) return
  result.value = null
  submitError.value = ''
  state.value = 'hashing'
  try {
    result.value = await submitFile(api, chosen.value, (next) => { state.value = next })
    chosen.value = null
    if (input.value) input.value.value = ''
    await load()
  } catch (error) {
    submitError.value = errorText(error, 'Could not submit the file.')
  } finally {
    state.value = null
  }
}

async function request(item: WaitingSubmission) {
  requesting.value = true
  requestFailed.value = false
  requestMessage.value = ''
  try {
    const { expires_at: end } = await api.requestSample(item.submission_id)
    requestMessage.value = `The device sends the file at its next sync. The request is valid until ${localTime(end)}.`
    await load()
  } catch (error) {
    requestFailed.value = true
    requestMessage.value = errorText(error, 'Could not request the file.')
  } finally {
    requesting.value = false
  }
}

let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  void load()
  timer = setInterval(() => { if (!document.hidden) void load() }, REFRESH_MS)
})
onBeforeUnmount(() => clearInterval(timer))
</script>

<style scoped>
.title-row { display: flex; align-items: center; justify-content: space-between; gap: 1rem; }
.card { background: #fff; border: 1px solid #e5e7eb; border-radius: 6px; padding: 1.5rem; margin-bottom: 1.5rem; }
.table-scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: 0.5rem; border-bottom: 1px solid #e5e7eb; }
code { overflow-wrap: anywhere; font-size: 0.8rem; }
form { display: flex; align-items: end; gap: 1rem; flex-wrap: wrap; }
.muted { color: #6b7280; }
.error { color: #991b1b; }
</style>
