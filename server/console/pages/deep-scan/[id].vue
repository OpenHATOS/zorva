<template>
  <section>
    <p><NuxtLink to="/deep-scan">Deep scan</NuxtLink></p>
    <h1>Analysis</h1>
    <p v-if="loadError" class="error" role="alert">{{ loadError }}</p>
    <p v-if="!job && !loadError" role="status">Loading the analysis…</p>
    <template v-if="job">
      <div class="card">
        <dl>
          <dt>SHA-256</dt><dd><code>{{ job.sha256 }}</code></dd>
          <dt>State</dt><dd>{{ stateLabel(job.state) }}<span v-if="job.state !== 'done' && job.attempts"> (attempt {{ job.attempts }})</span></dd>
          <dt>Verdict</dt>
          <dd>
            <strong>{{ job.verdict_change?.verdict ?? job.verdict ?? 'No verdict yet' }}</strong>
            <template v-if="job.verdict_change">
              — changed by {{ job.verdict_change.changed_by }}, {{ localTime(job.verdict_change.changed_at) }}:
              {{ job.verdict_change.reason }}<span v-if="job.report"> (analysis: {{ job.report.verdict }})</span>
            </template>
          </dd>
          <template v-if="job.last_error"><dt>Last error</dt><dd>{{ job.last_error }}</dd></template>
        </dl>
      </div>

      <div v-if="canEdit" class="card" aria-labelledby="actions-title">
        <h2 id="actions-title">Actions</h2>
        <p>These actions apply to all Linux devices of your organization at the next sync.</p>
        <div class="actions">
          <NuxtLink :to="{ path: '/deep-scan/lists', query: { sha256: job.sha256, kind: 'allow' } }">Allow in policy</NuxtLink>
          <NuxtLink :to="{ path: '/deep-scan/lists', query: { sha256: job.sha256, kind: 'deny' } }">Block in fleet</NuxtLink>
        </div>
        <form v-if="job.report" @submit.prevent="change">
          <h3>Change verdict</h3>
          <label>Verdict
            <select v-model="verdict">
              <option value="malicious">malicious (blocks the file, but not a file of an installed package)</option>
              <option value="suspicious">suspicious (removes the analysis entry)</option>
              <option value="clean">clean (removes the block of the analysis)</option>
              <option value="unknown">unknown (removes the analysis entry)</option>
            </select>
          </label>
          <label>Reason <input v-model.trim="reason" required maxlength="500"></label>
          <button type="submit" :disabled="busy || !reason">Change verdict</button>
          <p class="muted">
            The verdict clean does not turn off the local scans of a device. To permit a file that a local scan
            detects, click <strong>Allow in policy</strong>.
          </p>
        </form>
        <p v-if="message" :class="{ error: failed }" :role="failed ? 'alert' : 'status'">{{ message }}</p>
      </div>

      <div v-if="job.report" class="card" aria-labelledby="report-title">
        <h2 id="report-title">Report</h2>
        <p>{{ job.report.summary }}</p>
        <p v-if="job.report.ai_verdict && job.report.verdict !== job.report.rule_verdict">
          The rules gave the verdict {{ job.report.rule_verdict }}. The opinion of AI changed it to {{ job.report.verdict }}.
        </p>
        <section v-if="opinion" aria-labelledby="ai-title">
          <h3 id="ai-title">Written by AI</h3>
          <p class="muted">
            This opinion can be wrong, and the file can try to change it. It cannot make a verdict less strict.
          </p>
          <p v-if="opinion.error" role="status">A part of the opinion is missing: {{ opinion.error }}.</p>
          <p v-if="opinion.explanation" class="ai-text">{{ opinion.explanation }}</p>
          <dl>
            <dt>Verdict of AI</dt><dd>{{ opinion.verdict }}</dd>
            <dt>Verdict of the rules</dt><dd>{{ job.report.rule_verdict }}</dd>
            <template v-if="opinion.behaviors"><dt>Behavior</dt><dd>{{ opinion.behaviors }}</dd></template>
            <template v-if="opinion.techniques"><dt>MITRE ATT&amp;CK</dt><dd>{{ opinion.techniques }}</dd></template>
            <dt>Models</dt><dd>{{ opinion.models }}</dd>
          </dl>
        </section>
        <p class="muted">The report contains text from the file. Do not open the addresses in it.</p>
        <details v-for="(section, index) in sections" :key="section.title" :open="index < 3">
          <summary>{{ section.title }} ({{ section.lines.length }})</summary>
          <pre>{{ section.lines.join('\n') }}</pre>
        </details>
      </div>

      <div class="card" aria-labelledby="submissions-title">
        <h2 id="submissions-title">Submissions</h2>
        <ul>
          <li v-for="item in job.submissions" :key="item.submission_id">
            {{ localTime(item.created_at) }} — {{ sourceLabel(item.source) }}:
            {{ item.path ?? 'no path' }}
            <NuxtLink v-if="item.device_id" :to="`/devices/${item.device_id}`">({{ names[item.device_id] ?? item.device_id }})</NuxtLink>
            <span v-else-if="item.admin_email">({{ item.admin_email }})</span>
          </li>
        </ul>
      </div>
    </template>
  </section>
</template>

<script setup lang="ts">
import type { DeepScanJobDetail, DeepScanVerdict } from '~/utils/deepScan'

const REFRESH_MS = 10_000

const api = useMdmApi()
const route = useRoute()
const id = computed(() => String(route.params.id))
const job = ref<DeepScanJobDetail | null>(null)
const names = ref<Record<string, string>>({})
const loadError = ref('')
const verdict = ref<DeepScanVerdict>('malicious')
const reason = ref('')
const busy = ref(false)
const failed = ref(false)
const message = ref('')
const canEdit = computed(() => ['owner', 'admin', 'global_admin'].includes(api.role.value ?? ''))
const opinion = computed(() => job.value?.report ? aiOpinion(job.value.report) : null)
const sections = computed(() => reportSections(job.value?.report?.details))

async function load() {
  try {
    job.value = await api.getDeepScanJob(id.value)
    loadError.value = ''
    const devices = job.value.submissions.flatMap(item => item.device_id ?? [])
    if (devices.some(device => !names.value[device])) names.value = await hostNames(api)
  } catch (error) {
    loadError.value = errorText(error, 'Could not load the analysis.')
  }
}

async function change() {
  if (!job.value || busy.value) return
  busy.value = true
  failed.value = false
  message.value = ''
  try {
    await api.changeVerdict(job.value.sha256, verdict.value, reason.value)
    reason.value = ''
    message.value = 'Verdict changed. Devices get the change at the next sync.'
    await load()
  } catch (error) {
    failed.value = true
    message.value = errorText(error, 'Could not change the verdict.')
  } finally {
    busy.value = false
  }
}

let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  void load()
  timer = setInterval(() => {
    const open = !job.value || job.value.state === 'queued' || job.value.state === 'leased'
    if (open && !document.hidden) void load()
  }, REFRESH_MS)
})
onBeforeUnmount(() => clearInterval(timer))
</script>

<style scoped>
.card { background: #fff; border: 1px solid #e5e7eb; border-radius: 6px; padding: 1.5rem; margin-bottom: 1.5rem; }
.ai-text { white-space: pre-wrap; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.5rem 1rem; margin: 0; }
dt { font-weight: 600; }
dd { margin: 0; }
form { display: grid; gap: 0.75rem; }
label { display: grid; gap: 0.25rem; max-width: 42rem; }
.actions { display: flex; gap: 1rem; flex-wrap: wrap; }
code { overflow-wrap: anywhere; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #f3f4f6; padding: 0.75rem; max-height: 24rem; overflow-y: auto; }
button { justify-self: start; }
.muted { color: #6b7280; }
.error { color: #991b1b; }
</style>
