<script setup lang="ts">
import type { AnalysisServiceSummary, DeepScanSettingsView } from '~/utils/deepScan'

const api = useMdmApi()

const current = ref<DeepScanSettingsView | null>(null)
const services = ref<AnalysisServiceSummary[]>([])
const loadError = ref('')
const busy = ref(false)
const failed = ref(false)
const message = ref('')
const code = ref<{ code: string; expires_at: string } | null>(null)
const rules = ref('')
const secret = ref('')
const form = reactive({
  endpoint: '',
  region: 'auto',
  bucket: '',
  addressing: 'path' as 'path' | 'virtual-host',
  access_key_id: '',
  max_upload_mib: 200,
  sample_retention_days: 30,
  artifact_retention_days: 90,
})
const readOnly = computed(() => current.value?.managed_by_environment ?? true)

function show(settings: DeepScanSettingsView) {
  current.value = settings
  form.endpoint = settings.endpoint ?? ''
  form.region = settings.region ?? 'auto'
  form.bucket = settings.bucket ?? ''
  form.addressing = settings.addressing
  form.access_key_id = settings.access_key_id ?? ''
  form.max_upload_mib = settings.max_upload_mib
  form.sample_retention_days = settings.sample_retention_days
  form.artifact_retention_days = settings.artifact_retention_days
  secret.value = ''
}

async function load() {
  loadError.value = ''
  try {
    const [settings, list] = await Promise.all([api.getDeepScanSettings(), api.listAnalysisServices()])
    show(settings)
    services.value = list
  } catch (error) {
    loadError.value = errorText(error, 'Could not load the deep scan settings.')
  }
}

async function act(run: () => Promise<string>) {
  if (busy.value) return
  busy.value = true
  failed.value = false
  message.value = ''
  try {
    message.value = await run()
  } catch (error) {
    failed.value = true
    message.value = errorText(error, 'The change was not possible.')
  } finally {
    busy.value = false
  }
}

const save = () => act(async () => {
  const update = { ...form, ...(secret.value ? { secret_access_key: secret.value } : {}) }
  show(await api.putDeepScanSettings(update))
  return 'Deep scan settings saved. They are in effect now.'
})

const turnOff = () => act(async () => {
  await api.deleteDeepScanSettings()
  await load()
  return 'Deep scan is off. The files in the bucket stay until their lifecycle rule deletes them.'
})

const showRules = () => act(async () => {
  rules.value = JSON.stringify(await api.getBucketRules(window.location.origin), null, 2)
  return ''
})

const createCode = () => act(async () => {
  code.value = await api.createServiceCode()
  return ''
})

const revoke = (service: AnalysisServiceSummary) => act(async () => {
  await api.revokeAnalysisService(service.service_id)
  services.value = await api.listAnalysisServices()
  return `The analysis service ${service.name} is revoked.`
})

onMounted(load)
</script>

<template>
  <div class="card" aria-labelledby="deep-scan-settings-title">
    <h2 id="deep-scan-settings-title">Deep scan</h2>
    <p class="muted">
      These settings are for all organizations on this server. Only an Owner of the default organization can use them.
    </p>
    <p v-if="loadError" class="error" role="alert">{{ loadError }} <button type="button" @click="load">Try again</button></p>
    <p v-else-if="!current" role="status">Loading the deep scan settings…</p>
    <template v-else>
      <p>Deep scan is <strong>{{ current.configured ? 'on' : 'off' }}</strong>.</p>
      <p v-if="current.managed_by_environment">Environment variables of the server set these values. Change them there.</p>
      <form @submit.prevent="save">
        <fieldset :disabled="readOnly || busy">
          <legend>Object store</legend>
          <label>Endpoint <input v-model.trim="form.endpoint" type="url" required placeholder="https://s3.example.org"></label>
          <label>Region <input v-model.trim="form.region" required></label>
          <label>Bucket <input v-model.trim="form.bucket" required></label>
          <label>Address style
            <select v-model="form.addressing">
              <option value="path">Path</option>
              <option value="virtual-host">Virtual host</option>
            </select>
          </label>
          <label>Access key ID <input v-model.trim="form.access_key_id" required autocomplete="off"></label>
          <label>Secret access key
            <input v-model="secret" type="password" autocomplete="new-password" :required="!current.has_secret" :placeholder="current.has_secret ? 'Stored. Leave empty to keep it.' : ''">
          </label>
          <label>Largest upload (MiB) <input v-model.number="form.max_upload_mib" type="number" min="1" max="4096" required></label>
          <label>Keep samples (days) <input v-model.number="form.sample_retention_days" type="number" min="1" max="3650" required></label>
          <label>Keep artifacts (days) <input v-model.number="form.artifact_retention_days" type="number" min="1" max="3650" required></label>
          <div class="actions">
            <button type="submit">{{ busy ? 'Saving…' : 'Save deep scan settings' }}</button>
            <button v-if="current.configured" type="button" @click="turnOff">Turn off deep scan</button>
          </div>
        </fieldset>
      </form>

      <h3>Bucket rules</h3>
      <p>The server does not change the bucket. Set the lifecycle rule and the CORS rule in your object store.</p>
      <button type="button" :disabled="busy" @click="showRules">Show the rules</button>
      <pre v-if="rules">{{ rules }}</pre>

      <DeepScanLookups />

      <h3>Analysis services</h3>
      <p v-if="!services.length" class="muted">There is no analysis service. Without one, there are no results.</p>
      <ul v-else>
        <li v-for="service in services" :key="service.service_id">
          <strong>{{ service.name }}</strong> — last contact {{ localTime(service.last_seen) }}
          <span v-if="service.revoked_at"> — revoked {{ localTime(service.revoked_at) }}</span>
          <button v-else type="button" :disabled="busy" @click="revoke(service)">Revoke</button>
          <ul v-if="!service.revoked_at" class="muted">
            <li v-for="line in serviceStatus(service.status)" :key="line">{{ line }}</li>
          </ul>
        </li>
      </ul>
      <button type="button" :disabled="busy" @click="createCode">Create an enrolment code</button>
      <p v-if="code">
        On the analysis host, run <code>sudo zorva-analyzer enroll --code {{ code.code }}</code>. The code works one time,
        until {{ localTime(code.expires_at) }}. The console shows it only now.
      </p>
    </template>
    <p v-if="message" :class="{ error: failed }" :role="failed ? 'alert' : 'status'">{{ message }}</p>
  </div>
</template>

<style scoped>
.card { background: #fff; border: 1px solid #e5e7eb; border-radius: 6px; padding: 1.5rem; margin-bottom: 1.5rem; }
fieldset { border: 0; padding: 0; display: grid; gap: 0.75rem; }
label { display: grid; gap: 0.25rem; max-width: 32rem; }
.actions { display: flex; gap: 0.75rem; }
pre { overflow-x: auto; background: #f3f4f6; padding: 0.75rem; }
code { overflow-wrap: anywhere; }
.muted { color: #6b7280; }
.error { color: #991b1b; }
</style>
