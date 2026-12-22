<template>
  <section>
    <h1>Settings</h1>

    <div class="card" aria-labelledby="browser-telemetry-title">
      <h2 id="browser-telemetry-title">Browser telemetry</h2>
      <p>
        Browser telemetry is off by default. When an Owner or Admin enables it, this console sends
        uncaught errors, console errors, failed API requests, asset load failures, and basic RUM
        timings to this Zorva server and the private OpenObserve store. It does not use a
        third-party RUM or SaaS service.
      </p>
      <p class="muted">
        The console does not send cookies, CSRF tokens, passwords, passkeys, enrolment codes, form
        values, search text, response bodies, DOM text, query strings, URL path IDs, or source file
        contents. Stack traces contain sanitized frames only.
      </p>
      <p v-if="settingsError" class="error" role="alert">
        Could not load the browser telemetry setting.
        <button type="button" @click="refresh()">Try again</button>
      </p>
      <p v-else-if="settingsPending" role="status">Loading browser telemetry setting…</p>
      <template v-else>
        <label class="toggle">
          <input v-model="enabledInput" type="checkbox" :disabled="!canEdit || saving">
          Enable browser telemetry
        </label>
        <p v-if="!canEdit">Only an Owner or Admin can change this setting.</p>
        <p v-if="settings?.updated_at" class="muted">
          Last updated: {{ settings.updated_at }}<span v-if="settings.updated_by"> by {{ settings.updated_by }}</span>
        </p>
        <button type="button" :disabled="!canEdit || saving || enabledInput === (settings?.enabled ?? false)" @click="save">
          {{ saving ? 'Saving…' : 'Save browser telemetry setting' }}
        </button>
        <p v-if="message" :class="{ error: failed }" :role="failed ? 'alert' : 'status'">{{ message }}</p>
      </template>
    </div>

    <div class="card" aria-labelledby="oidc-identities-title">
      <div class="heading">
        <h2 id="oidc-identities-title">Linked OIDC identities</h2>
        <button type="button" :disabled="oidcBusy" @click="beginOidcLink">
          {{ oidcBusy ? 'Starting…' : 'Link OIDC identity' }}
        </button>
      </div>
      <p class="muted">
        Existing accounts are linked explicitly by verified issuer and subject. Never rely on email
        address matching alone.
      </p>
      <p v-if="oidcMessage" :class="{ error: oidcError }" :role="oidcError ? 'alert' : 'status'">
        {{ oidcMessage }}
      </p>
      <div v-if="pendingOidcLinks.length" class="pending-links">
        <h3>Pending links awaiting sign-in key confirmation</h3>
        <div v-for="link in pendingOidcLinks" :key="link.link_id" class="pending-item">
          <div>
            <strong>{{ link.issuer }}</strong> — <code>{{ link.subject }}</code>
            <span v-if="link.email" class="muted"> ({{ link.email }})</span>
          </div>
          <p class="muted">
            Link ID: <code>{{ link.link_id }}</code> · expires {{ formatTime(link.expires_at) }}.
            Confirm with your registered sign-in key via
            <code>POST /api/v1/auth/oidc/link/challenge</code> and
            <code>POST /api/v1/auth/oidc/link/confirm</code>.
          </p>
        </div>
      </div>
      <p v-if="!oidcIdentities.length" class="muted">No OIDC identities linked to this account.</p>
      <ul v-else class="identity-list">
        <li v-for="ident in oidcIdentities" :key="`${ident.issuer}:${ident.subject}`">
          <span>
            <strong>{{ ident.issuer }}</strong> — <code>{{ ident.subject }}</code>
            <span v-if="ident.email_at_link" class="muted"> ({{ ident.email_at_link }})</span>
          </span>
          <button
            type="button"
            :disabled="oidcBusy"
            @click="removeOidcIdentity(ident.issuer, ident.subject)"
          >
            Unlink
          </button>
        </li>
      </ul>
    </div>

    <DeepScanSettings v-if="api.role.value === 'owner'" />

    <div v-if="canView" class="card" aria-labelledby="browser-events-title">
      <div class="heading">
        <h2 id="browser-events-title">Recent console errors</h2>
        <button type="button" :disabled="loadingEvents" @click="loadEvents">
          {{ loadingEvents ? 'Loading…' : 'Refresh' }}
        </button>
      </div>
      <p class="muted">
        Recent browser telemetry events from the private OpenObserve store for the last 7 days.
      </p>
      <p v-if="eventsError" class="error" role="alert">{{ eventsError }}</p>
      <p v-else-if="loadingEvents" role="status">Loading browser telemetry events…</p>
      <p v-else-if="!events.length" class="muted">No browser telemetry events reported.</p>
      <div v-else class="table-scroll" role="region" aria-label="Recent browser telemetry events" tabindex="0">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Kind</th>
              <th scope="col">Route</th>
              <th scope="col">Message</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(event, index) in events" :key="`${event.time}-${index}`">
              <td>{{ formatTime(event.time) }}</td>
              <td>{{ event.kind }}</td>
              <td>{{ event.route ?? '—' }}</td>
              <td>
                {{ event.message ?? '—' }}
                <div v-if="event.method || event.status || event.name || event.value !== null" class="muted details">
                  <span v-if="event.method">{{ event.method }}</span>
                  <span v-if="event.status"> {{ event.status }}</span>
                  <span v-if="event.name"> {{ event.name }}</span>
                  <span v-if="event.value !== null"> {{ event.value }} {{ event.unit }}</span>
                  <span v-if="event.duration_ms !== null"> {{ event.duration_ms }} ms</span>
                  <span v-if="event.request_id"> request {{ event.request_id }}</span>
                </div>
                <pre v-if="event.stack" class="stack">{{ event.stack }}</pre>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import type {
  BrowserTelemetryEventView,
  OidcIdentityView,
  PendingOidcLinkView,
} from '~/types/mdm'

const api = useMdmApi()
const enabledState = useState<boolean>('browser_telemetry_enabled', () => false)
const { data: settings, pending: settingsPending, error: settingsError, refresh } = await useAsyncData(
  'browser-telemetry-settings',
  () => api.getBrowserTelemetrySettings(),
)
const enabledInput = ref(false)
const saving = ref(false)
const message = ref('')
const failed = ref(false)
const events = ref<BrowserTelemetryEventView[]>([])
const loadingEvents = ref(false)
const eventsError = ref('')
const oidcIdentities = ref<OidcIdentityView[]>([])
const pendingOidcLinks = ref<PendingOidcLinkView[]>([])
const oidcBusy = ref(false)
const oidcMessage = ref('')
const oidcError = ref(false)

const isAdminRole = computed(() =>
  ['owner', 'admin', 'global_admin'].includes(api.session.value?.user.role ?? ''),
)
const canEdit = isAdminRole
const canView = isAdminRole

watch(settings, (value) => {
  enabledInput.value = value?.enabled ?? false
  enabledState.value = value?.enabled ?? false
}, { immediate: true })

async function save() {
  if (!canEdit.value || saving.value) return
  saving.value = true
  message.value = ''
  failed.value = false
  try {
    const saved = await api.updateBrowserTelemetrySettings(enabledInput.value)
    settings.value = saved
    enabledInput.value = saved.enabled
    enabledState.value = saved.enabled
    message.value = saved.enabled
      ? 'Browser telemetry is enabled. New console errors will be sent to this server.'
      : 'Browser telemetry is disabled.'
  } catch (error) {
    failed.value = true
    message.value = error instanceof Error ? error.message : 'Could not save the browser telemetry setting.'
  } finally {
    saving.value = false
  }
}

async function loadEvents() {
  if (!canView.value || loadingEvents.value) return
  loadingEvents.value = true
  eventsError.value = ''
  try {
    const response = await api.getBrowserTelemetryEvents(50)
    events.value = response.events
  } catch {
    eventsError.value = 'Could not load browser telemetry events. The telemetry store may be unavailable.'
  } finally {
    loadingEvents.value = false
  }
}

function formatTime(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

async function loadOidcState() {
  try {
    const [idents, pending] = await Promise.all([
      api.listOidcIdentities(),
      api.listPendingOidcLinks(),
    ])
    oidcIdentities.value = idents
    pendingOidcLinks.value = pending
  } catch {
    // OIDC linking UI stays quiet when unauthenticated or provider is unused.
  }
}

async function beginOidcLink() {
  if (oidcBusy.value) return
  oidcBusy.value = true
  oidcMessage.value = ''
  oidcError.value = false
  try {
    const started = await api.startOidcLink()
    if (import.meta.client) {
      window.location.assign(started.authorize_url)
    }
  } catch (error) {
    oidcError.value = true
    oidcMessage.value =
      error instanceof Error ? error.message : 'Could not start OIDC identity linking.'
  } finally {
    oidcBusy.value = false
  }
}

async function removeOidcIdentity(issuer: string, subject: string) {
  if (oidcBusy.value) return
  oidcBusy.value = true
  oidcMessage.value = ''
  oidcError.value = false
  try {
    await api.unlinkOidcIdentity(issuer, subject)
    oidcMessage.value = 'Removed OIDC identity binding.'
    await loadOidcState()
  } catch (error) {
    oidcError.value = true
    oidcMessage.value =
      error instanceof Error ? error.message : 'Could not remove OIDC identity binding.'
  } finally {
    oidcBusy.value = false
  }
}

onMounted(() => {
  void loadOidcState()
  if (canView.value) void loadEvents()
})
</script>

<style scoped>
.card {
  background: #ffffff;
  border: 1px solid #e5e7eb;
  border-radius: 6px;
  padding: 1.5rem;
  margin-bottom: 1.25rem;
}

h2 {
  margin-top: 0;
}

.heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
}

.toggle {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin: 0.75rem 0;
}

button {
  padding: 0.45rem 0.8rem;
  border: 1px solid #1d4ed8;
  border-radius: 4px;
  background: #1d4ed8;
  color: #ffffff;
  cursor: pointer;
}

button:disabled {
  background: #e5e7eb;
  border-color: #d1d5db;
  color: #4b5563;
  cursor: not-allowed;
}

.table-scroll {
  overflow-x: auto;
}

.details {
  margin-top: 0.25rem;
  font-size: 0.85rem;
}

.stack {
  margin: 0.4rem 0 0;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  font-size: 0.8rem;
}

.muted {
  color: #6b7280;
}

.error {
  color: #991b1b;
}
</style>
