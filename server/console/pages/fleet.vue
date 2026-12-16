<script setup lang="ts">
import type { AlertChannelKind, CreateAlertChannelRequest, CreateExceptionRequest, CreateRolloutRequest, ExceptionScope, UpsertGroupRequest } from '~/types/mdm'

const {
  baseUrl,
  listGroups,
  createGroup,
  listRollouts,
  createRollout,
  advanceRollout,
  listAuditEvents,
  listExceptions,
  createException,
  deleteException,
  listAlertChannels,
  createAlertChannel,
  testAlertChannel,
  getInsuranceQuestionnaire,
  listEnrollmentCodes,
  createEnrollmentCode,
  revokeEnrollmentCode,
  listPacks,
} = useMdmApi()

const { data: groups, refresh: refreshGroups } = await useAsyncData('fleet-groups', listGroups)
const { data: rollouts, refresh: refreshRollouts } = await useAsyncData('fleet-rollouts', listRollouts)
const { data: auditEvents, refresh: refreshAudit } = await useAsyncData('fleet-audit', listAuditEvents)
const { data: exceptions, refresh: refreshExceptions } = await useAsyncData('fleet-exceptions', listExceptions)
const { data: alertChannels, refresh: refreshAlerts } = await useAsyncData('fleet-alerts', listAlertChannels)
const { data: questionnaire } = await useAsyncData('fleet-questionnaire', getInsuranceQuestionnaire)
const { data: enrollmentCodes, refresh: refreshCodes } = await useAsyncData('fleet-enroll-codes', listEnrollmentCodes)
const { data: packs } = await useAsyncData('fleet-packs', listPacks)

const latestCompactCode = ref('')
const latestCodeId = ref('')
const enrollMaxUses = ref(1)
const enrollHours = ref(24)
const enrollPack = ref('recommended')

const alertName = ref('')
const alertKind = ref<AlertChannelKind>('ntfy')
const alertTarget = ref('')
const alertRecipient = ref('')
const alertSecret = ref('')
const excCheckId = ref('')
const excScope = ref<ExceptionScope>('fleet')
const excTargetId = ref('')
const excReason = ref('')
const excDays = ref(30)

const groupName = ref('')
const groupPack = ref('recommended')
const groupTags = ref('workstations')
const rolloutName = ref('')
const rolloutGroupId = ref('')
const rolloutThreshold = ref(10)
const statusMessage = ref('')

async function onCreateGroup() {
  if (!groupName.value.trim()) return
  const payload: UpsertGroupRequest = {
    name: groupName.value.trim(),
    tags: groupTags.value
      .split(',')
      .map(s => s.trim())
      .filter(Boolean),
    spec: {},
    pack_id: groupPack.value || null,
    device_ids: [],
  }
  await createGroup(payload)
  groupName.value = ''
  statusMessage.value = 'Group created.'
  await Promise.all([refreshGroups(), refreshAudit()])
}

async function onCreateRollout() {
  if (!rolloutName.value.trim() || !rolloutGroupId.value) return
  const payload: CreateRolloutRequest = {
    name: rolloutName.value.trim(),
    group_id: rolloutGroupId.value,
    failure_threshold_percent: rolloutThreshold.value,
  }
  await createRollout(payload)
  rolloutName.value = ''
  statusMessage.value = 'Rollout ring started in canary stage.'
  await Promise.all([refreshRollouts(), refreshAudit()])
}

async function onAdvanceRollout(id: string) {
  await advanceRollout(id)
  statusMessage.value = 'Rollout stage evaluated.'
  await Promise.all([refreshRollouts(), refreshAudit()])
}

async function onCreateException() {
  if (!excCheckId.value.trim() || !excReason.value.trim()) return
  const expiresAt = new Date(Date.now() + excDays.value * 86_400_000).toISOString()
  const payload: CreateExceptionRequest = {
    check_id: excCheckId.value.trim(),
    scope_kind: excScope.value,
    scope_target_id: excScope.value === 'fleet' ? null : excTargetId.value.trim(),
    reason: excReason.value.trim(),
    expires_at: expiresAt,
  }
  await createException(payload)
  excCheckId.value = ''
  excReason.value = ''
  statusMessage.value = 'Accepted risk exception created.'
  await Promise.all([refreshExceptions(), refreshAudit()])
}

async function onDeleteException(id: string) {
  await deleteException(id)
  statusMessage.value = 'Exception removed.'
  await Promise.all([refreshExceptions(), refreshAudit()])
}

async function onCreateAlertChannel() {
  if (!alertName.value.trim() || !alertTarget.value.trim()) return
  const payload: CreateAlertChannelRequest = {
    name: alertName.value.trim(),
    kind: alertKind.value,
    target: alertTarget.value.trim(),
    recipient: alertKind.value === 'smtp' ? alertRecipient.value.trim() : null,
    secret: alertSecret.value.trim() || null,
  }
  await createAlertChannel(payload)
  alertName.value = ''
  alertTarget.value = ''
  alertRecipient.value = ''
  alertSecret.value = ''
  statusMessage.value = 'Alert channel added.'
  await Promise.all([refreshAlerts(), refreshAudit()])
}

async function onTestAlertChannel(id: string) {
  await testAlertChannel(id)
  statusMessage.value = 'Test alert dispatched.'
}

function selectEnrollmentCode(event: FocusEvent) {
  if (event.currentTarget instanceof HTMLInputElement) event.currentTarget.select()
}

async function onCreateEnrollmentCode() {
  const created = await createEnrollmentCode({
    max_uses: enrollMaxUses.value,
    expires_in_hours: enrollHours.value,
    default_pack_id: enrollPack.value || null,
    api_url: new URL(baseUrl || '/', window.location.origin).origin,
    prefer_public_origin: true,
  })
  latestCompactCode.value = created.compact_code || ''
  latestCodeId.value = created.code_id
  statusMessage.value = 'Enrollment code created.'
  await Promise.all([refreshCodes(), refreshAudit()])
}

async function onRevokeEnrollmentCode(id: string) {
  await revokeEnrollmentCode(id)
  if (id === latestCodeId.value) {
    latestCompactCode.value = ''
    latestCodeId.value = ''
  }
  statusMessage.value = 'Enrollment code revoked.'
  await Promise.all([refreshCodes(), refreshAudit()])
}
</script>

<template>
  <section>
    <div class="header-row">
      <h1>Fleet Operations</h1>
      <NuxtLink to="/">Back to Fleet</NuxtLink>
    </div>

    <p v-if="statusMessage" class="status-banner">{{ statusMessage }}</p>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>Device Groups &amp; Check Pack Inheritance</h2>
      <form class="inline-form" @submit.prevent="onCreateGroup">
        <input v-model="groupName" placeholder="Group name (e.g. engineering)" required>
        <input v-model="groupTags" placeholder="Comma-separated tags">
        <select v-model="groupPack">
          <option v-for="p in packs || []" :key="p.id" :value="p.id">
            {{ p.name }} (v{{ p.version }})
          </option>
        </select>
        <button type="submit">Create Group</button>
      </form>
      <ul v-if="groups?.length">
        <li v-for="g in groups" :key="g.group_id">
          <strong>{{ g.name }}</strong> (priority {{ g.priority }}, pack: {{ g.pack_id || 'none' }}, members: {{ g.device_ids.length }})
        </li>
      </ul>
    </div>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>Staged Rollout Rings</h2>
      <form class="inline-form" @submit.prevent="onCreateRollout">
        <input v-model="rolloutName" placeholder="Rollout name (e.g. Recommended v3 -> v4)" required>
        <select v-model="rolloutGroupId" required>
          <option value="">Select group...</option>
          <option v-for="g in groups || []" :key="g.group_id" :value="g.group_id">
            {{ g.name }}
          </option>
        </select>
        <input v-model.number="rolloutThreshold" type="number" min="1" max="100">
        <button type="submit">Start Canary Rollout</button>
      </form>
      <ul v-if="rollouts?.length">
        <li v-for="r in rollouts" :key="r.rollout_id">
          <strong>{{ r.name }}</strong> — stage: <code>{{ r.stage }}</code>
          ({{ r.failed_count }}/{{ r.evaluated_count }} failed, threshold {{ r.failure_threshold_percent }}%)
          <button
            v-if="r.stage !== 'halted' && r.stage !== 'completed'"
            type="button"
            @click="onAdvanceRollout(r.rollout_id)"
          >
            Evaluate &amp; Advance
          </button>
        </li>
      </ul>
    </div>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>Accepted Risks (Check Exceptions)</h2>
      <form class="inline-form" @submit.prevent="onCreateException">
        <input v-model="excCheckId" placeholder="Check ID (e.g. boot.secure_boot)" required>
        <select v-model="excScope">
          <option value="fleet">Fleet</option>
          <option value="device">Device</option>
          <option value="group">Group</option>
        </select>
        <input v-if="excScope !== 'fleet'" v-model="excTargetId" placeholder="Device UUID or Group ID" required>
        <input v-model="excReason" placeholder="Reason for accepting risk" required>
        <input v-model.number="excDays" type="number" min="1" max="365">
        <button type="submit">Accept risk…</button>
      </form>
      <ul v-if="exceptions?.length">
        <li v-for="ex in exceptions" :key="ex.exception_id">
          <code>{{ ex.check_id }}</code> ({{ ex.scope_kind }}) — {{ ex.reason }} (expires {{ ex.expires_at }})
          <button type="button" @click="onDeleteException(ex.exception_id)">Revoke</button>
        </li>
      </ul>
      <p v-else>No accepted risks recorded.</p>
    </div>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>Admin Alert Channels</h2>
      <form class="inline-form" @submit.prevent="onCreateAlertChannel">
        <input v-model="alertName" placeholder="Channel name" required>
        <select v-model="alertKind">
          <option value="ntfy">ntfy</option>
          <option value="webhook">Webhook (HMAC)</option>
          <option value="smtp">SMTP Email</option>
        </select>
        <input v-model="alertTarget" placeholder="Target URL or host:port" required>
        <input v-if="alertKind === 'smtp'" v-model="alertRecipient" placeholder="Recipient email" required>
        <input v-else v-model="alertSecret" placeholder="Optional HMAC secret / token">
        <button type="submit">Add Channel</button>
      </form>
      <ul v-if="alertChannels?.length">
        <li v-for="ch in alertChannels" :key="ch.channel_id">
          <strong>{{ ch.name }}</strong> [{{ ch.kind }}] → <code>{{ ch.target }}</code>
          <button type="button" @click="onTestAlertChannel(ch.channel_id)">Send test</button>
        </li>
      </ul>
      <p v-else>No alert channels configured.</p>
    </div>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>Guided Device Enrollment Codes</h2>
      <form class="inline-form" @submit.prevent="onCreateEnrollmentCode">
        <input v-model.number="enrollMaxUses" aria-label="Max uses" type="number" min="1" max="100" title="Max uses">
        <input v-model.number="enrollHours" type="number" min="1" max="720" title="Expires (hours)">
        <select v-model="enrollPack" aria-label="Default check pack">
          <option value="">No default pack</option>
          <option v-for="p in packs || []" :key="p.id" :value="p.id">
            Default: {{ p.name }}
          </option>
        </select>
        <button type="submit">Generate Enrollment Code</button>
      </form>
      <div v-if="latestCompactCode">
        <p>Share the code with the intended device user. They can paste it into the Zorva desktop app.</p>
        <p>
          On Windows, open Command Prompt as administrator. Run
          <code>"%ProgramFiles%\Zorva\zorva-cli.exe" enroll -</code>.
          Paste the code on the blank line and press Enter. Review the manager and policy before you confirm.
        </p>
        <input :value="latestCompactCode" aria-label="Enrollment code" readonly @focus="selectEnrollmentCode">
      </div>
      <ul v-if="enrollmentCodes?.length">
        <li v-for="c in enrollmentCodes" :key="c.code_id">
          <code>{{ c.code_id }}</code> — {{ c.used_count }}/{{ c.max_uses }} uses (expires {{ c.expires_at }})
          <button v-if="!c.revoked_at" type="button" @click="onRevokeEnrollmentCode(c.code_id)">Revoke</button>
        </li>
      </ul>
    </div>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>Compliance Reports &amp; Cyber-Insurance Mapping</h2>
      <div class="actions" style="margin-bottom: 1rem;">
        <a :href="`${baseUrl}/api/v1/reports/compliance?format=csv`" target="_blank">Download CSV</a>
        <a :href="`${baseUrl}/api/v1/reports/compliance?format=pdf`" target="_blank">Download PDF Summary</a>
      </div>
      <ul v-if="questionnaire?.length">
        <li v-for="q in questionnaire" :key="q.question_id">
          <strong>[{{ q.answer.toUpperCase() }}]</strong> {{ q.question }}
          ({{ q.passing_devices }}/{{ q.total_devices }} passing)
          <span v-if="q.unknown_hostnames?.length"> — Unknown: {{ q.unknown_hostnames.join(', ') }}</span>
        </li>
      </ul>
    </div>

    <div class="card">
      <h2>Audit Trail</h2>
      <ul v-if="auditEvents?.length">
        <li v-for="ev in auditEvents" :key="ev.event_id">
          <code>{{ ev.occurred_at }}</code> [{{ ev.category }}] <strong>{{ ev.actor }}</strong>: {{ ev.summary }}
        </li>
      </ul>
      <p v-else>No audit events recorded yet.</p>
    </div>
  </section>
</template>
