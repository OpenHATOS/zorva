<template>
  <section>
    <p><NuxtLink to="/deep-scan">Deep scan</NuxtLink></p>
    <h1>Hash lists</h1>
    <p>
      All enrolled Linux devices of your organization get this list at the next sync. They also use it when they are
      offline. An entry of an administrator comes before an entry of an analysis.
    </p>

    <div v-if="canEdit" class="card" aria-labelledby="add-title">
      <h2 id="add-title">Add an entry</h2>
      <form @submit.prevent="add">
        <label>SHA-256 <input v-model.trim="sha256" required pattern="[0-9a-fA-F]{64}" title="64 hexadecimal characters" spellcheck="false"></label>
        <label>Effect
          <select v-model="kind">
            <option value="deny">Block the file</option>
            <option value="allow">Permit the file</option>
          </select>
        </label>
        <label>End (optional) <input v-model="end" type="datetime-local"></label>
        <label>Note (optional) <input v-model.trim="note" maxlength="500"></label>
        <p v-if="kind === 'deny'" class="warning">
          This entry applies to all Linux devices of your organization. A device blocks the start of the file in its watched folders, if on-access scans are on. Other scans put the file into quarantine. Do not add the hash of a system program.
        </p>
        <button type="submit" :disabled="busy">Add entry</button>
      </form>
    </div>
    <p v-if="message" :class="{ error: failed }" :role="failed ? 'alert' : 'status'">{{ message }}</p>

    <div class="card">
      <label>Find <input v-model.trim="search" type="search" placeholder="Hash or note"></label>
      <p v-if="!lists" role="status">Loading the hash lists…</p>
      <p v-else class="muted">Version {{ lists.version }}, {{ lists.entries.length }} entries.<span v-if="found.length > shown.length"> The table shows the first {{ shown.length }} of {{ found.length }}.</span></p>
      <div v-if="shown.length" class="table-scroll" role="region" aria-label="Hash list entries" tabindex="0">
        <table>
          <thead><tr><th scope="col">SHA-256</th><th scope="col">Effect</th><th scope="col">Source</th><th scope="col">End</th><th scope="col">Note</th><th v-if="canEdit" scope="col">Action</th></tr></thead>
          <tbody>
            <tr v-for="entry in shown" :key="`${entry.sha256}-${entry.source}`">
              <td><code>{{ entry.sha256 }}</code></td>
              <td>{{ entry.kind === 'deny' ? 'Block' : 'Permit' }}</td>
              <td>{{ entry.source === 'admin' ? entry.created_by ?? 'Administrator' : 'Analysis' }}</td>
              <td>{{ entry.expires_at ? localTime(entry.expires_at) : 'No end' }}</td>
              <td>{{ entry.note ?? '—' }}</td>
              <td v-if="canEdit"><button type="button" :disabled="busy" @click="remove(entry.sha256)">Remove</button></td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import type { HashLists } from '~/utils/deepScan'

const MAX_ROWS = 200

const api = useMdmApi()
const route = useRoute()
const lists = ref<HashLists | null>(null)
const asked = Array.isArray(route.query.sha256) ? route.query.sha256[0] : route.query.sha256
const sha256 = ref(asked ?? '')
const kind = ref<'allow' | 'deny'>(route.query.kind === 'allow' ? 'allow' : 'deny')
const end = ref('')
const note = ref('')
const search = ref('')
const busy = ref(false)
const failed = ref(false)
const message = ref('')
const canEdit = computed(() => ['owner', 'admin', 'global_admin'].includes(api.role.value ?? ''))

const found = computed(() => {
  const wanted = search.value.toLowerCase()
  return (lists.value?.entries ?? []).filter(entry =>
    !wanted || entry.sha256.includes(wanted) || entry.note?.toLowerCase().includes(wanted))
})
const shown = computed(() => found.value.slice(0, MAX_ROWS))

async function act(run: () => Promise<string>) {
  if (busy.value) return
  busy.value = true
  failed.value = false
  message.value = ''
  try {
    message.value = await run()
    lists.value = await api.getHashLists()
  } catch (error) {
    failed.value = true
    message.value = errorText(error, 'The change was not possible.')
  } finally {
    busy.value = false
  }
}

const add = () => act(async () => {
  await api.putHashListEntry(sha256.value.toLowerCase(), {
    kind: kind.value,
    expires_at: end.value ? new Date(end.value).toISOString() : null,
    note: note.value || null,
  })
  sha256.value = ''
  end.value = ''
  note.value = ''
  return 'Entry saved. Devices get it at the next sync.'
})

const remove = (hash: string) => act(async () => {
  await api.deleteHashListEntry(hash)
  return 'All entries for the hash are removed. Devices get the change at the next sync.'
})

onMounted(() => act(async () => ''))
</script>

<style scoped>
.card { background: #fff; border: 1px solid #e5e7eb; border-radius: 6px; padding: 1.5rem; margin-bottom: 1.5rem; }
form { display: grid; gap: 0.75rem; }
label { display: grid; gap: 0.25rem; max-width: 42rem; }
.table-scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: 0.5rem; border-bottom: 1px solid #e5e7eb; }
code { overflow-wrap: anywhere; font-size: 0.8rem; }
button { justify-self: start; }
.warning { color: #92400e; margin: 0; }
.muted { color: #6b7280; }
.error { color: #991b1b; }
</style>
