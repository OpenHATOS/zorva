<script setup lang="ts">
import type { LookupSettingsView } from '~/utils/deepScan'

const api = useMdmApi()
const current = ref<LookupSettingsView | null>(null)
const form = reactive({ circl: false, malware_bazaar: false })
const key = ref('')
const busy = ref(false)
const failed = ref(false)
const message = ref('')

function show(settings: LookupSettingsView) {
  current.value = settings
  form.circl = settings.circl
  form.malware_bazaar = settings.malware_bazaar
  key.value = ''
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

const load = () => act(async () => {
  show(await api.getLookupSettings())
  return ''
})

const save = () => act(async () => {
  show(await api.putLookupSettings(lookupUpdate(form, key.value)))
  return 'Public hash sources saved. Entries from before the change stay until they end.'
})

onMounted(load)
</script>

<template>
  <section aria-labelledby="deep-scan-lookups-title">
    <h3 id="deep-scan-lookups-title">Public hash sources</h3>
    <p>
      When a device reports a file, the server can ask public sources about the hash of the file. This also occurs when
      the device waits for a request before it sends the file. If a source knows the file, an upload is frequently not
      necessary. The hashes of files from all organizations on this server then go to that source.
      The file, the device and the path do not.
    </p>
    <form v-if="current" @submit.prevent="save">
      <fieldset :disabled="busy">
        <legend>Sources</legend>
        <label class="check"><input v-model="form.circl" type="checkbox"> CIRCL hashlookup (known files)</label>
        <label class="check"><input v-model="form.malware_bazaar" type="checkbox"> MalwareBazaar (malware)</label>
        <label>MalwareBazaar key
          <input v-model="key" type="password" autocomplete="new-password" :required="form.malware_bazaar && !current.has_key" :disabled="!form.malware_bazaar" :placeholder="current.has_key ? 'Stored. Leave empty to keep it.' : ''">
        </label>
        <p class="muted">
          The key is free at abuse.ch. Commercial use can need a subscription. If you turn MalwareBazaar off, the server
          removes the key.
        </p>
        <div><button type="submit">{{ busy ? 'Saving…' : 'Save hash sources' }}</button></div>
      </fieldset>
    </form>
    <button v-else-if="failed" type="button" @click="load">Try again</button>
    <p v-if="message" :class="{ error: failed }" :role="failed ? 'alert' : 'status'">{{ message }}</p>
  </section>
</template>

<style scoped>
fieldset { border: 0; padding: 0; display: grid; gap: 0.75rem; }
label { display: grid; gap: 0.25rem; max-width: 32rem; }
.check { display: flex; align-items: center; gap: 0.5rem; }
.muted { color: #6b7280; }
.error { color: #991b1b; }
</style>
