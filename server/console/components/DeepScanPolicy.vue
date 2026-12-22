<script setup lang="ts">
import type { DeviceSpec } from '~/types/mdm'
import type { DeepScanPolicy, UploadMode } from '~/utils/deepScan'

const props = defineProps<{ deviceId: string; policy: DeepScanPolicy | null; canEdit: boolean }>()
const emit = defineEmits<{ saved: [spec: DeviceSpec] }>()
const { updateDeepScanPolicy } = useMdmApi()

const quarantined = ref<UploadMode>('off')
const unknownPrograms = ref(false)
const maxUpload = ref(200)
const busy = ref(false)
const failed = ref(false)
const message = ref('')

watch(() => props.policy, (policy) => {
  quarantined.value = policy?.upload_quarantined ?? 'off'
  unknownPrograms.value = policy?.upload_unknown_executables ?? false
  maxUpload.value = policy?.max_upload_mib ?? 200
}, { immediate: true, deep: true })

const valid = computed(() => Number.isInteger(maxUpload.value) && maxUpload.value >= 1 && maxUpload.value <= 4096)

async function save() {
  if (!props.canEdit || busy.value || !valid.value) return
  busy.value = true
  failed.value = false
  message.value = ''
  try {
    // The other values of the policy stay as they are.
    const spec = await updateDeepScanPolicy(props.deviceId, {
      ...props.policy,
      upload_quarantined: quarantined.value,
      upload_unknown_executables: unknownPrograms.value,
      max_upload_mib: maxUpload.value,
    })
    message.value = 'Deep scan settings saved. The device gets them at its next sync.'
    emit('saved', spec)
  } catch (error) {
    failed.value = true
    message.value = errorText(error, 'Could not save the deep scan settings.')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form class="policy" @submit.prevent="save">
    <p>Files that this device sends now: <strong>{{ policySummary(policy) }}</strong></p>
    <p class="muted">The device user sees these settings and each upload. Deep scan needs a Linux device with endpoint protection.</p>
    <fieldset :disabled="!canEdit || busy">
      <legend class="visually-hidden">Deep scan policy</legend>
      <label>Quarantined files
        <select v-model="quarantined">
          <option value="off">Do not send</option>
          <option value="ask_admin">Send after an administrator requests the file</option>
          <option value="auto">Send all</option>
        </select>
      </label>
      <label><input v-model="unknownPrograms" type="checkbox"> Send unknown programs that start in a watched folder</label>
      <label>Largest file (MiB)
        <input v-model.number="maxUpload" type="number" min="1" max="4096" step="1">
      </label>
      <p v-if="!valid" class="error" role="alert">Use a whole number from 1 to 4096.</p>
      <button type="submit" :disabled="!valid">{{ busy ? 'Saving…' : 'Save deep scan settings' }}</button>
    </fieldset>
    <p v-if="!canEdit">Only an Owner or Admin can change these settings.</p>
    <p v-if="message" :class="{ error: failed }" :role="failed ? 'alert' : 'status'">{{ message }}</p>
  </form>
</template>

<style scoped>
fieldset { border: 0; padding: 0; margin: 0.75rem 0; display: grid; gap: 0.75rem; }
label { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
p { margin: 0.25rem 0; }
button { justify-self: start; }
.muted { color: #6b7280; }
.error { color: #991b1b; }
.visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
</style>
