<script setup lang="ts">
import type { DeviceRecord } from '~/types/mdm'

const props = defineProps<{ devices: DeviceRecord[], now: number }>()
const { authorizeFirewall } = useMdmApi()
const input = ref('')
const confirmation = ref('')
const busy = ref(false)
const output = ref('')
const failure = ref(false)

const preview = computed(() => {
  try {
    const review = JSON.parse(input.value)
    const device = props.devices.find(item => item.id === review.device_id && item.enrollment === 'enrolled')
    const name = review.facts.profile
    if (!device || !['domain', 'private', 'public'].includes(name) || !review.enrolled ||
        review.outcome.status !== 'ready' || review.facts.active_enabled !== false ||
        review.facts.persistent_enabled !== false || !/^[0-9a-f]{64}$/i.test(review.digest) ||
        !(Date.parse(review.expires_at) > props.now)) return null
    const profile = name[0].toUpperCase() + name.slice(1)
    return { device, review, profile, phrase: profile + ' ' + review.digest.slice(0, 8).toLowerCase() }
  } catch {
    return null
  }
})
watch(input, () => {
  confirmation.value = ''
  output.value = ''
  failure.value = false
})
async function approve() {
  const current = preview.value
  if (!current || busy.value || current.phrase !== confirmation.value) return
  busy.value = true
  failure.value = false
  try {
    const signed = await authorizeFirewall(current.device.id, current.review, confirmation.value)
    if (preview.value?.review.digest === current.review.digest) output.value = JSON.stringify(signed)
  } catch {
    failure.value = true
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <details class="card">
    <summary>Approve a local Windows Firewall review</summary>
    <p>Paste the review from the elevated Zorva CLI. Check the device ID and code with the local administrator.</p>
    <label>Review JSON
      <textarea v-model.trim="input" maxlength="16384" rows="3" :disabled="busy" spellcheck="false" />
    </label>
    <p v-if="input && !preview" role="alert">Get a fresh, eligible review from an enrolled Windows computer.</p>
    <form v-if="preview" @submit.prevent="approve">
      <p><strong>{{ preview.device.hostname }}</strong> ({{ preview.device.id }}) · {{ preview.profile }} profile · Off → On</p>
      <p>Remote access may stop. This approval expires at {{ new Date(preview.review.expires_at).toLocaleString() }}.
        The local administrator must confirm separately.</p>
      <label>Type <strong>{{ preview.phrase }}</strong> to authorize this review
        <input v-model="confirmation" autocomplete="off" :disabled="busy || !!output">
      </label>
      <button type="submit" :disabled="busy || !!output || confirmation !== preview.phrase">Sign approval</button>
      <p v-if="failure" role="alert">Approval failed. Check your session and request a new review.</p>
      <label v-if="output">Copy this signed approval to the waiting CLI
        <textarea readonly rows="4" :value="output" spellcheck="false" />
      </label>
    </form>
  </details>
</template>

<style scoped>
summary { cursor: pointer; font-weight: 600; }
details { overflow-wrap: anywhere; margin-block: 1rem; }
textarea, input { display: block; width: 100%; box-sizing: border-box; margin: .5rem 0; }
</style>
