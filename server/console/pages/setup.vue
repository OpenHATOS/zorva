<template>
  <section class="auth-card">
    <h1>Initial Admin Bootstrap</h1>
    <p class="subtitle">
      Enter the one-time setup token printed in <code>zorva-server</code> startup logs to create the first Owner account.
    </p>

    <p v-if="errorMessage" class="error">
      {{ errorMessage }}
    </p>

    <form class="setup-form" @submit.prevent="submitBootstrap">
      <label>
        Bootstrap Token
        <input v-model="token" type="password" required autocomplete="one-time-code">
      </label>
      <label>
        Owner Email
        <input v-model="email" type="email" required placeholder="admin@example.com">
      </label>
      <label>
        Display Name
        <input v-model="displayName" type="text" required placeholder="Fleet Owner">
      </label>
      <label>
        Passkey Credential ID
        <input v-model="credentialId" type="text" required placeholder="cred-owner-1">
      </label>
      <label>
        Ed25519 Public Key (Base64)
        <input v-model="publicKeyB64" type="text" required placeholder="Base64 32-byte key">
      </label>
      <label>
        Passkey Label (optional)
        <input v-model="label" type="text" placeholder="Workstation Security Key">
      </label>
      <button type="submit" :disabled="busy">
        {{ busy ? 'Creating Owner...' : 'Complete Bootstrap' }}
      </button>
    </form>
  </section>
</template>

<script setup lang="ts">
const { completeBootstrap } = useMdmApi()
const route = useRoute()
const router = useRouter()

const token = ref(typeof route.query.token === 'string' ? route.query.token : '')
const email = ref('')
const displayName = ref('')
const credentialId = ref('')
const publicKeyB64 = ref('')
const label = ref('')
const busy = ref(false)
const errorMessage = ref<string | null>(null)

async function submitBootstrap() {
  busy.value = true
  errorMessage.value = null
  try {
    await completeBootstrap({
      token: token.value.trim(),
      email: email.value.trim(),
      display_name: displayName.value.trim(),
      credential_id: credentialId.value.trim(),
      public_key_b64: publicKeyB64.value.trim(),
      label: label.value.trim() || null,
    })
    await router.push('/')
  } catch (err: unknown) {
    errorMessage.value = err instanceof Error ? err.message : 'Bootstrap failed.'
  } finally {
    busy.value = false
  }
}
</script>

<style scoped>
.auth-card {
  max-width: 520px;
  margin: 2rem auto;
  padding: 1.5rem;
  border: 1px solid #d0d7de;
  border-radius: 8px;
}
.subtitle {
  color: #57606a;
  margin-bottom: 1rem;
}
.setup-form {
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
}
.setup-form label {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  font-weight: 500;
}
.error {
  color: #cf222e;
  margin-bottom: 1rem;
}
</style>
