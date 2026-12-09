<template>
  <section class="auth-card">
    <h1>Administrator Sign In</h1>
    <p class="subtitle">
      Authenticate with a registered passkey or your organization's OIDC identity provider.
    </p>

    <p v-if="errorMessage" class="error">
      {{ errorMessage }}
    </p>

    <div class="auth-actions">
      <button type="button" :disabled="busy" @click="signInWithOidc">
        {{ busy ? 'Redirecting...' : 'Sign in with SSO (OIDC)' }}
      </button>
    </div>

    <form class="passkey-form" @submit.prevent="submitPasskeyAssertion">
      <h2>Passkey Sign In</h2>
      <label>
        Credential ID
        <input v-model="credentialId" type="text" required placeholder="cred-...">
      </label>
      <label>
        Ed25519 Signature (Base64)
        <input v-model="signatureB64" type="text" required placeholder="Base64 signature">
      </label>
      <button type="submit" :disabled="busy">
        Verify Passkey
      </button>
    </form>

    <p class="setup-link">
      First time deploying Zorva? <NuxtLink to="/setup">Complete initial admin bootstrap</NuxtLink>.
    </p>
  </section>
</template>

<script setup lang="ts">
const { startOidcLogin, startPasskeyLogin, finishPasskeyLogin } = useMdmApi()
const router = useRouter()

const busy = ref(false)
const errorMessage = ref<string | null>(null)
const credentialId = ref('')
const signatureB64 = ref('')

async function signInWithOidc() {
  busy.value = true
  errorMessage.value = null
  try {
    const res = await startOidcLogin()
    window.location.href = res.auth_url
  } catch (err: unknown) {
    errorMessage.value = err instanceof Error ? err.message : 'Unable to start OIDC login.'
  } finally {
    busy.value = false
  }
}

async function submitPasskeyAssertion() {
  busy.value = true
  errorMessage.value = null
  try {
    const challenge = await startPasskeyLogin()
    await finishPasskeyLogin({
      challenge_id: challenge.challenge_id,
      credential_id: credentialId.value.trim(),
      signature_b64: signatureB64.value.trim(),
    })
    await router.push('/')
  } catch (err: unknown) {
    errorMessage.value = err instanceof Error ? err.message : 'Passkey verification failed.'
  } finally {
    busy.value = false
  }
}
</script>

<style scoped>
.auth-card {
  max-width: 480px;
  margin: 2rem auto;
  padding: 1.5rem;
  border: 1px solid #d0d7de;
  border-radius: 8px;
}
.subtitle {
  color: #57606a;
  margin-bottom: 1rem;
}
.auth-actions {
  margin-bottom: 1.5rem;
}
.passkey-form {
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
}
.passkey-form label {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  font-weight: 500;
}
.error {
  color: #cf222e;
  margin-bottom: 1rem;
}
.setup-link {
  margin-top: 1.25rem;
  font-size: 0.9rem;
}
</style>
