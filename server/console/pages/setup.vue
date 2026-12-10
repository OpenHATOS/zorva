<template>
  <section class="auth-card">
    <h1>Create your Owner account</h1>
    <p class="subtitle">
      Use the one-time setup code from your server to finish setting up Zorva.
    </p>

    <p v-if="errorMessage" class="error" role="alert">
      {{ errorMessage }}
    </p>

    <form class="setup-form" @submit.prevent="submitBootstrap">
      <label>
        Setup code
        <input v-model="token" type="password" required autocomplete="one-time-code">
      </label>
      <details class="setup-help">
        <summary>Where do I find my setup code?</summary>
        <p>Open a terminal on the computer that runs the Zorva server. If the server is remote, connect to it with SSH first.</p>
        <p>For a Podman Quadlet installation, use this command.</p>
        <pre><code>sudo journalctl -u zorva-server --grep="single-use" -n 1 --no-pager -o cat</code></pre>
        <p>Find <code>/setup?token=</code> in the log. Copy the text after <code>token=</code>, up to the closing quote, into the Setup code field.</p>
        <p>For other installations, look in the Zorva server's startup logs. The code works once and expires after one hour. If it expires before you create the Owner account, restart the server to get a new code.</p>
      </details>
      <label>
        Email address
        <input v-model="email" type="email" required autocomplete="email">
      </label>
      <label>
        Your name
        <input v-model="displayName" type="text" required autocomplete="name">
      </label>
      <p class="subtitle">
        Use this browser to sign in again. Clearing its site data removes your sign-in key.
      </p>
      <details>
        <summary>Use an existing sign-in key</summary>
        <label>
          Credential ID
          <input v-model="credentialId" type="text">
        </label>
        <label>
          Ed25519 public key (Base64)
          <input v-model="publicKeyB64" type="text">
        </label>
      </details>
      <button type="submit" :disabled="busy">
        {{ busy ? 'Creating account…' : 'Create Owner account' }}
      </button>
    </form>
  </section>
</template>

<script setup lang="ts">
import { prepareBrowserSignIn } from '../utils/browserSignIn'

const { completeBootstrap } = useMdmApi()
const route = useRoute()
const router = useRouter()

const token = ref(typeof route.query.token === 'string' ? route.query.token : '')
const email = ref('')
const displayName = ref('')
const credentialId = ref('')
const publicKeyB64 = ref('')
const busy = ref(false)
const errorMessage = ref<string | null>(null)

async function submitBootstrap() {
  busy.value = true
  errorMessage.value = null
  try {
    const id = credentialId.value.trim()
    const publicKey = publicKeyB64.value.trim()
    if (Boolean(id) !== Boolean(publicKey)) {
      throw new Error('Enter both the credential ID and public key to use an existing sign-in key.')
    }
    const credential = id
      ? { id, publicKey }
      : await prepareBrowserSignIn().catch(() => {
        throw new Error('This browser could not save a sign-in key. Use a current browser with site storage enabled.')
      })
    await completeBootstrap({
      token: token.value.trim(),
      email: email.value.trim(),
      display_name: displayName.value.trim(),
      credential_id: credential.id,
      public_key_b64: credential.publicKey,
      label: id ? null : 'Browser sign-in',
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
.setup-form input,
.setup-form button {
  border: 1px solid #9ca7b4;
  border-radius: 0.375rem;
  font: inherit;
  padding: 0.625rem 0.75rem;
}

.setup-form button {
  background: #18273b;
  color: white;
  cursor: pointer;
}

.setup-form button:disabled {
  opacity: 0.65;
  cursor: wait;
}

.setup-form summary {
  cursor: pointer;
  width: fit-content;
}

.setup-form details label {
  margin-top: 0.75rem;
}

.setup-help p {
  margin: 0.65rem 0;
}

.setup-help pre {
  margin: 0.5rem 0;
  padding: 0.75rem;
  border: 1px solid #c4ccd5;
  border-radius: 0.375rem;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.error {
  color: #cf222e;
  margin-bottom: 1rem;
}
</style>
