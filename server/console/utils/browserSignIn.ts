type BrowserSignIn = {
  id: string
  publicKey: string
  privateKey: CryptoKey
}

function base64(bytes: ArrayBuffer) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
}

async function credentials(mode: IDBTransactionMode, operation: (store: IDBObjectStore) => IDBRequest) {
  const database = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open('zorva-sign-in', 1)
    request.onupgradeneeded = () => request.result.createObjectStore('credentials')
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
  try {
    return await new Promise<BrowserSignIn | undefined>((resolve, reject) => {
      const transaction = database.transaction('credentials', mode)
      const request = operation(transaction.objectStore('credentials'))
      transaction.oncomplete = () => resolve(request.result)
      transaction.onabort = () => reject(transaction.error)
    })
  } finally {
    database.close()
  }
}

export function loadBrowserSignIn() {
  return credentials('readonly', store => store.get('owner'))
}

export async function prepareBrowserSignIn() {
  const saved = await loadBrowserSignIn()
  if (saved) return saved

  const keys = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
  const credential = {
    id: crypto.randomUUID(),
    publicKey: base64(await crypto.subtle.exportKey('raw', keys.publicKey)),
    privateKey: keys.privateKey,
  }
  try {
    // Save before submitting the one-time setup code so a lost response cannot strand the account.
    await credentials('readwrite', store => store.add(credential, 'owner'))
    return credential
  } catch (error) {
    // Another setup tab may have saved a credential while this tab generated its key.
    const existing = await loadBrowserSignIn()
    if (existing) return existing
    throw error
  }
}

export async function signBrowserChallenge(credential: BrowserSignIn, challenge: string) {
  const message = new TextEncoder().encode(challenge)
  return base64(await crypto.subtle.sign('Ed25519', credential.privateKey, message))
}
