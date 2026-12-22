import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { Decrypter, generateIdentity, identityToRecipient } from 'age-encryption'
import { aiOpinion, canRequestAgain, encryptFor, entrySource, errorText, hostNames, lookupUpdate, policySummary, reportSections, requestText, serviceStatus, sha256Hex, submitFile } from '../utils/deepScan.ts'

const hash = (bytes) => createHash('sha256').update(bytes).digest('hex')
const HASH = 'a'.repeat(64)
const CONTENT = new TextEncoder().encode('a strange program')

async function key() {
  const identity = await generateIdentity()
  return { identity, recipient: await identityToRecipient(identity) }
}

/** A server and an object store that record the calls. */
async function fakes(changes = {}) {
  const { identity, recipient } = await key()
  const calls = { submitted: [], confirmed: [], puts: [], states: [] }
  const api = {
    deepScanStatus: async () => ({ configured: true, max_upload_mib: 1 }),
    deepScanVerdict: async () => null,
    deepScanRecipients: async () => [{ service_id: 's', name: 'a', age_recipient: recipient }],
    submitDeepScan: async (request) => {
      calls.submitted.push(request)
      return {
        status: 'upload',
        submission_id: 'one',
        upload: {
          method: 'PUT',
          url: 'https://store.example/object?signature=x',
          headers: {
            host: 'store.example',
            'content-length': String(request.encrypted_size),
            'x-amz-checksum-sha256': 'signed',
          },
          expires_at: '2026-12-22T12:00:00Z',
        },
      }
    },
    confirmDeepScanUpload: async (id) => {
      calls.confirmed.push(id)
      return { job_id: 'job' }
    },
    ...changes.api,
  }
  const send = changes.send ?? (async (url, init) => {
    calls.puts.push({ url, init })
    return new Response(null, { status: 200 })
  })
  const run = (file) => submitFile(api, file, (state) => calls.states.push(state), send)
  return { calls, identity, run }
}

const file = (bytes = CONTENT) => new File([bytes], 'tool.bin')

test('the encrypted file decrypts to the source file', async () => {
  const first = await key()
  const second = await key()
  const encrypted = await encryptFor([first.recipient, second.recipient], new Blob([CONTENT]))
  for (const { identity } of [first, second]) {
    const decrypter = new Decrypter()
    decrypter.addIdentity(identity)
    const plain = await decrypter.decrypt(new Uint8Array(await encrypted.arrayBuffer()))
    assert.deepEqual(plain, CONTENT)
  }
  await assert.rejects(encryptFor([], new Blob([CONTENT])), /analysis service/)
})

test('a new file is encrypted, uploaded and confirmed', async () => {
  const { calls, identity, run } = await fakes()
  assert.deepEqual(await run(file()), { kind: 'queued', jobId: 'job' })
  const [request] = calls.submitted
  const { body } = calls.puts[0].init
  const bytes = new Uint8Array(await body.arrayBuffer())
  assert.equal(request.sha256, hash(CONTENT))
  assert.equal(request.size, CONTENT.length)
  assert.equal(request.encrypted_sha256, hash(bytes))
  assert.equal(request.encrypted_size, bytes.length)
  assert.equal(request.source, 'manual')
  assert.equal(request.path, 'tool.bin')
  assert.deepEqual(calls.confirmed, ['one'])
  assert.deepEqual(calls.states, ['hashing', 'encrypting', 'uploading'])
  const decrypter = new Decrypter()
  decrypter.addIdentity(identity)
  assert.deepEqual(await decrypter.decrypt(bytes), CONTENT)
})

test('a known hash is not uploaded', async () => {
  const known = { verdict: 'clean', report_id: 'r' }
  const early = await fakes({ api: { deepScanVerdict: async (sha256) => {
    assert.equal(sha256, hash(CONTENT))
    return known
  } } })
  assert.deepEqual(await early.run(file()), { kind: 'known', verdict: 'clean' })
  assert.deepEqual(early.calls.submitted, [])
  assert.deepEqual(early.calls.states, ['hashing'])
  // A report can arrive while the browser encrypts the file.
  const late = await fakes({ api: { submitDeepScan: async () => ({ status: 'known', submission_id: 'one', ...known }) } })
  assert.deepEqual(await late.run(file()), { kind: 'known', verdict: 'clean' })
  assert.deepEqual(late.calls.puts, [])
})

test('the browser sends only the signed headers', async () => {
  const { calls, run } = await fakes()
  await run(file())
  const { url, init } = calls.puts[0]
  assert.equal(url, 'https://store.example/object?signature=x')
  assert.equal(init.method, 'PUT')
  // The browser sets the host and the length itself, and refuses them from a script.
  assert.deepEqual(init.headers, { 'x-amz-checksum-sha256': 'signed' })
  assert.equal(init.body.type, '', 'a type adds a header that is not signed')
  assert.equal(init.credentials, 'omit')
  assert.equal(init.referrerPolicy, 'no-referrer')
})

test('a file larger than the limit is refused before encryption', async () => {
  const { calls, run } = await fakes()
  await assert.rejects(run(file(new Uint8Array(1024 * 1024 + 1))), /limit for the encrypted file is 1 MiB/)
  await assert.rejects(run(file(new Uint8Array(0))), /empty/)
  // The encrypted file is larger than the source file and has the same limit.
  await assert.rejects(run(file(new Uint8Array(1024 * 1024))), /limit for the encrypted file is 1 MiB/)
  assert.deepEqual(calls.submitted, [])
  assert.deepEqual(calls.states, [])
})

test('a bucket without CORS rule gives a clear message', async () => {
  const { calls, run } = await fakes({ send: async () => { throw new TypeError('Failed to fetch') } })
  await assert.rejects(run(file()), /CORS rule/)
  assert.deepEqual(calls.confirmed, [])
})

test('other answers have a clear result', async () => {
  const off = await fakes({ api: { deepScanStatus: async () => ({ configured: false, max_upload_mib: 200 }) } })
  await assert.rejects(off.run(file()), /Deep scan is off/)
  const none = await fakes({ api: { deepScanRecipients: async () => [] } })
  await assert.rejects(none.run(file()), /analysis service/)
  const pending = await fakes({ api: { submitDeepScan: async () => ({ status: 'pending', submission_id: 'one' }) } })
  assert.deepEqual(await pending.run(file()), { kind: 'pending' })
  const rejected = await fakes({ api: { submitDeepScan: async () => ({ status: 'rejected', reason: 'no' }) } })
  await assert.rejects(rejected.run(file()), /no/)
  const refused = await fakes({ send: async () => new Response(null, { status: 403 }) })
  await assert.rejects(refused.run(file()), /403/)
  assert.deepEqual(refused.calls.confirmed, [])
})

test('a file with the verdict unknown can be submitted again', async () => {
  const { calls, run } = await fakes({ api: { deepScanVerdict: async () => ({ verdict: 'unknown' }) } })
  assert.deepEqual(await run(file()), { kind: 'queued', jobId: 'job' })
  assert.equal(calls.puts.length, 1)
})

test('a sample request shows its result and can repeat after its end', () => {
  const item = (state, message = null) => ({
    approval: 'requested',
    requested_by: 'sam@example.org',
    request: state && { state, message, expires_at: '2026-12-29T12:00:00Z' },
  })
  assert.match(requestText(item('queued')), /^Requested by sam@example.org\. The device has until .+ to send the file\.$/)
  assert.equal(requestText(item('failed', 'The file is not in quarantine.')), 'The request failed: The file is not in quarantine.')
  assert.equal(requestText(item('expired')), 'The device did not get the request in time.')
  assert.equal(requestText(item('succeeded')), 'The device accepted the request, but the server does not have the file yet.')
  assert.equal(requestText(item(null)), 'Requested by sam@example.org.')
  assert.equal(requestText({ approval: 'pending', request: null }), 'Waiting')
  assert.deepEqual(
    [item('queued'), item('delivered'), item('running'), item('succeeded'), item('failed'), item('expired'), item(null), { approval: 'pending' }].map(canRequestAgain),
    [false, false, false, true, true, true, true, true],
  )
})

test('the hash agrees with a known value', async () => {
  assert.equal(
    await sha256Hex(new Blob(['abc'])),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  )
})

test('the report has a section for each finding and hides empty ones', () => {
  const sections = reportSections({
    reasons: [{ rule_id: 'yara.linux_cron', verdict: 'malicious', message: 'YARA rule linux_cron' }],
    file_type: { mime: 'application/x-executable', format: 'elf', packed: true },
    unpacked: [{ path: 'usr/bin/a', size: 2048, sha256: 'ab' }],
    signatures: [{ kind: 'rpm', path: 'a.rpm', valid: false, signer: null }],
    clamav: [],
    dynamic: {
      network_profile: 'simulated',
      exit: 'time limit',
      tracer: 'bpftrace',
      processes: [{ pid: 7, parent_pid: 1, uid: 1000, argv: ['/bin/sh', '-c', 'id'] }],
      persistence: [{ kind: 'cron', path: '/etc/cron.d/a' }],
      connections: [{ pid: 7, address: '192.0.2.1', port: 443 }],
      requests: [{ method: 'GET', url: 'http://example.test/x', status: null, size: 0 }],
    },
  })
  const lines = Object.fromEntries(sections.map(section => [section.title, section.lines]))
  assert.deepEqual(lines['Reasons'], ['malicious: YARA rule linux_cron (yara.linux_cron)'])
  assert.deepEqual(lines['File type'], ['application/x-executable (elf), packed'])
  assert.deepEqual(lines['Unpacked files'], ['usr/bin/a (2.0 KiB)  sha256 ab'])
  assert.deepEqual(lines['Signatures'], ['rpm a.rpm: not valid'])
  assert.deepEqual(lines['Behavior'], ['Network: simulated', 'End: time limit', 'Tracer: bpftrace'])
  assert.deepEqual(lines['Processes'], ['7 (parent 1, user 1000): /bin/sh -c id'])
  assert.deepEqual(lines['Autostart changes'], ['cron: /etc/cron.d/a'])
  assert.deepEqual(lines['Connections'], ['192.0.2.1 port 443 (process 7)'])
  assert.deepEqual(lines['HTTP requests'], ['GET http://example.test/x: no answer'])
  assert.equal(lines['ClamAV'], undefined)
})

test('the opinion of AI is separate from the result of the rules', () => {
  const report = {
    verdict: 'suspicious', rule_verdict: 'clean', ai_verdict: 'malicious',
    details: { ai: {
      classifier_model: 'a/classifier', explainer_model: 'b/explainer', verdict: 'malicious', confidence_percent: 91,
      behaviors: ['persistence', 'download_and_start'], explanation: '<b>Adds</b> a cron entry.', techniques: ['T1053.003'], error: null,
    } },
  }
  assert.deepEqual(aiOpinion(report), {
    verdict: 'malicious (confidence 91 %)', behaviors: 'persistence, download and start', techniques: 'T1053.003',
    explanation: '<b>Adds</b> a cron entry.', models: 'a/classifier, b/explainer', problem: '',
  })
  assert.equal(aiOpinion({ details: { reasons: [] } }), null)
  assert.equal(aiOpinion({ details: null }), null)
  const failed = aiOpinion({ details: { ai: { error: 'the model refused the question', verdict: null } } })
  assert.equal(failed.verdict, 'none')
  assert.equal(failed.problem, 'AI was not available: the model refused the question.')
  const half = aiOpinion({ details: { ai: { error: 'the model refused the question', verdict: 'clean' } } })
  assert.equal(half.problem, 'A part of the opinion is missing: the model refused the question.')
})

test('the status of an analysis service shows where data goes', () => {
  const status = {
    backend: 'firecracker', backend_version: '1.19.0', cpu_set: '36-39', cpu_set_isolated: true, smt_exposure: [],
    dynamic_runs_enabled: true, capacity: 2, running: 1, ai_models: ['a/classifier', 'b/explainer'],
  }
  assert.deepEqual(serviceStatus(status), [
    'Backend: firecracker 1.19.0', 'Runs: 1 of 2', 'Starts samples: yes',
    'AI: on. A part of each report goes to the provider of a/classifier and b/explainer',
  ])
  assert.deepEqual(serviceStatus({ ...status, ai_models: undefined, dynamic_runs_enabled: false }).slice(2), ['Starts samples: no', 'AI: off'])
  assert.deepEqual(serviceStatus({ ...status, backend: 'unavailable', backend_version: 'no KVM' }), ['Cannot run jobs: no KVM'])
  assert.deepEqual(serviceStatus(null), ['No status yet'])
})

test('a list entry shows who made it', () => {
  const entry = { sha256: HASH, kind: 'allow', created_at: '2026-12-22T00:00:00Z' }
  assert.equal(entrySource({ ...entry, source: 'admin', created_by: 'sam@example.org' }), 'sam@example.org')
  assert.equal(entrySource({ ...entry, source: 'admin' }), 'Administrator')
  assert.equal(entrySource({ ...entry, source: 'analysis' }), 'Analysis')
  assert.equal(entrySource({ ...entry, source: 'lookup' }), 'Public hash source')
})

test('an empty MalwareBazaar key keeps the stored key', () => {
  const form = { circl: true, malware_bazaar: true }
  assert.deepEqual(lookupUpdate(form, ' '), form)
  assert.deepEqual(lookupUpdate(form, ' key '), { ...form, malware_bazaar_key: 'key' })
})

test('an unknown report format does not break the page', () => {
  for (const details of [null, 'text', [], {}, { reasons: 'x', dynamic: 4, unpacked: [null, 7] }, { yara: [{}] }]) {
    assert.ok(Array.isArray(reportSections(details)))
  }
})

test('a message of the server is a sentence', () => {
  const problem = detail => ({ statusCode: 409, data: { detail } })
  assert.equal(errorText(problem('the agent is too old'), 'Failed.'), 'The agent is too old.')
  assert.equal(errorText(problem('Too large.'), 'Failed.'), 'Too large.')
  assert.equal(errorText({ statusCode: 502 }, 'Failed.'), 'Failed. (HTTP 502)')
})

test('a failed device list does not break the page', async () => {
  const devices = [{ id: 'one', hostname: 'office-laptop' }]
  assert.deepEqual(await hostNames({ listDevices: async () => devices }), { one: 'office-laptop' })
  assert.deepEqual(await hostNames({ listDevices: async () => { throw new Error('off') } }), {})
})

test('the policy of a device has a short text', () => {
  assert.equal(policySummary(null), 'Off')
  assert.equal(policySummary({ upload_quarantined: 'off', upload_unknown_executables: false }), 'Off')
  assert.equal(
    policySummary({ upload_quarantined: 'ask_admin', upload_unknown_executables: true }),
    'Quarantined files after a request; unknown programs',
  )
  assert.equal(policySummary({ upload_quarantined: 'auto' }), 'All quarantined files')
  assert.equal(policySummary({ upload_scripts: true }), 'Scripts of zorva-cli run-script')
})
