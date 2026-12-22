import { Encrypter } from 'age-encryption'

export type DeepScanVerdict = 'clean' | 'suspicious' | 'malicious' | 'unknown'

export interface DeepScanStatus {
  configured: boolean
  max_upload_mib: number
}

export interface DeepScanRecipient {
  service_id: string
  name: string
  age_recipient: string
}

export interface PresignedRequest {
  method: string
  url: string
  headers: Record<string, string>
  expires_at: string
}

export interface SubmissionRequest {
  sha256: string
  size: number
  encrypted_sha256: string
  encrypted_size: number
  source: 'manual'
  path: string
}

export type SubmissionResponse =
  | { status: 'known'; submission_id: string; verdict: DeepScanVerdict; report_id: string }
  | { status: 'upload'; submission_id: string; upload: PresignedRequest }
  | { status: 'pending' | 'pending_admin'; submission_id: string }
  | { status: 'rejected'; reason: string }

/** The server calls that an upload needs. */
export interface DeepScanApi {
  deepScanStatus(): Promise<DeepScanStatus>
  /** Returns null when the hash has no verdict. */
  deepScanVerdict(sha256: string): Promise<{ verdict: DeepScanVerdict } | null>
  deepScanRecipients(): Promise<DeepScanRecipient[]>
  submitDeepScan(request: SubmissionRequest): Promise<SubmissionResponse>
  confirmDeepScanUpload(submissionId: string): Promise<{ job_id: string }>
}

export type SubmitState = 'hashing' | 'encrypting' | 'uploading'

export type SubmitResult =
  | { kind: 'known'; verdict: DeepScanVerdict }
  | { kind: 'queued'; jobId: string }
  | { kind: 'pending' }

const MIB = 1024 * 1024
/** Number of waiting files in one answer. This is the maximum of the server. */
export const WAITING_LIMIT = 200

/** The browser sets these headers itself and refuses them from a script. */
const BROWSER_HEADERS = new Set(['host', 'content-length'])

export async function sha256Hex(blob: Blob): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', await blob.arrayBuffer())
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')
}

function encrypterFor(recipients: string[]): Encrypter {
  if (!recipients.length) {
    throw new Error('There is no analysis service. Enrol one in the deep scan settings.')
  }
  const encrypter = new Encrypter()
  for (const recipient of recipients) encrypter.addRecipient(recipient)
  return encrypter
}

/** Encrypts a file. The browser can keep the result on the disk. */
export async function encryptFor(recipients: string[], blob: Blob): Promise<Blob> {
  const stream = await encrypterFor(recipients).encrypt(blob.stream())
  return new Response(stream).blob()
}

async function encryptedSize(recipients: string[], size: number): Promise<number> {
  const stream = await encrypterFor(recipients).encrypt(new Blob([]).stream())
  return stream.size(size)
}

async function upload(request: PresignedRequest, body: Blob, send: typeof fetch): Promise<void> {
  const headers = Object.fromEntries(
    Object.entries(request.headers).filter(([name]) => !BROWSER_HEADERS.has(name.toLowerCase())),
  )
  let response: Response
  try {
    response = await send(request.url, {
      method: request.method,
      headers,
      body,
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
    })
  } catch {
    throw new Error(
      'The browser could not send the file to the object store. Make sure that the bucket has a CORS rule that permits PUT from this console, and that the store is available.',
    )
  }
  if (!response.ok) {
    throw new Error(`The object store refused the file (HTTP ${response.status}).`)
  }
}

/** Gets the host names of the devices. The pages show the device ID if this fails. */
export async function hostNames(
  api: { listDevices: () => Promise<{ id: string, hostname: string }[]> },
): Promise<Record<string, string>> {
  const devices = await api.listDevices().catch(() => [])
  return Object.fromEntries(devices.map(device => [device.id, device.hostname]))
}

/** Encrypts a file in the browser and puts it into the analysis queue. */
export async function submitFile(
  api: DeepScanApi,
  file: File,
  onState: (state: SubmitState) => void,
  send: typeof fetch = (...args) => fetch(...args),
): Promise<SubmitResult> {
  if (!file.size) throw new Error('The file is empty.')
  const status = await api.deepScanStatus()
  if (!status.configured) throw new Error('Deep scan is off on this server.')
  const recipients = (await api.deepScanRecipients()).map(service => service.age_recipient)
  const size = recipients.length ? await encryptedSize(recipients, file.size) : file.size
  if (size > status.max_upload_mib * MIB) {
    throw new Error(`The file is too large. The limit for the encrypted file is ${status.max_upload_mib} MiB.`)
  }

  onState('hashing')
  const sha256 = await sha256Hex(file)
  const known = await api.deepScanVerdict(sha256)
  // The server decides if a file with the verdict `unknown` needs a new upload.
  if (known && known.verdict !== 'unknown') return { kind: 'known', verdict: known.verdict }

  onState('encrypting')
  // A stream has no media type. A type adds a header that is not part of the signature.
  const encrypted = await encryptFor(recipients, file)
  const answer = await api.submitDeepScan({
    sha256,
    size: file.size,
    encrypted_sha256: await sha256Hex(encrypted),
    encrypted_size: encrypted.size,
    source: 'manual',
    path: file.name,
  })
  if (answer.status === 'known') return { kind: 'known', verdict: answer.verdict }
  if (answer.status === 'rejected') throw new Error(answer.reason)
  if (answer.status !== 'upload') return { kind: 'pending' }

  onState('uploading')
  await upload(answer.upload, encrypted, send)
  const { job_id: jobId } = await api.confirmDeepScanUpload(answer.submission_id)
  return { kind: 'queued', jobId }
}

export interface ReportSection {
  title: string
  lines: string[]
}

type Item = Record<string, unknown>

function items(value: unknown): Item[] {
  return Array.isArray(value)
    ? value.filter((item): item is Item => typeof item === 'object' && item !== null)
    : []
}

function part(value: unknown): Item {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Item : {}
}

function texts(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []
}

function text(value: unknown): string {
  return typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' ? String(value) : '?'
}

export function formatSize(bytes: unknown): string {
  if (typeof bytes !== 'number') return '?'
  if (bytes < 1024) return `${bytes} bytes`
  return bytes < MIB ? `${(bytes / 1024).toFixed(1)} KiB` : `${(bytes / MIB).toFixed(1)} MiB`
}

/**
 * Makes plain text from the details of a report.
 *
 * The details contain data from a possibly malicious file. Show the lines as text only, and
 * never as HTML or as links. A newer analysis service can add or remove parts.
 */
export function reportSections(details: unknown): ReportSection[] {
  const report = part(details)
  const run = part(report.dynamic)
  const type = part(report.file_type)
  const capa = part(report.capa)
  const line = (rows: unknown, format: (item: Item) => string) => items(rows).map(format)
  const place = (item: Item) => `${text(item.path)}:${text(item.line)}`
  const sections: ReportSection[] = [
    { title: 'Reasons', lines: line(report.reasons, item => `${text(item.verdict)}: ${text(item.message)} (${text(item.rule_id)})`) },
    { title: 'File type', lines: type.mime ? [`${text(type.mime)} (${text(type.format)})${type.packed === true ? ', packed' : ''}`] : [] },
    { title: 'Trusted signature', lines: report.trusted_signature ? [text(report.trusted_signature)] : [] },
    {
      title: 'Signatures',
      lines: line(report.signatures, item =>
        `${text(item.kind)} ${text(item.path)}: ${item.valid === true ? 'valid' : 'not valid'}${item.signer ? `, signer ${text(item.signer)}` : ''}`),
    },
    { title: 'YARA', lines: line(report.yara, item => `${text(item.rule)} in ${text(item.path)}`) },
    { title: 'ClamAV', lines: texts(report.clamav) },
    { title: 'Script findings', lines: line(report.script_findings, item => `${text(item.severity)}: ${text(item.rule)} at ${place(item)}${texts(item.hosts).length ? `, hosts ${texts(item.hosts).join(', ')}` : ''}`) },
    { title: 'ShellCheck', lines: line(report.shellcheck, item => `${text(item.level)} SC${text(item.code)} at ${place(item)}: ${text(item.message)}`) },
    { title: 'Capabilities', lines: line(capa.capabilities, item => `${text(item.name)}${texts(item.attack).length ? ` (${texts(item.attack).join(', ')})` : ''}`) },
    { title: 'Unpacked files', lines: line(report.unpacked, item => `${text(item.path)} (${formatSize(item.size)})  sha256 ${text(item.sha256)}`) },
    { title: 'Behavior', lines: run.exit ? [`Network: ${text(run.network_profile)}`, `End: ${text(run.exit)}`, `Tracer: ${text(run.tracer)}`] : [] },
    { title: 'Autostart changes', lines: line(run.persistence, item => `${text(item.kind)}: ${text(item.path)}`) },
    { title: 'Processes', lines: line(run.processes, item => `${text(item.pid)} (parent ${text(item.parent_pid)}, user ${text(item.uid)}): ${texts(item.argv).join(' ')}`) },
    { title: 'Changed files', lines: line(run.files, item => `${text(item.path)} (${formatSize(item.size)})${item.executable === true ? ', executable' : ''}`) },
    { title: 'Connections', lines: line(run.connections, item => `${text(item.address)} port ${text(item.port)} (process ${text(item.pid)})`) },
    { title: 'DNS names', lines: texts(run.dns_names) },
    { title: 'HTTP requests', lines: line(run.requests, item => `${text(item.method)} ${text(item.url)}: ${typeof item.status === 'number' ? item.status : 'no answer'}`) },
    { title: 'Limits', lines: [...line(report.limits, limit), ...line(run.limits, limit)] },
    { title: 'Tool errors', lines: [...line(report.tool_errors, toolError), ...line(run.tool_errors, toolError)] },
    { title: 'Notes', lines: texts(report.notes) },
  ]
  return sections.filter(section => section.lines.length)
}

export interface AiOpinion {
  verdict: string
  behaviors: string
  techniques: string
  explanation: string
  models: string
  problem: string
}

/**
 * Returns the opinion of AI, or `null` when the analysis service does not use AI.
 *
 * A sample can have an effect on the text. Show it as text only.
 */
export function aiOpinion(report: { details: unknown }): AiOpinion | null {
  const value = part(report.details).ai
  if (typeof value !== 'object' || value === null) return null
  const ai = part(value)
  const confidence = typeof ai.confidence_percent === 'number' ? ` (confidence ${ai.confidence_percent} %)` : ''
  return {
    verdict: typeof ai.verdict === 'string' ? `${ai.verdict}${confidence}` : 'none',
    behaviors: texts(ai.behaviors).map(name => name.replaceAll('_', ' ')).join(', '),
    techniques: texts(ai.techniques).join(', '),
    explanation: typeof ai.explanation === 'string' ? ai.explanation : '',
    models: [ai.classifier_model, ai.explainer_model].filter(name => typeof name === 'string').join(', '),
    problem: typeof ai.error === 'string'
      ? `${ai.verdict || ai.explanation ? 'A part of the opinion is missing' : 'AI was not available'}: ${ai.error}.`
      : '',
  }
}

const limit = (item: Item) => `${text(item.limit)}: ${text(item.subject)}`
const toolError = (item: Item) => `${text(item.tool)}: ${text(item.message)}`

export type UploadMode = 'off' | 'ask_admin' | 'auto'

export interface DeepScanPolicy {
  upload_quarantined?: UploadMode
  upload_unknown_executables?: boolean
  upload_scripts?: boolean
  max_upload_mib?: number
  unknown_script?: 'allow' | 'ask_user' | 'block'
  script_verdict_wait_secs?: number
}

export function policySummary(policy: DeepScanPolicy | null | undefined): string {
  const sources: string[] = []
  if (policy?.upload_quarantined === 'ask_admin') sources.push('quarantined files after a request')
  if (policy?.upload_quarantined === 'auto') sources.push('all quarantined files')
  if (policy?.upload_unknown_executables) sources.push('unknown programs')
  if (policy?.upload_scripts) sources.push('scripts of zorva-cli run-script')
  const summary = sources.join('; ') || 'off'
  return summary.charAt(0).toUpperCase() + summary.slice(1)
}

export interface DeepScanJob {
  job_id: string
  sha256: string
  state: 'queued' | 'leased' | 'done' | 'failed'
  source: string
  verdict: DeepScanVerdict | null
  attempts: number
  created_at: string
  updated_at: string
}

export interface DeepScanJobDetail extends DeepScanJob {
  network_profile: string
  last_error: string | null
  verdict_change: { verdict: DeepScanVerdict; reason: string; changed_by: string; changed_at: string } | null
  submissions: Array<{
    submission_id: string
    device_id: string | null
    admin_email: string | null
    source: string
    path: string | null
    created_at: string
  }>
  report: {
    report_id: string
    created_at: string
    verdict: DeepScanVerdict
    rule_verdict: DeepScanVerdict
    ai_verdict: DeepScanVerdict | null
    summary: string
    details: unknown
  } | null
}

export interface WaitingSubmission {
  submission_id: string
  sha256: string
  size: number
  device_id: string
  source: string
  path: string | null
  approval: 'pending' | 'requested' | 'uploaded'
  requested_by: string | null
  created_at: string
  request?: SampleRequestState | null
}

/** State of the last command that asked the device for the file. */
export interface SampleRequestState {
  state: 'queued' | 'delivered' | 'running' | 'succeeded' | 'failed' | 'expired'
  message: string | null
  expires_at: string
}

type RequestItem = Pick<WaitingSubmission, 'approval'> & Partial<Pick<WaitingSubmission, 'requested_by' | 'request'>>

/** Tells what occurred with the request for a file. */
export function requestText(item: RequestItem): string {
  if (item.approval !== 'requested') return 'Waiting'
  const by = `Requested by ${item.requested_by ?? 'an administrator'}.`
  switch (item.request?.state) {
    case undefined: return by
    case 'failed': return `The request failed: ${item.request?.message ?? 'the device gave no reason.'}`
    case 'expired': return 'The device did not get the request in time.'
    case 'succeeded': return 'The device accepted the request, but the server does not have the file yet.'
    default: return `${by} The device has until ${localTime(item.request?.expires_at)} to send the file.`
  }
}

/** Tells if a new request for the file is useful. */
export function canRequestAgain(item: RequestItem): boolean {
  return !['queued', 'delivered', 'running'].includes(item.request?.state ?? '')
}

export interface HashListEntry {
  sha256: string
  kind: 'allow' | 'deny'
  source: 'admin' | 'analysis' | 'lookup'
  expires_at?: string | null
  note?: string | null
  created_by?: string | null
  created_at: string
}

/** Tells who made a list entry. */
export function entrySource(entry: HashListEntry): string {
  if (entry.source === 'admin') return entry.created_by ?? 'Administrator'
  return entry.source === 'lookup' ? 'Public hash source' : 'Analysis'
}

export interface HashLists {
  version: number
  entries: HashListEntry[]
}

export interface AnalysisServiceStatus {
  backend: string
  backend_version: string
  dynamic_runs_enabled: boolean
  capacity: number
  running: number
  ai_models?: string[]
}

/** Describes the state of an analysis service in short lines. */
export function serviceStatus(status: AnalysisServiceStatus | null | undefined): string[] {
  if (!status) return ['No status yet']
  if (status.backend === 'unavailable') return [`Cannot run jobs: ${status.backend_version}`]
  const models = status.ai_models ?? []
  return [
    `Backend: ${status.backend} ${status.backend_version}`,
    `Runs: ${status.running} of ${status.capacity}`,
    `Starts samples: ${status.dynamic_runs_enabled ? 'yes' : 'no'}`,
    models.length ? `AI: on. A part of each report goes to the provider of ${models.join(' and ')}` : 'AI: off',
  ]
}

export interface AnalysisServiceSummary {
  service_id: string
  name: string
  status?: AnalysisServiceStatus | null
  last_seen: string | null
  revoked_at: string | null
  created_at: string
}

export interface DeepScanSettingsView {
  configured: boolean
  managed_by_environment: boolean
  endpoint: string | null
  region: string | null
  bucket: string | null
  addressing: 'path' | 'virtual-host'
  access_key_id: string | null
  has_secret: boolean
  max_upload_mib: number
  sample_retention_days: number
  artifact_retention_days: number
  updated_by: string | null
  updated_at: string | null
}

export interface DeepScanSettingsUpdate {
  endpoint: string
  region: string
  bucket: string
  addressing: 'path' | 'virtual-host'
  access_key_id: string
  secret_access_key?: string
  max_upload_mib: number
  sample_retention_days: number
  artifact_retention_days: number
}

export interface LookupSettingsView {
  circl: boolean
  malware_bazaar: boolean
  has_key: boolean
  updated_by: string | null
  updated_at: string | null
}

export interface LookupSettingsUpdate {
  circl: boolean
  malware_bazaar: boolean
  malware_bazaar_key?: string
}

/** Makes the new settings. Without a key, the server keeps the stored key. */
export function lookupUpdate(form: { circl: boolean; malware_bazaar: boolean }, key: string): LookupSettingsUpdate {
  const malware_bazaar_key = key.trim()
  return { ...form, ...(malware_bazaar_key ? { malware_bazaar_key } : {}) }
}

const STATE_LABELS: Record<string, string> = {
  queued: 'Waiting',
  leased: 'Running',
  done: 'Done',
  failed: 'Failed',
}

const SOURCE_LABELS: Record<string, string> = {
  quarantine: 'Quarantine',
  unknown_executable: 'Unknown program',
  script: 'Script',
  manual: 'Administrator',
}

export const stateLabel = (state: string): string => STATE_LABELS[state] ?? state
export const sourceLabel = (source: string): string => SOURCE_LABELS[source] ?? source

export function localTime(value: string | null | undefined): string {
  return value ? new Date(value).toLocaleString() : '—'
}

/** Returns the reason that the server gave, or a general text. */
export function errorText(error: unknown, fallback: string): string {
  const reason = part(part(error).data).detail
  if (typeof reason === 'string' && reason) {
    return reason[0]!.toUpperCase() + reason.slice(1) + (/[.!?]$/.test(reason) ? '' : '.')
  }
  const status = part(error).statusCode
  if (typeof status === 'number') return `${fallback} (HTTP ${status})`
  return error instanceof Error && error.message ? error.message : fallback
}
