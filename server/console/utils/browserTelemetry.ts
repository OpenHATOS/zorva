export type BrowserTelemetryKind =
  | 'exception'
  | 'unhandled_rejection'
  | 'console_error'
  | 'failed_request'
  | 'asset_error'
  | 'rum'

export interface BrowserTelemetryEvent {
  kind: BrowserTelemetryKind
  message?: string
  route?: string
  method?: string
  status?: number
  duration_ms?: number
  request_id?: string
  name?: string
  value?: number
  unit?: string
  stack?: string[]
  build?: string
}

export const MAX_BATCH_EVENTS = 10
export const MAX_QUEUE = 50
export const MAX_EVENTS_PER_MINUTE = 30
export const DEDUPE_WINDOW_MS = 60_000
const MAX_MESSAGE_CHARS = 400
const MAX_FRAME_CHARS = 240
const MAX_STACK_FRAMES = 12
const SAFE_TOKEN = /^[A-Za-z0-9._:-]+$/
const VALID_KINDS: Record<BrowserTelemetryKind, true> = {
  exception: true,
  unhandled_rejection: true,
  console_error: true,
  failed_request: true,
  asset_error: true,
  rum: true,
}

function isIdSegment(segment: string) {
  if (!segment) return false
  if (/^\d+$/.test(segment)) return true
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment)) return true
  return /^[0-9a-f]{16,}$/i.test(segment)
}

export function sanitizeRoute(input: string | undefined | null): string {
  if (!input) return '/'
  let path = String(input).trim()
  if (!path) return '/'
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) {
    try {
      path = new URL(path).pathname
    } catch {
      path = path.split(/[?#]/)[0]
    }
  } else {
    path = path.split(/[?#]/)[0]
    if (!path.startsWith('/')) path = `/${path}`
  }
  const segments = path.split('/').map(segment => isIdSegment(segment) ? ':id' : segment)
  let result = segments.join('/')
  if (!result.startsWith('/')) result = `/${result}`
  return result.slice(0, 160)
}

export function scrubText(input: string | undefined | null, max = MAX_MESSAGE_CHARS): string {
  let value = String(input ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
  value = value.replace(/https?:\/\/[^\s"'`]+/gi, '[url]')
  value = value.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [redacted]')
  value = value.replace(/\b(cookie|csrf(?:_token)?|token|password|passkey|authorization|secret|enrollment(?:_code)?)\s*[:=]\s*[^\s,;]+/gi, '$1=[redacted]')
  value = value.replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[email]')
  value = value.replace(/\?[^\s"'`]+/g, '?[redacted]')
  return value.slice(0, max)
}

function frameText(line: string): string | null {
  const raw = line.trim().split(/[?#]/)[0].trim()
  if (!raw) return null
  let functionName = ''
  let file = ''
  let lineNumber = ''
  let column = ''
  const v8 = raw.match(/^(?:at\s+)?(?:(.*?)\s+\()?(.+?):(\d+):(\d+)\)?$/)
  if (v8) {
    const fn = (v8[1] ?? '').replace(/^async\s+/, '').trim()
    functionName = SAFE_TOKEN.test(fn) ? fn : scrubText(fn, 80)
    file = v8[2].replace(/^.*[\\/]/, '')
    lineNumber = v8[3]
    column = v8[4]
  } else {
    const simple = raw.match(/^(?:(.*)@)?(.+):(\d+):(\d+)$/)
    if (!simple) return null
    const fn = (simple[1] ?? '').trim()
    functionName = fn && SAFE_TOKEN.test(fn) ? fn : scrubText(fn, 80)
    file = simple[2].replace(/^.*[\\/]/, '')
    lineNumber = simple[3]
    column = simple[4]
  }
  if (!file || !lineNumber || !column) return null
  const sanitizedFile = file.replace(/[^\w.@-]/g, '')
  if (!sanitizedFile) return null
  const frame = `${functionName ? `${functionName}@` : ''}${sanitizedFile}:${lineNumber}:${column}`
  return frame.slice(0, MAX_FRAME_CHARS)
}

export function sanitizeStack(stack: string | string[] | undefined | null): string[] | undefined {
  if (!stack) return undefined
  const lines = Array.isArray(stack) ? stack : String(stack).split(/\r?\n/)
  const frames: string[] = []
  for (const line of lines) {
    const frame = frameText(line)
    if (frame) frames.push(frame)
    if (frames.length >= MAX_STACK_FRAMES) break
  }
  return frames.length ? frames : undefined
}

export function sanitizeEvent(raw: BrowserTelemetryEvent): BrowserTelemetryEvent | null {
  if (!raw || VALID_KINDS[raw.kind] !== true) return null
  const event: BrowserTelemetryEvent = { kind: raw.kind }
  if (raw.message) {
    const message = scrubText(raw.message)
    if (message) event.message = message
  }
  if (raw.route) event.route = sanitizeRoute(raw.route)
  if (raw.method) {
    const method = raw.method.trim().toUpperCase()
    if (/^[A-Z]{1,16}$/.test(method)) event.method = method
  }
  if (typeof raw.status === 'number' && Number.isInteger(raw.status) && raw.status >= 100 && raw.status <= 599) {
    event.status = raw.status
  }
  if (typeof raw.duration_ms === 'number' && Number.isFinite(raw.duration_ms) && raw.duration_ms >= 0 && raw.duration_ms <= 3_600_000) {
    event.duration_ms = Math.round(raw.duration_ms)
  }
  if (raw.request_id) {
    const requestId = raw.request_id.trim()
    if (requestId.length <= 128 && SAFE_TOKEN.test(requestId)) event.request_id = requestId
  }
  if (raw.name) {
    const name = raw.name.trim()
    if (name.length <= 64 && SAFE_TOKEN.test(name)) event.name = name
  }
  if (typeof raw.value === 'number' && Number.isFinite(raw.value) && Math.abs(raw.value) <= 1e12) {
    event.value = raw.value
  }
  if (raw.unit) {
    const unit = raw.unit.trim()
    if (unit.length <= 16 && SAFE_TOKEN.test(unit)) event.unit = unit
  }
  if (raw.stack) {
    const stack = sanitizeStack(raw.stack)
    if (stack) event.stack = stack
  }
  if (raw.build) {
    const build = raw.build.trim()
    if (build.length <= 64 && SAFE_TOKEN.test(build)) event.build = build
  }
  if (event.kind === 'rum' && (!event.name || event.value === undefined)) return null
  return event
}

function dedupeKey(event: BrowserTelemetryEvent) {
  return [event.kind, event.message ?? '', event.route ?? '', event.method ?? '', event.status ?? '', event.name ?? '', event.value ?? ''].join('|')
}

export class BrowserTelemetryBuffer {
  private queue: BrowserTelemetryEvent[] = []
  private seen = new Map<string, number>()
  private eventTimes: number[] = []
  private readonly maxBatch: number

  constructor(maxBatch = MAX_BATCH_EVENTS) {
    this.maxBatch = maxBatch
  }

  private prune(now: number) {
    for (const [key, time] of this.seen) {
      if (now - time >= DEDUPE_WINDOW_MS) this.seen.delete(key)
    }
    this.eventTimes = this.eventTimes.filter(time => now - time < DEDUPE_WINDOW_MS)
  }

  push(raw: BrowserTelemetryEvent, now = Date.now()): boolean {
    const event = sanitizeEvent(raw)
    if (!event) return false
    this.prune(now)
    const key = dedupeKey(event)
    if (this.seen.has(key)) return false
    if (this.eventTimes.length >= MAX_EVENTS_PER_MINUTE) return false
    if (this.queue.length >= MAX_QUEUE) return false
    this.seen.set(key, now)
    this.eventTimes.push(now)
    this.queue.push(event)
    return true
  }

  takeBatch(): BrowserTelemetryEvent[] {
    return this.queue.splice(0, this.maxBatch)
  }

  size() {
    return this.queue.length
  }

  clear() {
    this.queue = []
    this.seen.clear()
    this.eventTimes = []
  }
}

function errorMessage(error: unknown) {
  if (error instanceof Error) return error.message
  if (typeof error === 'string') return error
  if (error && typeof error === 'object') {
    const value = error as { message?: unknown }
    if (typeof value.message === 'string') return value.message
  }
  return '[object]'
}

function consoleArgument(value: unknown) {
  if (typeof value === 'string') return value
  if (value instanceof Error) return value.message
  return '[object]'
}

export class BrowserTelemetryClient {
  private readonly buffer: Pick<BrowserTelemetryBuffer, 'push'>
  private readonly now: () => number

  constructor(buffer: Pick<BrowserTelemetryBuffer, 'push'>, now: () => number = Date.now) {
    this.buffer = buffer
    this.now = now
  }

  private capture(event: BrowserTelemetryEvent) {
    try {
      this.buffer.push(event, this.now())
    } catch {
      // Telemetry capture must never break the console.
    }
  }

  captureException(error: unknown, route = '/') {
    this.capture({
      kind: 'exception',
      message: scrubText(errorMessage(error), MAX_MESSAGE_CHARS),
      stack: error instanceof Error ? sanitizeStack(error.stack) : undefined,
      route,
    })
  }

  captureUnhandledRejection(reason: unknown, route = '/') {
    this.capture({
      kind: 'unhandled_rejection',
      message: scrubText(errorMessage(reason), MAX_MESSAGE_CHARS),
      stack: reason instanceof Error ? sanitizeStack(reason.stack) : undefined,
      route,
    })
  }

  captureConsoleError(args: unknown[], route = '/') {
    const firstError = args.find(value => value instanceof Error)
    this.capture({
      kind: 'console_error',
      message: scrubText(args.map(consoleArgument).join(' '), MAX_MESSAGE_CHARS),
      stack: firstError instanceof Error ? sanitizeStack(firstError.stack) : undefined,
      route,
    })
  }

  captureVueError(error: unknown, info: string, route = '/') {
    this.capture({
      kind: 'exception',
      message: scrubText(`${info}: ${errorMessage(error)}`, MAX_MESSAGE_CHARS),
      stack: error instanceof Error ? sanitizeStack(error.stack) : undefined,
      route,
    })
  }

  captureFailedRequest(
    input: { method: string; url: string; status?: number; durationMs: number; requestId?: string; error?: unknown },
    route?: string,
  ) {
    this.capture({
      kind: 'failed_request',
      message: input.error
        ? scrubText(errorMessage(input.error), MAX_MESSAGE_CHARS)
        : `Request failed with status ${input.status ?? 'unknown'}`,
      route: route ?? sanitizeRoute(input.url),
      method: input.method,
      status: input.status,
      duration_ms: input.durationMs,
      request_id: input.requestId,
    })
  }

  captureAssetError(tagName: string, assetUrl: string, route = '/') {
    const asset = sanitizeRoute(assetUrl)
    this.capture({
      kind: 'asset_error',
      message: scrubText(`Failed to load ${tagName.toLowerCase()} ${asset}`, MAX_MESSAGE_CHARS),
      route,
    })
  }

  captureRum(name: string, value: number, unit: string, route = '/') {
    this.capture({
      kind: 'rum',
      name,
      value,
      unit,
      route,
    })
  }
}
