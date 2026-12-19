import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  BrowserTelemetryBuffer,
  BrowserTelemetryClient,
  MAX_EVENTS_PER_MINUTE,
  MAX_QUEUE,
  sanitizeEvent,
  sanitizeRoute,
  sanitizeStack,
} from '../utils/browserTelemetry.ts'

test('sanitizes routes, URLs, secrets, emails, and stack frames', () => {
  assert.equal(sanitizeRoute('https://console.example/devices/123e4567-e89b-12d3-a456-426614174000?token=secret#x'), '/devices/:id')
  assert.equal(sanitizeRoute('/devices/42/telemetry'), '/devices/:id/telemetry')
  assert.equal(sanitizeRoute('/api/v1/devices/123/telemetry?x=1'), '/api/v1/devices/:id/telemetry')
  const event = sanitizeEvent({
    kind: 'exception',
    route: '/devices/42?token=secret',
    message: 'failed at https://example.test/path?token=secret with Bearer abc and csrf=xyz user@example.test',
    stack: 'Error: boom\n    at load (https://example.test/_nuxt/app.js:12:4?token=secret)\n    at https://example.test/chunk.js:1:2',
  })
  assert.equal(event.route, '/devices/:id')
  assert.ok(!event.message.includes('secret'))
  assert.ok(!event.message.includes('abc'))
  assert.ok(!event.message.includes('user@example.test'))
  assert.ok(event.message.includes('[url]'))
  assert.ok(event.message.includes('[redacted]'))
  assert.ok(event.message.includes('[email]'))
  assert.deepEqual(event.stack, ['load@app.js:12:4', 'chunk.js:1:2'])
})

test('captures browser events and never serializes console object values', () => {
  const buffer = new BrowserTelemetryBuffer()
  let now = 1_000
  const client = new BrowserTelemetryClient(buffer, () => now++)
  client.captureException(new Error('boom at https://example.test/a?token=secret'), '/devices/42')
  client.captureUnhandledRejection('rejected token=secret', '/devices/42')
  client.captureConsoleError(['failed', { password: 'secret' }, new Error('inner')], '/devices/42')
  client.captureFailedRequest({ method: 'get', url: 'https://example.test/api/v1/devices/42?x=1', status: 503, durationMs: 12.4, requestId: 'req-1' }, '/devices/42')
  client.captureAssetError('SCRIPT', 'https://example.test/_nuxt/chunk.js?x=1', '/devices/42')
  client.captureVueError(new Error('vue failure'), 'render', '/devices/42')
  client.captureRum('LCP', 123.4, 'ms', '/devices/42')
  const events = buffer.takeBatch()
  assert.equal(events.length, 7)
  assert.equal(events[0].route, '/devices/:id')
  assert.ok(!events[0].message.includes('secret'))
  assert.ok(!JSON.stringify(events).includes('secret'))
  assert.equal(events[2].kind, 'console_error')
  assert.ok(events[2].message.includes('[object]'))
  assert.equal(events[3].kind, 'failed_request')
  assert.equal(events[3].status, 503)
  assert.equal(events[3].route, '/devices/:id')
  assert.equal(events[4].kind, 'asset_error')
  assert.ok(events[4].message.includes('/_nuxt/chunk.js'))
  assert.equal(events[5].message, 'render: vue failure')
  assert.equal(events[6].name, 'LCP')
})

test('buffers deduplicate, rate limit, and remain bounded', () => {
  const buffer = new BrowserTelemetryBuffer()
  const now = 10_000
  const event = { kind: 'rum', name: 'navigation', value: 1, unit: 'ms', route: '/devices/42' }
  assert.equal(buffer.push(event, now), true)
  assert.equal(buffer.push(event, now + 100), false)
  const unique = []
  for (let index = 0; index < MAX_EVENTS_PER_MINUTE + 10; index++) {
    unique.push({ kind: 'rum', name: `event${index}`, value: index, unit: 'ms', route: '/' })
  }
  for (const item of unique) buffer.push(item, now)
  assert.equal(buffer.size(), MAX_EVENTS_PER_MINUTE)
  assert.equal(buffer.push({ kind: 'rum', name: 'late', value: 1, unit: 'ms', route: '/' }, now + 120_000), true)
  const bounded = new BrowserTelemetryBuffer()
  for (let index = 0; index < MAX_QUEUE + 20; index++) {
    bounded.push({ kind: 'rum', name: `queued${index}`, value: index, unit: 'ms', route: '/' }, index < 30 ? 0 : 120_000)
  }
  assert.equal(bounded.size(), MAX_QUEUE)
})

test('drops malformed or incomplete telemetry events', () => {
  assert.equal(sanitizeEvent({ kind: 'rum' }), null)
  assert.equal(sanitizeEvent({ kind: 'unknown' }), null)
  assert.equal(sanitizeStack('Error: no frames'), undefined)
})
