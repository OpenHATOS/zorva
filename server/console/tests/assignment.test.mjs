import { test } from 'node:test'
import assert from 'node:assert/strict'
import { buildAssignmentOverrides } from '../utils/assignment.ts'

const pack = { id: 'custom', name: 'Custom', description: '', version: '1', builtin: false, entries: [
  { check_id: 'a.check', mode: 'report', params: {} },
  { check_id: 'b.check', mode: 'enforce', params: {} },
] }
const saved = { device_id: 'device', pack_id: 'custom', pack_version: '1', updated_at: 'now', overrides: [
  { check_id: 'a.check', mode: 'off', severity: 'high', params: { limit: 5 } },
  { check_id: 'extra.check', params: { flag: true } },
] }

test('editing modes preserves parameter, severity, and non-visible overrides', () => {
  const result = buildAssignmentOverrides(pack, saved, { 'a.check': 'report', 'b.check': 'off' })
  assert.deepEqual(result, [
    { check_id: 'a.check', severity: 'high', params: { limit: 5 } },
    { check_id: 'extra.check', params: { flag: true } },
    { check_id: 'b.check', mode: 'off', params: {} },
  ])
  assert.equal(saved.overrides[0].mode, 'off')
})

test('changing packs does not carry unrelated overrides', () => {
  const other = { ...pack, id: 'other' }
  assert.deepEqual(buildAssignmentOverrides(other, saved, { 'b.check': 'off' }), [
    { check_id: 'b.check', mode: 'off', params: {} },
  ])
})
