import type { CheckMode, CheckOverride, DeviceAssignment, StoredCheckPack } from '../types/mdm'

/** Preserve existing non-mode overrides when editing the same pack. */
export function buildAssignmentOverrides(
  pack: StoredCheckPack,
  previous: DeviceAssignment | null,
  modes: Record<string, CheckMode | undefined>,
): CheckOverride[] {
  const retained = new Map<string, CheckOverride>()
  if (previous?.pack_id === pack.id) {
    for (const item of previous.overrides) {
      retained.set(item.check_id, { ...item, params: { ...item.params } })
    }
  }
  for (const entry of pack.entries) {
    const current = retained.get(entry.check_id)
    const mode = modes[entry.check_id]
    const override: CheckOverride = current ?? { check_id: entry.check_id, params: {} }
    if (mode && mode !== entry.mode) override.mode = mode
    else delete override.mode
    if (override.mode || override.severity || Object.keys(override.params).length) {
      retained.set(entry.check_id, override)
    } else {
      retained.delete(entry.check_id)
    }
  }
  return [...retained.values()]
}
