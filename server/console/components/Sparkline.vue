<template>
  <svg v-if="coordinates" viewBox="0 0 200 48" role="img" :aria-label="title" preserveAspectRatio="none">
    <title>{{ title }}</title>
    <polyline :points="coordinates" fill="none" stroke="currentColor" stroke-width="2" vector-effect="non-scaling-stroke" />
    <circle v-if="singleY !== null" cx="100" :cy="singleY" r="2" fill="currentColor" />
  </svg>
  <p v-else class="empty">No chart data for this range.</p>
</template>

<script setup lang="ts">
const props = defineProps<{ points: [number, number][]; max?: number; unit: string; title: string }>()
const coordinates = computed(() => {
  const points = props.points.filter(([time, value]) => Number.isFinite(time) && Number.isFinite(value)).slice().sort((a, b) => a[0] - b[0])
  if (!points.length) return ''
  const start = points[0]![0]
  const duration = points[points.length - 1]![0] - start
  const ceiling = Math.max(props.max ?? 0, ...points.map(point => point[1]), 1e-9)
  return points.map(([time, value]) => `${duration ? ((time - start) / duration) * 200 : 100},${48 - Math.max(0, Math.min(1, value / ceiling)) * 46}`).join(' ')
})
const singleY = computed(() => {
  if (!coordinates.value || coordinates.value.includes(' ')) return null
  return Number(coordinates.value.split(',')[1])
})
</script>

<style scoped>
svg { display: block; width: 100%; height: 3rem; color: #2868a1; }
.empty { color: #596472; font-size: .875rem; }
</style>
