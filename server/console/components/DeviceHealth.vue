<template>
  <section class="card health" aria-labelledby="device-health-title">
    <div class="heading">
      <h2 id="device-health-title">Health</h2>
      <div class="ranges" role="group" aria-label="Health chart range">
        <span>Range:</span>
        <button v-for="option in ranges" :key="option" type="button" :aria-pressed="range === option" @click="range = option">{{ option }}</button>
      </div>
    </div>
    <p v-if="loading" role="status">Loading device health…</p>
    <p v-else-if="error" role="alert">Could not load device health. <button type="button" @click="load">Try again</button></p>
    <p v-else-if="!summary?.last_data_at">No data yet.</p>
    <template v-else>
      <div class="tiles">
        <div v-for="tile in tiles" :key="tile.name" class="tile" :class="{ warning: tile.warning }">
          <span>{{ tile.name }}</span><strong>{{ tile.value }}</strong><span v-if="tile.warning">High usage</span>
        </div>
      </div>
      <p>Last data: <time :datetime="summary.last_data_at" :title="absoluteTime(summary.last_data_at)">{{ relativeTime(summary.last_data_at) }}</time></p>
      <p v-if="chartError" role="status">Some charts are unavailable. <button type="button" @click="loadCharts">Try again</button></p>
      <p v-if="chartLoading" role="status">Loading charts…</p>
      <div v-else class="charts">
        <div v-for="chart in chartDefinitions" :key="chart.metric" class="chart">
          <h3>{{ chart.title }}</h3>
          <Sparkline :points="chartPoints(chart.metric)" :max="chart.max" :unit="chart.unit" :title="`${chart.title} over ${range}`" />
        </div>
      </div>
    </template>
  </section>
</template>

<script setup lang="ts">
import type { TelemetryRange, TelemetrySeries, TelemetrySummary } from '~/types/mdm'
const props = defineProps<{ deviceId: string }>()
const api = useMdmApi()
const ranges: TelemetryRange[] = ['1h', '24h', '7d']
const range = ref<TelemetryRange>('1h')
const summary = ref<TelemetrySummary | null>(null)
const series = ref<Record<string, TelemetrySeries>>({})
const loading = ref(true)
const error = ref(false)
const chartLoading = ref(false)
const chartError = ref(false)
const now = ref(Date.now())
let clock: ReturnType<typeof setInterval> | undefined
let summaryRequest = 0
let chartRequest = 0
const chartDefinitions = [
  { metric: 'system.cpu.utilization', title: 'CPU', unit: '%', max: 1 },
  { metric: 'system.memory.utilization', title: 'Memory', unit: '%', max: 1 },
  { metric: 'system.filesystem.utilization', title: 'Disk /', unit: '%', max: 1 },
]
const pagingMetric = 'system.paging.usage'
const value = (key: string) => summary.value?.values[key]?.value
const percent = (v: number | undefined) => v === undefined || !Number.isFinite(v) ? 'Not reported' : `${(v * 100).toFixed(1)}%`
const bytes = (v: number | undefined) => v === undefined || !Number.isFinite(v) ? 'Not reported' : `${(v / 1024 ** 3).toFixed(2)} GiB used`
const tiles = computed(() => {
  const cpu = value('system.cpu.utilization'), memory = value('system.memory.utilization'), disk = value('system.filesystem.utilization'), load = value('system.cpu.load_average.1m'), uptime = value('system.uptime')
  return [
    { name: 'CPU', value: percent(cpu) },
    { name: 'Memory', value: percent(memory), warning: memory !== undefined && memory >= .85 },
    { name: 'Swap (latest chart interval)', value: swapValue() },
    { name: 'Disk /', value: percent(disk), warning: disk !== undefined && disk >= .85 },
    { name: 'Load 1m', value: load === undefined ? 'Not reported' : load.toFixed(2) },
    { name: 'Uptime', value: uptime === undefined ? 'Not reported' : `${Math.floor(uptime / 3600)} h` },
  ]
})
function swapValue() {
  const paging = series.value[pagingMetric]?.series ?? []
  const used = paging.find(item => item.labels.system_paging_state === 'used')?.points.at(-1)
  const free = paging.find(item => item.labels.system_paging_state === 'free')?.points.at(-1)
  if (used && free && used[0] === free[0] && used[1] + free[1] > 0) return percent(used[1] / (used[1] + free[1]))
  return bytes(value(pagingMetric))
}
function absoluteTime(value: string) { const date = new Date(value); return Number.isNaN(date.getTime()) ? value : date.toLocaleString() }
function relativeTime(value: string) {
  const timestamp = Date.parse(value)
  if (!Number.isFinite(timestamp)) return value
  const seconds = Math.round((timestamp - now.value) / 1000)
  const duration = Math.abs(seconds)
  const formatter = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
  if (duration < 60) return formatter.format(seconds, 'second')
  if (duration < 3600) return formatter.format(Math.round(seconds / 60), 'minute')
  if (duration < 86400) return formatter.format(Math.round(seconds / 3600), 'hour')
  return formatter.format(Math.round(seconds / 86400), 'day')
}
function chartPoints(metric: string): [number, number][] {
  const entries = series.value[metric]?.series ?? []
  const selected = metric === 'system.memory.utilization' ? entries.find(item => item.labels.system_memory_state === 'used')
    : metric === 'system.filesystem.utilization' ? entries.find(item => item.labels.system_filesystem_mountpoint === '/') : entries[0]
  return selected?.points ?? []
}
async function loadCharts() {
  const request = ++chartRequest, id = props.deviceId, selectedRange = range.value
  chartLoading.value = true; chartError.value = false; series.value = {}
  const results = await Promise.allSettled([...chartDefinitions.map(chart => chart.metric), pagingMetric].map(metric => api.getTelemetrySeries(id, metric, selectedRange)))
  if (request !== chartRequest || id !== props.deviceId || selectedRange !== range.value) return
  for (const [index, result] of results.entries()) {
    if (result.status === 'fulfilled') series.value[result.value.metric] = result.value
    else if (index < chartDefinitions.length) chartError.value = true
  }
  chartLoading.value = false
}
async function load() {
  const request = ++summaryRequest, id = props.deviceId
  ++chartRequest; loading.value = true; error.value = false; summary.value = null; series.value = {}
  try {
    const result = await api.getTelemetrySummary(id)
    if (request !== summaryRequest || id !== props.deviceId) return
    summary.value = result
    if (result.last_data_at) void loadCharts()
  } catch {
    if (request === summaryRequest && id === props.deviceId) error.value = true
  } finally {
    if (request === summaryRequest && id === props.deviceId) loading.value = false
  }
}
watch(() => props.deviceId, load, { immediate: true })
watch(range, () => { if (summary.value?.last_data_at) void loadCharts() })
onMounted(() => { clock = setInterval(() => { now.value = Date.now() }, 30_000) })
onBeforeUnmount(() => { ++summaryRequest; ++chartRequest; if (clock) clearInterval(clock) })
</script>

<style scoped>
.heading { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: .75rem; }
.ranges { display: flex; align-items: center; gap: .4rem; }
.ranges button[aria-pressed="true"] { font-weight: bold; outline: 2px solid currentColor; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: .65rem; }
.tile { display: flex; flex-direction: column; gap: .3rem; padding: .75rem; background: #f4f7fa; border-radius: .4rem; }
.tile strong { font-size: 1.2rem; }
.tile.warning { background: #fff1d1; color: #714000; }
.charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; }
.chart h3 { font-size: 1rem; margin-bottom: .5rem; }
</style>
