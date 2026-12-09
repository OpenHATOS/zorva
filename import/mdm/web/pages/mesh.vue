<script setup lang="ts">
import type { AccessGrant, PrivateResource, PrivateResourceKind, RequiredMeshState } from '~/types/mdm'

const {
  listCheckCatalog,
  listMeshNodes,
  approveMeshSubnets,
  listMeshResources,
  upsertMeshResource,
  deleteMeshResource,
  listMeshGrants,
  upsertMeshGrant,
  deleteMeshGrant,
  listMeshCerts,
} = useMdmApi()

const { data: catalog } = await useAsyncData('mesh-check-catalog', listCheckCatalog)
const { data: nodes, refresh: refreshNodes } = await useAsyncData('mesh-nodes', listMeshNodes)
const { data: resources, refresh: refreshResources } = await useAsyncData('mesh-resources', listMeshResources)
const { data: grants, refresh: refreshGrants } = await useAsyncData('mesh-grants', listMeshGrants)
const { data: certs } = await useAsyncData('mesh-certs', listMeshCerts)

const resId = ref('')
const resName = ref('')
const resKind = ref<PrivateResourceKind>('node')
const resTarget = ref('')
const resAlias = ref('')

const grantId = ref('')
const grantName = ref('')
const grantGroups = ref('')
const grantResources = ref('')
const grantPorts = ref('tcp:443')
const grantRequiredState = ref<RequiredMeshState>('compliant')
const grantSelectedChecks = ref<string[]>([])
const grantAllowExcepted = ref(false)
const subnetInputByNode = ref<Record<string, string>>({})
const statusMessage = ref('')

async function onCreateResource() {
  if (!resId.value.trim() || !resName.value.trim() || !resTarget.value.trim()) return
  const payload: PrivateResource = {
    resource_id: resId.value.trim(),
    name: resName.value.trim(),
    kind: resKind.value,
    target: resTarget.value.trim(),
    dns_alias: resAlias.value.trim() || null,
  }
  await upsertMeshResource(payload)
  resId.value = ''
  resName.value = ''
  resTarget.value = ''
  resAlias.value = ''
  statusMessage.value = 'Private resource saved.'
  await refreshResources()
}

async function onDeleteResource(id: string) {
  await deleteMeshResource(id)
  statusMessage.value = 'Private resource deleted.'
  await refreshResources()
}

async function onApproveSubnets(deviceId: string) {
  const raw = subnetInputByNode.value[deviceId] || ''
  const subnets = raw
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
  await approveMeshSubnets(deviceId, subnets)
  statusMessage.value = 'Gateway subnets approved.'
  await refreshNodes()
}

async function onCreateGrant() {
  if (!grantId.value.trim() || !grantName.value.trim()) return
  const payload: AccessGrant = {
    grant_id: grantId.value.trim(),
    name: grantName.value.trim(),
    source_groups: grantGroups.value
      .split(',')
      .map(s => s.trim())
      .filter(Boolean),
    destination_resources: grantResources.value
      .split(',')
      .map(s => s.trim())
      .filter(Boolean),
    ports: grantPorts.value
      .split(',')
      .map(s => s.trim())
      .filter(Boolean),
    posture: {
      require_state: grantRequiredState.value,
      require_checks: grantSelectedChecks.value,
      allow_excepted: grantAllowExcepted.value,
      max_result_age_secs: 3600,
    },
  }
  await upsertMeshGrant(payload)
  grantId.value = ''
  grantName.value = ''
  statusMessage.value = 'Posture-gated access grant saved.'
  await refreshGrants()
}

async function onDeleteGrant(id: string) {
  await deleteMeshGrant(id)
  statusMessage.value = 'Access grant deleted.'
  await refreshGrants()
}
</script>

<template>
  <section>
    <div class="header-row">
      <h1>Private Access, MagicDNS &amp; Subnet Gateways</h1>
      <NuxtLink to="/">Back to Fleet</NuxtLink>
    </div>

    <p v-if="statusMessage" class="status-banner">{{ statusMessage }}</p>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>Private Resources</h2>
      <form class="inline-form" @submit.prevent="onCreateResource">
        <input v-model="resId" placeholder="Resource ID (e.g. res-db)" required>
        <input v-model="resName" placeholder="Name" required>
        <select v-model="resKind">
          <option value="node">Node</option>
          <option value="subnet_cidr">Subnet CIDR</option>
          <option value="dns_alias">DNS Alias</option>
        </select>
        <input v-model="resTarget" placeholder="Device UUID, CIDR, or FQDN" required>
        <input v-model="resAlias" placeholder="Optional MagicDNS alias">
        <button type="submit">Save Resource</button>
      </form>
      <ul v-if="resources?.length">
        <li v-for="r in resources" :key="r.resource_id">
          <strong>{{ r.name }}</strong> (<code>{{ r.resource_id }}</code>, {{ r.kind }} → <code>{{ r.target }}</code>)
          <button type="button" @click="onDeleteResource(r.resource_id)">Delete</button>
        </li>
      </ul>
    </div>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>Posture-Gated Access Grants (RFC-0002 Check Catalog)</h2>
      <form class="inline-form" @submit.prevent="onCreateGrant">
        <input v-model="grantId" placeholder="Grant ID" required>
        <input v-model="grantName" placeholder="Grant name" required>
        <input v-model="grantGroups" placeholder="Source groups (comma-separated)">
        <input v-model="grantResources" placeholder="Resource IDs (comma-separated)" required>
        <input v-model="grantPorts" placeholder="Ports (e.g. tcp:5432,tcp:443)" required>
        <select v-model="grantRequiredState">
          <option value="compliant">Require Compliant</option>
          <option value="at_risk">Allow At-Risk</option>
        </select>
        <select v-model="grantSelectedChecks" multiple>
          <option v-for="chk in catalog || []" :key="chk.id" :value="chk.id">
            {{ chk.id }} ({{ chk.severity }})
          </option>
        </select>
        <label>
          <input v-model="grantAllowExcepted" type="checkbox">
          Allow excepted checks
        </label>
        <button type="submit">Save Grant</button>
      </form>
      <ul v-if="grants?.length">
        <li v-for="g in grants" :key="g.grant_id">
          <strong>{{ g.name }}</strong> — resources: <code>{{ g.destination_resources.join(', ') }}</code>,
          checks: <code>{{ g.posture.require_checks.join(', ') || 'none' }}</code>
          <button type="button" @click="onDeleteGrant(g.grant_id)">Delete</button>
        </li>
      </ul>
    </div>

    <div class="card" style="margin-bottom: 1.5rem;">
      <h2>MagicDNS Nodes &amp; Subnet Gateway Approval</h2>
      <ul v-if="nodes?.length">
        <li v-for="n in nodes" :key="n.device_id">
          <strong>{{ n.magic_dns_label }}.mesh.internal</strong> — <code>{{ n.ipv4_cgnat }}</code>
          (approved CIDRs: <code>{{ n.advertised_subnets.join(', ') || 'none' }}</code>)
          <input v-model="subnetInputByNode[n.device_id]" placeholder="10.20.0.0/24">
          <button type="button" @click="onApproveSubnets(n.device_id)">Approve CIDRs</button>
        </li>
      </ul>
      <p v-else>No mesh nodes registered yet.</p>
    </div>

    <div class="card">
      <h2>Short-Lived Internal TLS Certificates</h2>
      <ul v-if="certs?.length">
        <li v-for="c in certs" :key="c.cert_id">
          <code>{{ c.fqdn }}</code> (device {{ c.device_id }}, expires {{ c.expires_at }})
        </li>
      </ul>
      <p v-else>No internal MagicDNS certificates issued yet.</p>
    </div>
  </section>
</template>
