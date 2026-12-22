<template>
  <div class="shell">
    <header class="topbar">
      <NuxtLink to="/" class="brand">Zorva</NuxtLink>
      <div class="topbar-actions">
        <select
          v-if="tenants.length > 1"
          class="tenant-select"
          aria-label="Active organization"
          :value="activeTenantId ?? ''"
          @change="onTenantChange"
        >
          <option v-for="t in tenants" :key="t.id" :value="t.id">
            {{ t.display_name }}
          </option>
        </select>
        <NuxtLink to="/deep-scan" class="nav-link">Deep scan</NuxtLink>
        <NuxtLink to="/settings" class="nav-link">Settings</NuxtLink>
        <span v-if="apiBase" class="api-badge">API: {{ apiBase }}</span>
      </div>
    </header>
    <p v-if="tenantSwitchError" class="tenant-error" role="alert">
      {{ tenantSwitchError }}
    </p>
    <main class="content">
      <NuxtPage />
    </main>
  </div>
</template>

<script setup lang="ts">
const { baseUrl: apiBase, tenants, activeTenantId, selectTenant } = useMdmApi()
const tenantSwitchError = ref<string | null>(null)

async function onTenantChange(event: Event) {
  const target = event.target as HTMLSelectElement | null
  if (!target?.value) return
  tenantSwitchError.value = null
  try {
    await selectTenant(target.value)
    if (import.meta.client) {
      window.location.reload()
    }
  } catch (error) {
    target.value = activeTenantId.value ?? ''
    tenantSwitchError.value =
      error instanceof Error ? error.message : 'Unable to switch active organization.'
  }
}
</script>

<style>
:root {
  font-family: system-ui, -apple-system, sans-serif;
  color: #111827;
  background: #f9fafb;
}

body {
  margin: 0;
}

.shell {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
}

.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 1rem 1.5rem;
  background: #111827;
  color: #f9fafb;
}

.brand {
  color: inherit;
  font-weight: 700;
  text-decoration: none;
  font-size: 1.1rem;
}

.api-badge {
  font-size: 0.85rem;
  color: #9ca3af;
}

.topbar-actions {
  display: flex;
  align-items: center;
  gap: 1rem;
}

.tenant-select {
  background: #1f2937;
  color: #f9fafb;
  border: 1px solid #374151;
  border-radius: 0.375rem;
  padding: 0.25rem 0.5rem;
  font-size: 0.85rem;
}

.nav-link {
  color: #f9fafb;
  text-decoration: none;
  font-size: 0.9rem;
}

.nav-link:hover {
  text-decoration: underline;
}

.content {
  max-width: 1100px;
  width: 100%;
  margin: 0 auto;
  padding: 1.5rem;
  box-sizing: border-box;
}
</style>
