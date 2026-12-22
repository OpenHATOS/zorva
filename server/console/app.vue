<template>
  <div class="shell">
    <header class="topbar">
      <NuxtLink to="/" class="brand">Zorva</NuxtLink>
      <div class="topbar-actions">
        <NuxtLink to="/settings" class="nav-link">Settings</NuxtLink>
        <span v-if="apiBase" class="api-badge">API: {{ apiBase }}</span>
      </div>
    </header>
    <main class="content">
      <NuxtPage />
    </main>
  </div>
</template>

<script setup lang="ts">
const { baseUrl: apiBase } = useMdmApi()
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
