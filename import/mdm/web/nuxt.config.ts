export default defineNuxtConfig({
  compatibilityDate: '2025-03-01',
  telemetry: false,
  devtools: { enabled: true },
  ssr: false,
  nitro: {
    preset: 'static',
  },
  runtimeConfig: {
    public: {
      apiBase: process.env.NUXT_PUBLIC_API_BASE || 'http://localhost:8080',
    },
  },
  app: {
    head: {
      title: 'OpenHATOS MDM',
      meta: [
        { name: 'description', content: 'OpenHATOS Unified Device Management Console' },
      ],
    },
  },
})
