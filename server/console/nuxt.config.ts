export default defineNuxtConfig({
  compatibilityDate: '2025-03-01',
  telemetry: false,
  devtools: { enabled: false },
  ssr: false,
  nitro: {
    preset: 'static',
  },
  runtimeConfig: {
    public: {
      apiBase: process.env.NUXT_PUBLIC_API_BASE || '',
    },
  },
  app: {
    head: {
      title: 'Zorva',
      meta: [
        { name: 'description', content: 'Zorva device management and endpoint protection console' },
      ],
    },
  },
})
