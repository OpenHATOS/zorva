import { BrowserTelemetryBuffer, BrowserTelemetryClient, sanitizeRoute } from '~/utils/browserTelemetry'

export default defineNuxtPlugin((nuxtApp) => {
  const api = useMdmApi()
  const enabled = useState<boolean>('browser_telemetry_enabled', () => false)
  const buffer = new BrowserTelemetryBuffer()
  const client = new BrowserTelemetryClient(buffer)
  let active = false
  let originalConsoleError: typeof console.error | null = null
  let originalFetch: typeof window.fetch | null = null
  let flushTimer: number | null = null
  let routeStart = performance.now()
  let clsValue = 0
  let inpValue = 0
  const observers: PerformanceObserver[] = []

  const currentRoute = () => sanitizeRoute(window.location.pathname)

  function flush() {
    if (!active) return
    if (clsValue > 0) {
      client.captureRum('CLS', Number(clsValue.toFixed(4)), 'score', currentRoute())
      clsValue = 0
    }
    if (inpValue > 0) {
      client.captureRum('INP', Math.round(inpValue), 'ms', currentRoute())
      inpValue = 0
    }
    if (buffer.size() === 0) return
    const events = buffer.takeBatch()
    if (!events.length) return
    void api.sendBrowserTelemetry(events).catch(() => {
      // Drop the batch safely when the endpoint or store is unavailable.
    })
  }

  function onError(event: ErrorEvent) {
    if (!active) return
    const target = event.target
    if (target && target !== window && target instanceof Element) {
      const tag = target.tagName.toLowerCase()
      if (tag === 'script' || tag === 'link' || tag === 'img') {
        const url = (target as HTMLScriptElement).src
          || (target as HTMLLinkElement).href
          || (target as HTMLImageElement).src
          || ''
        client.captureAssetError(tag, url, currentRoute())
        return
      }
    }
    if (event.error) {
      client.captureException(event.error, currentRoute())
    } else if (event.message) {
      client.captureException(new Error(event.message), currentRoute())
    }
  }

  function onUnhandledRejection(event: PromiseRejectionEvent) {
    if (!active) return
    client.captureUnhandledRejection(event.reason, currentRoute())
  }

  function setupObservers() {
    const observe = (type: string, callback: (entries: PerformanceEntry[]) => void, buffered = false) => {
      if (typeof PerformanceObserver === 'undefined') return
      try {
        const observer = new PerformanceObserver(list => callback(list.getEntries()))
        observer.observe({ type, buffered } as PerformanceObserverInit)
        observers.push(observer)
      } catch {
        // Some browsers do not support every performance entry type.
      }
    }
    observe('largest-contentful-paint', (entries) => {
      for (const entry of entries) {
        if (active) client.captureRum('LCP', Math.round(entry.startTime), 'ms', currentRoute())
      }
    }, true)
    observe('layout-shift', (entries) => {
      for (const entry of entries) {
        const shift = entry as PerformanceEntry & { value?: number; hadRecentInput?: boolean }
        if (!shift.hadRecentInput && typeof shift.value === 'number') clsValue += shift.value
      }
    }, true)
    observe('event', (entries) => {
      for (const entry of entries) {
        if (Number.isFinite(entry.duration)) inpValue = Math.max(inpValue, entry.duration)
      }
    }, true)
  }

  function start() {
    if (active) return
    active = true
    buffer.clear()
    originalConsoleError = console.error
    console.error = (...args: unknown[]) => {
      originalConsoleError?.apply(console, args)
      if (active) {
        try {
          client.captureConsoleError(args, currentRoute())
        } catch {
          // Never break logging.
        }
      }
    }
    const original = window.fetch.bind(window)
    originalFetch = original
    window.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase()
      const skip = url.includes('/api/v1/telemetry/browser')
      const started = performance.now()
      return original(input, init).then((response) => {
        if (!skip && response.status >= 400) {
          try {
            client.captureFailedRequest({
              method,
              url,
              status: response.status,
              durationMs: performance.now() - started,
              requestId: response.headers.get('x-request-id') ?? undefined,
            })
          } catch {
            // Never break fetch.
          }
        }
        return response
      }, (error: unknown) => {
        if (!skip) {
          try {
            client.captureFailedRequest({ method, url, durationMs: performance.now() - started, error })
          } catch {
            // Never break fetch.
          }
        }
        throw error
      })
    }) as typeof window.fetch
    window.addEventListener('error', onError, true)
    window.addEventListener('unhandledrejection', onUnhandledRejection)
    flushTimer = window.setInterval(flush, 5000)
    setupObservers()
    try {
      const navigation = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined
      if (navigation && navigation.duration > 0) {
        client.captureRum('navigation', Math.round(navigation.duration), 'ms', currentRoute())
      }
    } catch {
      // Navigation timing is optional.
    }
  }

  function stop() {
    if (!active) return
    active = false
    if (originalConsoleError) {
      console.error = originalConsoleError
      originalConsoleError = null
    }
    if (originalFetch) {
      window.fetch = originalFetch
      originalFetch = null
    }
    window.removeEventListener('error', onError, true)
    window.removeEventListener('unhandledrejection', onUnhandledRejection)
    if (flushTimer !== null) {
      window.clearInterval(flushTimer)
      flushTimer = null
    }
    for (const observer of observers.splice(0)) observer.disconnect()
    buffer.clear()
  }

  async function loadSetting() {
    if (!api.session.value) {
      enabled.value = false
      return
    }
    try {
      const settings = await api.getBrowserTelemetrySettings()
      enabled.value = settings.enabled
    } catch {
      enabled.value = false
    }
  }

  nuxtApp.hook('vue:error', (error, _instance, info) => {
    if (active) client.captureVueError(error, info, currentRoute())
  })
  nuxtApp.hook('page:start', () => {
    routeStart = performance.now()
  })
  nuxtApp.hook('page:finish', () => {
    if (!active) return
    const elapsed = Math.max(0, performance.now() - routeStart)
    routeStart = performance.now()
    client.captureRum('route', Math.round(elapsed), 'ms', currentRoute())
  })

  watch(() => api.session.value?.user.id, loadSetting, { immediate: true })
  watch(enabled, (value) => {
    if (value) start()
    else stop()
  }, { immediate: true })
})
