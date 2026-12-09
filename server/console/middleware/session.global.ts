export default defineNuxtRouteMiddleware(async (to) => {
  if (import.meta.server || to.path === '/login' || to.path === '/setup') {
    return
  }

  const { getAuthMe } = useMdmApi()
  try {
    await getAuthMe()
  } catch (error) {
    if (typeof error === 'object' && error && 'statusCode' in error && error.statusCode === 401) {
      return navigateTo('/login')
    }
    throw createError({
      statusCode: 503,
      statusMessage: 'Could not connect to the Zorva API',
    })
  }
})
