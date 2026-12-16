/** The backend is already normalized by Host; both runtimes use the same Web routing convention. */
export function resolveOAuthWebOrigin(apiBaseUrl: string): string {
  // Empty means "not configured yet"; callers show a configuration prompt.
  if (!apiBaseUrl.trim()) return ''
  const url = new URL(apiBaseUrl)
  if (['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname) && url.port === '8000') url.port = '5174'
  return url.origin
}

export function resolveWebAppUrl(apiBaseUrl: string): string {
  const origin = resolveOAuthWebOrigin(apiBaseUrl)
  return origin ? `${origin}/#/` : ''
}

export function resolveOnboardingUrl(apiBaseUrl: string, connectorId: string, flowId: string): string {
  const origin = resolveOAuthWebOrigin(apiBaseUrl)
  if (!origin) throw new Error('未配置服务器地址，无法生成登录地址。')
  const url = new URL(`${origin}/`)
  url.hash = `/onboarding?${new URLSearchParams({ source: 'dsh-plugin', connectorId, flowId })}`
  return url.href
}
