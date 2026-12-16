// Protocol allowlists for URLs that come from somewhere other than this app's own code: announcement text,
// an Agent's `open_url` interaction action, a paired device's preview URL, or a model-authored Markdown link.
// One shared implementation so a new call site cannot quietly reintroduce a `javascript:`/`data:` hand-off to the
// operating system's URL handler (`shell.openExternal`) or to `window.open`.

/** Protocols safe to hand to the OS / a new tab: a document, not a scheme handler that runs code or mounts a volume. */
export const SAFE_EXTERNAL_URL_PROTOCOLS = ["http:", "https:", "mailto:"] as const

/** Protocols for links an Agent produced (`open_url`): the Agent has no reason to request `mailto:` on its own. */
export const SAFE_AGENT_URL_PROTOCOLS = ["https:"] as const

export type SafeUrlProtocols = readonly string[]

function parseWithProtocols(
  raw: string | null | undefined,
  protocols: SafeUrlProtocols
): URL | null {
  if (typeof raw !== "string") return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  try {
    const parsed = new URL(trimmed)
    return protocols.includes(parsed.protocol) ? parsed : null
  } catch {
    return null
  }
}

/** `true` for absolute `http:`/`https:`/`mailto:` URLs (the announcement/comment link rule). */
export function isSafeExternalUrl(raw: string | null | undefined): boolean {
  return parseWithProtocols(raw, SAFE_EXTERNAL_URL_PROTOCOLS) !== null
}

/** The URL itself when it is a safe external URL, otherwise `null`. */
export function safeExternalUrl(raw: string | null | undefined): string | null {
  const parsed = parseWithProtocols(raw, SAFE_EXTERNAL_URL_PROTOCOLS)
  return parsed ? parsed.toString() : null
}

/** `true` for absolute `https:` URLs only (Agent-authored `open_url` actions). */
export function isSafeAgentUrl(raw: string | null | undefined): boolean {
  return parseWithProtocols(raw, SAFE_AGENT_URL_PROTOCOLS) !== null
}

/** The URL itself when it is an `https:` URL, otherwise `null`. */
export function safeAgentUrl(raw: string | null | undefined): string | null {
  const parsed = parseWithProtocols(raw, SAFE_AGENT_URL_PROTOCOLS)
  return parsed ? parsed.toString() : null
}

/** `true` for absolute `http:`/`https:` URLs only (device previews, which are always a web page). */
export function isSafePreviewUrl(raw: string | null | undefined): boolean {
  return parseWithProtocols(raw, ["http:", "https:"]) !== null
}
